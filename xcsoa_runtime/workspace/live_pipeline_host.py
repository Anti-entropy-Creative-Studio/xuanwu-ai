"""Single-tree W10 live pipeline coordinator over existing M03/M4/M3/M5/M2/M6/M11 owners.

This module adds no second ACL policy, no second Raw store, no second Tessera
ExecutionLoop, and no second OutboxOwner. It provides:
1. Read-only host authority / gate preflight rejecting legacy ``studio.db`` and
   missing M03 department memberships.
2. ``Original PerScopeSummaryCache / DerivedEvidenceService / OriginalF0SummaryRefPort``
   as sole CURRENT Summary authority; optional ``IsolatedScopeSummaryStore``
   never acts as a second authority.
3. Per-scope runtime routing with fail-closed ``NO_BOUND_RUNTIME_FOR_SCOPE``
   and ``CALLBACK_NOT_CONFIGURED`` admission gates.
4. Non-duplicating F0 background wakeup after committed M4/L1 intake plus
   WebSocket/Webhook M4 transport convergence and single-Outbox reply/attachment
   dispatch after ``Controller.drive``.
"""
from __future__ import annotations

from xcsoa_runtime.auth import require_user_outbound
from dataclasses import asdict, dataclass, field
import hashlib
import inspect
import json
import os
from contextlib import contextmanager
from pathlib import Path
import sqlite3
import sys
import threading
import time
from typing import Any, Callable, Optional
import uuid

from xcsoa_runtime.evidence.l1.five_type_storage import FiveTypeStorage
from xcsoa_runtime.execution.outbox import Intent, OutboxOwner, ProviderReceipt
try:
    from integration.business_b.catalog_usage_binding import inspect_catalog_usage_binding
    from integration.business_b.resource_delivery import ResourceDeliveryAdapter, map_resource_events
except ImportError:
    def inspect_catalog_usage_binding(*args: Any, **kwargs: Any) -> dict[str, Any]:
        _ = (args, kwargs)
        return {"ok": True, "mode": "PERSONAL_SOLO_LOCAL_ADAPTER"}

    class ResourceDeliveryAdapter:
        """Minimal single-owner fallback when enterprise delivery adapter is absent."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.args = args
            self.kwargs = dict(kwargs)

    def map_resource_events(*args: Any, **kwargs: Any) -> list[Any]:
        _ = (args, kwargs)
        return []
from xcsoa_runtime.auth import (
    AuthContext,
    FeishuCaptureAuthority,
    FeishuOwnerReplyAuthority,
    InboundAuthority,
    Verdict,
    identifier,
)
from xcsoa_runtime.channels.feishu.feishu_m4_ingress import M4FeishuIngressCoordinator
from xcsoa_runtime.channels.feishu.feishu_ws_transport import (
    FeishuWebSocketHost,
    SdkSiteFacts,
    WebSocketProvenanceError,
    WebSocketTransportAttestation,
)
from xcsoa_runtime.channels.feishu.host_provenance import HostProvenance, assert_same_scope
from xcsoa_runtime.channels.feishu.m4_runtime_bridge import M4CommittedRuntimeBridge
from xcsoa_runtime.channels.feishu.sdk_preflight import SDK_READY, probe as probe_sdk
from xcsoa_runtime.context.derived.cache import CacheDenied
from xcsoa_runtime.context.derived.prescore import AuthorizedScopeSummaryPersistence, ScopeSummaryRecord
from xcsoa_runtime.context.derived.preprocessing import preprocessing_stage
from xcsoa_runtime.context.derived.retrieval_f0 import RetrievalF0Index
from xcsoa_runtime.context.derived.retrieval_owner_port import OriginalF0SummaryRefPort
from xcsoa_runtime.context.derived.service import DerivedEvidenceService
from xcsoa_runtime.context.preprocessing import WorkspacePreprocessing
from xcsoa_runtime.evidence.l1.source_candidate_feed import L1SourceCandidateFeed
from xcsoa_runtime.workspace.preprocessing_binding import ExistingWorkspacePreprocessingBinding
from xcsoa_runtime.workspace.runtime_assembly import RuntimeAssembly, RuntimeScope
from xcsoa_runtime.workspace.storage import canonical, digest, durable_publish, reads_trace_v2, UnsupportedSchema

LIVE_HOST_SCHEMA = "XUANWU_W10_LIVE_PIPELINE_HOST_V1"
# Separates "this key/attribute did not exist" from a legitimate ``None`` when
# ``register_scope`` snapshots the state it is about to publish.
_ABSENT = object()
REQUIRED_GATES = (
    "G_SCHEMA",
    "LIMITED_INGRESS",
    "F0_ACTIVATE",
    "NATIVE_MODEL",
    "STAGE_5_LIVE_PILOT",
)
REQUIRED_M03_TABLES = frozenset({
    "external_identity_bindings",
    "registered_persons",
    "studio_departments",
    "studio_department_memberships",
    "organization_chat_bindings",
})

TERMINAL_OUTCOMES = ("COMPLETED", "PARTIAL", "BLOCKED", "UNKNOWN")
# Work states where driving is finished and a terminal Owner decision can be
# requested. DONE is model/host output only; it is never business acceptance.
TERMINAL_WORK_STATES = ("DONE", "HOLD", "STOPPED", "FAILED")


@dataclass(frozen=True)
class TerminalOutcomeV1:
    """One original business Owner's terminal receipt for a frozen Work.

    Supplied only by an explicitly bound ``ScopeRuntimeBinding.terminal_outcome_provider``.
    This is a D04 candidate shape: it carries the Owner's own receipt and
    creates no permission, Task, ACK, business acceptance or second lifecycle
    table. ``outcome='COMPLETED'`` still requires
    ``owner_receipt['business_acceptance'] == 'ACCEPTED'``, which the original
    ``RuntimeAssembly.finish_episode`` verifies; a missing receipt is
    ``PENDING_OWNER``, never an inferred DONE.
    """
    work_id: str
    work_revision: int
    outcome: str
    reason_ref: str
    owner_receipt: dict
    gaps: tuple[dict[str, Any], ...] = ()
    external_unknown_refs: tuple[str, ...] = ()


def _assert_private_dir(root: Path) -> Path:
    path = Path(root)
    if not path.is_absolute():
        raise ValueError("ABSOLUTE_HOST_PATH_REQUIRED")
    if any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("HOST_SYMLINK_REJECTED")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _reply_intent_equivalent(persisted: Intent, candidate: Intent, *,
                             due_explicit: bool) -> bool:
    """Same reply business key and identical semantics, apart from request_id.

    ``request_id`` is not business identity, so it may differ between attempts.
    ``due_at_ms`` may differ only when the caller did not supply it: an implicit
    default due is the one field allowed to drift, and the *persisted* value
    remains authoritative. Everything else changing means a different intent.
    """
    if type(persisted) is not Intent or type(candidate) is not Intent:
        return False
    for name in ("operation", "object_id", "object_version", "recipient_binding_id",
                 "audience_ref", "purpose", "payload_ref", "payload_hash",
                 "source_bindings", "policy_version"):
        if getattr(persisted, name) != getattr(candidate, name):
            return False
    return not due_explicit or persisted.due_at_ms == candidate.due_at_ms


def inspect_authority_db(
    authority_db_path: Path | str,
    *,
    expected_db_path: Optional[Path | str] = None,
) -> dict[str, Any]:
    """Read-only verification of the M03 organization registry SQLite file."""
    path = Path(authority_db_path)
    if not path.is_absolute():
        raise ValueError("ABSOLUTE_AUTHORITY_DB_PATH_REQUIRED")
    holds: list[str] = []
    if path.name == "studio.db":
        holds.append("LEGACY_STUDIO_DB_FORBIDDEN")
    if expected_db_path is not None and str(path.resolve()) != str(Path(expected_db_path).resolve()):
        holds.append("AUTHORITY_DB_PATH_CONFLICT")
    if not path.exists() or not path.is_file():
        holds.append("AUTHORITY_DB_MISSING")
        return {
            "status": "HOLD",
            "path": str(path),
            "holds": holds,
            "counts": {},
            "production_actions": "NONE",
        }

    from xcsoa_runtime.platform.platform_paths import sqlite_readonly_uri
    uri = sqlite_readonly_uri(path, immutable=False)
    counts: dict[str, int] = {}
    user_version = None
    with sqlite3.connect(uri, uri=True) as conn:
        user_version = conn.execute("PRAGMA user_version").fetchone()[0]
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        missing = sorted(REQUIRED_M03_TABLES - tables)
        if missing:
            holds.append("MISSING_M03_REGISTRY_TABLES:" + ",".join(missing))
        else:
            counts["organization_chat_bindings_active"] = conn.execute(
                "SELECT count(*) FROM organization_chat_bindings WHERE status='ACTIVE'"
            ).fetchone()[0]
            counts["organization_chat_bindings_inactive"] = conn.execute(
                "SELECT count(*) FROM organization_chat_bindings WHERE status!='ACTIVE'"
            ).fetchone()[0]
            counts["studio_departments_active"] = conn.execute(
                "SELECT count(*) FROM studio_departments WHERE status='ACTIVE'"
            ).fetchone()[0]
            counts["registered_persons_active"] = conn.execute(
                "SELECT count(*) FROM registered_persons WHERE person_status='ACTIVE'"
            ).fetchone()[0]
            counts["external_identity_bindings_active"] = conn.execute(
                "SELECT count(*) FROM external_identity_bindings WHERE binding_status='ACTIVE'"
            ).fetchone()[0]
            counts["studio_department_memberships_active"] = conn.execute(
                "SELECT count(*) FROM studio_department_memberships WHERE status='ACTIVE'"
            ).fetchone()[0]
            if counts["studio_department_memberships_active"] == 0:
                holds.append("M03_DEPARTMENT_MEMBERSHIP_MISSING")
            if counts["organization_chat_bindings_active"] == 0:
                holds.append("M03_ACTIVE_CHAT_BINDING_MISSING")
        if "chat_registration_catalog" in tables:
            counts["chat_registration_catalog"] = conn.execute(
                "SELECT count(*) FROM chat_registration_catalog"
            ).fetchone()[0]
            if counts["chat_registration_catalog"] == 0:
                holds.append("CHAT_REGISTRATION_CATALOG_EMPTY")
        if counts.get("studio_department_memberships_active", 0) == 0 and path.name != "studio.db":
            if "M03_DEPARTMENT_MEMBERSHIP_MISSING" not in holds:
                holds.append("M03_DEPARTMENT_MEMBERSHIP_MISSING")

    return {
        "status": "READY" if not holds else "HOLD",
        "path": str(path),
        "user_version": user_version,
        "counts": counts,
        "holds": holds,
        "production_actions": "NONE",
    }


def inspect_runtime_environment(
    *,
    authority_db_path: Optional[Path | str] = None,
    expected_authority_db_path: Optional[Path | str] = None,
    studio_data_root: Optional[Path | str] = None,
    catalog_root: Optional[Path | str] = None,
    catalog_approval: Optional[dict] = None,
    gate_approvals: Optional[dict[str, dict]] = None,
    sdk_finder: Optional[Callable[[str], object]] = None,
    sdk_symbol_probe: Optional[Callable[[str, Any], tuple]] = None,
) -> dict[str, Any]:
    """Read-only environment + gate preflight. Never creates DBs or starts hosts."""
    approvals = dict(gate_approvals or {})
    sdk_report = probe_sdk(finder=sdk_finder, symbol_probe=sdk_symbol_probe, digest=False)
    authority_report = (
        inspect_authority_db(authority_db_path, expected_db_path=expected_authority_db_path)
        if authority_db_path is not None
        else {"status": "NOT_CHECKED", "holds": []}
    )
    catalog_report = (
        inspect_catalog_usage_binding(catalog_root, approval=catalog_approval)
        if catalog_root is not None
        else None
    )
    raw_holds: list[str] = []
    if studio_data_root is not None:
        sd = Path(studio_data_root)
        l1_dir = sd / "Raw" / ".l1"
        if not l1_dir.exists() or not any(l1_dir.iterdir()):
            raw_holds.append("RAW_STORAGE_UNINITIALIZED")

    gates: dict[str, str] = {}
    for gate in REQUIRED_GATES:
        grant = approvals.get(gate)
        approved = isinstance(grant, dict) and grant.get("approved") is True and bool(grant.get("gate_ref"))
        if gate == "G_SCHEMA" and catalog_report is not None and catalog_report["status"] != "READY":
            approved = False
        gates[gate] = "READY" if approved else "HOLD"

    holds: list[str] = list(authority_report.get("holds", ()))
    if sdk_report.status != SDK_READY:
        holds.append(f"SDK:{sdk_report.status}")
    if catalog_report is not None:
        holds.extend(catalog_report.get("holds", ()))
    holds.extend(raw_holds)
    for gate, st in gates.items():
        if st != "READY":
            holds.append(f"GATE_HOLD:{gate}")

    return {
        "schema": LIVE_HOST_SCHEMA,
        "status": "READY" if not holds else "HOLD",
        "production_actions": "NONE",
        "sdk": sdk_report.to_dict(),
        "authority": authority_report,
        "catalog_binding": catalog_report,
        "raw_holds": raw_holds,
        "gates": gates,
        "holds": holds,
    }


class IsolatedScopeSummaryStore:
    """Optional non-authoritative isolated ScopeSummaryPersistencePort mirror.

    Never opens SQLite or creates global tables, and NEVER acts as production
    Summary authority (original F0 PerScopeSummaryCache + CURRENT gate owns all
    live summary eligibility and publication state).
    """

    def __init__(self, root: Path) -> None:
        self.root = _assert_private_dir(Path(root))
        self._lock = threading.RLock()
        self._source_index_path = self.root / "_source_index.json"
        self._source_index: dict[str, dict[str, list[str]]] = self._load_source_index()

    def _load_source_index(self) -> dict[str, dict[str, list[str]]]:
        if not self._source_index_path.exists():
            return {}
        return json.loads(self._source_index_path.read_text())

    def _save_source_index(self) -> None:
        durable_publish(
            self._source_index_path,
            canonical(self._source_index).encode("utf-8"),
            replace=True,
        )

    def _scope_dir(self, scope_ref: str) -> Path:
        if not identifier(scope_ref):
            raise ValueError("SCOPE_SUMMARY_SCOPE_REQUIRED")
        return _assert_private_dir(self.root / hashlib.sha256(scope_ref.encode("utf-8")).hexdigest()[:24])

    @staticmethod
    def _record_file(scope_dir: Path, summary_id: str) -> Path:
        if not identifier(summary_id):
            raise ValueError("SCOPE_SUMMARY_ID_REQUIRED")
        return scope_dir / (hashlib.sha256(summary_id.encode("utf-8")).hexdigest()[:24] + ".json")

    @staticmethod
    def _encode(record: ScopeSummaryRecord, metadata: Optional[dict] = None) -> bytes:
        payload = {
            "scope_ref": record.scope_ref,
            "summary_id": record.summary_id,
            "bundle_id": record.bundle_id,
            "source_fingerprint": record.source_fingerprint,
            "md_sha256": record.md_sha256,
            "created_at_ms": record.created_at_ms,
            "source_refs": [dict(r) for r in record.source_refs],
            "status": record.status,
            "persistence_status": record.persistence_status,
            "metadata": dict(metadata or {}),
        }
        return canonical(payload).encode("utf-8")

    @staticmethod
    def _decode(raw: dict[str, Any]) -> ScopeSummaryRecord:
        return ScopeSummaryRecord(
            scope_ref=raw["scope_ref"],
            summary_id=raw["summary_id"],
            bundle_id=raw["bundle_id"],
            source_fingerprint=raw["source_fingerprint"],
            md_sha256=raw["md_sha256"],
            created_at_ms=raw["created_at_ms"],
            source_refs=tuple(dict(r) for r in raw["source_refs"]),
            status=raw.get("status", "CANDIDATE_NOT_SOURCE"),
            persistence_status=raw.get("persistence_status", "CANDIDATE_INTERFACE_ONLY"),
        )

    def put(self, *, scope_ref: str, record: ScopeSummaryRecord, metadata: Optional[dict] = None) -> None:
        if type(record) is not ScopeSummaryRecord or record.scope_ref != scope_ref:
            raise CacheDenied("SCOPE_SUMMARY_CROSS_SCOPE_LEAK")
        with self._lock:
            scope_dir = self._scope_dir(scope_ref)
            target = self._record_file(scope_dir, record.summary_id)
            durable_publish(target, self._encode(record, metadata=metadata), replace=True)
            by_msg = self._source_index.setdefault(scope_ref, {})
            for ref in record.source_refs:
                mref = ref.get("message_ref")
                if isinstance(mref, str) and mref:
                    ids = by_msg.setdefault(mref, [])
                    if record.summary_id not in ids:
                        ids.append(record.summary_id)
            self._save_source_index()

    def get(self, *, scope_ref: str, summary_id: str) -> Optional[ScopeSummaryRecord]:
        with self._lock:
            scope_dir = self._scope_dir(scope_ref)
            target = self._record_file(scope_dir, summary_id)
            if not target.exists():
                return None
            raw = json.loads(target.read_text())
            record = self._decode(raw)
            if record.scope_ref != scope_ref:
                raise CacheDenied("SCOPE_SUMMARY_CROSS_SCOPE_LEAK")
            return record

    def read_metadata(self, *, scope_ref: str, summary_id: str) -> dict[str, Any]:
        with self._lock:
            scope_dir = self._scope_dir(scope_ref)
            target = self._record_file(scope_dir, summary_id)
            if not target.exists():
                return {}
            raw = json.loads(target.read_text())
            if raw.get("scope_ref") != scope_ref:
                raise CacheDenied("SCOPE_SUMMARY_CROSS_SCOPE_LEAK")
            return dict(raw.get("metadata") or {})

    def list(self, *, scope_ref: str) -> tuple[ScopeSummaryRecord, ...]:
        with self._lock:
            scope_dir = self._scope_dir(scope_ref)
            items: list[ScopeSummaryRecord] = []
            for p in sorted(scope_dir.glob("*.json")):
                raw = json.loads(p.read_text())
                rec = self._decode(raw)
                if rec.scope_ref != scope_ref:
                    raise CacheDenied("SCOPE_SUMMARY_CROSS_SCOPE_LEAK")
                items.append(rec)
            items.sort(key=lambda r: (r.created_at_ms, r.summary_id))
            return tuple(items)

    def invalidate_source(self, scope_ref: str, message_ref: str) -> int:
        with self._lock:
            scope_dir = self._scope_dir(scope_ref)
            by_msg = self._source_index.get(scope_ref, {})
            summary_ids = list(by_msg.pop(message_ref, ()))
            removed = 0
            for sid in summary_ids:
                target = self._record_file(scope_dir, sid)
                if target.exists():
                    target.unlink()
                    removed += 1
            self._save_source_index()
            return removed

    def invalidate_scope(self, scope_ref: str) -> int:
        with self._lock:
            scope_dir = self._scope_dir(scope_ref)
            removed = 0
            for p in scope_dir.glob("*.json"):
                p.unlink()
                removed += 1
            self._source_index.pop(scope_ref, None)
            self._save_source_index()
            return removed


class _PreprocessingOwnerShim:
    def __init__(self, runtime: RuntimeAssembly) -> None:
        self.runtime = runtime
        self.sources = runtime.sources


class _WorkspacePreprocessingPorts:
    """Adapter presenting ExistingWorkspacePreprocessingBinding's expected port surface."""

    def __init__(
        self,
        runtime: RuntimeAssembly,
        assembly: WorkspacePreprocessing,
        *,
        io_lock: Optional[threading.RLock] = None,
    ) -> None:
        self.owner = _PreprocessingOwnerShim(runtime)
        self.preprocessing_jobs = assembly
        self.io_lock = io_lock if io_lock is not None else threading.RLock()

    def queue_committed(self, ctx: AuthContext):
        assembly = self.preprocessing_jobs
        with self.io_lock:
            self.owner.sources.require(ctx, "READ")
            queued = assembly.worker.poll(now_ms=assembly.clock_ms(), feed=assembly.feed_id)
        controller = self.owner.runtime.controller
        with controller.lock:
            controller.journal.event("workspace_preprocessing_tick", status="QUEUED",
                queued=queued, outcomes=[], external_send="NOT_ASSEMBLED", permission_effect="NONE")
        return queued

    def tick_preprocessing(self, ctx: AuthContext, *, max_jobs: int = 8, max_batches: int = 4,
                           paused: bool = False, already_queued: bool = False) -> dict:
        with preprocessing_stage('READ_AUTHORIZATION'):
            with self.io_lock:
                self.owner.sources.require(ctx, "READ")
        result = self.preprocessing_jobs.tick(max_jobs=max_jobs, max_batches=max_batches, paused=paused,
                                              _owner_lock=self.io_lock)
        controller = self.owner.runtime.controller
        if result.get("queued") or result.get("outcomes"):
            with controller.lock:
                controller.journal.event("workspace_preprocessing_tick", **result)
        # Per-job completion and the projection receipt are durably recorded in
        # the F0 queue. A resident queue admission already wrote its Host tick.
        return result


@dataclass
class ScopeRuntimeBinding:
    """All original owners bound for one isolated chat/member scope."""

    scope: RuntimeScope
    chat_id: str
    member_id: str
    runtime: RuntimeAssembly
    storage: FiveTypeStorage
    coordinator: M4FeishuIngressCoordinator
    preprocessing: WorkspacePreprocessing
    retrieval_index: RetrievalF0Index
    source_feed: L1SourceCandidateFeed
    service: DerivedEvidenceService
    authorization_for: Callable[[AuthContext], Any]
    context_provider: Callable[[], AuthContext]
    scope_summary_store: Optional[IsolatedScopeSummaryStore] = None
    scope_summary_facade: Optional[AuthorizedScopeSummaryPersistence] = None
    provenance: Optional[HostProvenance] = None
    preprocessing_binding: Optional[ExistingWorkspacePreprocessingBinding] = None
    replay_webhook_signer: Optional[Callable[[bytes], dict[str, str]]] = None
    busy_lock: threading.Lock = field(default_factory=threading.Lock)
    io_lock: threading.RLock = field(default_factory=threading.RLock, repr=False, compare=False)
    recent_tick_outcomes: list[str] = field(default_factory=list, repr=False, compare=False)
    _tick_wrapped: bool = field(default=False, repr=False, compare=False)
    seen_threads: set[str] = field(default_factory=set)
    f0_cursor_seen: int = 0
    bridge: Optional[M4CommittedRuntimeBridge] = None
    work_metadata: dict[str, dict[str, Any]] = field(default_factory=dict)
    # W19-WORK-02: explicit original-Owner terminal receipt port. Default None
    # means no automatic close; a Host must bind it deliberately per scope.
    terminal_outcome_provider: Optional[Callable[..., Any]] = None

    # Explicit host routing for a scope dedicated to reviewable Tutor drafts.
    # It selects the existing Owner contract; it never guesses an intent or
    # promises domain correctness. Unconfigured ordinary DIRECT is unchanged.
    reviewable_reply_lesson_ref: Optional[str] = None

    required_schema: Optional[str] = None

    def __post_init__(self) -> None:
        # Share one RLock with background preprocessing ports from startup onward so
        # initial executor ticks cannot race M03/L1 SQLite state during host ingress.
        ports = getattr(self.preprocessing_binding, "ports", None)
        shared_lock = getattr(ports, "io_lock", None)
        if shared_lock is not None:
            self.io_lock = shared_lock

    def validate_owners(self) -> None:
        if type(self.runtime) is not RuntimeAssembly or type(self.storage) is not FiveTypeStorage:
            raise ValueError("ORIGINAL_RUNTIME_AND_L1_STORAGE_REQUIRED")
        if (self.runtime.sources.shard_store is not self.storage.session.store
                or self.runtime.authority is not self.storage.session.authority):
            raise ValueError("SINGLE_L1_M03_OWNER_VIOLATION")
        if type(self.preprocessing) is not WorkspacePreprocessing:
            raise ValueError("ORIGINAL_WORKSPACE_PREPROCESSING_REQUIRED")
        if self.scope_summary_facade is not None and type(self.scope_summary_facade) is not AuthorizedScopeSummaryPersistence:
            raise ValueError("ORIGINAL_SCOPE_SUMMARY_FACADE_REQUIRED")
        if self.scope_summary_store is not None and type(self.scope_summary_store) is not IsolatedScopeSummaryStore:
            raise ValueError("ISOLATED_SCOPE_SUMMARY_MIRROR_INVALID")
        _configured_reviewable_tutor(self)



def _ctx_in_group_thread(ctx: Any) -> bool:
    msg = getattr(getattr(ctx, "envelope", None), "message", None)
    return bool(
        getattr(ctx, "thread_id", None) or getattr(ctx, "root_id", None)
        or getattr(msg, "thread_id", None) or getattr(msg, "root_id", None)
    )


def _maybe_emit_pending_ctx_divider_before_reply(
    host_self: Any,
    binding: ScopeRuntimeBinding,
    ctx: Any,
    *,
    processing_status: bool,
) -> None:
    """v1.0.33.9 add-on: emit one pending CTX fold divider strictly above the final visible reply.

    Best-effort sidecar (REACT_AND_REPLY bulkhead): every failure is swallowed so the main
    reply is never delayed into failure or rolled back.
    """
    if processing_status:
        return
    if getattr(ctx, "chat_type", None) == "group" and _ctx_in_group_thread(ctx):
        return
    sender = getattr(host_self, "reply_sender", None)
    if sender is None or not callable(getattr(sender, "send_context_fold_divider", None)):
        return
    try:
        from xcsoa_runtime.workspace.highlight_memory_pool import claim_pending_context_fold_divider

        journal_root = binding.runtime.controller.journal.root
        clock = getattr(host_self, "clock_ms", None)
        now_val = int(clock()) if callable(clock) else int(time.time() * 1000)
        marker = claim_pending_context_fold_divider(journal_root, now_ms=now_val)
        if marker is None:
            return
        sender.prepare(timeout=5)
        result = sender.send_context_fold_divider(chat_id=binding.chat_id, marker=marker)
        host_self.__dict__["_ctx_divider_last_receipt"] = dict(result or {}, **marker)
    except Exception as exc:  # noqa: BLE001 - bulkhead: divider must never block the reply
        host_self.__dict__["_ctx_divider_last_error"] = type(exc).__name__


def _fast_patch_done_after_visible_reply(
    host: Any,
    binding: ScopeRuntimeBinding,
    active_ctx: Any,
    controller: Any,
    work: dict[str, Any],
    work_id: str,
    attachment_spec: Any,
    reply_outbox: Any,
) -> None:
    if not isinstance(reply_outbox, dict) or reply_outbox.get("status") != "SENT" or attachment_spec is not None:
        return
    cur_rev = int(work.get("revision") or 1)
    has_cur_exports = any(
        isinstance(ob, dict) and ob.get("output_type") == "ControlledDocumentExport" and int(ob.get("revision") or 0) == cur_rev
        for ob in (work.get("observations") or ())
    )
    from xcsoa_runtime.workspace.hold_recovery_and_retry import has_active_pending_redeliver
    has_cur_redeliver = has_active_pending_redeliver(work, cur_rev)
    last_dec = (work.get("decision_history") or (None,))[-1]
    has_pending_task_card = isinstance(last_dec, dict) and isinstance(last_dec.get("task_interaction"), dict) and not last_dec.get("display_card")
    if has_pending_task_card or has_cur_redeliver or work.get("_controlled_document_exports") or has_cur_exports:
        return
    try:
        from integration.business_b.run_file_delivery import requested_revision
        from integration.business_b.registered_weekly_report import report_request
        env_m = getattr(getattr(active_ctx, "envelope", None), "message", None)
        if env_m is not None and (report_request(env_m) or requested_revision(env_m)):
            return
    except Exception:
        pass
    status_cb = getattr(controller, "processing_status", None)
    if callable(status_cb):
        try:
            status_cb(work_id, "DONE")
        except Exception:
            pass


def _cleanup_done_supplement_state_if_no_pending_files(
    binding: ScopeRuntimeBinding,
    work: dict[str, Any],
    work_id: str,
) -> None:
    """Keep `_burst_status_card_rev` intact until post-dispatch file delivery & DONE status card close complete."""
    cur_rev = int(work.get("revision") or 1)
    from xcsoa_runtime.workspace.hold_recovery_and_retry import has_active_pending_redeliver
    has_pending_files = has_active_pending_redeliver(work, cur_rev) or bool(work.get("_controlled_document_exports"))
    with binding.io_lock:
        work.pop("_withheld_revisions", None)
        work.pop("_withheld_draft_texts", None)
        if not has_pending_files and not work.get("task_interaction_context"):
            work.pop("_burst_status_card_rev", None)
            (getattr(binding.runtime, "_greyed_burst_revs", None) or {}).pop(work_id, None)
            (getattr(binding.runtime, "_precreated_supplement_cards", None) or {}).pop(work_id, None)


def _record_emoji_memo_highlight_on_done(binding: ScopeRuntimeBinding, active_ctx: Any, work: dict[str, Any], now_ms_val: int) -> None:
    """Persist emoji-confirmed memo (REACT_ONLY or memory.save + feishu.react) into per-scope recent_highlights.jsonl."""
    if not isinstance(work, dict) or work.get("state") != "DONE":
        return
    decs = work.get("decision_history") or ()
    provs = work.get("decision_provenance") or ()
    if not (decs and provs and len(decs) == len(provs) and isinstance(decs[-1], dict)):
        return
    cur_rev = int(work.get("revision", 1))
    if not (isinstance(provs[-1], dict) and int(provs[-1].get("revision") or 0) == cur_rev):
        return
    fr = decs[-1].get("feishu_reaction")
    if not isinstance(fr, dict) or not fr.get("emoji_type"):
        return
    inputs = [i for i in (work.get("inputs") or ()) if isinstance(i, dict) and not i.get("wake_receipt")]
    env_msg = getattr(getattr(active_ctx, "envelope", None), "message", None)
    env_mid = str(getattr(env_msg, "message_id", "") or "")
    rev_inputs: list[dict[str, Any]] = []
    if any(i.get("work_revision") is not None or i.get("revision") is not None for i in inputs):
        rev_inputs = [i for i in inputs if int(i.get("work_revision") or i.get("revision") or 0) == cur_rev]
    if not rev_inputs:
        try:
            from xcsoa_runtime.tessera.context_chain_compiler import _map_input_revisions
            rev_by_msg = _map_input_revisions(work, binding.runtime.controller.journal)
            if rev_by_msg:
                rev_inputs = [i for i in inputs if rev_by_msg.get(str(i.get("message_ref") or "")) == cur_rev]
        except Exception:
            rev_inputs = []
    if not rev_inputs and env_mid:
        rev_inputs = [i for i in inputs if str(i.get("message_ref") or "") == env_mid]
    if not rev_inputs and any(i.get("source_version_at_ingest") is not None for i in inputs):
        max_sv = max(int(i.get("source_version_at_ingest") or 0) for i in inputs)
        rev_inputs = [i for i in inputs if int(i.get("source_version_at_ingest") or 0) == max_sv]
    if not rev_inputs:
        rev_inputs = inputs[-1:]
    user_txt = " ".join(str(i.get("text") or "").strip() for i in rev_inputs if str(i.get("text") or "").strip()).strip()
    mref = str(rev_inputs[-1].get("message_ref") or env_mid or "") if rev_inputs else env_mid
    quoted_parent = ""
    parent_id = getattr(env_msg, "parent_id", None) if env_msg is not None else None
    if parent_id:
        try:
            prow = binding.runtime.sources.read_message(active_ctx, "chat-current", parent_id)
            if isinstance(prow, dict):
                quoted_parent = str(prow.get("rendered_text") or prow.get("content") or "").strip()
        except Exception:
            quoted_parent = ""
        if not quoted_parent:
            try:
                from xcsoa_runtime.tessera.context_chain_compiler import (
                    _load_assistant_outputs_for_work,
                    strip_residual_think_tags,
                )
                out_rec = getattr(getattr(binding.runtime, "work_store", None), "output_records", None)
                outbox_obj = getattr(getattr(binding.runtime, "_schema_host", None), "outbox", None)
                if outbox_obj is not None and getattr(outbox_obj, "connection", None) is not None and out_rec is not None:
                    orow = outbox_obj.connection.execute(
                        "SELECT a.intent_json FROM outbox_records r JOIN action_runs a USING(action_run_id) "
                        "WHERE r.provider_message_id=? LIMIT 1",
                        (parent_id,),
                    ).fetchone()
                    if orow is not None and orow[0]:
                        ij = json.loads(orow[0]) if isinstance(orow[0], str) else {}
                        pref = str(ij.get("payload_ref") or "")
                        if pref.startswith("output:"):
                            target_oid = pref.split(":", 1)[1]
                            with out_rec.journal._mutex, out_rec._connect() as odb:
                                prow_o = odb.execute(
                                    "SELECT body FROM output_parts WHERE output_id=? AND body_state='VISIBLE' LIMIT 1",
                                    (target_oid,),
                                ).fetchone()
                            if prow_o is not None and prow_o[0] is not None:
                                quoted_parent = strip_residual_think_tags(
                                    bytes(prow_o[0]).decode("utf-8", errors="replace")
                                ).strip()
                if not quoted_parent and out_rec is not None:
                    outs_map = _load_assistant_outputs_for_work(out_rec, str(work.get("id") or ""))
                    prior_revs = [r for r in sorted(outs_map) if int(r) < cur_rev and outs_map[r].get("text")]
                    if prior_revs:
                        quoted_parent = strip_residual_think_tags(str(outs_map[prior_revs[-1]]["text"])).strip()
            except Exception:
                pass
    saved_name, saved_body = "", ""
    batched_memo = (work.get("_batched_emoji_memo_by_rev") or {}).get(str(cur_rev))
    if isinstance(batched_memo, dict):
        saved_name = str(batched_memo.get("saved_memory_name") or "")
        saved_body = str(batched_memo.get("saved_memory_body") or "")
    saved_in_cur_rev = any(
        isinstance(d, dict) and d.get("kind") == "work_memory"
        and isinstance(p, dict) and int(p.get("revision") or 0) == cur_rev
        for d, p in zip(decs, provs)
    )
    ws = getattr(binding.runtime, "work_store", None)
    if not saved_body and saved_in_cur_rev and ws is not None and hasattr(ws, "memory_directory_view"):
        try:
            m_dir, _ = ws.memory_directory_view(active_ctx, work["id"])
            if m_dir:
                m_out = ws.read_memory(active_ctx, work["id"], m_dir[-1])
                saved_name = str(m_out.get("name") or "")
                saved_body = str(m_out.get("body") or "")
        except Exception:
            pass
    try:
        from xcsoa_runtime.workspace.highlight_memory_pool import record_emoji_memo_highlight
        record_emoji_memo_highlight(
            binding.runtime.controller.journal.root,
            work_id=str(work.get("id") or ""),
            work_revision=cur_rev,
            context_id=str(work.get("_active_context_id") or ""),
            message_ref=mref,
            emoji_type=str(fr.get("emoji_type") or "OK"),
            reply_mode=str(fr.get("reply_mode") or "REACT_ONLY"),
            user_text=user_txt,
            quoted_parent_text=quoted_parent,
            saved_memory_name=saved_name,
            saved_memory_body=saved_body,
            now_ms=int(now_ms_val or 0),
        )
    except Exception:
        pass


def _drain_private_supplements_for_work(host_self: Any, binding: ScopeRuntimeBinding, active_ctx: Any, work_id: str, work: dict[str, Any], *, force_now: bool) -> list[tuple[str, str, str]]:
    """Drain both sealed private-5s and unsealed direct supplements onto work_id so no input is ever stranded."""
    resumed_by_work: dict[str, tuple[str, str, str]] = {}
    last_resumed_ctx = None
    sealer = getattr(binding.runtime, "seal_ready_private_supplements", None)
    with host_self._scope_ingress(binding):
        if getattr(binding, "bridge", None) is not None:
            if (callable(sealer)
                    and getattr(binding.runtime, "_unified_1work_ncontexts", False)
                    and getattr(active_ctx, "chat_type", None) == "p2p"):
                sealed_items = sealer(active_ctx, work_id, force_now=force_now)
            else:
                popper = getattr(binding.runtime, "pop_queued_sealed_supplements", None)
                sealed_items = popper(work_id) if callable(popper) else (
                    list(work.pop("_queued_sealed_supplements", ())) if isinstance(work, dict) else []
                )
            if sealed_items:
                prev_src_ctx = binding.runtime.sources.context()
                try:
                    for q_ctx, q_batch in sealed_items:
                        binding.runtime.sources.set_context(q_ctx)
                        q_receipt = binding.bridge.resume_sealed_batch(q_ctx, q_batch)
                        if q_receipt.get("status") == "HANDLED" and q_receipt.get("work_id"):
                            last_resumed_ctx = q_ctx
                            resumed_by_work[q_receipt["work_id"]] = (
                                q_receipt["work_id"],
                                q_ctx.envelope.event_id,
                                q_ctx.envelope.message.message_id,
                            )
                finally:
                    if last_resumed_ctx is not None:
                        binding.runtime.sources.set_context(last_resumed_ctx)
                    elif prev_src_ctx is not None:
                        binding.runtime.sources.set_context(prev_src_ctx)
        direct_drainer = getattr(binding.runtime, "drain_queued_direct_supplements", None)
        if callable(direct_drainer):
            direct_resumed = direct_drainer(active_ctx, work_id)
            if direct_resumed is not None:
                d_job, d_ctx = direct_resumed
                resumed_by_work[d_job[0]] = d_job
                binding.runtime.sources.set_context(d_ctx)
    return list(resumed_by_work.values())


def _configured_reviewable_tutor(binding):
    """Resolve an explicit Host choice to the existing finite Tutor Owner."""
    lesson_ref = getattr(binding, 'reviewable_reply_lesson_ref', None)
    if lesson_ref is None:
        return None
    from xcsoa_runtime.business.teaching.p4_runtime_harness import ScopeSourcePorts
    from xcsoa_runtime.business.teaching.p4_tutor import TutorEpisode
    from .output_records import OutputRecords
    runtime = binding.runtime
    if (type(lesson_ref) is not str or not lesson_ref or len(lesson_ref) > 256
            or lesson_ref != lesson_ref.strip() or type(runtime) is not RuntimeAssembly):
        raise ValueError('EXPLICIT_REVIEWABLE_LESSON_REQUIRED')
    controller = runtime.controller
    owner = controller.task_obligation_owner
    ports = getattr(getattr(controller.protocol, 'tutor_projection', None), '__self__', None)
    if (type(owner) is not TutorEpisode or not (type(ports) is ScopeSourcePorts or hasattr(ports, 'lessons'))
            or ports.mode != 'tutor' or ports.tutor is not owner or ports.runtime is not runtime
            or ports.sources is not runtime.sources or owner.controller is not controller
            or owner.journal is not controller.journal or lesson_ref not in ports.lessons):
        raise ValueError('ORIGINAL_CONFIGURED_REVIEWABLE_TUTOR_REQUIRED')
    store = runtime.work_store
    if (controller.work_trace_bridge is None or controller.work_trace_bridge.store is not store
            or type(getattr(store, 'output_records', None)) is not OutputRecords):
        raise ValueError('REVIEWABLE_REPLY_DURABLE_OUTPUT_REQUIRED')
    runtime.require_task_readers()
    return owner, lesson_ref


def _bind_preprocessing_service_journal_root(runtime: RuntimeAssembly, assembly: WorkspacePreprocessing) -> None:
    svc = getattr(assembly, "service", None)
    jroot = getattr(getattr(getattr(runtime, "controller", None), "journal", None), "root", None)
    if svc is not None and jroot is not None:
        svc.journal_root = jroot


def attach_preprocessing_binding(
    runtime: RuntimeAssembly,
    assembly: WorkspacePreprocessing,
    *,
    current_context: Callable[[], AuthContext],
    executor: Any,
    io_lock: Optional[threading.RLock] = None,
    defer_initial_tick: bool = False,
) -> ExistingWorkspacePreprocessingBinding:
    """Bind WorkspacePreprocessing to an existing single-worker ThreadPoolExecutor."""
    if not callable(current_context):
        raise ValueError("EXISTING_SERIAL_WORKSPACE_EXECUTOR_AND_CURRENT_CONTEXT_REQUIRED")
    _bind_preprocessing_service_journal_root(runtime, assembly)
    ports = _WorkspacePreprocessingPorts(runtime, assembly, io_lock=io_lock)

    def current_context_under_owner_lock():
        # The worker resolves its context before tick_preprocessing() acquires
        # this same lock. Context resolution itself reads the borrowed M03
        # connection, so it must not run inside a foreground transaction.
        with ports.io_lock:
            return current_context()

    return ExistingWorkspacePreprocessingBinding(
        ports, current_context=current_context_under_owner_lock, executor=executor,
        defer_initial_tick=defer_initial_tick)


class _ReminderAuthorityAdapter:
    """The four-keyword protocol ``ReminderDelivery`` speaks, over the strict one.

    CB3's B-2: the delivery calls ``send_text(recipient_binding_id=..., ...)``
    while the text transport's real entry is
    ``send_text(ctx, grant, *, approved_target, attempt, ...)``. The difference is
    not style - only the strict form can re-ask the original M03 destination and
    re-judge attention for this attempt before the client. Accepting the four
    keyword form as a route would rebuild the destination out of a binding id,
    which is minting authority inside a transport, and would reopen CH02-R1.

    So this adapter carries the authority the Host was handed and adds nothing:
    it cannot choose a destination, cannot mint a grant and cannot widen the
    attempt. When the Host could not obtain authority it never gets here; the
    refusal is named at the seam instead of being turned into an UNKNOWN receipt
    by the delivery's own exception path.
    """

    __slots__ = ("_ctx", "_transport", "_authority")

    def __init__(self, ctx: Any, transport: Any, authority: Any) -> None:
        self._ctx = ctx
        self._transport = transport
        self._authority = authority

    def send_text(self, *, recipient_binding_id, audience_ref, text, request_key):
        grant_ctx, grant, approved_target, attempt = self._authority
        return self._transport.send_text(
            grant_ctx, grant, approved_target=approved_target, attempt=attempt,
            text=text, request_key=request_key,
            expected_recipient_binding_id=recipient_binding_id)


_TERMINAL_PROCESSING_CARD_OVERRIDE_STAGES = frozenset({
    'HOLD', 'FAILED', 'SWITCH_CONFIRM', 'dispatch_failed', 'superseded_by_supplement', 'MERGED',
})


def _allows_terminal_processing_card_override(processing_status: bool, status_stage: Any) -> bool:
    return bool(processing_status and status_stage in _TERMINAL_PROCESSING_CARD_OVERRIDE_STAGES)


class LivePipelineHost:
    """Single canonical host coordinator over Feishu -> L1 -> F0 -> L2 -> Work -> M6/M11."""

    schema = LIVE_HOST_SCHEMA
    asset_import: Optional[Any] = None
    # A Host assembled without __init__ (manual/recovery/test assembly) has no
    # selection consumer until one is attached, exactly like a fresh instance.
    resource_selection: Any = None
    resource_selection_ports: Any = None
    # W19-WORK-04: the bounded summary policy is a Host input, never a default.
    # Unset means the Host reports SUMMARY_UNAVAILABLE instead of choosing one.
    summary_policy_ref: Optional[str] = None
    asset_import_scope: Optional[RuntimeScope] = None
    asset_import_result: Optional[dict[str, Any]] = None

    def __init__(
        self,
        *,
        outbox: OutboxOwner,
        resource_delivery: ResourceDeliveryAdapter,
        clock_ms: Callable[[], int],
        provenance: Optional[HostProvenance] = None,
        intake_callback: Optional[Callable[[dict[str, Any]], Any]] = None,
        reply_sender: Optional[Callable[[AuthContext, dict[str, Any], dict[str, Any]], ProviderReceipt]] = None,
        shadow_observer: Optional[Callable[[dict[str, Any]], None]] = None,
        preflight_report: Optional[dict[str, Any]] = None,
        asset_import: Optional[Any] = None,
        media_cache: Optional[Any] = None,
        cache_reference_domain: Optional[Any] = None,
    ) -> None:
        if type(outbox) is not OutboxOwner:
            raise ValueError("SINGLE_ORIGINAL_M11_OUTBOX_REQUIRED")
        if type(resource_delivery) is not ResourceDeliveryAdapter or resource_delivery.outbox is not outbox:
            raise ValueError("SINGLE_ORIGINAL_M6_RESOURCE_DELIVERY_REQUIRED")
        if not callable(clock_ms):
            raise ValueError("HOST_CLOCK_REQUIRED")
        if intake_callback is not None and not callable(intake_callback):
            raise ValueError("INTAKE_CALLBACK_INVALID")
        if (media_cache is None) != (cache_reference_domain is None):
            raise ValueError("MEDIA_CACHE_AND_REFERENCE_DOMAIN_REQUIRED")
        self.outbox = outbox
        self.resource_delivery = resource_delivery
        self.clock_ms = clock_ms
        self.provenance = provenance
        self.intake_callback = intake_callback
        self.reply_sender = reply_sender
        self.shadow_observer = shadow_observer
        self.preflight_report = preflight_report
        self._lock = threading.RLock()
        self._io_depth = threading.local()
        self._bindings: dict[RuntimeScope, ScopeRuntimeBinding] = {}
        self._by_chat_member: dict[tuple[str, str], ScopeRuntimeBinding] = {}
        self._by_chat: dict[str, list[ScopeRuntimeBinding]] = {}
        from xcsoa_runtime.tessera.execution_loop import MemberCallQueue
        self._member_calls = MemberCallQueue()
        self.legacy_bot_calls_blocked: int = 0
        self.traces: list[dict[str, Any]] = []
        self.asset_import = None
        self.asset_import_scope: Optional[RuntimeScope] = None
        self.asset_import_result: Optional[dict[str, Any]] = None
        self.media_cache = None
        self.cache_reference_domain = None
        if asset_import is not None:
            self.attach_asset_import(asset_import)
        if media_cache is not None:
            self.attach_media_cache(media_cache, cache_reference_domain)

    # -- 1B derived media cache (host-installed, never model-supplied) ----
    CACHE_POLICY_DERIVED = "DERIVED_CACHE_60MIN"
    CACHE_POLICY_FIXED = "FIXED_ORIGINAL"
    CACHE_TTL_MS = 3_600_000

    def attach_media_cache(self, cache: Any, domain: Any) -> Any:
        """Accept the already-constructed cache and its declared writer domain.

        The Host never builds a cache from a model spec: the instance, its root
        identity, its 60 minute TTL and the complete writer domain are assembly
        time inputs. Binding fails closed when any of them disagrees with the
        original M11 owner, so a dispatch can never discover this too late.
        """
        from integration.business_b.media_cache import MediaCache
        from xcsoa_runtime.execution.cache_reference_domain import (
            AttachmentCacheReferenceDomain,
        )

        if type(cache) is not MediaCache:
            raise ValueError("ORIGINAL_MEDIA_CACHE_REQUIRED")
        if type(domain) is not AttachmentCacheReferenceDomain:
            raise ValueError("ORIGINAL_CACHE_REFERENCE_DOMAIN_REQUIRED")
        if domain.reader is not cache:
            raise ValueError("CACHE_REFERENCE_DOMAIN_READER_MISMATCH")
        if cache.ttl_ms != self.CACHE_TTL_MS:
            raise ValueError("DERIVED_CACHE_60MIN_TTL_REQUIRED")
        try:
            manifest = json.loads(domain.manifest_json)
        except (TypeError, ValueError):
            raise ValueError("CACHE_WRITER_MANIFEST_REQUIRED") from None
        if (manifest.get("cache_root") != str(cache.root)
                or list(manifest.get("cache_root_identity") or ())
                != list(cache.root_identity)):
            raise ValueError("CACHE_ROOT_IDENTITY_MISMATCH")
        # The original M11 owner must already be one of the declared writers;
        # this raises CURRENT_WRITER_MISSING_FROM_CACHE_REFERENCE_DOMAIN.
        domain.require_original_writer(self.outbox)
        if self.media_cache is not None and self.media_cache is not cache:
            raise ValueError("SINGLE_HOST_MEDIA_CACHE_REQUIRED")
        self.media_cache = cache
        self.cache_reference_domain = domain
        return cache

    def attach_summary_policy(self, policy_ref: str) -> str:
        """Bind the Host's own bounded summary policy reference.

        The summary Work is only created under a policy the Host was given. No
        default is inferred from the auth policy, the conversation or the model,
        so a Host that was never configured simply reports UNAVAILABLE.
        """
        if type(policy_ref) is not str or not policy_ref.strip():
            raise ValueError("BOUNDED_SUMMARY_POLICY_REF_REQUIRED")
        self.summary_policy_ref = policy_ref
        return policy_ref

    def attach_output_records(self, scope):
        """Enable the original DR15 Output Owner for an already-bound scope."""
        binding=self._bindings[scope];runtime=binding.runtime
        bridge=getattr(runtime.controller,'work_trace_bridge',None)
        if bridge is None or bridge.store is not runtime.work_store:
            raise ValueError('ORIGINAL_OUTPUT_SCOPE_OWNER_REQUIRED')
        with binding.io_lock:
            runtime.require_schema()
            output=runtime.work_store.open_output_records(create=True)
            bridge.recover_output_links()
            return output

    @reads_trace_v2
    def _submit_purpose_summary(
        self,
        binding: ScopeRuntimeBinding,
        ctx: AuthContext,
        result: dict[str, Any],
    ) -> Optional[dict[str, Any]]:
        """Create the one derived summary Work after the source close committed.

        The source terminal fact is already durable when this runs, so every
        outcome here is reported as UNAVAILABLE/SKIPPED/EXISTING and never rolls
        the close back, undoes a reply or resends. The summary Work itself is
        created by the original Wake admission with a stable wake id, so a
        replay returns the stored Work instead of a second one. A summary of a
        summary is never started, and the summary still runs through the same
        original Tessera admission.
        """
        episode = result.get("episode_outcome") or {}
        if episode.get("status") not in ("CLOSED", "ALREADY_CLOSED"):
            return None
        runtime = binding.runtime
        source_work_id = episode.get("work_id")
        revision = episode.get("work_revision")
        base = dict(source_work_id=source_work_id, source_work_revision=revision)
        trace = getattr(runtime.controller, "work_trace_bridge", None)
        if trace is None:
            return dict(base, status="UNAVAILABLE",
                        reason="EXPLICIT_WORK_TRACE_REQUIRED")
        if not trace.is_closed(source_work_id):
            return dict(base, status="UNAVAILABLE", reason="SOURCE_WORK_NOT_CLOSED")
        state = trace.trace.state(source_work_id) or {}
        identity = state.get("identity") or {}
        if (identity.get("purpose_kind") == "SUMMARIZATION"
                or identity.get("summary_target_work_id") is not None):
            return dict(base, status="SKIPPED",
                        reason="SUMMARY_OF_SUMMARY_REJECTED")
        policy_ref = getattr(self, "summary_policy_ref", None)
        if type(policy_ref) is not str or not policy_ref.strip():
            return dict(base, status="UNAVAILABLE", reason="SUMMARY_POLICY_NOT_BOUND")
        builder = getattr(runtime, "build_summary_request", None)
        submitter = getattr(runtime, "submit_summary_work", None)
        if not callable(builder) or not callable(submitter):
            return dict(base, status="UNAVAILABLE",
                        reason="ORIGINAL_SUMMARY_OWNER_REQUIRED")
        try:
            request = builder(ctx, source_work_id=source_work_id,
                              source_closed_revision=revision,
                              policy_ref=policy_ref)
        except Exception as exc:  # noqa: BLE001 - the committed close stands
            return dict(base, status="UNAVAILABLE",
                        reason=self._terminal_reason(exc))
        try:
            receipt = submitter(source_work_id=source_work_id, ctx=ctx,
                                summary_request=request)
        except Exception as exc:  # noqa: BLE001 - the committed close stands
            return dict(base, status="UNAVAILABLE",
                        reason=self._terminal_reason(exc),
                        wake_id=request.wake_id, policy_ref=policy_ref)
        wake_id = request.wake_id
        if receipt.get("status") == "DUPLICATE":
            return dict(base, status="EXISTING", reason=None,
                        summary_work_id=receipt.get("work_id"),
                        wake_id=wake_id, policy_ref=policy_ref)
        if receipt.get("status") != "HANDLED":
            return dict(base, status="UNAVAILABLE", reason=receipt.get("status"),
                        wake_id=wake_id, policy_ref=policy_ref)
        return dict(base, status="DELIVERED", reason=None,
                    summary_work_id=receipt.get("work_id"),
                    wake_id=wake_id, policy_ref=policy_ref)

    def _attachment_cache_plan(self, attachment_spec: Optional[dict[str, Any]]) -> dict[str, Any]:
        """Decide the 1B cache binding before any work is driven or uploaded."""
        plan = dict(cache=None, policy=None, facts=None, hold=None)
        if attachment_spec is None or attachment_spec.get("lane") != "1B":
            return plan
        for forbidden in ("cache", "cache_root", "cache_path"):
            if forbidden in attachment_spec:
                raise ValueError("MODEL_SUPPLIED_CACHE_REFUSED:" + forbidden)
        policy = attachment_spec.get("cache_policy", self.CACHE_POLICY_DERIVED)
        if policy not in (self.CACHE_POLICY_DERIVED, self.CACHE_POLICY_FIXED):
            raise ValueError("EXPLICIT_ATTACHMENT_CACHE_POLICY_REQUIRED")
        if policy == self.CACHE_POLICY_FIXED:
            plan.update(policy=policy, facts=dict(
                policy=policy, bound=False, ttl_ms=None,
                reason="EXPLICIT_FIXED_ORIGINAL_POLICY"))
            return plan
        cache = self.media_cache
        domain = self.cache_reference_domain
        if cache is None or domain is None:
            plan["hold"] = dict(
                status="CACHE_BINDING_REQUIRED",
                hold=True,
                reason="DERIVED_CACHE_60MIN_REQUESTED_WITHOUT_HOST_CACHE",
                attachment_cache=dict(policy=policy, bound=False),
                model_calls=0,
                outbox_dispatched=False,
            )
            return plan
        # Re-check the current writer declaration at dispatch time; a rebound
        # outbox or a replaced domain must stop before upload.
        domain.require_original_writer(self.outbox)
        plan.update(cache=cache, policy=policy, facts=dict(
            policy=policy, bound=True, ttl_ms=cache.ttl_ms,
            root_identity=list(cache.root_identity),
            manifest_sha256=domain.manifest_sha256,
            qualification="HOST_INSTALLED_DERIVED_CACHE_NOT_A_SECOND_SOURCE"))
        return plan

    # -- W19-RES-12: consume one persisted resource selection -------------
    SELECTION_REQUEST_PREFIX = "res12-"
    # An already-due floor keeps the original M11 key and payload byte-identical
    # across re-entry: the due is never recomputed from the clock.
    SELECTION_DUE_AT_MS = 0

    def attach_resource_selection(self, consumer: Any, *, ports: Any) -> Any:
        """Consume the persisted model selection with host-bound lane ports.

        The consumer can only read a selection the original ReadExecutor already
        persisted for this exact work/revision, and ``ports`` names the original
        Owner objects of each lane. Neither a model string nor a model-authored
        dict reaches this method, and an unassembled lane stays unbound so a
        dispatch holds instead of picking an Owner by guess.
        """
        from integration.business_b.resource_tool_ports import (
            ResourceSelectionConsumer,
            ResourceSelectionLanePorts,
        )

        if type(consumer) is not ResourceSelectionConsumer:
            raise ValueError("ORIGINAL_RESOURCE_SELECTION_CONSUMER_REQUIRED")
        if type(ports) is not ResourceSelectionLanePorts:
            raise ValueError("ORIGINAL_RESOURCE_SELECTION_PORTS_REQUIRED")
        self.resource_selection = consumer
        self.resource_selection_ports = ports
        return consumer

    def _prepare_historical_selection(self, ctx, resolved, ports):
        from integration.business_b.resource_delivery import ResourceDeliveryHold
        from m03_registration.historical_resource import (
            DELIVERY_PURPOSE, PLATFORM_REVISION_UNKNOWN, HistoricalOccurrenceSelection,
            authorize_historical_occurrence,
        )

        if resolved.content_sha256 is None or resolved.storage_ref_id is None:
            raise ResourceDeliveryHold("HISTORICAL_SELECTION_BYTES_NOT_VERIFIED")
        observation = self.resource_selection.executor.results[resolved.observation_ref]["result"]
        versions = {
            anchor["version"] for anchor in observation.get("_dependencies", ())
            if anchor.get("field") == "metadata" and anchor.get("source_ref") == resolved.source_ref
            and type(anchor.get("version")) is int and anchor["version"] > 0
        }
        if len(versions) != 1:
            raise ResourceDeliveryHold("HISTORICAL_SELECTION_SOURCE_VERSION_REQUIRED")
        platform_revision = resolved.platform_revision
        if resolved.platform_revision_observed and platform_revision is None:
            platform_revision = PLATFORM_REVISION_UNKNOWN
        selection = HistoricalOccurrenceSelection(
            source_ref=resolved.source_ref, message_ref=resolved.message_ref,
            ordinal=resolved.ordinal, source_revision=resolved.source_revision,
            source_version=next(iter(versions)), platform_revision=platform_revision,
        )
        source_ctx = ports["source_context_for"](resolved.message_ref)
        destination = ports["destination"]
        recipient = destination.resolve_recipient(ctx)
        decision = authorize_historical_occurrence(
            ctx, source_ctx=source_ctx, source_owner=ports["source_owner"], selection=selection,
            purpose=DELIVERY_PURPOSE, destination_ref=recipient.destination_ref,
            max_bytes=self.resource_delivery.max_bytes,
        )
        if (decision.content_sha256 != resolved.content_sha256 or decision.byte_size != resolved.byte_size
                or decision.source_identity.transport_type != resolved.transport_type):
            raise ResourceDeliveryHold("HISTORICAL_SELECTION_CHANGED")
        prepared = self.resource_delivery.prepare_historical_resource(
            ctx, selection=selection, source_context=source_ctx, source_owner=ports["source_owner"],
            destination=destination, decision=decision, attachment_adapter=ports["attachment_adapter"],
            file_name=ports["file_name"], ack_verifier=ports.get("ack_verifier"),
        ).prepared
        if (prepared is None or prepared.binding.artifact_id != resolved.storage_ref_id
                or prepared.sha256 != resolved.content_sha256 or prepared.size != resolved.byte_size):
            raise ResourceDeliveryHold("HISTORICAL_SELECTION_CHANGED")
        return prepared

    def _selection_attachment(self, ctx: AuthContext, work: dict[str, Any], *, dispatch_ctx: AuthContext, registered=None):
        """Derive the attachment spec from this work's own persisted selection.

        Returns ``(spec, hold)``. ``(None, None)`` means the work made no
        resource choice and the Host behaves exactly as it did before.
        """
        try:
            consumer = registered.consumer if registered is not None else self.resource_selection
            resolved = consumer.resolve(ctx, work)
        except Exception as exc:  # noqa: BLE001 - explicit hold, never a guess
            return None, dict(
                status="RESOURCE_SELECTION_HOLD",
                hold=True,
                reason=type(exc).__name__ + ":" + str(exc),
                work_id=work.get("id"),
                model_calls=0,
                outbox_dispatched=False,
            )
        if resolved is None:
            return None, None
        historical = resolved.kind == "HISTORICAL"
        if historical:
            from integration.business_b.resource_delivery import ResourceDeliveryHold

            lane_ports = self.resource_selection_ports.thread_resource
            if (type(lane_ports) is not dict
                    or not callable(lane_ports.get("source_context_for"))
                    or any(lane_ports.get(key) is None for key in (
                        "source_owner", "destination", "attachment_adapter", "file_name"))):
                lane_ports = None
        else:
            lane_ports = (registered.delivery_ports(ctx, work, resolved) if registered is not None
                          else self.resource_selection_ports.for_lane(resolved.lane))
        if lane_ports is None:
            return None, dict(
                status="RESOURCE_SELECTION_LANE_PORTS_REQUIRED",
                hold=True,
                reason=resolved.lane + "_OWNER_PORTS_NOT_BOUND",
                work_id=work["id"],
                selection=resolved.as_dict(),
                model_calls=0,
                outbox_dispatched=False,
            )
        spec: dict[str, Any] = dict(
            lane=resolved.lane,
            request_id=self.SELECTION_REQUEST_PREFIX + resolved.selection_sha256[:24],
            due_at_ms=self.SELECTION_DUE_AT_MS,
            selection=resolved.as_dict(),
            worker="w19_res12_host",
        )
        if resolved.lane == "1A":
            from business_a.catalog_usage_writer import UsageEventWriter

            usage_writer = lane_ports.get("usage_writer")
            if usage_writer is not None and type(usage_writer) is not UsageEventWriter:
                return None, dict(
                    status="RESOURCE_SELECTION_HOLD", hold=True,
                    reason="ORIGINAL_USAGE_WRITER_REQUIRED", work_id=work["id"],
                    model_calls=0, outbox_dispatched=False,
                )
            guard = lane_ports.get("guard")
            factory = lane_ports.get("guard_factory")
            if callable(factory):
                guard = factory(ctx)
            spec.update(
                asset_id=resolved.asset_id,
                expected_version=resolved.version,
                catalog=lane_ports.get("catalog"),
                reader=lane_ports["reader"],
                guard=guard,
                attachment_adapter=lane_ports["attachment_adapter"],
                ack_verifier=lane_ports.get("ack_verifier"),
                usage_writer=usage_writer,
            )
        else:
            try:
                spec["prepared_historical"] = self._prepare_historical_selection(dispatch_ctx, resolved, lane_ports)
            except (PermissionError, ValueError, ResourceDeliveryHold) as exc:
                return None, dict(status="HISTORICAL_SELECTION_HOLD", hold=True,
                    reason=str(exc), work_id=work["id"], selection=resolved.as_dict(),
                    requires_new_selection=True, outbox_dispatched=False)
            spec["cache_policy"] = self.CACHE_POLICY_FIXED
        return spec, None

    # -- Owner-approved StudioAssets auto-import -------------------------
    def attach_asset_import(self, service: Any) -> Any:
        """Attach the single Startup/interval import service for this Host."""
        from business_a.studioassets_host import StudioAssetsHostService

        if type(service) is not StudioAssetsHostService:
            raise ValueError("ORIGINAL_STUDIOASSETS_HOST_SERVICE_REQUIRED")
        if self.asset_import is not None and self.asset_import is not service:
            raise ValueError("SINGLE_STUDIOASSETS_SERVICE_REQUIRED")
        self.asset_import = service
        return service

    def _asset_import_binding(self) -> Optional[ScopeRuntimeBinding]:
        if self.asset_import_scope is None:
            return None
        return self._bindings.get(self.asset_import_scope)

    def startup_asset_import(self, *, archive_missing: bool = False) -> dict[str, Any]:
        """Host startup scan over the Owner-approved import directory."""
        if self.asset_import is None:
            return {"status": "NOT_CONFIGURED", "production_actions": "NONE"}
        binding = self._asset_import_binding()
        if binding is None:
            # Headless/operator Host: the service already carries its Owner
            # context provider; no scope runtime is invented here.
            result = self.asset_import.startup(archive_missing=archive_missing)
        else:
            self.asset_import.bind_context(binding.context_provider)
            with binding.io_lock:
                result = self.asset_import.startup(archive_missing=archive_missing)
        self.asset_import_result = result
        return dict(result, host_status="STARTUP_SCAN")

    def tick_asset_import(self) -> dict[str, Any]:
        """Periodic incremental scan; the Host loop calls this on its interval."""
        if self.asset_import is None:
            return {"status": "NOT_CONFIGURED", "production_actions": "NONE"}
        binding = self._asset_import_binding()
        if binding is None:
            result = self.asset_import.tick()
        else:
            self.asset_import.bind_context(binding.context_provider)
            with binding.io_lock:
                result = self.asset_import.tick()
        self.asset_import_result = result
        return dict(result, host_status="INTERVAL_SCAN")

    def set_intake_callback(self, callback: Optional[Callable[[dict[str, Any]], Any]]) -> None:
        if callback is not None and not callable(callback):
            raise ValueError("INTAKE_CALLBACK_INVALID")
        self.intake_callback = callback

    @staticmethod
    def _retrieval_descriptor(binding: "ScopeRuntimeBinding") -> dict[str, Any]:
        """The physical Retrieval domain the bound F0 index actually reads."""
        store = getattr(getattr(binding, "retrieval_index", None), "store", None)
        domain = getattr(store, "domain", None)
        if domain is None:
            raise ValueError("BOUND_F0_HAS_NO_RETRIEVAL_DOMAIN")
        return dict(domain_id=domain.domain_id, domain_kind=domain.domain_kind,
                    m03_binding_ref=domain.m03_binding_ref,
                    m03_binding_revision=domain.m03_binding_revision,
                    db_path=str(store.path))

    @staticmethod
    def _verify_descriptor(descriptor: dict[str, Any], *, expected_domain_id: Optional[str] = None,
                           expected_binding_ref: Optional[str] = None,
                           expected_binding_revision: Optional[str] = None) -> dict[str, Any]:
        """Fail closed when the bound store is not the approved domain snapshot."""
        if expected_domain_id is not None and descriptor["domain_id"] != expected_domain_id:
            raise ValueError("RETRIEVAL_DOMAIN_BINDING_MISMATCH")
        if expected_binding_ref is not None and descriptor["m03_binding_ref"] != expected_binding_ref:
            raise ValueError("RETRIEVAL_DOMAIN_BINDING_MISMATCH")
        if (expected_binding_revision is not None
                and descriptor["m03_binding_revision"] != expected_binding_revision):
            # A recorded POLICY_EPOCH snapshot is not a permanent permission.
            raise ValueError("RETRIEVAL_DOMAIN_BINDING_STALE_REVISION")
        return descriptor

    def retrieval_domain_of(self, scope: RuntimeScope) -> dict[str, Any]:
        """Report which domain the host's own F0 index reads for this scope."""
        binding = self._bindings.get(scope)
        if binding is None:
            raise ValueError("NO_BOUND_RUNTIME_FOR_SCOPE")
        return self._retrieval_descriptor(binding)

    def verify_retrieval_domain(self, scope: RuntimeScope, *, expected_domain_id: Optional[str] = None,
                                expected_binding_ref: Optional[str] = None,
                                expected_binding_revision: Optional[str] = None) -> dict[str, Any]:
        return self._verify_descriptor(self.retrieval_domain_of(scope),
            expected_domain_id=expected_domain_id,
            expected_binding_ref=expected_binding_ref,
            expected_binding_revision=expected_binding_revision)

    def register_scope(self, binding: ScopeRuntimeBinding, *, auto_dispatch: bool = False,
                       expected_domain_id: Optional[str] = None,
                       expected_binding_ref: Optional[str] = None,
                       expected_binding_revision: Optional[str] = None) -> M4CommittedRuntimeBridge:
        """Publish one prepared binding into the Host's in-memory registries.

        Registration is memory-only publication. It binds the three maps, the
        committed-intake observer and the preprocessing tick wrapper to one
        binding and does nothing else: the asset import scan is *not* started
        here, because ``startup_asset_import`` may commit durable M10 state and
        stays an explicit step of the trusted outer assembler. A durable asset
        failure is therefore never reported as a registration failure.

        Everything that can fail on its own is prepared before the first visible
        write. If a later publish point fails, this attempt restores the exact
        previous references: a missing key comes back missing rather than
        ``None`` - and never closes a store the caller already published. The
        store this binding points at belongs to the caller that opened it.
        """
        binding.validate_owners()
        if expected_domain_id is not None or expected_binding_ref is not None or expected_binding_revision is not None:
            self._verify_descriptor(self._retrieval_descriptor(binding),
                expected_domain_id=expected_domain_id,
                expected_binding_ref=expected_binding_ref,
                expected_binding_revision=expected_binding_revision)
        with self._lock, binding.runtime.controller.journal._mutex:
            if binding.scope in self._bindings:
                raise ValueError("DUPLICATE_SCOPE_RUNTIME_BINDING")

            runtime = binding.runtime
            if runtime._schema_host is not None and runtime._schema_host is not self:
                raise ValueError("DUPLICATE_SCOPE_RUNTIME_BINDING")
            # -- preparation: every candidate object, no visible write yet ---
            bridge = M4CommittedRuntimeBridge(
                binding.runtime,
                binding.storage,
                on_committed_source=lambda ctx, intake, receipt, gate: self._on_committed_source(
                    binding, ctx, intake, receipt, gate
                ),
                on_work_admitted=lambda ctx, receipt, gate: self._on_work_admitted(
                    binding, ctx, receipt, gate, auto_dispatch=auto_dispatch
                ),
            )
            tick_already_wrapped = binding._tick_wrapped
            if not tick_already_wrapped:
                orig_tick = binding.preprocessing.tick

                def _locked_tick(*args: Any, **kwargs: Any) -> dict[str, Any]:
                    kwargs["_owner_lock"] = binding.io_lock
                    res = orig_tick(*args, **kwargs)
                    with binding.io_lock:
                        outcomes = res.get("outcomes") or ()
                        if outcomes:
                            binding.recent_tick_outcomes.extend(outcomes)
                        return res

            # -- previous values; a missing key differs from a stored None ---
            chat_list_previous = self._by_chat.get(binding.chat_id, _ABSENT)
            chat_list_contents = (tuple(chat_list_previous)
                                  if chat_list_previous is not _ABSENT else ())
            member_key = (binding.chat_id, binding.member_id)
            member_previous = self._by_chat_member.get(member_key, _ABSENT)
            bridge_previous = binding.bridge
            observer_previous = getattr(binding.coordinator, "committed_intake_observer", _ABSENT)
            preprocessing_state = vars(binding.preprocessing)
            tick_in_instance = "tick" in preprocessing_state
            tick_previous = preprocessing_state.get("tick")
            asset_scope_previous = self.asset_import_scope

            bridge_published = observer_published = tick_published = False
            binding_published = member_published = chat_published = False
            asset_scope_published = False
            try:
                # -- bounded publication inside the Host assembly lock --------
                binding.bridge = bridge
                bridge_published = True
                binding.coordinator.committed_intake_observer = bridge
                observer_published = True
                if not tick_already_wrapped:
                    binding.preprocessing.tick = _locked_tick  # type: ignore[method-assign]
                    tick_published = True
                    binding._tick_wrapped = True
                self._bindings[binding.scope] = binding
                binding_published = True
                self._by_chat_member[member_key] = binding
                member_published = True
                if chat_list_previous is _ABSENT:
                    self._by_chat[binding.chat_id] = [binding]
                else:
                    chat_list_previous.append(binding)
                chat_published = True
                if self.asset_import is not None and self.asset_import_scope is None:
                    # Designate the scope only; the scan itself is the explicit
                    # ``startup_asset_import`` step owned by the outer caller.
                    self.asset_import_scope = binding.scope
                    asset_scope_published = True
                runtime._schema_host = self
                runtime.require_schema(binding.required_schema, read_only=True)
            except BaseException:
                runtime._schema_host = None
                if asset_scope_published:
                    self.asset_import_scope = asset_scope_previous
                if chat_published:
                    if chat_list_previous is _ABSENT:
                        del self._by_chat[binding.chat_id]
                    else:
                        chat_list_previous[:] = chat_list_contents
                if member_published:
                    if member_previous is _ABSENT:
                        del self._by_chat_member[member_key]
                    else:
                        self._by_chat_member[member_key] = member_previous
                if binding_published:
                    del self._bindings[binding.scope]
                if tick_published:
                    if tick_in_instance:
                        binding.preprocessing.tick = tick_previous
                    else:
                        del binding.preprocessing.tick
                    binding._tick_wrapped = tick_already_wrapped
                if observer_published:
                    if observer_previous is _ABSENT:
                        del binding.coordinator.committed_intake_observer
                    else:
                        binding.coordinator.committed_intake_observer = observer_previous
                if bridge_published:
                    binding.bridge = bridge_previous
                raise
            return bridge

    # -- 2B due-wake tick: bind the existing ports, never a second one ----
    #
    # A Wake is not a Timer and not a Task store. Everything this section needs
    # already exists and is owned elsewhere:
    #
    # * the original ``Scheduler`` projects due occurrences from approved rules;
    # * the original M11 ``OutboxOwner`` owns the occurrence ledger, the claim
    #   fence and the ``DISPATCHED``/``UNKNOWN``/``HOLD`` settlement;
    # * the original ``RuntimeAssembly`` owns the Journal and the only entry
    #   that may create a short Work (``submit_wake``).
    #
    # The Host adds one thin binding and one bounded tick. It starts no timer,
    # opens no daemon, creates no placeholder Task or standing policy, drives no
    # model and sends nothing: a dispatched occurrence becomes a Work that the
    # existing single Tessera path picks up exactly as it does today.
    WAKE_TICK_SCHEMA = "XUANWU_W19_WAKE_TICK_V1"
    WAKE_TICK_LIMIT = 32
    WAKE_TICK_HORIZON_MS = 24 * 60 * 60 * 1000
    WAKE_TICK_MAX_HORIZON_MS = 400 * 24 * 60 * 60 * 1000
    WAKE_TICK_HISTORY = 32
    WAKE_RECEIPT_MEMORY = 4096
    WAKE_WORKER_PREFIX = "live-host-wake"
    # W19-REPORT-03: one bounded Host entry that consumes an already frozen
    # ReportSpec and hands the exact rendition to the original M11 owner. It
    # never projects a new request, schedules, sends on its own or registers a
    # document: D11 (actor/subject/fields/period/export grant) is unsigned, so
    # this entry stays an isolated candidate, not a live weekly report.
    REPORT_DELIVERY_SCHEMA = "XUANWU_W19_WEEKLY_REPORT_DELIVERY_V1"
    #: W19-WAKE-02 / D09. The Host does not own a scope identity of its own any
    #: more: it asks the designated producer (CB7 ``scope_digest``) for the
    #: canonical digest and stores only that. Two derivations of the same
    #: context still exist in the product - the Scheduler's occurrence form and
    #: the canonical one - so the second is *named* here instead of silently
    #: overwritten: the Host records which producer form it accepted and every
    #: substitution it made, and refuses any digest that is neither.
    WAKE_SCOPE_AUTHORITY = "M03_RUNTIME_SOURCES_SCOPE_KEY"
    WAKE_SCOPE_REFUSED = "WAKE_OCCURRENCE_SCOPE_REFUSED"

    def _wake_state(self) -> dict:
        """Per-scope Wake port state; absent until the first explicit tick."""
        state = self.__dict__.get("_wake_port_state")
        if state is None:
            state = {}
            self._wake_port_state = state
        return state

    def wake_port_of(self, scope: RuntimeScope) -> Optional[dict[str, Any]]:
        """What is bound for this scope, without touching the ledger."""
        port = self._wake_state().get(scope)
        if port is None:
            return None
        return dict(scope_sha256=port["scope_sha256"], worker=port["worker"],
                    receipts=len(port["receipts"]), ticks=len(port["ticks"]),
                    verifier_installed=port["verifier"] is not None)

    def read_wake_tick_receipts(self, scope: RuntimeScope, *, limit: int = 8) -> list[dict[str, Any]]:
        port = self._wake_state().get(scope)
        if port is None:
            return []
        if type(limit) is not int or not 1 <= limit <= self.WAKE_TICK_HISTORY:
            raise ValueError("WAKE_TICK_HISTORY_LIMIT_INVALID")
        return [dict(row) for row in port["ticks"][-limit:]]

    @staticmethod
    def _wake_tick(status: str, scope: Optional[RuntimeScope], *, now_ms: Optional[int] = None,
                   reason: Optional[str] = None, detail: Optional[str] = None,
                   **extra: Any) -> dict[str, Any]:
        result: dict[str, Any] = dict(
            schema=LivePipelineHost.WAKE_TICK_SCHEMA, status=status, reason=reason,
            scope=None if scope is None else list(scope.key), now_ms=now_ms,
            occurrences=[], work_ids=[], reserved=0, claimed=0, dispatched=0,
            scope_requalified=0, scope_authority=LivePipelineHost.WAKE_SCOPE_AUTHORITY,
            scope_forms=[],
            model_calls=0, dispatch="NOT_REQUESTED", external_send="NOT_ASSEMBLED",
            acknowledgement="NOT_IMPLIED", automatic_retry=False)
        if detail is not None:
            result["detail"] = detail
        result.update(extra)
        return result

    @staticmethod
    def _report_delivery(status: str, scope: Optional[RuntimeScope], *,
                         reason: Optional[str] = None,
                         detail: Optional[str] = None,
                         delivery: Optional[dict] = None) -> dict[str, Any]:
        """One report-delivery receipt; absent facts stay explicit, not zero."""
        row: dict[str, Any] = dict(
            schema=LivePipelineHost.REPORT_DELIVERY_SCHEMA, status=status,
            reason=reason, scope=None if scope is None else list(scope.key),
            report_spec_id=None, report_request_id=None, report_kind=None,
            docx_sha256=None, docx_bytes=None, report_version=None,
            outbox_id=None, outbox_state=None, recipient_ack=None,
            acknowledgement="NOT_IMPLIED", registration="EPHEMERAL_NOT_REGISTERED",
            m10_registration="GATE_REQUIRED", external_send="ASSEMBLED_M11_ONLY",
            model_calls=0, automatic_retry=False, delivery=None)
        if delivery is not None:
            for key in ("report_spec_id", "report_request_id", "report_kind",
                        "docx_sha256", "docx_bytes", "version", "outbox_id",
                        "outbox_state", "recipient_ack", "registration",
                        "m10_registration", "external_send"):
                if key in delivery:
                    row["report_version" if key == "version" else key] = \
                        delivery[key]
            row["delivery"] = dict(delivery)
        if detail is not None:
            row["detail"] = detail
        return row

    def _attach_wake_port(self, binding: ScopeRuntimeBinding, *, scope_sha256: str) -> dict[str, Any]:
        """Bind the original Scheduler/M11/Runtime triple for one scope, once.

        The Host never installs a second ledger or a second Runtime. It refuses
        to overwrite a verifier some other Owner already installed, because a
        replaced ``wake_verifier`` would silently authorize whatever that Owner
        was told to validate.
        """
        from xcsoa_runtime.business.coordination.wake_bridge import WakeBridge

        runtime = binding.runtime
        existing = getattr(runtime, "wake_verifier", None)
        summary = getattr(existing, "__func__", None) is RuntimeAssembly.verify_summary_wake
        if summary:
            existing = runtime._summary_wake_delegate()
        if existing is not None and getattr(existing, "_w19_wake02_host", False) is not True:
            raise LookupError("WAKE_VERIFIER_ALREADY_BOUND")
        bridge = WakeBridge(occurrences=self.outbox, runtime=runtime)
        port: dict[str, Any] = dict(
            bridge=bridge, receipts={}, ticks=[], scope_sha256=scope_sha256,
            worker=self.WAKE_WORKER_PREFIX + ":" + scope_sha256[:12], verifier=None)
        verifier = self._wake_receipt_verifier(binding, port)
        if summary:
            runtime._summary_wake_previous_verifier = verifier
        else:
            runtime.wake_verifier = verifier
        port["verifier"] = verifier
        self._wake_state()[binding.scope] = port
        return port

    def _wake_receipt_verifier(self, binding: ScopeRuntimeBinding, port: dict[str, Any]):
        """Accept only a receipt this Host reserved for this exact scope.

        The set is closed by construction: an occurrence's immutable receipt is
        registered at reservation time, and ``submit_wake`` receives exactly
        that payload. A hand-written dict, a receipt for another scope, a stale
        context or an unregistered occurrence answers ``False`` here, so the
        Runtime refuses before any Journal write.
        """
        runtime = binding.runtime

        def verify(ctx: Any, receipt: Any) -> bool:
            if type(ctx) is not AuthContext or type(receipt) is not dict:
                return False
            try:
                if RuntimeScope.from_context(ctx) != binding.scope:
                    return False
                runtime.require_context(ctx, "READ")
            except Exception:                       # noqa: BLE001 - fail closed
                return False
            if receipt.get("runtime_scope_sha256") != port["scope_sha256"]:
                return False
            known = port["receipts"].get(digest(receipt))
            return type(known) is str and canonical(receipt) == known

        verify._w19_wake02_host = True             # type: ignore[attr-defined]
        return verify

    def tick_task_wakes(self, scope: RuntimeScope, *, rules: tuple, limit: int = 8,
                        paused: bool = False, horizon_ms: Optional[int] = None) -> dict[str, Any]:
        """One explicit, bounded due-wake tick over the bound original Owners.

        ``rules`` are already-approved recurrences handed in by the trusted
        outer assembler; this Host never derives, defaults or invents one, and a
        weekly-report purpose reuses the same original Task/rule occurrence.

        Order of facts: the binding and its Owner set are verified first, then
        the current context, then the projection. Only a due occurrence is
        reserved; a slot already settled in the M11 ledger is reported as it is
        (never re-claimed, never re-submitted), and any ``UNKNOWN``/drift stops
        this scope instead of being retried. Nothing here reports a send, a
        provider result or an acknowledgement.
        """
        if getattr(self.outbox,"ordinary_chat_only",False):
            return self._wake_tick("HOLD",scope,reason="ORDINARY_CHAT_WAKE_WRITES_DISABLED")
        if type(rules) is not tuple or not 1 <= len(rules) <= 64:
            raise ValueError("APPROVED_RECURRENCE_RULES_REQUIRED")
        if type(paused) is not bool:
            raise ValueError("PAUSE_FLAG_REQUIRED")
        if type(limit) is not int or not 1 <= limit <= self.WAKE_TICK_LIMIT:
            raise ValueError("WAKE_TICK_LIMIT_INVALID")
        horizon = self.WAKE_TICK_HORIZON_MS if horizon_ms is None else horizon_ms
        if type(horizon) is not int or not 0 < horizon <= self.WAKE_TICK_MAX_HORIZON_MS:
            raise ValueError("WAKE_TICK_HORIZON_INVALID")

        with self._lock:
            binding = self._bindings.get(scope)
        if binding is None:
            return self._wake_tick("HOLD", scope, reason="SCOPE_NOT_REGISTERED")
        try:
            ctx = binding.context_provider()
        except Exception as exc:                    # noqa: BLE001 - fail closed
            return self._wake_tick("HOLD", scope, reason="CURRENT_HOST_CONTEXT_UNAVAILABLE",
                                   detail=str(exc))
        if type(ctx) is not AuthContext:
            return self._wake_tick("HOLD", scope, reason="ORIGINAL_AUTH_CONTEXT_REQUIRED")
        try:
            if RuntimeScope.from_context(ctx) != binding.scope:
                return self._wake_tick("HOLD", scope, reason="CURRENT_SCOPE_CONTEXT_REQUIRED")
        except Exception as exc:                    # noqa: BLE001 - fail closed
            return self._wake_tick("HOLD", scope, reason="CURRENT_SCOPE_CONTEXT_REQUIRED",
                                   detail=str(exc))
        from xcsoa_runtime.evidence.l1.scope_digest import (
            ScopeDigestHold, require_canonical_scope)
        try:
            # One authority, asked rather than re-derived: the producer also
            # refuses a copied context, a drifted RuntimeScope projection and a
            # context whose members cannot name a scope at all.
            scope_sha256 = require_canonical_scope(ctx)
        except ScopeDigestHold as exc:
            return self._wake_tick("HOLD", scope, reason=str(exc))
        # Task / M11 / Workspace must still be the one approved Owner set for
        # this scope. A drifted binding HOLDs before any occurrence is read.
        try:
            binding.validate_owners()
        except ValueError as exc:
            return self._wake_tick("HOLD", scope, reason=str(exc))
        outbox = self.outbox
        if type(outbox) is not OutboxOwner:
            return self._wake_tick("HOLD", scope, reason="SINGLE_ORIGINAL_M11_OUTBOX_REQUIRED")
        if getattr(outbox, "wake_outcome_owner", None) is not binding.runtime:
            return self._wake_tick("HOLD", scope, reason="M11_TASK_WORKSPACE_OWNER_MISMATCH")
        if getattr(getattr(binding.runtime, "controller", None), "work_trace_bridge", None) is None:
            # Without the original Journal bridge ``submit_wake`` cannot accept
            # anything; claiming first would only manufacture an UNKNOWN.
            return self._wake_tick("HOLD", scope, reason="WAKE_RUNTIME_NOT_ACCEPTING_WAKES")
        try:
            binding.runtime.require_context(ctx, "READ")
        except Exception as exc:                    # noqa: BLE001 - fail closed
            return self._wake_tick("HOLD", scope, reason="CURRENT_AUTHORITY_REQUIRED",
                                   detail=str(exc))
        now_ms = int(self.clock_ms())
        if paused:
            return self._wake_tick("PAUSED", scope, now_ms=now_ms, paused=True,
                                   rules=len(rules), limit=limit)

        port = self._wake_state().get(binding.scope)
        if port is None:
            try:
                port = self._attach_wake_port(binding, scope_sha256=scope_sha256)
            except (LookupError, ValueError, PermissionError) as exc:
                return self._wake_tick("HOLD", scope, now_ms=now_ms, reason=str(exc))
        bridge = port["bridge"]
        if bridge.runtime is not binding.runtime or bridge.occurrences is not outbox:
            return self._wake_tick("HOLD", scope, now_ms=now_ms,
                                   reason="WAKE_PORT_OWNER_MISMATCH")

        from xcsoa_runtime.execution.scheduler import Scheduler

        try:
            projection = Scheduler(outbox).project_due_occurrences(
                ctx, rules, now_ms=now_ms, horizon_end_ms=now_ms + horizon, limit=limit)
        except (ValueError, PermissionError) as exc:
            return self._wake_tick("HOLD", scope, now_ms=now_ms,
                                   reason="WAKE_PROJECTION_REFUSED", detail=str(exc))
        if projection.status == "HOLD":
            return self._wake_tick(
                "HOLD", scope, now_ms=now_ms, reason="WAKE_RULE_HOLD",
                projection_status="HOLD",
                skipped=[dict(item) for item in projection.skipped][:32])

        receipts: list[dict[str, Any]] = []
        work_ids: list[str] = []
        reserved = claimed = dispatched = requalified = 0
        scope_forms: set[str] = set()
        stopped: Optional[str] = None
        # The Scheduler projects the slot and carries its own exact digest of the
        # same context (``occurrence_scope``), which is not the canonical
        # ``runtime_scope_sha256`` the Journal and the M11 ledger re-check. Two
        # things follow, and neither is silent any more:
        #
        # * a projected digest that is neither the canonical one nor the
        #   Scheduler's own named form is refused - the Host will not launder an
        #   unknown scope identity into a known one;
        # * the equal case no longer has to be *asserted* as a difference: when
        #   the Scheduler passes the canonical identity the substitution count is
        #   zero and the reported form is RUNTIME_SCOPE.
        from xcsoa_runtime.business.coordination.task_coordination import build_occurrence
        from xcsoa_runtime.evidence.l1.scope_digest import require_occurrence_scope

        rules_by_identity = {(rule.task_ref, rule.rule_id, rule.rule_revision): rule
                            for rule in rules}
        with binding.io_lock:
            for projected in projection:
                rule = rules_by_identity.get(
                    (projected.task_ref, projected.rule_id, projected.rule_revision))
                if rule is None:
                    stopped = "WAKE_RULE_IDENTITY_DRIFT"
                    break
                try:
                    accepted_form = require_occurrence_scope(ctx, projected).form
                except ScopeDigestHold as exc:
                    receipts.append(dict(occurrence_id=projected.occurrence_id,
                                         outcome="HOLD", reason=self.WAKE_SCOPE_REFUSED,
                                         detail=str(exc)))
                    stopped = self.WAKE_SCOPE_REFUSED
                    break
                scope_forms.add(accepted_form)
                try:
                    occurrence = build_occurrence(
                        rule, slot_local=projected.slot_local,
                        slot_utc_ms=projected.slot_utc_ms,
                        namespace=projected.namespace,
                        runtime_scope_sha256=scope_sha256)
                except (ValueError, TypeError) as exc:
                    receipts.append(dict(occurrence_id=projected.occurrence_id,
                                         outcome="HOLD", reason="WAKE_OCCURRENCE_REQUALIFY_REFUSED",
                                         detail=str(exc)))
                    stopped = "WAKE_OCCURRENCE_REQUALIFY_REFUSED"
                    break
                if (occurrence.occurrence_id != projected.occurrence_id
                        or occurrence.wake_id != projected.wake_id
                        or occurrence.due_at_ms != projected.due_at_ms
                        or occurrence.task_ref != projected.task_ref
                        or occurrence.rule_id != projected.rule_id):
                    receipts.append(dict(occurrence_id=projected.occurrence_id,
                                         outcome="HOLD", reason="WAKE_OCCURRENCE_IDENTITY_DRIFT"))
                    stopped = "WAKE_OCCURRENCE_IDENTITY_DRIFT"
                    break
                if occurrence.runtime_scope_sha256 != projected.runtime_scope_sha256:
                    # Only reachable for the Scheduler form, and now provably so:
                    # the digest was recognised above, not merely replaced.
                    requalified += 1
                base = dict(occurrence_id=occurrence.occurrence_id,
                            wake_id=occurrence.wake_id, task_ref=occurrence.task_ref,
                            rule_id=occurrence.rule_id, due_at_ms=occurrence.due_at_ms,
                            slot_local=occurrence.slot_local)
                if occurrence.due_at_ms > now_ms:
                    # Inside the horizon but not due: no reservation, no Work.
                    receipts.append(dict(base, outcome="NOT_YET_DUE"))
                    continue
                try:
                    frozen = bridge.build_receipt(occurrence)
                    port["receipts"][frozen.sha256] = frozen.canonical
                    while len(port["receipts"]) > self.WAKE_RECEIPT_MEMORY:
                        port["receipts"].pop(next(iter(port["receipts"])))
                    row = outbox.reserve_wake_occurrence(
                        ctx, occurrence, immutable_owner_receipt=frozen.payload())
                    reserved += 1
                except (PermissionError, ValueError) as exc:
                    receipts.append(dict(base, outcome="HOLD", reason="WAKE_RESERVE_REFUSED",
                                         detail=str(exc)))
                    stopped = "WAKE_RESERVE_REFUSED"
                    break
                if row["state"] != "PENDING":
                    # The ledger is the only truth about this slot. A settled
                    # occurrence is reported, never re-claimed or re-sent.
                    reason = (None if row["state"] == "DISPATCHED"
                              else "WAKE_OCCURRENCE_" + row["state"] + "_OWNER_RECONCILE_REQUIRED")
                    receipts.append(dict(
                        base, outcome="DUPLICATE" if row["state"] == "DISPATCHED" else "HOLD",
                        reason=reason, ledger_state=row["state"], version=row["version"],
                        fencing_token=row["fencing_token"], work_id=row["work_id"]))
                    if type(row["work_id"]) is str and row["work_id"]:
                        work_ids.append(row["work_id"])
                    if reason is not None:
                        stopped = reason
                        break
                    continue
                try:
                    claim = bridge.claim_occurrence(ctx, occurrence, worker=port["worker"],
                                                    expected_version=row["version"])
                    claimed += 1
                    settled = bridge.dispatch_claimed_wake(ctx, occurrence, claim=claim)
                except (PermissionError, ValueError) as exc:
                    receipts.append(dict(base, outcome="HOLD", reason="WAKE_CLAIM_REFUSED",
                                         detail=str(exc)))
                    stopped = "WAKE_CLAIM_REFUSED"
                    break
                item = dict(base, outcome=settled.get("status"),
                            reason=settled.get("reason"),
                            ledger_state=settled.get("state"),
                            version=settled.get("version"),
                            fencing_token=settled.get("fencing_token"),
                            work_id=settled.get("work_id"))
                if settled.get("submit_failure"):
                    item["detail"] = settled["submit_failure"]
                receipts.append(item)
                if settled.get("status") == "DISPATCHED":
                    dispatched += 1
                    work_ids.append(settled["work_id"])
                    continue
                # UNKNOWN / HOLD: stop this scope. Nothing is retried, upgraded
                # or re-sent from here.
                stopped = settled.get("reason") or "WAKE_OUTCOME_" + str(settled.get("status"))
                break

        if stopped is not None:
            status = "HOLD"
        elif dispatched:
            status = "DISPATCHED"
        elif any(item.get("outcome") == "DUPLICATE" for item in receipts):
            status = "DUPLICATE"
        else:
            status = "NOT_DUE"
        tick = dict(
            schema=self.WAKE_TICK_SCHEMA, status=status, reason=stopped,
            scope=list(scope.key), now_ms=now_ms, rules=len(rules), limit=limit,
            horizon_ms=horizon, paused=False, projection_status=projection.status,
            next_candidate_ms=projection.next_candidate_ms,
            reserved=reserved, claimed=claimed, dispatched=dispatched,
            scope_requalified=requalified,
            scope_authority=self.WAKE_SCOPE_AUTHORITY,
            scope_forms=sorted(scope_forms),
            work_ids=list(work_ids)[:self.WAKE_TICK_LIMIT],
            occurrences=[dict(item) for item in receipts],
            model_calls=0, dispatch="NOT_REQUESTED", external_send="NOT_ASSEMBLED",
            acknowledgement="NOT_IMPLIED", automatic_retry=False)
        port["ticks"].append(dict(tick, occurrences=[
            dict(item) for item in receipts][:self.WAKE_TICK_LIMIT]))
        del port["ticks"][:-self.WAKE_TICK_HISTORY]
        return tick

    def deliver_weekly_report(self, scope: RuntimeScope, *, spec: Any,
                              attachment_adapter: Any, recipient: Any,
                              authorize_destination: Callable[..., Any],
                              current_spec: Any = None,
                              worker: str = "worker_m6_report") -> dict[str, Any]:
        """Deliver one already frozen ReportSpec over this scope's M11 owner.

        The frozen request/spec is the only report input. The Host does not
        project a new request, read a clock, choose a period, rebuild a member's
        facts or decide a destination: it verifies that the request belongs to
        this exact runtime scope, that the original Owner set is unchanged, and
        that the rendition is the one the spec produces, then hands those bytes
        to the original M11 owner for reservation and dispatch.

        The receipt never claims more than the ledger holds: ``SENT`` is
        platform acceptance, the acknowledgement stays ``NOT_IMPLIED``, an
        ``UNKNOWN_DELIVERY`` row is reported for owner reconciliation instead of
        being retried, and the DOCX stays ``EPHEMERAL_NOT_REGISTERED``. D11 is
        unsigned, so this is an isolated candidate path, not a live weekly
        report and not a production capability.
        """
        from integration.business_b.report_request_projection import ReportSpec
        from integration.business_b.weekly_report_delivery import (
            ReportDeliveryHold, WeeklyReportDelivery)

        if type(spec) is not ReportSpec:
            raise ValueError("FROZEN_REPORT_SPEC_REQUIRED")
        if not callable(authorize_destination):
            raise ValueError("ORIGINAL_M03_DESTINATION_PORT_REQUIRED")
        with self._lock:
            binding = self._bindings.get(scope)
        if binding is None:
            return self._report_delivery("HOLD", scope,
                                         reason="SCOPE_NOT_REGISTERED")
        try:
            ctx = binding.context_provider()
        except Exception as exc:                    # noqa: BLE001 - fail closed
            return self._report_delivery(
                "HOLD", scope, reason="CURRENT_HOST_CONTEXT_UNAVAILABLE",
                detail=str(exc))
        if type(ctx) is not AuthContext:
            return self._report_delivery(
                "HOLD", scope, reason="ORIGINAL_AUTH_CONTEXT_REQUIRED")
        try:
            if RuntimeScope.from_context(ctx) != binding.scope:
                return self._report_delivery(
                    "HOLD", scope, reason="CURRENT_SCOPE_CONTEXT_REQUIRED")
            scope_sha256 = digest(RuntimeScope.from_context(ctx).key)
        except Exception as exc:                    # noqa: BLE001 - fail closed
            return self._report_delivery(
                "HOLD", scope, reason="CURRENT_SCOPE_CONTEXT_REQUIRED",
                detail=str(exc))
        # The request was projected for one runtime scope; another scope's
        # frozen report is another audience, never this delivery.
        if spec.request.runtime_scope_sha256 != scope_sha256:
            return self._report_delivery(
                "HOLD", scope, reason="REPORT_REQUEST_SCOPE_MISMATCH")
        try:
            binding.validate_owners()
        except ValueError as exc:
            return self._report_delivery("HOLD", scope, reason=str(exc))
        outbox = self.outbox
        if type(outbox) is not OutboxOwner:
            return self._report_delivery(
                "HOLD", scope, reason="SINGLE_ORIGINAL_M11_OUTBOX_REQUIRED")
        delivery = WeeklyReportDelivery()
        try:
            with binding.io_lock:
                prepared = delivery.build_frozen(ctx, spec,
                                                 current_spec=current_spec)
                result = delivery.deliver_frozen(
                    ctx, prepared, spec=spec, outbox=outbox,
                    attachment_adapter=attachment_adapter, recipient=recipient,
                    authorize_destination=authorize_destination,
                    worker=worker, current_spec=current_spec)
        except (ReportDeliveryHold, PermissionError, ValueError) as exc:
            return self._report_delivery("HOLD", scope, reason=str(exc))
        return self._report_delivery(result.get("status") or "HOLD", scope,
                                     delivery=result)

    def observer_for_scope(self, binding: ScopeRuntimeBinding, ctx: AuthContext, intake: dict, reply_gate: Any) -> dict:
        scope = RuntimeScope.from_context(ctx)
        if scope not in self._bindings:
            return {
                "status": "NO_BOUND_RUNTIME_FOR_SCOPE",
                "work_id": None,
                "model_calls": 0,
                "outbox_dispatched": False,
            }
        target = self._bindings[scope]
        assert target.bridge is not None
        return target.bridge(ctx, intake, reply_gate)

    def _on_committed_source(
        self,
        binding: ScopeRuntimeBinding,
        ctx: AuthContext,
        intake: dict[str, Any],
        receipt: dict[str, Any],
        reply_gate: Any,
    ) -> None:
        if receipt.get('status')=='DUPLICATE' and (receipt.get('journal_ref') or {}).get('selected_generation'):
            return
        if receipt.get('status') in ('ADMISSION_PENDING','PROJECTION_PENDING'):
            return
        thread_ref = ctx.envelope.message.thread_id or ctx.envelope.message.message_id
        if thread_ref:
            binding.seen_threads.add(thread_ref)
        if receipt.get("work_id"):
            binding.work_metadata[receipt["work_id"]] = {
                "message_ref": ctx.envelope.message.message_id,
                "thread_ref": thread_ref,
                "chat_id": ctx.envelope.message.chat_id,
                "member_id": ctx.member_id,
                "source_revision": intake.get("source_revision"),
                "provenance": (binding.provenance or self.provenance).to_dict()
                if (binding.provenance or self.provenance) is not None
                else None,
            }
        selected_work = receipt.get('work_id') and (receipt.get('journal_ref') or {}).get('selected_generation')
        if binding.preprocessing_binding is not None and not selected_work:
            binding.preprocessing_binding.notify_committed()

    @reads_trace_v2
    def _on_work_admitted(
        self,
        binding: ScopeRuntimeBinding,
        ctx: AuthContext,
        receipt: dict[str, Any],
        reply_gate: Any,
        *,
        auto_dispatch: bool,
    ) -> None:
        from .work_records import ProjectionPending
        runtime = binding.runtime
        runtime.require_schema(read_only=True)
        runtime.require_context(ctx, 'READ')
        key = digest([runtime.scope.key, ctx.envelope.event_id])
        work_id = receipt.get("work_id")
        if ((receipt.get('journal_ref') or {}).get('selected_generation')
                and getattr(binding, 'storage', None) is not None and binding.storage._layout.get('seal_schema')):
            seal = runtime._signed_member_seal(ctx, binding.storage)
            if seal is None:
                raise ValueError('HOST_INGRESS_COMMIT_MISMATCH')
            key = seal['batch_ref']
        else:
            seal = None
        try:
            _, fact = runtime._ingress_outcome(key, work_id, fact_only=True)
        except ProjectionPending as exc:
            receipt.update(status='PROJECTION_PENDING', admission_status='PROJECTION_PENDING', reason=str(exc))
            return
        if (fact is None or not seal and fact['payload_hash'] != ctx.envelope.payload_hash
                or fact['work_id'] != work_id or fact['revision'] != receipt.get('input_revision')
                or fact['checkpoint_ref'] != receipt.get('checkpoint_ref')
                or fact['seq'] != (receipt.get('journal_ref') or {}).get('seq')):
            raise ValueError('HOST_INGRESS_COMMIT_MISMATCH')
        selected = fact.get('selected')
        if selected and any(receipt['journal_ref'].get(k) != selected[k] for k in ('commit_id','selected_generation')):
            raise ValueError('HOST_INGRESS_COMMIT_MISMATCH')
        if seal:
            if not selected:
                raise ValueError('HOST_INGRESS_COMMIT_MISMATCH')
            runtime._verify_selected_batch_member(ctx, binding.storage, seal, selected)
        if runtime.work_store is not None:
            progress = runtime.work_store.ensure_projected(cut=fact['seq'])
            if progress['status'] == 'PROJECTION_PENDING':
                receipt.update(status='PROJECTION_PENDING', admission_status='PROJECTION_PENDING', projection=progress)
        if seal:
            try:
                with runtime.authority.read_release_fence(ctx):
                    runtime.require_context(ctx, 'READ')
            except (PermissionError, ValueError):
                from .runtime_assembly import _receipt
                receipt.clear()
                receipt.update(_receipt('REJECTED','STORED','NOT_REQUESTED'), admission_status='REJECTED',
                               reason='CURRENT_READ_REQUIRED', workspace_admission='UNADMITTED', reply_allowed=False)
                return
        if receipt.get('status') == 'PROJECTION_PENDING':
            return
        replay = receipt.get('status') == 'DUPLICATE'
        ready_ref = selected['envelope'].get('input_ready_ref') if seal else None
        if replay:
            receipt['admission_status'] = 'ALREADY_COMMITTED'
            if not ready_ref:
                return
        runtime.require_schema()
        if ready_ref:
            journal = runtime.controller.journal
            # A stable Host receipt belongs to the selected input. A repeated M4
            # delivery may finish a known unstarted handoff, including after reopen.
            if ready_ref != 'input-ready:' + key:
                raise ValueError('HOST_INGRESS_COMMIT_MISMATCH')
            started, finished = ready_ref + ':started', ready_ref + ':returned'
        after = getattr(self._io_depth, 'after', None)
        def notify():
            first_ready_handoff = False
            if after is not None:
                with binding.io_lock:
                    try:
                        runtime.require_context(ctx, 'READ')
                    except (PermissionError, ValueError):
                        from .runtime_assembly import _receipt
                        receipt.clear()
                        receipt.update(_receipt('REJECTED','STORED','NOT_REQUESTED'), admission_status='REJECTED',
                            reason='CURRENT_READ_REQUIRED', workspace_admission='UNADMITTED', reply_allowed=False)
                        return
            if ready_ref:
                try:
                    with binding.io_lock, runtime.controller.lock, journal._mutex:
                        rows = journal._borrow_committed_view()['events']
                        if any(row['event_id'] == started for row in rows):
                            if not any(row['event_id'] == finished for row in rows):
                                receipt['input_ready'] = 'HANDLING_UNKNOWN'
                            return
                        # Current permissions and the exact selected input are
                        # checked before recording a possibly external handoff.
                        # A lawful reauthentication can refresh only the original
                        # RAM context binding, never the Work revision or Stop.
                        self._verify_reply_authority(binding, ctx)
                        work = runtime.refresh_selected_input_context(ctx, selected)
                        if getattr(binding, 'reviewable_reply_lesson_ref', None) is not None:
                            owner, lesson_ref = _configured_reviewable_tutor(binding)
                            state = runtime.controller.work_trace_bridge.trace.state(work_id)
                            origin = (state or {}).get('identity') or {}
                            if (origin.get('purpose_kind') != 'INTERACTION'
                                    or origin.get('trigger_kind') != 'INTERACTION'):
                                raise ValueError('REVIEWABLE_REPLY_FOREGROUND_REQUIRED')
                            owner.reviewable_reply_admission(ctx, work_id, fact['revision'], lesson_ref)
                        runtime.require_context(ctx, 'READ')
                        if runtime.controller.tokens[work_id].is_set() or work.get('input_pending'):
                            raise ValueError('REVIEWABLE_REPLY_CURRENT_INPUT_REQUIRED')
                        journal.event('host_input_ready_started', event_id=started,
                                      work_id=work_id, revision=fact['revision'], parent_event_id=selected['commit_id'])
                        # A replayed admission may have committed before the first
                        # Host handoff. This original, newly committed started row
                        # authorizes that first delivery opportunity. An existing
                        # started row returned above, including UNKNOWN, never does.
                        first_ready_handoff = True
                except (ValueError, PermissionError, OSError, sqlite3.Error) as exc:
                    reason = self._terminal_reason(exc)
                    if getattr(binding, 'reviewable_reply_lesson_ref', None) is not None:
                        receipt['reviewable_task'] = dict(status='HOLD', reason=reason)
                    receipt['dispatch'] = dict(status='HOLD', reason=reason, work_id=work_id)
                    return
            if seal and binding.preprocessing_binding is not None:
                binding.preprocessing_binding.notify_committed()
            if work_id and getattr(binding, 'reviewable_reply_lesson_ref', None) is not None:
                # This explicit scope route runs only after the real ingress
                # commit above was read back, and before any model dispatch.
                # The original Owner freezes REVIEWABLE/NOT_EVALUATED terms;
                # no text classifier or generic success predicate is installed.
                try:
                    with binding.io_lock, runtime.controller.lock:
                        owner, lesson_ref = _configured_reviewable_tutor(binding)
                        work = runtime.controller.works[work_id]
                        if (runtime.current_context(work_id) != ctx or work['revision'] != fact['revision']
                                or work.get('input_pending') or runtime.controller.tokens[work_id].is_set()):
                            raise ValueError('REVIEWABLE_REPLY_CURRENT_INPUT_REQUIRED')
                        state = runtime.controller.work_trace_bridge.trace.state(work_id)
                        origin = (state or {}).get('identity') or {}
                        if (origin.get('purpose_kind') != 'INTERACTION'
                                or origin.get('trigger_kind') != 'INTERACTION'):
                            raise ValueError('REVIEWABLE_REPLY_FOREGROUND_REQUIRED')
                        task_ref = owner.admit_reviewable_reply(ctx, work_id, fact['revision'], lesson_ref)
                        current = runtime.controller.current_task_obligations(work_id)
                        if (current is None or current['reference'] != task_ref
                                or current['contract']['quality_scope'] !=
                                    dict(delivery='REVIEWABLE', domain_correctness='NOT_EVALUATED')):
                            raise ValueError('REVIEWABLE_REPLY_CONTRACT_REQUIRED')
                        receipt['reviewable_task'] = dict(status='ACCEPTED', task_ref=task_ref,
                            lesson_ref=lesson_ref, quality_scope=current['contract']['quality_scope'])
                except (ValueError, PermissionError, OSError, sqlite3.Error) as exc:
                    reason = self._terminal_reason(exc)
                    receipt['reviewable_task'] = dict(status='HOLD', reason=reason)
                    receipt['dispatch'] = dict(status='HOLD', reason=reason, work_id=work_id)
                    return
            if (work_id and ctx.chat_type == "group" and reply_gate.reply_allowed
                    and reply_gate.gate_reason == "BOT_MENTION"
                    and getattr(self.intake_callback, "group_work_status_feedback", False) is True
                    and self.reply_sender is not None and binding.coordinator is not None
                    and getattr(self, "_r3_coordinator", None) is binding.coordinator):
                try:
                    reply_ctx = self._verify_reply_authority(binding, ctx)
                    anchor = binding.runtime.sources.reference(ctx, ctx.envelope.message.message_id)
                    status = self._dispatch_reply_outbox(
                        binding, reply_ctx, work_id=work_id, answer="处理中",
                        source_bindings=(anchor,), processing_status=True,
                    )
                    receipt["processing_status"] = {
                        "status": status["status"], "outbox_id": status["outbox_id"],
                    }
                except (PermissionError, ValueError, sqlite3.Error) as exc:
                    # The original Work is still eligible to run. The status has
                    # its own M11 identity and never triggers a second attempt.
                    receipt["processing_status"] = {"status": "HOLD", "reason": self._terminal_reason(exc)}
            if self.intake_callback is not None:
                self.intake_callback({"binding": binding, "ctx": ctx, "receipt": receipt, "reply_gate": reply_gate})
            if auto_dispatch and work_id:
                self.sync_scope_f0(binding.scope)
                receipt["dispatch"] = self.dispatch_work(binding.scope, work_id, ctx=ctx,
                                                        deliver_reply=not replay or first_ready_handoff, entry_mode='AUTO')
            if ready_ref:
                journal.event('host_input_ready_returned', event_id=finished,
                              work_id=work_id, revision=fact['revision'], parent_event_id=started)
        if after is None:
            notify()
        else:
            def deliver():
                try:
                    notify()
                except Exception as exc:
                    if M4CommittedRuntimeBridge._is_model_wait(exc):
                        receipt.update(dispatch=dict(status='DEFERRED_MODEL_WAIT',work_id=work_id,
                            error_type=type(exc).__name__,reason=str(exc)),business_completion='DEFERRED_MODEL_WAIT')
                        return
                    exc.m4_committed_runtime_receipt = receipt
                    raise
            after.append(deliver)


    def _resolve_webhook_binding(
        self,
        *,
        raw_body: bytes,
        chat_id_hint: Optional[str] = None,
        member_id_hint: Optional[str] = None,
    ) -> Optional[ScopeRuntimeBinding]:
        chat_id, sender_id, app_id, tenant_id = chat_id_hint, member_id_hint, None, None
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except Exception:
            parsed = None
        if isinstance(parsed, dict) and "event" in parsed:
            header = parsed.get("header") or {}
            event = parsed.get("event") or {}
            msg = event.get("message") or {}
            sender = (event.get("sender") or {}).get("sender_id") or {}
            chat_id = chat_id or msg.get("chat_id")
            sender_id = sender_id or sender.get("open_id")
            app_id = header.get("app_id")
            tenant_id = header.get("tenant_key")
        if self.provenance is not None and app_id and tenant_id:
            if app_id != self.provenance.app_id or tenant_id != self.provenance.tenant_id:
                raise PermissionError("HOST_PROVENANCE_APP_TENANT_MISMATCH")
        if chat_id and sender_id and (chat_id, sender_id) in self._by_chat_member:
            return self._by_chat_member[(chat_id, sender_id)]
        if chat_id and chat_id in self._by_chat:
            return self._by_chat[chat_id][0]
        if chat_id is None and len(self._bindings) == 1:
            return next(iter(self._bindings.values()))
        return None

    @contextmanager
    def _scope_ingress(self, binding):
        """Serialize M4/Raw with F0 and the existing per-scope M03 owner."""
        depth = getattr(self._io_depth, "count", 0)
        self._io_depth.count = depth + 1
        if not depth:
            self._io_depth.after = []
        try:
            with binding.io_lock:
                yield
        finally:
            self._io_depth.count = depth
            if not depth:
                after = self._io_depth.after
                del self._io_depth.after
                for notify in after:
                    notify()

    def receive_webhook(
        self,
        raw_body: bytes,
        headers: dict[str, Any],
        *,
        provenance: Optional[HostProvenance] = None,
        chat_id_hint: Optional[str] = None,
        member_id_hint: Optional[str] = None,
    ) -> dict[str, Any]:
        """Single audited webhook entrypoint for bound scopes."""
        if self.intake_callback is None and self.__dict__.get("_r3_coordinator") is None:
            return {
                "host_status": "UNAVAILABLE",
                "reason": "CALLBACK_NOT_CONFIGURED",
                "runtime_receipt": {"status": "UNAVAILABLE", "work_id": None, "model_calls": 0},
                "work_dispatched": False,
                "outbox_dispatched": False,
            }
        effective_prov = provenance or self.provenance
        if effective_prov is not None and self.provenance is not None:
            if (effective_prov.app_id, effective_prov.tenant_id) != (
                self.provenance.app_id,
                self.provenance.tenant_id,
            ):
                raise PermissionError("HOST_PROVENANCE_MISMATCH")
        binding = self._resolve_webhook_binding(
            raw_body=raw_body, chat_id_hint=chat_id_hint, member_id_hint=member_id_hint
        )
        if binding is None:
            return {
                "host_status": "NO_BOUND_RUNTIME_FOR_SCOPE",
                "reason": "NO_BOUND_RUNTIME_FOR_SCOPE",
                "runtime_receipt": {"status": "NO_BOUND_RUNTIME_FOR_SCOPE", "work_id": None, "model_calls": 0},
                "work_dispatched": False,
                "outbox_dispatched": False,
            }
        if effective_prov is not None:
            # Verify provenance chat scope parity when envelope has chat_id.
            try:
                parsed = json.loads(raw_body.decode("utf-8"))
                msg_chat = ((parsed.get("event") or {}).get("message") or {}).get("chat_id")
            except Exception:
                msg_chat = None
            if msg_chat and effective_prov.chat_id not in (None, msg_chat):
                raise PermissionError("HOST_PROVENANCE_CHAT_MISMATCH")
        def admit():
            with self._scope_ingress(binding):
                return binding.coordinator.receive_webhook(raw_body, headers)
        offered = binding.runtime.controller.execution_loop.offer_to_owner(admit)
        result = admit() if offered is None else offered.result()
        if (self.intake_callback is not None
                and result.get("host_status") in ("CONSUMER_RETURNED", "INGESTED_COMMITTED")
                and result.get("runtime_receipt") is None):
            # Observer callback ran without M4CommittedRuntimeBridge (should not happen).
            self.intake_callback(result)
        return result

    def _preflight_sdk_ingress(self, *, require_ready_sdk: bool) -> Optional[dict[str, Any]]:
        if self.intake_callback is None:
            return {
                "host_status": "UNAVAILABLE",
                "reason": "CALLBACK_NOT_CONFIGURED",
                "runtime_receipt": {"status": "UNAVAILABLE", "work_id": None, "model_calls": 0},
                "work_dispatched": False,
                "outbox_dispatched": False,
            }
        if require_ready_sdk:
            report = probe_sdk(digest=False)
            if report.status != SDK_READY:
                return {
                    "host_status": "UNAVAILABLE",
                    "reason": f"SDK_{report.status}",
                    "sdk_report": report.to_dict(),
                    "runtime_receipt": {"status": "SDK_UNAVAILABLE", "work_id": None, "model_calls": 0},
                    "work_dispatched": False,
                    "outbox_dispatched": False,
                }
        return None

    def create_websocket_host(
        self,
        scope: Optional[RuntimeScope],
        *,
        client: Any,
        connection_id: str,
        sdk_facts: Optional[SdkSiteFacts] = None,
        require_installed_site: bool = True,
        max_frames: int = 1_000_000,
        allow_real_connect: bool = False,
    ) -> FeishuWebSocketHost:
        """Build a bounded frame handler; this factory does not grant start."""
        if self.__dict__.get("_r3_closing"):
            raise WebSocketProvenanceError("R3_HOST_CLOSING")
        binding = None
        if scope is None and not self._bindings and self.__dict__.get("_r3_coordinator") is not None:
            # The approved INGEST-only root may process frames without a READ
            # scope. No transport start is attached to this frame-only host.
            coordinator = self._r3_coordinator
        else:
            binding = self._bindings[scope]
            coordinator = binding.coordinator
        return FeishuWebSocketHost(
            coordinator=coordinator,
            client=client,
            connection_id=connection_id,
            now_ms=self.clock_ms,
            sdk_facts=sdk_facts,
            require_installed_site=require_installed_site,
            max_frames=max_frames,
            allow_real_connect=allow_real_connect,
            scope_ingress=None if binding is None else lambda: self._scope_ingress(binding),
            offer_to_owner=None if binding is None else binding.runtime.controller.execution_loop.offer_to_owner,
        )

    # -- W19-HOST-07: the one controlled live-transport edge --------------
    #
    # HOST-02 attaches the capture writer and HOST-04/05 route the SDK callback
    # and the reply sender, but the live long connection itself was only ever
    # reached through the free-standing pilot driver. This edge makes the Host
    # the single place that can answer three questions, and refuses to answer
    # them any other way:
    #
    #   * which single transport consumer a scope has (one wiring per scope);
    #   * whether that wiring matches this scope's own chat binding;
    #   * whether a start was ever decided, and by whom.
    #
    # Attaching never starts anything, and neither does the start decision:
    # opening live ingress needs the Owner approval, the installed SDK site and
    # the physical M03 host that this packet does not have. A refusal is a typed
    # HOLD with explicit reasons - never a silent success.
    live_transport: Any = None

    def _live_transport_store(self) -> dict:
        store = self.__dict__.get("_live_transport_by_scope")
        if store is None:
            store = {}
            self.__dict__["_live_transport_by_scope"] = store
        return store

    def attach_live_transport(self, scope: Any, wiring: Any, *, verifier=None) -> dict:
        """Bind exactly one prepared transport to one already registered scope."""
        from xcsoa_runtime.channels.feishu import feishu_live_ingest as _live
        if type(wiring) is not _live.LiveTransportWiring:
            return {"status": "HOLD", "reason": "PREPARED_LIVE_WIRING_REQUIRED",
                    "connected": False, "external_send": "NOT_OPENED"}
        with self._lock:
            binding = self._bindings.get(scope)
            if binding is None:
                return {"status": "HOLD", "reason": "REGISTERED_SCOPE_REQUIRED",
                        "connected": False, "external_send": "NOT_OPENED"}
            if wiring.chat_id != binding.chat_id:
                return {"status": "HOLD", "reason": "LIVE_WIRING_CHAT_MISMATCH",
                        "connected": False, "external_send": "NOT_OPENED"}
            raw = self.__dict__.get("_r3_source")
            if raw is not None and (
                    wiring.source_sha256 != _live._stable_sha256(raw.source.to_dict())
                    or wiring.group_id != raw.source.group_id
                    or wiring.group_root != raw.group_root
                    or wiring.source_ref != raw.source.source_ref
                    or wiring.writer_ref != raw.source.writer_ref):
                return {"status": "HOLD", "reason": "LIVE_WIRING_SOURCE_MISMATCH",
                        "connected": False, "external_send": "NOT_OPENED"}
            store = self._live_transport_store()
            current = store.get(scope)
            if current is not None:
                held = current["wiring"]
                if held is wiring or (held.source_sha256 == wiring.source_sha256
                                      and held.scope_ref == wiring.scope_ref):
                    return {"status": "ALREADY_ATTACHED", "state": current["state"],
                            "connected": False, "scope_ref": wiring.scope_ref,
                            "group_id": wiring.group_id,
                            "external_send": "NOT_OPENED"}
                return {"status": "HOLD", "reason": "SINGLE_LIVE_CONSUMER_REQUIRED",
                        "connected": False, "external_send": "NOT_OPENED"}
            store[scope] = {"wiring": wiring, "verifier": verifier, "state": "PREPARED"}
            return {"status": "ATTACHED", "state": "PREPARED", "connected": False,
                    "scope_ref": wiring.scope_ref, "group_id": wiring.group_id,
                    "schema": _live.LIVE_TRANSPORT_SCHEMA,
                    "external_send": "NOT_OPENED"}

    @staticmethod
    def _consumer_lease_stamp(lease):
        """Witness the original lock handle, its inode and its holding process."""
        from scripts.studio_sprint_online import ConsumerLease

        if type(lease) is not ConsumerLease:
            return None
        fd = lease.fd
        try:
            if fd is None or not ConsumerLease.owns_path(lease):
                return None
            info = os.fstat(fd)
            pid = os.getpid()
            if info.st_uid != os.getuid() or os.pread(fd, 32, 0) != str(pid).encode("ascii"):
                return None
        except OSError:
            return None
        return (info.st_dev, info.st_ino, fd, pid, info.st_mtime_ns,
                lease.scope_id, lease.go_sha256)

    def _transport_start_reasons(self, scope, entry, *, client, connection_id, coordinator):
        from xcsoa_runtime.channels.feishu import feishu_live_ingest as _live
        from xcsoa_runtime.channels.feishu.feishu_ws_transport import (
            SDK_CLIENT_MODULE, SITE_TEST_DOUBLE)

        wiring = entry["wiring"]
        try:
            reasons = _live.live_transport_gate_reasons(wiring, verifier=entry["verifier"])
        except Exception:
            return ("LIVE_START_APPROVAL_UNREADABLE",)
        facts = wiring.sdk_facts
        declared_double = type(facts) is SdkSiteFacts and facts.source == SITE_TEST_DOUBLE
        if declared_double:
            reasons = tuple(reason for reason in reasons if reason != "INSTALLED_SDK_SITE_REQUIRED")
        if reasons:
            return reasons
        installed = sys.modules.get(SDK_CLIENT_MODULE)
        installed_client = getattr(installed, "Client", None)
        if not declared_double or (isinstance(installed_client, type)
                                   and isinstance(client, installed_client)):
            return ("REAL_WS_CONNECT_OUTSIDE_PACKET",)

        binding = self._bindings.get(scope)
        if binding is None or binding.coordinator is not coordinator:
            return ("ORIGINAL_COORDINATOR_REQUIRED",)
        if wiring.chat_id != binding.chat_id:
            return ("LIVE_WIRING_CHAT_MISMATCH",)
        expected_app = binding.coordinator.capture_adapter.binding.app_id
        if getattr(client, "_app_id", None) != expected_app:
            return ("WS_APP_MISMATCH",)
        if not identifier(connection_id):
            return ("WS_CONNECTION_ID_REQUIRED",)

        unknown = self._unresolved_unknown_deliveries(binding)
        if unknown is None:
            return ("UNKNOWN_STATE_UNREADABLE",)
        if unknown:
            return ("UNRESOLVED_UNKNOWN_DELIVERY",)
        return ()

    def _consume_websocket_start(self, scope, ws_host):
        """Recheck the same original wiring and lease at the last start seam."""
        with self._lock:
            entry = self._live_transport_store().get(scope)
            attempt = entry.get("pending_start") if entry is not None else None
            if self.__dict__.get("_r3_closing"):
                raise WebSocketProvenanceError("R3_HOST_CLOSING")
            if attempt is None or attempt["host"] is not ws_host or attempt["consumed"]:
                raise WebSocketProvenanceError("REAL_WS_CONNECT_REQUIRES_NAMED_GATE")
            attempt["consumed"] = True
            wiring = entry["wiring"]
            attestation = ws_host.attestation
            if (wiring is not attempt["wiring"] or entry["verifier"] is not attempt["verifier"]
                    or ws_host.client is not attempt["client"]
                    or ws_host.coordinator is not attempt["coordinator"]
                    or attestation.client_ref() is not attempt["client"]
                    or attestation.sdk is not wiring.sdk_facts
                    or attestation.connection_id != attempt["connection_id"]):
                raise WebSocketProvenanceError("LIVE_TRANSPORT_START_BINDING_CHANGED")
            reasons = self._transport_start_reasons(
                scope, entry, client=attempt["client"], coordinator=attempt["coordinator"],
                connection_id=attempt["connection_id"])
            if reasons:
                raise WebSocketProvenanceError(reasons[0])
            if self._consumer_lease_stamp(attempt["lease"]) != attempt["lease_stamp"]:
                raise WebSocketProvenanceError("CONSUMER_LEASE_NOT_HELD")
            return attempt["client"]

    def start_live_transport(self, scope: Any, *, client: Any = None,
                             coordinator: Any = None, lease: Any = None,
                             connection_id: Optional[str] = None,
                             max_frames: int = 1_000_000) -> dict:
        """Reserve one start through the original Host, for declared doubles only."""
        from scripts.studio_sprint_online import ConsumerLease
        from xcsoa_runtime.channels.feishu import feishu_live_ingest as _live

        with self._lock:
            store = self._live_transport_store()
            entry = store.get(scope)
            if entry is None:
                return {"status": "HOLD", "reasons": ["LIVE_WIRING_NOT_ATTACHED"],
                        "scope_ref": None, "connected": False,
                        "external_send": "NOT_OPENED"}
            wiring = entry["wiring"]

            def hold(*reasons: str) -> dict:
                return {"schema": _live.LIVE_TRANSPORT_SCHEMA, "status": "HOLD",
                        "reasons": list(reasons), "scope_ref": wiring.scope_ref,
                        "state": entry["state"], "connected": False, "started": False,
                        "external_send": "NOT_OPENED", "attached": True}

            if self.__dict__.get("_r3_closing"):
                return hold("R3_HOST_CLOSING")
            if client is None:
                decision = _live.live_transport_start_decision(wiring, verifier=entry["verifier"])
                decision["attached"] = True
                return decision
            if entry.get("start_attempts") or entry.get("checking_start"):
                return hold("LIVE_TRANSPORT_START_ALREADY_ATTEMPTED")
            binding = self._bindings.get(scope)
            if binding is None:
                return hold("REGISTERED_SCOPE_REQUIRED")
            coordinator = binding.coordinator if coordinator is None else coordinator
            entry["checking_start"] = True
            try:
                reasons = self._transport_start_reasons(
                    scope, entry, client=client, coordinator=coordinator, connection_id=connection_id)
            finally:
                entry.pop("checking_start")
            if reasons:
                return hold(*reasons)
            if type(lease) is not ConsumerLease:
                return hold("CONSUMER_LEASE_REQUIRED")
            expected_lease = self.__dict__.get("_r3_lease_ref")
            if expected_lease is not None and lease.scope_id != expected_lease:
                return hold("CONSUMER_LEASE_SCOPE_MISMATCH")
            lease_stamp = self._consumer_lease_stamp(lease)
            if lease_stamp is None:
                return hold("CONSUMER_LEASE_NOT_HELD")
            for other in store.values():
                if other.get("state") not in ("STARTING", "STARTED"):
                    continue
                if (other["wiring"].group_id == wiring.group_id
                        or other["lease_stamp"][:2] == lease_stamp[:2]):
                    return hold("SINGLE_LIVE_CONSUMER_REQUIRED")

            entry["start_attempts"] = 1
            entry["connection_kind"] = "SYNTHETIC_TEST_DOUBLE"
            try:
                ws_host = self.create_websocket_host(
                    scope, client=client, connection_id=connection_id, sdk_facts=wiring.sdk_facts,
                    require_installed_site=False, max_frames=max_frames)
            except Exception as exc:
                entry["start_error"] = type(exc).__name__
                return hold("LIVE_TRANSPORT_START_FAILED:" + type(exc).__name__)
            entry["lease_stamp"] = lease_stamp
            entry["state"] = "STARTING"
            entry["pending_start"] = {
                "host": ws_host, "client": client, "coordinator": coordinator,
                "connection_id": connection_id, "wiring": wiring, "verifier": entry["verifier"],
                "lease": lease, "lease_stamp": lease_stamp, "consumed": False,
            }
            ws_host._start_binding = (self, scope)

        try:
            ws_host.connect()
        except BaseException as exc:  # The attempt stays spent even on interrupted start.
            with self._lock:
                entry.pop("pending_start")
                entry["start_error"] = type(exc).__name__
                entry["state"] = "PREPARED"
                if isinstance(exc, WebSocketProvenanceError):
                    return hold(str(exc))
                return hold("LIVE_TRANSPORT_START_FAILED:" + type(exc).__name__)
        with self._lock:
            entry.pop("pending_start")
            entry["ws_host"] = ws_host
            entry["client"] = client
            entry["state"] = "STARTED"
        return {"schema": _live.LIVE_TRANSPORT_SCHEMA, "status": "STARTED",
                "reasons": [], "scope_ref": wiring.scope_ref,
                "group_id": wiring.group_id, "state": "STARTED",
                "connected": True, "started": True, "connection_kind": "SYNTHETIC_TEST_DOUBLE",
                "real_connect": False, "coordinator": "ORIGINAL_SCOPE_COORDINATOR",
                "frames_before_start": 0, "external_send": "NOT_OPENED", "attached": True,
                "note": "One declared test double started through the original Host."}

    def _unresolved_unknown_deliveries(self, binding: ScopeRuntimeBinding):
        """Count this scope's UNKNOWN deliveries; ``None`` means unreadable.

        Read-only, on the original Outbox connection, scoped exactly as the
        original owner scopes it. An unreadable count is *not* zero: a start must
        not proceed on a state it could not read.
        """
        connection = getattr(self.outbox, "connection", None)
        if not isinstance(connection, sqlite3.Connection):
            return None
        try:
            ctx = binding.context_provider()
            b = ctx.binding
            namespace = digest([b.provider, b.tenant_id, b.app_id, b.binding_id,
                                b.version, ctx.principal_id, ctx.member_id,
                                ctx.audience_ref])
            row = connection.execute(
                "SELECT COUNT(*) FROM outbox_records "
                "WHERE state='UNKNOWN_DELIVERY' AND namespace=?",
                (namespace,)).fetchone()
            return int(row[0]) if row is not None else None
        except Exception:                          # noqa: BLE001 - fail closed
            return None

    def live_transport_state(self, scope: Any) -> dict:
        """What this scope's transport is, without asking it to do anything."""
        from xcsoa_runtime.channels.feishu import feishu_live_ingest as _live
        entry = self._live_transport_store().get(scope)
        if entry is None:
            return {"schema": _live.LIVE_TRANSPORT_SCHEMA, "scope_ref": None,
                    "state": "DETACHED", "consumer": "SINGLE",
                    "attached": False, "connected": False}
        wiring = entry["wiring"]
        started = entry.get("state") == "STARTED"
        ws_host = entry.get("ws_host")
        return {"schema": _live.LIVE_TRANSPORT_SCHEMA,
                "scope_ref": wiring.scope_ref, "state": entry["state"],
                "consumer": "SINGLE", "attached": True,
                "connected": bool(started),
                "started": bool(started),
                "start_attempts": int(entry.get("start_attempts") or 0),
                "connection_kind": entry.get("connection_kind"),
                "frames": (None if ws_host is None
                           else int(getattr(ws_host, "frames", 0))),
                "rejected_frames": (None if ws_host is None
                                    else int(getattr(ws_host, "rejected", 0))),
                "group_id": wiring.group_id, "writer_ref": wiring.writer_ref,
                "source_sha256": wiring.source_sha256,
                "gates": list(_live.LIVE_START_GATES)}

    def detach_live_transport(self, scope: Any, *,
                              confirmed_stopped: bool = False) -> dict:
        """Release this scope's single consumer so a new wiring may attach.

        A started transport is not silently dropped: the caller must state that
        the SDK loop was stopped, because releasing the wiring while a client is
        still running would leave two consumers of one source - the exact state
        this card forbids.
        """
        with self._lock:
            entry = self._live_transport_store().get(scope)
            if entry is None:
                return {"status": "NOT_ATTACHED", "state": "DETACHED",
                        "connected": False, "scope_ref": None}
            if entry.get("checking_start") or entry["state"] == "STARTING" or (
                    entry["state"] == "STARTED" and confirmed_stopped is not True):
                return {"status": "HOLD", "reason": "LIVE_TRANSPORT_MUST_STOP_FIRST",
                        "state": entry["state"], "connected": True,
                        "scope_ref": entry["wiring"].scope_ref}
            store = self._live_transport_store()
            store.pop(scope, None)
            cleanup = None
            if not any(item["state"] in ("STARTING", "STARTED") for item in store.values()):
                cleanup = self.__dict__.pop("_r3_cleanup", None)
        if cleanup is not None:
            cleanup.close()
        return {"status": "DETACHED", "state": "DETACHED", "connected": False,
                "scope_ref": entry["wiring"].scope_ref}

    # --- W19-CHANNEL-04: destination, transport and admission, one per scope ---
    REMINDER_WIRING_SCHEMA = "XUANWU_W19_REMINDER_WIRING_V1"
    #: The strict send entry re-asks the original M03 destination and re-judges
    #: attention for this exact attempt. A transport that only takes a binding id
    #: can do neither, and connecting one would rebuild the destination from an
    #: id - the CH02-R1 shape (authority minted inside a transport).
    REMINDER_STRICT_PARAMETERS = ("ctx", "grant", "approved_target", "attempt")

    def _reminder_wiring_store(self) -> dict:
        store = self.__dict__.get("_reminder_wiring_by_scope")
        if store is None:
            store = {}
            self.__dict__["_reminder_wiring_by_scope"] = store
        return store

    @classmethod
    def reminder_transport_is_strict(cls, transport: Any) -> bool:
        """True only when the send entry can still ask for current authority."""
        send = getattr(transport, "send_text", None)
        if not callable(send):
            return False
        try:
            names = set(inspect.signature(send).parameters)
        except (TypeError, ValueError):
            return False
        return set(cls.REMINDER_STRICT_PARAMETERS) <= names

    @staticmethod
    def _reminder_hold(reason: str, **extra: Any) -> dict:
        result: dict[str, Any] = dict(
            schema=LivePipelineHost.REMINDER_WIRING_SCHEMA, status="HOLD",
            reason=reason, external_send="NOT_SENT",
            acknowledgement="NOT_IMPLIED", automatic_retry=False)
        result.update(extra)
        return result

    def attach_reminder_wiring(self, wiring: Any) -> dict:
        """Connect the prepared destination, transport and admission for one scope.

        Everything is checked here rather than at send time: a reminder path that
        discovers its own incompleteness after a claim has already burned a
        lease, and an owner without the attention port would reach SENDING - the
        gap CB6 measured and CB3 could not close from inside its own packet.

        The caller supplies the pieces; the Host mints none of them. It refuses a
        second wiring for the same scope so one scope cannot acquire two ways to
        send, and it never reports a send it did not observe.
        """
        if getattr(self.outbox,"ordinary_chat_only",False):
            return self._reminder_hold("ORDINARY_CHAT_REPLY_ONLY_OUTBOX")
        from integration.business_b.reminder_delivery import ReminderDelivery
        scope_key = getattr(wiring, "scope_key", None)
        if type(scope_key) is not tuple or not scope_key:
            return self._reminder_hold("REMINDER_SCOPE_KEY_REQUIRED")
        delivery = getattr(wiring, "delivery", None)
        if type(delivery) is not ReminderDelivery:
            return self._reminder_hold("ORIGINAL_REMINDER_DELIVERY_REQUIRED")
        if delivery.attention_gated is not True:
            # A delivery built on a bare owner: the port was never bound, so the
            # in-transaction decision does not exist and no send may be routed.
            return self._reminder_hold("REMINDER_ATTENTION_GATE_NOT_INSTALLED")
        transport = getattr(wiring, "transport", None)
        if not self.reminder_transport_is_strict(transport):
            return self._reminder_hold("EXACT_REMINDER_TEXT_TRANSPORT_REQUIRED")
        if not callable(getattr(transport, "attention_admission", None)):
            return self._reminder_hold("REMINDER_ADMISSION_PORT_REQUIRED")
        if not callable(getattr(wiring, "render_text", None)):
            return self._reminder_hold("HOST_REMINDER_RENDERER_REQUIRED")
        if not callable(getattr(wiring, "authority", None)):
            return self._reminder_hold("REMINDER_AUTHORITY_PROVIDER_REQUIRED")
        store = self._reminder_wiring_store()
        with self._lock:
            current = store.get(scope_key)
            if current is not None:
                if current is wiring:
                    return dict(
                        schema=self.REMINDER_WIRING_SCHEMA, status="ALREADY_ATTACHED",
                        scope=list(scope_key), external_send="NOT_OPENED",
                        attention_gated=True, acknowledgement="NOT_IMPLIED")
                return self._reminder_hold("SINGLE_REMINDER_PATH_REQUIRED",
                                           scope=list(scope_key))
            store[scope_key] = wiring
        return dict(schema=self.REMINDER_WIRING_SCHEMA, status="ATTACHED",
                    scope=list(scope_key), external_send="NOT_OPENED",
                    attention_gated=True, acknowledgement="NOT_IMPLIED")

    def detach_reminder_wiring(self, scope_key: Any) -> dict:
        """Release this scope's one reminder path; nothing is sent either way."""
        store = self._reminder_wiring_store()
        with self._lock:
            removed = store.pop(scope_key, None) if type(scope_key) is tuple else None
        return dict(schema=self.REMINDER_WIRING_SCHEMA,
                    status="DETACHED" if removed is not None else "NOT_ATTACHED",
                    scope=list(scope_key) if type(scope_key) is tuple else None,
                    external_send="NOT_OPENED")

    def dispatch_due_reminder(self, ctx: Any, *, proposal: Any, outbox_id: str,
                              coordination: Any = None) -> dict:
        """Drive one already-approved REMIND intent through the wired path.

        The order is the point: identity, wiring, authority, then the delivery's
        own claim. Attention is judged by the original M11 owner inside the same
        transaction as the SENDING write (ATTN-02), so a HOLD here means nothing
        was claimed, nothing was composed and no client was touched.
        """
        require_user_outbound()
        from integration.business_b.reminder_delivery import ReminderDeliveryHold
        try:
            scope = RuntimeScope.from_context(ctx)
        except Exception as exc:                    # noqa: BLE001 - fail closed
            return self._reminder_hold("CURRENT_SCOPE_CONTEXT_REQUIRED",
                                       detail=str(exc))
        wiring = self._reminder_wiring_store().get(scope.key)
        if wiring is None:
            return self._reminder_hold("REMINDER_WIRING_NOT_ATTACHED",
                                       scope=list(scope.key))
        try:
            authority = wiring.authority(ctx)
        except Exception as exc:                    # noqa: BLE001 - fail closed
            return self._reminder_hold("REMINDER_AUTHORITY_REQUIRED",
                                       detail=str(exc), scope=list(scope.key))
        if authority is None:
            # No current destination/attempt for this exact request: refuse by
            # name here, so the delivery never turns it into an UNKNOWN receipt.
            return self._reminder_hold("REMINDER_AUTHORITY_REQUIRED",
                                       scope=list(scope.key))
        try:
            granted_ctx, _grant, _target, _attempt = authority
        except Exception:                           # noqa: BLE001 - fail closed
            return self._reminder_hold("REMINDER_AUTHORITY_INCOMPLETE",
                                       scope=list(scope.key))
        try:
            granted_scope = RuntimeScope.from_context(granted_ctx)
        except Exception as exc:                    # noqa: BLE001 - fail closed
            return self._reminder_hold("REMINDER_AUTHORITY_SCOPE_UNPROVEN",
                                       detail=str(exc), scope=list(scope.key))
        if granted_scope.key != scope.key:
            return self._reminder_hold("REMINDER_AUTHORITY_SCOPE_MISMATCH",
                                       scope=list(scope.key))
        adapter = _ReminderAuthorityAdapter(ctx, wiring.transport, authority)
        try:
            receipt = wiring.delivery.dispatch(
                ctx, coordination, proposal, outbox_id,
                transport=adapter, render_text=wiring.render_text)
        except (ReminderDeliveryHold, PermissionError, ValueError) as exc:
            return self._reminder_hold(str(exc) or type(exc).__name__,
                                       scope=list(scope.key))
        state = receipt.get("state")
        return dict(
            schema=self.REMINDER_WIRING_SCHEMA,
            status=receipt.get("status"), state=state,
            scope=list(scope.key), outbox_id=outbox_id,
            request_key=receipt.get("request_key"),
            text_sha256=receipt.get("text_sha256"),
            provider_message_id=receipt.get("provider_message_id"),
            attention_gated=receipt.get("attention_gated"),
            external_send="SENT" if state == "SENT" else "NOT_CONFIRMED",
            acknowledgement="NOT_IMPLIED", automatic_retry=False)

    def receive_websocket_frame(
        self,
        raw_body: bytes,
        *,
        attestation: Optional[WebSocketTransportAttestation] = None,
        ws_host: Optional[FeishuWebSocketHost] = None,
        provenance: Optional[HostProvenance] = None,
        require_ready_sdk: bool = False,
    ) -> dict[str, Any]:
        """First-class CB4 WebSocket transport entrypoint (no synthetic webhook re-signing)."""
        denied = self._preflight_sdk_ingress(require_ready_sdk=require_ready_sdk)
        if denied is not None:
            return denied
        effective_prov = provenance or self.provenance
        if effective_prov is not None:
            if type(effective_prov) is not HostProvenance:
                raise ValueError("HOST_PROVENANCE_REQUIRED")
            if self.provenance is not None and (effective_prov.app_id, effective_prov.tenant_id) != (
                self.provenance.app_id,
                self.provenance.tenant_id,
            ):
                raise PermissionError("HOST_PROVENANCE_MISMATCH")
            try:
                parsed = json.loads(raw_body.decode("utf-8"))
            except Exception:
                parsed = {}
            header = parsed.get("header") or {}
            msg = (parsed.get("event") or {}).get("message") or {}
            if header.get("app_id") and (
                header.get("app_id") != effective_prov.app_id
                or header.get("tenant_key") != effective_prov.tenant_id
            ):
                raise PermissionError("SDK_PROVENANCE_APP_TENANT_MISMATCH")
            if effective_prov.chat_id is not None and msg.get("chat_id") not in (None, effective_prov.chat_id):
                raise PermissionError("SDK_PROVENANCE_CHAT_MISMATCH")
        binding = self._resolve_webhook_binding(raw_body=raw_body)
        if binding is None:
            return {
                "host_status": "NO_BOUND_RUNTIME_FOR_SCOPE",
                "reason": "NO_BOUND_RUNTIME_FOR_SCOPE",
                "runtime_receipt": {"status": "NO_BOUND_RUNTIME_FOR_SCOPE", "work_id": None, "model_calls": 0},
                "work_dispatched": False,
                "outbox_dispatched": False,
            }
        loop = binding.runtime.controller.execution_loop
        if ws_host is not None:
            if ws_host.coordinator is not binding.coordinator:
                raise PermissionError("WS_HOST_SCOPE_COORDINATOR_MISMATCH")
            if getattr(ws_host, '_offer_to_owner', None) == loop.offer_to_owner:
                # A registered frame Host already performs the scope handoff.
                return ws_host.accept_frame(raw_body)
        def admit():
            with self._scope_ingress(binding):
                if ws_host is not None:
                    return ws_host.accept_frame(raw_body)
                if attestation is None:
                    raise ValueError("WS_TRANSPORT_ATTESTATION_REQUIRED")
                return binding.coordinator.receive_transport(raw_body, attestation=attestation)
        offered = binding.runtime.controller.execution_loop.offer_to_owner(admit)
        return admit() if offered is None else offered.result()

    def receive_sdk_event(
        self,
        event_payload: dict[str, Any],
        *,
        provenance: HostProvenance,
        raw_body: Optional[bytes] = None,
        headers: Optional[dict[str, Any]] = None,
        require_ready_sdk: bool = False,
    ) -> dict[str, Any]:
        """Legacy replay compatibility wrapper; prefer create_websocket_host / receive_websocket_frame."""
        if type(provenance) is not HostProvenance:
            raise ValueError("HOST_PROVENANCE_REQUIRED")
        denied = self._preflight_sdk_ingress(require_ready_sdk=require_ready_sdk)
        if denied is not None:
            return denied
        header = event_payload.get("header") or {}
        msg = (event_payload.get("event") or {}).get("message") or {}
        sender = ((event_payload.get("event") or {}).get("sender") or {}).get("sender_id") or {}
        if header.get("app_id") != provenance.app_id or header.get("tenant_key") != provenance.tenant_id:
            raise PermissionError("SDK_PROVENANCE_APP_TENANT_MISMATCH")
        if provenance.chat_id is not None and msg.get("chat_id") != provenance.chat_id:
            raise PermissionError("SDK_PROVENANCE_CHAT_MISMATCH")
        binding = self._resolve_webhook_binding(
            raw_body=b"{}",
            chat_id_hint=msg.get("chat_id"),
            member_id_hint=sender.get("open_id"),
        )
        if binding is None:
            return {
                "host_status": "NO_BOUND_RUNTIME_FOR_SCOPE",
                "reason": "NO_BOUND_RUNTIME_FOR_SCOPE",
                "runtime_receipt": {"status": "NO_BOUND_RUNTIME_FOR_SCOPE", "work_id": None, "model_calls": 0},
                "work_dispatched": False,
                "outbox_dispatched": False,
            }
        body = raw_body or json.dumps(event_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if headers is None:
            if not callable(binding.replay_webhook_signer):
                raise ValueError("EXPLICIT_HOST_WEBHOOK_SIGNER_REQUIRED")
            headers = binding.replay_webhook_signer(body)
        return self.receive_webhook(
            body,
            headers,
            provenance=provenance,
            chat_id_hint=msg.get("chat_id"),
            member_id_hint=sender.get("open_id"),
        )

    def _verified_scope_records(
        self,
        binding: ScopeRuntimeBinding,
        ctx: AuthContext,
        auth: Any,
        *,
        now_ms: int,
    ) -> tuple[ScopeSummaryRecord, ...]:
        """Enumerate CURRENT verified summaries solely through F0 PerScope Cache + CURRENT gate."""
        cache = binding.service.layout.cache_for(ctx.conversation_ref)
        for _bid, tref in cache.list_current_bundle_refs(
            subject=ctx.member_id, scope_ref=ctx.conversation_ref, authorization=auth
        ):
            if tref:
                binding.seen_threads.add(tref)
        hits = binding.service.current_scope_summaries(
            auth, subject=ctx.member_id, scope_ref=ctx.conversation_ref, now_ms=now_ms
        )
        records: list[ScopeSummaryRecord] = []
        for ret in hits:
            summary_id = f"summary:{ret.bundle.bundle_id}:{ret.cache_result.md_sha256[:12]}"
            records.append(
                ScopeSummaryRecord(
                    scope_ref=ctx.conversation_ref,
                    summary_id=summary_id,
                    bundle_id=ret.bundle.bundle_id,
                    source_fingerprint=ret.bundle.source_fingerprint,
                    md_sha256=ret.cache_result.md_sha256,
                    created_at_ms=now_ms,
                    source_refs=tuple(dict(item.anchor()) for item in ret.bundle.items),
                    status="CANDIDATE_NOT_SOURCE",
                    persistence_status="F0_PERSCOPE_CACHE_CURRENT",
                )
            )
        return tuple(records)

    def sync_scope_f0(self, scope: RuntimeScope, *, max_jobs: int = 16, timeout_s: Optional[float] = None) -> dict[str, Any]:
        """Run pending F0 preprocessing jobs and reconcile verified CURRENT PerScope Cache state."""
        binding = self._bindings[scope]
        # Never block on background worker if already inside io_lock on this thread.
        if binding.preprocessing_binding is not None and getattr(self._io_depth, "count", 0) == 0:
            flush_timeout = float(timeout_s) if timeout_s is not None else max(20.0, float(max_jobs) * 2.0)
            binding.preprocessing_binding.flush(timeout_s=flush_timeout)
        with binding.io_lock:
            tick_result = dict(binding.preprocessing.tick(max_jobs=max_jobs, max_batches=max(4, max_jobs)))
            if binding.recent_tick_outcomes:
                tick_result["outcomes"] = list(binding.recent_tick_outcomes)
                binding.recent_tick_outcomes.clear()

            ctx = binding.context_provider()
            auth = binding.authorization_for(ctx)
            change_limit = min(1000, max(64, max_jobs * 4))
            if getattr(binding.source_feed, "change_source", None) is not None:
                binding.source_feed.ctx = ctx
                cursor_now, change_records = binding.source_feed.iter_change_records(
                    binding.f0_cursor_seen, limit=change_limit
                )
                events = [rec["change"] for rec in change_records]
            else:
                cursor_now, events = binding.storage.changes_since(binding.f0_cursor_seen, limit=change_limit)
            for ev in events:
                tref = ev.get("thread_ref")
                if tref:
                    binding.seen_threads.add(tref)
                if binding.scope_summary_store is not None and ev.get("kind") in ("EDIT", "REVOKE"):
                    binding.scope_summary_store.invalidate_source(ctx.conversation_ref, ev["message_ref"])
            binding.f0_cursor_seen = cursor_now

            now = self.clock_ms()
            cache = binding.service.layout.cache_for(ctx.conversation_ref)
            stale_by_thread: dict[str, list[str]] = {}
            for old_bid, tref in cache.list_current_bundle_refs(
                subject=ctx.member_id, scope_ref=ctx.conversation_ref, authorization=auth
            ):
                if not tref:
                    continue
                try:
                    ret = binding.service.retrieve(
                        auth,
                        subject=ctx.member_id,
                        scope_ref=ctx.conversation_ref,
                        bundle_id=old_bid,
                        now_ms=now,
                        allow_rebuild=False,
                        thread_ref=tref,
                    )
                except (PermissionError, CacheDenied):
                    continue
                if ret.status != "HIT" and getattr(ret.cache_result, "status", None) == "SOURCE_CHANGED":
                    stale_by_thread.setdefault(tref, []).append(old_bid)
            for tref, old_bids in stale_by_thread.items():
                try:
                    rebuilt = binding.service.ensure_current(
                        auth,
                        subject=ctx.member_id,
                        scope_ref=ctx.conversation_ref,
                        thread_ref=tref,
                        now_ms=now,
                    )
                except (PermissionError, CacheDenied):
                    for old_bid in old_bids:
                        cache.invalidate_bundle(old_bid, reason="SOURCE_CHANGED", now_ms=now)
                    continue
                new_bid = rebuilt.bundle.bundle_id if rebuilt.bundle is not None else None
                for old_bid in old_bids:
                    if old_bid != new_bid:
                        cache.invalidate_bundle(old_bid, reason="SOURCE_CHANGED", now_ms=now)
            records = self._verified_scope_records(binding, ctx, auth, now_ms=now)
            if binding.scope_summary_facade is not None:
                # Optional mirror is reconciled strictly to F0 PerScope Cache CURRENT hits.
                if binding.scope_summary_store is not None:
                    binding.scope_summary_store.invalidate_scope(ctx.conversation_ref)
                for record in records:
                    binding.scope_summary_facade.put(auth, subject=ctx.member_id, record=record)
            return {
                "tick": tick_result,
                "cursor": cursor_now,
                "persisted_summaries": [record.summary_id for record in records],
                "cache_dir": str(cache.db_path),
            }

    def read_scope_summaries(self, scope: RuntimeScope, *, ctx: Optional[AuthContext] = None) -> tuple[ScopeSummaryRecord, ...]:
        """Read CURRENT summaries exclusively through F0 PerScope Cache + CURRENT gate."""
        binding = self._bindings[scope]
        with binding.io_lock:
            active_ctx = ctx or binding.context_provider()
            auth = binding.authorization_for(active_ctx)
            return self._verified_scope_records(binding, active_ctx, auth, now_ms=self.clock_ms())

    def read_scope_summary_refs(
        self,
        scope: RuntimeScope,
        *,
        ctx: Optional[AuthContext] = None,
        bundle_id: Optional[str] = None,
    ) -> tuple[dict[str, Any], ...]:
        """Inspect CURRENT SummaryRef/Revision/PreScoreRef/source_refs via OriginalF0SummaryRefPort."""
        binding = self._bindings[scope]
        with binding.io_lock:
            active_ctx = ctx or binding.context_provider()
            port = OriginalF0SummaryRefPort(
                binding.service,
                authorization_for=binding.authorization_for,
                require_context=lambda _ctx: None,
                clock_ms=self.clock_ms,
            )
            if bundle_id is not None:
                return (port.call(active_ctx, {"bundle_id": bundle_id}, {}),)
            auth = binding.authorization_for(active_ctx)
            records = self._verified_scope_records(binding, active_ctx, auth, now_ms=self.clock_ms())
            return tuple(port.call(active_ctx, {"bundle_id": rec.bundle_id}, {}) for rec in records)

    def _verify_reply_authority(self, binding: ScopeRuntimeBinding, ctx: AuthContext) -> AuthContext:
        auth = binding.runtime.authority
        if (isinstance(auth, FeishuCaptureAuthority)
                and auth.has_registered_replies):
            auth.registered_reply_target(ctx)
            return ctx
        if not isinstance(auth, FeishuCaptureAuthority) and isinstance(auth, (InboundAuthority, FeishuOwnerReplyAuthority)):
            dec = auth.authorize(ctx, "REPLY", binding.chat_id)
            if not (auth.valid_decision(dec, ctx, "REPLY", binding.chat_id) and dec.decision is Verdict.ALLOW):
                raise PermissionError(getattr(dec, "reason_code", "M03_REPLY_DENIED"))
            return ctx
        coord = binding.coordinator
        if ctx.chat_type == "p2p" and getattr(self, "_r3_coordinator", None) is coord:
            # R3 P2P cannot substitute the generic group InboundAuthority for
            # the exact typed Owner grant. Work admission has already used it;
            # this is a new current grant check before reserve/claim/send.
            owner_reply = getattr(coord, "owner_reply_authority", None)
            if (type(owner_reply) is not FeishuOwnerReplyAuthority
                    or not owner_reply.bound_to_r3_capture(auth)
                    or owner_reply.capture_adapter is not coord.capture_adapter):
                raise PermissionError("M03_P2P_OWNER_REPLY_GRANT_REQUIRED")
            read = auth.authorize(ctx, "READ", binding.chat_id)
            if not (auth.valid_decision(read, ctx, "READ", binding.chat_id) and read.decision is Verdict.ALLOW):
                raise PermissionError(getattr(read, "reason_code", "M03_READ_DENIED"))
            reply_ctx = owner_reply.begin(ctx.envelope, owner_reply.capture_adapter)
            dec = owner_reply.authorize(reply_ctx, "REPLY", binding.chat_id)
            if not (owner_reply.valid_decision(dec, reply_ctx, "REPLY", binding.chat_id)
                    and dec.decision is Verdict.ALLOW):
                raise PermissionError(getattr(dec, "reason_code", "M03_REPLY_DENIED"))
            return reply_ctx
        inb_auth = getattr(coord, "inbound_authority", None)
        inb_provider = getattr(coord, "inbound_ctx_provider", None)
        if isinstance(inb_auth, InboundAuthority) and callable(inb_provider):
            inb_ctx = inb_provider(ctx)
            if inb_ctx is None:
                raise PermissionError("M03_REPLY_CONTEXT_REQUIRED")
            dec = inb_auth.authorize(inb_ctx, "REPLY", binding.chat_id)
            if not (inb_auth.valid_decision(dec, inb_ctx, "REPLY", binding.chat_id) and dec.decision is Verdict.ALLOW):
                raise PermissionError(getattr(dec, "reason_code", "M03_REPLY_DENIED"))
            return inb_ctx
        # Derive-level read check if only capture authority is bound (outbound stays denied unless M03 grants REPLY).
        raise PermissionError("M03_REPLY_GRANT_REQUIRED")

    def offer_registered_material(self, binding, wid, batch):
        """Offer decisions about an original pending member through the registered M11 reply."""
        controller = binding.runtime.controller
        with binding.io_lock, controller.lock:
            ctx = binding.runtime.current_context(wid)
            card = controller.issue_candidate_card(ctx, wid, batch)
            sources = binding.runtime.sources
            msg_ref = ctx.envelope.message.message_id
            if sources.read_message(ctx, 'chat-current', msg_ref) is None:
                # On cold reopen with an unsealed WAITING_SEAL seed, fall back to the
                # Work's latest committed foreground L1 input for the outbox source binding.
                for item in reversed(controller.works[wid].get('inputs', ())):
                    if not item.get('wake_receipt') and item.get('message_ref'):
                        msg_ref = item['message_ref']
                        break
            anchor = sources.reference(ctx, msg_ref)
        return self._dispatch_reply_outbox(binding, ctx, work_id=wid, answer='', source_bindings=(anchor,),
                                           candidate_card=card)

    def offer_registered_feedback(self, binding, work_id, stage, *, answer_outbox_id=None, trigger_feedback_ref=None):
        from xcsoa_runtime.channels.feishu.registered_feedback import current_offer, _delivered, response_state
        controller = binding.runtime.controller
        with binding.io_lock, controller.lock:
            ctx = controller._context_for(controller.works[work_id])
            offer = current_offer(controller, ctx, stage, work_id, answer_outbox_id, trigger_feedback_ref)
            if offer is None:
                return None
            anchor = binding.runtime.sources.reference(ctx, ctx.envelope.message.message_id)
        sent = self._dispatch_reply_outbox(binding, ctx, work_id=work_id, answer='', source_bindings=(anchor,),
                                           registered_offer=offer)
        if sent['status'] == 'SENT':
            with binding.io_lock, controller.lock:
                card, _ = _delivered(self.outbox, ctx, sent['outbox_id'])
                original = _delivered(self.outbox, ctx, answer_outbox_id)[0] if answer_outbox_id else None
                offer_id = 'feedback-sent:'+card['outbox_id']
                if offer_id not in controller.journal._event_ids:
                    controller.journal.event('registered_feedback_offered', event_id=offer_id, initial_response='UNKNOWN',
                        work_id=work_id, revision=offer['revision'], recipient=ctx.member_id, audience_ref=ctx.audience_ref,
                        stage=stage, outbox_id=card['outbox_id'], provider_message_id=card['provider_message_id'],
                        answer_outbox_id=answer_outbox_id, answer_message_id=original['provider_message_id'] if original else None)
                sent['feedback_response'] = response_state(controller, ctx, card['outbox_id'], card['provider_message_id'])
        return sent

    @staticmethod
    def _status_updated_event_id(work_id, revision, stage, work):
        trace = work.get('_live_tool_status_trace') if isinstance(work, dict) else None
        trace_step = int(trace.get('step_count') or 0) if isinstance(trace, dict) else 0
        trace_tool = str(trace.get('current_tool') or '') if isinstance(trace, dict) else ''
        return 'status-updated:' + digest([work_id, revision, stage, work['model_calls'], trace_step, trace_tool])

    @staticmethod
    def _status_update_object_id(work_id, revision, stage, work):
        trace = work.get('_live_tool_status_trace') if isinstance(work, dict) else None
        trace_step = int(trace.get('step_count') or 0) if isinstance(trace, dict) else 0
        trace_tool = str(trace.get('current_tool') or '') if isinstance(trace, dict) else ''
        return 'work_status_update_' + digest([work_id, revision, stage, work['model_calls'], trace_step, trace_tool])

    def publish_processing_status(self, binding, work_id, stage, *, allow_initial_terminal=False):
        """Best-effort worker side effect after durable intake."""
        c = binding.runtime.controller
        try:
            with binding.io_lock, c.lock:
                ctx = binding.runtime.current_context(work_id)
                work = c.works[work_id]
                target = binding.runtime.authority.registered_reply_target(ctx)
                revision = work['revision']
                greyed_map = getattr(binding.runtime, '_greyed_burst_revs', None)
                if (isinstance(greyed_map, dict)
                        and revision in (greyed_map.get(work_id) or ())
                        and stage not in ('superseded_by_supplement', 'MERGED')):
                    return
                if (work.get('_pending_retry_card_patch_msg_id')
                        and stage in ('received', 'waiting_model', 'processing', 'organizing', 'model')):
                    return
                burst_rev = work.get('_burst_status_card_rev')
                card_rev = int(burst_rev) if isinstance(burst_rev, int) and burst_rev >= 1 else revision
                created_event_id = f'status-created:{work_id}' if card_rev <= 1 else f'status-created:{work_id}:r{card_rev}'
                from xcsoa_runtime.workspace.adaptive_delivery import is_initial_terminal_status_stage, is_queued_processing_stage
                is_initial_stage = (
                    stage == 'received'
                    or is_queued_processing_stage(stage)
                    or (allow_initial_terminal and is_initial_terminal_status_stage(stage))
                )
                first = c.journal._event_ids.get(created_event_id)
                if first is None and is_initial_stage:
                    event_id = created_event_id
                else:
                    if first is None and card_rev > 1 and (stage in ('superseded_by_supplement', 'MERGED') or not getattr(binding.runtime, '_unified_1work_ncontexts', False)):
                        first = c.journal._event_ids.get('status-created:' + work_id)
                    if not first or first['status'] != 'SENT':
                        return
                    if stage == 'received':
                        prev_stage = str(first.get('stage') or '')
                        if is_queued_processing_stage(prev_stage) and work.get('model_calls', 0) == 0:
                            stage = 'processing'
                        else:
                            return
                    if is_queued_processing_stage(stage) and first.get('stage') == stage:
                        return
                    event_id = self._status_updated_event_id(work_id, revision, stage, work)
                if event_id in c.journal._event_ids:
                    return
                anchor = binding.runtime.sources.reference(ctx, ctx.envelope.message.message_id)
            sent = self._dispatch_reply_outbox(binding, ctx, work_id=work_id, answer='',
                source_bindings=(anchor,), processing_status=True, status_stage=stage,
                allow_initial_terminal=allow_initial_terminal)
            if sent['status'] in ('PENDING', 'LEASED', 'SENDING'):
                return sent.get('status')
            _terminal_stages = ('DONE', 'HOLD', 'PAUSED', 'FAILED', 'STOPPED', 'MERGED')
            if stage in _terminal_stages and sent.get('status') == 'UNKNOWN_DELIVERY':
                return sent.get('status')
            _status_thread_ref = (
                target.thread_id
                if (ctx.chat_type == 'p2p' and getattr(binding.runtime, '_unified_1work_ncontexts', False))
                else (target.thread_id or target.root_id)
            )
            c.journal.event('registered_processing_status', event_id=event_id, work_id=work_id,
                revision=revision, stage=stage, member_id=ctx.member_id, audience_ref=ctx.audience_ref,
                thread_ref=_status_thread_ref, source_ref=anchor['message_ref'],
                status=sent['status'], outbox_id=sent['outbox_id'],
                provider_message_id=sent.get('provider_message_id'))
            return sent.get('status')
        except Exception as exc:
            # Only M11 can settle a started external attempt. A presentation
            # failure must never change model admission or SDK acknowledgment,
            # but record non-sensitive diagnostics so card errors are observable.
            err_tag = f"{type(exc).__name__}:{str(exc)[:120]}"
            self._last_status_publish_error = dict(
                work_id=work_id,
                stage=stage,
                error=type(exc).__name__,
                detail=str(exc)[:120],
            )
            try:
                w = c.works.get(work_id)
                if isinstance(w, dict):
                    w['_last_status_card_error'] = err_tag
            except Exception:
                pass
            return

    @reads_trace_v2
    def _dispatch_reply_outbox(
        self,
        binding: ScopeRuntimeBinding,
        ctx: AuthContext,
        *,
        work_id: str,
        answer: Optional[str],
        source_bindings: tuple[dict[str, Any], ...],
        request_id: Optional[str] = None,
        due_at_ms: Optional[int] = None,
        candidate_card: Optional[dict] = None,
        registered_offer: Optional[dict] = None,
        processing_status: bool = False,
        status_stage: Optional[str] = None,
        book_phase: Optional[str] = None,
        clarification: bool = False,
        allow_initial_terminal: bool = False,
    ) -> dict[str, Any]:
        with binding.io_lock:
            require_user_outbound()
            binding.runtime.require_schema()
            req_id = request_id or f"reply_{work_id}_{uuid.uuid4().hex[:8]}"
            # A caller-supplied due must be respected exactly; only the implicit
            # default due may drift between a first attempt and a re-entry.
            due_explicit = due_at_ms is not None
            due = due_at_ms if due_explicit else self.clock_ms()
            controller = binding.runtime.controller
            revision = controller.works[work_id]["revision"]
            work=controller.works[work_id]
            closed_feedback = (registered_offer is not None and registered_offer['stage'] == 'correction_choice'
                               and controller.work_trace_bridge.is_closed(work_id))
            allow_terminal_override = _allows_terminal_processing_card_override(processing_status, status_stage)
            if (not closed_feedback and status_stage != 'STOPPED' and not allow_terminal_override
                    and (work.get('input_pending') or controller.tokens[work_id].is_set() or work['state'] == 'STOPPED')):
                raise PermissionError('M11_CURRENT_WORK_REQUIRED')
            trace=getattr(controller,'work_trace_bridge',None)
            if trace is not None:
                origin=(trace.trace.state(work_id) or {}).get('identity') or {}
                if origin.get('purpose_kind')!='INTERACTION' or origin.get('trigger_kind')!='INTERACTION':
                    raise PermissionError('M11_FOREGROUND_RESULT_REQUIRED')
            visible=None
            registered_reply = getattr(binding.runtime.authority, "has_registered_replies", False)
            if clarification:
                if not registered_reply or processing_status or book_phase is not None or candidate_card is not None or registered_offer is not None:
                    raise PermissionError('M11_REGISTERED_CLARIFICATION_REQUIRED')
                question = binding.runtime.read_m11_clarification(ctx, work_id)
                answer, source_bindings = question['body'], question['source_bindings']
            elif not processing_status and book_phase is None and candidate_card is None and registered_offer is None:
                visible=binding.runtime.read_m11_visible_result(ctx,work_id)
                if type(answer) is not str or answer!=visible['body']:
                    raise ValueError('M11_EXACT_VISIBLE_BODY_REQUIRED')
                # Carry the accepted result's actual dependencies, never invented
                # chat-current fallback metadata. Extra caller bindings still need
                # their original Source authorization and cannot erase this set.
                binding.runtime.sources.validate_dependencies(ctx,list(source_bindings))
                source_bindings=tuple(visible['source_bindings'])+tuple(
                    item for item in source_bindings if item not in visible['source_bindings'])
            recipient = getattr(ctx, "recipient_binding_id", ctx.binding.binding_id)
            payload_ref = 'output:'+visible['output_ref']['output_id'] if visible is not None else f"payload_{work_id}"
            payload = {"work_id": work_id, "answer": answer, "chat_id": binding.chat_id}
            registered_reply = getattr(binding.runtime.authority, "has_registered_replies", False)
            if candidate_card is not None and (not registered_reply or book_phase or processing_status):
                raise PermissionError("REGISTERED_MATERIAL_OFFER_REQUIRED")
            if clarification:
                payload, payload_ref = question['payload'], question['payload_ref']
            elif registered_reply:
                if visible is None and candidate_card is None and registered_offer is None and status_stage is None:
                    raise PermissionError("M11_CURRENT_VISIBLE_RESULT_REQUIRED")
                target = binding.runtime.authority.registered_reply_target(ctx)
                origin = binding.runtime.current_context(work_id)
                if origin.envelope is not ctx.envelope or target.chat_id != binding.chat_id:
                    raise PermissionError("M11_CURRENT_MESSAGE_TARGET_REQUIRED")
                payload["reply_target"] = asdict(target)
                if visible is not None and "code_card" in visible:
                    payload["code_card"] = visible["code_card"]
                if visible is not None and "display_card" in visible:
                    payload["display_card"] = visible["display_card"]
                if visible is not None and "feishu_reaction" in visible:
                    payload["feishu_reaction"] = visible["feishu_reaction"]
            burst_rev = work.get('_burst_status_card_rev')
            card_rev = int(burst_rev) if isinstance(burst_rev, int) and burst_rev >= 1 else revision
            status_object_id = f"work_status_{work_id}" if card_rev <= 1 else f"work_status_{work_id}_r{card_rev}"
            object_id = status_object_id if processing_status else f"work_reply_{work_id}"
            if candidate_card is not None:
                current = controller.issue_candidate_card(ctx, work_id, candidate_card["batch"])
                if current != candidate_card:
                    raise ValueError("CANDIDATE_CARD_STALE")
                object_id = "material-offer-" + digest(current["card_id"])
                payload.update(candidate=current, stop=controller.issue_stop_card(work_id, "WORK"),
                               checkpoint=controller.issue_checkpoint_card(work_id))
                payload_ref = current["card_id"]
                req_id = object_id
            if registered_offer is not None:
                from xcsoa_runtime.channels.feishu.registered_feedback import offer_object, require_offer
                if not registered_reply or visible or candidate_card or processing_status or book_phase:
                    raise PermissionError("REGISTERED_FEEDBACK_ONLY")
                require_offer(controller, ctx, registered_offer)
                fingerprint = digest(registered_offer)
                journal = controller.journal
                path = 'registered_feedback/'+fingerprint+'.json'
                with journal._mutex:
                    if (journal.root/path).exists():
                        journal.bind_artifact(dict(ref=path, sha256=fingerprint))
                    else:
                        journal.artifact(path, registered_offer, bind=True)
                object_id = req_id = offer_object(registered_offer)
                payload_ref = 'feedback-offer:'+fingerprint
                payload['registered_offer'] = registered_offer
            if status_stage is not None:
                from xcsoa_runtime.workspace.adaptive_delivery import registered_status_card
                if not registered_reply or not processing_status or any((answer, candidate_card, registered_offer, book_phase)):
                    raise PermissionError('REGISTERED_PROCESSING_STATUS_REQUIRED')
                status_card = registered_status_card(
                    binding.runtime, self.outbox, ctx, work_id, status_stage,
                    allow_initial_terminal=allow_initial_terminal,
                )
                payload['processing_card'] = status_card
                if status_card.get('operation') != 'CREATE_REPLY':
                    object_id = self._status_update_object_id(work_id, revision, status_stage, work)
            payload_hash = digest(payload)
            runner = getattr(self, "_live01_run", None)
            feedback_window_ms = getattr(getattr(runner, "prepared", None), "feedback_window_ms", None)
            if book_phase is not None:
                from scripts.studio_service_control import BOOK_FEEDBACK_PROMPT, _Live01Run

                if (type(runner) is not _Live01Run or not runner.prepared.book_complete
                        or (book_phase, processing_status, answer) not in (
                            ("PROCESSING", True, "处理中"), ("FEEDBACK", False, BOOK_FEEDBACK_PROMPT))):
                    raise PermissionError("LIVE01_EXACT_BOOK_WORK_REPLY_REQUIRED")
                if processing_status:
                    feedback_window_ms = None
                else:
                    req_id = f"book_feedback_{work_id}_v{revision}"
            feedback_offer = None
            group_feedback = (
                ctx.chat_type == "group"
                and getattr(getattr(self, "intake_callback", None), "group_work_status_feedback", False) is True
                and binding.coordinator is not None
                and getattr(self, "_r3_coordinator", None) is binding.coordinator
            )
            if status_stage is not None:
                req_id = object_id
                payload_ref = 'processing:' + payload_hash
            elif processing_status:
                if (not group_feedback and book_phase != "PROCESSING"
                        or answer != "处理中" or feedback_window_ms is not None):
                    raise PermissionError("GROUP_PROCESSING_STATUS_SCOPE_REQUIRED")
                req_id = f"work_status_{work_id}_v{revision}"
                payload_ref = f"working_{work_id}"
            elif group_feedback and controller.works[work_id]["state"] == "DONE":
                work_ctx = controller._external_contexts.get(work_id)
                if work_ctx is not None:
                    anchor = binding.runtime.sources.reference(work_ctx, work_ctx.envelope.message.message_id)
                    # The shard version advances on unrelated incoming messages.
                    # The terminal target is the original message revision and hash.
                    anchor.pop("source_version")
                    if anchor not in source_bindings:
                        source_bindings = (anchor, *source_bindings)
            if feedback_window_ms is not None and not clarification:
                from xcsoa_runtime.channels.feishu.feishu_reply_transport import FeishuReplyTransport
                from scripts.studio_service_control import _Live01Run
                from xcsoa_runtime.channels.feishu.feishu_ws_transport import WS_BODY_HASH_DOMAIN

                work_ctx = controller._external_contexts.get(work_id)
                if (type(runner) is not _Live01Run or not runner.prepared.private_trial
                        or runner._io_lock is not binding.io_lock or runner.owners.outbox is not self.outbox
                        or (not self.outbox.ordinary_chat_only and book_phase != "FEEDBACK")
                        or type(self.reply_sender) is not FeishuReplyTransport
                        or runner.owners.sender is not self.reply_sender
                        or getattr(self, "_r3_coordinator", None) is not binding.coordinator
                        or work_ctx is None or work_ctx.envelope is not ctx.envelope
                        or ctx.chat_type != "p2p" or ctx.member_id != ctx.principal_id
                        or ctx.audience_ref != binding.chat_id
                        or ctx.envelope.message.payload_hash_domain != WS_BODY_HASH_DOMAIN
                        or controller.works[work_id]["state"] != "DONE"):
                    raise PermissionError("LIVE01_ORIGINAL_CARD_PRODUCER_REQUIRED")
                runner.current(epoch=True)
                source_message = ctx.envelope.message.message_id
                anchor = binding.runtime.sources.reference(work_ctx, source_message)
                if anchor not in source_bindings:
                    source_bindings = (anchor, *source_bindings)
                feedback_offer = dict(
                    schema="R3_WORK_CARD_FEEDBACK_V1", text=answer, work_id=work_id, work_revision=revision,
                    app_id=ctx.binding.app_id, tenant_id=ctx.binding.tenant_id,
                    recipient=ctx.member_id, recipient_binding_id=recipient, audience_ref=ctx.audience_ref,
                    source_message_id=source_message, source_payload_sha256=ctx.envelope.payload_hash,
                    scope_ref=runner.prepared.go["scope_id"], go_sha256=runner.prepared.registered["sha256"],
                    feedback_actions=["解决了", "没解决", "找错了"],
                )
                if book_phase == "FEEDBACK":
                    feedback_offer["book_open_receipt"] = runner._book_open_receipt
                payload_hash = digest(feedback_offer)
                payload_ref = "r3-card-offer:" + payload_hash
                controller.journal.artifact("r3_card_feedback_offers/" + payload_hash + ".json", feedback_offer, bind=True)

            if clarification:
                object_id = f"work_clarification_{work_id}"
            candidate = Intent(
                operation="CAPTURE_REPLY",
                object_id=object_id,
                object_version=1 if status_stage == "received" else revision,
                recipient_binding_id=recipient,
                audience_ref=ctx.audience_ref,
                purpose=ctx.purpose,
                payload_ref=payload_ref,
                payload_hash=payload_hash,
                source_bindings=source_bindings
                or (
                    {
                        "source_ref": "chat-current",
                        "message_ref": work_id,
                        "source_version": 1,
                        "content_sha256": digest({"work_id": work_id}),
                    },
                ),
                policy_version=ctx.policy_version if clarification else 1,
                due_at_ms=due,
                request_id=req_id,
            )
            if book_phase is not None:
                runner.arm_book_auxiliary(book_phase, binding, ctx, work_id, candidate)
            # Re-entry keeps the first persisted due. The lookup is the original M03
            # READ-gated port; the Host never queries action_runs/outbox_records and
            # never rewrites the stored due/payload.
            existing = self.outbox.lookup_reserved_intent(ctx, candidate)
            if existing is not None and (candidate_card is not None or (status_stage is not None or registered_offer is not None) and existing.row['attempt']):
                # A previous offer carries its own issued control nonces. Its delivery is never repeated.
                return dict(status=existing.row["state"], outbox_id=existing.row["outbox_id"],
                            provider_message_id=existing.row.get("provider_message_id"), resent=False)
            if (existing is not None
                    and _reply_intent_equivalent(existing.frozen_intent, candidate,
                                                 due_explicit=due_explicit)):
                intent = existing.frozen_intent
            else:
                intent = candidate
            try:
                reserved = self.outbox.reserve(ctx, intent)
            except ValueError as exc:
                # Exactly one bounded re-read, only for the default-due race where
                # another writer reserved this key between lookup and reserve.
                if due_explicit or str(exc) != "IDEMPOTENCY_PAYLOAD_CONFLICT":
                    raise
                again = self.outbox.lookup_reserved_intent(ctx, candidate)
                if (again is None
                        or not _reply_intent_equivalent(again.frozen_intent, candidate,
                                                        due_explicit=False)):
                    raise
                intent = again.frozen_intent
                reserved = self.outbox.reserve(ctx, intent)
            row = self.outbox.inspect(ctx, reserved["outbox_id"])
            if (row["state"] in ("SENT", "UNKNOWN_DELIVERY", "SUPPRESSED")
                    or ((visible is not None or feedback_offer is not None or processing_status or clarification)
                        and row["attempt"] != 0)
                    or (clarification and row["state"] == "LEASED")):
                return {"status": row["state"], "outbox_id": row["outbox_id"], "resent": False, "row": dict(row)}
            leased = self.outbox.claim(
                ctx,
                row["outbox_id"],
                worker="w10_live_host",
                expected_version=row["version"],
            )
            token = self.outbox.start_attempt(
                ctx,
                leased["outbox_id"],
                worker="w10_live_host",
                fencing_token=leased["fencing_token"],
            )
        def invoke_sender():
            if book_phase is not None:
                receipt = self.reply_sender.send_live01_text(
                    outbox=self.outbox, token=token, authority=binding.coordinator.owner_reply_authority,
                    work_id=work_id, answer=answer, live01_run=runner,
                    feedback_offer=feedback_offer, book_phase=book_phase)
            elif processing_status:
                try:
                    receipt = self.reply_sender(ctx, intent.__dict__, {"work_id": work_id, "answer": answer})
                    if type(receipt) is not ProviderReceipt:
                        raise ValueError("PROVIDER_RECEIPT_REQUIRED")
                    receipt.checked()
                except Exception:  # Provider effect may already exist. Reconcile the original attempt only.
                    receipt = ProviderReceipt("UNKNOWN")
            elif (self.outbox.ordinary_chat_only and ctx.chat_type == "p2p"
                    and self.__dict__.get("_r3_coordinator") is binding.coordinator):
                from xcsoa_runtime.channels.feishu.feishu_reply_transport import FeishuReplyTransport

                if type(self.reply_sender) is FeishuReplyTransport:
                    card_args = {"feedback_offer": feedback_offer} if feedback_offer is not None else {}
                    receipt = self.reply_sender.send_live01_text(
                        outbox=self.outbox, token=token,
                        authority=binding.coordinator.owner_reply_authority,
                        work_id=work_id, answer=answer, live01_run=runner, **card_args)
                else:
                    receipt = self.reply_sender(ctx, intent.__dict__, {"work_id": work_id, "answer": answer})
            else:
                receipt = self.reply_sender(ctx, intent.__dict__, {"work_id": work_id, "answer": answer})
            return receipt
        _maybe_emit_pending_ctx_divider_before_reply(
            self, binding, ctx, processing_status=bool(processing_status or (visible is None and not clarification)))
        try:
            if registered_reply:
                from xcsoa_runtime.channels.feishu.feishu_reply_transport import FeishuReplyTransport
                if not isinstance(self.reply_sender, FeishuReplyTransport):
                    raise ValueError("M11_FEISHU_TRANSPORT_REQUIRED")
                receipt = self.reply_sender.send_registered_text(
                    outbox=self.outbox, token=token, runtime=binding.runtime,
                    work_id=work_id, answer=answer, payload=payload, io_lock=binding.io_lock,
                    **({'clarification': True} if clarification else {}))
            elif visible is None:
                receipt=invoke_sender()
            else:
                # The existing Owner locks order Stop/revocation before adapter
                # entry. Entry is not a transport observation or platform ACK.
                with binding.io_lock,controller.lock, binding.runtime.authority.authorization_fence(ctx,'READ'):
                    self._verify_reply_authority(binding,ctx)
                    self.outbox.enter_visible_result_provider(token,runtime=binding.runtime,
                        work_id=work_id,answer=answer,payload=feedback_offer or
                        dict(work_id=work_id,answer=answer,chat_id=binding.chat_id))
                receipt=invoke_sender()
            if type(receipt) is not ProviderReceipt:raise ValueError('PROVIDER_RECEIPT_REQUIRED')
            receipt.checked()
        except Exception:
            # Once an original attempt exists, an exception cannot prove that
            # the external effect did not happen. Preserve UNKNOWN; no resend.
            receipt=ProviderReceipt('UNKNOWN')
        with binding.io_lock:
            updated = self.outbox.record_result(token, receipt)
        if feedback_offer is not None and updated["state"] == "SENT":
            import time

            runner._card_feedback_binding = binding
            started_ms = (runner._book_feedback_attempt["issued_at_ms"]
                          if book_phase == "FEEDBACK" else runner._transport_now_ms())
            card_window = (
                started_ms,
                time.monotonic() + min(feedback_window_ms / 1000, max(0, runner.remaining())),
                updated["outbox_id"],
            )
            if book_phase == "FEEDBACK":
                with runner._book_feedback_pending_lock:
                    runner._book_feedback_provider_id = updated["provider_message_id"]
                    runner._card_feedback_window = card_window
            else:
                runner._card_feedback_window = card_window
        if book_phase is not None:
            runner._book_reply_inflight = None
        return {
            "status": updated["state"],
            "outbox_id": updated["outbox_id"],
            "provider_message_id": updated.get("provider_message_id"),
            "resent": False,
            "ack_recorded": False,
            "row": dict(updated),
        }

    @staticmethod
    def _terminal_reason(exc: BaseException) -> str:
        text = str(exc).strip()
        return text.split(":", 1)[0] if text else type(exc).__name__

    def _terminal_result_refs(self, work: dict[str, Any], result: dict[str, Any]) -> tuple[str, ...]:
        """Bounded original references the Owner may use to locate outputs."""
        refs: list[str] = []
        output=(result.get('output_durability') or {}).get('output_ref')
        if isinstance(output,dict) and output.get('schema')=='OUTPUT_REF_V1':
            refs.append('output:'+output['output_id'])
        payload = work.get("result")
        if isinstance(payload, dict):
            for ref in payload.get("observation_refs") or ():
                if isinstance(ref, str) and ref:
                    refs.append(ref)
        for key in ("outbox", "attachment_outbox"):
            lane = result.get(key)
            outbox_id = lane.get("outbox_id") if isinstance(lane, dict) else None
            if isinstance(outbox_id, str) and outbox_id:
                refs.append("outbox:" + outbox_id)
        return tuple(dict.fromkeys(refs))[:64]

    @reads_trace_v2
    def _finish_task_from_current_obligations(self, binding, ctx, work, result):
        """Task terminal and listening are separate from M11, Work close and archive."""
        runtime = binding.runtime; c = runtime.controller
        try:
            runtime.require_context(ctx, 'READ')
            task = c.current_task_obligations(work['id'])
            if task is None:
                return dict(status='PENDING_OWNER', reason='CURRENT_TASK_OBLIGATIONS_REQUIRED', work_closed=False)
            completion = c.completion_view(work['id'])
            if work['state'] != 'DONE' or completion is None or completion['status'] != 'SATISFIED':
                return dict(status='PENDING_OWNER', reason='CURRENT_TASK_BUSINESS_TERMINAL_REQUIRED', work_closed=False)
            row = runtime.finish_task(work['id'], expected_revision=work['revision'])
            return dict(status='TASK_TERMINAL', outcome=row['outcome'], event_ref=row['event_id'],
                task_ref=row['task_ref'], listener=c.work_listener_view(work['id']), work_closed=False)
        except (ValueError, PermissionError, OSError, sqlite3.Error) as exc:
            reason = self._terminal_reason(exc)
            if isinstance(work, dict):
                work['hold_reason'] = reason
            return dict(status='HOLD', reason=reason, work_closed=False)

    @reads_trace_v2
    def _finish_work_from_owner_receipt(
        self,
        binding: ScopeRuntimeBinding,
        ctx: AuthContext,
        work: dict[str, Any],
        result: dict[str, Any],
    ) -> dict[str, Any]:
        """Close one frozen Work only through the original business Owner.

        Output is not acceptance: without an explicitly bound provider, a
        provider that returns ``None``, or a receipt that does not bind this
        exact work/revision/outcome, the Work stays PENDING_OWNER/HOLD and its
        lifecycle is untouched. A Work the original trace already closed is
        only read back (ALREADY_CLOSED) - the terminal identity is never
        rewritten and no already-sent reply is undone or retried. The close
        itself goes through ``RuntimeAssembly.finish_episode``; the Controller
        and trace bridge are never called directly.
        """
        runtime = binding.runtime
        runtime.require_schema()
        controller = runtime.controller
        # The legacy explicit Work-close API cannot reinterpret a finite Task
        # terminal as authority to close its Work. P072/P094/P095 remain later.
        if (isinstance(work, dict) and work.get('id') in controller.works
                and controller.current_task_obligations(work['id']) is not None):
            return self._finish_task_from_current_obligations(binding, ctx, work, result)
        trace = getattr(controller, "work_trace_bridge", None)
        work_id = (work.get("id") if isinstance(work, dict) else None) or (
            result.get("work_id") if isinstance(result, dict) else None)
        revision = work.get("revision") if isinstance(work, dict) else None
        if type(work_id) is not str or not work_id:
            return dict(work_id=work_id, work_revision=revision, status="HOLD",
                        reason="WORK_ID_REQUIRED")
        if type(revision) is not int or revision < 1:
            return dict(work_id=work_id, work_revision=revision, status="HOLD",
                        reason="WORK_REVISION_REQUIRED")
        base = dict(work_id=work_id, work_revision=revision)
        if trace is None:
            return dict(base, status="HOLD", reason="EXPLICIT_WORK_TRACE_REQUIRED")
        if trace.is_closed(work_id):
            try:
                record = runtime.work_store.read_work(
                    work_id, authorize=trace.authorize_work)
            except Exception as exc:  # noqa: BLE001 - original hold is the answer
                return dict(base, status="HOLD", reason=self._terminal_reason(exc))
            closed = (record or {}).get("work") or {}
            return dict(base, status="ALREADY_CLOSED", outcome=closed.get("outcome"),
                        reason="ORIGINAL_WORK_ALREADY_CLOSED",
                        owner_receipt_ref=None, owner_receipt_sha256=None)
        if work["state"] not in TERMINAL_WORK_STATES:
            return dict(base, status="PENDING_OWNER", reason="WORK_NOT_TERMINAL")
        provider = getattr(binding, "terminal_outcome_provider", None)
        if not callable(provider):
            return dict(base, status="PENDING_OWNER",
                        reason="NO_TERMINAL_OUTCOME_PROVIDER")
        try:
            decided = provider(
                ctx,
                work_id=work_id,
                work_revision=revision,
                result_refs=self._terminal_result_refs(work, result),
            )
        except Exception as exc:  # noqa: BLE001 - deny/hold, never retry
            return dict(base, status="HOLD", reason=self._terminal_reason(exc))
        if decided is None:
            return dict(base, status="PENDING_OWNER",
                        reason="OWNER_TERMINAL_RECEIPT_ABSENT")
        if type(decided) is not TerminalOutcomeV1:
            return dict(base, status="HOLD", reason="ORIGINAL_TERMINAL_OUTCOME_REQUIRED")
        if (decided.work_id != work_id or type(decided.work_revision) is not int
                or decided.work_revision != revision):
            return dict(base, status="HOLD", reason="TERMINAL_OUTCOME_BINDING_MISMATCH")
        if decided.outcome not in TERMINAL_OUTCOMES:
            return dict(base, status="HOLD", reason="GOAL_OUTCOME_REQUIRED")
        if type(decided.reason_ref) is not str or not decided.reason_ref.strip():
            return dict(base, status="HOLD", reason="EXPLICIT_HOST_OUTCOME_REQUIRED")
        if type(decided.owner_receipt) is not dict or not decided.owner_receipt:
            return dict(base, status="HOLD", reason="ORIGINAL_OWNER_RECEIPT_REQUIRED")
        if (decided.owner_receipt.get("work_id") != work_id
                or decided.owner_receipt.get("work_revision") != revision
                or decided.owner_receipt.get("outcome") != decided.outcome):
            return dict(base, status="HOLD", reason="EXACT_HOST_RECEIPT_BINDING_REQUIRED")
        if (type(decided.gaps) is not tuple
                or type(decided.external_unknown_refs) is not tuple):
            return dict(base, status="HOLD", reason="ORIGINAL_TERMINAL_OUTCOME_REQUIRED")
        try:
            runtime.finish_episode(
                work_id,
                expected_revision=revision,
                outcome=decided.outcome,
                reason_ref=decided.reason_ref,
                owner_receipt=decided.owner_receipt,
                gaps=decided.gaps,
                external_unknown_refs=decided.external_unknown_refs,
            )
        except Exception as exc:  # noqa: BLE001 - preserve the original receipt/hold
            return dict(base, status="HOLD", reason=self._terminal_reason(exc))
        row = next((r for r in reversed(controller.journal.committed_work_events(work_id))
                    if r.get("kind") == "host_episode_outcome_verified"
                    and r.get("work_id") == work_id), None)
        receipt_ref = row.get("receipt") if isinstance(row, dict) else None
        return dict(base, status="CLOSED", outcome=decided.outcome,
                    reason=None, reason_ref=decided.reason_ref,
                    owner_receipt_ref=(receipt_ref or {}).get("ref"),
                    owner_receipt_sha256=(receipt_ref or {}).get("sha256"))

    def require_background_owner(self, runtime):
        from threading import current_thread
        if (runtime._schema_host is not self or current_thread() is not runtime._resource_thread
                or getattr(runtime, '_background_running', False)
                or runtime.controller.execution_loop._attempt is not None):
            raise ValueError('BACKGROUND_SCOPE_RESOURCE_OWNER_REQUIRED')

    def dispatch_background(self, scope, *, ctx, control, job_id, lifecycle, stop):
        """Run one configured restricted job on the bound SQLite resource owner."""
        from xcsoa_runtime.tessera.execution_loop import require_background_consumers_ready
        runtime = self._bindings[scope].runtime
        self.require_background_owner(runtime)
        runtime._background_running = True
        try:
            require_background_consumers_ready(runtime)
            identity = runtime.issue_background(ctx, control=control, job_id=job_id)
            return runtime.controller.execution_loop.run_background(runtime, identity, lifecycle=lifecycle, stop=stop)
        finally:
            runtime._background_running = False

    def prepare_native_attempt_lease(self, scope, work_id, *, lifecycle, profile_expectation):
        """Attach the existing resource owner to the running original attempt.

        This candidate seam cannot run ahead of H07, mint GO/queue authority,
        re-create an attempt, or silently prepare a model outside the Loop.
        """
        from xcsoa_runtime.tessera.execution_loop import _current_attempt
        from xcsoa_runtime.model_provider.provider_health import NativeLifecycle,require_provider_port
        from xcsoa_runtime.model_provider.p3_model_admission import P3NativeProvider
        binding=self._bindings[scope];runtime=binding.runtime;c=runtime.controller
        active=_current_attempt.get()
        if (type(lifecycle) is not NativeLifecycle or active is None
                or active[0] is not c.execution_loop or active[1] is not c.execution_loop._attempt
                or active[1].work_id!=work_id):
            raise ValueError('ORIGINAL_RUNNING_ATTEMPT_REQUIRED')
        attempt=active[1]
        with c.lock:
            w=c.works[work_id];provider=c.provider
            def current():
                c.check_execution_authority();runtime.sources.require(c._context_for(w))
                if (c.works.get(work_id) is not w or w['revision']!=attempt.revision
                        or c.tokens.get(work_id) is not attempt.cancel or attempt.cancel.is_set()
                        or c.provider is not provider or w.get('input_pending')):
                    raise ValueError('MODEL_LEASE_WORK_STALE')
            current()
            if not isinstance(provider, P3NativeProvider):raise ValueError('ORIGINAL_P3_RESOURCE_CONSUMER_REQUIRED')
            require_provider_port(provider,context_projection=True,trace=True)
        _exp_dl = getattr(profile_expectation, 'absolute_deadline', None)
        _lease_wait = (
            max(0.0, min(120.0, float(_exp_dl) - time.time()))
            if _exp_dl is not None else 30.0
        )
        lease=lifecycle.acquire_ready_lease(
            attempt_ref=attempt.call,
            profile_expectation=profile_expectation,
            wait_seconds=_lease_wait,
            stop_event=attempt.cancel,
        )
        with c.lock:
            current()
            require_provider_port(provider,context_projection=True,trace=True)
            provider.bind_ready_lease(lifecycle,lease,attempt_ref=attempt.call,profile_expectation=profile_expectation)
        return lease

    def attach_v1034_state_triggers_and_vault(self, *, state_triggers_store: Any = None, observation_memory: Any = None, l4_skill_port: Any = None, person_vault_ltm: Any = None) -> None:
        """Optional zero-regression attachment for v1.0.34.0 state triggers, ObservationMemory, L4 Skill port, and PersonVaultLTM."""
        self._v1034_state_triggers_store = state_triggers_store
        self._v1034_observation_memory = observation_memory
        self._v1034_l4_skill_port = l4_skill_port
        self._v1034_person_vault_ltm = person_vault_ltm

    def _emit_v1034_work_hook(self, scope: RuntimeScope, work_id: str, active_ctx: Any) -> None:
        """Zero-branch-in-dispatch_work delegate emitting optional v1.0.34.0 work dispatch notifications."""
        from xcsoa_runtime.tessera.plugin_bus import GLOBAL_PLUGIN_REGISTRY
        GLOBAL_PLUGIN_REGISTRY.emit_hook("v1034.work_dispatched", scope=scope, work_id=work_id, ctx=active_ctx)

    @reads_trace_v2
    def dispatch_work(
        self,
        scope: RuntimeScope,
        work_id: str,
        *,
        ctx: Optional[AuthContext] = None,
        deliver_reply: bool = True,
        deliver_clarification: bool = False,
        history_offer=None,
        include_scope_summaries: bool = True,
        reply_request_id: Optional[str] = None,
        source_bindings: Optional[tuple[dict[str, Any], ...]] = None,
        attachment_spec: Optional[dict[str, Any]] = None,
        ack_proof: Optional[dict[str, Any]] = None,
        required_schema: Optional[str] = None,
        entry_mode: str = 'EXPLICIT',
        single_call: bool = False,
        resume_ref: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Drive one admitted WORK through the single ExecutionLoop + M11 Outbox."""
        # The 1B cache binding is decided before the Work is driven: a missing
        # host cache/domain is a HOLD here, never a silent FIXED_ORIGINAL or an
        # upload that only discovers the gap afterwards.
        require_user_outbound()
        binding = self._bindings[scope]
        try:
            _req_schema_fn = getattr(binding.runtime, "require_schema", None)
            if callable(_req_schema_fn):
                _req_schema_fn(required_schema)
            elif required_schema is not None:
                raise UnsupportedSchema(f"SCHEMA_UNSUPPORTED:{required_schema}")
        except UnsupportedSchema as exc:
            return {"status": "REJECTED", "reason": str(exc), "work_id": work_id, "model_calls": 0}
        cache_plan = self._attachment_cache_plan(attachment_spec)
        if cache_plan["hold"] is not None:
            return dict(cache_plan["hold"], work_id=work_id)
        if not binding.busy_lock.acquire(blocking=False):
            controller = binding.runtime.controller
            enabled = getattr(controller, '_next_call_enabled', None)
            if callable(enabled) and enabled():
                # Reuse the actual Loop Owner inbox: a foreign thread must not
                # touch the Owner's SQLite sources or manufacture an enqueue ACK.
                def defer():
                    with binding.io_lock:
                        active_ctx = ctx or binding.context_provider()
                        binding.runtime.require_context(active_ctx, 'READ')
                        prior_ctx = binding.runtime.sources.context()
                        try:
                            binding.runtime.sources.set_context(active_ctx)
                            return controller.defer_call_request(work_id, entry_mode=entry_mode)
                        finally:
                            binding.runtime.sources.set_context(prior_ctx)
                offered = controller.execution_loop.offer_to_owner(defer)
                if offered is None and threading.current_thread() is not binding.runtime._resource_thread:
                    # Between Host lock acquisition and Loop entry, no Owner
                    # inbox can execute this operation. Do not move its SQLite
                    # connections to the foreign caller or acknowledge enqueue.
                    return dict(status='HOLD', reason='ORIGINAL_SCOPE_OWNER_REQUIRED',
                                work_id=work_id, model_calls=0, request_remains_admitted=True)
                try:
                    return defer() if offered is None else offered.result()
                except (ValueError, PermissionError) as exc:
                    return dict(status='HOLD', reason=self._terminal_reason(exc), work_id=work_id, model_calls=0)
            return {"status": "SCOPE_BUSY_DEFERRED", "work_id": work_id, "model_calls": 0}
        try:
            with binding.io_lock:
                # Recheck after waiting for the scope lock, before entering the Loop.
                try:
                    _req_schema_fn2 = getattr(binding.runtime, "require_schema", None)
                    if callable(_req_schema_fn2):
                        _req_schema_fn2(required_schema)
                    elif required_schema is not None:
                        raise UnsupportedSchema(f"SCHEMA_UNSUPPORTED:{required_schema}")
                except UnsupportedSchema as exc:
                    return {"status": "REJECTED", "reason": str(exc), "work_id": work_id, "model_calls": 0}
                active_ctx = ctx or binding.context_provider()
                reply_ctx = self._verify_reply_authority(binding, active_ctx)
                # Refresh the source context before driving the ExecutionLoop.
                binding.runtime.sources.set_context(active_ctx)
                self._emit_v1034_work_hook(scope, work_id, active_ctx)
                controller = binding.runtime.controller
                _works_map = getattr(controller, "works", None)
                work_at_entry = _works_map.get(work_id) if isinstance(_works_map, dict) else None
                metadata_first = (
                    work_at_entry is not None
                    and callable(getattr(controller, "_estimate_scope", None))
                    and controller._estimate_scope(work_at_entry)
                )
                # Verified F0 rows serve the requested report and the optional
                # reply-source fallback. The registered product supplies its
                # exact source and has no consumer for that report.
                need_summaries = include_scope_summaries or not source_bindings
                summaries = (self.read_scope_summaries(scope, ctx=active_ctx)
                             if need_summaries and not metadata_first else ())
                if controller.execution_loop.is_running:
                    return {"status": "EXECUTION_LOOP_BUSY", "work_id": work_id, "model_calls": 0}

                work_ctx = controller._external_contexts.get(work_id)
                if work_ctx is not None:
                    binding.runtime.sources.set_context(work_ctx)
                parent = (_works_map.get(work_at_entry.get('parent'))
                          if single_call and work_at_entry is not None and isinstance(_works_map, dict) else None)
                parent_revision = parent['revision'] if parent is not None else None
            enabled = getattr(controller, '_next_call_enabled', None)
            advance = controller.step if single_call else controller.drive
            before = (work_at_entry['revision'], work_at_entry['model_calls']) if single_call else None
            negotiated = callable(enabled) and enabled()
            if resume_ref is not None and (not single_call or not negotiated):
                raise ValueError('NEXT_CALL_ACCEPTED_REFERENCE_STALE')
            options = {'entry_mode': entry_mode} if negotiated else {}
            if resume_ref is not None:
                options['accepted_ref'] = resume_ref
            work = advance(work_id, **options)
            merged = work['id'] != work_id
            if not single_call and work_at_entry is not None and work_at_entry.get('state') == 'MERGED':
                # The child's accepted call ends at the merge. Any reply to the
                # supplement must acquire the parent's current revision and grant.
                return dict(status='MERGED', work_id=work_id, resumed_work_id=work_at_entry['parent'])
            if (single_call and work['state'] in ('NEW', 'READY') and not work.get('input_pending')
                    and (merged or before != (work['revision'], work['model_calls']))):
                with binding.io_lock:
                    # The Loop can return a different Work after committing an input merge.
                    # Continue only that exact parent under the original child's authenticated input.
                    if merged and (work is not parent or controller.works.get(work['id']) is not work
                            or controller.works.get(work_id) is not work_at_entry
                            or work_at_entry['state'] != 'MERGED' or work_at_entry['parent'] != work['id']
                            or work['revision'] != parent_revision + 1 or controller.focus != work['id']
                            or work_ctx is None or active_ctx is not work_ctx
                            or controller._external_contexts.get(work['id']) is not work_ctx
                            or controller._external_contexts.get(work_id) is not work_ctx
                            or controller.tokens[work['id']].is_set()):
                        return dict(status='HOLD', work_id=work_id, reason='HOST_CALL_MERGED_CONTINUATION_STALE')
                    accepted = controller.current_next_call(work['id']) if negotiated else None
                    if accepted and accepted['bound'] is not None and work.get('protocol_repair_ref'):
                        # The failed call has already been consumed. Only the original Loop
                        # may issue its distinct successor from the durable repair grant.
                        accepted = None
                result = dict(status='CALL_YIELDED', work_id=work['id'], work_revision=work['revision'],
                              model_calls=work['model_calls'],
                              accepted_ref=accepted['reference'] if accepted else None)
                if merged:
                    result['merged_from_work_id'] = work_id
                return result
            result: dict[str, Any] = {
                "status": work["state"],
                "work_id": work_id,
                "work_revision": work["revision"],
                "answer": (work.get("result") or {}).get("answer") if isinstance(work.get("result"), dict) else None,
                "scope_summaries_seen": [s.summary_id for s in summaries],
                "outbox": None,
                "attachment_outbox": None,
                "shadow_event": None,
                "episode_outcome": None,
            }
            output_owner=getattr(getattr(binding.runtime,'work_store',None),'output_records',None)
            if work['state']=='DONE' and output_owner is not None:
                try:
                    with binding.io_lock:
                        result['output_durability']=controller.work_trace_bridge.persist_visible_output(work)
                except (ValueError,OSError,sqlite3.Error) as exc:
                    work['hold_reason'] = 'OUTPUT_DURABILITY_PENDING'
                    result.update(status='HOLD',reason='OUTPUT_DURABILITY_PENDING',
                                  output_error=self._terminal_reason(exc))
                    return result
            prepared_historical = None
            registered = getattr(binding.runtime.sources, 'registered_assets', None)
            if registered is not None and not any(
                    row.get('output_type') == 'ResourceSelectionV1' for row in work.get('observations', ())):
                registered = None
            selected_here = False
            if (work["state"] == "DONE" and attachment_spec is None
                    and (self.resource_selection is not None or registered is not None)):
                # Resolve the Work's own selection before either M11 path.
                attachment_spec, selection_hold = self._selection_attachment(
                    work_ctx or active_ctx, work, dispatch_ctx=active_ctx, registered=registered)
                selected_here = attachment_spec is not None
                if selection_hold is not None:
                    result["attachment_hold"] = selection_hold
                    if registered is not None:
                        result.update(status="HOLD", reason=selection_hold["reason"])
                        return result
                elif attachment_spec is not None:
                    prepared_historical = attachment_spec.pop("prepared_historical", None)
                    cache_plan = self._attachment_cache_plan(attachment_spec)
                    if cache_plan["hold"] is not None:
                        result["attachment_hold"] = dict(
                            cache_plan["hold"], work_id=work_id,
                            selection=attachment_spec.get("selection"))
                        result["attachment_cache"] = cache_plan["facts"]
                        attachment_spec = None

            _read_m11_fn = getattr(binding.runtime, 'read_m11_visible_result', None)
            if work['state']=='DONE' and ((deliver_reply and self.reply_sender is not None) or attachment_spec is not None):
                try:
                    if callable(_read_m11_fn):
                        published=_read_m11_fn(work_ctx or active_ctx,work_id)
                        if result['answer']!=published['body']:
                            raise ValueError('M11_EXACT_VISIBLE_BODY_REQUIRED')
                        result['accepted_visible_result']={k:v for k,v in published.items() if k!='body'}
                        if attachment_spec is not None and not selected_here:
                            # An accepted text body cannot authorize a separately
                            # caller-selected upload. Its original domain must
                            # provide a finite accepted attachment binding first.
                            raise ValueError('M11_ATTACHMENT_ACCEPTANCE_BINDING_REQUIRED')
                except (ValueError,PermissionError,OSError,sqlite3.Error) as exc:
                    reason = self._terminal_reason(exc)
                    work['hold_reason'] = reason
                    result.update(status='HOLD',reason=reason,answer=None)
                    result.pop('accepted_visible_result',None)
                    _early_resumed = _drain_private_supplements_for_work(self, binding, active_ctx, work_id, work, force_now=True)
                    if _early_resumed:
                        result['resumed_sealed_jobs'] = _early_resumed
                    return result

            withhold_for_supplement = False
            if (work["state"] == "DONE" and deliver_reply and self.reply_sender is not None
                    and attachment_spec is None and "attachment_hold" not in result
                    and self._has_pending_private_supplements(binding, active_ctx, work)):
                withhold_for_supplement = True
                result["withheld_for_supplement"] = True
                with binding.io_lock:
                    cur_rev = int(work.get("revision", 1))
                    withheld_list = work.setdefault("_withheld_revisions", [])
                    if cur_rev not in withheld_list:
                        withheld_list.append(cur_rev)
                    if getattr(binding.runtime, "_burst_grey_card_handoff", False):
                        work.pop("_burst_status_card_rev", None)
                    else:
                        work.setdefault("_burst_status_card_rev", cur_rev)
                    drafts = work.setdefault("_withheld_draft_texts", {})
                    drafts[str(cur_rev)] = str(result.get("answer") or "")

            if (work["state"] == "DONE" and deliver_reply and self.reply_sender is not None
                    and "attachment_hold" not in result and not withhold_for_supplement):
                with binding.io_lock:
                    reply_ctx = self._verify_reply_authority(binding, active_ctx)
                if metadata_first and not source_bindings:
                    with binding.io_lock:
                        sources = binding.runtime.sources
                        previous_ctx = sources.context()
                        try:
                            # The borrowed L1 shard authorizer follows the active Source context.
                            sources.set_context(active_ctx)
                            summaries = self.read_scope_summaries(scope, ctx=active_ctx)
                        finally:
                            sources.set_context(previous_ctx)
                    result['scope_summaries_seen'] = [s.summary_id for s in summaries]
                sb = source_bindings or tuple(
                    dict(ref)
                    for s in summaries
                    for ref in s.source_refs
                    if "source_version" in ref or "message_revision" in ref
                )
                reply_outbox = self._dispatch_reply_outbox(
                    binding,
                    reply_ctx,
                    work_id=work_id,
                    answer=str(result["answer"] or ""),
                    source_bindings=sb,
                    request_id=reply_request_id,
                )
                result["outbox"] = reply_outbox
                _fast_patch_done_after_visible_reply(
                    self, binding, active_ctx, controller, work, work_id, attachment_spec, reply_outbox,
                )
                if ack_proof is not None:
                    # Matching a caller-supplied message id does not establish
                    # platform delivery or an authenticated recipient response.
                    # Those facts retain the original ACK Owner entry point.
                    reply_outbox['ack_proof_status']='ORIGINAL_ACK_OWNER_REQUIRED'
                    reply_outbox['ack_recorded']=False

            decisions = work.get('decision_history')
            provenance = work.get('decision_provenance')
            if (deliver_clarification and deliver_reply and self.reply_sender is not None and work['state'] == 'PAUSED'
                    and work.get('wait_reason') in (None, 'CLARIFY') and decisions and decisions[-1]['kind'] == 'clarify'
                    and provenance and provenance[-1]['revision'] == work['revision']):
                with binding.io_lock:
                    reply_ctx = self._verify_reply_authority(binding, active_ctx)
                # A routed history probe already owns its consent UI and callback.
                # Only a plain clarification falls through to the text reply.
                offer = history_offer(binding, work_id, 'history_confirmation') if history_offer else None
                if offer is None:
                    offer = self._dispatch_reply_outbox(
                        binding, reply_ctx, work_id=work_id, answer=None, source_bindings=(),
                        request_id=reply_request_id, clarification=True)
                result['outbox'] = offer

            if work["state"] == "DONE" and attachment_spec is not None:
                lane = attachment_spec["lane"]
                from integration.business_b.media_cache import CacheWorkAdmission, cache_policy_bound
                from xcsoa_runtime.artifacts.current_artifact_read import CurrentArtifactReader

                if lane == "1A":
                    reader = attachment_spec["reader"]
                    cache_args = {}
                    if (type(reader) is CurrentArtifactReader and reader._source_byte_cache is not None
                            and cache_policy_bound(reader)):
                        cache_args["cache_work"] = CacheWorkAdmission(
                            binding.runtime, work_id, work["revision"], active_ctx)
                    if attachment_spec.get("asset_id") is not None:
                        # The model already chose this exact asset; the
                        # catalogue must not be re-queried and no ranking
                        # may replace the selection.
                        prepared = self.resource_delivery.prepare_selected_studio_asset(
                            active_ctx,
                            attachment_spec["asset_id"],
                            attachment_spec["expected_version"],
                            catalog=attachment_spec["catalog"],
                            reader=reader,
                            guard=attachment_spec["guard"],
                            attachment_adapter=attachment_spec["attachment_adapter"],
                            ack_verifier=attachment_spec.get("ack_verifier"),
                            **cache_args,
                        )
                    else:
                        prepared = self.resource_delivery.prepare_studio_asset(
                            active_ctx,
                            attachment_spec["query"],
                            catalog=attachment_spec["catalog"],
                            reader=reader,
                            guard=attachment_spec["guard"],
                            attachment_adapter=attachment_spec["attachment_adapter"],
                            ack_verifier=attachment_spec.get("ack_verifier"),
                            **cache_args,
                        )
                elif lane == "1B":
                    prepared = prepared_historical
                    if prepared is None:
                        cache = cache_plan["cache"]
                        cache_args = {}
                        if cache is not None and cache_policy_bound(cache):
                            cache_args = dict(
                                cache_work=CacheWorkAdmission(binding.runtime, work_id, work["revision"], active_ctx),
                                reference_domain=self.cache_reference_domain,
                            )
                        prepared = self.resource_delivery.prepare_thread_resource(
                            active_ctx,
                            delivery=attachment_spec["delivery"],
                            selected=attachment_spec["selected"],
                            thread=attachment_spec["thread"],
                            source_context=attachment_spec.get("source_context"),
                            cache=cache,
                            **cache_args,
                        )
                else:
                    raise ValueError("UNSUPPORTED_ATTACHMENT_LANE")
                reserved_att = attachment_spec.get("reserved")
                if reserved_att is None and callable(attachment_spec.get("prepare_upload")):
                    due_att = attachment_spec.get("due_at_ms", self.clock_ms())
                    reserved_att = prepared.reserve(
                        self.outbox,
                        active_ctx,
                        request_id=attachment_spec.get("request_id"),
                        due_at_ms=due_att,
                    )
                    step = self.outbox.attachment(active_ctx, reserved_att["outbox_id"])
                    attachment_spec["prepare_upload"](prepared, reserved_att, step)
                att_res = self.resource_delivery.deliver(
                    active_ctx,
                    prepared,
                    worker=attachment_spec.get("worker", "w10_live_host"),
                    request_id=attachment_spec.get("request_id"),
                    due_at_ms=attachment_spec.get("due_at_ms", self.clock_ms()),
                    reserved=reserved_att,
                )
                usage = attachment_spec.get("usage_writer")
                if usage is not None and att_res.get("outbox_id"):
                    try:
                        facts = map_resource_events(
                            self.resource_delivery, active_ctx, prepared,
                            att_res["outbox_id"])
                        att_res["usage_events"] = usage.record_delivery(
                            prepared=prepared, facts=facts)
                    except Exception as exc:
                        # The upload/send already happened. Record the
                        # observation failure; never rewrite the delivery
                        # fact or invent an ACK.
                        att_res["usage_error"] = (
                            type(exc).__name__ + ":" + str(exc))
                result["attachment_cache"] = cache_plan["facts"]
                result["attachment_outbox"] = att_res
                runner = getattr(self, "_live01_run", None)
                if (lane == "1A" and att_res.get("outbox_state") == "SENT"
                        and getattr(getattr(runner, "prepared", None), "book_open", None) is not None):
                    from scripts.studio_service_control import _Live01Run

                    if type(runner) is not _Live01Run:
                        raise PermissionError("LIVE01_ORIGINAL_BOOK_ACK_CANDIDATE_REQUIRED")
                    runner.bind_book_ack_candidate(active_ctx, work, prepared, att_res, usage, self.resource_delivery)

                if registered is not None and att_res.get("outbox_state") != "SENT":
                    result.update(status="HOLD", reason=att_res.get("outbox_state") or "ATTACHMENT_PENDING")
                    return result

            # P040: normal Task return commits only TaskOutcome and the derived
            # Work listening anchor. The prior automatic Work-close/summary
            # transition is not a legal consumer of cognitive Task completion.
            with binding.io_lock:
                if hasattr(binding.runtime, 'require_context'):
                    result['task_outcome'] = self._finish_task_from_current_obligations(
                        binding, work_ctx or active_ctx, work, result)
            result['episode_outcome'] = dict(status='WORK_REMAINS_OPEN',
                reason='TASK_TERMINAL_IS_NOT_WORK_CLOSE', work_closed=False)
            _record_emoji_memo_highlight_on_done(binding, work_ctx or active_ctx, work, self.clock_ms())
            resumed_jobs = _drain_private_supplements_for_work(
                self, binding, active_ctx, work_id, work, force_now=withhold_for_supplement,
            )
            resumed_by_work = {j[0]: j for j in resumed_jobs}
            if resumed_jobs:
                result['resumed_sealed_jobs'] = resumed_jobs
                if withhold_for_supplement and work_id in resumed_by_work:
                    status_cb = getattr(controller, 'processing_status', None)
                    try:
                        if getattr(binding.runtime, '_burst_grey_card_handoff', False):
                            if callable(status_cb):
                                status_cb(work_id, 'received')
                            elif getattr(binding.runtime.authority, 'has_registered_replies', False):
                                self.publish_processing_status(binding, work_id, 'received')
                        if callable(status_cb):
                            status_cb(work_id, 'merging_supplement')
                        elif getattr(binding.runtime.authority, 'has_registered_replies', False):
                            self.publish_processing_status(binding, work_id, 'merging_supplement')
                    except Exception:
                        pass
            elif (withhold_for_supplement and work["state"] == "DONE" and deliver_reply
                  and self.reply_sender is not None and "attachment_hold" not in result):
                # Fail-safe: if a detected pending batch could not be sealed/resumed
                # (e.g. concurrently claimed), never strand the user without a reply.
                withhold_for_supplement = False
                result["withheld_for_supplement"] = False
                with binding.io_lock:
                    reply_ctx = self._verify_reply_authority(binding, active_ctx)
                    if isinstance(work.get("_withheld_revisions"), list) and work["revision"] in work["_withheld_revisions"]:
                        work["_withheld_revisions"].remove(work["revision"])
                if metadata_first and not source_bindings:
                    with binding.io_lock:
                        sources = binding.runtime.sources
                        previous_ctx = sources.context()
                        try:
                            sources.set_context(active_ctx)
                            summaries = self.read_scope_summaries(scope, ctx=active_ctx)
                        finally:
                            sources.set_context(previous_ctx)
                    result['scope_summaries_seen'] = [s.summary_id for s in summaries]
                sb = source_bindings or tuple(
                    dict(ref)
                    for s in summaries
                    for ref in s.source_refs
                    if "source_version" in ref or "message_revision" in ref
                )
                reply_outbox = self._dispatch_reply_outbox(
                    binding,
                    reply_ctx,
                    work_id=work_id,
                    answer=str(result["answer"] or ""),
                    source_bindings=sb,
                    request_id=reply_request_id,
                )
                result["outbox"] = reply_outbox
            if not withhold_for_supplement and work["state"] == "DONE":
                _cleanup_done_supplement_state_if_no_pending_files(binding, work, work_id)

            trace_row = {
                "work_id": work_id,
                "work_revision": work["revision"],
                "scope": list(scope.key),
                "chat_id": binding.chat_id,
                "member_id": binding.member_id,
                "summaries": [s.summary_id for s in summaries],
                "outbox_id": (result["outbox"] or {}).get("outbox_id"),
                "attachment_outbox_id": ((result["attachment_outbox"] or {}).get("row") or {}).get("outbox_id")
                or (result["attachment_outbox"] or {}).get("outbox_id"),
                "work_meta": binding.work_metadata.get(work_id),
            }
            self.traces.append(trace_row)
            if self.shadow_observer is not None:
                result["shadow_event"] = self.shadow_observer(trace_row)
            return result
        finally:
            binding.busy_lock.release()

    def _has_pending_private_supplements(
        self,
        binding: ScopeRuntimeBinding,
        active_ctx: AuthContext,
        work: dict[str, Any],
    ) -> bool:
        if not getattr(binding.runtime, "_unified_1work_ncontexts", False):
            return False
        if getattr(active_ctx, "chat_type", None) != "p2p":
            return False
        sealed_checker = getattr(binding.runtime, "has_queued_sealed_supplements", None)
        if (callable(sealed_checker) and sealed_checker(work["id"])) or work.get("_queued_sealed_supplements"):
            return True
        direct_checker = getattr(binding.runtime, "has_queued_direct_supplements", None)
        if callable(direct_checker) and direct_checker(work["id"]):
            return True
        checker = getattr(binding.runtime, "has_pending_private_supplements", None)
        if not callable(checker):
            return False
        try:
            with binding.io_lock:
                return bool(checker(active_ctx, work["id"]))
        except Exception:
            return False

    def submit_typed_stop(self, scope: RuntimeScope, envelope) -> dict[str, Any]:
        """Use the same scope/Owner event pump; no dispatch lock or model agreement."""
        binding=self._bindings[scope]
        def accept():
            with binding.io_lock:
                return binding.runtime.submit_typed_stop(envelope)
        offered=binding.runtime.controller.execution_loop.offer_to_owner(accept)
        return accept() if offered is None else offered.result()

    @reads_trace_v2
    def submit_supplement(
        self,
        scope: RuntimeScope,
        *,
        ctx: AuthContext,
        source_receipt: Any,
        target_work_id: str,
        expected_input_revision: int,
    ) -> dict[str, Any]:
        """Submit a committed supplement onto an active WORK via the single RuntimeAssembly."""
        binding = self._bindings[scope]
        def submit():
            with binding.io_lock:
                binding.runtime.require_schema(read_only=True)
                self._verify_reply_authority(binding, ctx)
                binding.runtime.sources.set_context(ctx)
                tref = ctx.envelope.message.thread_id or ctx.envelope.message.message_id
                if tref:
                    binding.seen_threads.add(tref)
                res = binding.runtime.submit_committed(
                    ctx,
                    source_receipt=source_receipt,
                    target_work_id=target_work_id,
                    expected_input_revision=expected_input_revision,
                    action="supplement",
                )
                if binding.preprocessing_binding is not None and not binding.runtime.controller.journal._has_ingress:
                    binding.preprocessing_binding.notify_committed()
                return dict(res, model_calls=0, outbox_dispatched=False)
        offered = binding.runtime.controller.execution_loop.offer_to_owner(submit)
        return submit() if offered is None else offered.result()


# Original Host reader identities captured after class creation, avoiding the
# RuntimeAssembly/Host import cycle while rejecting replaced methods and code.
_CALL_CLAIM_HOST_READERS = (
    LivePipelineHost.dispatch_work, LivePipelineHost._on_work_admitted)

_PLAN_CONTROL_HOST_READERS=(LivePipelineHost.submit_typed_stop,)
