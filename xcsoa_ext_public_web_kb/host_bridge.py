"""WO-07 & WO-08/WO-11: Zero-pollution Host Bridge (RegisteredPublicWebKnowledgePort + PublicWebTurnDecorator).

Strictly adheres to Stage-A 0-diff isolation, avoids WEB-TRAP-01..05, and implements V2.3.1 upgrades:
- SEC-01: guarded_normalize_dual_track universally checks EVERY call in tool_calls (for idx, call in enumerate(calls)),
  blocks intra-batch [private_read, public_web] exfil chains, and handles malformed JSON Fail-Closed for sensitive tools.
- SEC-02: Bounded OrderedDict LRU (max_entries=512, TTL=6h) on all turn/work registries + unified purge_work().
- RET-06: Binds WebRouteGrant directly to CommonsOrchestrator real outbound HTTP count (0 for cache hits, <=2 QUICK / <=3 DEEP)
  and accepts honest UPSTREAM_SOURCE_ERROR status.
- AGT-01: Supports optional :1234 F0 internal_sim_probe_fn passed through to WebRouteGate.
- AGT-02: Stamps forced EXTERNAL_WEB provenance metadata onto user-explicit research draft saves while keeping
  web-induced saves & all code execution/export/task cards 100% physically blocked (handler_called=False).
- AGT-03: Honest E12-C0074 nine-facts lifecycle: ModelExposed=False at fetch time -> mark_web_evidence_model_exposed() ->
  finalize_turn_citations() backfilling CitedInFinal + 1-to-1 filtered citations footer.
- AGT-04: One-stop execute_turn_with_public_web_guard composition-root helper aligned with V2.2.1 single-slot lock & TRAP-12A.
- AGT-05: Cross-revision same-Work zero-egress read-public-knowledge-snapshot via _work_latest_snapshots (60min TTL)
  while preserving WEB_TAINTED protection.
"""
from __future__ import annotations

from collections import OrderedDict
from contextlib import contextmanager
import hashlib
import inspect
import json
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Iterator, Mapping

from xcsoa_runtime.channels.feishu.unified_choice_card import (
    can_emit_choice_card_for_turn,
    mark_choice_card_emitted,
)
from xcsoa_runtime.tessera.host_handle_registry import HostHandleRegistry
from xcsoa_runtime.workspace.triage_desk_protocol import (
    build_desk_tools_for_drawers,
    format_tool_receipt_badge,
    guard_normalize_qwen_dual_track,
)

from .allowlist_policy import AllowlistPolicy, OutboundQueryScrubber
from .cadence_governor import HumanCadenceGovernor
from .commons_adapters import CommonsOrchestrator, PublicWebEvidenceItem
from .dual_kernel_client import DualKernelSandboxClient
from .ephemeral_cache import DEFAULT_TTL_SECONDS, WebEphemeralCache
from .ephemeral_reranker import EphemeralWebPassageRanker
from .route_gate_and_taint import (
    PRIVATE_READ_TOOLS,
    PUBLIC_WEB_TOOL_REFS,
    SENSITIVE_GUARDED_TOOLS,
    STATE_LRU_MAX_ENTRIES,
    STATE_TTL_SECONDS,
    TaintVerdict,
    WebRouteDecision,
    WebRouteGate,
    WebRouteGrant,
    WebTaintGuard,
    bind_public_web_turn,
    get_active_public_web_turn,
)
from .safe_fetcher import SafeWebFetcher


_CITED_WEB_TAG_RE = re.compile(r"\[WEB([1-9])(?::[^\]]*)?\]")

PUBLIC_WEB_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "query-public-knowledge-commons": {
        "type": "function",
        "function": {
            "name": "query-public-knowledge-commons",
            "description": "只读查询 6 大免号公用知识底座（维基/ArchWiki、arXiv、OpenAlex、StackExchange/HN、PyPI/npm/crates、RFC/MDN/官方文档），返回防投毒隔离证据 WEB1..WEB3。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "公网技术/学术检索词（已脱敏，严禁携带工作室私域信息）"},
                    "mode": {"type": "string", "enum": ["QUICK", "DEEP"]},
                    "sources": {
                        "type": "array",
                        "items": {"type": "string"},
                        "maxItems": 4,
                    },
                },
                "required": ["query"],
                "additionalProperties": False,
            },
        },
    },
    "read-public-knowledge-snapshot": {
        "type": "function",
        "function": {
            "name": "read-public-knowledge-snapshot",
            "description": "按本 Work 已签发短号牌（WEB1..WEB3）分页续读本地临时缓存中的已净化公网文档快照（零二次出网）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "handle": {"type": "string", "description": "已返回的公网证据号牌，如 WEB1"},
                    "section": {"type": "integer", "minimum": 1, "maximum": 20},
                },
                "required": ["handle"],
                "additionalProperties": False,
            },
        },
    },
}


def format_public_web_receipt_badge(
    *,
    ok: bool,
    handle: str | None,
    tool_name: str,
    headline: str,
    body_markdown: str = "",
) -> str:
    """Format dual-track observation badge matching Xuanwu Triage Desk protocol & V2.2.1 TRAP-12A."""
    if ok:
        tag = f"✓ [执行成功 -> 记入工单账本 {handle or 'E1'}｜{tool_name}｜公网只读隔离态] {headline}"
        return f"{tag}\n{body_markdown}".strip()
    return format_tool_receipt_badge(
        ok=False,
        handle=None,
        tool_name=tool_name,
        headline=headline,
        body_markdown=body_markdown,
    )


def format_public_web_citations_footer(
    items: list[dict[str, Any]] | tuple[PublicWebEvidenceItem, ...],
    *,
    only_evidence_ids: set[str] | frozenset[str] | None = None,
) -> str:
    """Render clean plain-text public commons citation footer (1-to-1 filtered when only_evidence_ids set)."""
    lines: list[str] = []
    for raw in items:
        if isinstance(raw, PublicWebEvidenceItem):
            eid, title, domain, pub = raw.evidence_id, raw.title, raw.domain, raw.published_at
        else:
            eid = str(raw.get("evidence_id") or "WEB1")
            title = str(raw.get("title") or "")
            domain = str(raw.get("domain") or "")
            pub = str(raw.get("published_at") or "")
        if only_evidence_ids is not None and eid not in only_evidence_ids:
            continue
        date_part = f" ({pub})" if pub else ""
        lines.append(f"- [{eid}] {title} — {domain}{date_part}")
    if not lines:
        return ""
    return "参考公用知识源：\n" + "\n".join(lines)


def _normalize_commons_query_mode(args: Mapping[str, Any], grant: WebRouteGrant) -> str:
    grant_tier = str(grant.tier or "QUICK").upper()
    if grant_tier == "QUICK":
        return "QUICK"
    req_mode = str(args.get("mode") or grant_tier).upper()
    return "DEEP" if req_mode in ("DEEP", "DEEP_WEB_MAP") else "QUICK"


def _yield_foreground_slot_for_web_io(work: Any, *, elapsed_ms: float = 0.0) -> int:
    """FIX-43.1-7: Inter-step slot breathing — drain owner inbox without blocking peer sessions."""
    drained = 0
    try:
        from xcsoa_runtime.workspace.foreground_slot_scheduler import pump_active_owner_ingress_if_safe
        drained = int(pump_active_owner_ingress_if_safe() or 0)
    except Exception:
        drained = 0
    if isinstance(work, dict):
        work["_web_io_yield_count"] = int(work.get("_web_io_yield_count") or 0) + 1
        work["_web_io_yield_ms"] = round(float(work.get("_web_io_yield_ms") or 0.0) + max(0.0, float(elapsed_ms)), 2)
    return drained


class PublicWebFeishuStatusGate:
    """Enforces WEB-TRAP-05 with bounded OrderedDict LRU storage (SEC-02)."""

    MAX_DEEP_UPDATES = 2

    def __init__(
        self,
        *,
        max_entries: int = STATE_LRU_MAX_ENTRIES,
        ttl_seconds: float = STATE_TTL_SECONDS,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        self._max_entries = max(16, int(max_entries))
        self._ttl_seconds = float(ttl_seconds)
        self._clock = clock_fn or time.monotonic
        self._lock = threading.Lock()
        # (work_id, work_revision) -> (count, updated_at)
        self._updates_by_turn: OrderedDict[tuple[str, int], tuple[int, float]] = OrderedDict()

    def _evict_locked(self, now: float) -> None:
        stale = [k for k, (_c, ts) in self._updates_by_turn.items() if (now - ts) > self._ttl_seconds]
        for k in stale:
            self._updates_by_turn.pop(k, None)
        while len(self._updates_by_turn) > self._max_entries:
            self._updates_by_turn.popitem(last=False)

    def purge_work(self, work_id: str) -> int:
        removed = 0
        with self._lock:
            for k in [k for k in self._updates_by_turn if k[0] == work_id]:
                self._updates_by_turn.pop(k, None)
                removed += 1
        return removed

    def can_emit_status_update(
        self,
        *,
        tier: str,
        work_id: str,
        work_revision: int,
        outbox_record: Mapping[str, Any] | None,
    ) -> tuple[bool, str]:
        if str(tier).upper() not in ("DEEP", "DEEP_WEB_MAP"):
            return False, "QUICK_SILENT_NO_STATUS_CARD"
        if not isinstance(outbox_record, Mapping):
            return False, "OUTBOX_NOT_SENT"
        if outbox_record.get("status") != "SENT" or not outbox_record.get("provider_message_id"):
            return False, "OUTBOX_STATUS_NOT_SENT"
        key = (work_id, int(work_revision))
        with self._lock:
            now = self._clock()
            self._evict_locked(now)
            prev = self._updates_by_turn.get(key)
            count = prev[0] if prev is not None else 0
            if count >= self.MAX_DEEP_UPDATES:
                return False, "DEEP_STATUS_UPDATE_CAP_REACHED"
            self._updates_by_turn[key] = (count + 1, now)
            self._updates_by_turn.move_to_end(key)
            self._evict_locked(now)
            return True, f"ALLOWED_UPDATE_{count + 1}_OF_{self.MAX_DEEP_UPDATES}"

    @staticmethod
    def can_emit_choice_card(work: dict[str, Any], *, options: list[str] | tuple[str, ...] = ()) -> tuple[bool, str]:
        if not can_emit_choice_card_for_turn(work):
            return False, "CHOICE_CARD_TURN_CAP_EXCEEDED"
        for opt in options:
            if "http://" in str(opt).lower() or "https://" in str(opt).lower():
                return False, "CHOICE_CARD_EXTERNAL_URL_FORBIDDEN"
        return True, "ALLOWED"

    @staticmethod
    def mark_choice_emitted(work: dict[str, Any]) -> None:
        mark_choice_card_emitted(work)


class RegisteredPublicWebKnowledgePort:
    """Host-bound read-only capability port registering directly into native RuntimeToolRegistry."""

    def __init__(
        self,
        sources: Any,
        journal: Any,
        *,
        work_root: Path | str,
        policy: AllowlistPolicy | None = None,
        governor: HumanCadenceGovernor | None = None,
        cache: WebEphemeralCache | None = None,
        fetcher: SafeWebFetcher | None = None,
        dual_kernel: DualKernelSandboxClient | None = None,
        orchestrator: CommonsOrchestrator | None = None,
        reranker: EphemeralWebPassageRanker | None = None,
        taint_guard: WebTaintGuard | None = None,
        route_gate: WebRouteGate | None = None,
        scrubber: OutboundQueryScrubber | None = None,
        internal_sim_probe_fn: Callable[[str], float | None] | None = None,
        config: Mapping[str, Any] | None = None,
    ):
        self.sources = sources
        self.journal = journal
        self.work_root = Path(work_root)
        self.config = dict(config or {})

        self.policy = policy or self.config.get("policy") or AllowlistPolicy(
            extra_llms_txt_hosts=self.config.get("extra_llms_txt_hosts", ())
        )
        self.scrubber = scrubber or self.config.get("scrubber") or OutboundQueryScrubber(
            internal_member_names=self.config.get("internal_member_names", ())
        )
        self.governor = governor or self.config.get("governor") or HumanCadenceGovernor()
        self.cache = cache or self.config.get("cache") or WebEphemeralCache(
            self.work_root,
            scope_key=str(self.config.get("scope_key") or "public-web-kb"),
        )
        self.fetcher = fetcher or self.config.get("fetcher") or SafeWebFetcher(
            policy=self.policy,
            governor=self.governor,
            cache=self.cache,
        )
        self.dual_kernel = dual_kernel or self.config.get("dual_kernel") or DualKernelSandboxClient(
            policy=self.policy,
            governor=self.governor,
            port=int(self.config.get("dual_kernel_port") or 18090),
        )
        self.orchestrator = orchestrator or self.config.get("orchestrator") or CommonsOrchestrator(
            fetcher=self.fetcher,
            dual_kernel=self.dual_kernel,
            scrubber=self.scrubber,
        )
        self.reranker = reranker or self.config.get("reranker") or EphemeralWebPassageRanker(
            port=int(self.config.get("embedding_port") or 1234),
            model_id=str(
                self.config.get("embedding_model") or "text-embedding-google_embeddinggemma-300m-qat"
            ),
        )
        self.taint_guard = taint_guard or self.config.get("taint_guard") or WebTaintGuard()
        sim_probe = internal_sim_probe_fn or self.config.get("internal_sim_probe_fn")
        self.route_gate = route_gate or self.config.get("route_gate") or WebRouteGate(
            policy=self.policy,
            scrubber=self.scrubber,
            internal_sim_probe_fn=sim_probe,
        )
        self.status_gate = PublicWebFeishuStatusGate()

        self._state_lock = threading.Lock()
        self._max_entries = STATE_LRU_MAX_ENTRIES
        self._ttl_seconds = STATE_TTL_SECONDS
        self._snapshot_ttl_seconds = DEFAULT_TTL_SECONDS  # 60 min matching WebEphemeralCache
        # SEC-02: Bounded OrderedDict LRU tables replacing unbounded dicts.
        # (work_id, work_revision) -> (updated_mono, {WEB1: PublicWebEvidenceItem})
        self._snapshots: OrderedDict[tuple[str, int], tuple[float, dict[str, PublicWebEvidenceItem]]] = OrderedDict()
        # AGT-05: work_id -> (updated_mono, {WEB1: PublicWebEvidenceItem}) for zero-egress cross-revision follow-up
        self._work_latest_snapshots: OrderedDict[str, tuple[float, dict[str, PublicWebEvidenceItem]]] = OrderedDict()
        # AGT-03: (work_id, work_revision) -> (updated_mono, receipt_payload) for E12-C0074 lifecycle backfills
        self._turn_receipts: OrderedDict[tuple[str, int], tuple[float, dict[str, Any]]] = OrderedDict()

    def _evict_state_locked(self, now: float) -> None:
        for store, ttl in (
            (self._snapshots, self._ttl_seconds),
            (self._work_latest_snapshots, self._snapshot_ttl_seconds),
            (self._turn_receipts, self._ttl_seconds),
        ):
            stale = [k for k, (ts, _val) in store.items() if (now - ts) > ttl]
            for k in stale:
                store.pop(k, None)
            while len(store) > self._max_entries:
                store.popitem(last=False)

    def has_active_snapshots_for_work(self, work_id: str) -> bool:
        now = time.monotonic()
        with self._state_lock:
            self._evict_state_locked(now)
            entry = self._work_latest_snapshots.get(work_id)
            return bool(entry is not None and entry[1])

    def get_turn_receipt(self, work_id: str, work_revision: int) -> dict[str, Any] | None:
        now = time.monotonic()
        with self._state_lock:
            self._evict_state_locked(now)
            row = self._turn_receipts.get((work_id, int(work_revision)))
            return dict(row[1]) if row is not None else None

    def purge_work(self, work_id: str) -> dict[str, int]:
        """Synchronously purge work_id across all bounded stores, ephemeral cache, and RAM vector LRU (SEC-02)."""
        snaps_removed = 0
        receipts_removed = 0
        with self._state_lock:
            if self._work_latest_snapshots.pop(work_id, None) is not None:
                snaps_removed += 1
            for k in [k for k in self._snapshots if k[0] == work_id]:
                self._snapshots.pop(k, None)
                snaps_removed += 1
            for k in [k for k in self._turn_receipts if k[0] == work_id]:
                self._turn_receipts.pop(k, None)
                receipts_removed += 1
        taint_removed = self.taint_guard.purge_work(work_id)
        status_removed = self.status_gate.purge_work(work_id)
        cache_removed = self.cache.purge_work(work_id)
        self.reranker.clear_vector_cache()
        return {
            "snapshots_removed": snaps_removed,
            "receipts_removed": receipts_removed,
            "taint_removed": taint_removed,
            "status_removed": status_removed,
            "cache_removed": cache_removed,
        }

    def check_cadence_budget(self) -> dict[str, Any]:
        """Bound dependency method verified by RuntimeToolRegistry."""
        return self.governor.check_budget_available()

    def _check_m03_read(self, ctx: Any, phase: str) -> bool:
        if phase not in ("metadata", "invoke"):
            return False
        if self.sources is not None and hasattr(self.sources, "require"):
            try:
                self.sources.require(ctx, "READ")
            except (PermissionError, ValueError):
                return False
        return True

    def authorize(self, ctx: Any, phase: str) -> bool:
        """Bound authorize for outbound commons query: True ONLY when M03 READ passes & outbound grant active."""
        if not self._check_m03_read(ctx, phase):
            return False
        active = get_active_public_web_turn()
        if active is None or active.grant is None:
            return False
        grant = active.grant
        if grant.is_valid_for(active.work_id, active.work_revision):
            return True
        # Keep "metadata" open strictly for in-flight turn result assessment / before_disclosure
        # (e.g., after final budgeted HTTP request or long 180B synthesis); "invoke" stays hard-blocked.
        if (
            phase == "metadata"
            and not grant.snapshot_only
            and grant.max_requests > 0
            and grant.work_id == active.work_id
            and grant.work_revision == active.work_revision
        ):
            return True
        return False

    def authorize_snapshot(self, ctx: Any, phase: str) -> bool:
        """Bound authorize for zero-egress snapshot read (including snapshot_only grants with max_requests=0)."""
        if not self._check_m03_read(ctx, phase):
            return False
        active = get_active_public_web_turn()
        if active is None or active.grant is None:
            return False
        if (
            phase == "metadata"
            and active.grant.work_id == active.work_id
            and active.grant.work_revision == active.work_revision
        ):
            return True
        return active.grant.is_valid_for_snapshot(active.work_id, active.work_revision)

    def register(self, registry: Any) -> tuple[str, str]:
        """Register both read-only public web tools into native RuntimeToolRegistry with zero core edits."""
        deps: list[Any] = [self.check_cadence_budget]
        req_fn = getattr(self.sources, "require", None)
        if inspect.ismethod(req_fn):
            deps.append(req_fn)

        ref_query = registry.register_read(
            tool_key="public_web.query_commons",
            tool_ref="query-public-knowledge-commons",
            description=(
                "Read-only query against the 6 unauthenticated public knowledge commons "
                "(Wikimedia/ArchWiki, arXiv, OpenAlex, StackExchange/HN, PyPI/npm/crates, RFC/MDN/official docs). "
                "Router-gated only; returns sanitized WEB1..WEB3 untrusted evidence passages."
            ),
            input_type="PublicWebQuery",
            output_type="PublicWebEvidenceSet",
            descriptor_version="v4",
            input_aliases=("web query", "public commons query", "公网公共知识检索"),
            output_aliases=("public web evidence", "WEB1", "公网只读证据"),
            argument_contract={"query": "str", "mode": "str?", "sources": "list[str]?"},
            argument_enums={"mode": ("QUICK", "DEEP")},
            handler=self.query_commons,
            authorize=self.authorize,
            result_contract={
                "contract_id": "public_web.query_commons.result",
                "version": 1,
                "output_type": "PublicWebEvidenceSet",
            },
            result_validator=self.validate_query_result,
            dependencies=tuple(deps),
        )

        ref_snap = registry.register_read(
            tool_key="public_web.read_snapshot",
            tool_ref="read-public-knowledge-snapshot",
            description=(
                "Read a paginated section of an already-cached sanitized public web snapshot (WEB1..WEB3) "
                "for the current work with zero outbound network traffic."
            ),
            input_type="PublicWebEvidenceSet",
            output_type="PublicWebSnapshotPage",
            descriptor_version="v4",
            input_aliases=("web handle", "WEB1", "公网快照号牌"),
            output_aliases=("snapshot page", "公网快照分页"),
            argument_contract={"handle": "str", "section": "int?"},
            handler=self.read_snapshot,
            authorize=self.authorize_snapshot,
            result_contract={
                "contract_id": "public_web.read_snapshot.result",
                "version": 1,
                "output_type": "PublicWebSnapshotPage",
            },
            result_validator=self.validate_snapshot_result,
            dependencies=tuple(deps),
        )
        return ref_query, ref_snap

    def query_commons(self, ctx: Any, args: Mapping[str, Any], work: Mapping[str, Any]) -> dict[str, Any]:
        """Bound READ handler executing governed commons search, 4-layer sanitization, and :1234 rerank."""
        work_id = str(work["id"])
        work_rev = int(work["revision"])
        active = get_active_public_web_turn()
        if active is None or active.grant is None:
            raise PermissionError("WEB_ROUTE_GRANT_REQUIRED")
        grant = active.grant
        guard = active.taint_guard

        # Lamport revision + deadline + outbound budget fence
        if not grant.is_valid_for(work_id, work_rev):
            raise PermissionError("STALE_REVISION_OR_GRANT_EXPIRED")

        # Hard Lock C: Anti-private-exfiltration data diode check BEFORE any egress!
        verdict = guard.check_tool_invocation(
            work_id=work_id,
            work_revision=work_rev,
            tool_name="query-public-knowledge-commons",
            arguments=args,
            grant=grant,
            work_or_messages=work,
        )
        if not verdict.allowed:
            raise PermissionError(verdict.code)

        query_text = str(args.get("query") or "").strip()
        mode = _normalize_commons_query_mode(args, grant)
        preferred_sources = list(args.get("sources") or ()) or None

        # RET-06 + FIX-43.1-7: Yield foreground slot around web sandbox/fetcher I/O & :1234 rerank
        _yield_foreground_slot_for_web_io(work)
        t_web0 = time.perf_counter()
        search_res = self.orchestrator.query_commons(
            query_text,
            mode=mode,
            work_id=work_id,
            preferred_sources=preferred_sources,
            grant=grant,
        )
        _yield_foreground_slot_for_web_io(work, elapsed_ms=(time.perf_counter() - t_web0) * 1000.0)
        remaining_after = grant.remaining_requests
        items: list[PublicWebEvidenceItem] = list(search_res["items"])

        # Cache snapshots for both (work_id, work_rev) and work-level latest (AGT-05 + SEC-02 bounded LRU).
        now_mono = time.monotonic()
        with self._state_lock:
            self._evict_state_locked(now_mono)
            turn_key = (work_id, work_rev)
            prev_turn = self._snapshots.get(turn_key)
            snap_map = dict(prev_turn[1]) if prev_turn is not None else {}
            prev_work = self._work_latest_snapshots.get(work_id)
            work_snap_map = dict(prev_work[1]) if prev_work is not None else {}
            for item in items:
                snap_map[item.evidence_id] = item
                work_snap_map[item.evidence_id] = item
            self._snapshots[turn_key] = (now_mono, snap_map)
            self._snapshots.move_to_end(turn_key)
            if work_snap_map:
                self._work_latest_snapshots[work_id] = (now_mono, work_snap_map)
                self._work_latest_snapshots.move_to_end(work_id)
            self._evict_state_locked(now_mono)

        for item in items:
            self.cache.write_clean_text(item.clean_sha256, item.clean_text, work_id=work_id)

        # Rerank via pure in-memory :1234 embeddinggemma-300m-qat (0 touch to retrieval.sqlite!)
        t_rr0 = time.perf_counter()
        rerank_out = self.reranker.rank(search_res["cleaned_query"], items, mode=mode)
        _yield_foreground_slot_for_web_io(work, elapsed_ms=(time.perf_counter() - t_rr0) * 1000.0)

        # Activate WEB_TAINTED Hard Lock B immediately upon public web read!
        evidence_ids = [it.evidence_id for it in items]
        guard.record_public_web_read(work_id, work_rev, evidence_ids=evidence_ids)

        serialized_items = [
            {
                "evidence_id": it.evidence_id,
                "source_base": it.source_base,
                "title": it.title,
                "canonical_url": it.canonical_url,
                "domain": it.domain,
                "fetched_at": it.fetched_at,
                "published_at": it.published_at,
                "raw_sha256": it.raw_sha256,
                "clean_sha256": it.clean_sha256,
                "render_engine": it.render_engine,
                "from_cache": it.from_cache,
                "audit_flags": list(it.audit_flags),
                "metadata": dict(it.metadata),
            }
            for it in items
        ]
        serialized_passages = [
            {
                "evidence_id": p.evidence_id,
                "domain": p.domain,
                "title": p.title,
                "canonical_url": p.canonical_url,
                "score": p.score,
                "cosine_score": p.cosine_score,
                "lexical_score": p.lexical_score,
                "estimated_tokens": p.estimated_tokens,
                "enveloped_text": p.enveloped_text,
            }
            for p in rerank_out.passages
        ]

        enveloped_blocks = "\n\n".join(p.enveloped_text for p in rerank_out.passages)
        citations_footer = format_public_web_citations_footer(items)
        headline = (
            f"命中 {len(items)} 份公用知识源（{', '.join(evidence_ids) or '无'}），"
            f"重排模式 {rerank_out.mode}，跳过不可达源 {len(search_res['skipped_sources'])} 个"
        )
        receipt_badge = format_public_web_receipt_badge(
            ok=True,
            handle="E_WEB",
            tool_name="query-public-knowledge-commons",
            headline=headline,
            body_markdown=enveloped_blocks,
        )

        # AGT-03: Honest E12-C0074 nine-facts initial receipt (ModelExposed=False until inserted into LLM context!).
        receipt_payload = {
            "schema": "PUBLIC_WEB_RECEIPT_V2",
            "work_id": work_id,
            "work_revision": work_rev,
            "taint": "PUBLIC_WEB",
            "dependency_eligible": False,
            "query_sha256": hashlib.sha256(search_res["cleaned_query"].encode("utf-8")).hexdigest(),
            "mode": mode,
            "rerank_mode": rerank_out.mode,
            "items": serialized_items,
            "skipped_sources": list(search_res["skipped_sources"]),
            "error_sources": list(search_res.get("error_sources") or ()),
            "epistemic_facts": {
                "RouteGranted": True,
                "Fetched": bool(items),
                "Sanitized": True,
                "VectorRanked": rerank_out.mode == "EMBEDDING_HYBRID",
                "ModelExposed": False,
                "CitedInFinal": False,
                "cited_evidence_ids": [],
            },
        }
        receipt_artifact = None
        if self.journal is not None and hasattr(self.journal, "artifact"):
            rel_name = f"web_receipts/{work_id}-r{work_rev}-{int(time.time() * 1000)}.json"
            try:
                receipt_artifact = self.journal.artifact(rel_name, receipt_payload)
            except Exception:
                receipt_artifact = None
        receipt_payload["receipt_artifact"] = receipt_artifact

        with self._state_lock:
            turn_key = (work_id, work_rev)
            prev_receipt_entry = self._turn_receipts.get(turn_key)
            if prev_receipt_entry is not None:
                prev_receipt = prev_receipt_entry[1]
                merged_items: dict[str, dict[str, Any]] = {
                    str(it.get("evidence_id") or ""): dict(it)
                    for it in (prev_receipt.get("items") or ())
                    if isinstance(it, Mapping)
                }
                for it in serialized_items:
                    merged_items[str(it.get("evidence_id") or "")] = dict(it)
                receipt_payload["items"] = list(merged_items.values())
                prev_ep = prev_receipt.get("epistemic_facts") or {}
                receipt_payload["epistemic_facts"]["Fetched"] = bool(prev_ep.get("Fetched") or items)
                receipt_payload["epistemic_facts"]["VectorRanked"] = bool(
                    prev_ep.get("VectorRanked") or (rerank_out.mode == "EMBEDDING_HYBRID")
                )
            self._turn_receipts[turn_key] = (time.monotonic(), receipt_payload)
            self._turn_receipts.move_to_end(turn_key)
            self._evict_state_locked(time.monotonic())

        return {
            "status": search_res["status"],
            "taint": "PUBLIC_WEB",
            "dependency_eligible": False,
            "work_id": work_id,
            "work_revision": work_rev,
            "mode": mode,
            "cleaned_query": search_res["cleaned_query"],
            "redacted_categories": list(search_res["redacted_categories"]),
            "items": serialized_items,
            "passages": serialized_passages,
            "skipped_sources": list(search_res["skipped_sources"]),
            "error_sources": list(search_res.get("error_sources") or ()),
            "rerank_mode": rerank_out.mode,
            "rerank_elapsed_ms": rerank_out.elapsed_ms,
            "rerank_vector_cache_hits": rerank_out.vector_cache_hits,
            "rerank_vector_cache_misses": rerank_out.vector_cache_misses,
            "rerank_dedup_dropped": rerank_out.dedup_dropped,
            "total_tokens": rerank_out.total_tokens,
            "remaining_turn_budget": remaining_after,
            "cadence_receipt": self.governor.snapshot_metrics(),
            "receipt_badge": receipt_badge,
            "enveloped_context": enveloped_blocks,
            "citations_footer": citations_footer,
            "receipt_artifact": receipt_artifact,
            "epistemic_facts": dict(receipt_payload["epistemic_facts"]),
        }

    def read_snapshot(self, ctx: Any, args: Mapping[str, Any], work: Mapping[str, Any]) -> dict[str, Any]:
        """Paginated local-cache follow-up read of WEB1..WEB3 within current or prior revision of same Work (0 egress, AGT-05)."""
        work_id = str(work["id"])
        work_rev = int(work["revision"])
        handle = str(args.get("handle") or "").strip().upper()
        section = max(1, int(args.get("section") or 1))
        page_size = 1800

        now_mono = time.monotonic()
        item: PublicWebEvidenceItem | None = None
        with self._state_lock:
            self._evict_state_locked(now_mono)
            turn_entry = self._snapshots.get((work_id, work_rev))
            if turn_entry is not None:
                item = turn_entry[1].get(handle)
            if item is None:
                # AGT-05: Fall back to work-level latest snapshots (60min TTL) across revisions!
                work_entry = self._work_latest_snapshots.get(work_id)
                if work_entry is not None:
                    item = work_entry[1].get(handle)

        if item is None:
            return {
                "status": "NOT_FOUND",
                "taint": "PUBLIC_WEB",
                "dependency_eligible": False,
                "handle": handle,
                "section": section,
                "total_sections": 0,
                "enveloped_text": "",
            }

        full_text = self.cache.read_clean_text(item.clean_sha256) or item.clean_text
        total_sections = max(1, (len(full_text) + page_size - 1) // page_size)
        start = (section - 1) * page_size
        slice_text = full_text[start : start + page_size]
        from .sanitizer_envelope import wrap_untrusted_web_evidence

        enveloped, _b = wrap_untrusted_web_evidence(slice_text, evidence_id=handle, domain=item.domain)
        # AGT-05: Preserve WEB_TAINTED protection in the follow-up revision!
        self.taint_guard.record_public_web_read(work_id, work_rev, evidence_ids=[handle])
        _yield_foreground_slot_for_web_io(work)
        return {
            "status": "FOUND",
            "taint": "PUBLIC_WEB",
            "dependency_eligible": False,
            "handle": handle,
            "domain": item.domain,
            "canonical_url": item.canonical_url,
            "section": section,
            "total_sections": total_sections,
            "enveloped_text": enveloped,
        }

    def validate_query_result(
        self,
        ctx: Any,
        args: Mapping[str, Any],
        work: Mapping[str, Any],
        result: Mapping[str, Any],
        output_type: str,
    ) -> dict[str, Any]:
        """Exact RuntimeToolRegistry result_validator (WEB-TRAP-02, WEB-TRAP-03, RET-06)."""
        if isinstance(result, Mapping) and output_type == "PublicWebEvidenceSet":
            clean = {k: v for k, v in result.items() if k != "_tessera_view"}
            if clean == {
                "status": "PERMISSION_DENIED",
                "reason": "source or subject not authorized",
                "coverage": "withheld",
            }:
                return {"domain_outcome": "PERMISSION_DENIED", "dependency_eligible": False}
        allowed_statuses = (
            "FOUND",
            "NO_MATCH",
            "SOURCE_UNREACHABLE_SKIPPED",
            "CADENCE_BUDGET_EXHAUSTED",
            "UPSTREAM_SOURCE_ERROR",
        )
        if (
            not isinstance(result, Mapping)
            or result.get("taint") != "PUBLIC_WEB"
            or result.get("status") not in allowed_statuses
            or not isinstance(result.get("items"), list)
            or not isinstance(result.get("skipped_sources"), list)
            or not isinstance(result.get("cadence_receipt"), dict)
            or output_type != "PublicWebEvidenceSet"
        ):
            raise ValueError("PUBLIC_WEB_QUERY_RESULT_CONTRACT")
        # Public web results are NEVER L1 dependency-eligible (WEB-TRAP-03)!
        return {"domain_outcome": result["status"], "dependency_eligible": False}

    def validate_snapshot_result(
        self,
        ctx: Any,
        args: Mapping[str, Any],
        work: Mapping[str, Any],
        result: Mapping[str, Any],
        output_type: str,
    ) -> dict[str, Any]:
        if isinstance(result, Mapping) and output_type == "PublicWebSnapshotPage":
            clean = {k: v for k, v in result.items() if k != "_tessera_view"}
            if clean == {
                "status": "PERMISSION_DENIED",
                "reason": "source or subject not authorized",
                "coverage": "withheld",
            }:
                return {"domain_outcome": "PERMISSION_DENIED", "dependency_eligible": False}
        if (
            not isinstance(result, Mapping)
            or result.get("taint") != "PUBLIC_WEB"
            or result.get("status") not in ("FOUND", "NOT_FOUND")
            or result.get("handle") != str(args.get("handle") or "").strip().upper()
            or output_type != "PublicWebSnapshotPage"
        ):
            raise ValueError("PUBLIC_WEB_SNAPSHOT_RESULT_CONTRACT")
        return {"domain_outcome": result["status"], "dependency_eligible": False}


def active_public_web_tool_names(
    *,
    work_id: str | None = None,
    work_revision: int | None = None,
) -> tuple[str, ...]:
    """Return deterministic granted public-web tool names for the active ContextVar turn."""
    active = get_active_public_web_turn()
    if active is None or active.grant is None:
        return ()
    if work_id is not None and str(work_id) != active.work_id:
        return ()
    if work_revision is not None and int(work_revision) != active.work_revision:
        return ()
    if active.grant.is_valid_for(active.work_id, active.work_revision):
        return ("query-public-knowledge-commons", "read-public-knowledge-snapshot")
    if active.grant.is_valid_for_snapshot(active.work_id, active.work_revision):
        return ("read-public-knowledge-snapshot",)
    return ()


def append_active_public_web_tools(
    tools: list[dict[str, Any]],
    *,
    work_id: str | None = None,
    work_revision: int | None = None,
    frozen_tool_names: list[str] | tuple[str, ...] | None = None,
) -> list[dict[str, Any]]:
    """Deterministically append granted public-web tool schemas (shared by L2, P3, and decorator)."""
    out = list(tools)
    if frozen_tool_names is not None:
        allowed = set(frozen_tool_names)
        names = tuple(
            n
            for n in ("query-public-knowledge-commons", "read-public-knowledge-snapshot")
            if n in allowed
        )
    else:
        names = active_public_web_tool_names(work_id=work_id, work_revision=work_revision)
    if not names:
        return out
    seen = {t["function"]["name"] for t in out if isinstance(t, dict) and "function" in t}
    for name in names:
        if name not in seen and name in PUBLIC_WEB_TOOL_SCHEMAS:
            out.append(PUBLIC_WEB_TOOL_SCHEMAS[name])
            seen.add(name)
    return out


class PublicWebTurnDecorator:
    """Composition-root zero-diff decorator bridging WebRouteGate + WebTaintGuard onto Xuanwu Host."""

    def __init__(self, port: RegisteredPublicWebKnowledgePort):
        self.port = port
        self.route_gate = port.route_gate
        self.taint_guard = port.taint_guard

    @contextmanager
    def turn_scope(
        self,
        *,
        user_text: str,
        work: Mapping[str, Any],
        internal_top1_sim: float | None = None,
    ) -> Iterator[WebRouteDecision]:
        """Evaluate WebRouteGate (including active work snapshot awareness) and bind ContextVar grant."""
        work_id = str(work["id"])
        work_rev = int(work["revision"])
        has_snaps = self.port.has_active_snapshots_for_work(work_id)
        decision = self.route_gate.evaluate(
            user_text,
            work,
            internal_top1_sim=internal_top1_sim,
            has_active_web_snapshots=has_snaps,
        )
        with bind_public_web_turn(
            grant=decision.grant,
            taint_guard=self.taint_guard,
            work_id=work_id,
            work_revision=work_rev,
        ):
            yield decision

    def build_desk_tools_for_turn(
        self,
        unlocked_drawers: list[str] | tuple[str, ...] = (),
    ) -> list[dict[str, Any]]:
        """Project core + extended + unlocked drawer tools, adding public_web tools ONLY when routed grant is active."""
        tools = list(build_desk_tools_for_drawers(unlocked_drawers, include_extended=True))
        return append_active_public_web_tools(tools)

    def mark_web_evidence_model_exposed(self, work_id: str, work_revision: int) -> dict[str, Any] | None:
        """AGT-03 (E12-C0074): Flip ModelExposed=True strictly when enveloped web context enters LLM messages[]."""
        turn_key = (work_id, int(work_revision))
        with self.port._state_lock:
            row = self.port._turn_receipts.get(turn_key)
            if row is None:
                return None
            payload = row[1]
            payload["epistemic_facts"]["ModelExposed"] = True
            self.port._turn_receipts[turn_key] = (time.monotonic(), payload)
            return dict(payload["epistemic_facts"])

    def finalize_turn_citations(
        self,
        work_id: str,
        work_revision: int,
        final_reply_text: str,
    ) -> dict[str, Any]:
        """AGT-03 (E12-C0074): Backfill CitedInFinal from actual [WEB1..N] citations & emit 1-to-1 filtered footer."""
        cited_nums = {m.group(1) for m in _CITED_WEB_TAG_RE.finditer(final_reply_text or "")}
        cited_ids = sorted(f"WEB{n}" for n in cited_nums)
        turn_key = (work_id, int(work_revision))
        items: list[dict[str, Any]] = []
        facts: dict[str, Any] = {
            "RouteGranted": False,
            "Fetched": False,
            "Sanitized": False,
            "VectorRanked": False,
            "ModelExposed": False,
            "CitedInFinal": False,
            "cited_evidence_ids": [],
        }
        updated_artifact = None
        with self.port._state_lock:
            row = self.port._turn_receipts.get(turn_key)
            if row is not None:
                payload = row[1]
                items = list(payload.get("items") or ())
                valid_ids = {str(it.get("evidence_id") or "") for it in items}
                verified_cited = sorted(cid for cid in cited_ids if cid in valid_ids)
                payload["epistemic_facts"]["CitedInFinal"] = bool(verified_cited)
                payload["epistemic_facts"]["cited_evidence_ids"] = verified_cited
                facts = dict(payload["epistemic_facts"])
                self.port._turn_receipts[turn_key] = (time.monotonic(), payload)
                if self.port.journal is not None and hasattr(self.port.journal, "artifact"):
                    rel_name = f"web_receipts/{work_id}-r{work_revision}-finalized.json"
                    try:
                        updated_artifact = self.port.journal.artifact(rel_name, payload)
                    except Exception:
                        updated_artifact = None

        verified_set = set(facts.get("cited_evidence_ids") or ())
        filtered_footer = format_public_web_citations_footer(items, only_evidence_ids=verified_set)
        try:
            from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
            _ep_bits = (
                (1 if facts.get("RouteGranted") else 0)
                | (2 if facts.get("Fetched") else 0)
                | (4 if facts.get("Sanitized") else 0)
                | (8 if facts.get("VectorRanked") else 0)
                | (16 if facts.get("ModelExposed") else 0)
                | (32 if facts.get("CitedInFinal") else 0)
            )
            _ow_tap(
                tap_id=12, layer_enum=9,
                origin_db_family="PUBLIC_WEB_18090_WIRE",
                origin_db_relpath="web_crawler_preclean/crawl_index/epistemic.parquet",
                origin_table_or_stream="warc_response_member",
                origin_primary_key=f"epistemic:{work_id}:r{work_revision}",
                origin_revision_or_gen=int(work_revision),
                primary_keys={"work_id": str(work_id), "work_revision": int(work_revision)},
                payload={"tap12_stage": "EPISTEMIC_FACTS_FINALIZED", "epistemic_facts": dict(facts), "epistemic_bitmap": int(_ep_bits), "cited_evidence_ids": list(facts.get("cited_evidence_ids") or ())},
                fact_plane_bitmap=0b111111 if facts.get("CitedInFinal") else 0b011111,
                ring_name="public_web",
            )
        except Exception:
            pass
        return {
            "epistemic_facts": facts,
            "cited_evidence_ids": list(facts.get("cited_evidence_ids") or ()),
            "citations_footer": filtered_footer,
            "receipt_artifact": updated_artifact,
        }

    def guarded_normalize_dual_track(
        self,
        *,
        work: Mapping[str, Any],
        content_markdown: str | None,
        tool_calls: list[dict[str, Any]] | None,
        registry: HostHandleRegistry,
        visible_observation_Refs: list[str],
        work_memory_versions: dict[str, int],
        step_seq: int,
        auto_latest_observation_handle: str | None = None,
        active_plan_ref: dict[str, Any] | None = None,
        plan_revision: int | None = None,
        active_messages: list[Mapping[str, Any]] | None = None,
        available_tool_refs: set[str] | list[str] | tuple[str, ...] | None = None,
        mounted_documents: dict[str, dict[str, Any]] | None = None,
        live_work: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """SEC-01 & AGT-02: Universally inspect EVERY call in tool_calls (calls[0..k]) BEFORE delegating."""
        calls = list(tool_calls or ())
        work_id = str(work["id"])
        work_rev = int(work["revision"])
        active = get_active_public_web_turn()
        grant = active.grant if active is not None else None
        tape_context: dict[str, Any] = dict(work)
        if active_messages is not None:
            tape_context["messages"] = list(active_messages)

        # Track whether any call receives an AGT-02 forced EXTERNAL_WEB draft provenance override.
        mutated_calls: list[dict[str, Any]] = []
        draft_overrides: list[dict[str, Any]] = []
        # Track intrabatch private reads locally so [private_read, public_web] is caught
        # inside the batch (SEC-01) WITHOUT prematurely poisoning Lock C for calls[0]=public_web
        # when an unexecuted calls[1]=private_read trails in the same model response.
        batch_private_read_seen = False
        first_executed_private_tool: str | None = None

        # SEC-01: Universal quantifier across ALL parallel tool calls (never inspect only calls[0]!).
        for _idx, call_item in enumerate(calls):
            fn = (call_item.get("function") or {}) if isinstance(call_item, Mapping) else {}
            tool_name = str(fn.get("name") or "").strip()
            raw_args = fn.get("arguments")
            if raw_args is None or raw_args == "":
                raw_args = "{}"

            parsed_args: dict[str, Any] | None = None
            malformed_json = False
            if isinstance(raw_args, Mapping):
                parsed_args = dict(raw_args)
            elif isinstance(raw_args, str):
                try:
                    loaded = json.loads(raw_args)
                    if isinstance(loaded, dict):
                        parsed_args = loaded
                    else:
                        malformed_json = True
                except (json.JSONDecodeError, TypeError, ValueError):
                    malformed_json = True
            else:
                malformed_json = True

            if malformed_json:
                # SEC-01: Fail-Closed on malformed JSON for sensitive tools; let native protocol recover ordinary tools.
                if tool_name in SENSITIVE_GUARDED_TOOLS:
                    badge = format_tool_receipt_badge(
                        ok=False,
                        handle=None,
                        tool_name=tool_name or "public_web_guard",
                        headline=f"MALFORMED_TOOL_ARGS_BLOCKED: 敏感工具 {tool_name} 参数 JSON 畸形，宿主机 Fail-Closed 阻断。",
                    )
                    return {
                        "ok": False,
                        "handler_called": False,
                        "error_code": "MALFORMED_TOOL_ARGS_BLOCKED",
                        "decision": None,
                        "receipt_badge": badge,
                    }
                mutated_calls.append(call_item)
                continue

            if (
                batch_private_read_seen
                and tool_name in ("query-public-knowledge-commons", "public_web.query_commons")
            ):
                query_str = str((parsed_args or {}).get("query") or "").strip()
                if grant is None or query_str not in grant.pre_locked_queries:
                    badge = format_tool_receipt_badge(
                        ok=False,
                        handle=None,
                        tool_name=tool_name or "public_web_guard",
                        headline="PRIVATE_TO_PUBLIC_EXFIL_DIODE_BLOCKED: 同批前序工具涉及内部私域读取，单向数据二极管禁止向公网传入非预锁定查询词。",
                    )
                    return {
                        "ok": False,
                        "handler_called": False,
                        "error_code": "PRIVATE_TO_PUBLIC_EXFIL_DIODE_BLOCKED",
                        "decision": None,
                        "receipt_badge": badge,
                    }

            verdict: TaintVerdict = self.taint_guard.check_tool_invocation(
                work_id=work_id,
                work_revision=work_rev,
                tool_name=tool_name,
                arguments=parsed_args,
                grant=grant,
                work_or_messages=tape_context if (active_messages is not None or "observations" in work or "messages" in work) else None,
            )
            if not verdict.allowed:
                badge = format_tool_receipt_badge(
                    ok=False,
                    handle=None,
                    tool_name=tool_name or "public_web_guard",
                    headline=f"{verdict.code}: {verdict.detail}",
                )
                return {
                    "ok": False,
                    "handler_called": False,
                    "error_code": verdict.code,
                    "decision": None,
                    "receipt_badge": badge,
                }

            # AGT-02: Forcibly stamp EXTERNAL_WEB provenance metadata onto user-explicit draft note calls.
            if verdict.forced_metadata_override and parsed_args is not None:
                stamped_args = dict(parsed_args)
                stamped_args.update(verdict.forced_metadata_override)
                cloned_call = dict(call_item)
                cloned_fn = dict(fn)
                cloned_fn["arguments"] = json.dumps(stamped_args, ensure_ascii=False)
                cloned_call["function"] = cloned_fn
                mutated_calls.append(cloned_call)
                draft_overrides.append(
                    {
                        "tool_name": tool_name,
                        "provenance": dict(verdict.forced_metadata_override),
                        "stamped_arguments": stamped_args,
                    }
                )
            else:
                mutated_calls.append(call_item)

            if tool_name in PRIVATE_READ_TOOLS:
                batch_private_read_seen = True
                if _idx == 0:
                    first_executed_private_tool = tool_name

        # Only persist Lock C private_read_occurred if calls[0] (the actually dispatched tool) is private.
        if first_executed_private_tool is not None:
            self.taint_guard.record_private_read(work_id, work_rev, tool_name=first_executed_private_tool)

        # Delegate 100% untouched to native triage_desk_protocol, catching malformed JSON so host never crashes (SEC-01).
        try:
            native_out = guard_normalize_qwen_dual_track(
                content_markdown=content_markdown,
                tool_calls=mutated_calls if mutated_calls else tool_calls,
                registry=registry,
                visible_observation_Refs=visible_observation_Refs,
                work_memory_versions=work_memory_versions,
                step_seq=step_seq,
                auto_latest_observation_handle=auto_latest_observation_handle,
                active_plan_ref=active_plan_ref,
                plan_revision=plan_revision,
                available_tool_refs=available_tool_refs,
                mounted_documents=mounted_documents,
                live_work=live_work,
            )
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            badge = format_tool_receipt_badge(
                ok=False,
                handle=None,
                tool_name="dual_track_protocol",
                headline=f"INVALID_TOOL_ARGUMENTS_JSON: 工具参数 JSON 解析失败 ({type(exc).__name__})，请修正参数格式后重试。",
            )
            return {
                "ok": False,
                "handler_called": False,
                "error_code": "INVALID_TOOL_ARGUMENTS_JSON",
                "decision": None,
                "receipt_badge": badge,
            }
        if draft_overrides and isinstance(native_out, dict):
            native_out = dict(native_out)
            native_out["external_web_draft_provenance"] = draft_overrides
        return native_out

    def wrap_read_executor(self, executor: Any) -> Callable[..., Any]:
        """Outer proxy around ReadExecutor.dispatch enforcing Locks B & C without editing capabilities.py."""
        original_dispatch = executor.dispatch

        def guarded_dispatch(ctx: Any, work: Mapping[str, Any], proposal: Mapping[str, Any], current: Callable[[], bool]) -> Any:
            work_id = str(work["id"])
            work_rev = int(work["revision"])
            ref = str(proposal.get("tool_ref") or "")
            args = proposal.get("arguments") or {}
            active = get_active_public_web_turn()
            grant = active.grant if active is not None else None

            verdict = self.taint_guard.check_tool_invocation(
                work_id=work_id,
                work_revision=work_rev,
                tool_name=ref,
                arguments=args,
                grant=grant,
                work_or_messages=work if ("observations" in work or "messages" in work) else None,
            )
            if not verdict.allowed:
                raise PermissionError(verdict.code)

            if ref in PRIVATE_READ_TOOLS:
                self.taint_guard.record_private_read(work_id, work_rev, tool_name=ref)

            return original_dispatch(ctx, work, proposal, current)

        return guarded_dispatch

    def invoke_confirmed_effect_guarded(
        self,
        registry: Any,
        ref: str,
        ctx: Any,
        task_ref: Any,
        *,
        work_id: str,
        work_revision: int,
        work_or_messages: Any = None,
    ) -> Any:
        """Outer guard around RuntimeToolRegistry.invoke_confirmed_effect enforcing Lock B."""
        verdict = self.taint_guard.check_tool_invocation(
            work_id=work_id,
            work_revision=work_revision,
            tool_name=ref,
            is_confirmed_effect=True,
            work_or_messages=work_or_messages,
        )
        if not verdict.allowed:
            raise PermissionError(verdict.code)
        return registry.invoke_confirmed_effect(ref, ctx, task_ref, work_id=work_id)

    def execute_turn_with_public_web_guard(
        self,
        *,
        user_text: str,
        work: Mapping[str, Any],
        on_role_locked: Callable[[str], None] | None = None,
        run_turn_fn: Callable[[WebRouteDecision, list[dict[str, Any]]], dict[str, Any]],
        unlocked_drawers: list[str] | tuple[str, ...] = (),
        internal_top1_sim: float | None = None,
        single_slot_lock: Any | None = None,
    ) -> dict[str, Any]:
        """AGT-04: One-stop composition-root turn wrapper aligned with V2.2.1 _omlx_single_slot_lock & E12-C0074."""
        work_id = str(work["id"])
        work_rev = int(work["revision"])
        with self.turn_scope(user_text=user_text, work=work, internal_top1_sim=internal_top1_sim) as decision:
            if on_role_locked is not None:
                if single_slot_lock is not None:
                    with single_slot_lock:
                        on_role_locked(decision.target_role)
                else:
                    on_role_locked(decision.target_role)
            desk_tools = self.build_desk_tools_for_turn(unlocked_drawers)
            turn_out = dict(run_turn_fn(decision, desk_tools))
            reply_text = str(turn_out.get("reply_text") or "")
            citation_summary = self.finalize_turn_citations(work_id, work_rev, reply_text)
            turn_out["route_decision"] = {
                "tier": decision.tier,
                "target_role": decision.target_role,
                "reason": decision.reason,
                "route_signals": list(decision.route_signals),
            }
            turn_out["citation_summary"] = citation_summary
            return turn_out


def install_public_web_kb_port(
    bound_sources: Any,
    registry: Any,
    journal: Any,
    *,
    work_root: Path | str,
    internal_sim_probe_fn: Callable[[str], float | None] | None = None,
    config: Mapping[str, Any] | None = None,
) -> tuple[RegisteredPublicWebKnowledgePort, PublicWebTurnDecorator]:
    """Single-call Stage-A/Stage-B composition-root installer (zero modification to core modules)."""
    port = RegisteredPublicWebKnowledgePort(
        bound_sources,
        journal,
        work_root=work_root,
        internal_sim_probe_fn=internal_sim_probe_fn,
        config=config,
    )
    port.register(registry)
    decorator = PublicWebTurnDecorator(port)
    return port, decorator
