"""Declarative Zero-Elif Attachment Recall, Scope Dispatch, Read-Window Budget & Work Snapshot Sanitizer (v1.0.38.0-turtle).

Replaces legacy procedural ``if/elif`` cascades in ``adaptive_tools.find_archive``,
``runtime_registry._source_window_for``, and ad-hoc transient scratchpad keys on persisted ``work`` dicts:
1. ``ARCHIVE_SCOPE_DISPATCH_TABLE``: O(1) table dispatch by ``scope``; strictly isolates ``ATTACHMENTS``
   from ``_topic_page`` message-body scanning.
2. ``AttachmentRecallSpec`` & ``RECALL_STAGE_TRANSITIONS``: Two-stage recall state machine
   (Stage 1 hard structural ``M03 + author + file_ext`` gate -> Stage 2 soft ``query`` term ranker)
   with ``author_ids`` SQL pushdown so screenshot traffic never evicts earlier documents and
   synonym/paraphrase queries (e.g. ``query="上课"`` vs ``"课时记录.md"``) never zero out structural hits.
3. ``READ_WINDOW_POLICY_TABLE`` & ``compute_tier6_cloud_deadline_s``: Budget-aware deadline clamping
   preserving a mandatory ``>= 1500 ms`` settlement margin inside ``SourceReadMeter``.
4. ``sanitize_persisted_work_snapshot``: Pure recursive normalizer guaranteeing ``str`` dict keys and
   stripping unserializable runtime handles before ``json.dumps(..., sort_keys=True)`` checkpointing.

All functions maintain ``elif == 0`` and ``max_fn_if <= 6``.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import threading
import time
from typing import Any, Callable

TRANSIENT_RUNTIME_WORK_KEYS: frozenset[str] = frozenset({
    "_superseded_by_topic_burst_event",
    "_owner_lock",
    "_admission_park",
    "_queued_sealed_supplements",
    "_queue_entered_mono",
})

_JSON_SCALAR_TYPES: tuple[type, ...] = (str, int, float, bool, type(None))

# Table-driven Stage-2 transition table keyed by:
#   (has_structural_anchor: bool, has_query_terms: bool, has_term_hit: bool)
# Maps to: (admitted: bool, match_stage_label: str)
RECALL_STAGE_TRANSITIONS: dict[tuple[bool, bool, bool], tuple[bool, str]] = {
    (True, True, True): (True, "EXACT_STRUCTURAL_AND_TERM"),
    (True, True, False): (True, "STRUCTURAL_ANCHOR_RECALL"),
    (True, False, True): (True, "STRUCTURAL_BROWSE"),
    (True, False, False): (True, "STRUCTURAL_BROWSE"),
    (False, True, True): (True, "PURE_TERM_RECALL"),
    (False, True, False): (False, "REJECTED_NO_TERM_HIT"),
    (False, False, True): (True, "WILDCARD_BROWSE"),
    (False, False, False): (True, "WILDCARD_BROWSE"),
}

# Declarative ReadWindow sizing table keyed by output_type or tool_key.
# Values: (window_ms, max_vm_steps_override_or_None, use_native_doc_max_bytes: bool)
READ_WINDOW_POLICY_BY_TOOL_KEY: dict[str, tuple[int, int | None, bool]] = {
    "document.mount": (35_000, None, False),
    "document.search": (12_000, None, True),
}

READ_WINDOW_POLICY_BY_OUTPUT_TYPE: dict[str, tuple[int, int | None, bool]] = {
    "WorkArchiveDirectory": (12_000, 600_000, False),
    "FileCandidateManifest": (12_000, 600_000, False),
}

DEFAULT_READ_WINDOW_POLICY: tuple[int, int | None, bool] = (5_000, None, False)

SETTLEMENT_SAFETY_MARGIN_MS: int = 1_500
MIN_CLOUD_SCAN_BUDGET_MS: int = 600
MAX_CLOUD_SCAN_BUDGET_S: float = 3.5


@dataclass(frozen=True)
class AttachmentRecallSpec:
    author_cf: str
    author_ids: tuple[str, ...]
    req_exts: frozenset[str]
    shard_terms: tuple[str, ...]
    resolver: Callable[[str], str] | None

    @property
    def has_structural_anchor(self) -> bool:
        return bool(self.author_cf or self.req_exts)

    @property
    def structural_base_score(self) -> int:
        return (4 if self.author_cf else 0) + (2 if self.req_exts else 0)

    def _fill_author_and_state(self, out: dict[str, Any]) -> None:
        aid = str(out.get("author") or "")
        if aid and not out.get("author_name") and callable(self.resolver):
            resolved_nm = str(self.resolver(aid) or "")
            if resolved_nm:
                out["author_name"] = resolved_nm
        if "acquisition_state" not in out and out.get("candidate_kind") == "ATTACHMENT_OCCURRENCE":
            has_stored = bool(out.get("storage_ref_id") or out.get("sha256"))
            out["acquisition_state"] = ("REGISTERED_KEY", "STORED")[has_stored]

    def enrich_candidate(self, cand: dict[str, Any]) -> dict[str, Any]:
        out = dict(cand)
        fname = str(out.get("filename") or out.get("title") or "")
        if "file_ext" not in out:
            raw_ext = Path(fname).suffix if fname else str(out.get("media_type") or "")
            out["file_ext"] = raw_ext.lower().lstrip(".")
        if "has_file_key" not in out and out.get("candidate_kind") == "ATTACHMENT_OCCURRENCE":
            out["has_file_key"] = bool(out.get("file_key"))
        self._fill_author_and_state(out)
        return out

    def _passes_author_gate(self, enriched: dict[str, Any]) -> bool:
        if not self.author_cf:
            return True
        a_id = str(enriched.get("author") or "").strip()
        if a_id and a_id in self.author_ids:
            return True
        a_id_cf = a_id.casefold()
        a_nm_cf = str(enriched.get("author_name") or "").casefold()
        return bool(self.author_cf in a_id_cf or (a_nm_cf and self.author_cf in a_nm_cf))

    def _passes_ext_gate(self, enriched: dict[str, Any]) -> bool:
        if not self.req_exts:
            return True
        fext = str(enriched.get("file_ext") or "").casefold()
        rtype = str(enriched.get("resource_type") or enriched.get("media_type") or "").casefold()
        return bool(fext in self.req_exts or rtype in self.req_exts)

    def evaluate(self, cand: dict[str, Any]) -> tuple[bool, int, str]:
        enriched = self.enrich_candidate(cand)
        if not self._passes_author_gate(enriched) or not self._passes_ext_gate(enriched):
            return False, 0, "REJECTED_STRUCTURAL_GATE"
        haystack = " ".join(
            str(enriched.get(k) or "")
            for k in (
                "filename", "title", "file_ext", "author", "author_name",
                "asset_id", "occurrence_ref", "file_key", "message_ref",
                "thread_id", "root_id", "resource_type", "category", "media_type",
            )
        ).casefold()
        term_hits = sum(1 for t in self.shard_terms if t in haystack)
        state_key = (self.has_structural_anchor, bool(self.shard_terms), term_hits > 0)
        admitted, stage_label = RECALL_STAGE_TRANSITIONS[state_key]
        if not admitted:
            return False, 0, stage_label
        score = max(1, self.structural_base_score + term_hits * 10)
        return True, score, stage_label


def resolve_author_pushdown_ids(sources: Any, raw_author: str) -> tuple[str, ...]:
    """Resolve human author filter (e.g. 'Member02') or raw open_id to SQL-pushdown sender IDs."""
    cleaned = str(raw_author or "").strip()
    if not cleaned:
        return ()
    direct_fn = getattr(sources, "_resolve_member_author_ids", None)
    resolved = tuple(str(x).strip() for x in (direct_fn(cleaned) if callable(direct_fn) else ()) if str(x).strip())
    if resolved:
        return tuple(dict.fromkeys(resolved))
    if cleaned.startswith(("ou_", "mem_")):
        return (cleaned,)
    return ()


def resolve_read_window_policy(
    tool_key: str,
    output_type: str,
    args: dict[str, Any],
    host: Any,
) -> tuple[int, int | None, int | None]:
    """Return ``(window_ms, max_vm_steps_or_None, max_bytes_or_None)`` via table lookup (``elif == 0``)."""
    is_att_doc_search = bool(
        tool_key == "document.search"
        and isinstance(args.get("artifact_id"), str)
        and args["artifact_id"].startswith("attachment:")
    )
    is_pull_mount = bool(tool_key == "document.mount" and callable(getattr(host, "on_demand_pull", None)))
    eff_tool_key = tool_key if (is_att_doc_search or is_pull_mount) else ""
    win_ms, vm_steps, use_doc_bytes = (
        READ_WINDOW_POLICY_BY_TOOL_KEY.get(eff_tool_key)
        or READ_WINDOW_POLICY_BY_OUTPUT_TYPE.get(output_type)
        or DEFAULT_READ_WINDOW_POLICY
    )
    if bool(args.get("expand_all")) and output_type == "WorkArchiveDirectory":
        win_ms = max(win_ms, 15_000)
    max_bytes = None
    if use_doc_bytes:
        doc_settings = getattr(getattr(host, "documents", None), "settings", None) or {}
        raw_cap = int(doc_settings.get("max_bytes") or (30 << 20))
        max_bytes = min(64 << 20, raw_cap + (1 << 20))
    return win_ms, vm_steps, max_bytes


def compute_tier6_cloud_deadline_s(
    meter: Any,
    *,
    has_local_hits: bool,
    force_cloud_backfill: bool,
    now_ms_fn: Callable[[], float] | None = None,
) -> float:
    """Compute bounded Tier-6 Feishu cloud scan budget inside current ReadWindow safety margin."""
    if has_local_hits and not force_cloud_backfill:
        return 0.0
    window = getattr(meter, "window", None)
    deadline_ms = getattr(window, "deadline_ms", None)
    if not isinstance(deadline_ms, (int, float)) or deadline_ms <= 0:
        return MAX_CLOUD_SCAN_BUDGET_S
    clock_ms = float(now_ms_fn() if callable(now_ms_fn) else time.time() * 1000.0)
    usable_ms = float(deadline_ms) - clock_ms - float(SETTLEMENT_SAFETY_MARGIN_MS)
    if usable_ms < float(MIN_CLOUD_SCAN_BUDGET_MS):
        return 0.0
    return min(MAX_CLOUD_SCAN_BUDGET_S, round(usable_ms / 1000.0, 3))


def _is_unserializable_runtime_handle(value: Any) -> bool:
    if callable(value):
        return True
    return isinstance(value, (threading.Event, threading.Thread)) or hasattr(value, "acquire")


def _sanitize_mapping(mapping: dict[Any, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for raw_k, raw_v in mapping.items():
        str_k = raw_k if isinstance(raw_k, str) else str(raw_k)
        if str_k in TRANSIENT_RUNTIME_WORK_KEYS or _is_unserializable_runtime_handle(raw_v):
            continue
        cleaned[str_k] = sanitize_persisted_work_snapshot(raw_v)
    return cleaned


def _sanitize_sequence(seq: list[Any] | tuple[Any, ...] | set[Any] | frozenset[Any]) -> list[Any]:
    items = [sanitize_persisted_work_snapshot(x) for x in seq if not _is_unserializable_runtime_handle(x)]
    if isinstance(seq, (set, frozenset)):
        return sorted(items, key=str)
    return items


_CONTAINER_SANITIZERS: tuple[tuple[type | tuple[type, ...], Callable[[Any], Any]], ...] = (
    (dict, _sanitize_mapping),
    ((list, tuple, set, frozenset), _sanitize_sequence),
)


def _serialize_custom_work_model(value: Any) -> Any:
    if hasattr(value, "tool_mask") and hasattr(value, "retrieval_mask"):
        from xcsoa_runtime.workspace.work_root_envelope import serialize_work_root_envelope
        serialized = serialize_work_root_envelope(value)
        if serialized is not None:
            return serialized
    return str(value)


def sanitize_persisted_work_snapshot(value: Any) -> Any:
    """Ensure persisted Work snapshots contain strictly ``str`` dict keys and JSON-safe primitives."""
    if isinstance(value, _JSON_SCALAR_TYPES):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    for target_types, handler in _CONTAINER_SANITIZERS:
        if isinstance(value, target_types):
            return handler(value)
    return _serialize_custom_work_model(value)


def dispatch_find_archive_scope(
    scope: str,
    handlers: dict[str, Callable[[], dict[str, Any]]],
) -> dict[str, Any]:
    """O(1) table dispatch for ``find_archive`` scopes (``ATTACHMENTS``, ``TOPICS``, ``CURRENT_TOPIC``, ``WORKS``)."""
    runner = handlers.get(scope)
    if runner is None:
        raise ValueError("ARCHIVE_SCOPE_INVALID")
    return runner()


def select_ranked_attachment_entries(
    staged: list[tuple[tuple[int, int, int], dict[str, Any], Any]],
    limit: int,
) -> list[tuple[tuple[int, int, int], dict[str, Any], Any]]:
    """State-machine output selector: prefer EXACT_STRUCTURAL_AND_TERM hits when present; fall back to STRUCTURAL_ANCHOR_RECALL when 0 literal term hits exist."""
    if not staged:
        return []
    exact_entries = [e for e in staged if e[1].get("recall_stage") != "STRUCTURAL_ANCHOR_RECALL"]
    chosen = exact_entries if exact_entries else staged
    chosen.sort(key=lambda entry: entry[0])
    return chosen[:limit]
