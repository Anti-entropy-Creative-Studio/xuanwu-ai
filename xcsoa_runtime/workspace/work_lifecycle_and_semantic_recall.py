"""v1.0.43.6 Universal Work Lifecycle, Terminal IDLE_CLOSE Closure, Lock-Free Semantic Recall, and 7d Sidecar Persistence.

Design invariants:
- 1 Requirement = 1 Mechanism, strictly table-driven.
- ZERO `elif` statements across the entire module.
- Every function maintains AST branch count `(If + IfExp + Match) <= 4`.
- ZERO hardcoded CJK business-intent regexes or keyword buckets (reuses `grammar_manifest`
  and `ctx_review_and_v1034_bridge._LOW_SIGNAL_ACK_SET`).
- ZERO SQLite DDL mutations and ZERO mutations inside CAS `work_root` / `journal.root`.
- `:1234` embedding and Laya Stage-1 probes are pre-warmed strictly outside `io_lock` and `controller.lock`.
- Post-commit `DERIVED_FROM` lineage is written strictly outside `storage.py` sealed
  `_STAGE_KINDS` ingress transactions (idempotent on `prepare_v1034_turn_context`).
"""
from __future__ import annotations

from collections import OrderedDict
import copy
from dataclasses import dataclass, field
import json
import os
import pathlib
import re
import tempfile
import threading
import time
from typing import Any, Callable, Mapping


WORK_INITIAL_HOT_WINDOW_MS = 3_600_000
WORK_POST_1H_IDLE_RECYCLE_MS = 1_800_000
WORK_MAX_LIFETIME_CAP_MS = 86_400_000
WORK_HIGH_FREQ_MIN_INTERACTIONS = 20
SEVEN_DAYS_MS = 7 * 86_400_000

SEMANTIC_RECALL_HIGH_THRESHOLD = 0.62
SEMANTIC_RECALL_GREY_THRESHOLD = 0.48
SEMANTIC_RECALL_LAYA_PROB_THRESHOLD = 0.45

RECYCLED_SNAPSHOTS_SIDECAR_SCHEMA = "XUANWU_RECYCLED_WORK_SNAPSHOTS_V1"
RECYCLED_SNAPSHOTS_DIRNAME = "RecycledWorkSnapshots"
MAX_PERSISTED_SCOPE_SNAPSHOTS = 64
MAX_PREWARM_CACHE_ENTRIES = 32

_ASCII_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._-]{1,47}")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]{2,}")
_ASCII_STOPWORDS = frozenset({
    "the", "and", "for", "are", "but", "not", "you", "all", "can", "had",
    "her", "was", "one", "our", "out", "has", "his", "how", "man", "new",
    "now", "old", "see", "two", "way", "who", "did", "get", "let", "put",
    "say", "she", "too", "use", "with", "this", "that", "from", "have",
    "what", "when", "where", "which", "will", "about", "there", "their",
    "would", "could", "should", "been", "into", "than", "then", "them",
    "file", "work", "json", "txt", "md", "pdf", "doc", "docx",
})
_UNRECOVERABLE_CLOSE_STATES = frozenset({"CLOSE_PENDING", "CLOSED"})


@dataclass
class RecycledWorkSnapshot:
    """Typed contract for a recycled or closed work metadata snapshot (7-day retention)."""

    work_id: str
    work_ref: str
    goal: str = ""
    recent_texts: list[str] = field(default_factory=list)
    message_refs: list[str] = field(default_factory=list)
    speaker_id: str = ""
    member_id: str = ""
    chat_id: str = ""
    topic_root_id: str = ""
    thread_id: str = ""
    authenticated_scope: str = ""
    has_file: bool = False
    file_handles: list[str] = field(default_factory=list)
    filenames: list[str] = field(default_factory=list)
    handoff_summary: str = ""
    recycled_at_ms: int = 0
    updated_at_ms: int = 0
    is_wake_or_empty: bool = False
    revision: int = 1
    active_context_id: str = ""
    pinned_att_handles: dict[str, Any] = field(default_factory=dict)
    batched_work_memories: list[Any] = field(default_factory=list)
    embedding_768: list[float] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "work_id": self.work_id,
            "work_ref": self.work_ref,
            "goal": self.goal,
            "recent_texts": list(self.recent_texts),
            "message_refs": list(self.message_refs),
            "speaker_id": self.speaker_id,
            "member_id": self.member_id,
            "chat_id": self.chat_id,
            "topic_root_id": self.topic_root_id,
            "thread_id": self.thread_id,
            "authenticated_scope": self.authenticated_scope,
            "has_file": bool(self.has_file),
            "file_handles": list(self.file_handles),
            "filenames": list(self.filenames),
            "handoff_summary": self.handoff_summary,
            "recycled_at_ms": int(self.recycled_at_ms),
            "updated_at_ms": int(self.updated_at_ms),
            "is_wake_or_empty": bool(self.is_wake_or_empty),
            "revision": int(self.revision or 1),
            "active_context_id": self.active_context_id,
            "pinned_att_handles": copy.deepcopy(self.pinned_att_handles),
            "batched_work_memories": copy.deepcopy(self.batched_work_memories),
            "embedding_768": list(self.embedding_768),
        }

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> RecycledWorkSnapshot:
        wid = str(raw.get("work_id") or "").strip()
        pinned = raw.get("pinned_att_handles")
        vec = raw.get("embedding_768")
        return cls(
            work_id=wid,
            work_ref=str(raw.get("work_ref") or f"work:{wid}"),
            goal=str(raw.get("goal") or "").strip()[:240],
            recent_texts=[str(t).strip() for t in (raw.get("recent_texts") or ()) if str(t).strip()][-3:],
            message_refs=[str(m).strip() for m in (raw.get("message_refs") or ()) if str(m).strip()],
            speaker_id=str(raw.get("speaker_id") or raw.get("member_id") or ""),
            member_id=str(raw.get("member_id") or ""),
            chat_id=str(raw.get("chat_id") or ""),
            topic_root_id=str(raw.get("topic_root_id") or ""),
            thread_id=str(raw.get("thread_id") or ""),
            authenticated_scope=str(raw.get("authenticated_scope") or ""),
            has_file=bool(raw.get("has_file")),
            file_handles=[str(h) for h in (raw.get("file_handles") or ()) if str(h).strip()][:8],
            filenames=[str(n) for n in (raw.get("filenames") or ()) if str(n).strip()][:8],
            handoff_summary=str(raw.get("handoff_summary") or "")[:800],
            recycled_at_ms=int(raw.get("recycled_at_ms") or 0),
            updated_at_ms=int(raw.get("updated_at_ms") or raw.get("recycled_at_ms") or 0),
            is_wake_or_empty=bool(raw.get("is_wake_or_empty")),
            revision=max(1, int(raw.get("revision") or 1)),
            active_context_id=str(raw.get("active_context_id") or ""),
            pinned_att_handles=copy.deepcopy(dict(pinned)) if isinstance(pinned, Mapping) else {},
            batched_work_memories=copy.deepcopy(list(raw.get("batched_work_memories") or ())),
            embedding_768=[float(x) for x in vec] if isinstance(vec, (list, tuple)) and len(vec) >= 4 else [],
        )


@dataclass
class SemanticRecallRuntimeState:
    """Thread-safe typed state container replacing untyped runtime.__dict__ scatter."""

    snapshots: dict[str, dict[str, Any]] = field(default_factory=dict)
    candidate_vec_cache: dict[tuple[int, str], list[float]] = field(default_factory=dict)
    query_vec_cache: OrderedDict[tuple[int, str], list[float]] = field(default_factory=OrderedDict)
    laya_probe_cache: OrderedDict[tuple[int, str, str], bool] = field(default_factory=OrderedDict)
    last_decision: dict[str, Any] = field(default_factory=dict)
    loaded_sidecar_mtime_ns: int = -1
    lock: threading.RLock = field(default_factory=threading.RLock)


def _ensure_recall_state(runtime: Any) -> SemanticRecallRuntimeState:
    existing = runtime.__dict__.get("_semantic_recall_state")
    if isinstance(existing, SemanticRecallRuntimeState):
        _sync_legacy_snapshot_dict_alias(runtime, existing)
        return existing
    state = SemanticRecallRuntimeState()
    legacy_snaps = runtime.__dict__.get("_recycled_work_snapshots")
    if isinstance(legacy_snaps, dict):
        state.snapshots = legacy_snaps
    runtime.__dict__["_semantic_recall_state"] = state
    runtime.__dict__["_recycled_work_snapshots"] = state.snapshots
    return state


def _sync_legacy_snapshot_dict_alias(runtime: Any, state: SemanticRecallRuntimeState) -> None:
    cur = runtime.__dict__.get("_recycled_work_snapshots")
    if isinstance(cur, dict) and cur is not state.snapshots:
        state.snapshots.update(cur)
    runtime.__dict__["_recycled_work_snapshots"] = state.snapshots


def _build_universal_work_lifecycle_table() -> dict[tuple[bool, bool, bool, bool, bool, bool], str]:
    """Build deterministic FSM-2 lifecycle lookup table (0 elif, precedence-ordered)."""
    table: dict[tuple[bool, bool, bool, bool, bool, bool], str] = {}
    for closed in (False, True):
        for arch_24h in (False, True):
            for rec_24h in (False, True):
                for rec_idle in (False, True):
                    for is_hf in (False, True):
                        for is_1h in (False, True):
                            table[(closed, arch_24h, rec_24h, rec_idle, is_hf, is_1h)] = _pick_lifecycle_state(
                                closed, arch_24h, rec_24h, rec_idle, is_hf, is_1h,
                            )
    return table


def _pick_lifecycle_state(
    closed: bool, arch_24h: bool, rec_24h: bool, rec_idle: bool, is_hf: bool, is_1h: bool,
) -> str:
    state = "IDLE_COOLING_24H"
    for cond, label in (
        (is_1h, "ACTIVE_1H_WINDOW"),
        (is_hf, "SUSTAINED_HIGH_FREQ"),
        (rec_idle, "RECYCLED_1H_PLUS_30M_IDLE"),
        (rec_24h, "RECYCLED_24H_CAP"),
        (arch_24h, "ARCHIVED_24H_IDLE"),
        (closed, "CLOSED"),
    ):
        if cond:
            state = label
    return state


UNIVERSAL_WORK_LIFECYCLE_TABLE = _build_universal_work_lifecycle_table()


SEMANTIC_RECALL_DECISION_TABLE: dict[tuple[bool, bool, bool, bool], str] = {
    (hi, grey, laya_ok, overlap): (
        "RESUME_RECYCLED_WORK" if (hi or (grey and laya_ok and overlap)) else "CLEAN_NEW_WORK"
    )
    for hi in (False, True)
    for grey in (False, True)
    for laya_ok in (False, True)
    for overlap in (False, True)
}


def compute_universal_work_recycle_at_ms(created_at_ms: int, last_user_msg_ms: int) -> int:
    """Return min(created + 24h, max(created + 1h, last_user_msg + 30m))."""
    created = int(created_at_ms)
    last_msg = int(last_user_msg_ms)
    return min(
        created + WORK_MAX_LIFETIME_CAP_MS,
        max(created + WORK_INITIAL_HOT_WINDOW_MS, last_msg + WORK_POST_1H_IDLE_RECYCLE_MS),
    )


def evaluate_universal_work_rolling_lifecycle(
    interaction_stamps_ms: Any,
    terminal_stamps_ms: Any,
    now_ms: int,
    *,
    closed: bool = False,
    has_incomplete_obligations: bool = False,
    created_at_ms: int | None = None,
) -> dict[str, Any]:
    """Table-driven universal lifecycle evaluator compatible with `test_v1043_0` contracts."""
    now_val = int(now_ms)
    valid_i = [int(ts) for ts in (interaction_stamps_ms or ()) if isinstance(ts, int) and ts <= now_val]
    valid_t = [int(ts) for ts in (terminal_stamps_ms or ()) if isinstance(ts, int) and ts <= now_val]
    last_i = max(valid_i, default=0)
    anchor_ms = max(last_i, max(valid_t, default=0))
    created = _resolve_created_anchor(created_at_ms, valid_i, anchor_ms)
    recycle_at = compute_universal_work_recycle_at_ms(created, last_i or created) if created > 0 else 0
    recent_1h = sum(1 for ts in valid_i if (now_val - ts) <= WORK_INITIAL_HOT_WINDOW_MS)
    return _format_lifecycle_result(
        now_val, created, last_i, anchor_ms, recycle_at, recent_1h,
        bool(closed), bool(has_incomplete_obligations),
    )


def _resolve_created_anchor(created_at_ms: int | None, valid_i: list[int], anchor_ms: int) -> int:
    if isinstance(created_at_ms, int) and created_at_ms > 0:
        return int(created_at_ms)
    if valid_i:
        return min(valid_i)
    return anchor_ms


def _format_lifecycle_result(
    now_val: int,
    created: int,
    last_i: int,
    anchor_ms: int,
    recycle_at: int,
    recent_1h: int,
    closed: bool,
    has_incomplete: bool,
) -> dict[str, Any]:
    arch_24h = anchor_ms > 0 and now_val >= (anchor_ms + WORK_MAX_LIFETIME_CAP_MS)
    rec_24h = created > 0 and (not arch_24h) and now_val >= (created + WORK_MAX_LIFETIME_CAP_MS)
    rec_idle = created > 0 and recycle_at > 0 and now_val >= recycle_at and (not rec_24h) and (not arch_24h)
    should_recycle = bool((not closed) and (arch_24h or rec_24h or rec_idle))
    is_hf = recent_1h >= WORK_HIGH_FREQ_MIN_INTERACTIONS and (not should_recycle)
    is_1h = last_i > 0 and (now_val - last_i) <= WORK_INITIAL_HOT_WINDOW_MS
    state = UNIVERSAL_WORK_LIFECYCLE_TABLE[(closed, arch_24h, rec_24h, rec_idle, is_hf, is_1h)]
    return {
        "lifecycle_state": state,
        "recent_1h_interactions": recent_1h,
        "high_freq_renewed": bool(is_hf),
        "anchor_ms": anchor_ms if anchor_ms > 0 else None,
        "idle_archive_at_ms": (anchor_ms + WORK_MAX_LIFETIME_CAP_MS) if anchor_ms > 0 else None,
        "recycle_at_ms": recycle_at if recycle_at > 0 else None,
        "should_recycle": should_recycle,
        "closed_equals_success": False,
        "audit_flag": "INCOMPLETE_AT_CLOSE" if (closed and has_incomplete) else "NONE",
    }


def _unwrap_runtime(runtime_or_controller: Any) -> Any:
    if runtime_or_controller is None:
        return None
    inner = getattr(runtime_or_controller, "_runtime", None)
    return inner if inner is not None else runtime_or_controller


def is_universal_work_lifecycle_active(runtime_or_controller: Any) -> bool:
    """Return True when dual-track, unified P2P, or group-topic drawer mode is active."""
    rt = _unwrap_runtime(runtime_or_controller)
    if rt is None:
        return False
    sources = getattr(rt, "sources", rt)
    return bool(
        getattr(rt, "_unified_1work_ncontexts", False)
        or getattr(rt, "_group_topic_drawer", False)
        or getattr(rt, "_universal_work_lifecycle", False)
        or getattr(sources, "_dual_track_pre_expand", False)
        or getattr(sources, "_universal_work_lifecycle", False)
    )


def resolve_idle_initial_due_ms(controller: Any, host: Any, *, restored: bool) -> int:
    """Return 0 for restored works, +1h when universal lifecycle is active, else +24h."""
    if restored:
        return 0
    now_ms = int(host.clock_ms())
    window = WORK_INITIAL_HOT_WINDOW_MS if is_universal_work_lifecycle_active(controller) else WORK_MAX_LIFETIME_CAP_MS
    return now_ms + window


def next_idle_due_after_task_terminal(controller: Any, deadline: int, terminal_ms: int) -> int:
    """Prevent background TASK_TERMINAL events from extending universal lifecycle deadlines."""
    if is_universal_work_lifecycle_active(controller):
        return deadline
    if deadline and terminal_ms < deadline:
        return max(deadline, terminal_ms + WORK_MAX_LIFETIME_CAP_MS)
    return deadline


def _lawful_user_interaction_stamps_ms(
    work: dict[str, Any],
    rows: list[dict[str, Any]],
    captures: list[dict[str, Any]],
    task_time_ms_fn: Callable[[Any], int],
) -> tuple[list[int], list[int]]:
    refs = {i.get("message_ref") for i in (work.get("inputs") or ()) if isinstance(i, dict) and not i.get("wake_receipt")}
    created_stamps = [
        task_time_ms_fn(r["utc_at"]) for r in rows
        if r.get("kind") == "WORK_CREATED" and r.get("utc_at")
    ]
    row_stamps = [
        task_time_ms_fn(r["utc_at"]) for r in rows
        if r.get("kind") in ("input", "SUPPLEMENT_RECEIVED", "WORK_REVISION_ADVANCED")
        and r.get("reason_ref") != "STALE_HOLD_FOCUS_RECOVERED"
        and r.get("message_ref") in refs and r.get("utc_at")
    ]
    cap_stamps = [task_time_ms_fn(c["utc_at"]) for c in captures if c.get("utc_at")]
    return created_stamps, [*row_stamps, *cap_stamps]


def compute_idle_close_deadline_ms(
    controller: Any,
    work: dict[str, Any],
    rows: list[dict[str, Any]],
    captures: list[dict[str, Any]],
    anchor_ms: int,
    task_time_ms_fn: Callable[[Any], int],
) -> int:
    """Compute universal recycle deadline when active, excluding TASK_TERMINAL pseudo-renewals."""
    if not is_universal_work_lifecycle_active(controller):
        return int(anchor_ms) + WORK_MAX_LIFETIME_CAP_MS
    created_stamps, user_stamps = _lawful_user_interaction_stamps_ms(work, rows, captures, task_time_ms_fn)
    all_lawful = [*created_stamps, *user_stamps]
    created = min(all_lawful) if all_lawful else int(anchor_ms)
    last_user = max(user_stamps) if user_stamps else created
    return compute_universal_work_recycle_at_ms(created, last_user)


def extract_work_created_ms(
    rows: list[dict[str, Any]],
    interaction_stamps_ms: list[int],
    task_time_ms_fn: Callable[[Any], int],
) -> int | None:
    """Return earliest lawful WORK_CREATED or interaction timestamp in milliseconds."""
    c_stamps = [task_time_ms_fn(r["utc_at"]) for r in rows if r.get("kind") == "WORK_CREATED" and r.get("utc_at")]
    pool = [*c_stamps, *[int(x) for x in interaction_stamps_ms if isinstance(x, int) and x > 0]]
    return min(pool) if pool else None


def resolve_listener_idle_eligible_ms(controller: Any, wid: str, anchor_ms: int) -> int:
    """Sync work_listener_view idle_eligible_at_ms with Controller._idle_close_cut."""
    if not is_universal_work_lifecycle_active(controller):
        return int(anchor_ms) + WORK_MAX_LIFETIME_CAP_MS
    return int(controller._idle_close_cut(wid)[0])


def idle_close_sweep_budget(controller: Any, now_ms: int) -> int:
    """Drain all due items in one pass when universal lifecycle is active; else legacy cap 8."""
    total = len(controller._idle_due)
    if is_universal_work_lifecycle_active(controller) and any(int(due) <= int(now_ms) for due in controller._idle_due.values()):
        return total
    return min(8, total)


def _nudge_f0_flywheel_on_idle_close(runtime: Any, controller: Any, work: dict[str, Any], now_ms: int) -> None:
    """WP-43.11-6: Auto-nudge F0 consolidation & 6-subscriber F0CrossLayerLinkageBus upon IDLE_CLOSE."""
    if runtime is None or not isinstance(work, dict):
        return
    try:
        from xcsoa_runtime.context.derived.f0_rag_flywheel_bridge import evaluate_and_nudge_f0_rag_flywheel
        prep = getattr(runtime, "preprocessing", None) or getattr(runtime, "preprocessing_binding", None)
        evaluate_and_nudge_f0_rag_flywheel(
            runtime,
            controller=controller,
            preprocessing_binding=prep,
            work=work,
            context_epoch_folded=True,
            now_ms=int(now_ms or 0),
        )
    except Exception:
        return


def close_expired_idle_work(controller: Any, wid: str, now_ms: int) -> Any:
    """Snapshot recycled metadata and nudge F0 cross-layer flywheel before requesting IDLE_CLOSE."""
    work = controller.works.get(wid)
    rt = getattr(controller, "_runtime", None)
    if isinstance(work, dict):
        record_recycled_work_snapshot(rt, wid, work, now_ms)
        _nudge_f0_flywheel_on_idle_close(rt, controller, work, now_ms)
    return controller.request_work_close(wid, reason="IDLE_CLOSE")


def handle_expired_followup_work(runtime: Any, wid: str, old_work: dict[str, Any], now_ms: int) -> None:
    """Record snapshot, nudge F0 cross-layer flywheel, and safely request IDLE_CLOSE."""
    record_recycled_work_snapshot(runtime, wid, old_work, now_ms)
    controller = getattr(runtime, "controller", None)
    _nudge_f0_flywheel_on_idle_close(runtime, controller, old_work, now_ms)
    if controller is None:
        return
    try:
        controller.request_work_close(wid, reason="IDLE_CLOSE")
    except Exception:
        return


def _controller_clock_ms(controller: Any) -> int:
    host = getattr(getattr(controller, "_runtime", None), "_schema_host", None)
    return int(host.clock_ms()) if host is not None else int(time.time() * 1000)


def _ensure_snapshot_before_close(controller: Any, work: dict[str, Any]) -> None:
    rt = getattr(controller, "_runtime", None)
    wid = str(work.get("id") or "")
    if rt is None or not wid or not is_universal_work_lifecycle_active(controller):
        return
    state = _ensure_recall_state(rt)
    if wid not in state.snapshots:
        record_recycled_work_snapshot(rt, wid, work, _controller_clock_ms(controller))


def _is_already_trace_closed(controller: Any, wid: str) -> bool:
    closed_wids = getattr(getattr(controller, "journal", None), "_closed_work_ids", None)
    bridge = getattr(controller, "work_trace_bridge", None)
    if isinstance(closed_wids, set) and wid in closed_wids:
        return True
    return bool(bridge is not None and bridge.is_closed(wid))


def _can_begin_idle_trace_close(controller: Any, wid: str) -> bool:
    trace = getattr(controller, "work_trace_bridge", None)
    if trace is None or controller.execution_loop.is_running or trace.inflight:
        return False
    from xcsoa_runtime.workspace.work_trace import unresolved_operations
    st = trace.trace.state(wid)
    return bool(st is not None and not any(unresolved_operations(st)))


def _legacy_obligation_terminal_ready(
    controller: Any, wid: str, revision: int, task_receipt_fn: Callable[[Any], Any],
) -> bool:
    if controller.journal._task_obligation_cuts.get(wid) is None:
        return False
    latest = controller._latest_task_row(wid)
    if latest is None or latest["contract"]["work_revision"] != revision:
        return False
    from xcsoa_runtime.workspace.storage import digest
    return bool(controller.journal._event_ids.get("task-outcome:" + digest(task_receipt_fn(latest))))


def _resolve_idle_settlement_outcome(
    controller: Any, wid: str, revision: int, task_receipt_fn: Callable[[Any], Any],
) -> tuple[str, list[str]] | None:
    universal = is_universal_work_lifecycle_active(controller)
    outcome_fn = getattr(getattr(controller, "sources", None), "registered_idle_outcome", None)
    settled = outcome_fn(wid, revision) if callable(outcome_fn) else (("PARTIAL", []) if universal else None)
    if not settled:
        return None
    if (not universal) and (not _legacy_obligation_terminal_ready(controller, wid, revision, task_receipt_fn)):
        return None
    return str(settled[0]), list(settled[1] or ())


def settle_idle_close_work(
    controller: Any,
    work: dict[str, Any],
    pending: Mapping[str, Any],
    *,
    task_receipt_fn: Callable[[Any], Any],
) -> bool:
    """Settle an IDLE_CLOSE work to WORK_CLOSED when quiescent and outbox-drained."""
    wid = str(work["id"])
    if _is_already_trace_closed(controller, wid):
        work["state"] = work["close_state"] = "CLOSED"
        return True
    if not _can_begin_idle_trace_close(controller, wid):
        return False
    settled = _resolve_idle_settlement_outcome(controller, wid, work["revision"], task_receipt_fn)
    if settled is None:
        return False
    controller.work_trace_bridge.emit(
        "WORK_CLOSED", wid, "closed:" + wid,
        outcome=settled[0], reason_ref=pending["event_id"], external_unknown_refs=settled[1],
    )
    work["state"] = work["close_state"] = "CLOSED"
    return True


def handle_idle_close_settlement(
    controller: Any, work: dict[str, Any], current: Mapping[str, Any],
) -> dict[str, Any] | None:
    """Attempt terminal WORK_CLOSED settlement for IDLE_CLOSE or schedule bounded retry backoff."""
    ctrl_body = current["control"]
    if ctrl_body["reason"] != "IDLE_CLOSE" or ctrl_body["pending_batches"]:
        return None
    _ensure_snapshot_before_close(controller, work)
    has_hook = callable(getattr(getattr(controller, "sources", None), "registered_idle_outcome", None))
    if (not has_hook) and (not is_universal_work_lifecycle_active(controller)):
        return None
    return _apply_idle_settle_or_backoff(controller, work, current)


def _apply_idle_settle_or_backoff(
    controller: Any, work: dict[str, Any], current: Mapping[str, Any],
) -> dict[str, Any] | None:
    wid = str(work["id"])
    backoff_map = getattr(controller, "_idle_settle_backoff", None)
    if backoff_map is None:
        backoff_map = controller._idle_settle_backoff = {}
    if controller._settle_private_idle(work, current):
        backoff_map.pop(wid, None)
        controller._idle_due.pop(wid, None)
        return dict(state="CLOSED", work_id=wid, **copy.deepcopy(current["control"]))
    retry_base = _controller_clock_ms(controller)
    wait_ms = int(backoff_map.get(wid, 15_000))
    backoff_map[wid] = min(300_000, wait_ms * 2)
    controller._idle_due[wid] = retry_base + wait_ms
    return None


def settle_pending_idle_closes_on_startup(binding: Any) -> int:
    """Drain historical unsettled IDLE_CLOSE works after universal lifecycle flags are mounted."""
    rt = getattr(binding, "runtime", None)
    c = getattr(rt, "controller", None)
    if rt is None or c is None or not is_universal_work_lifecycle_active(c):
        return 0
    io_lock = getattr(binding, "io_lock", None)
    with (io_lock if io_lock is not None else threading.RLock()), c.lock:
        return _drain_pending_idle_close_entries(rt, c)


def _drain_pending_idle_close_entries(rt: Any, c: Any) -> int:
    settled_count = 0
    now_ms = _controller_clock_ms(c)
    close_map = dict(getattr(c.journal._work_controls, "close", {}) or {})
    for wid, entry in close_map.items():
        if _try_settle_one_restored_idle_entry(rt, c, str(wid), entry, now_ms):
            settled_count += 1
    return settled_count


def _try_settle_one_restored_idle_entry(
    rt: Any, c: Any, wid: str, entry: Any, now_ms: int,
) -> bool:
    ctrl = entry.get("control") if isinstance(entry, Mapping) else None
    w = c.works.get(wid)
    if not isinstance(ctrl, Mapping) or ctrl.get("reason") != "IDLE_CLOSE" or not isinstance(w, dict):
        return False
    if _is_already_trace_closed(c, wid):
        return False
    record_recycled_work_snapshot(rt, wid, w, now_ms)
    res = c.request_work_close(wid, reason="IDLE_CLOSE")
    return isinstance(res, Mapping) and res.get("state") == "CLOSED"


def _resolve_idle_seal_scope_pair(runtime: Any, stored_ctx: Any) -> tuple[str, str]:
    if stored_ctx is not None:
        return str(stored_ctx.member_id), str(stored_ctx.audience_ref)
    key = runtime.scope.key
    return str(key[6]), str(key[9])


def can_skip_expired_or_unauth_idle_seal(runtime: Any, binding: Any, now_seal_ms: int) -> bool:
    """Quietly skip idle seal when ctx is absent/expired and no deferred captures are pending."""
    stored_ctx = runtime.sources.context()
    if stored_ctx is not None and stored_ctx.expires_at > now_seal_ms:
        return False
    if not (getattr(binding.storage, "_layout", None) or {}).get("seal_schema"):
        return True
    member_id, audience_ref = _resolve_idle_seal_scope_pair(runtime, stored_ctx)
    try:
        with binding.storage._db(binding.storage.journal) as db:
            row = db.execute(
                "SELECT 1 FROM deferred_captures d JOIN observations o USING(observation_ref) "
                "WHERE (d.seal_batch_ref IS NULL OR o.state='PENDING_COMMIT') AND "
                "json_extract(d.group_key,'$.member')=? AND json_extract(d.group_key,'$.scope')=? LIMIT 1",
                (member_id, audience_ref),
            ).fetchone()
        return row is None
    except Exception:
        return False


def _extract_pinned_files(work: dict[str, Any]) -> tuple[list[str], list[str]]:
    handles: list[str] = []
    names: list[str] = []
    pinned = work.get("_ctx_pinned_att_handles")
    entries = pinned.get("entries") if isinstance(pinned, dict) else ()
    for item in entries or ():
        if isinstance(item, dict):
            h = str(item.get("handle") or "").strip()
            fn = str(item.get("filename") or item.get("name") or "").strip()
            if h:
                handles.append(h)
            if fn:
                names.append(fn)
    return list(dict.fromkeys(handles))[:8], list(dict.fromkeys(names))[:8]


def _append_mounted_filenames(mounted: Any, names: list[str]) -> None:
    vals = mounted.values() if isinstance(mounted, dict) else (mounted if isinstance(mounted, list) else ())
    for item in vals:
        fn = str(item.get("filename") or item.get("title") or item.get("name") or "").strip() if isinstance(item, dict) else ""
        if fn and fn not in names:
            names.append(fn)


def _extract_mounted_and_attached_files(work: dict[str, Any]) -> tuple[list[str], list[str]]:
    handles, names = _extract_pinned_files(work)
    _append_mounted_filenames(work.get("mounted_documents") or work.get("_mounted_documents"), names)
    for ref in work.get("attached_refs") or ():
        s = str(ref.get("filename") or ref.get("ref") or "" if isinstance(ref, dict) else ref).strip()
        if s and s not in handles:
            handles.append(s)
    return handles[:8], names[:8]


def _extract_handoff_summary(work: dict[str, Any]) -> str:
    pkt = work.get("_active_handoff_packet")
    if not isinstance(pkt, dict):
        return ""
    parts = [str(pkt.get(k) or "").strip() for k in ("goal", "summary", "current_goal") if pkt.get(k)]
    for ex in (pkt.get("confirmed_exchanges") or ())[-2:]:
        if isinstance(ex, dict):
            parts.append(str(ex.get("user") or ex.get("summary") or "").strip())
            parts.append(str(ex.get("assistant") or "").strip())
    for loop in (pkt.get("open_loops") or ())[:3]:
        parts.append(str(loop or "").strip())
    return " | ".join(p for p in parts if p)[:800]


def _extract_work_origin_meta(runtime: Any, wid: str) -> dict[str, Any]:
    journal = getattr(getattr(runtime, "controller", None), "journal", None)
    if journal is None or not hasattr(journal, "_borrow_work_events"):
        return {}
    rows = journal._borrow_work_events(wid)
    origin = next((r for r in rows if r.get("kind") == "WORK_CREATED"), {})
    last_utc = next((r.get("utc_at") for r in reversed(rows) if r.get("utc_at")), None)
    return {
        "member_id": str(origin.get("member_id") or ""),
        "chat_id": str(origin.get("chat_ref") or ""),
        "topic_root_id": str(origin.get("topic_ref") or ""),
        "thread_id": str(origin.get("thread_ref") or ""),
        "last_utc": last_utc,
    }


def _parse_utc_ms_safe(utc_at: Any, default_ms: int = 0) -> int:
    if not utc_at:
        return default_ms
    try:
        from xcsoa_runtime.workspace.controller import _task_time_ms
        return int(_task_time_ms(utc_at))
    except Exception:
        return default_ms


def _is_wake_or_empty_work(work: dict[str, Any], filenames: list[str], handoff_summary: str) -> bool:
    inputs = [i for i in (work.get("inputs") or ()) if isinstance(i, dict)]
    goal = str(work.get("goal") or "").strip()
    if (inputs and inputs[0].get("wake_receipt")) or goal.startswith("task-wake/"):
        return True
    return not (inputs or goal or filenames or handoff_summary)


def build_recycled_work_snapshot_model(
    runtime: Any, wid: str, work: dict[str, Any], now_ms: int,
) -> RecycledWorkSnapshot:
    """Build typed RecycledWorkSnapshot model preserving pinned ATT* handles & context metadata."""
    inputs = [i for i in (work.get("inputs") or ()) if isinstance(i, dict) and not i.get("wake_receipt")]
    recent_texts = [str(i.get("text") or "").strip() for i in inputs if str(i.get("text") or "").strip()][-3:]
    msg_refs = [str(i.get("message_ref") or "").strip() for i in inputs if i.get("message_ref")]
    handles, filenames = _extract_mounted_and_attached_files(work)
    handoff_summary = _extract_handoff_summary(work)
    origin = _extract_work_origin_meta(runtime, wid)
    updated_ms = int(work.get("updated_at_ms") or _parse_utc_ms_safe(origin.get("last_utc"), int(now_ms)))
    pinned = work.get("_ctx_pinned_att_handles")
    memories = work.get("_batched_work_memories")
    return RecycledWorkSnapshot(
        work_id=str(wid),
        work_ref=f"work:{wid}",
        goal=str(work.get("goal") or "").strip()[:240],
        recent_texts=recent_texts,
        message_refs=msg_refs,
        speaker_id=origin.get("member_id") or str(work.get("member_id") or ""),
        member_id=origin.get("member_id") or str(work.get("member_id") or ""),
        chat_id=origin.get("chat_id") or str(work.get("chat_id") or ""),
        topic_root_id=origin.get("topic_root_id") or str(work.get("topic_root_id") or ""),
        thread_id=origin.get("thread_id") or str(work.get("thread_id") or ""),
        authenticated_scope=str(work.get("authenticated_scope") or ""),
        has_file=bool(handles or filenames or work.get("attached_refs")),
        file_handles=[],
        filenames=filenames,
        handoff_summary=handoff_summary,
        recycled_at_ms=int(now_ms),
        updated_at_ms=updated_ms,
        is_wake_or_empty=_is_wake_or_empty_work(work, filenames, handoff_summary),
        revision=max(1, int(work.get("revision") or 1)),
        active_context_id=str(work.get("_active_context_id") or ""),
        pinned_att_handles=copy.deepcopy(pinned) if isinstance(pinned, dict) else {},
        batched_work_memories=copy.deepcopy(memories) if isinstance(memories, list) else [],
    )


def build_recycled_work_snapshot(runtime: Any, wid: str, work: dict[str, Any], now_ms: int) -> dict[str, Any]:
    """Build lightweight serializable metadata snapshot dict for a recycled or closed work."""
    return build_recycled_work_snapshot_model(runtime, wid, work, now_ms).to_dict()


def _resolve_recycled_sidecar_vault_dir(runtime: Any) -> pathlib.Path | None:
    explicit = getattr(runtime, "_recycled_snapshots_sidecar_dir", None)
    if explicit:
        return pathlib.Path(explicit)
    bundle = getattr(getattr(runtime, "sources", None), "_v1034_bundle", None)
    if isinstance(bundle, Mapping) and bundle.get("vault_root"):
        return pathlib.Path(bundle["vault_root"])
    jroot = getattr(getattr(getattr(runtime, "controller", None), "journal", None), "root", None)
    return (pathlib.Path(jroot).resolve().parent.parent / "V1034Vault") if jroot is not None else None


def resolve_recycled_snapshots_sidecar_path(runtime: Any) -> pathlib.Path | None:
    """Resolve external sidecar path strictly outside CAS `work_root` and `journal.root`."""
    vault_dir = _resolve_recycled_sidecar_vault_dir(runtime)
    if vault_dir is None:
        return None
    scope_id = _scope_digest_for_runtime(runtime)
    jroot = getattr(getattr(getattr(runtime, "controller", None), "journal", None), "root", None)
    fallback_id = pathlib.Path(jroot).resolve().parent.name if jroot is not None else "default_scope"
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", scope_id or fallback_id)[:96] or "default_scope"
    return vault_dir / RECYCLED_SNAPSHOTS_DIRNAME / f"{safe_name}.json"


def _atomic_write_sidecar_json(target: pathlib.Path, payload: Mapping[str, Any]) -> int:
    target.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd, tmp = tempfile.mkstemp(prefix=".recycled_snap_", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            wf.write(raw)
            wf.flush()
            os.fsync(wf.fileno())
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass
    return target.stat().st_mtime_ns


def _prune_snapshots_7d(snapshots: Mapping[str, Mapping[str, Any]], now_ms: int) -> list[dict[str, Any]]:
    kept: list[dict[str, Any]] = []
    for raw in snapshots.values():
        if not isinstance(raw, Mapping):
            continue
        model = RecycledWorkSnapshot.from_mapping(raw)
        ts = max(model.updated_at_ms, model.recycled_at_ms)
        if model.work_id and (ts <= 0 or (int(now_ms) - ts) <= SEVEN_DAYS_MS):
            kept.append(model.to_dict())
    kept.sort(key=lambda s: max(int(s.get("updated_at_ms") or 0), int(s.get("recycled_at_ms") or 0)), reverse=True)
    return kept[:MAX_PERSISTED_SCOPE_SNAPSHOTS]


def _persist_recycled_snapshots_sidecar_safe(
    runtime: Any, state: SemanticRecallRuntimeState, now_ms: int,
) -> None:
    target = resolve_recycled_snapshots_sidecar_path(runtime)
    if target is None:
        return
    try:
        rows = _prune_snapshots_7d(state.snapshots, now_ms)
        doc = {
            "schema": RECYCLED_SNAPSHOTS_SIDECAR_SCHEMA,
            "updated_at_ms": int(now_ms),
            "snapshot_count": len(rows),
            "snapshots": rows,
        }
        state.loaded_sidecar_mtime_ns = _atomic_write_sidecar_json(target, doc)
    except Exception:
        return


def _hydrate_recycled_snapshots_from_sidecar(runtime: Any, now_ms: int) -> None:
    if runtime is None:
        return
    state = _ensure_recall_state(runtime)
    target = resolve_recycled_snapshots_sidecar_path(runtime)
    if target is None or not target.is_file():
        return
    _read_sidecar_if_modified(state, target, now_ms)


def _read_sidecar_if_modified(
    state: SemanticRecallRuntimeState, target: pathlib.Path, now_ms: int,
) -> None:
    try:
        st_mtime = target.stat().st_mtime_ns
        if state.loaded_sidecar_mtime_ns == st_mtime:
            return
        parsed = json.loads(target.read_text(encoding="utf-8"))
    except Exception:
        return
    with state.lock:
        _merge_parsed_sidecar_rows(state, parsed, now_ms)
        state.loaded_sidecar_mtime_ns = st_mtime


def _merge_parsed_sidecar_rows(
    state: SemanticRecallRuntimeState, parsed: Any, now_ms: int,
) -> None:
    if not isinstance(parsed, Mapping) or parsed.get("schema") != RECYCLED_SNAPSHOTS_SIDECAR_SCHEMA:
        return
    for item in parsed.get("snapshots") or ():
        if not isinstance(item, Mapping):
            continue
        model = RecycledWorkSnapshot.from_mapping(item)
        ts = max(model.updated_at_ms, model.recycled_at_ms)
        within_7d = ts <= 0 or (int(now_ms) - ts) <= SEVEN_DAYS_MS
        if model.work_id and within_7d and model.work_id not in state.snapshots:
            state.snapshots[model.work_id] = model.to_dict()


def record_recycled_work_snapshot(runtime: Any, wid: str, old_work: dict[str, Any], now_ms: int) -> dict[str, Any] | None:
    """Persist a typed recycled work snapshot in runtime memory and 7-day scope sidecar JSON."""
    if runtime is None or not isinstance(old_work, dict) or not wid:
        return None
    state = _ensure_recall_state(runtime)
    _hydrate_recycled_snapshots_from_sidecar(runtime, int(now_ms))
    model = build_recycled_work_snapshot_model(runtime, str(wid), old_work, int(now_ms))
    snap = model.to_dict()
    with state.lock:
        state.snapshots[str(wid)] = snap
        for key in [k for k in state.candidate_vec_cache if k[1] == str(wid)]:
            state.candidate_vec_cache.pop(key, None)
        _persist_recycled_snapshots_sidecar_safe(runtime, state, int(now_ms))
    return snap


def _is_work_recycled_or_closed(controller: Any, wid: str, work: dict[str, Any]) -> bool:
    if work.get("close_state") in _UNRECOVERABLE_CLOSE_STATES or work.get("state") in _UNRECOVERABLE_CLOSE_STATES:
        return True
    close_map = getattr(getattr(getattr(controller, "journal", None), "_work_controls", None), "close", None)
    if isinstance(close_map, dict) and wid in close_map:
        return True
    bridge = getattr(controller, "work_trace_bridge", None)
    return bool(bridge is not None and bridge.is_closed(wid))


def _ctx_topic_and_thread(ctx: Any) -> tuple[str, str]:
    msg = getattr(getattr(ctx, "envelope", None), "message", None)
    return str(getattr(msg, "root_id", None) or ""), str(getattr(msg, "thread_id", None) or "")


def _candidate_in_authorized_scope(
    snap: dict[str, Any], ctx: Any, scope_digest: str, *, require_topic_or_speaker: bool,
) -> bool:
    auth_scope = snap.get("authenticated_scope") or ""
    if scope_digest and auth_scope and auth_scope != scope_digest:
        return False
    chat_id = str(getattr(ctx, "conversation_ref", "") or "")
    cand_chat = snap.get("chat_id") or ""
    if chat_id and cand_chat and cand_chat != chat_id:
        return False
    if str(getattr(ctx, "chat_type", "p2p") or "p2p").lower() == "group" and require_topic_or_speaker:
        return _group_candidate_matches_topic_or_speaker(snap, ctx)
    member_id = str(getattr(ctx, "member_id", "") or "")
    cand_member = snap.get("member_id") or ""
    return not (chat_id and str(getattr(ctx, "chat_type", "p2p")).lower() == "p2p" and member_id and cand_member and cand_member != member_id)


def _group_candidate_matches_topic_or_speaker(snap: dict[str, Any], ctx: Any) -> bool:
    root_id, thread_id = _ctx_topic_and_thread(ctx)
    member_id = str(getattr(ctx, "member_id", "") or "")
    same_topic = bool(
        (root_id and snap.get("topic_root_id") == root_id)
        or (thread_id and snap.get("thread_id") == thread_id)
    )
    same_speaker = bool(member_id and (snap.get("speaker_id") == member_id or snap.get("member_id") == member_id))
    return same_topic or same_speaker


def _scope_digest_for_runtime(runtime: Any) -> str:
    scope = getattr(runtime, "scope", None)
    if scope is None:
        return ""
    from xcsoa_runtime.workspace.storage import digest
    return str(digest(scope.key))


_EPHEMERAL_WORK_HANDLE_TOKEN_RE = re.compile(r"^(?:ATT|IMG|MSG|OUT|SUM|E):?\d+$", re.IGNORECASE)
_HANDLE_PREFIXED_FILENAME_RE = re.compile(r"^(?:ATT|IMG|MSG|OUT|SUM|E):?\d+:(.+)$", re.IGNORECASE)


def _scrub_ephemeral_radar_file_labels(raw_items: Any) -> list[str]:
    cleaned: list[str] = []
    for item in (raw_items or ()):
        s = str(item or "").strip()
        if not s or _EPHEMERAL_WORK_HANDLE_TOKEN_RE.match(s):
            continue
        m_pref = _HANDLE_PREFIXED_FILENAME_RE.match(s)
        label = m_pref.group(1).strip() if m_pref else s
        if label and label not in cleaned:
            cleaned.append(label)
    return cleaned


def _snapshot_to_radar_row(snap: dict[str, Any], fallback_chat_id: str) -> dict[str, Any]:
    title = snap.get("goal") or (snap.get("filenames") or [""])[0] or snap.get("handoff_summary") or snap["work_id"]
    raw_handles = list(snap.get("file_handles") or ())
    filenames = _scrub_ephemeral_radar_file_labels(snap.get("filenames")) or _scrub_ephemeral_radar_file_labels(raw_handles)
    chat_id = snap.get("chat_id") or fallback_chat_id
    return {
        "work_id": snap["work_id"],
        "title": str(title)[:96],
        "goal": snap.get("goal") or "",
        "updated_at_ms": int(snap.get("updated_at_ms") or snap.get("recycled_at_ms") or 0),
        "speaker_id": snap.get("speaker_id") or "",
        "member_id": snap.get("member_id") or "",
        "chat_id": chat_id,
        "source_chat_id": chat_id,
        "topic_root_id": snap.get("topic_root_id") or "",
        "has_file": bool(snap.get("has_file") or filenames or raw_handles),
        "filenames": filenames[:4],
        "file_handles": filenames[:4],
    }


def _collect_all_scope_snapshots(runtime: Any, now_ms: int) -> dict[str, dict[str, Any]]:
    _hydrate_recycled_snapshots_from_sidecar(runtime, now_ms)
    state = _ensure_recall_state(runtime)
    with state.lock:
        snaps = {str(k): dict(v) for k, v in state.snapshots.items() if isinstance(v, dict)}
    works = getattr(getattr(runtime, "controller", None), "works", None) or {}
    for wid, work in list(works.items()):
        if isinstance(work, dict) and str(wid) not in snaps:
            snaps[str(wid)] = build_recycled_work_snapshot(runtime, str(wid), work, now_ms)
    return snaps


def collect_live_scope_b2_radar_rows(
    binding: Any, ctx: Any, current_work_id: str, now_ms: int,
) -> list[dict[str, Any]]:
    """Collect structured B2 red-radar rows for the authorized scope, excluding current_work_id."""
    runtime = getattr(binding, "runtime", None)
    if runtime is None:
        return []
    scope_digest = _scope_digest_for_runtime(runtime)
    chat_id = str(getattr(ctx, "conversation_ref", "") or "")
    rows = [
        _snapshot_to_radar_row(snap, chat_id)
        for wid, snap in _collect_all_scope_snapshots(runtime, now_ms).items()
        if wid != str(current_work_id or "")
        and not snap.get("is_wake_or_empty")
        and _candidate_in_authorized_scope(snap, ctx, scope_digest, require_topic_or_speaker=False)
    ]
    rows.sort(key=lambda r: int(r.get("updated_at_ms") or 0), reverse=True)
    return rows[:24]


def attach_live_b2_radar_to_work(
    binding: Any, ctx: Any, work_id: str, work_obj: dict[str, Any], now_ms: int,
) -> dict[str, Any]:
    """Hydrate `work_obj['b2_radar_works']` and `_b2_precompile_red_radar_md` from live scope."""
    from xcsoa_runtime.tessera.session_prefix_cache_compiler import build_b2_precompile_red_radar
    rows = collect_live_scope_b2_radar_rows(binding, ctx, work_id, now_ms)
    work_obj["b2_radar_works"] = rows
    root_id, _ = _ctx_topic_and_thread(ctx)
    proj_view = {
        "work_id": str(work_id or ""),
        "speaker": {
            "conversation_type": str(getattr(ctx, "chat_type", "p2p") or "p2p"),
            "member_id": str(getattr(ctx, "member_id", "") or ""),
        },
        "_group_topic_eff_root": str(work_obj.get("_group_topic_eff_root") or root_id or ""),
        "_root_envelope": work_obj.get("_root_envelope"),
        "b2_radar_works": rows,
        "studio_roster": list(work_obj.get("_studio_roster") or ()),
    }
    radar = build_b2_precompile_red_radar(proj_view, now_ms=int(now_ms))
    work_obj["_b2_precompile_red_radar_md"] = str(radar.get("markdown") or "")
    work_obj["_b2_precompile_red_radar_meta"] = {k: v for k, v in radar.items() if k != "markdown"}
    return radar


def _settle_recycled_predecessor_if_pending(controller: Any, pred_wid: str) -> None:
    if not is_universal_work_lifecycle_active(controller):
        return
    pending = getattr(controller.journal._work_controls, "close", {}).get(pred_wid)
    if not pending or pending.get("control", {}).get("reason") != "IDLE_CLOSE" or pending.get("control", {}).get("pending_batches"):
        return
    if not _can_begin_idle_trace_close(controller, pred_wid):
        return
    controller.work_trace_bridge.emit(
        "WORK_CLOSED", pred_wid, "closed:" + pred_wid,
        outcome="PARTIAL", reason_ref=pending["event_id"], external_unknown_refs=[],
    )
    old_w = controller.works.get(pred_wid)
    if isinstance(old_w, dict):
        old_w["state"] = old_w["close_state"] = "CLOSED"


def _emit_derived_from_with_ctx(bridge: Any, sources: Any, ctx: Any, work_id: str, pred_wid: str, event_id: str) -> None:
    prev_ctx = sources.context() if (sources is not None and hasattr(sources, "context")) else None
    if ctx is not None and sources is not None and hasattr(sources, "set_context"):
        sources.set_context(ctx)
    try:
        bridge.trace.link_work(
            work_id=work_id,
            old_work_id=pred_wid,
            edge_id=f"semrecall:{work_id}:{pred_wid}",
            relation="DERIVED_FROM",
            source_refs=[f"work:{pred_wid}"],
            authority_check_ref="CURRENT_ORIGINAL_AUTH_CONTEXT",
            authorize=bridge.authorize_work,
            event_id=event_id,
        )
    finally:
        if prev_ctx is not None and sources is not None and hasattr(sources, "set_context"):
            sources.set_context(prev_ctx)


def ensure_post_commit_semantic_recall_lineage(
    binding: Any, ctx: Any, work_id: str, work_obj: dict[str, Any],
) -> bool:
    """Idempotently emit `DERIVED_FROM` lineage strictly after `runtime_ingress_committed`."""
    pred_wid = str(work_obj.get("predecessor_work_id") or "").strip()
    controller = getattr(getattr(binding, "runtime", None), "controller", None)
    bridge = getattr(controller, "work_trace_bridge", None)
    ev_ids = getattr(getattr(controller, "journal", None), "_event_ids", None)
    event_id = f"semantic-recall-lineage:{work_id}"
    if not pred_wid or pred_wid == work_id or bridge is None or (isinstance(ev_ids, (dict, set)) and event_id in ev_ids):
        return False
    try:
        if not bridge.is_closed(pred_wid):
            _settle_recycled_predecessor_if_pending(controller, pred_wid)
        if bridge.is_closed(pred_wid) and bridge.trace.state(work_id) is not None:
            _emit_derived_from_with_ctx(bridge, controller.sources, ctx, work_id, pred_wid, event_id)
            return True
    except (ValueError, PermissionError, KeyError, RuntimeError):
        return False
    return False


def prepare_post_commit_lineage_and_b2_radar(
    binding: Any, ctx: Any, work_id: str, work_obj: dict[str, Any], *, now_ms: int | None = None,
) -> None:
    """Defensively execute post-commit lineage and B2 radar hydration during turn preparation."""
    eff_now = int(now_ms) if isinstance(now_ms, int) and now_ms > 0 else int(time.time() * 1000)
    ensure_post_commit_semantic_recall_lineage(binding, ctx, work_id, work_obj)
    try:
        attach_live_b2_radar_to_work(binding, ctx, work_id, work_obj, eff_now)
    except Exception:
        return


def _collect_recycled_candidates(runtime: Any, ctx: Any, now_ms: int) -> list[dict[str, Any]]:
    _hydrate_recycled_snapshots_from_sidecar(runtime, now_ms)
    controller = getattr(runtime, "controller", None)
    scope_digest = _scope_digest_for_runtime(runtime)
    state = _ensure_recall_state(runtime)
    with state.lock:
        cached = dict(state.snapshots)
    works = getattr(controller, "works", None) or {}
    pool: list[dict[str, Any]] = []
    seen: set[str] = set()
    for wid, snap in _all_recycled_items(runtime, controller, cached, works, now_ms):
        ts = int(snap.get("updated_at_ms") or snap.get("recycled_at_ms") or 0)
        within_7d = ts <= 0 or (int(now_ms) - ts) <= SEVEN_DAYS_MS
        if wid not in seen and within_7d and not snap.get("is_wake_or_empty") and _candidate_in_authorized_scope(
            snap, ctx, scope_digest, require_topic_or_speaker=True,
        ):
            seen.add(wid)
            pool.append(snap)
    pool.sort(key=lambda s: int(s.get("updated_at_ms") or s.get("recycled_at_ms") or 0), reverse=True)
    return pool[:32]


def _all_recycled_items(
    runtime: Any, controller: Any, cached: dict[str, Any], works: dict[str, Any], now_ms: int,
) -> list[tuple[str, dict[str, Any]]]:
    items = [(str(k), v) for k, v in cached.items() if isinstance(v, dict)]
    for wid, work in list(works.items()):
        if isinstance(work, dict) and str(wid) not in cached and _is_work_recycled_or_closed(controller, str(wid), work):
            items.append((str(wid), build_recycled_work_snapshot(runtime, str(wid), work, now_ms)))
    return items


def _match_recycled_by_quote(runtime: Any, ctx: Any, candidates: list[dict[str, Any]]) -> dict[str, Any] | None:
    quote = getattr(getattr(getattr(ctx, "envelope", None), "message", None), "parent_id", None)
    if not quote:
        return None
    prior_reply = getattr(getattr(runtime, "sources", None), "registered_prior_reply", None)
    for cand in candidates:
        if quote in (cand.get("message_refs") or ()) or (callable(prior_reply) and prior_reply(cand["work_id"], quote)):
            return cand
    return None


def _is_low_signal_or_greeting(text: str) -> bool:
    cleaned = str(text or "").strip()
    if not cleaned:
        return True
    from xcsoa_runtime.workspace.ctx_review_and_v1034_bridge import _LOW_SIGNAL_ACK_SET
    if cleaned.lower() in _LOW_SIGNAL_ACK_SET:
        return True
    return _matches_grammar_low_signal(cleaned)


def _matches_grammar_low_signal(cleaned: str) -> bool:
    try:
        from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern, get_grammar_section
        ack_tokens = {str(t).strip().lower() for t in (get_grammar_section("short_turn_grammar").get("social_ack_tokens") or ())}
        if cleaned.lower().rstrip("!.。！?？~～ ") in ack_tokens:
            return True
        if get_compiled_pattern("public_web_security_grammar", "greeting_or_chitchat_regex").search(cleaned):
            return True
        return bool(get_compiled_pattern("short_turn_grammar", "choice_or_punct_only_regex").search(cleaned))
    except Exception:
        return False


def _candidate_fingerprint_text(snap: dict[str, Any]) -> str:
    parts = [
        str(snap.get("goal") or "").strip(),
        " ".join(str(t) for t in (snap.get("recent_texts") or ())),
        str(snap.get("handoff_summary") or "").strip(),
        " ".join(str(f) for f in (snap.get("filenames") or ())),
    ]
    return " | ".join(p for p in parts if p).strip()


def _resolve_embed_fn(runtime: Any) -> Callable[[str], list[float]] | None:
    direct = getattr(runtime, "_semantic_recall_embed_fn", None)
    if callable(direct):
        return direct
    bundle = getattr(getattr(runtime, "sources", None), "_v1034_bundle", None)
    if isinstance(bundle, dict) and callable(bundle.get("embed_fn")):
        return bundle["embed_fn"]
    return None


def _get_or_compute_query_vec(
    runtime: Any, user_text: str, embed_fn: Callable[[str], list[float]] | None,
) -> list[float]:
    clean = str(user_text or "").strip()
    state = _ensure_recall_state(runtime)
    key = (id(embed_fn), clean)
    with state.lock:
        cached = state.query_vec_cache.get(key)
        if cached is not None:
            return cached
    from xcsoa_runtime.workspace.ctx_review_and_v1034_bridge import safe_embed_768_or_fallback
    vec = safe_embed_768_or_fallback(clean, embed_fn=embed_fn)
    with state.lock:
        if len(state.query_vec_cache) >= MAX_PREWARM_CACHE_ENTRIES:
            state.query_vec_cache.popitem(last=False)
        state.query_vec_cache[key] = vec
    return vec


def _embed_candidate_cached(runtime: Any, snap: dict[str, Any], embed_fn: Callable[[str], list[float]] | None) -> list[float]:
    state = _ensure_recall_state(runtime)
    wid = str(snap["work_id"])
    key = (id(embed_fn), wid)
    with state.lock:
        if key in state.candidate_vec_cache:
            return state.candidate_vec_cache[key]
    return _compute_and_store_candidate_vec(runtime, state, wid, key, snap, embed_fn)


def _compute_and_store_candidate_vec(
    runtime: Any,
    state: SemanticRecallRuntimeState,
    wid: str,
    key: tuple[int, str],
    snap: dict[str, Any],
    embed_fn: Callable[[str], list[float]] | None,
) -> list[float]:
    persisted_vec = snap.get("embedding_768")
    if isinstance(persisted_vec, list) and len(persisted_vec) >= 4 and getattr(runtime, "_semantic_recall_embed_fn", None) is None:
        with state.lock:
            state.candidate_vec_cache[key] = persisted_vec
        return persisted_vec
    from xcsoa_runtime.workspace.ctx_review_and_v1034_bridge import safe_embed_768_or_fallback
    vec = safe_embed_768_or_fallback(_candidate_fingerprint_text(snap), embed_fn=embed_fn)
    _cache_computed_candidate_vec(state, wid, key, vec)
    return vec


def _cache_computed_candidate_vec(
    state: SemanticRecallRuntimeState,
    wid: str,
    key: tuple[int, str],
    vec: list[float],
) -> None:
    with state.lock:
        state.candidate_vec_cache[key] = vec
        if wid in state.snapshots and isinstance(state.snapshots[wid], dict):
            state.snapshots[wid]["embedding_768"] = vec


def _is_rlock_owned(lock_obj: Any) -> bool:
    checker = getattr(lock_obj, "_is_owned", None)
    return bool(callable(checker) and checker())


def _any_critical_lock_held(runtime: Any) -> bool:
    controller = getattr(runtime, "controller", None)
    host = getattr(runtime, "_schema_host", None)
    binding = getattr(host, "_bindings", {}).get(getattr(runtime, "scope", None)) if host is not None else None
    io_lock = getattr(binding, "io_lock", None)
    c_lock = getattr(controller, "lock", None)
    j_lock = getattr(getattr(controller, "journal", None), "_mutex", None)
    return _is_rlock_owned(io_lock) or _is_rlock_owned(c_lock) or _is_rlock_owned(j_lock)


def _extract_text_from_ctx_or_envelope(ctx: Any, envelope: Any) -> str:
    env = envelope if envelope is not None else getattr(ctx, "envelope", None)
    msg = getattr(env, "message", None)
    txt = getattr(msg, "content_text", None)
    return str(txt or "").strip() if isinstance(txt, str) else ""


def _collect_lockfree_prewarm_candidates(runtime: Any, now_ms: int) -> list[dict[str, Any]]:
    _hydrate_recycled_snapshots_from_sidecar(runtime, now_ms)
    state = _ensure_recall_state(runtime)
    with state.lock:
        pool = [dict(v) for v in state.snapshots.values() if isinstance(v, dict) and not v.get("is_wake_or_empty")]
        seen = {str(s.get("work_id") or "") for s in pool}
    controller = getattr(runtime, "controller", None)
    for wid, work in list((getattr(controller, "works", None) or {}).items()):
        if str(wid) not in seen and isinstance(work, dict) and _is_work_recycled_or_closed(controller, str(wid), work):
            pool.append(build_recycled_work_snapshot(runtime, str(wid), work, now_ms))
    pool.sort(key=lambda s: int(s.get("updated_at_ms") or s.get("recycled_at_ms") or 0), reverse=True)
    return pool[:32]


def prewarm_semantic_recall_outside_locks(
    runtime: Any,
    *,
    ctx: Any = None,
    envelope: Any = None,
    user_text: str = "",
    action: str = "message",
    target_work_id: Any = None,
) -> dict[str, Any]:
    """Pre-compute query/candidate `:1234` vectors and grey-zone Laya Stage-1 probe strictly outside locks."""
    if runtime is None or action != "message" or target_work_id is not None or not is_universal_work_lifecycle_active(runtime):
        return {"prewarmed": False, "reason": "INACTIVE_OR_TARGETED"}
    if _any_critical_lock_held(runtime):
        return {"prewarmed": False, "reason": "CRITICAL_LOCK_ALREADY_HELD"}
    eff_text = str(user_text or _extract_text_from_ctx_or_envelope(ctx, envelope) or "").strip()
    if not eff_text or _is_low_signal_or_greeting(eff_text) or _is_explicit_topic_reset(eff_text):
        return {"prewarmed": False, "reason": "LOW_SIGNAL_OR_RESET"}
    return _execute_lockfree_prewarm(runtime, ctx, eff_text)


def _execute_lockfree_prewarm(runtime: Any, ctx: Any, eff_text: str) -> dict[str, Any]:
    host = getattr(runtime, "_schema_host", None)
    now_ms = int(host.clock_ms()) if host is not None else int(time.time() * 1000)
    candidates = _collect_lockfree_prewarm_candidates(runtime, now_ms)
    if not candidates:
        return {"prewarmed": False, "reason": "NO_RECYCLED_CANDIDATES"}
    from xcsoa_runtime.workspace.ctx_review_and_v1034_bridge import _cosine
    embed_fn = _resolve_embed_fn(runtime)
    q_vec = _get_or_compute_query_vec(runtime, eff_text, embed_fn)
    sims = [_cosine(q_vec, _embed_candidate_cached(runtime, c, embed_fn)) for c in candidates if _candidate_fingerprint_text(c)]
    has_grey = any(SEMANTIC_RECALL_GREY_THRESHOLD <= float(s) < SEMANTIC_RECALL_HIGH_THRESHOLD for s in sims)
    if has_grey:
        _probe_laya_needs_history(runtime, ctx, eff_text, len(candidates))
    return {"prewarmed": True, "candidate_count": len(candidates), "grey_zone_probed": has_grey}


def prewarm_pending_seal_recall_outside_locks(runtime: Any) -> int:
    """Pre-warm pending 5s burst messages outside `host._scope_ingress(binding)` before sealing."""
    if runtime is None or _any_critical_lock_held(runtime) or not is_universal_work_lifecycle_active(runtime):
        return 0
    pending_5s = getattr(runtime, "_pending_5s_batch_ctx", None)
    if not isinstance(pending_5s, dict) or not pending_5s:
        return 0
    warmed = 0
    for saved_ctx in list(pending_5s.values()):
        res = prewarm_semantic_recall_outside_locks(runtime, ctx=saved_ctx, envelope=getattr(saved_ctx, "envelope", None))
        warmed += 1 if res.get("prewarmed") else 0
    return warmed


def _extract_salient_tokens(text: str) -> set[str]:
    low = str(text or "").lower()
    tokens = {m for m in _ASCII_TOKEN_RE.findall(low) if m not in _ASCII_STOPWORDS}
    for run in _CJK_RUN_RE.findall(low):
        for i in range(len(run) - 1):
            tokens.add(run[i : i + 2])
    try:
        from xcsoa_runtime.tessera.grammar_manifest import get_grammar_section
        stops = {str(s).lower() for s in (get_grammar_section("archive_search_grammar").get("verbatim_stopwords") or ())}
        tokens -= stops
    except Exception:
        return tokens
    return tokens


def _has_entity_or_filename_overlap(user_text: str, snap: dict[str, Any]) -> bool:
    q_tokens = _extract_salient_tokens(user_text)
    if not q_tokens:
        return False
    c_tokens = _extract_salient_tokens(_candidate_fingerprint_text(snap))
    return bool(q_tokens & c_tokens)


def _lookup_cached_laya_probe(
    state: SemanticRecallRuntimeState, hook_id: int, chat_type: str, clean_text: str,
) -> bool | None:
    with state.lock:
        exact = state.laya_probe_cache.get((hook_id, chat_type, clean_text))
        if exact is not None:
            return exact
        return state.laya_probe_cache.get((hook_id, "*", clean_text))


def _store_cached_laya_probe(
    state: SemanticRecallRuntimeState, hook_id: int, chat_tag: str, clean_text: str, flag: bool,
) -> None:
    with state.lock:
        if len(state.laya_probe_cache) >= MAX_PREWARM_CACHE_ENTRIES:
            state.laya_probe_cache.popitem(last=False)
        state.laya_probe_cache[(hook_id, chat_tag, clean_text)] = flag
        state.laya_probe_cache[(hook_id, "*", clean_text)] = flag


def _probe_laya_needs_history(runtime: Any, ctx: Any, user_text: str, candidate_count: int) -> bool:
    return _resolve_or_probe_laya_history(runtime, ctx, user_text, candidate_count)


def _resolve_or_probe_laya_history(runtime: Any, ctx: Any, user_text: str, candidate_count: int) -> bool:
    chat_tag = str(getattr(ctx, "chat_type", "") or "*")
    eff_chat_type = "group" if chat_tag == "group" else "p2p"
    clean_text = str(user_text or "").strip()
    hook = getattr(runtime, "_laya_stage1_fn", None)
    state = _ensure_recall_state(runtime)
    cached = _lookup_cached_laya_probe(state, id(hook), chat_tag, clean_text)
    if cached is not None:
        return cached
    return _run_and_cache_laya_probe(state, hook, chat_tag, eff_chat_type, clean_text, candidate_count)


def _run_and_cache_laya_probe(
    state: SemanticRecallRuntimeState,
    hook: Any,
    chat_tag: str,
    eff_chat_type: str,
    clean_text: str,
    candidate_count: int,
) -> bool:
    try:
        dec = _invoke_laya_probe(hook, clean_text, eff_chat_type, candidate_count)
    except Exception:
        return False
    flag = _extract_laya_needs_history_flag(dec)
    _store_cached_laya_probe(state, id(hook), chat_tag, clean_text, flag)
    return flag


def _invoke_laya_probe(hook: Any, user_text: str, chat_type: str, candidate_count: int) -> Any:
    if callable(hook):
        return hook(user_text, chat_type=chat_type, related_work_count=candidate_count)
    from xcsoa_runtime.context.derived.laya_decision_port import get_default_laya_decision_port
    return get_default_laya_decision_port().evaluate_stage1_turn(
        user_text, chat_type=chat_type, related_work_count=candidate_count, allow_text_cache_reuse=True,
    )


def _extract_laya_needs_history_flag(dec: Any) -> bool:
    if dec is None:
        return False
    if isinstance(dec, dict):
        prob = float(dec.get("needs_history_prob") or 0.0)
        return bool(dec.get("needs_history") is True or prob >= SEMANTIC_RECALL_LAYA_PROB_THRESHOLD)
    prob = float(getattr(dec, "needs_history_prob", 0.0) or 0.0)
    return bool(getattr(dec, "needs_history", False) is True or prob >= SEMANTIC_RECALL_LAYA_PROB_THRESHOLD)


def _rank_best_semantic_candidate(
    runtime: Any, candidates: list[dict[str, Any]], user_text: str,
) -> tuple[dict[str, Any] | None, float]:
    from xcsoa_runtime.workspace.ctx_review_and_v1034_bridge import _cosine
    embed_fn = _resolve_embed_fn(runtime)
    q_vec = _get_or_compute_query_vec(runtime, user_text, embed_fn)
    scored = [
        (_cosine(q_vec, _embed_candidate_cached(runtime, cand, embed_fn)), cand)
        for cand in candidates
        if _candidate_fingerprint_text(cand)
    ]
    if not scored:
        return None, 0.0
    best_sim, best_cand = max(scored, key=lambda pair: pair[0])
    return best_cand, round(float(best_sim), 6)


def resolve_recycled_work_for_semantic_resume(
    runtime: Any, ctx: Any, user_text: str, now_ms: int,
) -> dict[str, Any]:
    """Resolve whether an inbound turn should resume a recycled work or open a clean new work."""
    candidates = _collect_recycled_candidates(runtime, ctx, now_ms)
    quoted = _match_recycled_by_quote(runtime, ctx, candidates)
    if quoted is not None:
        return {"action": "RESUME_BY_QUOTE", "candidate": quoted, "best_sim": 1.0, "candidate_count": len(candidates)}
    if not candidates or _is_low_signal_or_greeting(user_text):
        return {"action": "CLEAN_NEW_WORK", "candidate": None, "best_sim": 0.0, "candidate_count": len(candidates)}
    best_cand, best_sim = _rank_best_semantic_candidate(runtime, candidates, user_text)
    if best_cand is None:
        return {"action": "CLEAN_NEW_WORK", "candidate": None, "best_sim": 0.0, "candidate_count": len(candidates)}
    return _decide_semantic_recall_row(runtime, ctx, user_text, best_cand, best_sim, len(candidates))


def _decide_semantic_recall_row(
    runtime: Any, ctx: Any, user_text: str, best_cand: dict[str, Any], best_sim: float, count: int,
) -> dict[str, Any]:
    is_hi = best_sim >= SEMANTIC_RECALL_HIGH_THRESHOLD
    is_grey = (not is_hi) and best_sim >= SEMANTIC_RECALL_GREY_THRESHOLD
    laya_ok = _probe_laya_needs_history(runtime, ctx, user_text, count) if is_grey else False
    overlap = _has_entity_or_filename_overlap(user_text, best_cand) if is_grey else False
    action = SEMANTIC_RECALL_DECISION_TABLE[(is_hi, is_grey, laya_ok, overlap)]
    return {
        "action": action,
        "candidate": best_cand if action == "RESUME_RECYCLED_WORK" else None,
        "best_candidate_work_id": best_cand["work_id"],
        "best_sim": best_sim,
        "laya_needs_history": laya_ok,
        "has_overlap": overlap,
        "candidate_count": count,
    }


def _is_explicit_topic_reset(text: str) -> bool:
    try:
        from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern
        return bool(get_compiled_pattern("short_turn_grammar", "explicit_topic_reset_regex").search(str(text or "")))
    except Exception:
        return False


def _has_event_cap_staged_handoff(runtime: Any, ctx: Any) -> bool:
    staged_map = runtime.__dict__.get("_staged_rotation_handoffs")
    if not isinstance(staged_map, dict) or not hasattr(runtime, "_rotation_handoff_scope_key"):
        return False
    rec = staged_map.get(runtime._rotation_handoff_scope_key(ctx))
    return isinstance(rec, dict) and rec.get("reason") == "EVENT_CAP_4500"


def _resolve_old_work_for_staging(runtime: Any, cand: dict[str, Any]) -> dict[str, Any]:
    works = getattr(getattr(runtime, "controller", None), "works", None) or {}
    live = works.get(cand["work_id"])
    if isinstance(live, dict):
        return live
    return _reconstruct_closed_work_from_snapshot(cand)


def _reconstruct_closed_work_from_snapshot(cand: Mapping[str, Any]) -> dict[str, Any]:
    model = RecycledWorkSnapshot.from_mapping(cand)
    texts = model.recent_texts
    refs = model.message_refs
    inputs = [
        {"text": t, "message_ref": refs[idx] if idx < len(refs) else ""}
        for idx, t in enumerate(texts)
    ]
    rebuilt: dict[str, Any] = {
        "id": model.work_id,
        "goal": model.goal,
        "inputs": inputs,
        "observations": [],
        "revision": model.revision,
    }
    if model.active_context_id:
        rebuilt["_active_context_id"] = model.active_context_id
    if model.pinned_att_handles.get("entries"):
        rebuilt["_ctx_pinned_att_handles"] = copy.deepcopy(model.pinned_att_handles)
    if model.batched_work_memories:
        rebuilt["_batched_work_memories"] = copy.deepcopy(model.batched_work_memories)
    return rebuilt


def apply_semantic_recall_before_new_work(runtime: Any, ctx: Any, user_text: str, now_ms: int) -> dict[str, Any] | None:
    """Run SemanticRecycledWorkResolver and stage or clear rotation handoff before create_work."""
    if runtime is None or ctx is None or not is_universal_work_lifecycle_active(runtime):
        return None
    if _has_event_cap_staged_handoff(runtime, ctx):
        return {"action": "PRESERVE_EVENT_CAP_4500", "candidate": None, "best_sim": 0.0}
    if _is_explicit_topic_reset(user_text):
        runtime.consume_staged_rotation_handoff(ctx)
        return {"action": "CLEAN_NEW_WORK", "reason": "EXPLICIT_TOPIC_RESET", "candidate": None, "best_sim": 0.0}
    return _execute_semantic_recall_action(runtime, ctx, user_text, now_ms)


def _execute_semantic_recall_action(runtime: Any, ctx: Any, user_text: str, now_ms: int) -> dict[str, Any]:
    verdict = resolve_recycled_work_for_semantic_resume(runtime, ctx, user_text, now_ms)
    state = _ensure_recall_state(runtime)
    summary = {k: v for k, v in verdict.items() if k != "candidate"}
    state.last_decision = summary
    runtime.__dict__["_last_semantic_recall_decision"] = summary
    cand = verdict.get("candidate")
    if verdict["action"] in ("RESUME_RECYCLED_WORK", "RESUME_BY_QUOTE") and isinstance(cand, dict):
        old_work = _resolve_old_work_for_staging(runtime, cand)
        runtime._stage_rotation_handoff(ctx, old_work, reason="SEMANTIC_RECYCLED_WORK_RESUME")
        return verdict
    runtime.consume_staged_rotation_handoff(ctx)
    return verdict


def _apply_rotation_record_to_work(w: dict[str, Any], rot: dict[str, Any]) -> None:
    w["parent"] = None
    w["relation_checked"] = True
    w["_active_handoff_packet"] = copy.deepcopy(rot["handoff_packet"])
    w["predecessor_work_id"] = rot["predecessor_work_id"]
    if rot.get("batched_work_memories"):
        w["_batched_work_memories"] = copy.deepcopy(rot["batched_work_memories"])
    if rot.get("active_context_id"):
        w["_active_context_id"] = rot["active_context_id"]
    pinned = rot.get("pinned_att_handles")
    if isinstance(pinned, dict) and pinned.get("entries"):
        w["_ctx_pinned_att_handles"] = copy.deepcopy(pinned)


def _clear_closed_parent_link(controller: Any, w: dict[str, Any]) -> None:
    pid = w.get("parent")
    if not pid:
        return
    p_work = getattr(controller, "works", {}).get(pid)
    if isinstance(p_work, dict) and _is_work_recycled_or_closed(controller, str(pid), p_work):
        w["parent"] = None
        w["relation_checked"] = True


def _copy_stage_handoff_parent_payloads(w: dict[str, Any], handoff_parent: dict[str, Any]) -> None:
    w["parent"] = None
    w["relation_checked"] = True
    w["_active_handoff_packet"] = copy.deepcopy(handoff_parent["_active_handoff_packet"])
    w["handoff_stage_ref"] = handoff_parent["id"]
    w.setdefault("predecessor_work_id", handoff_parent["id"])
    if isinstance(handoff_parent.get("_pinned_att_handles"), dict) and handoff_parent["_pinned_att_handles"]:
        w["_pinned_att_handles"] = copy.deepcopy(handoff_parent["_pinned_att_handles"])
        w["_ctx_pinned_att_handles"] = {"entries": [copy.deepcopy(v) for v in handoff_parent["_pinned_att_handles"].values() if isinstance(v, Mapping)]}
    if isinstance(handoff_parent.get("_controlled_document_exports"), list) and handoff_parent["_controlled_document_exports"]:
        w["_controlled_document_exports"] = copy.deepcopy(handoff_parent["_controlled_document_exports"])


def attach_new_work_handoff_or_recall(
    controller: Any, ctx: Any, w: dict[str, Any], handoff_parent: dict[str, Any] | None, user_text: str,
) -> None:
    """Attach explicit stage handoff or resolve semantic recall handoff onto a newly created work."""
    if handoff_parent is not None:
        _copy_stage_handoff_parent_payloads(w, handoff_parent)
        return
    _clear_closed_parent_link(controller, w)
    runtime = getattr(controller, "_runtime", None)
    if runtime is None or not hasattr(runtime, "consume_staged_rotation_handoff"):
        return
    host = getattr(runtime, "_schema_host", None)
    now_ms = int(host.clock_ms()) if host is not None else int(time.time() * 1000)
    verdict = apply_semantic_recall_before_new_work(runtime, ctx, user_text, now_ms)
    rot = runtime.consume_staged_rotation_handoff(ctx)
    _store_recall_verdict_and_rotation(w, verdict, rot)


def _store_recall_verdict_and_rotation(w: dict[str, Any], verdict: dict[str, Any] | None, rot: dict[str, Any] | None) -> None:
    if isinstance(verdict, dict):
        w["_semantic_recall_decision"] = {
            "action": verdict.get("action"),
            "best_sim": verdict.get("best_sim", 0.0),
            "candidate_work_id": (verdict.get("candidate") or {}).get("work_id") or verdict.get("best_candidate_work_id"),
        }
    if isinstance(rot, dict):
        _apply_rotation_record_to_work(w, rot)


def finalize_accepted_input_work_handoff(
    controller: Any, w: dict[str, Any], handoff_parent: dict[str, Any] | None, unified_p2p: bool, user_text: str,
) -> None:
    """Apply staged handoff / semantic recall on the direct `_create_accepted_input_work` path."""
    ctx = None
    if handoff_parent is None and not getattr(controller, "_pending_wake", None):
        ctx = _safe_current_source_ctx(controller)
    attach_new_work_handoff_or_recall(controller, ctx, w, handoff_parent, user_text)
    if unified_p2p:
        w["parent"] = None
        w["relation_checked"] = True


def _safe_current_source_ctx(controller: Any) -> Any:
    sources = getattr(controller, "sources", None)
    if sources is None or not hasattr(sources, "context"):
        return None
    try:
        return sources.context()
    except Exception:
        return None
