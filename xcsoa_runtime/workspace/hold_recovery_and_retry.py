"""Table-driven pre-side-effect silent transient retry, stale snapshot hygiene, and Schema 2.0 HOLD retry card.

Zero `elif`, max 6 `if` per function, zero business keyword hardcoding.
"""
from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any, Callable

# Pure read/context/connection transient codes safe to retry ONCE before any external side effect.
PRE_SIDE_EFFECT_RETRYABLE_REASONS: frozenset[str] = frozenset({
    "SOURCE_CHANGED",
    "SOURCE_READ_SNAPSHOT_CHANGED",
    "SOURCE_READ_DEADLINE",
    "SOURCE_READ_BATCH_FALLBACK",
    "SOURCE_READ_BUDGET_EXHAUSTED",
    "SOURCE_VERSION_MISMATCH",
    "SOURCE_WINDOW_EXPIRED",
    "NEXT_CALL_CURRENT_BINDING_STALE",
    "CURRENT_AUTHORIZATION_REQUIRED",
    "STALE_AUTH_CONTEXT",
    "STALE_AUTHENTICATION",
    "HOST_CALL_CONTINUATION_STALE",
    "HOST_CALL_TURN_EXPIRED",
    "APPROVED_CONTEXT_CHANGED",
    "CURRENT_WORK_CHANGED",
    "OWNER_REVALIDATION_REQUIRED",
    "MODEL_CONNECTION_RESET",
    "CONNECTION_RESET",
    "REMOTE_DISCONNECTED",
    "MODEL_REMOTE_PROTOCOL_ERROR",
    "MODEL_CONNECT_ERROR",
    "MODEL_EOF",
    "MODEL_HTTP_503",
    "MODEL_HTTP_429",
    "HTTP_503",
    "HTTP_429",
    "OMLX_HTTP_507",
    "NEXT_CALL_ALREADY_BOUND",
})

# Transient error keys cleared when resetting a work from HOLD -> READY for retry or recovery.
HOLD_CLEAR_KEYS: tuple[str, ...] = (
    "error",
    "hold_reason",
    "dispatch_error",
    "wait_reason",
)

# Side-effect receipt keys on dispatch result that forbid silent automatic retry once present.
SIDE_EFFECT_RESULT_KEYS: tuple[str, ...] = (
    "outbox",
    "attachment_outbox",
    "file_deliveries",
    "accepted_visible_result",
    "task_outcome",
)

# Transient status values eligible for silent pre-side-effect retry.
RETRYABLE_DISPATCH_STATUSES: frozenset[str] = frozenset({"HOLD", "HELD", "dispatch_failed"})

# Terminal status stages rendered with a signed Schema 2.0 one-click retry button.
RETRYABLE_TERMINAL_CARD_STAGES: frozenset[str] = frozenset({"HOLD", "dispatch_failed"})

DEFAULT_SILENT_RETRY_BACKOFF_S: float = 0.25
DEFAULT_HOLD_RETRY_HMAC_SECRET: str = "xuanwu-hold-retry-v1"


def normalize_reason_code(raw: Any) -> str:
    """Extract normalized tail error code from exception or colon-prefixed reason string."""
    if isinstance(raw, BaseException):
        text = str(raw).strip() or type(raw).__name__
    else:
        text = str(raw or "").strip()
    if not text:
        return ""
    tail = text.rsplit(":", 1)[-1].strip()
    return tail or text


def extract_failure_reason_code(result: Any = None, work: Any = None, exc: BaseException | None = None) -> str:
    """Pick the most specific observed failure reason across exception, dispatch result, and work state."""
    sources: list[Any] = [exc]
    if isinstance(result, dict):
        sources.extend((result.get("reason"), result.get("error"), result.get("dispatch_error")))
    if isinstance(work, dict):
        sources.extend((work.get("dispatch_error"), work.get("hold_reason"), work.get("error"), work.get("wait_reason")))
    for candidate in sources:
        code = normalize_reason_code(candidate)
        if code and code != "WORK_HOLD":
            return code
    return normalize_reason_code(sources[1] if len(sources) > 1 else "")


def has_committed_external_side_effect(result: Any = None, work: Any = None) -> bool:
    """Return True if the turn already produced any external reply, card, attachment, or L3/task side effect."""
    if isinstance(result, dict) and any(result.get(k) for k in SIDE_EFFECT_RESULT_KEYS):
        return True
    if isinstance(work, dict):
        cur_rev = int(work.get("revision") or 1)
        if work.get("_side_effect_committed_rev") == cur_rev:
            return True
    return False


def is_reason_retryable_pre_side_effect(code: str) -> bool:
    """Return True iff normalized reason code belongs to the pre-side-effect transient retry table."""
    clean = normalize_reason_code(code)
    if not clean:
        return False
    if clean in PRE_SIDE_EFFECT_RETRYABLE_REASONS:
        return True
    return any(tok in clean for tok in PRE_SIDE_EFFECT_RETRYABLE_REASONS)


def is_safe_pre_side_effect_retry(
    *,
    result: Any = None,
    work: Any = None,
    exc: BaseException | None = None,
    attempt_index: int = 0,
    max_retries: int = 1,
) -> tuple[bool, str]:
    """Table-driven gate permitting at most one silent retry strictly before any external side effect."""
    if attempt_index >= max_retries:
        return False, ""
    if has_committed_external_side_effect(result=result, work=work):
        return False, ""
    if exc is None:
        status = str((result or {}).get("status") or "") if isinstance(result, dict) else ""
        if status not in RETRYABLE_DISPATCH_STATUSES:
            return False, ""
    code = extract_failure_reason_code(result=result, work=work, exc=exc)
    if not is_reason_retryable_pre_side_effect(code):
        return False, code
    return True, code


def is_pending_redeliver_item_active(item: Any, current_rev: int) -> bool:
    """Return True iff a redeliver item has never been delivered and belongs to current_rev (or unbound)."""
    if not isinstance(item, dict):
        return False
    if item.get("_delivered_rev") is not None:
        return False
    target_rev = item.get("work_revision")
    if target_rev is not None and int(target_rev) != int(current_rev):
        return False
    return True


def has_active_pending_redeliver(work: Any, current_rev: int) -> bool:
    """Return True iff work holds at least one undelivered redeliver target bound to current_rev."""
    if not isinstance(work, dict):
        return False
    batch = work.get("_pending_redeliver_targets")
    if isinstance(batch, list) and any(is_pending_redeliver_item_active(it, current_rev) for it in batch):
        return True
    return is_pending_redeliver_item_active(work.get("_pending_redeliver_target"), current_rev)


_BY_REV_EPHEMERAL_MAPS: tuple[str, ...] = (
    "_emitted_turn_rule_ids_by_rev",
    "_recall_probe_ledger_by_rev",
    "_bypass_f0_reason_by_rev",
    "_pinned_f0_bundle_by_rev",
)

_SCALAR_REV_EPHEMERAL_KEYS: tuple[str, ...] = (
    "_bypass_f0_rev",
    "_pending_f0_fold_wake_rev",
)


def _prune_rev_keyed_map(work: dict[str, Any], map_key: str, current_rev: int) -> bool:
    mapping = work.get(map_key)
    if not isinstance(mapping, dict):
        return False
    keep_key = str(int(current_rev))
    stale_keys = [k for k in mapping if str(k) != keep_key]
    for k in stale_keys:
        mapping.pop(k, None)
    if not mapping:
        work.pop(map_key, None)
    return bool(stale_keys)


def _prune_v1040_recall_ephemeral_keys(work: dict[str, Any], cur_rev: int) -> list[str]:
    """Prune expired cross-rev recall/bypass slots while preserving current-rev _bypass_f0_rev."""
    purged: list[str] = []
    for map_key in _BY_REV_EPHEMERAL_MAPS:
        if _prune_rev_keyed_map(work, map_key, cur_rev):
            purged.append(map_key)
    for sc_key in _SCALAR_REV_EPHEMERAL_KEYS:
        val = work.get(sc_key)
        if val is not None and int(val) != int(cur_rev):
            work.pop(sc_key, None)
            purged.append(sc_key)
    return purged


def _prune_pending_redeliver_batch(work: dict[str, Any], cur_rev: int) -> bool:
    batch = work.get("_pending_redeliver_targets")
    if not isinstance(batch, list):
        return False
    kept = [it for it in batch if is_pending_redeliver_item_active(it, cur_rev)]
    changed = len(kept) != len(batch)
    if changed:
        work["_pending_redeliver_targets"] = kept
    if not kept:
        work.pop("_pending_redeliver_targets", None)
    return changed


def _clear_stale_unified_p2p_control_refs(controller: Any, work_obj: dict[str, Any]) -> bool:
    """Drop stale cross-revision `correction_ref` when `controller.correction_admission` returns None."""
    if controller is None or "correction_ref" not in work_obj:
        return False
    fn = getattr(controller, "correction_admission", None)
    if not callable(fn):
        return False
    try:
        admitted = fn(work_obj)
    except (KeyError, ValueError):
        admitted = None
    if admitted is not None:
        return False
    work_obj.pop("correction_ref", None)
    return True


def _purge_stale_control_ref_names(controller: Any, work_obj: dict[str, Any]) -> list[str]:
    return ["correction_ref"] if _clear_stale_unified_p2p_control_refs(controller, work_obj) else []


def purge_stale_work_ephemeral_keys(
    work: Any,
    *,
    current_rev: int | None = None,
    reset_current_rev_reads: bool = False,
    controller: Any = None,
) -> list[str]:
    """Declaratively evict consumed/stale cross-revision slots while keeping active-rev _bypass_f0_rev."""
    if not isinstance(work, dict):
        return []
    cur_rev = int(current_rev if current_rev is not None else (work.get("revision") or 1))
    purged: list[str] = []
    single = work.get("_pending_redeliver_target")
    if isinstance(single, dict) and not is_pending_redeliver_item_active(single, cur_rev):
        work.pop("_pending_redeliver_target", None)
        purged.append("_pending_redeliver_target")
    if _prune_pending_redeliver_batch(work, cur_rev):
        purged.append("_pending_redeliver_targets")
    purged.extend(_prune_v1040_recall_ephemeral_keys(work, cur_rev))
    purged.extend(_purge_stale_control_ref_names(controller, work))
    if reset_current_rev_reads:
        _clear_failed_rev_loop_caches(work, cur_rev)
        purged.append("_dual_track_failed_rev_caches")
    return purged


def _clear_failed_rev_loop_caches(work: dict[str, Any], cur_rev: int) -> None:
    """Clear current-revision transient loop caches before a clean pre-side-effect or one-click retry."""
    prefix = f"{int(cur_rev)}|"
    reads = work.get("_dual_track_reads_seen")
    if isinstance(reads, list):
        work["_dual_track_reads_seen"] = [r for r in reads if not str(r).startswith(prefix)]
    steps = work.get("_dual_track_turn_steps")
    if isinstance(steps, list):
        work["_dual_track_turn_steps"] = [
            s for s in steps if not (isinstance(s, dict) and int(s.get("work_revision") or 0) == int(cur_rev))
        ]
    emitted = work.get("_emitted_turn_rule_ids_by_rev")
    if isinstance(emitted, dict):
        emitted.pop(str(int(cur_rev)), None)


def reset_work_from_hold_to_ready(
    work: dict[str, Any],
    *,
    journal: Any = None,
    clear_current_rev_caches: bool = True,
) -> bool:
    """Transition a HOLD work back to READY, clearing failure markers and stale ephemeral keys."""
    if not isinstance(work, dict):
        return False
    cur_rev = int(work.get("revision") or 1)
    was_hold = work.get("state") == "HOLD"
    for k in HOLD_CLEAR_KEYS:
        work.pop(k, None)
    if was_hold:
        work["state"] = "READY"
    purge_stale_work_ephemeral_keys(
        work,
        current_rev=cur_rev,
        reset_current_rev_reads=clear_current_rev_caches,
    )
    if journal is not None and hasattr(journal, "checkpoint"):
        journal.checkpoint(work)
    return was_hold


_MIGRATABLE_SCALAR_REV_KEYS: tuple[str, ...] = (
    "_bypass_f0_rev",
    "_choice_card_emitted_rev",
    "_pending_f0_fold_wake_rev",
    "_run_f0_thread_summary_rev",
)

_MIGRATABLE_MAP_REV_KEYS: tuple[str, ...] = (
    "_bypass_f0_reason_by_rev",
    "_pinned_f0_bundle_by_rev",
)


def _migrate_unconsumed_rev_controls(work_obj: dict[str, Any], old_rev: int, new_rev: int) -> None:
    """Carry over unconsumed per-revision turn controls (BYPASS_F0, pinned F0, choice flag) onto new_rev."""
    old_k, new_k = str(int(old_rev)), str(int(new_rev))
    for sc_key in _MIGRATABLE_SCALAR_REV_KEYS:
        if work_obj.get(sc_key) == old_rev:
            work_obj[sc_key] = new_rev
    for map_key in _MIGRATABLE_MAP_REV_KEYS:
        mapping = work_obj.get(map_key)
        if isinstance(mapping, dict) and old_k in mapping:
            mapping[new_k] = mapping.pop(old_k)


def _event_binds_work_rev(ev: Any, wid: str, cur_rev: int) -> bool:
    if not isinstance(ev, dict) or ev.get("work_id") != wid:
        return False
    kind = ev.get("kind")
    if kind == "next_call_bound":
        acc = ev.get("accepted_ref")
        rev = acc.get("work_revision") if isinstance(acc, dict) else ev.get("work_revision")
        return int(rev or 0) == cur_rev
    if kind in ("MODEL_ATTEMPTED", "model_start"):
        rev = ev.get("revision") if ev.get("revision") is not None else ev.get("work_revision")
        return int(rev or 0) == cur_rev
    return False


def _iter_committed_work_events(controller: Any, wid: str) -> list[dict[str, Any]]:
    journal = getattr(controller, "journal", None)
    if journal is None:
        return []
    borrow = getattr(journal, "_borrow_work_events", None)
    if callable(borrow):
        try:
            return list(borrow(wid) or ())
        except Exception:
            pass
    comm = getattr(journal, "committed_work_events", None)
    if callable(comm):
        try:
            return list(comm(wid) or ())
        except Exception:
            return []
    return []


def work_revision_has_bound_call(controller: Any, work_id: str, work_revision: int) -> bool:
    """Return True iff (work_id, work_revision) already has a bound next_call or started model attempt."""
    wid = str(work_id or "")
    cur_rev = int(work_revision or 1)
    if controller is None or not wid:
        return False
    nc_state_fn = getattr(controller, "_next_call_state", None)
    if callable(nc_state_fn):
        try:
            st = nc_state_fn(wid)
            row = (st.get("current") or {}).get(wid) if isinstance(st, dict) else None
            if isinstance(row, dict) and int((row.get("request") or {}).get("work_revision") or 0) == cur_rev:
                if (st.get("bound") or {}).get(row.get("event_id")) is not None:
                    return True
        except Exception:
            pass
    return any(_event_binds_work_rev(ev, wid, cur_rev) for ev in _iter_committed_work_events(controller, wid))


_COMPLETED_OUTPUT_KINDS: frozenset[str] = frozenset({"output", "OUTPUT_COMMITTED"})
_COMPLETED_TASK_KINDS: frozenset[str] = frozenset({"task_outcome_committed", "task_outcome"})


def _work_rev_has_completed_output(controller: Any, wid: str, cur_rev: int) -> bool:
    """Guard against advancing a revision that already completed its user-visible output or task outcome."""
    for ev in reversed(_iter_committed_work_events(controller, wid)):
        if not isinstance(ev, dict):
            continue
        kind = ev.get("kind")
        ev_rev = int(ev.get("revision") or ev.get("work_revision") or 0)
        if ev_rev != cur_rev:
            continue
        if kind in _COMPLETED_OUTPUT_KINDS:
            return True
        if kind in _COMPLETED_TASK_KINDS and ev.get("outcome") == "COMPLETED":
            return True
    return False


def sync_selected_estimate_revision(controller: Any, work_obj: dict[str, Any]) -> None:
    """Keep journal._selected_estimate_inputs aligned with work_obj['revision'] after WORK_REVISION_ADVANCED."""
    journal = getattr(controller, "journal", None)
    sel_map = getattr(journal, "_selected_estimate_inputs", None)
    if not isinstance(sel_map, dict) or not isinstance(work_obj, dict):
        return
    wid = str(work_obj.get("id") or "")
    cur_rev = int(work_obj.get("revision") or 1)
    sel_est = sel_map.get(wid)
    if isinstance(sel_est, dict) and sel_est.get("admission_key") == work_obj.get("admission_key"):
        if int(sel_est.get("prepared_revision") or 0) != cur_rev:
            sel_map[wid] = dict(sel_est, prepared_revision=cur_rev)


def _emit_bound_retry_revision_advanced(
    controller: Any,
    work_obj: dict[str, Any],
    wid: str,
    new_rev: int,
    reason_ref: str,
    event_id: str,
) -> None:
    journal = getattr(controller, "journal", None)
    ev_id = str(event_id or f"revision:{wid}:{new_rev}")
    ev_ids = getattr(journal, "_event_ids", None)
    if isinstance(ev_ids, (dict, set)) and ev_id in ev_ids:
        return
    inputs = work_obj.get("inputs") or ()
    last_mref = inputs[-1].get("message_ref") if (isinstance(inputs, list) and inputs and isinstance(inputs[-1], dict)) else None
    bridge = getattr(controller, "work_trace_bridge", None)
    if bridge is not None and hasattr(bridge, "emit"):
        bridge.emit(
            "WORK_REVISION_ADVANCED",
            wid,
            ev_id,
            work_revision=new_rev,
            message_ref=str(last_mref or reason_ref or "bound_retry"),
            reason_ref=str(reason_ref or "BOUND_CALL_RETRY_ADVANCE"),
        )


def _status_created_event_key(wid: str, rev: int) -> str:
    return f"status-created:{wid}" if rev <= 1 else f"status-created:{wid}:r{rev}"


def _pin_emitted_status_card_rev_before_advance(
    controller: Any,
    work_obj: dict[str, Any],
    wid: str,
    old_rev: int,
) -> None:
    """Pin `_burst_status_card_rev` to `old_rev` before advancing revision when a status card was emitted."""
    existing = work_obj.get("_burst_status_card_rev")
    if type(existing) is int and existing >= 1:
        return
    ev_ids = getattr(getattr(controller, "journal", None), "_event_ids", None)
    if not isinstance(ev_ids, (dict, set)):
        return
    if _status_created_event_key(wid, int(old_rev)) in ev_ids:
        work_obj["_burst_status_card_rev"] = int(old_rev)


def advance_work_revision_for_bound_retry(
    controller: Any,
    work_obj: dict[str, Any],
    *,
    reason_ref: str,
    event_id: str = "",
) -> bool:
    """Advance work_revision via canonical WORK_REVISION_ADVANCED when current rev already bound a next_call."""
    if not isinstance(work_obj, dict) or has_committed_external_side_effect(work=work_obj):
        return False
    wid = str(work_obj.get("id") or "")
    old_rev = int(work_obj.get("revision") or 1)
    if not wid or not work_revision_has_bound_call(controller, wid, old_rev):
        return False
    if _work_rev_has_completed_output(controller, wid, old_rev):
        return False
    new_rev = old_rev + 1
    _migrate_unconsumed_rev_controls(work_obj, old_rev, new_rev)
    for k in HOLD_CLEAR_KEYS:
        work_obj.pop(k, None)
    work_obj.pop("accepted_next_call_ref", None)
    work_obj.pop("protocol_repair_ref", None)
    _clear_failed_rev_loop_caches(work_obj, old_rev)
    _pin_emitted_status_card_rev_before_advance(controller, work_obj, wid, old_rev)
    work_obj["revision"] = new_rev
    work_obj["state"] = "READY"
    _emit_bound_retry_revision_advanced(controller, work_obj, wid, new_rev, reason_ref, event_id)
    sync_selected_estimate_revision(controller, work_obj)
    journal = getattr(controller, "journal", None)
    if journal is not None and hasattr(journal, "checkpoint"):
        journal.checkpoint(work_obj)
    return True


def _reconcile_actor_scope_best_effort(actor: Any, binding: Any) -> None:
    rec_fn = getattr(actor, "_reconcile_scope_proven_unstarted_calls", None)
    if callable(rec_fn) and binding is not None:
        try:
            rec_fn(binding)
        except Exception:
            return


def _record_healed_work(actor: Any, wid: str, healed_kind: str) -> None:
    record_fn = getattr(actor, "record", None)
    if callable(record_fn):
        record_fn(
            control="UNIFIED_PRIVATE_STUCK_WORK_HEALED",
            work_id=wid,
            healed_kind=healed_kind,
        )


def _is_work_closed(controller: Any, wid: str) -> bool:
    bridge = getattr(controller, "work_trace_bridge", None)
    if bridge is not None and hasattr(bridge, "is_closed") and bridge.is_closed(wid):
        return True
    journal = getattr(controller, "journal", None)
    controls = getattr(journal, "_work_controls", None)
    close_map = getattr(controls, "close", ()) if controls is not None else ()
    return wid in close_map


def _heal_hold_or_bound_ready_work(actor: Any, controller: Any, wid: str, w: dict[str, Any]) -> bool:
    if _is_work_closed(controller, wid) or has_committed_external_side_effect(work=w):
        return False
    cur_rev = int(w.get("revision") or 1)
    if w.get("state") == "HOLD":
        reset_work_from_hold_to_ready(w, journal=controller.journal, clear_current_rev_caches=True)
        advance_work_revision_for_bound_retry(controller, w, reason_ref="STALE_HOLD_FOCUS_RECOVERED")
        w["_healed_unblocked"] = True
        controller.journal.checkpoint(w)
        _record_healed_work(actor, wid, "STALE_HOLD_FOCUS_RECOVERED")
        return True
    if (
        w.get("state") == "READY"
        and not w.get("protocol_repair_ref")
        and work_revision_has_bound_call(controller, wid, cur_rev)
        and not _work_rev_has_completed_output(controller, wid, cur_rev)
    ):
        if advance_work_revision_for_bound_retry(controller, w, reason_ref="STALE_BOUND_READY_RECOVERED"):
            w["_healed_unblocked"] = True
            controller.journal.checkpoint(w)
            _record_healed_work(actor, wid, "STALE_BOUND_READY_RECOVERED")
            return True
    return False


_NON_FOCUS_RECOVERABLE_HOLD_MARKERS: tuple[str, ...] = (
    "NEXT_CALL_ALREADY_BOUND",
    "guarded_normalize_dual_track",
    "guarded_normalize_overwatch_dual_track",
)


def _is_non_focus_recoverable_bound_hold(w: dict[str, Any]) -> bool:
    if w.get("state") != "HOLD":
        return False
    err_blob = f"{w.get('error') or ''} {w.get('hold_reason') or ''} {w.get('dispatch_error') or ''}"
    return any(marker in err_blob for marker in _NON_FOCUS_RECOVERABLE_HOLD_MARKERS)


def heal_focus_hold_and_stale_slots(actor: Any, binding: Any, controller: Any) -> int:
    """Startup/ingress self-heal: purge stale slots and recover focus HOLD or stranded post-bound active works."""
    healed = 0
    focus_id = getattr(controller, "focus", None)
    works_dict = getattr(controller, "works", None) or {}
    for wid, w in list(works_dict.items()):
        if not isinstance(w, dict):
            continue
        purged = purge_stale_work_ephemeral_keys(w, current_rev=int(w.get("revision") or 1), controller=controller)
        if purged:
            controller.journal.checkpoint(w)
            healed += 1
        if w.get("state") in ("READY", "NEW"):
            sync_selected_estimate_revision(controller, w)
    ordered_ids = [focus_id] + [k for k in works_dict if k != focus_id] if focus_id else list(works_dict.keys())
    for wid in ordered_ids:
        w = works_dict.get(wid)
        if not isinstance(w, dict):
            continue
        is_target = wid == focus_id or w.get("state") == "READY" or _is_non_focus_recoverable_bound_hold(w)
        if is_target and _heal_hold_or_bound_ready_work(actor, controller, wid, w):
            healed += 1
    return healed


def refresh_context_for_silent_retry(actor: Any, binding: Any, work_id: str, fallback_ctx: Any) -> Any:
    """Refresh AuthContext (fail-closed via M03) and rebind sources for a silent pre-side-effect retry."""
    renew_fn = getattr(actor, "_renew_queued_context_if_needed", None)
    fresh_ctx = fallback_ctx
    if callable(renew_fn):
        try:
            renewed = renew_fn(binding, work_id, min_margin_ms_override=10**12)
            if renewed is not None:
                fresh_ctx = renewed
        except Exception:
            fresh_ctx = fallback_ctx
    sources = getattr(getattr(binding, "runtime", None), "sources", None)
    set_ctx = getattr(sources, "set_context", None)
    if callable(set_ctx) and fresh_ctx is not None:
        set_ctx(fresh_ctx)
    return fresh_ctx


def _prepare_silent_retry_state(
    actor: Any,
    binding: Any,
    work_id: str,
    active_ctx: Any,
    code: str,
) -> Any:
    _reconcile_actor_scope_best_effort(actor, binding)
    controller = binding.runtime.controller
    with binding.io_lock, controller.lock:
        work_obj = controller.works.get(work_id)
        if isinstance(work_obj, dict):
            reset_work_from_hold_to_ready(work_obj, journal=controller.journal, clear_current_rev_caches=True)
            advance_work_revision_for_bound_retry(controller, work_obj, reason_ref=f"silent-retry:{code}")
        return refresh_context_for_silent_retry(actor, binding, work_id, active_ctx)


def _record_silent_retry_event(actor: Any, work_id: str, code: str, attempt: int) -> None:
    record_fn = getattr(actor, "record", None)
    if callable(record_fn):
        record_fn(
            control="SILENT_PRE_SIDE_EFFECT_TRANSIENT_RETRY",
            work_id=work_id,
            retry_reason=code,
            attempt=attempt,
        )


def run_dispatch_work_with_silent_transient_retry(
    actor: Any,
    binding: Any,
    work_id: str,
    ctx: Any,
    dispatch_fn: Callable[[Any], dict[str, Any]],
    *,
    backoff_s: float = DEFAULT_SILENT_RETRY_BACKOFF_S,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[dict[str, Any], Any]:
    """Run dispatch_fn; on retryable pre-side-effect HOLD or transient exception, silently refresh and retry ONCE."""
    controller = binding.runtime.controller
    active_ctx = ctx
    for attempt in range(2):
        raised: BaseException | None = None
        result: dict[str, Any] | None = None
        try:
            result = dispatch_fn(active_ctx)
        except (PermissionError, ValueError, RuntimeError, OSError) as exc:
            raised = exc
        work_obj = controller.works.get(work_id)
        can_retry, code = is_safe_pre_side_effect_retry(
            result=result,
            work=work_obj,
            exc=raised,
            attempt_index=attempt,
            max_retries=1,
        )
        if not can_retry:
            if raised is not None:
                raise raised
            return result if isinstance(result, dict) else {}, active_ctx
        if backoff_s > 0:
            sleep_fn(backoff_s)
        active_ctx = _prepare_silent_retry_state(actor, binding, work_id, active_ctx, code)
        _record_silent_retry_event(actor, work_id, code, attempt + 1)
    return {}, active_ctx


def resolve_hold_retry_hmac_secret(runtime_or_actor: Any) -> str:
    """Resolve stable HMAC secret for HOLD one-click retry buttons."""
    opts = getattr(runtime_or_actor, "options", None)
    if isinstance(opts, dict) and opts.get("hold_retry_hmac_secret"):
        return str(opts["hold_retry_hmac_secret"])
    if isinstance(opts, dict) and opts.get("morning_hmac_secret"):
        return str(opts["morning_hmac_secret"])
    return DEFAULT_HOLD_RETRY_HMAC_SECRET


def sign_hold_retry_token(
    secret: str,
    *,
    member_id: str,
    work_id: str,
    work_revision: int,
    message_id: str,
) -> str:
    """Sign M03-bound one-click retry button callback payload with HMAC-SHA256."""
    msg = f"RETRY_HOLD_MESSAGE|{member_id}|{work_id}|{int(work_revision)}|{message_id}".encode("utf-8")
    return hmac.new(str(secret or DEFAULT_HOLD_RETRY_HMAC_SECRET).encode("utf-8"), msg, hashlib.sha256).hexdigest()[:32]


def verify_hold_retry_token(
    secret: str,
    *,
    member_id: str,
    work_id: str,
    work_revision: int,
    message_id: str,
    sig: str,
) -> bool:
    """Verify HMAC-SHA256 signature of a HOLD one-click retry callback payload in constant time."""
    if not (member_id and work_id and sig):
        return False
    expected = sign_hold_retry_token(
        secret,
        member_id=member_id,
        work_id=work_id,
        work_revision=work_revision,
        message_id=message_id,
    )
    return hmac.compare_digest(expected, str(sig).strip())


def build_hold_retry_action_payload(runtime: Any, ctx: Any, work_id: str, work: dict[str, Any]) -> dict[str, Any] | None:
    """Build M03-signed callback value attached to terminal HOLD / dispatch_failed status cards."""
    member_id = str(getattr(ctx, "member_id", "") or "").strip()
    if not member_id or not str(work_id or "").strip():
        return None
    env_msg = getattr(getattr(ctx, "envelope", None), "message", None)
    message_id = str(getattr(env_msg, "message_id", "") or "").strip()
    if not message_id and isinstance(work.get("inputs"), list) and work["inputs"]:
        last_in = work["inputs"][-1]
        if isinstance(last_in, dict):
            message_id = str(last_in.get("message_ref") or "").strip()
    work_rev = int(work.get("revision") or 1)
    secret = resolve_hold_retry_hmac_secret(runtime)
    sig = sign_hold_retry_token(
        secret,
        member_id=member_id,
        work_id=str(work_id),
        work_revision=work_rev,
        message_id=message_id,
    )
    return {
        "kind": "RETRY_HOLD_MESSAGE",
        "work_id": str(work_id),
        "work_revision": work_rev,
        "message_id": message_id,
        "member_id": member_id,
        "hmac_sig": sig,
    }


def build_schema2_hold_retry_card(request: dict[str, Any]) -> dict[str, Any]:
    """Render Feishu Schema 2.0 terminal HOLD / dispatch_failed card with one-click retry callback button."""
    title = str(request.get("title") or "处理状态")[:80]
    body_text = str(request.get("text") or "本次处理未能完成，点击下方按钮即可重试。")
    retry_action = dict(request.get("retry_action") or {})
    return {
        "schema": "2.0",
        "header": {
            "template": "orange",
            "title": {"tag": "plain_text", "content": title},
        },
        "body": {
            "elements": [
                {"tag": "markdown", "content": body_text},
                {
                    "tag": "button",
                    "text": {"tag": "plain_text", "content": "一键重试本条消息"},
                    "type": "primary",
                    "behaviors": [{"type": "callback", "value": retry_action}],
                },
            ]
        },
    }


def build_retry_done_patch_card() -> dict[str, Any]:
    """Build Schema 2.0 completion patch card replacing greyed '正在重新处理' card once retry reaches DONE."""
    from xcsoa_runtime.channels.feishu.unified_choice_card import build_greyed_out_patch_card
    return build_greyed_out_patch_card(
        original_title="✓ 重试已完成",
        chosen_label="✓ 重试已完成",
        body_text="已恢复上下文并完成原消息处理，请查看回复。",
        template="green",
    )


def _parse_status_created_rev(event_id: str, wid: str, row: dict[str, Any]) -> int | None:
    prefix = f"status-created:{wid}"
    if event_id == prefix:
        return 1
    if event_id.startswith(prefix + ":r"):
        tail = event_id[len(prefix) + 2 :]
        if tail.isdigit() and int(tail) >= 1:
            return int(tail)
    rev = row.get("revision")
    return int(rev) if isinstance(rev, int) and rev >= 1 else None


def _journal_work_rows_for_pin(controller: Any, wid: str) -> list[dict[str, Any]]:
    journal = getattr(controller, "journal", None)
    if journal is None:
        return []
    borrow = getattr(journal, "_borrow_work_events", None)
    if callable(borrow):
        return list(borrow(wid) or ())
    return [r for r in (getattr(journal, "_rows", None) or ()) if isinstance(r, dict)]


def _find_sent_status_created_rev(
    rows: list[dict[str, Any]], wid: str, open_msg_id: str | None, message_id: str,
) -> int | None:
    prefix = f"status-created:{wid}"
    fallback_rev: int | None = None
    for row in reversed(rows):
        eid = str(row.get("event_id") or "")
        if row.get("work_id") != wid or row.get("status") != "SENT" or not eid.startswith(prefix):
            continue
        parsed = _parse_status_created_rev(eid, wid, row)
        if parsed is None:
            continue
        if open_msg_id and row.get("provider_message_id") == str(open_msg_id):
            return parsed
        if fallback_rev is None and message_id and row.get("source_ref") == str(message_id):
            fallback_rev = parsed
    return fallback_rev


def _restore_retry_status_card_pin(
    controller: Any, work_obj: dict[str, Any], wid: str, open_msg_id: str | None, message_id: str,
) -> None:
    """Restore `_burst_status_card_rev` from the clicked SENT status-created card on consecutive retries."""
    existing = work_obj.get("_burst_status_card_rev")
    if type(existing) is int and existing >= 1:
        return
    created_rev = _find_sent_status_created_rev(_journal_work_rows_for_pin(controller, wid), wid, open_msg_id, message_id)
    if created_rev is not None and created_rev != int(work_obj.get("revision") or 1):
        work_obj["_burst_status_card_rev"] = created_rev


def _rebind_and_enqueue_retry_work(
    actor: Any,
    binding: Any,
    work_id: str,
    work_obj: dict[str, Any],
    *,
    message_id: str,
    ev_id: str,
    open_msg_id: str | None = None,
) -> tuple[str, str, str]:
    _reconcile_actor_scope_best_effort(actor, binding)
    controller = binding.runtime.controller
    retry_ev = f"retry-hold:{work_id}:{ev_id or int(time.time() * 1000)}"
    with binding.io_lock, controller.lock:
        reset_work_from_hold_to_ready(work_obj, journal=controller.journal, clear_current_rev_caches=True)
        _restore_retry_status_card_pin(controller, work_obj, work_id, open_msg_id, message_id)
        advance_work_revision_for_bound_retry(controller, work_obj, reason_ref=retry_ev)
        refresh_context_for_silent_retry(actor, binding, work_id, controller._external_contexts.get(work_id))
        work_obj["_card_resumed_event_id"] = retry_ev
        if open_msg_id:
            work_obj["_pending_retry_card_patch_msg_id"] = str(open_msg_id)
        controller.journal.checkpoint(work_obj)
    job = (work_id, retry_ev, message_id)
    worker = getattr(actor, "_owner_worker", None)
    enq = getattr(actor, "_enqueue_admitted_job", None)
    if callable(enq) and worker is not None:
        enq(job, worker=worker)
        return job
    if hasattr(actor, "dispatch_guarded"):
        actor.dispatch_guarded(job)
    return job


def run_dispatch_current_with_silent_transient_retry(
    actor: Any,
    job: tuple[Any, ...],
    dispatch_current_fn: Callable[[tuple[Any, ...]], Any],
    *,
    backoff_s: float = DEFAULT_SILENT_RETRY_BACKOFF_S,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Any:
    """Wrap actor._dispatch_current(job) with 1 silent retry on pre-side-effect transient exceptions."""
    work_id = job[0] if isinstance(job, (tuple, list)) and job else ""
    host = getattr(actor, "host", None)
    binding = getattr(host, "_bindings", {}).get(getattr(actor, "scope", None)) if host is not None else None
    for attempt in range(2):
        try:
            return dispatch_current_fn(job)
        except (PermissionError, ValueError, RuntimeError, OSError) as exc:
            work_obj = binding.runtime.controller.works.get(work_id) if binding is not None else None
            can_retry, code = is_safe_pre_side_effect_retry(
                work=work_obj, exc=exc, attempt_index=attempt, max_retries=1,
            )
            if not can_retry or binding is None:
                raise
            if backoff_s > 0:
                sleep_fn(backoff_s)
            _prepare_silent_retry_state(
                actor, binding, work_id, binding.runtime.controller._external_contexts.get(work_id), code,
            )
            _record_silent_retry_event(actor, work_id, code, attempt + 1)
    return None


def run_resume_call_with_silent_transient_retry(
    actor: Any,
    binding: Any,
    work_id: str,
    ctx: Any,
    resume_step_fn: Callable[[Any], Any],
    *,
    backoff_s: float = DEFAULT_SILENT_RETRY_BACKOFF_S,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Any:
    """Wrap multi-step _resume_call continuation with 1 silent pre-side-effect transient retry."""
    active_ctx = ctx
    for attempt in range(2):
        try:
            return resume_step_fn(active_ctx)
        except (PermissionError, ValueError, RuntimeError, OSError) as exc:
            work_obj = binding.runtime.controller.works.get(work_id) if binding is not None else None
            can_retry, code = is_safe_pre_side_effect_retry(
                work=work_obj, exc=exc, attempt_index=attempt, max_retries=1,
            )
            if not can_retry or binding is None:
                raise
            if backoff_s > 0:
                sleep_fn(backoff_s)
            with binding.io_lock, binding.runtime.controller.lock:
                active_ctx = refresh_context_for_silent_retry(actor, binding, work_id, active_ctx)
            _record_silent_retry_event(actor, work_id, code, attempt + 1)
    return None


def compile_work_context_tape_safely(
    controller: Any,
    work: dict[str, Any],
    out_records: Any,
    *,
    handoff_packet: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run compile_work_context_tape with 1 refresh retry on SOURCE_CHANGED and graceful degradation on SourceReadWindowError."""
    from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
    from xcsoa_runtime.tessera.context_chain_compiler import compile_work_context_tape

    retryable_tape_codes = frozenset({"SOURCE_CHANGED", "SOURCE_READ_SNAPSHOT_CHANGED"})
    last_code = ""
    for attempt in range(2):
        try:
            return compile_work_context_tape(
                controller._context_for(work),
                work,
                out_records,
                controller.sources,
                handoff_packet=handoff_packet if isinstance(handoff_packet, dict) else None,
                journal=controller.journal,
            )
        except SourceReadWindowError as exc:
            last_code = normalize_reason_code(exc)
            if attempt == 0 and last_code in retryable_tape_codes:
                continue
            return {"dialogue_turns": [], "dependencies": [], "tape_degraded_reason": last_code or "SOURCE_READ_WINDOW_ERROR"}
    return {"dialogue_turns": [], "dependencies": [], "tape_degraded_reason": last_code or "SOURCE_READ_WINDOW_ERROR"}


def attach_hold_retry_action_if_terminal(
    card: dict[str, Any],
    runtime: Any,
    ctx: Any,
    work_id: str,
    work: dict[str, Any],
    stage: str,
) -> None:
    """Attach M03-signed one-click retry callback payload to HOLD / dispatch_failed status cards."""
    if stage not in RETRYABLE_TERMINAL_CARD_STAGES:
        return
    payload = build_hold_retry_action_payload(runtime, ctx, work_id, work)
    if payload is not None:
        card["retry_action"] = payload


def _set_retry_ws_card_response(
    actor: Any,
    payload: dict[str, Any],
    *,
    build_ws_resp_fn: Callable[..., dict[str, Any]] | None,
    schedule_http_fn: Callable[..., None] | None = None,
    open_msg_id: str | None = None,
    defer: Any = None,
    ev_id: str | None = None,
) -> None:
    if not callable(build_ws_resp_fn):
        return
    ws_resp = build_ws_resp_fn(payload)
    actor._pending_ws_card_response = ws_resp
    if callable(schedule_http_fn):
        schedule_http_fn(actor, open_msg_id, ws_resp, defer=defer, event_id=ev_id)


_V1043_SCHEMA2_STAGES = frozenset({
    "received", "queued", "queued_deep", "queued_resume", "queued_background",
    "waiting_model", "processing", "tool", "retrieval", "organizing", "model",
    "loading_l5_prefs", "context_compiled", "injecting_model", "escalating_deep",
    "receiving_supplement", "merging_supplement", "superseded_by_supplement",
    "MERGED", "DONE", "PAUSED", "STOPPED", "HOLD", "FAILED",
    "SWITCH_CONFIRM", "dispatch_failed", "delivery_unconfirmed",
})
_V1043_SCHEMA2_STAGE_PREFIXES = ("queued:", "queued_deep:", "queued_resume:", "delivery_unconfirmed:")


def _is_monotonic_schema2_stage(stage: str) -> bool:
    return bool(stage) and (stage in _V1043_SCHEMA2_STAGES or stage.startswith(_V1043_SCHEMA2_STAGE_PREFIXES))


def _maybe_build_fault_receipt_recall_card(request: dict[str, Any]) -> dict[str, Any] | None:
    if request.get("card_family") != "FAULT_RECEIPT_RECALL":
        return None
    receipt = request.get("fault_receipt")
    if not isinstance(receipt, dict):
        return None
    from xcsoa_runtime.channels.feishu.card_scope_projector import project_fault_receipt_card_for_scope

    projected = project_fault_receipt_card_for_scope(
        receipt,
        str(request.get("chat_type") or "p2p"),
        initiator_open_id=str(request.get("initiator_open_id") or ""),
        owner_open_id=str(request.get("owner_open_id") or ""),
    )
    return projected.get("card") if isinstance(projected.get("card"), dict) else None


def _build_status_trace_if_applicable(request: dict[str, Any], stage: str) -> dict[str, Any] | None:
    has_trace = isinstance(request.get("status_trace"), dict) and int(request["status_trace"].get("step_count") or 0) > 0
    if has_trace or _is_monotonic_schema2_stage(stage):
        from xcsoa_runtime.workspace.live_status_card_trace import build_schema2_status_trace_card
        return build_schema2_status_trace_card(request)
    return None


def maybe_build_schema2_status_or_hold_card(request: dict[str, Any]) -> dict[str, Any] | None:
    """Render monotonic Schema 2.0 status, fault-receipt recall, grey-closure, or HOLD retry card."""
    fault_card = _maybe_build_fault_receipt_recall_card(request)
    if fault_card is not None:
        return fault_card
    stage = str(request.get("stage") or "")
    if isinstance(request.get("retry_action"), dict) and stage in RETRYABLE_TERMINAL_CARD_STAGES:
        return build_schema2_hold_retry_card(request)
    return _build_status_trace_if_applicable(request, stage)


def try_dual_path_step_recovery(
    domain: str,
    *,
    primary_fn: Callable[[dict[str, Any]], Any] | None = None,
    context: dict[str, Any] | None = None,
    result: Any = None,
    work: Any = None,
    side_effect_unknown: bool = False,
    timeout_ms: int | None = None,
) -> Any:
    """Execute one step through `DUAL_PATH_FALLBACK_MATRIX` while blocking replay after committed effects."""
    from xcsoa_runtime.execution.dual_path_fallback_registry import execute_with_dual_path_fallback

    return execute_with_dual_path_fallback(
        domain,
        primary_fn=primary_fn,
        context=context,
        has_committed_external_side_effect=has_committed_external_side_effect(result=result, work=work),
        side_effect_unknown=side_effect_unknown,
        result=result,
        work=work,
        timeout_ms=timeout_ms,
    )


def handle_retry_hold_card_action(
    actor: Any,
    binding: Any,
    *,
    action_val: dict[str, Any],
    open_msg_id: str | None,
    op_open_id: str | None,
    ev_id: str | None,
    defer: Any = None,
    authorize_fn: Callable[..., None] | None = None,
    build_ws_resp_fn: Callable[..., dict[str, Any]] | None = None,
    schedule_http_fn: Callable[..., None] | None = None,
) -> dict[str, Any]:
    """M03-verified one-click handler for RETRY_HOLD_MESSAGE button: recover HOLD work & re-dispatch."""
    from xcsoa_runtime.channels.feishu.unified_choice_card import build_greyed_out_patch_card

    if callable(authorize_fn):
        authorize_fn(actor, binding, op_open_id)
    val = action_val if isinstance(action_val, dict) else {}
    work_id = str(val.get("work_id") or "").strip()
    work_rev = int(val.get("work_revision") or 1)
    message_id = str(val.get("message_id") or "").strip()
    member_id = str(val.get("member_id") or "").strip()
    sig_ok = bool(op_open_id and member_id and str(op_open_id) == member_id) and verify_hold_retry_token(
        resolve_hold_retry_hmac_secret(actor),
        member_id=member_id, work_id=work_id, work_revision=work_rev,
        message_id=message_id, sig=str(val.get("hmac_sig") or "").strip(),
    )
    if not sig_ok:
        _set_retry_ws_card_response(
            actor,
            dict(toast=dict(type="warning", content="仅原消息发送人可操作此重试按钮，请直接发消息继续")),
            build_ws_resp_fn=build_ws_resp_fn,
        )
        raise PermissionError("RETRY_HOLD_UNAUTHORIZED")
    work_obj = binding.runtime.controller.works.get(work_id)
    if not isinstance(work_obj, dict):
        _set_retry_ws_card_response(
            actor,
            dict(toast=dict(type="warning", content="未找到对应工单记录，请直接重发消息")),
            build_ws_resp_fn=build_ws_resp_fn,
        )
        return {"status": "WORK_NOT_FOUND", "work_id": work_id}
    job = _rebind_and_enqueue_retry_work(
        actor, binding, work_id, work_obj, message_id=message_id, ev_id=str(ev_id or ""), open_msg_id=open_msg_id,
    )
    patch = build_greyed_out_patch_card(
        original_title="正在重新处理",
        chosen_label="已触发一键重试",
        body_text="已原地恢复上下文并重新派发原消息，请稍候查看回复。",
        template="grey",
    )
    _set_retry_ws_card_response(
        actor,
        dict(toast=dict(type="success", content="已重新派发本条消息"), card_patch=patch),
        build_ws_resp_fn=build_ws_resp_fn,
        schedule_http_fn=schedule_http_fn,
        open_msg_id=open_msg_id,
        defer=defer,
        ev_id=ev_id,
    )
    return {"status": "RETRY_ENQUEUED", "work_id": work_id, "work_revision": work_rev, "job": job}
