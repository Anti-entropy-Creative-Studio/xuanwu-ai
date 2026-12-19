"""Foreground slot deadline-credit & lock-free OwnerInbox pump helpers (XUANWU v1.0.41.1-turtle).

Invariants:
- External queue wait and single-slot model swap warm-up never mutate persisted
  events.jsonl `finite_deadline` hashes; runtime deadline checks apply bounded
  external-wait credit capped at MAX_TOTAL_ENVELOPE_AGE_S (1800s).
- OwnerInbox / PRIORITY_INGRESS drainage runs strictly on the original single
  owner thread when NO binding.io_lock, controller.lock, journal._mutex, or
  SQLite transaction is active (100% SQLite thread affinity).
- Zero `elif` and every function strictly <= 6 branch nodes (R03 Gate 2).
"""
from __future__ import annotations

from concurrent.futures import Future
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
import math
import threading
import time
from typing import Any, Callable

MAX_TOTAL_ENVELOPE_AGE_S: float = 1800.0
MODEL_SWAP_WARM_CREDIT_CAP_S: float = 90.0
MODEL_SWAP_WARM_MIN_MS: float = 2000.0

_ACTIVE_PUMP_INBOX: ContextVar[Any] = ContextVar("xuanwu_active_pump_inbox", default=None)
_ACTIVE_PUMP_WORKER: ContextVar[Any] = ContextVar("xuanwu_active_pump_worker", default=None)


def mark_work_queue_entered(work: Any, *, now_mono: float | None = None) -> float:
    """Record monotonic queue-entry timestamp on transient Work runtime state."""
    ts = float(time.monotonic() if now_mono is None else now_mono)
    if isinstance(work, dict) and "_queue_entered_mono" not in work:
        work["_queue_entered_mono"] = ts
    return ts


def consume_work_queue_wait_seconds(work: Any, *, now_mono: float | None = None) -> float:
    """Pop monotonic queue-entry timestamp and return elapsed external queue wait in seconds."""
    if not isinstance(work, dict):
        return 0.0
    entered = work.pop("_queue_entered_mono", None)
    if type(entered) not in (int, float) or not math.isfinite(float(entered)):
        return 0.0
    now_m = float(time.monotonic() if now_mono is None else now_mono)
    return max(0.0, now_m - float(entered))


def _resolve_work_revision(controller: Any, work_id: str, work_revision: int | None) -> int:
    if work_revision is not None:
        return int(work_revision)
    works = getattr(controller, "works", None)
    work = works.get(work_id) if isinstance(works, dict) else None
    return int(work.get("revision") or 1) if isinstance(work, dict) else 1


def rebase_work_deadline_after_external_wait(
    controller: Any,
    work_id: str,
    *,
    credit_seconds: float,
    max_total_age_seconds: float = MAX_TOTAL_ENVELOPE_AGE_S,
    now_wall: float | None = None,
    work_revision: int | None = None,
) -> float:
    """Accumulate bounded runtime deadline credit for (work_id, rev) without mutating journal hashes."""
    if controller is None or not work_id or not math.isfinite(float(credit_seconds)) or float(credit_seconds) <= 0.0:
        return 0.0
    rev = _resolve_work_revision(controller, str(work_id), work_revision)
    credits = getattr(controller, "_external_wait_deadline_credits", None)
    if not isinstance(credits, dict):
        credits = {}
        controller._external_wait_deadline_credits = credits
    key = (str(work_id), rev)
    wall = float(time.time() if now_wall is None else now_wall)
    max_age = max(0.0, float(max_total_age_seconds))
    entry = credits.get(key)
    if not isinstance(entry, dict):
        entry = {"credit_s": 0.0, "origin_wall": max(0.0, wall - float(credit_seconds)), "max_total_age_s": max_age}
        credits[key] = entry
    entry["credit_s"] = min(max_age, float(entry.get("credit_s", 0.0)) + float(credit_seconds))
    entry["max_total_age_s"] = min(float(entry.get("max_total_age_s", max_age)), max_age)
    return float(entry["credit_s"])


def effective_work_deadline(
    controller: Any,
    work_id: str,
    base_deadline: float,
    *,
    work_revision: int | None = None,
) -> float:
    """Return runtime deadline adjusted by verified external-wait credit, bounded by 1800s max age."""
    base = float(base_deadline)
    if controller is None or not work_id or not math.isfinite(base):
        return base
    credits = getattr(controller, "_external_wait_deadline_credits", None)
    if not isinstance(credits, dict) or not credits:
        return base
    rev = _resolve_work_revision(controller, str(work_id), work_revision)
    entry = credits.get((str(work_id), rev))
    if not isinstance(entry, dict):
        return base
    credit_s = max(0.0, float(entry.get("credit_s") or 0.0))
    cap_wall = float(entry.get("origin_wall") or base) + float(entry.get("max_total_age_s") or MAX_TOTAL_ENVELOPE_AGE_S)
    return min(base + credit_s, max(base, cap_wall))


def credit_external_queue_wait_for_work(
    controller: Any,
    work_id: str,
    *,
    min_wait_s: float = 0.5,
    had_contending_peer: bool = False,
    now_mono: float | None = None,
) -> float:
    """Consume work['_queue_entered_mono'] on dequeue and credit finite_deadline if externally queued."""
    if controller is None or not work_id:
        return 0.0
    work = getattr(controller, "works", {}).get(work_id)
    waited_s = consume_work_queue_wait_seconds(work, now_mono=now_mono)
    if waited_s <= 0.0:
        return 0.0
    if not had_contending_peer and waited_s < float(min_wait_s):
        return 0.0
    return rebase_work_deadline_after_external_wait(
        controller,
        str(work_id),
        credit_seconds=waited_s,
        max_total_age_seconds=MAX_TOTAL_ENVELOPE_AGE_S,
    )


def credit_model_swap_warm_ms(controller: Any, work_id: str, select_warm_ms: float) -> float:
    """Credit single-slot model swap warm-up duration (>=2s, capped at 90s) back to work deadline."""
    if float(select_warm_ms) < MODEL_SWAP_WARM_MIN_MS:
        return 0.0
    credit_s = min(MODEL_SWAP_WARM_CREDIT_CAP_S, float(select_warm_ms) / 1000.0)
    return rebase_work_deadline_after_external_wait(
        controller,
        str(work_id),
        credit_seconds=credit_s,
        max_total_age_seconds=MAX_TOTAL_ENVELOPE_AGE_S,
    )


def _is_rlock_owned_by_current_thread(lock: Any) -> bool:
    if lock is None:
        return False
    marker = f"owner={threading.get_ident()} "
    return marker in repr(lock)


def _has_active_sqlite_tx(obj: Any) -> bool:
    if obj is None:
        return False
    conn = getattr(obj, "connection", obj)
    return bool(getattr(conn, "in_transaction", False))


def _resolve_controller_locks(controller: Any, binding: Any) -> tuple[Any, ...]:
    locks: list[Any] = []
    if binding is not None:
        locks.append(getattr(binding, "io_lock", None))
    if controller is not None:
        locks.append(getattr(controller, "lock", None))
        journal = getattr(controller, "journal", None)
        locks.append(getattr(journal, "_mutex", None) if journal is not None else None)
    return tuple(locks)


def is_owner_thread_lock_and_tx_free(*, controller: Any = None, binding: Any = None, outbox: Any = None) -> bool:
    """Return True iff current thread holds no binding/controller/journal RLock and no active SQLite tx."""
    if any(_is_rlock_owned_by_current_thread(lk) for lk in _resolve_controller_locks(controller, binding)):
        return False
    if _has_active_sqlite_tx(outbox):
        return False
    runtime = getattr(binding, "runtime", None) if binding is not None else getattr(controller, "_runtime", None)
    if _has_active_sqlite_tx(getattr(runtime, "outbox", None)):
        return False
    return True


@contextmanager
def bind_owner_pump_context(*, inbox: Any = None, worker: Any = None):
    """Expose active OwnerInbox and _PriorityOwnerExecutor on the current owner thread via ContextVars."""
    tok_i = _ACTIVE_PUMP_INBOX.set(inbox) if inbox is not None else None
    tok_w = _ACTIVE_PUMP_WORKER.set(worker) if worker is not None else None
    try:
        yield
    finally:
        if tok_w is not None:
            _ACTIVE_PUMP_WORKER.reset(tok_w)
        if tok_i is not None:
            _ACTIVE_PUMP_INBOX.reset(tok_i)


def get_active_owner_pump_targets() -> tuple[Any, Any]:
    return _ACTIVE_PUMP_INBOX.get(), _ACTIVE_PUMP_WORKER.get()


def _drain_owned_inbox(inbox: Any) -> int:
    if inbox is None or getattr(inbox, "_owner", None) != threading.get_ident():
        return 0
    serviced = 0
    while inbox.service_pending_arrival():
        serviced += 1
    return serviced


def _drain_worker_ingress(worker: Any) -> int:
    drain_fn = getattr(worker, "drain_pending_ingress_on_owner_thread", None)
    return int(drain_fn()) if callable(drain_fn) else 0


def pump_active_owner_ingress_if_safe(
    *,
    inbox: Any = None,
    worker: Any = None,
    controller: Any = None,
    binding: Any = None,
    outbox: Any = None,
) -> int:
    """Safely service pending OwnerInbox & PRIORITY_INGRESS items on the original owner thread outside all locks."""
    if not is_owner_thread_lock_and_tx_free(controller=controller, binding=binding, outbox=outbox):
        return 0
    eff_inbox = inbox if inbox is not None else _ACTIVE_PUMP_INBOX.get()
    eff_worker = worker if worker is not None else _ACTIVE_PUMP_WORKER.get()
    return _drain_owned_inbox(eff_inbox) + _drain_worker_ingress(eff_worker)


def _wait_slice_on_inbox(inbox: Any, slice_s: float, *, done_check: Callable[[], bool] | None = None) -> None:
    cond = getattr(inbox, "_condition", None)
    if cond is None:
        time.sleep(slice_s)
        return
    with cond:
        if not getattr(inbox, "_inbox", ()) and (done_check is None or not done_check()):
            cond.wait(timeout=slice_s)


def _wait_future_with_inbox_pump(fut: Future, inbox: Any, worker: Any, poll_interval_s: float) -> Any:
    interval = max(0.005, float(poll_interval_s))
    while not fut.done():
        _drain_owned_inbox(inbox)
        _drain_worker_ingress(worker)
        if not fut.done():
            _wait_slice_on_inbox(inbox, interval, done_check=fut.done)
    _drain_owned_inbox(inbox)
    _drain_worker_ingress(worker)
    return fut.result()


def _run_io_task_in_helper_thread(fn: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any], cond: Any) -> Future:
    fut: Future = Future()

    def _target() -> None:
        try:
            fut.set_result(fn(*args, **kwargs))
        except BaseException as exc:
            fut.set_exception(exc)
        finally:
            if cond is not None:
                with cond:
                    cond.notify_all()

    t = threading.Thread(target=_target, name="xuanwu-lockfree-io-wait", daemon=True)
    t.start()
    return fut


def _resolve_pump_targets(inbox: Any, worker: Any) -> tuple[Any, Any]:
    return (inbox if inbox is not None else _ACTIVE_PUMP_INBOX.get(), worker if worker is not None else _ACTIVE_PUMP_WORKER.get())


def _inbox_running_cm(inbox: Any):
    return nullcontext() if getattr(inbox, "_owner", None) == threading.get_ident() else inbox._running()


def run_blocking_io_with_owner_inbox_pump(
    inbox: Any,
    fn: Callable[..., Any],
    *args: Any,
    poll_interval_s: float = 0.05,
    worker: Any = None,
    controller: Any = None,
    binding: Any = None,
    outbox: Any = None,
    **kwargs: Any,
) -> Any:
    """Run pure external blocking I/O fn off-thread while pumping OwnerInbox on studio-runtime_0 outside all locks."""
    eff_inbox, eff_worker = _resolve_pump_targets(inbox, worker)
    if eff_inbox is None or not is_owner_thread_lock_and_tx_free(controller=controller, binding=binding, outbox=outbox):
        return fn(*args, **kwargs)
    with _inbox_running_cm(eff_inbox):
        fut = _run_io_task_in_helper_thread(fn, args, kwargs, getattr(eff_inbox, "_condition", None))
        return _wait_future_with_inbox_pump(fut, eff_inbox, eff_worker, poll_interval_s)


def _sleep_pumping_loop(deadline: float, inbox: Any, worker: Any, poll_interval_s: float) -> None:
    interval = max(0.005, float(poll_interval_s))
    while True:
        _drain_owned_inbox(inbox)
        _drain_worker_ingress(worker)
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return
        _wait_slice_on_inbox(inbox, min(rem, interval))


def sleep_with_owner_inbox_pump(
    delay_s: float,
    *,
    inbox: Any = None,
    worker: Any = None,
    poll_interval_s: float = 0.05,
    controller: Any = None,
    binding: Any = None,
    outbox: Any = None,
) -> None:
    """Sleep for delay_s while pumping OwnerInbox & PRIORITY_INGRESS on studio-runtime_0 outside locks."""
    if float(delay_s) <= 0.0:
        return
    eff_inbox, eff_worker = _resolve_pump_targets(inbox, worker)
    if eff_inbox is None or not is_owner_thread_lock_and_tx_free(controller=controller, binding=binding, outbox=outbox):
        time.sleep(float(delay_s))
        return
    with _inbox_running_cm(eff_inbox):
        _sleep_pumping_loop(time.monotonic() + float(delay_s), eff_inbox, eff_worker, poll_interval_s)
