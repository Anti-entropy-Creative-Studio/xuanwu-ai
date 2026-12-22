"""Write-ahead ProactiveOutboxSagaFSM (t_work < t_raw < t_send < t_observe),
ROUTE_P_MEMBER_PRIVATE single-ping terminal fence, and 02:00 DEEP CtxConsolidationRecord.
"""
from __future__ import annotations

from dataclasses import dataclass
import time
from types import MappingProxyType
from typing import Callable, Literal, Mapping

ConsolidationStatus = Literal["DONE", "DEFERRED_SLOT_BUSY", "PARTIAL_RETRYABLE", "EMPTY_SKIPPED"]
SagaStep = Literal[
    "WORK_REGISTERED",
    "L1_RAW_APPENDED",
    "CHANNEL_DISPATCHED",
    "NOTIFIED_TERMINAL",
    "ABORTED_FAIL_CLOSED",
]
RouteKind = Literal["ROUTE_P_MEMBER_PRIVATE", "ROUTE_G_GROUP_TOPIC", "ROUTE_D_DESKTOP"]


@dataclass(frozen=True, slots=True)
class CtxConsolidationRecord:
    date_key: str
    work_id: str
    status: ConsolidationStatus
    summary_digest: str | None
    retry_after_ms: int | None


@dataclass(frozen=True, slots=True)
class ProactiveSagaReceipt:
    work_id: str
    idempotency_key: str
    route_kind: RouteKind
    step: SagaStep
    t_work_ns: int
    t_raw_ns: int
    t_send_ns: int | None
    t_observe_ns: int | None
    follow_up_allowed: bool


ROUTE_ALLOWS_FOLLOWUP_TABLE: Mapping[RouteKind, bool] = MappingProxyType({
    "ROUTE_P_MEMBER_PRIVATE": False,
    "ROUTE_G_GROUP_TOPIC": True,
    "ROUTE_D_DESKTOP": True,
})


def _strict_tick(after_ns: int) -> int:
    now = time.monotonic_ns()
    return now if now > after_ns else after_ns + 1


class ProactiveOutboxSagaFSM:
    """Fail-closed write-ahead proactive dispatcher with bounded LRU + 0o600 WAL terminal fence."""

    def __init__(self, wal_path=None, *, max_entries: int = 2048) -> None:
        from xcsoa_runtime.channels.feishu.callback_security_ledger import PersistentOutboxFenceLedger
        self._fence = PersistentOutboxFenceLedger(wal_path=wal_path, max_entries=max_entries)

    @property
    def _terminal_keys(self) -> PersistentOutboxFenceLedger:
        return self._fence

    def execute_write_ahead(
        self,
        work_id: str,
        idempotency_key: str,
        route_kind: RouteKind,
        register_work_fn: Callable[[str], bool],
        append_l1_raw_fn: Callable[[str, str], bool],
        send_channel_fn: Callable[[str, str], bool],
        bind_observation_fn: Callable[[str, str], bool],
    ) -> ProactiveSagaReceipt:
        if self._fence.has_terminal_key(idempotency_key):
            t0 = time.monotonic_ns()
            return ProactiveSagaReceipt(work_id, idempotency_key, route_kind, "NOTIFIED_TERMINAL", t0, t0 + 1, None, None, False)
        t_work = time.monotonic_ns()
        work_ok = _run_step_bool(register_work_fn, work_id)
        t_raw = _strict_tick(t_work)
        raw_ok = work_ok and _run_step_bool2(append_l1_raw_fn, work_id, idempotency_key)
        if not raw_ok:
            return ProactiveSagaReceipt(work_id, idempotency_key, route_kind, "ABORTED_FAIL_CLOSED", t_work, t_raw, None, None, False)
        t_send = _strict_tick(t_raw)
        sent_ok = _run_step_bool2(send_channel_fn, work_id, idempotency_key)
        if not sent_ok:
            return ProactiveSagaReceipt(work_id, idempotency_key, route_kind, "ABORTED_FAIL_CLOSED", t_work, t_raw, t_send, None, False)
        t_obs = _strict_tick(t_send)
        _run_step_bool2(bind_observation_fn, work_id, idempotency_key)
        allow_followup = ROUTE_ALLOWS_FOLLOWUP_TABLE[route_kind]
        if not allow_followup:
            self._fence.record_terminal_key(idempotency_key, work_id=work_id)
        return ProactiveSagaReceipt(work_id, idempotency_key, route_kind, "NOTIFIED_TERMINAL", t_work, t_raw, t_send, t_obs, allow_followup)


def _run_step_bool(fn: Callable[[str], bool], arg: str) -> bool:
    try:
        return bool(fn(arg))
    except (OSError, RuntimeError, ValueError):
        return False


def _run_step_bool2(fn: Callable[[str, str], bool], a: str, b: str) -> bool:
    try:
        return bool(fn(a, b))
    except (OSError, RuntimeError, ValueError):
        return False


def build_nocturnal_consolidation_record(
    date_key: str,
    work_id: str,
    foreground_slot_busy: bool,
    raw_frame_count: int,
    summary_digest: str | None,
) -> CtxConsolidationRecord:
    if foreground_slot_busy:
        return CtxConsolidationRecord(date_key, work_id, "DEFERRED_SLOT_BUSY", None, 60_000)
    if raw_frame_count <= 0:
        return CtxConsolidationRecord(date_key, work_id, "EMPTY_SKIPPED", None, None)
    if not summary_digest:
        return CtxConsolidationRecord(date_key, work_id, "PARTIAL_RETRYABLE", None, 15_000)
    return CtxConsolidationRecord(date_key, work_id, "DONE", summary_digest, None)
