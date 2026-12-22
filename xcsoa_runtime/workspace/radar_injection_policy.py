"""Table-driven 0-Token CLEAN_NEW_WORK radar policy and 30s CLOSE_PENDING debounce."""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal, Mapping

RecallVerdict = Literal["CLEAN_NEW_WORK", "RELATED_HISTORY", "REOPEN_EXISTING_WORK"]
LifecycleState = Literal["ACTIVE", "CLOSE_PENDING", "CLOSED_SEALED"]

CLOSE_PENDING_COOLDOWN_MS = 30_000
GREETING_STOPWORDS = frozenset(("早", "早上好", "你好", "在吗", "hi", "hello", "收到", "好的", "ok"))


@dataclass(frozen=True, slots=True)
class RadarInjectionDecision:
    verdict: RecallVerdict
    inject_history_tokens: bool
    max_radar_items: int
    min_turn_count: int


@dataclass(frozen=True, slots=True)
class WorkDebounceResolution:
    action: Literal["REOPEN_EXISTING_WORK", "OPEN_NEW_WORK", "KEEP_ACTIVE_WORK"]
    work_id: str
    state: LifecycleState


RADAR_INJECTION_POLICY_TABLE: Mapping[RecallVerdict, RadarInjectionDecision] = MappingProxyType({
    "CLEAN_NEW_WORK": RadarInjectionDecision("CLEAN_NEW_WORK", False, 0, 2),
    "RELATED_HISTORY": RadarInjectionDecision("RELATED_HISTORY", True, 3, 2),
    "REOPEN_EXISTING_WORK": RadarInjectionDecision("REOPEN_EXISTING_WORK", True, 5, 1),
})


def is_single_turn_greeting_noise(turn_count: int, latest_text: str) -> bool:
    cleaned = latest_text.strip().lower().rstrip("!！.。~～")
    return turn_count <= 1 and cleaned in GREETING_STOPWORDS


def _effective_turn_count(item: Mapping[str, object]) -> int:
    raw = item.get("turn_count")
    if raw is not None:
        return int(raw)
    rev = item.get("revision")
    if rev is not None:
        return int(rev)
    return 2 if (item.get("summary") or item.get("title")) else 0


def _effective_latest_text(item: Mapping[str, object]) -> str:
    return str(item.get("latest_text") or item.get("last_text") or "")


def select_radar_candidates(
    verdict: RecallVerdict,
    candidates: tuple[Mapping[str, object], ...],
) -> tuple[Mapping[str, object], ...]:
    policy = RADAR_INJECTION_POLICY_TABLE.get(verdict, RADAR_INJECTION_POLICY_TABLE["CLEAN_NEW_WORK"])
    if not policy.inject_history_tokens or policy.max_radar_items <= 0:
        return ()
    eligible = tuple(
        item for item in candidates
        if _effective_turn_count(item) >= policy.min_turn_count
        and not is_single_turn_greeting_noise(_effective_turn_count(item), _effective_latest_text(item))
    )
    return eligible[:policy.max_radar_items]


def resolve_work_close_debounce(
    current_work_id: str,
    current_state: LifecycleState,
    closed_pending_at_ms: int | None,
    now_ms: int,
    new_work_id_supplier: str,
) -> WorkDebounceResolution:
    if current_state == "ACTIVE":
        return WorkDebounceResolution("KEEP_ACTIVE_WORK", current_work_id, "ACTIVE")
    within_window = (
        current_state == "CLOSE_PENDING"
        and closed_pending_at_ms is not None
        and 0 <= (now_ms - closed_pending_at_ms) <= CLOSE_PENDING_COOLDOWN_MS
    )
    if within_window:
        return WorkDebounceResolution("REOPEN_EXISTING_WORK", current_work_id, "ACTIVE")
    return WorkDebounceResolution("OPEN_NEW_WORK", new_work_id_supplier, "ACTIVE")
