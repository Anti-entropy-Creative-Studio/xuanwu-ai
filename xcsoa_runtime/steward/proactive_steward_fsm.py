"""Open-Core zero-elif table-driven Proactive Contextual Steward FSM & Dual-Path Trigger Mux.

Shared by Enterprise (v1.0.45.0-turtle) and Personal Solo (v1.0.3-personal-solo Apache-2.0):
- Immutable `STEWARD_TRANSITION_TABLE = MappingProxyType(...)`:
  IDLE -> TRIGGER_ADMITTED -> CONTEXT_PREFETCHED -> SIDECAR_SYNTHESIZED
       -> BASKET_ARBITRATED -> DISPATCHED_AND_SEALED (or YIELDED_QUIET on any gate/busy yield).
- 0 B raw L1 `messages` table scan: read ports ONLY touch pre-condensed F0/highlights, L3 tasks,
  L4 `habit_cadence.json`, L5 `MEMORY.md`, and (Enterprise-injected) `SharedGroupPublicF0Port`.
- Dual trigger mux (`ProactiveTriggerMux`):
  * PATH_INSTANT_TASK_COMPLETION: immediate zero-wait trigger on task/study completion.
  * PATH_F0_CONDENSED_AND_CADENCE: F0 consolidation watermark, morning 08:30-09:30,
    lunch 11:30-13:00, dinner 17:30-19:30, or idle cadence heartbeat.

Zero elif, <= 4 AST branches per function, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

from dataclasses import dataclass
import datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Literal, Mapping, Sequence

from xcsoa_runtime.steward.proactive_coalescing_basket import (
    ProactiveCoalescingBasket,
    ProactiveSourceKind,
    is_private_self_ping_signal,
)
from xcsoa_runtime.steward.steward_sidecar_prompt import (
    StewardSidecarDecision,
    build_steward_sidecar_messages,
    parse_steward_sidecar_decision,
)

StewardState = Literal[
    "IDLE",
    "TRIGGER_ADMITTED",
    "CONTEXT_PREFETCHED",
    "SIDECAR_SYNTHESIZED",
    "BASKET_ARBITRATED",
    "DISPATCHED_AND_SEALED",
    "YIELDED_QUIET",
]

TriggerPath = Literal[
    "PATH_INSTANT_TASK_COMPLETION",
    "PATH_F0_CONDENSED_AND_CADENCE",
]

STEWARD_TRANSITION_TABLE: Mapping[tuple[StewardState, str], StewardState] = MappingProxyType({
    ("IDLE", "ADMIT"): "TRIGGER_ADMITTED",
    ("IDLE", "YIELD"): "YIELDED_QUIET",
    ("TRIGGER_ADMITTED", "PREFETCH_OK"): "CONTEXT_PREFETCHED",
    ("TRIGGER_ADMITTED", "YIELD"): "YIELDED_QUIET",
    ("CONTEXT_PREFETCHED", "SYNTH_SPEAK"): "SIDECAR_SYNTHESIZED",
    ("CONTEXT_PREFETCHED", "YIELD"): "YIELDED_QUIET",
    ("SIDECAR_SYNTHESIZED", "BASKET_OK"): "BASKET_ARBITRATED",
    ("SIDECAR_SYNTHESIZED", "YIELD"): "YIELDED_QUIET",
    ("BASKET_ARBITRATED", "DISPATCH_OK"): "DISPATCHED_AND_SEALED",
    ("BASKET_ARBITRATED", "YIELD"): "YIELDED_QUIET",
})

_COMPLETION_SIGNAL_KEYWORDS: tuple[str, ...] = (
    "背完单词",
    "背完了",
    "打卡完成",
    "墨墨",
    "做完了",
    "写完了",
    "收尾了",
    "跑通了",
    "交卷了",
)


@dataclass(frozen=True, slots=True)
class StewardTriggerEvent:
    trigger_path: TriggerPath
    source_kind: ProactiveSourceKind
    actor_id: str
    chat_id: str
    trigger_summary: str
    date_key: str
    local_hm: tuple[int, int]
    now_wall_ms: int
    meal_slot: str = "NONE"
    is_weekly_report_day: bool = False


@dataclass(frozen=True, slots=True)
class StewardContextSnapshot:
    upcoming_within_20m: tuple[str, ...] = ()
    condensed_f0_lines: tuple[str, ...] = ()
    l4_habit_lines: tuple[str, ...] = ()
    l5_taste_lines: tuple[str, ...] = ()
    shared_group_public_lines: tuple[str, ...] = ()
    raw_messages_scanned_bytes: int = 0


@dataclass(frozen=True, slots=True)
class StewardRunOutcome:
    final_state: StewardState
    dispatched: bool
    reason: str
    message: str
    consumed_meal_slot: str
    concrete_suggestions: tuple[str, ...]
    raw_messages_scanned_bytes: int
    transitions: tuple[StewardState, ...]


@dataclass(frozen=True, slots=True)
class StewardReadPorts:
    """Strictly read-only ports touching ONLY condensed F0/L3/L4/L5 (0 B raw L1 messages scan)."""

    read_tasks_and_upcoming_schedule: Callable[[str, int], Sequence[str]] | None = None
    read_condensed_f0_and_highlights: Callable[[str], Sequence[str]] | None = None
    read_l4_habits_and_l5_taste_prefs: Callable[[str], tuple[Sequence[str], Sequence[str]]] | None = None
    shared_group_public_f0_port: Callable[[str], Sequence[str]] | None = None


def _advance_state(cur: StewardState, event: str, trail: list[StewardState]) -> StewardState:
    nxt = STEWARD_TRANSITION_TABLE.get((cur, event), "YIELDED_QUIET")
    trail.append(nxt)
    return nxt


def _safe_read_lines(fn: Any, *args: Any) -> tuple[str, ...]:
    if not callable(fn):
        return ()
    try:
        rows = fn(*args) or ()
        return tuple(str(x).strip()[:220] for x in rows if str(x).strip() and not is_private_self_ping_signal(str(x)))
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        return ()


def _safe_read_l4_l5(fn: Any, actor_id: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if not callable(fn):
        return (), ()
    try:
        pair = fn(actor_id)
        l4_raw, l5_raw = pair if isinstance(pair, tuple) and len(pair) == 2 else ((), ())
        l4 = tuple(str(x).strip()[:220] for x in (l4_raw or ()) if str(x).strip() and not is_private_self_ping_signal(str(x)))
        l5 = tuple(str(x).strip()[:220] for x in (l5_raw or ()) if str(x).strip())
        return l4, l5
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        return (), ()


def _default_meal_slot_for_hm(local_hm: tuple[int, int]) -> str:
    mins = int(local_hm[0]) * 60 + int(local_hm[1])
    if (11 * 60 + 30) <= mins <= (13 * 60):
        return "LUNCH"
    if (17 * 60 + 30) <= mins <= (19 * 60 + 30):
        return "DINNER"
    return "NONE"


def _local_cn_date_and_hm(now_wall_ms: int) -> tuple[str, tuple[int, int]]:
    tz = datetime.timezone(datetime.timedelta(hours=8))
    dt = datetime.datetime.fromtimestamp(int(now_wall_ms) / 1000.0, tz=tz)
    return dt.strftime("%Y-%m-%d"), (dt.hour, dt.minute)


class ProactiveTriggerMux:
    """Dual-path trigger switch: instant task/study completion vs F0 watermark & cadence windows."""

    def __init__(self) -> None:
        self._last_f0_gen_by_actor: dict[str, int] = {}

    def on_task_completed(
        self,
        *,
        actor_id: str,
        chat_id: str,
        task_title: str,
        now_wall_ms: int,
    ) -> StewardTriggerEvent:
        """PATH A: Zero-wait immediate care trigger upon L3/Personal task or study completion."""
        date_key, hm = _local_cn_date_and_hm(now_wall_ms)
        return StewardTriggerEvent(
            trigger_path="PATH_INSTANT_TASK_COMPLETION",
            source_kind="STEWARD_CARE",
            actor_id=str(actor_id),
            chat_id=str(chat_id),
            trigger_summary=f"刚完成事项：{str(task_title or '阶段任务')[:120]}",
            date_key=date_key,
            local_hm=hm,
            now_wall_ms=int(now_wall_ms),
            meal_slot=_default_meal_slot_for_hm(hm),
        )

    def detect_chat_completion_signal(self, user_text: str) -> str:
        clean = str(user_text or "").strip()
        if any(kw in clean for kw in _COMPLETION_SIGNAL_KEYWORDS):
            return clean[:120]
        return ""

    def on_f0_condensed_or_cadence(
        self,
        *,
        actor_id: str,
        chat_id: str,
        now_wall_ms: int,
        f0_generation: int = 0,
        is_weekly_report_day: bool = False,
    ) -> StewardTriggerEvent | None:
        """PATH B: Trigger on F0 consolidation watermark advance, morning window, or meal windows."""
        date_key, hm = _local_cn_date_and_hm(now_wall_ms)
        prev_gen = self._last_f0_gen_by_actor.get(actor_id, 0)
        f0_advanced = int(f0_generation) > prev_gen
        if f0_advanced:
            self._last_f0_gen_by_actor[actor_id] = int(f0_generation)
        return self._build_cadence_event(actor_id, chat_id, date_key, hm, now_wall_ms, f0_advanced, is_weekly_report_day)

    def _build_cadence_event(
        self,
        actor_id: str,
        chat_id: str,
        date_key: str,
        hm: tuple[int, int],
        now_wall_ms: int,
        f0_advanced: bool,
        is_weekly_report_day: bool,
    ) -> StewardTriggerEvent | None:
        mins = hm[0] * 60 + hm[1]
        if (8 * 60 + 30) <= mins <= (9 * 60 + 30):
            return StewardTriggerEvent("PATH_F0_CONDENSED_AND_CADENCE", "MORNING_GREETING", actor_id, chat_id, "早安问候与昨日脉搏合流", date_key, hm, now_wall_ms, "NONE", is_weekly_report_day)
        meal_slot = _default_meal_slot_for_hm(hm)
        if meal_slot != "NONE":
            return StewardTriggerEvent("PATH_F0_CONDENSED_AND_CADENCE", "STEWARD_CARE", actor_id, chat_id, f"饭点关怀窗口（{meal_slot}）", date_key, hm, now_wall_ms, meal_slot, is_weekly_report_day)
        if f0_advanced:
            return StewardTriggerEvent("PATH_F0_CONDENSED_AND_CADENCE", "STEWARD_CARE", actor_id, chat_id, "新 F0 话题凝结完成", date_key, hm, now_wall_ms, "NONE", is_weekly_report_day)
        return None


class ProactiveContextualSynthesisFSM:
    """Zero-elif table-driven proactive steward FSM (0 B raw scan, dynamic sidecar, 4-way basket)."""

    def __init__(
        self,
        *,
        basket: ProactiveCoalescingBasket,
        read_ports: StewardReadPorts,
        sidecar_invoke_fn: Callable[[list[dict[str, str]]], Any],
        dispatch_and_seal_fn: Callable[[StewardTriggerEvent, StewardSidecarDecision, tuple[dict[str, Any], ...]], bool],
        foreground_busy_probe: Callable[[], bool] | None = None,
    ) -> None:
        self._basket = basket
        self._ports = read_ports
        self._sidecar = sidecar_invoke_fn
        self._dispatch = dispatch_and_seal_fn
        self._busy_probe = foreground_busy_probe or (lambda: False)

    def _prefetch_context(self, event: StewardTriggerEvent) -> StewardContextSnapshot:
        upcoming = _safe_read_lines(self._ports.read_tasks_and_upcoming_schedule, event.actor_id, event.now_wall_ms)
        f0_lines = _safe_read_lines(self._ports.read_condensed_f0_and_highlights, event.actor_id)
        l4_lines, l5_lines = _safe_read_l4_l5(self._ports.read_l4_habits_and_l5_taste_prefs, event.actor_id)
        shared_lines = _safe_read_lines(self._ports.shared_group_public_f0_port, event.actor_id)
        return StewardContextSnapshot(
            upcoming_within_20m=upcoming,
            condensed_f0_lines=f0_lines,
            l4_habit_lines=l4_lines,
            l5_taste_lines=l5_lines,
            shared_group_public_lines=shared_lines,
            raw_messages_scanned_bytes=0,
        )

    def _invoke_sidecar_decision(
        self,
        event: StewardTriggerEvent,
        snap: StewardContextSnapshot,
        pending_clues: Sequence[Mapping[str, Any]],
    ) -> StewardSidecarDecision:
        clue_lines = tuple(str(c.get("summary_text") or "") for c in pending_clues if isinstance(c, Mapping))
        messages = build_steward_sidecar_messages(
            trigger_path=event.trigger_path,
            trigger_summary=event.trigger_summary,
            local_time_label=f"{event.local_hm[0]:02d}:{event.local_hm[1]:02d}",
            upcoming_within_20m=snap.upcoming_within_20m,
            condensed_f0_lines=snap.condensed_f0_lines,
            l4_habit_lines=snap.l4_habit_lines,
            l5_taste_lines=snap.l5_taste_lines,
            coalesced_clues=clue_lines,
            shared_group_public_lines=snap.shared_group_public_lines,
        )
        return parse_steward_sidecar_decision(self._sidecar(messages))

    def _yield_outcome(self, trail: list[StewardState], reason: str, raw_bytes: int = 0) -> StewardRunOutcome:
        return StewardRunOutcome("YIELDED_QUIET", False, reason, "", "NONE", (), raw_bytes, tuple(trail))


    def _rollback_basket_on_failed_dispatch(self, ok: bool, event: StewardTriggerEvent, dec: StewardSidecarDecision) -> None:
        rb = getattr(self._basket, "rollback_failed_dispatch", None)
        if not ok and callable(rb):
            rb(date_key=event.date_key, consumed_meal_slot=dec.consumed_meal_slot)

    def _arbitrate_and_dispatch(
        self,
        state: StewardState,
        trail: list[StewardState],
        event: StewardTriggerEvent,
        dec: StewardSidecarDecision,
    ) -> StewardRunOutcome:
        verdict = self._basket.admit_and_drain(
            source_kind=event.source_kind,
            date_key=event.date_key,
            local_hm=event.local_hm,
            now_wall_ms=event.now_wall_ms,
            instant_task_trigger=(event.trigger_path == "PATH_INSTANT_TASK_COMPLETION"),
            meal_slot=event.meal_slot,
            consumed_meal_slot=dec.consumed_meal_slot,
            is_weekly_report_day=event.is_weekly_report_day,
        )
        if not verdict.allowed:
            _advance_state(state, "YIELD", trail)
            return self._yield_outcome(trail, verdict.reason)
        state = _advance_state(state, "BASKET_OK", trail)
        ok = bool(self._dispatch(event, dec, verdict.coalesced_clues))
        self._rollback_basket_on_failed_dispatch(ok, event, dec)
        final_st = _advance_state(state, "DISPATCH_OK" if ok else "YIELD", trail)
        return StewardRunOutcome(
            final_state=final_st,
            dispatched=ok,
            reason="DISPATCHED_AND_SEALED" if ok else "DISPATCH_FAILED",
            message=dec.message if ok else "",
            consumed_meal_slot=dec.consumed_meal_slot,
            concrete_suggestions=dec.concrete_suggestions,
            raw_messages_scanned_bytes=0,
            transitions=tuple(trail),
        )

    def run_trigger(self, event: StewardTriggerEvent) -> StewardRunOutcome:
        """Execute one full table-driven FSM cycle with zero raw message scan and foreground yield."""
        trail: list[StewardState] = ["IDLE"]
        if bool(self._busy_probe()):
            _advance_state("IDLE", "YIELD", trail)
            return self._yield_outcome(trail, "YIELDED_FOREGROUND_BUSY")
        state = _advance_state("IDLE", "ADMIT", trail)
        snap = self._prefetch_context(event)
        if snap.upcoming_within_20m:
            _advance_state(state, "YIELD", trail)
            return self._yield_outcome(trail, "YIELDED_UPCOMING_SCHEDULE_20M", snap.raw_messages_scanned_bytes)
        state = _advance_state(state, "PREFETCH_OK", trail)
        pending = list(self._basket.read_state().get("pending_clues") or ())
        dec = self._invoke_sidecar_decision(event, snap, pending)
        if dec.decision != "SPEAK":
            _advance_state(state, "YIELD", trail)
            return self._yield_outcome(trail, "SIDECAR_HOLD_SILENT", snap.raw_messages_scanned_bytes)
        state = _advance_state(state, "SYNTH_SPEAK", trail)
        return self._arbitrate_and_dispatch(state, trail, event, dec)


def synthesize_dynamic_meal_options_via_sidecar(
    arm_inputs: Mapping[str, Any],
) -> tuple[str, ...]:
    """Resolve concrete meal/drink suggestions dynamically from sidecar or L5 taste context (0 hardcoded dishes)."""
    direct = tuple(str(x).strip()[:48] for x in (arm_inputs.get("meal_options") or ()) if str(x).strip())[:3]
    if direct:
        return direct
    sidecar_fn = arm_inputs.get("meal_sidecar_fn")
    if not callable(sidecar_fn):
        return ()
    msgs = build_steward_sidecar_messages(
        trigger_path="PATH_F0_CONDENSED_AND_CADENCE",
        trigger_summary=str(arm_inputs.get("trigger_summary") or "饭点具体菜品与饮品动态推演"),
        local_time_label=str(arm_inputs.get("local_time_label") or "12:00"),
        condensed_f0_lines=tuple(arm_inputs.get("condensed_f0_lines") or ()),
        l5_taste_lines=tuple(arm_inputs.get("l5_taste_lines") or ()),
    )
    dec = parse_steward_sidecar_decision(sidecar_fn(msgs))
    return dec.concrete_suggestions[:3]


def build_default_personal_steward_read_ports(data_root: str | Path) -> StewardReadPorts:
    """Build zero-raw-scan read ports for Personal Solo reading MEMORY.md, highlights, and habit_cadence.json."""
    root = Path(str(data_root)).expanduser()

    def _read_f0_highlights(_actor: str) -> list[str]:
        hl_path = root / "R1" / "recent_highlights.jsonl"
        if not hl_path.is_file():
            return []
        lines = [ln for ln in hl_path.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()][-6:]
        return [ln[:180] for ln in lines if not is_private_self_ping_signal(ln)]

    def _read_l4_l5(_actor: str) -> tuple[list[str], list[str]]:
        mem_path = root / "PersonVault" / "owner" / "MEMORY.md"
        l5 = [ln.strip()[:180] for ln in mem_path.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.lstrip().startswith("- [M")][:6] if mem_path.is_file() else []
        hab_path = root / "R3" / "Workspace" / "habit_cadence.json"
        l4: list[str] = []
        if hab_path.is_file():
            from xcsoa_runtime.steward.proactive_coalescing_basket import L4WeeklyChildSignalBridge
            l4 = L4WeeklyChildSignalBridge(habit_cadence_path=hab_path).build_impulse_signal()["sanitized_clues"]
        return l4, l5

    return StewardReadPorts(
        read_tasks_and_upcoming_schedule=lambda _a, _ts: (),
        read_condensed_f0_and_highlights=_read_f0_highlights,
        read_l4_habits_and_l5_taste_prefs=_read_l4_l5,
        shared_group_public_f0_port=None,
    )


__all__ = [
    "ProactiveContextualSynthesisFSM",
    "ProactiveTriggerMux",
    "STEWARD_TRANSITION_TABLE",
    "StewardContextSnapshot",
    "StewardReadPorts",
    "StewardRunOutcome",
    "StewardState",
    "StewardTriggerEvent",
    "TriggerPath",
    "build_default_personal_steward_read_ports",
    "synthesize_dynamic_meal_options_via_sidecar",
]
