"""Open-Core 4-way Proactive Coalescing Basket & L4/Weekly/Playful-Child Signal Bridge.

Unifies all four proactive message channels under one shared anti-spam budget:
1. WEEKLY_REPORT
2. MORNING_GREETING
3. STEWARD_CARE
4. PLAYFUL_CHILD_IMPULSE

Invariants:
- 0o600 atomic persistence (`proactive_coalescing_basket_v1.json`) with RLock + fcntl.flock.
- Shared daily budget <= 3 proactive messages/day per user; non-instant min gap >= 150 min;
  22:30..08:30 DND blackout; >= 2 consecutive unacked replies triggers exponential backoff silence.
- Morning window / next cadence window drains coalescable clues into ONE merged message.
- Weekly report day folds standalone morning greeting automatically.
- Post-11:00 task-completion meal/drink suggestion consumes the LUNCH (or DINNER) meal slot.
- `L4WeeklyChildSignalBridge` strictly enforces `ROUTE_P_MEMBER_PRIVATE` 5-No Iron Law:
  private self-pings (sleep/medicine/water/health) are physically blocked from weekly/child pools.

Zero elif, <= 4 AST branches per function, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

from dataclasses import dataclass
import importlib
import json
import os
from pathlib import Path
import tempfile
import threading
import time
from typing import Any, Literal, Mapping, Sequence


def _load_posix_fcntl() -> Any:
    if os.name != "posix":
        return None
    try:
        return importlib.import_module("fcntl")
    except ImportError:
        return None


fcntl = _load_posix_fcntl()

BASKET_STATE_FILENAME = "proactive_coalescing_basket_v1.json"
MAX_DAILY_PROACTIVE_TOTAL = 3
MIN_NON_INSTANT_GAP_MS = 150 * 60 * 1000
MAX_UNACKED_BEFORE_BACKOFF = 2
MAX_QUEUED_CLUES = 24
MAX_BRIDGE_DRIVE_BOOST = 0.25

ProactiveSourceKind = Literal[
    "WEEKLY_REPORT",
    "MORNING_GREETING",
    "STEWARD_CARE",
    "PLAYFUL_CHILD_IMPULSE",
]

_PRIVATE_SELF_PING_MARKERS: tuple[str, ...] = (
    "route_p_member_private",
    "evidence_self_private_ping",
    "吃药",
    "服药",
    "喝水",
    "睡觉",
    "早睡",
    "午睡",
    "失眠",
    "体检",
    "就医",
    "看病",
    "生理期",
    "心理咨询",
)


@dataclass(frozen=True, slots=True)
class CoalescableClue:
    clue_id: str
    source_kind: str
    summary_text: str
    created_at_ms: int


@dataclass(frozen=True, slots=True)
class BasketArbitrationVerdict:
    allowed: bool
    reason: str
    coalesced_clues: tuple[dict[str, Any], ...]
    daily_count_after: int


def is_private_self_ping_signal(item: Mapping[str, Any] | str) -> bool:
    """Enforce ROUTE_P_MEMBER_PRIVATE 5-No Iron Law: block private self-care pings from shared pools."""
    if isinstance(item, Mapping):
        if bool(item.get("is_private_self_ping")) or bool(item.get("private_self_only")):
            return True
        route = str(item.get("route_kind") or item.get("evidence_kind") or "").lower()
        if "route_p_member_private" in route or "evidence_self_private_ping" in route:
            return True
        blob = " ".join(str(item.get(k) or "") for k in ("title", "summary", "text", "label", "action_family")).casefold()
        return any(m in blob for m in _PRIVATE_SELF_PING_MARKERS)
    return any(m in str(item or "").casefold() for m in _PRIVATE_SELF_PING_MARKERS)


def _flock_op(fd: int, unlock: bool = False) -> None:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_UN if unlock else fcntl.LOCK_EX)


def _atomic_write_json_0600(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".xw_basket_tmp_")
    try:
        getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
        os.write(fd, raw)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp_name, path)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _default_basket_state(date_key: str = "") -> dict[str, Any]:
    return {
        "schema": "PROACTIVE_COALESCING_BASKET_V1",
        "date_key": str(date_key or ""),
        "daily_sent_count": 0,
        "last_sent_wall_ms": 0,
        "unacked_streak": 0,
        "weekly_report_sent_date": "",
        "consumed_meal_slots": [],
        "sent_sources_today": [],
        "pending_clues": [],
    }


def _is_dnd_local_hm(local_hm: tuple[int, int]) -> bool:
    mins = int(local_hm[0]) * 60 + int(local_hm[1])
    return mins >= (22 * 60 + 30) or mins < (8 * 60 + 30)


def _roll_state_for_date(state: Mapping[str, Any], date_key: str) -> dict[str, Any]:
    out = dict(state)
    if str(out.get("date_key") or "") != str(date_key):
        out["date_key"] = str(date_key)
        out["daily_sent_count"] = 0
        out["consumed_meal_slots"] = []
        out["sent_sources_today"] = []
    return out


class ProactiveCoalescingBasket:
    """Shared 0o600 anti-spam budget & clue coalescing basket across all 4 proactive channels."""

    def __init__(self, state_path: str | Path) -> None:
        self._path = Path(str(state_path)).expanduser()
        self._lock_path = self._path.with_suffix(".flock")
        self._rlock = threading.RLock()

    def _read_unlocked(self) -> dict[str, Any]:
        if not self._path.is_file():
            return _default_basket_state()
        try:
            loaded = json.loads(self._path.read_text(encoding="utf-8"))
            return dict(loaded) if isinstance(loaded, dict) else _default_basket_state()
        except (OSError, ValueError):
            return _default_basket_state()

    def _with_locked_state(self, mutator: Any) -> Any:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._rlock:
            lfd = os.open(str(self._lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                getattr(os, "fchmod", lambda *_a: None)(lfd, 0o600)
                _flock_op(lfd)
                state = self._read_unlocked()
                result, changed = mutator(state)
                if changed:
                    _atomic_write_json_0600(self._path, state)
                return result
            finally:
                _flock_op(lfd, unlock=True)
                os.close(lfd)

    def read_state(self) -> dict[str, Any]:
        with self._rlock:
            return self._read_unlocked()

    def enqueue_coalescable_clue(
        self,
        *,
        clue_id: str,
        source_kind: str,
        summary_text: str,
        now_wall_ms: int | None = None,
    ) -> bool:
        """Store non-urgent clue for folding into morning greeting or next cadence window."""
        clean_txt = str(summary_text or "").replace("\u60a8", "你").strip()[:240]
        if not clean_txt or is_private_self_ping_signal(clean_txt):
            return False
        ts = int(time.time() * 1000) if now_wall_ms is None else int(now_wall_ms)

        def _mut(state: dict[str, Any]) -> tuple[bool, bool]:
            clues = [c for c in list(state.get("pending_clues") or ()) if isinstance(c, dict)]
            if any(str(c.get("clue_id") or "") == str(clue_id) for c in clues):
                return False, False
            clues.append({"clue_id": str(clue_id), "source_kind": str(source_kind), "summary_text": clean_txt, "created_at_ms": ts})
            state["pending_clues"] = clues[-MAX_QUEUED_CLUES:]
            return True, True

        return bool(self._with_locked_state(_mut))

    def record_user_reply(self) -> None:
        """Reset consecutive unacked streak whenever the user actively replies."""
        def _mut(state: dict[str, Any]) -> tuple[None, bool]:
            if int(state.get("unacked_streak") or 0) == 0:
                return None, False
            state["unacked_streak"] = 0
            return None, True

        self._with_locked_state(_mut)

    def _check_admission_block(
        self,
        state: Mapping[str, Any],
        *,
        source_kind: ProactiveSourceKind,
        date_key: str,
        local_hm: tuple[int, int],
        now_wall_ms: int,
        instant_task_trigger: bool,
        meal_slot: str,
        is_weekly_report_day: bool,
    ) -> str | None:
        if _is_dnd_local_hm(local_hm):
            return "BLOCKED_DND_WINDOW"
        if int(state.get("daily_sent_count") or 0) >= MAX_DAILY_PROACTIVE_TOTAL:
            return "BLOCKED_DAILY_BUDGET_EXHAUSTED"
        if source_kind == "MORNING_GREETING" and (is_weekly_report_day or str(state.get("weekly_report_sent_date") or "") == date_key):
            return "FOLDED_INTO_WEEKLY_REPORT"
        return self._check_timing_and_slot_block(state, now_wall_ms=now_wall_ms, instant_task_trigger=instant_task_trigger, meal_slot=meal_slot)

    @staticmethod
    def _is_unacked_backoff_active(unacked: int, last_sent: int, now_wall_ms: int, instant_task_trigger: bool) -> bool:
        if instant_task_trigger or unacked < MAX_UNACKED_BEFORE_BACKOFF:
            return False
        if last_sent <= 0:
            return True
        backoff_ms = MIN_NON_INSTANT_GAP_MS * (2 ** min(3, unacked - 1))
        return (int(now_wall_ms) - last_sent) < backoff_ms

    def _check_timing_and_slot_block(
        self,
        state: Mapping[str, Any],
        *,
        now_wall_ms: int,
        instant_task_trigger: bool,
        meal_slot: str,
    ) -> str | None:
        unacked = max(0, int(state.get("unacked_streak") or 0))
        last_sent = int(state.get("last_sent_wall_ms") or 0)
        if self._is_unacked_backoff_active(unacked, last_sent, now_wall_ms, instant_task_trigger):
            return "BLOCKED_UNACKED_EXPONENTIAL_BACKOFF"
        if not instant_task_trigger and last_sent > 0 and (int(now_wall_ms) - last_sent) < MIN_NON_INSTANT_GAP_MS:
            return "BLOCKED_MIN_150M_INTERVAL"
        clean_slot = str(meal_slot or "NONE").upper()
        if clean_slot != "NONE" and clean_slot in set(state.get("consumed_meal_slots") or ()):
            return f"BLOCKED_MEAL_SLOT_CONSUMED:{clean_slot}"
        return None

    def rollback_failed_dispatch(self, *, date_key: str, consumed_meal_slot: str = "NONE") -> None:
        """Restore daily quota and unacked streak if physical channel dispatch returned False."""
        def _undo(raw_state: dict[str, Any]) -> tuple[None, bool]:
            if str(raw_state.get("date_key") or "") != str(date_key):
                return None, False
            raw_state["daily_sent_count"] = max(0, int(raw_state.get("daily_sent_count") or 0) - 1)
            raw_state["unacked_streak"] = max(0, int(raw_state.get("unacked_streak") or 0) - 1)
            slots = [s for s in (raw_state.get("consumed_meal_slots") or ()) if s != str(consumed_meal_slot or "").upper()]
            raw_state["consumed_meal_slots"] = slots
            return None, True

        self._with_locked_state(_undo)

    def admit_and_drain(
        self,
        *,
        source_kind: ProactiveSourceKind,
        date_key: str,
        local_hm: tuple[int, int],
        now_wall_ms: int,
        instant_task_trigger: bool = False,
        meal_slot: str = "NONE",
        consumed_meal_slot: str = "NONE",
        is_weekly_report_day: bool = False,
        drain_clues: bool = True,
    ) -> BasketArbitrationVerdict:
        """Atomically arbitrate budget/DND/interval/meal-slot and drain coalescable clues on admission."""

        def _mut(raw_state: dict[str, Any]) -> tuple[BasketArbitrationVerdict, bool]:
            rolled = _roll_state_for_date(raw_state, date_key)
            raw_state.clear()
            raw_state.update(rolled)
            blocked = self._check_admission_block(
                raw_state, source_kind=source_kind, date_key=date_key, local_hm=local_hm,
                now_wall_ms=now_wall_ms, instant_task_trigger=instant_task_trigger,
                meal_slot=meal_slot, is_weekly_report_day=is_weekly_report_day,
            )
            if blocked is not None:
                return BasketArbitrationVerdict(False, blocked, (), int(raw_state.get("daily_sent_count") or 0)), False
            return self._commit_admitted_dispatch(
                raw_state, source_kind=source_kind, date_key=date_key, local_hm=local_hm,
                now_wall_ms=now_wall_ms, consumed_meal_slot=consumed_meal_slot, drain_clues=drain_clues,
            ), True

        return self._with_locked_state(_mut)

    def _commit_admitted_dispatch(
        self,
        state: dict[str, Any],
        *,
        source_kind: ProactiveSourceKind,
        date_key: str,
        local_hm: tuple[int, int],
        now_wall_ms: int,
        consumed_meal_slot: str,
        drain_clues: bool,
    ) -> BasketArbitrationVerdict:
        drained = tuple(state.get("pending_clues") or ()) if drain_clues else ()
        if drain_clues:
            state["pending_clues"] = []
        state["daily_sent_count"] = int(state.get("daily_sent_count") or 0) + 1
        state["last_sent_wall_ms"] = int(now_wall_ms)
        state["unacked_streak"] = int(state.get("unacked_streak") or 0) + 1
        sources = list(state.get("sent_sources_today") or ())
        sources.append(source_kind)
        state["sent_sources_today"] = sources[-8:]
        self._apply_slot_and_weekly_markers(state, source_kind, date_key, local_hm, consumed_meal_slot)
        return BasketArbitrationVerdict(True, "ADMITTED", drained, int(state["daily_sent_count"]))

    def _apply_slot_and_weekly_markers(
        self,
        state: dict[str, Any],
        source_kind: ProactiveSourceKind,
        date_key: str,
        local_hm: tuple[int, int],
        consumed_meal_slot: str,
    ) -> None:
        if source_kind == "WEEKLY_REPORT":
            state["weekly_report_sent_date"] = str(date_key)
        slot = str(consumed_meal_slot or "NONE").upper()
        if slot == "NONE" and source_kind == "STEWARD_CARE" and int(local_hm[0]) >= 11 and int(local_hm[0]) < 14:
            slot = "LUNCH"
        if slot in ("LUNCH", "DINNER", "SNACK"):
            slots = list(state.get("consumed_meal_slots") or ())
            if slot not in slots:
                slots.append(slot)
            state["consumed_meal_slots"] = slots


class L4WeeklyChildSignalBridge:
    """Bridge promoted L4 habits & weekly recurring clusters into ImpulseEngine/Steward with 5-No isolation."""

    def __init__(self, *, habit_cadence_path: str | Path | None = None) -> None:
        self._habit_path = Path(str(habit_cadence_path)).expanduser() if habit_cadence_path is not None else None

    def load_promoted_l4_habits(self) -> list[dict[str, Any]]:
        if self._habit_path is None or not self._habit_path.is_file():
            return []
        try:
            doc = json.loads(self._habit_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        rows = doc.get("habits") if isinstance(doc, Mapping) else (doc if isinstance(doc, list) else ())
        return [
            dict(r) for r in (rows or ())
            if isinstance(r, Mapping) and str(r.get("status") or "").upper() == "PROMOTED" and not is_private_self_ping_signal(r)
        ]

    def build_impulse_signal(
        self,
        *,
        promoted_habits: Sequence[Mapping[str, Any]] | None = None,
        weekly_clusters: Sequence[Mapping[str, Any]] = (),
    ) -> dict[str, Any]:
        """Compute bounded deterministic drive_boost (0.0..0.25) and 5-No sanitized clues."""
        raw_habits = list(promoted_habits) if promoted_habits is not None else self.load_promoted_l4_habits()
        safe_habits = [h for h in raw_habits if isinstance(h, Mapping) and not is_private_self_ping_signal(h)]
        safe_clusters = [c for c in (weekly_clusters or ()) if isinstance(c, Mapping) and not is_private_self_ping_signal(c)]
        blocked_count = (len(raw_habits) - len(safe_habits)) + (len(weekly_clusters or ()) - len(safe_clusters))
        boost = round(min(MAX_BRIDGE_DRIVE_BOOST, len(safe_habits) * 0.05 + len(safe_clusters) * 0.04), 4)
        clues = [
            str(item.get("label") or item.get("title") or item.get("topic") or item.get("summary") or "").strip()[:120]
            for item in [*safe_habits[:4], *safe_clusters[:4]]
            if str(item.get("label") or item.get("title") or item.get("topic") or item.get("summary") or "").strip()
        ]
        return {
            "drive_boost": boost,
            "sanitized_clues": clues,
            "promoted_habit_count": len(safe_habits),
            "weekly_cluster_count": len(safe_clusters),
            "blocked_private_self_pings": blocked_count,
        }


__all__ = [
    "BASKET_STATE_FILENAME",
    "BasketArbitrationVerdict",
    "CoalescableClue",
    "L4WeeklyChildSignalBridge",
    "MAX_BRIDGE_DRIVE_BOOST",
    "MAX_DAILY_PROACTIVE_TOTAL",
    "MIN_NON_INSTANT_GAP_MS",
    "ProactiveCoalescingBasket",
    "ProactiveSourceKind",
    "is_private_self_ping_signal",
]
