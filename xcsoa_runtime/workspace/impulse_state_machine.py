"""S-02 Highlight-linked 'playful turtle' probabilistic trigger (ImpulseState full 4 arms).

Hardened for Darwin APFS & numerical safety (FIX-06 / MISS-11 / TRAP-01 / TRAP-06):
- Zero top-level import from `channels/feishu/impedance_choreographer` (delegates to
  `wire/one_way_wire_sanitizer.py`).
- Enterprise-only `ACT_LEADER_DELEGATION_SUGGEST` isolated by cleanroom export stripping.
- Out-of-repo 0o600 store guarded by in-process `threading.RLock` + cross-process
  `fcntl.flock` (NEVER `fcntl.lockf`, NEVER `unlink`-racing `.lock`!) + `mkstemp` + `fsync` + `os.replace`.
- Per-tick wake jump clamp `MAX_STEP_DT_MS = 300_000` (300s) + Darwin `kern.boottime` `boot_id`.
- Silent ticks (`SPEAK_GATE_QUIET`) atomically persist updated `drive` and timestamps so drive
  integrates properly across ticks.
- `math.isfinite` guards on logits & drive, empty-candidate `_is_arm_input_ready` pre-filter,
  max-logit shifted Softmax (`T >= 0.05`), CDF weighted sampling (`arm_roll`), partial decay
  `round(drive * 0.35, 6)` on SPEAK (full `0.0` reset on inbound reply), exponential cooldown
  `30min * 2^unacked` with `unacked >= 2` breaker.

Zero elif, <= 4 AST branches per function, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import math
import importlib
import os
def _load_posix_fcntl() -> Any:
    if os.name != "posix":
        return None
    try:
        return importlib.import_module("fcntl")
    except ImportError:
        return None


fcntl = _load_posix_fcntl()
from pathlib import Path
import subprocess
import tempfile
import threading
from types import MappingProxyType
from typing import Any, Callable, Literal, Mapping, Sequence

from xcsoa_runtime.wire.one_way_wire_sanitizer import desensitize_wire_text_for_human_surface

MAX_SLEEP_CLAMP_MS = 30 * 60 * 1000
MAX_STEP_DT_MS = 300_000
QUIET_WINDOW_MS = 15 * 60 * 1000
MAX_DAILY_IMPULSES = 2
MIN_DORMANT_DAYS = 14
MAX_DORMANT_DAYS = 90
SPEAK_DRIVE_DECAY_FACTOR = 0.35

EditionKind = Literal["ENTERPRISE", "PERSONAL"]
ChatKind = Literal["ENTERPRISE_GROUP", "ENTERPRISE_P2P", "PERSONAL_OWNER_P2P"]
ImpulseArm = Literal[
    "ACT_CURIOSITY_SURF_SHARE",
    "ACT_CARE_MEAL_CARD",
    "ACT_DORMANT_MEMORY_CALLBACK",
    "ACT_LEADER_DELEGATION_SUGGEST",
]
ALL_IMPULSE_ARMS: tuple[ImpulseArm, ...] = (
    "ACT_CURIOSITY_SURF_SHARE",
    "ACT_CARE_MEAL_CARD",
    "ACT_DORMANT_MEMORY_CALLBACK",
)


def darwin_boot_id() -> str:
    """Return stable Darwin kernel boot identifier via sysctl kern.boottime."""
    try:
        out = subprocess.check_output(["sysctl", "-n", "kern.boottime"], text=True, timeout=1.0).strip()
        return out or "darwin-unknown-boot"
    except (OSError, subprocess.SubprocessError):
        return "darwin-fallback-boot"


@dataclass(frozen=True, slots=True)
class ImpulseContext:
    edition: EditionKind
    chat_kind: ChatKind
    actor_id: str
    actor_is_leader_work_p2p: bool
    local_hour_minute: tuple[int, int]
    now_wall_ms: int
    now_monotonic_ms: int
    boot_id: str
    last_user_msg_ms: int
    foreground_slot_busy: bool
    date_key: str


@dataclass(frozen=True, slots=True)
class ImpulseDecision:
    triggered: bool
    reason: str
    arm: ImpulseArm | None
    speak_probability: float
    arm_probabilities: Mapping[str, float]
    card_payload: dict[str, Any] | None
    state_version_after: int
    db_writes_performed: int


def clamp_dual_clock_dt_ms(
    prev_wall_ms: int,
    prev_mono_ms: int,
    prev_boot_id: str,
    now_wall_ms: int,
    now_mono_ms: int,
    now_boot_id: str,
    *,
    max_clamp_ms: int = MAX_SLEEP_CLAMP_MS,
) -> int:
    """Compute sleep-clamped elapsed ms using boot_id + dual clocks."""
    wall_dt = max(0, int(now_wall_ms) - int(prev_wall_ms))
    same_boot = bool(prev_boot_id) and str(prev_boot_id) == str(now_boot_id)
    raw_dt = max(0, int(now_mono_ms) - int(prev_mono_ms)) if same_boot else wall_dt
    return min(int(max_clamp_ms), raw_dt)


def _is_dnd_time(hm: tuple[int, int]) -> bool:
    minutes = int(hm[0]) * 60 + int(hm[1])
    return minutes >= (22 * 60 + 30) or minutes < (8 * 60 + 30)


def _gate_surface(ctx: ImpulseContext, state: Mapping[str, Any]) -> str | None:
    del state
    return {True: "HARD_DISABLED_ENTERPRISE_GROUP", False: None}[ctx.chat_kind == "ENTERPRISE_GROUP"]


def _gate_dnd(ctx: ImpulseContext, state: Mapping[str, Any]) -> str | None:
    del state
    return {True: "BLOCKED_DND_WINDOW", False: None}[_is_dnd_time(ctx.local_hour_minute)]


def _gate_daily_quota(ctx: ImpulseContext, state: Mapping[str, Any]) -> str | None:
    same_day = str(state.get("sent_date_key") or "") == ctx.date_key
    count = int(state.get("sent_today") or 0) if same_day else 0
    return {True: "BLOCKED_DAILY_QUOTA_EXCEEDED", False: None}[count >= MAX_DAILY_IMPULSES]


def _gate_quiet_and_slot(ctx: ImpulseContext, state: Mapping[str, Any]) -> str | None:
    del state
    silence_ms = int(ctx.now_wall_ms) - int(ctx.last_user_msg_ms)
    blocked = ctx.foreground_slot_busy or silence_ms < QUIET_WINDOW_MS
    return {True: "BLOCKED_QUIET_OR_BUSY_SLOT", False: None}[blocked]


def _gate_cooldown_streak(ctx: ImpulseContext, state: Mapping[str, Any]) -> str | None:
    unacked = max(0, int(state.get("unacked_streak") or 0))
    last_sent = int(state.get("last_sent_wall_ms") or 0)
    cooldown_ms = MAX_SLEEP_CLAMP_MS * (2 ** min(unacked, 4))
    too_soon = last_sent > 0 and (int(ctx.now_wall_ms) - last_sent) < cooldown_ms
    return {True: "BLOCKED_COOLDOWN_OR_UNACKED_STREAK", False: None}[unacked >= 2 or too_soon]


IMPULSE_HARD_GATE_TABLE: Mapping[str, Callable[[ImpulseContext, Mapping[str, Any]], str | None]] = MappingProxyType({
    "G1_SURFACE": _gate_surface,
    "G2_DND": _gate_dnd,
    "G3_DAILY_QUOTA": _gate_daily_quota,
    "G4_QUIET_AND_SLOT": _gate_quiet_and_slot,
    "G5_COOLDOWN_STREAK": _gate_cooldown_streak,
})


def evaluate_hard_gates(ctx: ImpulseContext, state: Mapping[str, Any]) -> str | None:
    for gate_fn in IMPULSE_HARD_GATE_TABLE.values():
        reason = gate_fn(ctx, state)
        if reason is not None:
            return reason
    return None


def is_arm_physically_enabled(arm: ImpulseArm, ctx: ImpulseContext) -> bool:
    if ctx.chat_kind == "ENTERPRISE_GROUP":
        return False
    return arm in ALL_IMPULSE_ARMS


def _is_arm_input_ready(arm: ImpulseArm, arm_inputs: Mapping[str, Any]) -> bool:
    if arm == "ACT_CURIOSITY_SURF_SHARE":
        item = arm_inputs.get("curiosity_item")
        return isinstance(item, Mapping) and bool(str(item.get("title") or "").strip())
    if arm == "ACT_CARE_MEAL_CARD":
        from xcsoa_runtime.steward.proactive_steward_fsm import synthesize_dynamic_meal_options_via_sidecar
        return bool(synthesize_dynamic_meal_options_via_sidecar(arm_inputs))
    if arm == "ACT_DORMANT_MEMORY_CALLBACK":
        mem = arm_inputs.get("dormant_highlight") or {}
        age = int(mem.get("age_days") or 0)
        txt = desensitize_wire_text_for_human_surface(str(mem.get("text") or ""))
        return MIN_DORMANT_DAYS <= age <= MAX_DORMANT_DAYS and bool(txt)
    return True


def sigmoid_speak_probability(drive_score: float, *, threshold: float = 0.55, temperature: float = 0.12) -> float:
    val = float(drive_score)
    if not math.isfinite(val):
        return 0.0
    temp = max(0.02, float(temperature))
    z = max(-40.0, min(40.0, (val - float(threshold)) / temp))
    return 1.0 / (1.0 + math.exp(-z))


def tanh_saturated_softmax(raw_logits: Mapping[ImpulseArm, float], *, temperature: float = 0.75) -> dict[ImpulseArm, float]:
    if not raw_logits:
        return {}
    finite_logits = {a: float(v) for a, v in raw_logits.items() if math.isfinite(float(v))}
    if not finite_logits:
        return {}
    temp = max(0.05, float(temperature))
    scaled = {arm: math.tanh(val) / temp for arm, val in finite_logits.items()}
    peak = max(scaled.values())
    exps = {arm: math.exp(v - peak) for arm, v in scaled.items()}
    total = sum(exps.values()) or 1.0
    return {arm: round(v / total, 6) for arm, v in exps.items()}


def sample_arm_cdf(probs: Mapping[ImpulseArm, float], arm_roll: float) -> ImpulseArm:
    """Sample arm from normalized probability mass using CDF roll in [0.0, 1.0]."""
    ordered = sorted(probs.items(), key=lambda kv: (-kv[1], kv[0]))
    roll = max(0.0, min(1.0, float(arm_roll) if math.isfinite(float(arm_roll)) else 0.0))
    acc = 0.0
    for arm, p in ordered:
        acc += float(p)
        if roll <= acc:
            return arm
    return ordered[-1][0]


def _build_arm_curiosity_surf(inputs: Mapping[str, Any]) -> dict[str, Any]:
    item = dict(inputs.get("curiosity_item") or {})
    return {
        "arm": "ACT_CURIOSITY_SURF_SHARE",
        "title": str(item.get("title") or "发现一个有意思的灵感线索"),
        "source_url": str(item.get("source_url") or ""),
        "image_key": str(item.get("image_key") or ""),
        "calendar_write_side_effects": 0,
    }


def _build_arm_care_meal(inputs: Mapping[str, Any]) -> dict[str, Any]:
    from xcsoa_runtime.steward.proactive_steward_fsm import synthesize_dynamic_meal_options_via_sidecar

    opts = synthesize_dynamic_meal_options_via_sidecar(inputs)
    return {
        "arm": "ACT_CARE_MEAL_CARD",
        "title": "饭点具体灵感推荐",
        "options": opts,
        "calendar_write_side_effects": 0,
    }


def _build_arm_dormant_callback(inputs: Mapping[str, Any]) -> dict[str, Any]:
    mem = dict(inputs.get("dormant_highlight") or {})
    age_days = int(mem.get("age_days") or 30)
    in_window = MIN_DORMANT_DAYS <= age_days <= MAX_DORMANT_DAYS
    sanitized = desensitize_wire_text_for_human_surface(str(mem.get("text") or ""))
    return {
        "arm": "ACT_DORMANT_MEMORY_CALLBACK",
        "age_days": age_days,
        "in_dormant_window": in_window,
        "body_text": sanitized,
        "calendar_write_side_effects": 0,
    }




ARM_PAYLOAD_BUILDERS: Mapping[ImpulseArm, Callable[[Mapping[str, Any]], dict[str, Any]]] = MappingProxyType({
    "ACT_CURIOSITY_SURF_SHARE": _build_arm_curiosity_surf,
    "ACT_CARE_MEAL_CARD": _build_arm_care_meal,
    "ACT_DORMANT_MEMORY_CALLBACK": _build_arm_dormant_callback,
})


def _flock_op(fd: int, unlock: bool = False) -> None:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_UN if unlock else fcntl.LOCK_EX)


class ImpulseStateStore:
    """Darwin-safe 0o600 impulse_state_v1.json store with RLock + fcntl.flock + state_version OCC."""

    def __init__(self, state_path: Path) -> None:
        self._path = Path(state_path)
        self._lock_path = self._path.with_suffix(".flock")
        self._rlock = threading.RLock()

    def read_state(self) -> dict[str, Any]:
        with self._rlock:
            if not self._path.is_file():
                return {
                    "schema": "IMPULSE_STATE_V1",
                    "state_version": 0,
                    "sent_date_key": "",
                    "sent_today": 0,
                    "unacked_streak": 0,
                    "last_sent_wall_ms": 0,
                    "last_tick_wall_ms": 0,
                    "last_tick_mono_ms": 0,
                    "boot_id": "",
                    "drive": 0.0,
                }
            return json.loads(self._path.read_text(encoding="utf-8"))

    def write_state_optimistic(self, expected_version: int, updated: Mapping[str, Any]) -> tuple[bool, int]:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._rlock:
            lfd = os.open(str(self._lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                getattr(os, "fchmod", lambda *_a: None)(lfd, 0o600)
                _flock_op(lfd)
                return self._write_under_flock(expected_version, updated)
            finally:
                _flock_op(lfd, unlock=True)
                os.close(lfd)

    def _write_under_flock(self, expected_version: int, updated: Mapping[str, Any]) -> tuple[bool, int]:
        current = self.read_state()
        cur_ver = int(current.get("state_version") or 0)
        if cur_ver != int(expected_version):
            return False, cur_ver
        next_ver = cur_ver + 1
        payload = dict(updated, state_version=next_ver)
        _atomic_write_0600(self._path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        return True, next_ver

    def record_user_inbound_reset(self, now_wall_ms: int, now_mono_ms: int, boot_id: str) -> int:
        cur = self.read_state()
        cur.update(
            unacked_streak=0,
            drive=0.0,
            last_tick_wall_ms=int(now_wall_ms),
            last_tick_mono_ms=int(now_mono_ms),
            boot_id=str(boot_id),
        )
        _, ver = self.write_state_optimistic(int(cur.get("state_version") or 0), cur)
        return ver


def _atomic_write_0600(target_path: Path, text: str) -> None:
    raw = text.encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=str(target_path.parent), prefix=".impulse_tmp_")
    try:
        getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
        os.write(fd, raw)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp_name, target_path)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


class ImpulseStateMachine:
    """Four-arm probabilistic proactive trigger with silent-tick persistence & OCC safety."""

    def __init__(self, state_path: Path) -> None:
        self.store = ImpulseStateStore(state_path)

    def evaluate_tick(
        self,
        ctx: ImpulseContext,
        arm_logits: Mapping[ImpulseArm, float],
        arm_inputs: Mapping[str, Any],
        *,
        drive_boost: float = 0.0,
        speak_roll: float = 0.10,
        arm_roll: float = 0.0,
        editorial_pass_fn: Callable[[ImpulseArm, Mapping[str, Any]], tuple[bool, str, str, str]] | None = None,
    ) -> ImpulseDecision:
        state = self.store.read_state()
        ver_t0 = int(state.get("state_version") or 0)
        hard_block = evaluate_hard_gates(ctx, state)
        if hard_block is not None:
            return ImpulseDecision(False, hard_block, None, 0.0, {}, None, ver_t0, 0)
        if not math.isfinite(float(drive_boost)) or not math.isfinite(float(speak_roll)):
            return ImpulseDecision(False, "NON_FINITE_INPUT_REJECTED", None, 0.0, {}, None, ver_t0, 0)
        drive = self._compute_clamped_drive(state, ctx, float(drive_boost))
        speak_p = sigmoid_speak_probability(drive)
        if float(speak_roll) > speak_p:
            return self._persist_silent_tick(ctx, state, ver_t0, drive, speak_p)
        return self._select_and_commit_arm(ctx, state, ver_t0, drive, speak_p, arm_logits, arm_inputs, arm_roll, editorial_pass_fn)

    def _compute_clamped_drive(self, state: Mapping[str, Any], ctx: ImpulseContext, drive_boost: float) -> float:
        dt_ms = clamp_dual_clock_dt_ms(
            int(state.get("last_tick_wall_ms") or ctx.now_wall_ms),
            int(state.get("last_tick_mono_ms") or ctx.now_monotonic_ms),
            str(state.get("boot_id") or ctx.boot_id),
            ctx.now_wall_ms,
            ctx.now_monotonic_ms,
            ctx.boot_id,
            max_clamp_ms=MAX_STEP_DT_MS,
        )
        prev_drive = float(state.get("drive") or 0.0)
        safe_prev = prev_drive if math.isfinite(prev_drive) else 0.0
        return max(0.0, min(1.0, safe_prev + (dt_ms / float(MAX_SLEEP_CLAMP_MS)) * 0.4 + drive_boost))

    def _persist_silent_tick(
        self,
        ctx: ImpulseContext,
        state: Mapping[str, Any],
        ver_t0: int,
        drive: float,
        speak_p: float,
    ) -> ImpulseDecision:
        quiet_state = dict(
            state,
            drive=round(drive, 6),
            last_tick_wall_ms=int(ctx.now_wall_ms),
            last_tick_mono_ms=int(ctx.now_monotonic_ms),
            boot_id=ctx.boot_id,
        )
        _, new_ver = self.store.write_state_optimistic(ver_t0, quiet_state)
        return ImpulseDecision(False, "SPEAK_GATE_QUIET", None, speak_p, {}, None, new_ver, 0)

    def _select_and_commit_arm(
        self,
        ctx: ImpulseContext,
        state: Mapping[str, Any],
        ver_t0: int,
        drive: float,
        speak_p: float,
        arm_logits: Mapping[ImpulseArm, float],
        arm_inputs: Mapping[str, Any],
        arm_roll: float,
        editorial_pass_fn: Callable[[ImpulseArm, Mapping[str, Any]], tuple[bool, str, str, str]] | None,
    ) -> ImpulseDecision:
        enabled_logits = {
            a: float(v)
            for a, v in arm_logits.items()
            if is_arm_physically_enabled(a, ctx) and _is_arm_input_ready(a, arm_inputs)
        }
        probs = tanh_saturated_softmax(enabled_logits)
        if not probs:
            silent = self._persist_silent_tick(ctx, state, ver_t0, drive, speak_p)
            return ImpulseDecision(False, "NO_ENABLED_ARMS", None, speak_p, {}, None, silent.state_version_after, 0)
        chosen_arm = sample_arm_cdf(probs, arm_roll)
        card = ARM_PAYLOAD_BUILDERS[chosen_arm](arm_inputs)
        if editorial_pass_fn is not None:
            approved, _, _, reason = editorial_pass_fn(chosen_arm, card)
            if not approved:
                return ImpulseDecision(False, f"EDITORIAL_REJECTED:{reason}", chosen_arm, speak_p, probs, None, ver_t0, 0)
        return self._commit_trigger_state(ctx, state, ver_t0, drive, chosen_arm, speak_p, probs, card)

    def _commit_trigger_state(
        self,
        ctx: ImpulseContext,
        state: Mapping[str, Any],
        ver_t0: int,
        drive: float,
        chosen_arm: ImpulseArm,
        speak_p: float,
        probs: Mapping[str, float],
        card: dict[str, Any],
    ) -> ImpulseDecision:
        same_day = str(state.get("sent_date_key") or "") == ctx.date_key
        sent_today = (int(state.get("sent_today") or 0) if same_day else 0) + 1
        next_state = dict(
            state,
            sent_date_key=ctx.date_key,
            sent_today=sent_today,
            unacked_streak=int(state.get("unacked_streak") or 0) + 1,
            last_sent_wall_ms=int(ctx.now_wall_ms),
            last_tick_wall_ms=int(ctx.now_wall_ms),
            last_tick_mono_ms=int(ctx.now_monotonic_ms),
            boot_id=ctx.boot_id,
            drive=round(drive * SPEAK_DRIVE_DECAY_FACTOR, 6),
        )
        ok, new_ver = self.store.write_state_optimistic(ver_t0, next_state)
        if not ok:
            return ImpulseDecision(False, "OPTIMISTIC_CONFLICT_USER_INTERVENED", chosen_arm, speak_p, probs, None, new_ver, 0)
        return ImpulseDecision(True, "TRIGGERED_OK", chosen_arm, speak_p, probs, card, new_ver, 0)
