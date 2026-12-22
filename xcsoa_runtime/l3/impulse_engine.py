"""Darwin-safe ImpulseEngine (RLock + fcntl.flock, 0o600 atomic tmp+fsync+replace, 300s step clamp,
silent-tick persistence, finite max-logit Softmax T>=0.05, and DeclarativeSurfaceProjector dispatch).

Zero elif, every function AST <= 4, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from xcsoa_runtime.workspace.impulse_state_machine import (
    ALL_IMPULSE_ARMS,
    ImpulseArm,
    ImpulseContext,
    ImpulseDecision,
    ImpulseStateMachine,
    ImpulseStateStore,
    MAX_STEP_DT_MS,
    clamp_dual_clock_dt_ms,
    darwin_boot_id,
    sigmoid_speak_probability,
    tanh_saturated_softmax,
)


def project_impulse_decision_card(
    decision: ImpulseDecision,
    *,
    surface: str = "FEISHU_P2P",
) -> dict[str, Any] | None:
    """Project triggered impulse decision through unified DeclarativeSurfaceProjector."""
    from xcsoa_runtime.surfaces.declarative_projector import SurfaceCardPayload, project_surface_card_payload

    if not decision.triggered or not decision.card_payload:
        return None
    card = decision.card_payload
    title = str(card.get("title") or "灵感提醒")
    body = str(card.get("body_text") or card.get("task_summary") or "")
    lines = tuple(x for x in (body, ", ".join(str(o) for o in card.get("options") or ())) if x)
    return project_surface_card_payload(surface, SurfaceCardPayload(title=title, summary_lines=lines))


class ImpulseEngine(ImpulseStateMachine):
    """Unified L3 impulse engine wiring DarwinFlock persistence, surface projection, and outbox fence."""

    def tick_and_project(
        self,
        ctx: ImpulseContext,
        arm_logits: Mapping[ImpulseArm, float],
        arm_inputs: Mapping[str, Any],
        *,
        surface: str = "FEISHU_P2P",
        drive_boost: float = 0.0,
        speak_roll: float | None = None,
        arm_roll: float | None = None,
        outbox_fsm: Any = None,
        send_fn: Callable[[dict[str, Any]], bool] | None = None,
        lifecycle_hooks: Mapping[str, Callable[..., Any]] | None = None,
        editorial_pass_fn: Callable[..., tuple[bool, str, str, str]] | None = None,
    ) -> tuple[ImpulseDecision, dict[str, Any] | None]:
        import random as _random

        rng = _random.SystemRandom()
        eff_speak = rng.random() if speak_roll is None else float(speak_roll)
        eff_arm = rng.random() if arm_roll is None else float(arm_roll)
        decision = self.evaluate_tick(
            ctx,
            arm_logits,
            arm_inputs,
            drive_boost=drive_boost,
            speak_roll=eff_speak,
            arm_roll=eff_arm,
            editorial_pass_fn=editorial_pass_fn,
        )
        projected = project_impulse_decision_card(decision, surface=surface)
        if projected is not None and callable(send_fn):
            _dispatch_impulse_via_outbox(ctx, decision, projected, outbox_fsm, send_fn, lifecycle_hooks=lifecycle_hooks)
        return decision, projected


def _append_impulse_lifecycle_receipt(receipt_path: Any, record: Mapping[str, Any]) -> bool:
    import json as _json
    from pathlib import Path as _Path

    if receipt_path is None:
        return True
    target = _Path(str(receipt_path))
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as fh:
        fh.write(_json.dumps(dict(record), ensure_ascii=False, sort_keys=True) + "\n")
    return True


def _build_default_impulse_lifecycle_hooks(
    ctx: ImpulseContext,
    decision: ImpulseDecision,
    projected: Mapping[str, Any],
    receipt_path: Any,
) -> dict[str, Callable[..., bool]]:
    base = {"actor_id": ctx.actor_id, "date_key": ctx.date_key, "arm": str(decision.arm or ""), "title": str(projected.get("title") or "")}
    return {
        "register_work_fn": lambda wid: _append_impulse_lifecycle_receipt(receipt_path, {**base, "stage": "WORK_REGISTERED", "work_id": wid}),
        "append_l1_raw_fn": lambda wid, ik: _append_impulse_lifecycle_receipt(receipt_path, {**base, "stage": "L1_RAW_APPENDED", "work_id": wid, "idem_key": ik}),
        "bind_observation_fn": lambda wid, ik: _append_impulse_lifecycle_receipt(receipt_path, {**base, "stage": "OBSERVATION_BOUND", "work_id": wid, "idem_key": ik}),
    }


def _dispatch_impulse_via_outbox(
    ctx: ImpulseContext,
    decision: ImpulseDecision,
    projected: dict[str, Any],
    outbox_fsm: Any,
    send_fn: Callable[[dict[str, Any]], bool],
    *,
    lifecycle_hooks: Mapping[str, Callable[..., Any]] | None = None,
) -> None:
    if outbox_fsm is None:
        send_fn(projected)
        return
    idem_key = f"impulse:{ctx.actor_id}:{ctx.date_key}:{decision.arm}:{decision.state_version_after}"
    wal_p = getattr(outbox_fsm, "_wal_path", None)
    receipt_p = (wal_p.parent / "impulse_lifecycle_receipts.jsonl") if wal_p is not None else None
    defaults = _build_default_impulse_lifecycle_hooks(ctx, decision, projected, receipt_p)
    hooks = dict(defaults, **dict(lifecycle_hooks or {}))
    outbox_fsm.execute_write_ahead(
        work_id=f"impulse-{decision.state_version_after}",
        idempotency_key=idem_key,
        route_kind="ROUTE_P_MEMBER_PRIVATE",
        register_work_fn=hooks["register_work_fn"],
        append_l1_raw_fn=hooks["append_l1_raw_fn"],
        send_channel_fn=lambda _wid, _ik: bool(send_fn(projected)),
        bind_observation_fn=hooks["bind_observation_fn"],
    )


def run_idle_impulse_heartbeat_tick(
    workspace_root: str | Any,
    *,
    edition: str = "ENTERPRISE",
    actor_id: str = "owner",
    chat_kind: str = "FEISHU_P2P",
    foreground_busy: bool = False,
    now_wall_ms: int | None = None,
    arm_logits: Mapping[ImpulseArm, float] | None = None,
    arm_inputs: Mapping[str, Any] | None = None,
    drive_boost: float = 0.0,
    speak_roll: float | None = None,
    send_fn: Callable[[dict[str, Any]], bool] | None = None,
    lifecycle_hooks: Mapping[str, Callable[..., Any]] | None = None,
    editorial_pass_fn: Callable[..., tuple[bool, str, str, str]] | None = None,
) -> tuple[ImpulseDecision, dict[str, Any] | None]:
    """Run one Darwin-safe idle impulse tick using SystemRandom(), 0o600 state, and real lifecycle hooks."""
    import datetime as _dt
    from pathlib import Path as _Path
    import time as _time
    from xcsoa_runtime.workspace.proactive_outbox_saga import ProactiveOutboxSagaFSM

    root = _Path(str(workspace_root)).expanduser()
    wall_ms = int(_time.time() * 1000) if now_wall_ms is None else int(now_wall_ms)
    mono_ms = int(_time.monotonic() * 1000)
    cst = _dt.timezone(_dt.timedelta(hours=8))
    dt = _dt.datetime.fromtimestamp(wall_ms / 1000.0, tz=cst)
    ctx = ImpulseContext(
        edition=edition,  # type: ignore[arg-type]
        chat_kind=chat_kind,  # type: ignore[arg-type]
        actor_id=str(actor_id or "owner"),
        actor_is_leader_work_p2p=False,
        local_hour_minute=(dt.hour, dt.minute),
        now_wall_ms=wall_ms,
        now_monotonic_ms=mono_ms,
        boot_id=darwin_boot_id(),
        last_user_msg_ms=max(0, wall_ms - 3_600_000),
        foreground_slot_busy=bool(foreground_busy),
        date_key=dt.strftime("%Y-%m-%d"),
    )
    surface = {"PERSONAL_OWNER_P2P": "PERSONAL_SOLO", "FEISHU_P2P": "FEISHU_P2P"}.get(str(chat_kind), "FEISHU_P2P")
    eng = ImpulseEngine(root / "impulse_state_v1.json")
    outbox = ProactiveOutboxSagaFSM(wal_path=root / "impulse_outbox.wal")
    return eng.tick_and_project(
        ctx,
        dict(arm_logits or {}),
        dict(arm_inputs or {}),
        surface=surface,
        drive_boost=float(drive_boost),
        speak_roll=speak_roll,
        outbox_fsm=outbox,
        send_fn=send_fn,
        lifecycle_hooks=lifecycle_hooks,
        editorial_pass_fn=editorial_pass_fn,
    )


__all__ = [
    "ALL_IMPULSE_ARMS",
    "ImpulseArm",
    "ImpulseContext",
    "ImpulseDecision",
    "ImpulseEngine",
    "ImpulseStateMachine",
    "ImpulseStateStore",
    "MAX_STEP_DT_MS",
    "clamp_dual_clock_dt_ms",
    "darwin_boot_id",
    "project_impulse_decision_card",
    "run_idle_impulse_heartbeat_tick",
    "sigmoid_speak_probability",
    "tanh_saturated_softmax",
]
