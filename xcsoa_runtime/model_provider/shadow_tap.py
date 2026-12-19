"""Re-export shim exposing `DreamTrajectoryTap` under `xcsoa_runtime.model_provider.shadow_tap`."""
from __future__ import annotations

from xcsoa_runtime.evaluation.laya_flywheel.shadow_tap import (
    DREAM_TRAJECTORY_FILENAME,
    DREAM_TRAJECTORY_SCHEMA,
    DREAM_VERIFICATION_WINDOW_MS,
    DreamTrajectoryTap,
    OUTCOME_EVENT_SCHEMA,
    SHADOW_DECISION_SCHEMA,
    compute_cue_signature,
    compute_prob_margin,
    record_and_settle_work_dream_trajectory,
    record_implicit_silver_outcome,
    record_laya_shadow_decision,
    record_postscore_gold_outcome,
    resolve_dream_trajectory_root,
    resolve_flywheel_root,
    reverse_pending_dream_turn_on_correction,
)

__all__ = [
    "DREAM_TRAJECTORY_FILENAME",
    "DREAM_TRAJECTORY_SCHEMA",
    "DREAM_VERIFICATION_WINDOW_MS",
    "DreamTrajectoryTap",
    "OUTCOME_EVENT_SCHEMA",
    "SHADOW_DECISION_SCHEMA",
    "compute_cue_signature",
    "compute_prob_margin",
    "record_and_settle_work_dream_trajectory",
    "record_implicit_silver_outcome",
    "record_laya_shadow_decision",
    "record_postscore_gold_outcome",
    "resolve_dream_trajectory_root",
    "resolve_flywheel_root",
    "reverse_pending_dream_turn_on_correction",
]
