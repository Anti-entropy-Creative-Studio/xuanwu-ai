"""Top-level extension package for XUANWU v1.0.34.0 local state triggers, bounded sampling, and checkin rescue.

Maintains `<workspace_root>/state_triggers/state_triggers.sqlite` outside `xcsoa_runtime/`
to satisfy R03 Gate 1 (zero SQLite DDL in `xcsoa_runtime/`) and E01_Parnas information hiding.
"""
from __future__ import annotations

from .schema_and_store import (
    DEFAULT_STATE_TRIGGERS_RELPATH,
    StateTriggersStore,
    make_temp_important_id,
)
from .bounded_sampler import (
    DAILY_SAMPLE_PROB,
    FLOOR_36H_MS,
    MAX_TRIGGERS_PER_48H,
    WINDOW_48H_MS,
    BoundedImportanceSampler,
    SampleDecision,
    build_observation_private_slot,
)
from .checkin_and_rescue_engine import (
    CheckinAndRescueEngine,
    CheckinRescueProposal,
    compile_checkin_tail_delta,
    extract_one_line_summary,
)

__all__ = [
    "DEFAULT_STATE_TRIGGERS_RELPATH",
    "StateTriggersStore",
    "make_temp_important_id",
    "DAILY_SAMPLE_PROB",
    "FLOOR_36H_MS",
    "MAX_TRIGGERS_PER_48H",
    "WINDOW_48H_MS",
    "BoundedImportanceSampler",
    "SampleDecision",
    "build_observation_private_slot",
    "CheckinAndRescueEngine",
    "CheckinRescueProposal",
    "compile_checkin_tail_delta",
    "extract_one_line_summary",
]
