"""Unified declarative 4-surface projector (FEISHU_GROUP, FEISHU_P2P, DESKTOP_LIQUID_GLASS, PERSONAL_SOLO)."""
from xcsoa_runtime.surfaces.declarative_projector import (
    CardPatchThrottleGate,
    DECLARATIVE_SURFACE_SPEC_TABLE,
    DeclarativeSurfaceSpec,
    HUMAN_CARD_VERDICT_TITLE_TABLE,
    PRIVATE_SURFACE_SCRUB_MARKERS,
    RAW_ENUM_SCRUB_PATTERNS,
    SurfaceCardPayload,
    SurfaceTarget,
    normalize_surface_target,
    project_surface_card_payload,
    render_desktop_liquid_glass_html,
    scrub_group_private_text,
    scrub_raw_enum_codes,
)

__all__ = [
    "CardPatchThrottleGate",
    "DECLARATIVE_SURFACE_SPEC_TABLE",
    "DeclarativeSurfaceSpec",
    "HUMAN_CARD_VERDICT_TITLE_TABLE",
    "PRIVATE_SURFACE_SCRUB_MARKERS",
    "RAW_ENUM_SCRUB_PATTERNS",
    "SurfaceCardPayload",
    "SurfaceTarget",
    "normalize_surface_target",
    "project_surface_card_payload",
    "render_desktop_liquid_glass_html",
    "scrub_group_private_text",
    "scrub_raw_enum_codes",
]
