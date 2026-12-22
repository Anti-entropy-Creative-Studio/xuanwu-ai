"""Cross-surface headless card scope projector delegating to `surfaces/declarative_projector.py`.

Preserves existing public symbols while enforcing natural Chinese titles, group privacy scrubbing,
<30KB Schema 2.0 auto-folding, and Desktop Liquid Glass HIG Two-Layer separation.

Zero elif, <= 4 AST branches per function, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from xcsoa_runtime.surfaces.declarative_projector import (
    HUMAN_CARD_VERDICT_TITLE_TABLE,
    SurfaceCardPayload,
    project_surface_card_payload,
)
from xcsoa_runtime.workspace.choice_card_work_resolver import (
    CARD_SCOPE_PROJECTION_TABLE,
    ActiveWorkSnapshot,
    CardResolutionVerdict,
    CardVersionEnvelope,
    DynamicCardKeyring,
    SurfaceKind,
    resolve_card_target,
)


def project_headless_card_for_surface(
    surface: SurfaceKind,
    *,
    title: str,
    summary_lines: Sequence[str],
    actions: Sequence[Mapping[str, Any]],
    envelope: CardVersionEnvelope | None = None,
    secondary_evidence_lines: Sequence[str] = (),
    verdict_code: str = "",
) -> dict[str, Any]:
    """Project a single headless card model via the unified declarative 4-surface projector."""
    rule = CARD_SCOPE_PROJECTION_TABLE.get(surface, CARD_SCOPE_PROJECTION_TABLE["P2P_DM"])
    payload = SurfaceCardPayload(
        title=str(title or "").strip(),
        summary_lines=tuple(str(line) for line in summary_lines if str(line).strip()),
        secondary_evidence_lines=tuple(str(line) for line in secondary_evidence_lines if str(line).strip()),
        actions=tuple(dict(a) for a in actions),
        verdict_code=verdict_code,
        version_envelope=_serialize_envelope(envelope),
    )
    projected = project_surface_card_payload(surface, payload)
    projected["surface"] = rule.surface if surface in CARD_SCOPE_PROJECTION_TABLE else projected["surface"]
    return projected


def _serialize_envelope(envelope: CardVersionEnvelope | None) -> dict[str, Any] | None:
    if envelope is None:
        return None
    return {
        "wid": envelope.wid,
        "task_revision": envelope.task_revision,
        "plan_revision": envelope.plan_revision,
        "nonce": envelope.nonce,
        "channel_version": envelope.channel_version,
        "signature": envelope.signature,
    }


def resolve_and_project_card_click(
    envelope: CardVersionEnvelope,
    actor_id: str,
    keyring: DynamicCardKeyring,
    works_by_id: Mapping[str, ActiveWorkSnapshot],
    *,
    surface: SurfaceKind = "P2P_DM",
) -> tuple[CardResolutionVerdict, dict[str, Any]]:
    """Resolve 5-tuple fenced card click (Fail-Closed, zero works[-1] fallback) and project human title."""
    verdict = resolve_card_target(envelope, actor_id, keyring, works_by_id)
    human_title = HUMAN_CARD_VERDICT_TITLE_TABLE.get(verdict.kind, "操作状态已更新")
    card = project_headless_card_for_surface(
        surface,
        title=human_title,
        summary_lines=(verdict.user_notice,),
        actions=(),
        envelope=envelope,
        verdict_code=verdict.kind,
    )
    return verdict, card


def project_wave2_headless_card_with_disclosure(
    surface: SurfaceKind,
    *,
    title: str,
    disclosure_frame: Any,
    actions: Sequence[Mapping[str, Any]] = (),
    envelope: CardVersionEnvelope | None = None,
) -> dict[str, Any]:
    """Project a Wave 2 progressive memory disclosure frame onto the unified declarative projector."""
    lines = tuple(
        f"{item.get('title', '')}: {item.get('payload', '')}".strip(": ")
        for item in getattr(disclosure_frame, "items", ())
    )
    projected = project_headless_card_for_surface(
        surface,
        title=title,
        summary_lines=lines,
        actions=actions,
        envelope=envelope,
    )
    projected["disclosure_stage"] = str(getattr(disclosure_frame, "stage", ""))
    projected["raw_bytes_suppressed"] = bool(getattr(disclosure_frame, "raw_bytes_suppressed", True))
    return projected
