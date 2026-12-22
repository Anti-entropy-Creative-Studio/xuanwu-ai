"""Unified declarative 4-surface card projector (SSOT for Feishu Schema 2.0 & Desktop Liquid Glass).

Converges `workspace/card_scope_projector.py` and `channels/feishu/card_scope_projector.py`:
- Single headless `SurfaceCardPayload` -> `FEISHU_GROUP`, `FEISHU_P2P`, `DESKTOP_LIQUID_GLASS`, `PERSONAL_SOLO`
- Group chat scrubs private diet/health/memory/debug/path markers and raw internal UPPER_SNAKE codes
- Feishu Schema 2.0 auto-folds secondary panels when approaching 30KB limit and throttles PATCH 250-400ms
- Desktop Liquid Glass obeys HIG Two-Layer Law (`.xw-glass-chrome` pure CSS only, opaque `.xw-content-card`,
  zero Safari/WebKit-breaking SVG `backdrop-filter: url(#id)`).

Zero elif, every function AST <= 4, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
import html
import json
import re
import threading
import time
from types import MappingProxyType
from typing import Any, Literal, Mapping, Sequence

SurfaceTarget = Literal[
    "FEISHU_GROUP",
    "FEISHU_P2P",
    "DESKTOP_LIQUID_GLASS",
    "PERSONAL_SOLO",
]

MAX_FEISHU_SCHEMA2_BYTES = 29_500
DEFAULT_PATCH_MIN_INTERVAL_MS = 300

_SURFACE_ALIAS_MAP: Mapping[str, SurfaceTarget] = MappingProxyType({
    "FEISHU_GROUP": "FEISHU_GROUP",
    "GROUP_TOPIC": "FEISHU_GROUP",
    "GROUP": "FEISHU_GROUP",
    "FEISHU_P2P": "FEISHU_P2P",
    "P2P_DM": "FEISHU_P2P",
    "P2P": "FEISHU_P2P",
    "DESKTOP_LIQUID_GLASS": "DESKTOP_LIQUID_GLASS",
    "DESKTOP": "DESKTOP_LIQUID_GLASS",
    "PERSONAL_SOLO": "PERSONAL_SOLO",
    "SOLO": "PERSONAL_SOLO",
})

HUMAN_CARD_VERDICT_TITLE_TABLE: Mapping[str, str] = MappingProxyType({
    "EXACT_ACTIVE_WORK": "已定位当前进行中事项",
    "STALE_REVISION_SUPERSEDED": "该卡片已有更新进度",
    "EXPIRED_OR_ARCHIVED_WORK": "该事项已归档或已过期",
    "SIGNATURE_OR_ACTOR_REJECTED": "操作未通过权限核验",
    "REPLAY_ALREADY_CONSUMED": "已收到刚才的操作，请勿重复提交",
    "NONCE_REPLAY_IGNORED": "已收到刚才的操作，请勿重复提交",
    "UNAUTHORIZED_BYSTANDER": "仅事项相关成员可操作此卡片",
})

PRIVATE_SURFACE_SCRUB_MARKERS: tuple[str, ...] = (
    "personvault",
    "memory.md",
    "style.md",
    "p2p_private",
    "user_locked_directives",
    "assistant_expression_style",
    "个人长期记忆",
    "输出偏好",
    "私密饮食",
    "饮食健康",
    "饮食记录",
    "健康档案",
    "体检报告",
    "CABIN_HEALTH_DIET",
    "meal_plan",
    "health_profile",
    "/users/",
    "c:\\users\\",
    "app_secret",
    "_seal_key",
    "hmac_secret",
    "traceback",
    "stack_trace",
    "debug:",
    "env:",
    "environ",
)

_ENTERPRISE_ONLY_ACTION_CODES: frozenset[str] = frozenset()

RAW_ENUM_SCRUB_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:[A-Z][A-Z0-9]*_){2,}[A-Z0-9]+\b"),
    re.compile(r"\b(?:STALE_REVISION|EXPIRED_WORK|SIGNATURE_REJECTED|AUTH_FAILED|PROTOCOL_ERROR)\b"),
)


@dataclass(frozen=True, slots=True)
class DeclarativeSurfaceSpec:
    surface: SurfaceTarget
    chrome_css_class: str
    content_card_css_class: str
    reply_in_thread: bool
    scrub_private_markers: bool
    scrub_raw_enum_codes: bool
    strip_enterprise_fields: bool
    fold_secondary_voices: bool
    max_primary_buttons: int
    max_payload_bytes: int
    patch_min_interval_ms: int


DECLARATIVE_SURFACE_SPEC_TABLE: Mapping[SurfaceTarget, DeclarativeSurfaceSpec] = MappingProxyType({
    "FEISHU_GROUP": DeclarativeSurfaceSpec(
        surface="FEISHU_GROUP",
        chrome_css_class="feishu-collapsible-2",
        content_card_css_class="feishu-collapsible-2",
        reply_in_thread=True,
        scrub_private_markers=True,
        scrub_raw_enum_codes=True,
        strip_enterprise_fields=False,
        fold_secondary_voices=True,
        max_primary_buttons=1,
        max_payload_bytes=MAX_FEISHU_SCHEMA2_BYTES,
        patch_min_interval_ms=DEFAULT_PATCH_MIN_INTERVAL_MS,
    ),
    "FEISHU_P2P": DeclarativeSurfaceSpec(
        surface="FEISHU_P2P",
        chrome_css_class="feishu-dm-compact-2",
        content_card_css_class="feishu-dm-compact-2",
        reply_in_thread=False,
        scrub_private_markers=False,
        scrub_raw_enum_codes=True,
        strip_enterprise_fields=False,
        fold_secondary_voices=False,
        max_primary_buttons=1,
        max_payload_bytes=MAX_FEISHU_SCHEMA2_BYTES,
        patch_min_interval_ms=DEFAULT_PATCH_MIN_INTERVAL_MS,
    ),
    "DESKTOP_LIQUID_GLASS": DeclarativeSurfaceSpec(
        surface="DESKTOP_LIQUID_GLASS",
        chrome_css_class="xw-glass-chrome",
        content_card_css_class="xw-content-card",
        reply_in_thread=False,
        scrub_private_markers=False,
        scrub_raw_enum_codes=True,
        strip_enterprise_fields=False,
        fold_secondary_voices=False,
        max_primary_buttons=1,
        max_payload_bytes=512_000,
        patch_min_interval_ms=100,
    ),
    "PERSONAL_SOLO": DeclarativeSurfaceSpec(
        surface="PERSONAL_SOLO",
        chrome_css_class="xw-glass-chrome",
        content_card_css_class="xw-content-card",
        reply_in_thread=False,
        scrub_private_markers=False,
        scrub_raw_enum_codes=True,
        strip_enterprise_fields=True,
        fold_secondary_voices=False,
        max_primary_buttons=1,
        max_payload_bytes=512_000,
        patch_min_interval_ms=100,
    ),
})


@dataclass(frozen=True, slots=True)
class SurfaceCardPayload:
    title: str
    summary_lines: tuple[str, ...] = ()
    secondary_evidence_lines: tuple[str, ...] = ()
    actions: tuple[Mapping[str, Any], ...] = ()
    card_family: str = "GENERIC"
    verdict_code: str = ""
    version_envelope: Mapping[str, Any] | None = None
    image_badges: tuple[Mapping[str, str], ...] = ()
    disclosure_stage: str = ""
    raw_bytes_suppressed: bool = True
    metadata: Mapping[str, Any] = field(default_factory=dict)


def normalize_surface_target(surface: str) -> SurfaceTarget:
    key = str(surface or "FEISHU_P2P").strip().upper()
    return _SURFACE_ALIAS_MAP.get(key, "FEISHU_P2P")


def _contains_private_marker(text: str) -> bool:
    low = str(text or "").lower()
    return any(marker in low for marker in PRIVATE_SURFACE_SCRUB_MARKERS)


def scrub_raw_enum_codes(text: str, fallback: str = "") -> str:
    cleaned = str(text or "").strip()
    if cleaned in HUMAN_CARD_VERDICT_TITLE_TABLE:
        return HUMAN_CARD_VERDICT_TITLE_TABLE[cleaned]
    for rx in RAW_ENUM_SCRUB_PATTERNS:
        cleaned = rx.sub("", cleaned)
    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip(" :：-｜|")
    return cleaned or fallback


def scrub_group_private_text(text: str, *, enabled: bool) -> str:
    raw = str(text or "").strip()
    if not enabled or not raw:
        return raw
    if _contains_private_marker(raw):
        return ""
    return raw


def _sanitize_lines(
    lines: Sequence[str],
    spec: DeclarativeSurfaceSpec,
) -> tuple[str, ...]:
    out: list[str] = []
    for raw in lines:
        item = scrub_group_private_text(str(raw or ""), enabled=spec.scrub_private_markers)
        if spec.scrub_raw_enum_codes and item:
            item = scrub_raw_enum_codes(item, fallback="")
        if item:
            out.append(item)
    return tuple(out)


def _normalize_actions(
    actions: Sequence[Mapping[str, Any]],
    spec: DeclarativeSurfaceSpec,
) -> tuple[dict[str, Any], ...]:
    out: list[dict[str, Any]] = []
    primary_seen = 0
    for act in actions:
        if spec.strip_enterprise_fields and _is_enterprise_only_action(act):
            continue
        item = dict(act)
        is_primary = str(item.get("style") or "default") in ("primary", "primary_filled")
        item["style"] = _resolve_button_style(item.get("style"), is_primary, primary_seen, spec.max_primary_buttons)
        primary_seen += 1 if is_primary else 0
        if spec.scrub_raw_enum_codes and "label" in item:
            item["label"] = scrub_raw_enum_codes(str(item["label"]), fallback="确认")
        out.append(item)
    return tuple(out)


def _is_enterprise_only_action(act: Mapping[str, Any]) -> bool:
    code = str(act.get("code") or act.get("action_code") or act.get("arm") or "")
    return code in _ENTERPRISE_ONLY_ACTION_CODES


def _resolve_button_style(raw_style: Any, is_primary: bool, primary_seen: int, max_primary: int) -> str:
    if is_primary and primary_seen >= max_primary:
        return "default"
    return str(raw_style or "default")


def _build_feishu_schema2_doc(
    spec: DeclarativeSurfaceSpec,
    title: str,
    primary_lines: tuple[str, ...],
    secondary_lines: tuple[str, ...],
    actions: tuple[dict[str, Any], ...],
) -> tuple[dict[str, Any], bool]:
    elements: list[dict[str, Any]] = [
        {"tag": "markdown", "content": "\n".join(primary_lines) or title}
    ]
    if secondary_lines:
        elements.append(_build_collapsible_drawer("补充依据与详情（点击展开）", secondary_lines))
    if actions:
        elements.append({"tag": "action", "actions": [_to_feishu_button(a) for a in actions]})
    doc: dict[str, Any] = {
        "schema": "2.0",
        "header": {"template": "blue", "title": {"tag": "plain_text", "content": title[:100]}},
        "body": {"elements": elements},
    }
    return _enforce_feishu_30kb_auto_fold(doc, spec.max_payload_bytes, title, primary_lines)


def _build_collapsible_drawer(header_title: str, lines: Sequence[str]) -> dict[str, Any]:
    return {
        "tag": "collapsible_panel",
        "expanded": False,
        "header": {"title": {"tag": "markdown", "content": header_title}},
        "elements": [{"tag": "markdown", "content": "\n".join(lines)[:4000]}],
    }


def _to_feishu_button(act: Mapping[str, Any]) -> dict[str, Any]:
    style = str(act.get("style") or "default")
    btn_type = {"primary": "primary_filled", "primary_filled": "primary_filled", "danger": "danger_filled"}.get(style, "default")
    return {
        "tag": "button",
        "text": {"tag": "plain_text", "content": str(act.get("label") or act.get("text") or "确认")[:40]},
        "type": btn_type,
        "value": dict(act.get("value") or {"action": str(act.get("code") or "confirm")}),
    }


def _enforce_feishu_30kb_auto_fold(
    doc: dict[str, Any],
    max_bytes: int,
    title: str,
    primary_lines: tuple[str, ...],
) -> tuple[dict[str, Any], bool]:
    encoded = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    if len(encoded) <= max_bytes:
        return doc, False
    head = (primary_lines[0][:600] if primary_lines else title[:100])
    folded_lines = [ln[:240] for ln in primary_lines[:8]]
    folded_doc = {
        "schema": "2.0",
        "header": doc["header"],
        "body": {
            "elements": [
                {"tag": "markdown", "content": head + "\n（内容较长，已自动折叠）"},
                _build_collapsible_drawer("展开完整摘要", folded_lines),
            ]
        },
    }
    return folded_doc, True


_LIQUID_GLASS_HIG_STYLE = (
    "<style>"
    ".xw-glass-chrome { backdrop-filter: blur(18px); -webkit-backdrop-filter: blur(18px); "
    "background: rgba(248, 248, 250, 0.72); font-weight: 500; }"
    ".xw-content-card { background: rgba(255, 255, 255, 0.98); "
    "border: 0.5px solid rgba(15, 23, 42, 0.10); font-weight: 400; }"
    "@supports not (backdrop-filter: blur(1px)) { .xw-glass-chrome { background: rgba(248, 248, 250, 0.98); } }"
    "@media (prefers-reduced-transparency: reduce) { "
    ".xw-glass-chrome { backdrop-filter: none; -webkit-backdrop-filter: none; background: rgba(248, 248, 250, 0.99); } }"
    "</style>"
)


def render_desktop_liquid_glass_html(projected: Mapping[str, Any]) -> str:
    """Render deterministic HIG Two-Layer HTML (CSS-only glass chrome, opaque content cards, zero SVG url())."""
    title = html.escape(str(projected.get("title") or ""))
    lines_html = "".join(f"<p>{html.escape(str(ln))}</p>" for ln in projected.get("summary_lines") or ())
    sec_lines = projected.get("secondary_evidence_lines") or ()
    sec_html = ""
    if sec_lines:
        items = "".join(f"<li>{html.escape(str(ln))}</li>" for ln in sec_lines)
        sec_html = f'<details class="xw-evidence-drawer"><summary>补充依据</summary><ul>{items}</ul></details>'
    btns_html = "".join(
        f'<button class="xw-btn {"xw-btn-primary" if a.get("style") in ("primary", "primary_filled") else ""}">'
        f'{html.escape(str(a.get("label") or "确认"))}</button>'
        for a in projected.get("actions") or ()
    )
    return (
        f'{_LIQUID_GLASS_HIG_STYLE}'
        f'<div class="xw-ambient-ground">'
        f'<header class="xw-glass-chrome"><strong>{title}</strong></header>'
        f'<main class="xw-voice-lanes">'
        f'<section class="xw-content-card">{lines_html}{sec_html}<div class="xw-capsule-track">{btns_html}</div></section>'
        f'</main></div>'
    )


def project_surface_card_payload(
    surface: str,
    payload: SurfaceCardPayload,
) -> dict[str, Any]:
    """Project one headless SurfaceCardPayload onto the requested target surface."""
    target = normalize_surface_target(surface)
    spec = DECLARATIVE_SURFACE_SPEC_TABLE[target]
    raw_title = HUMAN_CARD_VERDICT_TITLE_TABLE.get(payload.verdict_code, payload.title)
    clean_title = scrub_raw_enum_codes(raw_title, fallback="状态更新") if spec.scrub_raw_enum_codes else str(raw_title).strip()
    if spec.scrub_private_markers and _contains_private_marker(clean_title):
        clean_title = "当前话题状态更新"
    summary_lines = _sanitize_lines(payload.summary_lines, spec)
    secondary_lines = _sanitize_lines(payload.secondary_evidence_lines, spec)
    actions = _normalize_actions(payload.actions, spec)
    schema2, auto_folded = _build_feishu_schema2_doc(spec, clean_title, summary_lines, secondary_lines, actions)
    visible_secondary = {True: (), False: secondary_lines}[auto_folded]
    out: dict[str, Any] = {
        "surface": spec.surface,
        "chrome_css_class": spec.chrome_css_class,
        "content_card_css_class": spec.content_card_css_class,
        "reply_in_thread": spec.reply_in_thread,
        "fold_secondary_voices": spec.fold_secondary_voices or auto_folded,
        "auto_folded_for_30kb": auto_folded,
        "title": clean_title,
        "summary_lines": summary_lines,
        "secondary_evidence_lines": visible_secondary,
        "actions": actions,
        "version_envelope": dict(payload.version_envelope) if payload.version_envelope else None,
        "image_badges": tuple(dict(b) for b in payload.image_badges),
        "schema2_card": schema2,
        "disclosure_stage": payload.disclosure_stage,
        "raw_bytes_suppressed": payload.raw_bytes_suppressed,
    }
    if target in ("DESKTOP_LIQUID_GLASS", "PERSONAL_SOLO"):
        out["desktop_html"] = render_desktop_liquid_glass_html(out)
    return out


class CardPatchThrottleGate:
    """Thread-safe bounded 250-400ms PATCH rate throttle preventing Feishu card update storms."""

    def __init__(self, min_interval_ms: int = DEFAULT_PATCH_MIN_INTERVAL_MS, max_cards: int = 512) -> None:
        self._min_interval_ms = max(250, min(400, int(min_interval_ms)))
        self._max_cards = max(16, int(max_cards))
        self._lock = threading.RLock()
        self._last_patch_ms: OrderedDict[str, int] = OrderedDict()

    def allow_patch(self, card_message_id: str, now_ms: int | None = None, *, is_terminal: bool = False) -> bool:
        cid = str(card_message_id or "").strip()
        if not cid:
            return False
        ts = int(now_ms if now_ms is not None else time.monotonic() * 1000)
        with self._lock:
            prev = self._last_patch_ms.get(cid)
            if not is_terminal and prev is not None and (ts - prev) < self._min_interval_ms:
                return False
            self._last_patch_ms[cid] = ts
            self._last_patch_ms.move_to_end(cid)
            if len(self._last_patch_ms) > self._max_cards:
                self._last_patch_ms.popitem(last=False)
            return True
