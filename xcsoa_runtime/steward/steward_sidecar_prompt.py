"""Open-Core read-only sidecar prompt & JSON decision contract for Xuanwu Proactive Steward.

Strict invariants:
- NEVER modifies main conversation Slot-0 / 00_core / PERSONAL_SYSTEM_PREFIX (0 B drift).
- Zero hardcoded static dish tuples; requires concrete real-world dish/drink/action suggestions
  grounded in L5 taste preferences, condensed F0 context, and recent task intensity.
- Plain peer tone ("你"), zero honorific U+60A8, zero Emoji, zero elif, <= 4 AST branches/fn.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any, Mapping, Sequence

STEWARD_SIDECAR_SYSTEM_PROMPT = (
    "你是玄武 AI 的后台只读情境主动管家（独立侧车，不占用主对话上下文）。"
    "全程使用自然平辈口吻称呼「你」，严禁使用任何表情符号或敬语。"
    "你的任务是结合刚完成的任务或学习打卡强度、当前时段、现成已凝结 F0 近期上下文、"
    "L4 连续习惯、L5 个人口味与忌口记忆以及合并篮子中的待顺嘴事项，判断此刻是否值得主动开口："
    "1. 若未来 20 分钟内已有紧接日程，或缺乏具体可感的高价值建议，必须直接输出 "
    "{\"decision\": \"HOLD_SILENT\"} 保持安静。"
    "2. 一旦决定开口，必须输出合法 JSON："
    "{\"decision\": \"SPEAK\", \"message\": \"...\", \"consumed_meal_slot\": \"LUNCH|DINNER|SNACK|NONE\", "
    "\"concrete_suggestions\": [\"具体菜品或饮品1\", \"具体菜品或饮品2\"]}。"
    "3. 严禁说「注意休息」「多喝热水」「记得吃饭」这类空洞套话；"
    "涉及餐食、加餐或饮品灵感时，必须结合用户 L5 口味与当下场景动态给出具体可感的真实菜品、饮品或行动参考。"
    "4. 若合并篮子中存在待顺嘴交代的事项（昨日已凝结 F0 关键脉搏、L4 习惯轻提醒或同群公开参考动态），"
    "自然融进同一段话一次性说完，简洁顺畅，不刷屏。"
)

VALID_MEAL_SLOTS: frozenset[str] = frozenset({"LUNCH", "DINNER", "SNACK", "NONE"})
_CLICHE_ONLY_RE = re.compile(r"^(?:注意休息|多喝热水|记得吃饭|早点休息|辛苦了)[。！!.,，\s]*$")
_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class StewardSidecarDecision:
    decision: str
    message: str
    consumed_meal_slot: str
    concrete_suggestions: tuple[str, ...]
    raw_valid: bool


def _format_section_lines(title: str, items: Sequence[str], *, cap: int = 6) -> str:
    clean = [str(x).strip()[:220] for x in (items or ()) if str(x).strip()][:cap]
    if not clean:
        return ""
    joined = "\n".join(f"- {ln}" for ln in clean)
    return f"### {title}\n{joined}"


def build_steward_sidecar_messages(
    *,
    trigger_path: str,
    trigger_summary: str,
    local_time_label: str,
    upcoming_within_20m: Sequence[str] = (),
    condensed_f0_lines: Sequence[str] = (),
    l4_habit_lines: Sequence[str] = (),
    l5_taste_lines: Sequence[str] = (),
    coalesced_clues: Sequence[str] = (),
    shared_group_public_lines: Sequence[str] = (),
) -> list[dict[str, str]]:
    """Build isolated sidecar chat messages without touching main chat Slot-0 prefix."""
    sections = [
        f"触发路径：{trigger_path}\n当前时段：{local_time_label}\n触发事件：{trigger_summary[:240]}",
        _format_section_lines("未来 20 分钟紧接日程", upcoming_within_20m, cap=4),
        _format_section_lines("已凝结 F0 近期脉搏与高光", condensed_f0_lines, cap=6),
        _format_section_lines("L4 连续习惯线索", l4_habit_lines, cap=4),
        _format_section_lines("L5 个人口味与忌口记忆", l5_taste_lines, cap=6),
        _format_section_lines("待顺嘴合流篮子事项", coalesced_clues, cap=6),
        _format_section_lines("同群公开 F0 可参考动态", shared_group_public_lines, cap=4),
    ]
    user_body = "\n\n".join(sec for sec in sections if sec)
    return [
        {"role": "system", "content": STEWARD_SIDECAR_SYSTEM_PROMPT},
        {"role": "user", "content": user_body},
    ]


def _extract_json_dict(raw_output: Any) -> Mapping[str, Any] | None:
    if isinstance(raw_output, Mapping):
        return raw_output
    text = str(raw_output or "").strip()
    if not text:
        return None
    fenced = _JSON_FENCE_RE.search(text)
    cand = fenced.group(1) if fenced else text
    try:
        parsed = json.loads(cand)
        return parsed if isinstance(parsed, Mapping) else None
    except ValueError:
        return None


def _clean_suggestions(raw_items: Any) -> tuple[str, ...]:
    if not isinstance(raw_items, (list, tuple)):
        return ()
    return tuple(str(x).strip()[:48] for x in raw_items if str(x).strip())[:3]


def parse_steward_sidecar_decision(raw_output: Any) -> StewardSidecarDecision:
    """Parse and validate sidecar JSON decision; rejects empty/cliche outputs into HOLD_SILENT."""
    doc = _extract_json_dict(raw_output)
    if doc is None:
        return StewardSidecarDecision("HOLD_SILENT", "", "NONE", (), False)
    dec = str(doc.get("decision") or "HOLD_SILENT").strip().upper()
    msg = str(doc.get("message") or "").replace("\u60a8", "你").strip()[:600]
    if dec != "SPEAK" or not msg or _CLICHE_ONLY_RE.fullmatch(msg):
        return StewardSidecarDecision("HOLD_SILENT", "", "NONE", (), True)
    raw_slot = str(doc.get("consumed_meal_slot") or "NONE").strip().upper()
    slot = raw_slot if raw_slot in VALID_MEAL_SLOTS else "NONE"
    return StewardSidecarDecision("SPEAK", msg, slot, _clean_suggestions(doc.get("concrete_suggestions")), True)


__all__ = [
    "STEWARD_SIDECAR_SYSTEM_PROMPT",
    "StewardSidecarDecision",
    "VALID_MEAL_SLOTS",
    "build_steward_sidecar_messages",
    "parse_steward_sidecar_decision",
]
