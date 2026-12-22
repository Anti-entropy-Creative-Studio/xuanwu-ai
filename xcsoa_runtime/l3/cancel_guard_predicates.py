"""Declarative current-turn cancel anchor matcher and operator cancel permission predicate."""
from __future__ import annotations

from functools import lru_cache
import json
from pathlib import Path
from typing import Mapping

IMPERATIVE_CANCEL_ANCHORS: tuple[str, ...] = (
    "取消日程", "取消提醒", "取消该事项", "撤销草稿", "别发提醒了",
    "不要再提醒", "不再提醒", "停止提醒", "删除这个提醒", "取消全部",
    "清空日程", "清空", "清除掉", "清除", "清掉", "全部删除", "取消掉",
    "取消", "撤销", "作废", "删除", "删掉", "关闭", "关掉", "停掉",
    "cancel schedule", "cancel reminder",
)
HISTORICAL_REPORT_MARKERS: tuple[str, ...] = (
    "已经做完", "已完成", "昨天交了", "刚才发过了", "汇报一下", "累死了", "已关闭",
)
_ANCHORS_JSON_PATH = Path(__file__).resolve().parents[2] / "config" / "cancel_intent_anchors_v1.json"


@lru_cache(maxsize=4)
def load_cancel_intent_anchors() -> tuple[tuple[str, ...], tuple[str, ...]]:
    if not _ANCHORS_JSON_PATH.is_file():
        return IMPERATIVE_CANCEL_ANCHORS, HISTORICAL_REPORT_MARKERS
    raw = json.loads(_ANCHORS_JSON_PATH.read_text(encoding="utf-8"))
    imp = tuple(str(x).lower() for x in (raw.get("imperative_cancel_anchors") or IMPERATIVE_CANCEL_ANCHORS))
    hist = tuple(str(x).lower() for x in (raw.get("historical_report_exclusions") or HISTORICAL_REPORT_MARKERS))
    return imp, hist


def can_operator_cancel_record(
    actor_id: str,
    record: Mapping[str, object],
    global_leader_ids: frozenset[str],
) -> bool:
    allowed = {
        str(record.get("creator_id", "")),
        str(record.get("assignee_id", "")),
        str(record.get("owner_id", "")),
    } | set(global_leader_ids)
    allowed.discard("")
    return bool(actor_id) and actor_id in allowed


def has_current_turn_cancel_anchor(user_text: str, has_explicit_cancel_card_action: bool = False) -> bool:
    from xcsoa_runtime.work_lifecycle.turn_intent_fsm import classify_turn_intent

    imp, hist = load_cancel_intent_anchors()
    return classify_turn_intent(
        user_text,
        has_explicit_cancel_card_action=has_explicit_cancel_card_action,
        imperative_anchors=imp,
        historical_markers=hist,
    ).cancel_authorized


def authorize_and_match_cancel_turn(
    user_text: str,
    *,
    actor_id: str = "",
    record: Mapping[str, object] | None = None,
    global_leader_ids: frozenset[str] = frozenset(),
    has_explicit_cancel_card_action: bool = False,
) -> bool:
    from xcsoa_runtime.work_lifecycle.turn_intent_fsm import authorize_and_match_cancel_turn as _auth_cancel

    imp, hist = load_cancel_intent_anchors()
    return _auth_cancel(
        user_text,
        actor_id=actor_id,
        record=record,
        global_leader_ids=global_leader_ids,
        has_explicit_cancel_card_action=has_explicit_cancel_card_action,
        imperative_anchors=imp,
        historical_markers=hist,
    )
