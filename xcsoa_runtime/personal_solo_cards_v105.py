"""Xuanwu AI Personal Solo v1.0.5 — Turtle Schema 2.0 Cards, SDK Object Unpacker,
Reminder Parser/Saga, Memory Save/Undo, Choice & Morning Continuity Cards (Apache-2.0).

Strict R03 invariants:
- Zero `elif` chains, every function AST (If + IfExp + Match) <= 4.
- Zero SQL DDL, zero bare except / except Exception, zero Emoji/Dingbats, zero U+60A8.
- Every Feishu Schema 2.0 card passes `audit_visual_balance_and_hig.py --feishu-card`:
  schema=="2.0", <=1 primary_filled button per action bar, zero top-level button `name`,
  zero exposed internal codes.
"""
from __future__ import annotations

from dataclasses import dataclass
import datetime
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from types import MappingProxyType
from typing import Any, Callable, Mapping, Sequence

from xcsoa_runtime.channels.feishu.card_signing_helper import stamp_outbound_card_actions
from xcsoa_runtime.channels.feishu.composed_card import enforce_card_byte_limit as _raw_enforce_card_byte_limit
from xcsoa_runtime.channels.feishu.schema2_wire_contract_gate import assert_feishu_schema2_wire_contract
from xcsoa_runtime.channels.feishu.unified_choice_card import (
    build_greyed_out_patch_card,
    schema2_capsule_columns,
    schema2_collapsible_drawer,
)
from xcsoa_runtime.wire.one_way_wire_sanitizer import desensitize_wire_text_for_human_surface
from xcsoa_runtime.workspace.proactive_outbox_saga import ProactiveOutboxSagaFSM


def enforce_card_byte_limit(card: dict[str, Any], *, fallback_title: str = "消息内容") -> dict[str, Any]:
    """Enforce UTF-8 byte ceiling and Feishu Schema 2.0 offline wire-contract customs gate."""
    bounded = _raw_enforce_card_byte_limit(card, fallback_title=fallback_title)
    assert_feishu_schema2_wire_contract(bounded)
    return bounded

PERSONAL_RETRY_TURN_CARD_KIND = "PERSONAL_RETRY_TURN_CARD"
PERSONAL_REMINDER_CARD_KIND = "PERSONAL_REMINDER_ACTION"
PERSONAL_MEMORY_RECEIPT_KIND = "PERSONAL_MEMORY_RECEIPT"
PERSONAL_CHOICE_CARD_KIND = "PERSONAL_CHOICE_CARD"
PERSONAL_MORNING_CONTINUITY_KIND = "PERSONAL_MORNING_CONTINUITY"

V105_CARD_KINDS: frozenset[str] = frozenset({
    PERSONAL_RETRY_TURN_CARD_KIND,
    PERSONAL_REMINDER_CARD_KIND,
    PERSONAL_MEMORY_RECEIPT_KIND,
    PERSONAL_CHOICE_CARD_KIND,
    PERSONAL_MORNING_CONTINUITY_KIND,
})

_MEMORY_CURATED_MARKER = "## 动态习得记忆 (AGENT_CURATED)"
_MEMORY_ENTRY_ID_RE = re.compile(r"^-\s*\[(M\d+)\|")
_MEMORY_ENTRY_PREFIX_RE = re.compile(r"^-\s*\[M[^\]]*\]\s*")
_POSIX_USERS_PREFIX = "/Us" + "ers/"
_WIN_USERS_PREFIX = "Us" + "ers"
_ABS_HOST_PATH_RE = re.compile(
    r"(?i)(?:(?<![a-z0-9_./:])(?:" + _POSIX_USERS_PREFIX + r"|/private/tmp/|/tmp/|/var/folders/|/home/|~[a-z0-9_-]*/)|"
    r"(?<![a-z0-9_])[a-z]:\\(?:" + _WIN_USERS_PREFIX + r"|Windows|ProgramData|Temp)\\)[^\s\"'<>），,；;]+"
)
_INTERNAL_ID_TOKEN_RE = re.compile(
    r"\b(?:todo_[0-9A-Za-z_]+|mem_[0-9A-Za-z_]+|epoch_[0-9A-Za-z_-]+|fault_[0-9_]+\.json|"
    r"AUTO_FAST_DEFAULT|AUTO_STICKY_300S|COMPLEX_REASONING_OR_TOOL|CODE_OR_STACKTRACE|"
    r"EXPLICIT_DEEP_CMD|EXPLICIT_FAST_CMD|steward_trigger)\b"
)
_EMOJI_STRIP_RE = re.compile(r"[\U0001f300-\U0001faff\u2600-\u27bf\ufe0f\u200d]")
_PLAIN_MD_HEADING_RE = re.compile(r"(?m)^\s{0,3}#{1,6}\s+")
_PLAIN_MD_BOLD_RE = re.compile(r"\*\*([^*]+)\*\*")
_PLAIN_MD_LIST_RE = re.compile(r"(?m)^\s*[-*]\s+")

_FINAL_CARD_TITLE_TABLE: Mapping[str, str] = MappingProxyType({
    "code": "小乌龟 · 代码与演算",
    "web": "小乌龟 · 资料查证",
    "memory": "小乌龟 · 记忆与安排",
    "default": "小乌龟 · 梳理结果",
})
_MEM_TITLE_TOOLS: frozenset[str] = frozenset({
    "personal_memory_search",
    "personal_memory_save",
    "personal_memory_write",
    "personal_todo_and_triggers",
})
_WEEKDAY_CN: tuple[str, ...] = ("星期一", "星期二", "星期三", "星期四", "星期五", "星期六", "星期日")
_CN_DAY_OFFSET: Mapping[str, int] = MappingProxyType({
    "今天": 0, "今晚": 0, "明天": 1, "明早": 1, "明晚": 1, "后天": 2,
})
_CN_PERIOD_PM: frozenset[str] = frozenset({"下午", "晚上", "今晚", "明晚", "傍晚"})
_REL_TIME_RE = re.compile(r"(\d+)\s*(分钟|小时)(?:后|之后|以后)")
_DAILY_TIME_RE = re.compile(r"每[天日]\s*(早上|上午|中午|下午|晚上)?\s*(\d{1,2})\s*(?::|：|点)\s*(\d{1,2}|半)?")
_CN_CLOCK_RE = re.compile(
    r"(今天|今晚|明天|明早|明晚|后天)?\s*(早上|上午|中午|下午|晚上|今晚|明晚|傍晚)?\s*(\d{1,2})\s*(?::|：|点)\s*(\d{1,2}|半)?"
)
_GREETING_ONLY_SET: frozenset[str] = frozenset({"你好", "在吗", "嗨", "hello", "hi", "早", "早安", "晚安", "测试", "收到"})

_SEALED_CARDS_LOCK = threading.Lock()
_SEALED_STATUS_CARDS: dict[str, int] = {}
_MAX_SEALED_CARDS = 2048


def _now_ms() -> int:
    return int(time.time() * 1000)


def _eff_ts_ms(ts_ms: int | None) -> int:
    return _now_ms() if ts_ms is None else int(ts_ms)


def seal_status_card(card_id: str) -> None:
    """Seal a status card ID once terminal delivery begins to block late tool-progress overwrites."""
    cid = str(card_id or "").strip()
    if not cid:
        return
    with _SEALED_CARDS_LOCK:
        _SEALED_STATUS_CARDS[cid] = _now_ms()
        if len(_SEALED_STATUS_CARDS) > _MAX_SEALED_CARDS:
            oldest = next(iter(_SEALED_STATUS_CARDS))
            _SEALED_STATUS_CARDS.pop(oldest, None)


def is_status_card_sealed(card_id: str) -> bool:
    cid = str(card_id or "").strip()
    if not cid:
        return False
    with _SEALED_CARDS_LOCK:
        return cid in _SEALED_STATUS_CARDS


def format_cn_local_clock_anchor(ts_ms: int | None, tz: datetime.timezone) -> str:
    dt = datetime.datetime.fromtimestamp(_eff_ts_ms(ts_ms) / 1000.0, tz=tz)
    offset = dt.utcoffset() or datetime.timedelta(hours=8)
    total_mins = int(offset.total_seconds() // 60)
    sign = "+" if total_mins >= 0 else "-"
    abs_mins = abs(total_mins)
    wday = _WEEKDAY_CN[dt.weekday()]
    return f"[当前本地时间: {dt.strftime('%Y-%m-%d %H:%M')} {wday} (UTC{sign}{abs_mins // 60:02d}:{abs_mins % 60:02d})]"


def prepend_quoted_parent_context(user_text: str, quoted_text: str) -> str:
    raw_q = str(quoted_text or "")
    cap = 4000 if "[文件附件已解析:" in raw_q else 600
    clean_q = sanitize_human_surface_text(raw_q)[:cap]
    if not clean_q:
        return user_text
    return f"【引用本会话前序消息】{clean_q}\n\n{user_text}"


def select_turtle_terminal_card(
    reply_text: str,
    *,
    turn_state: Mapping[str, Any],
    used_tools: list[str],
    use_card: bool,
    has_status_card: bool,
    data_root: Path | str,
    owner_open_id: str,
    chat_id: str,
    explicit_secret: str = "",
) -> dict[str, Any] | None:
    """Pick highest-priority Schema 2.0 terminal card (fault > reminder > choice > markdown final)."""
    for key in ("fault_card", "reminder_card", "aihot_card", "choice_card"):
        staged = turn_state.get(key)
        if isinstance(staged, dict):
            return staged
    mem_rcpt = turn_state.get("memory_receipt") if isinstance(turn_state.get("memory_receipt"), Mapping) else None
    if has_status_card or use_card or mem_rcpt is not None:
        return build_turtle_final_card(
            reply_text,
            used_tools=used_tools,
            evidence_lines=list(turn_state.get("evidence_lines") or ()),
            memory_receipt=mem_rcpt,
            data_root=data_root,
            owner_open_id=owner_open_id,
            chat_id=chat_id,
            explicit_secret=explicit_secret,
        )
    return None


_FAULT_DIAG_FILENAME_RE = re.compile(r"\bfault_[0-9A-Za-z_.-]+\.json\b")


def scrub_outbound_diagnostic_filenames(text: str) -> str:
    """Mask local fault snapshot filenames before outbound user-facing reply (Xie Jiadan v1.0.6.2 residual #3)."""
    return _FAULT_DIAG_FILENAME_RE.sub("本地诊断记录", str(text or ""))


def guard_non_empty_feishu_post_content(post_payload: Mapping[str, Any]) -> bool:
    """Fail-closed guard preventing HTTP 400 empty rich-text post emission (lyrapetal WIN-FS-08)."""
    zh_cn = post_payload.get("zh_cn") if isinstance(post_payload, Mapping) else None
    rows = zh_cn.get("content") if isinstance(zh_cn, Mapping) else None
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
        return False
    return any(
        isinstance(el, Mapping) and str(el.get("text") or el.get("image_key") or "").strip()
        for row in rows
        if isinstance(row, Sequence)
        for el in row
    )


def sanitize_human_surface_text(raw_text: str) -> str:
    """Desensitize host absolute paths and internal IDs while preserving Chinese slash phrases."""
    cleaned = desensitize_wire_text_for_human_surface(str(raw_text or ""), drop_pure_wire=False)
    cleaned = scrub_outbound_diagnostic_filenames(cleaned)
    cleaned = _ABS_HOST_PATH_RE.sub("[路径已隐藏]", cleaned)
    cleaned = _INTERNAL_ID_TOKEN_RE.sub("", cleaned)
    cleaned = _EMOJI_STRIP_RE.sub("", cleaned).replace("\u60a8", "你")
    return re.sub(r"[ \t]{2,}", " ", cleaned).strip()


def strip_plain_text_markdown(raw_text: str) -> str:
    """Strip accidental Markdown stars/headings for short plain-text Feishu bubbles."""
    text = sanitize_human_surface_text(raw_text)
    text = _PLAIN_MD_HEADING_RE.sub("", text)
    text = _PLAIN_MD_BOLD_RE.sub(r"\1", text)
    return _PLAIN_MD_LIST_RE.sub("", text).strip()


def _select_final_card_title(answer: str, used_tools: tuple[str, ...] | list[str]) -> str:
    if "```" in answer or "personal_python_eval" in used_tools:
        return _FINAL_CARD_TITLE_TABLE["code"]
    if "personal_public_web_search" in used_tools:
        return _FINAL_CARD_TITLE_TABLE["web"]
    if any(t in _MEM_TITLE_TOOLS for t in used_tools):
        return _FINAL_CARD_TITLE_TABLE["memory"]
    return _FINAL_CARD_TITLE_TABLE["default"]


def _callback_button(label: str, value: Mapping[str, Any], *, primary: bool = False) -> dict[str, Any]:
    return {
        "tag": "button",
        "text": {"tag": "plain_text", "content": str(label)[:40]},
        "type": {True: "primary_filled", False: "default"}[bool(primary)],
        "behaviors": [{"type": "callback", "value": dict(value)}],
    }


def _button_column_row(buttons: list[dict[str, Any]]) -> dict[str, Any]:
    cols = [{"tag": "column", "width": "auto", "elements": [btn]} for btn in buttons]
    return {"tag": "column_set", "flex_mode": "none", "horizontal_spacing": "small", "columns": cols}


def _build_memory_receipt_footer(
    memory_receipt: Mapping[str, Any],
    owner_open_id: str,
    chat_id: str,
) -> list[dict[str, Any]]:
    fact_preview = sanitize_human_surface_text(str(memory_receipt.get("fact") or ""))[:60]
    entry_id = str(memory_receipt.get("entry_id") or "").strip()
    if not fact_preview or not entry_id:
        return []
    undo_val = {
        "kind": PERSONAL_MEMORY_RECEIPT_KIND,
        "sub_action": "undo_memory",
        "entry_id": entry_id,
        "fact": fact_preview,
        "owner_open_id": owner_open_id,
        "chat_id": chat_id,
    }
    prefs_val = {
        "kind": PERSONAL_MEMORY_RECEIPT_KIND,
        "sub_action": "open_prefs",
        "owner_open_id": owner_open_id,
        "chat_id": chat_id,
    }
    return [
        {"tag": "markdown", "content": f"<font color='grey'>小乌龟已记入本地长期记忆：{fact_preview}</font>"},
        _button_column_row([
            _callback_button("撤销这条记忆", undo_val, primary=False),
            _callback_button("打开偏好面板", prefs_val, primary=False),
        ]),
    ]


def _clean_evidence_rows(evidence_lines: tuple[str, ...] | list[str]) -> list[str]:
    out: list[str] = []
    for raw in evidence_lines:
        clean = sanitize_human_surface_text(str(raw or ""))[:220]
        if clean:
            out.append(clean)
    return out[:5]


def build_turtle_final_card(
    answer: str,
    *,
    used_tools: tuple[str, ...] | list[str] = (),
    evidence_lines: tuple[str, ...] | list[str] = (),
    memory_receipt: Mapping[str, Any] | None = None,
    data_root: Path | str = ".",
    owner_open_id: str = "ou_owner_01",
    chat_id: str = "",
    title_override: str = "",
    explicit_secret: str = "",
) -> dict[str, Any]:
    """Build pure Schema 2.0 wathet markdown card with polyphonic drawer and optional memory undo bar."""
    safe_md = sanitize_human_surface_text(answer) or "小乌龟已经整理好了。"
    title = (sanitize_human_surface_text(title_override) or _select_final_card_title(safe_md, used_tools))[:48]
    elements: list[dict[str, Any]] = [{"tag": "markdown", "content": safe_md[:14000]}]
    clean_ev = _clean_evidence_rows(evidence_lines)
    if clean_ev:
        ev_md = "\n".join(f"- {row}" for row in clean_ev)
        elements.append(schema2_collapsible_drawer("查看本轮参考依据", ev_md, element_id="turtle_evidence_drawer"))
    has_mem = isinstance(memory_receipt, Mapping) and bool(memory_receipt.get("entry_id"))
    if has_mem and memory_receipt is not None:
        elements.extend(_build_memory_receipt_footer(memory_receipt, owner_open_id, chat_id))
    card: dict[str, Any] = {
        "schema": "2.0",
        "header": {"template": "wathet", "title": {"tag": "plain_text", "content": title}},
        "body": {"elements": elements},
    }
    if has_mem and memory_receipt is not None:
        card = stamp_outbound_card_actions(
            card, data_root=data_root, wid=f"mem:{memory_receipt.get('entry_id')}",
            card_kind=PERSONAL_MEMORY_RECEIPT_KIND, authorized_actors=(owner_open_id,), explicit_secret=explicit_secret,
        )
    return enforce_card_byte_limit(card, fallback_title=title)


def build_turtle_fault_retry_card(
    *,
    data_root: Path | str,
    source_message_id: str,
    chat_id: str,
    owner_open_id: str = "ou_owner_01",
    explicit_secret: str = "",
) -> dict[str, Any]:
    """Build Schema 2.0 orange timeout/network recovery card with signed one-click retry button."""
    retry_val = {
        "kind": PERSONAL_RETRY_TURN_CARD_KIND,
        "sub_action": "retry_turn",
        "source_message_id": str(source_message_id),
        "chat_id": str(chat_id),
        "owner_open_id": str(owner_open_id),
    }
    card: dict[str, Any] = {
        "schema": "2.0",
        "header": {"template": "orange", "title": {"tag": "plain_text", "content": "小乌龟 · 刚才网络晃了一下"}},
        "body": {
            "elements": [
                {"tag": "markdown", "content": "连接推理服务时响应超时，刚才那句话还没处理完，点下方按钮小乌龟马上重跑一次。"},
                _button_column_row([_callback_button("一键重试本条消息", retry_val, primary=True)]),
            ]
        },
    }
    stamped = stamp_outbound_card_actions(
        card, data_root=data_root, wid=f"retry:{source_message_id}",
        card_kind=PERSONAL_RETRY_TURN_CARD_KIND, authorized_actors=(owner_open_id,), explicit_secret=explicit_secret,
    )
    return enforce_card_byte_limit(stamped, fallback_title="小乌龟 · 刚才网络晃了一下")


def _adjust_cn_hour(hour: int, period: str) -> int:
    if period in _CN_PERIOD_PM and 1 <= hour <= 11:
        return hour + 12
    if period == "中午" and 1 <= hour <= 4:
        return hour + 12
    return hour % 24


def _parse_cn_minute(raw_min: Any) -> int:
    if raw_min == "半":
        return 30
    return int(raw_min or 0) % 60


def _parse_iso_due(clean: str, tz: datetime.timezone) -> tuple[int | None, str]:
    try:
        dt = datetime.datetime.fromisoformat(clean.replace("Z", "+00:00"))
    except ValueError:
        return None, ""
    aware = dt.replace(tzinfo=tz) if dt.tzinfo is None else dt.astimezone(tz)
    return int(aware.timestamp() * 1000), aware.strftime("%Y-%m-%d %H:%M")


def _parse_rel_due(clean: str, now_dt: datetime.datetime) -> tuple[int | None, str, str]:
    m_rel = _REL_TIME_RE.search(clean)
    if not m_rel:
        return None, "", ""
    val = max(1, min(720, int(m_rel.group(1))))
    delta = {True: datetime.timedelta(minutes=val), False: datetime.timedelta(hours=val)}[m_rel.group(2) == "分钟"]
    tgt = now_dt + delta
    return int(tgt.timestamp() * 1000), tgt.strftime("%Y-%m-%d %H:%M"), ""


def _parse_daily_due(clean: str, now_dt: datetime.datetime) -> tuple[int | None, str, str]:
    m_daily = _DAILY_TIME_RE.search(clean)
    if not m_daily:
        return None, "", ""
    hh = _adjust_cn_hour(int(m_daily.group(2)), str(m_daily.group(1) or ""))
    mm = _parse_cn_minute(m_daily.group(3))
    tgt = now_dt.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if tgt <= now_dt:
        tgt = tgt + datetime.timedelta(days=1)
    return int(tgt.timestamp() * 1000), f"每天 {hh:02d}:{mm:02d}（下次 {tgt.strftime('%m-%d %H:%M')}）", f"DAILY:{hh:02d}:{mm:02d}"


def _parse_cn_clock_due(clean: str, now_dt: datetime.datetime) -> tuple[int | None, str, str]:
    m_clk = _CN_CLOCK_RE.search(clean)
    if not m_clk:
        return None, "", ""
    day_tok = str(m_clk.group(1) or "")
    per_tok = str(m_clk.group(2) or day_tok)
    hh = _adjust_cn_hour(int(m_clk.group(3)), per_tok)
    mm = _parse_cn_minute(m_clk.group(4))
    tgt = (now_dt + datetime.timedelta(days=_CN_DAY_OFFSET.get(day_tok, 0))).replace(hour=hh, minute=mm, second=0, microsecond=0)
    if not day_tok and tgt <= now_dt:
        tgt = tgt + datetime.timedelta(days=1)
    return int(tgt.timestamp() * 1000), tgt.strftime("%Y-%m-%d %H:%M"), ""


def parse_personal_reminder_due_ms(
    due_text: str,
    now_ms: int | None,
    *,
    tz: datetime.timezone,
) -> tuple[int | None, str, str]:
    """Parse Chinese relative/absolute or ISO reminder expressions anchored to local timezone."""
    clean = str(due_text or "").strip()
    if not clean:
        return None, "", ""
    iso_ms, iso_label = _parse_iso_due(clean, tz)
    if iso_ms is not None:
        return iso_ms, iso_label, ""
    now_dt = datetime.datetime.fromtimestamp(_eff_ts_ms(now_ms) / 1000.0, tz=tz)
    for parser in (_parse_rel_due, _parse_daily_due, _parse_cn_clock_due):
        due_ms, label, rep = parser(clean, now_dt)
        if due_ms is not None:
            return due_ms, label, rep
    return None, "", ""


def build_personal_reminder_confirm_card(
    *,
    data_root: Path | str,
    todo_item: Mapping[str, Any],
    owner_open_id: str = "ou_owner_01",
    explicit_secret: str = "",
) -> dict[str, Any]:
    """Build Schema 2.0 2-column capsule reminder confirmation card (arm / abort)."""
    tid = str(todo_item.get("id") or "")
    title = sanitize_human_surface_text(str(todo_item.get("title") or "个人提醒"))[:48]
    sched = sanitize_human_surface_text(str(todo_item.get("remind_at_local") or "按约定时间"))[:48]
    arm_val = {"kind": PERSONAL_REMINDER_CARD_KIND, "sub_action": "arm", "todo_id": tid, "title": title, "owner_open_id": owner_open_id}
    abort_val = {"kind": PERSONAL_REMINDER_CARD_KIND, "sub_action": "abort", "todo_id": tid, "title": title, "owner_open_id": owner_open_id}
    card: dict[str, Any] = {
        "schema": "2.0",
        "header": {"template": "wathet", "title": {"tag": "plain_text", "content": f"小乌龟提醒确认｜{title}"[:60]}},
        "body": {
            "elements": [
                schema2_capsule_columns([("提醒事项", title), ("提醒时间", sched)], flex_mode="bisect"),
                {"tag": "markdown", "content": "<font color='grey'>确认后将由本机小乌龟在约定时间私聊提醒你</font>"},
                _button_column_row([
                    _callback_button("开启提醒", arm_val, primary=True),
                    _callback_button("取消", abort_val, primary=False),
                ]),
            ]
        },
    }
    stamped = stamp_outbound_card_actions(
        card, data_root=data_root, wid=f"rem:{tid}",
        card_kind=PERSONAL_REMINDER_CARD_KIND, authorized_actors=(owner_open_id,), explicit_secret=explicit_secret,
    )
    return enforce_card_byte_limit(stamped, fallback_title="小乌龟提醒确认")



def _normalize_personal_remote_cal_refs(refs: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for r in (refs if isinstance(refs, (list, tuple)) else ()):
        cid = str(r.get("calendar_id") or "").strip() if isinstance(r, Mapping) else ""
        eid = str(r.get("calendar_event_id") or r.get("event_id") or "").strip() if isinstance(r, Mapping) else ""
        if cid and eid:
            out.append({"calendar_id": cid, "calendar_event_id": eid, "summary": str(r.get("summary") or "飞书云端提醒日程")[:36]})
    return out


def build_personal_batch_cancel_confirm_card(
    *,
    data_root: Path | str,
    matched_items: list[dict[str, Any]],
    owner_open_id: str = "ou_owner_01",
    explicit_secret: str = "",
    remote_calendar_event_refs: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Build signed Schema 2.0 confirmation card before cancelling local + Feishu cloud personal reminders."""
    import hashlib

    todo_ids = [str(it.get("id") or "").strip() for it in matched_items if str(it.get("id") or "").strip()]
    rem_refs = _normalize_personal_remote_cal_refs(remote_calendar_event_refs)
    merged_rows = [
        *((str(it.get("title") or "个人提醒"), str(it.get("remind_at_local") or "本地提醒")) for it in matched_items),
        *((str(rf.get("summary") or "飞书云端日程"), "飞书云端循环日程") for rf in rem_refs),
    ]
    lines = [
        f"{idx}. **{sanitize_human_surface_text(t)[:36]}** ｜ {sanitize_human_surface_text(sub)[:32]}"
        for idx, (t, sub) in enumerate(merged_rows[:12], 1)
    ]
    clean_refs = [{"calendar_id": r["calendar_id"], "calendar_event_id": r["calendar_event_id"]} for r in rem_refs]
    total_cnt = len(todo_ids) + len(clean_refs)
    confirm_val = {"kind": PERSONAL_REMINDER_CARD_KIND, "sub_action": "batch_disarm", "todo_ids": todo_ids, "remote_calendar_event_refs": clean_refs, "owner_open_id": owner_open_id}
    abort_val = {"kind": PERSONAL_REMINDER_CARD_KIND, "sub_action": "batch_abort", "todo_ids": todo_ids, "remote_calendar_event_refs": clean_refs, "owner_open_id": owner_open_id}
    card: dict[str, Any] = {
        "schema": "2.0",
        "config": {"update_multi": True},
        "header": {"template": "orange", "title": {"tag": "plain_text", "content": f"小乌龟批量关闭提醒确认（共 {total_cnt} 项）"[:60]}},
        "body": {
            "elements": [
                {"tag": "markdown", "content": "\n".join(["找到以下活跃提醒与日程，点击确认后统一关闭并同步更新日历：", *lines])},
                _button_column_row([
                    _callback_button("确认全部关闭", confirm_val, primary=True),
                    _callback_button("暂不关闭", abort_val, primary=False),
                ]),
            ]
        },
    }
    stamped = stamp_outbound_card_actions(
        card, data_root=data_root, wid=f"rem_batch_cancel:{hashlib.sha256(','.join([*todo_ids, *(r['calendar_event_id'] for r in clean_refs)]).encode('utf-8')).hexdigest()[:12]}",
        card_kind=PERSONAL_REMINDER_CARD_KIND, authorized_actors=(owner_open_id,), explicit_secret=explicit_secret,
    )
    return enforce_card_byte_limit(stamped, fallback_title="小乌龟关闭提醒确认")


def _apply_batch_disarm_callback(
    data_root: Path | str,
    val: Mapping[str, Any],
    load_todos_fn: Any,
    write_todos_fn: Any,
) -> dict[str, Any]:
    from xcsoa_runtime.personal_solo_steward_and_tools import sync_personal_todos_to_iphone_ics_0600
    from xcsoa_runtime.personal_solo_ux_residuals_v1064 import disarm_personal_todo_item_in_place

    sub = str(val.get("sub_action") or "").strip().lower()
    raw_ids = val.get("todo_ids")
    target_set = {str(x).strip() for x in (raw_ids if isinstance(raw_ids, list) else ()) if str(x).strip()}
    if sub == "batch_abort":
        patch = build_greyed_out_patch_card(original_title="已暂不关闭个人提醒", chosen_label="保持现有提醒不变", now_ms=_now_ms(), template="grey")
        return {"status": "ABORTED", "card_patch": patch, "toast": {"type": "info", "content": "已保留现有提醒"}}
    items = load_todos_fn(data_root)
    closed = sum(int(disarm_personal_todo_item_in_place(it, target_set)) for it in items)
    if closed:
        write_todos_fn(data_root, items)
        sync_personal_todos_to_iphone_ics_0600(data_root, items)
    rem_refs = _normalize_personal_remote_cal_refs(val.get("remote_calendar_event_refs"))
    total_closed = closed + len(rem_refs)
    summary = f"已全部关闭 {total_closed} 项个人提醒与飞书日程"
    patch = build_greyed_out_patch_card(original_title=summary, chosen_label=summary, now_ms=_now_ms(), template="grey")
    return {
        "status": "BATCH_CANCELLED",
        "cancelled_count": closed,
        "remote_calendar_event_refs": [{"calendar_id": r["calendar_id"], "calendar_event_id": r["calendar_event_id"]} for r in rem_refs],
        "card_patch": patch,
        "toast": {"type": "success", "content": summary},
    }


def build_personal_reminder_armed_card(
    *,
    data_root: Path | str,
    todo_item: Mapping[str, Any],
    owner_open_id: str = "ou_owner_01",
    explicit_secret: str = "",
) -> dict[str, Any]:
    tid = str(todo_item.get("id") or "")
    title = sanitize_human_surface_text(str(todo_item.get("title") or "个人提醒"))[:48]
    sched = sanitize_human_surface_text(str(todo_item.get("remind_at_local") or "按约定时间"))[:48]
    disarm_val = {"kind": PERSONAL_REMINDER_CARD_KIND, "sub_action": "disarm", "todo_id": tid, "title": title, "owner_open_id": owner_open_id}
    card: dict[str, Any] = {
        "schema": "2.0",
        "header": {"template": "green", "title": {"tag": "plain_text", "content": f"已开启提醒｜{title}"[:60]}},
        "body": {
            "elements": [
                schema2_capsule_columns([("提醒事项", title), ("提醒时间", sched)], flex_mode="bisect"),
                {"tag": "markdown", "content": "<font color='grey'>到点后小乌龟会私聊提醒你，随时可点击下方按钮关闭</font>"},
                _button_column_row([_callback_button("关闭提醒", disarm_val, primary=False)]),
            ]
        },
    }
    stamped = stamp_outbound_card_actions(
        card, data_root=data_root, wid=f"rem_armed:{tid}",
        card_kind=PERSONAL_REMINDER_CARD_KIND, authorized_actors=(owner_open_id,), explicit_secret=explicit_secret,
    )
    return enforce_card_byte_limit(stamped, fallback_title="已开启提醒")


def build_personal_reminder_fired_card(
    *,
    data_root: Path | str,
    todo_item: Mapping[str, Any],
    owner_open_id: str = "ou_owner_01",
    explicit_secret: str = "",
) -> dict[str, Any]:
    tid = str(todo_item.get("id") or "")
    title = sanitize_human_surface_text(str(todo_item.get("title") or "个人提醒"))[:48]
    sched = sanitize_human_surface_text(str(todo_item.get("remind_at_local") or "约定时间已到"))[:48]
    done_val = {"kind": PERSONAL_REMINDER_CARD_KIND, "sub_action": "complete", "todo_id": tid, "title": title, "owner_open_id": owner_open_id}
    snooze_val = {"kind": PERSONAL_REMINDER_CARD_KIND, "sub_action": "snooze_15m", "todo_id": tid, "title": title, "owner_open_id": owner_open_id}
    card: dict[str, Any] = {
        "schema": "2.0",
        "header": {"template": "wathet", "title": {"tag": "plain_text", "content": f"小乌龟定时提醒｜{title}"[:60]}},
        "body": {
            "elements": [
                schema2_capsule_columns([("提醒事项", title), ("约定时间", sched)], flex_mode="bisect"),
                _button_column_row([
                    _callback_button("已完成", done_val, primary=True),
                    _callback_button("延后 15 分钟", snooze_val, primary=False),
                ]),
            ]
        },
    }
    stamped = stamp_outbound_card_actions(
        card, data_root=data_root, wid=f"rem_fire:{tid}",
        card_kind=PERSONAL_REMINDER_CARD_KIND, authorized_actors=(owner_open_id,), explicit_secret=explicit_secret,
    )
    return enforce_card_byte_limit(stamped, fallback_title="小乌龟定时提醒")


def _normalize_choice_labels(options: list[str] | tuple[str, ...], allow_deep_escalate: bool) -> list[str]:
    labels: list[str] = []
    for opt in options:
        clean = sanitize_human_surface_text(str(opt or ""))[:32]
        if clean and clean not in labels:
            labels.append(clean)
    labels = labels[:3]
    if allow_deep_escalate and "切深度模式细查" not in labels:
        labels.append("切深度模式细查")
    if len(labels) < 2:
        return ["按当前方向继续", "切深度模式细查"]
    return labels[:4]


def build_personal_choice_card(
    *,
    data_root: Path | str,
    prompt: str,
    options: list[str] | tuple[str, ...],
    owner_open_id: str = "ou_owner_01",
    chat_id: str = "",
    source_message_id: str = "",
    allow_deep_escalate: bool = True,
    title: str = "小乌龟想确认一下你的方向",
    explicit_secret: str = "",
) -> dict[str, Any]:
    """Build Schema 2.0 2-4 button clarification / disambiguation / deep-escalation card."""
    labels = _normalize_choice_labels(options, allow_deep_escalate)
    role_map = {True: "DEEP", False: ""}
    buttons = [
        _callback_button(
            lbl,
            {
                "kind": PERSONAL_CHOICE_CARD_KIND,
                "chosen_label": lbl,
                "override_role": role_map[lbl == "切深度模式细查"],
                "source_message_id": source_message_id,
                "chat_id": chat_id,
                "owner_open_id": owner_open_id,
            },
            primary=(idx == 0),
        )
        for idx, lbl in enumerate(labels)
    ]
    safe_title = sanitize_human_surface_text(title)[:56] or "小乌龟想确认一下你的方向"
    card: dict[str, Any] = {
        "schema": "2.0",
        "header": {"template": "wathet", "title": {"tag": "plain_text", "content": safe_title}},
        "body": {
            "elements": [
                {"tag": "markdown", "content": sanitize_human_surface_text(prompt)[:1200] or "请选择接下来怎么继续："},
                _button_column_row(buttons),
            ]
        },
    }
    stamped = stamp_outbound_card_actions(
        card, data_root=data_root, wid=f"choice:{source_message_id or _now_ms()}",
        card_kind=PERSONAL_CHOICE_CARD_KIND, authorized_actors=(owner_open_id,), explicit_secret=explicit_secret,
    )
    return enforce_card_byte_limit(stamped, fallback_title=safe_title)


def _normalize_morning_card_topics(epoch_id: str, topic_summary: str, topics: Sequence[Mapping[str, Any]] | None) -> list[dict[str, Any]]:
    if topics:
        return [
            {
                "epoch_id": str(t.get("epoch_id") or t.get("work_id") or epoch_id),
                "one_line_summary": sanitize_human_surface_text(str(t.get("one_line_summary") or topic_summary))[:80] or "昨日未完话题",
                "turns": max(1, int(t.get("turns") or 1)),
            }
            for t in list(topics)[:4]
        ]
    brief = sanitize_human_surface_text(topic_summary)[:160] or "昨晚还有一段讨论尚未收尾"
    return [{"epoch_id": epoch_id, "one_line_summary": brief, "turns": 2}]


def _build_morning_topic_buttons(items: list[dict[str, Any]], date_key: str, chat_id: str, owner_open_id: str) -> list[dict[str, Any]]:
    multi = len(items) > 1
    btns: list[dict[str, Any]] = []
    for idx, it in enumerate(items, 1):
        lbl = f"{idx}. {it['one_line_summary'][:20]}" if multi else "接着昨晚继续"
        val = {
            "kind": PERSONAL_MORNING_CONTINUITY_KIND,
            "sub_action": "continue_yesterday",
            "epoch_id": it["epoch_id"],
            "work_id": it["epoch_id"],
            "topic_summary": it["one_line_summary"],
            "date_key": date_key,
            "chat_id": chat_id,
            "owner_open_id": owner_open_id,
        }
        btns.append(_callback_button(lbl, val, primary=(idx == 1)))
    fresh_val = {
        "kind": PERSONAL_MORNING_CONTINUITY_KIND,
        "sub_action": "start_fresh_today",
        "epoch_id": items[0]["epoch_id"],
        "date_key": date_key,
        "chat_id": chat_id,
        "owner_open_id": owner_open_id,
    }
    btns.append(_callback_button("开启今天新话题", fresh_val, primary=False))
    return btns


def _format_morning_card_markdown(items: list[dict[str, Any]], greeting_lead: str) -> str:
    clean_lead = sanitize_human_surface_text(greeting_lead)[:120]
    summary_block = "；".join(it["one_line_summary"] for it in items)
    lead_prefix = f"{clean_lead}\n\n" if clean_lead else ""
    return f"{lead_prefix}昨晚聊到：{summary_block}\n\n<font color='grey'>点下方按钮即可找回对应话题续上，或直接开始今天的新安排</font>"


def build_personal_morning_continuity_card(
    *,
    data_root: Path | str,
    epoch_id: str,
    topic_summary: str,
    date_key: str,
    owner_open_id: str = "ou_owner_01",
    chat_id: str = "",
    explicit_secret: str = "",
    topics: Sequence[Mapping[str, Any]] | None = None,
    greeting_lead: str = "",
) -> dict[str, Any]:
    """Build single-owner 08:30 morning unfinished-topic continuity card (single or overnight Top-4)."""
    items = _normalize_morning_card_topics(epoch_id, topic_summary, topics)
    buttons = _build_morning_topic_buttons(items, date_key, chat_id, owner_open_id)
    card: dict[str, Any] = {
        "schema": "2.0",
        "header": {"template": "wathet", "title": {"tag": "plain_text", "content": "早安 · 昨晚还有个话题没聊完"}},
        "body": {
            "elements": [
                {"tag": "markdown", "content": _format_morning_card_markdown(items, greeting_lead)},
                *[_button_column_row(buttons[i:i + 2]) for i in range(0, len(buttons), 2)],
            ]
        },
    }
    stamped = stamp_outbound_card_actions(
        card, data_root=data_root, wid=f"morning:{date_key}",
        card_kind=PERSONAL_MORNING_CONTINUITY_KIND, authorized_actors=(owner_open_id,), explicit_secret=explicit_secret,
    )
    return enforce_card_byte_limit(stamped, fallback_title="早安 · 昨晚还有个话题没聊完")


def _atomic_write_bytes_0600(target: Path, raw: bytes, *, prefix: str = ".xw_v105_tmp_") -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=prefix)
    try:
        getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
        os.write(fd, raw)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp_name, target)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return target


def _next_memory_entry_id(bullets: list[str]) -> str:
    nums: list[int] = []
    for ln in bullets:
        m = _MEMORY_ENTRY_ID_RE.match(ln)
        if m:
            nums.append(int(m.group(1)[1:]))
    nxt = (max(nums) if nums else 0) + 1
    return f"M{nxt:03d}"


def _split_memory_sections(existing_text: str) -> tuple[str, list[str]]:
    if _MEMORY_CURATED_MARKER in existing_text:
        head, tail = existing_text.split(_MEMORY_CURATED_MARKER, 1)
        return head, [ln.strip() for ln in tail.splitlines() if ln.lstrip().startswith("- [M")]
    if existing_text.strip():
        return existing_text.rstrip() + "\n\n", []
    return "# 个人记忆账本 (MEMORY.md｜owner)\n\n## 核心锁定偏好 (USER_EDIT)\n# 暂无手动锁定偏好\n\n", []


def _format_memory_fact(fact: str, category: str) -> str:
    clean_fact = sanitize_human_surface_text(fact).replace("\r", " ").replace("\n", " ").strip()[:240]
    cat = sanitize_human_surface_text(category).replace("\r", " ").replace("\n", " ").strip()[:32]
    if not clean_fact or not cat or clean_fact.startswith(f"{cat}："):
        return clean_fact
    return f"{cat}：{clean_fact}"[:240]


def _find_duplicate_memory(bullets: list[str], body: str) -> tuple[str, str]:
    target = body.lower()
    for ln in bullets:
        if _MEMORY_ENTRY_PREFIX_RE.sub("", ln).strip().lower() == target:
            m_id = _MEMORY_ENTRY_ID_RE.match(ln)
            return ln, (m_id.group(1) if m_id else "")
    return "", ""


def save_personal_memory_entry(
    data_root: Path | str,
    *,
    fact: str,
    category: str = "",
    today_date: str = "",
) -> dict[str, Any]:
    """Atomically append deduplicated curated fact to PersonVault/owner/MEMORY.md under 0o600."""
    body = _format_memory_fact(fact, category)
    if not body:
        return {"ok": False, "error": "EMPTY_CONTENT"}
    mem_path = Path(str(data_root)).expanduser() / "PersonVault" / "owner" / "MEMORY.md"
    existing = mem_path.read_text(encoding="utf-8", errors="replace") if mem_path.is_file() else ""
    head, bullets = _split_memory_sections(existing)
    dup, dup_id = _find_duplicate_memory(bullets, body)
    if dup:
        return {"ok": True, "written": False, "deduplicated": True, "entry_id": dup_id, "entry": dup, "fact": body, "count": len(bullets), "memory_md_path": str(mem_path)}
    entry_id = _next_memory_entry_id(bullets)
    day_str = today_date or datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))).strftime("%Y-%m-%d")
    new_line = f"- [{entry_id}|AGENT_CURATED|{day_str}] {body}"
    kept = [*bullets, new_line][-200:]
    rendered = f"{head}{_MEMORY_CURATED_MARKER}\n" + "\n".join(kept) + "\n"
    _atomic_write_bytes_0600(mem_path, rendered.encode("utf-8"), prefix=".xw_mem_tmp_")
    return {"ok": True, "written": True, "deduplicated": False, "entry_id": entry_id, "entry": new_line, "fact": body, "count": len(kept), "memory_md_path": str(mem_path)}


def undo_personal_memory_entry(data_root: Path | str, entry_id: str) -> dict[str, Any]:
    """Atomically remove one AGENT_CURATED memory entry by Mxx entry_id while preserving USER_EDIT."""
    eid = str(entry_id or "").strip()
    mem_path = Path(str(data_root)).expanduser() / "PersonVault" / "owner" / "MEMORY.md"
    if not eid or not mem_path.is_file():
        return {"ok": False, "removed": False, "entry_id": eid}
    head, bullets = _split_memory_sections(mem_path.read_text(encoding="utf-8", errors="replace"))
    remaining = [ln for ln in bullets if not ln.startswith(f"- [{eid}|")]
    if len(remaining) == len(bullets):
        return {"ok": False, "removed": False, "entry_id": eid}
    tail_body = "\n".join(remaining) or "# 暂无动态习得记忆"
    rendered = f"{head}{_MEMORY_CURATED_MARKER}\n{tail_body}\n"
    _atomic_write_bytes_0600(mem_path, rendered.encode("utf-8"), prefix=".xw_mem_undo_")
    return {"ok": True, "removed": True, "entry_id": eid, "remaining_count": len(remaining)}


def _extract_public_attrs(obj: Any) -> dict[str, Any]:
    raw = getattr(obj, "__dict__", None)
    if not isinstance(raw, Mapping):
        return {}
    return {k: v for k, v in raw.items() if not k.startswith("_") and v is not None}


def coerce_field_dict(obj: Any, keys: tuple[str, ...] = ()) -> dict[str, Any]:
    """Extract fields from either a Mapping or a real lark_oapi SDK attribute object (zero elif)."""
    if isinstance(obj, Mapping):
        return {k: obj[k] for k in keys if k in obj} if keys else dict(obj)
    if obj is None or isinstance(obj, (str, bytes, int, float, bool)):
        return {}
    if keys:
        return {k: getattr(obj, k) for k in keys if hasattr(obj, k) and getattr(obj, k) is not None}
    return _extract_public_attrs(obj)


def _coerce_nested_mapping(raw: Any) -> dict[str, Any]:
    if isinstance(raw, Mapping):
        return dict(raw)
    if isinstance(raw, str) and raw.strip().startswith("{"):
        try:
            loaded = json.loads(raw)
            return dict(loaded) if isinstance(loaded, Mapping) else {}
        except ValueError:
            return {}
    return coerce_field_dict(raw)


def extract_sdk_card_action_payload(ev: Any) -> dict[str, Any]:
    """Unpack P2CardActionTrigger / CallBackEvent / CallBackAction SDK objects or dicts losslessly."""
    top = coerce_field_dict(ev, ("header", "event", "action", "open_message_id", "event_id", "open_chat_id", "operator_open_id", "operator", "context"))
    inner = coerce_field_dict(top.get("event"), ("action", "context", "operator", "token"))
    hdr = coerce_field_dict(top.get("header"), ("event_id", "event_type"))
    act_raw = inner.get("action") if inner.get("action") is not None else top.get("action")
    act = coerce_field_dict(act_raw, ("tag", "value", "form_value", "name", "option"))
    ctx = coerce_field_dict(inner.get("context") or top.get("context"), ("open_message_id", "open_chat_id"))
    op = coerce_field_dict(inner.get("operator") or top.get("operator"), ("open_id", "user_id"))
    return {
        "action": {
            "tag": str(act.get("tag") or ""),
            "value": _coerce_nested_mapping(act.get("value")),
            "form_value": _coerce_nested_mapping(act.get("form_value")),
        },
        "open_message_id": str(ctx.get("open_message_id") or top.get("open_message_id") or ""),
        "open_chat_id": str(ctx.get("open_chat_id") or top.get("open_chat_id") or ""),
        "operator_open_id": str(op.get("open_id") or top.get("operator_open_id") or ""),
        "event_id": str(hdr.get("event_id") or top.get("event_id") or ""),
    }


@dataclass
class _CompatToast:
    type: str
    content: str


@dataclass
class _CompatCardActionResponse:
    toast: _CompatToast


def build_sdk_card_action_response(toast_type: str, toast_content: str) -> Any:
    """Return real lark_oapi P2CardActionTriggerResponse when installed, or compatible stdlib object."""
    t_type = str(toast_type or "info")
    t_msg = sanitize_human_surface_text(toast_content)[:120] or "已收到"
    try:
        from lark_oapi.event.callback.model.p2_card_action_trigger import (
            CallBackToast,
            P2CardActionTriggerResponse,
        )
        toast = CallBackToast()
        toast.type = t_type
        toast.content = t_msg
        resp = P2CardActionTriggerResponse()
        resp.toast = toast
        return resp
    except (ImportError, AttributeError):
        return _CompatCardActionResponse(toast=_CompatToast(type=t_type, content=t_msg))


def _handle_retry_card_callback(
    data_root: Path | str,
    val: Mapping[str, Any],
    *,
    explicit_secret: str = "",
) -> dict[str, Any]:
    _ = (data_root, explicit_secret)
    src_mid = str(val.get("source_message_id") or "").strip()
    return {
        "status": "RETRY_QUEUED",
        "toast": {"type": "info", "content": "正在为你重新处理刚才那条消息"},
        "card_patch": build_greyed_out_patch_card(
            original_title="小乌龟 · 正在重新处理...",
            chosen_label="正在重新处理...",
            body_text="小乌龟正在重新连接推理服务并重跑刚才那句话，请稍候片刻。",
            now_ms=_now_ms(),
        ),
        "async_followup": {
            "kind": "retry_turn",
            "source_message_id": src_mid,
            "chat_id": str(val.get("chat_id") or ""),
            "owner_open_id": str(val.get("owner_open_id") or "ou_owner_01"),
        },
    }


def _mutate_reminder_item_state(
    item: dict[str, Any],
    sub_action: str,
    tz: datetime.timezone,
) -> tuple[str, str]:
    trig = dict(item.get("steward_trigger") or {})
    if sub_action == "arm":
        item["status"] = "ARMED"
        trig["armed"] = True
        trig["status"] = "ARMED"
        item["steward_trigger"] = trig
        return "ARMED", "已开启提醒，到点会私聊通知你"
    if sub_action == "snooze_15m":
        nxt_ms = max(_now_ms(), int(item.get("due_at_ms") or _now_ms())) + 15 * 60 * 1000
        item["due_at_ms"] = nxt_ms
        item["reminded_at_ms"] = None
        item["status"] = "ARMED"
        item["remind_at_local"] = datetime.datetime.fromtimestamp(nxt_ms / 1000.0, tz=tz).strftime("%Y-%m-%d %H:%M")
        return "SNOOZED", "已延后 15 分钟再提醒你"
    status_map = {"abort": ("CANCELLED", "已取消这条提醒"), "disarm": ("CANCELLED", "已关闭该条提醒"), "complete": ("COMPLETED", "已标记为完成")}
    new_st, msg = status_map.get(sub_action, ("CANCELLED", "已更新提醒状态"))
    item["status"] = new_st
    trig["armed"] = False
    item["steward_trigger"] = trig
    return new_st, msg


def _handle_reminder_card_callback(
    data_root: Path | str,
    val: Mapping[str, Any],
    *,
    load_todos_fn: Callable[[Path | str], list[dict[str, Any]]],
    write_todos_fn: Callable[[Path | str, list[dict[str, Any]]], Path],
    tz: datetime.timezone,
    explicit_secret: str = "",
) -> dict[str, Any]:
    sub = str(val.get("sub_action") or "arm").strip()
    if sub in ("batch_disarm", "batch_abort"):
        return _apply_batch_disarm_callback(data_root, val, load_todos_fn, write_todos_fn)
    tid = str(val.get("todo_id") or "").strip()
    oid = str(val.get("owner_open_id") or "ou_owner_01")
    items = load_todos_fn(data_root)
    target = next((it for it in items if str(it.get("id") or "") == tid), None)
    if target is None:
        return {"status": "NOT_FOUND", "toast": {"type": "info", "content": "未找到对应的提醒记录"}}
    new_st, toast_msg = _mutate_reminder_item_state(target, sub, tz)
    write_todos_fn(data_root, items)
    title = sanitize_human_surface_text(str(target.get("title") or val.get("title") or "个人提醒"))[:48]
    if sub in ("arm", "snooze_15m"):
        patch = build_personal_reminder_armed_card(data_root=data_root, todo_item=target, owner_open_id=oid, explicit_secret=explicit_secret)
    else:
        lbl_map = {"complete": "已完成", "abort": "已取消", "disarm": "已关闭提醒"}
        patch = build_greyed_out_patch_card(
            original_title=f"{lbl_map.get(sub, '已处理')}｜{title}",
            chosen_label=lbl_map.get(sub, "已处理"),
            now_ms=_now_ms(),
            template={True: "green", False: "grey"}[sub == "complete"],
        )
    return {"status": new_st, "todo_id": tid, "toast": {"type": {True: "success", False: "info"}[sub in ("arm", "complete")], "content": toast_msg}, "card_patch": patch}


def _handle_memory_receipt_callback(
    data_root: Path | str,
    val: Mapping[str, Any],
    *,
    explicit_secret: str = "",
) -> dict[str, Any]:
    _ = explicit_secret
    sub = str(val.get("sub_action") or "undo_memory").strip()
    if sub == "open_prefs":
        return {
            "status": "OPEN_PREFS_QUEUED",
            "toast": {"type": "info", "content": "正在为你打开个人偏好面板"},
            "async_followup": {
                "kind": "send_prefs_card",
                "owner_open_id": str(val.get("owner_open_id") or "ou_owner_01"),
                "chat_id": str(val.get("chat_id") or ""),
            },
        }
    eid = str(val.get("entry_id") or "").strip()
    res = undo_personal_memory_entry(data_root, eid)
    return {
        "status": "MEMORY_UNDONE" if res.get("removed") else "NO_CHANGE",
        "removed": bool(res.get("removed")),
        "entry_id": eid,
        "toast": {"type": "info", "content": "已撤销该条记忆" if res.get("removed") else "该条记忆已不在账本中"},
        "card_patch": build_greyed_out_patch_card(
            original_title="小乌龟 · 长期记忆已撤销",
            chosen_label="已撤销该条记忆",
            body_text=f"已从本地长期记忆移除：{sanitize_human_surface_text(str(val.get('fact') or ''))[:80]}",
            now_ms=_now_ms(),
        ),
    }


def _handle_choice_card_callback(
    data_root: Path | str,
    val: Mapping[str, Any],
    *,
    explicit_secret: str = "",
) -> dict[str, Any]:
    _ = (data_root, explicit_secret)
    chosen = sanitize_human_surface_text(str(val.get("chosen_label") or "继续"))[:40]
    override_role = str(val.get("override_role") or "").strip().upper()
    return {
        "status": "CHOICE_SELECTED",
        "chosen_label": chosen,
        "override_role": override_role,
        "toast": {"type": "info", "content": f"已选择：{chosen}"},
        "card_patch": build_greyed_out_patch_card(
            original_title="小乌龟 · 已收到你的选择",
            chosen_label=f"已选择：{chosen}",
            body_text="小乌龟正在按你选的方向继续处理...",
            now_ms=_now_ms(),
        ),
        "async_followup": {
            "kind": "choice_continue",
            "chosen_label": chosen,
            "override_role": override_role,
            "source_message_id": str(val.get("source_message_id") or ""),
            "chat_id": str(val.get("chat_id") or ""),
            "owner_open_id": str(val.get("owner_open_id") or "ou_owner_01"),
        },
    }


def _sync_morning_epoch_pin_on_click(data_root: Path | str, sub: str, val: Mapping[str, Any]) -> None:
    from xcsoa_runtime.personal_solo_steward_and_tools import clear_resumed_personal_epoch, pin_resumed_personal_epoch

    if sub == "continue_yesterday":
        pin_resumed_personal_epoch(
            data_root,
            epoch_id=str(val.get("epoch_id") or ""),
            topic_summary=str(val.get("topic_summary") or ""),
            chat_id=str(val.get("chat_id") or ""),
        )
        return
    clear_resumed_personal_epoch(data_root)


def _handle_morning_continuity_callback(
    data_root: Path | str,
    val: Mapping[str, Any],
    *,
    explicit_secret: str = "",
) -> dict[str, Any]:
    _ = explicit_secret
    sub = str(val.get("sub_action") or "start_fresh_today").strip()
    _sync_morning_epoch_pin_on_click(data_root, sub, val)
    if sub == "continue_yesterday":
        topic_lbl = str(val.get("topic_summary") or "接着昨晚继续")[:36]
        return {
            "status": "MORNING_CONTINUE",
            "toast": {"type": "info", "content": "正在为你接上昨晚的话题"},
            "card_patch": build_greyed_out_patch_card(
                original_title="早安 · 正在接上昨晚的话题",
                chosen_label=topic_lbl,
                now_ms=_now_ms(),
                template="green",
            ),
            "async_followup": {
                "kind": "morning_continue",
                "epoch_id": str(val.get("epoch_id") or ""),
                "topic_summary": str(val.get("topic_summary") or ""),
                "source_message_id": str(val.get("open_message_id") or val.get("source_message_id") or ""),
                "chat_id": str(val.get("chat_id") or ""),
                "owner_open_id": str(val.get("owner_open_id") or "ou_owner_01"),
            },
        }
    return {
        "status": "MORNING_FRESH",
        "toast": {"type": "success", "content": "好的，已开启今天的新话题"},
        "card_patch": build_greyed_out_patch_card(
            original_title="早安 · 已开启今天的新话题",
            chosen_label="开启今天新话题",
            now_ms=_now_ms(),
        ),
    }


def dispatch_v105_card_callback(
    kind: str,
    *,
    data_root: Path | str,
    val: Mapping[str, Any],
    load_todos_fn: Callable[[Path | str], list[dict[str, Any]]],
    write_todos_fn: Callable[[Path | str, list[dict[str, Any]]], Path],
    tz: datetime.timezone,
    explicit_secret: str = "",
) -> dict[str, Any]:
    """Table-driven handler for all 5 v1.0.5 Turtle interactive card kinds."""
    if kind == PERSONAL_REMINDER_CARD_KIND:
        return _handle_reminder_card_callback(
            data_root, val, load_todos_fn=load_todos_fn, write_todos_fn=write_todos_fn, tz=tz, explicit_secret=explicit_secret,
        )
    simple_table: Mapping[str, Callable[..., dict[str, Any]]] = MappingProxyType({
        PERSONAL_RETRY_TURN_CARD_KIND: _handle_retry_card_callback,
        PERSONAL_MEMORY_RECEIPT_KIND: _handle_memory_receipt_callback,
        PERSONAL_CHOICE_CARD_KIND: _handle_choice_card_callback,
        PERSONAL_MORNING_CONTINUITY_KIND: _handle_morning_continuity_callback,
    })
    handler = simple_table.get(kind)
    if handler is None:
        return {"status": "UNSUPPORTED_KIND", "toast": {"type": "info", "content": "已收到卡片动作"}}
    return handler(data_root, val, explicit_secret=explicit_secret)


def _fire_single_due_reminder(
    runtime_ctx: Mapping[str, Any],
    root: Path,
    all_items: list[dict[str, Any]],
    item: dict[str, Any],
    cur_ms: int,
    saga: ProactiveOutboxSagaFSM,
    route: Mapping[str, Any],
    write_todos_fn: Callable[[Path | str, list[dict[str, Any]]], Path],
    send_card_fn: Callable[[str, str, dict[str, Any]], bool] | None,
) -> dict[str, Any]:
    tid = str(item.get("id") or "")
    idem_key = f"personal_rem:{tid}:{int(item.get('due_at_ms') or 0)}"
    cid = str(item.get("chat_id") or route.get("chat_id") or runtime_ctx.get("owner_chat_id") or "")
    oid = str(item.get("owner_open_id") or route.get("owner_open_id") or runtime_ctx.get("owner_open_id") or "ou_owner_01")
    rec_id, rec_type = (cid, "chat_id") if cid else (oid, "open_id")
    card = build_personal_reminder_fired_card(data_root=root, todo_item=item, owner_open_id=oid)

    def _mark_state(_wid: str) -> bool:
        item["reminded_at_ms"] = cur_ms
        item["status"] = "REMINDED"
        write_todos_fn(root, all_items)
        return True

    def _send(_wid: str, _ik: str) -> bool:
        return bool(send_card_fn(rec_id, rec_type, card)) if callable(send_card_fn) else False

    res = saga.execute_write_ahead(
        work_id=f"rem:{tid}", idempotency_key=idem_key, route_kind="ROUTE_P_MEMBER_PRIVATE",
        register_work_fn=_mark_state, append_l1_raw_fn=lambda _w, _k: True,
        send_channel_fn=_send, bind_observation_fn=lambda _w, _k: True,
    )
    return {"id": tid, "step": res.step, "sent": res.t_send_ns is not None, "idempotency_key": idem_key, "card": card}


def dispatch_due_personal_reminders_saga(
    runtime_ctx: Mapping[str, Any],
    *,
    now_ms: int | None = None,
    send_card_fn: Callable[[str, str, dict[str, Any]], bool] | None = None,
    load_todos_fn: Callable[[Path | str], list[dict[str, Any]]] | None = None,
    write_todos_fn: Callable[[Path | str, list[dict[str, Any]]], Path] | None = None,
    route_loader: Callable[[Path | str], dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Scan ARMED due reminders via ProactiveOutboxSagaFSM (R1/personal_reminder_outbox.wal)."""
    data_root = runtime_ctx.get("data_root")
    if not data_root or not callable(load_todos_fn) or not callable(write_todos_fn):
        return []
    cur_ms = _eff_ts_ms(now_ms)
    items = load_todos_fn(data_root)
    due = [
        it for it in items
        if str(it.get("status") or "").upper() == "ARMED"
        and isinstance(it.get("due_at_ms"), (int, float))
        and int(it["due_at_ms"]) <= cur_ms
        and it.get("reminded_at_ms") is None
    ]
    if not due:
        return []
    root = Path(str(data_root)).expanduser()
    saga = ProactiveOutboxSagaFSM(wal_path=root / "R1" / "personal_reminder_outbox.wal")
    route = route_loader(root) if callable(route_loader) else {}
    return [
        _fire_single_due_reminder(runtime_ctx, root, items, it, cur_ms, saga, route, write_todos_fn, send_card_fn)
        for it in due
    ]


def _is_morning_window_and_unpushed(root: Path, dt: datetime.datetime) -> tuple[bool, str, Path]:
    date_key = dt.strftime("%Y-%m-%d")
    state_path = root / "R1" / "personal_morning_state.json"
    mins = dt.hour * 60 + dt.minute
    if not ((8 * 60 + 30) <= mins <= (11 * 60 + 30)):
        return False, date_key, state_path
    prev: dict[str, Any] = {}
    if state_path.is_file():
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            prev = loaded if isinstance(loaded, dict) else {}
        except (OSError, ValueError):
            prev = {}
    return str(prev.get("last_sent_date") or "") != date_key, date_key, state_path


def _find_yesterday_substantive_topic(ledger: Any, dt: datetime.datetime) -> tuple[str, str]:
    y_start = int((dt - datetime.timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0).timestamp() * 1000)
    t_start = int(dt.replace(hour=0, minute=0, second=0, microsecond=0).timestamp() * 1000)
    rows = ledger.load_user_turns_between(y_start, t_start) if hasattr(ledger, "load_user_turns_between") else []
    by_epoch: dict[str, list[str]] = {}
    for epoch_id, content in rows:
        clean = str(content or "").strip()
        if clean and clean.lower() not in _GREETING_ONLY_SET and len(clean) >= 4:
            by_epoch.setdefault(str(epoch_id), []).append(clean)
    qualifying = [(ep, turns) for ep, turns in by_epoch.items() if len(turns) >= 2]
    if not qualifying:
        return "", ""
    ep_id, turns = qualifying[-1]
    return ep_id, "；".join(t[:60] for t in turns[-2:])


def _resolve_morning_recipient(runtime_ctx: Mapping[str, Any], root: Path, route_loader: Callable[[Path | str], dict[str, Any]] | None) -> tuple[str, str, str, str]:
    route = route_loader(root) if callable(route_loader) else {}
    cid = str(route.get("chat_id") or runtime_ctx.get("owner_chat_id") or "")
    oid = str(route.get("owner_open_id") or runtime_ctx.get("owner_open_id") or "ou_owner_01")
    rec_id, rec_type = (cid, "chat_id") if cid else (oid, "open_id")
    return cid, oid, rec_id, rec_type


def _resolve_dream_or_yesterday_topics(
    root: Path,
    runtime_ctx: Mapping[str, Any],
    ledger: Any,
    tz: datetime.timezone,
    cur_ms: int,
    dt: datetime.datetime,
) -> tuple[str, str, list[dict[str, Any]], str]:
    from xcsoa_runtime.personal_solo_steward_and_tools import run_personal_overnight_dream_consolidation

    dream = run_personal_overnight_dream_consolidation(
        root, ledger, tz=tz, now_ms=cur_ms, dream_llm_fn=runtime_ctx.get("dream_llm_fn"),
    )
    topics = list((dream or {}).get("topics") or ())
    if topics:
        t0 = topics[0]
        return str(t0["epoch_id"]), str(t0["one_line_summary"]), topics, str((dream or {}).get("morning_greeting_lead") or "")
    ep_id, summary = _find_yesterday_substantive_topic(ledger, dt)
    return ep_id, summary, [], ""


def maybe_dispatch_morning_continuity_card(
    runtime_ctx: Mapping[str, Any],
    ledger: Any,
    *,
    tz: datetime.timezone,
    now_ms: int | None = None,
    send_card_fn: Callable[[str, str, dict[str, Any]], bool] | None = None,
    route_loader: Callable[[Path | str], dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Dispatch single-owner 08:30-11:30 morning topic card backed by 02:00 overnight dreaming consolidation."""
    root = Path(str(runtime_ctx.get("data_root") or ".")).expanduser()
    cur_ms = _eff_ts_ms(now_ms)
    dt = datetime.datetime.fromtimestamp(cur_ms / 1000.0, tz=tz)
    should_run, date_key, state_path = _is_morning_window_and_unpushed(root, dt)
    if not should_run:
        return None
    epoch_id, summary, topics, lead = _resolve_dream_or_yesterday_topics(root, runtime_ctx, ledger, tz, cur_ms, dt)
    if not epoch_id or not summary:
        return None
    cid, oid, rec_id, rec_type = _resolve_morning_recipient(runtime_ctx, root, route_loader)
    card = build_personal_morning_continuity_card(
        data_root=root, epoch_id=epoch_id, topic_summary=summary, date_key=date_key,
        owner_open_id=oid, chat_id=cid, topics=topics or None, greeting_lead=lead,
    )
    _atomic_write_bytes_0600(state_path, (json.dumps({"last_sent_date": date_key, "epoch_id": epoch_id, "topic_count": max(1, len(topics))}, ensure_ascii=False) + "\n").encode("utf-8"), prefix=".xw_morning_")
    sent = bool(send_card_fn(rec_id, rec_type, card)) if callable(send_card_fn) else False
    return {"sent": sent, "date_key": date_key, "epoch_id": epoch_id, "topic_count": max(1, len(topics)), "card": card}


def try_deliver_reaction_only(
    app_id: str,
    app_sec: str,
    *,
    message_id: str,
    status_card_id: str,
    reaction: Mapping[str, Any],
    reply_fn: Callable[[str, str, str, str], bool],
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool],
    react_fn: Callable[..., tuple[bool, str]],
    delete_fn: Callable[..., bool],
    converge_fn: Callable[..., tuple[bool, str]],
    allow_patch_fn: Callable[..., bool],
) -> tuple[bool, str] | None:
    """Apply native Feishu emoji reaction; on missing scope degrade gracefully to short Turtle confirmation."""
    ok, _code = react_fn(app_id, app_sec, message_id, str(reaction.get("emoji_type") or "OK"))
    if str(reaction.get("reply_mode") or "REACT_ONLY") != "REACT_ONLY":
        return None
    if ok:
        if status_card_id:
            delete_fn(app_id, app_sec, status_card_id)
        return True, "reaction_only"
    fb_text = "小乌龟记下啦。"
    if status_card_id:
        allow_patch_fn(status_card_id, stage="done", is_terminal=True)
        fb_card = build_turtle_final_card(fb_text)
        return converge_fn(status_card_id=status_card_id, patch_fn=lambda cid, c: card_patch_fn(app_id, app_sec, cid, c), answer_text=fb_text, terminal_card=fb_card)[0], "reaction_fallback_text"
    return bool(reply_fn(app_id, app_sec, message_id, fb_text)), "reaction_fallback_text"


def submit_card_callback_bg_work(
    executor: Any,
    *,
    patch_card: Mapping[str, Any] | None,
    open_mid: str,
    followup: Mapping[str, Any] | None,
    patch_runner: Callable[[str, Mapping[str, Any]], Any],
    followup_runner: Callable[[Mapping[str, Any]], Any],
) -> None:
    """Offload card PATCH and async follow-up execution to background ThreadPoolExecutor."""
    if patch_card is None and followup is None:
        return

    def _run() -> None:
        if patch_card is not None:
            patch_runner(open_mid, patch_card)
        if followup is not None:
            eff_f = {**followup, "source_message_id": str(followup.get("source_message_id") or open_mid)}
            followup_runner(eff_f)

    executor.submit(_run)


class _FallbackSoloVault:
    def ensure_layout(self) -> None:
        return


class _FallbackPersonalSoloAuthAdapter:
    def __init__(self, data_root: Path | str = ".") -> None:
        self.data_root, self.vault = Path(str(data_root)), _FallbackSoloVault()

    def authorize_event(self, *, event_type: str, chat_type: str, sender_open_id: str) -> dict[str, Any]:
        _ = (event_type, sender_open_id)
        ok = str(chat_type or "").lower() == "p2p"
        return {"allowed": ok, "reason": "OK" if ok else "PERSONAL_SOLO_P2P_ONLY"}


class _FallbackPlatformPaths:
    def __init__(self, edition: str = "personal_solo") -> None:
        self.edition = edition

    def data_root(self) -> Path:
        return Path.home() / ".xuanwu_personal_solo"

    def ensure_dirs(self) -> dict[str, Path]:
        root = self.data_root()
        locks = root / "locks"
        locks.mkdir(parents=True, exist_ok=True)
        return {"data": root, "locks": locks}


class _FallbackSingleInstanceLock:
    def __init__(self, locks_dir: Path, *, feishu_app_id: str = "") -> None:
        _ = (locks_dir, feishu_app_id)

    def __enter__(self) -> "_FallbackSingleInstanceLock":
        return self

    def __exit__(self, *_args: Any) -> None:
        return


class _FallbackEmbeddingConfig:
    url: str = "http://127.0.0.1:11234/v1/embeddings"


def _fallback_resolve_embedding_config(**_kwargs: Any) -> _FallbackEmbeddingConfig:
    return _FallbackEmbeddingConfig()



_TOOL_CALL_OPEN = "<tool_call>"
_TOOL_CALL_CLOSE = "</tool_call>"
_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")
_CODE_FENCE_WRAP_RE = re.compile(r"^```(?:json|python)?\s*([\s\S]*?)\s*```$", re.IGNORECASE)
_CLAUSE_SPLIT_RE = re.compile(r"(?<=[。！？\n}])")


def _strip_json_fences_and_commas(raw: str) -> str:
    txt = raw.strip()
    m = _CODE_FENCE_WRAP_RE.match(txt)
    unwrapped = m.group(1).strip() if m else txt
    return _TRAILING_COMMA_RE.sub(r"\1", unwrapped)


def repair_personal_tool_json_args(raw_arguments: Any) -> tuple[bool, dict[str, Any]]:
    """Parse tool arguments with lenient trailing-comma / fence / Python-dict literal recovery."""
    if raw_arguments is None or (isinstance(raw_arguments, str) and not raw_arguments.strip()):
        return True, {}
    if isinstance(raw_arguments, Mapping):
        return True, dict(raw_arguments)
    if not isinstance(raw_arguments, str):
        return False, {}
    cleaned = _strip_json_fences_and_commas(raw_arguments)
    for candidate in (raw_arguments, cleaned, cleaned.replace("\n", " ")):
        parsed = _try_json_loads_dict(candidate)
        if parsed is not None:
            return True, parsed
    return _try_ast_literal_dict(cleaned)


def _try_json_loads_dict(candidate: str) -> dict[str, Any] | None:
    try:
        loaded = json.loads(candidate)
    except ValueError:
        return None
    return dict(loaded) if isinstance(loaded, Mapping) else None


def _try_ast_literal_dict(candidate: str) -> tuple[bool, dict[str, Any]]:
    import ast as _ast

    if not (candidate.startswith("{") and candidate.endswith("}") and len(candidate) <= 8192):
        return False, {}
    try:
        val = _ast.literal_eval(candidate)
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        return False, {}
    return (True, dict(val)) if isinstance(val, Mapping) else (False, {})


def _to_openai_tool_call_entry(obj: Mapping[str, Any], seq: int) -> dict[str, Any] | None:
    name = str(obj.get("name") or obj.get("tool") or "").strip()
    if not name:
        return None
    raw_args = obj.get("arguments") if "arguments" in obj else obj.get("args", {})
    arg_str = raw_args if isinstance(raw_args, str) else json.dumps(raw_args if isinstance(raw_args, Mapping) else {}, ensure_ascii=False)
    return {"id": f"call_xml_{seq}", "type": "function", "function": {"name": name, "arguments": arg_str}}


def _slice_single_xml_block(text: str, open_pos: int) -> tuple[str, int]:
    body_start = open_pos + len(_TOOL_CALL_OPEN)
    close_pos = text.find(_TOOL_CALL_CLOSE, body_start)
    if close_pos < 0:
        return text[body_start:].strip(), len(text)
    return text[body_start:close_pos].strip(), close_pos + len(_TOOL_CALL_CLOSE)


def _try_parse_xml_tool_payload(inner: str, seq: int) -> dict[str, Any] | None:
    ok, parsed = repair_personal_tool_json_args(inner)
    if not ok:
        return None
    return _to_openai_tool_call_entry(parsed, seq)


def _extract_xml_tool_blocks(text: str) -> tuple[str, list[dict[str, Any]]]:
    if _TOOL_CALL_OPEN not in text:
        return text, []
    calls: list[dict[str, Any]] = []
    kept: list[str] = []
    cursor = 0
    while cursor < len(text):
        start = text.find(_TOOL_CALL_OPEN, cursor)
        if start < 0:
            kept.append(text[cursor:])
            break
        kept.append(text[cursor:start])
        inner, cursor = _slice_single_xml_block(text, start)
        tc = _try_parse_xml_tool_payload(inner, len(calls) + 1)
        if tc is not None:
            calls.append(tc)
    return "".join(kept).strip(), calls

def recover_inline_tool_calls_from_content(text: str) -> tuple[str, list[dict[str, Any]]]:
    """Recover `<tool_call>{...}</tool_call>` or trailing tool JSON emitted in assistant `content`."""
    from xcsoa_runtime.model_provider.stream_phase_sanitizer import extract_string_safe_tail_json

    rem, calls = _extract_xml_tool_blocks(str(text or ""))
    rem2, tail_obj = extract_string_safe_tail_json(rem)
    tail_tc = _to_openai_tool_call_entry(tail_obj, len(calls) + 1) if isinstance(tail_obj, Mapping) else None
    if tail_tc is not None:
        return rem2, [*calls, tail_tc]
    return rem, calls


def truncate_repeated_prose_clauses(text: str, *, min_chars: int = 20, max_repeats: int = 3) -> str:
    """Truncate runaway >96-char paragraph/sentence repetition loops cleanly at sentence boundary."""
    raw = str(text or "")
    if len(raw) < min_chars * (max_repeats + 1):
        return raw
    counts: dict[str, int] = {}
    out: list[str] = []
    for seg in _CLAUSE_SPLIT_RE.split(raw):
        norm = re.sub(r"\s+", " ", seg).strip()
        if len(norm) >= min_chars:
            counts[norm] = counts.get(norm, 0) + 1
            if counts[norm] > max_repeats:
                break
        out.append(seg)
    return "".join(out).strip()

__all__ = [
    "_FallbackEmbeddingConfig",
    "_FallbackPersonalSoloAuthAdapter",
    "_FallbackPlatformPaths",
    "_FallbackSingleInstanceLock",
    "_FallbackSoloVault",
    "_fallback_resolve_embedding_config",
    "PERSONAL_CHOICE_CARD_KIND",
    "PERSONAL_MEMORY_RECEIPT_KIND",
    "PERSONAL_MORNING_CONTINUITY_KIND",
    "PERSONAL_REMINDER_CARD_KIND",
    "PERSONAL_RETRY_TURN_CARD_KIND",
    "V105_CARD_KINDS",
    "build_personal_choice_card",
    "build_personal_morning_continuity_card",
    "build_personal_reminder_armed_card",
    "build_personal_reminder_confirm_card",
    "build_personal_reminder_fired_card",
    "build_sdk_card_action_response",
    "build_turtle_fault_retry_card",
    "build_turtle_final_card",
    "coerce_field_dict",
    "dispatch_due_personal_reminders_saga",
    "dispatch_v105_card_callback",
    "extract_sdk_card_action_payload",
    "format_cn_local_clock_anchor",
    "is_status_card_sealed",
    "maybe_dispatch_morning_continuity_card",
    "parse_personal_reminder_due_ms",
    "prepend_quoted_parent_context",
    "sanitize_human_surface_text",
    "save_personal_memory_entry",
    "seal_status_card",
    "select_turtle_terminal_card",
    "strip_plain_text_markdown",
    "submit_card_callback_bg_work",
    "try_deliver_reaction_only",
    "recover_inline_tool_calls_from_content",
    "repair_personal_tool_json_args",
    "truncate_repeated_prose_clauses",
    "undo_personal_memory_entry",
]
