"""C03: Weekly checkin topic state machine, work lineage chain, bounded nudges, and 3-day struggle rescue.

Capabilities:
1. Manual `@玄武` (`checkin.register_topic`) or Monday automatic weekly checkin topic binding.
2. `thread_id/root_id -> parent_l3_task_id` daily `work_id` lineage derivation (zero chain break).
3. `[CHECKIN_DELTA]` tail-delta compiler (strictly <= 160 tokens, 0-byte `messages[0]` drift).
4. 22:00 / 24:00 grading one-line accuracy summary extraction, topic reply, and persistence.
5. `-60m` topic `@` reminder -> `-30m` bounded P2P DM nudge -> instant silent close on submission.
6. 3-day consecutive `accuracy_ratio <= 0.55` and `delta <= 0` rescue trigger linked to
   `DOC_READER` + `KNOWLEDGE_BASE` (`goal='proactive-struggle-rescue/<internal_member_id>'`).

All functions maintain AST `If` <= 10.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import re
from typing import Any, Callable

from .schema_and_store import StateTriggersStore


CHECKIN_DELTA_MAX_TOKENS = 160
STRUGGLE_ACCURACY_THRESHOLD = 0.55
STRUGGLE_CONSECUTIVE_DAYS = 3
MINUS_60M_MS = 60 * 60 * 1000
MINUS_30M_MS = 30 * 60 * 1000

_SUMMARY_LINE_RE = re.compile(r"【今日打卡一句话总结】[^\n]+")
_RATIO_PCT_RE = re.compile(r"(\d{1,3}(?:\.\d+)?)\s*%")
_FRAC_RE = re.compile(r"(\d+)\s*/\s*(\d+)")


@dataclass(frozen=True)
class CheckinRescueProposal:
    triggered: bool
    reason: str
    goal: str = ""
    internal_member_id: str = ""
    parent_l3_task_id: str = ""
    prev_checkin_work_id: str = ""
    required_drawers: tuple[str, ...] = ("DOC_READER", "KNOWLEDGE_BASE")
    boss_mark_refs: tuple[str, ...] = ()
    knowledge_hits: tuple[str, ...] = ()
    care_message_md: str = ""
    three_day_ratios: tuple[float, ...] = ()


def _estimate_tokens(text: str) -> int:
    cjk = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    other = max(0, len(text) - cjk)
    return int(cjk * 1.15 + other / 3.8) + 1


def _load_json_list(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, list):
        return [x for x in raw if isinstance(x, dict)]
    try:
        parsed = json.loads(str(raw or "[]"))
        return [x for x in parsed if isinstance(x, dict)] if isinstance(parsed, list) else []
    except Exception:
        return []


def extract_one_line_summary(reply_text: str, *, fallback_date: str = "") -> dict[str, Any]:
    """Extract structured `【今日打卡一句话总结】` line and accuracy ratio from grading text."""
    text = str(reply_text or "").strip()
    m_line = _SUMMARY_LINE_RE.search(text)
    line = m_line.group(0).strip() if m_line else (text.splitlines()[-1].strip() if text else "")
    ratio = _parse_accuracy_ratio(line or text)
    return {
        "date": fallback_date,
        "one_line_summary": line[:200],
        "accuracy_ratio": ratio,
    }


def _parse_accuracy_ratio(text: str) -> float | None:
    m_pct = _RATIO_PCT_RE.search(text)
    if m_pct:
        return round(max(0.0, min(1.0, float(m_pct.group(1)) / 100.0)), 4)
    m_frac = _FRAC_RE.search(text)
    if m_frac and int(m_frac.group(2)) > 0:
        return round(max(0.0, min(1.0, int(m_frac.group(1)) / float(int(m_frac.group(2))))), 4)
    return None


def compile_checkin_tail_delta(checkin_state: dict[str, Any]) -> str:
    """Build `[CHECKIN_DELTA]` tail-delta prompt block (strictly <= 160 tokens, 0 prefix drift)."""
    parent_l3 = str(checkin_state.get("parent_l3_task_id") or "l3_task")
    prev_wid = str(checkin_state.get("latest_work_id") or "首次批改")
    summaries = _load_json_list(checkin_state.get("daily_one_line_summaries_json"))
    yesterday = str(summaries[-1].get("one_line_summary") or "暂无昨日锚点") if summaries else "暂无昨日锚点"
    body = _render_delta(parent_l3, prev_wid, yesterday[:90])
    if _estimate_tokens(body) > CHECKIN_DELTA_MAX_TOKENS:
        body = _render_delta(parent_l3, prev_wid, yesterday[:36])
    return body


def _render_delta(parent_l3: str, prev_wid: str, anchor: str) -> str:
    return (
        f"[CHECKIN_DELTA]\n"
        f"[打卡连续对比规程｜母任务 {parent_l3}｜关联前序工单 {prev_wid}]\n"
        f"昨日结论锚点：{anchor}\n"
        f"请核对本次提交并与昨日对比，批改末尾附一行：\n"
        f"【今日打卡一句话总结】日期=YYYY-MM-DD｜正确率=XX%（对M/总N）｜较昨日变化=..."
    )


def _is_within_days(prev_date: str | None, cur_date: str, days: int = 3) -> bool:
    if not prev_date or not cur_date:
        return False
    try:
        d_prev = datetime.strptime(prev_date[:10], "%Y-%m-%d").date()
        d_cur = datetime.strptime(cur_date[:10], "%Y-%m-%d").date()
        return abs((d_cur - d_prev).days) < days
    except ValueError:
        return False


class CheckinAndRescueEngine:
    """Weekly checkin topic manager, work lineage projector, nudge state machine, and rescue detector."""

    def __init__(self, store: StateTriggersStore) -> None:
        self.store = store
        self._p2p_nudge_counts: dict[tuple[str, str], int] = {}

    def register_checkin_topic(
        self,
        *,
        week_key: str,
        internal_member_id: str,
        group_chat_id: str,
        p2p_chat_id: str,
        root_message_id: str,
        subject_scope: str,
        parent_l3_task_id: str,
        thread_id: str | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        return self.store.upsert_checkin_topic_state(
            week_key=week_key,
            internal_member_id=internal_member_id,
            group_chat_id=group_chat_id,
            p2p_chat_id=p2p_chat_id,
            root_message_id=root_message_id,
            thread_id=thread_id or root_message_id,
            subject_scope=subject_scope,
            parent_l3_task_id=parent_l3_task_id,
            updated_at_ms=now_ms,
        )

    def ensure_monday_checkin_topic(
        self,
        *,
        week_key: str,
        internal_member_id: str,
        member_name: str,
        group_chat_id: str,
        p2p_chat_id: str,
        subject_scope: str,
        parent_l3_task_id: str,
        create_topic_fn: Callable[[str, str], dict[str, Any]],
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        existing = self._find_member_week_checkin(week_key, internal_member_id, subject_scope)
        if existing is not None:
            return existing
        title = f"【本周打卡｜{week_key}】{member_name}｜{subject_scope}"
        created = create_topic_fn(group_chat_id, title)
        root_id = str(created.get("root_message_id") or created.get("message_id") or "")
        thread_id = str(created.get("thread_id") or root_id)
        return self.register_checkin_topic(
            week_key=week_key,
            internal_member_id=internal_member_id,
            group_chat_id=group_chat_id,
            p2p_chat_id=p2p_chat_id,
            root_message_id=root_id,
            thread_id=thread_id,
            subject_scope=subject_scope,
            parent_l3_task_id=parent_l3_task_id,
            now_ms=now_ms,
        )

    def _find_member_week_checkin(self, week_key: str, internal_member_id: str, subject_scope: str) -> dict[str, Any] | None:
        for row in self.store.list_member_checkins(internal_member_id, limit=30):
            if row.get("week_key") == week_key and row.get("subject_scope") == subject_scope:
                return row
        return None

    def derive_daily_work_lineage(
        self,
        *,
        group_chat_id: str,
        new_work_id: str,
        new_context_id: str,
        thread_id: str | None = None,
        root_message_id: str | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Resolve topic -> `parent_l3_task_id` and link `prev_work_id -> new_work_id`."""
        state = self.store.find_checkin_by_topic(group_chat_id, thread_id=thread_id, root_message_id=root_message_id)
        if state is None:
            raise KeyError("CHECKIN_TOPIC_NOT_REGISTERED")
        prev_wid = state.get("latest_work_id")
        prev_cid = state.get("latest_context_id")
        tail_delta = compile_checkin_tail_delta(state)
        lineage = _load_json_list(state.get("work_lineage_json"))
        lineage.append({
            "work_id": new_work_id,
            "context_id": new_context_id,
            "prev_work_id": prev_wid,
            "prev_context_id": prev_cid,
            "parent_l3_task_id": state["parent_l3_task_id"],
        })
        self.store.update_checkin_fields(
            state["checkin_id"],
            latest_work_id=new_work_id,
            latest_context_id=new_context_id,
            work_lineage_json=json.dumps(lineage, ensure_ascii=False),
            updated_at_ms=now_ms,
        )
        return {
            "checkin_id": state["checkin_id"],
            "parent_l3_task_id": state["parent_l3_task_id"],
            "work_id": new_work_id,
            "context_id": new_context_id,
            "prev_checkin_work_id": prev_wid,
            "prev_checkin_context_id": prev_cid,
            "checkin_tail_delta": tail_delta,
            "lineage_depth": len(lineage),
        }

    def mark_checkin_submitted(
        self,
        checkin_id: str,
        *,
        has_at_xuanwu: bool,
        has_file_or_content: bool,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Immediately silence nudges once member submits `@玄武 + file/content` in checkin topic."""
        state = self.store.get_checkin_by_id(checkin_id)
        if state is None:
            raise KeyError(f"CHECKIN_NOT_FOUND:{checkin_id}")
        if has_at_xuanwu and has_file_or_content:
            return self.store.update_checkin_fields(checkin_id, nudge_stage_today="SUBMITTED", updated_at_ms=now_ms)
        return state

    def evaluate_nudge_tick(
        self,
        checkin_id: str,
        *,
        now_ms: int,
        deadline_ms: int,
        member_open_id: str,
        topic_send_fn: Callable[[dict[str, Any]], Any] | None = None,
        p2p_send_fn: Callable[[dict[str, Any]], Any] | None = None,
        max_p2p_nudges_per_day: int = 3,
    ) -> dict[str, Any]:
        """Run `-60m` topic `@` reminder and `-30m` bounded P2P DM nudge; stop instantly on SUBMITTED."""
        state = self.store.get_checkin_by_id(checkin_id)
        if state is None:
            raise KeyError(f"CHECKIN_NOT_FOUND:{checkin_id}")
        stage = str(state.get("nudge_stage_today") or "NONE")
        if stage == "SUBMITTED":
            return {"action": "SILENT_SUBMITTED", "nudge_stage_today": "SUBMITTED"}
        remaining = int(deadline_ms) - int(now_ms)
        if MINUS_30M_MS < remaining <= MINUS_60M_MS and stage == "NONE":
            return self._send_topic_minus_60m(state, member_open_id, topic_send_fn, now_ms)
        if 0 <= remaining <= MINUS_30M_MS:
            return self._send_p2p_minus_30m(state, member_open_id, p2p_send_fn, max_p2p_nudges_per_day, now_ms)
        return {"action": "NOOP", "nudge_stage_today": stage}

    def _send_topic_minus_60m(
        self,
        state: dict[str, Any],
        member_open_id: str,
        topic_send_fn: Callable[[dict[str, Any]], Any] | None,
        now_ms: int,
    ) -> dict[str, Any]:
        payload = {
            "channel": "TOPIC_AT_MINUS_1H",
            "chat_id": state["group_chat_id"],
            "root_message_id": state["root_message_id"],
            "thread_id": state.get("thread_id"),
            "mention_open_id": member_open_id,
            "text": f"<at user_id=\"{member_open_id}\"></at> 距今日打卡截止还有 1 小时，记得在本话题 @玄武 上传打卡文件哦。",
        }
        if callable(topic_send_fn):
            topic_send_fn(payload)
        self.store.update_checkin_fields(state["checkin_id"], nudge_stage_today="TOPIC_AT_MINUS_1H", updated_at_ms=now_ms)
        return {"action": "SENT_TOPIC_AT_MINUS_1H", "nudge_stage_today": "TOPIC_AT_MINUS_1H", "payload": payload}

    def _send_p2p_minus_30m(
        self,
        state: dict[str, Any],
        member_open_id: str,
        p2p_send_fn: Callable[[dict[str, Any]], Any] | None,
        max_p2p_nudges_per_day: int,
        now_ms: int,
    ) -> dict[str, Any]:
        day_key = datetime.fromtimestamp(now_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%d")
        counter_key = (state["checkin_id"], day_key)
        sent = self._p2p_nudge_counts.get(counter_key, 0)
        if sent >= max(1, int(max_p2p_nudges_per_day)):
            return {"action": "P2P_NUDGE_CAPPED", "nudge_stage_today": "P2P_DM_LOOP_MINUS_30M", "sent_today": sent}
        self._p2p_nudge_counts[counter_key] = sent + 1
        payload = {
            "channel": "P2P_DM_LOOP_MINUS_30M",
            "p2p_chat_id": state["p2p_chat_id"],
            "target_open_id": member_open_id,
            "text": "距今日打卡截止仅剩 30 分钟，还没看到你在打卡话题里 @玄武 提交文件，交完后我就自动停止提醒啦。",
        }
        if callable(p2p_send_fn):
            p2p_send_fn(payload)
        self.store.update_checkin_fields(state["checkin_id"], nudge_stage_today="P2P_DM_LOOP_MINUS_30M", updated_at_ms=now_ms)
        return {"action": "SENT_P2P_DM_MINUS_30M", "nudge_stage_today": "P2P_DM_LOOP_MINUS_30M", "sent_today": sent + 1, "payload": payload}

    def record_daily_grading_summary(
        self,
        checkin_id: str,
        *,
        date_str: str,
        accuracy_ratio: float,
        one_line_summary: str,
        graded_slot: str = "22:00",
        submitted_at_ms: int,
        post_topic_reply_fn: Callable[[dict[str, Any]], Any] | None = None,
        knowledge_search_fn: Callable[[str], list[str]] | None = None,
        studio_id: str | None = None,
        max_improvement_delta: float = 0.0,
    ) -> dict[str, Any]:
        """Persist 22:00/24:00 one-line accuracy summary, reply to topic, and run 3-day rescue check."""
        if graded_slot not in ("22:00", "24:00", "00:00"):
            raise ValueError(f"INVALID_GRADED_SLOT:{graded_slot}")
        state = self.store.get_checkin_by_id(checkin_id)
        if state is None:
            raise KeyError(f"CHECKIN_NOT_FOUND:{checkin_id}")
        entries = [e for e in _load_json_list(state.get("daily_one_line_summaries_json")) if e.get("date") != date_str]
        entry = {
            "date": date_str,
            "accuracy_ratio": round(float(accuracy_ratio), 4),
            "one_line_summary": str(one_line_summary).strip()[:200],
            "submitted_at_ms": int(submitted_at_ms),
            "graded_slot": graded_slot,
        }
        entries.append(entry)
        entries.sort(key=lambda item: str(item.get("date") or ""))
        self.store.update_checkin_fields(
            checkin_id,
            daily_one_line_summaries_json=json.dumps(entries, ensure_ascii=False),
            nudge_stage_today="SUBMITTED",
            updated_at_ms=submitted_at_ms,
        )
        reply_payload = {
            "chat_id": state["group_chat_id"],
            "root_message_id": state["root_message_id"],
            "thread_id": state.get("thread_id"),
            "graded_slot": graded_slot,
            "text": entry["one_line_summary"],
        }
        if callable(post_topic_reply_fn):
            post_topic_reply_fn(reply_payload)
        rescue = self.evaluate_three_day_struggle_rescue(
            checkin_id,
            current_date=date_str,
            studio_id=studio_id,
            knowledge_search_fn=knowledge_search_fn,
            max_improvement_delta=max_improvement_delta,
        )
        return {"entry": entry, "topic_reply": reply_payload, "rescue": rescue}

    def evaluate_three_day_struggle_rescue(
        self,
        checkin_id: str,
        *,
        current_date: str,
        studio_id: str | None = None,
        knowledge_search_fn: Callable[[str], list[str]] | None = None,
        max_improvement_delta: float = 0.0,
    ) -> CheckinRescueProposal:
        """Detect 3 consecutive low-accuracy days (`<= 0.55` and `delta <= 0`) and build rescue proposal."""
        state = self.store.get_checkin_by_id(checkin_id)
        if state is None:
            return CheckinRescueProposal(False, "CHECKIN_NOT_FOUND")
        if _is_within_days(state.get("last_rescue_date"), current_date, days=3):
            return CheckinRescueProposal(False, "RESCUE_COOLDOWN_3D")
        entries = _load_json_list(state.get("daily_one_line_summaries_json"))
        if len(entries) < STRUGGLE_CONSECUTIVE_DAYS:
            return CheckinRescueProposal(False, "INSUFFICIENT_HISTORY")
        window = entries[-STRUGGLE_CONSECUTIVE_DAYS:]
        ratios = tuple(float(e.get("accuracy_ratio", 1.0)) for e in window)
        delta = ratios[-1] - ratios[-2]
        if not (all(r <= STRUGGLE_ACCURACY_THRESHOLD for r in ratios) and delta <= float(max_improvement_delta)):
            return CheckinRescueProposal(False, "METRICS_ABOVE_RESCUE_THRESHOLD", three_day_ratios=ratios)

        boss_marks = self.store.list_f0_ready_important_marks(studio_id=studio_id, limit=5)
        mark_refs = tuple(str(m["temp_important_id"]) for m in boss_marks)
        kb_hits = tuple(knowledge_search_fn(str(state.get("subject_scope") or ""))[:3]) if callable(knowledge_search_fn) else ()
        care_msg = self._compose_rescue_care_message(state, ratios, boss_marks, kb_hits)
        self.store.update_checkin_fields(checkin_id, last_rescue_date=current_date)
        return CheckinRescueProposal(
            triggered=True,
            reason="CONSECUTIVE_3D_LOW_ACCURACY",
            goal=f"proactive-struggle-rescue/{state['internal_member_id']}",
            internal_member_id=str(state["internal_member_id"]),
            parent_l3_task_id=str(state["parent_l3_task_id"]),
            prev_checkin_work_id=str(state.get("latest_work_id") or ""),
            required_drawers=("DOC_READER", "KNOWLEDGE_BASE"),
            boss_mark_refs=mark_refs,
            knowledge_hits=kb_hits,
            care_message_md=care_msg,
            three_day_ratios=ratios,
        )

    def _compose_rescue_care_message(
        self,
        state: dict[str, Any],
        ratios: tuple[float, ...],
        boss_marks: list[dict[str, Any]],
        kb_hits: tuple[str, ...],
    ) -> str:
        pct_str = " -> ".join(f"{r * 100:.0f}%" for r in ratios)
        ref_snippets = [str(m.get("f0_summary_md") or "")[:90] for m in boss_marks[:2]]
        ref_line = "；".join(x for x in (*ref_snippets, *kb_hits[:2]) if x)
        extra = f"\n参考线索：{ref_line}" if ref_line else ""
        return (
            f"注意到你最近连续 3 天（{state.get('subject_scope')}）打卡正确率为 {pct_str}，可能遇到了具体的卡点或节奏问题。"
            f"要不要我结合主理人最近发的方法文档（DOC_READER）和工作室知识库（KNOWLEDGE_BASE）帮你一起排查一下问题？{extra}"
        )
