"""R03 pluggable data-driven L3 obligation spec & temporal topology compiler (v1.0.33.13-turtle).

Separates invariant state-machine mechanics from declarative ``.md`` policies and dynamic user slot
data (E01 Parnas table-driven hiding, E02 Ousterhout mechanism vs. policy, E04 Shaw partial state,
E15 Kay declarative representation). Every function stays strictly ``<= 8`` AST ``if`` branches.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import lru_cache
import json
import os
import pathlib
import re
from typing import Any
from zoneinfo import ZoneInfo

from xcsoa_runtime.workspace.business_task_plugin import coerce_aware_iso, parse_chinese_natural_due, parse_cn_int

POLICY_MD_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "prompts"
    / "16_l3_composable_state_machine_and_calendar_routes_v1.md"
)

EDITION_STUDIO_TEAM = "personal_solo"
EDITION_PERSONAL_SOLO = "personal_solo"

ROUTE_A_PERSONAL_FREE = "ROUTE_A_PERSONAL_FREE"
ROUTE_B_SHARED_MEETING = "ROUTE_B_SHARED_MEETING"
ROUTE_P_MEMBER_PRIVATE = "ROUTE_P_MEMBER_PRIVATE"

EVIDENCE_FILE_REQUIRED = "FILE_OR_IMAGE_REQUIRED"
EVIDENCE_TEXT_OR_FILE = "TEXT_OR_FILE_ACK"
EVIDENCE_SELF_PRIVATE_PING = "SELF_PRIVATE_PING"

TOPOLOGY_TIME_WINDOW = "TIME_WINDOW"
TOPOLOGY_DAILY_RECURRING = "DAILY_RECURRING"
TOPOLOGY_WEEKLY_RECURRING = "WEEKLY_RECURRING"
TOPOLOGY_DEADLINE = "DEADLINE_MILESTONE"
TOPOLOGY_UNSPECIFIED = "UNSPECIFIED"

_JSON_BLOCK_RE = re.compile(r"```json\s*(\{.*?\})\s*```", re.DOTALL)
_COLON_CLOCK_RE = re.compile(r"(?<![\d.])([01]?\d|2[0-3])\s*[:：.]\s*([0-5]\d)(?![\d.])")
_WINDOW_JOIN_RE = re.compile(
    r"(?:(上午|早上|中午|下午|傍晚|晚上|今晚|明早|明晚|凌晨))?\s*"
    r"([012]?\d(?:\s*[:：.]\s*[0-5]\d)?|[零一二两三四五六七八九十]{1,3}\s*点(?:\s*(?:半|[零一二三四五六七八九十\d]{1,2}\s*分?))?|\d{1,2}\s*点(?:\s*(?:半|\d{1,2}\s*分?))?)"
    r"\s*(?:到|至|~|～|-|—|–)\s*"
    r"(?:(上午|早上|中午|下午|傍晚|晚上|凌晨))?\s*"
    r"([012]?\d(?:\s*[:：.]\s*[0-5]\d)?|[零一二两三四五六七八九十]{1,3}\s*点(?:\s*(?:半|[零一二三四五六七八九十\d]{1,2}\s*分?))?|\d{1,2}\s*点(?:\s*(?:半|\d{1,2}\s*分?))?)"
)
_SELF_REMIND_TRIGGER_RE = re.compile(r"^.*?(?:提醒我|叫我|喊我|通知我)\s*")
_WEEKDAY_MAP = {"一": 0, "二": 1, "三": 2, "四": 3, "五": 4, "六": 5, "日": 6, "天": 6}
_WEEKDAY_RE = re.compile(r"(?:周|星期|礼拜)([一二三四五六日天])")
_PM_PERIODS = frozenset({"下午", "傍晚", "晚上", "今晚", "明晚"})
_TOPIC_CLEAN_RE = re.compile(r"[^\w\u4e00-\u9fff]+")
_LEADING_TITLE_SEP_RE = re.compile(r"^[\s·\-—｜|:：]+")


@lru_cache(maxsize=4)
def _load_md_policy_cached(path_str: str, mtime_ns: int) -> dict[str, Any]:
    raw = pathlib.Path(path_str).read_text(encoding="utf-8")
    match = _JSON_BLOCK_RE.search(raw)
    return json.loads(match.group(1)) if match else {}


def load_l3_md_policy(path: pathlib.Path | str | None = None) -> dict[str, Any]:
    target = pathlib.Path(path) if path is not None else POLICY_MD_PATH
    return _load_md_policy_cached(str(target), target.stat().st_mtime_ns)


def resolve_edition_profile(policy: dict[str, Any] | None = None, *, edition_override: str = "") -> dict[str, Any]:
    """Resolve declarative personal_solo vs. personal_solo profile from .md policy or env override."""
    pol = policy if isinstance(policy, dict) else load_l3_md_policy()
    profiles = pol.get("edition_profiles") if isinstance(pol.get("edition_profiles"), dict) else {}
    raw_mode = (
        str(edition_override or "").strip()
        or os.environ.get("XUANWU_L3_EDITION_MODE", "").strip()
        or str(pol.get("edition_mode") or EDITION_STUDIO_TEAM).strip()
    )
    mode = raw_mode if raw_mode in profiles else EDITION_STUDIO_TEAM
    base = {
        "edition_id": mode,
        "use_shared_studio_calendar": mode == EDITION_STUDIO_TEAM,
        "auto_create_shared_calendar_when_unconfigured": mode == EDITION_STUDIO_TEAM,
        "sync_member_reader_acls": mode == EDITION_STUDIO_TEAM,
        "route_a_visibility": "public" if mode == EDITION_STUDIO_TEAM else "default",
        "group_schedule_board_enabled": mode == EDITION_STUDIO_TEAM,
    }
    if isinstance(profiles.get(mode), dict):
        base.update(profiles[mode])
    return base


@dataclass(frozen=True)
class TemporalSpec:
    topology: str
    has_explicit_time: bool
    window_start_ms: int | None = None
    window_end_ms: int | None = None
    deadline_ms: int | None = None
    nudge_times_local: tuple[str, ...] = ()
    weekdays: tuple[int, ...] = ()
    schedule_brief: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "topology": self.topology,
            "has_explicit_time": self.has_explicit_time,
            "window_start_ms": self.window_start_ms,
            "window_end_ms": self.window_end_ms,
            "deadline_ms": self.deadline_ms,
            "nudge_times_local": list(self.nudge_times_local),
            "weekdays": list(self.weekdays),
            "schedule_brief": self.schedule_brief,
        }


@dataclass(frozen=True)
class ComposableObligationSpec:
    playbook_id: str
    task_title: str
    calendar_route: str
    calendar_route_label: str
    evidence_mode: str
    temporal: TemporalSpec
    requires_time_clarify: bool
    meeting_merge_key: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "playbook_id": self.playbook_id,
            "task_title": self.task_title,
            "calendar_route": self.calendar_route,
            "calendar_route_label": self.calendar_route_label,
            "evidence_mode": self.evidence_mode,
            "temporal": self.temporal.as_dict(),
            "requires_time_clarify": self.requires_time_clarify,
            "meeting_merge_key": self.meeting_merge_key,
        }


def _parse_single_clock_token(tok: str, period: str) -> tuple[int, int] | None:
    s = str(tok or "").strip()
    m_col = _COLON_CLOCK_RE.search(s)
    if m_col:
        h, mi = int(m_col.group(1)), int(m_col.group(2))
        return (_apply_period(h, period), mi)
    m_pt = re.match(r"^([零一二两三四五六七八九十\d]{1,3})\s*(?:点\s*(半|[零一二三四五六七八九十\d]{1,2})?\s*分?)?$", s)
    if not m_pt:
        return None
    raw_h = "2" if m_pt.group(1) == "两" else m_pt.group(1)
    h_val = parse_cn_int(raw_h)
    if h_val is None or not 0 <= h_val <= 23:
        return None
    sub = (m_pt.group(2) or "").strip()
    mi_val = 30 if sub == "半" else (parse_cn_int(sub.lstrip("零0") or "0") if sub else 0)
    return (_apply_period(h_val, period), int(mi_val or 0))


def _apply_period(hour: int, period: str) -> int:
    if period in _PM_PERIODS and 1 <= hour <= 11:
        return hour + 12
    if period == "中午" and 1 <= hour <= 3:
        return hour + 12
    if period == "凌晨" and hour == 12:
        return 0
    return hour


def _resolve_base_date(text: str, local_now: datetime, tz_obj: ZoneInfo) -> datetime:
    parsed = parse_chinese_natural_due(text, local_now, tz_obj)
    if parsed is not None:
        return datetime.fromisoformat(parsed[0])
    iso_m = re.search(r"(20\d{2}-\d{1,2}-\d{1,2})", text)
    if iso_m:
        parts = [int(x) for x in iso_m.group(1).split("-")]
        return local_now.replace(year=parts[0], month=parts[1], day=parts[2])
    return local_now


def _parse_text_window(text: str, local_now: datetime, tz_obj: ZoneInfo) -> tuple[int, int] | None:
    m = _WINDOW_JOIN_RE.search(text)
    if not m:
        return None
    p1 = m.group(1) or next((p for p in _PM_PERIODS if p in text[: m.start() + 4]), "")
    p2 = m.group(3) or p1
    hm1 = _parse_single_clock_token(m.group(2), p1)
    hm2 = _parse_single_clock_token(m.group(4), p2)
    if hm1 is None or hm2 is None:
        return None
    base = _resolve_base_date(text[: m.start()] + " 10:00", local_now, tz_obj)
    dt1 = base.replace(hour=hm1[0], minute=hm1[1], second=0, microsecond=0, tzinfo=tz_obj)
    dt2 = base.replace(hour=hm2[0], minute=hm2[1], second=0, microsecond=0, tzinfo=tz_obj)
    if dt2 <= dt1:
        dt2 = dt2 + timedelta(hours=12 if dt2.hour < 12 else 24)
    return int(dt1.timestamp() * 1000), int(dt2.timestamp() * 1000)


def _parse_draft_calendar_window(raw_draft: dict[str, Any] | None, tz_obj: ZoneInfo) -> tuple[int, int] | None:
    if not isinstance(raw_draft, dict):
        return None
    cal = raw_draft.get("calendar") if isinstance(raw_draft.get("calendar"), dict) else {}
    s_iso = coerce_aware_iso(raw_draft.get("start_at") or cal.get("start_at"), tz_obj)
    e_iso = coerce_aware_iso(raw_draft.get("end_at") or cal.get("end_at"), tz_obj)
    if not (s_iso and e_iso):
        return None
    s_ms = int(datetime.fromisoformat(s_iso).timestamp() * 1000)
    e_ms = int(datetime.fromisoformat(e_iso).timestamp() * 1000)
    return (s_ms, e_ms) if e_ms > s_ms else None


def _scan_draft_clock_tokens(raw_draft: dict[str, Any]) -> tuple[str, ...]:
    fups = raw_draft.get("followup_schedule")
    text_fields = (
        *(fups if isinstance(fups, (list, tuple)) else ()),
        raw_draft.get("due_at"),
        raw_draft.get("schedule_brief"),
        raw_draft.get("title"),
        raw_draft.get("headline"),
        raw_draft.get("objective"),
    )
    found: list[str] = []
    for item in text_fields:
        s = str(item or "").strip()
        found.extend(f"{int(m.group(1)):02d}:{int(m.group(2)):02d}" for m in _COLON_CLOCK_RE.finditer(s) if "T" not in s)
    return tuple(dict.fromkeys(found))


def _coerce_draft_iso_hhmm(raw_draft: dict[str, Any], tz_obj: ZoneInfo) -> tuple[str, ...]:
    fups = raw_draft.get("followup_schedule")
    candidates = [*(fups if isinstance(fups, (list, tuple)) else ()), raw_draft.get("due_at")]
    for item in candidates:
        iso_s = coerce_aware_iso(item, tz_obj) if isinstance(item, str) and item.strip() else None
        if iso_s and any(sep in str(item) for sep in ("T", ":", "：", ".")):
            return (datetime.fromisoformat(iso_s).strftime("%H:%M"),)
    return ()


def _extract_draft_hhmm_fallback(raw_draft: dict[str, Any] | None, tz_obj: ZoneInfo) -> tuple[str, ...]:
    if not isinstance(raw_draft, dict):
        return ()
    return _scan_draft_clock_tokens(raw_draft) or _coerce_draft_iso_hhmm(raw_draft, tz_obj)


def _extract_explicit_hhmm_slots(
    text: str,
    local_now: datetime,
    tz_obj: ZoneInfo,
    raw_draft: dict[str, Any] | None = None,
) -> tuple[str, ...]:
    colons = [f"{int(m.group(1)):02d}:{int(m.group(2)):02d}" for m in _COLON_CLOCK_RE.finditer(text)]
    if colons:
        return tuple(dict.fromkeys(colons))
    win = _parse_text_window(text, local_now, tz_obj)
    if win is not None:
        s_dt = datetime.fromtimestamp(win[0] / 1000.0, tz=tz_obj)
        e_dt = datetime.fromtimestamp(win[1] / 1000.0, tz=tz_obj)
        return (s_dt.strftime("%H:%M"), e_dt.strftime("%H:%M"))
    due = parse_chinese_natural_due(text, local_now, tz_obj)
    if due is not None and any(ch in text for ch in ("点", "时", ":", "：", ".")):
        return (datetime.fromisoformat(due[0]).strftime("%H:%M"),)
    return _extract_draft_hhmm_fallback(raw_draft, tz_obj)


def text_has_explicit_time_signal(text: str, *, policy: dict[str, Any] | None = None) -> bool:
    s = str(text or "").strip()
    if not s:
        return False
    pol = policy if isinstance(policy, dict) else load_l3_md_policy()
    cues = tuple(pol.get("explicit_time_presence_cues") or ()) + tuple(pol.get("recurring_daily_cues") or ()) + tuple(pol.get("recurring_weekly_cues") or ())
    if any(c in s for c in cues):
        return True
    return bool(_COLON_CLOCK_RE.search(s) or re.search(r"20\d{2}[-/.年]\d{1,2}[-/.月]\d{1,2}|\d{1,2}月\d{1,2}[日号]", s))


def _fmt_window_brief(start_ms: int, end_ms: int, tz_obj: ZoneInfo) -> str:
    s_dt = datetime.fromtimestamp(start_ms / 1000.0, tz=tz_obj)
    e_dt = datetime.fromtimestamp(end_ms / 1000.0, tz=tz_obj)
    same_day = s_dt.strftime("%Y-%m-%d") == e_dt.strftime("%Y-%m-%d")
    end_str = e_dt.strftime("%H:%M") if same_day else e_dt.strftime("%Y-%m-%d %H:%M")
    return f"{s_dt.strftime('%Y-%m-%d %H:%M')}–{end_str}（开始提醒 + 结束跟进）"


def compile_temporal_spec(
    raw_text: str,
    *,
    raw_draft: dict[str, Any] | None = None,
    playbook: dict[str, Any] | None = None,
    deadline_ms: int | None = None,
    now_ms: int | None = None,
    tz_name: str = "Asia/Shanghai",
) -> TemporalSpec:
    """Compile natural language / card schedule override / structured draft into a ``TemporalSpec``."""
    tz_obj = ZoneInfo(tz_name)
    cur_ms = int(now_ms if now_ms is not None else datetime.now(tz=tz_obj).timestamp() * 1000)
    local_now = datetime.fromtimestamp(cur_ms / 1000.0, tz=tz_obj)
    pol = load_l3_md_policy()
    text = str(raw_text or "").strip()
    pb = playbook if isinstance(playbook, dict) else {}

    is_daily = any(c in text for c in (pol.get("recurring_daily_cues") or ()))
    is_weekly = any(c in text for c in (pol.get("recurring_weekly_cues") or ()))
    if is_daily or (not text and pb.get("schedule_mode") == TOPOLOGY_DAILY_RECURRING):
        slots = _extract_explicit_hhmm_slots(text, local_now, tz_obj, raw_draft=raw_draft) or tuple(pb.get("mandatory_nudge_times_local") or ("20:00",))
        return TemporalSpec(
            topology=TOPOLOGY_DAILY_RECURRING,
            has_explicit_time=True,
            nudge_times_local=slots,
            schedule_brief="每日 " + "、".join(slots) + " 定时督办",
        )
    if is_weekly:
        wds = tuple(dict.fromkeys(_WEEKDAY_MAP[m.group(1)] for m in _WEEKDAY_RE.finditer(text))) or (local_now.weekday(),)
        slots = _extract_explicit_hhmm_slots(text, local_now, tz_obj, raw_draft=raw_draft) or ("20:00",)
        return TemporalSpec(
            topology=TOPOLOGY_WEEKLY_RECURRING,
            has_explicit_time=True,
            nudge_times_local=slots,
            weekdays=wds,
            schedule_brief=f"每周指定日 {'、'.join(slots)} 定时唤醒",
        )

    win = _parse_text_window(text, local_now, tz_obj)
    if win is None and (not text or text_has_explicit_time_signal(text, policy=pol)):
        win = _parse_draft_calendar_window(raw_draft, tz_obj)
    if win is not None:
        return TemporalSpec(
            topology=TOPOLOGY_TIME_WINDOW,
            has_explicit_time=True,
            window_start_ms=win[0],
            window_end_ms=win[1],
            deadline_ms=win[1],
            schedule_brief=_fmt_window_brief(win[0], win[1], tz_obj),
        )

    due_ms = _resolve_explicit_deadline_ms(text, raw_draft, deadline_ms, local_now, tz_obj, pol)
    if due_ms is not None:
        d_str = datetime.fromtimestamp(due_ms / 1000.0, tz=tz_obj).strftime("%Y-%m-%d %H:%M")
        return TemporalSpec(
            topology=TOPOLOGY_DEADLINE,
            has_explicit_time=True,
            deadline_ms=due_ms,
            schedule_brief=f"{d_str} 截止（支持提前预警 + 到点催办）",
        )
    return TemporalSpec(topology=TOPOLOGY_UNSPECIFIED, has_explicit_time=False, schedule_brief="待补充具体时间或时段")


def _parse_due_string_ms(s: str, local_now: datetime, tz_obj: ZoneInfo, *, iso_first: bool = False) -> int | None:
    if iso_first:
        iso_v = coerce_aware_iso(s, tz_obj)
        if iso_v is not None:
            return int(datetime.fromisoformat(iso_v).timestamp() * 1000)
    parsed = parse_chinese_natural_due(s, local_now, tz_obj)
    if parsed is not None:
        return int(datetime.fromisoformat(parsed[0]).timestamp() * 1000)
    iso_t = coerce_aware_iso(s, tz_obj)
    return int(datetime.fromisoformat(iso_t).timestamp() * 1000) if iso_t is not None else None


def _resolve_explicit_deadline_ms(
    text: str,
    raw_draft: dict[str, Any] | None,
    deadline_ms: int | None,
    local_now: datetime,
    tz_obj: ZoneInfo,
    pol: dict[str, Any],
) -> int | None:
    if isinstance(deadline_ms, int) and deadline_ms > 0:
        return deadline_ms
    has_sig = (not text) or text_has_explicit_time_signal(text, policy=pol)
    if not has_sig:
        return None
    if text:
        from_txt = _parse_due_string_ms(text, local_now, tz_obj, iso_first=False)
        if from_txt is not None:
            return from_txt
    raw_due = (raw_draft or {}).get("due_at") or (raw_draft or {}).get("deadline") if isinstance(raw_draft, dict) else None
    if isinstance(raw_due, str) and raw_due.strip():
        return _parse_due_string_ms(raw_due, local_now, tz_obj, iso_first=True)
    return None


def resolve_calendar_route(text: str, raw_draft: dict[str, Any] | None, playbook: dict[str, Any] | None, policy: dict[str, Any]) -> tuple[str, str]:
    routes = policy.get("calendar_routes") or {}
    explicit = str((raw_draft or {}).get("calendar_route") or "").strip().upper()
    if explicit in routes:
        return explicit, str(routes[explicit].get("label_zh") or explicit)
    blob = f"{text} {(raw_draft or {}).get('title') or ''} {(raw_draft or {}).get('objective') or ''}"
    if any(cue in blob for cue in (policy.get("meeting_route_cues") or ())):
        r = ROUTE_B_SHARED_MEETING
        return r, str((routes.get(r) or {}).get("label_zh") or r)
    r = str((playbook or {}).get("calendar_route") or policy.get("default_calendar_route") or ROUTE_A_PERSONAL_FREE)
    return r, str((routes.get(r) or {}).get("label_zh") or r)


def resolve_evidence_mode(text: str, standard_text: str, playbook: dict[str, Any] | None, policy: dict[str, Any]) -> str:
    blob = f"{text} {standard_text}"
    if any(cue in blob for cue in (policy.get("file_evidence_cues") or ())):
        return EVIDENCE_FILE_REQUIRED
    pb_mode = str((playbook or {}).get("default_evidence_mode") or "").strip()
    return pb_mode if pb_mode in (EVIDENCE_FILE_REQUIRED, EVIDENCE_TEXT_OR_FILE) else EVIDENCE_TEXT_OR_FILE


def build_meeting_merge_key(task_title: str, start_ms: int, end_ms: int) -> str:
    norm = _TOPIC_CLEAN_RE.sub("", str(task_title or "").casefold())[:40] or "meeting"
    return f"mtg:{start_ms // 60000}:{end_ms // 60000}:{norm}"


def _strip_misleading_daily_prefix(title: str, instruction_text: str, topology: str, policy: dict[str, Any]) -> str:
    if topology == TOPOLOGY_DAILY_RECURRING:
        return title
    if any(c in instruction_text for c in (policy.get("recurring_daily_cues") or ())):
        return title
    prefixes = tuple(policy.get("misleading_daily_title_prefixes") or ("每日", "每天", "天天"))
    cur = title.strip()
    for pfx in prefixes:
        if cur.startswith(pfx):
            stripped = _LEADING_TITLE_SEP_RE.sub("", cur[len(pfx):]).strip()
            return stripped or cur
    return cur


def _derive_clean_task_title(
    instruction_text: str,
    raw_draft: dict[str, Any] | None,
    playbook: dict[str, Any] | None,
    *,
    temporal_topology: str = "",
    policy: dict[str, Any] | None = None,
) -> str:
    pb = playbook if isinstance(playbook, dict) else {}
    pol = policy if isinstance(policy, dict) else load_l3_md_policy()
    draft_title = str((raw_draft or {}).get("title") or "").strip()
    if pb.get("preserve_playbook_title") and pb.get("title"):
        return str(pb["title"])
    if draft_title:
        cleaned_draft = _strip_misleading_daily_prefix(draft_title, str(instruction_text or ""), temporal_topology, pol)
        if cleaned_draft:
            return cleaned_draft[:120]
    cleaned = str(instruction_text or "").strip()
    return (cleaned[:48] if cleaned else str(pb.get("title") or "自定义履约安排"))


def _has_first_person_self_remind_phrase(blob: str, raw_draft: dict[str, Any] | None) -> bool:
    if not re.search(r"(?:提醒我|叫我|喊我|通知我)", blob) or "@" in blob:
        return False
    draft = raw_draft if isinstance(raw_draft, dict) else {}
    ass = str(draft.get("assignee_open_id") or draft.get("assignee_member_id") or "").strip()
    req = str(draft.get("requester_open_id") or draft.get("reviewer_member_id") or "").strip()
    return not (ass and req and ass != req)


def is_private_self_reminder_intent(
    instruction_text: str,
    raw_draft: dict[str, Any] | None = None,
    *,
    is_self_reminder: bool = False,
    issuer_is_owner: bool = True,
    policy: dict[str, Any] | None = None,
) -> bool:
    pol = policy if isinstance(policy, dict) else load_l3_md_policy()
    explicit = str((raw_draft or {}).get("calendar_route") or "").strip().upper()
    if explicit == ROUTE_P_MEMBER_PRIVATE:
        return True
    blob = f"{instruction_text} {(raw_draft or {}).get('title') or ''} {(raw_draft or {}).get('headline') or ''} {(raw_draft or {}).get('objective') or ''}"
    eff_self = is_self_reminder or _has_first_person_self_remind_phrase(blob, raw_draft)
    if not eff_self or any(mc in blob for mc in (pol.get("meeting_route_cues") or ())):
        return False
    return (not issuer_is_owner) or any(c in blob for c in (pol.get("private_self_reminder_cues") or ()))


def _derive_private_reminder_title(instruction_text: str, raw_draft: dict[str, Any] | None) -> str:
    draft = raw_draft if isinstance(raw_draft, dict) else {}
    for key in ("headline", "title"):
        cand = str(draft.get(key) or "").strip()
        if cand and not any(k in cand for k in ("履约契约", "督学契约")):
            stripped = _SELF_REMIND_TRIGGER_RE.sub("", cand).strip(" 。！!~～")
            return (stripped or cand)[:60]
    raw = _SELF_REMIND_TRIGGER_RE.sub("", str(instruction_text or "").strip()).strip(" 。！!~～")
    return (raw or str(instruction_text or "").strip() or "个人提醒")[:60]


def _humanize_private_temporal(t: TemporalSpec, tz_name: str = "Asia/Shanghai") -> TemporalSpec:
    if t.topology == TOPOLOGY_DAILY_RECURRING and t.nudge_times_local:
        return TemporalSpec(
            topology=t.topology,
            has_explicit_time=t.has_explicit_time,
            nudge_times_local=t.nudge_times_local,
            schedule_brief="每天 " + "、".join(t.nudge_times_local),
        )
    if t.topology == TOPOLOGY_DEADLINE and isinstance(t.deadline_ms, int):
        d_str = datetime.fromtimestamp(t.deadline_ms / 1000.0, tz=ZoneInfo(tz_name)).strftime("%Y-%m-%d %H:%M")
        return TemporalSpec(
            topology=t.topology,
            has_explicit_time=t.has_explicit_time,
            deadline_ms=t.deadline_ms,
            schedule_brief=d_str,
        )
    return t


def _select_playbook_id(
    route_id: str,
    topology: str,
    matched_playbook: dict[str, Any] | None,
    pb: dict[str, Any],
) -> str:
    if route_id == ROUTE_P_MEMBER_PRIVATE:
        return "personal_private_reminder_v1"
    if route_id == ROUTE_B_SHARED_MEETING and matched_playbook is None:
        return "meeting_coordination_v1"
    if topology == TOPOLOGY_TIME_WINDOW and matched_playbook is None:
        return "time_window_session_v1"
    return str(pb.get("playbook_id") or "composable_custom_obligation_v1")


def _resolve_route_title_and_evidence(
    is_priv: bool,
    instruction_text: str,
    raw_draft: dict[str, Any] | None,
    eff_matched: dict[str, Any] | None,
    pb: dict[str, Any],
    extracted_standard: str,
    temporal: TemporalSpec,
    tz_name: str,
    pol: dict[str, Any],
) -> tuple[TemporalSpec, str, str, str, str]:
    if is_priv:
        t_priv = _humanize_private_temporal(temporal, tz_name)
        r_cfg = (pol.get("calendar_routes") or {}).get(ROUTE_P_MEMBER_PRIVATE) or {}
        lbl = str(r_cfg.get("label_zh") or "个人私密日程 · 仅本人可见")
        return t_priv, ROUTE_P_MEMBER_PRIVATE, lbl, _derive_private_reminder_title(instruction_text, raw_draft), EVIDENCE_SELF_PRIVATE_PING
    r_id, r_lbl = resolve_calendar_route(instruction_text, raw_draft, pb, pol)
    t_title = _derive_clean_task_title(instruction_text, raw_draft, eff_matched, temporal_topology=temporal.topology, policy=pol)
    ev = resolve_evidence_mode(instruction_text, extracted_standard, eff_matched, pol)
    return temporal, r_id, r_lbl, t_title, ev


def compile_composable_obligation_spec(
    instruction_text: str,
    *,
    raw_draft: dict[str, Any] | None = None,
    matched_playbook: dict[str, Any] | None = None,
    fallback_playbook: dict[str, Any] | None = None,
    extracted_standard: str = "",
    deadline_ms: int | None = None,
    now_ms: int | None = None,
    tz_name: str = "Asia/Shanghai",
    is_self_reminder: bool = False,
    issuer_is_owner: bool = True,
) -> ComposableObligationSpec:
    """Compile any natural-language obligation into a pluggable, zero-elif state-machine spec."""
    pol = load_l3_md_policy()
    is_priv = is_private_self_reminder_intent(
        instruction_text, raw_draft, is_self_reminder=is_self_reminder, issuer_is_owner=issuer_is_owner, policy=pol
    )
    eff_matched = None if is_priv else matched_playbook
    pb = eff_matched if isinstance(eff_matched, dict) else (fallback_playbook or {})
    raw_temporal = compile_temporal_spec(
        instruction_text, raw_draft=raw_draft, playbook=eff_matched, deadline_ms=deadline_ms, now_ms=now_ms, tz_name=tz_name
    )
    temporal, route_id, route_label, title, ev_mode = _resolve_route_title_and_evidence(
        is_priv, instruction_text, raw_draft, eff_matched, pb, extracted_standard, raw_temporal, tz_name, pol
    )
    pb_id = _select_playbook_id(route_id, temporal.topology, eff_matched, pb)
    s_ms = temporal.window_start_ms or temporal.deadline_ms or 0
    e_ms = temporal.window_end_ms or (s_ms + 3600_000 if s_ms else 0)
    m_key = build_meeting_merge_key(title, s_ms, e_ms) if (route_id == ROUTE_B_SHARED_MEETING and s_ms) else ""
    return ComposableObligationSpec(
        playbook_id=pb_id,
        task_title=title,
        calendar_route=route_id,
        calendar_route_label=route_label,
        evidence_mode=ev_mode,
        temporal=temporal,
        requires_time_clarify=not temporal.has_explicit_time,
        meeting_merge_key=m_key,
    )
