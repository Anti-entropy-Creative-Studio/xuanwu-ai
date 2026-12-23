"""Workspace Business Plugin: Studio Task, Reminder & Schedule Draft Normalization.

Extracted from `triage_desk_protocol.py` (`ERR-04` separation of Harness kernel primitives vs.
Workspace business rules) while preserving 100% of the 13-field `registered_task_interaction._validated()`
contract and keeping every function well below R03 Gate 2 (`<= 35` AST branches).
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import re
from typing import Any
from zoneinfo import ZoneInfo

from xcsoa_runtime.tessera.grammar_manifest import (
    get_compiled_pattern,
    get_grammar_section,
    is_cancel_schedule_action,
    is_schedule_cancel_clear_intent,
)


TASK_PROPOSAL_PENDING_CONFIRM_ANSWER = "已整理好任务/提醒草案，请点击下方卡片确认后发出："
NO_ACTIVE_OBLIGATIONS_TO_CLEAR_ANSWER = "当前未查到待清除的活跃飞书提醒或日程（均已关闭或未创建）。"
BATCH_CLEAR_CONFIRM_ANSWER = "已检索到待清除的活跃飞书提醒与日程，请点击下方卡片确认后统一清除关闭："


def _safe_zoneinfo(tz_name: str = "Asia/Shanghai") -> Any:
    try:
        return ZoneInfo(str(tz_name or "Asia/Shanghai").strip() or "Asia/Shanghai")
    except Exception:
        return timezone(timedelta(hours=8))


def strip_account_suffix(name: str) -> str:
    cleaned = re.sub(r"\((?:WORK|PERSONAL)\)$", "", str(name or "").strip(), flags=re.IGNORECASE).strip()
    return get_compiled_pattern("roster_grammar", "cn_account_suffix_regex").sub("", cleaned).strip()


def _collect_member_roster_entries(
    task_ctx: dict[str, Any] | None,
    studio_roster: list[dict[str, Any]] | None,
) -> tuple[set[str], list[str], list[tuple[str, str, str, str]]]:
    known_ids: set[str] = set()
    owner_ids: list[str] = []
    raw_ctx_owners = (task_ctx.get("owners") or task_ctx.get("owner_member_ids")) if isinstance(task_ctx, dict) else None
    if isinstance(raw_ctx_owners, (list, tuple)):
        for oid in raw_ctx_owners:
            s_oid = str(oid or "").strip()
            if s_oid and s_oid not in owner_ids:
                owner_ids.append(s_oid)
    entries: list[tuple[str, str, str, str]] = []
    if isinstance(studio_roster, list):
        for m in studio_roster:
            if not isinstance(m, dict):
                continue
            sid = str(m.get("internal_member_id") or "").strip()
            if not sid:
                continue
            known_ids.add(sid)
            role_blob = f"{m.get('authority_role') or ''} {m.get('studio_role') or ''}".upper()
            if any(tok in role_blob for tok in ("OWNER", "BOSS", "LEADER", "主理人")) and sid not in owner_ids:
                owner_ids.append(sid)
            d_raw = str(m.get("display_name") or "").strip()
            acct_raw = str(m.get("account_type") or "").upper()
            if not acct_raw:
                acct_raw = "PERSONAL" if ("PERSONAL" in d_raw.upper() or "个人号" in d_raw) else ("WORK" if ("WORK" in d_raw.upper() or "工作号" in d_raw) else "")
            entries.append((sid, d_raw, str(m.get("canonical_name") or "").strip(), acct_raw))
    if isinstance(task_ctx, dict) and isinstance(task_ctx.get("members"), dict):
        for sid, dname in task_ctx["members"].items():
            sid_s = str(sid or "").strip()
            if sid_s and not any(e[0] == sid_s for e in entries):
                known_ids.add(sid_s)
                d_s = str(dname or "").strip()
                acct = "PERSONAL" if ("PERSONAL" in d_s.upper() or "个人号" in d_s) else ("WORK" if ("WORK" in d_s.upper() or "工作号" in d_s) else "")
                entries.append((sid_s, d_s, strip_account_suffix(d_s), acct))
            elif sid_s:
                known_ids.add(sid_s)
    return known_ids, owner_ids, entries


def _pick_member_entry(
    matches: list[tuple[str, str, str, str]],
    prefer_member_id: str | None,
    *,
    allow_prefer_self: bool = True,
) -> str:
    uniq = list({m[0]: m for m in matches}.values())
    if len(uniq) == 1:
        return uniq[0][0]
    if allow_prefer_self and prefer_member_id:
        for m in uniq:
            if m[0] == prefer_member_id:
                return m[0]
    work_only = [m for m in uniq if m[3] == "WORK"]
    if len(work_only) == 1:
        return work_only[0][0]
    return uniq[0][0]


def resolve_registered_member_id(
    value: Any,
    *,
    task_ctx: dict[str, Any] | None = None,
    studio_roster: list[dict[str, Any]] | None = None,
    prefer_member_id: str | None = None,
) -> str:
    """Resolve an internal_member_id or human display/canonical name into a registered internal_member_id."""
    if not isinstance(value, str) or not value.strip():
        return ""
    candidate = value.strip()
    known_ids, owner_ids, entries = _collect_member_roster_entries(task_ctx, studio_roster)
    if candidate in known_ids or candidate.startswith("mem_"):
        return candidate
    cand_cf = candidate.casefold()
    cand_base = strip_account_suffix(candidate).casefold()

    owner_aliases = frozenset(get_grammar_section("roster_grammar").get("owner_role_aliases", ()))
    if cand_base in owner_aliases:
        owner_entries = [e for e in entries if e[0] in owner_ids]
        if owner_entries:
            non_self = [e for e in owner_entries if not prefer_member_id or e[0] != prefer_member_id]
            return _pick_member_entry(non_self or owner_entries, prefer_member_id, allow_prefer_self=False)
        if owner_ids:
            return owner_ids[0]
        if len(entries) == 2 and prefer_member_id:
            other = [e for e in entries if e[0] != prefer_member_id]
            if len(other) == 1:
                return other[0][0]

    exact = [e for e in entries if e[1].casefold() == cand_cf or e[2].casefold() == cand_cf]
    if exact:
        return _pick_member_entry(exact, prefer_member_id)
    base_matches = [e for e in entries if strip_account_suffix(e[1]).casefold() == cand_base or strip_account_suffix(e[2]).casefold() == cand_base]
    if base_matches:
        return _pick_member_entry(base_matches, prefer_member_id)
    sub_matches = [e for e in entries if strip_account_suffix(e[2]) and strip_account_suffix(e[2]).casefold() in cand_cf]
    if len({m[0] for m in sub_matches}) == 1:
        return sub_matches[0][0]
    if len(cand_base) >= 2:
        suf_matches = [e for e in entries if strip_account_suffix(e[2]).casefold().endswith(cand_base) or strip_account_suffix(e[1]).casefold().endswith(cand_base)]
        if suf_matches and len({strip_account_suffix(e[2] or e[1]).casefold() for e in suf_matches}) == 1:
            return _pick_member_entry(suf_matches, prefer_member_id, allow_prefer_self=False)
    return candidate


def parse_cn_int(token: str) -> int | None:
    s = (token or "").strip()
    if not s:
        return None
    if s.isdigit():
        return int(s)
    tsec = get_grammar_section("calendar_time_grammar")
    digits: dict[str, int] = tsec.get("cn_digits") or {}
    ten_ch = str(tsec.get("ten_char") or "10")
    if s == ten_ch:
        return 10
    if ten_ch in s:
        left, right = s.split(ten_ch, 1)
        tens = 1 if not left else digits.get(left)
        ones = 0 if not right else digits.get(right)
        return (tens * 10 + ones) if (tens is not None and ones is not None) else None
    return digits.get(s) if len(s) == 1 else None


def resolve_day_offset_and_period(s: str, local_now: Any, tsec: dict[str, Any]) -> tuple[int | None, str]:
    default_period = ""
    for k, v in (tsec.get("morning_short_map") or {}).items():
        if k in s:
            default_period = str(v)
    for k, v in (tsec.get("evening_short_map") or {}).items():
        if k in s:
            default_period = str(v)
    for offset, key in ((3, "two_days_after_tomorrow"), (2, "day_after_tomorrow"), (1, "tomorrow_tokens"), (0, "today_tokens")):
        if any(tok in s for tok in (tsec.get(key) or ())):
            return offset, default_period
    m_wk = get_compiled_pattern("calendar_time_grammar", "weekday_expr_regex").search(s)
    if not m_wk:
        return None, default_period
    wd_map: dict[str, int] = tsec.get("cn_weekdays") or {}
    target_wd = wd_map.get(m_wk.group(2), 0)
    cur_wd = local_now.weekday()
    if m_wk.group(1) in set(tsec.get("next_week_prefixes") or ()):
        return (7 - cur_wd) + target_wd, default_period
    return (target_wd - cur_wd) % 7, default_period


def parse_chinese_natural_due(raw_text: Any, local_now: Any, tz_obj: Any) -> tuple[str, str] | None:
    """Deterministically parse relative & calendar time expressions via declarative `calendar_time_grammar`."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        return None
    s = raw_text.strip()
    tsec = get_grammar_section("calendar_time_grammar")
    if get_compiled_pattern("calendar_time_grammar", "half_hour_after_regex").search(s):
        return ((local_now + timedelta(minutes=30)).replace(microsecond=0).isoformat(), "INSTANT")
    for pat_key, max_val, mult, extra in (
        ("minutes_after_regex", 10080, 1, 0),
        ("hours_and_half_after_regex", 168, 60, 30),
        ("hours_after_regex", 720, 60, 0),
    ):
        m_rel = get_compiled_pattern("calendar_time_grammar", pat_key).search(s)
        if m_rel:
            val = parse_cn_int(m_rel.group(1))
            if val and 1 <= val <= max_val:
                return ((local_now + timedelta(minutes=val * mult + extra)).replace(microsecond=0).isoformat(), "INSTANT")

    day_offset, default_period = resolve_day_offset_and_period(s, local_now, tsec)
    m_period = get_compiled_pattern("calendar_time_grammar", "period_expr_regex").search(s)
    period = m_period.group(1) if m_period else default_period

    hour: int | None = None
    minute = 0
    m_colon = re.search(r"(?<![\d.])([01]?\d|2[0-3])\s*[:：.]\s*([0-5]\d)(?![\d.])", s)
    if m_colon:
        hour, minute = int(m_colon.group(1)), int(m_colon.group(2))
    else:
        m_clk = get_compiled_pattern("calendar_time_grammar", "cn_clock_expr_regex").search(s)
        if m_clk:
            hour = parse_cn_int(m_clk.group(1))
            sub = m_clk.group(2) or ""
            sub_map: dict[str, int] = tsec.get("sub_minute_tokens") or {}
            sub_num = m_clk.group(3) or m_clk.group(4) or ""
            if sub in sub_map:
                minute = int(sub_map[sub])
            elif sub_num:
                parsed_m = parse_cn_int(sub_num.lstrip(str(tsec.get("zero_chars") or "0")) or "0")
                if parsed_m is not None and 0 <= parsed_m <= 59:
                    minute = parsed_m

    if hour is None and day_offset is None:
        return None
    if hour is not None:
        if period in set(tsec.get("pm_periods") or ()) and 1 <= hour <= 11:
            hour += 12
        elif period == tsec.get("noon_token") and 1 <= hour <= 3:
            hour += 12
        elif period == tsec.get("midnight_token") and hour == 12:
            hour = 0
        if not 0 <= hour <= 23:
            return None
        target_dt = (local_now + timedelta(days=day_offset or 0)).replace(
            hour=hour, minute=minute, second=0, microsecond=0, tzinfo=tz_obj
        )
        if day_offset is None and target_dt <= local_now:
            target_dt = target_dt + timedelta(days=1)
        return (target_dt.isoformat(), "INSTANT")
    def_hr = 20 if period in set(tsec.get("evening_default_periods") or ()) else (
        15 if period in set(tsec.get("afternoon_default_periods") or ()) else 10
    )
    target_dt = (local_now + timedelta(days=day_offset or 0)).replace(hour=def_hr, minute=0, second=0, microsecond=0, tzinfo=tz_obj)
    return (target_dt.isoformat(), "INSTANT")


def coerce_aware_iso(value: Any, tz_obj: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    s = value.strip().replace(" ", "T")
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=tz_obj)
    return dt.replace(microsecond=0).isoformat()


def looks_like_task_interaction_draft(obj: Any) -> bool:
    """Return True when a parsed JSON dict looks like a task/reminder/calendar interaction payload."""
    if not isinstance(obj, dict) or not obj:
        return False
    if obj.get("action") in ("PROPOSE", "RESCHEDULE", "CANCEL_TASK", "CLEAR_OBLIGATIONS", "CANCEL_OBLIGATIONS", "PROGRESS", "BLOCK", "EXTENSION_REQUEST", "SUBMIT", "VIEW_TASK"):
        return True
    task_markers = (
        "assignee_member_id", "assignee", "assignee_name", "target_member", "member_name",
        "create_feishu_calendar", "create_calendar", "followup_schedule", "due_precision",
        "reviewer_member_id", "acceptance_criteria", "deliverables",
    )
    if any(k in obj for k in task_markers):
        return True
    return bool(isinstance(obj.get("title"), str) and isinstance(obj.get("objective"), str))


def _normalize_cancel_or_clear_action(action: str, src: dict[str, Any]) -> dict[str, Any]:
    out_ch: dict[str, Any] = {"action": action}
    for key in ("task_id", "keyword", "assignee_name", "target_member"):
        val = str(src.get(key) or "").strip()
        if val:
            out_ch[key] = val
    for list_key in ("target_members", "obligation_ids", "draft_ids"):
        raw_val = src.get(list_key)
        if isinstance(raw_val, (list, tuple)) and raw_val:
            out_ch[list_key] = [str(x).strip() for x in raw_val if str(x).strip()]
    return out_ch


def _normalize_non_propose_task_action(action: str, src: dict[str, Any], tz_obj: Any) -> dict[str, Any] | None:
    if is_cancel_schedule_action(action):
        return _normalize_cancel_or_clear_action(action, src)
    if action == "RESCHEDULE":
        out_ch: dict[str, Any] = {"action": action}
        if src.get("task_id"):
            out_ch["task_id"] = str(src["task_id"]).strip()
        if src.get("revision") is not None:
            try:
                out_ch["revision"] = int(src["revision"])
            except (TypeError, ValueError):
                pass
        if src.get("due_at"):
            raw_due = str(src["due_at"]).strip()
            if len(raw_due) == 10:
                try:
                    date.fromisoformat(raw_due)
                    out_ch["due_at"] = raw_due
                    out_ch["due_precision"] = "DATE"
                except ValueError:
                    pass
            if "due_at" not in out_ch:
                iso_d = coerce_aware_iso(raw_due, tz_obj)
                if iso_d:
                    out_ch["due_at"] = iso_d
                    out_ch["due_precision"] = "INSTANT"
        return out_ch
    if action in ("PROGRESS", "BLOCK", "EXTENSION_REQUEST", "SUBMIT", "VIEW_TASK"):
        out_m: dict[str, Any] = {"action": action}
        for k in ("task_id", "detail", "message_ref", "ordinal"):
            if k in src and src[k] is not None:
                out_m[k] = src[k]
        return out_m
    return None


def _resolve_propose_due_and_followups(
    src: dict[str, Any],
    ctx: dict[str, Any],
    user_text: str,
    tz_obj: ZoneInfo,
    is_self: bool,
) -> tuple[str, str, list[str]]:
    local_now = None
    if isinstance(ctx.get("local_now_iso"), str) and ctx["local_now_iso"].strip():
        try:
            local_now = datetime.fromisoformat(ctx["local_now_iso"].strip())
            if local_now.tzinfo is None:
                local_now = local_now.replace(tzinfo=tz_obj)
        except ValueError:
            local_now = None
    if local_now is None:
        local_now = datetime.now(tz_obj).replace(microsecond=0)

    raw_due = src.get("due_at") or src.get("deadline") or src.get("due") or src.get("due_time")
    due_at = ""
    due_precision = ""
    if isinstance(raw_due, str) and raw_due.strip():
        rd = raw_due.strip()
        if len(rd) == 10:
            try:
                date.fromisoformat(rd)
                due_at, due_precision = rd, "DATE"
            except ValueError:
                pass
        if not due_at:
            iso_val = coerce_aware_iso(rd, tz_obj)
            if iso_val:
                due_at, due_precision = iso_val, "INSTANT"
        if not due_at:
            cn_parsed = parse_chinese_natural_due(rd, local_now, tz_obj)
            if cn_parsed:
                due_at, due_precision = cn_parsed
    if not due_at and isinstance(user_text, str) and user_text.strip():
        cn_user = parse_chinese_natural_due(user_text, local_now, tz_obj)
        if cn_user:
            due_at, due_precision = cn_user
    if not due_at:
        due_at = (local_now + timedelta(minutes=30)).replace(microsecond=0).isoformat()
        due_precision = "INSTANT"

    raw_followups = src.get("followup_schedule")
    followups: list[str] = []
    if isinstance(raw_followups, str) and raw_followups.strip():
        raw_followups = [raw_followups.strip()]
    if isinstance(raw_followups, list):
        for item in raw_followups:
            iso_f = coerce_aware_iso(item, tz_obj)
            if iso_f and iso_f not in followups:
                followups.append(iso_f)
        followups = followups[:32]
    elif raw_followups is None and is_self and due_precision == "INSTANT":
        followups = [due_at]
    return due_at, due_precision, followups


def _resolve_propose_calendar_fields(
    src: dict[str, Any],
    user_text: str,
    tz_obj: ZoneInfo,
) -> tuple[bool, dict[str, Any]]:
    raw_cal_flag = src.get("create_feishu_calendar")
    if raw_cal_flag is None:
        for alt_k in ("create_calendar", "add_calendar", "calendar_enabled"):
            if alt_k in src:
                raw_cal_flag = src[alt_k]
                break
    raw_cal_obj = src.get("calendar") if isinstance(src.get("calendar"), dict) else {}
    if isinstance(raw_cal_flag, bool):
        create_cal = raw_cal_flag
    elif isinstance(raw_cal_flag, str):
        yes_toks = set(get_grammar_section("calendar_time_grammar").get("yes_tokens", ("true", "1", "yes")))
        create_cal = raw_cal_flag.strip().lower() in yes_toks
    else:
        cal_cues = get_grammar_section("calendar_time_grammar").get("calendar_create_cues", ())
        create_cal = bool(raw_cal_obj.get("start_at") or raw_cal_obj.get("end_at")) or (
            isinstance(user_text, str) and any(k in user_text for k in cal_cues)
        )

    cal_norm: dict[str, Any] = {}
    if not create_cal or not isinstance(raw_cal_obj, dict):
        return create_cal, cal_norm
    s_iso = coerce_aware_iso(raw_cal_obj.get("start_at"), tz_obj)
    e_iso = coerce_aware_iso(raw_cal_obj.get("end_at"), tz_obj)
    if s_iso and not e_iso:
        e_iso = (datetime.fromisoformat(s_iso) + timedelta(minutes=30)).replace(microsecond=0).isoformat()
    elif e_iso and not s_iso:
        s_iso = (datetime.fromisoformat(e_iso) - timedelta(minutes=30)).replace(microsecond=0).isoformat()
    if s_iso and e_iso:
        s_dt, e_dt = datetime.fromisoformat(s_iso), datetime.fromisoformat(e_iso)
        if e_dt <= s_dt:
            e_iso = (s_dt + timedelta(minutes=30)).replace(microsecond=0).isoformat()
        cal_norm["start_at"], cal_norm["end_at"] = s_iso, e_iso
    rems = raw_cal_obj.get("reminder_minutes")
    if isinstance(rems, int) and rems >= 0:
        cal_norm["reminder_minutes"] = [rems]
    elif isinstance(rems, list):
        clean_rems = [int(v) for v in rems if type(v) is int and v >= 0]
        if clean_rems:
            cal_norm["reminder_minutes"] = clean_rems
    for opt_k in ("calendar_id", "attendee_open_id"):
        if isinstance(raw_cal_obj.get(opt_k), str) and raw_cal_obj[opt_k].strip():
            cal_norm[opt_k] = raw_cal_obj[opt_k].strip()
    return create_cal, cal_norm


def _normalize_task_str_list(val: Any, default_items: list[str]) -> list[str]:
    if isinstance(val, str) and val.strip():
        return [val.strip()[:800]]
    if isinstance(val, list):
        cleaned = [str(x).strip()[:800] for x in val if isinstance(x, (str, int, float)) and str(x).strip()]
        if cleaned:
            return cleaned[:16]
    return list(default_items)


def normalize_task_interaction_draft(
    raw: dict[str, Any],
    *,
    task_ctx: dict[str, Any] | None = None,
    studio_roster: list[dict[str, Any]] | None = None,
    user_text: str = "",
) -> dict[str, Any]:
    """Normalize a task/reminder/calendar JSON draft to satisfy registered_task_interaction._validated() (<= 20 branches)."""
    ctx = task_ctx if isinstance(task_ctx, dict) else {}
    src = dict(raw) if isinstance(raw, dict) else {}
    action = str(src.get("action") or "PROPOSE").strip().upper()
    if action == "PROPOSE" and is_schedule_cancel_clear_intent(user_text):
        return _normalize_cancel_or_clear_action("CLEAR_OBLIGATIONS", src)
    tz_name = str(src.get("timezone") or ctx.get("timezone") or "Asia/Shanghai").strip()
    tz_obj = _safe_zoneinfo(tz_name)

    non_propose = _normalize_non_propose_task_action(action, src, tz_obj)
    if non_propose is not None:
        return non_propose

    issuer_id = str(ctx.get("member_id") or src.get("issuer_member_id") or "").strip()
    issuer_open_id = str(ctx.get("issuer_open_id") or "").strip()
    reviewers = [str(r).strip() for r in (ctx.get("reviewers") or ()) if str(r).strip()]
    project_scope = str(src.get("project_scope") or ctx.get("project_scope") or "studio-pilot").strip()
    raw_assignee = (
        src.get("assignee_name")
        or src.get("assignee_member_id")
        or src.get("assignee")
        or src.get("target_member")
        or src.get("member_name")
        or ""
    )
    assignee_id = _bind_normalized_assignee_id(
        raw_assignee,
        src=src,
        task_ctx=ctx,
        studio_roster=studio_roster,
        issuer_id=issuer_id,
        issuer_open_id=issuer_open_id,
        user_text=user_text,
    )

    raw_reviewer = src.get("reviewer_member_id") or src.get("reviewer") or src.get("reviewer_name") or ""
    reviewer_id = resolve_registered_member_id(
        raw_reviewer, task_ctx=ctx, studio_roster=studio_roster, prefer_member_id=issuer_id or None
    )
    is_self = bool(issuer_id and assignee_id == issuer_id)
    if is_self:
        reviewer_id = issuer_id
    elif not reviewer_id or reviewer_id == assignee_id or (reviewers and reviewer_id not in reviewers):
        if issuer_id and issuer_id != assignee_id and (not reviewers or issuer_id in reviewers):
            reviewer_id = issuer_id
        else:
            reviewer_id = next((r for r in reviewers if r != assignee_id), "") or issuer_id

    raw_obj = str(src.get("objective") or src.get("description") or src.get("detail") or src.get("content") or src.get("goal") or "").strip()
    raw_title = str(src.get("title") or src.get("name") or src.get("summary") or "").strip() or (raw_obj[:48] if raw_obj else "工作室任务提醒")
    title = raw_title[:1600]
    objective = (raw_obj or raw_title)[:1600]

    due_at, due_precision, followups = _resolve_propose_due_and_followups(src, ctx, user_text, tz_obj, is_self)
    create_cal, cal_norm = _resolve_propose_calendar_fields(src, user_text, tz_obj)

    out: dict[str, Any] = {
        "action": "PROPOSE",
        "title": title,
        "objective": objective,
        "assignee_member_id": assignee_id,
        "project_scope": project_scope,
        "due_at": due_at,
        "due_precision": due_precision,
        "timezone": tz_name,
        "deliverables": _normalize_task_str_list(src.get("deliverables"), [LEGACY_ACK_DELIVERABLE]),
        "acceptance_criteria": _normalize_task_str_list(src.get("acceptance_criteria"), ["成员点击确认收到回执"]),
        "reviewer_member_id": reviewer_id,
        "followup_schedule": followups,
        "create_feishu_calendar": create_cal,
        "calendar": cal_norm,
    }
    if isinstance(src.get("proposal_id"), str) and src["proposal_id"].strip():
        out["proposal_id"] = src["proposal_id"].strip()
    for slot_key, max_len in (("scene_badge", 16), ("headline", 80), ("human_summary", 240), ("calendar_route", 64)):
        if isinstance(src.get(slot_key), str) and src[slot_key].strip():
            out[slot_key] = src[slot_key].strip()[:max_len]
    # Pure function (v1.0.33.11 WP-2): zero mid-inference L3 card side effects here.
    return out


LEGACY_ACK_DELIVERABLE = "按通知事项执行"
_FEISHU_OPEN_ID_RE = re.compile(r"^ou_[A-Za-z0-9_-]+$")
_STANDARD_BOILERPLATE = frozenset({LEGACY_ACK_DELIVERABLE, "成员点击确认收到回执"})
_DIGIT_RE = re.compile(r"\d")


def _has_explicit_self_cue(user_text: str) -> bool:
    s = str(user_text or "")
    return "提醒我" in s or "提醒自己" in s


def _bind_normalized_assignee_id(
    raw_assignee: Any,
    *,
    src: dict[str, Any],
    task_ctx: dict[str, Any],
    studio_roster: list[dict[str, Any]] | None,
    issuer_id: str,
    issuer_open_id: str,
    user_text: str = "",
) -> str:
    """Bind assignee strictly via table-driven RosterSlotBinder (zero silent fallback to issuer_id / roster[0])."""
    from xcsoa_runtime.l3.slot_state_machine import RosterSlotBinder
    binder = RosterSlotBinder(studio_roster, task_ctx=task_ctx)
    is_self_intent = bool(src.get("is_self_reminder")) or (
        not str(raw_assignee or "").strip()
        and (binder.is_single_member_issuer(issuer_id, issuer_open_id) or _has_explicit_self_cue(user_text))
    )
    res = binder.bind(
        raw_assignee,
        issuer_member_id=issuer_id,
        issuer_open_id=issuer_open_id,
        is_self_intent=is_self_intent,
    )
    if res.record is not None:
        return res.record.internal_member_id
    return ""


def _default_deliverables(l3_delegation: dict[str, Any] | None) -> list[str]:
    """v1.0.33.9: evidence-obligation drafts never get the vague acknowledgement default; they carry the
    Playbook standard hint and are delegated to the L3 inline-standard commit card instead."""
    if l3_delegation:
        return [str(l3_delegation.get("standard_prompt_hint") or "")[:800] or "L3"]
    return [LEGACY_ACK_DELIVERABLE]


def _catalog_standard_prompt_hints() -> frozenset[str]:
    try:
        from xcsoa_runtime.l3.playbook_matcher import load_playbook_catalog
        cat = load_playbook_catalog()
        return frozenset(
            str(pb.get("default_standard_prompt_hint") or "").strip()
            for pb in (cat.get("playbooks") or ())
            if isinstance(pb, dict) and str(pb.get("default_standard_prompt_hint") or "").strip()
        )
    except Exception:
        return frozenset()


def _roster_open_id_for(val: str, studio_roster: list[dict[str, Any]] | None) -> str:
    fallback = ""
    for row in studio_roster or ():
        if not isinstance(row, dict) or str(row.get("internal_member_id") or "").strip() != val:
            continue
        oid = str(row.get("open_id") or "").strip()
        if _FEISHU_OPEN_ID_RE.fullmatch(oid):
            if row.get("p2p_reachable"):
                return oid
            fallback = fallback or oid
    return fallback


def resolve_feishu_open_id(
    member_or_open_id: Any,
    *,
    task_ctx: dict[str, Any] | None,
    studio_roster: list[dict[str, Any]] | None,
    is_issuer: bool = False,
) -> str:
    """Resolve an internal_member_id (mem_...) or Feishu open_id (ou_...) strictly into a valid ou_... open_id."""
    val = str(member_or_open_id or "").strip()
    if _FEISHU_OPEN_ID_RE.fullmatch(val):
        return val
    ctx = task_ctx if isinstance(task_ctx, dict) else {}
    open_map = ctx.get("member_open_ids")
    if val and isinstance(open_map, dict):
        mapped = str(open_map.get(val) or "").strip()
        if _FEISHU_OPEN_ID_RE.fullmatch(mapped):
            return mapped
    if is_issuer:
        iss = str(ctx.get("issuer_open_id") or "").strip()
        if _FEISHU_OPEN_ID_RE.fullmatch(iss):
            return iss
    return _roster_open_id_for(val, studio_roster) if val else ""


def _extract_initial_standard_hint(src: dict[str, Any]) -> str:
    """Extract concrete quantified standard hints while leaving vague placeholders empty for inline user input."""
    excluded = _STANDARD_BOILERPLATE | _catalog_standard_prompt_hints()
    explicit = str(src.get("extracted_standard") or "").strip()
    if explicit and explicit not in excluded:
        return explicit[:800]
    items: list[str] = []
    for key in ("deliverables", "acceptance_criteria"):
        val = src.get(key)
        seq = (val,) if isinstance(val, str) else (val if isinstance(val, (list, tuple)) else ())
        for elem in seq:
            txt = str(elem or "").strip()
            if txt and txt not in excluded and _DIGIT_RE.search(txt) and txt not in items:
                items.append(txt)
    return "；".join(items)[:800]


def _resolve_ref_now_ms(ctx: dict[str, Any]) -> int | None:
    iso_s = coerce_aware_iso(ctx.get("local_now_iso"), _safe_zoneinfo(str(ctx.get("timezone") or "Asia/Shanghai")))
    return int(datetime.fromisoformat(iso_s).timestamp() * 1000) if iso_s else None


def _is_owner_issuer(
    issuer_id: str,
    leader_open_id: str,
    ctx: dict[str, Any],
    studio_roster: list[dict[str, Any]] | None,
    binder: Any,
) -> bool:
    if str(ctx.get("card_tier_mode") or "").strip() == "MEMBER_SELF_AND_PEER_INVITE":
        return False
    _known, owner_ids, _entries = _collect_member_roster_entries(ctx, studio_roster)
    if not owner_ids:
        return True
    iss_rec = binder.resolve_issuer(issuer_id, leader_open_id)
    return bool((issuer_id and issuer_id in owner_ids) or (iss_rec is not None and iss_rec.internal_member_id in owner_ids))


def build_staged_l3_slot_payload(
    src: dict[str, Any],
    *,
    task_ctx: dict[str, Any] | None,
    studio_roster: list[dict[str, Any]] | None,
    user_text: str,
    work_id: str,
    work_revision: int,
) -> dict[str, Any] | None:
    """Pure WP-1/WP-2/v1.0.33.12 slot staging builder: resolves human name & composable L3 spec with 0 network I/O."""
    if not isinstance(src, dict):
        return None
    action = str(src.get("action") or "PROPOSE").strip().upper()
    if is_cancel_schedule_action(action) or action != "PROPOSE" or is_schedule_cancel_clear_intent(user_text):
        return None
    from xcsoa_runtime.l3.composable_state_machine import (
        TOPOLOGY_DAILY_RECURRING,
        TOPOLOGY_TIME_WINDOW,
        TOPOLOGY_WEEKLY_RECURRING,
        compile_composable_obligation_spec,
    )
    from xcsoa_runtime.l3.playbook_matcher import L3PlaybookMatcher, load_playbook_catalog
    from xcsoa_runtime.l3.slot_state_machine import (
        BIND_STATUS_BOUND_UNIQUE,
        BIND_STATUS_SELF_REMINDER,
        RosterSlotBinder,
    )
    ctx = task_ctx if isinstance(task_ctx, dict) else {}
    issuer_id = str(ctx.get("member_id") or src.get("issuer_member_id") or "").strip()
    leader_open_id = resolve_feishu_open_id(issuer_id, task_ctx=ctx, studio_roster=studio_roster, is_issuer=True)
    raw_assignee = (
        src.get("assignee_name")
        or src.get("assignee_member_id")
        or src.get("assignee")
        or src.get("target_member")
        or src.get("member_name")
        or ""
    )
    binder = RosterSlotBinder(studio_roster, task_ctx=ctx)
    is_self_intent = bool(src.get("is_self_reminder")) or (
        not str(raw_assignee).strip()
        and (binder.is_single_member_issuer(issuer_id, leader_open_id) or _has_explicit_self_cue(user_text))
    )
    bind_res = binder.bind(
        raw_assignee,
        issuer_member_id=issuer_id,
        issuer_open_id=leader_open_id,
        is_self_intent=is_self_intent,
    )
    rec = bind_res.record
    eff_text = str(user_text or src.get("objective") or src.get("title") or "")[:1000]
    extracted_std = _extract_initial_standard_hint(src)
    issuer_is_owner = _is_owner_issuer(issuer_id, leader_open_id, ctx, studio_roster, binder)
    is_self_bound = bind_res.status == BIND_STATUS_SELF_REMINDER
    cat = load_playbook_catalog()
    lex_match = L3PlaybookMatcher(catalog=cat, embed_fn=None).match(eff_text)
    spec = compile_composable_obligation_spec(
        eff_text,
        raw_draft=src,
        matched_playbook=lex_match["playbook"] if lex_match["matched"] else None,
        fallback_playbook=cat.get("composable_fallback_archetype") or {},
        extracted_standard=extracted_std,
        now_ms=_resolve_ref_now_ms(ctx),
        tz_name=str(ctx.get("timezone") or "Asia/Shanghai"),
        is_self_reminder=is_self_bound,
        issuer_is_owner=issuer_is_owner,
    )
    allow_composable = bool(
        (issuer_is_owner and bind_res.status == BIND_STATUS_BOUND_UNIQUE)
        or (
            is_self_bound
            and (
                bool(src.get("_from_card_propose"))
                or bool(src.get("create_feishu_calendar"))
                or spec.temporal.topology in (TOPOLOGY_TIME_WINDOW, TOPOLOGY_DAILY_RECURRING, TOPOLOGY_WEEKLY_RECURRING)
            )
        )
    )
    return {
        "revision": int(work_revision),
        "origin_work_id": str(work_id or ctx.get("work_id") or ""),
        "bind_status": bind_res.status,
        "bind_reason": bind_res.reason,
        "raw_assignee": bind_res.raw_query,
        "leader_open_id": leader_open_id,
        "assignee_open_id": rec.open_id if rec is not None else "",
        "assignee_member_id": rec.internal_member_id if rec is not None else "",
        "assignee_name": rec.canonical_name if rec is not None else "",
        "candidates": [c.as_dict() for c in bind_res.candidates],
        "instruction_text": eff_text,
        "extracted_standard": extracted_std,
        "title": str(src.get("title") or "")[:200],
        "task_title": spec.task_title,
        "calendar_route": spec.calendar_route,
        "calendar_route_label": spec.calendar_route_label,
        "evidence_mode": spec.evidence_mode,
        "temporal_topology": spec.temporal.topology,
        "schedule_brief": spec.temporal.schedule_brief,
        "issuer_is_owner": issuer_is_owner,
        "allow_composable_l3": allow_composable,
        "requires_time_clarify": bool(allow_composable and spec.requires_time_clarify),
        "raw_draft": {
            k: src[k]
            for k in (
                "action", "title", "objective", "due_at", "deadline", "start_at", "end_at",
                "calendar", "calendar_route", "followup_schedule", "scene_badge", "headline", "human_summary",
            )
            if k in src
        },
    }


def _resolve_l3_assignee_display_name(
    assignee_id: str,
    assignee_open_id: str,
    task_ctx: dict[str, Any],
    studio_roster: list[dict[str, Any]] | None,
) -> str:
    members = task_ctx.get("members") if isinstance(task_ctx.get("members"), dict) else {}
    direct = str(members.get(assignee_id) or members.get(assignee_open_id) or "").strip()
    if direct:
        return direct
    for row in (studio_roster if isinstance(studio_roster, list) else ()):
        if isinstance(row, dict) and (row.get("internal_member_id") == assignee_id or row.get("open_id") == assignee_open_id):
            name = str(row.get("canonical_name") or row.get("display_name") or "").strip()
            if name:
                return name
    return ""


def delegate_obligation_draft_to_l3(
    src: dict[str, Any],
    *,
    task_ctx: dict[str, Any],
    user_text: str,
    issuer_id: str,
    assignee_id: str,
    studio_roster: list[dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Explicit post-reply boundary delegation to ``L3Kernel`` (never called mid-inference)."""
    leader_open_id = resolve_feishu_open_id(issuer_id, task_ctx=task_ctx, studio_roster=studio_roster, is_issuer=True)
    assignee_open_id = resolve_feishu_open_id(assignee_id, task_ctx=task_ctx, studio_roster=studio_roster, is_issuer=False)
    if not leader_open_id or not assignee_open_id or leader_open_id == assignee_open_id:
        return None
    try:
        from xcsoa_runtime.l3.kernel import get_active_l3_kernel
        kernel = get_active_l3_kernel()
        if kernel is None:
            return None
        proposal = kernel.propose_obligation(
            instruction_text=str(user_text or "")[:1000],
            leader_open_id=leader_open_id,
            assignee_open_id=assignee_open_id,
            origin_work_id=str(task_ctx.get("work_id") or task_ctx.get("origin_work_id") or ""),
            assignee_name=_resolve_l3_assignee_display_name(assignee_id, assignee_open_id, task_ctx, studio_roster),
            extracted_standard=_extract_initial_standard_hint(src),
            raw_draft=src,
            allow_composable_fallback=True,
        )
    except Exception:
        return None
    if not proposal:
        return None
    pb = proposal["match"]["playbook"] or {}
    return {"draft_id": proposal["draft"]["draft_id"], "playbook_id": pb.get("playbook_id"),
            "score": proposal["match"]["score"], "standard_prompt_hint": pb.get("default_standard_prompt_hint", ""),
            "commit_card": "L3_COMMIT_CARD_SENT" if proposal.get("delivery") else "L3_COMMIT_CARD_REUSED"}


def enforce_unapproved_task_proposal_answer(dec: dict[str, Any], *, is_task_followup: bool = False) -> dict[str, Any]:
    """Host-level hard guard: unapproved TASK_OR_REMINDER proposals never emit premature-sent claims."""
    if isinstance(dec, dict) and dec.get("kind") == "final" and isinstance(dec.get("task_interaction"), dict) and not is_task_followup:
        act = str(dec["task_interaction"].get("action") or "PROPOSE").strip().upper()
        if not is_cancel_schedule_action(act):
            dec["answer"] = TASK_PROPOSAL_PENDING_CONFIRM_ANSWER
    return dec


def _collect_cancel_raw_targets(raw_draft: dict[str, Any] | None) -> list[str]:
    if not isinstance(raw_draft, dict):
        return []
    out: list[str] = []
    for k in ("target_members", "assignee_names", "assignees"):
        val = raw_draft.get(k)
        if isinstance(val, (list, tuple)):
            out.extend(str(x).strip() for x in val if str(x).strip())
    for k in ("assignee_name", "assignee_member_id", "assignee", "target_member", "member_name"):
        val = str(raw_draft.get(k) or "").strip()
        if val:
            out.append(val)
    return out


def build_batch_clear_obligations_outcome(
    *,
    user_text: str,
    raw_draft: dict[str, Any] | None = None,
    task_ctx: dict[str, Any] | None = None,
    studio_roster: list[dict[str, Any]] | None = None,
    kernel: Any = None,
    local_reminders: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
) -> dict[str, Any]:
    """Resolve 1..N target members, query active cancellable obligations, and build 0-hit text or Schema 2.0 confirm card."""
    from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_batch_cancel_confirm_card
    from xcsoa_runtime.l3.kernel import get_active_l3_kernel
    from xcsoa_runtime.l3.slot_state_machine import RosterSlotBinder

    ctx = task_ctx if isinstance(task_ctx, dict) else {}
    issuer_id = str(ctx.get("member_id") or "").strip()
    operator_open_id = resolve_feishu_open_id(issuer_id, task_ctx=ctx, studio_roster=studio_roster, is_issuer=True)
    binder = RosterSlotBinder(studio_roster, task_ctx=ctx)
    targets = binder.bind_all_mentioned(
        user_text,
        raw_assignees=_collect_cancel_raw_targets(raw_draft),
        issuer_member_id=issuer_id,
        issuer_open_id=operator_open_id,
    )
    target_open_ids = tuple(rec.open_id for rec in targets if rec.open_id)
    target_names = [rec.canonical_name for rec in targets if rec.canonical_name]
    eff_kernel = kernel if kernel is not None else get_active_l3_kernel()
    kw = str((raw_draft or {}).get("keyword") or "").strip()
    if eff_kernel is None:
        return {
            "matched_count": 0,
            "answer": NO_ACTIVE_OBLIGATIONS_TO_CLEAR_ANSWER,
            "confirm_card": None,
            "target_members": [r.as_dict() for r in targets],
            "obligation_ids": [],
            "draft_ids": [],
            "reminder_ids": [],
            "items": [],
        }
    queried = eff_kernel.query_cancellable_obligations(
        operator_open_id=operator_open_id,
        assignee_open_ids=target_open_ids,
        keyword=kw,
        include_drafts=True,
        local_reminders=local_reminders,
    )
    if int(queried.get("total_count") or 0) <= 0:
        return {
            "matched_count": 0,
            "answer": NO_ACTIVE_OBLIGATIONS_TO_CLEAR_ANSWER,
            "confirm_card": None,
            "target_members": [r.as_dict() for r in targets],
            "obligation_ids": [],
            "draft_ids": [],
            "reminder_ids": [],
            "items": [],
        }
    card = build_l3_batch_cancel_confirm_card(
        items=queried["items"],
        obligation_ids=queried["obligation_ids"],
        draft_ids=queried["draft_ids"],
        reminder_ids=queried["reminder_ids"],
        operator_open_id=operator_open_id,
        target_names=target_names,
    )
    return {
        "matched_count": int(queried["total_count"]),
        "answer": BATCH_CLEAR_CONFIRM_ANSWER,
        "confirm_card": card,
        "target_members": [r.as_dict() for r in targets],
        "obligation_ids": queried["obligation_ids"],
        "draft_ids": queried["draft_ids"],
        "reminder_ids": queried["reminder_ids"],
        "items": queried["items"],
    }


def normalize_task_draft_for_interaction(
    *,
    raw_draft: dict[str, Any],
    user_text: str = "",
    task_ctx: dict[str, Any] | None = None,
    studio_roster: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Alias wrapper for normalize_task_interaction_draft."""
    return normalize_task_interaction_draft(
        raw_draft,
        task_ctx=task_ctx,
        studio_roster=studio_roster,
        user_text=user_text,
    )
