"""L3 declarative dual-route & dual-edition calendar sync port (v1.0.33.13-turtle).

Driven declaratively by ``prompts/16_l3_composable_state_machine_and_calendar_routes_v1.md``:
* **Personal Edition (``personal_solo``)**: personal calendar sync + native Feishu ``reminders`` (10m)
  + ``free_busy_status="free"``, ``visibility="default"``, zero multi-member ACL or group board noise.
* **Studio Team Edition (``personal_solo``, Strategy B)**: writes events to the Studio Public Shared
  Calendar (``permissions="public"``, ``visibility="public"``, ``reader`` ACL synced once per studio
  member) while ``CALENDAR_INVITE`` **still invites ONLY** ``assignee_open_id`` on Route A. Every
  obligation maps to 1 global ``event_id`` (zero duplication), assignee gets native Feishu alarm
  without red conflict badges, teammates' personal calendars stay clean, and everyone can view all
  today/tomorrow tasks in the Studio Shared Calendar & regular-group member calendar.
* **Full Lifecycle Sync**: ``sync`` (``CALENDAR_CREATE`` + ``CALENDAR_INVITE``), ``reschedule_event``
  (``CALENDAR_RESCHEDULE`` ``PATCH``), and ``cancel_event`` (``CALENDAR_CANCEL`` ``DELETE``).
* Any 403 / non-zero code degrades gracefully to ``DEGRADED_LOCAL_CLOCK_ACTIVE``.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
import uuid
from typing import Any, Callable

from xcsoa_runtime.l3.composable_state_machine import (
    ROUTE_A_PERSONAL_FREE,
    ROUTE_B_SHARED_MEETING,
    ROUTE_P_MEMBER_PRIVATE,
    build_meeting_merge_key,
    load_l3_md_policy,
    resolve_edition_profile,
)

CST = timezone(timedelta(hours=8))
SYNCED_ROUTE_A = "SYNCED_ROUTE_A_FREE"
SYNCED_ROUTE_B = "SYNCED_ROUTE_B_MEETING"
SYNCED_ROUTE_P = "SYNCED_ROUTE_P_PRIVATE"
SYNCED = SYNCED_ROUTE_A
RESCHEDULED = "CALENDAR_EVENT_RESCHEDULED"
CANCELLED = "CALENDAR_EVENT_CANCELLED"
DEGRADED = "DEGRADED_LOCAL_CLOCK_ACTIVE"
SKIPPED = "SKIPPED_NO_CALENDAR"

_OPEN_ID_RE = re.compile(r"^ou_[A-Za-z0-9_-]+$")


def _ics_escape(text: str) -> str:
    return (str(text or "").replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\n", "\\n"))


def _fmt_local(ms: int) -> str:
    return datetime.fromtimestamp(int(ms) / 1000.0, tz=CST).strftime("%Y%m%dT%H%M%S")


def three_party_attendees(*, study_group_chat_id: str, assignee_open_id: str, leader_open_id: str) -> list[dict[str, str]]:
    """Legacy three-party helper retained for backward-compatible contract checks."""
    rows = [
        {"type": "chat", "chat_id": study_group_chat_id},
        {"type": "user", "user_id": assignee_open_id},
        {"type": "user", "user_id": leader_open_id},
    ]
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, str]] = []
    for r in rows:
        key = (r["type"], r.get("chat_id") or r.get("user_id") or "")
        if key[1] and key not in seen:
            seen.add(key)
            out.append(r)
    return out


def route_attendees(
    route_cfg: dict[str, Any],
    *,
    assignee_open_id: str,
    leader_open_id: str,
    study_group_chat_id: str = "",
) -> list[dict[str, str]]:
    """Build deduplicated Feishu attendee list strictly from the declarative ``.md`` route policy."""
    rows: list[dict[str, str]] = []
    if route_cfg.get("invite_study_group") and study_group_chat_id:
        rows.append({"type": "chat", "chat_id": study_group_chat_id})
    if route_cfg.get("invite_assignee") and assignee_open_id:
        rows.append({"type": "user", "user_id": assignee_open_id})
    if route_cfg.get("invite_leader") and leader_open_id:
        rows.append({"type": "user", "user_id": leader_open_id})
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, str]] = []
    for r in rows:
        key = (r["type"], r.get("chat_id") or r.get("user_id") or "")
        if key[1] and key not in seen:
            seen.add(key)
            out.append(r)
    return out


def _event_window_ms(obligation: dict[str, Any], route_cfg: dict[str, Any], fallback_ms: int) -> tuple[int, int]:
    w_start = obligation.get("window_start_ms")
    w_end = obligation.get("window_end_ms")
    if isinstance(w_start, int) and isinstance(w_end, int) and w_end > w_start:
        return w_start, w_end
    dur_min = int(route_cfg.get("default_duration_minutes") or 30)
    start_ms = int(obligation.get("first_due_ms") or obligation.get("committed_at_ms") or fallback_ms)
    return start_ms, start_ms + dur_min * 60_000


def _route_reminders(route_cfg: dict[str, Any], policy: dict[str, Any]) -> list[dict[str, int]]:
    raw = route_cfg.get("reminder_minutes")
    if not isinstance(raw, (list, tuple)) or not raw:
        raw = [int(policy.get("window_start_lead_minutes") or 10)]
    return [{"minutes": max(0, int(m))} for m in raw]


def _is_private_member_route(route_id: str, route_cfg: dict[str, Any]) -> bool:
    return route_id == ROUTE_P_MEMBER_PRIVATE or bool(route_cfg.get("exclude_from_shared_studio_calendar"))


def _route_visibility(route_id: str, route_cfg: dict[str, Any], edition_profile: dict[str, Any]) -> str:
    if _is_private_member_route(route_id, route_cfg):
        return "private"
    if route_id == ROUTE_A_PERSONAL_FREE and edition_profile.get("route_a_visibility"):
        return str(edition_profile["route_a_visibility"])
    return str(route_cfg.get("visibility") or "public")


def build_ics(obligation: dict[str, Any], *, summary: str, dtstamp_ms: int, transp: str = "TRANSPARENT") -> str:
    """Deterministic RFC 5545 VCALENDAR (CRLF line endings) honouring Route A/B transparency, VALARM & time window."""
    pol = load_l3_md_policy()
    route_id = str(obligation.get("calendar_route") or ROUTE_A_PERSONAL_FREE)
    rcfg = ((pol.get("calendar_routes") or {}).get(route_id)) or {}
    start_ms, end_ms = _event_window_ms(obligation, rcfg, dtstamp_ms)
    eff_transp = str(rcfg.get("ics_transp") or transp or "TRANSPARENT")
    rems = _route_reminders(rcfg, pol)
    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//Anti-Entropy Studio//XUANWU L3 Kernel//ZH",
        "CALSCALE:GREGORIAN",
        "BEGIN:VEVENT",
        f"UID:{obligation['obligation_id']}@xuanwu.l3",
        f"DTSTAMP:{datetime.fromtimestamp(int(dtstamp_ms) / 1000.0, tz=timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
        f"DTSTART;TZID=Asia/Shanghai:{_fmt_local(start_ms)}",
        f"DTEND;TZID=Asia/Shanghai:{_fmt_local(end_ms)}",
        f"SUMMARY:{_ics_escape(summary)}",
        f"DESCRIPTION:{_ics_escape(obligation.get('pass_standard_text') or '')}",
        f"TRANSP:{eff_transp}",
    ]
    if obligation.get("schedule_mode") == "DAILY_RECURRING":
        lines.append("RRULE:FREQ=DAILY")
    for r in rems[:2]:
        lines += [
            "BEGIN:VALARM",
            f"TRIGGER:-PT{int(r['minutes'])}M",
            "ACTION:DISPLAY",
            f"DESCRIPTION:{_ics_escape(summary)}",
            "END:VALARM",
        ]
    lines += ["END:VEVENT", "END:VCALENDAR"]
    return "\r\n".join(lines) + "\r\n"


def _response_ok(resp: Any) -> tuple[bool, Any, dict[str, Any]]:
    try:
        data = resp.json()
    except Exception:
        data = {}
    ok = getattr(resp, "status_code", None) == 200 and isinstance(data, dict) and data.get("code") == 0
    return ok, (data.get("code") if isinstance(data, dict) else None), (data.get("data") or {}) if isinstance(data, dict) else {}


def format_route_summary(obligation: dict[str, Any], route_cfg: dict[str, Any], fallback_summary: str) -> str:
    tmpl = str(route_cfg.get("title_template") or "{assignee_name}｜{task_title}")
    title = str(obligation.get("task_title") or obligation.get("playbook_title") or fallback_summary or "日程安排").strip()
    assignee = str(obligation.get("assignee_name") or obligation.get("assignee_open_id") or "").strip()
    return tmpl.format(assignee_name=assignee, task_title=title)[:200]


def _build_event_payload(
    obligation: dict[str, Any],
    rcfg: dict[str, Any],
    pol: dict[str, Any],
    edition_profile: dict[str, Any],
    route_id: str,
    summary: str,
    start_ms: int,
    end_ms: int,
    *,
    is_patch: bool = False,
) -> dict[str, Any]:
    is_priv = _is_private_member_route(route_id, rcfg)
    body: dict[str, Any] = {
        "summary": summary[:200],
        "description": ("" if is_priv else str(obligation.get("pass_standard_text") or ""))[:900],
        "start_time": {"timestamp": str(start_ms // 1000), "timezone": "Asia/Shanghai"},
        "end_time": {"timestamp": str(end_ms // 1000), "timezone": "Asia/Shanghai"},
        "visibility": _route_visibility(route_id, rcfg, edition_profile),
        "attendee_ability": "none" if is_priv else "can_see_others",
        "free_busy_status": str(rcfg.get("free_busy_status") or "free"),
        "reminders": _route_reminders(rcfg, pol),
    }
    is_daily = obligation.get("schedule_mode") == "DAILY_RECURRING"
    if is_daily:
        body["recurrence"] = "FREQ=DAILY"
    if not is_daily and is_patch:
        body["recurrence"] = ""
    return body


class L3CalendarSyncPort:
    """Bulkheaded Feishu Calendar v4 writer supporting Strategy B shared public calendar & full event lifecycle."""

    def __init__(self, transport: Any | None, *, calendar_id: str | None, edition_mode: str = "") -> None:
        self.transport = transport
        self.calendar_id = calendar_id
        self.edition_mode = str(edition_mode or "").strip()

    def _resolve_active_calendar_id(
        self,
        pol: dict[str, Any],
        edition_profile: dict[str, Any],
        shared_state: dict[str, Any],
        shared_binder: Callable[[dict[str, Any]], None] | None,
    ) -> str | None:
        configured = str(self.calendar_id or "").strip()
        if configured and configured.lower() != "primary":
            return configured
        bound_id = str(shared_state.get("calendar_id") or "").strip()
        if bound_id and edition_profile.get("use_shared_studio_calendar"):
            return bound_id
        if self.transport is not None and edition_profile.get("auto_create_shared_calendar_when_unconfigured") and callable(shared_binder):
            created = self._create_public_shared_calendar(pol)
            if created:
                shared_binder({"calendar_id": created, "permissions_public": True, "acl_synced_open_ids": []})
                self.calendar_id = created
                return created
        return configured or None

    def _create_public_shared_calendar(self, pol: dict[str, Any]) -> str | None:
        scfg = dict(pol.get("shared_studio_calendar") or {})
        if hasattr(self.transport, "prepare"):
            self.transport.prepare(timeout=5)
        body = {
            "summary": str(scfg.get("summary") or "逆熵工作室｜全员履约与日程总览")[:200],
            "description": str(scfg.get("description") or "")[:500],
            "permissions": str(scfg.get("permissions") or "public"),
            "summary_alias": str(scfg.get("summary_alias") or "逆熵全员日程")[:60],
        }
        resp = self.transport._prepared_request(
            operation="SHARED_CALENDAR_CREATE",
            request={"body": body},
            admit=lambda: True,
            timeout=6,
        )
        ok, _, data = _response_ok(resp)
        cid = ((data.get("calendar") or {}).get("calendar_id")) if isinstance(data, dict) else None
        return str(cid) if (ok and cid) else None

    def _sync_public_permissions_and_member_acls(
        self,
        active_cal_id: str,
        pol: dict[str, Any],
        edition_profile: dict[str, Any],
        roster_open_ids: tuple[str, ...],
        shared_state: dict[str, Any],
        shared_binder: Callable[[dict[str, Any]], None] | None,
    ) -> None:
        if not (edition_profile.get("sync_member_reader_acls") and callable(shared_binder)):
            return
        scfg = dict(pol.get("shared_studio_calendar") or {})
        already_public = bool(shared_state.get("permissions_public")) and shared_state.get("calendar_id") == active_cal_id
        pub_ok = already_public
        if not already_public:
            resp_p = self.transport._prepared_request(
                operation="SHARED_CALENDAR_PATCH",
                request={"calendar_id": active_cal_id, "body": {"permissions": str(scfg.get("permissions") or "public")}},
                admit=lambda: True,
                timeout=5,
            )
            pub_ok, _, _ = _response_ok(resp_p)
        synced_set = set(shared_state.get("acl_synced_open_ids") or ()) if shared_state.get("calendar_id") == active_cal_id else set()
        newly_synced: list[str] = []
        role = str(scfg.get("member_acl_role") or "reader")
        for oid in roster_open_ids:
            if not _OPEN_ID_RE.fullmatch(oid) or oid in synced_set:
                continue
            resp_a = self.transport._prepared_request(
                operation="CALENDAR_ACL_CREATE",
                request={
                    "calendar_id": active_cal_id,
                    "query": {"user_id_type": "open_id"},
                    "body": {"role": role, "scope": {"type": "user", "user_id": oid}},
                },
                admit=lambda: True,
                timeout=5,
            )
            ok_a, _, _ = _response_ok(resp_a)
            if ok_a:
                newly_synced.append(oid)
        if pub_ok != already_public or newly_synced or shared_state.get("calendar_id") != active_cal_id:
            shared_binder({
                "calendar_id": active_cal_id,
                "permissions_public": pub_ok,
                "acl_synced_open_ids": [*synced_set, *newly_synced],
            })

    def sync(
        self,
        obligation: dict[str, Any],
        *,
        summary: str,
        now_ms: int,
        study_group_chat_id: str,
        leader_open_id: str,
        meeting_lookup: Callable[[str], dict[str, Any] | None] | None = None,
        meeting_binder: Callable[[str, str, str, list[str]], None] | None = None,
        roster_open_ids: tuple[str, ...] | list[str] = (),
        shared_calendar_state: dict[str, Any] | None = None,
        shared_calendar_binder: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        pol = load_l3_md_policy()
        ed_prof = resolve_edition_profile(pol, edition_override=self.edition_mode)
        route_id = str(obligation.get("calendar_route") or pol.get("default_calendar_route") or ROUTE_A_PERSONAL_FREE)
        rcfg = dict(((pol.get("calendar_routes") or {}).get(route_id)) or {})
        eff_summary = format_route_summary(obligation, rcfg, summary)
        ics = build_ics(obligation, summary=eff_summary, dtstamp_ms=now_ms, transp=str(rcfg.get("ics_transp") or "TRANSPARENT"))
        attendees = route_attendees(
            rcfg,
            assignee_open_id=obligation["assignee_open_id"],
            leader_open_id=leader_open_id,
            study_group_chat_id=study_group_chat_id,
        )
        start_ms, end_ms = _event_window_ms(obligation, rcfg, now_ms)
        m_key = str(obligation.get("meeting_merge_key") or "")
        if route_id == ROUTE_B_SHARED_MEETING and not m_key:
            m_key = build_meeting_merge_key(str(obligation.get("task_title") or obligation.get("playbook_title") or ""), start_ms, end_ms)
        base = {
            "ics": ics,
            "attendees": attendees,
            "event_id": None,
            "calendar_id": self.calendar_id,
            "calendar_route": route_id,
            "edition_mode": ed_prof["edition_id"],
            "visibility": _route_visibility(route_id, rcfg, ed_prof),
            "reminders": _route_reminders(rcfg, pol),
            "summary": eff_summary,
            "free_busy_status": str(rcfg.get("free_busy_status") or "free"),
            "merged_existing": False,
        }
        if self.transport is None:
            return dict(base, status=SKIPPED, reason="NO_TRANSPORT_OR_CALENDAR")
        is_priv = _is_private_member_route(route_id, rcfg)
        try:
            active_cal = "primary" if is_priv else self._resolve_active_calendar_id(
                pol, ed_prof, dict(shared_calendar_state or {}), shared_calendar_binder
            )
            if not active_cal:
                return dict(base, status=SKIPPED, reason="NO_TRANSPORT_OR_CALENDAR")
            res = self._sync_route(
                active_cal, obligation, rcfg, pol, ed_prof, route_id, eff_summary, attendees, start_ms, end_ms, m_key,
                meeting_lookup, meeting_binder,
            )
            if not is_priv and res.get("status") in (SYNCED_ROUTE_A, SYNCED_ROUTE_B):
                all_oids = tuple(dict.fromkeys([*roster_open_ids, leader_open_id, obligation["assignee_open_id"]]))
                self._sync_public_permissions_and_member_acls(
                    active_cal, pol, ed_prof, all_oids, dict(shared_calendar_state or {}), shared_calendar_binder
                )
            return dict(base, calendar_id=active_cal, **res)
        except Exception as exc:  # noqa: BLE001 - bulkhead: never block the obligation
            return dict(base, status=DEGRADED, reason=type(exc).__name__)

    def _sync_route(
        self,
        active_cal_id: str,
        obligation: dict[str, Any],
        rcfg: dict[str, Any],
        pol: dict[str, Any],
        ed_prof: dict[str, Any],
        route_id: str,
        summary: str,
        attendees: list[dict[str, str]],
        start_ms: int,
        end_ms: int,
        m_key: str,
        meeting_lookup: Callable[[str], dict[str, Any] | None] | None,
        meeting_binder: Callable[[str, str, str, list[str]], None] | None,
    ) -> dict[str, Any]:
        if hasattr(self.transport, "prepare"):
            self.transport.prepare(timeout=5)
        existing = meeting_lookup(m_key) if (rcfg.get("merge_shared_event") and m_key and callable(meeting_lookup)) else None
        existing_eid = str((existing or {}).get("event_id") or "").strip()
        merged = bool(existing_eid)
        event_id = existing_eid or self._create_event(active_cal_id, obligation, rcfg, pol, ed_prof, route_id, summary, start_ms, end_ms, m_key)
        if not event_id:
            return {"status": DEGRADED, "reason": "CALENDAR_CREATE_FAILED"}
        inv = self.transport._prepared_request(
            operation="CALENDAR_INVITE",
            request={
                "calendar_id": active_cal_id,
                "event_id": event_id,
                "query": {"user_id_type": "open_id"},
                "body": {"attendees": attendees, "need_notification": True},
            },
            admit=lambda: True,
            timeout=6,
        )
        ok_i, code_i, _ = _response_ok(inv)
        if not ok_i:
            return {"status": DEGRADED, "reason": f"INVITE_HTTP_{getattr(inv, 'status_code', None)}_CODE_{code_i}", "event_id": event_id}
        if rcfg.get("merge_shared_event") and m_key and callable(meeting_binder):
            uids = [str(a.get("user_id") or a.get("chat_id") or "") for a in attendees if a.get("user_id") or a.get("chat_id")]
            meeting_binder(m_key, event_id, summary, uids)
        ok_status = SYNCED_ROUTE_P if _is_private_member_route(route_id, rcfg) else (SYNCED_ROUTE_B if route_id == ROUTE_B_SHARED_MEETING else SYNCED_ROUTE_A)
        return {"status": ok_status, "event_id": event_id, "merged_existing": merged}

    def _create_event(
        self,
        active_cal_id: str,
        obligation: dict[str, Any],
        rcfg: dict[str, Any],
        pol: dict[str, Any],
        ed_prof: dict[str, Any],
        route_id: str,
        summary: str,
        start_ms: int,
        end_ms: int,
        m_key: str,
    ) -> str | None:
        seed = m_key if (rcfg.get("merge_shared_event") and m_key) else obligation["obligation_id"]
        idem = str(uuid.uuid5(uuid.NAMESPACE_URL, f"l3-calendar:{seed}"))
        body = _build_event_payload(obligation, rcfg, pol, ed_prof, route_id, summary, start_ms, end_ms, is_patch=False)
        resp = self.transport._prepared_request(
            operation="CALENDAR_CREATE",
            request={"calendar_id": active_cal_id, "query": {"idempotency_key": idem}, "body": body},
            admit=lambda: True,
            timeout=6,
        )
        ok, _, data = _response_ok(resp)
        eid = ((data.get("event") or {}).get("event_id")) if isinstance(data, dict) else None
        return str(eid) if (ok and eid) else None

    def reschedule_event(self, obligation: dict[str, Any], *, summary: str, now_ms: int) -> dict[str, Any]:
        """PATCH existing Feishu calendar event start/end/summary/reminders when an obligation is rescheduled."""
        cal_id = str(obligation.get("calendar_id") or self.calendar_id or "").strip()
        eid = str(obligation.get("calendar_event_id") or "").strip()
        if self.transport is None or not cal_id or not eid:
            return {"status": SKIPPED, "event_id": eid or None, "reason": "NO_BOUND_CALENDAR_EVENT"}
        pol = load_l3_md_policy()
        ed_prof = resolve_edition_profile(pol, edition_override=self.edition_mode)
        route_id = str(obligation.get("calendar_route") or pol.get("default_calendar_route") or ROUTE_A_PERSONAL_FREE)
        rcfg = dict(((pol.get("calendar_routes") or {}).get(route_id)) or {})
        eff_summary = format_route_summary(obligation, rcfg, summary)
        start_ms, end_ms = _event_window_ms(obligation, rcfg, now_ms)
        body = _build_event_payload(obligation, rcfg, pol, ed_prof, route_id, eff_summary, start_ms, end_ms, is_patch=True)
        try:
            if hasattr(self.transport, "prepare"):
                self.transport.prepare(timeout=5)
            resp = self.transport._prepared_request(
                operation="CALENDAR_RESCHEDULE",
                request={"calendar_id": cal_id, "event_id": eid, "query": {"need_notification": "true"}, "body": body},
                admit=lambda: True,
                timeout=6,
            )
            ok, code, _ = _response_ok(resp)
            return {"status": RESCHEDULED if ok else DEGRADED, "event_id": eid, "calendar_id": cal_id, "code": code}
        except Exception as exc:  # noqa: BLE001
            return {"status": DEGRADED, "event_id": eid, "calendar_id": cal_id, "reason": type(exc).__name__}

    def cancel_event(self, obligation: dict[str, Any]) -> dict[str, Any]:
        """DELETE existing Feishu calendar event when an obligation is cancelled or deduplicated."""
        cal_id = str(obligation.get("calendar_id") or self.calendar_id or "").strip()
        eid = str(obligation.get("calendar_event_id") or "").strip()
        if self.transport is None or not cal_id or not eid:
            return {"status": SKIPPED, "event_id": eid or None, "reason": "NO_BOUND_CALENDAR_EVENT"}
        try:
            if hasattr(self.transport, "prepare"):
                self.transport.prepare(timeout=5)
            resp = self.transport._prepared_request(
                operation="CALENDAR_CANCEL",
                request={"calendar_id": cal_id, "event_id": eid, "query": {"need_notification": "true"}},
                admit=lambda: True,
                timeout=6,
            )
            ok, code, _ = _response_ok(resp)
            return {"status": CANCELLED if ok else DEGRADED, "event_id": eid, "calendar_id": cal_id, "code": code}
        except Exception as exc:  # noqa: BLE001
            return {"status": DEGRADED, "event_id": eid, "calendar_id": cal_id, "reason": type(exc).__name__}
