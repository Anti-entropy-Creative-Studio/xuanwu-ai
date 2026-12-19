"""L3 unified composable fulfilment state-machine kernel (``L3Kernel`` v1.0.33.13-turtle).

Responsibilities (R03 E01 Parnas table-driven hiding + E02 Ousterhout mechanism/policy separation):
1. Pluggable Composable Obligations & Title Hygiene: arbitrary user arrangements compile into
   ``ComposableObligationSpec`` without locking into 20:00 templates or hallucinating ``每日`` prefixes
   on non-recurring tasks. ``schedule_override_text`` live-recompiles real state triggers.
2. Dual-Edition Declarative Feishu Calendar Lifecycle (Strategy B):
   - ``personal_solo``: writes to the Studio Public Shared Calendar (``permissions="public"``,
     ``visibility="public"``, ``reader`` ACL per roster member) while Route A invites ONLY
     ``assignee_open_id`` with native Feishu ``reminders=[{"minutes": 10}]`` and ``free_busy_status="free"``.
   - ``personal_solo``: personal calendar + native ``reminders`` without multi-member ACL or group board.
   - Full lifecycle sync: ``CALENDAR_CREATE``/``INVITE``, ``CALENDAR_RESCHEDULE`` (``PATCH``), and
     ``CALENDAR_CANCEL`` (``DELETE``) + ``deduplicate_member_obligations``.
3. Strategy C Single Daily In-Place ``CARD_PATCH`` Team Fulfilment Board: at most 1 card per day in
   ``study_group_chat_id`` showing Today & Tomorrow all-member schedules and live L3 states, patched
   in-place via ``CARD_PATCH`` on every state change and queryable via ``tail_delta`` (0 prefix drift).
4. Multi-Topology Local-Clock Wakes & Cross-WorkID Lineage Hydration (R03 ``GT-003``):
   ``WINDOW_START_WAKE``, ``WINDOW_END_WAKE``, ``+60m`` ``WINDOW_FOLLOWUP_WAKE``, ``DEADLINE_WARNING``,
   ``DEADLINE_DUE``, ``MANDATORY_NUDGE``, ``GROUP_ROLLUP``, and ``CASUAL_NUDGE``.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import math
import pathlib
import random
import re
import threading
import uuid
from typing import Any, Callable

from xcsoa_runtime.l3.calendar_sync_port import (
    CANCELLED as CAL_CANCELLED,
    L3CalendarSyncPort,
    RESCHEDULED as CAL_RESCHEDULED,
    SYNCED_ROUTE_A,
    SYNCED_ROUTE_B,
    SYNCED_ROUTE_P,
)
from xcsoa_runtime.l3.composable_state_machine import (
    EDITION_STUDIO_TEAM,
    EVIDENCE_FILE_REQUIRED,
    EVIDENCE_SELF_PRIVATE_PING,
    EVIDENCE_TEXT_OR_FILE,
    ROUTE_A_PERSONAL_FREE,
    ROUTE_B_SHARED_MEETING,
    ROUTE_P_MEMBER_PRIVATE,
    TOPOLOGY_DAILY_RECURRING,
    TOPOLOGY_DEADLINE,
    TOPOLOGY_TIME_WINDOW,
    TOPOLOGY_WEEKLY_RECURRING,
    build_meeting_merge_key,
    compile_composable_obligation_spec,
    compile_temporal_spec,
    load_l3_md_policy,
    resolve_edition_profile,
    resolve_evidence_mode,
)
from xcsoa_runtime.l3.lineage_recompiler import L3LineageAndOcrRecompiler, extract_bilingual_evidence_ocr
from xcsoa_runtime.l3.pass_gate import L3FlywheelWriter, evaluate_pass_gate
from xcsoa_runtime.l3.playbook_matcher import L3PlaybookMatcher, load_playbook_catalog
from xcsoa_runtime.l3.projection_store import LIVE_STATES, PENDING_EVIDENCE_STATES, L3ProjectionStore

CST = timezone(timedelta(hours=8))
NUDGE_STATES = frozenset({"ACTIVE_IN_CYCLE", "IN_PROGRESS_WINDOW", "NUDGED_PENDING_EVIDENCE", "REVISION_REQUIRED"})
BOARD_VISIBLE_STATES = LIVE_STATES | frozenset({"COMPLETED"})
SLOT_GRACE_MS = 30 * 60 * 1000
CROSS_SCOPE_LINEAGE_KIND = "l3_cross_scope_lineage_linked"
_OM_ID_RE = re.compile(r"^om_[A-Za-z0-9_-]+$")

_STATE_BADGES_ZH: dict[str, str] = {
    "DISPATCHED_AWAITING_ACK": "待确认接单",
    "ACTIVE_IN_CYCLE": "待按时执行",
    "IN_PROGRESS_WINDOW": "时段进行中",
    "NUDGED_PENDING_EVIDENCE": "待反馈/交凭证",
    "REVISION_REQUIRED": "待补交订正",
    "AWAITING_LEADER_REVIEW": "待主理人审批",
    "CYCLE_PASSED": "今日已通关",
    "COMPLETED": "已完成结项",
    "CANCELLED": "已撤销",
}


def idem_nudge(obligation_id: str, date_key: str, slot_hhmm: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"l3-nudge:{obligation_id}:{date_key}:{slot_hhmm}"))


def idem_deadline(obligation_id: str, offset_h: int | float) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"l3-deadline-warn:{obligation_id}:minus-{offset_h}h"))


def idem_window(obligation_id: str, phase: str, anchor_ms: int) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"l3-window:{obligation_id}:{phase}:{anchor_ms // 60000}"))


def idem_rollup(study_group_chat_id: str, date_key: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"l3-group-rollup:{study_group_chat_id}:{date_key}"))


def idem_board(study_group_chat_id: str, date_key: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"l3-group-board:{study_group_chat_id}:{date_key}"))


def idem_casual(assignee_open_id: str, date_key: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"l3-casual:{assignee_open_id}:{date_key}"))


def mint_work_id() -> str:
    return "work-l3" + uuid.uuid4().hex[:12]


def link_episode_lineage(*, bridge: Any, journal: Any, new_work_id: str, prev_work_id: str | None,
                         origin_work_id: str, obligation_id: str, authorize: Callable[[str], bool],
                         authority_check_ref: str, wake_reason: str, now_ms: int) -> str:
    same_scope_closed = bool(prev_work_id and bridge is not None and bridge.is_closed(prev_work_id)
                             and not bridge.is_closed(new_work_id))
    if same_scope_closed:
        edge = f"l3-edge:{obligation_id}:{prev_work_id}:{new_work_id}"
        bridge.trace.link_work(work_id=new_work_id, old_work_id=prev_work_id, edge_id=edge, relation="DERIVED_FROM",
                               source_refs=[obligation_id], authority_check_ref=authority_check_ref,
                               authorize=authorize, event_id=edge)
        return "WORK_LINKED"
    eid = "l3-lineage:" + new_work_id
    with journal._mutex:
        if eid not in journal._event_ids:
            journal.event(CROSS_SCOPE_LINEAGE_KIND, event_id=eid, obligation_id=obligation_id, new_work_id=new_work_id,
                          origin_work_id=origin_work_id, prev_episode_work_id=prev_work_id, wake_reason=wake_reason,
                          ts_ms=int(now_ms))
    return "CROSS_SCOPE_LINKED"


def _is_private_obligation(ob: dict[str, Any] | None) -> bool:
    return isinstance(ob, dict) and str(ob.get("calendar_route") or "") == ROUTE_P_MEMBER_PRIVATE


def _hhmm_to_minutes(hhmm: str) -> int:
    h, m = str(hhmm).split(":", 1)
    return int(h) * 60 + int(m)


def _format_remaining_minutes(minutes: int) -> str:
    if minutes >= 60 and minutes % 60 == 0:
        return f"{minutes // 60} 小时"
    if minutes > 60:
        return f"{minutes // 60} 小时 {minutes % 60} 分钟"
    return f"{max(1, minutes)} 分钟"


class FeishuOutboundPort:
    """Direct Feishu IM send & in-place CARD_PATCH through the prepared reply transport."""

    def __init__(self, transport: Any) -> None:
        self.transport = transport

    def send(self, *, receive_id: str, receive_id_type: str, msg_type: str, content: Any, idem_key: str) -> dict[str, Any]:
        try:
            if hasattr(self.transport, "prepare"):
                self.transport.prepare(timeout=5)
            resp = self.transport._prepared_request(
                operation="SEND",
                request={"query": {"receive_id_type": receive_id_type},
                         "body": {"receive_id": receive_id, "msg_type": msg_type,
                                  "content": content if isinstance(content, str) else json.dumps(content, ensure_ascii=False),
                                  "uuid": idem_key}},
                admit=lambda: True, before_post=lambda: True, timeout=6)
            data = resp.json() if hasattr(resp, "json") else {}
        except Exception as exc:  # noqa: BLE001
            return {"status": "SEND_FAILED", "reason": type(exc).__name__}
        ok = getattr(resp, "status_code", None) == 200 and isinstance(data, dict) and data.get("code") == 0
        mid = ((data.get("data") or {}).get("message_id")) if isinstance(data, dict) else None
        return {"status": "SENT" if ok else "SEND_FAILED", "message_id": mid if ok else None,
                "code": data.get("code") if isinstance(data, dict) else None}

    def patch_card(self, *, message_id: str, card: dict[str, Any]) -> dict[str, Any]:
        if not _OM_ID_RE.fullmatch(str(message_id or "")):
            return {"status": "PATCH_FAILED", "reason": "INVALID_MESSAGE_ID"}
        from xcsoa_runtime.channels.feishu.composed_card import FEISHU_CARD_MAX_UTF8_BYTES, enforce_card_byte_limit
        bounded = enforce_card_byte_limit(card, max_bytes=FEISHU_CARD_MAX_UTF8_BYTES)
        try:
            if hasattr(self.transport, "prepare"):
                self.transport.prepare(timeout=5)
            resp = self.transport._prepared_request(
                operation="CARD_PATCH",
                request={"message_id": message_id, "body": {"content": json.dumps(bounded, ensure_ascii=False)}},
                admit=lambda: True, before_post=lambda: True, timeout=6)
            data = resp.json() if hasattr(resp, "json") else {}
        except Exception as exc:  # noqa: BLE001
            return {"status": "PATCH_FAILED", "reason": type(exc).__name__}
        ok = getattr(resp, "status_code", None) == 200 and isinstance(data, dict) and data.get("code") == 0
        return {"status": "PATCHED" if ok else "PATCH_FAILED", "message_id": message_id if ok else None,
                "code": data.get("code") if isinstance(data, dict) else None}


class RecordingOutboundPort:
    """Offline outbound used by tests and dry runs: records every message and in-place card patch."""

    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []
        self.patched: list[dict[str, Any]] = []

    def send(self, **kwargs: Any) -> dict[str, Any]:
        row = dict(kwargs)
        self.sent.append(row)
        return {"status": "RECORDED_ONLY", "message_id": None}

    def patch_card(self, *, message_id: str, card: dict[str, Any]) -> dict[str, Any]:
        self.patched.append({"message_id": message_id, "card": card})
        return {"status": "RECORDED_PATCH", "message_id": message_id}


def _obligation_scheduled_for_day(
    ob: dict[str, Any],
    target_date_key: str,
    target_weekday: int,
    *,
    is_today: bool,
    dt_fn: Callable[[int], datetime],
) -> tuple[bool, str]:
    mode = str(ob.get("schedule_mode") or "")
    if mode == TOPOLOGY_DAILY_RECURRING:
        slots = "、".join(ob.get("nudge_times_local") or ("20:00",))
        return True, f"每日 {slots}"
    if mode == TOPOLOGY_WEEKLY_RECURRING:
        wds = tuple(ob.get("weekdays") or ())
        if not wds or target_weekday in wds:
            slots = "、".join(ob.get("nudge_times_local") or ("20:00",))
            return True, f"每周约定日 {slots}"
        return False, ""
    w_start = ob.get("window_start_ms")
    w_end = ob.get("window_end_ms")
    if mode == TOPOLOGY_TIME_WINDOW and isinstance(w_start, int):
        s_dt = dt_fn(w_start)
        e_str = dt_fn(w_end).strftime("%H:%M") if isinstance(w_end, int) else ""
        on_day = s_dt.strftime("%Y-%m-%d") == target_date_key
        carry_today = is_today and ob.get("state") in PENDING_EVIDENCE_STATES and s_dt.strftime("%Y-%m-%d") <= target_date_key
        if on_day or carry_today:
            slot_lbl = f"{s_dt.strftime('%H:%M')}–{e_str}" if (on_day and e_str) else str(ob.get("schedule_brief") or s_dt.strftime("%Y-%m-%d %H:%M"))
            return True, slot_lbl
        return False, ""
    due_ms = ob.get("deadline_ms")
    if isinstance(due_ms, int):
        d_dt = dt_fn(due_ms)
        on_day = d_dt.strftime("%Y-%m-%d") == target_date_key
        if on_day or (is_today and ob.get("state") in LIVE_STATES and d_dt.strftime("%Y-%m-%d") >= target_date_key):
            lbl = f"{d_dt.strftime('%H:%M')} 截止" if on_day else f"{d_dt.strftime('%m-%d %H:%M')} 截止"
            return True, lbl
    return (is_today and ob.get("state") in LIVE_STATES), str(ob.get("schedule_brief") or "按约定执行")


def _board_status_badge(ob: dict[str, Any], target_date_key: str, *, is_today: bool) -> str:
    if not is_today:
        return "明日待执行"
    if ob.get("passed_cycle") == target_date_key:
        return "今日已通关"
    return _STATE_BADGES_ZH.get(str(ob.get("state") or ""), str(ob.get("state") or "进行中"))


_RAW_OPEN_ID_RE = re.compile(r"^ou_[A-Za-z0-9_-]+$")
_NON_DAILY_PREFIX_RE = re.compile(r"^(?:每日|每天|天天)\s*")
_BOARD_FRIENDLY_BADGES: dict[tuple[str, bool], str] = {
    ("待反馈/交凭证", True): "待提交凭证",
    ("待反馈/交凭证", False): "待反馈完成情况",
    ("今日已通关", True): "今日已完成",
    ("今日已通关", False): "今日已完成",
}


def _is_usable_member_name(val: Any) -> bool:
    s = str(val or "").strip()
    return bool(s) and not bool(_RAW_OPEN_ID_RE.fullmatch(s))


def _hydrate_store_member_names(store: L3ProjectionStore, seed: dict[str, str] | None) -> dict[str, str]:
    names = {
        str(k).strip(): str(v).strip()
        for k, v in (seed or {}).items()
        if _RAW_OPEN_ID_RE.fullmatch(str(k or "").strip()) and _is_usable_member_name(v)
    }
    snap = store.snapshot()
    records = [*(snap.get("obligations") or {}).values(), *(snap.get("drafts") or {}).values()]
    for rec in records:
        oid = str((rec or {}).get("assignee_open_id") or "").strip()
        lbl = str((rec or {}).get("assignee_name") or "").strip()
        if _RAW_OPEN_ID_RE.fullmatch(oid) and _is_usable_member_name(lbl) and oid not in names:
            names[oid] = lbl
    return names


def _fallback_open_id_label(oid: str) -> str:
    return f"成员（尾号{oid[-4:]}）" if _RAW_OPEN_ID_RE.fullmatch(oid) else (oid or "成员")


def _resolve_l3_member_label(
    open_id: str,
    cache: dict[str, str],
    resolver: Callable[[str], str] | None = None,
    explicit_name: Any = "",
) -> str:
    oid = str(open_id or "").strip()
    probes: tuple[Callable[[], str], ...] = (
        lambda: str(explicit_name or "").strip(),
        lambda: str(cache.get(oid) or "").strip(),
        lambda: str(resolver(oid) or "").strip() if (callable(resolver) and oid) else "",
    )
    picked = next((val for fn in probes for val in (fn(),) if _is_usable_member_name(val)), "")
    if picked and _RAW_OPEN_ID_RE.fullmatch(oid):
        cache[oid] = picked
    return picked or _fallback_open_id_label(oid)


def _humanize_obligation_display_title(ob: dict[str, Any]) -> str:
    from xcsoa_runtime.channels.feishu.unified_choice_card import _humanize_card_title
    raw = str(ob.get("task_title") or ob.get("playbook_title") or "任务安排").strip()
    title = _humanize_card_title(raw, "任务安排")
    is_recurring = str(ob.get("schedule_mode") or "") in (TOPOLOGY_DAILY_RECURRING, TOPOLOGY_WEEKLY_RECURRING)
    stripped = title if is_recurring else _NON_DAILY_PREFIX_RE.sub("", title).strip()
    return stripped or title


def _obligation_evidence_mode(ob: dict[str, Any], playbook: dict[str, Any] | None = None) -> str:
    explicit = str(ob.get("evidence_mode") or "").strip()
    if explicit:
        return explicit
    return resolve_evidence_mode(
        str(ob.get("instruction_text") or ob.get("goal") or ""),
        str(ob.get("pass_standard_text") or ""),
        playbook,
        load_l3_md_policy(),
    )


def _humanize_board_slot_and_badge(
    slot_lbl: str,
    badge: str,
    ob: dict[str, Any],
    playbook: dict[str, Any] | None = None,
) -> tuple[str, str]:
    from xcsoa_runtime.channels.feishu.unified_choice_card import _friendly_schedule_label
    clean_slot = _friendly_schedule_label(slot_lbl)
    needs_file = _obligation_evidence_mode(ob, playbook) == EVIDENCE_FILE_REQUIRED
    clean_badge = _BOARD_FRIENDLY_BADGES.get((badge, needs_file), badge)
    return clean_slot, clean_badge


def _group_member_task_lines(entries: list[tuple[str, str]]) -> list[str]:
    grouped: dict[str, list[str]] = {}
    for member_name, task_line in entries:
        grouped.setdefault(member_name, []).append(task_line)
    out: list[str] = []
    for member_name, items in grouped.items():
        out.append(f"- **{member_name}**")
        out.extend(f"  - {item}" for item in items)
    return out


class L3Kernel:
    def __init__(
        self,
        state_dir: pathlib.Path | str,
        *,
        catalog: dict[str, Any] | None = None,
        embed_fn: Callable[[str], Any] | None = None,
        outbound: Any | None = None,
        calendar_port: L3CalendarSyncPort | None = None,
        clock_ms: Callable[[], int] | None = None,
        rng: Callable[[], float] | None = None,
        member_names: dict[str, str] | None = None,
        member_name_resolver: Callable[[str], str] | None = None,
        tick_interval_s: int = 30,
        journal_resolver: Callable[[str], Any] | None = None,
        wake_work_spawner: Callable[[str, dict[str, Any], dict[str, Any]], dict[str, Any] | None] | None = None,
        origin_context_resolver: Callable[[str], dict[str, Any] | None] | None = None,
        edition_mode: str = "",
        enable_group_board: bool | None = None,
    ) -> None:
        self.catalog = catalog if catalog is not None else load_playbook_catalog()
        self.store = L3ProjectionStore(state_dir)
        self.state_dir = pathlib.Path(state_dir)
        self.matcher = L3PlaybookMatcher(catalog=self.catalog, embed_fn=embed_fn)
        self.recompiler = L3LineageAndOcrRecompiler(self.catalog)
        self.flywheels = L3FlywheelWriter(state_dir)
        self.outbound = outbound if outbound is not None else RecordingOutboundPort()
        self.calendar_port = calendar_port
        self.clock_ms = clock_ms or (lambda: int(datetime.now(tz=CST).timestamp() * 1000))
        self.rng = rng or random.random
        self.member_name_resolver = member_name_resolver
        self.member_names = _hydrate_store_member_names(self.store, member_names)
        self.tick_interval_s = max(1, int(tick_interval_s))
        self.journal_resolver = journal_resolver
        self.wake_work_spawner = wake_work_spawner
        self.origin_context_resolver = origin_context_resolver
        self.edition_mode = str(edition_mode or "").strip()
        self._explicit_group_board = enable_group_board
        self.anchors = dict(self.catalog.get("deployment_anchors") or {})
        self.msgs = dict(self.catalog.get("messages") or {})
        self._tick_lock = threading.Lock()

    # ------------------------------------------------------------ helpers
    def _dt(self, ms: int) -> datetime:
        return datetime.fromtimestamp(int(ms) / 1000.0, tz=CST)

    def cycle_date_key(self, ms: int) -> str:
        roll = _hhmm_to_minutes(self.anchors.get("daily_cycle_rollover_local", "04:00"))
        return (self._dt(ms) - timedelta(minutes=roll)).strftime("%Y-%m-%d")

    def _slot_ms(self, date_key: str, hhmm: str) -> int:
        base = datetime.strptime(date_key, "%Y-%m-%d").replace(tzinfo=CST)
        minutes = _hhmm_to_minutes(hhmm)
        roll = _hhmm_to_minutes(self.anchors.get("daily_cycle_rollover_local", "04:00"))
        day_shift = 1 if minutes < roll else 0
        return int((base + timedelta(days=day_shift, minutes=minutes)).timestamp() * 1000)

    def _name(self, open_id: str, explicit_name: Any = "") -> str:
        return _resolve_l3_member_label(open_id, self.member_names, self.member_name_resolver, explicit_name)

    def _edition_profile(self) -> dict[str, Any]:
        return resolve_edition_profile(load_l3_md_policy(), edition_override=self.edition_mode)

    def _is_group_board_enabled(self, *, force: bool = False) -> bool:
        group_id = str(self.anchors.get("study_group_chat_id") or "").strip()
        if not group_id:
            return False
        prof = self._edition_profile()
        if not prof.get("group_schedule_board_enabled"):
            return False
        if force:
            return True
        if self._explicit_group_board is not None:
            return bool(self._explicit_group_board)
        return isinstance(self.outbound, FeishuOutboundPort)

    def _maybe_sync_group_board(self, now_ms: int | None = None) -> dict[str, Any] | None:
        if not self._is_group_board_enabled():
            return None
        return self.sync_group_schedule_board(now_ms=now_ms)

    def _send_text(self, receive_id: str, text: str, idem_key: str, *, id_type: str = "open_id") -> dict[str, Any]:
        return self.outbound.send(receive_id=receive_id, receive_id_type=id_type, msg_type="text",
                                  content={"text": text}, idem_key=idem_key)

    def _send_card(self, receive_id: str, card: dict[str, Any], idem_key: str, *, id_type: str = "open_id") -> dict[str, Any]:
        from xcsoa_runtime.channels.feishu.composed_card import FEISHU_CARD_MAX_UTF8_BYTES, enforce_card_byte_limit
        return self.outbound.send(receive_id=receive_id, receive_id_type=id_type, msg_type="interactive",
                                  content=enforce_card_byte_limit(card, max_bytes=FEISHU_CARD_MAX_UTF8_BYTES),
                                  idem_key=idem_key)

    def _fmt(self, key: str, **kw: Any) -> str:
        return str(self.msgs.get(key, "")).format(**kw)

    def _resolve_archetype_playbook(self, playbook_id: str) -> dict[str, Any]:
        found = self.matcher.playbook(playbook_id)
        if found is not None:
            return found
        fallback = dict(self.catalog.get("composable_fallback_archetype") or {})
        fallback.setdefault("playbook_id", playbook_id or "composable_custom_obligation_v1")
        return fallback

    # ------------------------------------------------------ proposal/commit
    def propose_obligation(
        self,
        *,
        instruction_text: str,
        leader_open_id: str,
        assignee_open_id: str,
        origin_work_id: str,
        assignee_name: str = "",
        deadline_ms: int | None = None,
        f0_habits: tuple[str, ...] | list[str] = (),
        extracted_standard: str = "",
        raw_draft: dict[str, Any] | None = None,
        allow_composable_fallback: bool = False,
        is_self_reminder: bool | None = None,
        issuer_is_owner: bool | None = None,
    ) -> dict[str, Any] | None:
        eff_self = (leader_open_id == assignee_open_id) if is_self_reminder is None else bool(is_self_reminder)
        eff_owner = (self.edition_mode.upper().startswith('PERSONAL') or self.is_leader_open_id(leader_open_id)) if issuer_is_owner is None else bool(issuer_is_owner)
        match = self.matcher.match(instruction_text, f0_habits=f0_habits)
        if not match["matched"] and not allow_composable_fallback and not eff_self:
            return None
        now = self.clock_ms()
        fallback_pb = dict(self.catalog.get("composable_fallback_archetype") or {})
        spec = compile_composable_obligation_spec(
            instruction_text,
            raw_draft=raw_draft,
            matched_playbook=match["playbook"] if match["matched"] else None,
            fallback_playbook=fallback_pb,
            extracted_standard=extracted_standard,
            deadline_ms=deadline_ms,
            now_ms=now,
            is_self_reminder=eff_self,
            issuer_is_owner=eff_owner,
        )
        pb = self._resolve_archetype_playbook(spec.playbook_id)
        if not match["matched"]:
            match = dict(match, matched=True, playbook_id=pb["playbook_id"], playbook=pb, mode="COMPOSABLE_SPEC")
        slot_topic = "" if pb.get("preserve_playbook_title") else spec.task_title
        reuse = self._open_draft_for(origin_work_id, assignee_open_id, pb["playbook_id"], slot_topic)
        if reuse is not None:
            return self._reuse_or_redeliver_draft(reuse, pb=pb, match=match, now=now)
        eff_name = assignee_name or self._name(assignee_open_id)
        if assignee_name:
            self.member_names[assignee_open_id] = assignee_name
        draft = self._build_draft_record(
            instruction_text=instruction_text,
            leader_open_id=leader_open_id,
            assignee_open_id=assignee_open_id,
            assignee_name=eff_name,
            origin_work_id=origin_work_id,
            extracted_standard=extracted_standard,
            pb=pb,
            spec=spec,
            slot_topic=slot_topic,
            match=match,
            now=now,
            raw_draft=raw_draft,
        )
        self.store.append("draft_created", draft, now_ms=now)
        card, delivery = self._deliver_draft_commit_card(draft, pb=pb, now=now)
        return {"draft": self.store.draft(draft["draft_id"]) or draft, "card": card, "match": match, "delivery": delivery}

    def _build_draft_record(self, *, instruction_text: str, leader_open_id: str, assignee_open_id: str,
                            assignee_name: str, origin_work_id: str, extracted_standard: str,
                            pb: dict[str, Any], spec: Any, slot_topic: str, match: dict[str, Any], now: int,
                            raw_draft: dict[str, Any] | None = None) -> dict[str, Any]:
        t = spec.temporal
        brief = t.schedule_brief if t.has_explicit_time else "、".join(
            pb.get("mandatory_nudge_times_local") or [f"-{h}h" for h in pb.get("advance_warning_offsets_hours") or ()]
        ) or t.schedule_brief
        origin_snap = self.origin_context_resolver(origin_work_id) if callable(self.origin_context_resolver) else None
        return {
            "draft_id": "l3d_" + uuid.uuid4().hex[:16],
            "status": "DRAFT_AWAITING_STANDARD",
            "playbook_id": pb["playbook_id"],
            "playbook_title": spec.task_title,
            "task_title": spec.task_title,
            "slot_topic": slot_topic,
            "instruction_text": str(instruction_text)[:1000],
            "leader_open_id": leader_open_id,
            "assignee_open_id": assignee_open_id,
            "assignee_name": assignee_name,
            "origin_work_id": origin_work_id,
            "origin_context_excerpt": str((origin_snap or {}).get("excerpt") or instruction_text)[:600],
            "deadline_ms": t.deadline_ms,
            "window_start_ms": t.window_start_ms,
            "window_end_ms": t.window_end_ms,
            "nudge_times_local": list(t.nudge_times_local),
            "weekdays": list(t.weekdays),
            "schedule_mode": t.topology if t.has_explicit_time else str(pb.get("schedule_mode") or TOPOLOGY_DEADLINE),
            "calendar_route": spec.calendar_route,
            "calendar_route_label": spec.calendar_route_label,
            "meeting_merge_key": spec.meeting_merge_key,
            "evidence_mode": spec.evidence_mode,
            "extracted_standard": extracted_standard,
            "scene_badge": str((raw_draft or {}).get("scene_badge") or "")[:16],
            "headline": str((raw_draft or {}).get("headline") or "")[:80],
            "human_summary": str((raw_draft or {}).get("human_summary") or "")[:240],
            "schedule_brief": brief,
            "match_score": match["score"],
            "match_mode": match["mode"],
            "created_at_ms": now,
            "card_delivered": False,
        }

    def _deliver_draft_commit_card(self, draft: dict[str, Any], *, pb: dict[str, Any], now: int) -> tuple[dict[str, Any], dict[str, Any]]:
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_commit_obligation_card
        card = build_l3_commit_obligation_card(draft=draft, playbook=pb, messages=self.msgs)
        idem = str(uuid.uuid5(uuid.NAMESPACE_URL, "l3-draft:" + draft["draft_id"]))
        delivery = self._send_card(draft["leader_open_id"], card, idem)
        if (delivery or {}).get("status") in ("SENT", "RECORDED_ONLY"):
            self.store.append("draft_card_delivered", {"draft_id": draft["draft_id"],
                                                       "message_id": (delivery or {}).get("message_id")}, now_ms=now)
        return card, delivery

    def _reuse_or_redeliver_draft(self, reuse: dict[str, Any], *, pb: dict[str, Any], match: dict[str, Any], now: int) -> dict[str, Any]:
        if reuse.get("card_delivered"):
            return {"draft": reuse, "card": None, "match": match, "delivery": None, "reused": True}
        card, delivery = self._deliver_draft_commit_card(reuse, pb=pb, now=now)
        latest = self.store.draft(reuse["draft_id"]) or reuse
        return {"draft": latest, "card": card, "match": match, "delivery": delivery, "reused": True}

    def has_active_draft_for_origin_work(self, origin_work_id: str) -> bool:
        wid = str(origin_work_id or "").strip()
        if not wid:
            return False
        snap = self.store.snapshot()
        if any(d.get("origin_work_id") == wid and d.get("status") == "DRAFT_AWAITING_STANDARD"
               and bool(d.get("card_delivered")) for d in snap["drafts"].values()):
            return True
        return any(ob.get("origin_work_id") == wid and ob.get("state") != "CANCELLED" for ob in snap["obligations"].values())

    def _open_draft_for(self, origin_work_id: str, assignee_open_id: str, playbook_id: str, slot_topic: str = "") -> dict[str, Any] | None:
        drafts = self.store.snapshot()["drafts"].values()
        return next((d for d in drafts if d.get("status") == "DRAFT_AWAITING_STANDARD" and origin_work_id
                     and (d.get("origin_work_id"), d.get("assignee_open_id"), d.get("playbook_id"), d.get("slot_topic") or "")
                     == (origin_work_id, assignee_open_id, playbook_id, slot_topic)), None)

    def _find_obligation_for_draft(self, draft_id: str) -> dict[str, Any] | None:
        return next(
            (ob for ob in self.store.snapshot()["obligations"].values() if ob.get("draft_id") == draft_id),
            None,
        )

    def _apply_schedule_override(self, draft: dict[str, Any], pb: dict[str, Any], override_text: str, now: int) -> dict[str, Any]:
        fields = {
            "schedule_mode": draft.get("schedule_mode") or pb.get("schedule_mode") or TOPOLOGY_DEADLINE,
            "schedule_brief": draft.get("schedule_brief", ""),
            "window_start_ms": draft.get("window_start_ms"),
            "window_end_ms": draft.get("window_end_ms"),
            "deadline_ms": draft.get("deadline_ms"),
            "nudge_times_local": list(draft.get("nudge_times_local") or pb.get("mandatory_nudge_times_local") or ()),
            "weekdays": list(draft.get("weekdays") or ()),
        }
        if not override_text:
            return fields
        ov = compile_temporal_spec(override_text, playbook=pb, now_ms=now)
        if not ov.has_explicit_time:
            return fields
        return {
            "schedule_mode": ov.topology,
            "schedule_brief": ov.schedule_brief,
            "window_start_ms": ov.window_start_ms,
            "window_end_ms": ov.window_end_ms,
            "deadline_ms": ov.deadline_ms if ov.deadline_ms is not None else fields["deadline_ms"],
            "nudge_times_local": list(ov.nudge_times_local) if ov.nudge_times_local else fields["nudge_times_local"],
            "weekdays": list(ov.weekdays) if ov.weekdays else fields["weekdays"],
        }

    def _precheck_commit_draft(self, draft_id: str, draft: dict[str, Any] | None, operator_open_id: str) -> dict[str, Any] | None:
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_committed_receipt_card
        if draft is None:
            return {"status": "DRAFT_UNAVAILABLE", "toast": "该立项草案不存在或已失效", "card_patch": None, "async_ticket": None}
        if operator_open_id != draft["leader_open_id"]:
            raise PermissionError("L3_COMMIT_LEADER_REQUIRED")
        if draft.get("status") == "COMMITTED":
            existing = self._find_obligation_for_draft(draft_id)
            patch = build_l3_committed_receipt_card(existing, sync_line="✓ 已完成立项，无需重复提交") if existing else None
            return {"status": "ALREADY_COMMITTED", "obligation": existing, "toast": "该契约已立项，无需重复点击",
                    "card_patch": patch, "async_ticket": None}
        if draft.get("status") != "DRAFT_AWAITING_STANDARD":
            return {"status": "DRAFT_UNAVAILABLE", "toast": "该草案已关闭", "card_patch": None, "async_ticket": None}
        return None

    def _stage_commit_fast(self, draft_id: str, form_value: dict[str, Any], *, operator_open_id: str) -> dict[str, Any]:
        """Phase 1 (<50ms, 0 network I/O): validate, live-compile schedule override, commit locally."""
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_committed_receipt_card
        draft = self.store.draft(draft_id)
        early = self._precheck_commit_draft(draft_id, draft, operator_open_id)
        if early is not None:
            return early
        assert draft is not None
        is_priv = _is_private_obligation(draft)
        standard = str((form_value or {}).get("pass_standard_text") or ("个人私密提醒" if is_priv else "")).strip()[:1000]
        if not standard:
            return {"status": "STANDARD_REQUIRED", "toast": self.msgs.get("commit_empty_standard_toast", ""),
                    "card_patch": None, "async_ticket": None}
        pb = self._resolve_archetype_playbook(draft["playbook_id"])
        now = self.clock_ms()
        override_txt = str((form_value or {}).get("schedule_override_text") or "").strip()[:200]
        sched = self._apply_schedule_override(draft, pb, override_txt, now)
        ev_mode = EVIDENCE_SELF_PRIVATE_PING if is_priv else resolve_evidence_mode(
            str(draft.get("instruction_text") or ""), standard, pb, load_l3_md_policy()
        )
        is_self = draft["leader_open_id"] == draft["assignee_open_id"]
        init_state = "ACTIVE_IN_CYCLE" if is_self else "DISPATCHED_AWAITING_ACK"
        ob = self._build_obligation_record(draft, pb, standard, override_txt, sched, ev_mode, init_state, form_value, now)
        self.store.append("obligation_committed", ob, now_ms=now)
        self.store.append("draft_closed", {"draft_id": draft_id, "status": "COMMITTED"}, now_ms=now)
        sync_msg = "⏳ 正在写入你的个人私密日程…" if is_priv else "⏳ 正在后台同步飞书日程（按声明通路）并派发任务卡…"
        card_patch = build_l3_committed_receipt_card(ob, sync_line=sync_msg)
        toast_txt = "已开启私密提醒" if is_priv else (self.msgs.get("commit_done_toast", "") or "已立项，正在后台同步日程与派单")
        return {
            "status": "COMMITTED",
            "obligation": self.store.obligation(ob["obligation_id"]) or ob,
            "toast": toast_txt,
            "card_patch": card_patch,
            "async_ticket": {"kind": "COMMIT_EFFECTS", "obligation_id": ob["obligation_id"], "now_ms": now},
        }

    def _build_obligation_record(
        self,
        draft: dict[str, Any],
        pb: dict[str, Any],
        standard: str,
        override_txt: str,
        sched: dict[str, Any],
        ev_mode: str,
        init_state: str,
        form_value: dict[str, Any],
        now: int,
    ) -> dict[str, Any]:
        first_due = self._compute_first_due_ms(sched, pb, now)
        route_id = str(draft.get("calendar_route") or pb.get("calendar_route") or ROUTE_A_PERSONAL_FREE)
        title = str(draft.get("task_title") or draft.get("playbook_title") or pb.get("title", ""))
        s_ms = int(sched.get("window_start_ms") or first_due)
        e_ms = int(sched.get("window_end_ms") or (s_ms + 3600_000))
        m_key = build_meeting_merge_key(title, s_ms, e_ms) if route_id == ROUTE_B_SHARED_MEETING else ""
        return {
            "obligation_id": "l3o_" + uuid.uuid4().hex[:16],
            "draft_id": draft["draft_id"],
            "state": init_state,
            "playbook_id": pb.get("playbook_id"),
            "playbook_title": title,
            "task_title": title,
            "slot_topic": draft.get("slot_topic", ""),
            "schedule_mode": sched["schedule_mode"],
            "schedule_brief": sched["schedule_brief"],
            "window_start_ms": sched["window_start_ms"],
            "window_end_ms": sched["window_end_ms"],
            "nudge_times_local": sched["nudge_times_local"],
            "weekdays": sched["weekdays"],
            "calendar_route": route_id,
            "calendar_route_label": draft.get("calendar_route_label", ""),
            "meeting_merge_key": m_key,
            "evidence_mode": ev_mode,
            "sync_phase": "SYNCING",
            "goal": draft.get("instruction_text"),
            "origin_context_excerpt": draft.get("origin_context_excerpt", ""),
            "pass_standard_text": standard,
            "requires_leader_review": str((form_value or {}).get("requires_leader_review")).strip().lower() == "true",
            "schedule_override_text": override_txt,
            "required_evidence_kinds": list(pb.get("required_evidence_kinds") or ()),
            "leader_open_id": draft["leader_open_id"],
            "assignee_open_id": draft["assignee_open_id"],
            "assignee_name": draft.get("assignee_name") or self._name(draft["assignee_open_id"]),
            "origin_work_id": draft["origin_work_id"],
            "deadline_ms": sched["deadline_ms"],
            "committed_at_ms": now,
            "first_due_ms": first_due,
            "passed_cycle": None,
        }

    def _compute_first_due_ms(self, sched: dict[str, Any], pb: dict[str, Any], now: int) -> int:
        if isinstance(sched.get("window_start_ms"), int):
            return int(sched["window_start_ms"])
        if isinstance(sched.get("deadline_ms"), int):
            return int(sched["deadline_ms"])
        slots = sched.get("nudge_times_local") or pb.get("mandatory_nudge_times_local") or ()
        return self._slot_ms(self.cycle_date_key(now), slots[0]) if slots else now

    def _complete_commit_effects(self, ticket: dict[str, Any], *, send_leader_note: bool = False) -> dict[str, Any]:
        """Phase 2 (background async): sync Route A/B calendar, dispatch member card, update group board, build final card_patch."""
        from xcsoa_runtime.channels.feishu.unified_choice_card import (
            build_l3_committed_receipt_card,
            build_l3_member_dispatch_card,
        )
        ob_id = str(ticket.get("obligation_id") or "")
        ob = self.store.obligation(ob_id)
        if ob is None:
            return {"status": "OBLIGATION_MISSING"}
        now = int(ticket.get("now_ms") or self.clock_ms())
        cal = self._sync_calendar(ob, now)
        is_self = ob.get("leader_open_id") == ob.get("assignee_open_id")
        dispatch = (
            {"status": "SELF_SCHEDULE_ACTIVE", "message_id": None}
            if is_self
            else self._send_card(
                ob["assignee_open_id"],
                build_l3_member_dispatch_card(obligation=ob, messages=self.msgs),
                str(uuid.uuid5(uuid.NAMESPACE_URL, "l3-dispatch:" + ob["obligation_id"])),
            )
        )
        is_priv = _is_private_obligation(ob)
        self.store.append("obligation_updated", {"obligation_id": ob_id, "sync_phase": "SYNCED"}, now_ms=self.clock_ms())
        latest = self.store.obligation(ob_id) or ob
        board = None if is_priv else self._maybe_sync_group_board(now)
        sync_line, note_key = self._format_calendar_sync_outcome(cal, is_self=is_self)
        fallback_note = self._fmt(
            note_key,
            reason=cal.get("reason") or cal["status"],
            route_label=ob.get("calendar_route_label") or cal["status"],
        )
        leader_note = (
            self._send_text(ob["leader_open_id"], fallback_note,
                            str(uuid.uuid5(uuid.NAMESPACE_URL, "l3-calendar-note:" + ob["obligation_id"])))
            if (send_leader_note and not is_priv)
            else None
        )
        return {
            "status": "SYNCED",
            "obligation": latest,
            "calendar": cal,
            "dispatch": dispatch,
            "group_board": board,
            "leader_note": leader_note,
            "fallback_note": fallback_note,
            "leader_open_id": ob["leader_open_id"],
            "final_card_patch": build_l3_committed_receipt_card(latest, sync_line=sync_line),
        }

    @staticmethod
    def _format_calendar_sync_outcome(cal: dict[str, Any], *, is_self: bool) -> tuple[str, str]:
        st = cal.get("status")
        if st == SYNCED_ROUTE_P or cal.get("calendar_route") == ROUTE_P_MEMBER_PRIVATE:
            tag = "已写入你的个人私密日程" if st == SYNCED_ROUTE_P else "已开启私聊精准定时提醒"
            return f"✓ {tag} · 主理人与群内不可见", "calendar_synced_note"
        tail = "状态机定时唤醒已激活" if is_self else "成员派单卡已送达"
        if st == SYNCED_ROUTE_B:
            tag = "已合并复用同场会议日程" if cal.get("merged_existing") else "已创建共享会议日程（通路B）"
            return f"✓ {tag} · {tail}", "calendar_synced_note"
        if st == SYNCED_ROUTE_A:
            vis = "公共总览可见·仅邀本人响铃" if cal.get("visibility") == "public" else "仅成员本人响铃·空闲态免冲突"
            return f"✓ 飞书日程已按通路A同步（{vis}）· {tail}", "calendar_synced_note"
        return f"✓ {tail} · 本地精准状态机时钟已激活", "calendar_degraded_note"

    def commit_obligation(self, draft_id: str, form_value: dict[str, Any], *, operator_open_id: str) -> dict[str, Any]:
        staged = self._stage_commit_fast(draft_id, form_value, operator_open_id=operator_open_id)
        if staged.get("status") != "COMMITTED" or not staged.get("async_ticket"):
            return staged
        fx = self._complete_commit_effects(staged["async_ticket"], send_leader_note=True)
        return {
            "status": "COMMITTED",
            "obligation": fx["obligation"],
            "calendar": fx["calendar"],
            "dispatch": fx["dispatch"],
            "group_board": fx.get("group_board"),
            "leader_note": fx["leader_note"],
            "toast": staged.get("toast", ""),
            "card_patch": fx["final_card_patch"],
        }

    def _active_calendar_port(self) -> L3CalendarSyncPort:
        if self.calendar_port is not None:
            if self.edition_mode and not self.calendar_port.edition_mode:
                self.calendar_port.edition_mode = self.edition_mode
            return self.calendar_port
        return L3CalendarSyncPort(None, calendar_id=None, edition_mode=self.edition_mode)

    def _sync_calendar(self, ob: dict[str, Any], now: int) -> dict[str, Any]:
        port = self._active_calendar_port()
        summary = self._fmt(
            "ics_summary",
            assignee_name=ob.get("assignee_name") or self._name(ob["assignee_open_id"]),
            playbook_title=ob.get("playbook_title", ""),
        )
        res = port.sync(
            ob,
            summary=summary,
            now_ms=now,
            study_group_chat_id=self.anchors.get("study_group_chat_id", ""),
            leader_open_id=ob["leader_open_id"],
            meeting_lookup=self.store.shared_meeting_event,
            meeting_binder=lambda mk, eid, sm, uids: self.store.append(
                "meeting_event_bound",
                {"meeting_merge_key": mk, "event_id": eid, "summary": sm, "attendees": uids},
                now_ms=now,
            ),
            roster_open_ids=tuple(self.member_names.keys()),
            shared_calendar_state=self.store.studio_shared_calendar(),
            shared_calendar_binder=lambda payload: self.store.append("shared_calendar_bound", payload, now_ms=now),
        )
        ok_states = (SYNCED_ROUTE_A, SYNCED_ROUTE_B, SYNCED_ROUTE_P)
        status = res["status"] if res["status"] in ok_states else "DEGRADED_LOCAL_CLOCK_ACTIVE"
        self.store.append(
            "obligation_updated",
            {
                "obligation_id": ob["obligation_id"],
                "calendar_sync_status": status,
                "calendar_id": res.get("calendar_id"),
                "calendar_event_id": res.get("event_id"),
                "calendar_merged_existing": bool(res.get("merged_existing")),
                "ics_uid": ob["obligation_id"] + "@xuanwu.l3",
            },
            now_ms=now,
        )
        return dict(res, status=status)

    def _stage_ack_fast(self, obligation_id: str, *, operator_open_id: str) -> dict[str, Any]:
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_member_acked_card
        ob = self.store.obligation(obligation_id)
        if ob is None or ob.get("assignee_open_id") != operator_open_id:
            raise PermissionError("L3_ACK_ASSIGNEE_REQUIRED")
        if ob["state"] != "DISPATCHED_AWAITING_ACK":
            return {"status": "ALREADY_ACKNOWLEDGED", "state": ob["state"], "toast": "已确认接单，无需重复点击",
                    "card_patch": build_l3_member_acked_card(ob, sync_line="✓ 已确认收到任务标准"), "async_ticket": None}
        now = self.clock_ms()
        self.store.append("obligation_updated", {"obligation_id": obligation_id, "state": "ACTIVE_IN_CYCLE",
                                                 "acknowledged_at_ms": now}, now_ms=now)
        latest = self.store.obligation(obligation_id) or ob
        return {
            "status": "ACKNOWLEDGED",
            "obligation": latest,
            "toast": self.msgs.get("member_ack_toast", "") or "已确认收到任务标准",
            "card_patch": build_l3_member_acked_card(latest, sync_line="⏳ 正在向主理人推送接单回执…"),
            "async_ticket": {"kind": "ACK_EFFECTS", "obligation_id": obligation_id, "operator_open_id": operator_open_id},
        }

    def _complete_ack_effects(self, ticket: dict[str, Any]) -> dict[str, Any]:
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_member_acked_card
        ob_id = str(ticket.get("obligation_id") or "")
        op = str(ticket.get("operator_open_id") or "")
        ob = self.store.obligation(ob_id)
        if ob is None:
            return {"status": "OBLIGATION_MISSING"}
        receipt = self._send_text(
            ob["leader_open_id"],
            self._fmt(
                "leader_ack_receipt",
                assignee_name=self._name(op),
                playbook_title=ob.get("playbook_title", ""),
                schedule_brief=ob.get("schedule_brief", ""),
            ),
            str(uuid.uuid5(uuid.NAMESPACE_URL, "l3-ack:" + ob_id)),
        )
        self._maybe_sync_group_board()
        return {
            "status": "ACK_SYNCED",
            "leader_receipt": receipt,
            "final_card_patch": build_l3_member_acked_card(ob, sync_line="✓ 已向主理人推送接单回执"),
        }

    def acknowledge(self, obligation_id: str, *, operator_open_id: str) -> dict[str, Any]:
        staged = self._stage_ack_fast(obligation_id, operator_open_id=operator_open_id)
        if staged.get("status") != "ACKNOWLEDGED" or not staged.get("async_ticket"):
            return staged
        fx = self._complete_ack_effects(staged["async_ticket"])
        return {"status": "ACKNOWLEDGED", "leader_receipt": fx["leader_receipt"],
                "toast": staged.get("toast", ""), "card_patch": fx["final_card_patch"]}

    # --------------------------------------------------------------- wakes
    def _record_wake(self, ob: dict[str, Any], reason: str, now: int, idem_key: str, *,
                     target: str, wake_text: str = "", delivery: dict[str, Any] | None = None,
                     extra: dict[str, Any] | None = None) -> dict[str, Any]:
        """Spawn a real successor WorkID in target Controller (if bound) and record full lineage DAG."""
        eps = self.store.episodes(ob["obligation_id"])
        prev = eps[-1] if eps else None
        prev_wid = prev["work_id"] if prev else None
        spawned: dict[str, Any] | None = None
        if callable(self.wake_work_spawner):
            try:
                spawned = self.wake_work_spawner(target, ob, {
                    "wake_reason": reason,
                    "at_ms": now,
                    "idem_key": idem_key,
                    "prev_episode_work_id": prev_wid,
                    "origin_work_id": ob["origin_work_id"],
                    "wake_text": wake_text,
                    "delivery": dict(delivery or {}),
                    "is_private_route_p": _is_private_obligation(ob),
                })
            except Exception:
                spawned = None
        new_wid = str((spawned or {}).get("work_id") or "") or mint_work_id()
        edges = [{"from": ob["origin_work_id"], "to": new_wid, "relation": "ORIGIN_OF", "obligation_id": ob["obligation_id"]}]
        if prev_wid:
            edges.append({"from": prev_wid, "to": new_wid, "relation": "DERIVED_FROM", "obligation_id": ob["obligation_id"]})
        episode = {
            "obligation_id": ob["obligation_id"],
            "work_id": new_wid,
            "trigger_kind": "WAKE",
            "wake_reason": reason,
            "prev_episode_work_id": prev_wid,
            "origin_work_id": ob["origin_work_id"],
            "controller_spawned": bool((spawned or {}).get("controller_spawned")),
            "predecessor_session_work_id": (spawned or {}).get("predecessor_work_id"),
            "origin_context_hydrated": bool((spawned or {}).get("origin_context_hydrated")),
            "target": target,
            "idem_key": idem_key,
            "at_ms": now,
            "local_time": self._dt(now).strftime("%Y-%m-%d %H:%M"),
            "edges": edges,
            **(extra or {}),
        }
        self.store.append("episode_recorded", episode, now_ms=now)
        self.store.append("emission_recorded", {"idem_key": idem_key, "reason": reason, "work_id": new_wid,
                                                "obligation_id": ob["obligation_id"]}, now_ms=now)
        episode["journal_linked"] = self._journal_cross_scope_link(target, episode)
        return episode

    def _journal_cross_scope_link(self, target: str, episode: dict[str, Any]) -> bool:
        journal = self.journal_resolver(target) if callable(self.journal_resolver) else None
        if journal is None:
            return False
        try:
            with journal._mutex:
                eid = "l3-lineage:" + episode["work_id"]
                if eid in journal._event_ids:
                    return True
                journal.event(CROSS_SCOPE_LINEAGE_KIND, event_id=eid, obligation_id=episode["obligation_id"],
                              new_work_id=episode["work_id"], origin_work_id=episode["origin_work_id"],
                              prev_episode_work_id=episode.get("prev_episode_work_id"),
                              wake_reason=episode["wake_reason"], ts_ms=episode["at_ms"])
            return True
        except Exception:
            return False

    def _wake_member(
        self,
        ob: dict[str, Any],
        reason: str,
        now: int,
        idem_key: str,
        text: str,
        *,
        next_state: str = "NUDGED_PENDING_EVIDENCE",
    ) -> dict[str, Any]:
        delivery = self._send_text(ob["assignee_open_id"], text, idem_key)
        ep = self._record_wake(ob, reason, now, idem_key, target=ob["assignee_open_id"], wake_text=text, delivery=delivery)
        self.store.append("obligation_updated", {"obligation_id": ob["obligation_id"], "state": next_state,
                                                 "last_wake_work_id": ep["work_id"], "last_wake_reason": reason}, now_ms=now)
        return {
            "reason": reason,
            "work_id": ep["work_id"],
            "obligation_id": ob["obligation_id"],
            "delivery": delivery,
            "journal_linked": ep["journal_linked"],
            "controller_spawned": ep["controller_spawned"],
            "origin_context_hydrated": ep["origin_context_hydrated"],
        }

    def _fire_window_phase_if_due(
        self,
        ob: dict[str, Any],
        now: int,
        *,
        trig_ms: int,
        grace_anchor_ms: int,
        phase_tag: str,
        reason: str,
        msg_key: str,
        next_state: str,
        followup_minutes: int = 60,
    ) -> list[dict[str, Any]]:
        key = idem_window(ob["obligation_id"], phase_tag, grace_anchor_ms)
        if not (trig_ms <= now < grace_anchor_ms + SLOT_GRACE_MS) or self.store.was_emitted(key):
            return []
        txt = self._fmt(
            msg_key,
            playbook_title=ob.get("playbook_title", ""),
            schedule_brief=ob.get("schedule_brief", ""),
            pass_standard_text=ob.get("pass_standard_text", ""),
            followup_minutes=followup_minutes,
        )
        return [self._wake_member(ob, reason, now, key, txt, next_state=next_state)]

    def _due_time_window_wakes(self, ob: dict[str, Any], now: int) -> list[dict[str, Any]]:
        if ob.get("schedule_mode") != TOPOLOGY_TIME_WINDOW:
            return []
        is_priv = _is_private_obligation(ob)
        w_start, w_end = ob.get("window_start_ms"), ob.get("window_end_ms")
        out: list[dict[str, Any]] = []
        pol = load_l3_md_policy()
        lead_ms = 0 if is_priv else int(pol.get("window_start_lead_minutes") or 10) * 60_000
        followup_min = int(pol.get("window_end_followup_minutes") or 60)
        committed = int(ob.get("committed_at_ms") or 0)
        if isinstance(w_start, int):
            trig_start = w_start - lead_ms if (w_start - lead_ms) >= committed else w_start
            out += self._fire_window_phase_if_due(
                ob, now, trig_ms=trig_start, grace_anchor_ms=w_start, phase_tag="START",
                reason="PRIVATE_REMINDER_DUE" if is_priv else "WINDOW_START_WAKE",
                msg_key="private_reminder_wake" if is_priv else "window_start_wake",
                next_state="COMPLETED" if is_priv else "IN_PROGRESS_WINDOW",
            )
        if isinstance(w_end, int) and not is_priv:
            out += self._fire_window_phase_if_due(
                ob, now, trig_ms=w_end, grace_anchor_ms=w_end, phase_tag="END",
                reason="WINDOW_END_WAKE", msg_key="window_end_wake", next_state="NUDGED_PENDING_EVIDENCE",
            )
            if followup_min > 0:
                f_at = w_end + followup_min * 60_000
                out += self._fire_window_phase_if_due(
                    ob, now, trig_ms=f_at, grace_anchor_ms=f_at, phase_tag="FOLLOWUP",
                    reason="WINDOW_FOLLOWUP_WAKE", msg_key="window_followup_wake",
                    next_state="NUDGED_PENDING_EVIDENCE", followup_minutes=followup_min,
                )
        return out

    def _due_mandatory_nudges(self, ob: dict[str, Any], pb: dict[str, Any], now: int, date_key: str) -> list[dict[str, Any]]:
        mode = ob.get("schedule_mode") or pb.get("schedule_mode")
        if mode not in (TOPOLOGY_DAILY_RECURRING, TOPOLOGY_WEEKLY_RECURRING):
            return []
        wds = ob.get("weekdays") or ()
        if mode == TOPOLOGY_WEEKLY_RECURRING and wds and self._dt(now).weekday() not in wds:
            return []
        slots = ob.get("nudge_times_local") or pb.get("mandatory_nudge_times_local") or ()
        out = []
        is_priv = _is_private_obligation(ob)
        for slot in slots:
            at = self._slot_ms(date_key, slot)
            key = idem_nudge(ob["obligation_id"], date_key, slot)
            if at <= now < at + SLOT_GRACE_MS and not self.store.was_emitted(key):
                text = (
                    self._fmt("private_reminder_wake", playbook_title=ob.get("playbook_title", ""),
                              schedule_brief=ob.get("schedule_brief") or slot)
                    if is_priv
                    else self._fmt("nudge_slot", slot=slot, playbook_title=ob.get("playbook_title", ""),
                                   pass_standard_text=ob.get("pass_standard_text", ""))
                )
                out.append(
                    self._wake_member(
                        ob,
                        "PRIVATE_REMINDER_DUE" if is_priv else "MANDATORY_NUDGE",
                        now,
                        key,
                        text,
                        next_state="ACTIVE_IN_CYCLE" if is_priv else "NUDGED_PENDING_EVIDENCE",
                    )
                )
        return out

    def _resolve_deadline_offsets_min(self, pb: dict[str, Any], is_priv: bool) -> list[int]:
        if is_priv:
            return [0]
        offsets_min = list(load_l3_md_policy().get("deadline_warning_offsets_minutes") or [1440, 180, 30, 0])
        for h in pb.get("advance_warning_offsets_hours") or ():
            if int(h) * 60 not in offsets_min:
                offsets_min.append(int(h) * 60)
        return offsets_min

    def _build_deadline_wake_message(self, ob: dict[str, Any], off_m: int, is_priv: bool) -> tuple[str, str, str]:
        if is_priv:
            txt = self._fmt("private_reminder_wake", playbook_title=ob.get("playbook_title", ""), schedule_brief=ob.get("schedule_brief", ""))
            return "PRIVATE_REMINDER_DUE", txt, "COMPLETED"
        if off_m == 0:
            txt = self._fmt("deadline_due_wake", playbook_title=ob.get("playbook_title", ""), pass_standard_text=ob.get("pass_standard_text", ""))
            return "DEADLINE_DUE", txt, "NUDGED_PENDING_EVIDENCE"
        txt = self._fmt(
            "deadline_warning", playbook_title=ob.get("playbook_title", ""),
            hours=max(1, off_m // 60), remaining_label=_format_remaining_minutes(off_m),
            pass_standard_text=ob.get("pass_standard_text", ""),
        )
        return "DEADLINE_WARNING", txt, "NUDGED_PENDING_EVIDENCE"

    def _due_deadline_warnings(self, ob: dict[str, Any], pb: dict[str, Any], now: int) -> list[dict[str, Any]]:
        if ob.get("schedule_mode") in (TOPOLOGY_TIME_WINDOW, TOPOLOGY_DAILY_RECURRING, TOPOLOGY_WEEKLY_RECURRING) or not ob.get("deadline_ms"):
            return []
        deadline = int(ob["deadline_ms"])
        committed = int(ob.get("committed_at_ms") or 0)
        is_priv = _is_private_obligation(ob)
        offsets_min = self._resolve_deadline_offsets_min(pb, is_priv)
        out: list[dict[str, Any]] = []
        for off_m in sorted(set(offsets_min), reverse=True):
            at = deadline - off_m * 60_000
            if off_m > 0 and at < committed - 60_000:
                continue
            idem_slot = off_m // 60 if off_m % 60 == 0 else round(off_m / 60.0, 2)
            key = idem_deadline(ob["obligation_id"], idem_slot)
            if at <= now < at + SLOT_GRACE_MS and not self.store.was_emitted(key):
                reason, text, nxt = self._build_deadline_wake_message(ob, off_m, is_priv)
                out.append(self._wake_member(ob, reason, now, key, text, next_state=nxt))
        return out

    def _due_casual_nudge(self, ob: dict[str, Any], pb: dict[str, Any], now: int, date_key: str) -> list[dict[str, Any]]:
        if _is_private_obligation(ob):
            return []
        policy = pb.get("casual_nudge_policy") or {}
        start, end = (policy.get("window_local") or ["00:00", "00:00"])[:2]
        minute = self._dt(now).hour * 60 + self._dt(now).minute
        counter_key = f"{ob['assignee_open_id']}:{date_key}"
        cap = int(policy.get("max_per_member_per_day", 1))
        in_window = _hhmm_to_minutes(start) <= minute < _hhmm_to_minutes(end)
        if not (policy.get("enabled") and in_window and self.store.casual_count(counter_key) < cap):
            return []
        window_ticks = max(1, (_hhmm_to_minutes(end) - _hhmm_to_minutes(start)) * 60 // self.tick_interval_s)
        per_tick = 1.0 - math.pow(1.0 - float(policy.get("base_probability", 0.0)), 1.0 / window_ticks)
        key = idem_casual(ob["assignee_open_id"], date_key)
        if self.rng() >= per_tick or self.store.was_emitted(key):
            return []
        self.store.append("casual_counted", {"counter_key": counter_key, "obligation_id": ob["obligation_id"]}, now_ms=now)
        variants = list(self.msgs.get("casual_nudges") or [""])
        text = variants[int(self.rng() * len(variants)) % len(variants)].format(playbook_title=ob.get("playbook_title", ""))
        return [self._wake_member(ob, "CASUAL_NUDGE", now, key, text)]

    def _rollover_cycle(self, ob: dict[str, Any], now: int, date_key: str) -> None:
        if ob["state"] == "CYCLE_PASSED" and ob.get("passed_cycle") != date_key:
            self.store.append("obligation_updated", {"obligation_id": ob["obligation_id"], "state": "ACTIVE_IN_CYCLE"}, now_ms=now)

    def _format_rollup_member_entries(self, obligations: list[dict[str, Any]], date_key: str) -> tuple[list[str], int, int]:
        entries: list[tuple[str, str]] = []
        done_cnt = 0
        for ob in obligations:
            is_done = ob.get("passed_cycle") == date_key or ob.get("state") == "COMPLETED"
            done_cnt += int(is_done)
            name = self._name(str(ob.get("assignee_open_id") or ""), ob.get("assignee_name"))
            title = _humanize_obligation_display_title(ob)
            raw_badge = "今日已完成" if is_done else _board_status_badge(ob, date_key, is_today=True)
            pb = self._resolve_archetype_playbook(str(ob.get("playbook_id") or ""))
            _, clean_badge = _humanize_board_slot_and_badge("", raw_badge, ob, pb)
            entries.append((name, f"{title}（{clean_badge}）"))
        return _group_member_task_lines(entries), done_cnt, len(obligations) - done_cnt

    def _group_rollup(self, now: int, date_key: str, obligations: list[dict[str, Any]]) -> dict[str, Any] | None:
        obligations = [o for o in obligations if not _is_private_obligation(o)]
        group = self.anchors.get("study_group_chat_id", "")
        hhmm = next((pb.get("daily_group_summary_time_local") for pb in self.matcher.playbooks
                     if pb.get("daily_group_summary_time_local")), "22:00")
        at = self._slot_ms(date_key, hhmm)
        key = idem_rollup(group, date_key)
        if not group or not obligations or not (at <= now < at + SLOT_GRACE_MS) or self.store.was_emitted(key):
            return None
        grouped_lines, done_cnt, pending_cnt = self._format_rollup_member_entries(obligations, date_key)
        lines = [f"**今日总览**：已完成 {done_cnt} 项，待完成 {pending_cnt} 项", *grouped_lines]
        rollup_wid = mint_work_id()
        edges = [e for o in obligations for e in self._rollup_edges(o, rollup_wid)]
        self.store.append("episode_recorded", {"obligation_id": "GROUP_ROLLUP", "work_id": rollup_wid, "trigger_kind": "WAKE",
                                               "wake_reason": "GROUP_ROLLUP", "target": group, "idem_key": key, "at_ms": now,
                                               "local_time": self._dt(now).strftime("%Y-%m-%d %H:%M"), "edges": edges}, now_ms=now)
        self.store.append("emission_recorded", {"idem_key": key, "reason": "GROUP_ROLLUP", "work_id": rollup_wid,
                                                "obligation_id": "GROUP_ROLLUP"}, now_ms=now)
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_group_rollup_card
        card_title = f"学习打卡群 22:00 履约汇总（{date_key}）"
        card = build_l3_group_rollup_card(title=card_title, lines=lines)
        delivery = self._send_card(group, card, key, id_type="chat_id")
        return {"reason": "GROUP_ROLLUP", "work_id": rollup_wid, "chat_id": group, "lines": lines, "edges": edges,
                "delivery": delivery}

    def _rollup_edges(self, ob: dict[str, Any], rollup_wid: str) -> list[dict[str, Any]]:
        eps = self.store.episodes(ob["obligation_id"])
        edges = [{"from": ob["origin_work_id"], "to": rollup_wid, "relation": "ROLLUP_OF", "obligation_id": ob["obligation_id"]}]
        if eps:
            edges.append({"from": eps[-1]["work_id"], "to": rollup_wid, "relation": "ROLLUP_OF", "obligation_id": ob["obligation_id"]})
        return edges

    def tick(self, now_ms: int | None = None) -> dict[str, Any]:
        """Idempotent local-clock state-machine pass; zero disk writes when nothing is due."""
        now = int(now_ms if now_ms is not None else self.clock_ms())
        date_key = self.cycle_date_key(now)
        report: dict[str, Any] = {"date_key": date_key, "wakes": [], "group_rollup": None}
        with self._tick_lock:
            live = self.store.obligations(states=LIVE_STATES)
            for ob in live:
                self._rollover_cycle(ob, now, date_key)
            for ob in self.store.obligations(states=NUDGE_STATES):
                pb = self._resolve_archetype_playbook(str(ob.get("playbook_id") or ""))
                fresh = self.store.obligation(ob["obligation_id"]) or ob
                report["wakes"] += self._due_time_window_wakes(fresh, now)
                fresh = self.store.obligation(ob["obligation_id"]) or fresh
                report["wakes"] += self._due_mandatory_nudges(fresh, pb, now, date_key)
                report["wakes"] += self._due_deadline_warnings(fresh, pb, now)
                report["wakes"] += self._due_casual_nudge(fresh, pb, now, date_key)
            report["group_rollup"] = self._group_rollup(now, date_key, self.store.obligations(states=BOARD_VISIBLE_STATES))
            if any(w.get("reason") != "PRIVATE_REMINDER_DUE" for w in report["wakes"]):
                self._maybe_sync_group_board(now)
        return report

    # ------------------------------------------ Strategy C: Group Schedule Board
    def _collect_day_board_lines(self, obligations: list[dict[str, Any]], target_date_key: str,
                                 target_weekday: int, *, is_today: bool) -> list[str]:
        rows: list[str] = []
        for ob in obligations:
            if _is_private_obligation(ob):
                continue
            hit, slot_lbl = _obligation_scheduled_for_day(ob, target_date_key, target_weekday, is_today=is_today, dt_fn=self._dt)
            if hit:
                name = self._name(str(ob.get("assignee_open_id") or ""), ob.get("assignee_name"))
                title = ob.get("task_title") or ob.get("playbook_title") or "履约事项"
                badge = _board_status_badge(ob, target_date_key, is_today=is_today)
                rows.append(f"- **{name}｜{title}** · `{slot_lbl}` · {badge}")
        return rows

    def _collect_day_grouped_board_lines(self, obligations: list[dict[str, Any]], target_date_key: str,
                                         target_weekday: int, *, is_today: bool) -> list[str]:
        entries: list[tuple[str, str]] = []
        for ob in obligations:
            if _is_private_obligation(ob):
                continue
            hit, slot_lbl = _obligation_scheduled_for_day(ob, target_date_key, target_weekday, is_today=is_today, dt_fn=self._dt)
            if hit:
                name = self._name(str(ob.get("assignee_open_id") or ""), ob.get("assignee_name"))
                title = _humanize_obligation_display_title(ob)
                raw_badge = _board_status_badge(ob, target_date_key, is_today=is_today)
                pb = self._resolve_archetype_playbook(str(ob.get("playbook_id") or ""))
                clean_slot, clean_badge = _humanize_board_slot_and_badge(slot_lbl, raw_badge, ob, pb)
                entries.append((name, f"{title}（{clean_slot}，{clean_badge}）"))
        return _group_member_task_lines(entries)

    def build_team_schedule_board_card(self, *, now_ms: int | None = None) -> dict[str, Any]:
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_team_schedule_board_card
        now = int(now_ms if now_ms is not None else self.clock_ms())
        cur_dt = self._dt(now)
        today_key = self.cycle_date_key(now)
        today_dt = datetime.strptime(today_key, "%Y-%m-%d").replace(tzinfo=CST)
        tmr_dt = today_dt + timedelta(days=1)
        tmr_key = tmr_dt.strftime("%Y-%m-%d")
        visible = self.store.obligations(states=BOARD_VISIBLE_STATES)
        today_lines = self._collect_day_grouped_board_lines(visible, today_key, today_dt.weekday(), is_today=True)
        tmr_lines = self._collect_day_grouped_board_lines(visible, tmr_key, tmr_dt.weekday(), is_today=False)
        ledger_lines = [
            *self._collect_day_board_lines(visible, today_key, today_dt.weekday(), is_today=True),
            *self._collect_day_board_lines(visible, tmr_key, tmr_dt.weekday(), is_today=False),
        ]
        board_title = f"逆熵工作室 今日与明日全员日程看板（{today_key}）"
        return build_l3_team_schedule_board_card(
            title=board_title,
            today_key=today_key,
            tomorrow_key=tmr_key,
            today_lines=today_lines,
            tomorrow_lines=tmr_lines,
            updated_hhmm=cur_dt.strftime("%H:%M"),
            refresh_label=str(self.msgs.get("refresh_group_board_button") or "刷新今日/明日看板"),
            detail_markdown="\n".join(ledger_lines),
        )

    def sync_group_schedule_board(self, *, now_ms: int | None = None, force: bool = False) -> dict[str, Any]:
        """Strategy C: Send 1 daily study-group board card on first change, then CARD_PATCH in-place all day."""
        if not self._is_group_board_enabled(force=force):
            return {"status": "SKIPPED_BOARD_DISABLED"}
        now = int(now_ms if now_ms is not None else self.clock_ms())
        group_id = str(self.anchors.get("study_group_chat_id") or "").strip()
        date_key = self.cycle_date_key(now)
        card = self.build_team_schedule_board_card(now_ms=now)
        existing = self.store.group_board_card(group_id, date_key)
        existing_mid = str((existing or {}).get("message_id") or "").strip()
        if existing_mid and hasattr(self.outbound, "patch_card"):
            patched = self.outbound.patch_card(message_id=existing_mid, card=card)
            if patched.get("status") in ("PATCHED", "RECORDED_PATCH"):
                self.store.append("group_board_synced", {"chat_id": group_id, "date_key": date_key,
                                                         "message_id": existing_mid, "updated_at_ms": now}, now_ms=now)
                return {"status": "PATCHED", "mode": "CARD_PATCH", "chat_id": group_id, "date_key": date_key,
                        "message_id": existing_mid, "card": card}
        delivery = self._send_card(group_id, card, idem_board(group_id, date_key), id_type="chat_id")
        if delivery.get("status") in ("SENT", "RECORDED_ONLY"):
            mid = str(delivery.get("message_id") or f"om_rec_board_{date_key.replace('-', '')}")
            self.store.append("group_board_synced", {"chat_id": group_id, "date_key": date_key,
                                                     "message_id": mid, "updated_at_ms": now}, now_ms=now)
            return {"status": "SENT", "mode": "SEND", "chat_id": group_id, "date_key": date_key,
                    "message_id": mid, "card": card}
        return {"status": "BOARD_SYNC_FAILED", "chat_id": group_id, "date_key": date_key, "delivery": delivery}

    def team_schedule_board_sheet(self, *, now_ms: int | None = None) -> str:
        """Build concise text overview of all members' Today & Tomorrow schedules for group/leader tail_delta."""
        visible = [o for o in self.store.obligations(states=BOARD_VISIBLE_STATES) if not _is_private_obligation(o)]
        if not visible:
            return ""
        now = int(now_ms if now_ms is not None else self.clock_ms())
        today_key = self.cycle_date_key(now)
        today_dt = datetime.strptime(today_key, "%Y-%m-%d").replace(tzinfo=CST)
        tmr_dt = today_dt + timedelta(days=1)
        tmr_key = tmr_dt.strftime("%Y-%m-%d")
        today_lines = self._collect_day_board_lines(visible, today_key, today_dt.weekday(), is_today=True)
        tmr_lines = self._collect_day_board_lines(visible, tmr_key, tmr_dt.weekday(), is_today=False)
        sections = [
            f"【今日 & 明日全员履约日程看板（今日 {today_key} ｜ 明日 {tmr_key}）】",
            f"今日安排（{today_key}）：",
            *(today_lines or ["- 今日暂无已登记的履约事项"]),
            f"明日预告（{tmr_key}）：",
            *(tmr_lines or ["- 明日暂无已登记的课程、会议或打卡预告"]),
        ]
        return "\n".join(sections)

    # ---------------------------------------------------- evidence/PassGate
    def pending_obligation_for(self, sender_open_id: str) -> dict[str, Any] | None:
        rows = self.store.pending_obligations_for(sender_open_id)
        return rows[-1] if rows else None

    def has_any_live_obligations(self) -> bool:
        return bool(self.store.obligations(states=LIVE_STATES))

    def obligation_active_for(self, open_id: str) -> bool:
        return any(ob.get("assignee_open_id") == open_id or ob.get("leader_open_id") == open_id
                   for ob in self.store.obligations(states=LIVE_STATES))

    def is_leader_open_id(self, open_id: str) -> bool:
        oid = str(open_id or "").strip()
        if not oid:
            return False
        if oid == str(self.anchors.get("leader_work_open_id") or "").strip():
            return True
        return any(
            ob.get("leader_open_id") == oid and not _is_private_obligation(ob)
            for ob in self.store.obligations(states=BOARD_VISIBLE_STATES)
        )

    def active_lineage_context_sheet(self, member_open_id: str) -> str:
        """Build tail-delta cross-WorkID state & origin-contract context sheet (0 messages[0] mutation)."""
        oid = str(member_open_id or "").strip()
        if not oid:
            return ""
        relevant = [
            ob for ob in self.store.obligations(states=LIVE_STATES)
            if ob.get("assignee_open_id") == oid or (ob.get("leader_open_id") == oid and not _is_private_obligation(ob))
        ]
        if not relevant:
            return ""
        lines = ["【当前关联 L3 可插拔状态机与跨 WorkID 源头上下文（Tail Hydration）】"]
        for ob in relevant[-3:]:
            eps = self.store.episodes(ob["obligation_id"])
            last_ep = eps[-1] if eps else None
            origin_txt = str(ob.get("origin_context_excerpt") or ob.get("goal") or "").strip()
            ev_label = "必交截图/文件（硬文件 PassGate）" if ob.get("evidence_mode") == EVIDENCE_FILE_REQUIRED else "文字反馈或附件均可"
            lines.append(
                f"- 事项「{ob.get('playbook_title')}」｜执行人：{ob.get('assignee_name')}｜当前状态：{ob.get('state')}\n"
                f"  时间与拓扑：{ob.get('schedule_brief')}｜验收模式：{ev_label}\n"
                f"  完成标准：{ob.get('pass_standard_text')}\n"
                f"  血缘寻根：源头立项 WorkID={ob.get('origin_work_id')}"
                + (f" -> 最新唤醒 WorkID={last_ep.get('work_id')}（{last_ep.get('wake_reason')} @ {last_ep.get('local_time')}）" if last_ep else "")
                + (f"\n  源头立项原话摘录：{origin_txt[:240]}" if origin_txt else "")
            )
        return "\n".join(lines)

    def _reschedule_calendar(self, ob: dict[str, Any], now: int) -> dict[str, Any]:
        port = self._active_calendar_port()
        summary = self._fmt(
            "ics_summary",
            assignee_name=ob.get("assignee_name") or self._name(ob["assignee_open_id"]),
            playbook_title=ob.get("playbook_title", ""),
        )
        res = port.reschedule_event(ob, summary=summary, now_ms=now)
        self.store.append(
            "obligation_updated",
            {"obligation_id": ob["obligation_id"], "calendar_reschedule_status": res.get("status")},
            now_ms=now,
        )
        return res

    def reschedule_active_obligation(
        self,
        obligation_id: str,
        new_schedule_text: str,
        *,
        operator_open_id: str,
        notify_member: bool = False,
    ) -> dict[str, Any] | None:
        """Live state-machine transition updating an active obligation's time window/deadline + Feishu Calendar PATCH."""
        ob = self.store.obligation(obligation_id)
        if ob is None or ob.get("state") == "CANCELLED" or operator_open_id not in (ob.get("assignee_open_id"), ob.get("leader_open_id")):
            return None
        now = self.clock_ms()
        pb = self._resolve_archetype_playbook(str(ob.get("playbook_id") or ""))
        ov = compile_temporal_spec(new_schedule_text, playbook=pb, now_ms=now)
        if not ov.has_explicit_time:
            return None
        patch = {
            "obligation_id": obligation_id,
            "schedule_mode": ov.topology,
            "schedule_brief": ov.schedule_brief,
            "window_start_ms": ov.window_start_ms,
            "window_end_ms": ov.window_end_ms,
            "deadline_ms": ov.deadline_ms if ov.deadline_ms is not None else ob.get("deadline_ms"),
            "nudge_times_local": list(ov.nudge_times_local) if ov.nudge_times_local else ob.get("nudge_times_local"),
            "weekdays": list(ov.weekdays) if ov.weekdays else ob.get("weekdays"),
            "schedule_override_text": str(new_schedule_text)[:200],
            "state": "ACTIVE_IN_CYCLE",
        }
        patch["first_due_ms"] = self._compute_first_due_ms(patch, pb, now)
        self.store.append("obligation_updated", patch, now_ms=now)
        updated = self.store.obligation(obligation_id) or dict(ob, **patch)
        self._reschedule_calendar(updated, now)
        if (notify_member or isinstance(self.outbound, FeishuOutboundPort)) and operator_open_id != updated.get("assignee_open_id"):
            self._send_text(
                updated["assignee_open_id"],
                self._fmt("obligation_rescheduled_member", playbook_title=updated.get("playbook_title", ""),
                          schedule_brief=updated.get("schedule_brief", "")),
                str(uuid.uuid5(uuid.NAMESPACE_URL, f"l3-resched:{obligation_id}:{now}")),
            )
        self._maybe_sync_group_board(now)
        return self.store.obligation(obligation_id)

    def _event_shared_by_other_live_obligation(self, obligation_id: str, event_id: str) -> bool:
        if not event_id:
            return False
        return any(
            o["obligation_id"] != obligation_id and o.get("calendar_event_id") == event_id
            for o in self.store.obligations(states=LIVE_STATES)
        )

    def _stage_cancel_obligation_fast(self, obligation_id: str, *, operator_open_id: str, reason: str = "") -> dict[str, Any]:
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_obligation_cancelled_card
        ob = self.store.obligation(obligation_id)
        if ob is None:
            return {"status": "OBLIGATION_MISSING", "toast": "该履约事项不存在", "card_patch": None, "async_ticket": None}
        allowed_cancel = (
            operator_open_id == ob.get("leader_open_id")
            or self.is_leader_open_id(operator_open_id)
            or (operator_open_id == ob.get("assignee_open_id") and _is_private_obligation(ob))
        )
        if not allowed_cancel:
            raise PermissionError("L3_CANCEL_OBLIGATION_LEADER_REQUIRED")
        if ob.get("state") == "CANCELLED":
            return {"status": "ALREADY_CANCELLED", "obligation": ob, "toast": "该事项已撤销，无需重复操作",
                    "card_patch": build_l3_obligation_cancelled_card(ob, sync_line="✓ 该事项已撤销，飞书日程已清理"),
                    "async_ticket": None}
        now = self.clock_ms()
        self.store.append("obligation_updated", {
            "obligation_id": obligation_id,
            "state": "CANCELLED",
            "cancelled_at_ms": now,
            "cancel_reason": str(reason or "LEADER_CANCELLED")[:200],
        }, now_ms=now)
        latest = self.store.obligation(obligation_id) or ob
        return {
            "status": "OBLIGATION_CANCELLED",
            "obligation": latest,
            "toast": self.msgs.get("cancel_obligation_toast", "") or "已撤销该事项，正在后台清除飞书日程",
            "card_patch": build_l3_obligation_cancelled_card(latest, sync_line="⏳ 正在后台清除飞书日程并同步群看板…"),
            "async_ticket": {"kind": "CANCEL_OBLIGATION_EFFECTS", "obligation_id": obligation_id, "now_ms": now},
        }

    def _complete_cancel_obligation_effects(self, ticket: dict[str, Any]) -> dict[str, Any]:
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_obligation_cancelled_card
        ob_id = str(ticket.get("obligation_id") or "")
        now = int(ticket.get("now_ms") or self.clock_ms())
        ob = self.store.obligation(ob_id)
        if ob is None:
            return {"status": "OBLIGATION_MISSING"}
        eid = str(ob.get("calendar_event_id") or "").strip()
        shared_still_live = self._event_shared_by_other_live_obligation(ob_id, eid)
        cal_res = (
            {"status": "SHARED_EVENT_RETAINED_FOR_OTHER_ATTENDEES", "event_id": eid}
            if shared_still_live
            else self._active_calendar_port().cancel_event(ob)
        )
        self.store.append("obligation_updated", {"obligation_id": ob_id, "calendar_cancel_status": cal_res.get("status")}, now_ms=now)
        member_notice = None
        if ob.get("assignee_open_id") and ob.get("assignee_open_id") != ob.get("leader_open_id"):
            member_notice = self._send_text(
                ob["assignee_open_id"],
                self._fmt("obligation_cancelled_member", playbook_title=ob.get("playbook_title", ""),
                          schedule_brief=ob.get("schedule_brief", "")),
                str(uuid.uuid5(uuid.NAMESPACE_URL, f"l3-cancel-ob:{ob_id}")),
            )
        board = None if _is_private_obligation(ob) else self._maybe_sync_group_board(now)
        cal_tag = "飞书日程已清除" if cal_res.get("status") == CAL_CANCELLED else "本地督办时钟已停止"
        latest = self.store.obligation(ob_id) or ob
        return {
            "status": "CANCEL_SYNCED",
            "obligation": latest,
            "calendar": cal_res,
            "member_notice": member_notice,
            "group_board": board,
            "final_card_patch": build_l3_obligation_cancelled_card(latest, sync_line=f"✓ 已撤销事项 · {cal_tag}"),
        }

    def cancel_active_obligation(self, obligation_id: str, *, operator_open_id: str, reason: str = "") -> dict[str, Any]:
        staged = self._stage_cancel_obligation_fast(obligation_id, operator_open_id=operator_open_id, reason=reason)
        if staged.get("status") != "OBLIGATION_CANCELLED" or not staged.get("async_ticket"):
            return staged
        fx = self._complete_cancel_obligation_effects(staged["async_ticket"])
        return {
            "status": "OBLIGATION_CANCELLED",
            "obligation": fx["obligation"],
            "calendar": fx["calendar"],
            "member_notice": fx["member_notice"],
            "group_board": fx.get("group_board"),
            "toast": staged.get("toast", ""),
            "card_patch": fx["final_card_patch"],
        }

    def _matches_cancellable_filter(
        self,
        row: dict[str, Any],
        *,
        operator_open_id: str,
        assignee_set: frozenset[str],
        kw_cf: str,
    ) -> bool:
        op = str(operator_open_id or "").strip()
        leader_ok = (not op) or op in (row.get("leader_open_id"), row.get("assignee_open_id")) or self.is_leader_open_id(op)
        if not leader_ok:
            return False
        if assignee_set and str(row.get("assignee_open_id") or "").strip() not in assignee_set:
            return False
        if not kw_cf:
            return True
        blob = " ".join(str(row.get(k) or "") for k in ("task_title", "playbook_title", "goal", "schedule_brief", "assignee_name")).casefold()
        return kw_cf in blob

    def _collect_open_drafts(
        self,
        *,
        operator_open_id: str,
        assignee_set: frozenset[str],
        kw_cf: str,
    ) -> list[dict[str, Any]]:
        snap = self.store.snapshot()
        closed = frozenset({"COMMITTED", "CANCELLED"})
        out: list[dict[str, Any]] = []
        for draft in (snap.get("drafts") or {}).values():
            st = str(draft.get("status") or "PENDING").upper()
            if st in closed or st.startswith("CANCELLED"):
                continue
            if self._matches_cancellable_filter(draft, operator_open_id=operator_open_id, assignee_set=assignee_set, kw_cf=kw_cf):
                out.append(dict(draft))
        return out

    def query_cancellable_obligations(
        self,
        *,
        operator_open_id: str,
        assignee_open_ids: tuple[str, ...] | list[str] = (),
        keyword: str = "",
        include_drafts: bool = True,
        local_reminders: tuple[dict[str, Any], ...] | list[dict[str, Any]] = (),
    ) -> dict[str, Any]:
        """Query all live obligations, pending drafts, and active local reminders eligible for batch cancellation."""
        assignee_set = frozenset(str(x).strip() for x in (assignee_open_ids or ()) if str(x).strip())
        kw_cf = str(keyword or "").strip().casefold()
        live_obs = [
            dict(ob)
            for ob in self.store.obligations(states=LIVE_STATES)
            if self._matches_cancellable_filter(ob, operator_open_id=operator_open_id, assignee_set=assignee_set, kw_cf=kw_cf)
        ]
        open_drafts = self._collect_open_drafts(operator_open_id=operator_open_id, assignee_set=assignee_set, kw_cf=kw_cf) if include_drafts else []
        active_rems = [
            dict(r) for r in (local_reminders or ())
            if isinstance(r, dict) and str(r.get("status") or "OPEN").upper() not in ("DONE", "CANCELLED", "CLOSED")
            and (not kw_cf or kw_cf in str(r.get("title") or "").casefold())
        ]
        items = [
            {
                "kind": "obligation",
                "id": ob["obligation_id"],
                "assignee_open_id": str(ob.get("assignee_open_id") or ""),
                "assignee_name": self._name(str(ob.get("assignee_open_id") or ""), str(ob.get("assignee_name") or "")),
                "title": str(ob.get("task_title") or ob.get("playbook_title") or "提醒日程"),
                "schedule_brief": str(ob.get("schedule_brief") or ob.get("schedule_mode") or ""),
                "calendar_event_id": str(ob.get("calendar_event_id") or ""),
            }
            for ob in live_obs
        ] + [
            {
                "kind": "draft",
                "id": dr["draft_id"],
                "assignee_open_id": str(dr.get("assignee_open_id") or ""),
                "assignee_name": self._name(str(dr.get("assignee_open_id") or ""), str(dr.get("assignee_name") or "")),
                "title": str(dr.get("task_title") or dr.get("playbook_title") or "待确认草案"),
                "schedule_brief": str(dr.get("schedule_brief") or "待确认草案"),
                "calendar_event_id": "",
            }
            for dr in open_drafts
        ] + [
            {
                "kind": "local_reminder",
                "id": str(rem.get("id") or ""),
                "assignee_open_id": str(operator_open_id or ""),
                "assignee_name": str(rem.get("assignee_name") or "本人"),
                "title": str(rem.get("title") or "本地提醒"),
                "schedule_brief": str(rem.get("due") or "本地待办提醒"),
                "calendar_event_id": "",
            }
            for rem in active_rems
        ]
        return {
            "obligations": live_obs,
            "drafts": open_drafts,
            "local_reminders": active_rems,
            "items": items,
            "obligation_ids": [ob["obligation_id"] for ob in live_obs],
            "draft_ids": [dr["draft_id"] for dr in open_drafts],
            "reminder_ids": [str(rem.get("id") or "") for rem in active_rems if str(rem.get("id") or "")],
            "total_count": len(items),
        }

    def _cancel_single_obligation_for_batch(self, ob_id: str, operator_open_id: str, reason: str) -> tuple[bool, bool, str, dict[str, Any]]:
        res = self.cancel_active_obligation(ob_id, operator_open_id=operator_open_id, reason=reason)
        st = str(res.get("status") or "")
        ok = st in ("OBLIGATION_CANCELLED", "ALREADY_CANCELLED")
        cal = dict(res.get("calendar") or {})
        cal_ok = cal.get("status") == CAL_CANCELLED
        ob = res.get("obligation") if isinstance(res.get("obligation"), dict) else {}
        title = str(ob.get("task_title") or ob.get("playbook_title") or ob_id)
        return ok, cal_ok, title, cal

    def _cancel_drafts_and_reminders_for_batch(
        self,
        draft_ids: tuple[str, ...] | list[str],
        reminder_ids: tuple[str, ...] | list[str],
        *,
        operator_open_id: str,
        reminder_cancel_fn: Callable[[str], bool] | None,
    ) -> tuple[list[str], list[str], list[str]]:
        cancelled_drafts: list[str] = []
        cancelled_rems: list[str] = []
        titles: list[str] = []
        for did in draft_ids or ():
            dr = self.store.draft(str(did))
            if dr is not None:
                self.cancel_draft(str(did), operator_open_id=operator_open_id)
                cancelled_drafts.append(str(did))
                titles.append(str(dr.get("task_title") or dr.get("playbook_title") or did))
        for rid in reminder_ids or ():
            if callable(reminder_cancel_fn) and reminder_cancel_fn(str(rid)):
                cancelled_rems.append(str(rid))
        return cancelled_drafts, cancelled_rems, titles

    def batch_cancel_obligations(
        self,
        obligation_ids: tuple[str, ...] | list[str],
        draft_ids: tuple[str, ...] | list[str] = (),
        *,
        operator_open_id: str,
        reason: str = "USER_BATCH_CLEAR",
        reminder_ids: tuple[str, ...] | list[str] = (),
        reminder_cancel_fn: Callable[[str], bool] | None = None,
    ) -> dict[str, Any]:
        """Cancel 1..N live obligations (calling calendar_sync_port.cancel_event), open drafts, and local reminders."""
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_batch_cancelled_receipt_card

        cancelled_obs: list[str] = []
        cal_cancelled = 0
        cal_results: list[dict[str, Any]] = []
        titles: list[str] = []
        for ob_id in obligation_ids or ():
            ok, cal_ok, title, cal_res = self._cancel_single_obligation_for_batch(str(ob_id), operator_open_id, reason)
            if ok:
                cancelled_obs.append(str(ob_id))
                titles.append(title)
            if cal_ok:
                cal_cancelled += 1
            if cal_res:
                cal_results.append(dict(cal_res, obligation_id=str(ob_id)))
        cancelled_drafts, cancelled_rems, extra_titles = self._cancel_drafts_and_reminders_for_batch(
            draft_ids, reminder_ids, operator_open_id=operator_open_id, reminder_cancel_fn=reminder_cancel_fn
        )
        titles.extend(extra_titles)
        total_cancelled = len(cancelled_obs) + len(cancelled_drafts) + len(cancelled_rems)
        card_patch = build_l3_batch_cancelled_receipt_card(
            cancelled_count=total_cancelled,
            calendar_cancelled_count=cal_cancelled,
            cancelled_titles=titles,
            aborted=False,
            now_ms=self.clock_ms(),
        )
        return {
            "status": "BATCH_CANCELLED",
            "cancelled_obligation_ids": cancelled_obs,
            "cancelled_draft_ids": cancelled_drafts,
            "cancelled_reminder_ids": cancelled_rems,
            "cancelled_count": total_cancelled,
            "calendar_cancelled_count": cal_cancelled,
            "calendar_results": cal_results,
            "toast": f"已全部清除关闭 {total_cancelled} 项提醒与飞书日程",
            "card_patch": card_patch,
            "async_ticket": None,
        }

    def _abort_batch_cancel_card(self) -> dict[str, Any]:
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_batch_cancelled_receipt_card

        return {
            "status": "BATCH_CANCEL_ABORTED",
            "toast": "已暂不清除，保持现有提醒与日程不变",
            "card_patch": build_l3_batch_cancelled_receipt_card(cancelled_count=0, aborted=True, now_ms=self.clock_ms()),
            "async_ticket": None,
        }

    def deduplicate_member_obligations(self, *, operator_open_id: str, assignee_open_id: str = "") -> dict[str, Any]:
        """Sweep exact duplicate live slots for the same member/time while preserving distinct multi-tasks."""
        buckets: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
        for ob in self.store.obligations(states=LIVE_STATES):
            if assignee_open_id and ob.get("assignee_open_id") != assignee_open_id:
                continue
            sig = (
                ob.get("assignee_open_id"),
                ob.get("playbook_id"),
                ob.get("schedule_mode"),
                str(ob.get("slot_topic") or "").casefold(),
                ob.get("window_start_ms"),
                ob.get("window_end_ms"),
                tuple(ob.get("nudge_times_local") or ()),
            )
            buckets.setdefault(sig, []).append(ob)
        cancelled_ids: list[str] = []
        kept_ids: list[str] = []
        for rows in buckets.values():
            ordered = sorted(rows, key=lambda r: (int(r.get("committed_at_ms") or 0), r["obligation_id"]))
            kept_ids.append(ordered[-1]["obligation_id"])
            for dup in ordered[:-1]:
                if dup.get("leader_open_id") == operator_open_id:
                    self.cancel_active_obligation(dup["obligation_id"], operator_open_id=operator_open_id, reason="DEDUP_SUPERSEDED")
                    cancelled_ids.append(dup["obligation_id"])
        return {"kept_obligation_ids": kept_ids, "cancelled_duplicate_ids": cancelled_ids}

    def _stage_refresh_group_board_fast(self) -> dict[str, Any]:
        now = self.clock_ms()
        card = self.build_team_schedule_board_card(now_ms=now)
        return {
            "status": "GROUP_BOARD_REFRESHED",
            "toast": self.msgs.get("refresh_group_board_toast", "") or "已刷新今日与明日全员日程看板",
            "card_patch": card,
            "async_ticket": None,
        }

    def submit_evidence(self, *, sender_open_id: str, attachments: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
                        user_text: str = "", current_work_id: str | None = None,
                        obligation_id: str | None = None, bridge: Any = None, journal: Any = None,
                        authorize: Callable[[str], bool] | None = None) -> dict[str, Any] | None:
        ob = self.store.obligation(obligation_id) if obligation_id else self.pending_obligation_for(sender_open_id)
        if ob is None or ob.get("assignee_open_id") != sender_open_id:
            return None
        now = self.clock_ms()
        date_key = self.cycle_date_key(now)
        prev_list = self.store.evidence(ob["obligation_id"])
        prev_evidence = prev_list[-1] if prev_list else None
        eps = [e for e in self.store.episodes(ob["obligation_id"]) if e.get("wake_reason") != "EVIDENCE_SUBMISSION"]
        prev_episode = eps[-1] if eps else None
        episode_wid = current_work_id or mint_work_id()
        records = [extract_bilingual_evidence_ocr(a["path"], a.get("mime_type", ""), catalog=self.catalog, work_id=episode_wid,
                                                  message_id=a.get("message_id", ""), file_name=a.get("file_name", ""), now_ms=now)
                   for a in attachments if a.get("path")]
        curr = records[0] if records else None
        verdict = evaluate_pass_gate(
            ob, curr_evidence=curr, prev_evidence=prev_evidence, today_key=date_key, catalog=self.catalog, user_text=user_text
        )
        extra = [self.catalog["dossier_labels"]["alert_below_standard"].format(observed=verdict["gap"][0], required=verdict["gap"][1])] if verdict["gap"] else []
        dossier = self.recompiler.compile_chinese_verification_dossier(
            obligation=ob, prev_episode=prev_episode, prev_evidence=prev_evidence, curr_evidence=curr,
            flags=verdict["flags"], cycle_due_text=self._dt(int(ob.get("first_due_ms") or now)).strftime("%H:%M"),
            extra_alerts=extra)
        if curr is None and verdict["passing"] and str(user_text or "").strip():
            dossier["dossier_text"] = dossier["dossier_text"] + f"\n成员文字结项汇报：{str(user_text).strip()[:400]}"
        for rec in records:
            self.store.append("evidence_recorded", dict(rec, obligation_id=ob["obligation_id"], verdict=verdict["verdict"]), now_ms=now)
        self.store.append("episode_recorded", {
            "obligation_id": ob["obligation_id"], "work_id": episode_wid, "trigger_kind": "INTERACTION",
            "wake_reason": "EVIDENCE_SUBMISSION", "verdict": verdict["verdict"], "origin_work_id": ob["origin_work_id"],
            "prev_episode_work_id": prev_episode["work_id"] if prev_episode else None, "at_ms": now,
            "local_time": self._dt(now).strftime("%Y-%m-%d %H:%M"), "target": sender_open_id,
            "edges": [{"from": (prev_episode or {}).get("work_id") or ob["origin_work_id"], "to": episode_wid,
                       "relation": "DERIVED_FROM", "obligation_id": ob["obligation_id"]}]}, now_ms=now)
        deliveries = self._apply_verdict(ob, verdict, dossier, episode_wid, now, date_key)
        self._maybe_sync_group_board(now)
        link_mode = self._link_submission(ob, episode_wid, prev_episode, bridge, journal, authorize, now)
        fly = self.flywheels.write(obligation=ob, episode_work_id=episode_wid, verdict=verdict, evidence=curr, now_ms=now,
                                   local_time=self._dt(now).strftime("%Y-%m-%d %H:%M"))
        return {"obligation_id": ob["obligation_id"], "episode_work_id": episode_wid, "verdict": verdict["verdict"],
                "flags": verdict["flags"], "dossier": dossier, "evidence": records, "deliveries": deliveries, "flywheels": fly,
                "state": (self.store.obligation(ob["obligation_id"]) or {}).get("state"), "lineage_link_mode": link_mode}

    def _link_submission(self, ob, episode_wid, prev_episode, bridge, journal, authorize, now) -> str:
        if journal is None:
            return "STORE_DAG_ONLY"
        real = [e["work_id"] for e in self.store.episodes(ob["obligation_id"])
                if (e.get("trigger_kind") == "INTERACTION" or e.get("controller_spawned")) and e.get("work_id") != episode_wid]
        prev_real = real[-1] if real else None
        try:
            return link_episode_lineage(bridge=bridge, journal=journal, new_work_id=episode_wid, prev_work_id=prev_real,
                                        origin_work_id=ob["origin_work_id"], obligation_id=ob["obligation_id"],
                                        authorize=authorize or (lambda _w: True),
                                        authority_check_ref="l3_auth_" + ob["obligation_id"],
                                        wake_reason="EVIDENCE_SUBMISSION", now_ms=now)
        except Exception as exc:  # noqa: BLE001
            return "LINK_FAILED:" + type(exc).__name__

    def _lineage_text(self, ob: dict[str, Any], episode_wid: str) -> str:
        eps = [e["work_id"] for e in self.store.episodes(ob["obligation_id"])]
        chain = [ob["origin_work_id"], *eps[-3:]]
        return " -> ".join(dict.fromkeys([*chain, episode_wid]))

    def _apply_verdict(self, ob: dict[str, Any], verdict: dict[str, Any], dossier: dict[str, Any], episode_wid: str,
                       now: int, date_key: str) -> dict[str, Any]:
        handler = {
            "PASSED": self._on_passed,
            "AWAITING_LEADER_REVIEW": self._on_review,
        }.get(verdict["verdict"], self._on_reject)
        return handler(ob, verdict, dossier, episode_wid, now, date_key)

    def _passed_state(self, ob: dict[str, Any]) -> str:
        return "CYCLE_PASSED" if ob.get("schedule_mode") in (TOPOLOGY_DAILY_RECURRING, TOPOLOGY_WEEKLY_RECURRING) else "COMPLETED"

    def _on_passed(self, ob, verdict, dossier, episode_wid, now, date_key):
        self.store.append("obligation_updated", {"obligation_id": ob["obligation_id"], "state": self._passed_state(ob),
                                                 "passed_cycle": date_key, "last_pass_work_id": episode_wid}, now_ms=now)
        brief = "\n".join(dossier["dossier_text"].splitlines()[-6:])
        leader = self._send_text(ob["leader_open_id"], self._fmt(
            "pass_receipt_leader", assignee_name=self._name(ob["assignee_open_id"]), playbook_title=ob.get("playbook_title", ""),
            date_key=date_key, lineage=self._lineage_text(ob, episode_wid), dossier_brief=brief),
            str(uuid.uuid5(uuid.NAMESPACE_URL, f"l3-pass:{ob['obligation_id']}:{episode_wid}")))
        member = self._send_text(ob["assignee_open_id"], self._fmt("pass_reply_member", playbook_title=ob.get("playbook_title", "")),
                                 str(uuid.uuid5(uuid.NAMESPACE_URL, f"l3-pass-member:{ob['obligation_id']}:{episode_wid}")))
        return {"leader_t_receipt": leader, "member_reply": member}

    def _on_review(self, ob, verdict, dossier, episode_wid, now, date_key):
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_leader_review_card
        self.store.append("obligation_updated", {"obligation_id": ob["obligation_id"], "state": "AWAITING_LEADER_REVIEW",
                                                 "review_episode_work_id": episode_wid}, now_ms=now)
        body = self._fmt("review_card_body", lineage=self._lineage_text(ob, episode_wid),
                         dossier_brief=dossier["dossier_text"][-1500:])
        card = build_l3_leader_review_card(obligation=ob, body_text=body, messages=self.msgs, episode_work_id=episode_wid)
        leader = self._send_card(ob["leader_open_id"], card, str(uuid.uuid5(uuid.NAMESPACE_URL, f"l3-review:{ob['obligation_id']}:{episode_wid}")))
        member = self._send_text(ob["assignee_open_id"], self.msgs.get("review_pending_member", ""),
                                 str(uuid.uuid5(uuid.NAMESPACE_URL, f"l3-review-member:{ob['obligation_id']}:{episode_wid}")))
        return {"leader_review_card": leader, "member_reply": member, "card": card}

    def _on_reject(self, ob, verdict, dossier, episode_wid, now, date_key):
        key = {"REJECT_NO_ATTACHMENT": "reject_no_attachment", "REJECT_REPLAY": "reject_replay",
               "REJECT_UNREADABLE": "reject_unreadable", "REJECT_NO_PROGRESS": "reject_no_progress",
               "REJECT_BELOW_STANDARD": "reject_below_standard"}[verdict["verdict"]]
        gap = verdict.get("gap") or (0, 0)
        new_state = ob["state"] if verdict["verdict"] == "REJECT_NO_ATTACHMENT" else "REVISION_REQUIRED"
        self.store.append("obligation_updated", {"obligation_id": ob["obligation_id"], "state": new_state}, now_ms=now)
        text = self._fmt(key, playbook_title=ob.get("playbook_title", ""), observed=gap[0], required=gap[1])
        member = self._send_text(ob["assignee_open_id"], text,
                                 str(uuid.uuid5(uuid.NAMESPACE_URL, f"l3-reject:{ob['obligation_id']}:{episode_wid}")))
        return {"member_reply": member}

    def _stage_review_fast(self, obligation_id: str, *, approve: bool, operator_open_id: str, note: str = "") -> dict[str, Any]:
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_review_decided_card
        ob = self.store.obligation(obligation_id)
        if ob is None or ob.get("leader_open_id") != operator_open_id:
            raise PermissionError("L3_REVIEW_LEADER_REQUIRED")
        if ob["state"] != "AWAITING_LEADER_REVIEW":
            return {"status": "REVIEW_NOT_PENDING", "state": ob["state"], "toast": "该审批单已处理",
                    "card_patch": None, "async_ticket": None}
        now = self.clock_ms()
        date_key = self.cycle_date_key(now)
        state = self._passed_state(ob) if approve else "REVISION_REQUIRED"
        clean_note = str(note or "")[:800]
        self.store.append("obligation_updated", {"obligation_id": obligation_id, "state": state,
                                                 "passed_cycle": date_key if approve else ob.get("passed_cycle"),
                                                 "review_note": clean_note}, now_ms=now)
        latest = self.store.obligation(obligation_id) or ob
        return {
            "status": "APPROVED" if approve else "RETURNED",
            "state": state,
            "obligation": latest,
            "toast": "已批准通关" if approve else "已退回要求补交",
            "card_patch": build_l3_review_decided_card(latest, approved=approve, note=clean_note,
                                                       sync_line="⏳ 正在通知成员审批结果…"),
            "async_ticket": {"kind": "REVIEW_EFFECTS", "obligation_id": obligation_id,
                             "approve": approve, "note": clean_note, "now_ms": now},
        }

    def _complete_review_effects(self, ticket: dict[str, Any]) -> dict[str, Any]:
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_review_decided_card
        ob_id = str(ticket.get("obligation_id") or "")
        approve = bool(ticket.get("approve"))
        note = str(ticket.get("note") or "")
        now = int(ticket.get("now_ms") or self.clock_ms())
        ob = self.store.obligation(ob_id)
        if ob is None:
            return {"status": "OBLIGATION_MISSING"}
        msg = self._fmt("review_approved_member" if approve else "review_returned_member",
                        playbook_title=ob.get("playbook_title", ""), pass_standard_text=ob.get("pass_standard_text", ""))
        member = self._send_text(ob["assignee_open_id"], msg,
                                 str(uuid.uuid5(uuid.NAMESPACE_URL, f"l3-review-decision:{ob_id}:{now}")))
        self._maybe_sync_group_board(now)
        return {
            "status": "REVIEW_SYNCED",
            "member_reply": member,
            "final_card_patch": build_l3_review_decided_card(ob, approved=approve, note=note,
                                                             sync_line="✓ 已通知成员审批结果"),
        }

    def leader_review(self, obligation_id: str, *, approve: bool, operator_open_id: str, note: str = "") -> dict[str, Any]:
        staged = self._stage_review_fast(obligation_id, approve=approve, operator_open_id=operator_open_id, note=note)
        if staged.get("status") not in ("APPROVED", "RETURNED") or not staged.get("async_ticket"):
            return staged
        fx = self._complete_review_effects(staged["async_ticket"])
        return {"status": staged["status"], "state": staged["state"], "member_reply": fx["member_reply"],
                "toast": staged.get("toast", ""), "card_patch": fx["final_card_patch"]}

    def cancel_draft(self, draft_id: str, *, operator_open_id: str) -> dict[str, Any]:
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_l3_cancelled_receipt_card
        draft = self.store.draft(draft_id)
        if draft is None or draft.get("leader_open_id") != operator_open_id:
            raise PermissionError("L3_CANCEL_LEADER_REQUIRED")
        self.store.append("draft_closed", {"draft_id": draft_id, "status": "CANCELLED"}, now_ms=self.clock_ms())
        return {"status": "CANCELLED", "draft": draft, "toast": "已取消立项",
                "card_patch": build_l3_cancelled_receipt_card(draft), "async_ticket": None}

    # --------------------------------------------------------- card router
    def stage_card_action_fast(self, click: dict[str, Any]) -> dict[str, Any]:
        """Phase 1 (<50ms, 0 network I/O): zero if-elif fast state transition returning card_patch + async_ticket."""
        op = str(click.get("operator_id") or "")
        form = dict(click.get("form_value") or {})
        routes: dict[str, Callable[[], dict[str, Any]]] = {
            "l3_commit_obligation": lambda: self._stage_commit_fast(str(click.get("draft_id") or ""), form, operator_open_id=op),
            "l3_cancel_draft": lambda: self.cancel_draft(str(click.get("draft_id") or ""), operator_open_id=op),
            "l3_cancel_obligation": lambda: self._stage_cancel_obligation_fast(str(click.get("obligation_id") or ""), operator_open_id=op),
            "l3_batch_cancel_confirm": lambda: self.batch_cancel_obligations(
                list(click.get("obligation_ids") or ()),
                list(click.get("draft_ids") or ()),
                operator_open_id=op or str(click.get("operator_open_id") or ""),
                reason=str(click.get("reason") or "USER_BATCH_CLEAR"),
                reminder_ids=list(click.get("reminder_ids") or ()),
                reminder_cancel_fn=click.get("reminder_cancel_fn"),
            ),
            "l3_batch_cancel_abort": self._abort_batch_cancel_card,
            "l3_refresh_group_board": self._stage_refresh_group_board_fast,
            "l3_member_ack": lambda: self._stage_ack_fast(str(click.get("obligation_id") or ""), operator_open_id=op),
            "l3_leader_approve": lambda: self._stage_review_fast(str(click.get("obligation_id") or ""), approve=True,
                                                                 operator_open_id=op, note=str(form.get("review_note") or "")),
            "l3_leader_return": lambda: self._stage_review_fast(str(click.get("obligation_id") or ""), approve=False,
                                                                operator_open_id=op, note=str(form.get("review_note") or "")),
        }
        route = routes.get(str(click.get("action_kind") or ""))
        if route is None:
            return {"status": "UNKNOWN_L3_ACTION", "toast": "未知 L3 卡片动作", "card_patch": None, "async_ticket": None}
        return route()

    def complete_card_action_effects(self, ticket: dict[str, Any] | None) -> dict[str, Any]:
        """Phase 2 (background async): run Feishu calendar sync / member dispatch / receipt / cancel notifications."""
        if not isinstance(ticket, dict):
            return {"status": "NOOP"}
        routes: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "COMMIT_EFFECTS": lambda t: self._complete_commit_effects(t, send_leader_note=False),
            "ACK_EFFECTS": self._complete_ack_effects,
            "REVIEW_EFFECTS": self._complete_review_effects,
            "CANCEL_OBLIGATION_EFFECTS": self._complete_cancel_obligation_effects,
        }
        fn = routes.get(str(ticket.get("kind") or ""))
        if fn is None:
            return {"status": "UNKNOWN_TICKET"}
        return fn(ticket)

    def handle_card_action(self, click: dict[str, Any]) -> dict[str, Any]:
        """Sync compatibility wrapper (Phase 1 + Phase 2) for offline unit tests."""
        staged = self.stage_card_action_fast(click)
        ticket = staged.get("async_ticket")
        if not ticket:
            return staged
        fx = self.complete_card_action_effects(ticket)
        merged = dict(staged)
        merged.update({k: v for k, v in fx.items() if k != "status"})
        if fx.get("final_card_patch"):
            merged["card_patch"] = fx["final_card_patch"]
        return merged

    # ------------------------------------------------- lineage/archive read
    def lineage_node(self, work_id: str) -> dict[str, Any] | None:
        return self.store.lineage_node(work_id)

    def verified_lineage_bundle(self, work_id: str, *, member_open_id: str) -> dict[str, Any] | None:
        """Desensitised bundle for an L3 lineage WorkID bound to ``member_open_id`` (adaptive_tools C2)."""
        node = self.lineage_node(work_id)
        if node is None:
            return None
        ob = node["obligation"]
        if member_open_id not in (ob.get("assignee_open_id"), ob.get("leader_open_id")):
            return None
        eps = self.store.episodes(ob["obligation_id"])
        evid = self.store.evidence(ob["obligation_id"])
        table = self.recompiler.handle_table(origin_work_id=ob.get("origin_work_id", ""), prev_episode=eps[-1] if eps else None,
                                             prev_evidence=evid[-2] if len(evid) >= 2 else None,
                                             curr_evidence=evid[-1] if evid else None)
        return {
            "work_id": work_id,
            "role": node["role"],
            "obligation_id": ob["obligation_id"],
            "playbook_title": ob.get("playbook_title"),
            "schedule_brief": ob.get("schedule_brief"),
            "calendar_route": ob.get("calendar_route"),
            "evidence_mode": ob.get("evidence_mode"),
            "origin_work_id": ob.get("origin_work_id"),
            "origin_context_excerpt": ob.get("origin_context_excerpt", ""),
            "pass_standard_text": ob.get("pass_standard_text"),
            "requires_leader_review": ob.get("requires_leader_review"),
            "state": ob.get("state"),
            "nudge_rounds": [{"work_id": e["work_id"], "wake_reason": e.get("wake_reason"), "local_time": e.get("local_time"),
                              "verdict": e.get("verdict"), "controller_spawned": e.get("controller_spawned", False)} for e in eps[-8:]],
            "evidence_summaries": [{"file_name": v.get("file_name"), "sha256_prefix": str(v.get("sha256") or "")[:12],
                                    "dates": v.get("extracted_dates"), "verdict": v.get("verdict")} for v in evid[-4:]],
            "handle_badges": [r["badge"] for r in table],
        }


_ACTIVE_KERNEL: L3Kernel | None = None


def register_active_l3_kernel(kernel: L3Kernel | None) -> None:
    global _ACTIVE_KERNEL
    _ACTIVE_KERNEL = kernel


def get_active_l3_kernel() -> L3Kernel | None:
    return _ACTIVE_KERNEL
