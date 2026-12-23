"""L3 multi-member & multi-task slot state machine & table-driven roster binder (v1.0.33.13-turtle).

Design invariants:
1. One P2P Work (1-Work-N-Contexts) may concurrently host independent obligation slots for multiple
   members AND multiple distinct tasks per member without overwriting prior records.
2. Zero ``if-elif`` name/ID hardcoding and zero silent fallbacks (never ``or issuer_id`` / ``or roster[0]``).
3. Pure ``O(1)`` dictionary lookup built dynamically from the live M03 ``studio_roster``.
4. Every function stays strictly ``<= 8`` AST ``if`` branches (R03 Gate 2 compliant).
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from typing import Any

from xcsoa_runtime.tessera.grammar_manifest import get_grammar_section

BIND_STATUS_BOUND_UNIQUE = "BOUND_UNIQUE"
BIND_STATUS_SELF_REMINDER = "SELF_REMINDER"
BIND_STATUS_AMBIGUOUS_OR_UNBOUND = "AMBIGUOUS_OR_UNBOUND"

SLOT_AWAITING_TIME_CLARIFY = "AWAITING_TIME_CLARIFY"
SLOT_STAGED_IN_TURN = "STAGED_IN_TURN"
SLOT_CARD_EMITTED_AWAITING_COMMIT = "CARD_EMITTED_AWAITING_COMMIT"
SLOT_COMMITTED_SYNCING = "COMMITTED_SYNCING"
SLOT_ACTIVE_IN_CYCLE = "ACTIVE_IN_CYCLE"
SLOT_IN_PROGRESS_WINDOW = "IN_PROGRESS_WINDOW"
SLOT_CANCELLED = "CANCELLED"

_FEISHU_OPEN_ID_RE = re.compile(r"^ou_[A-Za-z0-9_-]+$")
_ACCOUNT_SUFFIX_RE = re.compile(r"(?:\s*[\(（](?:WORK|PERSONAL|工作号|个人号)[\)）])+\s*$", re.IGNORECASE)


def _strip_account_suffix(name: str) -> str:
    return _ACCOUNT_SUFFIX_RE.sub("", str(name or "").strip()).strip()


def _is_cjk_name(text: str) -> bool:
    return len(text) >= 3 and all(0x4E00 <= ord(ch) <= 0x9FFF for ch in text)


def _infer_account_type(raw_acct: str, display_name: str) -> str:
    acct = str(raw_acct or "").strip().upper()
    if acct in ("WORK", "PERSONAL"):
        return acct
    low = str(display_name or "").upper()
    if "PERSONAL" in low or "个人号" in display_name:
        return "PERSONAL"
    if "WORK" in low or "工作号" in display_name:
        return "WORK"
    return ""


@dataclass(frozen=True)
class MemberSlotRecord:
    internal_member_id: str
    open_id: str
    canonical_name: str
    display_name: str
    account_type: str = ""
    p2p_reachable: bool = False
    p2p_chat_id: str = ""
    studio_role: str = ""

    def person_key(self) -> str:
        base = _strip_account_suffix(self.canonical_name or self.display_name).casefold()
        return base or self.internal_member_id or self.open_id

    def as_dict(self) -> dict[str, Any]:
        return {
            "internal_member_id": self.internal_member_id,
            "open_id": self.open_id,
            "canonical_name": self.canonical_name,
            "display_name": self.display_name,
            "account_type": self.account_type,
            "p2p_reachable": self.p2p_reachable,
            "p2p_chat_id": self.p2p_chat_id,
            "studio_role": self.studio_role,
        }


@dataclass(frozen=True)
class SlotBindResult:
    status: str
    record: MemberSlotRecord | None = None
    candidates: tuple[MemberSlotRecord, ...] = ()
    raw_query: str = ""
    reason: str = ""


def _account_priority(rec: MemberSlotRecord) -> tuple[int, int, int]:
    return (
        1 if rec.p2p_reachable else 0,
        1 if rec.account_type.upper() == "WORK" else 0,
        1 if _FEISHU_OPEN_ID_RE.fullmatch(rec.open_id) else 0,
    )


def _select_unique_person(records: list[MemberSlotRecord]) -> tuple[MemberSlotRecord | None, bool]:
    """Return ``(preferred_record, is_ambiguous)``; prefers WORK + p2p_reachable for same person."""
    if not records:
        return None, False
    people = {r.person_key() for r in records}
    if len(people) > 1:
        return None, True
    ranked = sorted(records, key=_account_priority, reverse=True)
    return ranked[0], False


def _dedup_people_candidates(records: list[MemberSlotRecord]) -> tuple[MemberSlotRecord, ...]:
    grouped: dict[str, list[MemberSlotRecord]] = {}
    for rec in records:
        grouped.setdefault(rec.person_key(), []).append(rec)
    out: list[MemberSlotRecord] = []
    for recs in grouped.values():
        best, _ = _select_unique_person(recs)
        if best is not None:
            out.append(best)
    return tuple(out)


def _build_records_from_inputs(
    studio_roster: list[dict[str, Any]] | None,
    task_ctx: dict[str, Any] | None,
) -> list[MemberSlotRecord]:
    ctx = task_ctx if isinstance(task_ctx, dict) else {}
    open_map = ctx.get("member_open_ids") if isinstance(ctx.get("member_open_ids"), dict) else {}
    records: list[MemberSlotRecord] = []
    seen_ids: set[tuple[str, str]] = set()
    for row in studio_roster or ():
        if not isinstance(row, dict):
            continue
        mid = str(row.get("internal_member_id") or "").strip()
        oid = str(row.get("open_id") or open_map.get(mid) or "").strip()
        if not mid and not oid:
            continue
        dname = str(row.get("display_name") or row.get("canonical_name") or mid).strip()
        cname = _strip_account_suffix(str(row.get("canonical_name") or dname).strip())
        key = (mid, oid)
        if key in seen_ids:
            continue
        seen_ids.add(key)
        records.append(MemberSlotRecord(
            internal_member_id=mid,
            open_id=oid,
            canonical_name=cname or dname,
            display_name=dname,
            account_type=_infer_account_type(str(row.get("account_type") or ""), dname),
            p2p_reachable=bool(row.get("p2p_reachable", False)),
            p2p_chat_id=str(row.get("p2p_chat_id") or "").strip(),
            studio_role=str(row.get("studio_role") or row.get("authority_role") or "").strip(),
        ))
    _append_ctx_member_fallbacks(records, seen_ids, ctx, open_map)
    return records


def _append_ctx_member_fallbacks(
    records: list[MemberSlotRecord],
    seen_ids: set[tuple[str, str]],
    ctx: dict[str, Any],
    open_map: dict[str, Any],
) -> None:
    covered_mids = {r.internal_member_id for r in records if r.internal_member_id}
    members = ctx.get("members") if isinstance(ctx.get("members"), dict) else {}
    for mid_raw, dname_raw in members.items():
        mid = str(mid_raw or "").strip()
        if not mid or mid in covered_mids:
            continue
        oid = str(open_map.get(mid) or "").strip()
        if not oid and mid == str(ctx.get("member_id") or "").strip():
            oid = str(ctx.get("issuer_open_id") or "").strip()
        dname = str(dname_raw or mid).strip()
        cname = _strip_account_suffix(dname)
        seen_ids.add((mid, oid))
        records.append(MemberSlotRecord(
            internal_member_id=mid,
            open_id=oid,
            canonical_name=cname or dname,
            display_name=dname,
            account_type=_infer_account_type("", dname),
            p2p_reachable=bool(_FEISHU_OPEN_ID_RE.fullmatch(oid)),
        ))


def _register_given_name_suffixes(
    records: list[MemberSlotRecord],
    name_index: dict[str, list[MemberSlotRecord]],
) -> None:
    """Register 2-char CJK given-name suffixes ONLY when unique to a single natural person."""
    suffix_buckets: dict[str, list[MemberSlotRecord]] = {}
    for rec in records:
        base = _strip_account_suffix(rec.canonical_name)
        if _is_cjk_name(base):
            suffix_buckets.setdefault(base[-2:].casefold(), []).append(rec)
    for suf, recs in suffix_buckets.items():
        if len({r.person_key() for r in recs}) == 1 and suf not in name_index:
            name_index[suf] = list(recs)


def _register_owner_role_aliases(
    records: list[MemberSlotRecord],
    task_ctx: dict[str, Any] | None,
    name_index: dict[str, list[MemberSlotRecord]],
) -> None:
    """Register declarative owner_role_aliases (e.g. '主理人') when a unique owner person exists."""
    ctx = task_ctx if isinstance(task_ctx, dict) else {}
    owner_ids = {str(x).strip() for x in (ctx.get("owners") or ()) if str(x).strip()}
    owner_recs = [
        r for r in records
        if (r.internal_member_id and r.internal_member_id in owner_ids) or "OWNER" in r.studio_role.upper()
    ]
    if len({r.person_key() for r in owner_recs}) != 1:
        return
    for alias in (get_grammar_section("roster_grammar").get("owner_role_aliases") or ()):
        a_cf = str(alias or "").strip().casefold()
        if a_cf and a_cf not in name_index:
            name_index[a_cf] = list(owner_recs)


class RosterSlotBinder:
    """Pure table-driven O(1) identity binder built dynamically from live M03 studio_roster."""

    def __init__(
        self,
        studio_roster: list[dict[str, Any]] | None,
        *,
        task_ctx: dict[str, Any] | None = None,
    ) -> None:
        self.records: tuple[MemberSlotRecord, ...] = tuple(_build_records_from_inputs(studio_roster, task_ctx))
        self.name_index: dict[str, list[MemberSlotRecord]] = {}
        self.by_member_id: dict[str, list[MemberSlotRecord]] = {}
        self.by_open_id: dict[str, MemberSlotRecord] = {}
        for rec in self.records:
            if rec.internal_member_id:
                self.by_member_id.setdefault(rec.internal_member_id, []).append(rec)
            if _FEISHU_OPEN_ID_RE.fullmatch(rec.open_id):
                self.by_open_id[rec.open_id] = rec
            for alias in {rec.canonical_name.casefold(), _strip_account_suffix(rec.display_name).casefold(),
                          rec.display_name.casefold()}:
                if alias:
                    self.name_index.setdefault(alias, []).append(rec)
        _register_given_name_suffixes(list(self.records), self.name_index)
        _register_owner_role_aliases(list(self.records), task_ctx, self.name_index)
        self.active_people: tuple[MemberSlotRecord, ...] = _dedup_people_candidates(list(self.records))

    def resolve_issuer(self, issuer_member_id: str = "", issuer_open_id: str = "") -> MemberSlotRecord | None:
        oid = str(issuer_open_id or "").strip()
        if oid in self.by_open_id:
            return self.by_open_id[oid]
        mid = str(issuer_member_id or "").strip()
        recs = self.by_member_id.get(mid) or []
        best, _ = _select_unique_person(recs)
        return best

    def is_single_member_issuer(self, issuer_member_id: str = "", issuer_open_id: str = "") -> bool:
        if len(self.active_people) != 1:
            return False
        only = self.active_people[0]
        return (
            (bool(issuer_member_id) and only.internal_member_id == issuer_member_id)
            or (bool(issuer_open_id) and only.open_id == issuer_open_id)
        )

    def _lookup_raw_records(self, query: str) -> list[MemberSlotRecord]:
        if query in self.by_open_id:
            return [self.by_open_id[query]]
        if query in self.by_member_id:
            return list(self.by_member_id[query])
        q_cf = query.casefold()
        if q_cf in self.name_index:
            return list(self.name_index[q_cf])
        q_base = _strip_account_suffix(query).casefold()
        if q_base in self.name_index:
            return list(self.name_index[q_base])
        return []

    def bind(
        self,
        raw_target: Any,
        *,
        issuer_member_id: str = "",
        issuer_open_id: str = "",
        is_self_intent: bool = False,
    ) -> SlotBindResult:
        query = str(raw_target or "").strip()
        if not query:
            if is_self_intent:
                iss = self.resolve_issuer(issuer_member_id, issuer_open_id)
                if iss is not None:
                    return SlotBindResult(BIND_STATUS_SELF_REMINDER, record=iss, raw_query=query, reason="EXPLICIT_SELF_INTENT")
            return SlotBindResult(
                BIND_STATUS_AMBIGUOUS_OR_UNBOUND, candidates=self.active_people, raw_query=query, reason="EMPTY_ASSIGNEE"
            )
        matched = self._lookup_raw_records(query)
        best, is_ambiguous = _select_unique_person(matched)
        if best is None:
            cands = _dedup_people_candidates(matched) if is_ambiguous else self.active_people
            return SlotBindResult(
                BIND_STATUS_AMBIGUOUS_OR_UNBOUND,
                candidates=cands,
                raw_query=query,
                reason="AMBIGUOUS_NAME" if is_ambiguous else "UNBOUND_NAME",
            )
        is_self = (
            (bool(issuer_open_id) and best.open_id == issuer_open_id)
            or (bool(issuer_member_id) and best.internal_member_id == issuer_member_id)
        )
        status = BIND_STATUS_SELF_REMINDER if is_self else BIND_STATUS_BOUND_UNIQUE
        return SlotBindResult(status, record=best, raw_query=query, reason="ROSTER_TABLE_EXACT")

    def _dedup_records_ordered(self, items: list[MemberSlotRecord]) -> list[MemberSlotRecord]:
        out: list[MemberSlotRecord] = []
        seen: set[str] = set()
        for rec in items:
            key = rec.open_id or rec.internal_member_id or rec.canonical_name.casefold()
            if key and key not in seen:
                seen.add(key)
                out.append(rec)
        return out

    def _collect_explicit_assignees(self, raw_assignees: Any) -> list[MemberSlotRecord]:
        tokens: list[str] = []
        if isinstance(raw_assignees, str):
            tokens = [t.strip() for t in re.split(r"[,，、;；和与及\s]+", raw_assignees) if t.strip()]
        if isinstance(raw_assignees, (list, tuple, set)):
            tokens = [str(x or "").strip() for x in raw_assignees if str(x or "").strip()]
        found: list[MemberSlotRecord] = []
        for tok in tokens:
            best, _ = _select_unique_person(self._lookup_raw_records(tok))
            if best is not None:
                found.append(best)
        return self._dedup_records_ordered(found)

    def _scan_text_mentioned_records(self, user_text: str) -> list[MemberSlotRecord]:
        text_cf = str(user_text or "").casefold()
        if not text_cf:
            return []
        hits: list[tuple[int, int, MemberSlotRecord]] = []
        for alias in sorted(self.name_index.keys(), key=len, reverse=True):
            pos = text_cf.find(alias)
            if len(alias) < 2 or pos < 0:
                continue
            best, _ = _select_unique_person(self.name_index[alias])
            if best is not None:
                hits.append((pos, -len(alias), best))
        hits.sort(key=lambda item: (item[0], item[1]))
        return self._dedup_records_ordered([item[2] for item in hits])

    @staticmethod
    def _normalize_raw_assignee_seq(raw_assignees: Any) -> list[str]:
        if isinstance(raw_assignees, str):
            return [raw_assignees]
        if isinstance(raw_assignees, (list, tuple, set)):
            return [str(x or "") for x in raw_assignees]
        return []

    @classmethod
    def _has_self_assignee_token(cls, user_text: str, raw_assignees: Any) -> bool:
        from xcsoa_runtime.tessera.grammar_manifest import has_self_cancel_scope_cue

        self_tokens = {"self", "me", "issuer", "我", "我的", "个人", "个人的", "我个人", "本人", "自己"}
        seq = cls._normalize_raw_assignee_seq(raw_assignees)
        has_raw_self = any(x.strip().casefold() in self_tokens for x in seq)
        return has_raw_self or has_self_cancel_scope_cue(user_text)

    def _merge_joint_self_with_text_hits(
        self,
        user_text: str,
        text_hits: list[MemberSlotRecord],
        iss: MemberSlotRecord | None,
    ) -> list[MemberSlotRecord]:
        clean = str(user_text or "")
        joint_self = iss is not None and any(k in clean for k in ("我和", "我与", "我跟", "和我的", "与我的"))
        return self._dedup_records_ordered([iss, *text_hits]) if joint_self else text_hits

    def bind_all_mentioned(
        self,
        user_text: str,
        raw_assignees: Any = None,
        *,
        issuer_member_id: str = "",
        issuer_open_id: str = "",
        default_owner_if_solo: bool = True,
    ) -> list[MemberSlotRecord]:
        """Ground-truth utterance-first member binder: human self-scope NEVER gets hijacked by LLM `raw_assignees`."""
        from xcsoa_runtime.tessera.grammar_manifest import has_self_cancel_scope_cue

        iss = self.resolve_issuer(issuer_member_id, issuer_open_id)
        text_hits = self._scan_text_mentioned_records(user_text)
        if text_hits:
            return self._merge_joint_self_with_text_hits(user_text, text_hits, iss)
        if has_self_cancel_scope_cue(user_text) and iss is not None:
            return [iss]
        explicit_hits = self._collect_explicit_assignees(raw_assignees)
        if explicit_hits:
            return explicit_hits
        solo_or_self = self._has_self_assignee_token(user_text, raw_assignees) or (
            default_owner_if_solo and self.is_single_member_issuer(issuer_member_id, issuer_open_id)
        )
        return [iss] if (solo_or_self and iss is not None) else []


def _topic_discriminator(playbook_id: str, slot_topic: str) -> str:
    t = str(slot_topic or "").strip()
    if not t or playbook_id in ("daily_checkin_supervision_v1", "deadline_course_receipt_v1"):
        return ""
    return hashlib.sha1(t.casefold().encode("utf-8")).hexdigest()[:8]


def _slot_state_for_obligation(ob: dict[str, Any]) -> str:
    if ob.get("state") == "CANCELLED":
        return SLOT_CANCELLED
    if ob.get("sync_phase") == "SYNCING":
        return SLOT_COMMITTED_SYNCING
    return SLOT_IN_PROGRESS_WINDOW if ob.get("state") == "IN_PROGRESS_WINDOW" else SLOT_ACTIVE_IN_CYCLE


class L3ObligationSlotMachine:
    """Multi-member & multi-task concurrent obligation slot state machine hosted on a single P2P Work."""

    def __init__(self, work: dict[str, Any]) -> None:
        self.work = work
        slots = work.get("_l3_obligation_slots")
        if not isinstance(slots, dict):
            slots = {}
            work["_l3_obligation_slots"] = slots
        self.slots: dict[str, dict[str, Any]] = slots

    @staticmethod
    def slot_key(assignee_open_id: str, playbook_id: str, slot_topic: str = "") -> str:
        base = f"{str(assignee_open_id or '').strip()}:{str(playbook_id or '').strip()}"
        disc = _topic_discriminator(str(playbook_id or "").strip(), slot_topic)
        return f"{base}:{disc}" if disc else base

    def sync_from_kernel(self, kernel: Any, origin_work_id: str) -> None:
        """Hydrate persisted drafts/obligations for this work into in-memory slots without erasing active ones."""
        wid = str(origin_work_id or "").strip()
        if kernel is None or not wid or not hasattr(kernel, "store"):
            return
        snap = kernel.store.snapshot()
        for draft in (snap.get("drafts") or {}).values():
            if draft.get("origin_work_id") != wid or not draft.get("assignee_open_id"):
                continue
            sid = self.slot_key(draft["assignee_open_id"], draft.get("playbook_id") or "", draft.get("slot_topic") or "")
            if sid in self.slots:
                continue
            d_st = draft.get("status")
            slot_state = SLOT_CANCELLED if str(d_st or "").startswith("CANCELLED") else (
                SLOT_COMMITTED_SYNCING if d_st == "COMMITTED" else SLOT_CARD_EMITTED_AWAITING_COMMIT
            )
            self.slots[sid] = {
                "slot_id": sid, "state": slot_state, "staged_rev": 0, "origin_work_id": wid,
                "leader_open_id": draft.get("leader_open_id") or "",
                "assignee_open_id": draft.get("assignee_open_id") or "",
                "assignee_name": draft.get("assignee_name") or "",
                "playbook_id": draft.get("playbook_id") or "",
                "slot_topic": draft.get("slot_topic") or "",
                "draft_id": draft.get("draft_id"), "obligation_id": None,
            }
        for ob in (snap.get("obligations") or {}).values():
            if ob.get("origin_work_id") != wid or not ob.get("assignee_open_id"):
                continue
            sid = self.slot_key(ob["assignee_open_id"], ob.get("playbook_id") or "", ob.get("slot_topic") or "")
            entry = self.slots.setdefault(sid, {"slot_id": sid, "staged_rev": 0, "origin_work_id": wid})
            entry.update({
                "state": _slot_state_for_obligation(ob),
                "leader_open_id": ob.get("leader_open_id") or "",
                "assignee_open_id": ob.get("assignee_open_id") or "",
                "assignee_name": ob.get("assignee_name") or "",
                "playbook_id": ob.get("playbook_id") or "",
                "slot_topic": ob.get("slot_topic") or "",
                "draft_id": ob.get("draft_id"),
                "obligation_id": ob.get("obligation_id"),
            })

    def stage_turn_slot(
        self,
        *,
        revision: int,
        origin_work_id: str,
        leader_open_id: str,
        assignee_open_id: str,
        assignee_name: str,
        playbook_id: str,
        instruction_text: str,
        extracted_standard: str = "",
        slot_topic: str = "",
    ) -> dict[str, Any]:
        sid = self.slot_key(assignee_open_id, playbook_id, slot_topic)
        existing = self.slots.get(sid)
        if existing is not None and existing.get("state") == SLOT_CARD_EMITTED_AWAITING_COMMIT:
            existing.update({
                "staged_rev": int(revision),
                "instruction_text": str(instruction_text)[:1000],
                "extracted_standard": str(extracted_standard or "")[:800],
            })
            return existing
        if existing is not None and existing.get("state") in (SLOT_COMMITTED_SYNCING, SLOT_ACTIVE_IN_CYCLE, SLOT_IN_PROGRESS_WINDOW):
            return existing
        slot = {
            "slot_id": sid,
            "state": SLOT_STAGED_IN_TURN,
            "staged_rev": int(revision),
            "origin_work_id": str(origin_work_id),
            "leader_open_id": str(leader_open_id),
            "assignee_open_id": str(assignee_open_id),
            "assignee_name": str(assignee_name),
            "playbook_id": str(playbook_id),
            "slot_topic": str(slot_topic)[:120],
            "instruction_text": str(instruction_text)[:1000],
            "extracted_standard": str(extracted_standard or "")[:800],
            "draft_id": None,
            "obligation_id": None,
        }
        self.slots[sid] = slot
        return slot

    def mark_card_emitted(self, slot_id: str, *, draft_id: str, revision: int, message_id: str | None = None) -> dict[str, Any] | None:
        slot = self.slots.get(slot_id)
        if slot is None:
            return None
        if slot.get("state") in (SLOT_COMMITTED_SYNCING, SLOT_ACTIVE_IN_CYCLE, SLOT_IN_PROGRESS_WINDOW):
            return slot
        slot["state"] = SLOT_CARD_EMITTED_AWAITING_COMMIT
        slot["draft_id"] = str(draft_id)
        slot["emitted_rev"] = int(revision)
        if message_id:
            slot["card_message_id"] = str(message_id)
        return slot

    def mark_committed_syncing(self, *, draft_id: str, obligation_id: str) -> dict[str, Any] | None:
        for slot in self.slots.values():
            if slot.get("draft_id") == draft_id:
                slot["state"] = SLOT_COMMITTED_SYNCING
                slot["obligation_id"] = str(obligation_id)
                return slot
        return None

    def mark_active_in_cycle(self, *, obligation_id: str) -> dict[str, Any] | None:
        for slot in self.slots.values():
            if slot.get("obligation_id") == obligation_id:
                slot["state"] = SLOT_ACTIVE_IN_CYCLE
                return slot
        return None

    def mark_cancelled(self, *, draft_id: str = "", obligation_id: str = "") -> dict[str, Any] | None:
        for slot in self.slots.values():
            if (draft_id and slot.get("draft_id") == draft_id) or (obligation_id and slot.get("obligation_id") == obligation_id):
                slot["state"] = SLOT_CANCELLED
                return slot
        return None

    def has_consumed_member(self, *, assignee_open_id: str = "", assignee_name: str = "") -> bool:
        """True if a prior turn already emitted a card or committed a slot for this member."""
        consumed = (SLOT_CARD_EMITTED_AWAITING_COMMIT, SLOT_COMMITTED_SYNCING, SLOT_ACTIVE_IN_CYCLE, SLOT_IN_PROGRESS_WINDOW)
        oid = str(assignee_open_id or "").strip()
        cname = _strip_account_suffix(assignee_name).casefold()
        for slot in self.slots.values():
            if slot.get("state") not in consumed:
                continue
            if oid and slot.get("assignee_open_id") == oid:
                return True
            if cname and _strip_account_suffix(slot.get("assignee_name") or "").casefold() == cname:
                return True
        return False
