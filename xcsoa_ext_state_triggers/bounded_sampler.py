"""C02: Bounded Markov sampler for private-DM importance highlights.

Mathematical invariants:
1. Rolling 48h ceiling: at most 3 triggers in any closed 48h window `[now - 48h, now]`.
2. 48h guaranteed floor: at least 1 trigger whenever `(now - 48h, now]` has 0 triggers
   and `now - reference_ms >= 36h` (with F0-ready important marks available).
3. Daily 60% deterministic HMAC-SHA256 sampling (`u < 0.60`), replayable per `(member, date, slot)`.

All functions maintain AST `If` <= 8.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
from pathlib import Path
from typing import Any

from .schema_and_store import StateTriggersStore


WINDOW_48H_MS = 48 * 3600 * 1000
FLOOR_36H_MS = 36 * 3600 * 1000
MAX_TRIGGERS_PER_48H = 3
DAILY_SAMPLE_PROB = 0.60


@dataclass(frozen=True)
class SampleDecision:
    should_trigger: bool
    reason: str
    selected_mark_id: str | None = None
    sample_u: float | None = None
    recent_48h_count: int = 0
    injection_slot: str = ""
    trigger_record: dict[str, Any] | None = None


def deterministic_hmac_u(secret: bytes, internal_member_id: str, date_str: str, slot: str = "primary") -> float:
    """Compute replayable uniform sample `u in [0, 1)` from HMAC-SHA256."""
    msg = f"{internal_member_id}:{date_str}:{slot}".encode("utf-8")
    digest_hex = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return int(digest_hex, 16) / float(1 << 256)


def _utc_date_str(now_ms: int) -> str:
    return datetime.fromtimestamp(now_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%d")


def _select_candidate_mark(
    marks: list[dict[str, Any]],
    recent_triggers: list[dict[str, Any]],
) -> dict[str, Any]:
    recent_ids = {str(r.get("temp_important_id") or "") for r in recent_triggers}
    unshown = [m for m in marks if str(m.get("temp_important_id") or "") not in recent_ids]
    pool = unshown if unshown else marks
    return pool[-1]


def build_observation_private_slot(
    mark: dict[str, Any],
    *,
    person_vault_root: str | Path | None = None,
    recent_checkin_summaries: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
) -> str:
    """Assemble `[观察记忆私聊联动槽]` binding F0 <=500 summary + PersonVault progress + 3-day checkins."""
    f0 = str(mark.get("f0_summary_md") or "").strip()[:500]
    parts = [f"[观察记忆私聊联动槽｜{mark.get('temp_important_id', 'IMP')}]", f"重点方法/部署摘要：{f0}"]
    vault_excerpt = _read_latest_person_progress(person_vault_root)
    if vault_excerpt:
        parts.append(f"近期学习/课程笔记进展：{vault_excerpt}")
    recent3 = list(recent_checkin_summaries)[-3:]
    if recent3:
        lines = [str(item.get("one_line_summary") or item) for item in recent3]
        parts.append("近3日打卡与易错点：" + "；".join(lines)[:320])
    parts.append("追问指引：请结合该重点文档/方法与成员近期进度，在私聊中自然关心应用体验，勿生硬说教。")
    return "\n".join(parts)


def _read_latest_person_progress(person_vault_root: str | Path | None) -> str:
    if person_vault_root is None:
        return ""
    base = Path(person_vault_root)
    candidates = (base / "dynamic_14d" / "dynamic_14d_summary.md", base / "long_term_memory" / "personal.md")
    for path in candidates:
        if path.is_file():
            txt = path.read_text(encoding="utf-8").strip()
            if txt:
                return txt[:240]
    return ""


class BoundedImportanceSampler:
    """Stateful bounded Markov sampler backed by `StateTriggersStore.sampler_window_ledger`."""

    def __init__(self, store: StateTriggersStore, *, secret: bytes = b"xuanwu-v1034-bounded-sampler-v1") -> None:
        self.store = store
        self.secret = bytes(secret)
        self._daily_draw_seen: set[tuple[str, str, str]] = set()

    def evaluate_and_record(
        self,
        *,
        target_internal_member_id: str,
        now_ms: int,
        studio_id: str | None = None,
        slot: str = "primary",
        work_id: str | None = None,
        person_vault_root: str | Path | None = None,
        recent_checkin_summaries: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        dry_run: bool = False,
    ) -> SampleDecision:
        marks = self.store.list_f0_ready_important_marks(studio_id=studio_id)
        if not marks:
            return SampleDecision(False, "NO_F0_READY_IMPORTANT_MARKS")

        closed_48h = self.store.list_sampler_triggers(
            target_internal_member_id,
            since_ms=now_ms - WINDOW_48H_MS,
            until_ms=now_ms,
            inclusive_start=True,
        )
        if len(closed_48h) >= MAX_TRIGGERS_PER_48H:
            return SampleDecision(False, "CAP_3_PER_48H_REACHED", recent_48h_count=len(closed_48h))

        open_left_48h = self.store.list_sampler_triggers(
            target_internal_member_id,
            since_ms=now_ms - WINDOW_48H_MS,
            until_ms=now_ms,
            inclusive_start=False,
        )
        last_ms = self.store.latest_sampler_trigger_ms(target_internal_member_id)
        ref_ms = last_ms if last_ms is not None else int(marks[0]["created_at_ms"])

        if len(open_left_48h) == 0 and (now_ms - ref_ms) >= FLOOR_36H_MS:
            return self._commit_trigger(
                target_internal_member_id, marks, closed_48h, now_ms,
                reason="GUARANTEED_48H_FLOOR", sample_u=None, work_id=work_id,
                person_vault_root=person_vault_root, recent_checkin_summaries=recent_checkin_summaries,
                dry_run=dry_run,
            )

        return self._evaluate_daily_prob(
            target_internal_member_id, marks, closed_48h, now_ms,
            slot=slot, work_id=work_id, person_vault_root=person_vault_root,
            recent_checkin_summaries=recent_checkin_summaries, dry_run=dry_run,
        )

    def _evaluate_daily_prob(
        self,
        member_id: str,
        marks: list[dict[str, Any]],
        closed_48h: list[dict[str, Any]],
        now_ms: int,
        *,
        slot: str,
        work_id: str | None,
        person_vault_root: str | Path | None,
        recent_checkin_summaries: list[dict[str, Any]] | tuple[dict[str, Any], ...],
        dry_run: bool,
    ) -> SampleDecision:
        day_str = _utc_date_str(now_ms)
        draw_key = (member_id, day_str, slot)
        if draw_key in self._daily_draw_seen:
            return SampleDecision(False, "DAILY_SLOT_ALREADY_DRAWN", recent_48h_count=len(closed_48h))
        if not dry_run:
            self._daily_draw_seen.add(draw_key)
        u = deterministic_hmac_u(self.secret, member_id, day_str, slot)
        if u < DAILY_SAMPLE_PROB:
            return self._commit_trigger(
                member_id, marks, closed_48h, now_ms,
                reason="DAILY_60PCT_SAMPLE", sample_u=u, work_id=work_id,
                person_vault_root=person_vault_root, recent_checkin_summaries=recent_checkin_summaries,
                dry_run=dry_run,
            )
        return SampleDecision(False, "DAILY_SAMPLE_SKIPPED", sample_u=u, recent_48h_count=len(closed_48h))

    def _commit_trigger(
        self,
        member_id: str,
        marks: list[dict[str, Any]],
        closed_48h: list[dict[str, Any]],
        now_ms: int,
        *,
        reason: str,
        sample_u: float | None,
        work_id: str | None,
        person_vault_root: str | Path | None,
        recent_checkin_summaries: list[dict[str, Any]] | tuple[dict[str, Any], ...],
        dry_run: bool,
    ) -> SampleDecision:
        mark = _select_candidate_mark(marks, closed_48h)
        slot_txt = build_observation_private_slot(
            mark, person_vault_root=person_vault_root, recent_checkin_summaries=recent_checkin_summaries
        )
        rec = None
        if not dry_run:
            rec = self.store.record_sampler_trigger(
                target_internal_member_id=member_id,
                temp_important_id=str(mark["temp_important_id"]),
                triggered_at_ms=now_ms,
                trigger_reason=reason,
                work_id=work_id,
            )
        return SampleDecision(
            should_trigger=True,
            reason=reason,
            selected_mark_id=str(mark["temp_important_id"]),
            sample_u=sample_u,
            recent_48h_count=len(closed_48h) + 1,
            injection_slot=slot_txt,
            trigger_record=rec,
        )
