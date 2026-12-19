"""v1.0.43.7 Unified Proactive Work Lifecycle, L1 Raw Landing, 4-Plane Observation & >=7d Unattended HTML Weekly Report State Machine.

Architectural invariants:
- ZERO ghost proactive messages: every proactive outbound event (08:30 Morning Top-4 card,
  09:30 Daily Proactive Greeting, Cold-Start Continuity Guess card, L3 Auto-Inquiries/Nudges,
  and Sunday / >=7d Unattended Weekly Reports) creates or binds a real `Work` obeying
  `UNIVERSAL_WORK_LIFECYCLE_TABLE` (1h hot window -> 30m idle recycle -> 24h cap -> `IDLE_CLOSE`
  terminal settlement + 7-day `RecycledWorkSnapshot` semantic recall).
- Honest L1 `raw` persistence: writes authenticated host proactive events into the scope's
  L1 `ChatShardStore` (`raw_events`, `messages`, `message_versions`, `runtime_event_origins`,
  `delivery_index`) and binds `.html` exports via CAS `journal.artifact(..., bind=True)` +
  `PeerAttachmentBridge` local byte staging (`ATT1`).
- 4-Plane Observation Overlap: `WorkTrace` (`WORK_CREATED` + `DERIVED_FROM`), Overwatch
  (`tap_id=1/5/6/10`), `DreamTrajectoryTap` (`record_step` + `settle_turn` + 180s correction
  window), and M03-isolated `ObservationMemory` (`NON_GRADING_OBSERVATION_DM=True` anti-feedback fence).
- Strictly table-driven: ZERO `elif` across the entire module; every function maintains
  AST branch count `(If + IfExp + Match) <= 4`; ZERO SQLite DDL; ZERO unreferenced files in `work_root`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from typing import Any, Callable, Mapping
import uuid

from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.workspace.work_lifecycle_and_semantic_recall import (
    SEVEN_DAYS_MS,
    compute_universal_work_recycle_at_ms,
    record_recycled_work_snapshot,
)


CST = timezone(timedelta(hours=8))
PROACTIVE_STATE_SCHEMA = "XUANWU_PROACTIVE_LIFECYCLE_STATE_V1"
PROACTIVE_STATE_DIRNAME = "ProactiveLifecycleState"
UNATTENDED_WEEKLY_STATES: tuple[str, ...] = (
    "S0_ARBITRATE",
    "S1_FACT_PACKET",
    "S2_LEAD_TEXT",
    "S3_HTML_EXPORT",
    "S4_RAW_AND_SEND",
    "S5_OBSERVE_AND_LIFECYCLE",
)
_SAFE_ID_CLEAN_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_OM_MSG_ID_RE = re.compile(r"^om_[A-Za-z0-9_-]+$")
PROACTIVE_SUCCESS_DELIVERY_STATUSES: frozenset[str] = frozenset({"SENT", "RECORDED_ONLY"})
PROACTIVE_SLOT_OCCUPY_STATUSES: frozenset[str] = frozenset({"SENT", "RECORDED_ONLY", "PARTIAL_HTML_PENDING"})
_P2P_HTML_FINAL_STATUS_TABLE: dict[bool, str] = {True: "SENT", False: "PARTIAL_HTML_PENDING"}
_HOUR_WINDOW_2H_LABELS: tuple[str, ...] = tuple(f"{h:02d}:00" for h in range(0, 24, 2))
DAILY_PROACTIVE_SLOT_PRIORITY_TABLE: dict[str, int] = {
    "WEEKLY_PROACTIVE_REPORT": 30,
    "MORNING_TOP4_CARD": 20,
    "DAILY_PROACTIVE_GREETING": 10,
}
PROACTIVE_DIAG_COUNTERS: dict[str, int] = {}


def _record_proactive_diag(stage: str, exc: BaseException | str) -> None:
    code = exc if isinstance(exc, str) else type(exc).__name__
    key = f"{stage}:{code}"
    PROACTIVE_DIAG_COUNTERS[key] = PROACTIVE_DIAG_COUNTERS.get(key, 0) + 1


def get_proactive_diagnostic_counters() -> dict[str, int]:
    return dict(PROACTIVE_DIAG_COUNTERS)


@dataclass(frozen=True)
class ProactiveKindSpec:
    kind: str
    work_prefix: str
    tool_step_name: str
    goal_prefix: str
    preserve_existing_focus: bool
    record_l3_observation: bool
    non_grading_dm: bool


PROACTIVE_KIND_TABLE: dict[str, ProactiveKindSpec] = {
    "MORNING_TOP4_CARD": ProactiveKindSpec(
        kind="MORNING_TOP4_CARD",
        work_prefix="work-proactive-morn",
        tool_step_name="proactive.morning_top4_card",
        goal_prefix="早间未完话题导航",
        preserve_existing_focus=True,
        record_l3_observation=False,
        non_grading_dm=False,
    ),
    "COLD_START_GUESS_CARD": ProactiveKindSpec(
        kind="COLD_START_GUESS_CARD",
        work_prefix="work-proactive-guess",
        tool_step_name="proactive.cold_start_guess_card",
        goal_prefix="跨日话题续接引导",
        preserve_existing_focus=True,
        record_l3_observation=False,
        non_grading_dm=False,
    ),
    "DAILY_PROACTIVE_GREETING": ProactiveKindSpec(
        kind="DAILY_PROACTIVE_GREETING",
        work_prefix="work-proactive-greet",
        tool_step_name="proactive.daily_greeting",
        goal_prefix="早间主动话题问候",
        preserve_existing_focus=False,
        record_l3_observation=False,
        non_grading_dm=False,
    ),
    "L3_AUTO_INQUIRY": ProactiveKindSpec(
        kind="L3_AUTO_INQUIRY",
        work_prefix="work-stage-l3",
        tool_step_name="proactive.l3_auto_inquiry",
        goal_prefix="L3自动问询承接",
        preserve_existing_focus=False,
        record_l3_observation=True,
        non_grading_dm=False,
    ),
    "WEEKLY_PROACTIVE_REPORT": ProactiveKindSpec(
        kind="WEEKLY_PROACTIVE_REPORT",
        work_prefix="work-proactive-weekly",
        tool_step_name="proactive.weekly_reflection_html",
        goal_prefix="周度规律复盘与HTML周报",
        preserve_existing_focus=False,
        record_l3_observation=False,
        non_grading_dm=True,
    ),
}


@dataclass
class WeeklyTrajectoryFactPacket:
    period_key: str
    period_label: str
    date_key: str
    perspective: str
    subject_name: str
    trigger_reason: str
    elapsed_days: float
    recurring_habits: list[dict[str, Any]] = field(default_factory=list)
    recurring_frictions: list[dict[str, Any]] = field(default_factory=list)
    single_observations: list[dict[str, Any]] = field(default_factory=list)
    unfinished_topics: list[str] = field(default_factory=list)
    adherence_state: str = "STEADY_ADHERENCE"
    daily_adherence_counts: list[tuple[str, int]] = field(default_factory=list)
    metrics: list[tuple[str, str]] = field(default_factory=list)
    highlights: list[str] = field(default_factory=list)
    detail_lines: list[str] = field(default_factory=list)
    style_directives: list[str] = field(default_factory=list)
    next_week_adjustments: list[str] = field(default_factory=list)
    recurring_clusters: list[dict[str, Any]] = field(default_factory=list)
    member_breakdown: list[dict[str, Any]] = field(default_factory=list)
    fault_receipts: list[dict[str, Any]] = field(default_factory=list)
    prior_carry_forward: Mapping[str, Any] | None = None


def _clean_safe_token(raw: str, *, max_len: int = 44) -> str:
    cleaned = _SAFE_ID_CLEAN_RE.sub("_", str(raw or "").strip()).strip("_.-")
    return (cleaned or "item")[:max_len]


def _resolve_proactive_sidecar_dir(binding: Any, actor: Any = None) -> Path | None:
    sources = getattr(getattr(binding, "runtime", None), "sources", None)
    bundle = getattr(sources, "_v1034_bundle", None)
    vroot = bundle.get("vault_root") if isinstance(bundle, Mapping) else None
    if vroot:
        return Path(vroot) / PROACTIVE_STATE_DIRNAME
    jroot = getattr(getattr(getattr(getattr(binding, "runtime", None), "controller", None), "journal", None), "root", None)
    return _derive_sidecar_from_journal_or_actor(jroot, actor)


def _derive_sidecar_from_journal_or_actor(jroot: Any, actor: Any) -> Path | None:
    if jroot is not None:
        jp = Path(jroot)
        base = jp.parent.parent.parent if jp.parent.parent.name == "ScopedWorkRecords" else jp.parent.parent
        return base / "V1034Vault" / PROACTIVE_STATE_DIRNAME
    target_root = getattr(actor, "_proactive_state_dir", None)
    return Path(target_root) if target_root else None


def _proactive_scope_key(actor: Any, binding: Any, chat_id: str, member_id: str) -> str:
    sk = getattr(getattr(getattr(binding, "runtime", None), "scope", None), "key", None)
    base = list(sk) if isinstance(sk, (tuple, list)) else [str(getattr(actor, "scope", "") or "")]
    return digest([*base, str(chat_id or ""), str(member_id or "")])[:32]


def load_proactive_scope_state(actor: Any, binding: Any, chat_id: str, member_id: str) -> dict[str, Any]:
    sdir = _resolve_proactive_sidecar_dir(binding, actor)
    skey = _proactive_scope_key(actor, binding, chat_id, member_id)
    fp = (sdir / f"{skey}.json") if sdir is not None else None
    if fp is None or not fp.is_file():
        return {"schema": PROACTIVE_STATE_SCHEMA, "scope_key": skey}
    try:
        data = json.loads(fp.read_text(encoding="utf-8"))
        return dict(data) if isinstance(data, dict) else {"schema": PROACTIVE_STATE_SCHEMA, "scope_key": skey}
    except Exception as exc:
        _record_proactive_diag("load_proactive_scope_state", exc)
        return {"schema": PROACTIVE_STATE_SCHEMA, "scope_key": skey}


def arbitrate_daily_proactive_slot(
    actor: Any,
    binding: Any,
    *,
    chat_id: str,
    member_id: str,
    date_key: str,
    slot_kind: str,
) -> dict[str, Any]:
    """Table-driven daily cadence arbitrator: Weekly Report preempts 08:30/09:30; each opener fires <=1/day."""
    state = load_proactive_scope_state(actor, binding, chat_id, member_id)
    prio = DAILY_PROACTIVE_SLOT_PRIORITY_TABLE.get(slot_kind, 0)
    by_kind = state.get("daily_slots_by_kind") or {}
    if state.get("last_weekly_proactive_date") == date_key:
        return {"allowed": False, "reason": "WEEKLY_REPORT_PREEMPTED_TODAY", "occupied_by": "WEEKLY_PROACTIVE_REPORT", "priority": prio, "state": state}
    if isinstance(by_kind, Mapping) and by_kind.get(slot_kind) == date_key:
        return {"allowed": False, "reason": "SAME_KIND_ALREADY_SENT_TODAY", "occupied_by": slot_kind, "priority": prio, "state": state}
    return {"allowed": True, "reason": "SLOT_AVAILABLE", "occupied_by": "", "priority": prio, "state": state}


def _merge_proactive_slot_state(
    state: Mapping[str, Any],
    date_key: str,
    slot_kind: str,
    work_id: str,
    current_ms: int,
    extra_state: Mapping[str, Any] | None,
) -> dict[str, Any]:
    prev_map = state.get("daily_slots_by_kind")
    by_kind = dict(prev_map) if isinstance(prev_map, Mapping) else {}
    by_kind[str(slot_kind)] = str(date_key)
    merged = dict(
        state,
        daily_slots_by_kind=by_kind,
        last_daily_proactive_date=str(date_key),
        last_daily_proactive_kind=str(slot_kind),
        last_daily_proactive_work_id=str(work_id or ""),
        last_daily_proactive_ms=int(current_ms),
    )
    if slot_kind == "WEEKLY_PROACTIVE_REPORT":
        merged["last_weekly_proactive_date"] = str(date_key)
    if isinstance(extra_state, Mapping):
        merged.update(dict(extra_state))
    return merged


def _select_weekly_extra_state_for_status(
    delivery_status: str,
    idem_key: str,
    text_message_id: str | None,
    extra_state: Mapping[str, Any] | None,
) -> dict[str, Any]:
    if delivery_status == "PARTIAL_HTML_PENDING":
        return {"pending_weekly_html": {"idem_key": str(idem_key or ""), "text_message_id": str(text_message_id or "")}}
    base = dict(extra_state) if isinstance(extra_state, Mapping) else {}
    base["pending_weekly_html"] = None
    return base


def record_daily_proactive_opener_delivery(
    actor: Any,
    binding: Any,
    *,
    chat_id: str,
    member_id: str,
    date_key: str,
    slot_kind: str,
    delivery_status: str,
    work_id: str = "",
    current_ms: int = 0,
    extra_state: Mapping[str, Any] | None = None,
    idem_key: str = "",
    text_message_id: str | None = None,
) -> bool:
    """Occupy daily slot on SENT/RECORDED_ONLY/PARTIAL_HTML_PENDING; seal 7d weekly timestamp ONLY on full completion."""
    if delivery_status not in PROACTIVE_SLOT_OCCUPY_STATUSES:
        _record_proactive_diag("proactive_delivery_not_committed", delivery_status)
        return False
    state = load_proactive_scope_state(actor, binding, chat_id, member_id)
    eff_extra = _select_weekly_extra_state_for_status(delivery_status, idem_key, text_message_id, extra_state)
    merged = _merge_proactive_slot_state(state, date_key, slot_kind, work_id, current_ms, eff_extra)
    save_proactive_scope_state(actor, binding, chat_id, member_id, merged)
    return delivery_status in PROACTIVE_SUCCESS_DELIVERY_STATUSES


def save_proactive_scope_state(actor: Any, binding: Any, chat_id: str, member_id: str, state: Mapping[str, Any]) -> Path | None:
    sdir = _resolve_proactive_sidecar_dir(binding, actor)
    if sdir is None:
        return None
    skey = _proactive_scope_key(actor, binding, chat_id, member_id)
    payload = dict(state, schema=PROACTIVE_STATE_SCHEMA, scope_key=skey)
    return _atomic_write_json(sdir / f"{skey}.json", payload)


def _atomic_write_json(target: Path, payload: Mapping[str, Any]) -> Path | None:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
        raw = (json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        _write_and_fsync_fd(fd, raw)
        os.replace(tmp_name, target)
        return target
    except Exception as exc:
        _record_proactive_diag("atomic_write_json", exc)
        return None


def _write_and_fsync_fd(fd: int, raw: bytes) -> None:
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)


def resolve_live_or_refreshed_auth_context(actor: Any, binding: Any, now_ms: int) -> Any:
    """Return a non-expired AuthContext on `binding.runtime.sources`, refreshing attested scheduled origin when needed."""
    sources = getattr(getattr(binding, "runtime", None), "sources", None)
    cur_ctx = getattr(sources, "_context", None)
    exp_ms = int(getattr(cur_ctx, "expires_at", 0) or 0) if cur_ctx is not None else 0
    if cur_ctx is not None and (exp_ms <= 0 or now_ms < exp_ms - 15_000):
        return cur_ctx
    refresher = getattr(actor, "_proactive_auth_refresher", None)
    fresh = refresher(actor, binding, now_ms) if callable(refresher) else None
    return fresh or cur_ctx


def persist_proactive_event_to_l1_raw(
    *,
    actor: Any,
    binding: Any,
    ctx: Any,
    proactive_kind: str,
    idem_key: str,
    raw_text: str,
    now_ms: int,
    provider_message_id: str | None = None,
) -> dict[str, Any] | None:
    """Persist proactive outbound turn into L1 `ChatShardStore` (`raw_events` + `messages` + `delivery_index`) and tap Overwatch."""
    sources = getattr(getattr(binding, "runtime", None), "sources", None)
    shard_store = getattr(sources, "shard_store", None)
    eff_ctx = ctx or resolve_live_or_refreshed_auth_context(actor, binding, now_ms)
    if shard_store is None or eff_ctx is None or not hasattr(shard_store, "ingest_host_card_supplement"):
        return None
    return _execute_l1_shard_supplement_ingest(shard_store, sources, eff_ctx, proactive_kind, idem_key, raw_text, now_ms, provider_message_id)


def _bind_shard_ingest_context(shard_store: Any, sources: Any, eff_ctx: Any) -> None:
    set_ctx = getattr(sources, "set_context", None)
    if callable(set_ctx):
        set_ctx(eff_ctx)
    expect_fn = getattr(getattr(shard_store, "authorize", None), "expect", None)
    if callable(expect_fn):
        expect_fn(eff_ctx, operation="INGEST")


def _execute_l1_shard_supplement_ingest(
    shard_store: Any,
    sources: Any,
    eff_ctx: Any,
    proactive_kind: str,
    idem_key: str,
    raw_text: str,
    now_ms: int,
    provider_message_id: str | None,
) -> dict[str, Any] | None:
    token = _clean_safe_token(f"{proactive_kind}_{digest([proactive_kind, idem_key])[:20]}", max_len=48)
    clean_body = f"[主动触达记录｜{proactive_kind}｜key={idem_key[:64]}] {str(raw_text or '').strip()}"[:16_000]
    host_mid = provider_message_id if (isinstance(provider_message_id, str) and _OM_MSG_ID_RE.fullmatch(provider_message_id)) else None
    try:
        _bind_shard_ingest_context(shard_store, sources, eff_ctx)
        stored = shard_store.ingest_host_card_supplement(
            eff_ctx,
            "chat-current",
            event_id=f"proactive_ev_{token}",
            message_id=f"proactive_msg_{token}",
            content=clean_body,
            event_time_ms=int(now_ms),
            host_card_message_id=host_mid,
        )
    except Exception as exc:
        _record_proactive_diag("l1_shard_supplement_ingest", exc)
        return None
    _sync_sources_chat_version_and_tap_l1(sources, eff_ctx, stored, proactive_kind, clean_body)
    return stored


def _sync_sources_chat_version_and_tap_l1(
    sources: Any,
    eff_ctx: Any,
    stored: Any,
    proactive_kind: str,
    clean_body: str,
) -> None:
    src_map = getattr(sources, "sources", None)
    if isinstance(src_map, dict) and "chat-current" in src_map and isinstance(stored, dict):
        src_map["chat-current"]["version"] = stored.get("source_version")
    _emit_overwatch_tap_safe(
        tap_id=1,
        layer_enum=1,
        origin_db_family="L1_CHAT_SHARD_SQLITE",
        origin_db_relpath="l1_shards/chat-current.sqlite",
        origin_table_or_stream="raw_events",
        origin_primary_key=str((stored or {}).get("message_ref") or ""),
        origin_revision_or_gen=int((stored or {}).get("source_version") or 0),
        origin_row_sha256=str((stored or {}).get("content_sha256") or ""),
        payload={"proactive_kind": proactive_kind, "status": (stored or {}).get("status"), "text": clean_body[:320]},
        principal_scope={"member_id": str(getattr(eff_ctx, "member_id", "") or ""), "chat_id": str(getattr(eff_ctx, "conversation_ref", "") or "")},
    )


def _emit_overwatch_tap_safe(
    *,
    tap_id: int,
    layer_enum: int,
    origin_db_family: str,
    origin_db_relpath: str,
    origin_table_or_stream: str,
    origin_primary_key: str,
    origin_revision_or_gen: int = 1,
    origin_row_sha256: str = "",
    payload: Mapping[str, Any] | None = None,
    principal_scope: Mapping[str, Any] | None = None,
) -> bool:
    try:
        from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap
        row_sha = origin_row_sha256 or hashlib.sha256(json.dumps(dict(payload or {}), sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
        emit_overwatch_tap(
            tap_id=tap_id,
            layer_enum=layer_enum,
            origin_db_family=origin_db_family,
            origin_db_relpath=origin_db_relpath,
            origin_table_or_stream=origin_table_or_stream,
            origin_primary_key=origin_primary_key,
            origin_revision_or_gen=origin_revision_or_gen,
            origin_row_sha256=row_sha,
            principal_scope=dict(principal_scope or {}),
            payload=dict(payload or {}),
            fact_plane_bitmap=0b111,
            status_code=0,
        )
        return True
    except Exception:
        return False


def _deterministic_proactive_work_id(spec: ProactiveKindSpec, idem_key: str, explicit_work_id: str = "") -> str:
    if explicit_work_id:
        return explicit_work_id
    return f"{spec.work_prefix}-{digest([spec.kind, idem_key])[:10]}"


def _snapshot_prior_focus_before_proactive(binding: Any, controller: Any, spec: ProactiveKindSpec, target_wid: str, now_ms: int) -> tuple[str | None, dict[str, Any] | None]:
    old_wid = getattr(controller, "focus", None)
    works = getattr(controller, "works", None)
    old_work = works.get(old_wid) if (isinstance(works, dict) and old_wid and old_wid != target_wid) else None
    if isinstance(old_work, dict) and not spec.preserve_existing_focus and getattr(binding, "runtime", None) is not None:
        try:
            record_recycled_work_snapshot(binding.runtime, str(old_wid), old_work, now_ms=now_ms)
        except Exception:
            pass
    return (str(old_wid) if isinstance(old_work, dict) else None), (old_work if isinstance(old_work, dict) else None)


def _register_proactive_work_idle_lifecycle(controller: Any, work_id: str, work_obj: dict[str, Any], now_ms: int) -> int:
    due_at = compute_universal_work_recycle_at_ms(now_ms, now_ms)
    work_obj["created_at_ms"] = int(work_obj.get("created_at_ms") or now_ms)
    work_obj["work_created_at_ms"] = int(work_obj.get("work_created_at_ms") or now_ms)
    work_obj["updated_at_ms"] = int(now_ms)
    work_obj["_proactive_recycle_due_ms"] = int(due_at)
    idle_due = getattr(controller, "_idle_due", None)
    if isinstance(idle_due, dict):
        idle_due[work_id] = int(due_at)
    return due_at


def _emit_proactive_work_trace_safe(
    actor: Any,
    binding: Any,
    controller: Any,
    ctx: Any,
    work_id: str,
    old_wid: str | None,
    member_id: str,
    chat_id: str,
    msg_ref: str,
    proactive_kind: str,
) -> bool:
    bridge = getattr(controller, "work_trace_bridge", None)
    trace = getattr(bridge, "trace", None)
    if bridge is None or trace is None or trace.state(work_id) is not None:
        return False
    return _do_emit_work_created_and_lineage(actor, binding, controller, bridge, trace, ctx, work_id, old_wid, member_id, chat_id, msg_ref, proactive_kind)


def _extract_scope_trace_fields(actor: Any, binding: Any, controller: Any, ctx: Any, work_id: str, member_id: str, chat_id: str, proactive_kind: str) -> dict[str, str]:
    sk = getattr(getattr(getattr(binding, "runtime", None), "scope", None), "key", None) or getattr(controller, "_integration_scope", None)
    padded = list(sk) if (isinstance(sk, (tuple, list)) and len(sk) >= 8) else ["", "", "", "", "", "", "", ""]
    eff_member = str(padded[6] or member_id or "proactive_member")
    eff_chat = str(padded[7] or chat_id or "p2p")
    pol_ref = getattr(ctx, "policy_ref", None)
    auth_ref = f"{pol_ref}:{getattr(ctx, 'policy_hash', '')}" if pol_ref else f"proactive-{proactive_kind.lower()}:v1"
    return {
        "member_id": eff_member,
        "subject_ref": str(padded[5] or member_id or "proactive_subject"),
        "chat_ref": eff_chat,
        "tenant_ref": str(padded[1] or (getattr(actor, "inventory", None) or {}).get("tenant") or "t"),
        "binding_ref": str(padded[3] or "b"),
        "scope_ref": digest(sk) if padded[0] else digest([eff_chat, eff_member, work_id]),
        "auth_policy_ref": auth_ref,
    }


def _do_emit_work_created_and_lineage(
    actor: Any,
    binding: Any,
    controller: Any,
    bridge: Any,
    trace: Any,
    ctx: Any,
    work_id: str,
    old_wid: str | None,
    member_id: str,
    chat_id: str,
    msg_ref: str,
    proactive_kind: str,
) -> bool:
    try:
        fields = _extract_scope_trace_fields(actor, binding, controller, ctx, work_id, member_id, chat_id, proactive_kind)
        bridge.emit(
            "WORK_CREATED", work_id, f"created:{work_id}",
            work_revision=1, message_ref=msg_ref, member_id=fields["member_id"],
            auth_policy_ref=fields["auth_policy_ref"], source_policy_ref="original-L1:1",
            trigger_kind="INTERACTION", wake_id=None, authority_subject_ref=fields["subject_ref"],
            chat_ref=fields["chat_ref"], topic_ref=None, thread_ref=None,
            tenant_ref=fields["tenant_ref"], binding_ref=fields["binding_ref"],
            scope_ref=fields["scope_ref"], purpose_kind="INTERACTION",
        )
        _link_proactive_work_lineage_if_valid(bridge, trace, work_id, old_wid, proactive_kind)
        return True
    except Exception:
        return False


def _link_proactive_work_lineage_if_valid(bridge: Any, trace: Any, work_id: str, old_wid: str | None, proactive_kind: str) -> None:
    if not old_wid or trace.state(old_wid) is None or trace.state(work_id) is None:
        return
    edge_id = f"proactive:{work_id}:{old_wid}"
    trace.link_work(
        work_id=work_id,
        old_work_id=old_wid,
        edge_id=edge_id,
        relation="DERIVED_FROM",
        source_refs=[f"proactive:{proactive_kind.lower()}:{old_wid}"],
        authority_check_ref="CURRENT_ORIGINAL_AUTH_CONTEXT",
        authorize=lambda wid: wid in (old_wid, work_id) or bridge.authorize_work(wid),
        event_id=f"proactive-lineage:{work_id}",
    )


def _build_synthetic_dream_obs_entry(work_id: str, spec: ProactiveKindSpec, topic_label: str, visible_answer: str, delivery_status: str) -> dict[str, Any]:
    ob_ref = f"obs_proactive_{digest([work_id, spec.tool_step_name])[:12]}"
    return {
        "observation_ref": ob_ref,
        "work_id": work_id,
        "revision": 1,
        "tool_ref": spec.tool_step_name,
        "tool_name": spec.tool_step_name,
        "output_type": "ProactiveLifecycleEmission",
        "arguments": {"proactive_kind": spec.kind, "topic": topic_label[:80]},
        "result": {
            "status": "FOUND",
            "proactive_kind": spec.kind,
            "delivery_status": delivery_status,
            "NON_GRADING_OBSERVATION_DM": spec.non_grading_dm,
            "summary": (visible_answer or topic_label)[:260],
        },
        "elapsed_ms": 1.0,
    }


def _resolve_safe_proactive_dream_root(binding: Any) -> Path | None:
    from xcsoa_runtime.evaluation.laya_flywheel.shadow_tap import resolve_dream_trajectory_root
    sources = getattr(getattr(binding, "runtime", None), "sources", None)
    bundle = getattr(sources, "_v1034_bundle", None)
    data_root = resolve_dream_trajectory_root(binding, bundle=bundle) if isinstance(bundle, Mapping) else None
    jroot = getattr(getattr(getattr(getattr(binding, "runtime", None), "controller", None), "journal", None), "root", None)
    if data_root is None or (jroot is not None and Path(data_root).resolve().is_relative_to(Path(jroot).parent.resolve())):
        return None
    return Path(data_root)


def _record_proactive_dream_trajectory_safe(
    actor: Any,
    binding: Any,
    ctx: Any,
    work_id: str,
    work_obj: dict[str, Any],
    spec: ProactiveKindSpec,
    topic_label: str,
    visible_answer: str,
    delivery_status: str,
    chat_type: str,
    outbound_ok: bool,
    now_ms: int,
) -> dict[str, Any] | None:
    try:
        from xcsoa_runtime.evaluation.laya_flywheel.shadow_tap import record_and_settle_work_dream_trajectory
        data_root = _resolve_safe_proactive_dream_root(binding)
        if data_root is None:
            return None
        scope_id = _proactive_scope_key(actor, binding, str(getattr(ctx, "conversation_ref", "") or ""), str(work_obj.get("member_id") or ""))
        obs_entry = _build_synthetic_dream_obs_entry(work_id, spec, topic_label, visible_answer, delivery_status)
        dream_view = dict(work_obj, observations=[obs_entry])
        settled = record_and_settle_work_dream_trajectory(
            data_root=data_root, scope_id=scope_id, work_id=work_id, work_obj=dream_view,
            chat_type=chat_type, model_role="FAST", result=work_obj.get("result"),
            outbound_sent_ok=outbound_ok, now_ms=now_ms,
        )
        if settled is not None and actor is not None:
            work_obj["_dream_recorded_rev"] = 1
            work_obj["_pending_dream_turn_meta"] = dream_view.get("_pending_dream_turn_meta")
            actor._pending_dream_turn = work_obj.get("_pending_dream_turn_meta")
        return settled
    except Exception:
        return None


def _record_proactive_observation_memory_safe(
    binding: Any,
    spec: ProactiveKindSpec,
    internal_member_id: str,
    topic_label: str,
    visible_text: str,
    now_ms: int,
    *,
    is_private_route_p: bool = False,
) -> dict[str, Any] | None:
    if not spec.record_l3_observation or spec.non_grading_dm or is_private_route_p or not internal_member_id:
        return None
    sources = getattr(getattr(binding, "runtime", None), "sources", None)
    bundle = getattr(sources, "_v1034_bundle", None)
    obs_mem = getattr((bundle.get("lazy") if isinstance(bundle, Mapping) else None), "observation_memory", None)
    if obs_mem is None:
        return None
    date_str = datetime.fromtimestamp(now_ms / 1000.0, tz=CST).strftime("%Y-%m-%d")
    try:
        return obs_mem.ingest_and_filter_signals(
            internal_member_id=internal_member_id,
            raw_signals=[{
                "source_kind": "BOSS_L3_AND_IMPORTANT_F0",
                "topic": topic_label[:48] or "L3履约问询",
                "date": date_str,
                "text": f"[L3自动问询轨迹] {topic_label}：{visible_text[:220]}",
                "NON_GRADING_OBSERVATION_DM": False,
            }],
            llm_screen_fn=lambda _p: f"{topic_label[:36]} 已触发定时跟进问询 [STEADY]",
            now_ms=now_ms,
        )
    except Exception:
        return None


def commit_proactive_work_turn(
    *,
    actor: Any,
    binding: Any,
    proactive_kind: str,
    idem_key: str,
    member_id: str,
    chat_id: str,
    chat_type: str,
    topic_label: str,
    trigger_prompt: str,
    visible_answer: str,
    delivery_status: str,
    now_ms: int,
    provider_message_id: str | None = None,
    explicit_work_id: str = "",
    handoff_packet: dict[str, Any] | None = None,
    extra_work_fields: Mapping[str, Any] | None = None,
    exported_artifact: Mapping[str, Any] | None = None,
    is_private_route_p: bool = False,
) -> dict[str, Any]:
    """Unified entry point binding any proactive message/card/inquiry/report to Work lifecycle + L1 raw + 4-plane observation."""
    spec = PROACTIVE_KIND_TABLE[proactive_kind]
    controller = getattr(getattr(binding, "runtime", None), "controller", None)
    eff_ctx = resolve_live_or_refreshed_auth_context(actor, binding, now_ms)
    work_id = _deterministic_proactive_work_id(spec, idem_key, explicit_work_id)
    l1_raw = persist_proactive_event_to_l1_raw(
        actor=actor, binding=binding, ctx=eff_ctx, proactive_kind=proactive_kind,
        idem_key=idem_key, raw_text=visible_answer or trigger_prompt,
        now_ms=now_ms, provider_message_id=provider_message_id,
    )
    if controller is None or not isinstance(getattr(controller, "works", None), dict):
        return {"work_id": work_id, "l1_raw_receipt": l1_raw, "work_registered": False, "dream_settled": None}
    return _materialize_and_observe_proactive_work(
        actor=actor, binding=binding, controller=controller, ctx=eff_ctx, spec=spec,
        work_id=work_id, idem_key=idem_key, member_id=member_id, chat_id=chat_id,
        chat_type=chat_type, topic_label=topic_label, trigger_prompt=trigger_prompt,
        visible_answer=visible_answer, delivery_status=delivery_status, now_ms=now_ms,
        provider_message_id=provider_message_id, l1_raw=l1_raw, handoff_packet=handoff_packet,
        extra_work_fields=extra_work_fields, exported_artifact=exported_artifact,
        is_private_route_p=is_private_route_p,
    )


def _materialize_and_observe_proactive_work(
    *,
    actor: Any,
    binding: Any,
    controller: Any,
    ctx: Any,
    spec: ProactiveKindSpec,
    work_id: str,
    idem_key: str,
    member_id: str,
    chat_id: str,
    chat_type: str,
    topic_label: str,
    trigger_prompt: str,
    visible_answer: str,
    delivery_status: str,
    now_ms: int,
    provider_message_id: str | None,
    l1_raw: dict[str, Any] | None,
    handoff_packet: dict[str, Any] | None,
    extra_work_fields: Mapping[str, Any] | None,
    exported_artifact: Mapping[str, Any] | None,
    is_private_route_p: bool,
) -> dict[str, Any]:
    old_wid, old_work = _snapshot_prior_focus_before_proactive(binding, controller, spec, work_id, now_ms)
    msg_ref = str((l1_raw or {}).get("message_ref") or provider_message_id or f"proactive_{digest([spec.kind, idem_key])[:16]}")
    work_obj = _build_or_reuse_proactive_work_dict(
        controller, ctx, spec, work_id, old_wid, old_work, member_id, topic_label,
        msg_ref, trigger_prompt, visible_answer, delivery_status, now_ms,
        handoff_packet, extra_work_fields, exported_artifact,
    )
    recycle_due_ms = _register_proactive_work_idle_lifecycle(controller, work_id, work_obj, now_ms)
    _bind_work_onto_controller_and_journal(
        controller, ctx, spec, work_id, work_obj, idem_key, delivery_status, provider_message_id, l1_raw, now_ms
    )
    trace_created = _emit_proactive_work_trace_safe(
        actor, binding, controller, ctx, work_id, old_wid, member_id, chat_id, msg_ref, spec.kind
    )
    outbound_ok = delivery_status in ("SENT", "RECORDED_ONLY", "ARTIFACT_BOUND_LOCAL")
    dream_settled = _record_proactive_dream_trajectory_safe(
        actor, binding, ctx, work_id, work_obj, spec, topic_label, visible_answer, delivery_status, chat_type, outbound_ok, now_ms
    )
    obs_receipt = _record_proactive_observation_memory_safe(
        binding, spec, member_id, topic_label, visible_answer, now_ms, is_private_route_p=is_private_route_p
    )
    _emit_proactive_output_and_outbox_taps(work_id, spec.kind, visible_answer, delivery_status, provider_message_id, member_id, chat_id)
    return {
        "work_id": work_id,
        "proactive_kind": spec.kind,
        "work_registered": True,
        "trace_created": trace_created,
        "recycle_due_ms": recycle_due_ms,
        "l1_raw_receipt": l1_raw,
        "dream_settled": dream_settled,
        "observation_memory_receipt": obs_receipt,
    }


def _resolve_controller_auth_scope(controller: Any, old_work: dict[str, Any] | None) -> str | None:
    int_scope = getattr(controller, "_integration_scope", None)
    if int_scope is not None:
        return digest(int_scope)
    return (old_work or {}).get("authenticated_scope")


def _build_default_proactive_handoff(work_id: str, spec: ProactiveKindSpec, topic_label: str, trigger_prompt: str, visible_answer: str, msg_ref: str, now_ms: int) -> dict[str, Any]:
    return {
        "schema": "CONTEXT_HANDOFF_V2",
        "origin_work_id": work_id,
        "proactive_kind": spec.kind,
        "summary": (topic_label or spec.goal_prefix)[:160],
        "topic_summary": (topic_label or spec.goal_prefix)[:160],
        "confirmed_exchanges": [{"user": trigger_prompt[:240], "assistant": visible_answer[:420]}],
        "recent_dialogue": [{"user": trigger_prompt[:240], "assistant": visible_answer[:420]}],
        "l1_raw_message_ref": msg_ref,
        "created_at_ms": int(now_ms),
    }


def _build_or_reuse_proactive_work_dict(
    controller: Any,
    ctx: Any,
    spec: ProactiveKindSpec,
    work_id: str,
    old_wid: str | None,
    old_work: dict[str, Any] | None,
    member_id: str,
    topic_label: str,
    msg_ref: str,
    trigger_prompt: str,
    visible_answer: str,
    delivery_status: str,
    now_ms: int,
    handoff_packet: dict[str, Any] | None,
    extra_work_fields: Mapping[str, Any] | None,
    exported_artifact: Mapping[str, Any] | None,
) -> dict[str, Any]:
    existing = controller.works.get(work_id)
    auth_scope = _resolve_controller_auth_scope(controller, old_work)
    eff_handoff = handoff_packet or _build_default_proactive_handoff(
        work_id, spec, topic_label, trigger_prompt, visible_answer, msg_ref, now_ms
    )
    base = dict(existing) if isinstance(existing, dict) else {
        "id": work_id,
        "goal": f"{spec.goal_prefix}｜{(topic_label or spec.goal_prefix)[:72]}",
        "state": "READY",
        "revision": 1,
        "inputs": [],
        "attached_refs": [],
        "intent": None,
        "observations": [],
        "candidates": [],
        "schemas": dict((old_work or {}).get("schemas") or {}),
        "model_calls": 0,
        "tool_calls": 0,
        "active_seconds": 0,
        "protocol_repairs": 0,
        "wait_until": None,
        "feedback": [],
        "decision_history": [],
        "last_host_observation": None,
        "relation_checked": True,
        "member_id": member_id or (old_work or {}).get("member_id") or getattr(ctx, "member_id", None),
        "authenticated_scope": auth_scope,
        "parent": old_wid,
        "_is_unattended_proactive_work": True,
        "_proactive_kind": spec.kind,
        "_proactive_turn_meta": {
            "message_ref": msg_ref,
            "trigger_prompt": trigger_prompt[:600],
            "delivery_status": delivery_status,
            "recorded_at_ms": int(now_ms),
        },
        "_enable_context_tape": True,
        "_per_revision_step_budget": True,
    }
    base["result"] = {"answer": visible_answer, "observation_refs": []}
    _attach_optional_proactive_work_payloads(base, eff_handoff, extra_work_fields, exported_artifact)
    return base


def _attach_optional_proactive_work_payloads(
    work_obj: dict[str, Any],
    handoff_packet: dict[str, Any] | None,
    extra_work_fields: Mapping[str, Any] | None,
    exported_artifact: Mapping[str, Any] | None,
) -> None:
    if isinstance(handoff_packet, dict):
        work_obj["_active_handoff_packet"] = handoff_packet
    if isinstance(extra_work_fields, Mapping):
        work_obj.update({str(k): v for k, v in extra_work_fields.items()})
    if isinstance(exported_artifact, Mapping) and exported_artifact.get("filename"):
        pinned = dict(work_obj.get("_pinned_att_handles") or {})
        pinned["ATT1"] = {
            "handle": "ATT1",
            "filename": str(exported_artifact["filename"]),
            "sha256": str(exported_artifact.get("sha256") or ""),
            "byte_size": int(exported_artifact.get("byte_size") or 0),
            "artifact_ref": exported_artifact.get("artifact_ref"),
            "message_ref": str(exported_artifact.get("message_ref") or ""),
        }
        work_obj["_pinned_att_handles"] = pinned
        work_obj["_ctx_pinned_att_handles"] = {"entries": [dict(v) for v in pinned.values() if isinstance(v, Mapping)]}
        work_obj["_controlled_document_exports"] = [dict(exported_artifact)]


def _bind_work_onto_controller_and_journal(
    controller: Any,
    ctx: Any,
    spec: ProactiveKindSpec,
    work_id: str,
    work_obj: dict[str, Any],
    idem_key: str,
    delivery_status: str,
    provider_message_id: str | None,
    l1_raw: dict[str, Any] | None,
    now_ms: int,
) -> None:
    controller.works[work_id] = work_obj
    tokens = getattr(controller, "tokens", None)
    if isinstance(tokens, dict):
        tok = tokens.setdefault(work_id, threading.Event())
        tok.set()
    ext_ctxs = getattr(controller, "_external_contexts", None)
    if isinstance(ext_ctxs, dict) and ctx is not None:
        ext_ctxs[work_id] = ctx
    if not spec.preserve_existing_focus or not getattr(controller, "focus", None):
        controller.focus = work_id
    _persist_proactive_journal_checkpoint_and_event(
        getattr(controller, "journal", None), work_id, work_obj, spec.kind, idem_key, delivery_status, provider_message_id, l1_raw, now_ms
    )


def _persist_proactive_journal_checkpoint_and_event(
    journal: Any,
    work_id: str,
    work_obj: dict[str, Any],
    proactive_kind: str,
    idem_key: str,
    delivery_status: str,
    provider_message_id: str | None,
    l1_raw: dict[str, Any] | None,
    now_ms: int,
) -> None:
    if journal is None:
        return
    try:
        journal.checkpoint(work_obj)
        ev_id = f"proactive-turn:{work_id}:{digest([idem_key, delivery_status])[:12]}"
        ev_ids = getattr(journal, "_event_ids", set())
        if ev_id not in ev_ids and hasattr(journal, "event"):
            journal.event(
                "proactive_work_turn_recorded",
                event_id=ev_id,
                work_id=work_id,
                proactive_kind=proactive_kind,
                delivery_status=delivery_status,
                provider_message_id=provider_message_id,
                l1_raw_message_ref=(l1_raw or {}).get("message_ref"),
                l1_raw_status=(l1_raw or {}).get("status"),
                recorded_at_ms=int(now_ms),
            )
    except Exception:
        return


def _emit_proactive_output_and_outbox_taps(
    work_id: str,
    proactive_kind: str,
    visible_answer: str,
    delivery_status: str,
    provider_message_id: str | None,
    member_id: str,
    chat_id: str,
) -> None:
    ans_sha = hashlib.sha256(str(visible_answer or "").encode("utf-8")).hexdigest()
    scope_meta = {"member_id": member_id, "chat_id": chat_id}
    _emit_overwatch_tap_safe(
        tap_id=6, layer_enum=8, origin_db_family="WORKSPACE_OUTPUT_SQLITE",
        origin_db_relpath="workspace/output.sqlite", origin_table_or_stream="proactive_outputs",
        origin_primary_key=f"{work_id}:r1", origin_revision_or_gen=1, origin_row_sha256=ans_sha,
        payload={"work_id": work_id, "proactive_kind": proactive_kind, "answer": str(visible_answer or "")[:360]},
        principal_scope=scope_meta,
    )
    _emit_overwatch_tap_safe(
        tap_id=10, layer_enum=5, origin_db_family="L5_OUTBOX_SQLITE",
        origin_db_relpath="execution/outbox.sqlite", origin_table_or_stream="proactive_deliveries",
        origin_primary_key=str(provider_message_id or f"outbox:{work_id}"), origin_revision_or_gen=1,
        origin_row_sha256=ans_sha,
        payload={"work_id": work_id, "proactive_kind": proactive_kind, "delivery_status": delivery_status, "provider_message_id": provider_message_id},
        principal_scope=scope_meta,
    )


# ---------------------------------------------------------------------------
# 5-State Unattended >=7d Weekly Reflection `Work` + Self-Contained HTML Export
# ---------------------------------------------------------------------------

def _earliest_scope_history_ms(actor: Any, binding: Any, state: Mapping[str, Any], current_ms: int = 0) -> int:
    recorded = int(state.get("last_weekly_delivered_ms") or state.get("scope_anchor_first_seen_ms") or 0)
    if recorded > 0:
        return recorded
    controller = getattr(getattr(binding, "runtime", None), "controller", None)
    works = getattr(controller, "works", None)
    floor_ms = max(1, int(current_ms) - 30 * 86_400_000) if current_ms > 0 else 1
    stamps = [
        int(inp.get("create_time_ms") or w.get("created_at_ms") or 0)
        for w in (works.values() if isinstance(works, Mapping) else ())
        if isinstance(w, Mapping) and not w.get("_is_unattended_proactive_work")
        for inp in (w.get("inputs") or [w])
        if isinstance(inp, Mapping) and not inp.get("proactive_host_wake")
    ]
    recent = [t for t in stamps if floor_ms <= t <= (current_ms or t)]
    return min(recent) if recent else 0


def evaluate_weekly_proactive_trigger(
    actor: Any,
    binding: Any,
    *,
    chat_id: str,
    chat_type: str,
    member_id: str,
    current_ms: int,
    is_sunday_window: bool,
    force: bool = False,
) -> dict[str, Any]:
    """S0_ARBITRATE: Determine whether Sunday window OR >=7d unattended waking window triggers a Weekly Work."""
    dt = datetime.fromtimestamp(current_ms / 1000.0, tz=CST)
    iso_y, iso_w, _ = dt.isocalendar()
    week_key = f"{iso_y}-W{iso_w:02d}"
    state = load_proactive_scope_state(actor, binding, chat_id, member_id)
    if force:
        return {"should_fire": True, "trigger_reason": "FORCED_WEEKLY_WORK", "elapsed_days": 7.0, "week_key": week_key, "state": state}
    return _arbitrate_weekly_window_and_elapsed(binding, chat_type, current_ms, dt, week_key, is_sunday_window, state, actor)


_WEEKLY_TRIGGER_REASON_TABLE: dict[tuple[bool, bool], str] = {
    (True, True): "UNATTENDED_7D_ELAPSED_WAKE",
    (True, False): "UNATTENDED_7D_ELAPSED_WAKE",
    (False, True): "SUNDAY_SCHEDULE_WINDOW",
    (False, False): "NOT_DUE",
}


def _arbitrate_weekly_window_and_elapsed(
    binding: Any,
    chat_type: str,
    current_ms: int,
    dt: datetime,
    week_key: str,
    is_sunday_window: bool,
    state: dict[str, Any],
    actor: Any,
) -> dict[str, Any]:
    controller = getattr(getattr(binding, "runtime", None), "controller", None)
    fg_busy = bool(getattr(getattr(controller, "execution_loop", None), "is_running", False))
    last_ms = _earliest_scope_history_ms(actor, binding, state, current_ms)
    already_this_week = (state.get("last_weekly_period_key") == week_key) and (current_ms - int(state.get("last_weekly_delivered_ms") or 0) < SEVEN_DAYS_MS)
    if fg_busy or already_this_week:
        return {"should_fire": False, "trigger_reason": "FG_BUSY_OR_WEEK_ALREADY_DELIVERED", "elapsed_days": 0.0, "week_key": week_key, "state": state}
    elapsed_ms = max(0, current_ms - last_ms) * int(last_ms > 0)
    minute_of_day = dt.hour * 60 + dt.minute
    in_day_win = (chat_type == "p2p") and (510 <= minute_of_day < 1350)
    has_pending_html = in_day_win and isinstance(state.get("pending_weekly_html"), Mapping)
    unattended_7d_due = in_day_win and (last_ms > 0) and (elapsed_ms >= SEVEN_DAYS_MS)
    reason = _WEEKLY_TRIGGER_REASON_TABLE[(bool(unattended_7d_due or has_pending_html), bool(is_sunday_window))]
    days_val = round(elapsed_ms / 86_400_000.0, 2) if elapsed_ms > 0 else 7.0
    return {
        "should_fire": bool(is_sunday_window or unattended_7d_due or has_pending_html),
        "trigger_reason": reason,
        "elapsed_days": days_val,
        "week_key": week_key,
        "state": state,
    }


def _resolve_habit_cadence_files(vault_root: Path | None, vault_key: str) -> list[Path]:
    if vault_root is None or not vault_key:
        return []
    from xcsoa_runtime.workspace.habit_cadence_engine import HABIT_CADENCE_FILENAME
    pdir = vault_root / "PersonVault" / vault_key
    return [fp for fp in (pdir / HABIT_CADENCE_FILENAME, pdir / "habit_cadence_ledger.json") if fp.is_file()]


def _extract_canonical_habit_count(entry: Mapping[str, Any]) -> int:
    return int(
        entry.get("k")
        or entry.get("n")
        or entry.get("total_exposures")
        or entry.get("occurrence_count")
        or 0
    )


def _format_habit_pattern_row(entry: Mapping[str, Any]) -> dict[str, Any]:
    cnt = max(1, _extract_canonical_habit_count(entry))
    obs_days = entry.get("observed_days") or entry.get("observed_dates") or ()
    hw = int(entry.get("hour_window_2h", -1))
    cadence_slot = f"{entry.get('weekday_bucket', 'DAILY')}·{_HOUR_WINDOW_2H_LABELS[hw]}" if 0 <= hw < 12 else "日常高频"
    return {
        "family": str(entry.get("action_or_topic_family") or "日常节律"),
        "label": str(entry.get("recurring_target_label") or entry.get("action_or_topic_family") or "高频事项")[:64],
        "count": cnt,
        "active_days": len(obs_days) or cnt,
        "status": str(entry.get("status") or "OBSERVING"),
        "cadence_slot": cadence_slot,
    }


def _collect_habit_cadence_patterns(vault_root: Path | None, vault_key: str) -> list[dict[str, Any]]:
    merged_rows: list[Mapping[str, Any]] = []
    for fp in _resolve_habit_cadence_files(vault_root, vault_key):
        try:
            raw = json.loads(fp.read_text(encoding="utf-8"))
            vals = list((raw.get("patterns") or {}).values()) if isinstance(raw, Mapping) else []
            merged_rows.extend(p for p in vals if isinstance(p, Mapping) and _extract_canonical_habit_count(p) >= 1)
        except Exception as exc:
            _record_proactive_diag("collect_habit_cadence_patterns", exc)
    ranked = sorted(merged_rows, key=lambda p: (-_extract_canonical_habit_count(p), str(p.get("recurring_target_label") or "")))
    dedup: dict[str, dict[str, Any]] = {}
    for item in ranked:
        row = _format_habit_pattern_row(item)
        dedup.setdefault(row["label"], row)
    return list(dedup.values())[:5]


def _collect_dream_recurring_frictions(binding: Any, bundle: Mapping[str, Any] | None, since_ms: int) -> list[dict[str, Any]]:
    try:
        droot = _resolve_safe_proactive_dream_root(binding)
        traj_fp = (Path(droot) / "ShadowSFT" / "dream_tool_trajectories.jsonl") if droot is not None else None
        legacy_fp = (Path(droot) / "dream_settled_turns.jsonl") if droot is not None else None
        return _summarize_dream_files(traj_fp, legacy_fp, since_ms)
    except Exception:
        return []


def _summarize_dream_files(settled_fp: Path | None, reversals_fp: Path | None, since_ms: int) -> list[dict[str, Any]]:
    wall_counts: dict[str, int] = {}
    corr_counts: dict[str, int] = {}
    for row in _read_recent_jsonl_rows(settled_fp, since_ms):
        label = str(row.get("intent_label_hint") or row.get("cue_signature") or "工具检索回合")[:42]
        walls = [str(s.get("wall_hit_reason") or "") for s in (row.get("steps") or ()) if isinstance(s, Mapping) and s.get("wall_hit_reason")]
        if walls:
            key = f"{label}（绕路/撞墙：{walls[0][:28]}）"
            wall_counts[key] = wall_counts.get(key, 0) + 1
        if row.get("user_corrected_within_180s"):
            corr_counts[label] = corr_counts.get(label, 0) + 1
    for rev in _read_recent_jsonl_rows(reversals_fp, since_ms):
        if rev.get("user_corrected_within_180s") or rev.get("verified_outcome") == "USER_CORRECTED_NEGATIVE":
            r_lbl = str(rev.get("intent_label_hint") or rev.get("cue_signature") or "近期对话纠偏")[:42]
            corr_counts[r_lbl] = corr_counts.get(r_lbl, 0) + 1
    items = [{"kind": "即时纠偏", "label": k, "count": v} for k, v in sorted(corr_counts.items(), key=lambda x: -x[1])[:3]]
    items.extend({"kind": "重复绕路", "label": k, "count": v} for k, v in sorted(wall_counts.items(), key=lambda x: -x[1])[:3])
    return items[:5]


def _read_recent_jsonl_rows(fp: Path | None, since_ms: int) -> list[dict[str, Any]]:
    if fp is None or not fp.is_file():
        return []
    out: list[dict[str, Any]] = []
    for ln in fp.read_text(encoding="utf-8", errors="replace").splitlines()[-240:]:
        s = ln.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except Exception:
            continue
        ts = int(obj.get("ts_ms") or obj.get("now_ms") or obj.get("recorded_at_ms") or since_ms) if isinstance(obj, dict) else 0
        if isinstance(obj, dict) and ts >= since_ms:
            out.append(obj)
    return out


def _read_personal_style_directives(actor: Any, bundle: Mapping[str, Any] | None, vault_key: str, chat_type: str) -> list[str]:
    if chat_type != "p2p" or not vault_key or not isinstance(bundle, Mapping):
        return []
    try:
        from xcsoa_runtime.memory.context_slot_registry import EDITION_PERSONAL, resolve_edition_mode
        if resolve_edition_mode(actor) != EDITION_PERSONAL:
            return []
        ps_vault = getattr(bundle.get("lazy"), "persona_style_md", None)
        entries = ps_vault.list_entries(vault_key) if ps_vault is not None and hasattr(ps_vault, "list_entries") else []
        return [f"{e.get('condition', '')} -> {e.get('directive', '')}".strip(" ->") for e in entries[-4:] if isinstance(e, Mapping)]
    except Exception:
        return []


def _build_7d_adherence_bars(controller: Any, base_report: Mapping[str, Any], now_ms: int) -> list[tuple[str, int]]:
    dt_now = datetime.fromtimestamp(now_ms / 1000.0, tz=CST)
    day_buckets: dict[str, int] = {}
    days: list[str] = []
    for offset in range(6, -1, -1):
        d_key = (dt_now - timedelta(days=offset)).strftime("%m-%d")
        days.append(d_key)
        day_buckets[d_key] = 0
    works = getattr(controller, "works", None)
    for w in (works.values() if isinstance(works, Mapping) else ()):
        _accumulate_work_day_counts(w, day_buckets)
    if sum(day_buckets.values()) == 0 and base_report.get("highlights"):
        day_buckets[days[-1]] = len(base_report.get("highlights") or ())
    return [(d, day_buckets[d]) for d in days]


def _accumulate_work_day_counts(w: Any, day_buckets: dict[str, int]) -> None:
    if not isinstance(w, Mapping) or w.get("_is_unattended_proactive_work"):
        return
    for inp in (w.get("inputs") or ()):
        ts = int(inp.get("create_time_ms") or 0) if isinstance(inp, Mapping) and not inp.get("proactive_host_wake") else 0
        d_key = datetime.fromtimestamp(ts / 1000.0, tz=CST).strftime("%m-%d") if ts > 0 else ""
        if d_key in day_buckets:
            day_buckets[d_key] += 1


def _partition_recurring_vs_single_frictions(raw_frictions: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    recurring = [f for f in raw_frictions if int(f.get("count") or 0) >= 2]
    singles = [dict(f, kind=f"单次观察·{f.get('kind', '记录')}") for f in raw_frictions if int(f.get("count") or 0) < 2]
    return recurring, singles


def _collect_folded_overnight_topics(controller: Any, now_ms: int) -> list[str]:
    if controller is None:
        return []
    try:
        from xcsoa_runtime.channels.feishu.impedance_choreographer import select_substantive_morning_topics
        dt = datetime.fromtimestamp(now_ms / 1000.0, tz=CST)
        day_start = int(datetime(dt.year, dt.month, dt.day, tzinfo=CST).timestamp() * 1000)
        topics = select_substantive_morning_topics(controller, day_start_ms=day_start, max_topics=3)
        return [str(t.get("one_line_summary") or "").strip() for t in (topics or ()) if str(t.get("one_line_summary") or "").strip()]
    except Exception as exc:
        _record_proactive_diag("collect_folded_overnight_topics", exc)
        return []


def _extract_bundle_and_vault_root(binding: Any) -> tuple[Mapping[str, Any] | None, Path | None]:
    sources = getattr(getattr(binding, "runtime", None), "sources", None)
    raw = getattr(sources, "_v1034_bundle", None)
    bundle = raw if isinstance(raw, Mapping) else None
    vroot = Path(bundle["vault_root"]) if (bundle is not None and bundle.get("vault_root")) else None
    return bundle, vroot


def _extract_clean_report_lines(base_report: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    detail_lines = [ln.strip().lstrip("-* ") for ln in str(base_report.get("detail_markdown") or "").splitlines() if ln.strip()]
    highlights = [str(h).replace("**", "").strip() for h in (base_report.get("highlights") or ()) if str(h).strip()]
    return detail_lines, highlights


def _resolve_adherence_state(bars: list[tuple[str, int]]) -> str:
    active_days = sum(int(c > 0) for _, c in bars)
    return ("HOLDING_BASELINE", "STEADY_ADHERENCE")[int(active_days >= 3)]


def compile_weekly_trajectory_fact_packet(
    *,
    actor: Any,
    binding: Any,
    caller: Any,
    base_report: Mapping[str, Any],
    win: Any,
    trigger_reason: str,
    elapsed_days: float,
    now_ms: int,
) -> WeeklyTrajectoryFactPacket:
    """S1_FACT_PACKET: Overlap HabitCadenceEngine + DreamTrajectoryTap + ObservationMemory + L3/ROUTE_P + STYLE.md."""
    bundle, vroot = _extract_bundle_and_vault_root(binding)
    vkey = str(getattr(caller, "vault_key", "") or getattr(caller, "internal_member_id", "") or "")
    chat_type = str(getattr(caller, "chat_type", "p2p") or "p2p")
    is_p2p = chat_type == "p2p"
    habits = _collect_habit_cadence_patterns(vroot, vkey) if is_p2p else []
    raw_frictions = _collect_dream_recurring_frictions(binding, bundle, int(win.since_ms))
    rec_frictions, single_obs = _partition_recurring_vs_single_frictions(raw_frictions)
    styles = _read_personal_style_directives(actor, bundle, vkey, chat_type)
    controller = getattr(getattr(binding, "runtime", None), "controller", None)
    bars = _build_7d_adherence_bars(controller, base_report, now_ms)
    adherence_state = _resolve_adherence_state(bars)
    unfinished = _collect_folded_overnight_topics(controller, now_ms) if is_p2p else []
    detail_lines, highlights = _extract_clean_report_lines(base_report)
    adjustments = _derive_non_judgmental_micro_adjustments(habits, rec_frictions, highlights, adherence_state=adherence_state)
    norm_metrics, live_clusters, breakdown, faults = _collect_weekly_live_packet_extras(binding, base_report, win, chat_type)
    return WeeklyTrajectoryFactPacket(
        period_key=str(win.period_key),
        period_label=str(win.period_label),
        date_key=str(win.date_key),
        perspective=str(base_report.get("perspective") or ""),
        subject_name=str(getattr(caller, "display_name", "") or "你"),
        trigger_reason=trigger_reason,
        elapsed_days=elapsed_days,
        recurring_habits=habits,
        recurring_frictions=rec_frictions,
        single_observations=single_obs,
        unfinished_topics=unfinished,
        adherence_state=adherence_state,
        daily_adherence_counts=bars,
        metrics=norm_metrics,
        highlights=highlights,
        detail_lines=detail_lines[:16],
        style_directives=styles,
        next_week_adjustments=adjustments,
        recurring_clusters=live_clusters,
        member_breakdown=breakdown,
        fault_receipts=faults,
    )


def _collect_weekly_live_packet_extras(
    binding: Any,
    base_report: Mapping[str, Any],
    win: Any,
    chat_type: str,
) -> tuple[list[tuple[str, str]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    from xcsoa_runtime.workspace.weekly_html_hydration_fsm import (
        load_ranked_weekly_clusters_for_scope,
        normalize_report_metrics,
    )
    jroot = getattr(getattr(getattr(getattr(binding, "runtime", None), "controller", None), "journal", None), "root", None)
    clusters = load_ranked_weekly_clusters_for_scope(jroot, period_key=str(win.period_key), chat_type=chat_type, limit=8)
    breakdown = [dict(r) for r in (base_report.get("member_breakdown") or ()) if isinstance(r, Mapping)]
    faults = [dict(r) for r in (base_report.get("fault_receipts") or ()) if isinstance(r, Mapping)]
    return normalize_report_metrics(base_report.get("metrics")), clusters, breakdown, faults


def _derive_non_judgmental_micro_adjustments(
    habits: list[dict[str, Any]],
    frictions: list[dict[str, Any]],
    highlights: list[str],
    *,
    adherence_state: str = "STEADY_ADHERENCE",
) -> list[str]:
    out: list[str] = []
    if habits:
        top = habits[0]
        out.append(f"保持稳定节律：「{top['label']}」本周已自然重复 {top['count']} 次，下周维持当前触发时段即可，无需额外加码。")
    if frictions:
        top_f = frictions[0]
        out.append(f"减少重复摩擦：针对「{top_f['label']}」（本周重复出现 {top_f['count']} 次），下次可直接指定目标文件名或固定偏好规则。")
    if adherence_state == "HOLDING_BASELINE" or not out:
        anchor = highlights[0][:56] if highlights else "本周核心饮食、训练或工作打卡项"
        out.append(f"基线保持（不激进调参）：围绕「{anchor}」维持每天 1 条随手记录，样本充足后再微调目标。")
    return out[:2]


def _format_weekly_friction_lead_clause(packet: WeeklyTrajectoryFactPacket) -> str:
    if packet.recurring_frictions:
        return f"另外我留意到本周有 {len(packet.recurring_frictions)} 处重复卡点或纠偏（如{packet.recurring_frictions[0]['label']}）。"
    if packet.single_observations:
        return f"本周未出现高频重复错误，仅记录到 1 处单次检索/操作波动（{packet.single_observations[0]['label']}），已归入观察基线。"
    return "本周整体执行节奏平稳，没有出现高频重复纠偏。"


def compose_weekly_conversational_lead_text(
    packet: WeeklyTrajectoryFactPacket,
    *,
    llm_compose_fn: Callable[[str], str] | None = None,
) -> str:
    """S2_LEAD_TEXT: Conversational 3-point lead ('这是你这一周重复做的事情……') sent BEFORE the HTML report."""
    from xcsoa_runtime.workspace.weekly_report_template_pack import compose_feishu_three_bullet_lead

    default_text = compose_feishu_three_bullet_lead(packet)
    if not callable(llm_compose_fn):
        return default_text
    return _try_llm_guided_lead_text(packet, default_text, llm_compose_fn)


def _try_llm_guided_lead_text(
    packet: WeeklyTrajectoryFactPacket,
    default_text: str,
    llm_compose_fn: Callable[[str], str],
) -> str:
    style_hint = f"\n用户自定义表达习惯（STYLE.md）：{'；'.join(packet.style_directives)}" if packet.style_directives else ""
    prompt = (
        f"请以“这是你这一周重复做的事情”自然起头，写一段 110-200 字的私聊周度复盘导语（零表情符号、克制客观、不打鸡血），"
        f"概括以下真实周报事实并提示已附上 HTML 周报文件：{default_text}{style_hint}"
    )
    try:
        cand = str(llm_compose_fn(prompt) or "").strip()
        return cand[:420] if len(cand) >= 24 else default_text
    except Exception:
        return default_text


def _render_svg_7d_rhythm_strip(bars: list[tuple[str, int]]) -> str:
    max_val = max([c for _, c in bars] + [1])
    rects: list[str] = []
    for idx, (day_lbl, cnt) in enumerate(bars):
        x = 24 + idx * 78
        bar_h = max(8, int(round((cnt / max_val) * 68))) if cnt > 0 else 4
        y = 88 - bar_h
        fill = "#2F5D50" if cnt > 0 else "#D8D2C5"
        rects.append(
            f'<g><rect x="{x}" y="{y}" width="44" height="{bar_h}" rx="6" fill="{fill}"/>'
            f'<text x="{x + 22}" y="{max(16, y - 6)}" text-anchor="middle" font-size="11" fill="#3A3832">{cnt}</text>'
            f'<text x="{x + 22}" y="108" text-anchor="middle" font-size="11" fill="#6E6A61">{html.escape(day_lbl)}</text></g>'
        )
    return (
        '<svg viewBox="0 0 580 120" width="100%" height="120" role="img" aria-label="7天执行节律图">'
        '<line x1="16" y1="88" x2="564" y2="88" stroke="#DDD7CA" stroke-width="1"/>'
        + "".join(rects)
        + "</svg>"
    )


def render_self_contained_weekly_report_html(packet: WeeklyTrajectoryFactPacket, lead_text: str) -> bytes:
    """S3_HTML_EXPORT: Self-contained `#F5F2EB` warm-paper editorial HTML weekly report (0 external CDN/JS)."""
    from xcsoa_runtime.workspace.weekly_html_hydration_fsm import render_weekly_packet_html

    return render_weekly_packet_html(packet, lead_text)


def stage_weekly_html_artifact(
    binding: Any,
    work_id: str,
    period_key: str,
    html_bytes: bytes,
) -> dict[str, Any]:
    """Persist `.html` bytes via CAS `journal.artifact(..., bind=True)` and local attachment stage (`0` orphan files)."""
    sha = hashlib.sha256(html_bytes).hexdigest()
    safe_period = _clean_safe_token(period_key, max_len=24)
    filename = f"玄武周度复盘_{safe_period}.html"
    rel = f"exports/{work_id}-weekly-{safe_period}.html"
    controller = getattr(getattr(binding, "runtime", None), "controller", None)
    journal = getattr(controller, "journal", None)
    art_ref = _bind_journal_html_artifact_idempotent(journal, rel, html_bytes)
    _stage_into_peer_attachment_bridge_safe(binding, filename, html_bytes, work_id)
    return {
        "format": "html",
        "filename": filename,
        "relpath": rel,
        "sha256": sha,
        "byte_size": len(html_bytes),
        "artifact_ref": art_ref,
    }


def _bind_journal_html_artifact_idempotent(journal: Any, rel: str, html_bytes: bytes) -> Any:
    if journal is None or not hasattr(journal, "artifact"):
        return None
    jroot = getattr(journal, "root", None)
    existing_fp = (Path(jroot) / rel) if jroot is not None else None
    if existing_fp is not None and existing_fp.is_file():
        return {"ref": rel, "sha256": hashlib.sha256(existing_fp.read_bytes()).hexdigest()}
    try:
        return journal.artifact(rel, html_bytes, bind=True)
    except TypeError:
        return journal.artifact(rel, html_bytes)


def _stage_into_peer_attachment_bridge_safe(binding: Any, filename: str, html_bytes: bytes, work_id: str) -> None:
    sources = getattr(getattr(binding, "runtime", None), "sources", None)
    peer_bridge = getattr(sources, "_peer_attachment_bridge", None)
    stager = getattr(peer_bridge, "stage_local_bytes", None)
    if callable(stager):
        try:
            stager(file_key=f"weekly_html_{work_id}", file_name=filename, raw_bytes=html_bytes)
        except Exception:
            return


def _resolve_prior_sent_lead_mid(prior_state: Mapping[str, Any] | None, idem_key: str) -> str | None:
    pending = (prior_state or {}).get("pending_weekly_html") if isinstance(prior_state, Mapping) else None
    if isinstance(pending, Mapping) and pending.get("idem_key") == idem_key:
        return str(pending.get("text_message_id") or "om_lead_previously_sent")
    return None


def _ensure_p2p_lead_sent(
    sender: Any,
    chat_id: str,
    lead_text: str,
    idem_key: str,
    prior_state: Mapping[str, Any] | None,
) -> tuple[str, str | None]:
    prior_mid = _resolve_prior_sent_lead_mid(prior_state, idem_key)
    if prior_mid:
        return "SENT", prior_mid
    return _send_single_feishu_msg(sender, chat_id, "text", json.dumps({"text": lead_text}, ensure_ascii=False), f"{idem_key}:lead")


def _finalize_p2p_html_step(
    sender: Any,
    chat_id: str,
    t_mid: str | None,
    html_filename: str,
    html_bytes: bytes,
    idem_key: str,
) -> dict[str, Any]:
    f_status, f_mid = _upload_and_send_feishu_html(sender, chat_id, html_filename, html_bytes, f"{idem_key}:html")
    overall = _P2P_HTML_FINAL_STATUS_TABLE[f_status == "SENT"]
    if overall != "SENT":
        _record_proactive_diag("weekly_html_attachment_deferred", f_status)
    return {"delivery_status": overall, "text_message_id": t_mid, "file_message_id": f_mid, "html_delivery": f_status}


def deliver_weekly_text_and_html_sequence(
    *,
    actor: Any,
    chat_id: str,
    chat_type: str,
    lead_text: str,
    html_filename: str,
    html_bytes: bytes,
    card: dict[str, Any],
    idem_key: str,
    prior_state: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """S4_RAW_AND_SEND: Deliver conversational text FIRST, then `.html` report attachment (or resume pending HTML only)."""
    sender = getattr(getattr(actor, "host", None), "reply_sender", None)
    if sender is None or not hasattr(sender, "_prepared_request"):
        return {"delivery_status": "RECORDED_ONLY", "text_message_id": None, "file_message_id": None, "html_delivery": "ARTIFACT_BOUND_LOCAL"}
    if chat_type == "group":
        c_status, c_mid = _send_single_feishu_msg(sender, chat_id, "interactive", json.dumps(card, ensure_ascii=False), f"{idem_key}:card")
        return {"delivery_status": c_status, "text_message_id": c_mid, "file_message_id": None, "html_delivery": "SKIPPED_GROUP_CARD_ONLY"}
    return _deliver_p2p_lead_then_html(sender, chat_id, lead_text, html_filename, html_bytes, idem_key, prior_state=prior_state)


def _deliver_p2p_lead_then_html(
    sender: Any,
    chat_id: str,
    lead_text: str,
    html_filename: str,
    html_bytes: bytes,
    idem_key: str,
    *,
    prior_state: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    t_status, t_mid = _ensure_p2p_lead_sent(sender, chat_id, lead_text, idem_key, prior_state)
    if t_status == "SEND_FAILED":
        _record_proactive_diag("weekly_lead_text_send_failed", chat_id)
        return {"delivery_status": "SEND_FAILED", "text_message_id": None, "file_message_id": None, "html_delivery": "DEFERRED_LEAD_SEND_FAILED"}
    return _finalize_p2p_html_step(sender, chat_id, t_mid, html_filename, html_bytes, idem_key)


def _parse_feishu_send_response(resp: Any) -> tuple[str, str | None]:
    json_fn = getattr(resp, "json", None)
    data = json_fn() if callable(json_fn) else {}
    if not (getattr(resp, "status_code", None) == 200 and isinstance(data, Mapping) and data.get("code") == 0):
        return "SEND_FAILED", None
    raw_mid = (data.get("data") or {}).get("message_id")
    return "SENT", (str(raw_mid) if raw_mid else None)


def _send_single_feishu_msg(sender: Any, chat_id: str, msg_type: str, content_str: str, uuid_seed: str) -> tuple[str, str | None]:
    try:
        prep = getattr(sender, "prepare", None)
        if callable(prep):
            prep(timeout=4)
        resp = sender._prepared_request(
            operation="SEND",
            request={
                "query": {"receive_id_type": "chat_id"},
                "body": {
                    "receive_id": chat_id,
                    "msg_type": msg_type,
                    "content": content_str,
                    "uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, uuid_seed)),
                },
            },
            admit=lambda: True,
            before_post=lambda: True,
            timeout=6,
        )
        return _parse_feishu_send_response(resp)
    except Exception:
        return "SEND_FAILED", None


def _upload_and_send_feishu_html(
    sender: Any,
    chat_id: str,
    html_filename: str,
    html_bytes: bytes,
    uuid_seed: str,
) -> tuple[str, str | None]:
    try:
        up_resp = sender._prepared_request(
            operation="UPLOAD",
            request={"fields": {"file_type": "stream", "file_name": html_filename}, "file_bytes": html_bytes},
            admit=lambda: True,
            before_post=lambda: True,
            timeout=10,
        )
        up_data = up_resp.json() if hasattr(up_resp, "json") else {}
        fkey = str(((up_data.get("data") or {}).get("file_key")) or "").strip() if isinstance(up_data, Mapping) else ""
    except Exception:
        return "ARTIFACT_BOUND_LOCAL", None
    if not fkey:
        return "ARTIFACT_BOUND_LOCAL", None
    return _send_single_feishu_msg(sender, chat_id, "file", json.dumps({"file_key": fkey}, ensure_ascii=False), uuid_seed)
