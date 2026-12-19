"""Whip-Spine Impedance & Unified Card Choreography Layer (E04 Shaw / E13 Hohpe / E11 Helland / E01+E07 ACL).

Decouples Feishu's stateless 3s-callback / flat-stream platform inertia from Xuanwu's
stateful Workspace & Tessera core without creating a second state authority (UM02):
1. `CardProtocolRegistry` (`CardKindSpec`): single declarative registry shared 100% across
   P2P and Group chats (`XUANWU_UNIFIED_CHOICE`, `GROUP_TOPIC_DRAWER`, `OVERWATCH_SEAL_CONFIRM`,
   `REGISTERED_FEEDBACK`, `WORKSPACE_CONTROL`), replacing hardcoded `if/elif` chains.
2. `select_substantive_morning_topics`: structural cognitive-substance filter replacing
   brittle `_trivial_greetings` word-sets so 1-turn phatic noise never pollutes Morning Top-4 cards.
3. `settle_lazy_turn_silver_outcome`: zero-timer deterministic turn-transition Silver PostScore
   settlement (`record_implicit_silver_outcome`) connecting natural user continuation / correction
   and HR-03 24h idle close into the Laya dual-score calibration flywheel.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any, Callable

from xcsoa_runtime.evaluation.laya_flywheel.shadow_tap import (
    record_implicit_silver_outcome,
    resolve_flywheel_root,
)
from xcsoa_runtime.tessera.grammar_manifest import get_grammar_section


CardTriggerHandler = Callable[..., Any]

_PUNCT_STRIP_RE = re.compile(r"[\s!！?？。，,、~～.…:：;；\-—_()（）\[\]【】\"'“”‘’]+")

_REAL_USER_INTERACTION_KINDS: frozenset[str] = frozenset({
    "WORK_CREATED",
    "input",
    "SUPPLEMENT_RECEIVED",
    "WORK_REVISION_ADVANCED",
    "runtime_ingress_committed",
    "unified_choice_selected",
})

_MORNING_CLOSED_STATES: frozenset[str] = frozenset({"CLOSED", "STOPPED", "MERGED", "HOLD", "FAILED"})
_MORNING_CLOSE_EVENT_KINDS: frozenset[str] = frozenset({"work_close_pending", "WORK_CLOSED"})


@dataclass(frozen=True)
class CardKindSpec:
    """Declarative contract for one Feishu interactive card family (Group & P2P unified)."""

    kind: str
    handler: CardTriggerHandler
    aliases: tuple[str, ...] = ()
    scope_modes: frozenset[str] = frozenset({"p2p", "group"})
    fallback_title: str = "操作已确认"
    supports_cold_fast_ack: bool = True


class CardProtocolRegistry:
    """Extensible O(1) card protocol registry eliminating host `if/elif` dispatch trees."""

    def __init__(self) -> None:
        self._by_kind: dict[str, CardKindSpec] = {}
        self._default_spec: CardKindSpec | None = None

    def register(self, spec: CardKindSpec, *, is_default: bool = False) -> CardKindSpec:
        if not isinstance(spec, CardKindSpec) or not spec.kind or not callable(spec.handler):
            raise ValueError("CARD_KIND_SPEC_CONTRACT_REQUIRED")
        self._by_kind[spec.kind] = spec
        for alias in spec.aliases:
            if alias:
                self._by_kind[alias] = spec
        if is_default:
            self._default_spec = spec
        return spec

    def resolve(self, action_val: Any) -> CardKindSpec | None:
        if isinstance(action_val, dict):
            raw_kind = str(action_val.get("kind") or "").strip()
            if raw_kind and raw_kind in self._by_kind:
                return self._by_kind[raw_kind]
            stage = str(action_val.get("stage") or "").strip()
            if stage and stage in self._by_kind:
                return self._by_kind[stage]
        return self._default_spec

    def registered_kinds(self) -> tuple[str, ...]:
        return tuple(sorted(self._by_kind.keys()))


GLOBAL_CARD_PROTOCOL_REGISTRY = CardProtocolRegistry()


def register_card_kind(spec: CardKindSpec, *, is_default: bool = False) -> CardKindSpec:
    """Public extension point: register a new P2P/Group card kind with 0 core edits."""
    return GLOBAL_CARD_PROTOCOL_REGISTRY.register(spec, is_default=is_default)


def has_cognitive_substance(work: dict[str, Any]) -> bool:
    """Structural cognitive-substance check for Morning Top-4 navigation slots.

    Eliminates inline hardcoded greeting lists by combining structural multi-turn/tool/output
    signals with the declarative `short_turn_grammar` manifest.
    """
    if not isinstance(work, dict):
        return False
    if work.get("state") in ("CLOSED", "STOPPED", "MERGED", "HOLD", "FAILED"):
        return False
    if work.get("close_state") == "CLOSED" or work.get("stop_ref"):
        return False
    turns = int(work.get("revision", 1) or 1)
    if turns >= 2:
        return True
    if work.get("observations") or work.get("work_memory") or work.get("active_plan_ref"):
        return True
    if int(work.get("tool_calls", 0) or 0) >= 1:
        return True
    inputs = [i for i in (work.get("inputs") or ()) if isinstance(i, dict)]
    if len(inputs) >= 2:
        return True
    if any(bool(i.get("resources") or i.get("resource_refs")) for i in inputs):
        return True
    raw_summary = str(
        work.get("_one_line_summary")
        or work.get("goal")
        or (inputs[-1].get("text") if inputs else "")
        or ""
    ).strip()
    core = _PUNCT_STRIP_RE.sub("", raw_summary).casefold()
    if not core:
        return False
    social_tokens = frozenset(
        str(t).casefold() for t in get_grammar_section("short_turn_grammar").get("social_ack_tokens", ())
    )
    if core in social_tokens:
        return False
    if len(core) <= 3 and not any(ch.isdigit() for ch in core):
        return False
    return True


def _parse_iso_utc_ms(raw_utc: Any) -> int:
    if not isinstance(raw_utc, str) or not raw_utc.strip():
        return 0
    try:
        return int(datetime.fromisoformat(raw_utc.strip().replace("Z", "+00:00")).timestamp() * 1000)
    except ValueError:
        return 0


def _event_matches_excluded_msg(ev: dict[str, Any], exclude_message_id: str) -> bool:
    if not exclude_message_id:
        return False
    if str(ev.get("message_ref") or "") == exclude_message_id:
        return True
    env = ev.get("envelope")
    bindings = env.get("bindings") if isinstance(env, dict) else None
    if isinstance(bindings, list) and bindings:
        return all(isinstance(b, dict) and str(b.get("message_ref") or "") == exclude_message_id for b in bindings)
    return False


def _latest_real_interaction_ms(events: Any, *, exclude_message_id: str = "") -> int:
    """Return latest timestamp among genuine user/foreground interaction events (never 02:00 oneliners)."""
    for ev in reversed(list(events or ())):
        if not isinstance(ev, dict) or ev.get("kind") not in _REAL_USER_INTERACTION_KINDS:
            continue
        if _event_matches_excluded_msg(ev, exclude_message_id):
            continue
        ts_ms = _parse_iso_utc_ms(ev.get("utc_at"))
        if ts_ms > 0:
            return ts_ms
    return 0


def _collect_work_journal_events(controller: Any, wid: str, sem_by_work: dict[str, Any]) -> list[Any]:
    rows = list(sem_by_work.get(wid) or ())
    if rows:
        return rows
    journal = getattr(controller, "journal", None) if controller is not None else None
    borrow = getattr(journal, "_borrow_work_events", None)
    if callable(borrow):
        try:
            return list(borrow(wid) or ())
        except Exception:
            pass
    comm = getattr(journal, "committed_work_events", None)
    if callable(comm):
        try:
            return list(comm(wid) or ())
        except Exception:
            return []
    return []


def _extract_work_timestamp_ms(
    work: dict[str, Any],
    wid: str,
    sem_by_work: dict[str, Any],
    controller: Any = None,
) -> int:
    inps = [i for i in (work.get("inputs") or ()) if isinstance(i, dict)]
    w_ts_ms = max((int(inp.get("create_time_ms") or 0) for inp in inps), default=0)
    if w_ts_ms > 0:
        return w_ts_ms
    if int(work.get("updated_at_ms") or 0) > 0:
        return int(work["updated_at_ms"])
    events = _collect_work_journal_events(controller, wid, sem_by_work)
    return _latest_real_interaction_ms(events)


def is_natural_idle_closed_work(controller: Any, wid: str, w: Any) -> bool:
    """Return True iff `w` was settled purely via natural overnight/idle `IDLE_CLOSE` (never STOPPED/HOLD/FAILED)."""
    hard_blocked = (
        not isinstance(w, dict)
        or bool(w.get("stop_ref"))
        or w.get("state") in ("HOLD", "FAILED", "STOPPED", "MERGED", "CLOSE_PENDING")
        or bool(w.get("_is_unattended_proactive_work") and int(w.get("revision") or 1) <= 1)
    )
    if hard_blocked:
        return False
    bridge = getattr(controller, "work_trace_bridge", None)
    if bridge is not None and getattr(getattr(bridge, "trace", None), "close_pending", lambda _w: False)(wid):
        return False
    close_map = getattr(getattr(getattr(controller, "journal", None), "_work_controls", None), "close", None)
    ctrl = close_map.get(wid) if isinstance(close_map, dict) else None
    return bool(
        (isinstance(ctrl, dict) and ctrl.get("reason") == "IDLE_CLOSE" and not ctrl.get("pending_batches"))
        or w.get("_closed_by_idle_lifecycle")
    )


def _is_hard_closed_in_journal_or_trace(controller: Any, wid: str, sem_by_work: dict[str, Any]) -> bool:
    journal = getattr(controller, "journal", None)
    bridge = getattr(controller, "work_trace_bridge", None)
    closed_wids = getattr(journal, "_closed_work_ids", None)
    is_tr_closed = (wid in closed_wids) if isinstance(closed_wids, set) else bool(bridge is not None and bridge.is_closed(wid))
    is_pending = bool(bridge is not None and getattr(getattr(bridge, "trace", None), "close_pending", lambda _w: False)(wid))
    close_ctrl = getattr(getattr(journal, "_work_controls", None), "close", ())
    if is_tr_closed or is_pending or (wid in close_ctrl):
        return True
    events = _collect_work_journal_events(controller, wid, sem_by_work)
    return any(isinstance(ev, dict) and ev.get("kind") in _MORNING_CLOSE_EVENT_KINDS for ev in events)


def _has_morning_cognitive_substance(controller: Any, wid: str, w: Any) -> bool:
    view = dict(w, state="DONE", close_state="OPEN") if is_natural_idle_closed_work(controller, wid, w) else w
    return has_cognitive_substance(view)


def _is_morning_zombie_or_closed(controller: Any, wid: str, w: Any, sem_by_work: dict[str, Any]) -> bool:
    if is_natural_idle_closed_work(controller, wid, w):
        return False
    if not isinstance(w, dict) or w.get("state") in _MORNING_CLOSED_STATES or (w.get("_is_unattended_proactive_work") and int(w.get("revision") or 1) <= 1):
        return True
    return _is_hard_closed_in_journal_or_trace(controller, wid, sem_by_work)


def _attach_optional_morning_topic_fields(topic_item: dict[str, Any], w: dict[str, Any]) -> None:
    for src_k, dst_k, cap in (
        ("_active_ctx_id", "context_id", 32),
        ("_review_id", "review_id", 64),
        ("_morning_greeting_lead", "morning_greeting_lead", 72),
    ):
        val = w.get(src_k)
        if val:
            topic_item[dst_k] = str(val)[:cap]


def _build_morning_topic_item(wid: str, w: dict[str, Any]) -> dict[str, Any]:
    from xcsoa_runtime.workspace.wire_payload_sanitizer import desensitize_wire_text_for_human_surface
    turns = int(w.get("revision", 1) or 1)
    raw_summary = str(w.get("_full_centroid_summary") or w.get("_one_line_summary") or w.get("goal") or "昨日未完事项").strip()
    clean_summary = desensitize_wire_text_for_human_surface(raw_summary, drop_pure_wire=True)
    topic_item: dict[str, Any] = {
        "work_id": wid,
        "work_revision": turns,
        "one_line_summary": (clean_summary or "昨日未完事项")[:24],
        "turns": turns,
    }
    _attach_optional_morning_topic_fields(topic_item, w)
    return topic_item


def _expand_work_morning_topic_items(wid: str, w: dict[str, Any]) -> list[dict[str, Any]]:
    from xcsoa_runtime.workspace.wire_payload_sanitizer import desensitize_wire_text_for_human_surface
    linked = [x for x in (w.get("_linked_ctx_summaries") or ()) if isinstance(x, dict) and x.get("context_id")]
    if len(linked) < 2:
        return [_build_morning_topic_item(wid, w)]
    lead = str(w.get("_morning_greeting_lead") or "")[:72]
    work_rev = int(w.get("revision", 1) or 1)
    items: list[dict[str, Any]] = []
    for entry in reversed(linked):
        clean_s = desensitize_wire_text_for_human_surface(entry.get("one_line_summary") or "", drop_pure_wire=True)
        if clean_s:
            items.append({
                "work_id": wid,
                "work_revision": work_rev,
                "context_id": str(entry["context_id"]),
                "review_id": str(entry.get("review_id") or ""),
                "one_line_summary": clean_s[:24],
                "turns": int(entry.get("turns") or 1),
                "morning_greeting_lead": lead,
            })
    return items or [_build_morning_topic_item(wid, w)]


def _append_unique_morning_items(
    topics: list[dict[str, Any]],
    seen_titles: set[str],
    candidates: list[dict[str, Any]],
    max_topics: int,
) -> None:
    for item in candidates:
        norm_title = _PUNCT_STRIP_RE.sub("", str(item["one_line_summary"])).casefold()
        if len(topics) < max_topics and norm_title and norm_title not in seen_titles:
            seen_titles.add(norm_title)
            topics.append(item)


def select_substantive_morning_topics(
    controller: Any,
    *,
    day_start_ms: int,
    max_topics: int = 4,
    stale_window_hours: int = 36,
) -> list[dict[str, Any]]:
    """Select up to `max_topics` open or `IDLE_CLOSE`-settled yesterday topics with 1-Work-N-CTX expansion."""
    stale_floor_ms = day_start_ms - stale_window_hours * 3600 * 1000
    sem = getattr(controller.journal, "_semantic", None)
    sem_by_work = (sem.get("by_work") if isinstance(sem, dict) else None) or {}
    topics: list[dict[str, Any]] = []
    seen_titles: set[str] = set()

    for wid, w in reversed(list(controller.works.items())):
        if _is_morning_zombie_or_closed(controller, wid, w, sem_by_work) or not _has_morning_cognitive_substance(controller, wid, w):
            continue
        w_ts_ms = _extract_work_timestamp_ms(w, wid, sem_by_work, controller=controller)
        if w_ts_ms <= 0 or w_ts_ms < stale_floor_ms:
            continue
        _append_unique_morning_items(topics, seen_titles, _expand_work_morning_topic_items(wid, w), max_topics)
        if len(topics) >= max_topics:
            break
    return topics


def cache_laya_stage1_prediction_on_work(work_obj: Any, stage1_decision: Any) -> None:
    """Attach the current revision's Stage-1 Laya shadow predictions onto work_obj for Silver settlement."""
    if not isinstance(work_obj, dict) or stage1_decision is None:
        return
    needs_prob = getattr(stage1_decision, "needs_history_prob", None)
    comp_score = getattr(stage1_decision, "complexity_score", None)
    if needs_prob is None or comp_score is None:
        return
    rev_key = str(int(work_obj.get("revision") or 1))
    work_obj["_laya_stage1_prediction_by_rev"] = {
        rev_key: {
            "needs_history": bool(float(needs_prob) >= 0.5),
            "complexity": max(1, min(3, int(round(float(comp_score))))),
            "needs_history_prob": round(float(needs_prob), 4),
            "complexity_score": round(float(comp_score), 4),
        }
    }


def _collect_turn_exposed_facet_ids_for_rev(work_obj: dict[str, Any], rev_key: str) -> tuple[str, ...]:
    from xcsoa_runtime.tessera.agentloop_injection_state_machine import (
        collect_active_state_machine_facet_ids,
        emitted_turn_facet_ids,
    )
    facets: list[str] = [str(f) for f in (work_obj.get("_frozen_session_facets") or ()) if str(f).strip()]
    emitted_map = work_obj.get("_emitted_turn_rule_ids_by_rev")
    emitted_rules = set(str(r) for r in (emitted_map.get(rev_key) if isinstance(emitted_map, dict) else ()) if str(r).strip())
    emitted_rules.update(str(r) for r in (work_obj.get("_emitted_turn_rule_ids") or ()) if str(r).strip())
    dynamic_fids = list(emitted_turn_facet_ids(emitted_rules)) + list(collect_active_state_machine_facet_ids(work_obj, work=work_obj))
    return tuple(dict.fromkeys([*facets, *dynamic_fids]))


def extract_turn_laya_and_facet_features(
    work_obj: Any,
    cur_rev: int,
) -> tuple[bool | None, int | None, tuple[str, ...]]:
    """Extract (laya_predicted_needs_history, laya_predicted_complexity, prompt_facet_ids) for current revision."""
    if not isinstance(work_obj, dict):
        return None, None, ()
    rev_key = str(int(cur_rev or 1))
    pred_map = work_obj.get("_laya_stage1_prediction_by_rev")
    pred = pred_map.get(rev_key) if isinstance(pred_map, dict) else None
    needs_hist = bool(pred["needs_history"]) if isinstance(pred, dict) and pred.get("needs_history") is not None else None
    complexity = int(pred["complexity"]) if isinstance(pred, dict) and pred.get("complexity") is not None else None
    return needs_hist, complexity, _collect_turn_exposed_facet_ids_for_rev(work_obj, rev_key)


def _pending_silver_sidecar_path(actor: Any, *, flywheel_root: Any = None) -> Path | None:
    root = Path(flywheel_root) if flywheel_root is not None else resolve_flywheel_root()
    if root is None:
        return None
    scope_id = str(getattr(actor, "scope", "") or getattr(actor, "scope_sha256", "") or "default")
    scope_hash = hashlib.sha256(scope_id.encode("utf-8")).hexdigest()[:24]
    return root / "pending_silver_turns" / f"{scope_hash}.json"


def persist_pending_silver_turn_sidecar(
    actor: Any,
    pending: dict[str, Any],
    *,
    flywheel_root: Any = None,
) -> Path | None:
    """Atomically persist staged _pending_silver_turn to a lightweight JSON sidecar (zero SQLite DDL)."""
    eff_root = flywheel_root if flywheel_root is not None else pending.get("flywheel_root")
    target = _pending_silver_sidecar_path(actor, flywheel_root=eff_root)
    if target is None:
        return None
    target.parent.mkdir(parents=True, exist_ok=True)
    serializable = dict(pending)
    serializable["recalled_refs"] = list(pending.get("recalled_refs") or ())
    serializable["consumed_refs"] = list(pending.get("consumed_refs") or ())
    serializable["prompt_facet_ids"] = list(pending.get("prompt_facet_ids") or ())
    serializable["flywheel_root"] = str(eff_root) if eff_root is not None else None
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(serializable, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, target)
    return target


def hydrate_pending_silver_turn_from_sidecar(
    actor: Any,
    *,
    flywheel_root: Any = None,
) -> dict[str, Any] | None:
    """Restore an unsettled _pending_silver_turn across graceful solo restarts without negative mislabeling."""
    existing = getattr(actor, "_pending_silver_turn", None)
    if isinstance(existing, dict):
        return existing
    target = _pending_silver_sidecar_path(actor, flywheel_root=flywheel_root)
    if target is None or not target.is_file():
        return None
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict) or not raw.get("work_id"):
        return None
    restored = dict(raw)
    restored["recalled_refs"] = tuple(str(r) for r in (raw.get("recalled_refs") or ()) if str(r).strip())
    restored["consumed_refs"] = tuple(str(c) for c in (raw.get("consumed_refs") or ()) if str(c).strip())
    restored["prompt_facet_ids"] = tuple(str(f) for f in (raw.get("prompt_facet_ids") or ()) if str(f).strip())
    actor._pending_silver_turn = restored
    return restored


def clear_pending_silver_turn_sidecar(actor: Any, *, flywheel_root: Any = None) -> None:
    """Remove settled sidecar file so a completed turn is never double-settled."""
    target = _pending_silver_sidecar_path(actor, flywheel_root=flywheel_root)
    if target is None:
        return
    try:
        target.unlink(missing_ok=True)
    except OSError:
        return


def flush_service_pending_silver_sidecars(service: Any) -> int:
    """Flush all in-memory _pending_silver_turn entries to sidecar JSON on graceful shutdown (no forced settlement)."""
    if service is None:
        return 0
    actors = list(getattr(service, "_actors", ()) or ()) or [service]
    flushed = 0
    for act in actors:
        pending = getattr(act, "_pending_silver_turn", None)
        if isinstance(pending, dict):
            if persist_pending_silver_turn_sidecar(act, pending) is not None:
                flushed += 1
    return flushed


def remember_pending_silver_turn(
    actor: Any,
    *,
    work_id: str,
    work_revision: int,
    state_text: str,
    recalled_refs: tuple[str, ...] | list[str] = (),
    consumed_refs: tuple[str, ...] | list[str] = (),
    escalated_to_deep: bool = False,
    laya_predicted_needs_history: bool | None = None,
    laya_predicted_complexity: int | None = None,
    prompt_facet_ids: tuple[str, ...] | list[str] = (),
    flywheel_root: Any = None,
    delivered_at_ms: int | None = None,
) -> None:
    """Stage the latest completed turn metadata on the actor and lightweight restart-safe sidecar."""
    pending = {
        "work_id": str(work_id),
        "work_revision": int(work_revision or 1),
        "state_text": str(state_text or "")[:600],
        "recalled_refs": tuple(str(r) for r in recalled_refs if str(r).strip()),
        "consumed_refs": tuple(str(c) for c in consumed_refs if str(c).strip()),
        "escalated_to_deep": bool(escalated_to_deep),
        "laya_predicted_needs_history": laya_predicted_needs_history,
        "laya_predicted_complexity": laya_predicted_complexity,
        "prompt_facet_ids": tuple(str(f) for f in prompt_facet_ids if str(f).strip()),
        "flywheel_root": flywheel_root,
        "delivered_at_ms": delivered_at_ms,
    }
    actor._pending_silver_turn = pending
    persist_pending_silver_turn_sidecar(actor, pending, flywheel_root=flywheel_root)


def is_implicit_correction_text(text: str) -> bool:
    """Declarative grammar-driven detection of immediate user negation/correction on follow-up."""
    if not isinstance(text, str):
        return False
    cleaned = text.strip()
    if not cleaned or len(cleaned) > 96:
        return False
    cues = tuple(get_grammar_section("short_turn_grammar").get("correction_negation_cues", ()))
    return any(str(tok) in cleaned for tok in cues if tok)


def settle_lazy_turn_silver_outcome(
    actor: Any,
    *,
    next_text: str = "",
    had_explicit_correction: bool = False,
    flywheel_root: Any = None,
    recorded_at_ms: int | None = None,
) -> dict[str, Any] | None:
    """Settle the staged previous turn (hydrating restart sidecar if needed) into an implicit Silver PostScore sample."""
    pending = hydrate_pending_silver_turn_from_sidecar(actor, flywheel_root=flywheel_root)
    if not isinstance(pending, dict):
        return None
    actor._pending_silver_turn = None
    had_corr = bool(had_explicit_correction or is_implicit_correction_text(next_text))
    eff_root = flywheel_root if flywheel_root is not None else pending.get("flywheel_root")
    clear_pending_silver_turn_sidecar(actor, flywheel_root=eff_root)
    return record_implicit_silver_outcome(
        work_id=pending["work_id"],
        work_revision=pending["work_revision"],
        state_text=pending["state_text"],
        recalled_refs=pending["recalled_refs"],
        consumed_refs=pending["consumed_refs"],
        escalated_to_deep=pending["escalated_to_deep"],
        had_correction=had_corr,
        laya_predicted_needs_history=pending.get("laya_predicted_needs_history"),
        laya_predicted_complexity=pending.get("laya_predicted_complexity"),
        prompt_facet_ids=pending.get("prompt_facet_ids", ()),
        flywheel_root=eff_root,
        recorded_at_ms=recorded_at_ms,
    )

def is_ambiguous_cross_day_cold_start_utterance(text: str) -> bool:
    """Return True when a cross-day cold-start message is deictic/underspecified/greeting rather than a clear standalone request."""
    from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern
    raw = str(text or "").strip()
    if not raw or len(raw) > 48 or raw.startswith(("/", "{")):
        return False
    core = _PUNCT_STRIP_RE.sub("", raw).casefold()
    if not core:
        return False
    sec = get_grammar_section("short_turn_grammar")
    social = frozenset(str(t).casefold() for t in sec.get("social_ack_tokens", ()))
    if core in social:
        return True
    for pat_key in ("ambiguous_deictic_regex", "cross_day_continuation_cues_regex"):
        try:
            if get_compiled_pattern("short_turn_grammar", pat_key).search(raw):
                return True
        except KeyError:
            continue
    pronouns = tuple(str(p) for p in sec.get("deictic_pronouns", ()))
    has_pronoun = any(p in raw for p in pronouns)
    return bool(has_pronoun and len(core) <= 18)


_DAY_MS: int = 86_400_000


def _in_day_window(ts_ms: int, day_start_ms: int) -> bool:
    return day_start_ms <= int(ts_ms) < (day_start_ms + _DAY_MS)


def _work_has_activity_since(
    controller: Any,
    wid: str,
    w: Any,
    sem_by_work: dict[str, Any],
    *,
    day_start_ms: int,
    exclude_message_id: str,
) -> bool:
    if not isinstance(w, dict):
        return False
    other_inps = [
        i for i in (w.get("inputs") or ())
        if isinstance(i, dict) and not i.get("proactive_host_wake") and str(i.get("message_ref") or "") != exclude_message_id
    ]
    if not other_inps:
        return False
    explicit_ts = [int(i["create_time_ms"]) for i in other_inps if int(i.get("create_time_ms") or 0) > 0]
    if explicit_ts:
        return any(_in_day_window(ts, day_start_ms) for ts in explicit_ts)
    if int(w.get("updated_at_ms") or 0) > 0:
        return _in_day_window(int(w["updated_at_ms"]), day_start_ms)
    events = _collect_work_journal_events(controller, wid, sem_by_work)
    return _in_day_window(_latest_real_interaction_ms(events, exclude_message_id=exclude_message_id), day_start_ms)


def has_scope_activity_today(
    controller: Any,
    *,
    day_start_ms: int,
    exclude_message_id: str = "",
    actor: Any = None,
) -> bool:
    """Return True when the scope already had any genuine user turn or assistant delivery on day_start_ms's calendar day."""
    pending = getattr(actor, "_pending_silver_turn", None) if actor is not None else None
    if isinstance(pending, dict) and _in_day_window(int(pending.get("delivered_at_ms") or 0), day_start_ms):
        return True
    sem = getattr(getattr(controller, "journal", None), "_semantic", None)
    sem_by_work = (sem.get("by_work") if isinstance(sem, dict) else None) or {}
    return any(
        _work_has_activity_since(
            controller, wid, w, sem_by_work, day_start_ms=day_start_ms, exclude_message_id=exclude_message_id
        )
        for wid, w in controller.works.items()
    )


def detect_cross_day_cold_start_guess_topics(
    controller: Any,
    *,
    current_text: str,
    current_message_id: str,
    day_start_ms: int,
    journal_root: Any = None,
    actor: Any = None,
    max_topics: int = 4,
) -> list[dict[str, Any]]:
    """Return candidate historical topics for a cross-day ambiguous P2P opener when no prior turn occurred today."""
    if not is_ambiguous_cross_day_cold_start_utterance(current_text):
        return []
    if has_scope_activity_today(
        controller,
        day_start_ms=day_start_ms,
        exclude_message_id=current_message_id,
        actor=actor,
    ):
        return []
    topics = select_substantive_morning_topics(
        controller,
        day_start_ms=day_start_ms,
        max_topics=max_topics,
        stale_window_hours=168,
    )
    if len(topics) < max_topics and journal_root is not None:
        try:
            from xcsoa_runtime.workspace.highlight_memory_pool import load_recent_highlights
            seen_wids = {str(t.get("work_id")) for t in topics}
            for hl in load_recent_highlights(journal_root, limit=8, high_red_only=True):
                hw = str(hl.get("work_id") or "")
                if hw and hw not in seen_wids and hw in controller.works:
                    seen_wids.add(hw)
                    topics.append({
                        "work_id": hw,
                        "work_revision": int(controller.works[hw].get("revision", 1) or 1),
                        "one_line_summary": str(hl.get("summary") or "近期重点记录")[:20],
                        "turns": int(controller.works[hw].get("revision", 1) or 1),
                    })
                    if len(topics) >= max_topics:
                        break
        except Exception:
            pass
    return topics[:max_topics]
