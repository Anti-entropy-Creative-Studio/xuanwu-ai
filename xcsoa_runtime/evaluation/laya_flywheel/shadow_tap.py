"""Non-blocking, append-only hot-path shadow tap aligning PreScore (Laya) with PostScore (Gold/Silver)."""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import hashlib
import json
import os
import pathlib
import threading
import time
from typing import Any

SHADOW_DECISION_SCHEMA = "LAYA_SHADOW_DECISION_V1"
OUTCOME_EVENT_SCHEMA = "LAYA_OUTCOME_EVENT_V1"

_TAP_LOCK = threading.RLock()


def resolve_flywheel_root(flywheel_root: pathlib.Path | str | None = None) -> pathlib.Path | None:
    if flywheel_root is not None:
        return pathlib.Path(flywheel_root)
    env_root = os.environ.get("XUANWU_LAYA_FLYWHEEL_ROOT", "").strip()
    if env_root:
        return pathlib.Path(env_root)
    return None


def _utc_day(ts_ms: int) -> str:
    return datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%d")


def _append_jsonl_line(target: pathlib.Path, record: dict[str, Any]) -> None:
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
    with _TAP_LOCK:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as wf:
            wf.write(line)


def compute_prob_margin(probs: dict[str, Any] | None) -> float:
    if not isinstance(probs, dict) or not probs:
        return 0.0
    vals = sorted((float(v) for v in probs.values()), reverse=True)
    if len(vals) == 1:
        return round(max(0.0, min(1.0, vals[0])), 4)
    return round(max(0.0, min(1.0, vals[0] - vals[1])), 4)


def record_laya_shadow_decision(
    *,
    stage: str,
    mode: str,
    state_text: str,
    scope_ref: str = "",
    work_id: str = "",
    work_revision: int = 1,
    candidates: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    stage1_summary: dict[str, Any] | None = None,
    abstained: bool = False,
    min_margin: float = 0.0,
    glossary_hits: tuple[str, ...] | list[str] = (),
    prompt_facet_ids: tuple[str, ...] | list[str] = (),
    elapsed_ms: float = 0.0,
    flywheel_root: pathlib.Path | str | None = None,
    recorded_at_ms: int | None = None,
) -> dict[str, Any] | None:
    """Append one PreScore Laya shadow decision record (no-op when flywheel root is unconfigured)."""
    root = resolve_flywheel_root(flywheel_root)
    if root is None:
        return None
    now_ms = int(recorded_at_ms if recorded_at_ms is not None else time.time() * 1000)
    clean_state = " ".join(str(state_text or "").split())[:600]
    event_id = hashlib.sha256(
        f"{stage}:{work_id}:{work_revision}:{scope_ref}:{now_ms}:{clean_state[:120]}".encode("utf-8")
    ).hexdigest()[:24]
    record = {
        "schema": SHADOW_DECISION_SCHEMA,
        "event_id": event_id,
        "recorded_at_ms": now_ms,
        "stage": str(stage),
        "mode": str(mode),
        "scope_ref": str(scope_ref or ""),
        "work_id": str(work_id or ""),
        "work_revision": int(work_revision or 1),
        "state_text": clean_state,
        "candidates": [dict(c) for c in candidates],
        "stage1_summary": dict(stage1_summary) if isinstance(stage1_summary, dict) else None,
        "abstained": bool(abstained),
        "min_margin": round(float(min_margin), 4),
        "glossary_hits": [str(g) for g in glossary_hits if str(g).strip()],
        "prompt_facet_ids": [str(f) for f in prompt_facet_ids if str(f).strip()],
        "elapsed_ms": round(float(elapsed_ms), 3),
    }
    target = root / "shadow_decisions" / f"{_utc_day(now_ms)}.jsonl"
    _append_jsonl_line(target, record)
    return {"status": "RECORDED", "event_id": event_id, "path": str(target)}


def record_postscore_gold_outcome(
    *,
    work_id: str,
    work_revision: int,
    feedback_stage: str,
    feedback_value: str,
    state_text: str,
    bundle_refs: tuple[str, ...] | list[str] = (),
    consumed_refs: tuple[str, ...] | list[str] = (),
    labels: dict[str, str] | None = None,
    prompt_facet_ids: tuple[str, ...] | list[str] = (),
    flywheel_root: pathlib.Path | str | None = None,
    recorded_at_ms: int | None = None,
    feedback_supplement: str | None = None,
) -> dict[str, Any] | None:
    """Append one Gold human PostScore outcome event aligned to `(work_id, work_revision)`."""
    root = resolve_flywheel_root(flywheel_root)
    if root is None:
        return None
    now_ms = int(recorded_at_ms if recorded_at_ms is not None else time.time() * 1000)
    sample_id = hashlib.sha256(
        f"GOLD:{work_id}:{work_revision}:{feedback_stage}:{feedback_value}".encode("utf-8")
    ).hexdigest()[:24]
    record = {
        "schema": OUTCOME_EVENT_SCHEMA,
        "sample_id": sample_id,
        "tier": "GOLD",
        "weight": 1.0,
        "recorded_at_ms": now_ms,
        "work_id": str(work_id),
        "work_revision": int(work_revision or 1),
        "feedback_stage": str(feedback_stage),
        "feedback_value": str(feedback_value),
        "feedback_supplement": (" ".join(str(feedback_supplement).split())[:1000] if isinstance(feedback_supplement, str) and feedback_supplement.strip() else None),
        "state_text": " ".join(str(state_text or "").split())[:600],
        "bundle_refs": [str(b) for b in bundle_refs if str(b).strip()],
        "consumed_refs": [str(c) for c in consumed_refs if str(c).strip()],
        "labels": dict(labels or {}),
        "prompt_facet_ids": [str(f) for f in prompt_facet_ids if str(f).strip()],
        "had_correction": bool(feedback_stage == "OUTCOME" or "没有解决" in str(feedback_value) or "错误" in str(feedback_value)),
        "escalated_to_deep": False,
    }
    target = root / "outcomes" / f"{_utc_day(now_ms)}.jsonl"
    _append_jsonl_line(target, record)
    return {"status": "RECORDED", "sample_id": sample_id, "tier": "GOLD", "path": str(target)}


def record_implicit_silver_outcome(
    *,
    work_id: str,
    work_revision: int,
    state_text: str,
    recalled_refs: tuple[str, ...] | list[str] = (),
    consumed_refs: tuple[str, ...] | list[str] = (),
    escalated_to_deep: bool = False,
    had_correction: bool = False,
    laya_predicted_needs_history: bool | None = None,
    laya_predicted_complexity: int | None = None,
    prompt_facet_ids: tuple[str, ...] | list[str] = (),
    flywheel_root: pathlib.Path | str | None = None,
    recorded_at_ms: int | None = None,
    feedback_supplement: str | None = None,
) -> dict[str, Any] | None:
    """Append one implicit execution-closure Silver outcome comparing recalled vs consumed evidence."""
    root = resolve_flywheel_root(flywheel_root)
    if root is None:
        return None
    now_ms = int(recorded_at_ms if recorded_at_ms is not None else time.time() * 1000)
    recalled = [str(r) for r in recalled_refs if str(r).strip()]
    consumed_set = {str(c) for c in consumed_refs if str(c).strip()}
    positive_refs = [r for r in recalled if r in consumed_set and not had_correction]
    noise_refs = [r for r in recalled if r not in consumed_set and not had_correction]
    under_routed = bool(
        (escalated_to_deep or had_correction)
        and (
            laya_predicted_needs_history is False
            or (laya_predicted_complexity is not None and int(laya_predicted_complexity) <= 1)
        )
    )
    if under_routed:
        signal_kind = "implicit_under_routed_hard_negative"
        weight = 0.7
        labels = {
            "relation_kind": "continues",
            "utility_rubric": "2",
            "evidence_grounded": "true",
            "route_intent": "current_plus_history_compare",
            "complexity_level": "3",
            "needs_history": "true",
        }
    elif positive_refs:
        signal_kind = "implicit_used_ok"
        weight = 0.55
        labels = {
            "relation_kind": "references",
            "utility_rubric": "3",
            "evidence_grounded": "true",
            "route_intent": "history_recovery_only",
            "complexity_level": "2",
            "needs_history": "true",
        }
    elif noise_refs and not consumed_set:
        signal_kind = "implicit_unused_noise"
        weight = 0.45
        labels = {
            "relation_kind": "unrelated",
            "utility_rubric": "0",
            "evidence_grounded": "false",
            "route_intent": "current_material_only",
            "complexity_level": "1",
            "needs_history": "false",
        }
    else:
        signal_kind = "implicit_neutral"
        weight = 0.4
        labels = {
            "relation_kind": "references",
            "utility_rubric": "2",
            "evidence_grounded": "true",
            "route_intent": "current_material_only",
            "complexity_level": "1",
            "needs_history": "false",
        }

    sample_id = hashlib.sha256(
        f"SILVER:{work_id}:{work_revision}:{signal_kind}:{','.join(sorted(consumed_set))}".encode("utf-8")
    ).hexdigest()[:24]
    record = {
        "schema": OUTCOME_EVENT_SCHEMA,
        "sample_id": sample_id,
        "tier": "SILVER",
        "weight": weight,
        "signal_kind": signal_kind,
        "recorded_at_ms": now_ms,
        "work_id": str(work_id),
        "work_revision": int(work_revision or 1),
        "state_text": " ".join(str(state_text or "").split())[:600],
        "recalled_refs": recalled,
        "consumed_refs": sorted(consumed_set),
        "positive_refs": positive_refs,
        "noise_refs": noise_refs,
        "under_routed": under_routed,
        "had_correction": bool(had_correction),
        "escalated_to_deep": bool(escalated_to_deep),
        "laya_predicted_needs_history": laya_predicted_needs_history,
        "laya_predicted_complexity": laya_predicted_complexity,
        "labels": labels,
        "prompt_facet_ids": [str(f) for f in prompt_facet_ids if str(f).strip()],
    }
    target = root / "outcomes" / f"{_utc_day(now_ms)}.jsonl"
    _append_jsonl_line(target, record)
    return {"status": "RECORDED", "sample_id": sample_id, "tier": "SILVER", "signal_kind": signal_kind, "path": str(target)}


DREAM_TRAJECTORY_SCHEMA = "XUANWU_DREAM_TOOL_TRAJECTORY_V1"
DREAM_TRAJECTORY_FILENAME = "dream_tool_trajectories.jsonl"
DREAM_VERIFICATION_WINDOW_MS = 180_000


def compute_cue_signature(intent_cluster: str, grammar_slots: list[str] | tuple[str, ...] = ()) -> str:
    """Privacy-safe deterministic signature of intent cluster + grammar slots (0 raw prose)."""
    slots = ",".join(sorted(str(s).strip().lower() for s in grammar_slots if str(s).strip()))
    raw = f"{str(intent_cluster or 'general').strip().lower()}|{slots}"
    return "cue_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _extract_arg_skeleton_keys(arguments: Any) -> list[str]:
    if isinstance(arguments, dict):
        return sorted(str(k) for k in arguments.keys())[:16]
    return []


def _quantize_vec_768(vec: Any) -> list[float]:
    if not isinstance(vec, (list, tuple)) or len(vec) < 4:
        return []
    return [round(float(x), 4) for x in vec]


def _extract_durable_target_bridge_refs(steps: list[dict[str, Any]], consumed_set: set[str]) -> list[str]:
    anchors: list[str] = []
    for step in steps:
        if not isinstance(step, Mapping) or not step.get("fact_actually_used"):
            continue
        _collect_step_target_anchors(step, consumed_set, anchors)
    return list(dict.fromkeys(anchors))[:16]


def _collect_step_target_anchors(step: Mapping[str, Any], consumed_set: set[str], out: list[str]) -> None:
    for plate in step.get("bridge_nameplates") or ():
        if not isinstance(plate, Mapping):
            continue
        hid = str(plate.get("handle") or "").strip()
        if hid and consumed_set and hid not in consumed_set:
            continue
        cref = str(plate.get("continuity_ref") or "").strip()
        title = str(plate.get("title") or "").strip()
        if cref:
            out.append(cref)
        if title and title != hid:
            out.append(f"TITLE:{title[:48]}")
        if not cref and hid:
            out.append(hid)


def _sanitize_bridge_handle_metadata(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    hid = str(item.get("handle") or item.get("ref") or "").strip()
    if not hid:
        return None
    return {
        "handle": hid[:32],
        "kind": str(item.get("kind") or "BRIDGE")[:32],
        "title": str(item.get("title") or hid)[:64],
        "continuity_ref": str(item.get("continuity_ref") or "")[:32],
    }


def _resolve_verified_outcome_and_dpo(
    steps: list[dict[str, Any]],
    *,
    outbound_sent_ok: bool,
    user_corrected_within_180s: bool,
) -> tuple[str, dict[str, Any] | None]:
    if user_corrected_within_180s:
        return "USER_CORRECTED_NEGATIVE", None
    used_steps = [s for s in steps if s.get("fact_actually_used") is True]
    if not outbound_sent_ok or not used_steps:
        return "UNVERIFIED_OR_UNUSED", None
    wall_steps = [s for s in steps if s.get("yield_grade") == "EMPTY_WALL"]
    if wall_steps:
        dpo_pair = {
            "rejected_step": {"step_index": wall_steps[0].get("step_index", 0), "tool_name": wall_steps[0].get("tool_name", ""), "arg_skeleton_keys": wall_steps[0].get("arg_skeleton_keys", []), "wall_hit_reason": wall_steps[0].get("wall_hit_reason", "")},
            "chosen_step": {"step_index": used_steps[-1].get("step_index", 0), "tool_name": used_steps[-1].get("tool_name", ""), "arg_skeleton_keys": used_steps[-1].get("arg_skeleton_keys", []), "consumed_refs": used_steps[-1].get("consumed_refs", [])},
        }
        return "WALL_REROUTE_DPO_PAIR", dpo_pair
    return "VERIFIED_POSITIVE", None


def _annotate_step_usage(step: dict[str, Any], consumed_set: set[str]) -> dict[str, Any]:
    exposed = [str(r) for r in (step.get("exposed_refs") or ()) if str(r).strip()]
    matched = [r for r in exposed if r in consumed_set]
    return dict(step, fact_exposed=bool(exposed), fact_actually_used=bool(matched), consumed_refs=matched)


class DreamTrajectoryTap:
    """Non-blocking, privacy-desensitized nine-fact single-step tool trajectory & DPO collector (`elif == 0`)."""

    def __init__(self, data_root: pathlib.Path | str) -> None:
        self.data_root = pathlib.Path(data_root)
        self.target_path = self.data_root / "ShadowSFT" / DREAM_TRAJECTORY_FILENAME

    def record_step(
        self,
        *,
        scope_id: str,
        work_id: str,
        work_revision: int,
        cue_signature: str,
        chat_type: str,
        model_role: str,
        step_index: int,
        tool_name: str,
        arguments: Any = None,
        yield_grade: str = "HIGH_YIELD",
        wall_hit_reason: str = "",
        step_elapsed_ms: float = 0.0,
        prefix_cache_anchor_hit: bool = False,
        exposed_refs: list[str] | tuple[str, ...] = (),
        bridge_nameplates: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        ts = int(now_ms if now_ms is not None else time.time() * 1000)
        refs = [str(r).strip() for r in exposed_refs if str(r).strip()][:16]
        plates = [p for raw in bridge_nameplates if (p := _sanitize_bridge_handle_metadata(raw)) is not None][:6]
        rec = {
            "schema": DREAM_TRAJECTORY_SCHEMA,
            "event_kind": "STEP",
            "recorded_at_ms": ts,
            "scope_id": str(scope_id or ""),
            "work_id": str(work_id or ""),
            "work_revision": int(work_revision or 1),
            "cue_signature": str(cue_signature or ""),
            "chat_type": "group" if str(chat_type or "p2p").lower() == "group" else "p2p",
            "model_role": str(model_role or "FAST"),
            "step_index": int(step_index),
            "tool_name": str(tool_name or ""),
            "arg_skeleton_keys": _extract_arg_skeleton_keys(arguments),
            "yield_grade": str(yield_grade or "PARTIAL"),
            "wall_hit_reason": str(wall_hit_reason or "")[:96],
            "step_elapsed_ms": round(float(step_elapsed_ms), 3),
            "prefix_cache_anchor_hit": bool(prefix_cache_anchor_hit),
            "exposed_refs": refs,
            "bridge_nameplates": plates,
            "fact_exposed": bool(refs),
            "fact_actually_used": False,
            "fact_verified_outcome": "PENDING_SETTLEMENT",
        }
        try:
            _append_jsonl_line(self.target_path, rec)
        except Exception:
            pass
        return rec

    def settle_turn(
        self,
        *,
        scope_id: str,
        work_id: str,
        work_revision: int,
        cue_signature: str,
        chat_type: str,
        steps: list[dict[str, Any]],
        final_consumed_refs: list[str] | tuple[str, ...],
        outbound_sent_ok: bool,
        user_corrected_within_180s: bool = False,
        query_vec_768: list[float] | tuple[float, ...] | None = None,
        intent_label_hint: str = "",
        origin_work_id: str = "",
        parent_work_id: str = "",
        active_ctx_id: str = "",
        prompt_facet_ids: list[str] | tuple[str, ...] = (),
        hinge_transitions: list[str] | tuple[str, ...] = (),
        avoided_wall_channels: list[str] | tuple[str, ...] = (),
        triage_optimizations: list[str] | tuple[str, ...] = (),
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        ts = int(now_ms if now_ms is not None else time.time() * 1000)
        consumed_set = {str(r).strip() for r in final_consumed_refs if str(r).strip()}
        annotated = [_annotate_step_usage(dict(s), consumed_set) for s in steps]
        outcome, dpo_pair = _resolve_verified_outcome_and_dpo(
            annotated, outbound_sent_ok=outbound_sent_ok, user_corrected_within_180s=user_corrected_within_180s,
        )
        qvec = _quantize_vec_768(query_vec_768)
        target_bridges = _extract_durable_target_bridge_refs(annotated, consumed_set)
        settled = {
            "schema": DREAM_TRAJECTORY_SCHEMA,
            "event_kind": "TURN_SETTLEMENT",
            "recorded_at_ms": ts,
            "scope_id": str(scope_id or ""),
            "work_id": str(work_id or ""),
            "work_revision": int(work_revision or 1),
            "origin_work_id": str(origin_work_id or work_id or ""),
            "parent_work_id": str(parent_work_id or ""),
            "active_ctx_id": str(active_ctx_id or "CTX1"),
            "cue_signature": str(cue_signature or ""),
            "intent_label_hint": str(intent_label_hint or "")[:48],
            "chat_type": "group" if str(chat_type or "p2p").lower() == "group" else "p2p",
            "fact_exposed": any(s["fact_exposed"] for s in annotated),
            "fact_actually_used": any(s["fact_actually_used"] for s in annotated),
            "fact_verified_outcome": outcome,
            "outbound_sent_ok": bool(outbound_sent_ok),
            "user_corrected_within_180s": bool(user_corrected_within_180s),
            "consumed_refs": sorted(consumed_set),
            "target_bridge_refs": target_bridges,
            "prompt_facet_ids": sorted({str(f).strip() for f in (prompt_facet_ids or ()) if str(f).strip()})[:24],
            "hinge_transitions": list(dict.fromkeys(str(h).strip() for h in (hinge_transitions or ()) if str(h).strip()))[:8],
            "avoided_wall_channels": sorted({str(c).strip() for c in (avoided_wall_channels or ()) if str(c).strip()})[:8],
            "triage_optimizations": list(dict.fromkeys(str(t).strip() for t in (triage_optimizations or ()) if str(t).strip()))[:16],
            "step_count": len(annotated),
            "query_vec_768": qvec,
            "steps": annotated,
            "dpo_pair": dpo_pair,
        }
        try:
            _append_jsonl_line(self.target_path, settled)
        except Exception:
            pass
        return settled

    def load_settlements(self, *, scope_id: str | None = None, cue_signature: str | None = None) -> list[dict[str, Any]]:
        if not self.target_path.is_file():
            return []
        rows: list[dict[str, Any]] = []
        for raw in self.target_path.read_text(encoding="utf-8", errors="replace").splitlines():
            rec = _parse_settlement_line(raw, scope_id=scope_id, cue_signature=cue_signature)
            if rec is not None:
                rows.append(rec)
        return rows


def _parse_settlement_line(raw: str, *, scope_id: str | None, cue_signature: str | None) -> dict[str, Any] | None:
    s = raw.strip()
    if not s:
        return None
    try:
        rec = json.loads(s)
    except Exception:
        return None
    if not isinstance(rec, dict) or rec.get("event_kind") != "TURN_SETTLEMENT":
        return None
    if scope_id and rec.get("scope_id") != scope_id:
        return None
    if cue_signature and rec.get("cue_signature") != cue_signature:
        return None
    return rec


_EMPTY_WALL_STATUSES = frozenset({"NO_MATCH", "NOT_FOUND", "EMPTY", "UNAVAILABLE", "PERMISSION_DENIED"})
_CORRECTION_WINDOW_MS = 180_000


def resolve_dream_trajectory_root(binding_or_controller: Any = None, *, bundle: Mapping[str, Any] | None = None) -> pathlib.Path | None:
    """Resolve canonical `<data_root>` for `ShadowSFT/dream_tool_trajectories.jsonl` (`elif == 0`, <=4 ifs)."""
    if isinstance(bundle, Mapping) and bundle.get("dream_trajectory_root"):
        return pathlib.Path(str(bundle["dream_trajectory_root"]))
    fw_root = resolve_flywheel_root()
    if fw_root is not None:
        return fw_root
    if isinstance(bundle, Mapping) and bundle.get("vault_root"):
        return pathlib.Path(str(bundle["vault_root"]))
    return _fallback_journal_parent_root(binding_or_controller)


def _fallback_journal_parent_root(binding_or_controller: Any) -> pathlib.Path | None:
    rt = getattr(binding_or_controller, "runtime", binding_or_controller)
    srcs = getattr(rt, "sources", None)
    b = getattr(srcs, "_v1034_bundle", None)
    if isinstance(b, Mapping) and b.get("vault_root"):
        return pathlib.Path(str(b["vault_root"]))
    ctrl = getattr(rt, "controller", rt)
    jroot = getattr(getattr(ctrl, "journal", None), "root", None)
    return pathlib.Path(jroot).parent if jroot is not None else None


def _extract_observation_refs_and_plates(ob: Mapping[str, Any]) -> tuple[list[str], list[dict[str, Any]], str, str]:
    res = ob.get("result") if isinstance(ob.get("result"), Mapping) else {}
    status = str(res.get("status") or "").upper()
    obs_ref = str(ob.get("observation_ref") or "").strip()
    refs: list[str] = [obs_ref] if obs_ref else []
    plates: list[dict[str, Any]] = []
    _collect_result_items_as_plates(res, refs, plates)
    is_empty = (status in _EMPTY_WALL_STATUSES) or (not plates and status not in ("FOUND", "PARTIAL", "OK", "DONE", ""))
    grade = "EMPTY_WALL" if is_empty else ("HIGH_YIELD" if status == "FOUND" else "PARTIAL")
    reason = str(res.get("reason") or status or "") if is_empty else ""
    return list(dict.fromkeys(refs))[:16], plates[:6], grade, reason


def _collect_result_items_as_plates(res: Mapping[str, Any], refs: list[str], plates: list[dict[str, Any]]) -> None:
    rows = list(res.get("items") or ()) + list(res.get("documents") or ()) + list(res.get("passages") or ())
    for item in rows[:6]:
        if not isinstance(item, Mapping):
            continue
        hid = str(item.get("handle") or item.get("artifact_id") or item.get("bundle_id") or item.get("context_id") or item.get("source_ref") or "").strip()
        if not hid:
            continue
        refs.append(hid)
        plates.append({
            "handle": hid,
            "kind": str(item.get("kind") or item.get("lane") or "BRIDGE"),
            "title": str(item.get("filename") or item.get("title") or item.get("summary") or hid)[:64],
            "continuity_ref": str(item.get("continuity_ref") or ""),
        })


def _resolve_consumed_refs_for_turn(work_obj: Mapping[str, Any], result: Mapping[str, Any] | None, recorded_steps: list[dict[str, Any]]) -> list[str]:
    vis = (result.get("accepted_visible_result") if isinstance(result, Mapping) else None) or {}
    explicit = list(vis.get("observation_refs") or work_obj.get("consumed_observation_refs") or ())
    if explicit:
        return _expand_consumed_with_matched_step_handles(explicit, recorded_steps)
    inferred: list[str] = []
    for st in recorded_steps:
        if st.get("yield_grade") != "EMPTY_WALL":
            inferred.extend(st.get("exposed_refs") or ())
    return list(dict.fromkeys(str(r) for r in inferred if str(r).strip()))


def _expand_consumed_with_matched_step_handles(explicit: list[Any], recorded_steps: list[dict[str, Any]]) -> list[str]:
    out = [str(r).strip() for r in explicit if str(r).strip()]
    out_set = set(out)
    for st in recorded_steps:
        exposed = list(st.get("exposed_refs") or ())
        if st.get("yield_grade") != "EMPTY_WALL" and (out_set & set(exposed)):
            out.extend(exposed)
    return list(dict.fromkeys(out))


def _extract_desensitized_intent_hint(work_obj: Mapping[str, Any], obs: list[Mapping[str, Any]], steps: list[dict[str, Any]]) -> str:
    explicit = str(work_obj.get("_habit_target_label") or "").strip()
    if explicit:
        return explicit[:48]
    for ob in reversed(obs):
        args = ob.get("arguments") if isinstance(ob.get("arguments"), Mapping) else {}
        q = str(args.get("query") or "").strip()
        if q:
            return q[:48]
    for st in reversed(steps):
        plates = st.get("bridge_nameplates") or ()
        if plates and isinstance(plates[0], Mapping) and plates[0].get("title"):
            return str(plates[0]["title"])[:48]
    return str(work_obj.get("_cue_intent_cluster") or "")[:48]


def _extract_turn_lineage_and_hinge_telemetry(
    work_obj: Mapping[str, Any],
    work_id: str,
    cur_rev: int,
    obs: list[Mapping[str, Any]],
    steps: list[dict[str, Any]],
) -> dict[str, Any]:
    meta = work_obj.get("_lineage_spine_meta") if isinstance(work_obj.get("_lineage_spine_meta"), Mapping) else {}
    origin_wid = str(meta.get("origin_work_id") or work_obj.get("_origin_work_id") or work_obj.get("_l3_origin_work_id") or work_obj.get("parent_work_id") or work_id)
    parent_wid = str(meta.get("parent_work_id") or work_obj.get("parent_work_id") or work_obj.get("derived_from_work_id") or "")
    active_ctx = str(meta.get("active_ctx_id") or work_obj.get("_active_ctx_id") or "CTX1")
    dead_chans = _extract_dead_channels_for_rev(work_obj, cur_rev)
    transitions = _collect_turn_hinge_transitions(work_obj, obs, steps, dead_chans, parent_wid, origin_wid, work_id)
    facets = _extract_turn_exposed_facets_safe(work_obj, cur_rev)
    opt_by_rev = work_obj.get("_triage_optimizations_by_rev") if isinstance(work_obj.get("_triage_optimizations_by_rev"), Mapping) else {}
    triage_opts = [str(x).strip() for x in (opt_by_rev.get(str(int(cur_rev or 1))) or ()) if str(x).strip()][:16]
    return {
        "origin_work_id": origin_wid,
        "parent_work_id": parent_wid,
        "active_ctx_id": active_ctx,
        "prompt_facet_ids": facets,
        "hinge_transitions": transitions,
        "avoided_wall_channels": dead_chans,
        "triage_optimizations": triage_opts,
    }


def _extract_dead_channels_for_rev(work_obj: Mapping[str, Any], cur_rev: int) -> list[str]:
    by_rev = work_obj.get("_recall_probe_ledger_by_rev")
    ledger = by_rev.get(str(int(cur_rev or 1))) if isinstance(by_rev, Mapping) else None
    if not isinstance(ledger, Mapping):
        return []
    dead = {str(c).strip() for c in (ledger.get("global_dead_channels") or ()) if str(c).strip()}
    for chans in (ledger.get("dead_by_qfp") or {}).values():
        dead.update(str(c).strip() for c in (chans or ()) if str(c).strip())
    return sorted(dead)


def _collect_turn_hinge_transitions(
    work_obj: Mapping[str, Any],
    obs: list[Mapping[str, Any]],
    steps: list[dict[str, Any]],
    dead_chans: list[str],
    parent_wid: str,
    origin_wid: str,
    work_id: str,
) -> list[str]:
    checks = (
        ("STEP0_PREFETCH", bool(work_obj.get("_step0_prefetched_bridge_badges") or work_obj.get("_step0_match_channel"))),
        ("WALL_REROUTE", bool(dead_chans) or any(s.get("yield_grade") == "EMPTY_WALL" for s in steps)),
        ("HINGE_FOLD", any(bool(ob.get("_hinge_folded")) for ob in obs)),
        ("LINEAGE_SPINE", bool(parent_wid or (origin_wid and origin_wid != work_id) or work_obj.get("context_handoff"))),
    )
    return [tag for tag, active in checks if active]


def _extract_turn_exposed_facets_safe(work_obj: Mapping[str, Any], cur_rev: int) -> list[str]:
    try:
        from xcsoa_runtime.channels.feishu.impedance_choreographer import extract_turn_laya_and_facet_features
        _, _, facets = extract_turn_laya_and_facet_features(dict(work_obj), cur_rev)
        return list(facets)
    except Exception:
        return [str(f) for f in (work_obj.get("_frozen_session_facets") or ()) if str(f).strip()]


def record_and_settle_work_dream_trajectory(
    *,
    data_root: pathlib.Path | str,
    scope_id: str,
    work_id: str,
    work_obj: dict[str, Any],
    chat_type: str,
    model_role: str = "FAST",
    result: Mapping[str, Any] | None = None,
    outbound_sent_ok: bool = True,
    now_ms: int | None = None,
) -> dict[str, Any] | None:
    """Record real tool observations from `work_obj` into `DreamTrajectoryTap` and settle turn (`elif == 0`)."""
    cur_rev = int(work_obj.get("revision") or 1)
    if work_obj.get("_dream_recorded_rev") == cur_rev:
        return None
    obs = [o for o in (work_obj.get("observations") or ()) if isinstance(o, Mapping)]
    if not obs:
        return None
    tap = DreamTrajectoryTap(data_root)
    cue_sig = str(work_obj.get("_cue_signature") or compute_cue_signature("general", [chat_type]))
    ts = int(now_ms if now_ms is not None else time.time() * 1000)
    steps = _emit_observation_steps(tap, obs, scope_id=scope_id, work_id=work_id, work_revision=cur_rev, cue_signature=cue_sig, chat_type=chat_type, model_role=model_role, now_ms=ts)
    consumed = _resolve_consumed_refs_for_turn(work_obj, result, steps)
    qvec = _quantize_vec_768(work_obj.get("_turn_query_vec_768"))
    intent_hint = _extract_desensitized_intent_hint(work_obj, obs, steps)
    tele = _extract_turn_lineage_and_hinge_telemetry(work_obj, work_id, cur_rev, obs, steps)
    settled = tap.settle_turn(
        scope_id=scope_id, work_id=work_id, work_revision=cur_rev, cue_signature=cue_sig,
        chat_type=chat_type, steps=steps, final_consumed_refs=consumed,
        outbound_sent_ok=outbound_sent_ok, user_corrected_within_180s=False,
        query_vec_768=qvec, intent_label_hint=intent_hint,
        origin_work_id=tele["origin_work_id"], parent_work_id=tele["parent_work_id"],
        active_ctx_id=tele["active_ctx_id"], prompt_facet_ids=tele["prompt_facet_ids"],
        hinge_transitions=tele["hinge_transitions"], avoided_wall_channels=tele["avoided_wall_channels"],
        triage_optimizations=tele["triage_optimizations"],
        now_ms=ts,
    )
    work_obj["_dream_recorded_rev"] = cur_rev
    work_obj["_pending_dream_turn_meta"] = {
        "data_root": str(data_root), "scope_id": scope_id, "work_id": work_id, "work_revision": cur_rev,
        "cue_signature": cue_sig, "chat_type": chat_type, "steps": steps, "consumed_refs": consumed,
        "query_vec_768": qvec, "intent_label_hint": intent_hint, "delivered_at_ms": ts, **tele,
    }
    return settled


def _emit_observation_steps(
    tap: DreamTrajectoryTap,
    obs: list[Mapping[str, Any]],
    *,
    scope_id: str,
    work_id: str,
    work_revision: int,
    cue_signature: str,
    chat_type: str,
    model_role: str,
    now_ms: int,
) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    for idx, ob in enumerate(obs, 1):
        refs, plates, grade, reason = _extract_observation_refs_and_plates(ob)
        steps.append(
            tap.record_step(
                scope_id=scope_id, work_id=work_id, work_revision=work_revision,
                cue_signature=cue_signature, chat_type=chat_type, model_role=model_role,
                step_index=idx, tool_name=str(ob.get("tool_ref") or ob.get("tool_name") or "tool"),
                arguments=ob.get("arguments"), yield_grade=grade, wall_hit_reason=reason,
                step_elapsed_ms=float(ob.get("elapsed_ms") or 0.0),
                prefix_cache_anchor_hit=bool(ob.get("prefix_cache_anchor_hit")),
                exposed_refs=refs, bridge_nameplates=plates, now_ms=now_ms,
            )
        )
    return steps


def reverse_pending_dream_turn_on_correction(
    pending_meta: Mapping[str, Any] | None,
    *,
    had_correction: bool,
    now_ms: int | None = None,
) -> dict[str, Any] | None:
    """Append `USER_CORRECTED_NEGATIVE` reversal when user corrects the prior turn within 180s (E12-C0074)."""
    if not had_correction or not isinstance(pending_meta, Mapping) or not pending_meta.get("data_root"):
        return None
    ts = int(now_ms if now_ms is not None else time.time() * 1000)
    delivered = int(pending_meta.get("delivered_at_ms") or 0)
    if delivered > 0 and (ts - delivered) > _CORRECTION_WINDOW_MS:
        return None
    tap = DreamTrajectoryTap(str(pending_meta["data_root"]))
    return tap.settle_turn(
        scope_id=str(pending_meta.get("scope_id") or ""),
        work_id=str(pending_meta.get("work_id") or ""),
        work_revision=int(pending_meta.get("work_revision") or 1),
        cue_signature=str(pending_meta.get("cue_signature") or ""),
        chat_type=str(pending_meta.get("chat_type") or "p2p"),
        steps=list(pending_meta.get("steps") or ()),
        final_consumed_refs=list(pending_meta.get("consumed_refs") or ()),
        outbound_sent_ok=True,
        user_corrected_within_180s=True,
        query_vec_768=pending_meta.get("query_vec_768"),
        intent_label_hint=str(pending_meta.get("intent_label_hint") or ""),
        origin_work_id=str(pending_meta.get("origin_work_id") or ""),
        parent_work_id=str(pending_meta.get("parent_work_id") or ""),
        active_ctx_id=str(pending_meta.get("active_ctx_id") or "CTX1"),
        prompt_facet_ids=list(pending_meta.get("prompt_facet_ids") or ()),
        hinge_transitions=list(pending_meta.get("hinge_transitions") or ()),
        avoided_wall_channels=list(pending_meta.get("avoided_wall_channels") or ()),
        triage_optimizations=list(pending_meta.get("triage_optimizations") or ()),
        now_ms=ts,
    )
