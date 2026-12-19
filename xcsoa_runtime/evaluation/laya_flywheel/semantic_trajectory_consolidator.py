"""v1.0.42.1 WIRE-42.1-3: 02:00 Quiet-Window Dual-Score (PreScore x PostScore) Semantic Trajectory & Habit Consolidator.

Reuses existing 02:00 quiet-window lifecycle & Laya flywheel ETL (UM08, zero new timers):
- Step A: Join `shadow_decisions` (PreScore) x `outcomes` (PostScore) x `dream_tool_trajectories` on `(work_id, work_revision)`,
  excluding 180s-corrected / negative turns and exporting `disagreement` (1.5x) + `WALL_REROUTE_DPO_PAIR` to
  `<flywheel_root>/exports/office_tool_dpo_pairs.jsonl`.
- Step B: `:1234` 768d cosine (`>= 0.86` direct merge) + grey-zone (`0.76..0.86`) `LayaDecisionPort` (`PRESCORE_PAIR_QUESTIONS`)
  tie-breaker + endpoint bridge anti-cross-talk hard lock (`n>=2` & disjoint `target_bridge_refs` -> mandatory split + sibling link).
- Step C: Optional `:8000` `FAST` nighttime distillation (`<= 96 tokens`) with immediate foreground-busy yield guard.
- Step D: Atomic write of `<flywheel_root>/exports/semantic_cue_clusters_v1.json` and synonym-merged `habit_cadence.json`.

Strict R03 AST guarantees: ZERO `elif`, every function `If + IfExp + Match <= 6`, ZERO hardcoded business regexes.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import json
import math
import os
import pathlib
import re
import tempfile
import time
from typing import Any, Callable, Iterable, Mapping

from xcsoa_runtime.context.derived.laya_decision_port import PRESCORE_PAIR_QUESTIONS
from xcsoa_runtime.evaluation.laya_flywheel.shadow_tap import DREAM_TRAJECTORY_FILENAME
from xcsoa_runtime.workspace.habit_cadence_engine import (
    HABIT_CADENCE_FILENAME,
    HabitCadenceEngine,
    _compute_pattern_scores,
    update_running_centroid_768,
)

SEMANTIC_CUE_CLUSTERS_SCHEMA = "XUANWU_SEMANTIC_CUE_CLUSTERS_V1"
SEMANTIC_CUE_CLUSTERS_FILENAME = "semantic_cue_clusters_v1.json"
OFFICE_TOOL_DPO_SCHEMA = "XUANWU_OFFICE_TOOL_DPO_PAIR_V1"
OFFICE_TOOL_DPO_FILENAME = "office_tool_dpo_pairs.jsonl"
DRAWER_VECTOR_PRIORS_SCHEMA = "XUANWU_DRAWER_VECTOR_PRIORS_V1"
DRAWER_VECTOR_PRIORS_FILENAME = "drawer_vector_priors_v1.json"
LAYA_CLUSTER_CALIBRATION_GATES_SCHEMA = "XUANWU_LAYA_CLUSTER_CALIBRATION_GATES_V1"
LAYA_CLUSTER_CALIBRATION_GATES_FILENAME = "laya_cluster_calibration_gates_v1.json"
SILENT_STONE_PROMPT_CANDIDATES_DIR = "silent_stone_prompt_candidates"
FROZEN_CORE_PERSONA_FACET_ID = "00_core_persona_and_output_v2"

_TOOL_PREFIX_TO_DRAWER: dict[str, str] = {
    "doc.": "DOC_READER",
    "mount-native": "DOC_READER",
    "read-native": "DOC_READER",
    "search-native": "DOC_READER",
    "knowledge.": "KNOWLEDGE_BASE",
    "search-file-knowledge": "KNOWLEDGE_BASE",
    "export.": "OFFICE_EXPORT",
    "file.redeliver": "OFFICE_EXPORT",
    "sandbox.": "PYTHON_SANDBOX",
    "run-current-source": "PYTHON_SANDBOX",
    "dashboard.": "STUDIO_DASHBOARD",
    "read-registered-dashboard": "STUDIO_DASHBOARD",
    "tutor.": "TUTOR",
    "plan.": "TASK_PLANNING",
    "card.": "TASK_PLANNING",
    "memory.": "PERSONAL_MEMORY",
}

DIRECT_MERGE_COSINE = 0.86
GREY_ZONE_MIN_COSINE = 0.76
SIBLING_LINK_MIN_COSINE = 0.78
HARD_LOCK_MIN_VERIFIED_TURNS = 2
FALLBACK_NOUN_OVERLAP_MIN = 0.50
DISAGREEMENT_SAMPLE_WEIGHT = 1.5

_NEGATIVE_FEEDBACK_VALUES = frozenset({"REJECT", "NEGATIVE", "CORRECTED", "WRONG", "REVOKE", "THUMBS_DOWN"})
_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[\u4e00-\u9fff]{2,}")


def _atomic_write_text(target: pathlib.Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".semcluster_", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            wf.write(content)
            wf.flush()
            os.fsync(wf.fileno())
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def cosine_768(vec_a: Any, vec_b: Any) -> float:
    """Safe cosine similarity between two equal-length vectors (`elif == 0`, <=4 ifs)."""
    if not isinstance(vec_a, (list, tuple)) or not isinstance(vec_b, (list, tuple)):
        return 0.0
    if len(vec_a) < 4 or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(float(a) * float(b) for a, b in zip(vec_a, vec_b))
    na = math.sqrt(sum(float(a) * float(a) for a in vec_a))
    nb = math.sqrt(sum(float(b) * float(b) for b in vec_b))
    return round(dot / (na * nb), 6) if (na > 0.0 and nb > 0.0) else 0.0


def _core_tokens_from_texts(texts: Iterable[str]) -> set[str]:
    tokens: set[str] = set()
    for raw in texts:
        for tok in _TOKEN_RE.findall(str(raw or "").lower()):
            tokens.add(tok)
            if len(tok) >= 4 and ord(tok[0]) >= 0x4E00:
                tokens.update(tok[i : i + 2] for i in range(len(tok) - 1))
    return tokens


def _core_noun_overlap(item_a: Mapping[str, Any], item_b: Mapping[str, Any]) -> float:
    toks_a = _core_tokens_from_texts(list(item_a.get("target_bridge_refs") or ()) + list(item_a.get("labels") or ()))
    toks_b = _core_tokens_from_texts(list(item_b.get("target_bridge_refs") or ()) + list(item_b.get("labels") or ()))
    if not toks_a or not toks_b:
        return 0.0
    return len(toks_a & toks_b) / max(1, min(len(toks_a), len(toks_b)))


def _load_latest_dream_settlements(root: pathlib.Path, revoked: set[str]) -> list[dict[str, Any]]:
    path = root / "ShadowSFT" / DREAM_TRAJECTORY_FILENAME
    if not path.is_file():
        return []
    latest: dict[tuple[str, str, int], dict[str, Any]] = {}
    for idx, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines()):
        _index_settlement_row(idx, raw, revoked, latest)
    return list(latest.values())


def _index_settlement_row(idx: int, raw: str, revoked: set[str], latest: dict[tuple[str, str, int], dict[str, Any]]) -> None:
    s = raw.strip()
    if not s:
        return
    try:
        rec = json.loads(s)
    except Exception:
        return
    if not isinstance(rec, dict) or rec.get("event_kind") != "TURN_SETTLEMENT":
        return
    wid = str(rec.get("work_id") or f"__anon_{idx}").strip()
    if wid in revoked:
        return
    latest[(str(rec.get("scope_id") or ""), wid, int(rec.get("work_revision") or 1))] = rec


def _is_outcome_negative(outcome: Mapping[str, Any]) -> bool:
    if outcome.get("had_correction") is True:
        return True
    fb = str(outcome.get("feedback_value") or "").strip().upper()
    if fb in _NEGATIVE_FEEDBACK_VALUES:
        return True
    return str(outcome.get("signal_kind") or "").strip().upper() == "USER_CORRECTION"


def _step_a_join_dual_score_and_dpo(
    settlements: list[dict[str, Any]],
    shadow_rows: list[dict[str, Any]],
    outcome_rows: list[dict[str, Any]],
    *,
    compute_disagreement_fn: Callable[[list[dict[str, Any]], dict[str, Any]], tuple[bool, float]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    shadow_by_key: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for s in shadow_rows:
        wid = str(s.get("work_id") or "").strip()
        if wid:
            shadow_by_key[(wid, int(s.get("work_revision") or 1))].append(s)
    outcome_by_key: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for o in outcome_rows:
        wid = str(o.get("work_id") or "").strip()
        if wid:
            outcome_by_key[(wid, int(o.get("work_revision") or 1))].append(o)

    verified_turns: list[dict[str, Any]] = []
    dpo_rows: list[dict[str, Any]] = []
    seen_dpo_keys: set[tuple[str, str, int]] = set()
    rejected_work_keys: set[str] = set()
    counts = {"rejected": 0, "dual_score_verified": 0, "disagreements": 0}
    for rec in settlements:
        _evaluate_one_settlement_dual_score(
            rec, shadow_by_key, outcome_by_key, compute_disagreement_fn, verified_turns, dpo_rows, seen_dpo_keys, rejected_work_keys, counts,
        )
    _append_standalone_disagreement_dpo_rows(outcome_rows, shadow_by_key, compute_disagreement_fn, dpo_rows, seen_dpo_keys, counts)
    return verified_turns, dpo_rows, rejected_work_keys, counts


def _evaluate_one_settlement_dual_score(
    rec: dict[str, Any],
    shadow_by_key: Mapping[tuple[str, int], list[dict[str, Any]]],
    outcome_by_key: Mapping[tuple[str, int], list[dict[str, Any]]],
    compute_disagreement_fn: Callable[[list[dict[str, Any]], dict[str, Any]], tuple[bool, float]],
    verified_turns: list[dict[str, Any]],
    dpo_rows: list[dict[str, Any]],
    seen_dpo_keys: set[tuple[str, str, int]],
    rejected_work_keys: set[str],
    counts: dict[str, int],
) -> None:
    key = (str(rec.get("work_id") or ""), int(rec.get("work_revision") or 1))
    shadows = shadow_by_key.get(key, [])
    outcomes = outcome_by_key.get(key, [])
    from xcsoa_runtime.workspace.work_root_envelope import is_external_web_tainted_record
    is_rejected = (
        rec.get("fact_verified_outcome") == "USER_CORRECTED_NEGATIVE"
        or bool(rec.get("user_corrected_within_180s"))
        or is_external_web_tainted_record(rec)
        or any(_is_outcome_negative(o) for o in outcomes)
    )
    if is_rejected:
        counts["rejected"] += 1
        rejected_work_keys.add(f"{key[0]}:{key[1]}")
        return
    disagreed, dis_score = _max_disagreement_over_outcomes(shadows, outcomes, compute_disagreement_fn)
    if disagreed:
        counts["disagreements"] += 1
    _maybe_emit_turn_dpo_row(rec, key, disagreed, dis_score, outcomes, dpo_rows, seen_dpo_keys)
    if rec.get("fact_verified_outcome") in ("VERIFIED_POSITIVE", "WALL_REROUTE_DPO_PAIR"):
        counts["dual_score_verified"] += 1 if outcomes else 0
        verified_turns.append(dict(rec, _dual_score_verified=bool(outcomes), _disagreement=disagreed))


def _max_disagreement_over_outcomes(
    shadows: list[dict[str, Any]],
    outcomes: list[dict[str, Any]],
    compute_disagreement_fn: Callable[[list[dict[str, Any]], dict[str, Any]], tuple[bool, float]],
) -> tuple[bool, float]:
    disagreed = False
    best_score = 0.0
    for out in outcomes:
        d, sc = compute_disagreement_fn(shadows, out)
        if d:
            disagreed = True
            best_score = max(best_score, float(sc or 0.0))
    return disagreed, round(best_score, 4)


def _maybe_emit_turn_dpo_row(
    rec: Mapping[str, Any],
    key: tuple[str, int],
    disagreed: bool,
    dis_score: float,
    outcomes: list[dict[str, Any]],
    dpo_rows: list[dict[str, Any]],
    seen_dpo_keys: set[tuple[str, str, int]],
) -> None:
    has_wall_dpo = isinstance(rec.get("dpo_pair"), Mapping)
    if not has_wall_dpo and not disagreed:
        return
    source = "WALL_REROUTE_DPO_PAIR" if has_wall_dpo else "DUAL_SCORE_DISAGREEMENT"
    dkey = (source, key[0], key[1])
    if dkey in seen_dpo_keys:
        return
    seen_dpo_keys.add(dkey)
    out0 = outcomes[0] if outcomes else {}
    dpo_rows.append({
        "schema": OFFICE_TOOL_DPO_SCHEMA,
        "source": source,
        "scope_id": str(rec.get("scope_id") or ""),
        "work_id": key[0],
        "work_revision": key[1],
        "cue_signature": str(rec.get("cue_signature") or ""),
        "disagreement": bool(disagreed),
        "disagreement_score": dis_score,
        "sample_weight": DISAGREEMENT_SAMPLE_WEIGHT if disagreed else 1.0,
        "dpo_pair": dict(rec["dpo_pair"]) if has_wall_dpo else None,
        "positive_refs": list(rec.get("target_bridge_refs") or out0.get("positive_refs") or ()),
        "hard_negative_refs": list(out0.get("noise_refs") or ()),
    })


def _append_standalone_disagreement_dpo_rows(
    outcome_rows: list[dict[str, Any]],
    shadow_by_key: Mapping[tuple[str, int], list[dict[str, Any]]],
    compute_disagreement_fn: Callable[[list[dict[str, Any]], dict[str, Any]], tuple[bool, float]],
    dpo_rows: list[dict[str, Any]],
    seen_dpo_keys: set[tuple[str, str, int]],
    counts: dict[str, int],
) -> None:
    for out in outcome_rows:
        key = (str(out.get("work_id") or ""), int(out.get("work_revision") or 1))
        dkey = ("DUAL_SCORE_DISAGREEMENT", key[0], key[1])
        if not key[0] or dkey in seen_dpo_keys:
            continue
        disagreed, dis_score = compute_disagreement_fn(shadow_by_key.get(key, []), out)
        if not disagreed:
            continue
        seen_dpo_keys.add(dkey)
        counts["disagreements"] += 1
        dpo_rows.append({
            "schema": OFFICE_TOOL_DPO_SCHEMA,
            "source": "DUAL_SCORE_DISAGREEMENT",
            "scope_id": str(out.get("scope_id") or ""),
            "work_id": key[0],
            "work_revision": key[1],
            "cue_signature": "",
            "disagreement": True,
            "disagreement_score": dis_score,
            "sample_weight": DISAGREEMENT_SAMPLE_WEIGHT,
            "dpo_pair": None,
            "positive_refs": list(out.get("positive_refs") or out.get("consumed_refs") or ()),
            "hard_negative_refs": list(out.get("noise_refs") or ()),
        })


def _extract_turn_plates_and_tools(rec: Mapping[str, Any]) -> tuple[dict[str, dict[str, Any]], list[str], list[str]]:
    plates: dict[str, dict[str, Any]] = {}
    used_tools: list[str] = []
    wall_hints: list[str] = []
    consumed = set(rec.get("consumed_refs") or ())
    for st in rec.get("steps") or ():
        if not isinstance(st, Mapping):
            continue
        _collect_step_summary_signals(st, consumed, plates, used_tools, wall_hints)
    return plates, used_tools, wall_hints


def _collect_step_summary_signals(
    st: Mapping[str, Any],
    consumed: set[str],
    plates: dict[str, dict[str, Any]],
    used_tools: list[str],
    wall_hints: list[str],
) -> None:
    if st.get("yield_grade") == "EMPTY_WALL":
        tname = str(st.get("tool_name") or "").strip()
        if tname:
            wall_hints.append(f"avoid:{tname}:{str(st.get('wall_hit_reason') or 'EMPTY_WALL')[:24]}")
        return
    if not st.get("fact_actually_used"):
        return
    tname = str(st.get("tool_name") or "").strip()
    if tname:
        used_tools.append(tname)
    for p in st.get("bridge_nameplates") or ():
        if isinstance(p, Mapping) and (not consumed or str(p.get("handle") or "") in consumed):
            hid = str(p.get("handle") or "")
            cur = plates.setdefault(hid, {"handle": hid, "kind": str(p.get("kind") or "BRIDGE"), "title": str(p.get("title") or hid)[:48], "continuity_ref": str(p.get("continuity_ref") or ""), "hits": 0})
            cur["hits"] += 1


def _resolve_seed_label_and_vec(
    rec: Mapping[str, Any],
    plates: Mapping[str, dict[str, Any]],
    embed_fn: Callable[[str], list[float]] | None,
) -> tuple[str, list[float], str]:
    default_title = next(iter(plates.values()))["title"] if plates else (rec.get("cue_signature") or "general")
    label = str(rec.get("intent_label_hint") or default_title)[:48]
    qvec = list(rec.get("query_vec_768") or ())
    if not qvec and callable(embed_fn):
        qvec = [round(float(x), 4) for x in (embed_fn(label) or ())]
    ts_ms = int(rec.get("recorded_at_ms") or 0)
    day_key = time.strftime("%Y-%m-%d", time.gmtime((ts_ms / 1000.0) if ts_ms > 0 else time.time()))
    return label, qvec, day_key


def _build_lineage_dag_root_map(settlements: list[dict[str, Any]]) -> dict[str, str]:
    parent_of: dict[str, str] = {}
    for rec in settlements:
        wid = str(rec.get("work_id") or "").strip()
        pwid = str(rec.get("parent_work_id") or "").strip()
        owid = str(rec.get("origin_work_id") or "").strip()
        if wid and pwid and pwid != wid:
            parent_of[wid] = pwid
        if pwid and owid and owid != pwid and pwid not in parent_of:
            parent_of[pwid] = owid
        if wid and owid and owid != wid and wid not in parent_of:
            parent_of[wid] = owid
    return {w: _walk_dag_root(w, parent_of) for w in set(parent_of) | set(parent_of.values())}


def _walk_dag_root(work_id: str, parent_of: Mapping[str, str]) -> str:
    cur = work_id
    seen = {cur}
    for _ in range(16):
        nxt = parent_of.get(cur, "")
        if not nxt or nxt in seen:
            break
        seen.add(nxt)
        cur = nxt
    return cur


def _seed_cluster_from_turn(
    rec: Mapping[str, Any],
    embed_fn: Callable[[str], list[float]] | None,
    dag_roots: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    plates, used_tools, wall_hints = _extract_turn_plates_and_tools(rec)
    targets = list(rec.get("target_bridge_refs") or ()) or [p.get("continuity_ref") or p.get("handle") for p in plates.values() if p.get("continuity_ref") or p.get("handle")]
    label, qvec, day_key = _resolve_seed_label_and_vec(rec, plates, embed_fn)
    cue_sig = str(rec.get("cue_signature") or "")
    raw_root = str(rec.get("origin_work_id") or rec.get("parent_work_id") or rec.get("work_id") or "").strip()
    canon_root = (dag_roots or {}).get(raw_root, raw_root)
    return {
        "scope_id": str(rec.get("scope_id") or ""),
        "n": 1, "k": 1,
        "dual_score_verified_count": int(bool(rec.get("_dual_score_verified"))),
        "observed_days": [day_key],
        "cue_signatures": [cue_sig] if cue_sig else [],
        "labels": [label],
        "target_bridge_refs": list(dict.fromkeys(str(t) for t in targets if str(t).strip()))[:16],
        "lineage_roots": [canon_root] if canon_root else [],
        "action_family": used_tools[-1] if used_tools else "general_turn",
        "avoided_wall_channels": list(dict.fromkeys(str(c) for c in (rec.get("avoided_wall_channels") or ()) if str(c).strip()))[:8],
        "centroid_768": qvec, "centroid_weight": int(bool(qvec)),
        "plates": plates,
        "tool_chains": [tuple(used_tools)] if used_tools else [],
        "wall_hints": wall_hints,
        "sibling_cluster_ids": [],
    }


def _merge_cluster_into(dst: dict[str, Any], src: Mapping[str, Any]) -> None:
    dst["n"] = int(dst["n"]) + int(src["n"])
    dst["k"] = int(dst["k"]) + int(src["k"])
    dst["dual_score_verified_count"] = int(dst.get("dual_score_verified_count") or 0) + int(src.get("dual_score_verified_count") or 0)
    dst["observed_days"] = sorted(set(dst.get("observed_days") or ()) | set(src.get("observed_days") or ()))[-30:]
    dst["cue_signatures"] = list(dict.fromkeys(list(dst.get("cue_signatures") or ()) + list(src.get("cue_signatures") or ())))[:24]
    dst["labels"] = list(dict.fromkeys(list(dst.get("labels") or ()) + list(src.get("labels") or ())))[:16]
    dst["target_bridge_refs"] = list(dict.fromkeys(list(dst.get("target_bridge_refs") or ()) + list(src.get("target_bridge_refs") or ())))[:16]
    dst["lineage_roots"] = list(dict.fromkeys(list(dst.get("lineage_roots") or ()) + list(src.get("lineage_roots") or ())))[:16]
    dst["avoided_wall_channels"] = list(dict.fromkeys(list(dst.get("avoided_wall_channels") or ()) + list(src.get("avoided_wall_channels") or ())))[:8]
    c_vec, c_w = update_running_centroid_768(
        dst.get("centroid_768"), int(dst.get("centroid_weight") or 0), src.get("centroid_768"), new_weight=max(1, int(src.get("centroid_weight") or src.get("n") or 1)),
    )
    dst["centroid_768"], dst["centroid_weight"] = c_vec, c_w
    dst["tool_chains"] = list(dst.get("tool_chains") or ()) + list(src.get("tool_chains") or ())
    dst["wall_hints"] = list(dst.get("wall_hints") or ()) + list(src.get("wall_hints") or ())
    for hid, plate in (src.get("plates") or {}).items():
        cur = dst["plates"].setdefault(hid, dict(plate, hits=0))
        cur["hits"] = int(cur.get("hits") or 0) + int(plate.get("hits") or 0)


def _shared_lineage_roots(item_a: Mapping[str, Any], item_b: Mapping[str, Any]) -> bool:
    r_a = {str(x) for x in (item_a.get("lineage_roots") or item_a.get("lineage_origin_work_ids") or ()) if str(x).strip()}
    r_b = {str(x) for x in (item_b.get("lineage_roots") or item_b.get("lineage_origin_work_ids") or ()) if str(x).strip()}
    return bool(r_a & r_b)


def _grey_zone_laya_approve(
    laya_port: Any,
    item_a: Mapping[str, Any],
    item_b: Mapping[str, Any],
    metrics: dict[str, int],
) -> bool:
    pred = _predict_laya_pair_safe(laya_port, item_a, item_b)
    if isinstance(pred, dict) and isinstance(pred.get("answers"), dict):
        rel = pred["answers"].get("relation_kind") or {}
        grd = pred["answers"].get("evidence_grounded") or {}
        if str(rel.get("gate_state") or "") != "abstained":
            metrics["laya_grey_zone_calls"] = int(metrics.get("laya_grey_zone_calls") or 0) + 1
            return str(rel.get("choice") or "") in ("continues", "references") and float(grd.get("noul") or 0.0) >= 0.5
    metrics["grey_zone_deterministic_fallbacks"] = int(metrics.get("grey_zone_deterministic_fallbacks") or 0) + 1
    shared_anchor = bool(set(item_a.get("target_bridge_refs") or ()) & set(item_b.get("target_bridge_refs") or ())) or _shared_lineage_roots(item_a, item_b)
    return shared_anchor and _core_noun_overlap(item_a, item_b) >= FALLBACK_NOUN_OVERLAP_MIN


def _predict_laya_pair_safe(laya_port: Any, item_a: Mapping[str, Any], item_b: Mapping[str, Any]) -> dict[str, Any] | None:
    if laya_port is None or not hasattr(laya_port, "predict_raw"):
        return None
    pair_state = {
        "earlier_text": " / ".join(list(item_a.get("labels") or ())[:3])[:240],
        "later_text": " / ".join(list(item_b.get("labels") or ())[:3])[:240],
        "earlier_files": list(item_a.get("target_bridge_refs") or ())[:6],
        "later_files": list(item_b.get("target_bridge_refs") or ())[:6],
    }
    try:
        pred, _ = laya_port.predict_raw(pair_state, PRESCORE_PAIR_QUESTIONS)
        return pred if isinstance(pred, dict) else None
    except Exception:
        return None


def _should_merge_compatible_pair(
    a: Mapping[str, Any],
    b: Mapping[str, Any],
    *,
    laya_port: Any,
    metrics: dict[str, int],
) -> bool:
    t_a = set(a.get("target_bridge_refs") or ())
    t_b = set(b.get("target_bridge_refs") or ())
    shared_lin = _shared_lineage_roots(a, b)
    if t_a and t_b and t_a.isdisjoint(t_b) and not shared_lin:
        return False
    cos = cosine_768(a.get("centroid_768"), b.get("centroid_768"))
    same_fam = str(a.get("action_family") or a.get("action_or_topic_family") or "") == str(b.get("action_family") or b.get("action_or_topic_family") or "")
    if cos >= DIRECT_MERGE_COSINE or (shared_lin and same_fam and cos >= SIBLING_LINK_MIN_COSINE):
        return True
    if cos >= GREY_ZONE_MIN_COSINE:
        return _grey_zone_laya_approve(laya_port, a, b, metrics)
    return False


def _cluster_scope_seeds(
    seeds: list[dict[str, Any]],
    *,
    laya_port: Any,
    metrics: dict[str, int],
) -> list[dict[str, Any]]:
    clusters = _single_pass_group_merge(seeds, merge_fn=_merge_cluster_into, laya_port=laya_port, metrics=metrics)
    clusters = _single_pass_group_merge(
        sorted(clusters, key=lambda c: -int(c.get("n") or 0)), merge_fn=_merge_cluster_into, laya_port=laya_port, metrics=metrics,
    )
    _assign_cluster_ids_and_hard_lock_siblings(clusters, metrics)
    return clusters


def _single_pass_group_merge(
    items: list[dict[str, Any]],
    *,
    merge_fn: Callable[[dict[str, Any], Mapping[str, Any]], None],
    laya_port: Any,
    metrics: dict[str, int],
) -> list[dict[str, Any]]:
    groups: list[dict[str, Any]] = []
    for item in items:
        idx = _find_best_merge_cluster_idx(groups, item, laya_port=laya_port, metrics=metrics)
        if idx is not None:
            merge_fn(groups[idx], item)
        else:
            groups.append(item)
    return groups


def _find_best_merge_cluster_idx(
    clusters: list[dict[str, Any]],
    seed: Mapping[str, Any],
    *,
    laya_port: Any,
    metrics: dict[str, int],
) -> int | None:
    best_idx: int | None = None
    best_cos = -1.0
    for idx, cl in enumerate(clusters):
        if _should_merge_compatible_pair(cl, seed, laya_port=laya_port, metrics=metrics):
            cos = cosine_768(cl.get("centroid_768"), seed.get("centroid_768"))
            if cos > best_cos:
                best_cos, best_idx = cos, idx
    return best_idx


def _assign_cluster_ids_and_hard_lock_siblings(clusters: list[dict[str, Any]], metrics: dict[str, int]) -> None:
    for idx, cl in enumerate(clusters):
        key_src = f"{cl['scope_id']}|{sorted(cl.get('target_bridge_refs') or ())}|{sorted(cl.get('cue_signatures') or ())[:2]}|{idx}"
        cl["cluster_id"] = "clu_" + hashlib.sha256(key_src.encode("utf-8")).hexdigest()[:12]
    for i in range(len(clusters)):
        for j in range(i + 1, len(clusters)):
            _check_hard_lock_and_link_siblings(clusters[i], clusters[j], metrics)


def _check_hard_lock_and_link_siblings(cl_a: dict[str, Any], cl_b: dict[str, Any], metrics: dict[str, int]) -> None:
    t_a = set(cl_a.get("target_bridge_refs") or ())
    t_b = set(cl_b.get("target_bridge_refs") or ())
    disjoint = bool(t_a and t_b and t_a.isdisjoint(t_b)) and not _shared_lineage_roots(cl_a, cl_b)
    cos = cosine_768(cl_a.get("centroid_768"), cl_b.get("centroid_768"))
    if disjoint and int(cl_a["n"]) >= HARD_LOCK_MIN_VERIFIED_TURNS and int(cl_b["n"]) >= HARD_LOCK_MIN_VERIFIED_TURNS and cos >= GREY_ZONE_MIN_COSINE:
        metrics["hard_lock_splits"] = int(metrics.get("hard_lock_splits") or 0) + 1
    if disjoint and cos >= SIBLING_LINK_MIN_COSINE:
        cl_a["sibling_cluster_ids"] = list(dict.fromkeys(cl_a["sibling_cluster_ids"] + [cl_b["cluster_id"]]))
        cl_b["sibling_cluster_ids"] = list(dict.fromkeys(cl_b["sibling_cluster_ids"] + [cl_a["cluster_id"]]))


def _deterministic_distill_cluster(cl: Mapping[str, Any]) -> dict[str, Any]:
    labels = [str(x) for x in (cl.get("labels") or ()) if str(x).strip()]
    canonical_label = Counter(labels).most_common(1)[0][0] if labels else str(cl.get("cluster_id") or "general")
    chains = [c for c in (cl.get("tool_chains") or ()) if c]
    opt_seq = list(Counter(chains).most_common(1)[0][0]) if chains else ["find-work-archive"]
    action_fam = opt_seq[-1] if opt_seq else "general_turn"
    walls = [str(w) for w in (cl.get("wall_hints") or ()) if str(w).strip()]
    wall_hint = Counter(walls).most_common(1)[0][0] if walls else ""
    return {
        "canonical_intent_label": canonical_label[:48],
        "action_family": action_fam[:48],
        "optimal_tool_sequence": opt_seq[:4],
        "avoided_wall_hint": wall_hint[:64],
        "avoided_wall_channels": list(cl.get("avoided_wall_channels") or ())[:6],
        "distill_source": "DETERMINISTIC_BASELINE",
    }


def _distill_cluster_with_fast_guard(
    cl: Mapping[str, Any],
    *,
    fast_polish_fn: Callable[[dict[str, Any]], dict[str, Any] | str] | None,
    is_foreground_busy_fn: Callable[[], bool] | None,
    metrics: dict[str, int],
) -> dict[str, Any]:
    base = _deterministic_distill_cluster(cl)
    if not callable(fast_polish_fn):
        return base
    if callable(is_foreground_busy_fn) and is_foreground_busy_fn():
        metrics["fast_yielded_to_foreground"] = int(metrics.get("fast_yielded_to_foreground") or 0) + 1
        return dict(base, distill_source="DETERMINISTIC_YIELDED_TO_FOREGROUND")
    return _apply_fast_distillation_call(cl, base, fast_polish_fn, metrics)


def _apply_fast_distillation_call(
    cl: Mapping[str, Any],
    base: dict[str, Any],
    fast_polish_fn: Callable[[dict[str, Any]], dict[str, Any] | str],
    metrics: dict[str, int],
) -> dict[str, Any]:
    brief = {
        "cluster_id": cl["cluster_id"],
        "sample_labels": list(cl.get("labels") or ())[:5],
        "target_bridge_refs": list(cl.get("target_bridge_refs") or ())[:5],
        "baseline_tool_sequence": base["optimal_tool_sequence"],
        "avoided_wall_hint": base["avoided_wall_hint"],
    }
    try:
        raw = fast_polish_fn(brief)
        parsed = json.loads(raw) if isinstance(raw, str) else (dict(raw) if isinstance(raw, Mapping) else {})
    except Exception:
        return base
    if not isinstance(parsed, dict):
        return base
    metrics["fast_distilled_clusters"] = int(metrics.get("fast_distilled_clusters") or 0) + 1
    return {
        "canonical_intent_label": str(parsed.get("canonical_intent_label") or base["canonical_intent_label"])[:48],
        "action_family": str(parsed.get("action_family") or base["action_family"])[:48],
        "optimal_tool_sequence": list(parsed.get("optimal_tool_sequence") or base["optimal_tool_sequence"])[:4],
        "avoided_wall_hint": str(parsed.get("avoided_wall_hint") or base["avoided_wall_hint"])[:64],
        "avoided_wall_channels": list(dict.fromkeys(list(parsed.get("avoided_wall_channels") or ()) + list(base.get("avoided_wall_channels") or ())))[:6],
        "distill_source": "FAST_0200_DISTILLED",
    }


def _finalize_cluster_export_record(
    cl: Mapping[str, Any],
    distilled: Mapping[str, Any],
) -> dict[str, Any]:
    n, k, raw_rate, laplace = _compute_pattern_scores(dict(cl))
    eligible = (n >= 5) and (raw_rate >= 0.72) and (laplace >= 0.65)
    ranked_plates = sorted((cl.get("plates") or {}).values(), key=lambda x: (-int(x.get("hits") or 0), str(x.get("handle") or "")))
    nameplates = [
        {"handle": p["handle"], "kind": p["kind"], "title": p["title"], "continuity_ref": p["continuity_ref"], "hits": int(p.get("hits") or 1)}
        for p in ranked_plates[:5]
    ]
    return {
        "cluster_id": cl["cluster_id"],
        "scope_id": cl["scope_id"],
        "canonical_intent_label": distilled["canonical_intent_label"],
        "action_family": distilled["action_family"],
        "centroid_768": cl["centroid_768"],
        "lineage_roots": list(cl.get("lineage_roots") or ()),
        "n": n, "k": k,
        "raw_hit_rate": raw_rate,
        "laplace_lower_bound": laplace,
        "eligible_for_step0": eligible,
        "observed_days": list(cl.get("observed_days") or ()),
        "cue_signatures": list(cl.get("cue_signatures") or ()),
        "target_bridge_refs": list(cl.get("target_bridge_refs") or ()),
        "sibling_cluster_ids": list(cl.get("sibling_cluster_ids") or ()),
        "verified_bridge_nameplates": nameplates,
        "avoided_wall_channels": list(distilled.get("avoided_wall_channels") or cl.get("avoided_wall_channels") or ()),
        "fast_distilled_path": {
            "optimal_tool_sequence": list(distilled["optimal_tool_sequence"]),
            "avoided_wall_hint": distilled["avoided_wall_hint"],
            "avoided_wall_channels": list(distilled.get("avoided_wall_channels") or ()),
            "distill_source": distilled["distill_source"],
        },
        "dual_score_verified_count": int(cl.get("dual_score_verified_count") or 0),
    }


def _resolve_candidate_vault_roots(root: pathlib.Path, vault_roots: Iterable[pathlib.Path | str]) -> list[pathlib.Path]:
    explicit = [pathlib.Path(vr) for vr in vault_roots if vr]
    if explicit:
        return explicit
    return [root] if (root / "PersonVault").is_dir() else []


def _prune_rejected_habit_bucket(rec: dict[str, Any], rejected_work_keys: set[str]) -> dict[str, Any] | None:
    wkeys = [str(k) for k in (rec.get("source_work_keys") or ()) if str(k).strip()]
    bad = [k for k in wkeys if k in rejected_work_keys]
    if not bad:
        return rec
    rem_n = max(0, int(rec.get("n") or 0) - len(bad))
    if rem_n <= 0:
        return None
    out = dict(rec)
    out["n"] = rem_n
    out["k"] = max(0, min(rem_n, int(rec.get("k") or 0) - len(bad)))
    out["source_work_keys"] = [k for k in wkeys if k not in rejected_work_keys]
    return out


def _consolidate_habit_cadence_files(
    vault_roots: Iterable[pathlib.Path | str],
    *,
    fallback_root: pathlib.Path,
    rejected_work_keys: set[str],
    laya_port: Any,
    dry_run: bool,
    metrics: dict[str, int],
) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    seen_files: set[str] = set()
    for vr in _resolve_candidate_vault_roots(fallback_root, vault_roots):
        pv_root = vr / "PersonVault"
        if not pv_root.is_dir():
            continue
        for cpath in sorted(pv_root.glob(f"*/{HABIT_CADENCE_FILENAME}")):
            key = str(cpath.resolve())
            if key not in seen_files:
                seen_files.add(key)
                summaries.append(
                    _consolidate_one_habit_file(
                        cpath.parent, rejected_work_keys=rejected_work_keys, laya_port=laya_port, dry_run=dry_run, metrics=metrics,
                    )
                )
    return summaries


def _consolidate_one_habit_file(
    member_dir: pathlib.Path,
    *,
    rejected_work_keys: set[str],
    laya_port: Any,
    dry_run: bool,
    metrics: dict[str, int],
) -> dict[str, Any]:
    eng = HabitCadenceEngine(member_dir)
    state = eng._load_state()
    by_slot: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for pkey, rec in (state.get("patterns") or {}).items():
        pruned = _prune_rejected_habit_bucket(dict(rec, pattern_key=str(pkey)), rejected_work_keys) if isinstance(rec, dict) else None
        if pruned is not None:
            by_slot[(str(pruned.get("weekday_bucket") or "WORKDAY"), int(pruned.get("hour_window_2h") or 0))].append(pruned)
    merged_map: dict[str, dict[str, Any]] = {}
    for recs in by_slot.values():
        for m in _merge_habit_slot_buckets(recs, laya_port=laya_port, metrics=metrics):
            merged_map[m["pattern_key"]] = m
    if not dry_run:
        eng.save_consolidated_patterns(merged_map)
    promoted = sum(1 for r in merged_map.values() if r.get("status") == "ACTIVE_HABIT_CADENCE" or (_compute_pattern_scores(r)[0] >= 5 and len(set(r.get("observed_days") or ())) >= 3))
    return {"member_dir": str(member_dir), "before_buckets": len(state.get("patterns") or {}), "after_buckets": len(merged_map), "active_promoted": promoted}


def _merge_habit_slot_buckets(
    recs: list[dict[str, Any]],
    *,
    laya_port: Any,
    metrics: dict[str, int],
) -> list[dict[str, Any]]:
    prepared = [
        dict(rec, labels=list(rec.get("source_labels") or [rec.get("recurring_target_label") or ""]))
        for rec in sorted(recs, key=lambda r: (-int(r.get("n") or 0), str(r.get("pattern_key") or "")))
    ]
    groups = _single_pass_group_merge(prepared, merge_fn=_merge_habit_bucket_into, laya_port=laya_port, metrics=metrics)
    groups = _single_pass_group_merge(
        sorted(groups, key=lambda r: (-int(r.get("n") or 0), str(r.get("pattern_key") or ""))),
        merge_fn=_merge_habit_bucket_into, laya_port=laya_port, metrics=metrics,
    )
    return [_strip_habit_temp_keys(g) for g in groups]


def _merge_habit_bucket_into(dst: dict[str, Any], src: Mapping[str, Any]) -> None:
    dst["n"] = int(dst.get("n") or 0) + int(src.get("n") or 0)
    dst["k"] = int(dst.get("k") or 0) + int(src.get("k") or 0)
    dst["observed_days"] = sorted(set(dst.get("observed_days") or ()) | set(src.get("observed_days") or ()))[-30:]
    dst["last_triggered_ms"] = max(int(dst.get("last_triggered_ms") or 0), int(src.get("last_triggered_ms") or 0))
    dst["backoff_until_ms"] = max(int(dst.get("backoff_until_ms") or 0), int(src.get("backoff_until_ms") or 0))
    c_vec, c_w = update_running_centroid_768(
        dst.get("centroid_768"), int(dst.get("centroid_weight") or 0), src.get("centroid_768"), new_weight=max(1, int(src.get("centroid_weight") or src.get("n") or 1)),
    )
    dst["centroid_768"], dst["centroid_weight"] = c_vec, c_w
    dst["target_bridge_refs"] = list(dict.fromkeys(list(dst.get("target_bridge_refs") or ()) + list(src.get("target_bridge_refs") or ())))[:16]
    dst["source_labels"] = list(dict.fromkeys(list(dst.get("source_labels") or ()) + list(src.get("source_labels") or ())))[:12]
    dst["source_work_keys"] = list(dict.fromkeys(list(dst.get("source_work_keys") or ()) + list(src.get("source_work_keys") or ())))[:30]
    dst["lineage_origin_work_ids"] = list(dict.fromkeys(list(dst.get("lineage_origin_work_ids") or ()) + list(src.get("lineage_origin_work_ids") or ())))[:16]
    dst["labels"] = list(dst["source_labels"])


def _strip_habit_temp_keys(rec: dict[str, Any]) -> dict[str, Any]:
    out = dict(rec)
    out.pop("labels", None)
    return out


def consolidate_0200_semantic_trajectories_and_habits(
    flywheel_root: pathlib.Path | str,
    *,
    shadow_rows: list[dict[str, Any]] | None = None,
    outcome_rows: list[dict[str, Any]] | None = None,
    vault_roots: Iterable[pathlib.Path | str] = (),
    embed_fn: Callable[[str], list[float]] | None = None,
    laya_port: Any = None,
    fast_polish_fn: Callable[[dict[str, Any]], dict[str, Any] | str] | None = None,
    is_foreground_busy_fn: Callable[[], bool] | None = None,
    revoked_work_ids: Iterable[str] = (),
    dry_run: bool = False,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Run 02:00 4-step dual-score + 768d + Laya + FAST consolidation and emit clusters + DPO + habits."""
    from xcsoa_runtime.evaluation.laya_flywheel.dataset_builder import _compute_disagreement, _iter_jsonl_dir

    root = pathlib.Path(flywheel_root)
    revoked = {str(w).strip() for w in revoked_work_ids if str(w).strip()}
    s_rows = shadow_rows if shadow_rows is not None else [r for r in _iter_jsonl_dir(root / "shadow_decisions") if str(r.get("work_id") or "") not in revoked]
    o_rows = outcome_rows if outcome_rows is not None else [r for r in _iter_jsonl_dir(root / "outcomes") if str(r.get("work_id") or "") not in revoked]
    settlements = _load_latest_dream_settlements(root, revoked)
    dag_roots = _build_lineage_dag_root_map(settlements)

    verified_turns, dpo_rows, rejected_work_keys, step_a_counts = _step_a_join_dual_score_and_dpo(
        settlements, s_rows, o_rows, compute_disagreement_fn=_compute_disagreement,
    )
    metrics: dict[str, int] = {
        "laya_grey_zone_calls": 0, "grey_zone_deterministic_fallbacks": 0,
        "hard_lock_splits": 0, "fast_distilled_clusters": 0, "fast_yielded_to_foreground": 0,
    }
    exported_clusters = _build_all_scope_clusters(
        verified_turns, dag_roots=dag_roots, embed_fn=embed_fn, laya_port=laya_port,
        fast_polish_fn=fast_polish_fn, is_foreground_busy_fn=is_foreground_busy_fn, metrics=metrics,
    )
    _, facet_hinge_stability = build_prompt_facet_hinge_audit(settlements, o_rows)
    habit_reports = _consolidate_habit_cadence_files(
        vault_roots, fallback_root=root, rejected_work_keys=rejected_work_keys, laya_port=laya_port, dry_run=dry_run, metrics=metrics,
    )
    dpo_path = root / "exports" / OFFICE_TOOL_DPO_FILENAME
    clusters_path = root / "exports" / SEMANTIC_CUE_CLUSTERS_FILENAME
    cluster_doc = {
        "schema": SEMANTIC_CUE_CLUSTERS_SCHEMA,
        "generated_at_ms": int(now_ms if now_ms is not None else time.time() * 1000),
        "cluster_count": len(exported_clusters),
        "eligible_step0_cluster_count": sum(1 for c in exported_clusters if c["eligible_for_step0"]),
        "clusters": exported_clusters,
    }
    if not dry_run:
        _atomic_write_text(dpo_path, "".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in dpo_rows))
        _atomic_write_text(clusters_path, json.dumps(cluster_doc, ensure_ascii=False, indent=2) + "\n")
    silent_stones = _run_v1043_dream_work_chain_audit_and_stones(
        root=root,
        verified_turns=verified_turns,
        settlements=settlements,
        shadow_rows=s_rows,
        outcome_rows=o_rows,
        dpo_rows=dpo_rows,
        exported_clusters=exported_clusters,
        facet_hinge_stability=facet_hinge_stability,
        vault_roots=vault_roots,
        embed_fn=embed_fn,
        dry_run=dry_run,
        now_ms=int(now_ms if now_ms is not None else time.time() * 1000),
    )
    return {
        "status": "OK", "dry_run": bool(dry_run),
        "settlements_scanned": len(settlements), "verified_turns": len(verified_turns),
        "rejected_turns": step_a_counts["rejected"], "dual_score_verified_turns": step_a_counts["dual_score_verified"],
        "disagreement_count": step_a_counts["disagreements"], "dpo_pair_count": len(dpo_rows),
        "cluster_count": len(exported_clusters), "eligible_step0_cluster_count": cluster_doc["eligible_step0_cluster_count"],
        "metrics": metrics, "habit_reports": habit_reports, "facet_hinge_stability": facet_hinge_stability,
        "silent_stones": silent_stones,
        "paths": {
            "office_tool_dpo_jsonl": str(dpo_path),
            "semantic_clusters_json": str(clusters_path),
            "drawer_vector_priors_json": str(silent_stones["drawer_vector_priors_path"]),
            "laya_calibration_gates_json": str(silent_stones["laya_calibration_gates_path"]),
            "silent_stone_prompt_candidates_dir": str(silent_stones["prompt_candidates_dir"]),
        },
    }


def _map_tool_name_to_drawer(tool_name: str) -> str:
    tname = str(tool_name or "").strip()
    for prefix, drawer in _TOOL_PREFIX_TO_DRAWER.items():
        if tname.startswith(prefix):
            return drawer
    return ""


def _is_non_wall_step_for_stone1(st: Mapping[str, Any], *, require_strong: bool) -> bool:
    grade = str(st.get("yield_grade") or "").strip().upper()
    if grade in ("EMPTY_WALL", "LOW_YIELD_WALL") or bool(st.get("wall_hit_reason")):
        return False
    if require_strong:
        return bool(st.get("fact_actually_used")) or grade in ("STRONG_YIELD", "HIGH_YIELD")
    return st.get("fact_actually_used") is not False


def _pick_first_effective_drawer(steps: Any, *, require_strong: bool) -> str:
    for st in steps or ():
        if isinstance(st, Mapping) and _is_non_wall_step_for_stone1(st, require_strong=require_strong):
            drawer = _map_tool_name_to_drawer(str(st.get("tool_name") or st.get("tool") or ""))
            if drawer:
                return drawer
    return ""


def _collect_downstream_effective_drawers(steps: Any, primary_drawer: str) -> list[str]:
    downstream: list[str] = []
    for st in steps or ():
        if isinstance(st, Mapping) and _is_non_wall_step_for_stone1(st, require_strong=False):
            drawer = _map_tool_name_to_drawer(str(st.get("tool_name") or st.get("tool") or ""))
            if drawer and drawer != primary_drawer and drawer not in downstream:
                downstream.append(drawer)
    return downstream


def _infer_winning_drawer_for_turn(rec: Mapping[str, Any]) -> str:
    """Attribute Step-0 spotlight drawer prior to the FIRST effective non-wall business drawer."""
    explicit = str(rec.get("winning_drawer") or "").strip().upper()
    if explicit:
        return explicit
    steps = rec.get("steps") or ()
    return _pick_first_effective_drawer(steps, require_strong=True) or _pick_first_effective_drawer(steps, require_strong=False)


def _record_turn_into_drawer_slot(
    buckets: dict[str, dict[str, Any]], rec: Mapping[str, Any], drawer: str, vec: list[float],
) -> None:
    slot = buckets.setdefault(
        drawer,
        {"drawer": drawer, "support_n": 0, "centroid_768": [], "detour_recoveries": 0, "downstream_drawers": []},
    )
    new_centroid, new_weight = update_running_centroid_768(slot["centroid_768"], slot["support_n"], vec)
    slot["centroid_768"] = new_centroid
    slot["support_n"] = new_weight
    if bool(rec.get("had_wall_reroute")) or bool(rec.get("dpo_pair")):
        slot["detour_recoveries"] += 1
    merged_down = list(dict.fromkeys(list(slot["downstream_drawers"]) + _collect_downstream_effective_drawers(rec.get("steps"), drawer)))
    slot["downstream_drawers"] = merged_down[:8]


def _forge_stone1_drawer_vector_priors(
    verified_turns: list[dict[str, Any]],
    *,
    embed_fn: Callable[[str], list[float]] | None,
    now_ms: int,
) -> dict[str, Any]:
    buckets: dict[str, dict[str, Any]] = {}
    for rec in verified_turns:
        drawer = _infer_winning_drawer_for_turn(rec)
        if not drawer:
            continue
        vec = rec.get("query_vec_768")
        hint_text = str(rec.get("cue_text") or rec.get("intent_label_hint") or "")
        if not isinstance(vec, list) and callable(embed_fn) and hint_text:
            vec = embed_fn(hint_text)
        if not isinstance(vec, list) or len(vec) < 4:
            continue
        _record_turn_into_drawer_slot(buckets, rec, drawer, vec)
    return {
        "schema": DRAWER_VECTOR_PRIORS_SCHEMA,
        "generated_at_ms": int(now_ms),
        "drawer_count": len(buckets),
        "drawers": buckets,
    }


def compute_empirical_ece(pairs: list[tuple[float, float]], *, num_bins: int = 5) -> float:
    """Compute real empirical Expected Calibration Error across equal-width confidence bins."""
    if not pairs:
        return 1.0
    bins: list[list[tuple[float, float]]] = [[] for _ in range(max(1, int(num_bins)))]
    n_bins = len(bins)
    for conf, acc in pairs:
        c = max(0.0, min(1.0, float(conf)))
        a = max(0.0, min(1.0, float(acc)))
        idx = min(n_bins - 1, int(c * n_bins))
        bins[idx].append((c, a))
    total = len(pairs)
    ece = sum(
        (len(b) / total) * abs((sum(x[0] for x in b) / len(b)) - (sum(x[1] for x in b) / len(b)))
        for b in bins if b
    )
    return round(float(ece), 4)


def _extract_shadow_confidence(shadow_row: Mapping[str, Any]) -> float | None:
    if shadow_row.get("abstained") is True:
        return None
    s1 = shadow_row.get("stage1_summary")
    if isinstance(s1, Mapping) and s1.get("route_confidence") is not None:
        return max(0.0, min(1.0, float(s1["route_confidence"])))
    cands = [
        float(c.get("calibrated_confidence") or c.get("confidence_after"))
        for c in (shadow_row.get("candidates") or ())
        if isinstance(c, Mapping) and (c.get("calibrated_confidence") is not None or c.get("confidence_after") is not None)
    ]
    return max(0.0, min(1.0, sum(cands) / len(cands))) if cands else None


def _extract_turn_laya_confidence(rec: Mapping[str, Any], shadows: list[dict[str, Any]]) -> float | None:
    for key_name in ("laya_confidence", "route_confidence", "calibrated_confidence"):
        if rec.get(key_name) is not None:
            return max(0.0, min(1.0, float(rec[key_name])))
    vals = [v for s in shadows if (v := _extract_shadow_confidence(s)) is not None]
    return (sum(vals) / len(vals)) if vals else None


def _index_rows_by_work_revision(rows: list[dict[str, Any]]) -> dict[tuple[str, int], list[dict[str, Any]]]:
    indexed: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        wid = str(row.get("work_id") or "").strip()
        if wid:
            indexed[(wid, int(row.get("work_revision") or 1))].append(row)
    return indexed


def _collect_calibration_observations(
    settlements: list[dict[str, Any]],
    shadow_rows: list[dict[str, Any]],
    outcome_rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    s_by_key = _index_rows_by_work_revision(shadow_rows)
    o_by_key = _index_rows_by_work_revision(outcome_rows)
    obs: list[dict[str, Any]] = []
    for rec in settlements:
        _append_one_calibration_observation(rec, s_by_key, o_by_key, obs)
    return obs


def _append_one_calibration_observation(
    rec: Mapping[str, Any],
    s_by_key: Mapping[tuple[str, int], list[dict[str, Any]]],
    o_by_key: Mapping[tuple[str, int], list[dict[str, Any]]],
    obs: list[dict[str, Any]],
) -> None:
    key = (str(rec.get("work_id") or ""), int(rec.get("work_revision") or 1))
    conf = _extract_turn_laya_confidence(rec, list(s_by_key.get(key) or ()))
    if conf is None:
        return
    is_neg = (
        rec.get("fact_verified_outcome") == "USER_CORRECTED_NEGATIVE"
        or bool(rec.get("user_corrected_within_180s"))
        or any(_is_outcome_negative(o) for o in (o_by_key.get(key) or ()))
    )
    obs.append({
        "scope_id": str(rec.get("scope_id") or ""),
        "cue_signature": str(rec.get("cue_signature") or ""),
        "targets": {str(t) for t in (rec.get("target_bridge_refs") or ()) if str(t).strip()},
        "vec": list(rec.get("query_vec_768") or ()),
        "conf": conf,
        "acc": 0.0 if is_neg else 1.0,
    })


def _match_cluster_calibration_pairs(
    cl: Mapping[str, Any], calibration_obs: Iterable[Mapping[str, Any]],
) -> list[tuple[float, float]]:
    pairs: list[tuple[float, float]] = [
        (float(item[0]), float(item[1]))
        for item in (cl.get("calibration_samples") or ())
        if isinstance(item, (list, tuple)) and len(item) >= 2
    ]
    c_scope = str(cl.get("scope_id") or "")
    c_cues = set(cl.get("cue_signatures") or ())
    c_targets = set(cl.get("target_bridge_refs") or ())
    c_vec = cl.get("centroid_768")
    for ob in calibration_obs:
        if _observation_matches_cluster(ob, c_scope, c_cues, c_targets, c_vec):
            pairs.append((float(ob["conf"]), float(ob["acc"])))
    return pairs


def _observation_matches_cluster(
    ob: Mapping[str, Any], c_scope: str, c_cues: set[str], c_targets: set[str], c_vec: Any,
) -> bool:
    if str(ob.get("scope_id") or "") != c_scope:
        return False
    cue = str(ob.get("cue_signature") or "")
    if (cue and cue in c_cues) or bool(c_targets and (ob.get("targets") or set()) & c_targets):
        return True
    return cosine_768(ob.get("vec"), c_vec) >= DIRECT_MERGE_COSINE


def _build_one_cluster_gate_entry(
    cl: Mapping[str, Any], calibration_obs: Iterable[Mapping[str, Any]],
) -> dict[str, Any]:
    from xcsoa_runtime.context.derived.laya_decision_port import resolve_laya_subordinate_gate
    pairs = _match_cluster_calibration_pairs(cl, calibration_obs)
    if pairs:
        verdict = resolve_laya_subordinate_gate({
            "sample_count": len(pairs),
            "precision": sum(p[1] for p in pairs) / len(pairs),
            "ece": compute_empirical_ece(pairs),
        })
        return {"cluster_id": str(cl.get("cluster_id") or ""), "calibration_source": "EMPIRICAL_OBSERVED", **verdict}
    n = int(cl.get("support_n") or cl.get("n") or 0)
    prec = float(cl["zero_correction_rate"]) if cl.get("zero_correction_rate") is not None else float(cl.get("raw_hit_rate") or 0.0)
    explicit_ece = float(cl["ece"]) if cl.get("ece") is not None else None
    src = "EXPLICIT_CLUSTER_STATS" if explicit_ece is not None else "UNCALIBRATED_FAIL_CLOSED"
    verdict = resolve_laya_subordinate_gate({"sample_count": n, "precision": prec, "ece": explicit_ece})
    return {"cluster_id": str(cl.get("cluster_id") or ""), "calibration_source": src, **verdict}


def _forge_stone2_laya_calibration_gates(
    exported_clusters: list[dict[str, Any]],
    calibration_obs: Iterable[Mapping[str, Any]] = (),
) -> list[dict[str, Any]]:
    obs_list = list(calibration_obs)
    return [_build_one_cluster_gate_entry(cl, obs_list) for cl in exported_clusters]


def _write_stone2_gates_if_live(
    root: pathlib.Path, gates: list[dict[str, Any]], *, dry_run: bool, now_ms: int,
) -> pathlib.Path:
    gates_path = root / "exports" / LAYA_CLUSTER_CALIBRATION_GATES_FILENAME
    doc = {
        "schema": LAYA_CLUSTER_CALIBRATION_GATES_SCHEMA,
        "generated_at_ms": int(now_ms),
        "gate_count": len(gates),
        "verified_fastpath_count": sum(1 for g in gates if g.get("gate_state") == "VERIFIED_FASTPATH"),
        "gates": gates,
    }
    if not dry_run:
        _atomic_write_text(gates_path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
    return gates_path


def _is_frozen_core_persona_facet(fid: str) -> bool:
    clean = str(fid or "").strip()
    return (not clean) or clean == FROZEN_CORE_PERSONA_FACET_ID or clean.startswith("00_core_persona")


def _locate_non_frozen_prompt_facet_file(prompts_dir: pathlib.Path, fid: str) -> pathlib.Path | None:
    if not prompts_dir.is_dir() or _is_frozen_core_persona_facet(fid):
        return None
    candidates = [
        prompts_dir / f"{fid}.md",
        prompts_dir / "facets" / f"{fid}.md",
        *sorted(prompts_dir.glob(f"*_{fid}.md")),
        *sorted(prompts_dir.glob(f"{fid}*.md")),
    ]
    for fp in candidates:
        if fp.is_file() and not _is_frozen_core_persona_facet(fp.stem):
            return fp
    return None


def _inspect_baseline_facet_anchor(prompts_dir: pathlib.Path, fid: str) -> dict[str, str]:
    fp = _locate_non_frozen_prompt_facet_file(prompts_dir, fid)
    if fp is None:
        return {"file": f"xcsoa_runtime/prompts/{fid}.md (virtual)", "sha256": "UNMOUNTED", "tail_line": ""}
    raw_bytes = fp.read_bytes()
    lines = [ln.strip() for ln in raw_bytes.decode("utf-8", errors="replace").splitlines() if ln.strip() and ln.strip() != "---"]
    return {
        "file": f"xcsoa_runtime/prompts/{fp.name}",
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "tail_line": lines[-1][:140] if lines else "",
    }


def _extract_turn_wall_detour_pair(rec: Mapping[str, Any]) -> str:
    dpo = rec.get("dpo_pair")
    if isinstance(dpo, Mapping) and dpo.get("rejected_tool") and dpo.get("chosen_tool"):
        return f"{dpo['rejected_tool']} -> {dpo['chosen_tool']}"
    steps = [s for s in (rec.get("steps") or ()) if isinstance(s, Mapping)]
    walls = [
        f"{s.get('tool_name') or s.get('tool')}({s.get('wall_hit_reason') or s.get('yield_grade')})"
        for s in steps
        if str(s.get("yield_grade") or "").upper() in ("EMPTY_WALL", "LOW_YIELD_WALL") or s.get("wall_hit_reason")
    ]
    wins = [
        str(s.get("tool_name") or s.get("tool") or "")
        for s in steps
        if _is_non_wall_step_for_stone1(s, require_strong=False) and str(s.get("tool_name") or s.get("tool") or "")
    ]
    return f"{walls[0]} -> {wins[0]}" if (walls and wins) else ""


def _collect_facet_trajectory_evidence(fid: str, settlements: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    detours: Counter[str] = Counter()
    samples: list[str] = []
    for rec in settlements:
        if fid not in (rec.get("prompt_facet_ids") or ()):
            continue
        pair = _extract_turn_wall_detour_pair(rec)
        if pair:
            detours[pair] += 1
        _maybe_append_facet_turn_sample(rec, pair, samples)
    return {"top_detours": detours.most_common(4), "samples": samples[:4]}


def _maybe_append_facet_turn_sample(rec: Mapping[str, Any], pair: str, samples: list[str]) -> None:
    had_corr = bool(rec.get("user_corrected_within_180s") or rec.get("fact_verified_outcome") == "USER_CORRECTED_NEGATIVE")
    steps_n = int(rec.get("step_count") or len(rec.get("steps") or ()))
    if (not had_corr) and steps_n < 4 and (not pair):
        return
    tag = "CORRECTED_180S" if had_corr else "DETOUR_CHAIN"
    hint = str(rec.get("intent_label_hint") or rec.get("cue_signature") or "turn")[:36]
    samples.append(f"- [{tag}] work={rec.get('work_id')} rev={rec.get('work_revision', 1)} steps={steps_n} hint={hint} route={pair or 'multi-step'}")


def _build_candidate_patch_rule_line(fid: str, top_detours: list[tuple[str, int]], avg_steps: float) -> str:
    if top_detours:
        route, hits = top_detours[0]
        lhs, _, rhs = route.partition(" -> ")
        return (
            f"- [Silent-Stone Candidate Rule | {fid}] 针对高频碰壁路径 `{lhs}` -> `{rhs}`（实测 {hits} 次绕路恢复）："
            f"首跳优先评估直达 `{rhs}` 所属工具台，并在 `next_call.erase_future_ids` 及时裁剪已失效检索步骤。"
        )
    return (
        f"- [Silent-Stone Candidate Rule | {fid}] 当前分面平均步数 {avg_steps} 偏高："
        f"首轮拿到充分证据后立即收敛回答，通过 `next_call.erase_future_ids` 主动抹除冗余后续步骤。"
    )


def _render_stone3_candidate_markdown(
    fid: str,
    st: Mapping[str, Any],
    anchor: Mapping[str, str],
    evidence: Mapping[str, Any],
    now_ms: int,
) -> str:
    corr = int(st.get("corrections") or 0)
    avg_steps = float(st.get("avg_steps") or 0.0)
    top_detours = list(evidence.get("top_detours") or ())
    detour_lines = [f"- `{route}`: {cnt} turns" for route, cnt in top_detours] or ["- (no explicit wall->reroute tool pair logged; triggered by step/correction threshold)"]
    sample_lines = list(evidence.get("samples") or ()) or ["- (aggregated from outcome stability ledger)"]
    hinge_json = json.dumps(dict(st.get("hinge_transition_counts") or {}), ensure_ascii=False, sort_keys=True)
    patch_rule = _build_candidate_patch_rule_line(fid, top_detours, avg_steps)
    tail_ctx = anchor.get("tail_line") or f"({fid} tail)"
    return (
        f"# Silent Stone Prompt Candidate: {fid}\n\n"
        f"- generated_at_ms: {now_ms}\n"
        f"- source_facet_file: {anchor['file']}\n"
        f"- source_facet_sha256: {anchor['sha256']}\n"
        f"- total_turns: {int(st.get('total') or 0)}\n"
        f"- corrections: {corr}\n"
        f"- avg_steps: {avg_steps}\n"
        f"- zero_correction_rate: {st.get('zero_correction_rate')}\n"
        f"- promotion_policy: MANUAL_DASHBOARD_CONFIRM_OR_GATE4_REQUIRED (00_core_persona_and_output_v2.md FROZEN)\n\n"
        f"## 1. Root-Cause Trajectory Diagnosis\n\n"
        f"- hinge_transition_counts: `{hinge_json}`\n"
        f"- observed_wall_to_reroute_chains:\n  " + "\n  ".join(detour_lines) + "\n"
        f"- trajectory_evidence_samples:\n  " + "\n  ".join(sample_lines) + "\n\n"
        f"## 2. Candidate Facet Guidance Patch\n\n"
        f"<!-- SILENT_STONE_CANDIDATE_PATCH_BEGIN facet={fid} -->\n"
        f"{patch_rule}\n"
        f"<!-- SILENT_STONE_CANDIDATE_PATCH_END -->\n\n"
        f"```diff\n"
        f"--- a/{anchor['file']}\n"
        f"+++ b/{anchor['file']}\n"
        f"@@ tail @@\n"
        f" {tail_ctx}\n"
        f"+{patch_rule}\n"
        f"```\n"
    )


def _write_one_stone3_candidate_if_needed(
    fid: str,
    st: Mapping[str, Any],
    *,
    settlements: list[dict[str, Any]],
    prompts_dir: pathlib.Path,
    cand_dir: pathlib.Path,
    dry_run: bool,
    now_ms: int,
) -> str | None:
    if _is_frozen_core_persona_facet(fid):
        return None
    if int(st.get("corrections") or 0) <= 0 and float(st.get("avg_steps") or 0.0) < 3.5:
        return None
    anchor = _inspect_baseline_facet_anchor(prompts_dir, fid)
    evidence = _collect_facet_trajectory_evidence(fid, settlements)
    md_body = _render_stone3_candidate_markdown(fid, st, anchor, evidence, now_ms)
    out_path = cand_dir / f"{fid}_candidate_{now_ms}.md"
    if not dry_run:
        _atomic_write_text(out_path, md_body)
    return str(out_path)


def _forge_stone3_prompt_candidates(
    facet_hinge_stability: Mapping[str, Mapping[str, Any]],
    *,
    cand_dir: pathlib.Path,
    dry_run: bool,
    now_ms: int,
    settlements: Iterable[Mapping[str, Any]] = (),
    prompts_dir: pathlib.Path | None = None,
) -> list[str]:
    eff_prompts = prompts_dir if prompts_dir is not None else (pathlib.Path(__file__).resolve().parents[2] / "prompts")
    s_list = [dict(r) for r in settlements if isinstance(r, Mapping)]
    written: list[str] = []
    for fid, st in sorted(facet_hinge_stability.items()):
        out = _write_one_stone3_candidate_if_needed(
            fid, st, settlements=s_list, prompts_dir=eff_prompts, cand_dir=cand_dir, dry_run=dry_run, now_ms=now_ms,
        )
        if out is not None:
            written.append(out)
    return written


def _run_v1043_dream_work_chain_audit_and_stones(
    *,
    root: pathlib.Path,
    verified_turns: list[dict[str, Any]],
    settlements: list[dict[str, Any]],
    shadow_rows: list[dict[str, Any]] | None = None,
    outcome_rows: list[dict[str, Any]] | None = None,
    dpo_rows: list[dict[str, Any]],
    exported_clusters: list[dict[str, Any]],
    facet_hinge_stability: Mapping[str, Mapping[str, Any]],
    vault_roots: Iterable[pathlib.Path | str],
    embed_fn: Callable[[str], list[float]] | None,
    dry_run: bool,
    now_ms: int,
) -> dict[str, Any]:
    from xcsoa_runtime.context.derived.f0_rag_flywheel_bridge import (
        DEFAULT_F0_LINKAGE_BUS,
        refresh_drawer_vector_priors_cache,
    )
    priors_doc = _forge_stone1_drawer_vector_priors(verified_turns, embed_fn=embed_fn, now_ms=now_ms)
    priors_path = root / "exports" / DRAWER_VECTOR_PRIORS_FILENAME
    if not dry_run:
        _atomic_write_text(priors_path, json.dumps(priors_doc, ensure_ascii=False, indent=2) + "\n")
    refresh_drawer_vector_priors_cache(priors_doc)
    bus_receipt = DEFAULT_F0_LINKAGE_BUS._subscribers["L2_TO_TRIAGE_SPOTLIGHT_PRIORS"]({"drawer_vector_priors": priors_doc})
    cal_obs = _collect_calibration_observations(settlements, list(shadow_rows or ()), list(outcome_rows or ()))
    laya_gates = _forge_stone2_laya_calibration_gates(exported_clusters, cal_obs)
    gates_path = _write_stone2_gates_if_live(root, laya_gates, dry_run=dry_run, now_ms=now_ms)
    v_roots = [pathlib.Path(v) for v in vault_roots] if vault_roots else []
    cand_dir = (v_roots[0] if v_roots else root) / SILENT_STONE_PROMPT_CANDIDATES_DIR
    cand_files = _forge_stone3_prompt_candidates(
        facet_hinge_stability, cand_dir=cand_dir, dry_run=dry_run, now_ms=now_ms, settlements=settlements,
    )
    return {
        "work_chains_audited": len(settlements),
        "drawer_priors_count": int(priors_doc["drawer_count"]),
        "drawer_vector_priors_path": str(priors_path),
        "f0_bus_refresh_receipt": bus_receipt,
        "dpo_pairs_exported": len(dpo_rows),
        "laya_calibration_gates": laya_gates,
        "laya_calibration_gates_path": str(gates_path),
        "prompt_candidates_dir": str(cand_dir),
        "prompt_candidate_files": cand_files,
    }


def build_prompt_facet_hinge_audit(
    settlements: list[dict[str, Any]],
    outcome_rows: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Merge settlement `prompt_facet_ids x hinge_transitions` into outcome audit rows & per-facet stability stats."""
    merged_outcomes = [dict(o) for o in outcome_rows]
    by_key = {(str(o.get("work_id") or ""), int(o.get("work_revision") or 1)): o for o in merged_outcomes if str(o.get("work_id") or "")}
    facet_stats: dict[str, dict[str, Any]] = {}
    for rec in settlements:
        _merge_one_settlement_into_prompt_audit(rec, by_key, merged_outcomes, facet_stats)
    finalized_stats = {
        fid: {
            **st,
            "avg_steps": round(st["steps_sum"] / max(1, st["total"]), 3),
            "zero_correction_rate": round(1.0 - (st["corrections"] / max(1, st["total"])), 4),
        }
        for fid, st in facet_stats.items()
    }
    return merged_outcomes, finalized_stats


def _accumulate_one_facet_audit_slot(
    slot: dict[str, Any],
    had_corr: bool,
    step_cnt: int,
    transitions: list[str],
    triage_opts: list[str],
) -> None:
    slot["total"] += 1
    slot["corrections"] += 1 if had_corr else 0
    slot["steps_sum"] += step_cnt
    for tr in transitions:
        slot["hinge_transition_counts"][tr] = int(slot["hinge_transition_counts"].get(tr) or 0) + 1
    for opt in triage_opts:
        slot["triage_optimization_counts"][opt] = int(slot["triage_optimization_counts"].get(opt) or 0) + 1


def _merge_one_settlement_into_prompt_audit(
    rec: Mapping[str, Any],
    by_key: Mapping[tuple[str, int], dict[str, Any]],
    merged_outcomes: list[dict[str, Any]],
    facet_stats: dict[str, dict[str, Any]],
) -> None:
    key = (str(rec.get("work_id") or ""), int(rec.get("work_revision") or 1))
    fids = [str(f).strip() for f in (rec.get("prompt_facet_ids") or ()) if str(f).strip()]
    if not fids:
        return
    had_corr = bool(rec.get("user_corrected_within_180s") or rec.get("fact_verified_outcome") == "USER_CORRECTED_NEGATIVE")
    transitions = [str(t) for t in (rec.get("hinge_transitions") or ()) if str(t).strip()]
    triage_opts = [str(t) for t in (rec.get("triage_optimizations") or ()) if str(t).strip()]
    step_cnt = int(rec.get("step_count") or len(rec.get("steps") or ()))
    for fid in fids:
        slot = facet_stats.setdefault(fid, {"total": 0, "corrections": 0, "steps_sum": 0, "hinge_transition_counts": {}, "triage_optimization_counts": {}})
        _accumulate_one_facet_audit_slot(slot, had_corr, step_cnt, transitions, triage_opts)
    existing = by_key.get(key)
    if existing is not None:
        existing["prompt_facet_ids"] = sorted(set(existing.get("prompt_facet_ids") or ()) | set(fids))
        return
    merged_outcomes.append({"work_id": key[0], "work_revision": key[1], "tier": "SILVER", "had_correction": had_corr, "prompt_facet_ids": fids, "hinge_transitions": transitions, "triage_optimizations": triage_opts, "step_count": step_cnt})


def _build_all_scope_clusters(
    verified_turns: list[dict[str, Any]],
    *,
    dag_roots: Mapping[str, str],
    embed_fn: Callable[[str], list[float]] | None,
    laya_port: Any,
    fast_polish_fn: Callable[[dict[str, Any]], dict[str, Any] | str] | None,
    is_foreground_busy_fn: Callable[[], bool] | None,
    metrics: dict[str, int],
) -> list[dict[str, Any]]:
    by_scope: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in verified_turns:
        by_scope[str(rec.get("scope_id") or "")].append(_seed_cluster_from_turn(rec, embed_fn, dag_roots=dag_roots))
    exported: list[dict[str, Any]] = []
    for scope_id in sorted(by_scope):
        for cl in _cluster_scope_seeds(by_scope[scope_id], laya_port=laya_port, metrics=metrics):
            distilled = _distill_cluster_with_fast_guard(
                cl, fast_polish_fn=fast_polish_fn, is_foreground_busy_fn=is_foreground_busy_fn, metrics=metrics,
            )
            exported.append(_finalize_cluster_export_record(cl, distilled))
    return exported
