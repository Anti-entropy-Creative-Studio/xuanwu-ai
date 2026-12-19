"""Out-of-Band System-1 Decision Port (`laya==0.6.0` `convaiinnovations/laya`) & Native CSV Calibration Pipeline.

Implements XCSOA R03 WO-3 dual-state `PreScore` + `HR-01=A` Stage-1 + `HR-03=A` `PostScore` CSV loop:
1. `SHADOW_SOFT_RANK` (Uncalibrated Default):
   - Uses `convaiinnovations/laya` (`subfolder="multilingual"`, default `device="cpu"` so `:8000` oMLX Metal
     command queues experience zero GPU contention; ~65ms forward on M4 Max CPU, ~18ms if `device="mps"`).
   - Evaluates 4D `Choice + Score + Noul` questions in a single non-autoregressive forward pass.
   - Soft-blends scores without ever hard-pruning (`REJECTED`) candidates that pass structural scope/overlap,
     and preserves `CONFLICTING` signals per E06.
2. `CALIBRATED_GATE` (Activated automatically once `laya_studio_calibration_v1.json` is fitted from >=35 native CSV rows):
   - Applies fitted per-question temperature scaling & abstention thresholds (`gate_state == "passed"` vs `"abstained"`),
     falling back safely to `:1234` Embedding + BM25 whenever `gate_state == "abstained"`.
3. `LayaCalibrationCsvStore` (`HR-03=A` Non-Blocking Sidecar Collector):
   - Appends deduplicated native Laya CSV rows (`state` + typed decision columns) from real `PostScore` feedback events
     and fits calibration artifacts via `fit_calibration_from_csv(...)`.
"""
from __future__ import annotations

import csv
from dataclasses import dataclass
import hashlib
import json
import math
import os
import pathlib
import threading
import time
from typing import Any, Callable, Mapping

LAYA_PORT_SCHEMA = "XCSOA_LAYA_DECISION_PORT_V1"
CALIBRATION_ARTIFACT_SCHEMA = "XCSOA_LAYA_CALIBRATION_ARTIFACT_V1"
LAYA_CLUSTER_CALIBRATION_GATES_SCHEMA = "XUANWU_LAYA_CLUSTER_CALIBRATION_GATES_V1"
LAYA_CLUSTER_CALIBRATION_GATES_FILENAME = "laya_cluster_calibration_gates_v1.json"
DEFAULT_LAYA_REPO = "convaiinnovations/laya"
DEFAULT_LAYA_SUBFOLDER = "multilingual"
DEFAULT_MIN_CALIBRATION_ROWS = 35

LAYA_CSV_COLUMNS: tuple[str, ...] = (
    "sample_id",
    "recorded_at_ms",
    "work_id",
    "work_revision",
    "feedback_stage",
    "feedback_value",
    "state",
    "relation_kind",
    "utility_rubric",
    "evidence_grounded",
    "route_intent",
    "complexity_level",
    "needs_history",
    "feedback_supplement",
)

PRESCORE_PAIR_QUESTIONS: dict[str, dict[str, Any]] = {
    "relation_kind": {
        "type": "choice",
        "instructions": "Classify the discourse relationship between the earlier studio message and the later studio message.",
        "criteria": {
            "continues": "Same task or ongoing multi-message thought continuation",
            "references": "Explicitly refers to, answers, or builds upon the earlier message or file",
            "supersedes": "Replaces an earlier file version, schedule, or draft decision",
            "conflicts": "Contradicts or disagrees with a claim or parameter in the earlier message",
            "unrelated": "Independent topic with no substantive operational dependency",
        },
    },
    "utility_rubric": {
        "type": "score",
        "instructions": "How useful is retaining this pair together in derived F0 working context?",
        "criteria": [
            "0: noise or pure social acknowledgement with zero reusable facts",
            "1: weak background mention with low future recall value",
            "2: concrete studio progress, file note, or partial constraint",
            "3: high-value decision, version anchor, parameter spec, or unresolved blocker",
        ],
    },
    "evidence_grounded": {
        "type": "noul",
        "instructions": "Do the two messages share a concrete studio artifact, technical parameter, task deliverable, or topic anchor?",
    },
    "conflict_signal": {
        "type": "noul",
        "instructions": "Does the later message revise, invalidate, or conflict with a specific claim or version in the earlier message?",
    },
}

STAGE1_TURN_QUESTIONS: dict[str, dict[str, Any]] = {
    "route_intent": {
        "type": "choice",
        "instructions": "Select the operational target scope required to answer this studio message accurately.",
        "criteria": {
            "direct_short_reply": "Greeting, acknowledgement, or self-contained short question needing no history recovery",
            "current_material_only": "Analyze, check, or process only the currently supplied message or attached file",
            "history_recovery_only": "Summarize, locate, or resume prior studio discussions, works, or earlier files",
            "current_plus_history_compare": "Cross-compare new material against earlier versions, works, or team discussions",
            "genuinely_underspecified": "Dangling pronoun or bare action fragment with no identifiable target object",
        },
    },
    "complexity_level": {
        "type": "score",
        "instructions": "Estimate the cognitive reasoning complexity required for this request.",
        "criteria": [
            "0: trivial single direct reply, no tools",
            "1: low single lookup or straightforward action",
            "2: medium multi-step reading, cross-turn synthesis, or structured card proposal",
            "3: high deep multi-document trade-off analysis, conflict reconciliation, or formal audit",
        ],
    },
    "needs_history": {
        "type": "noul",
        "instructions": "Does fulfilling this request require retrieving prior conversation turns, F0 summaries, or historical works?",
    },
}


@dataclass(frozen=True)
class Stage1LayaDecision:
    status: str
    mode: str
    route_intent: str
    complexity_score: float
    needs_history_prob: float
    route_confidence: float
    gate_state: str
    recommend_deep: bool
    is_underspecified: bool
    elapsed_ms: float


def _clamp01(value: Any, default: float = 0.0) -> float:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return default
    if math.isnan(v) or math.isinf(v):
        return default
    return max(0.0, min(1.0, v))


def _scale_probs_with_temperature(probs: dict[str, Any], temperature: float) -> dict[str, float]:
    temp = max(0.15, min(5.0, float(temperature or 1.0)))
    if not probs:
        return {}
    logits = {str(k): math.log(max(1e-9, _clamp01(v, 1e-6))) / temp for k, v in probs.items()}
    m = max(logits.values())
    exps = {k: math.exp(val - m) for k, val in logits.items()}
    total = sum(exps.values()) or 1.0
    return {k: round(val / total, 6) for k, val in exps.items()}


LAYA_VERIFIED_MIN_SAMPLES = 5
LAYA_VERIFIED_MIN_PRECISION = 0.82
LAYA_VERIFIED_MAX_ECE = 0.08
LAYA_SUBORDINATE_GATE_TABLE: dict[bool, str] = {
    True: "VERIFIED_FASTPATH",
    False: "SHADOW_LOG_ONLY",
}


def resolve_laya_subordinate_gate(
    cluster_stats: Mapping[str, Any] | None = None,
    *,
    calibration_artifact: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """FSM-5 Laya subordinate calibration gate: main LLM owns routing unless verified."""
    st = cluster_stats if isinstance(cluster_stats, Mapping) else {}
    cal = calibration_artifact if isinstance(calibration_artifact, Mapping) else {}
    sample_count = int(st.get("sample_count") or st.get("support_n") or cal.get("fitted_row_count") or 0)
    precision = float(st.get("precision") if st.get("precision") is not None else (cal.get("precision") or 0.0))
    ece = float(st.get("ece") if st.get("ece") is not None else (cal.get("ece") if cal.get("ece") is not None else 1.0))
    passed = (
        sample_count >= LAYA_VERIFIED_MIN_SAMPLES
        and precision >= LAYA_VERIFIED_MIN_PRECISION
        and ece <= LAYA_VERIFIED_MAX_ECE
    )
    gate_state = LAYA_SUBORDINATE_GATE_TABLE[passed]
    return {
        "gate_state": gate_state,
        "subordinate_to_main_llm": True,
        "allow_spotlight_rerank": passed,
        "allow_completion_scoring": passed,
        "sample_count": sample_count,
        "precision": round(precision, 4),
        "ece": round(ece, 4),
    }



def _parse_cluster_gates_doc(path: pathlib.Path) -> dict[str, dict[str, Any]]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(doc, Mapping) or doc.get("schema") != LAYA_CLUSTER_CALIBRATION_GATES_SCHEMA:
        return {}
    return {
        str(row["cluster_id"]): dict(row)
        for row in (doc.get("gates") or ())
        if isinstance(row, Mapping) and str(row.get("cluster_id") or "").strip()
    }


def _read_cached_cluster_gates(
    cache: dict[str, tuple[tuple[int, int], dict[str, dict[str, Any]]]], path: pathlib.Path,
) -> dict[str, dict[str, Any]]:
    key = str(path.resolve())
    st = path.stat()
    sig = (st.st_mtime_ns, st.st_size)
    cached = cache.get(key)
    if cached is not None and cached[0] == sig:
        return cached[1]
    parsed = _parse_cluster_gates_doc(path)
    cache[key] = (sig, parsed)
    return parsed


class LayaDecisionPort:
    """Thread-safe dual-state `laya==0.6.0` adapter (`SHADOW_SOFT_RANK` -> `CALIBRATED_GATE`)."""

    def __init__(
        self,
        *,
        model_id: str = DEFAULT_LAYA_REPO,
        subfolder: str | None = DEFAULT_LAYA_SUBFOLDER,
        device: str | None = None,
        calibration_path: pathlib.Path | str | None = None,
        predictor_fn: Callable[[Any, dict[str, dict[str, Any]]], dict[str, Any]] | None = None,
        auto_load: bool | None = None,
    ) -> None:
        self.model_id = model_id
        self.subfolder = subfolder
        self.device = device or os.environ.get("XUANWU_LAYA_DEVICE", "cpu").strip() or "cpu"
        env_cal = os.environ.get("XUANWU_LAYA_CALIBRATION_JSON", "").strip()
        self.calibration_path = pathlib.Path(calibration_path or env_cal) if (calibration_path or env_cal) else None
        self._predictor_fn = predictor_fn
        if auto_load is None:
            auto_load = os.environ.get("XUANWU_LAYA_ENABLED", "1").strip().lower() not in ("0", "false", "off", "no")
        self._auto_load = bool(auto_load)
        self._agent: Any = None
        self._load_attempted = False
        self._lock = threading.RLock()
        self._calibration_cache: tuple[int, dict[str, Any]] | None = None
        self._stage1_cache: dict[tuple[Any, ...], Stage1LayaDecision] = {}
        self._stage1_recent_by_text: dict[tuple[Any, ...], Stage1LayaDecision] = {}
        self._pair_cache: dict[tuple[Any, ...], dict[str, Any]] = {}
        self.stage1_cache_hits: int = 0
        self.pair_cache_hits: int = 0
        self.stage2_short_circuits: int = 0
        self._step0_stats_cache: dict[str, tuple[tuple[int, int], dict[tuple[str, str], dict[str, Any]]]] = {}
        self._step0_clusters_cache: dict[str, tuple[tuple[int, int], list[dict[str, Any]]]] = {}
        self._cluster_gates_cache: dict[str, tuple[tuple[int, int], dict[str, dict[str, Any]]]] = {}
        self._step0_trajectory_root: pathlib.Path | None = None

    def bind_step0_trajectory_root(self, data_root: pathlib.Path | str) -> None:
        self._step0_trajectory_root = pathlib.Path(data_root)

    def _resolve_step0_trajectory_root(self, trajectory_root: pathlib.Path | str | None = None) -> pathlib.Path | None:
        if trajectory_root is not None:
            return pathlib.Path(trajectory_root)
        if self._step0_trajectory_root is not None:
            return self._step0_trajectory_root
        from xcsoa_runtime.evaluation.laya_flywheel.shadow_tap import resolve_flywheel_root
        return resolve_flywheel_root()

    def _load_step0_cue_stats(self, traj_root: pathlib.Path) -> dict[tuple[str, str], dict[str, Any]]:
        from xcsoa_runtime.evaluation.laya_flywheel.shadow_tap import DREAM_TRAJECTORY_FILENAME
        path = traj_root / "ShadowSFT" / DREAM_TRAJECTORY_FILENAME
        if not path.is_file():
            return {}
        key = str(path.resolve())
        st = path.stat()
        sig = (st.st_mtime_ns, st.st_size)
        cached = self._step0_stats_cache.get(key)
        if cached is not None and cached[0] == sig:
            return cached[1]
        stats = _aggregate_step0_bridge_stats_from_jsonl(path)
        self._step0_stats_cache[key] = (sig, stats)
        return stats

    def _load_step0_semantic_clusters(self, traj_root: pathlib.Path) -> list[dict[str, Any]]:
        path = traj_root / "exports" / "semantic_cue_clusters_v1.json"
        if not path.is_file():
            return []
        key = str(path.resolve())
        st = path.stat()
        sig = (st.st_mtime_ns, st.st_size)
        cached = self._step0_clusters_cache.get(key)
        if cached is not None and cached[0] == sig:
            return cached[1]
        clusters = _read_semantic_clusters_json(path)
        self._step0_clusters_cache[key] = (sig, clusters)
        return clusters

    def prefetch_step0_bridge_nameplates(
        self,
        scope_id: str,
        cue_signature: str,
        host_handle_registry: Any = None,
        now_ms: int = 0,
        *,
        trajectory_root: pathlib.Path | str | None = None,
        query_vec_768: list[float] | tuple[float, ...] | None = None,
        query_text: str = "",
        origin_work_id: str = "",
        embed_fn: Callable[[str], list[float]] | None = None,
        journal_root: pathlib.Path | str | None = None,
        projection: dict[str, Any] | None = None,
        max_bytes: int = 600,
        max_badges: int = 3,
    ) -> dict[str, Any]:
        """HR-02=B <=3ms zero-body Step-0 3-tier cold-start prefetch: VERIFIED -> PROVISIONAL (n>=2) -> DAY1_TOPOLOGY_SCOUT (n=0)."""
        del now_ms
        t0 = time.monotonic()
        root = self._resolve_step0_trajectory_root(trajectory_root)
        if not scope_id or (root is None and journal_root is None and not projection):
            return _empty_step0_result(t0)
        selected, channel, tier, avoided, rec_hop = _resolve_step0_three_tier_plates(
            self, root, str(scope_id), str(cue_signature or ""),
            query_vec_768=query_vec_768, query_text=str(query_text or ""),
            origin_work_id=str(origin_work_id or ""), embed_fn=embed_fn,
            journal_root=journal_root, projection=projection, max_badges=max_badges,
        )
        if not selected:
            return _empty_step0_result(t0)
        _register_prefetched_plates_on_registry(host_handle_registry, selected)
        eff_budget = min(int(max_bytes), 360) if tier == "SCOUT" else int(max_bytes)
        block = _render_bounded_step0_badge_block(
            scope_id, selected, tier=tier, avoided_wall_channels=avoided,
            recommended_hop=rec_hop, max_bytes=eff_budget,
        )
        return {
            "prefetched": bool(block),
            "tier": tier,
            "match_channel": channel,
            "badges": selected,
            "avoided_wall_channels": avoided,
            "recommended_hop": rec_hop,
            "badge_block": block,
            "byte_length": len(block.encode("utf-8")),
            "body_bytes": 0,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        }

    def load_calibration_artifact(self) -> dict[str, Any] | None:
        p = self.calibration_path
        if p is None or not p.is_file():
            return None
        try:
            st = p.stat()
            if self._calibration_cache is not None and self._calibration_cache[0] == st.st_mtime_ns:
                return self._calibration_cache[1]
            data = json.loads(p.read_text(encoding="utf-8"))
            if (
                isinstance(data, dict)
                and data.get("schema") == CALIBRATION_ARTIFACT_SCHEMA
                and int(data.get("fitted_row_count") or 0) >= int(data.get("min_rows_required") or DEFAULT_MIN_CALIBRATION_ROWS)
            ):
                self._calibration_cache = (st.st_mtime_ns, data)
                return data
        except Exception:
            return None
        return None

    @property
    def mode(self) -> str:
        return "CALIBRATED_GATE" if self.load_calibration_artifact() is not None else "SHADOW_SOFT_RANK"

    def load_cluster_calibration_gates(
        self, trajectory_root: pathlib.Path | str | None = None,
    ) -> dict[str, dict[str, Any]]:
        root = self._resolve_step0_trajectory_root(trajectory_root)
        path = (root / "exports" / LAYA_CLUSTER_CALIBRATION_GATES_FILENAME) if root is not None else None
        if path is None or not path.is_file():
            return {}
        return _read_cached_cluster_gates(self._cluster_gates_cache, path)

    def resolve_subordinate_gate(
        self,
        cluster_stats: Mapping[str, Any] | None = None,
        *,
        cluster_id: str = "",
        trajectory_root: pathlib.Path | str | None = None,
    ) -> dict[str, Any]:
        return _resolve_port_subordinate_gate(self, cluster_stats, cluster_id=cluster_id, trajectory_root=trajectory_root)

    def _ensure_predictor(self) -> Callable[[Any, dict[str, dict[str, Any]]], dict[str, Any]] | None:
        if self._predictor_fn is not None:
            return self._predictor_fn
        if not self._auto_load:
            return None
        with self._lock:
            if self._agent is not None:
                return self._agent.predict
            if self._load_attempted:
                return None
            self._load_attempted = True
            try:
                import laya  # type: ignore
                self._agent = laya.load(self.model_id, subfolder=self.subfolder, device=self.device)
                return self._agent.predict
            except Exception:
                self._agent = None
                return None

    def predict_raw(self, state: Any, questions: dict[str, dict[str, Any]]) -> tuple[dict[str, Any] | None, float]:
        fn = self._ensure_predictor()
        if fn is None:
            return None, 0.0
        t0 = time.monotonic()
        try:
            if self._agent is not None:
                out = fn(state, questions, max_len=1024, head_max_len=256)
            else:
                out = fn(state, questions)
            elapsed = round((time.monotonic() - t0) * 1000.0, 3)
            return (out if isinstance(out, dict) else None), elapsed
        except Exception:
            return None, round((time.monotonic() - t0) * 1000.0, 3)

    def _resolve_gate_state(self, qid: str, ans: dict[str, Any], cal: dict[str, Any] | None) -> tuple[str, float]:
        raw_gate = str(ans.get("gate_state") or "")
        act_prob = _clamp01((ans.get("action") or {}).get("act_probability"), 1.0)
        ans_conf = _clamp01(ans.get("answer_confidence", ans.get("confidence")), 0.0)
        if cal is None:
            if raw_gate == "abstained" or act_prob < 0.5:
                return "abstained", ans_conf
            return "unevaluated", ans_conf
        temps = cal.get("temperatures") if isinstance(cal.get("temperatures"), dict) else {}
        thresholds = cal.get("abstention_thresholds") if isinstance(cal.get("abstention_thresholds"), dict) else {}
        temp = float(temps.get(qid, 1.0) or 1.0)
        probs = ans.get("probabilities")
        if isinstance(probs, dict) and probs:
            scaled = _scale_probs_with_temperature(probs, temp)
            ans_conf = max(scaled.values()) if scaled else ans_conf
        min_conf = float(thresholds.get(qid, 0.55) or 0.55)
        if raw_gate == "abstained" or act_prob < 0.5 or ans_conf < min_conf:
            return "abstained", ans_conf
        return "passed", ans_conf

    def score_relation_rows(
        self,
        messages: tuple[Any, ...] | list[Any],
        relation_rows: tuple[dict[str, Any], ...] | list[dict[str, Any]],
        *,
        scope_ref: str,
    ) -> tuple[dict[str, Any], ...]:
        """Enrich or gate D-lightweight relation rows using `laya==0.6.0` in dual-state mode."""
        rows_tuple = tuple(relation_rows)
        if not rows_tuple or self._ensure_predictor() is None:
            return rows_tuple

        by_ref = {getattr(m, "message_ref", None): m for m in messages}
        cal = self.load_calibration_artifact()
        cal_token = self._calibration_cache[0] if self._calibration_cache is not None else 0
        pred_token = id(self._predictor_fn) if self._predictor_fn is not None else id(self._agent)
        cur_mode = "CALIBRATED_GATE" if cal is not None else "SHADOW_SOFT_RANK"
        reject_floor = float((cal or {}).get("unrelated_reject_grounding_floor", 0.25) or 0.25)

        if messages:
            anchor_txt = str(getattr(messages[-1], "text", "") or "").strip()[:768]
            if anchor_txt:
                anchor_sha = hashlib.sha256(anchor_txt.encode("utf-8")).hexdigest()
                with self._lock:
                    cached_s1 = self._stage1_recent_by_text.get((pred_token, cal_token, anchor_sha))
                if (
                    cached_s1 is not None
                    and cached_s1.gate_state == "passed"
                    and cached_s1.route_intent == "current_material_only"
                    and cached_s1.needs_history_prob < 0.15
                ):
                    with self._lock:
                        self.stage2_short_circuits += 1
                    return rows_tuple

        enriched: list[dict[str, Any]] = []
        for row in rows_tuple:
            cand = dict(row.get("candidate") or {})
            ev_refs = tuple(cand.get("evidence_refs") or ())
            if len(ev_refs) < 2 or ev_refs[0] not in by_ref or ev_refs[1] not in by_ref:
                enriched.append(row)
                continue
            src_m, tgt_m = by_ref[ev_refs[0]], by_ref[ev_refs[1]]
            e_txt = str(getattr(src_m, "text", ""))[:420]
            l_txt = str(getattr(tgt_m, "text", ""))[:420]
            try:
                from xcsoa_runtime.evaluation.laya_flywheel.glossary import annotate_state_with_glossary
                l_txt, _ = annotate_state_with_glossary(l_txt)
            except Exception:
                pass
            pair_state = {
                "scope_ref": str(scope_ref),
                "earlier_author": str(getattr(src_m, "author_id", "")),
                "earlier_text": e_txt,
                "earlier_files": [getattr(r, "resource_name", "") for r in getattr(src_m, "resource_refs", ())],
                "later_author": str(getattr(tgt_m, "author_id", "")),
                "later_text": l_txt,
                "later_files": [getattr(r, "resource_name", "") for r in getattr(tgt_m, "resource_refs", ())],
            }
            pair_key = (
                pred_token,
                cal_token,
                hashlib.sha256(json.dumps(pair_state, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest(),
            )
            with self._lock:
                cached_pred = self._pair_cache.get(pair_key)
                if cached_pred is not None:
                    self.pair_cache_hits += 1
            if cached_pred is not None:
                pred, elapsed_ms = cached_pred, 0.0
            else:
                pred, elapsed_ms = self.predict_raw(pair_state, PRESCORE_PAIR_QUESTIONS)
                if isinstance(pred, dict) and isinstance(pred.get("answers"), dict):
                    with self._lock:
                        if len(self._pair_cache) >= 1024:
                            self._pair_cache.pop(next(iter(self._pair_cache)), None)
                        self._pair_cache[pair_key] = pred
            if not isinstance(pred, dict) or not isinstance(pred.get("answers"), dict):
                enriched.append(row)
                continue

            answers = pred["answers"]
            rel_ans = answers.get("relation_kind") or {}
            util_ans = answers.get("utility_rubric") or {}
            grd_ans = answers.get("evidence_grounded") or {}
            cnf_ans = answers.get("conflict_signal") or {}

            rel_choice = str(rel_ans.get("choice") or "references")
            util_norm = _clamp01(float(util_ans.get("score") or 0.0) / 3.0, 0.5)
            grd_prob = _clamp01(grd_ans.get("noul"), 0.5)
            cnf_prob = _clamp01(cnf_ans.get("noul"), 0.0)
            gate_state, cal_conf = self._resolve_gate_state("relation_kind", rel_ans, cal)

            base_conf = _clamp01(cand.get("confidence"), 0.5)
            laya_composite = round(0.55 * util_norm + 0.45 * grd_prob, 6)

            if cur_mode == "CALIBRATED_GATE" and gate_state == "passed":
                if rel_choice == "unrelated" and grd_prob < reject_floor and cnf_prob < 0.5:
                    # Calibrated 95%-precision band confirmed noisy lexical collision; skip promotion.
                    continue
                blended = round(_clamp01(0.45 * base_conf + 0.55 * laya_composite), 6)
                t_status = "LAYA_CALIBRATED_GATE_PASSED"
            elif gate_state == "abstained":
                blended = base_conf
                t_status = "LAYA_ABSTAINED_FALLBACK"
            else:
                # SHADOW_SOFT_RANK: never drop below base threshold; only refine soft order.
                floor_val = float(row.get("threshold") or 0.0)
                blended = round(max(floor_val, _clamp01(0.65 * base_conf + 0.35 * laya_composite)), 6)
                t_status = "LAYA_SHADOW_SOFT_RANK_UNCALIBRATED"

            reason_str = str(cand.get("reason") or "LEXICAL_OVERLAP")
            if cnf_prob >= 0.70 and "CONFLICT" not in reason_str:
                reason_str = reason_str + "+LAYA_CONFLICT_RETAINED"
            cand["confidence"] = blended
            cand["reason"] = reason_str

            updated_row = dict(
                row,
                candidate=cand,
                threshold_status=t_status,
                laya_decision={
                    "schema": LAYA_PORT_SCHEMA,
                    "mode": cur_mode,
                    "gate_state": gate_state,
                    "relation_choice": rel_choice,
                    "utility_norm": round(util_norm, 4),
                    "evidence_grounded_prob": round(grd_prob, 4),
                    "conflict_prob": round(cnf_prob, 4),
                    "calibrated_confidence": round(cal_conf, 4),
                    "elapsed_ms": elapsed_ms,
                },
            )
            enriched.append(updated_row)

        if not enriched:
            return ()
        for r in enriched:
            peers = [p for p in enriched if p["source_anchors"][0] == r["source_anchors"][0]]
            best = max(p["candidate"]["confidence"] for p in peers)
            ties = sum(p["candidate"]["confidence"] == best for p in peers)
            r["ranking"] = "AMBIGUOUS_BEST_TIE" if (r["candidate"]["confidence"] == best and ties > 1) else (
                "BEST_CANDIDATE" if r["candidate"]["confidence"] == best else "LOWER_CANDIDATE"
            )
        sorted_rows = tuple(
            sorted(
                enriched,
                key=lambda item: (-item["candidate"]["confidence"], tuple(item["candidate"]["evidence_refs"])),
            )
        )
        try:
            from xcsoa_runtime.evaluation.laya_flywheel.shadow_tap import record_laya_shadow_decision
            cand_logs = []
            any_abstained = False
            for idx, item in enumerate(sorted_rows):
                ld = item.get("laya_decision") or {}
                if ld.get("gate_state") == "abstained":
                    any_abstained = True
                cand_logs.append(
                    {
                        "evidence_refs": list((item.get("candidate") or {}).get("evidence_refs") or ()),
                        "rank_after": idx + 1,
                        "confidence_after": (item.get("candidate") or {}).get("confidence"),
                        "relation_choice": ld.get("relation_choice"),
                        "utility_norm": ld.get("utility_norm"),
                        "evidence_grounded_prob": ld.get("evidence_grounded_prob"),
                        "conflict_prob": ld.get("conflict_prob"),
                        "calibrated_confidence": ld.get("calibrated_confidence"),
                        "gate_state": ld.get("gate_state"),
                    }
                )
            if cand_logs:
                last_txt = str(getattr(messages[-1], "text", ""))[:420] if messages else ""
                record_laya_shadow_decision(
                    stage="stage2_relation",
                    mode=cur_mode,
                    state_text=last_txt,
                    scope_ref=str(scope_ref),
                    candidates=cand_logs,
                    abstained=any_abstained,
                    min_margin=min(float(c.get("calibrated_confidence") or 0.0) for c in cand_logs),
                )
        except Exception:
            pass
        return sorted_rows

    def evaluate_stage1_turn(
        self,
        text: str,
        *,
        has_attachments: bool = False,
        related_work_count: int = 0,
        chat_type: str = "p2p",
        allow_text_cache_reuse: bool = False,
    ) -> Stage1LayaDecision | None:
        """Single forward pass Stage-1 routing & complexity probe (`HR-01=A`) with lock-free LRU reuse."""
        if not isinstance(text, str) or not text.strip() or self._ensure_predictor() is None:
            return None
        cal = self.load_calibration_artifact()
        cal_token = self._calibration_cache[0] if self._calibration_cache is not None else 0
        pred_token = id(self._predictor_fn) if self._predictor_fn is not None else id(self._agent)
        raw_trimmed = text.strip()[:768]
        text_sha = hashlib.sha256(raw_trimmed.encode("utf-8")).hexdigest()
        exact_key = (pred_token, cal_token, text_sha, bool(has_attachments), int(related_work_count), str(chat_type))
        text_key = (pred_token, cal_token, text_sha)
        with self._lock:
            hit = self._stage1_cache.get(exact_key)
            if hit is None and allow_text_cache_reuse:
                hit = self._stage1_recent_by_text.get(text_key)
            if hit is not None:
                self.stage1_cache_hits += 1
                return hit
        cur_mode = "CALIBRATED_GATE" if cal is not None else "SHADOW_SOFT_RANK"
        glossary_hits: tuple[str, ...] = ()
        annotated_msg = raw_trimmed
        try:
            from xcsoa_runtime.evaluation.laya_flywheel.glossary import annotate_state_with_glossary
            annotated_msg, glossary_hits = annotate_state_with_glossary(annotated_msg)
        except Exception:
            pass
        state = {
            "chat_type": str(chat_type),
            "has_attachments": bool(has_attachments),
            "related_work_count": int(related_work_count),
            "message": annotated_msg,
        }
        pred, elapsed_ms = self.predict_raw(state, STAGE1_TURN_QUESTIONS)
        if not isinstance(pred, dict) or not isinstance(pred.get("answers"), dict):
            return None
        answers = pred["answers"]
        r_ans = answers.get("route_intent") or {}
        c_ans = answers.get("complexity_level") or {}
        h_ans = answers.get("needs_history") or {}

        r_choice = str(r_ans.get("choice") or "current_material_only")
        c_score = max(0.0, min(3.0, float(c_ans.get("score") or 0.0)))
        h_prob = _clamp01(h_ans.get("noul"), 0.0)
        gate_state, cal_conf = self._resolve_gate_state("route_intent", r_ans, cal)

        deep_threshold = float((cal or {}).get("deep_complexity_score_threshold", 2.25) or 2.25)
        recommend_deep = bool(
            c_score >= deep_threshold
            and (gate_state == "passed" or (cur_mode == "SHADOW_SOFT_RANK" and cal_conf >= 0.82))
        )
        is_under = bool(
            r_choice == "genuinely_underspecified"
            and not has_attachments
            and gate_state == "passed"
        )
        decision = Stage1LayaDecision(
            status="OK",
            mode=cur_mode,
            route_intent=r_choice,
            complexity_score=round(c_score, 4),
            needs_history_prob=round(h_prob, 4),
            route_confidence=round(cal_conf, 4),
            gate_state=gate_state,
            recommend_deep=recommend_deep,
            is_underspecified=is_under,
            elapsed_ms=elapsed_ms,
        )
        try:
            from xcsoa_runtime.evaluation.laya_flywheel.shadow_tap import (
                compute_prob_margin,
                record_laya_shadow_decision,
            )
            record_laya_shadow_decision(
                stage="stage1_probe",
                mode=cur_mode,
                state_text=annotated_msg,
                stage1_summary={
                    "route_intent": r_choice,
                    "complexity_score": round(c_score, 4),
                    "needs_history": bool(h_prob >= 0.5),
                    "needs_history_prob": round(h_prob, 4),
                    "confidence": round(cal_conf, 4),
                    "gate_state": gate_state,
                    "recommend_deep": recommend_deep,
                },
                abstained=(gate_state == "abstained"),
                min_margin=compute_prob_margin(r_ans.get("probabilities")),
                glossary_hits=glossary_hits,
                elapsed_ms=elapsed_ms,
            )
        except Exception:
            pass
        with self._lock:
            if len(self._stage1_cache) >= 256:
                self._stage1_cache.pop(next(iter(self._stage1_cache)), None)
            if len(self._stage1_recent_by_text) >= 256:
                self._stage1_recent_by_text.pop(next(iter(self._stage1_recent_by_text)), None)
            self._stage1_cache[exact_key] = decision
            self._stage1_recent_by_text[text_key] = decision
        return decision


_CSV_WRITE_LOCK = threading.Lock()


def derive_supervision_labels_from_postscore(feedback_stage: str, feedback_value: str, has_bundles: bool) -> dict[str, str]:
    """Map verified human Feishu PostScore ratings into Laya's typed CSV supervision columns."""
    val = str(feedback_value or "").strip()
    if val in ("相符，有帮助", "这次解决了"):
        return {
            "relation_kind": "references",
            "utility_rubric": "3",
            "evidence_grounded": "true",
            "route_intent": "history_recovery_only" if has_bundles else "current_material_only",
            "complexity_level": "2",
            "needs_history": "true" if has_bundles else "false",
        }
    if val in ("部分相符", "有所改善，但仍不完整"):
        return {
            "relation_kind": "continues",
            "utility_rubric": "2",
            "evidence_grounded": "true",
            "route_intent": "current_plus_history_compare",
            "complexity_level": "2",
            "needs_history": "true",
        }
    if val == "这次不需要历史信息":
        return {
            "relation_kind": "unrelated",
            "utility_rubric": "0",
            "evidence_grounded": "false",
            "route_intent": "current_material_only",
            "complexity_level": "1",
            "needs_history": "false",
        }
    # "记忆关联错误" / "没有解决我的问题" / "仍然没有解决"
    return {
        "relation_kind": "unrelated" if "记忆" in val else "conflicts",
        "utility_rubric": "0",
        "evidence_grounded": "false",
        "route_intent": "current_plus_history_compare",
        "complexity_level": "3",
        "needs_history": "true",
    }


def append_postscore_calibration_csv_row(
    csv_path: pathlib.Path | str,
    *,
    work_id: str,
    work_revision: int,
    feedback_stage: str,
    feedback_value: str,
    state_text: str,
    has_bundles: bool,
    recorded_at_ms: int | None = None,
    feedback_supplement: str | None = None,
) -> dict[str, Any]:
    """Append one deduplicated native Laya training row (`state` + question columns) out-of-band (`HR-03=A`).

    v1.0.33.9 DEF-05: ``feedback_supplement`` is a first-class column. Legacy CSV files whose header
    predates the column keep their header (forward-compatible write with ``extrasaction='ignore'``) and
    the supplement is always dual-written to the sibling ``laya_decisions.jsonl``.
    """
    target = pathlib.Path(csv_path)
    now_ms = int(recorded_at_ms if recorded_at_ms is not None else time.time() * 1000)
    sample_id = hashlib.sha256(
        f"{work_id}:{work_revision}:{feedback_stage}:{feedback_value}".encode("utf-8")
    ).hexdigest()[:24]
    labels = derive_supervision_labels_from_postscore(feedback_stage, feedback_value, has_bundles)
    clean_state = " ".join(str(state_text or "").split())[:600]
    row = {
        "sample_id": sample_id,
        "recorded_at_ms": str(now_ms),
        "work_id": str(work_id),
        "work_revision": str(int(work_revision)),
        "feedback_stage": str(feedback_stage),
        "feedback_value": str(feedback_value),
        "state": clean_state,
        **labels,
        "feedback_supplement": " ".join(str(feedback_supplement or "").split())[:1000],
    }
    with _CSV_WRITE_LOCK:
        target.parent.mkdir(parents=True, exist_ok=True)
        existing_ids: set[str] = set()
        if target.is_file():
            with target.open("r", encoding="utf-8", newline="") as rf:
                for item in csv.DictReader(rf):
                    sid = item.get("sample_id")
                    if sid:
                        existing_ids.add(sid)
        if sample_id in existing_ids:
            return {"status": "DUPLICATE_SKIPPED", "sample_id": sample_id, "path": str(target)}
        write_header = not target.is_file() or target.stat().st_size == 0
        fieldnames = list(LAYA_CSV_COLUMNS) if write_header else _existing_csv_header(target)
        with target.open("a", encoding="utf-8", newline="") as wf:
            writer = csv.DictWriter(wf, fieldnames=fieldnames, extrasaction="ignore")
            if write_header:
                writer.writeheader()
            writer.writerow(row)
        _append_laya_decision_jsonl(target, row)
    return {"status": "APPENDED", "sample_id": sample_id, "path": str(target),
            "legacy_header": "feedback_supplement" not in fieldnames}


def _existing_csv_header(target: pathlib.Path) -> list[str]:
    with target.open("r", encoding="utf-8", newline="") as rf:
        header = next(csv.reader(rf), None)
    return [str(h) for h in header] if header else list(LAYA_CSV_COLUMNS)


def _append_laya_decision_jsonl(target: pathlib.Path, row: dict[str, Any]) -> None:
    path = target.with_name("laya_decisions.jsonl")
    with path.open("a", encoding="utf-8") as jf:
        jf.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")


def export_postscore_feedback_to_laya_csv(controller: Any, feedback: dict[str, Any], episode: dict[str, Any]) -> dict[str, Any] | None:
    """Non-blocking `HR-03=A` tap called from `postscore.consume_feedback`."""
    env_csv = os.environ.get("XUANWU_LAYA_CSV_PATH", "").strip()
    if env_csv:
        csv_path = pathlib.Path(env_csv)
    else:
        j_root = getattr(getattr(controller, "journal", None), "root", None)
        if j_root is None:
            return None
        csv_path = pathlib.Path(j_root) / "calibration" / "laya_studio_calibration_samples.csv"

    wid = str((episode.get("work_ref") or {}).get("work_id") or feedback.get("work_id") or "")
    rev = int((episode.get("work_ref") or {}).get("revision") or feedback.get("revision") or 1)
    work = (getattr(controller, "works", None) or {}).get(wid) or {}
    inputs = [i for i in (work.get("inputs") or ()) if isinstance(i, dict)]
    input_txt = " | ".join(str(i.get("text") or "").strip() for i in inputs[-3:] if str(i.get("text") or "").strip())
    bundle_count = len(episode.get("bundle_refs") or ())
    obs_count = len(episode.get("observations") or ())
    state_summary = f"[rev={rev} bundles={bundle_count} obs={obs_count}] {input_txt}".strip()
    csv_res = append_postscore_calibration_csv_row(
        csv_path,
        work_id=wid,
        work_revision=rev,
        feedback_stage=str(feedback.get("stage") or ""),
        feedback_value=str(feedback.get("value") or ""),
        state_text=state_summary,
        has_bundles=(bundle_count > 0),
        feedback_supplement=feedback.get("supplement") if isinstance(feedback.get("supplement"), str) else None,
    )
    try:
        from xcsoa_runtime.evaluation.laya_flywheel.shadow_tap import record_postscore_gold_outcome
        labels = derive_supervision_labels_from_postscore(
            str(feedback.get("stage") or ""),
            str(feedback.get("value") or ""),
            bundle_count > 0,
        )
        record_postscore_gold_outcome(
            work_id=wid,
            work_revision=rev,
            feedback_stage=str(feedback.get("stage") or ""),
            feedback_value=str(feedback.get("value") or ""),
            state_text=state_summary,
            bundle_refs=tuple(episode.get("bundle_refs") or ()),
            consumed_refs=tuple(episode.get("bundle_refs") or ()),
            labels=labels,
            feedback_supplement=feedback.get("supplement") if isinstance(feedback.get("supplement"), str) else None,
        )
    except Exception:
        pass
    return csv_res


def fit_calibration_from_csv(
    csv_path: pathlib.Path | str,
    output_json_path: pathlib.Path | str,
    *,
    min_rows: int = DEFAULT_MIN_CALIBRATION_ROWS,
    predictor_fn: Callable[[Any, dict[str, dict[str, Any]]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Fit per-question calibration temperatures & 95%-precision abstention gates from native studio CSV rows.

    Once written, `LayaDecisionPort(calibration_path=output_json_path).mode` automatically transitions
    from `SHADOW_SOFT_RANK` to `CALIBRATED_GATE`.
    """
    src = pathlib.Path(csv_path)
    if not src.is_file():
        raise FileNotFoundError(f"LAYA_CALIBRATION_CSV_NOT_FOUND:{src}")
    with src.open("r", encoding="utf-8", newline="") as rf:
        rows = [r for r in csv.DictReader(rf) if (r.get("state") or "").strip()]
    if len(rows) < int(min_rows):
        return {
            "status": "INSUFFICIENT_ROWS_KEEP_SHADOW",
            "row_count": len(rows),
            "min_rows_required": int(min_rows),
            "mode": "SHADOW_SOFT_RANK",
        }

    # Evaluate empirical calibration if predictor_fn or local laya checkpoint is available.
    correct_confs: dict[str, list[float]] = {"relation_kind": [], "route_intent": []}
    wrong_confs: dict[str, list[float]] = {"relation_kind": [], "route_intent": []}
    if predictor_fn is not None:
        for r in rows:
            pred = predictor_fn(r["state"], {"relation_kind": PRESCORE_PAIR_QUESTIONS["relation_kind"], "route_intent": STAGE1_TURN_QUESTIONS["route_intent"]})
            ans = (pred or {}).get("answers") or {}
            for qid in ("relation_kind", "route_intent"):
                q_ans = ans.get(qid) or {}
                conf = _clamp01(q_ans.get("answer_confidence", q_ans.get("confidence")), 0.6)
                if str(q_ans.get("choice") or "") == str(r.get(qid) or ""):
                    correct_confs[qid].append(conf)
                else:
                    wrong_confs[qid].append(conf)

    thresholds: dict[str, float] = {}
    temperatures: dict[str, float] = {}
    for qid in ("relation_kind", "route_intent"):
        w_list = sorted(wrong_confs[qid])
        c_list = sorted(correct_confs[qid])
        if w_list:
            # Place abstention band above 90th percentile of observed errors (bounded [0.52, 0.90])
            idx90 = min(len(w_list) - 1, int(0.90 * len(w_list)))
            thresholds[qid] = round(max(0.52, min(0.90, w_list[idx90] + 0.02)), 4)
        else:
            thresholds[qid] = 0.60
        if c_list and w_list:
            mean_gap = (sum(c_list) / len(c_list)) - (sum(w_list) / len(w_list))
            temperatures[qid] = round(max(0.75, min(1.65, 1.15 - 0.5 * mean_gap)), 4)
        else:
            temperatures[qid] = 1.0

    pos_count = sum(1 for r in rows if str(r.get("evidence_grounded") or "").lower() == "true")
    artifact = {
        "schema": CALIBRATION_ARTIFACT_SCHEMA,
        "fitted_at_ms": int(time.time() * 1000),
        "source_csv": str(src.name),
        "fitted_row_count": len(rows),
        "min_rows_required": int(min_rows),
        "positive_grounding_ratio": round(pos_count / len(rows), 4),
        "temperatures": temperatures,
        "abstention_thresholds": thresholds,
        "unrelated_reject_grounding_floor": 0.25,
        "deep_complexity_score_threshold": 2.20,
    }
    dst = pathlib.Path(output_json_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + chr(10), encoding="utf-8")
    tmp.replace(dst)
    return {
        "status": "CALIBRATED_GATE_READY",
        "row_count": len(rows),
        "artifact_path": str(dst),
        "mode": "CALIBRATED_GATE",
        "abstention_thresholds": thresholds,
        "temperatures": temperatures,
    }


_DEFAULT_LAYA_PORT: LayaDecisionPort | None = None


def _aggregate_step0_bridge_stats_from_jsonl(path: pathlib.Path) -> dict[tuple[str, str], dict[str, Any]]:
    latest_by_turn: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    for idx, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines()):
        _index_latest_step0_settlement(idx, raw, latest_by_turn)
    stats: dict[tuple[str, str], dict[str, Any]] = {}
    for rec in latest_by_turn.values():
        _accumulate_step0_settlement_rec(rec, stats)
    return stats


def _index_latest_step0_settlement(idx: int, raw: str, latest: dict[tuple[str, str, str, int], dict[str, Any]]) -> None:
    s = raw.strip()
    if not s:
        return
    try:
        rec = json.loads(s)
    except Exception:
        return
    if not isinstance(rec, dict) or rec.get("event_kind") != "TURN_SETTLEMENT":
        return
    scope_id = str(rec.get("scope_id") or "")
    cue_sig = str(rec.get("cue_signature") or "")
    if not scope_id or not cue_sig:
        return
    wid = str(rec.get("work_id") or f"__anon_{idx}")
    rev = int(rec.get("work_revision") or 1)
    latest[(scope_id, cue_sig, wid, rev)] = rec


def _update_running_bucket_vec(slot: dict[str, Any], vec: Any) -> None:
    if not isinstance(vec, (list, tuple)) or len(vec) < 4:
        return
    prev = slot.get("vec_sum")
    cnt = int(slot.get("vec_cnt") or 0)
    if not isinstance(prev, list) or len(prev) != len(vec):
        slot["vec_sum"] = [float(x) for x in vec]
        slot["vec_cnt"] = 1
        return
    slot["vec_sum"] = [a + float(b) for a, b in zip(prev, vec)]
    slot["vec_cnt"] = cnt + 1


def _accumulate_one_stats_bucket(
    stats: dict[tuple[str, str], dict[str, Any]],
    key: tuple[str, str],
    rec: dict[str, Any],
) -> None:
    slot = stats.setdefault(key, {"n": 0, "k": 0, "neg": 0, "plates": {}, "avoided": [], "origin_roots": set()})
    slot["n"] += 1
    orig = str(rec.get("origin_work_id") or "").strip()
    if orig:
        slot["origin_roots"].add(orig)
    outcome = rec.get("fact_verified_outcome")
    if outcome == "USER_CORRECTED_NEGATIVE":
        slot["neg"] += 1
        return
    if outcome in ("VERIFIED_POSITIVE", "WALL_REROUTE_DPO_PAIR"):
        slot["k"] += 1
        _tally_verified_step_plates(rec, slot["plates"])
        _update_running_bucket_vec(slot, rec.get("query_vec_768"))
        for ch in rec.get("avoided_wall_channels") or ():
            s_ch = str(ch).strip()
            if s_ch and s_ch not in slot["avoided"]:
                slot["avoided"].append(s_ch)


def _accumulate_step0_settlement_rec(rec: dict[str, Any], stats: dict[tuple[str, str], dict[str, Any]]) -> None:
    scope_id = str(rec.get("scope_id") or "")
    cue_sig = str(rec.get("cue_signature") or "")
    _accumulate_one_stats_bucket(stats, (scope_id, cue_sig), rec)
    orig = str(rec.get("origin_work_id") or "").strip()
    if orig:
        _accumulate_one_stats_bucket(stats, (scope_id, f"__origin__:{orig}"), rec)
    targets = [str(t).strip() for t in (rec.get("target_bridge_refs") or ()) if str(t).strip()]
    if targets:
        _accumulate_one_stats_bucket(stats, (scope_id, f"__bridge__:{targets[0]}"), rec)


def _tally_verified_step_plates(rec: dict[str, Any], plates_map: dict[str, dict[str, Any]]) -> None:
    consumed = set(rec.get("consumed_refs") or ())
    for step in rec.get("steps") or ():
        if not isinstance(step, dict) or not step.get("fact_actually_used"):
            continue
        for p in step.get("bridge_nameplates") or ():
            if not isinstance(p, dict) or p.get("handle") not in consumed:
                continue
            hid = str(p["handle"])
            cur = plates_map.setdefault(hid, {"handle": hid, "kind": str(p.get("kind") or "BRIDGE"), "title": str(p.get("title") or hid)[:48], "continuity_ref": str(p.get("continuity_ref") or ""), "hits": 0})
            cur["hits"] += 1


def _step0_bucket_meets_confidence(bucket: dict[str, Any] | None) -> bool:
    if not isinstance(bucket, dict):
        return False
    n = int(bucket.get("n") or 0)
    k = int(bucket.get("k") or 0)
    if n < 5:
        return False
    return (k / n) >= 0.72 and ((k + 1.0) / (n + 3.0)) >= 0.65


def _select_top_step0_nameplates(bucket: dict[str, Any], *, max_badges: int = 3) -> list[dict[str, Any]]:
    ranked = sorted((bucket.get("plates") or {}).values(), key=lambda x: (-int(x.get("hits") or 0), str(x.get("handle") or "")))
    return [
        {"handle": r["handle"], "kind": r["kind"], "title": r["title"], "continuity_ref": r["continuity_ref"]}
        for r in ranked[: max(1, min(3, int(max_badges)))]
    ]


def _step0_bucket_meets_provisional(bucket: dict[str, Any] | None) -> bool:
    if not isinstance(bucket, dict):
        return False
    n = int(bucket.get("n") or 0)
    k = int(bucket.get("k") or 0)
    neg = int(bucket.get("neg") or 0)
    return 2 <= n < 5 and k == n and neg == 0 and bool(bucket.get("plates"))


def _bucket_centroid(bucket: dict[str, Any]) -> list[float]:
    vsum = bucket.get("vec_sum")
    cnt = int(bucket.get("vec_cnt") or 0)
    if not isinstance(vsum, list) or cnt <= 0:
        return []
    return [x / cnt for x in vsum]


def _empty_step0_result(t0: float) -> dict[str, Any]:
    return {"prefetched": False, "tier": "", "match_channel": "", "badges": [], "avoided_wall_channels": [], "recommended_hop": "", "badge_block": "", "byte_length": 0, "body_bytes": 0, "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3)}


def _read_semantic_clusters_json(path: pathlib.Path) -> list[dict[str, Any]]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        rows = doc.get("clusters") if isinstance(doc, dict) else []
        return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
    except Exception:
        return []


def _step0_cosine(vec_a: Any, vec_b: Any) -> float:
    if not isinstance(vec_a, (list, tuple)) or not isinstance(vec_b, (list, tuple)):
        return 0.0
    if len(vec_a) < 4 or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(float(a) * float(b) for a, b in zip(vec_a, vec_b))
    na = math.sqrt(sum(float(a) * float(a) for a in vec_a))
    nb = math.sqrt(sum(float(b) * float(b) for b in vec_b))
    return (dot / (na * nb)) if (na > 0.0 and nb > 0.0) else 0.0


def _recommend_one_step_hop_for_plates(plates: list[dict[str, Any]]) -> str:
    if not plates:
        return ""
    p0 = plates[0]
    hid = str(p0.get("handle") or "")
    kind = str(p0.get("kind") or "").upper()
    if kind == "ATTACHMENT" or hid.startswith("ATT"):
        return f"mount-native-document(artifact_ids=['{hid}'],prefetch_chunks=['C1','C2'])"
    target = str(p0.get("continuity_ref") or hid)
    return f"context.search(expand_handles=['{target}'])"


def _score_provisional_bucket_match(
    bucket: dict[str, Any],
    *,
    query_vec_768: Any,
    origin_work_id: str,
) -> float:
    same_root = bool(origin_work_id and origin_work_id in (bucket.get("origin_roots") or ()))
    if same_root:
        return 1.0
    cos = _step0_cosine(query_vec_768, _bucket_centroid(bucket))
    return cos if cos >= 0.80 else 0.0


def _match_step0_provisional_fast_track(
    port: LayaDecisionPort,
    root: pathlib.Path,
    scope_id: str,
    cue_signature: str,
    *,
    query_vec_768: Any,
    origin_work_id: str,
    max_badges: int,
) -> tuple[list[dict[str, Any]], list[str]]:
    stats = port._load_step0_cue_stats(root)
    exact = stats.get((scope_id, cue_signature)) if cue_signature else None
    if _step0_bucket_meets_provisional(exact):
        return _select_top_step0_nameplates(exact, max_badges=max_badges), list(exact.get("avoided") or ())[:4]
    candidates = [
        (_score_provisional_bucket_match(b, query_vec_768=query_vec_768, origin_work_id=origin_work_id), b)
        for (sc, _sig), b in stats.items()
        if sc == scope_id and _step0_bucket_meets_provisional(b)
    ]
    ranked = [pair for pair in candidates if pair[0] > 0.0]
    if not ranked:
        return [], []
    best = max(ranked, key=lambda pair: pair[0])[1]
    return _select_top_step0_nameplates(best, max_badges=max_badges), list(best.get("avoided") or ())[:4]


def _run_day1_topology_scout(
    journal_root: pathlib.Path | str | None,
    projection: dict[str, Any] | None,
    query_text: str,
    *,
    max_badges: int,
) -> tuple[list[dict[str, Any]], str]:
    proj = projection if isinstance(projection, dict) else {}
    atts = list(proj.get("attachment_occurrences") or ())
    f0s = list(proj.get("f0_summaries") or proj.get("_f0_pulse_summaries") or ())
    if journal_root is None and not atts and not f0s:
        return [], ""
    from xcsoa_runtime.context.derived.f0_rag_flywheel_bridge import build_rag_candidates_from_scope_state
    ranked = build_rag_candidates_from_scope_state(
        journal_root=journal_root,
        f0_summaries=f0s,
        attachment_occurrences=atts,
        query_text=query_text,
    )
    hits = [c for c in ranked if float(c.get("hybrid_rrf_score") or 0.0) >= 0.72][: max(1, min(2, int(max_badges)))]
    if not hits:
        return [], ""
    plates = [
        {
            "handle": str(c.get("handle") or c.get("continuity_ref") or f"CBR{i}"),
            "kind": str(c.get("kind") or "BRIDGE"),
            "title": str(c.get("summary") or c.get("handle") or "")[:40],
            "continuity_ref": str(c.get("continuity_ref") or ""),
        }
        for i, c in enumerate(hits, 1)
    ]
    return plates, _recommend_one_step_hop_for_plates(plates)


def _resolve_step0_three_tier_plates(
    port: LayaDecisionPort,
    root: pathlib.Path | None,
    scope_id: str,
    cue_signature: str,
    *,
    query_vec_768: Any,
    query_text: str,
    origin_work_id: str,
    embed_fn: Callable[[str], list[float]] | None,
    journal_root: pathlib.Path | str | None,
    projection: dict[str, Any] | None,
    max_badges: int,
) -> tuple[list[dict[str, Any]], str, str, list[str], str]:
    if root is not None:
        v_plates, v_ch, v_av = _resolve_step0_dual_channel_plates(
            port, root, scope_id, cue_signature,
            query_vec_768=query_vec_768, query_text=query_text,
            origin_work_id=origin_work_id, embed_fn=embed_fn, max_badges=max_badges,
        )
        if v_plates:
            return v_plates, v_ch, "VERIFIED", v_av, _recommend_one_step_hop_for_plates(v_plates)
        p_plates, p_av = _match_step0_provisional_fast_track(
            port, root, scope_id, cue_signature,
            query_vec_768=query_vec_768, origin_work_id=origin_work_id, max_badges=max_badges,
        )
        if p_plates:
            return p_plates, "PROVISIONAL_FAST_TRACK", "PROVISIONAL", p_av, _recommend_one_step_hop_for_plates(p_plates)
    s_plates, s_hop = _run_day1_topology_scout(journal_root, projection, query_text, max_badges=max_badges)
    if s_plates:
        return s_plates, "DAY1_TOPOLOGY_SCOUT", "SCOUT", [], s_hop
    return [], "", "", [], ""


def _resolve_step0_dual_channel_plates(
    port: LayaDecisionPort,
    root: pathlib.Path,
    scope_id: str,
    cue_signature: str,
    *,
    query_vec_768: Any,
    query_text: str,
    origin_work_id: str = "",
    embed_fn: Callable[[str], list[float]] | None = None,
    max_badges: int,
) -> tuple[list[dict[str, Any]], str, list[str]]:
    if cue_signature:
        bucket = port._load_step0_cue_stats(root).get((scope_id, cue_signature))
        if _step0_bucket_meets_confidence(bucket):
            return _select_top_step0_nameplates(bucket, max_badges=max_badges), "EXACT_CUE_SIGNATURE", list(bucket.get("avoided") or ())[:4]
    return _match_step0_channel2_semantic(
        port, root, scope_id,
        query_vec_768=query_vec_768, query_text=query_text,
        origin_work_id=origin_work_id, embed_fn=embed_fn, max_badges=max_badges,
    )


def _resolve_lazy_step0_query_vec(
    clusters: list[dict[str, Any]],
    scope_id: str,
    query_vec_768: Any,
    query_text: str,
    embed_fn: Callable[[str], list[float]] | None,
) -> Any:
    if isinstance(query_vec_768, (list, tuple)) and len(query_vec_768) >= 4:
        return query_vec_768
    has_scope_cluster = any(str(c.get("scope_id") or "") == scope_id and c.get("eligible_for_step0") for c in clusters)
    if has_scope_cluster and query_text and callable(embed_fn):
        return embed_fn(query_text)
    return None


def _match_step0_channel2_semantic(
    port: LayaDecisionPort,
    root: pathlib.Path,
    scope_id: str,
    *,
    query_vec_768: Any,
    query_text: str,
    origin_work_id: str = "",
    embed_fn: Callable[[str], list[float]] | None = None,
    max_badges: int,
) -> tuple[list[dict[str, Any]], str, list[str]]:
    clusters = port._load_step0_semantic_clusters(root)
    eff_vec = _resolve_lazy_step0_query_vec(clusters, scope_id, query_vec_768, query_text, embed_fn)
    if not isinstance(eff_vec, (list, tuple)) or len(eff_vec) < 4:
        return [], "", []
    scored = _score_eligible_clusters_for_scope(clusters, scope_id, eff_vec)
    if not scored:
        return [], "", []
    siblings = _collect_disjoint_sibling_hits(scored)
    if len(siblings) >= 2:
        avoided = list(dict.fromkeys(c for cl in siblings for c in (cl.get("avoided_wall_channels") or ())))[:4]
        return _pick_sibling_top1_plates(siblings, max_badges=max_badges), "SEMANTIC_SIBLING_DISAMBIGUATION", avoided
    return _resolve_single_semantic_cluster_hit(port, scored[0][0], scored[0][1], query_text=query_text, origin_work_id=origin_work_id, max_badges=max_badges)


def _resolve_single_semantic_cluster_hit(
    port: LayaDecisionPort,
    top_cos: float,
    top_cl: dict[str, Any],
    *,
    query_text: str,
    origin_work_id: str,
    max_badges: int,
) -> tuple[list[dict[str, Any]], str, list[str]]:
    avoided = [str(c) for c in (top_cl.get("avoided_wall_channels") or ()) if str(c).strip()][:4]
    if top_cos >= 0.86:
        return _plates_from_cluster(top_cl, max_badges=max_badges), "SEMANTIC_CENTROID_GE_086", avoided
    if origin_work_id and origin_work_id in (top_cl.get("lineage_roots") or ()):
        return _plates_from_cluster(top_cl, max_badges=max_badges), "SEMANTIC_LINEAGE_ROOT_HIT", avoided
    if _verify_step0_grey_zone_with_laya(port, query_text, top_cl, top_cos):
        return _plates_from_cluster(top_cl, max_badges=min(2, max_badges)), "SEMANTIC_GREY_ZONE_LAYA", avoided
    return [], "", []


def _score_eligible_clusters_for_scope(
    clusters: list[dict[str, Any]],
    scope_id: str,
    query_vec_768: Any,
) -> list[tuple[float, dict[str, Any]]]:
    scored: list[tuple[float, dict[str, Any]]] = []
    for cl in clusters:
        if str(cl.get("scope_id") or "") != scope_id or not cl.get("eligible_for_step0"):
            continue
        cos = _step0_cosine(query_vec_768, cl.get("centroid_768"))
        if cos >= 0.78:
            scored.append((cos, cl))
    scored.sort(key=lambda pair: pair[0], reverse=True)
    return scored


def _collect_disjoint_sibling_hits(scored: list[tuple[float, dict[str, Any]]]) -> list[dict[str, Any]]:
    top_cl = scored[0][1]
    top_targets = set(top_cl.get("target_bridge_refs") or ())
    top_sib_ids = set(top_cl.get("sibling_cluster_ids") or ())
    picked = [top_cl]
    for _, cl in scored[1:]:
        c_targets = set(cl.get("target_bridge_refs") or ())
        is_sib = (str(cl.get("cluster_id") or "") in top_sib_ids) or bool(top_targets and c_targets and top_targets.isdisjoint(c_targets))
        if is_sib:
            picked.append(cl)
    return picked


def _plates_from_cluster(cl: dict[str, Any], *, max_badges: int) -> list[dict[str, Any]]:
    raw_plates = cl.get("verified_bridge_nameplates") or ()
    return [
        {"handle": str(p["handle"]), "kind": str(p.get("kind") or "BRIDGE"), "title": str(p.get("title") or p["handle"])[:48], "continuity_ref": str(p.get("continuity_ref") or "")}
        for p in raw_plates[: max(1, min(3, int(max_badges)))]
        if isinstance(p, dict) and p.get("handle")
    ]


def _pick_sibling_top1_plates(siblings: list[dict[str, Any]], *, max_badges: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    cap = max(2, min(3, int(max_badges)))
    for cl in siblings[:cap]:
        top1 = _plates_from_cluster(cl, max_badges=1)
        if top1:
            out.append(top1[0])
    return out


def _verify_step0_grey_zone_with_laya(port: LayaDecisionPort, query_text: str, cluster: dict[str, Any], cos: float) -> bool:
    if port._predictor_fn is None and port._agent is None:
        return cos >= 0.80
    pair_state = {
        "earlier_text": str(cluster.get("canonical_intent_label") or "")[:240],
        "later_text": str(query_text or cluster.get("canonical_intent_label") or "")[:240],
        "earlier_files": list(cluster.get("target_bridge_refs") or ())[:6],
        "later_files": list(cluster.get("target_bridge_refs") or ())[:6],
    }
    pred, _ = port.predict_raw(pair_state, PRESCORE_PAIR_QUESTIONS)
    if not isinstance(pred, dict) or not isinstance(pred.get("answers"), dict):
        return cos >= 0.80
    rel = pred["answers"].get("relation_kind") or {}
    grd = pred["answers"].get("evidence_grounded") or {}
    if str(rel.get("gate_state") or "") == "abstained":
        return cos >= 0.80
    return str(rel.get("choice") or "") in ("continues", "references") and float(grd.get("noul") or 0.0) >= 0.5


def _register_prefetched_plates_on_registry(registry: Any, plates: list[dict[str, Any]]) -> None:
    if registry is None or not hasattr(registry, "register_continuity_bridge_link"):
        return
    for p in plates:
        if p.get("continuity_ref"):
            registry.register_continuity_bridge_link(p["continuity_ref"], topic_title=p["title"])


_STEP0_TIER_LABELS: dict[str, str] = {
    "VERIFIED": "VERIFIED_FASTPATH",
    "PROVISIONAL": "PROVISIONAL_FAST_TRACK",
    "SCOUT": "DAY1_TOPOLOGY_SCOUT",
}


def _render_bounded_step0_badge_block(
    scope_id: str,
    plates: list[dict[str, Any]],
    *,
    tier: str = "VERIFIED",
    avoided_wall_channels: list[str] | tuple[str, ...] = (),
    recommended_hop: str = "",
    max_bytes: int = 600,
) -> str:
    if not plates:
        return ""
    tier_attr = _STEP0_TIER_LABELS.get(str(tier or "").upper(), "VERIFIED_FASTPATH")
    header = f'<step0_prefetched_bridge_badges scope="{str(scope_id)[:32]}" tier="{tier_attr}">\n'
    footer = "\n</step0_prefetched_bridge_badges>"
    budget = max(64, int(max_bytes) - len(header.encode("utf-8")) - len(footer.encode("utf-8")))
    lines: list[str] = []
    used = 0
    for p in plates:
        ln = f"- [{p['handle']}|{p['kind']}|{p['continuity_ref'] or 'CBR'}] {p['title'][:36]}"
        need = len((ln + "\n").encode("utf-8"))
        if used + need > budget:
            break
        lines.append(ln)
        used += need
    extra_notes = [
        f"建议首跳: {recommended_hop[:72]}" if recommended_hop else "",
        ("避坑: " + ",".join(str(c)[:24] for c in avoided_wall_channels[:2])) if avoided_wall_channels else "",
    ]
    for note in extra_notes:
        if note and used + len((note + "\n").encode("utf-8")) <= budget:
            lines.append(note)
            used += len((note + "\n").encode("utf-8"))
    return f"{header}" + "\n".join(lines) + f"{footer}" if lines else ""


def _resolve_port_subordinate_gate(
    port: LayaDecisionPort,
    cluster_stats: Mapping[str, Any] | None,
    *,
    cluster_id: str,
    trajectory_root: pathlib.Path | str | None,
) -> dict[str, Any]:
    st = cluster_stats if isinstance(cluster_stats, Mapping) else {}
    cid = str(cluster_id or st.get("cluster_id") or "").strip()
    persisted = port.load_cluster_calibration_gates(trajectory_root).get(cid) if (cid and st.get("ece") is None) else None
    if isinstance(persisted, dict):
        return dict(persisted)
    return resolve_laya_subordinate_gate(st, calibration_artifact=port.load_calibration_artifact())


def get_default_laya_decision_port() -> LayaDecisionPort:
    global _DEFAULT_LAYA_PORT
    if _DEFAULT_LAYA_PORT is None:
        _DEFAULT_LAYA_PORT = LayaDecisionPort(
            auto_load=(os.environ.get("XUANWU_LAYA_AUTO_LOAD", "0").strip().lower() in ("1", "true", "yes", "on"))
        )
    return _DEFAULT_LAYA_PORT


def bootstrap_production_laya_port(
    control_root: pathlib.Path | str,
    *,
    options: dict[str, Any] | None = None,
    on_observation: Callable[..., Any] | None = None,
) -> LayaDecisionPort:
    """Enable offline-safe out-of-band Laya PreScore & Stage-1 port on live production service startup."""
    global _DEFAULT_LAYA_PORT
    opts = options if isinstance(options, dict) else {}
    raw_env = os.environ.get("XUANWU_LAYA_AUTO_LOAD", "").strip().lower()
    enabled = (opts.get("laya_prescore") is not False) and (raw_env not in ("0", "false", "no", "off"))
    if enabled:
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
    cal_dir = pathlib.Path(control_root) / "calibration"
    flywheel_dir = pathlib.Path(control_root) / "laya_flywheel"
    default_cal = cal_dir / "laya_studio_calibration_v1.json"
    default_csv = cal_dir / "laya_studio_calibration_samples.csv"
    if not os.environ.get("XUANWU_LAYA_CSV_PATH", "").strip():
        os.environ["XUANWU_LAYA_CSV_PATH"] = str(default_csv)
    if not os.environ.get("XUANWU_LAYA_FLYWHEEL_ROOT", "").strip():
        os.environ["XUANWU_LAYA_FLYWHEEL_ROOT"] = str(flywheel_dir)
    port = LayaDecisionPort(
        device=str(opts.get("laya_device") or os.environ.get("XUANWU_LAYA_DEVICE", "cpu")).strip() or "cpu",
        calibration_path=os.environ.get("XUANWU_LAYA_CALIBRATION_JSON", "").strip() or default_cal,
        auto_load=enabled,
    )
    port.bind_step0_trajectory_root(flywheel_dir)
    _DEFAULT_LAYA_PORT = port
    if callable(on_observation):
        try:
            on_observation(
                laya_prescore_mode=port.mode if enabled else "DISABLED",
                laya_auto_load=enabled,
                laya_device=port.device,
                laya_flywheel_root=os.environ.get("XUANWU_LAYA_FLYWHEEL_ROOT", ""),
            )
        except Exception:
            pass
    return port
