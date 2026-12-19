"""Cold-path Tri-Track Dataset Builder & Quiet-Window ETL Orchestrator for Laya."""
from __future__ import annotations

from collections import defaultdict
import csv
import json
import os
import pathlib
import tempfile
from typing import Any, Iterable

from xcsoa_runtime.context.derived.laya_decision_port import (
    DEFAULT_MIN_CALIBRATION_ROWS,
    LAYA_CSV_COLUMNS,
)
from .glossary import load_approved_glossary
from .jargon_and_prompt_miner import mine_jargon_candidates, mine_stable_prompt_patterns

FINETUNE_DATASET_SCHEMA = "LAYA_FINETUNE_DATASET_V1"


def _iter_jsonl_dir(directory: pathlib.Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not directory.is_dir():
        return rows
    for path in sorted(directory.glob("*.jsonl")):
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if isinstance(obj, dict):
                    rows.append(obj)
        except Exception:
            continue
    return rows


def _atomic_write_text(target: pathlib.Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".flywheel_", suffix=".tmp", dir=str(target.parent))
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


def _compute_disagreement(shadow_list: list[dict[str, Any]], outcome: dict[str, Any]) -> tuple[bool, float]:
    """Detect high-confidence Laya shadow prediction contradicting the Gold/Silver outcome."""
    if not shadow_list:
        return False, 0.0
    labels = outcome.get("labels") or {}
    target_rel = str(labels.get("relation_kind") or "")
    target_needs_hist = str(labels.get("needs_history") or "").lower() == "true"

    max_score = 0.0
    disagreed = False
    for s in shadow_list:
        if s.get("abstained"):
            continue
        s1 = s.get("stage1_summary")
        if isinstance(s1, dict) and "needs_history" in s1:
            pred_hist = bool(s1.get("needs_history"))
            conf = float(s1.get("confidence", 0.5))
            if pred_hist != target_needs_hist and conf >= 0.60:
                disagreed = True
                max_score = max(max_score, round(conf, 4))
        for cand in (s.get("candidates") or ()):
            pred_rel = str(cand.get("relation_choice") or "")
            conf = float(cand.get("calibrated_confidence", cand.get("confidence_after", 0.5)))
            if target_rel and pred_rel and pred_rel != target_rel and conf >= 0.60:
                disagreed = True
                max_score = max(max_score, round(conf, 4))
    return disagreed, max_score


def build_tri_track_datasets(
    flywheel_root: pathlib.Path | str,
    *,
    revoked_work_ids: Iterable[str] = (),
    min_calibration_rows: int = DEFAULT_MIN_CALIBRATION_ROWS,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Join shadow_decisions x outcomes into Gold CSV, Finetune JSONL (with Disagreement weights), and stats."""
    root = pathlib.Path(flywheel_root)
    revoked = {str(w).strip() for w in revoked_work_ids if str(w).strip()}
    shadow_rows = [r for r in _iter_jsonl_dir(root / "shadow_decisions") if str(r.get("work_id") or "") not in revoked]
    outcome_rows = [r for r in _iter_jsonl_dir(root / "outcomes") if str(r.get("work_id") or "") not in revoked]

    shadow_by_key: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for s in shadow_rows:
        wid = str(s.get("work_id") or "").strip()
        rev = int(s.get("work_revision") or 1)
        if wid:
            shadow_by_key[(wid, rev)].append(s)

    seen_gold: set[str] = set()
    gold_csv_rows: list[dict[str, str]] = []
    seen_ft: set[str] = set()
    finetune_rows: list[dict[str, Any]] = []
    disagreement_count = 0

    for out in outcome_rows:
        sid = str(out.get("sample_id") or "").strip()
        if not sid or sid in seen_ft:
            continue
        seen_ft.add(sid)
        wid = str(out.get("work_id") or "")
        rev = int(out.get("work_revision") or 1)
        tier = str(out.get("tier") or "SILVER")
        labels = out.get("labels") or {}
        shadows = shadow_by_key.get((wid, rev), [])
        disagreed, disagree_score = _compute_disagreement(shadows, out)
        if disagreed:
            disagreement_count += 1

        if tier == "GOLD" and sid not in seen_gold:
            seen_gold.add(sid)
            gold_csv_rows.append(
                {
                    "sample_id": sid,
                    "recorded_at_ms": str(out.get("recorded_at_ms") or 0),
                    "work_id": wid,
                    "work_revision": str(rev),
                    "feedback_stage": str(out.get("feedback_stage") or ""),
                    "feedback_value": str(out.get("feedback_value") or ""),
                    "state": str(out.get("state_text") or "")[:600],
                    "relation_kind": str(labels.get("relation_kind") or "references"),
                    "utility_rubric": str(labels.get("utility_rubric") or "2"),
                    "evidence_grounded": str(labels.get("evidence_grounded") or "true"),
                    "route_intent": str(labels.get("route_intent") or "current_material_only"),
                    "complexity_level": str(labels.get("complexity_level") or "2"),
                    "needs_history": str(labels.get("needs_history") or "false"),
                }
            )

        sample_weight = 1.5 if disagreed else (1.0 if tier == "GOLD" else float(out.get("weight") or 0.5))
        finetune_rows.append(
            {
                "schema": FINETUNE_DATASET_SCHEMA,
                "sample_id": sid,
                "tier": tier,
                "sample_weight": round(sample_weight, 3),
                "disagreement": disagreed,
                "disagreement_score": disagree_score,
                "work_id": wid,
                "work_revision": rev,
                "state": str(out.get("state_text") or "")[:600],
                "labels": dict(labels),
                "positive_refs": list(out.get("positive_refs") or out.get("consumed_refs") or ()),
                "hard_negative_refs": list(out.get("noise_refs") or ()),
                "shadow_events": [
                    {
                        "stage": s.get("stage"),
                        "abstained": s.get("abstained"),
                        "min_margin": s.get("min_margin"),
                        "glossary_hits": s.get("glossary_hits"),
                        "candidates": s.get("candidates"),
                    }
                    for s in shadows
                ],
            }
        )

    gold_csv_path = root / "exports" / "laya_calibration_gold.csv"
    ft_jsonl_path = root / "exports" / "laya_finetune_dataset.jsonl"

    if not dry_run:
        # Write Gold-only CSV (strictly prevents Silver self-training collapse in calibration)
        import io
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=list(LAYA_CSV_COLUMNS))
        writer.writeheader()
        for row in gold_csv_rows:
            writer.writerow(row)
        _atomic_write_text(gold_csv_path, buf.getvalue())

        ft_lines = "".join(
            json.dumps(item, ensure_ascii=False, separators=(",", ":")) + "\n"
            for item in finetune_rows
        )
        _atomic_write_text(ft_jsonl_path, ft_lines)

    return {
        "shadow_row_count": len(shadow_rows),
        "outcome_row_count": len(outcome_rows),
        "gold_row_count": len(gold_csv_rows),
        "finetune_row_count": len(finetune_rows),
        "disagreement_count": disagreement_count,
        "calibration_ready": len(gold_csv_rows) >= int(min_calibration_rows),
        "min_calibration_rows": int(min_calibration_rows),
        "gold_csv_path": str(gold_csv_path),
        "finetune_jsonl_path": str(ft_jsonl_path),
    }


def run_flywheel_etl(
    flywheel_root: pathlib.Path | str,
    *,
    approved_glossary_path: pathlib.Path | str | None = None,
    revoked_work_ids: Iterable[str] = (),
    min_jargon_freq: int = 3,
    min_pattern_occurrences: int = 5,
    dry_run: bool = False,
    vault_roots: Iterable[pathlib.Path | str] = (),
    embed_fn: Any = None,
    laya_port: Any = None,
    fast_polish_fn: Any = None,
    is_foreground_busy_fn: Any = None,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Run the complete quiet-window Laya flywheel ETL + v1.0.42.1 dual-score semantic consolidation."""
    from .semantic_trajectory_consolidator import (
        _load_latest_dream_settlements,
        build_prompt_facet_hinge_audit,
        consolidate_0200_semantic_trajectories_and_habits,
    )

    root = pathlib.Path(flywheel_root)
    revoked = {str(w).strip() for w in revoked_work_ids if str(w).strip()}
    shadow_rows = [r for r in _iter_jsonl_dir(root / "shadow_decisions") if str(r.get("work_id") or "") not in revoked]
    outcome_rows = [r for r in _iter_jsonl_dir(root / "outcomes") if str(r.get("work_id") or "") not in revoked]
    dream_settlements = _load_latest_dream_settlements(root, revoked)
    merged_prompt_outcomes, facet_hinge_stability = build_prompt_facet_hinge_audit(dream_settlements, outcome_rows)

    glossary_doc = load_approved_glossary(approved_glossary_path)
    existing_terms = [t.get("term", "") for t in (glossary_doc.get("terms") or ())]
    for t in (glossary_doc.get("terms") or ()):
        existing_terms.extend(t.get("aliases") or ())

    jargon_report = mine_jargon_candidates(
        [*shadow_rows, *outcome_rows],
        existing_terms=existing_terms,
        min_freq=min_jargon_freq,
    )
    prompt_report = mine_stable_prompt_patterns(
        shadow_rows,
        merged_prompt_outcomes,
        min_occurrences=min_pattern_occurrences,
    )
    prompt_report["facet_hinge_stability"] = facet_hinge_stability
    dataset_report = build_tri_track_datasets(
        root,
        revoked_work_ids=revoked,
        dry_run=dry_run,
    )
    semantic_report = consolidate_0200_semantic_trajectories_and_habits(
        root,
        shadow_rows=shadow_rows,
        outcome_rows=outcome_rows,
        vault_roots=vault_roots,
        embed_fn=embed_fn,
        laya_port=laya_port,
        fast_polish_fn=fast_polish_fn,
        is_foreground_busy_fn=is_foreground_busy_fn,
        revoked_work_ids=revoked,
        dry_run=dry_run,
        now_ms=now_ms,
    )

    jargon_path = root / "candidates" / "studio_glossary_candidates.json"
    prompt_path = root / "candidates" / "prompt_pattern_report.json"
    digest_path = root / "candidates" / "weekly_review_digest.md"

    digest_lines = [
        "# Laya Cold-Path Flywheel Weekly Review Digest",
        "",
        f"- Shadow Decisions Scanned: `{dataset_report['shadow_row_count']}`",
        f"- Gold PostScore Rows: `{dataset_report['gold_row_count']} / {dataset_report['min_calibration_rows']}` (Calibration Ready: `{dataset_report['calibration_ready']}`)",
        f"- Finetune Dataset Rows (Gold+Silver): `{dataset_report['finetune_row_count']}` (High-Priority Disagreements: `{dataset_report['disagreement_count']}`)",
        f"- Semantic Cue Clusters: `{semantic_report['cluster_count']}` (Step-0 Eligible: `{semantic_report['eligible_step0_cluster_count']}`, Office Tool DPO Pairs: `{semantic_report['dpo_pair_count']}`)",
        "",
        "## Top Candidate Studio Jargon (Pending Human Approval)",
    ]
    if jargon_report["candidates"]:
        for c in jargon_report["candidates"][:10]:
            ex = (c.get("kwic_examples") or [""])[0]
            digest_lines.append(
                f"- `{c['term']}` (freq={c['freq']}, pmi={c['pmi']}, abstain_lift={c['abstain_lift']}) — e.g. `{ex}`"
            )
    else:
        digest_lines.append("- None above threshold yet.")

    digest_lines.extend(["", "## Stable Prompt Facet Patterns"])
    if prompt_report["stable_patterns"]:
        for p in prompt_report["stable_patterns"][:5]:
            digest_lines.append(
                f"- `{p['fingerprint']}` ({', '.join(p['prompt_facet_ids'])}): n={p['total']}, zero_correction={p['zero_correction_rate']}"
            )
    else:
        digest_lines.append("- None above threshold yet.")

    if not dry_run:
        _atomic_write_text(jargon_path, json.dumps(jargon_report, ensure_ascii=False, indent=2) + "\n")
        _atomic_write_text(prompt_path, json.dumps(prompt_report, ensure_ascii=False, indent=2) + "\n")
        _atomic_write_text(digest_path, "\n".join(digest_lines) + "\n")

    return {
        "status": "OK",
        "dry_run": bool(dry_run),
        "jargon": jargon_report,
        "prompts": prompt_report,
        "datasets": dataset_report,
        "semantic_consolidation": semantic_report,
        "paths": {
            "jargon_candidates": str(jargon_path),
            "prompt_patterns": str(prompt_path),
            "weekly_digest": str(digest_path),
            "gold_csv": dataset_report["gold_csv_path"],
            "finetune_jsonl": dataset_report["finetune_jsonl_path"],
            "semantic_clusters_json": semantic_report["paths"]["semantic_clusters_json"],
            "office_tool_dpo_jsonl": semantic_report["paths"]["office_tool_dpo_jsonl"],
        },
    }
