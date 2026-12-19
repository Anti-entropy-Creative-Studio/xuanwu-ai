"""Pluggable PassGate: enforce hard-file evidence when required, allow text check-ins when configured.

Verdicts::

    REJECT_NO_ATTACHMENT   no image/file when FILE_OR_IMAGE_REQUIRED   -> member must upload evidence
    REJECT_REPLAY          byte-identical to a previous evidence       -> member must upload a new one
    REJECT_UNREADABLE      OCR found no text                           -> member must upload a clearer one
    REJECT_NO_PROGRESS     same text as last round and no today date   -> member must show today's progress
    REJECT_BELOW_STANDARD  numeric metric below the leader's standard -> keep going
    AWAITING_LEADER_REVIEW objective checks passed + leader review on -> review card to leader
    PASSED                 objective checks passed, auto mode         -> T receipt to leader

Every verdict is written back to three derived flywheels (F0 habit stream, Laya outcome stream and
the Overwatch tap) with the ``origin_work_id -> episode_work_id`` lineage pointer.
"""
from __future__ import annotations

import json
import os
import pathlib
from typing import Any

from xcsoa_runtime.l3.composable_state_machine import EVIDENCE_TEXT_OR_FILE
from xcsoa_runtime.l3.lineage_recompiler import anti_replay_flags, extract_numeric_metrics, unit_family

_FLAG_VERDICTS = (
    ("NO_ATTACHMENT", "REJECT_NO_ATTACHMENT"),
    ("HASH_REPLAY", "REJECT_REPLAY"),
    ("UNREADABLE", "REJECT_UNREADABLE"),
    ("NO_PROGRESS", "REJECT_NO_PROGRESS"),
)
PASSING_VERDICTS = frozenset({"PASSED", "AWAITING_LEADER_REVIEW"})


def _standard_gap(obligation: dict[str, Any], curr: dict[str, Any], catalog: dict[str, Any]) -> tuple[int, int] | None:
    """Compare the largest OCR metric against the numeric threshold declared in the standard text."""
    required = extract_numeric_metrics(str(obligation.get("pass_standard_text") or ""), catalog, key="standard_threshold")
    if not required:
        return None
    top = max(required, key=lambda r: r["value"])
    req, fam = top["value"], unit_family(top["unit"], catalog)
    observed_vals = [m["value"] for m in curr.get("extracted_numeric_metrics") or ()
                     if unit_family(m["unit"], catalog) == fam]
    observed = max(observed_vals) if observed_vals else 0
    return (observed, req) if observed < req else None


def evaluate_pass_gate(
    obligation: dict[str, Any],
    *,
    curr_evidence: dict[str, Any] | None,
    prev_evidence: dict[str, Any] | None,
    today_key: str,
    catalog: dict[str, Any],
    user_text: str = "",
) -> dict[str, Any]:
    if curr_evidence is None and obligation.get("evidence_mode") == EVIDENCE_TEXT_OR_FILE and str(user_text or "").strip():
        verdict = "AWAITING_LEADER_REVIEW" if obligation.get("requires_leader_review") else "PASSED"
        return {"verdict": verdict, "flags": ["TEXT_CHECKIN_ACCEPTED"], "gap": None, "passing": True}
    flags = anti_replay_flags(curr_evidence, prev_evidence, today_key=today_key)
    verdict = next((v for f, v in _FLAG_VERDICTS if f in flags), None)
    gap = None
    if verdict is None:
        gap = _standard_gap(obligation, curr_evidence or {}, catalog)
        verdict = "REJECT_BELOW_STANDARD" if gap else (
            "AWAITING_LEADER_REVIEW" if obligation.get("requires_leader_review") else "PASSED")
    return {"verdict": verdict, "flags": flags, "gap": gap, "passing": verdict in PASSING_VERDICTS}


class L3FlywheelWriter:
    """Writes PassGate outcomes to the F0 habit stream, the Laya outcome stream and Overwatch."""

    def __init__(self, state_dir: pathlib.Path | str) -> None:
        self.root = pathlib.Path(state_dir) / "flywheel"

    def _append(self, name: str, row: dict[str, Any]) -> str:
        self.root.mkdir(parents=True, exist_ok=True)
        path = self.root / name
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return str(path)

    def write(self, *, obligation: dict[str, Any], episode_work_id: str, verdict: dict[str, Any],
              evidence: dict[str, Any] | None, now_ms: int, local_time: str) -> dict[str, Any]:
        lineage = f"{obligation.get('origin_work_id')} -> {episode_work_id}"
        base = {"obligation_id": obligation["obligation_id"], "assignee_open_id": obligation.get("assignee_open_id"),
                "playbook_id": obligation.get("playbook_id"), "lineage": lineage, "verdict": verdict["verdict"],
                "flags": verdict.get("flags", []), "at_ms": int(now_ms), "local_time": local_time}
        f0 = self._append("f0_l3_habits.jsonl", dict(base, schema="XUANWU_L3_F0_HABIT_EVENT_V1",
                          evidence_sha256=(evidence or {}).get("sha256")))
        laya = self._append("laya_l3_outcomes.jsonl", dict(base, schema="XUANWU_L3_LAYA_OUTCOME_V1",
                            reward=1.0 if verdict.get("passing") else 0.0))
        return {"f0_path": f0, "laya_path": laya, "overwatch_emitted": self._overwatch(base, now_ms)}

    @staticmethod
    def _overwatch(base: dict[str, Any], now_ms: int) -> bool:
        try:
            from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap
        except Exception:
            return False
        try:
            return bool(emit_overwatch_tap(
                tap_id=11, layer_enum=6, origin_db_family="L3_KERNEL_PROJECTION",
                origin_db_relpath="l3_kernel/l3_events.jsonl", origin_table_or_stream="l3_pass_gate",
                origin_primary_key=str(base["obligation_id"]), origin_revision_or_gen=int(now_ms // 1000),
                payload={k: base[k] for k in ("lineage", "verdict", "playbook_id")},
                primary_keys={"obligation_id": str(base["obligation_id"])}, has_human_feedback=False))
        except Exception:
            return False
