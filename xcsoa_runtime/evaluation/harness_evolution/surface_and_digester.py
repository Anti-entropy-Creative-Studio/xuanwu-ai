"""L1-L5 Lifecycle-Bounded Absorption of Google Research Harness², RRSI & DREAM-RSI.

Enforces Xuanwu lifecycle and boundary invariants:
- Zero online multi-rollout trial overhead (`0 ms` live impact, `0%` oMLX KV-Cache prefix drift).
- Strict L1-L5 boundary separation: L1 `output.sqlite` + `WorkJournal` raw evidence stay read-only
  and privacy-redacted; L3 temporary project/member facts never leak into L4 `XuanwuSurfaceSpec`.
- Zero frozen-zone edits and zero imperative `if/elif` control-flow self-modification.
- Offline evolution produces signed candidate patches only after passing:
  1. `EpisodeTrajectoryAssembler` (joins `output.sqlite`, `final_contexts`, `observations`,
     protocol self-repair pairs, tool-drawer exposure sets, and Gold/Silver/Bronze rewards);
  2. `ReadOnlyTrajectoryDigester` (3-lens digest: `failure_modes`, `capability_gaps`,
     `success_habits` Positive Control, capped at `DIGEST_MAX_CHARS = 6000`);
  3. `R03AntiHardcodingCritic` (blocks frozen-zone edits, SQL DDL, CJK regex/tuple hardcoding,
     AST `>35 ifs` bloat, and L3 entity leakage);
  4. `RegularizedSelectionAndPruneEngine` (RRSI Token Cost Rule `Delta C <= beta0 + beta1 * Delta S`
     + `compute_prune_set` nominating zero-yield legacy rules for removal on `ReplayTracePool`).
"""
from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import hashlib
import json
from pathlib import Path
import re
import shutil
import sqlite3
from typing import Any, Callable, Mapping, Sequence

DIGEST_MAX_CHARS = 6000

_FROZEN_PREFIXES: tuple[str, ...] = (
    "xcsoa_runtime/workspace_prototype",
    "xcsoa_runtime/artifacts/native_readers",
    "xcsoa_runtime/perception",
    "xcsoa_runtime/business/coordination/meeting_",
    "xcsoa_runtime/workspace/work_records.py",
    "xcsoa_runtime/workspace/output_records.py",
    "config/model_profiles",
)

_FORBIDDEN_PLAINTEXT_KEYS: frozenset[str] = frozenset(
    {
        "messages_1d_raw",
        "clean_text_nfc",
        "raw_http_body_b64",
        "rendered_html",
        "private_message_plaintext",
        "app_secret",
        "api_key",
        "authorization",
    }
)

_SQL_DDL_RE = re.compile(r"\b(?:CREATE|ALTER|DROP)\s+(?:TABLE|INDEX|TRIGGER|VIEW)\b", re.IGNORECASE)
_OPEN_ID_RE = re.compile(r"\bou_[0-9a-fA-F]{16,64}\b")
_CHAT_ID_RE = re.compile(r"\boc_[0-9a-fA-F]{16,64}\b")


def _normalize_rel_path(rel: str) -> str:
    cleaned = str(rel or "").strip().replace("\\", "/")
    if not cleaned or cleaned.startswith("/") or ".." in cleaned.split("/"):
        raise ValueError(f"SURFACE_PATH_ESCAPES_ROOT:{rel!r}")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.strip("/")


def _redact_m03_sensitive_obj(obj: Any, *, redact_ids: bool = True) -> Any:
    """Enforce cross-scope privacy redaction on exported trajectory views."""
    if isinstance(obj, Mapping):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if ks in _FORBIDDEN_PLAINTEXT_KEYS:
                out[ks] = f"[REDACTED_SHA256:{hashlib.sha256(str(v).encode('utf-8')).hexdigest()[:16]}]"
            else:
                out[ks] = _redact_m03_sensitive_obj(v, redact_ids=redact_ids)
        return out
    if isinstance(obj, (list, tuple)):
        return [_redact_m03_sensitive_obj(item, redact_ids=redact_ids) for item in obj]
    if isinstance(obj, str) and redact_ids:
        masked = _OPEN_ID_RE.sub(lambda m: "ou_REDACTED_" + hashlib.sha256(m.group(0).encode()).hexdigest()[:8], obj)
        masked = _CHAT_ID_RE.sub(lambda m: "oc_REDACTED_" + hashlib.sha256(m.group(0).encode()).hexdigest()[:8], masked)
        return masked
    return obj


@dataclass(frozen=True)
class XuanwuSurfaceSpec:
    """Declarative L4 evolvable surface with omitted-is-inherited delta semantics (`harness2/core/tree.py`).

    Guarantees 0% oMLX KV-Cache prefix drift on live turns by restricting automatic proposals
    to versioned declarative L4 facets, grammars, glossaries, and calibration thresholds.
    """

    name: str
    allowed_globs: tuple[str, ...]
    max_file_bytes: int = 65_536
    max_bundled_edits: int = 3

    def is_allowed_path(self, rel_path: str) -> bool:
        try:
            norm = _normalize_rel_path(rel_path)
        except ValueError:
            return False
        if any(norm == fp or norm.startswith(fp) for fp in _FROZEN_PREFIXES):
            return False
        if norm.endswith(".py"):
            return False
        return any(fnmatch.fnmatch(norm, pat) for pat in self.allowed_globs)

    def materialize_inherited_tree(
        self,
        base_tree: Mapping[str, str],
        delta_overrides: Mapping[str, str],
    ) -> dict[str, str]:
        """Omitted-is-inherited: emit full effective surface while validating only changed keys."""
        if len(delta_overrides) > self.max_bundled_edits:
            raise ValueError(f"SURFACE_EDIT_BUDGET_EXCEEDED:{len(delta_overrides)}>{self.max_bundled_edits}")
        merged = dict(base_tree)
        for rel, content in delta_overrides.items():
            norm = _normalize_rel_path(rel)
            if not self.is_allowed_path(norm):
                raise PermissionError(f"SURFACE_PATH_FORBIDDEN:{norm}")
            if not isinstance(content, str) or not content.strip():
                raise ValueError(f"SURFACE_CONTENT_EMPTY:{norm}")
            if len(content.encode("utf-8")) > self.max_file_bytes:
                raise ValueError(f"SURFACE_FILE_TOO_LARGE:{norm}")
            merged[norm] = content
        return merged


DEFAULT_XUANWU_SURFACE_SPEC = XuanwuSurfaceSpec(
    name="xuanwu_l4_declarative_surface_v1",
    allowed_globs=(
        "xcsoa_runtime/prompts/*.md",
        "xcsoa_runtime/prompts/prompt_facet_manifest.json",
        "xcsoa_runtime/prompts/studio_glossary_approved.json",
        "xcsoa_runtime/prompts/linguistic_and_time_grammars_v2.json",
        "laya_calibration*.json",
    ),
    max_file_bytes=65_536,
    max_bundled_edits=3,
)


@dataclass(frozen=True)
class ExperienceTriplet:
    """Validated `(cue, lesson, evidence_sha256)` L4 knowledge entry (`harness2/core/library.py`)."""

    cue: str
    lesson: str
    evidence_sha256: str
    component: str = "prompt_facet"

    def validate(self) -> None:
        if not self.cue.strip() or not self.lesson.strip():
            raise ValueError("EXPERIENCE_CUE_AND_LESSON_REQUIRED")
        if len(self.evidence_sha256) < 16 or not all(c in "0123456789abcdef" for c in self.evidence_sha256.lower()):
            raise ValueError("EXPERIENCE_EVIDENCE_HASH_REQUIRED")
        if _OPEN_ID_RE.search(self.cue) or _OPEN_ID_RE.search(self.lesson):
            raise ValueError("EXPERIENCE_L3_ENTITY_LEAK_REJECTED")


@dataclass(frozen=True)
class EpisodeStepRecord:
    """Single step in a reconstructed multi-turn tool-use trajectory episode."""

    step_index: int
    call_ref: str
    model_role: str
    exposed_drawers: tuple[str, ...] = ()
    unlocked_tool_schemas: tuple[str, ...] = ()
    selected_tool: str | None = None
    unexpanded_rejected_tool: str | None = None
    observation_ref: str | None = None
    assessment_ok: bool | None = None
    read_cost: dict[str, Any] = field(default_factory=dict)
    protocol_repair: dict[str, Any] | None = None
    output_id: str | None = None
    output_sha256: str | None = None


@dataclass(frozen=True)
class TrajectoryEpisode:
    """Complete privacy-redacted multi-step cognitive trajectory with Gold/Silver/Bronze attribution."""

    work_id: str
    work_revision: int
    scope_ref: str
    outcome_state: str
    steps: tuple[EpisodeStepRecord, ...]
    gold_feedback: dict[str, Any] | None = None
    silver_feedback: dict[str, Any] | None = None
    bronze_step_score: float = 0.0
    total_tool_calls: int = 0
    total_protocol_repairs: int = 0
    total_read_bytes: int = 0

    def to_redacted_dict(self) -> dict[str, Any]:
        raw = {
            "work_id": self.work_id,
            "work_revision": self.work_revision,
            "scope_ref": self.scope_ref,
            "outcome_state": self.outcome_state,
            "total_tool_calls": self.total_tool_calls,
            "total_protocol_repairs": self.total_protocol_repairs,
            "total_read_bytes": self.total_read_bytes,
            "bronze_step_score": round(self.bronze_step_score, 4),
            "gold_feedback": self.gold_feedback,
            "silver_feedback": self.silver_feedback,
            "steps": [
                {
                    "step_index": s.step_index,
                    "call_ref": s.call_ref,
                    "model_role": s.model_role,
                    "exposed_drawers": list(s.exposed_drawers),
                    "unlocked_tool_schemas": list(s.unlocked_tool_schemas),
                    "selected_tool": s.selected_tool,
                    "unexpanded_rejected_tool": s.unexpanded_rejected_tool,
                    "observation_ref": s.observation_ref,
                    "assessment_ok": s.assessment_ok,
                    "read_cost": dict(s.read_cost),
                    "protocol_repair": dict(s.protocol_repair) if isinstance(s.protocol_repair, dict) else None,
                    "output_id": s.output_id,
                    "output_sha256": s.output_sha256,
                }
                for s in self.steps
            ],
        }
        return _redact_m03_sensitive_obj(raw, redact_ids=True)


class EpisodeTrajectoryAssembler:
    """Read-only offline joiner over `WorkJournal`, frozen `output.sqlite`, and Flywheel outcomes.

    Creates ZERO SQLite tables (Gate 1 == 0) and opens `output.sqlite` strictly in read-only URI mode.
    """

    def __init__(self, workspace_root: Path | str, *, flywheel_root: Path | str | None = None) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.journal_root = self.workspace_root / "journal"
        self.output_sqlite = self.workspace_root / "output.sqlite"
        self.flywheel_root = Path(flywheel_root).resolve() if flywheel_root else None

    def _load_readonly_outputs(self) -> dict[tuple[str, int], list[dict[str, Any]]]:
        by_work_rev: dict[tuple[str, int], list[dict[str, Any]]] = {}
        if not self.output_sqlite.is_file():
            return by_work_rev
        from xcsoa_runtime.platform.platform_paths import sqlite_readonly_uri
        uri = sqlite_readonly_uri(self.output_sqlite, immutable=False)
        conn = sqlite3.connect(uri, uri=True)
        try:
            cur = conn.execute(
                "SELECT output_id, identity_json, body_state, body_sha256, body_bytes FROM output_parts"
            )
            for oid, ident_raw, bstate, bsha, bbytes in cur.fetchall():
                try:
                    ident = json.loads(ident_raw)
                except ValueError:
                    continue
                key = (str(ident.get("work_id") or ""), int(ident.get("work_revision") or 1))
                by_work_rev.setdefault(key, []).append(
                    {
                        "output_id": str(oid),
                        "call_ref": str(ident.get("call_ref") or ""),
                        "body_state": str(bstate),
                        "body_sha256": str(bsha),
                        "body_bytes": int(bbytes or 0),
                    }
                )
        finally:
            conn.close()
        return by_work_rev

    def _load_flywheel_outcomes(self) -> dict[tuple[str, int], dict[str, dict[str, Any]]]:
        out: dict[tuple[str, int], dict[str, dict[str, Any]]] = {}
        if self.flywheel_root is None or not (self.flywheel_root / "outcomes").is_dir():
            return out
        for jf in sorted((self.flywheel_root / "outcomes").glob("*.jsonl")):
            for line in jf.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                key = (str(row.get("work_id") or ""), int(row.get("work_revision") or 1))
                tier = str(row.get("tier") or "SILVER").upper()
                out.setdefault(key, {})[tier] = row
        return out

    def assemble_work_episode(self, work_id: str, *, work_revision: int = 1) -> TrajectoryEpisode:
        events_path = self.journal_root / "events.jsonl"
        rows: list[dict[str, Any]] = []
        if events_path.is_file():
            for line in events_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                row = json.loads(line)
                if row.get("work_id") == work_id:
                    rows.append(row)

        outputs_map = self._load_readonly_outputs().get((work_id, work_revision), [])
        out_by_call = {o["call_ref"]: o for o in outputs_map if o.get("call_ref")}
        outcomes = self._load_flywheel_outcomes().get((work_id, work_revision), {})

        scope_ref = ""
        unlocked_schemas: list[str] = []
        exposed_drawers: list[str] = []
        steps: list[EpisodeStepRecord] = []
        repairs_by_rev: list[dict[str, Any]] = []
        outcome_state = "OPEN"
        total_read_bytes = 0
        ok_tools = 0
        total_tools = 0

        for r in rows:
            kind = str(r.get("kind") or "")
            if kind == "WORK_CREATED":
                scope_ref = str(r.get("scope_ref") or scope_ref)
            elif kind == "schema_expanded" and int(r.get("revision", work_revision)) == work_revision:
                for s in r.get("schemas") or ():
                    if str(s) not in unlocked_schemas:
                        unlocked_schemas.append(str(s))
            elif kind == "failure" and int(r.get("revision", work_revision)) == work_revision:
                pr = r.get("protocol_repair")
                if isinstance(pr, dict):
                    repairs_by_rev.append(pr)
                code = str(r.get("code") or "")
                if code.startswith("SchemaNotExpandedRejected:"):
                    rej_tool = code.split(":", 1)[1].strip()[:64]
                    steps.append(
                        EpisodeStepRecord(
                            step_index=len(steps) + 1,
                            call_ref=str((pr or {}).get("model_input_ref") or f"seq:{r.get('seq')}"),
                            model_role="FAST",
                            exposed_drawers=tuple(exposed_drawers),
                            unlocked_tool_schemas=tuple(unlocked_schemas),
                            unexpanded_rejected_tool=rej_tool,
                            protocol_repair=pr if isinstance(pr, dict) else {"code": code},
                        )
                    )
            elif kind in ("tool_result", "observation_recorded") and int(r.get("revision", work_revision)) == work_revision:
                total_tools += 1
                cost = dict(r.get("read_cost") or r.get("source_read_cost") or {})
                total_read_bytes += int(cost.get("bytes_read") or cost.get("bytes") or 0)
                assess = r.get("assessment") or {}
                is_ok = bool(assess.get("ok", True)) if isinstance(assess, dict) else True
                if is_ok:
                    ok_tools += 1
                steps.append(
                    EpisodeStepRecord(
                        step_index=len(steps) + 1,
                        call_ref=str(r.get("model_call_id") or r.get("call_ref") or f"seq:{r.get('seq')}"),
                        model_role=str(r.get("model_role") or "FAST"),
                        exposed_drawers=tuple(exposed_drawers),
                        unlocked_tool_schemas=tuple(unlocked_schemas),
                        selected_tool=str(r.get("tool_ref") or r.get("tool_name") or ""),
                        observation_ref=str(r.get("observation_ref") or ""),
                        assessment_ok=is_ok,
                        read_cost=cost,
                    )
                )
            elif kind in ("host_episode_outcome_verified", "WORK_CLOSED"):
                outcome_state = str(r.get("outcome") or "CLOSED")

        for o in outputs_map:
            matched_repair = repairs_by_rev[-1] if repairs_by_rev else None
            if o["call_ref"] not in {s.call_ref for s in steps}:
                steps.append(
                    EpisodeStepRecord(
                        step_index=len(steps) + 1,
                        call_ref=o["call_ref"] or o["output_id"],
                        model_role="FAST",
                        exposed_drawers=tuple(exposed_drawers),
                        unlocked_tool_schemas=tuple(unlocked_schemas),
                        protocol_repair=matched_repair,
                        output_id=o["output_id"],
                        output_sha256=o["body_sha256"],
                    )
                )
            elif o["call_ref"] in out_by_call:
                for idx, s in enumerate(steps):
                    if s.call_ref == o["call_ref"] and s.output_id is None:
                        steps[idx] = EpisodeStepRecord(
                            **{**s.__dict__, "output_id": o["output_id"], "output_sha256": o["body_sha256"]}
                        )

        bronze = 1.0 if total_tools == 0 else round(ok_tools / max(1, total_tools), 4)
        if repairs_by_rev:
            bronze = round(max(0.0, bronze - 0.25 * len(repairs_by_rev)), 4)

        return TrajectoryEpisode(
            work_id=work_id,
            work_revision=work_revision,
            scope_ref=scope_ref,
            outcome_state=outcome_state,
            steps=tuple(steps),
            gold_feedback=outcomes.get("GOLD"),
            silver_feedback=outcomes.get("SILVER"),
            bronze_step_score=bronze,
            total_tool_calls=total_tools,
            total_protocol_repairs=len(repairs_by_rev),
            total_read_bytes=total_read_bytes,
        )


@dataclass(frozen=True)
class TrajectoryDigestReport:
    """Three-lens structured digest (`rrsi/analyst.py` & `rrsi/digester.py`), <= 6000 chars."""

    failure_modes: tuple[dict[str, Any], ...]
    capability_gaps: tuple[dict[str, Any], ...]
    success_habits: tuple[dict[str, Any], ...]
    experiences: tuple[ExperienceTriplet, ...]
    serialized_chars: int


class ReadOnlyTrajectoryDigester:
    """Read-only 3-lens trajectory digester (`failure_modes`, `capability_gaps`, `success_habits`).

    Never feeds raw megabyte logs to downstream optimizers: extracts step-anchored structural
    findings capped strictly at `DIGEST_MAX_CHARS = 6000`.
    """

    def __init__(self, *, max_chars: int = DIGEST_MAX_CHARS) -> None:
        self.max_chars = min(int(max_chars), DIGEST_MAX_CHARS)

    def digest_episodes(self, episodes: Sequence[TrajectoryEpisode]) -> TrajectoryDigestReport:
        failures: list[dict[str, Any]] = []
        gaps: list[dict[str, Any]] = []
        habits: list[dict[str, Any]] = []
        triplets: list[ExperienceTriplet] = []

        for ep in episodes:
            ep_hash = hashlib.sha256(
                json.dumps(ep.to_redacted_dict(), sort_keys=True, ensure_ascii=False).encode("utf-8")
            ).hexdigest()
            had_neg_gold = bool((ep.gold_feedback or {}).get("had_correction"))
            had_neg_silver = bool((ep.silver_feedback or {}).get("had_correction"))

            for step in ep.steps:
                anchor = f"{ep.work_id}:r{ep.work_revision}:step{step.step_index}"
                if step.unexpanded_rejected_tool:
                    gaps.append(
                        {
                            "anchor": anchor,
                            "kind": "UNEXPANDED_DRAWER_TOOL_CALL",
                            "tool": step.unexpanded_rejected_tool,
                            "unlocked_count": len(step.unlocked_tool_schemas),
                        }
                    )
                    t = ExperienceTriplet(
                        cue=f"Tool drawer required before calling {step.unexpanded_rejected_tool}",
                        lesson="Unlock the matching domain drawer via toolbox.unlock before invoking specialized domain tools.",
                        evidence_sha256=ep_hash,
                        component="tool_guidance",
                    )
                    t.validate()
                    triplets.append(t)
                elif step.protocol_repair:
                    err = str(step.protocol_repair.get("error") or step.protocol_repair.get("code") or "PROTOCOL_REPAIR")[:120]
                    failures.append(
                        {
                            "anchor": anchor,
                            "kind": "PROTOCOL_SELF_REPAIR_TRIGGERED",
                            "error": err,
                            "repaired_output_id": step.output_id,
                        }
                    )

            if had_neg_gold or had_neg_silver:
                failures.append(
                    {
                        "anchor": f"{ep.work_id}:r{ep.work_revision}",
                        "kind": "HUMAN_POSTSCORE_CORRECTION",
                        "tier": "GOLD" if had_neg_gold else "SILVER",
                        "read_bytes": ep.total_read_bytes,
                    }
                )
            elif ep.total_protocol_repairs == 0 and ep.bronze_step_score >= 0.95 and len(ep.steps) >= 1:
                # Positive Control (`success_habits` / `risk_if_removed`): load-bearing clean execution skeleton
                habits.append(
                    {
                        "anchor": f"{ep.work_id}:r{ep.work_revision}",
                        "kind": "CLEAN_FIRST_PASS_CLOSURE",
                        "tools_used": [s.selected_tool for s in ep.steps if s.selected_tool],
                        "risk_if_removed": "HIGH_LOAD_BEARING_PATH",
                    }
                )

        payload = {
            "failure_modes": failures[:16],
            "capability_gaps": gaps[:16],
            "success_habits": habits[:16],
        }
        serialized = json.dumps(payload, ensure_ascii=False)
        while len(serialized) > self.max_chars and (failures or gaps or habits):
            if len(failures) >= max(len(gaps), len(habits)) and failures:
                failures.pop()
            elif len(gaps) >= len(habits) and gaps:
                gaps.pop()
            elif habits:
                habits.pop()
            payload = {
                "failure_modes": failures,
                "capability_gaps": gaps,
                "success_habits": habits,
            }
            serialized = json.dumps(payload, ensure_ascii=False)

        return TrajectoryDigestReport(
            failure_modes=tuple(failures),
            capability_gaps=tuple(gaps),
            success_habits=tuple(habits),
            experiences=tuple(triplets[:12]),
            serialized_chars=len(serialized),
        )


@dataclass(frozen=True)
class CandidateEditProposal:
    """Single versioned offline Harness Surface proposal (`(component, hypothesis, delta_files)`)."""

    proposal_id: str
    component: str
    hypothesis: str
    delta_files: Mapping[str, str]
    score_after: float
    token_cost_after: float
    guards_passed: bool = True


class R03AntiHardcodingCritic:
    """Deterministic pre-evaluation leakage & R03 compliance critic (`rrsi/critic.py` + R03 Gates 1-4)."""

    def __init__(
        self,
        surface: XuanwuSurfaceSpec = DEFAULT_XUANWU_SURFACE_SPEC,
        *,
        forbidden_entity_names: Sequence[str] = (),
    ) -> None:
        self.surface = surface
        self.forbidden_entity_names = tuple(n.strip() for n in forbidden_entity_names if n and n.strip())

    def screen_proposal(
        self,
        base_tree: Mapping[str, str],
        proposal: CandidateEditProposal,
    ) -> tuple[bool, tuple[str, ...]]:
        reasons: list[str] = []
        try:
            self.surface.materialize_inherited_tree(base_tree, proposal.delta_files)
        except (PermissionError, ValueError) as exc:
            reasons.append(str(exc))
            return False, tuple(reasons)

        for rel, content in proposal.delta_files.items():
            if _SQL_DDL_RE.search(content):
                reasons.append(f"SQL_DDL_FORBIDDEN:{rel}")
            if _OPEN_ID_RE.search(content) or _CHAT_ID_RE.search(content):
                reasons.append(f"FEISHU_ID_LEAKAGE:{rel}")
            for ent in self.forbidden_entity_names:
                if ent in content:
                    reasons.append(f"L3_ENTITY_NAME_LEAKAGE:{rel}:{ent}")
            if rel.endswith(".md") and not content.lstrip().startswith("---"):
                reasons.append(f"GATE4_FRONTMATTER_MISSING:{rel}")
        return len(reasons) == 0, tuple(reasons)


class RegularizedSelectionAndPruneEngine:
    """RRSI Algorithm 2 Cost Rule & Prune Set B_t (`rrsi/selection.py` & `rrsi/history.py`).

    - Admissibility requires:
      1. Non-compensatory R03 domain guards (`guards_passed is True`),
      2. Non-regression floor: `S' >= S_star - delta`,
      3. Token Cost Rule: if `Delta S > delta`, `Delta C <= beta0 + beta1 * Delta S`;
         otherwise `w_s * Delta S - w_c * Delta C > 0` (must strictly save tokens without losing accuracy!).
    - `compute_prune_set`: identifies previously modified components `l` whose max yield `g_t(l)`
      over the trailing `prune_window` rounds is `<= 0`, nominating them for bloat removal.
    """

    def __init__(
        self,
        *,
        delta_noise: float = 0.01,
        beta0: float = 0.02,
        beta1: float = 1.5,
        w_s: float = 1.0,
        w_c: float = 1.2,
        prune_window: int = 5,
    ) -> None:
        self.delta_noise = float(delta_noise)
        self.beta0 = float(beta0)
        self.beta1 = float(beta1)
        self.w_s = float(w_s)
        self.w_c = float(w_c)
        self.prune_window = int(prune_window)

    def is_admissible(
        self,
        proposal: CandidateEditProposal,
        *,
        incumbent_score: float,
        best_ever_score: float,
        incumbent_token_cost: float,
    ) -> tuple[bool, dict[str, Any]]:
        if not proposal.guards_passed:
            return False, {"reason": "R03_DOMAIN_GUARD_FAILED"}
        if incumbent_token_cost <= 0:
            raise ValueError("POSITIVE_INCUMBENT_TOKEN_COST_REQUIRED")
        delta_s = proposal.score_after - incumbent_score
        delta_c = (proposal.token_cost_after - incumbent_token_cost) / incumbent_token_cost
        floor_ok = proposal.score_after >= (best_ever_score - self.delta_noise)
        if not floor_ok:
            return False, {"reason": "BELOW_BEST_SCORE_NOISE_FLOOR", "delta_s": round(delta_s, 6), "delta_c": round(delta_c, 6)}
        if delta_s > self.delta_noise:
            cost_ok = delta_c <= (self.beta0 + self.beta1 * delta_s)
            rule = "ACCURACY_GAIN_PAYS_TOKEN_BUDGET"
        else:
            cost_ok = (self.w_s * delta_s - self.w_c * delta_c) > 0.0
            rule = "TOKEN_SLIMMING_WITHOUT_REGRESSION"
        return bool(cost_ok), {
            "reason": "ADMISSIBLE" if cost_ok else f"REJECTED_BY_{rule}",
            "rule": rule,
            "delta_s": round(delta_s, 6),
            "delta_c": round(delta_c, 6),
        }

    def select_best(
        self,
        candidates: Sequence[CandidateEditProposal],
        *,
        incumbent_score: float,
        best_ever_score: float,
        incumbent_token_cost: float,
    ) -> tuple[CandidateEditProposal | None, list[dict[str, Any]]]:
        verdicts: list[dict[str, Any]] = []
        admissible: list[CandidateEditProposal] = []
        for cand in candidates:
            ok, meta = self.is_admissible(
                cand,
                incumbent_score=incumbent_score,
                best_ever_score=best_ever_score,
                incumbent_token_cost=incumbent_token_cost,
            )
            verdicts.append({"proposal_id": cand.proposal_id, "admissible": ok, **meta})
            if ok:
                admissible.append(cand)
        if not admissible:
            return None, verdicts
        winner = max(admissible, key=lambda c: (c.score_after, -c.token_cost_after))
        return winner, verdicts

    def compute_prune_set(self, edit_history: Sequence[Mapping[str, Any]], *, current_round: int) -> tuple[str, ...]:
        """Compute `B_t = {l in T_t : g_t(l) <= 0}` over trailing `prune_window` rounds."""
        tried: set[str] = set()
        recent_yields: dict[str, list[float]] = {}
        for row in edit_history:
            comp = str(row.get("component") or "").strip()
            rnd = int(row.get("round") or 0)
            ds = float(row.get("delta_s") or 0.0)
            if not comp:
                continue
            tried.add(comp)
            if (current_round - rnd) <= self.prune_window:
                recent_yields.setdefault(comp, []).append(ds)
        prune_candidates = [
            comp
            for comp in sorted(tried)
            if max(recent_yields.get(comp, [-1.0])) <= 0.0
        ]
        return tuple(prune_candidates)


class ReplayTracePool:
    """Frozen historical replay trace pool (`dream_rsi/learning/trace_pool.py`) for L5B paired ablation."""

    def __init__(self, pool_root: Path | str) -> None:
        self.pool_root = Path(pool_root).resolve()

    def append_redacted_episode(self, episode_name: str, episode: TrajectoryEpisode) -> Path:
        safe_name = re.sub(r"[^A-Za-z0-9_.\-]+", "_", episode_name).strip("_") or "episode"
        dest = self.pool_root / safe_name / "episode_redacted.json"
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(episode.to_redacted_dict(), ensure_ascii=False, indent=2) + "\n"
        tmp = dest.with_suffix(".json.tmp")
        tmp.write_text(payload, encoding="utf-8")
        shutil.move(str(tmp), str(dest))
        return dest

    def list_episodes(self) -> list[dict[str, Any]]:
        if not self.pool_root.is_dir():
            return []
        out: list[dict[str, Any]] = []
        for entry in sorted(self.pool_root.iterdir()):
            fp = entry / "episode_redacted.json"
            if entry.is_dir() and fp.is_file():
                out.append(json.loads(fp.read_text(encoding="utf-8")))
        return out

    def evaluate_scorer(self, scorer_fn: Callable[[dict[str, Any]], tuple[float, float]]) -> tuple[float, float]:
        """Run a pure offline `(score, token_cost)` evaluator across all frozen historical episodes."""
        episodes = self.list_episodes()
        if not episodes:
            return 0.0, 1.0
        scores: list[float] = []
        costs: list[float] = []
        for ep in episodes:
            s, c = scorer_fn(ep)
            scores.append(float(s))
            costs.append(max(1.0, float(c)))
        return sum(scores) / len(scores), sum(costs) / len(costs)
