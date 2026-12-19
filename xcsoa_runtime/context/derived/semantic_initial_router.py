"""Semantic Vectorized Initial Router (`PreScore` + Embedding Cosine `>= 0.90` Direct Pick vs. Proactive Card).

Eliminates brittle phrasing-dependent keyword hardcoding on initial turn routing:
1. Computes hybrid semantic hit rates reusing `PreScore` / `compute_f0_rank_score` (`0.45 * dense_cosine +
   0.30 * lexical_rrf + 0.13 * relation_signal + 0.12 * attachment_nameplate_hit`) across:
   - Mounted Workspace business drawers on the Panoramic Toolbench (`WORKSPACE_BUSINESS_DRAWERS`), and
   - Candidate historical scopes/files (`CTX*`, `HL*`, `F0` summaries, `ATT*` attachments).
2. Supports live `:1234` embedding query callable (`query_embedding_fn`) when warm, with deterministic
   L2-normalized character n-gram cosine vectorization when running offline/CPU-only.
3. Three-tier routing decision:
   - `hit_rate >= 0.90` (`DIRECT_SELECT`): directly selects target / pre-unlocks business drawer onto desk.
   - `0.55 <= hit_rate < 0.90` with competing top-2 (`margin < 0.12`) or underspecified deictic reference
     (`PROACTIVE_CHOICE_CARD`): emits a unified Feishu Schema 2.0 interactive card reusable identically across
     both P2P and Group Topics so the human chooses with 1 click.
   - `hit_rate < 0.55` (`OPEN_TOOLBENCH`): exposes the Panoramic Toolbench overview so the LLM freely composes
     `context.search` / `toolbox.unlock` or answers directly.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import re
from typing import Any, Callable

from xcsoa_runtime.context.derived.f0_bidirectional_summary import compute_f0_rank_score
from xcsoa_runtime.tessera.plugin_bus import GLOBAL_PLUGIN_REGISTRY


SEMANTIC_ROUTER_SCHEMA = "XUANWU_SEMANTIC_INITIAL_ROUTER_V1"
HIGH_CONFIDENCE_HIT_THRESHOLD = 0.90
AMBIGUOUS_CARD_FLOOR_THRESHOLD = 0.55
COMPETING_TIE_MARGIN = 0.12

_CLEAN_RE = re.compile(r"[\s\W_]+", re.UNICODE)
_ASCII_WORD_RE = re.compile(r"[a-z0-9_.-]{2,24}")


@dataclass(frozen=True)
class SemanticCandidateScore:
    candidate_id: str
    candidate_kind: str  # "BUSINESS_DRAWER" | "HISTORICAL_CONTEXT" | "ATTACHMENT"
    label_zh: str
    dense_cosine: float
    lexical_overlap: float
    prescore_hit_rate: float
    target_ref: str
    action_hint: str

    @property
    def drawer_id(self) -> str:
        return self.target_ref

    @property
    def display_title_zh(self) -> str:
        return self.label_zh.split("（", 1)[0]

    @property
    def hit_rate(self) -> float:
        return self.prescore_hit_rate


@dataclass(frozen=True)
class SemanticInitialRouteDecision:
    action: str  # "DIRECT_SELECT" | "PROACTIVE_CHOICE_CARD" | "OPEN_TOOLBENCH"
    top_hit_rate: float
    selected_drawer: str | None
    selected_target_ref: str | None
    candidates: tuple[SemanticCandidateScore, ...]
    route_note_zh: str = ""

    @property
    def mode(self) -> str:
        return self.action

    @property
    def competing_candidates(self) -> tuple[SemanticCandidateScore, ...]:
        return self.candidates


def _char_ngram_vector(text: str) -> dict[str, float]:
    raw = str(text or "").casefold()
    cleaned = _CLEAN_RE.sub("", raw)
    counts: dict[str, float] = {}
    for word in _ASCII_WORD_RE.findall(raw):
        counts[f"w:{word}"] = counts.get(f"w:{word}", 0.0) + 1.8
    for n in (2, 3):
        if len(cleaned) >= n:
            for idx in range(len(cleaned) - n + 1):
                gram = cleaned[idx : idx + n]
                counts[gram] = counts.get(gram, 0.0) + (1.0 if n == 2 else 1.35)
    if not counts and cleaned:
        counts[cleaned] = 1.0
    norm = math.sqrt(sum(v * v for v in counts.values())) or 1.0
    return {k: v / norm for k, v in counts.items()}


def _sparse_cosine(vec_a: dict[str, float], vec_b: dict[str, float]) -> float:
    if not vec_a or not vec_b:
        return 0.0
    smaller, larger = (vec_a, vec_b) if len(vec_a) <= len(vec_b) else (vec_b, vec_a)
    dot = sum(val * larger.get(k, 0.0) for k, val in smaller.items())
    return max(0.0, min(1.0, dot))


def _dense_list_cosine(vec_a: list[float] | tuple[float, ...], vec_b: list[float] | tuple[float, ...]) -> float:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(float(a) * float(b) for a, b in zip(vec_a, vec_b))
    na = math.sqrt(sum(float(a) * float(a) for a in vec_a)) or 1.0
    nb = math.sqrt(sum(float(b) * float(b) for b in vec_b)) or 1.0
    return max(0.0, min(1.0, dot / (na * nb)))


def _lexical_overlap_score(query: str, target_text: str) -> float:
    q_clean = _CLEAN_RE.sub("", str(query or "").casefold())
    t_clean = _CLEAN_RE.sub("", str(target_text or "").casefold())
    if not q_clean or not t_clean:
        return 0.0
    q_grams = {q_clean[i : i + 2] for i in range(max(1, len(q_clean) - 1))}
    if not q_grams:
        return 0.0
    hits = sum(1 for g in q_grams if g in t_clean)
    return min(1.0, hits / max(1, min(len(q_grams), 6)))


def evaluate_semantic_initial_route(
    query_text: str,
    *,
    has_attachments: bool = False,
    unlocked_drawers: list[str] | tuple[str, ...] = (),
    context_candidates: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    is_underspecified_cue: bool = False,
    is_group_topic: bool = False,
    query_embedding_fn: Callable[[str], list[float] | tuple[float, ...]] | None = None,
    embed_fn: Callable[[str], list[float] | tuple[float, ...]] | None = None,
    direct_threshold: float = HIGH_CONFIDENCE_HIT_THRESHOLD,
    card_floor_threshold: float = AMBIGUOUS_CARD_FLOOR_THRESHOLD,
) -> SemanticInitialRouteDecision:
    """Score initial query semantics via vector similarity + `PreScore` formula (`>= 0.90` direct vs. card)."""
    if query_embedding_fn is None and callable(embed_fn):
        query_embedding_fn = embed_fn
    q_str = str(query_text or "").strip()
    if not q_str:
        return SemanticInitialRouteDecision("OPEN_TOOLBENCH", 0.0, None, None, ())

    q_sparse = _char_ngram_vector(q_str)
    q_dense: list[float] | tuple[float, ...] | None = None
    if callable(query_embedding_fn):
        try:
            q_dense = query_embedding_fn(q_str)
        except Exception:
            q_dense = None

    unlocked_set = {str(x) for x in (unlocked_drawers or ()) if x}
    scored: list[SemanticCandidateScore] = []

    # 1. Score Workspace Business Drawers on the Panoramic Toolbench
    for spec in GLOBAL_PLUGIN_REGISTRY.all_drawers():
        exemplar_texts = (spec.title_zh, spec.summary_zh, *spec.semantic_exemplars)
        best_cos = 0.0
        best_lex = 0.0
        for ex in exemplar_texts:
            cos_s = _sparse_cosine(q_sparse, _char_ngram_vector(ex))
            if q_dense is not None and callable(query_embedding_fn):
                try:
                    ex_dense = query_embedding_fn(ex)
                    cos_s = max(cos_s, _dense_list_cosine(q_dense, ex_dense))
                except Exception:
                    pass
            best_cos = max(best_cos, cos_s)
            best_lex = max(best_lex, _lexical_overlap_score(q_str, ex))

        att_boost = bool(has_attachments and spec.drawer_id == "DOC_READER")
        rel_sig = 1.0 if (spec.drawer_id in unlocked_set or att_boost) else (0.85 if best_cos >= 0.72 else 0.50)
        eff_dense = min(1.0, best_cos + (0.32 if att_boost else 0.0))
        eff_lex = min(1.0, best_lex + (0.28 if att_boost else 0.0))
        att_hit = att_boost or (spec.drawer_id == "OFFICE_EXPORT" and any(ext in q_str.lower() for ext in ("pdf", "docx", "xlsx")))
        raw_ps = compute_f0_rank_score(
            dense_cosine=eff_dense,
            lexical_rrf=eff_lex,
            relation_signal=rel_sig,
            attachment_nameplate_hit=att_hit,
        )
        prescore = raw_ps if (has_attachments or att_hit) else round(min(1.0, raw_ps / 0.88), 4)
        scored.append(
            SemanticCandidateScore(
                candidate_id=f"DRAWER:{spec.drawer_id}",
                candidate_kind="BUSINESS_DRAWER",
                label_zh=f"{spec.title_zh}（{spec.drawer_id}）",
                dense_cosine=round(eff_dense, 4),
                lexical_overlap=round(eff_lex, 4),
                prescore_hit_rate=prescore,
                target_ref=spec.drawer_id,
                action_hint=f"MOUNT_TOOLS:{spec.drawer_id}",
            )
        )

    # 2. Score Historical / Episodic / F0 Context Candidates (`CTX*`, `HL*`, `SUM*`, `ATT*`)
    for idx, cand in enumerate(context_candidates[:12], 1):
        if not isinstance(cand, dict):
            continue
        c_text = str(cand.get("summary") or cand.get("title") or cand.get("excerpt") or "").strip()
        if not c_text:
            continue
        c_id = str(cand.get("handle") or cand.get("context_id") or cand.get("bundle_id") or cand.get("message_ref") or f"CAND{idx}")
        raw_pre = cand.get("prescore") or cand.get("f0_rank_score")
        cos_c = float(cand["dense_cosine"]) if isinstance(cand.get("dense_cosine"), (int, float)) else _sparse_cosine(q_sparse, _char_ngram_vector(c_text))
        if q_dense is not None and isinstance(cand.get("embedding"), (list, tuple)):
            cos_c = max(cos_c, _dense_list_cosine(q_dense, cand["embedding"]))
        lex_c = _lexical_overlap_score(q_str, c_text)
        hit_rate = (
            float(raw_pre)
            if isinstance(raw_pre, (int, float))
            else compute_f0_rank_score(
                dense_cosine=cos_c,
                lexical_rrf=lex_c,
                relation_signal=float(cand.get("relation_signal") or 0.75),
                attachment_nameplate_hit=bool(cand.get("has_attachment")),
            )
        )
        scored.append(
            SemanticCandidateScore(
                candidate_id=c_id,
                candidate_kind=str(cand.get("kind") or "HISTORICAL_CONTEXT"),
                label_zh=f"{c_id}｜{c_text[:26]}",
                dense_cosine=round(cos_c, 4),
                lexical_overlap=round(lex_c, 4),
                prescore_hit_rate=round(min(1.0, max(0.0, hit_rate)), 4),
                target_ref=str(cand.get("target_ref") or cand.get("message_ref") or c_id),
                action_hint=str(cand.get("action_hint") or f"EXPAND_HANDLE:{c_id}"),
            )
        )

    scored.sort(key=lambda item: (-item.prescore_hit_rate, -item.dense_cosine, item.candidate_id))
    if not scored:
        return SemanticInitialRouteDecision("OPEN_TOOLBENCH", 0.0, None, None, ())

    top1 = scored[0]
    top2_rate = scored[1].prescore_hit_rate if len(scored) >= 2 else 0.0

    # Tier 1: Hit rate >= 90% (0.90) -> Direct Selection without asking
    if top1.prescore_hit_rate >= direct_threshold and (top1.prescore_hit_rate - top2_rate >= 0.04 or top1.candidate_kind == "BUSINESS_DRAWER"):
        sel_drawer = top1.target_ref if top1.candidate_kind == "BUSINESS_DRAWER" else None
        sel_target = None if top1.candidate_kind == "BUSINESS_DRAWER" else top1.target_ref
        note = (
            f"[语义向量路由直达｜PreScore 命中率 {top1.prescore_hit_rate:.0%} >= {direct_threshold:.0%}] "
            f"已自动选定并就绪：{top1.label_zh}。"
        )
        return SemanticInitialRouteDecision(
            action="DIRECT_SELECT",
            top_hit_rate=top1.prescore_hit_rate,
            selected_drawer=sel_drawer,
            selected_target_ref=sel_target,
            candidates=tuple(scored[:4]),
            route_note_zh=note,
        )

    # Tier 2: Ambiguous tie in [0.55, 0.90) OR underspecified deictic turn with plausible candidates -> Proactive Choice Card
    is_competing_tie = (
        top1.prescore_hit_rate >= card_floor_threshold
        and len(scored) >= 2
        and scored[1].prescore_hit_rate >= card_floor_threshold
        and (top1.prescore_hit_rate - top2_rate) < COMPETING_TIE_MARGIN
    )
    is_low_conf_deictic = bool(is_underspecified_cue and top1.prescore_hit_rate < direct_threshold and len(scored) >= 1)
    if is_competing_tie or is_low_conf_deictic:
        note = (
            f"[语义路由待确认｜最高命中率 {top1.prescore_hit_rate:.0%} < {direct_threshold:.0%}] "
            "存在多个候选方向或指代待明确，可弹出交互卡片供用户一键选择。"
        )
        return SemanticInitialRouteDecision(
            action="PROACTIVE_CHOICE_CARD",
            top_hit_rate=top1.prescore_hit_rate,
            selected_drawer=None,
            selected_target_ref=None,
            candidates=tuple(scored[:4]),
            route_note_zh=note,
        )

    # Tier 3: Open Toolbench Exploration
    return SemanticInitialRouteDecision(
        action="OPEN_TOOLBENCH",
        top_hit_rate=top1.prescore_hit_rate,
        selected_drawer=None,
        selected_target_ref=None,
        candidates=tuple(scored[:4]),
        route_note_zh="",
    )
