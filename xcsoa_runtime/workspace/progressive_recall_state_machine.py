"""Pluggable Zero-Elif 5-Channel Progressive Recall & Cross-Topic Echo State Machine (v1.0.40.0-turtle).

Implements:
1. Five orthogonal recall channels (`CH1`..`CH5`) with recall-yield grading (`STRONG_YIELD`,
   `AMBIGUOUS_TIE`, `PARTIAL_YIELD`, `LOW_YIELD_WALL`) and per-revision exhausted-channel
   blacklisting ("盲人摸象/撞南墙换通道").
2. Dual-path `BYPASS_F0` state activation (fast-path host implicit negation table + LLM `raw_only=True`
   semantic negation + card `BYPASS_F0_RECHECK` hint), strictly scoped to `cur_rev` so subsequent turns
   automatically return to `SUMMARY_FIRST` + `FAST`.
3. Cross-topic `related_topic_echoes` pulse selector (`<= 2` distinct-thread high-score F0 summaries),
   CH3 `:1234` 768d dense semantic bridge scanner, distorted-F0 requeue/blacklist helpers, and
   zero-DDL JSONL positive recall witness flywheel for 02:00 L5 P2P promotion.

Maintains `elif == 0` and `max_fn_if <= 6` across every function.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import time
from typing import Any, Callable, Mapping

CH1_CURRENT_TOPIC_HL = "CH1_CURRENT_TOPIC_HL"
CH2_F0_HYBRID_SUMMARIES = "CH2_F0_HYBRID_SUMMARIES"
CH3_DENSE_SEMANTIC_BRIDGE = "CH3_DENSE_SEMANTIC_BRIDGE"
CH4_FOLDED_CTX_EPOCH = "CH4_FOLDED_CTX_EPOCH"
CH5_L1_VERBATIM_RAW = "CH5_L1_VERBATIM_RAW"

ALL_ORTHOGONAL_CHANNELS: tuple[str, ...] = (
    CH1_CURRENT_TOPIC_HL,
    CH2_F0_HYBRID_SUMMARIES,
    CH3_DENSE_SEMANTIC_BRIDGE,
    CH4_FOLDED_CTX_EPOCH,
    CH5_L1_VERBATIM_RAW,
)

# Declarative escalation orders keyed by entry mode (zero if-elif branching):
CHANNEL_ESCALATION_TABLE: dict[str, tuple[str, ...]] = {
    "CURRENT_TOPIC_FIRST": (
        CH1_CURRENT_TOPIC_HL,
        CH2_F0_HYBRID_SUMMARIES,
        CH3_DENSE_SEMANTIC_BRIDGE,
        CH5_L1_VERBATIM_RAW,
    ),
    "F0_SUMMARY_FIRST": (
        CH2_F0_HYBRID_SUMMARIES,
        CH1_CURRENT_TOPIC_HL,
        CH3_DENSE_SEMANTIC_BRIDGE,
        CH4_FOLDED_CTX_EPOCH,
        CH5_L1_VERBATIM_RAW,
    ),
    "BYPASS_F0_PENETRATION": (
        CH4_FOLDED_CTX_EPOCH,
        CH5_L1_VERBATIM_RAW,
        CH3_DENSE_SEMANTIC_BRIDGE,
    ),
}

# Declarative table governing cross-topic F0 peer expansion & echo policy.
CROSS_TOPIC_ECHO_POLICY: dict[str, Any] = {
    "max_peer_candidates": 4,
    "max_echoes": 2,
    "min_echo_score": 0.52,
    "max_vm_budget_ratio": 0.45,
    "allow_p2p_read_authorized_groups": True,
    "allow_group_read_p2p": False,
}

STRONG_YIELD_MIN_SCORE: float = 0.58
WALL_YIELD_THRESHOLD: float = 0.48
CROSS_TOPIC_ECHO_MIN_SCORE: float = 0.52
MAX_CROSS_TOPIC_ECHOES: int = 2
DENSE_BRIDGE_MIN_COSINE: float = 0.62

F0_POSITIVE_WITNESS_FILENAME = "f0_positive_recall_witness.jsonl"
GROUP_CROSS_THREAD_ECHO_STATE = "group_cross_thread_echo_state.json"

_BYPASS_WORK_KEYS: tuple[str, ...] = (
    "bypass_f0",
    "_bypass_f0_active",
    "correction_ref",
    "correction_context",
    "explicit_recheck",
    "correction_admitted",
)

_PULSE_SKIP_PREFIXES: tuple[str, ...] = (
    "<!--",
    "# ",
    "## ",
    "### ",
    "- Bundle ID:",
    "- Segment ID:",
    "- Scope Ref:",
    "- Thread ID:",
    "- Root Message Ref:",
    "- Source Fingerprint:",
    "- Policy Epoch",
    "- Derived",
    "**DERIVED",
)

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]{2,}|[\u4e00-\u9fff]{2,}")
_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.IGNORECASE | re.DOTALL)
_CHATML_AND_XML_TAG_RE = re.compile(r"<\|[^|>]*\|>|<[^>]{1,80}>")
_MULTI_WS_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class RecallRoutePlan:
    entry_mode: str
    bypass_f0_active: bool
    ordered_channels: tuple[str, ...]
    skipped_exhausted: tuple[str, ...]
    query_fingerprint: str


def is_work_bypass_f0_active(
    work: Mapping[str, Any] | None,
    args: Mapping[str, Any] | None = None,
) -> bool:
    """Unified O(1) predicate for verbal negation, card negative recheck, or LLM semantic raw_only=True."""
    arg_map = args if isinstance(args, Mapping) else {}
    if bool(arg_map.get("raw_only") or arg_map.get("bypass_f0")):
        return True
    if not isinstance(work, Mapping):
        return False
    cur_rev = int(work.get("revision") or 1)
    if work.get("_bypass_f0_rev") == cur_rev:
        return True
    fb_sel = work.get("feedback_selection")
    if isinstance(fb_sel, Mapping) and bool(fb_sel):
        return True
    return any(bool(work.get(k)) for k in _BYPASS_WORK_KEYS)


def activate_turn_bypass_f0(work: dict[str, Any] | None, *, reason: str = "USER_NEGATION") -> bool:
    """Bind BYPASS_F0 strictly to the current work revision (auto-expires on revision + 1)."""
    if not isinstance(work, dict):
        return False
    cur_rev = int(work.get("revision") or 1)
    work["_bypass_f0_rev"] = cur_rev
    work["_bypass_f0_reason_by_rev"] = {str(cur_rev): str(reason or "USER_NEGATION")[:48]}
    return True


ONE_SHOT_GRAYABLE_TOOLS: frozenset[str] = frozenset({
    "feishu.react",
    "card.propose",
    "memory.patch",
    "memory.patch_personal",
    "style.patch",
    "style.patch_persona",
    "file.redeliver",
})

_EXACT_ARGS_GRAYABLE_TOOLS: frozenset[str] = frozenset({"file.redeliver", "card.propose"})


def _tool_args_fingerprint(args: Mapping[str, Any] | None) -> str:
    if not isinstance(args, Mapping) or not args:
        return ""
    raw = json.dumps(dict(args), ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.blake2b(raw.encode("utf-8"), digest_size=6).hexdigest()


def get_exhausted_recall_channels_for_work(work: Mapping[str, Any] | None) -> tuple[str, ...]:
    """Return deduplicated exhausted recall channels for current revision (`elif == 0`)."""
    if not isinstance(work, Mapping):
        return ()
    rev_key = str(int(work.get("revision") or 1))
    by_rev = work.get("_recall_exhausted_by_rev")
    rev_map = by_rev.get(rev_key) if isinstance(by_rev, Mapping) else None
    if not isinstance(rev_map, Mapping):
        return ()
    out: list[str] = []
    for ch_list in rev_map.values():
        if isinstance(ch_list, (list, tuple, set)):
            out.extend(str(c) for c in ch_list if str(c).strip())
    return tuple(dict.fromkeys(out))


def mark_grayed_tool_consumed(
    work: dict[str, Any] | None,
    tool_name: str,
    args: Mapping[str, Any] | None = None,
) -> list[str]:
    """Mark one-shot / idempotent non-core tool consumed for current revision (`elif == 0`)."""
    clean_tool = str(tool_name or "").strip()
    if not isinstance(work, dict) or clean_tool not in ONE_SHOT_GRAYABLE_TOOLS:
        return []
    rev_key = str(int(work.get("revision") or 1))
    bucket = work.setdefault("_grayed_tools_by_rev", {}).setdefault(rev_key, {})
    fp = _tool_args_fingerprint(args) if clean_tool in _EXACT_ARGS_GRAYABLE_TOOLS else "*"
    sigs = bucket.setdefault(clean_tool, [])
    if fp not in sigs:
        sigs.append(fp)
    return sorted(bucket.keys())


def get_grayed_tools_for_work(work: Mapping[str, Any] | None) -> tuple[str, ...]:
    """List tool names currently grayed out on this work revision."""
    if not isinstance(work, Mapping):
        return ()
    rev_key = str(int(work.get("revision") or 1))
    by_rev = work.get("_grayed_tools_by_rev")
    bucket = by_rev.get(rev_key) if isinstance(by_rev, Mapping) else None
    return tuple(sorted(bucket.keys())) if isinstance(bucket, Mapping) else ()


def check_grayed_tool_short_circuit(
    work: dict[str, Any] | None,
    tool_name: str,
    args: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Zero-I/O soft guardrail short-circuit when model retries an already-grayed tool (`elif == 0`)."""
    clean_tool = str(tool_name or "").strip()
    if not isinstance(work, dict) or clean_tool not in ONE_SHOT_GRAYABLE_TOOLS:
        return None
    rev_key = str(int(work.get("revision") or 1))
    bucket = (work.get("_grayed_tools_by_rev") or {}).get(rev_key)
    sigs = bucket.get(clean_tool) if isinstance(bucket, Mapping) else None
    if not sigs:
        return None
    fp = _tool_args_fingerprint(args) if clean_tool in _EXACT_ARGS_GRAYABLE_TOOLS else "*"
    if "*" not in sigs and fp not in sigs:
        return None
    streak = int(work.get("_no_progress_streak") or 0) + 1
    work["_no_progress_streak"] = streak
    return {
        "short_circuited": True,
        "tool_name": clean_tool,
        "no_progress_streak": streak,
        "receipt_text": (
            f"✗ [⚪已消费置灰·本轮禁重调｜{clean_tool}] "
            "该非核心工具在本轮已执行过，已零成本本地短路；请改用未置灰工具或直接基于现有证据汇总回复。"
        ),
    }


def _query_fingerprint(query: str) -> str:
    norm = " ".join(str(query or "*").strip().casefold().split())
    return hashlib.blake2b(norm.encode("utf-8"), digest_size=6).hexdigest()


def _resolve_entry_mode_key(bypass: bool, is_cur_topic: bool) -> str:
    if bypass:
        return "BYPASS_F0_PENETRATION"
    return "CURRENT_TOPIC_FIRST" if is_cur_topic else "F0_SUMMARY_FIRST"


def plan_orthogonal_recall_route(
    live_work: dict[str, Any] | None,
    args: Mapping[str, Any] | None,
) -> RecallRoutePlan:
    """Select unexhausted orthogonal channel sequence via table lookup (`elif == 0`)."""
    arg_map = args if isinstance(args, Mapping) else {}
    bypass = is_work_bypass_f0_active(live_work, arg_map)
    is_cur_topic = (
        str(arg_map.get("scope") or "") == "CURRENT_TOPIC"
        or str(arg_map.get("topic_scope") or "") == "CURRENT_TOPIC"
    )
    mode_key = _resolve_entry_mode_key(bypass, is_cur_topic)
    base_chain = CHANNEL_ESCALATION_TABLE[mode_key]
    q_fp = _query_fingerprint(str(arg_map.get("query") or "*"))
    exhausted: set[str] = set()
    if isinstance(live_work, dict) and not bypass:
        rev_key = str(int(live_work.get("revision") or 1))
        ledger = (live_work.get("_recall_probe_ledger_by_rev") or {}).get(rev_key) or {}
        global_dead = set(ledger.get("global_dead_channels") or ())
        per_q_dead = set((ledger.get("dead_by_qfp") or {}).get(q_fp) or ())
        exhausted = global_dead | per_q_dead
    active = tuple(ch for ch in base_chain if ch not in exhausted) or (base_chain[-1],)
    skipped = tuple(ch for ch in base_chain if ch in exhausted)
    return RecallRoutePlan(
        entry_mode=mode_key,
        bypass_f0_active=bypass,
        ordered_channels=active,
        skipped_exhausted=skipped,
        query_fingerprint=q_fp,
    )


def grade_channel_yield(
    hit_count: int,
    top_score: float,
    second_score: float = 0.0,
) -> str:
    """Classify recall yield into STRONG_YIELD, AMBIGUOUS_TIE, PARTIAL_YIELD, or LOW_YIELD_WALL (`elif == 0`)."""
    if hit_count <= 0 or top_score < WALL_YIELD_THRESHOLD:
        return "LOW_YIELD_WALL"
    is_tie = bool(
        hit_count >= 2
        and top_score >= 0.65
        and second_score >= 0.65
        and (top_score - second_score) < 0.15
    )
    if is_tie:
        return "AMBIGUOUS_TIE"
    return "STRONG_YIELD" if top_score >= STRONG_YIELD_MIN_SCORE else "PARTIAL_YIELD"


def _append_unique_str(items: list[str], value: str, *, max_keep: int = 12) -> list[str]:
    out = list(items)
    if value not in out:
        out.append(value)
    return out[-max_keep:]


def record_channel_probe_outcome(
    live_work: dict[str, Any] | None,
    *,
    channel: str,
    query_fingerprint: str,
    yield_grade: str,
    index_empty_scope: bool = False,
) -> None:
    """Record wall hits on live_work (JSON-serializable scalars/lists only; never mutates model_projection)."""
    if not isinstance(live_work, dict):
        return
    rev_key = str(int(live_work.get("revision") or 1))
    by_rev = live_work.setdefault("_recall_probe_ledger_by_rev", {})
    slot = by_rev.setdefault(rev_key, {"dead_by_qfp": {}, "global_dead_channels": [], "visited": []})
    slot["visited"] = _append_unique_str(list(slot.get("visited") or ()), f"{channel}:{yield_grade}")
    if yield_grade != "LOW_YIELD_WALL":
        return
    dead_by_q = dict(slot.get("dead_by_qfp") or {})
    dead_by_q[query_fingerprint] = _append_unique_str(list(dead_by_q.get(query_fingerprint) or ()), channel)
    slot["dead_by_qfp"] = dead_by_q
    if index_empty_scope:
        slot["global_dead_channels"] = _append_unique_str(list(slot.get("global_dead_channels") or ()), channel)


def select_cross_topic_f0_echoes(
    ordered_ranked: list[tuple[Any, dict[str, Any], Any]],
    *,
    primary_thread_ref: str | None,
    primary_bundle_id: str | None,
    max_echoes: int = MAX_CROSS_TOPIC_ECHOES,
    min_score: float = CROSS_TOPIC_ECHO_MIN_SCORE,
) -> list[dict[str, Any]]:
    """Extract 1..2 distinct-topic high-score F0 pulses for natural '顺手提一嘴' cross-topic linkage."""
    echoes: list[dict[str, Any]] = []
    seen_threads: set[str] = {str(primary_thread_ref or "")}
    seen_bundles: set[str] = {str(primary_bundle_id or "")}
    for idx, (_sort_k, item, _anc) in enumerate(ordered_ranked, 1):
        if len(echoes) >= max_echoes:
            break
        cand = _build_echo_candidate_if_distinct(idx, item, seen_bundles, seen_threads, min_score)
        if cand is not None:
            echoes.append(cand)
    return echoes


def _build_echo_candidate_if_distinct(
    idx: int,
    item: Any,
    seen_bundles: set[str],
    seen_threads: set[str],
    min_score: float,
) -> dict[str, Any] | None:
    if not isinstance(item, dict) or "summary" not in item:
        return None
    bid = str(item.get("bundle_id") or "")
    tref = str(item.get("thread_ref") or item.get("facet_tag") or bid)
    sc = float(item.get("f0_rank_score") or 0.0)
    if sc < min_score or bid in seen_bundles or (tref and tref in seen_threads):
        return None
    seen_bundles.add(bid)
    seen_threads.add(tref)
    return {
        "summary_handle": f"SUM{idx}",
        "bundle_id": bid,
        "thread_ref": tref,
        "facet_tag": str(item.get("facet_tag") or tref)[:36],
        "f0_rank_score": round(sc, 4),
        "pulse_brief": _extract_clean_one_line_pulse(str(item.get("summary") or "")),
        "related_bundle_ids": list(item.get("related_bundle_ids") or ())[:3],
    }


def _extract_clean_one_line_pulse(markdown_body: str) -> str:
    kept: list[str] = []
    for raw_ln in (markdown_body or "").splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith(_PULSE_SKIP_PREFIXES):
            continue
        kept.append(ln.lstrip("- ").strip())
        if sum(len(x) for x in kept) >= 110:
            break
    joined = "；".join(kept) if kept else (markdown_body or "").replace("\n", " ").strip()
    return joined[:120]


def is_vm_budget_exhausted(meter: Any, ratio: float = 0.45) -> bool:
    """Return True when active source read meter reached the configured VM step cap ratio."""
    if meter is None:
        return False
    max_vm = int(getattr(getattr(meter, "window", None), "max_vm_steps", 0) or 0)
    if max_vm < 100000:
        return False
    used = int((getattr(meter, "cost", None) or {}).get("vm_steps", 0) or 0)
    return used >= int(max_vm * ratio)


def should_expand_peer_f0_scopes(
    args: Mapping[str, Any] | None,
    meter: Any,
    *,
    raw_only: bool = False,
) -> bool:
    """Policy gate replacing _cur_strong_hit suppression: allow cross-topic F0 peer supplementation."""
    if raw_only or not isinstance(args, Mapping):
        return False
    if args.get("scope") != "TOPICS" or args.get("_disable_peer_expansion"):
        return False
    if str(args.get("query") or "").strip() == "*":
        return False
    return not is_vm_budget_exhausted(meter, CROSS_TOPIC_ECHO_POLICY["max_vm_budget_ratio"])


def is_f0_bundle_blacklisted(live_work: Mapping[str, Any] | None, bundle_id: str) -> bool:
    """Return True if bundle_id was flagged distorted by a user correction on this work."""
    if not isinstance(live_work, Mapping) or not bundle_id:
        return False
    bl = live_work.get("_blacklisted_f0_bundle_ids")
    return isinstance(bl, (list, tuple, set)) and str(bundle_id) in bl


def collect_consumed_f0_bundle_ids(work: Mapping[str, Any] | None) -> list[str]:
    """Collect F0 bundle_ids consumed in recent archive observations of work."""
    if not isinstance(work, Mapping):
        return []
    found: list[str] = []
    for ob in list(work.get("observations") or ())[-8:]:
        res = ob.get("result") if isinstance(ob, Mapping) else None
        if not isinstance(res, Mapping):
            continue
        derived = res.get("derived")
        if isinstance(derived, Mapping) and derived.get("bundle_id"):
            found = _append_unique_str(found, str(derived["bundle_id"]), max_keep=16)
        for cand in res.get("summary_candidates") or ():
            if isinstance(cand, Mapping) and cand.get("bundle_id"):
                found = _append_unique_str(found, str(cand["bundle_id"]), max_keep=16)
    return found


def blacklist_distorted_f0_bundles(live_work: dict[str, Any] | None, bundle_ids: list[str] | tuple[str, ...]) -> list[str]:
    """Record distorted F0 bundle_ids in live_work so follow-up steps do not trust stale derived summaries."""
    if not isinstance(live_work, dict) or not bundle_ids:
        return []
    cur = list(live_work.get("_blacklisted_f0_bundle_ids") or ())
    for bid in bundle_ids:
        clean = str(bid or "").strip()
        if clean:
            cur = _append_unique_str(cur, clean, max_keep=24)
    live_work["_blacklisted_f0_bundle_ids"] = cur
    return cur


def _trigger_preprocessing_stale_requeue(prep_binding: Any) -> bool:
    """Non-blockingly notify preprocessing worker and schedule queue_stale_publications if wired."""
    if prep_binding is None or getattr(prep_binding, "closed", False):
        return False
    try:
        if hasattr(prep_binding, "notify_committed"):
            prep_binding.notify_committed()
        q_fn = getattr(prep_binding, "queue_stale_publications", None)
        if not callable(q_fn):
            ports = getattr(prep_binding, "ports", None)
            q_fn = getattr(getattr(ports, "preprocessing_jobs", None), "queue_stale_publications", None)
        if callable(q_fn):
            pos = getattr(getattr(prep_binding, "worker", None), "position", 0)
            q_fn(pos)
        return True
    except Exception:
        return False


def requeue_distorted_f0_bundles(binding: Any, live_work: dict[str, Any] | None) -> list[str]:
    """On user negation / negative feedback, blacklist consumed F0 bundles and trigger stale re-consolidation."""
    if not isinstance(live_work, dict):
        return []
    consumed = collect_consumed_f0_bundle_ids(live_work)
    if consumed:
        blacklist_distorted_f0_bundles(live_work, consumed)
    prep = getattr(binding, "preprocessing", None) or getattr(binding, "preprocessing_binding", None)
    _trigger_preprocessing_stale_requeue(prep)
    return consumed


def _extract_tokens(text: str) -> set[str]:
    out: set[str] = set()
    for seg in _TOKEN_RE.findall(str(text or "")):
        low = seg.casefold()
        out.add(low)
        if ord(low[0]) >= 0x4E00 and len(low) > 2:
            out.update(low[i : i + 2] for i in range(len(low) - 1))
    return out


def _score_dense_bridge_candidate(
    q_vec: list[float],
    q_toks: set[str],
    cand: Mapping[str, Any],
    *,
    embed_fn: Callable[[str], list[float]] | None,
    cosine_fn: Callable[[list[float], list[float]], float],
    safe_embed_fn: Callable[[str, Any], list[float]],
) -> float:
    text = str(cand.get("text") or "").strip()
    if not text:
        return 0.0
    c_vec = safe_embed_fn(text[:800], embed_fn)
    cos = float(cosine_fn(q_vec, c_vec))
    c_toks = _extract_tokens(text)
    rare_overlap = len(q_toks & c_toks) / max(1, min(len(q_toks), 4))
    return round(max(cos, min(0.95, cos + 0.12 * rare_overlap)), 4)


def run_dense_semantic_bridge(
    query: str,
    candidates: list[dict[str, Any]],
    *,
    embed_fn: Callable[[str], list[float]] | None = None,
    min_cosine: float = DENSE_BRIDGE_MIN_COSINE,
    max_hits: int = 4,
) -> list[tuple[float, dict[str, Any]]]:
    """CH3 Dense Semantic Bridge: 768d :1234 embedding cosine scan for zero-literal-overlap recall."""
    q = str(query or "").strip()
    if not q or q == "*" or not candidates:
        return []
    from xcsoa_runtime.workspace.ctx_review_and_v1034_bridge import (
        _cosine,
        safe_embed_768_or_fallback,
    )
    q_vec = safe_embed_768_or_fallback(q, embed_fn)
    q_toks = _extract_tokens(q)
    hits: list[tuple[float, dict[str, Any]]] = []
    for cand in candidates[:24]:
        sc = _score_dense_bridge_candidate(
            q_vec, q_toks, cand, embed_fn=embed_fn, cosine_fn=_cosine, safe_embed_fn=safe_embed_768_or_fallback
        )
        if sc >= min_cosine:
            hits.append((sc, dict(cand, embedding_cosine=sc)))
    hits.sort(key=lambda pair: pair[0], reverse=True)
    return hits[:max_hits]


def _extract_echoes_list(res: Mapping[str, Any]) -> list[Any]:
    direct = res.get("related_topic_echoes")
    if isinstance(direct, list):
        return direct
    derived = res.get("derived")
    nested = derived.get("related_topic_echoes") if isinstance(derived, Mapping) else None
    return nested if isinstance(nested, list) else []


def format_recall_state_machine_badge(res: Mapping[str, Any]) -> str:
    """Render concise single-line progressive recall & cross-topic echo guidance on tool receipts."""
    if not isinstance(res, Mapping):
        return ""
    lines: list[str] = []
    rsm = res.get("recall_state_machine")
    if isinstance(rsm, Mapping):
        ch = str(rsm.get("active_channel") or "")
        grade = str(rsm.get("yield_grade") or "")
        skipped = ",".join(str(x) for x in (rsm.get("skipped_exhausted") or ()) if x) or "无"
        bypass = "ON" if rsm.get("bypass_f0_active") else "OFF"
        lines.append(f"[渐进检索状态机｜通道={ch}｜产率={grade}｜已跳过撞墙通道={skipped}｜BYPASS_F0={bypass}]")
    echoes = _extract_echoes_list(res)
    segs = [
        f"{e.get('summary_handle', 'SUM')}({e.get('facet_tag', '关联话题')}): {e.get('pulse_brief', '')}"
        for e in echoes[:2]
        if isinstance(e, Mapping)
    ]
    if segs:
        lines.append("[跨话题关联脉搏｜回答正事后可顺手自然提及] " + " ｜ ".join(segs))
    return "\n".join(lines)


def _atomic_append_jsonl(path: Path, row: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")


def sanitize_distilled_f0_summary(raw_text: str, *, max_chars: int = 180) -> str:
    """Distill F0 markdown/snippet into a clean 1-2 line fact summary stripped of ChatML/XML tags."""
    stripped = _CHATML_AND_XML_TAG_RE.sub(" ", _THINK_BLOCK_RE.sub(" ", str(raw_text or "")))
    kept: list[str] = []
    for raw_ln in stripped.splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith(_PULSE_SKIP_PREFIXES):
            continue
        clean_ln = _MULTI_WS_RE.sub(" ", ln.lstrip("-* ").strip()).strip()
        if clean_ln:
            kept.append(clean_ln)
        if len(kept) >= 2 or sum(len(x) for x in kept) >= max_chars:
            break
    joined = "；".join(kept) if kept else _MULTI_WS_RE.sub(" ", stripped).strip()
    return joined[:max_chars].strip()


def lookup_f0_bundle_summary_readonly(derived_cache_db: str | Path | None, bundle_id: str, *, max_chars: int = 180) -> str:
    """Read-only lookup of a CURRENT derived_projections.md_body by bundle_id (zero DDL / zero write)."""
    if derived_cache_db is None or not bundle_id:
        return ""
    db_path = Path(derived_cache_db)
    if not db_path.is_file():
        return ""
    try:
        from xcsoa_runtime.platform.platform_paths import sqlite_readonly_uri
        conn = sqlite3.connect(sqlite_readonly_uri(db_path, immutable=False), uri=True, timeout=2.0)
    except sqlite3.Error:
        return ""
    with closing(conn):
        try:
            row = conn.execute(
                "SELECT md_body FROM derived_projections WHERE bundle_id=? AND cache_status='CURRENT' ORDER BY rowid DESC LIMIT 1",
                (str(bundle_id),),
            ).fetchone()
        except sqlite3.Error:
            return ""
    return sanitize_distilled_f0_summary(str(row[0] or ""), max_chars=max_chars) if row and row[0] else ""


def _extract_summary_from_mapping(item: Mapping[str, Any]) -> str:
    for key in ("summary", "pulse_brief", "md_body", "snippet", "content", "title"):
        val = item.get(key)
        if isinstance(val, str) and val.strip():
            cleaned = sanitize_distilled_f0_summary(val, max_chars=180)
            if cleaned:
                return cleaned
    return ""


def _harvest_obs_f0_summaries(ob: Any, summaries: dict[str, str]) -> None:
    res = ob.get("result") if isinstance(ob, Mapping) else None
    if not isinstance(res, Mapping):
        return
    derived = res.get("derived")
    if isinstance(derived, Mapping) and derived.get("bundle_id"):
        summaries.setdefault(str(derived["bundle_id"]), _extract_summary_from_mapping(derived))
    for cand in res.get("summary_candidates") or ():
        if isinstance(cand, Mapping) and cand.get("bundle_id"):
            bid = str(cand["bundle_id"])
            if not summaries.get(bid):
                summaries[bid] = _extract_summary_from_mapping(cand)


def collect_consumed_f0_bundle_summaries(
    work: Mapping[str, Any] | None,
    *,
    derived_cache_db: str | Path | None = None,
) -> dict[str, str]:
    """Collect sanitized distilled summaries for F0 bundle_ids consumed in recent archive observations."""
    summaries: dict[str, str] = {}
    if not isinstance(work, Mapping):
        return summaries
    for ob in list(work.get("observations") or ())[-8:]:
        _harvest_obs_f0_summaries(ob, summaries)
    for bid in list(summaries.keys()):
        if not summaries[bid] and derived_cache_db is not None:
            summaries[bid] = lookup_f0_bundle_summary_readonly(derived_cache_db, bid)
    return summaries


def _resolve_witness_summary_digest(
    idx: int,
    clean_bid: str,
    summary_digest: str,
    summary_digests: Any,
) -> str:
    if isinstance(summary_digests, Mapping):
        val = summary_digests.get(clean_bid)
        if isinstance(val, str) and val.strip():
            return sanitize_distilled_f0_summary(val, max_chars=180)
    if isinstance(summary_digests, (list, tuple)) and idx < len(summary_digests):
        val = summary_digests[idx]
        if isinstance(val, str) and val.strip():
            return sanitize_distilled_f0_summary(val, max_chars=180)
    return sanitize_distilled_f0_summary(summary_digest, max_chars=180)


def record_f0_positive_recall_witness(
    flywheel_root: str | Path | None,
    *,
    scope_hash: str,
    bundle_ids: list[str] | tuple[str, ...],
    facet_tags: list[str] | tuple[str, ...],
    query_fingerprint: str,
    chat_type: str = "p2p",
    recorded_at_ms: int | None = None,
    summary_digest: str = "",
    summary_digests: list[str] | tuple[str, ...] | Mapping[str, str] = (),
    web_tainted: bool = False,
) -> Path | None:
    """Append a zero-DDL positive F0 recall witness entry with distilled summary to JSONL sidecar."""
    if flywheel_root is None or not scope_hash or not bundle_ids or web_tainted:
        return None
    target = Path(flywheel_root) / F0_POSITIVE_WITNESS_FILENAME
    now_val = int(recorded_at_ms if recorded_at_ms is not None else time.time() * 1000)
    clean_tags = [str(t).strip()[:48] for t in facet_tags if str(t).strip()]
    for idx, bid in enumerate(bundle_ids[:4]):
        clean_bid = str(bid or "").strip()
        if not clean_bid:
            continue
        tag = clean_tags[idx] if idx < len(clean_tags) else clean_bid[:24]
        digest_text = _resolve_witness_summary_digest(idx, clean_bid, summary_digest, summary_digests)
        _atomic_append_jsonl(
            target,
            {
                "schema": "F0_POSITIVE_RECALL_WITNESS_V1",
                "scope_hash": str(scope_hash),
                "chat_type": "group" if str(chat_type) == "group" else "p2p",
                "bundle_id": clean_bid,
                "facet_tag": tag,
                "summary_digest": digest_text,
                "query_fingerprint": str(query_fingerprint or ""),
                "recorded_at_ms": now_val,
            },
        )
    return target


def _parse_witness_rows(path: Path, scope_hash: str) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except ValueError:
            continue
        if isinstance(obj, dict) and obj.get("scope_hash") == scope_hash and obj.get("chat_type") == "p2p":
            out.append(obj)
    return out


def load_promotable_f0_facets_for_p2p_l5(
    flywheel_root: str | Path | None,
    *,
    scope_hash: str,
    min_recall_count: int = 2,
    blacklisted_bundles: set[str] | frozenset[str] = frozenset(),
) -> list[dict[str, Any]]:
    """Return high-recall, zero-correction P2P F0 facets with latest non-empty summary_digest for 02:00 L5 promotion."""
    if flywheel_root is None or not scope_hash:
        return []
    rows = _parse_witness_rows(Path(flywheel_root) / F0_POSITIVE_WITNESS_FILENAME, str(scope_hash))
    counts: dict[str, dict[str, Any]] = {}
    for row in rows:
        bid = str(row.get("bundle_id") or "")
        if not bid or bid in blacklisted_bundles:
            continue
        slot = counts.setdefault(
            bid,
            {
                "bundle_id": bid,
                "facet_tag": str(row.get("facet_tag") or bid[:24]),
                "recall_count": 0,
                "unique_queries": [],
                "summary_digest": "",
            },
        )
        slot["recall_count"] += 1
        s_dig = sanitize_distilled_f0_summary(str(row.get("summary_digest") or ""), max_chars=180)
        if s_dig:
            slot["summary_digest"] = s_dig
        qfp = str(row.get("query_fingerprint") or "")
        if qfp and qfp not in slot["unique_queries"]:
            slot["unique_queries"].append(qfp)
    promotable = [v for v in counts.values() if int(v["recall_count"]) >= int(min_recall_count)]
    promotable.sort(key=lambda x: (-int(x["recall_count"]), -len(x["unique_queries"])))
    return promotable[:6]


def _scan_group_f0_cache_candidates(cache_db: Path, current_thread_id: str) -> list[dict[str, Any]]:
    if not cache_db.is_file():
        return []
    try:
        from xcsoa_runtime.platform.platform_paths import sqlite_readonly_uri
        conn = sqlite3.connect(sqlite_readonly_uri(cache_db, immutable=False), uri=True, timeout=2.0)
        conn.row_factory = sqlite3.Row
    except sqlite3.Error:
        return []
    out: list[dict[str, Any]] = []
    with closing(conn):
        try:
            rows = conn.execute(
                "SELECT bundle_id, md_body FROM derived_projections WHERE cache_status='CURRENT' ORDER BY rowid DESC LIMIT 24"
            ).fetchall()
        except sqlite3.Error:
            return []
        for r in rows:
            body = str(r["md_body"] or "")
            bid = str(r["bundle_id"] or "")
            if not body or not bid:
                continue
            tid = _extract_thread_id_from_body(body) or bid
            if current_thread_id and tid == current_thread_id:
                continue
            out.append({"bundle_id": bid, "thread_id": tid, "pulse": _extract_clean_one_line_pulse(body), "body": body})
    return out


def _extract_thread_id_from_body(body: str) -> str:
    from xcsoa_runtime.context.derived.f0_bidirectional_summary import parse_f0_summary_anchors
    tri = parse_f0_summary_anchors(body)
    if tri.get("thread_id"):
        return str(tri["thread_id"])
    for ln in body.splitlines()[:20]:
        if ln.strip().startswith("- Thread ID:"):
            return ln.split(":", 1)[1].strip()
    return ""


def _read_group_echo_state(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"turn_seq": 0, "last_echo_turn_seq": -99, "last_echo_at_ms": 0, "echoed_ids": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {"turn_seq": 0, "last_echo_turn_seq": -99, "last_echo_at_ms": 0, "echoed_ids": []}
    except (OSError, ValueError):
        return {"turn_seq": 0, "last_echo_turn_seq": -99, "last_echo_at_ms": 0, "echoed_ids": []}


def _write_group_echo_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _collect_group_cross_thread_candidates(
    jroot: Path,
    *,
    current_work_id: str,
    current_thread_id: str,
    summary_cache_paths: tuple[Path, ...] = (),
) -> list[dict[str, Any]]:
    from xcsoa_runtime.workspace.highlight_memory_pool import load_recent_highlights
    cands: list[dict[str, Any]] = []
    for hl in load_recent_highlights(jroot, limit=24):
        hl_wid = str(hl.get("work_id") or "")
        hl_tid = str(hl.get("thread_id") or hl.get("context_id") or "")
        if hl_wid == current_work_id or (current_thread_id and hl_tid == current_thread_id):
            continue
        pulse = str(hl.get("summary") or hl.get("verbatim_user_quote") or "").strip()[:120]
        if pulse:
            cands.append({"id": str(hl.get("highlight_id") or hl.get("handle") or ""), "thread_id": hl_tid or hl_wid, "pulse": pulse, "body": pulse})
    for db_p in summary_cache_paths:
        for row in _scan_group_f0_cache_candidates(Path(db_p), current_thread_id):
            cands.append({"id": row["bundle_id"], "thread_id": row["thread_id"], "pulse": row["pulse"], "body": row["body"]})
    return cands


def maybe_draw_group_cross_thread_echo(
    journal_root: Path,
    *,
    current_user_text: str,
    current_work_id: str,
    current_thread_id: str = "",
    now_ms: int = 0,
    summary_cache_paths: tuple[Path, ...] = (),
    cooldown_turns: int = 2,
    min_echo_interval_ms: int = 600_000,
) -> dict[str, Any] | None:
    """Group-only cross-thread serendipitous echo: physically isolated from P2P private HL*, requires token overlap."""
    from xcsoa_runtime.workspace.highlight_memory_pool import resolve_scope_episodic_root
    q_toks = _extract_tokens(current_user_text)
    if not q_toks:
        return None
    state_path = resolve_scope_episodic_root(Path(journal_root)) / GROUP_CROSS_THREAD_ECHO_STATE
    state = _read_group_echo_state(state_path)
    turn_seq = int(state.get("turn_seq") or 0) + 1
    state["turn_seq"] = turn_seq
    last_ms = int(state.get("last_echo_at_ms") or 0)
    in_cooldown = (turn_seq - int(state.get("last_echo_turn_seq") or -99)) < max(1, int(cooldown_turns)) or (
        now_ms > 0 and last_ms > 0 and (now_ms - last_ms) < max(0, int(min_echo_interval_ms))
    )
    if in_cooldown:
        _write_group_echo_state(state_path, state)
        return None
    cands = _collect_group_cross_thread_candidates(
        Path(journal_root),
        current_work_id=current_work_id,
        current_thread_id=current_thread_id,
        summary_cache_paths=summary_cache_paths,
    )
    return _pick_and_record_group_echo(cands, q_toks, state, state_path, turn_seq, now_ms)


def _pick_and_record_group_echo(
    cands: list[dict[str, Any]],
    q_toks: set[str],
    state: dict[str, Any],
    state_path: Path,
    turn_seq: int,
    now_ms: int,
) -> dict[str, Any] | None:
    echoed = set(state.get("echoed_ids") or ())
    scored = sorted(
        (
            (len(q_toks & _extract_tokens(c["body"])), c)
            for c in cands
            if c.get("id") and c["id"] not in echoed and len(q_toks & _extract_tokens(c["body"])) >= 1
        ),
        key=lambda p: p[0],
        reverse=True,
    )
    if not scored:
        _write_group_echo_state(state_path, state)
        return None
    overlap, best = scored[0]
    state["last_echo_turn_seq"] = turn_seq
    state["last_echo_at_ms"] = int(now_ms or 0)
    state["echoed_ids"] = _append_unique_str(list(state.get("echoed_ids") or ()), str(best["id"]), max_keep=32)
    _write_group_echo_state(state_path, state)
    cue = (
        "[同群关联话题顺带提及提示（仅限本群公开话题，严禁混入私聊记忆；仅当语境轻松自然契合时，"
        "回答完正事后顺口带一句相关进展，严肃排障时忽略）]\n"
        f"关联同群话题（{best['thread_id']}）：{best['pulse']}"
    )
    return {"candidate": best, "overlap": overlap, "cue_text": cue}


CH_KNOWLEDGE_LANE = "CH_KNOWLEDGE_LANE"
COMPANION_DIALOGUE_WINDOW_MS = 15 * 60 * 1000


@dataclass(frozen=True)
class RecallLaneSpec:
    lane_id: str
    channel_id: str
    handle_prefixes: tuple[str, ...]
    p2p_only: bool = False
    supports_companion_bridge: bool = False
    supports_l3_reverse_timeline: bool = False


RECALL_LANE_ADAPTERS: dict[str, RecallLaneSpec] = {
    "CONVERSATION": RecallLaneSpec(
        lane_id="CONVERSATION",
        channel_id=CH2_F0_HYBRID_SUMMARIES,
        handle_prefixes=("SUM", "CTX", "HL", "MSG"),
    ),
    "KNOWLEDGE": RecallLaneSpec(
        lane_id="KNOWLEDGE",
        channel_id=CH_KNOWLEDGE_LANE,
        handle_prefixes=("ASSET", "E"),
    ),
    "ATTACHMENTS": RecallLaneSpec(
        lane_id="ATTACHMENTS",
        channel_id=CH1_CURRENT_TOPIC_HL,
        handle_prefixes=("ATT", "IMG", "ASSET"),
        supports_companion_bridge=True,
    ),
    "WORKS_L3": RecallLaneSpec(
        lane_id="WORKS_L3",
        channel_id=CH4_FOLDED_CTX_EPOCH,
        handle_prefixes=("WRK", "OUT", "ATT"),
        supports_l3_reverse_timeline=True,
    ),
    "PERSON_LTM": RecallLaneSpec(
        lane_id="PERSON_LTM",
        channel_id=CH3_DENSE_SEMANTIC_BRIDGE,
        handle_prefixes=("LTM",),
        p2p_only=True,
    ),
}

_LANE_ALIAS_MAP: dict[str, str] = {
    "AUTO": "CONVERSATION",
    "SUMMARIES": "CONVERSATION",
    "TOPICS": "CONVERSATION",
    "CURRENT_TOPIC": "CONVERSATION",
    "CONVERSATION": "CONVERSATION",
    "KNOWLEDGE": "KNOWLEDGE",
    "ATTACHMENTS": "ATTACHMENTS",
    "WORKS": "WORKS_L3",
    "WORKS_L3": "WORKS_L3",
    "PERSON_LTM": "PERSON_LTM",
}


def resolve_recall_lane_spec(lane: str) -> RecallLaneSpec:
    norm = _LANE_ALIAS_MAP.get(str(lane or "CONVERSATION").strip().upper(), "CONVERSATION")
    return RECALL_LANE_ADAPTERS[norm]


def is_knowledge_lane_wall_blacklisted(live_work: Mapping[str, Any] | None, query: str) -> bool:
    """Return True if KNOWLEDGE lane already hit an empty wall for `(cur_rev, query)`."""
    if not isinstance(live_work, Mapping):
        return False
    rev_key = str(int(live_work.get("revision") or 1))
    ledger = (live_work.get("_recall_probe_ledger_by_rev") or {}).get(rev_key) or {}
    q_fp = _query_fingerprint(query)
    dead = set(ledger.get("global_dead_channels") or ()) | set((ledger.get("dead_by_qfp") or {}).get(q_fp) or ())
    return CH_KNOWLEDGE_LANE in dead


def record_knowledge_lane_outcome(
    live_work: dict[str, Any] | None,
    query: str,
    *,
    hit_count: int,
    top_score: float = 0.0,
    index_empty_scope: bool = False,
) -> str:
    """Grade KNOWLEDGE lane yield and record empty walls into unified `_recall_probe_ledger_by_rev`."""
    grade = grade_channel_yield(hit_count, top_score if hit_count > 0 else 0.0)
    record_channel_probe_outcome(
        live_work,
        channel=CH_KNOWLEDGE_LANE,
        query_fingerprint=_query_fingerprint(query),
        yield_grade=grade,
        index_empty_scope=index_empty_scope,
    )
    return grade


def _extract_result_yield_metrics(res: Mapping[str, Any]) -> tuple[int, float, float]:
    items = res.get("items")
    if not isinstance(items, list) or not items:
        return 0, 0.0, 0.0
    scores = [
        float(it.get("f0_rank_score") or it.get("match_score") or it.get("score") or 0.72)
        for it in items
        if isinstance(it, Mapping)
    ]
    scores.sort(reverse=True)
    top = scores[0] if scores else 0.0
    sec = scores[1] if len(scores) >= 2 else 0.0
    return len(items), top, sec


def _merge_lane_recall_state_meta(
    existing_rsm: Any,
    spec: RecallLaneSpec,
    grade: str,
    hit_count: int,
) -> dict[str, Any]:
    base = dict(existing_rsm) if isinstance(existing_rsm, Mapping) else {}
    base.setdefault("active_channel", spec.channel_id)
    base.setdefault("yield_grade", grade)
    base["lane"] = spec.lane_id
    base["hit_count"] = hit_count
    return base


def dispatch_five_lane_recall(
    lane: str,
    live_work: dict[str, Any] | None,
    args: Mapping[str, Any],
    lane_runners: Mapping[str, Callable[[], dict[str, Any]]],
    *,
    chat_type: str = "p2p",
) -> dict[str, Any]:
    """Table-driven 5-lane recall dispatcher with unified yield grading & wall-hit blacklisting (`elif == 0`)."""
    spec = resolve_recall_lane_spec(lane)
    q = str(args.get("query") or "*")
    if spec.p2p_only and str(chat_type or "").strip().lower() != "p2p":
        return {"status": "DENIED", "items": [], "recall_state_machine": {"lane": spec.lane_id, "yield_grade": "LOW_YIELD_WALL", "reason": "M03_P2P_ONLY"}}
    runner = lane_runners.get(spec.lane_id)
    raw = runner() if callable(runner) else {"status": "NO_MATCH", "items": []}
    hit_count, top_sc, sec_sc = _extract_result_yield_metrics(raw)
    grade = grade_channel_yield(hit_count, top_sc, sec_sc)
    _record_lane_probe_if_unrecorded(live_work, raw, spec.channel_id, q, grade)
    merged_rsm = _merge_lane_recall_state_meta(raw.get("recall_state_machine"), spec, grade, hit_count)
    return dict(raw, recall_state_machine=merged_rsm)


def _record_lane_probe_if_unrecorded(live_work: dict[str, Any] | None, raw: Mapping[str, Any], channel_id: str, q: str, grade: str) -> None:
    if not isinstance(raw.get("recall_state_machine"), Mapping):
        record_channel_probe_outcome(live_work, channel=channel_id, query_fingerprint=_query_fingerprint(q), yield_grade=grade)


def finalize_works_lane_recall(live_work: dict[str, Any] | None, args: Mapping[str, Any], works_result: dict[str, Any], *, chat_type: str = "p2p") -> dict[str, Any]:
    """Route WORKS_L3 archive output through unified `dispatch_five_lane_recall` (`RECALL_LANE_ADAPTERS`)."""
    return dispatch_five_lane_recall("WORKS_L3", live_work, args, {"WORKS_L3": lambda: works_result}, chat_type=chat_type)


def dispatch_archive_scope_via_five_lanes(
    scope_key: str,
    live_work: dict[str, Any] | None,
    args: Mapping[str, Any],
    scope_runners: Mapping[str, Callable[[], dict[str, Any]]],
    *,
    chat_type: str = "p2p",
) -> dict[str, Any]:
    """Production `adaptive_tools.find_archive` bridge routing all scopes through `RECALL_LANE_ADAPTERS` (`0 elif`)."""
    norm_scope = str(scope_key or "WORKS").strip().upper()
    if norm_scope not in _LANE_ALIAS_MAP:
        from .attachment_recall_state_machine import dispatch_find_archive_scope
        return dispatch_find_archive_scope(scope_key, dict(scope_runners))
    lane_runners = {
        "ATTACHMENTS": scope_runners["ATTACHMENTS"],
        "CONVERSATION": scope_runners["TOPICS"],
        "PERSON_LTM": scope_runners["PERSON_LTM"],
        "WORKS_L3": scope_runners["WORKS_L3"],
    }
    return dispatch_five_lane_recall(norm_scope, live_work, args, lane_runners, chat_type=chat_type)


def _score_companion_candidate(
    att_mref: str,
    att_thread: str,
    att_root: str,
    att_sender: str,
    att_ts: int,
    msg: Mapping[str, Any],
    window_ms: int,
) -> tuple[int, int, str] | None:
    mref = str(msg.get("message_ref") or msg.get("message_id") or "")
    body = str(msg.get("content") or msg.get("text") or "").strip()
    if not mref or mref == att_mref or not body:
        return None
    same_thr = bool((att_thread and msg.get("thread_id") == att_thread) or (att_root and (msg.get("root_id") == att_root or mref == att_root)))
    m_ts = int(msg.get("event_time_ms") or msg.get("timestamp_ms") or 0)
    delta_ms = abs(m_ts - att_ts) if (att_ts > 0 and m_ts > 0) else (0 if same_thr else window_ms + 1)
    same_sender_near = bool(att_sender and str(msg.get("member_id") or msg.get("sender") or "") == att_sender and delta_ms <= window_ms)
    if not (same_thr or same_sender_near):
        return None
    return (0 if same_thr else 1, delta_ms, "SAME_THREAD" if same_thr else "SAME_SENDER_15M")


def build_attachment_companion_dialogue_bridge(
    att_item: Mapping[str, Any],
    scoped_messages: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...],
    *,
    window_ms: int = COMPANION_DIALOGUE_WINDOW_MS,
    max_briefs: int = 3,
) -> list[dict[str, Any]]:
    """Attach up to ±3 nearby companion utterances to an `ATT*` nameplate (`elif == 0`)."""
    att_mref = str(att_item.get("message_ref") or "")
    att_thread = str(att_item.get("thread_id") or "")
    att_root = str(att_item.get("root_id") or "")
    att_sender = str(att_item.get("author") or att_item.get("member_id") or "")
    att_ts = int(att_item.get("event_time_ms") or 0)
    scored: list[tuple[int, int, str, Mapping[str, Any]]] = []
    for msg in scoped_messages:
        hit = _score_companion_candidate(att_mref, att_thread, att_root, att_sender, att_ts, msg, window_ms)
        if hit is not None:
            scored.append((hit[0], hit[1], hit[2], msg))
    scored.sort(key=lambda x: (x[0], x[1]))
    return [
        {
            "message_ref": str(m.get("message_ref") or m.get("message_id") or ""),
            "speaker": str(m.get("speaker_name") or m.get("author_name") or m.get("member_id") or "成员"),
            "text_brief": str(m.get("content") or m.get("text") or "").replace("\n", " ").strip()[:140],
            "relation": rel,
        }
        for _, _, rel, m in scored[: max(1, int(max_briefs))]
    ]


def _extract_journal_timeline_nodes(journal_events: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...]) -> list[dict[str, Any]]:
    kind_labels = {
        "input": "INITIAL_COMMITMENT",
        "SUPPLEMENT_RECEIVED": "RESCHEDULE_OR_UPDATE",
        "WORK_REVISION_ADVANCED": "STATUS_CHANGE",
        "output_link_committed": "OUTPUT_COMMITTED",
        "L3_DUE_UPDATED": "RESCHEDULE_OR_UPDATE",
        "L3_STATE_TRANSITION": "STATUS_CHANGE",
    }
    nodes: list[dict[str, Any]] = []
    for ev in journal_events:
        if not isinstance(ev, Mapping):
            continue
        stage = kind_labels.get(str(ev.get("kind") or ""))
        if not stage:
            continue
        nodes.append({
            "stage": stage,
            "ref": str(ev.get("message_ref") or ev.get("output_id") or ev.get("event_id") or ""),
            "summary": str(ev.get("summary") or ev.get("text") or ev.get("note") or ev.get("state") or ev.get("kind") or "")[:160],
            "timestamp_ms": int(ev.get("timestamp_ms") or ev.get("event_time_ms") or 0),
        })
    return nodes


def build_l3_reverse_timeline_bridge(
    work_item: Mapping[str, Any],
    *,
    journal_events: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...] = (),
    l3_lineage: Mapping[str, Any] | None = None,
    linked_attachments: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...] = (),
    linked_outputs: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...] = (),
) -> dict[str, Any]:
    """Assemble continuous reverse timeline: `[initial commitment -> reschedules/status -> OUT*/ATT*]`."""
    timeline: list[dict[str, Any]] = []
    if work_item.get("message_ref") or work_item.get("title"):
        timeline.append({
            "stage": "INITIAL_COMMITMENT",
            "ref": str(work_item.get("message_ref") or work_item.get("work_id") or ""),
            "summary": str(work_item.get("title") or work_item.get("input_body") or "")[:160],
        })
    timeline.extend(_extract_journal_timeline_nodes(journal_events))
    if isinstance(l3_lineage, Mapping):
        for ev in l3_lineage.get("status_history") or l3_lineage.get("reschedules") or ():
            if isinstance(ev, Mapping):
                timeline.append({"stage": str(ev.get("stage") or "STATUS_CHANGE"), "ref": str(ev.get("ref") or ""), "summary": str(ev.get("summary") or ev.get("reason") or "")[:160]})
    artifacts = [
        {"handle": str(a.get("handle") or a.get("occurrence_ref") or f"ATT{i}"), "filename": str(a.get("filename") or "")}
        for i, a in enumerate(linked_attachments, 1) if isinstance(a, Mapping)
    ]
    outputs = [
        {"handle": str(o.get("output_id") or f"OUT{i}"), "brief": str(o.get("body") or "")[:120]}
        for i, o in enumerate(linked_outputs, 1) if isinstance(o, Mapping)
    ]
    return {
        "work_id": str(work_item.get("work_id") or ""),
        "parent_work_id": str(work_item.get("parent_work_id") or ""),
        "origin_message_ref": str(work_item.get("message_ref") or ""),
        "timeline_nodes": timeline[:12],
        "linked_outputs": outputs[:6],
        "linked_attachments": artifacts[:6],
    }
