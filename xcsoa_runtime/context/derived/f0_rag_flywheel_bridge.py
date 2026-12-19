"""F0 Post-Continuity Auto-Trigger <-> L1–L5 <-> Tessera <-> Workspace <-> RAG Closed-Loop Bridge."""
from __future__ import annotations

from collections import OrderedDict
import copy
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import threading
import time
import uuid
from typing import Any, Callable, Mapping

from xcsoa_runtime.context.derived.summary_trigger import SummaryTriggerPolicy


F0_RAG_BRIDGE_SCHEMA = "XUANWU_F0_L1_L5_RAG_BRIDGE_V1"
CONTINUITY_BRIDGE_SCHEMA = "XUANWU_CONTINUITY_BRIDGE_V1"
CONTINUITY_BRIDGES_FILENAME = "continuity_bridges.jsonl"
MAX_ACTIVE_CONTINUITY_BRIDGES = 512


@dataclass(frozen=True)
class _SignalResourceView:
    resource_type: str = "file"


@dataclass(frozen=True)
class _SignalMessageView:
    message_ref: str
    text: str
    created_at_ms: int
    resource_refs: tuple[Any, ...] = ()


@dataclass(frozen=True)
class F0AutoTriggerReceipt:
    """Deterministic receipt emitted when post-turn or epoch-fold continuity evaluates F0 consolidation."""

    should_trigger: bool
    trigger_reason: str
    binding_action: str  # "NUDGED_IDLE_EXECUTOR" | "DEFERRED_FOREGROUND_BUSY" | "BELOW_THRESHOLD" | "NO_BINDING"
    unconsolidated_messages: int
    active_context_id: str = ""
    synced_highlight_count: int = 0

    @property
    def nudged(self) -> bool:
        return self.binding_action == "NUDGED_IDLE_EXECUTOR"

    @property
    def deferred_reason(self) -> str:
        return self.binding_action if not self.nudged else ""


def evaluate_and_nudge_f0_rag_flywheel(
    binding: Any = None,
    *,
    controller: Any = None,
    preprocessing_binding: Any = None,
    work: dict[str, Any] | None = None,
    unconsolidated_messages: int | None = None,
    last_message_age_ms: int = 0,
    now_ms: int = 0,
    context_epoch_folded: bool = False,
    explicit_recall_miss: bool = False,
    active_context_id: str = "",
    policy: SummaryTriggerPolicy | None = None,
    scope_key: str = "",
    vectorize_delta_fn: Callable[[list[dict[str, Any]]], Any] | None = None,
    consolidated_bundle: Any = None,
    consolidated_summary: Any = None,
) -> F0AutoTriggerReceipt:
    """Evaluate L2->F0 auto-trigger conditions and safely nudge Workspace's idle preprocessing binding."""
    eff_ctrl = controller or getattr(getattr(binding, "runtime", None), "controller", None)
    eff_prep = (
        preprocessing_binding
        or getattr(binding, "preprocessing_binding", None)
        or getattr(binding, "preprocessing", None)
    )
    if unconsolidated_messages is None:
        if isinstance(work, dict):
            unconsolidated_messages = len([i for i in (work.get("inputs") or ()) if isinstance(i, dict)])
        else:
            unconsolidated_messages = 0
    if not active_context_id and isinstance(work, dict):
        active_context_id = str(work.get("_active_context_id") or "")
    if isinstance(work, dict) and isinstance(work.get("_active_handoff_packet"), dict):
        context_epoch_folded = True

    fg_busy = bool(
        getattr(getattr(eff_ctrl, "execution_loop", None), "_attempt", None) is not None
        or getattr(getattr(eff_ctrl, "execution_loop", None), "is_running", False)
    )

    eff_policy = policy or SummaryTriggerPolicy()
    if context_epoch_folded:
        should_run, reason = True, "CTX_EPOCH_FOLD"
    elif explicit_recall_miss:
        should_run, reason = True, "EXPLICIT_RECALL"
    elif last_message_age_ms >= eff_policy.silence_gap_ms and int(unconsolidated_messages) >= eff_policy.min_messages:
        should_run, reason = True, "IDLE_GAP"
    else:
        raw_inputs = [i for i in ((work or {}).get("inputs") or ()) if isinstance(i, dict)]
        ev_msgs = []
        base_ts = int(now_ms or 1_800_000_000_000)
        if raw_inputs:
            for idx, inp in enumerate(raw_inputs):
                ev_msgs.append(
                    _SignalMessageView(
                        message_ref=str(inp.get("message_ref") or f"msg_{idx + 1}"),
                        text=str(inp.get("text") or "用户交互消息内容用于F0摘要触发判定"),
                        created_at_ms=base_ts + idx * 1000,
                        resource_refs=() if not inp.get("artifact_ref") else (_SignalResourceView("file"),),
                    )
                )
        else:
            for idx in range(max(0, int(unconsolidated_messages))):
                ev_msgs.append(
                    _SignalMessageView(
                        message_ref=f"msg_{idx + 1}",
                        text="待归并历史对话消息内容，用于触发F0双向派生摘要与向量索引同步。",
                        created_at_ms=base_ts + idx * 1000,
                        resource_refs=(),
                    )
                )
        last_summarized = int((work or {}).get("_f0_last_summarized_input_count") or 0)
        dec = eff_policy.evaluate(
            ev_msgs,
            last_summary_message_count=min(last_summarized, len(ev_msgs)),
            current_time_ms=base_ts + max(0, int(last_message_age_ms)),
        )
        should_run = dec.should_trigger
        reason = "MESSAGE_THRESHOLD" if dec.trigger_reason == "THRESHOLD_REACHED" else dec.trigger_reason

    synced_hls = 0
    jroot = getattr(getattr(eff_ctrl, "journal", None), "root", None)
    if jroot is not None:
        try:
            from xcsoa_runtime.workspace.highlight_memory_pool import load_recent_highlights
            synced_hls = len(load_recent_highlights(jroot, limit=12, high_red_only=True))
        except Exception:
            synced_hls = 0

    if not should_run:
        return F0AutoTriggerReceipt(
            should_trigger=False,
            trigger_reason=reason,
            binding_action="BELOW_THRESHOLD",
            unconsolidated_messages=int(unconsolidated_messages),
            active_context_id=str(active_context_id or ""),
            synced_highlight_count=synced_hls,
        )

    if fg_busy:
        if eff_prep is not None and hasattr(eff_prep, "lock"):
            with getattr(eff_prep, "lock"):
                eff_prep.wake_generation = int(getattr(eff_prep, "wake_generation", 1)) + 1
                eff_prep._idle_poll_backoff_ms = 0
        action = "DEFERRED_FOREGROUND_BUSY"
    elif eff_prep is None or getattr(eff_prep, "closed", False) is True:
        action = "NO_BINDING"
    else:
        try:
            if callable(getattr(eff_prep, "notify_committed", None)):
                eff_prep.notify_committed()
            elif callable(getattr(eff_prep, "nudge", None)):
                eff_prep.nudge()
            elif callable(getattr(eff_prep, "on_tick", None)):
                eff_prep.on_tick()
            action = "NUDGED_IDLE_EXECUTOR"
        except Exception:
            action = "DEFERRED_FOREGROUND_BUSY"

    try:
        from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
        _ow_tap(
            tap_id=2,
            layer_enum=2,
            origin_db_family="F0_L1_L5_RAG_FLYWHEEL",
            origin_db_relpath="workspace/preprocessing.sqlite",
            origin_table_or_stream="f0_auto_trigger",
            origin_primary_key=f"{active_context_id or 'ctx'}:{reason}",
            origin_revision_or_gen=int(unconsolidated_messages),
            primary_keys={"active_context_id": str(active_context_id or ""), "reason": reason},
            numeric_telemetry={"unconsolidated_messages": int(unconsolidated_messages)},
            payload={"binding_action": action, "reason": reason, "now_ms": int(now_ms or 0)},
            fact_plane_bitmap=0b1010,
        )
    except Exception:
        pass

    _advance_f0_generation_and_delta_safe(
        scope_key=scope_key,
        journal_root=jroot,
        work=work,
        active_context_id=str(active_context_id or ""),
        vectorize_delta_fn=vectorize_delta_fn,
        consolidated_bundle=consolidated_bundle,
        consolidated_summary=consolidated_summary,
        now_ms=now_ms,
    )
    return F0AutoTriggerReceipt(
        should_trigger=True,
        trigger_reason=reason,
        binding_action=action,
        unconsolidated_messages=int(unconsolidated_messages),
        active_context_id=str(active_context_id or ""),
        synced_highlight_count=synced_hls,
    )


def build_rag_candidates_from_scope_state(
    journal_root: Any = None,
    *,
    f0_pulse_summaries: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    f0_summaries: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    attachment_occurrences: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    query_text: str = "",
    scope_key: str = "",
    generation: Any = None,
    l5_ltm_facets: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    dense_fetch_fn: Callable[[str], list[dict[str, Any]]] | None = None,
    dense_timeout_ms: int = 180,
    limit: int = 24,
    per_thread_cap: int = 2,
    return_trace: bool = False,
) -> Any:
    """Collect and fuse 4-layer RAG candidates with generation-stamped O(1) LRU caching and 4-channel RRF."""
    eff_scope = _resolve_scope_cache_key(scope_key, journal_root)
    eff_gen = generation if isinstance(generation, ScopeRetrievalGeneration) else get_scope_retrieval_generation(eff_scope)
    eff_f0 = f0_pulse_summaries or f0_summaries
    q_low = str(query_text or "").casefold()
    cache_key = _build_rag_cache_key(eff_scope, eff_gen, q_low, eff_f0, attachment_occurrences, l5_ltm_facets, dense_fetch_fn is not None, limit, per_thread_cap)
    hit = _lookup_scope_rag_cache(cache_key)
    if hit is not None:
        return (hit[0], hit[1]) if return_trace else hit[0]
    ranked, trace = _compile_four_channel_rag_candidates(
        journal_root=journal_root, eff_f0=eff_f0, attachment_occurrences=attachment_occurrences,
        l5_ltm_facets=l5_ltm_facets, query_text=query_text, q_low=q_low,
        dense_fetch_fn=dense_fetch_fn, dense_timeout_ms=dense_timeout_ms,
        limit=limit, per_thread_cap=per_thread_cap, generation=eff_gen,
    )
    _store_scope_rag_cache(cache_key, eff_gen, ranked, trace)
    return (copy.deepcopy(ranked), dict(trace)) if return_trace else copy.deepcopy(ranked)


def _match_candidate_to_bridge(cand: Mapping[str, Any], bridges: list[dict[str, Any]]) -> dict[str, Any] | None:
    bid = str(cand.get("bundle_id") or "")
    tref = str(cand.get("target_ref") or "")
    handle = str(cand.get("handle") or "")
    for br in reversed(bridges):
        if bid and br.get("bundle_id") == bid:
            return br
        if handle and br.get("context_epoch_id") == handle:
            return br
        if tref and (tref in (br.get("message_refs") or ()) or tref in (br.get("attachment_occurrences") or ()) or any(tref in str(a) for a in (br.get("attachment_occurrences") or ()))):
            return br
    return None


def _extract_cjk_or_ascii_ngrams(text: str) -> set[str]:
    import re as _re
    s = str(text or "").casefold()
    toks = set(_re.findall(r"[a-z0-9_]{2,}", s))
    for run in _re.findall(r"[\u4e00-\u9fff]{2,}", s):
        toks.add(run)
        toks.update(run[i : i + 2] for i in range(len(run) - 1))
    return toks


def _compute_lexical_overlap_score(q_low: str, target_text: str) -> float:
    q_ng = _extract_cjk_or_ascii_ngrams(q_low)
    if not q_ng:
        return 0.0
    t_ng = _extract_cjk_or_ascii_ngrams(target_text)
    if not t_ng:
        return 0.0
    hits = len(q_ng & t_ng)
    if hits <= 0:
        return 0.0
    return min(0.98, round(0.45 + 0.50 * min(1.0, hits / max(1, min(len(q_ng), 4))), 4))


def _select_active_cbr_anchors(bridges: list[dict[str, Any]], q_low: str) -> tuple[set[str], set[str], set[str]]:
    matched = [
        br for br in bridges
        if _compute_lexical_overlap_score(q_low, f"{br.get('topic_title') or ''} {br.get('summary_excerpt') or ''} {' '.join(br.get('attachment_occurrences') or ())}") > 0.0
    ]
    active = matched if matched else (bridges[-4:] if not q_low else [])
    c_refs = {str(br.get("continuity_ref") or "") for br in active if br.get("continuity_ref")}
    ctx_ids = {str(br.get("context_epoch_id") or "") for br in active if br.get("context_epoch_id")}
    thr_ids = {str(br.get("thread_id") or "") for br in active if br.get("thread_id")}
    return c_refs, ctx_ids, thr_ids


def _build_standalone_cbr_candidates(bridges: list[dict[str, Any]], existing: list[dict[str, Any]], q_low: str) -> list[dict[str, Any]]:
    seen_refs = {str(c.get("continuity_ref") or "") for c in existing if c.get("continuity_ref")}
    out: list[dict[str, Any]] = []
    for br in reversed(bridges[-16:]):
        cref = str(br.get("continuity_ref") or "").strip()
        if not cref or cref in seen_refs:
            continue
        seen_refs.add(cref)
        title = str(br.get("topic_title") or cref)[:120]
        excerpt = str(br.get("summary_excerpt") or "")[:200]
        atts = list(br.get("attachment_occurrences") or ())
        lex = _compute_lexical_overlap_score(q_low, f"{title} {excerpt} {' '.join(atts)}")
        out.append({
            "handle": cref,
            "continuity_ref": cref,
            "bundle_id": str(br.get("bundle_id") or ""),
            "context_epoch_id": str(br.get("context_epoch_id") or ""),
            "thread_id": str(br.get("thread_id") or ""),
            "lane": "L1_CBR",
            "kind": "CONTINUITY_BRIDGE",
            "summary": title,
            "target_ref": cref,
            "attachment_occurrences": atts[:6],
            "has_attachment": bool(atts),
            "dense_cosine": 0.84 if lex >= 0.55 else 0.38,
            "lexical_rrf": lex,
            "action_hint": f"EXPAND_HANDLE:{cref}",
            "relation_signal": 0.85 if lex > 0.0 else 0.35,
        })
    return out


def _enrich_and_rank_candidates_with_cbr(
    candidates: list[dict[str, Any]],
    journal_root: Any,
    q_low: str,
) -> list[dict[str, Any]]:
    if journal_root is None:
        return candidates
    try:
        bridges = load_continuity_bridges(journal_root, limit=64)
    except Exception:
        return candidates
    if not bridges:
        return candidates
    enriched = [_attach_cbr_metadata_to_candidate(c, bridges, q_low) for c in candidates]
    enriched.extend(_build_standalone_cbr_candidates(bridges, enriched, q_low))
    if not enriched:
        return candidates
    c_refs, ctx_ids, thr_ids = _select_active_cbr_anchors(bridges, q_low)
    return rank_candidates_with_topology_hybrid_rrf(
        enriched,
        active_continuity_refs=c_refs,
        active_context_ids=ctx_ids,
        active_thread_ids=thr_ids,
    )


def _attach_cbr_metadata_to_candidate(cand: dict[str, Any], bridges: list[dict[str, Any]], q_low: str) -> dict[str, Any]:
    out = dict(cand)
    br = _match_candidate_to_bridge(out, bridges)
    if br is not None:
        out.setdefault("continuity_ref", str(br.get("continuity_ref") or ""))
        out.setdefault("context_epoch_id", str(br.get("context_epoch_id") or ""))
        out.setdefault("thread_id", str(br.get("thread_id") or ""))
    summary_txt = str(out.get("summary") or "")
    lex_hit = _compute_lexical_overlap_score(q_low, summary_txt) if q_low else 0.55
    base_dense = float(out.get("f0_rank_score") or out.get("relation_signal") or 0.72)
    out.setdefault("dense_cosine", base_dense if (not q_low or lex_hit > 0.0) else min(base_dense, 0.42))
    out.setdefault("lexical_rrf", lex_hit)
    return out


def _atomic_write_continuity_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    raw = "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows).encode("utf-8")
    with tmp.open("wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def load_continuity_bridges(journal_root: str | Path | None, *, limit: int = MAX_ACTIVE_CONTINUITY_BRIDGES) -> list[dict[str, Any]]:
    """Lock-free read of `<scope_episodic_root>/continuity_bridges.jsonl` (`CBR_*`)."""
    if journal_root is None:
        return []
    from xcsoa_runtime.workspace.highlight_memory_pool import resolve_scope_episodic_root
    path = resolve_scope_episodic_root(Path(journal_root)) / CONTINUITY_BRIDGES_FILENAME
    if not path.is_file():
        return []
    rows = [json.loads(ln) for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    return [r for r in rows if isinstance(r, dict) and r.get("schema") == CONTINUITY_BRIDGE_SCHEMA][-max(1, int(limit)):]


def _extract_bundle_attachments_and_refs(bundle: Any) -> tuple[list[str], list[str], str]:
    msg_refs: list[str] = []
    att_refs: list[str] = []
    lead_quote = ""
    for item in getattr(bundle, "items", ()) or ():
        mref = str(getattr(item, "message_ref", "") or "")
        if mref and mref not in msg_refs:
            msg_refs.append(mref)
        qt = str(getattr(item, "quote_text", "") or "").replace("\n", " ").strip()
        if qt and not lead_quote:
            lead_quote = qt[:120]
        for ref in getattr(item, "resources", ()) or ():
            occ = f"attachment:{getattr(ref, 'carrier_message_ref', mref)}:{int(getattr(ref, 'ordinal', 0))}"
            if occ not in att_refs:
                att_refs.append(occ)
    return msg_refs, att_refs, lead_quote


def _resolve_clean_f0_topic_summary(
    scope_context: Mapping[str, Any],
    summary_draft: Any,
    lead_quote: str,
    sum_text: str,
    bid: str,
) -> tuple[str, str]:
    from xcsoa_runtime.workspace.wire_payload_sanitizer import desensitize_wire_text_for_human_surface
    raw_model_topic = str(
        scope_context.get("context_topic_summary")
        or getattr(summary_draft, "context_topic_summary", "")
        or ""
    ).strip()
    clean_model_topic = desensitize_wire_text_for_human_surface(raw_model_topic, drop_pure_wire=True)[:48]
    first_sum_line = sum_text.splitlines()[0] if sum_text else ""
    fallback_title = desensitize_wire_text_for_human_surface(lead_quote or first_sum_line, drop_pure_wire=True)
    topic_title = (clean_model_topic or fallback_title or bid)[:120]
    return clean_model_topic, topic_title


def build_continuity_bridge_record(
    scope_context: Mapping[str, Any],
    bundle: Any,
    summary_draft: Any,
    now_ms: int,
) -> dict[str, Any]:
    """Construct canonical `CBR_*` cross-layer continuity bridge record from consolidated F0 bundle."""
    bid = str(getattr(bundle, "bundle_id", "") or scope_context.get("bundle_id") or "")
    msg_refs, att_refs, lead_quote = _extract_bundle_attachments_and_refs(bundle)
    extra_atts = [str(a) for a in (scope_context.get("attachment_occurrences") or ()) if a]
    all_atts = list(dict.fromkeys([*att_refs, *extra_atts]))
    sum_text = str(getattr(summary_draft, "summary_text", "") or summary_draft or "").strip()
    model_topic_summary, topic_title = _resolve_clean_f0_topic_summary(
        scope_context, summary_draft, lead_quote, sum_text, bid,
    )
    return {
        "schema": CONTINUITY_BRIDGE_SCHEMA,
        "continuity_ref": f"CBR_{bid[:12]}",
        "bundle_id": bid,
        "scope_ref": str(getattr(bundle, "scope_ref", "") or scope_context.get("scope_ref") or ""),
        "thread_id": str(getattr(bundle, "thread_id", "") or scope_context.get("thread_id") or ""),
        "root_message_ref": str(getattr(bundle, "root_message_ref", "") or scope_context.get("root_message_ref") or ""),
        "context_epoch_id": str(scope_context.get("context_epoch_id") or scope_context.get("active_context_id") or "CTX1"),
        "work_ids": [str(w) for w in (scope_context.get("work_ids") or ()) if w],
        "message_refs": msg_refs[:32],
        "attachment_occurrences": all_atts[:16],
        "l3_task_ids": [str(t) for t in (scope_context.get("l3_task_ids") or ()) if t],
        "context_topic_summary": model_topic_summary,
        "topic_title": topic_title,
        "summary_excerpt": sum_text[:280],
        "policy_epoch": int(getattr(bundle, "policy_epoch_at_build", 0) or scope_context.get("policy_epoch") or 0),
        "epistemic_status": "DERIVED_NOT_WORLD_FACT",
        "updated_at_ms": int(now_ms or int(time.time() * 1000)),
    }


def _sub_l1_l2_continuity_bridge(ctx: dict[str, Any]) -> dict[str, Any]:
    jroot = ctx.get("journal_root")
    rec = ctx["bridge_record"]
    if jroot is None:
        return {"written": False, "continuity_ref": rec["continuity_ref"]}
    from xcsoa_runtime.workspace.highlight_memory_pool import resolve_scope_episodic_root
    path = resolve_scope_episodic_root(Path(jroot)) / CONTINUITY_BRIDGES_FILENAME
    existing = [r for r in load_continuity_bridges(jroot) if r.get("continuity_ref") != rec["continuity_ref"]]
    existing.append(rec)
    _atomic_write_continuity_jsonl(path, existing[-MAX_ACTIVE_CONTINUITY_BRIDGES:])
    _bump_scope_gen_for_journal(jroot, scope_key=str(ctx.get("scope_key") or ""), f0_delta=1)
    return {"written": True, "path": str(path), "continuity_ref": rec["continuity_ref"], "active_count": len(existing[-MAX_ACTIVE_CONTINUITY_BRIDGES:])}


def _sync_epoch_topic_summary_from_f0_bridge(jroot: Any, rec: Mapping[str, Any], topic_key: str = "") -> dict[str, Any] | None:
    topic_sum = str(rec.get("context_topic_summary") or "").strip()
    cid = str(rec.get("context_epoch_id") or "").strip()
    if jroot is None or not topic_sum or not cid:
        return None
    from xcsoa_runtime.workspace.highlight_memory_pool import update_context_epoch_summary_brief
    return update_context_epoch_summary_brief(
        Path(jroot),
        context_id=cid,
        summary_brief=topic_sum,
        summary_source="BG_F0_MICRO_FAST",
        now_ms=int(rec.get("updated_at_ms") or 0),
        topic_key=topic_key,
        continuity_ref=str(rec.get("continuity_ref") or ""),
        l3_task_ids=list(rec.get("l3_task_ids") or ()),
    )


def _sub_l2_workspace_tessera_sync(ctx: dict[str, Any]) -> dict[str, Any]:
    rec = ctx["bridge_record"]
    jroot = ctx.get("journal_root")
    hl_row = None
    t_key = str((ctx.get("scope_context") or {}).get("topic_key") or "")
    epoch_updated = _sync_epoch_topic_summary_from_f0_bridge(jroot, rec, topic_key=t_key)
    if jroot is not None:
        from xcsoa_runtime.workspace.highlight_memory_pool import record_f0_summary_highlight
        hl_row = record_f0_summary_highlight(
            Path(jroot),
            scope_ref=rec["scope_ref"] or "scope",
            thread_ref=rec["thread_id"],
            bundle_id=rec["bundle_id"],
            summary_text=rec["summary_excerpt"] or rec["topic_title"],
            anchor_quote=rec["topic_title"],
            anchor_message_ref=rec["root_message_ref"] or (rec["message_refs"][0] if rec["message_refs"] else ""),
            fast_salience_hint="HIGH_RED",
            now_ms=rec["updated_at_ms"],
        )
    reg = ctx.get("host_handle_registry")
    if reg is not None and hasattr(reg, "register_continuity_bridge_link"):
        reg.register_continuity_bridge_link(
            rec["continuity_ref"],
            bundle_id=rec["bundle_id"],
            context_epoch_id=rec["context_epoch_id"],
            work_ids=rec["work_ids"],
            attachment_refs=rec["attachment_occurrences"],
            l3_task_ids=rec["l3_task_ids"],
            topic_title=rec["topic_title"],
        )
    return {"highlight_id": (hl_row or {}).get("highlight_id"), "registry_linked": reg is not None, "epoch_summary_synced": epoch_updated is not None}


def _sub_l2_rag_topology_index(ctx: dict[str, Any]) -> dict[str, Any]:
    rec = ctx["bridge_record"]
    return {
        "continuity_ref": rec["continuity_ref"],
        "indexed_edges": len(rec["work_ids"]) + len(rec["attachment_occurrences"]) + len(rec["l3_task_ids"]) + 1,
    }


def _sub_l2_l3_to_l4_habit_cadence(ctx: dict[str, Any]) -> dict[str, Any]:
    engine = ctx.get("habit_cadence_engine")
    rec = ctx["bridge_record"]
    if engine is None or str(ctx.get("chat_type") or "p2p").lower() != "p2p" or not hasattr(engine, "record_observation"):
        return {"recorded": False}
    engine.record_observation(
        now_ms=rec["updated_at_ms"],
        action_or_topic_family=str(ctx.get("action_family") or "f0_topic_consolidation"),
        recurring_target_label=rec["topic_title"][:48],
    )
    return {"recorded": True}


def _sub_l2_l5_epistemic_witness(ctx: dict[str, Any]) -> dict[str, Any]:
    rec = ctx["bridge_record"]
    try:
        from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
        _ow_tap(
            tap_id=2,
            layer_enum=2,
            origin_db_family="F0_CROSS_LAYER_LINKAGE_BUS",
            origin_db_relpath="ScopedEpisodicHighlights/continuity_bridges.jsonl",
            origin_table_or_stream="continuity_bridges",
            origin_primary_key=rec["continuity_ref"],
            origin_revision_or_gen=int(rec["policy_epoch"]),
            primary_keys={"continuity_ref": rec["continuity_ref"], "bundle_id": rec["bundle_id"]},
            payload={"epistemic_status": rec["epistemic_status"], "policy_epoch": rec["policy_epoch"]},
            fact_plane_bitmap=0b1010,
        )
    except Exception:
        pass
    return {"epistemic_status": rec["epistemic_status"], "policy_epoch": rec["policy_epoch"]}


DRAWER_VECTOR_PRIORS_FILENAME = "drawer_vector_priors_v1.json"
DRAWER_VECTOR_PRIORS_SCHEMA = "XUANWU_DRAWER_VECTOR_PRIORS_V1"
_CACHED_DRAWER_VECTOR_PRIORS: dict[str, Any] = {}


def refresh_drawer_vector_priors_cache(priors_doc: Mapping[str, Any] | None) -> dict[str, Any]:
    """Update runtime in-memory 768d drawer vector priors cache from 02:00 Silent Stone or F0 bus."""
    if not isinstance(priors_doc, Mapping):
        return dict(_CACHED_DRAWER_VECTOR_PRIORS)
    drawers = priors_doc.get("drawers")
    if isinstance(drawers, Mapping):
        _CACHED_DRAWER_VECTOR_PRIORS.clear()
        _CACHED_DRAWER_VECTOR_PRIORS.update({str(k): dict(v) for k, v in drawers.items() if isinstance(v, Mapping)})
    return dict(_CACHED_DRAWER_VECTOR_PRIORS)


def get_cached_drawer_vector_priors() -> dict[str, Any]:
    return dict(_CACHED_DRAWER_VECTOR_PRIORS)


def load_drawer_vector_priors(flywheel_root: str | Path | None = None) -> dict[str, Any]:
    """Load `<flywheel_root>/exports/drawer_vector_priors_v1.json` and hydrate in-memory cache."""
    if flywheel_root is None:
        return get_cached_drawer_vector_priors()
    path = Path(flywheel_root) / "exports" / DRAWER_VECTOR_PRIORS_FILENAME
    if not path.is_file():
        return get_cached_drawer_vector_priors()
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return get_cached_drawer_vector_priors()
    return refresh_drawer_vector_priors_cache(doc) if isinstance(doc, Mapping) else get_cached_drawer_vector_priors()


def _sub_l2_triage_spotlight_priors(ctx: dict[str, Any]) -> dict[str, Any]:
    """6th F0CrossLayerLinkageBus subscriber: refresh B4 768d drawer vector priors & B2 file-affinity."""
    priors_doc = ctx.get("drawer_vector_priors")
    if isinstance(priors_doc, Mapping):
        cached = refresh_drawer_vector_priors_cache(priors_doc)
        return {"refreshed": True, "drawer_count": len(cached)}
    fw_root = ctx.get("flywheel_root")
    if fw_root is not None:
        cached = load_drawer_vector_priors(fw_root)
        return {"refreshed": bool(cached), "drawer_count": len(cached)}
    rec = ctx.get("bridge_record") or {}
    return {"refreshed": False, "drawer_count": len(_CACHED_DRAWER_VECTOR_PRIORS), "has_attachments": bool(rec.get("attachment_occurrences"))}


F0_CROSS_LAYER_SUBSCRIBER_TABLE: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "L1_TO_L2_CONTINUITY_BRIDGE": _sub_l1_l2_continuity_bridge,
    "L2_TO_WORKSPACE_TESSERA_SYNC": _sub_l2_workspace_tessera_sync,
    "L2_TO_RAG_TOPOLOGY_INDEX": _sub_l2_rag_topology_index,
    "L2_L3_TO_L4_HABIT_CADENCE": _sub_l2_l3_to_l4_habit_cadence,
    "L2_TO_L5_EPISTEMIC_WITNESS": _sub_l2_l5_epistemic_witness,
    "L2_TO_TRIAGE_SPOTLIGHT_PRIORS": _sub_l2_triage_spotlight_priors,
}


class F0CrossLayerLinkageBus:
    """Table-driven 5-layer asynchronous write-back bus triggered on F0 bundle consolidation (`elif == 0`)."""

    def __init__(self, subscribers: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]] | None = None) -> None:
        self._subscribers = dict(subscribers or F0_CROSS_LAYER_SUBSCRIBER_TABLE)

    def on_f0_bundle_consolidated(
        self,
        scope_context: Mapping[str, Any],
        bundle: Any,
        summary_draft: Any,
        now_ms: int = 0,
    ) -> dict[str, Any]:
        ts = int(now_ms or int(time.time() * 1000))
        bridge_rec = build_continuity_bridge_record(scope_context, bundle, summary_draft, ts)
        bus_ctx = dict(scope_context)
        bus_ctx["bridge_record"] = bridge_rec
        receipts = {name: fn(bus_ctx) for name, fn in self._subscribers.items()}
        return {"continuity_ref": bridge_rec["continuity_ref"], "bridge_record": bridge_rec, "subscriber_receipts": receipts}


DEFAULT_F0_LINKAGE_BUS = F0CrossLayerLinkageBus()


def on_f0_bundle_consolidated(
    scope_context: Mapping[str, Any],
    bundle: Any,
    summary_draft: Any,
    now_ms: int = 0,
) -> dict[str, Any]:
    """Module-level entrypoint dispatching F0 bundle consolidation across all 5 linkage layers."""
    return DEFAULT_F0_LINKAGE_BUS.on_f0_bundle_consolidated(scope_context, bundle, summary_draft, now_ms=now_ms)


def rank_candidates_with_topology_hybrid_rrf(
    candidates: list[dict[str, Any]],
    *,
    active_continuity_refs: set[str] | frozenset[str] = frozenset(),
    active_context_ids: set[str] | frozenset[str] = frozenset(),
    active_thread_ids: set[str] | frozenset[str] = frozenset(),
    active_attachment_refs: set[str] | frozenset[str] = frozenset(),
) -> list[dict[str, Any]]:
    """Rank RAG candidates via 3-way topology-boosted RRF (`0.45*Dense + 0.30*FTS5 + 0.25*ContinuityProximity`)."""
    from xcsoa_runtime.context.derived.f0_bidirectional_summary import (
        compute_continuity_graph_proximity,
        compute_f0_rank_score,
    )
    scored: list[dict[str, Any]] = []
    for cand in candidates:
        prox = compute_continuity_graph_proximity(
            cand,
            active_continuity_refs=active_continuity_refs,
            active_context_ids=active_context_ids,
            active_thread_ids=active_thread_ids,
            active_attachment_refs=active_attachment_refs,
        )
        score = compute_f0_rank_score(
            dense_cosine=float(cand.get("dense_cosine") or cand.get("dense_score") or 0.0),
            lexical_rrf=float(cand.get("lexical_rrf") or cand.get("fts5_bm25_rrf") or 0.0),
            continuity_graph_proximity=prox,
        )
        scored.append(dict(cand, continuity_graph_proximity=prox, hybrid_rrf_score=score))
    scored.sort(key=lambda x: (-float(x["hybrid_rrf_score"]), -float(x["continuity_graph_proximity"])))
    return scored


# ---------------------------------------------------------------------------
# WP-44.0-5: 4-Layer Monotonic Generation Watermarks, O(1) LRU Cache & 4-Channel RRF
# ---------------------------------------------------------------------------

SCOPE_RAG_CACHE_MAX_ENTRIES = 128


@dataclass(frozen=True)
class ScopeRetrievalGeneration:
    """Monotonic 4-layer generation watermark invalidating cached RAG candidates on write."""

    l1_watermark_seq: int = 0
    f0_summary_gen: int = 0
    workspace_epoch_gen: int = 0
    l5_ltm_gen: int = 0


_RAG_CACHE_LOCK = threading.Lock()
_SCOPE_GENERATION_TABLE: dict[str, ScopeRetrievalGeneration] = {}
_SCOPE_RAG_CANDIDATE_CACHE: OrderedDict[tuple[Any, ...], tuple[ScopeRetrievalGeneration, list[dict[str, Any]], dict[str, Any]]] = OrderedDict()
_SCOPE_RAG_CACHE_STATS: dict[str, int] = {"hits": 0, "misses": 0}


def _resolve_scope_cache_key(scope_key: str, journal_root: Any) -> str:
    clean = str(scope_key or "").strip()
    if clean:
        return clean
    if journal_root is not None:
        return str(Path(journal_root).expanduser().resolve())
    return "__default_scope__"


def get_scope_retrieval_generation(scope_key: str) -> ScopeRetrievalGeneration:
    clean = str(scope_key or "__default_scope__").strip() or "__default_scope__"
    with _RAG_CACHE_LOCK:
        return _SCOPE_GENERATION_TABLE.get(clean, ScopeRetrievalGeneration())


def bump_scope_retrieval_generation(
    scope_key: str,
    *,
    l1_seq: int | None = None,
    f0_delta: int = 0,
    workspace_delta: int = 0,
    l5_delta: int = 0,
) -> ScopeRetrievalGeneration:
    clean = str(scope_key or "__default_scope__").strip() or "__default_scope__"
    with _RAG_CACHE_LOCK:
        cur = _SCOPE_GENERATION_TABLE.get(clean, ScopeRetrievalGeneration())
        nxt = ScopeRetrievalGeneration(
            l1_watermark_seq=max(cur.l1_watermark_seq, int(l1_seq)) if l1_seq is not None else cur.l1_watermark_seq,
            f0_summary_gen=cur.f0_summary_gen + max(0, int(f0_delta)),
            workspace_epoch_gen=cur.workspace_epoch_gen + max(0, int(workspace_delta)),
            l5_ltm_gen=cur.l5_ltm_gen + max(0, int(l5_delta)),
        )
        _SCOPE_GENERATION_TABLE[clean] = nxt
        return nxt


def _bump_scope_gen_for_journal(journal_root: Any, *, scope_key: str = "", f0_delta: int = 1) -> None:
    if journal_root is not None:
        bump_scope_retrieval_generation(_resolve_scope_cache_key("", journal_root), f0_delta=f0_delta)
    if scope_key:
        bump_scope_retrieval_generation(scope_key, f0_delta=f0_delta)


def clear_scope_rag_candidate_cache(*, reset_generations: bool = False) -> None:
    with _RAG_CACHE_LOCK:
        _SCOPE_RAG_CANDIDATE_CACHE.clear()
        _SCOPE_RAG_CACHE_STATS["hits"] = 0
        _SCOPE_RAG_CACHE_STATS["misses"] = 0
        if reset_generations:
            _SCOPE_GENERATION_TABLE.clear()


def get_scope_rag_cache_stats() -> dict[str, int]:
    with _RAG_CACHE_LOCK:
        return {
            "hits": _SCOPE_RAG_CACHE_STATS["hits"],
            "misses": _SCOPE_RAG_CACHE_STATS["misses"],
            "entries": len(_SCOPE_RAG_CANDIDATE_CACHE),
        }


def _normalize_query_fingerprint(q_low: str) -> str:
    collapsed = " ".join(str(q_low or "").strip().split())
    return hashlib.sha256(collapsed.encode("utf-8")).hexdigest()[:24]


def _inline_inputs_fingerprint(eff_f0: Any, atts: Any, ltm: Any) -> str:
    raw = json.dumps([list(eff_f0 or ()), list(atts or ()), list(ltm or ())], ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _build_rag_cache_key(
    eff_scope: str,
    eff_gen: ScopeRetrievalGeneration,
    q_low: str,
    eff_f0: Any,
    atts: Any,
    ltm: Any,
    has_dense_fn: bool,
    limit: int,
    per_thread_cap: int,
) -> tuple[Any, ...]:
    return (
        eff_scope, eff_gen, _normalize_query_fingerprint(q_low),
        _inline_inputs_fingerprint(eff_f0, atts, ltm), bool(has_dense_fn), int(limit), int(per_thread_cap),
    )


def _lookup_scope_rag_cache(cache_key: tuple[Any, ...]) -> tuple[list[dict[str, Any]], dict[str, Any]] | None:
    with _RAG_CACHE_LOCK:
        entry = _SCOPE_RAG_CANDIDATE_CACHE.get(cache_key)
        if entry is None:
            _SCOPE_RAG_CACHE_STATS["misses"] += 1
            return None
        _SCOPE_RAG_CANDIDATE_CACHE.move_to_end(cache_key)
        _SCOPE_RAG_CACHE_STATS["hits"] += 1
        trace = dict(entry[2], cache_hit=True)
        return copy.deepcopy(entry[1]), trace


def _store_scope_rag_cache(
    cache_key: tuple[Any, ...],
    gen: ScopeRetrievalGeneration,
    ranked: list[dict[str, Any]],
    trace: dict[str, Any],
) -> None:
    with _RAG_CACHE_LOCK:
        _SCOPE_RAG_CANDIDATE_CACHE[cache_key] = (gen, copy.deepcopy(ranked), dict(trace, cache_hit=False))
        _SCOPE_RAG_CANDIDATE_CACHE.move_to_end(cache_key)
        while len(_SCOPE_RAG_CANDIDATE_CACHE) > SCOPE_RAG_CACHE_MAX_ENTRIES:
            _SCOPE_RAG_CANDIDATE_CACHE.popitem(last=False)


def _extract_incremental_delta_messages(work: dict[str, Any] | None) -> tuple[list[dict[str, Any]], int]:
    if not isinstance(work, dict):
        return [], 0
    last_seq = int(work.get("_last_f0_l1_seq") or 0)
    raw_inputs = [i for i in (work.get("inputs") or ()) if isinstance(i, dict)]
    deltas: list[dict[str, Any]] = []
    max_seq = last_seq
    for idx, inp in enumerate(raw_inputs, 1):
        seq = int(inp.get("seq") or inp.get("l1_seq") or idx)
        if seq > last_seq:
            deltas.append(inp)
            max_seq = max(max_seq, seq)
    work["_last_f0_l1_seq"] = max_seq
    return deltas, max_seq


def _run_delta_vectorization_bounded(vectorize_delta_fn: Any, deltas: list[dict[str, Any]]) -> None:
    if not callable(vectorize_delta_fn) or not deltas:
        return
    from xcsoa_runtime.execution.dual_path_fallback_registry import execute_with_dual_path_fallback

    execute_with_dual_path_fallback(
        "HYBRID_DENSE_F0_RETRIEVAL",
        primary_fn=lambda _: vectorize_delta_fn(deltas),
        context={"lexical_rows": [], "highlights": []},
        timeout_ms=180,
    )


def _advance_f0_generation_and_delta_safe(
    *,
    scope_key: str,
    journal_root: Any,
    work: dict[str, Any] | None,
    active_context_id: str,
    vectorize_delta_fn: Any,
    consolidated_bundle: Any,
    consolidated_summary: Any,
    now_ms: int,
) -> None:
    deltas, max_seq = _extract_incremental_delta_messages(work)
    _run_delta_vectorization_bounded(vectorize_delta_fn, deltas)
    eff_scope = _resolve_scope_cache_key(scope_key, journal_root)
    if consolidated_bundle is not None:
        on_f0_bundle_consolidated(
            {"journal_root": journal_root, "scope_key": eff_scope, "context_epoch_id": active_context_id or "CTX1"},
            consolidated_bundle,
            consolidated_summary or "",
            now_ms=now_ms,
        )
    if deltas or consolidated_bundle is not None or scope_key:
        bump_scope_retrieval_generation(eff_scope, l1_seq=max_seq or None, f0_delta=1)


def _build_l2_ctx_rrf_candidate(ep: Mapping[str, Any], q_low: str) -> dict[str, Any]:
    cid = str(ep["context_id"])
    s_txt = str(ep["summary_brief"])
    has_cbr = bool(ep.get("linked_cbr_refs"))
    is_folded = ep.get("status") == "FOLDED"
    base_rel = (0.68, 0.78)[is_folded] + (0.0, 0.08)[has_cbr]
    return {
        "handle": cid,
        "lane": "L2_CTX",
        "kind": "HISTORICAL_CONTEXT",
        "summary": s_txt,
        "target_ref": cid,
        "action_hint": f"EXPAND_HANDLE:{cid}",
        "relation_signal": round(base_rel, 3),
        "lexical_rrf": _compute_lexical_overlap_score(q_low, s_txt),
        "linked_cbr_refs": list(ep.get("linked_cbr_refs") or ()),
        "linked_l3_task_ids": list(ep.get("linked_l3_task_ids") or ()),
        "thread_id": str(ep.get("topic_key") or ep.get("thread_id") or ""),
    }


def _collect_disk_epochs_and_highlights(journal_root: Any, q_low: str) -> list[dict[str, Any]]:
    if journal_root is None:
        return []
    try:
        from xcsoa_runtime.workspace.highlight_memory_pool import list_context_epochs, load_recent_highlights

        epochs = list_context_epochs(journal_root)[-6:]
        highlights = load_recent_highlights(journal_root, limit=8)
    except Exception:
        return []
    out: list[dict[str, Any]] = []
    for ep in reversed(epochs):
        if ep.get("summary_brief"):
            out.append(_build_l2_ctx_rrf_candidate(ep, q_low))
    for hl in highlights:
        hh = str(hl.get("handle") or "")
        if hh and hl.get("summary"):
            s_txt = str(hl["summary"])
            rel = (0.65, 0.90)[hl.get("salience_tier") == "HIGH_RED"]
            lex = _compute_lexical_overlap_score(q_low, s_txt)
            d_cos = float(hl.get("dense_score") or hl.get("dense_cosine") or 0.0)
            dense_opt = {"dense_cosine": d_cos} if d_cos > 0.0 else {}
            out.append({
                "handle": hh, "lane": "L2_HL", "kind": "HISTORICAL_CONTEXT",
                "summary": s_txt, "target_ref": str(hl.get("message_ref") or hh),
                "action_hint": f"EXPAND_HANDLE:{hh}", "relation_signal": rel,
                "lexical_rrf": lex,
                "thread_id": str(hl.get("thread_ref") or hl.get("thread_id") or ""),
                **dense_opt,
            })
    return out


def _collect_f0_and_att_candidates(eff_f0: Any, attachment_occurrences: Any, q_low: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for idx, f0 in enumerate(list(eff_f0 or ())[:6], 1):
        if isinstance(f0, dict) and f0.get("summary"):
            bid = str(f0.get("bundle_id") or f"SUM{idx}")
            s_txt = str(f0["summary"])[:200]
            d_cos = float(f0.get("dense_score") or f0.get("dense_cosine") or 0.0)
            dense_opt = {"dense_cosine": d_cos} if d_cos > 0.0 else {}
            out.append({
                "handle": f"SUM{idx}", "bundle_id": bid, "lane": "L1_F0",
                "kind": "HISTORICAL_CONTEXT", "summary": s_txt, "target_ref": bid,
                "action_hint": f"RUN_F0_THREAD_SUMMARY:{bid}",
                "lexical_rrf": _compute_lexical_overlap_score(q_low, s_txt),
                "relation_signal": float(f0.get("relation_signal") or 0.60),
                "thread_id": str(f0.get("thread_id") or ""),
                **dense_opt,
            })
    for idx, att in enumerate(list(attachment_occurrences or ())[:6], 1):
        if isinstance(att, dict):
            fn = str(att.get("filename") or att.get("source_ref") or f"file_{idx}")
            durable_ref = str(att.get("message_ref") or att.get("source_ref") or fn)
            out.append({
                "handle": f"ATT{idx}", "lane": "L3_ATT", "kind": "ATTACHMENT",
                "summary": fn, "filename": fn, "target_ref": durable_ref,
                "action_hint": "MOUNT_TOOLS:DOC_READER", "has_attachment": True,
                "lexical_rrf": _compute_lexical_overlap_score(q_low, fn),
                "dense_cosine": 0.0, "relation_signal": 0.85,
            })
    return out


def _collect_l5_ltm_candidates(l5_ltm_facets: Any, q_low: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(list(l5_ltm_facets or ())[:12], 1):
        if isinstance(item, Mapping) and (item.get("summary") or item.get("text")):
            h = str(item.get("handle") or f"LTM{idx}")
            txt = str(item.get("summary") or item.get("text") or "")[:200]
            out.append({
                "handle": h, "lane": "L5_LTM", "kind": "LONG_TERM_MEMORY_FACET",
                "summary": txt, "target_ref": str(item.get("target_ref") or h),
                "action_hint": f"EXPAND_HANDLE:{h}",
                "dense_cosine": float(item.get("dense_score") or item.get("dense_cosine") or 0.0),
                "lexical_rrf": _compute_lexical_overlap_score(q_low, txt),
                "relation_signal": float(item.get("relation_signal") or 0.55),
                "thread_id": str(item.get("thread_id") or ""),
            })
    return out


def _fetch_dense_rows_bounded(dense_fetch_fn: Any, query_text: str, timeout_ms: int) -> tuple[list[dict[str, Any]], bool]:
    if not callable(dense_fetch_fn):
        return [], False
    from xcsoa_runtime.execution.dual_path_fallback_registry import execute_with_dual_path_fallback

    outcome = execute_with_dual_path_fallback(
        "HYBRID_DENSE_F0_RETRIEVAL",
        primary_fn=lambda _: list(dense_fetch_fn(query_text) or ()),
        context={"lexical_rows": [], "highlights": []},
        timeout_ms=max(10, int(timeout_ms)),
    )
    if outcome.used_fallback:
        return [], True
    return [dict(r) for r in outcome.value if isinstance(r, Mapping)], False


def _ensure_rrf_row_keys(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for idx, row in enumerate(rows, 1):
        clone = dict(row)
        cid = str(clone.get("chunk_id") or clone.get("continuity_ref") or clone.get("handle") or clone.get("target_ref") or f"cand_{idx}")
        clone["chunk_id"] = cid
        clone.setdefault("source_ref", str(clone.get("target_ref") or cid))
        out.append(clone)
    return out


def _candidate_thread_key(row: Mapping[str, Any]) -> str:
    thr = str(row.get("thread_id") or "").strip()
    if thr:
        return thr
    return f"handle:{row.get('handle') or row.get('chunk_id') or ''}"


def _build_four_rrf_channels(
    all_rows: list[dict[str, Any]],
    fetched_dense: list[dict[str, Any]],
    q_low: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    for row in all_rows:
        if q_low and "lexical_rrf" not in row:
            row["lexical_rrf"] = _compute_lexical_overlap_score(q_low, str(row.get("summary") or ""))
    lex_rows = sorted(all_rows, key=lambda r: (-float(r.get("lexical_rrf") or 0.0), str(r["chunk_id"])))
    inline_dense = [r for r in all_rows if float(r.get("dense_cosine") or r.get("dense_score") or 0.0) > 0.0]
    dense_pool = _ensure_rrf_row_keys([*fetched_dense, *inline_dense])
    dense_rows = sorted(dense_pool, key=lambda r: (-float(r.get("dense_cosine") or r.get("dense_score") or 0.0), str(r["chunk_id"])))
    ws_lanes = ("L2_CTX", "L2_HL", "L1_CBR", "L3_ATT")
    ws_rows = sorted(
        [r for r in all_rows if r.get("lane") in ws_lanes],
        key=lambda r: (-float(r.get("relation_signal") or 0.0), str(r["chunk_id"])),
    )
    ltm_rows = [r for r in all_rows if r.get("lane") == "L5_LTM"]
    return lex_rows, dense_rows, ws_rows, ltm_rows


def _compile_four_channel_rag_candidates(
    *,
    journal_root: Any,
    eff_f0: Any,
    attachment_occurrences: Any,
    l5_ltm_facets: Any,
    query_text: str,
    q_low: str,
    dense_fetch_fn: Any,
    dense_timeout_ms: int,
    limit: int,
    per_thread_cap: int,
    generation: ScopeRetrievalGeneration,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    from xcsoa_runtime.context.derived.retrieval_hybrid import DEFAULT_RRF_K, fuse_four_channel_rrf

    disk_rows = _collect_disk_epochs_and_highlights(journal_root, q_low)
    base_rows = [*disk_rows, *_collect_f0_and_att_candidates(eff_f0, attachment_occurrences, q_low), *_collect_l5_ltm_candidates(l5_ltm_facets, q_low)]
    enriched = _enrich_and_rank_candidates_with_cbr(base_rows, journal_root, q_low)
    fetched_dense, dense_degraded = _fetch_dense_rows_bounded(dense_fetch_fn, query_text, dense_timeout_ms)
    normalized = _ensure_rrf_row_keys(enriched)
    lex_rows, dense_rows, ws_rows, ltm_rows = _build_four_rrf_channels(normalized, fetched_dense, q_low)
    selected, trace = fuse_four_channel_rrf(
        lex_rows, dense_rows, ws_rows, ltm_rows,
        thread_of=_candidate_thread_key, limit=limit, rr_k=DEFAULT_RRF_K, per_thread_cap=per_thread_cap,
    )
    out = [dict(r, rrf_strategy=trace["strategy"]) for r in selected]
    trace["dense_degraded"] = dense_degraded
    trace["generation"] = generation.__dict__
    trace["cache_hit"] = False
    return out, trace
