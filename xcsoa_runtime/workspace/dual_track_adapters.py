"""Declarative Dual-Track Tool Protocol Adapters (`DualTrackAdapterSpec`).

Eliminates the 977-line / 177-branch `if-elif-else` cascade inside
`triage_desk_protocol.normalize_qwen_dual_track_to_v3` while adding native V3 support for:
- `escalate_to_deep`: lawful `TESSERA_NEXT_CALL_PROPOSAL_V2(model_role='DEEP')` within the same Work;
- `replace_active`: lawful `TESSERA_LIGHT_PLAN_SUCCESSOR_V1` (`base_plan_ref=active_plan_ref`) preserving
  already-`COMPLETED` `[x]` nodes and `WM:*` entries without abusing human-signed `accept_typed_stop`.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
import json
import re
from typing import Any, Callable

from xcsoa_runtime.tessera.host_handle_registry import (
    HostHandleRegistry,
    TriageHandleError,
    _handle_prefix_of,
)


@dataclass
class DualTrackNormalizeContext:
    """Immutable per-step context passed to a declarative DualTrackAdapterSpec handler."""
    tool_name: str
    args: dict[str, Any]
    clean_args: dict[str, Any]
    md: str
    registry: HostHandleRegistry
    visible_observation_refs: list[str]
    work_memory_versions: dict[str, int]
    step_seq: int
    pinned: list[str]
    resolved_saving_name: str
    auto_latest_observation_handle: str | None
    active_plan_ref: dict[str, Any] | None
    plan_revision: int | None
    available_tool_refs: set[str] | None
    mounted_documents: dict[str, dict[str, Any]] | None
    next_call: dict[str, Any]
    helpers: dict[str, Callable[..., Any]]
    work: dict[str, Any] | None = None


@dataclass(frozen=True)
class DualTrackAdapterSpec:
    """Declarative dual-track -> DECISION_SCHEMA_V3 adapter descriptor."""
    tool_ref: str
    category: str
    adapter_fn: Callable[[DualTrackNormalizeContext], dict[str, Any]]
    supports_deep_escalation: bool = False
    supports_plan_replace: bool = False
    skip_registry_membership_check: bool = True


MAX_BATCH_EXPAND_HANDLES = 8
MAX_BATCH_EXPAND_BYTES = 24_576


_STALE_ATT_OR_IMG_HANDLE_RE = re.compile(r"^(?:ATT|IMG):?\d+$", re.IGNORECASE)


def _try_consume_synthetic_or_stale_handle(
    ctx: DualTrackNormalizeContext,
    h: str,
    by_h: dict[str, Any],
    has_any_out: bool,
    extra_query_parts: list[str],
) -> bool:
    m_out = re.match(r"^OUT:?(\d+)$", h)
    if m_out and h not in by_h and not has_any_out and 1 <= int(m_out.group(1)) <= 50:
        extra_query_parts.append(f"第{int(m_out.group(1))}轮 原话")
        return True
    if _STALE_ATT_OR_IMG_HANDLE_RE.match(h) and h.upper() not in by_h:
        ctx.args["_degraded_stale_att_handle"] = True
        return True
    return False


def _resolve_context_search_handles(ctx: DualTrackNormalizeContext, expand_raw_in: list[str]):
    norm_colon = ctx.helpers["normalize_colon_handle"]
    expand_raw: list[str] = []
    expanded_anchors: list[dict[str, Any]] = []
    extra_query_parts: list[str] = []
    by_h = ctx.registry._by_handle
    has_any_out = any(k.startswith("OUT") for k in by_h)
    for raw_h in expand_raw_in:
        h = norm_colon(raw_h, ctx.registry)
        if _try_consume_synthetic_or_stale_handle(ctx, h, by_h, has_any_out, extra_query_parts):
            continue
        if h.startswith("om_"):
            matched = next((hk for hk, ent in by_h.items() if hk.startswith("MSG") and isinstance(ent, dict) and ent.get("message_ref") == h), None)
            if matched is None:
                extra_query_parts.append(h)
                continue
            h = matched
        elif h.startswith(("file_", "img_")):
            matched = next(
                (hk for hk, ent in by_h.items() if hk.startswith("ATT") and isinstance(ent, dict)
                 and (ent.get("file_key") == h or ent.get("filename") == h or ent.get("occurrence_ref") == h)),
                None,
            )
            if matched is None:
                extra_query_parts.append(h)
                continue
            h = matched
        entry = ctx.registry.resolve(h, expected_prefix=("SUM", "MSG", "OUT", "E", "ATT", "ASSET", "WRK", "CTX", "HL", "LTM", "CBR", "MCP", "FLT"), tool_name=ctx.tool_name)
        expand_raw.append(h)
        expanded_anchors.append(dict(handle=h, **entry))
    return expand_raw, expanded_anchors, extra_query_parts


def _resolve_dual_track_search_scope(lane: str, req_scope: Any, expand_raw: list[str], expanded_work_ids: list[str], *, degraded_stale_att: bool = False) -> str:
    if lane == "PERSON_LTM" or (expand_raw and all(h.startswith("LTM") for h in expand_raw)):
        return "PERSON_LTM"
    if lane == "WORKS" or expanded_work_ids:
        return "WORKS"
    if lane == "ATTACHMENTS" or req_scope == "ATTACHMENTS" or (degraded_stale_att and not expand_raw):
        return "ATTACHMENTS"
    if req_scope == "CURRENT_TOPIC":
        return "CURRENT_TOPIC"
    if lane in ("AUTO", "SUMMARIES") and expand_raw and all(h.startswith(("ATT", "ASSET")) for h in expand_raw):
        return "ATTACHMENTS"
    return "TOPICS" if lane in ("AUTO", "SUMMARIES") else lane


def _apply_attachment_and_filter_args(ctx: DualTrackNormalizeContext, read_args: dict[str, Any], scope: str, req_scope: Any) -> None:
    author = str(ctx.args.get("author") or "").strip()
    file_type = str(ctx.args.get("file_type") or "").strip()
    if author:
        read_args["author"] = author
    if file_type:
        read_args["file_type"] = file_type
    if ctx.args.get("cloud_backfill") is True:
        read_args["cloud_backfill"] = True
    if scope == "ATTACHMENTS":
        if req_scope == "CURRENT_TOPIC":
            read_args["topic_scope"] = "CURRENT_TOPIC"
            read_args["expand_all"] = bool(ctx.args.get("expand_all", False))
        else:
            # Obey work_scope != retrieval_scope: search across M03-authorized historical topics & shared assets.
            read_args["expand_all"] = bool(ctx.args.get("expand_all", True))


def _collect_expanded_msg_and_out_refs(expanded_anchors: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    msg_refs: list[str] = []
    out_ids: list[str] = []
    for ent in expanded_anchors:
        kind = ent.get("kind")
        if kind == "RAW_MESSAGE" and ent.get("message_ref"):
            m = str(ent["message_ref"])
            if m not in msg_refs:
                msg_refs.append(m)
        elif kind == "MODEL_OUTPUT" and ent.get("output_id"):
            o = str(ent["output_id"])
            if o not in out_ids:
                out_ids.append(o)
        elif kind == "F0_SUMMARY":
            for m in ent.get("message_refs") or ():
                if isinstance(m, str) and m and m not in msg_refs:
                    msg_refs.append(m)
            for o in ent.get("assistant_output_ids") or ():
                if isinstance(o, str) and o and o not in out_ids:
                    out_ids.append(o)
    return msg_refs, out_ids


def _resolve_ctx_epoch_search_routing(
    ctx: DualTrackNormalizeContext,
    *,
    expanded_ctx_ids: list[str],
    has_direct_raw_handles: bool,
    lane: str,
    req_scope: Any,
    expand_raw: list[str],
    expanded_work_ids: list[str],
) -> tuple[str, bool, list[str]]:
    """Route CTX* handles: BYPASS_F0/raw_only penetrates directly; normal turns go SUMMARY_FIRST with fallback_context_ids."""
    from xcsoa_runtime.workspace.progressive_recall_state_machine import (
        CH2_F0_HYBRID_SUMMARIES,
        is_work_bypass_f0_active,
        plan_orthogonal_recall_route,
    )
    bypass = is_work_bypass_f0_active(ctx.work, ctx.args)
    if has_direct_raw_handles:
        return "WORKS", bool(bypass), []
    if not expanded_ctx_ids:
        base_scope = _resolve_dual_track_search_scope(
            lane, req_scope, expand_raw, expanded_work_ids,
            degraded_stale_att=bool(ctx.args.get("_degraded_stale_att_handle")),
        )
        return base_scope, bool(bypass), []
    if bypass:
        return "WORKS", True, []
    plan = plan_orthogonal_recall_route(ctx.work, ctx.args)
    if CH2_F0_HYBRID_SUMMARIES in plan.skipped_exhausted:
        return "WORKS", False, []
    return "TOPICS", False, list(expanded_ctx_ids)


def _split_batch_expand_handles(raw_handles: list[str]) -> tuple[list[str], list[str]]:
    deduped = list(dict.fromkeys(raw_handles))
    return deduped[:MAX_BATCH_EXPAND_HANDLES], deduped[MAX_BATCH_EXPAND_HANDLES:]


def _encode_cbr_anchor_tokens(expanded_anchors: list[dict[str, Any]]) -> list[str]:
    tokens: list[str] = []
    for e in expanded_anchors:
        if e.get("kind") == "CONTINUITY_BRIDGE" and e.get("continuity_ref"):
            meta = {
                "continuity_ref": str(e["continuity_ref"]),
                "bundle_id": str(e.get("bundle_id") or ""),
                "context_epoch_id": str(e.get("context_epoch_id") or ""),
                "work_ids": list(e.get("work_ids") or ())[:6],
                "attachment_refs": list(e.get("attachment_refs") or ())[:6],
                "topic_title": str(e.get("topic_title") or "")[:96],
            }
            tokens.append("cbr:" + json.dumps(meta, ensure_ascii=False, separators=(",", ":")))
    return tokens


def _record_triage_optimization(work: Any, tag: str) -> None:
    if not isinstance(work, dict) or not tag:
        return
    rev_key = str(int(work.get("revision") or 1))
    by_rev = work.setdefault("_triage_optimizations_by_rev", {})
    bucket = list(by_rev.get(rev_key) or ())
    if tag not in bucket:
        bucket.append(tag)
    by_rev[rev_key] = bucket[-16:]


def _record_triage_optimization_if(work: Any, cond: bool, tag: str) -> None:
    if cond:
        _record_triage_optimization(work, tag)


_SCOPE_TO_PRIMARY_CHANNEL: dict[str, str] = {
    "CURRENT_TOPIC": "CH1_CURRENT_TOPIC_HL",
    "TOPICS": "CH2_F0_HYBRID_SUMMARIES",
    "WORKS": "CH4_FOLDED_CTX_EPOCH",
}

_CHANNEL_TO_REROUTE_TARGET: dict[str, tuple[str, str, bool]] = {
    "CH1_CURRENT_TOPIC_HL": ("CURRENT_TOPIC", "", False),
    "CH2_F0_HYBRID_SUMMARIES": ("TOPICS", "SUMMARY_FIRST", False),
    "CH3_DENSE_SEMANTIC_BRIDGE": ("TOPICS", "", False),
    "CH4_FOLDED_CTX_EPOCH": ("WORKS", "", False),
    "CH5_L1_VERBATIM_RAW": ("WORKS", "", True),
}


def _apply_deadlane_reroute_args(
    read_args: dict[str, Any],
    new_scope: str,
    new_mode: str,
    new_raw: bool,
    next_label: str,
) -> None:
    read_args["scope"] = new_scope
    if new_scope != "CURRENT_TOPIC":
        read_args.pop("topic_scope", None)
    if new_mode:
        read_args["mode"] = new_mode
    if not new_mode:
        read_args.pop("mode", None)
    if new_raw:
        read_args["raw_only"] = True
    if new_scope == "ATTACHMENTS":
        read_args["expand_all"] = True
    read_args["knowledge_fallback_notice"] = f"[分诊台自动换道：原车道本轮已空墙，已无缝切至 {next_label}]"


def _maybe_reroute_exhausted_recall_lane(
    ctx: DualTrackNormalizeContext,
    read_args: dict[str, Any],
    *,
    scope: str,
    req_scope: Any,
    query: str,
    has_expand: bool,
    force_raw: bool,
) -> None:
    """Seamlessly switch away from an already-exhausted LOW_YIELD_WALL lane (`elif == 0`)."""
    if has_expand or force_raw or not isinstance(ctx.work, dict):
        return
    primary_ch = _SCOPE_TO_PRIMARY_CHANNEL.get(scope)
    if not primary_ch:
        return
    from xcsoa_runtime.workspace.progressive_recall_state_machine import plan_orthogonal_recall_route
    plan = plan_orthogonal_recall_route(ctx.work, {"scope": req_scope or scope, "query": query or "*"})
    if primary_ch not in plan.skipped_exhausted:
        return
    next_ch = plan.ordered_channels[0]
    same_dead = next_ch == primary_ch
    new_scope, new_mode, new_raw = ("ATTACHMENTS", "", False) if same_dead else _CHANNEL_TO_REROUTE_TARGET.get(next_ch, ("ATTACHMENTS", "", False))
    next_label = "ATTACHMENTS" if same_dead else next_ch
    _apply_deadlane_reroute_args(read_args, new_scope, new_mode, new_raw, next_label)
    _record_triage_optimization(ctx.work, f"DEADLANE_AUTO_REROUTE:{primary_ch}->{next_label}")


def _encode_ltm_and_deferred_tokens(
    expanded_anchors: list[dict[str, Any]],
    deferred_handles: list[str],
) -> list[str]:
    tokens: list[str] = []
    for e in expanded_anchors:
        kind = e.get("kind")
        if kind == "LONG_TERM_MEMORY_FACET" and e.get("facet"):
            tokens.append(f"ltm_facet:{e.get('handle', '')}:{e['facet']}")
        if kind == "LONG_TERM_MEMORY_ARCHIVE" and e.get("archive_id"):
            tokens.append(f"ltm_arch:{e.get('handle', '')}:{e['archive_id']}:{e.get('facet', '')}")
    tokens.extend(_encode_cbr_anchor_tokens(expanded_anchors))
    for dh in deferred_handles:
        tokens.append(f"defer:{dh}")
    return tokens


def _mark_locked_lane_exhausted_on_work(work: Any, lane: str) -> None:
    if not isinstance(work, dict) or not lane:
        return
    rev = int(work.get("revision") or 1)
    by_rev = work.setdefault("_v1040_recall_wall_by_rev", {})
    rec = by_rev.setdefault(str(rev), {"exhausted_lanes": [], "wall_queries": {}})
    exh = rec.setdefault("exhausted_lanes", [])
    if lane not in exh:
        exh.append(lane)


def _enforce_root_retrieval_on_search_entry(
    ctx: DualTrackNormalizeContext,
    lane: str,
    req_scope: Any,
    expand_in: list[str],
) -> tuple[str, Any, list[str]]:
    """FIX-43.2-4: Intersect requested lane (incl. implicit LTM* handles) with WorkRootEnvelope.retrieval_mask."""
    from xcsoa_runtime.workspace.work_root_envelope import check_root_retrieval_lane_allowed
    eff_lane = "PERSON_LTM" if (lane == "PERSON_LTM" or any(str(h).startswith("LTM") for h in expand_in)) else str(lane or "AUTO")
    ok, detail = check_root_retrieval_lane_allowed(ctx.work, eff_lane)
    if not ok:
        _mark_locked_lane_exhausted_on_work(ctx.work, eff_lane)
        raise TriageHandleError("ROOT_RETRIEVAL_SCOPE_LOCKED", tool_name=ctx.tool_name, detail=detail)
    return lane, req_scope, expand_in


def _filter_expanded_anchors_by_root_envelope(
    ctx: DualTrackNormalizeContext,
    expanded_anchors: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    from xcsoa_runtime.workspace.work_root_envelope import filter_anchors_by_root_envelope
    return filter_anchors_by_root_envelope(ctx.work, expanded_anchors)


def _attach_root_retrieval_bounds_to_read_args(ctx: DualTrackNormalizeContext, read_args: dict[str, Any]) -> None:
    """Bind active root retrieval bounds onto ctx.work without violating find-work-archive's 16-key contract."""
    from xcsoa_runtime.workspace.work_root_envelope import get_work_root_envelope
    env = get_work_root_envelope(ctx.work)
    if env is None or not isinstance(ctx.work, dict):
        return
    ctx.work["_active_root_retrieval_bounds"] = {
        "_authorized_chat_ids": sorted(env.retrieval_mask.authorized_chat_ids),
        "_exclude_external_web_taint": not env.retrieval_mask.allow_external_web_wm_recall,
        "scope": str(read_args.get("scope") or ""),
    }


def _adapt_context_search_knowledge_lane(ctx: DualTrackNormalizeContext, query: str) -> dict[str, Any]:
    if not query:
        raise TriageHandleError("EMPTY_SEARCH_QUERY", tool_name=ctx.tool_name, detail="context.search(lane='KNOWLEDGE') 必须提供非空 query 关键词。")
    from xcsoa_runtime.workspace.progressive_recall_state_machine import is_knowledge_lane_wall_blacklisted
    kb_dead = is_knowledge_lane_wall_blacklisted(ctx.work, query)
    if not kb_dead and (ctx.available_tool_refs is None or "search-file-knowledge" in ctx.available_tool_refs):
        return {"kind": "read", "tool_ref": "search-file-knowledge", "arguments": {"query": query}, "next_call": ctx.next_call}
    notice = (
        "[知识库本轮已撞空墙并入黑名单，已自动切道检索共享资产与历史文件目录]"
        if kb_dead
        else "[知识库当前无已授权版本，已自动回退检索共享资产与历史文件目录]"
    )
    _record_triage_optimization_if(ctx.work, kb_dead, "DEADLANE_AUTO_REROUTE:KNOWLEDGE->ATTACHMENTS")
    fb_args: dict[str, Any] = {"query": query, "scope": "ATTACHMENTS", "expand_all": True, "knowledge_fallback_notice": notice}
    _attach_root_retrieval_bounds_to_read_args(ctx, fb_args)
    return {"kind": "read", "tool_ref": "find-work-archive", "arguments": fb_args, "next_call": ctx.next_call}


def _assemble_combined_expand_tokens(
    expand_raw: list[str],
    expanded_msg_refs: list[str],
    expanded_out_ids: list[str],
    ltm_and_defer_tokens: list[str],
) -> list[str]:
    combined = list(expand_raw)
    for tok in (
        *(f"msg:{m}" for m in expanded_msg_refs),
        *(f"out:{o}" for o in expanded_out_ids),
        *ltm_and_defer_tokens,
    ):
        if tok not in combined:
            combined.append(tok)
    return combined


def _adapt_context_search(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    coerce_list = ctx.helpers["coerce_str_list"]
    lane = ctx.args.get("lane") or "AUTO"
    expand_in, deferred_handles = _split_batch_expand_handles(coerce_list(ctx.args.get("expand_handles")))
    req_scope = ctx.args.get("scope")
    lane, req_scope, expand_in = _enforce_root_retrieval_on_search_entry(ctx, lane, req_scope, expand_in)
    expand_raw, raw_expanded_anchors, extra_q = _resolve_context_search_handles(ctx, expand_in)
    expanded_anchors = _filter_expanded_anchors_by_root_envelope(ctx, raw_expanded_anchors)
    expanded_work_ids = [str(e["work_id"]) for e in expanded_anchors if e.get("kind") == "RELATED_WORK" and e.get("work_id")]
    expanded_ctx_ids = [str(e["context_id"]) for e in expanded_anchors if e.get("kind") == "CONTEXT_EPOCH" and e.get("context_id")]
    expanded_hl_handles = [str(e["handle"]) for e in expanded_anchors if e.get("kind") == "EPISODIC_HIGHLIGHT" and e.get("handle")]
    ltm_and_defer_tokens = _encode_ltm_and_deferred_tokens(expanded_anchors, deferred_handles)
    expanded_msg_refs, expanded_out_ids = _collect_expanded_msg_and_out_refs(expanded_anchors)
    author = str(ctx.args.get("author") or "").strip()
    file_type = str(ctx.args.get("file_type") or "").strip()
    query = (ctx.args.get("query") or "").strip()
    for part in extra_q:
        if part not in query:
            query = f"{query} {part}".strip() if query else part
    if lane == "KNOWLEDGE":
        return _adapt_context_search_knowledge_lane(ctx, query)
    is_wildcard_capable = (
        req_scope in ("CURRENT_TOPIC", "ATTACHMENTS")
        or lane in ("ATTACHMENTS", "PERSON_LTM")
        or bool(author)
        or bool(file_type)
    )
    if not query and not expanded_anchors and not is_wildcard_capable:
        raise TriageHandleError("EMPTY_SEARCH_QUERY", tool_name=ctx.tool_name, detail="context.search 必须提供 query 关键词、author/file_type 过滤条件或 expand_handles 短号牌。")
    has_direct_raw = bool(expanded_hl_handles or expanded_msg_refs or expanded_out_ids)
    scope, force_raw, fallback_ctx_ids = _resolve_ctx_epoch_search_routing(
        ctx,
        expanded_ctx_ids=expanded_ctx_ids,
        has_direct_raw_handles=has_direct_raw,
        lane=lane,
        req_scope=req_scope,
        expand_raw=expand_raw,
        expanded_work_ids=expanded_work_ids,
    )
    read_args: dict[str, Any] = {"query": query or "*", "scope": scope}
    combined_expand = _assemble_combined_expand_tokens(expand_raw, expanded_msg_refs, expanded_out_ids, ltm_and_defer_tokens)
    if combined_expand:
        read_args["expand_handles"] = combined_expand
    if expanded_work_ids:
        read_args["expanded_work_ids"] = expanded_work_ids
    if expanded_ctx_ids and not fallback_ctx_ids:
        read_args["expanded_context_ids"] = expanded_ctx_ids
    if fallback_ctx_ids:
        read_args["fallback_context_ids"] = fallback_ctx_ids
    if expanded_hl_handles:
        read_args["expanded_highlight_handles"] = expanded_hl_handles
    if scope == "WORKS" and req_scope == "CURRENT_TOPIC":
        read_args["topic_scope"] = "CURRENT_TOPIC"
    _apply_attachment_and_filter_args(ctx, read_args, scope, req_scope)
    _attach_root_retrieval_bounds_to_read_args(ctx, read_args)
    if ctx.args.get("show_timestamps"):
        read_args["show_timestamps"] = True
    if force_raw:
        read_args["raw_only"] = True
    if not force_raw and scope not in ("WORKS", "ATTACHMENTS", "PERSON_LTM") and (fallback_ctx_ids or req_scope == "SUMMARY_FIRST" or lane in ("AUTO", "SUMMARIES")):
        read_args["mode"] = "SUMMARY_FIRST"
    _maybe_reroute_exhausted_recall_lane(
        ctx,
        read_args,
        scope=scope,
        req_scope=req_scope,
        query=query,
        has_expand=bool(expand_raw),
        force_raw=force_raw,
    )
    return {"kind": "read", "tool_ref": "find-work-archive", "arguments": read_args, "next_call": ctx.next_call}


def _adapt_clock_reveal_timeline(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    return {
        "kind": "read",
        "tool_ref": "clock.reveal_timeline",
        "arguments": {"scope": ctx.args.get("scope") or "CURRENT_WORK"},
        "next_call": ctx.next_call,
    }


def _adapt_subtasks_split(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    steps = ctx.helpers["coerce_str_list"](ctx.args.get("subtasks"), allow_numbers=True)[:5]
    if not steps:
        raise TriageHandleError("EMPTY_SUBTASKS", tool_name=ctx.tool_name, detail="subtasks.split 至少需要 1 个微步描述。")
    return {"kind": "read", "tool_ref": "subtasks.split", "arguments": {"subtasks": steps}, "next_call": ctx.next_call}


def _parse_plan_map_steps(raw_steps: Any, sanitize_fn: Callable[[str], str]) -> list[dict[str, str]]:
    if isinstance(raw_steps, str):
        try:
            raw_steps = json.loads(raw_steps)
        except ValueError:
            raw_steps = None
    parsed: list[dict[str, str]] = []
    if not isinstance(raw_steps, list):
        return parsed
    for idx, item in enumerate(raw_steps[:4], 1):
        if isinstance(item, dict):
            g = str(item.get("goal") or item.get("step") or item.get("body") or "").strip()
            m = sanitize_fn(str(item.get("memory_name") or item.get("expected_result") or f"map_step_{idx}_notes"))
        elif isinstance(item, str) and item.strip():
            g, m = item.strip(), f"map_step_{idx}_notes"
        else:
            continue
        if g:
            parsed.append({"goal": g[:480], "memory_name": m or f"map_step_{idx}_notes"})
    return parsed


def _collect_completed_ephemeral_nodes(prior_map: dict[str, Any] | None) -> tuple[list[dict[str, Any]], set[str], dict[str, str]]:
    if not isinstance(prior_map, dict):
        return [], set(), {}
    prior_states = prior_map.get("plan_node_states") if isinstance(prior_map.get("plan_node_states"), dict) else {}
    nodes: list[dict[str, Any]] = []
    used_mems: set[str] = set()
    states: dict[str, str] = {}
    for pnode in (prior_map.get("nodes") or ()):
        if isinstance(pnode, dict) and prior_states.get(pnode.get("node_id")) == "COMPLETED":
            nodes.append(copy.deepcopy(pnode))
            states[str(pnode["node_id"])] = "COMPLETED"
            if pnode.get("expected_result"):
                used_mems.add(str(pnode["expected_result"]))
    return nodes, used_mems, states


def _append_ephemeral_step_nodes(
    nodes: list[dict[str, Any]],
    used_mems: set[str],
    node_states: dict[str, str],
    parsed_steps: list[dict[str, str]],
    step_prefix: str,
    synth_id: str,
) -> str:
    first_ready = ""
    for idx, s in enumerate(parsed_steps, 1):
        mname = f"{s['memory_name']}_{step_prefix}_{idx}" if s["memory_name"] in used_mems else s["memory_name"]
        used_mems.add(mname)
        nid = f"{step_prefix}_{idx}"
        first_ready = first_ready or nid
        nodes.append({"node_id": nid, "obligation_ids": [], "capability_refs": [], "body": s["goal"], "expected_result": mname})
        node_states[nid] = "READY" if nid == first_ready else "PENDING"
    nodes.append({"node_id": synth_id, "obligation_ids": [], "capability_refs": [], "body": "汇总各阶段工作记忆成果，完成交叉核验并直接输出最终答复"})
    node_states[synth_id] = "PENDING"
    return first_ready or synth_id


def _compile_ephemeral_map_state(
    ctx: DualTrackNormalizeContext,
    parsed_steps: list[dict[str, str]],
    replace_active: bool,
) -> dict[str, Any]:
    prior = ctx.work.get("_ephemeral_cognitive_map") if isinstance(ctx.work, dict) else None
    is_replan = bool(isinstance(prior, dict) and replace_active)
    next_rev = (int(prior.get("plan_revision") or 1) + 1) if is_replan else 1
    step_prefix, synth_id = (f"r{next_rev}_step", f"r{next_rev}_synthesis") if is_replan else ("step", "synthesis")
    nodes, used_mems, node_states = _collect_completed_ephemeral_nodes(prior if is_replan else None)
    first_ready = _append_ephemeral_step_nodes(nodes, used_mems, node_states, parsed_steps, step_prefix, synth_id)
    deps = [[nodes[i]["node_id"], nodes[i + 1]["node_id"]] for i in range(len(nodes) - 1)]
    schema_name = "TESSERA_LIGHT_PLAN_SUCCESSOR_V1" if is_replan else "TESSERA_LIGHT_PLAN_V1"
    base_ref = {"schema": prior.get("schema", "TESSERA_LIGHT_PLAN_V1"), "proposal_id": prior.get("proposal_id")} if is_replan else None
    return {
        "schema": schema_name,
        "proposal_id": f"emap-{ctx.registry.work_id}-r{ctx.registry.work_revision}-s{ctx.step_seq}",
        "mode": "MAP",
        "ephemeral_chat_map": True,
        "plan_revision": next_rev,
        "base_plan_ref": base_ref,
        "work_id": ctx.registry.work_id,
        "work_revision": ctx.registry.work_revision,
        "nodes": nodes,
        "dependencies": deps,
        "plan_node_states": node_states,
        "ready_plan_nodes": [first_ready],
    }


def _try_build_ephemeral_chat_map(
    ctx: DualTrackNormalizeContext,
    parsed_steps: list[dict[str, str]],
    rem_calls: int,
    replace_active: bool,
) -> dict[str, Any]:
    """FIX-43.1-6: Unseal full cognitive MAP folding in ordinary chat (task_obligation_ref is None)."""
    prior = ctx.work.get("_ephemeral_cognitive_map") if isinstance(ctx.work, dict) else None
    if not isinstance(ctx.work, dict) or rem_calls < 2 or (prior is not None and not replace_active):
        return {"kind": "read", "tool_ref": "subtasks.split", "arguments": {"subtasks": [s["goal"] for s in parsed_steps]}, "next_call": ctx.next_call}
    emap = _compile_ephemeral_map_state(ctx, parsed_steps, replace_active)
    ctx.work["_ephemeral_cognitive_map"] = emap
    from xcsoa_runtime.workspace.triage_desk_protocol import format_active_map_progress
    map_md = format_active_map_progress(emap, emap["plan_node_states"], emap["ready_plan_nodes"])
    base_ver = int(ctx.work_memory_versions.get("_map_plan_anchor", 0))
    return {
        "kind": "work_memory",
        "entries": [{"name": "_map_plan_anchor", "body": map_md or "MAP 已激活", "base_version": base_ver, "requires": []}],
        "next_call": ctx.next_call,
        "_ephemeral_map_activated": True,
        "_ephemeral_map_schema": emap["schema"],
    }


def _adapt_plan_map(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    sanitize_mem = ctx.helpers["sanitize_memory_name"]
    parsed_steps = _parse_plan_map_steps(ctx.args.get("steps"), sanitize_mem)
    if not parsed_steps:
        raise TriageHandleError("EMPTY_MAP_STEPS", tool_name=ctx.tool_name, detail="plan.map 至少需要 1 个包含 goal 的精读步骤。")
    rem_calls = int(ctx.registry.remaining_model_calls) if isinstance(ctx.registry.remaining_model_calls, int) else 6
    replace_active = bool(ctx.args.get("replace_active") is True)
    can_build_map = (
        isinstance(ctx.registry.task_obligation_ref, dict)
        and bool(ctx.registry.mandatory_obligations)
        and rem_calls >= 2
        and (ctx.active_plan_ref is None or replace_active)
    )
    if not can_build_map:
        return _try_build_ephemeral_chat_map(ctx, parsed_steps, rem_calls, replace_active)

    mandatory_ids = list(dict.fromkeys(str(x) for x in ctx.registry.mandatory_obligations if str(x).strip()))
    nodes: list[dict[str, Any]] = []
    used_mem_names: set[str] = set()
    base_plan_ref = None
    step_prefix = "step"
    synth_id = "synthesis"

    if ctx.active_plan_ref is not None and replace_active:
        base_plan_ref = copy.deepcopy(ctx.active_plan_ref)
        eff_cur_rev = ctx.plan_revision or (ctx.active_plan_ref.get("plan_revision") if isinstance(ctx.active_plan_ref, dict) else None) or 1
        next_rev = int(eff_cur_rev) + 1
        step_prefix = f"r{next_rev}_step"
        synth_id = f"r{next_rev}_synthesis"
        # Preserve COMPLETED nodes verbatim per controller.py:4600 COMPLETED_MAP_BLOCK_IMMUTABLE
        prior_nodes = (ctx.registry.active_plan or {}).get("nodes") or ()
        prior_states = ctx.registry.plan_node_states or {}
        for pnode in prior_nodes:
            if isinstance(pnode, dict) and prior_states.get(pnode.get("node_id")) == "COMPLETED":
                nodes.append(copy.deepcopy(pnode))
                if pnode.get("expected_result"):
                    used_mem_names.add(str(pnode["expected_result"]))

    first_new_node_id = None
    for idx, s in enumerate(parsed_steps, 1):
        mname = s["memory_name"]
        if mname in used_mem_names:
            mname = f"{mname}_{step_prefix}_{idx}"
        used_mem_names.add(mname)
        nid = f"{step_prefix}_{idx}"
        if first_new_node_id is None:
            first_new_node_id = nid
        nodes.append({"node_id": nid, "obligation_ids": mandatory_ids, "capability_refs": [], "body": s["goal"], "expected_result": mname})

    nodes.append({"node_id": synth_id, "obligation_ids": mandatory_ids, "capability_refs": [], "body": "汇总各阶段工作记忆成果，完成交叉核验并直接输出最终答复"})
    dependencies = [[nodes[i]["node_id"], nodes[i + 1]["node_id"]] for i in range(len(nodes) - 1)]
    proposal_id = f"map-{ctx.registry.work_id}-r{ctx.registry.work_revision}-s{ctx.step_seq}"
    req_role = "DEEP" if ctx.args.get("escalate_to_deep") is True else None
    plan_next = ctx.registry.build_next_call_v2(
        request_id=f"triage-step-{ctx.step_seq}",
        purpose=str(ctx.args.get("escalate_reason") or "EXECUTE_COGNITIVE_MAP")[:256],
        pinned_handles=ctx.pinned,
        auto_latest_observation_handle=ctx.auto_latest_observation_handle,
        active_plan_ref={"schema": "TESSERA_LIGHT_PLAN_SUCCESSOR_V1", "proposal_id": proposal_id},
        plan_revision=None,
        node_id=first_new_node_id or nodes[0]["node_id"],
        model_role=req_role,
        tool_name=ctx.tool_name,
    )
    return {
        "kind": "plan",
        "mode": "MAP",
        "proposal_id": proposal_id,
        "work_id": ctx.registry.work_id,
        "work_revision": ctx.registry.work_revision,
        "task_ref": copy.deepcopy(ctx.registry.task_obligation_ref),
        "base_plan_ref": base_plan_ref,
        "max_calls": min(8, max(2, rem_calls)),
        "nodes": nodes,
        "dependencies": dependencies,
        "next_call": plan_next,
    }


def _adapt_feishu_react(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    from xcsoa_runtime.channels.feishu.feishu_emoji_catalog import normalize_official_feishu_emoji
    emoji = normalize_official_feishu_emoji(ctx.args.get("emoji_type"))
    raw_mode = str(ctx.args.get("reply_mode") or "").strip().upper()
    inline_reply = str(ctx.args.get("reply_text") or ctx.md or "").strip()
    if raw_mode == "REACT_AND_REPLY" and inline_reply:
        eff_mode, ans_body = "REACT_AND_REPLY", inline_reply
    elif raw_mode == "REACT_ONLY" or not inline_reply:
        eff_mode, ans_body = "REACT_ONLY", f"（已通过飞书表情 [{emoji}] 确认记录）"
    else:
        eff_mode, ans_body = "REACT_AND_REPLY", inline_reply
    return {
        "kind": "final",
        "answer": ans_body,
        "observation_refs": list(dict.fromkeys(ctx.visible_observation_refs)),
        "feishu_reaction": {"emoji_type": emoji, "reply_mode": eff_mode},
    }


def _resolve_unlock_drawer_refs(drawer: str, drawer_map: dict[str, Any]) -> list[str] | None:
    if drawer in drawer_map:
        return list(drawer_map[drawer])
    if drawer.startswith("MCP:") and len(drawer) > 4:
        return ["mcp.call", "mcp.read_chunk"]
    return None


def _adapt_toolbox_unlock(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    drawer_map = ctx.helpers["DRAWER_MAP"]
    drawer = str(ctx.args.get("drawer") or "").strip()
    refs = _resolve_unlock_drawer_refs(drawer, drawer_map)
    if refs is None:
        raise TriageHandleError(f"UNKNOWN_DRAWER:{drawer}", tool_name=ctx.tool_name, detail=f"未知的工具抽屉 {drawer}；可选值：{', '.join(drawer_map)} 或 MCP:<plugin_id>。")
    return {
        "kind": "discover",
        "goal": ctx.args.get("goal") or f"unlock {drawer}",
        "known_tool_refs": refs,
        "drawer": drawer,
        "next_call": ctx.next_call,
    }


def _adapt_memory_save(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    sanitize_mem = ctx.helpers["sanitize_memory_name"]
    extract_json = ctx.helpers["extract_json_object_from_text"]
    mem_name = ctx.resolved_saving_name or sanitize_mem(ctx.args.get("name") or "")
    if not mem_name:
        raise TriageHandleError("EMPTY_MEMORY_NAME", tool_name=ctx.tool_name, detail="memory.save 必须提供非空 name。")
    base_ver = int(ctx.work_memory_versions.get(mem_name, 0))
    arg_body = ""
    for bk in ("content", "body", "text", "data"):
        val = ctx.args.get(bk)
        if isinstance(val, str) and val.strip():
            arg_body = val.strip()
            break
        if isinstance(val, (dict, list)) and val:
            arg_body = json.dumps(val, ensure_ascii=False)
            break
    if arg_body and ctx.md and arg_body != ctx.md:
        mem_body = ctx.md if (extract_json(arg_body) is None and extract_json(ctx.md) is not None) else arg_body
    else:
        mem_body = arg_body or ctx.md or f"# {mem_name}\n（待补充正文）"
    entry: dict[str, Any] = {"name": mem_name, "body": mem_body, "base_version": base_ver, "requires": []}
    mem_scope = str(ctx.args.get("scope") or "WORK").strip().upper()
    enricher = MEMORY_SAVE_SCOPE_ENRICHERS.get(mem_scope)
    if enricher is not None:
        enricher(entry, ctx, mem_name, mem_body)
    return {
        "kind": "work_memory",
        "entries": [entry],
        "next_call": ctx.next_call,
    }


def _enrich_memory_scope_long_term(entry: dict[str, Any], ctx: DualTrackNormalizeContext, mem_name: str, mem_body: str) -> None:
    del mem_name, mem_body
    entry["scope"] = "LONG_TERM"
    entry["facet"] = str(ctx.args.get("facet") or "preferences").strip()


def _enrich_memory_scope_personal_md(entry: dict[str, Any], ctx: DualTrackNormalizeContext, mem_name: str, mem_body: str) -> None:
    entry["scope"] = "PERSONAL_MD"
    entry["condition"] = str(ctx.args.get("condition") or mem_name).strip()
    entry["directive"] = str(ctx.args.get("directive") or mem_body).strip()


def _enrich_memory_scope_persona_style(entry: dict[str, Any], ctx: DualTrackNormalizeContext, mem_name: str, mem_body: str) -> None:
    entry["scope"] = "PERSONA_STYLE"
    entry["condition"] = str(ctx.args.get("condition") or mem_name).strip()
    entry["directive"] = str(ctx.args.get("directive") or mem_body).strip()


MEMORY_SAVE_SCOPE_ENRICHERS: dict[str, Callable[[dict[str, Any], DualTrackNormalizeContext, str, str], None]] = {
    "LONG_TERM": _enrich_memory_scope_long_term,
    "PERSONAL_MD": _enrich_memory_scope_personal_md,
    "PERSONA_STYLE": _enrich_memory_scope_persona_style,
}


def _adapt_card_propose_redeliver(ctx: DualTrackNormalizeContext, handle: str, expected_slot: Any) -> dict[str, Any]:
    from xcsoa_runtime.tessera.agentloop_injection_state_machine import extract_redeliver_handles_from_args

    allowed_prefix = expected_slot if expected_slot in ("ATT", "IMG", "ASSET") else ("ATT", "IMG", "ASSET")
    handles = extract_redeliver_handles_from_args(ctx.args)
    if not handles and handle:
        handles = [handle]
    if not handles:
        handles = [""]
    targets: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    for h_item in handles:
        resolved = ctx.registry.resolve(h_item, expected_prefix=allowed_prefix, tool_name=ctx.tool_name)
        dedup_k = str(resolved.get("occurrence_ref") or resolved.get("asset_id") or h_item)
        if dedup_k not in seen_keys:
            seen_keys.add(dedup_k)
            targets.append(dict(resolved, handle=h_item))
    first_target = targets[0]
    has_res_select = ctx.available_tool_refs is None or "resources-select-v1" in ctx.available_tool_refs
    if len(targets) > 1:
        names = "、".join(f"《{t.get('filename') or t.get('title') or t.get('handle')}》" for t in targets)
        return {
            "kind": "final",
            "answer": ctx.md or f"已定位全部 {len(targets)} 份目标文件（{names}），正在按顺序逐份发送并进行飞书远端回读校验。",
            "observation_refs": list(dict.fromkeys(ctx.visible_observation_refs)),
            "_pending_redeliver_target": first_target,
            "_pending_redeliver_targets": targets,
        }
    if first_target.get("observation_ref") and first_target.get("candidate_id") and has_res_select:
        return {
            "kind": "read",
            "tool_ref": "resources-select-v1",
            "arguments": {"observation_ref": first_target["observation_ref"], "candidate_id": first_target["candidate_id"]},
            "next_call": ctx.next_call,
            "_pending_redeliver_target": first_target,
            "_pending_redeliver_targets": targets,
        }
    if not has_res_select or first_target.get("kind") == "ATTACHMENT_OCCURRENCE":
        fname = first_target.get("filename") or first_target.get("title") or first_target.get("handle")
        return {
            "kind": "final",
            "answer": ctx.md or f"已定位目标文件《{fname}》，正在为你发送可下载原件并进行远端核验。",
            "observation_refs": list(dict.fromkeys(ctx.visible_observation_refs)),
            "_pending_redeliver_target": first_target,
            "_pending_redeliver_targets": targets,
        }
    sel_args = (
        {"source_kind": "SHARED_ASSET", "asset_id": first_target["asset_id"], "version": first_target["version"]}
        if first_target["kind"] == "SHARED_STUDIO_ASSET"
        else {"source_kind": "HISTORICAL_OCCURRENCE", "occurrence_ref": first_target["occurrence_ref"]}
    )
    return {
        "kind": "read",
        "tool_ref": "resources-select-v1",
        "arguments": sel_args,
        "next_call": ctx.next_call,
        "_pending_redeliver_target": first_target,
        "_pending_redeliver_targets": targets,
    }


def _build_standard_clarify_choice(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    choices = ctx.helpers["coerce_str_list"](ctx.args.get("options"), allow_numbers=True)[:4]
    base_q = (ctx.args.get("question") or ctx.md or "请点选确认下一步方向：").strip()
    formatted_q = (base_q + "\n" + "\n".join(f"{i + 1}. {c}" for i, c in enumerate(choices))) if (choices and not any(c in base_q for c in choices)) else base_q
    out: dict[str, Any] = {"kind": "clarify", "question": formatted_q}
    if choices:
        out["options"] = choices
    return out


def _build_card_propose_clarify_choice(ctx: DualTrackNormalizeContext, handle: str) -> dict[str, Any]:
    del handle
    from xcsoa_runtime.workspace.context_boundary_router import try_adapt_context_switch_clarify
    ctx_switch = try_adapt_context_switch_clarify(ctx.args, ctx.md or "")
    if ctx_switch is not None:
        return ctx_switch
    return _build_standard_clarify_choice(ctx)


def _build_card_propose_redeliver_file(ctx: DualTrackNormalizeContext, handle: str) -> dict[str, Any]:
    return _adapt_card_propose_redeliver(ctx, handle, ctx.args.get("expected_slot"))


def _build_card_propose_cancel_obligations(ctx: DualTrackNormalizeContext, handle: str) -> dict[str, Any]:
    del handle
    extract_json = ctx.helpers["extract_json_object_from_text"]
    obs_refs = list(dict.fromkeys(ctx.visible_observation_refs))
    raw_draft = ctx.args.get("task_draft")
    parsed_arg = extract_json(raw_draft) if isinstance(raw_draft, str) else raw_draft
    draft_dict = dict(parsed_arg) if isinstance(parsed_arg, dict) else {}
    draft_dict.setdefault("action", "CLEAR_OBLIGATIONS")
    return {
        "kind": "final",
        "answer": ctx.md or "正在检索待清除的活跃飞书提醒与日程…",
        "observation_refs": obs_refs,
        "task_interaction": draft_dict,
        "_pending_batch_cancel_request": draft_dict,
    }


def _build_card_propose_task_or_reminder(ctx: DualTrackNormalizeContext, handle: str) -> dict[str, Any]:
    from xcsoa_runtime.tessera.grammar_manifest import is_cancel_schedule_action

    extract_json = ctx.helpers["extract_json_object_from_text"]
    pending_ans = ctx.helpers["TASK_PROPOSAL_PENDING_CONFIRM_ANSWER"]
    obs_refs = list(dict.fromkeys(ctx.visible_observation_refs))
    raw_draft = ctx.args.get("task_draft")
    parsed_arg = extract_json(raw_draft) if isinstance(raw_draft, str) else raw_draft
    if isinstance(parsed_arg, dict) and parsed_arg:
        if is_cancel_schedule_action(parsed_arg.get("action")):
            return _build_card_propose_cancel_obligations(ctx, handle)
        tagged = dict(parsed_arg, _from_card_propose=True)
        return {"kind": "final", "answer": pending_ans, "observation_refs": obs_refs, "_inline_task_draft": tagged}
    if handle:
        resolved = ctx.registry.resolve(handle, expected_prefix="WM:", tool_name=ctx.tool_name)
        return {
            "kind": "final",
            "answer": pending_ans,
            "observation_refs": obs_refs,
            "task_proposal_memory": {"work_id": resolved["work_id"], "name": resolved["name"], "version": resolved["version"]},
        }
    md_draft = extract_json(ctx.md) if ctx.md else None
    if ctx.helpers["looks_like_task_interaction_draft"](md_draft):
        return {"kind": "final", "answer": pending_ans, "observation_refs": obs_refs, "_inline_task_draft": md_draft}
    raise TriageHandleError("TASK_DRAFT_OR_HANDLE_REQUIRED", tool_name=ctx.tool_name, detail="card.propose(card_kind='TASK_OR_REMINDER') 必须传入 task_draft 对象或已保存的 WM:* 短号牌。")


def _build_card_propose_archive_draft(ctx: DualTrackNormalizeContext, handle: str) -> dict[str, Any]:
    resolved = ctx.registry.resolve(handle, expected_prefix="WM:", tool_name=ctx.tool_name)
    return {
        "kind": "final",
        "answer": ctx.md or "已生成归档草案，请点击下方卡片确认：",
        "observation_refs": list(dict.fromkeys(ctx.visible_observation_refs)),
        "archive_proposal": {"work_id": resolved["work_id"], "name": resolved["name"], "version": resolved["version"]},
    }


def _build_card_propose_personal_preferences(ctx: DualTrackNormalizeContext, handle: str) -> dict[str, Any]:
    del handle
    raw_pf = ctx.args.get("preference_form") if isinstance(ctx.args.get("preference_form"), dict) else {}
    return {
        "kind": "final",
        "answer": ctx.md or "已为你打开个人记忆与交互偏好设置卡片（仅本人私聊生效），填写保存后将作为最高优先级锁定规则写入 MEMORY.md：",
        "observation_refs": list(dict.fromkeys(ctx.visible_observation_refs)),
        "_pending_preference_form_card": {"preference_form": dict(raw_pf), "intro_prompt": str(raw_pf.get("intro_prompt") or "")},
    }


CARD_PROPOSE_KIND_BUILDERS: dict[str, Callable[[DualTrackNormalizeContext, str], dict[str, Any]]] = {
    "CLARIFY_CHOICE": _build_card_propose_clarify_choice,
    "REDELIVER_FILE": _build_card_propose_redeliver_file,
    "TASK_OR_REMINDER": _build_card_propose_task_or_reminder,
    "CANCEL_OBLIGATIONS": _build_card_propose_cancel_obligations,
    "ARCHIVE_DRAFT": _build_card_propose_archive_draft,
    "PERSONAL_PREFERENCES_FORM": _build_card_propose_personal_preferences,
}


def _adapt_card_propose(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    ck = str(ctx.args.get("card_kind") or "").strip()
    builder = CARD_PROPOSE_KIND_BUILDERS.get(ck)
    if builder is None:
        raise TriageHandleError(f"UNKNOWN_CARD_KIND:{ck}", tool_name=ctx.tool_name, detail=f"不支持的卡片类型 {ck}。")
    handle = str(ctx.args.get("target_handle") or ctx.args.get("handle") or ctx.args.get("artifact_id") or "")
    return builder(ctx, handle)


def _resolve_mount_target_by_artifact_id(ctx: DualTrackNormalizeContext, aid_val: str) -> dict[str, Any]:
    if aid_val.startswith("IMG") and aid_val[3:].isdigit():
        raise TriageHandleError("IMAGE_NOT_MOUNTABLE_DOCUMENT", tool_name=ctx.tool_name, detail="图片附件已直接视觉传入上下文，无需调用 mount-native-document 挂载，请直接基于图片作答。")
    pref = _handle_prefix_of(aid_val)
    if pref == "ATT":
        resolved_att = ctx.registry.resolve(aid_val, expected_prefix="ATT", tool_name=ctx.tool_name)
        if resolved_att.get("media_kind") == "image":
            raise TriageHandleError("IMAGE_NOT_MOUNTABLE_DOCUMENT", tool_name=ctx.tool_name, detail="图片附件已直接视觉传入上下文，无需调用 mount-native-document 挂载，请直接基于图片作答。")
        return {"artifact_id": resolved_att["occurrence_ref"]}
    if pref == "ASSET":
        resolved_asset = ctx.registry.resolve(aid_val, expected_prefix="ASSET", tool_name=ctx.tool_name)
        return {"artifact_id": str(resolved_asset.get("occurrence_ref") or f"asset:{resolved_asset['asset_id']}@{resolved_asset.get('version', 1)}")}
    if pref == "MSG":
        resolved_msg = ctx.registry.resolve(aid_val, expected_prefix="MSG", tool_name=ctx.tool_name)
        return {"message_id": resolved_msg["message_ref"]}
    if pref is not None:
        raise TriageHandleError(f"HANDLE_PREFIX_MISMATCH:expected=('ATT','ASSET','MSG'),got={aid_val}", tool_name=ctx.tool_name, detail=f"mount-native-document 仅接受 ATT*/ASSET*/MSG* 或原件 artifact_id，收到 {aid_val}。")
    if aid_val.startswith("attachment:"):
        return {"artifact_id": aid_val}
    matches = [ent for ent in ctx.registry._by_handle.values() if isinstance(ent, dict) and ent.get("kind") == "ATTACHMENT_OCCURRENCE" and (ent.get("filename") == aid_val or ent.get("file_key") == aid_val)]
    if len(matches) == 1:
        if matches[0].get("media_kind") == "image":
            raise TriageHandleError("IMAGE_NOT_MOUNTABLE_DOCUMENT", tool_name=ctx.tool_name, detail="图片附件已直接视觉传入上下文，无需调用 mount-native-document 挂载。")
        return {"artifact_id": matches[0]["occurrence_ref"]}
    if len(matches) > 1:
        raise TriageHandleError("AMBIGUOUS_ATTACHMENT_FILENAME", tool_name=ctx.tool_name, detail=f"存在多份同名附件 {aid_val}，请明确指定 ATT1/ATT2 或先澄清版本。")
    if aid_val.startswith("file_"):
        raise TriageHandleError("UNREGISTERED_DOCUMENT_KEY", tool_name=ctx.tool_name, detail=f"未在本工单附件表登记文件键 {aid_val}，请改用已签发的 ATT* 短号牌或先用 context.search 检索原文。")
    return {"artifact_id": aid_val}


def _resolve_mount_target_by_message_id(ctx: DualTrackNormalizeContext, mid_val: str) -> dict[str, Any]:
    if mid_val.startswith("IMG") and mid_val[3:].isdigit():
        raise TriageHandleError("IMAGE_NOT_MOUNTABLE_DOCUMENT", tool_name=ctx.tool_name, detail="图片附件已直接视觉传入上下文，无需调用 mount-native-document 挂载。")
    pref = _handle_prefix_of(mid_val)
    if pref == "MSG":
        return {"message_id": ctx.registry.resolve(mid_val, expected_prefix="MSG", tool_name=ctx.tool_name)["message_ref"]}
    if pref == "ATT":
        resolved_att = ctx.registry.resolve(mid_val, expected_prefix="ATT", tool_name=ctx.tool_name)
        if resolved_att.get("media_kind") == "image":
            raise TriageHandleError("IMAGE_NOT_MOUNTABLE_DOCUMENT", tool_name=ctx.tool_name, detail="图片附件已直接视觉传入上下文，无需调用 mount-native-document 挂载。")
        return {"artifact_id": resolved_att["occurrence_ref"]}
    if pref is not None:
        raise TriageHandleError(f"HANDLE_PREFIX_MISMATCH:expected=('MSG','ATT'),got={mid_val}", tool_name=ctx.tool_name, detail=f"mount-native-document 的 message_id 仅接受 MSG*/ATT* 或原消息 ID，收到 {mid_val}。")
    file_matches = [ent for ent in ctx.registry._by_handle.values() if isinstance(ent, dict) and ent.get("kind") == "ATTACHMENT_OCCURRENCE" and (ent.get("file_key") == mid_val or ent.get("occurrence_ref") == mid_val)]
    if len(file_matches) == 1:
        if file_matches[0].get("media_kind") == "image":
            raise TriageHandleError("IMAGE_NOT_MOUNTABLE_DOCUMENT", tool_name=ctx.tool_name, detail="图片附件已直接视觉传入上下文，无需调用 mount-native-document 挂载。")
        return {"artifact_id": file_matches[0]["occurrence_ref"]}
    if mid_val.startswith("file_"):
        raise TriageHandleError("INVALID_MOUNT_MESSAGE_ID", tool_name=ctx.tool_name, detail=f"mount-native-document 的 message_id 不能传未登记的 file_key（{mid_val}），请改用 ATT*/MSG* 或先调用 context.search。")
    return {"message_id": mid_val}


def _resolve_batch_mount_artifact_ids(ctx: DualTrackNormalizeContext, raw_batch: list[Any]) -> dict[str, Any]:
    resolved_ids: list[str] = []
    for item in raw_batch[:4]:
        s = str(item or "").strip()
        if not s:
            continue
        one = _resolve_mount_target_by_artifact_id(ctx, s)
        aid = str(one.get("artifact_id") or "").strip()
        if aid and aid not in resolved_ids:
            resolved_ids.append(aid)
    return {"artifact_ids": resolved_ids} if resolved_ids else {}


def _adapt_mount_native_document(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    raw_batch = ctx.clean_args.get("artifact_ids")
    raw_aid = ctx.clean_args.get("artifact_id")
    raw_mid = ctx.clean_args.get("message_id")
    mount_args: dict[str, Any] = {}
    if isinstance(raw_batch, list) and raw_batch:
        mount_args = _resolve_batch_mount_artifact_ids(ctx, raw_batch)
    if not mount_args and isinstance(raw_aid, str) and raw_aid.strip():
        mount_args = _resolve_mount_target_by_artifact_id(ctx, raw_aid.strip())
    if not mount_args and isinstance(raw_mid, str) and raw_mid.strip():
        mount_args = _resolve_mount_target_by_message_id(ctx, raw_mid.strip())
    prefetch = ctx.clean_args.get("prefetch_chunks")
    if isinstance(prefetch, list):
        mount_args["prefetch_chunks"] = [str(c).strip().upper() for c in prefetch if str(c).strip()][:6]
    return {"kind": "read", "tool_ref": ctx.tool_name, "arguments": mount_args, "next_call": ctx.next_call}


def _normalize_pdf_locator(op: str, loc_dict: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    pdf_page_ops = {
        "read": ("region", "char_limit"),
        "objects": ("limit",),
        "render": ("region", "pixels_per_unit"),
        "glyphs": ("start", "limit"),
        "corroborate": ("region", "pixels_per_unit"),
    }
    if op in pdf_page_ops:
        try:
            page_i = max(1, int(loc_dict.get("page", 1)))
        except (TypeError, ValueError):
            page_i = 1
        allowed = set(pdf_page_ops[op])
        cleaned: dict[str, Any] = {"page": page_i}
        for k, v in loc_dict.items():
            if k in allowed and v is not None:
                cleaned[k] = v
        return op, cleaned
    if op in ("find", "find_blocks"):
        q_pdf = str(loc_dict.get("query") or "").strip()
        if not q_pdf:
            return "read", {"page": 1}
        cleaned = {k: v for k, v in loc_dict.items() if k in ("query", "start", "page_limit") and v is not None}
        cleaned["query"] = q_pdf
        return op, cleaned
    return "read", {"page": 1}


def _normalize_text_read_locator(loc_dict: dict[str, Any], known_line_count: Any) -> dict[str, Any]:
    if not loc_dict:
        return {"line": 1, "count": 40}
    try:
        line_i = max(1, int(loc_dict.get("line", 1)))
    except (TypeError, ValueError):
        line_i = 1
    try:
        cnt_i = min(max(1, int(loc_dict.get("count", 40))), 40)
    except (TypeError, ValueError):
        cnt_i = 40
    if isinstance(known_line_count, int) and known_line_count >= 1:
        if line_i > known_line_count:
            line_i = max(1, known_line_count - min(cnt_i, known_line_count) + 1)
        cnt_i = min(cnt_i, max(1, known_line_count - line_i + 1))
    return {"line": line_i, "count": cnt_i}


def _resolve_coarse_chunk_span(op: str, fname: str, loc_dict: dict[str, Any], coarse_chunks: list[Any], req_chunk_id: str):
    matched = None
    if req_chunk_id and coarse_chunks:
        norm_cid = f"C{req_chunk_id}" if req_chunk_id.isdigit() else req_chunk_id.upper()
        matched = next((c for c in coarse_chunks if isinstance(c, dict) and str(c.get("chunk_id") or "").upper() == norm_cid), None)
    if matched is not None:
        return "source_span", {"byte_from": int(matched["byte_from"]), "byte_to_exclusive": int(matched["byte_to_exclusive"]), "span_sha256": str(matched["span_sha256"])}
    auto_c0 = (
        coarse_chunks
        and fname.endswith((".md", ".txt", ".py", ".csv", ".json"))
        and op in ("read", "source_span")
        and (
            (op == "read" and not loc_dict)
            or (op == "read" and len(coarse_chunks) == 1 and int(loc_dict.get("line", 1) or 1) == 1)
            or (op == "source_span" and not {"byte_from", "byte_to_exclusive", "span_sha256"} <= set(loc_dict))
        )
    )
    if auto_c0:
        c0 = coarse_chunks[0]
        return "source_span", {"byte_from": int(c0["byte_from"]), "byte_to_exclusive": int(c0["byte_to_exclusive"]), "span_sha256": str(c0["span_sha256"])}
    if op == "source_span" and fname.endswith((".md", ".txt")) and any(k in loc_dict for k in ("line", "count")):
        return "read", loc_dict
    return op, loc_dict


_OOXML_SUFFIXES = (".docx", ".pptx", ".xlsx")


def _has_byte_span_coords(chunk: Any) -> bool:
    return isinstance(chunk, dict) and {"byte_from", "byte_to_exclusive", "span_sha256"} <= set(chunk)


def _normalize_ooxml_read_request(
    op: str, fname: str, loc_dict: dict[str, Any], req_chunk_ids: Any, req_chunk_id: str,
) -> tuple[str, dict[str, Any]] | None:
    if not fname.endswith(_OOXML_SUFFIXES):
        return None
    if isinstance(req_chunk_ids, list) and req_chunk_ids:
        return "read", {"chunk_ids": [str(c).strip().upper() for c in req_chunk_ids if str(c).strip()][:8]}
    if req_chunk_id:
        return "read", {"chunk_id": req_chunk_id.strip().upper()}
    if op == "source_span" and not _has_byte_span_coords(loc_dict):
        return "read", loc_dict
    return op, loc_dict


def _finalize_single_doc_locator(
    op: str, fname: str, loc_dict: dict[str, Any], coarse_chunks: list[Any], req_chunk_id: str, line_count: Any,
) -> tuple[str, dict[str, Any]]:
    clean_loc = {k: v for k, v in loc_dict.items() if k != "chunk_id"}
    byte_chunks = [c for c in coarse_chunks if _has_byte_span_coords(c)]
    op, clean_loc = _resolve_coarse_chunk_span(op, fname, clean_loc, byte_chunks, req_chunk_id)
    if op == "preview":
        return op, {}
    if fname.endswith(".pdf"):
        return _normalize_pdf_locator(op, clean_loc)
    if op == "read" and fname.endswith((".md", ".txt")):
        return op, _normalize_text_read_locator(clean_loc, line_count)
    return op, clean_loc


def _finalize_native_doc_locator(
    op: str, fname: str, loc_dict: dict[str, Any], coarse_chunks: list[Any], clean_args: dict[str, Any], line_count: Any,
) -> tuple[str, dict[str, Any]]:
    req_chunk_ids = clean_args.pop("chunk_ids", None) or loc_dict.get("chunk_ids")
    req_pages = clean_args.pop("pages", None) or loc_dict.get("pages")
    req_chunk_id = str(clean_args.pop("chunk_id", None) or loc_dict.get("chunk_id") or "").strip()
    ooxml_norm = _normalize_ooxml_read_request(op, fname, loc_dict, req_chunk_ids, req_chunk_id)
    if ooxml_norm is not None:
        return ooxml_norm
    if isinstance(req_chunk_ids, list) and req_chunk_ids:
        return "source_span", {"chunk_ids": [str(c).strip().upper() for c in req_chunk_ids if str(c).strip()][:8]}
    if isinstance(req_pages, list) and req_pages:
        return "read", {"pages": [max(1, int(p)) for p in req_pages[:6]]}
    return _finalize_single_doc_locator(op, fname, loc_dict, coarse_chunks, req_chunk_id, line_count)


def _redirect_archive_or_ooxml_search(
    ctx: DualTrackNormalizeContext,
    raw_aid: str,
    q_val: str,
    target_fname: str,
    mounted_map: dict[str, Any] | None,
    known_occ: dict[Any, Any],
):
    if not target_fname.endswith((".zip", *_OOXML_SUFFIXES)):
        return None
    m_ent = mounted_map.get(raw_aid) if mounted_map else None
    if m_ent and ctx.helpers["is_sha256_hex"](m_ent.get("sha256")):
        return {
            "kind": "read",
            "tool_ref": "read-native-document",
            "arguments": {"artifact_id": raw_aid, "edition": m_ent["sha256"], "operation": "find", "arguments": json.dumps({"query": q_val}, ensure_ascii=False)},
            "next_call": ctx.next_call,
        }
    if raw_aid in known_occ:
        return {"kind": "read", "tool_ref": "mount-native-document", "arguments": {"artifact_id": raw_aid}, "next_call": ctx.next_call}
    return None


def _adapt_read_native_document(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    valid_ops = ctx.helpers["VALID_NATIVE_DOC_OPERATIONS"]
    is_sha = ctx.helpers["is_sha256_hex"]
    raw_aid = str(ctx.clean_args.get("artifact_id") or "").strip()
    if not raw_aid:
        raise TriageHandleError("MISSING_DOCUMENT_ARTIFACT_ID", tool_name=ctx.tool_name, detail="read-native-document 缺少 artifact_id。")
    pref = _handle_prefix_of(raw_aid)
    if pref == "ATT":
        resolved_att = ctx.registry.resolve(raw_aid, expected_prefix="ATT", tool_name=ctx.tool_name)
        if resolved_att.get("media_kind") == "image":
            raise TriageHandleError("IMAGE_NOT_MOUNTABLE_DOCUMENT", tool_name=ctx.tool_name, detail="图片附件已直接视觉传入上下文，无需调用 read-native-document。")
        raw_aid = resolved_att["occurrence_ref"]
    if pref == "ASSET":
        resolved_asset = ctx.registry.resolve(raw_aid, expected_prefix="ASSET", tool_name=ctx.tool_name)
        raw_aid = str(resolved_asset.get("occurrence_ref") or f"asset:{resolved_asset['asset_id']}@{resolved_asset.get('version', 1)}")
    if pref is not None and pref not in ("ATT", "ASSET"):
        raise TriageHandleError(f"HANDLE_PREFIX_MISMATCH:expected=('ATT','ASSET'),got={raw_aid}", tool_name=ctx.tool_name, detail=f"read-native-document 仅接受已挂载原件 artifact_id 或 ATT*/ASSET*，收到 {raw_aid}。")

    mounted_map = ctx.mounted_documents if isinstance(ctx.mounted_documents, dict) else None
    if mounted_map is not None and raw_aid not in mounted_map:
        known_occ = {ent.get("occurrence_ref"): ent for ent in ctx.registry._by_handle.values() if isinstance(ent, dict) and ent.get("kind") == "ATTACHMENT_OCCURRENCE" and ent.get("media_kind", "file") != "image"}
        if raw_aid in known_occ:
            return {"kind": "read", "tool_ref": "mount-native-document", "arguments": {"artifact_id": raw_aid}, "next_call": ctx.next_call}
        raise TriageHandleError("UNMOUNTED_DOCUMENT_REF", tool_name=ctx.tool_name, detail=f"原件 {raw_aid} 尚未通过 mount-native-document 挂载，请先调用 mount-native-document。")

    op = str(ctx.clean_args.get("operation") or "preview").strip()
    if op not in valid_ops:
        raise TriageHandleError(f"INVALID_DOCUMENT_OPERATION:{op}", tool_name=ctx.tool_name, detail=f"read-native-document 不支持 operation={op}；请使用 preview/read/find。")
    edition = str(ctx.clean_args.get("edition") or "").strip()
    mounted_meta = mounted_map.get(raw_aid) if mounted_map is not None else None
    if mounted_meta is not None:
        mounted_sha = str(mounted_meta.get("sha256") or "")
        if mounted_sha and (not is_sha(edition) or edition != mounted_sha):
            edition = mounted_sha
    if not edition:
        raise TriageHandleError("MISSING_DOCUMENT_EDITION", tool_name=ctx.tool_name, detail="read-native-document 缺少 64 位 sha256 edition。")

    raw_loc = ctx.clean_args.get("arguments")
    loc_dict: dict[str, Any] = dict(raw_loc) if isinstance(raw_loc, dict) else {}
    if isinstance(raw_loc, str) and raw_loc.strip():
        try:
            parsed = json.loads(raw_loc)
            loc_dict = parsed if isinstance(parsed, dict) else {}
        except ValueError:
            loc_dict = {}

    fname = str((mounted_meta or {}).get("filename") or "").lower()
    coarse_prof = (mounted_meta or {}).get("coarse_profile") if isinstance(mounted_meta, dict) else None
    coarse_chunks = list(coarse_prof.get("chunks") or ()) if isinstance(coarse_prof, dict) else []
    op, loc_dict = _finalize_native_doc_locator(
        op, fname, loc_dict, coarse_chunks, ctx.clean_args, (mounted_meta or {}).get("line_count"),
    )

    return {
        "kind": "read",
        "tool_ref": ctx.tool_name,
        "arguments": {"artifact_id": raw_aid, "edition": edition, "operation": op, "arguments": json.dumps(loc_dict, ensure_ascii=False)},
        "next_call": ctx.next_call,
    }


def _fallback_text_search_to_chunk_read(ctx: DualTrackNormalizeContext, raw_aid: str, q_val: str, mounted_entry: dict[str, Any] | None, known_occ: dict[Any, Any]):
    is_sha = ctx.helpers["is_sha256_hex"]
    if mounted_entry and is_sha(mounted_entry.get("sha256")):
        m_coarse = mounted_entry.get("coarse_profile") if isinstance(mounted_entry, dict) else None
        m_chunks = [c for c in ((m_coarse.get("chunks") if isinstance(m_coarse, dict) else None) or ()) if isinstance(c, dict)]
        if m_chunks:
            q_tokens = [t for t in re.split(r"\s+", q_val.lower()) if t]
            best_chunk = max(
                m_chunks,
                key=lambda ch: sum(1 for tok in q_tokens if tok in (str(ch.get("title") or "") + " " + " ".join(str(a) for a in (ch.get("high_density_anchors") or ()))).lower()),
            )
            span_args = {"byte_from": int(best_chunk["byte_from"]), "byte_to_exclusive": int(best_chunk["byte_to_exclusive"]), "span_sha256": str(best_chunk["span_sha256"])}
            return {"kind": "read", "tool_ref": "read-native-document", "arguments": {"artifact_id": raw_aid, "edition": mounted_entry["sha256"], "operation": "source_span", "arguments": json.dumps(span_args, ensure_ascii=False)}, "next_call": ctx.next_call}
        return {"kind": "read", "tool_ref": "read-native-document", "arguments": {"artifact_id": raw_aid, "edition": mounted_entry["sha256"], "operation": "read", "arguments": json.dumps({"line": 1, "count": 40}, ensure_ascii=False)}, "next_call": ctx.next_call}
    if raw_aid in known_occ:
        return {"kind": "read", "tool_ref": "mount-native-document", "arguments": {"artifact_id": raw_aid}, "next_call": ctx.next_call}
    return None


def _adapt_search_native_documents(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    q_val = str(ctx.clean_args.get("query") or "").strip()
    if not q_val:
        raise TriageHandleError("EMPTY_DOCUMENT_SEARCH_QUERY", tool_name=ctx.tool_name, detail="search-native-documents 缺少 query 关键词。")
    raw_aid = str(ctx.clean_args.get("artifact_id") or "").strip()
    if raw_aid:
        pref = _handle_prefix_of(raw_aid)
        if pref == "ATT":
            resolved_att = ctx.registry.resolve(raw_aid, expected_prefix="ATT", tool_name=ctx.tool_name)
            if resolved_att.get("media_kind") == "image":
                raise TriageHandleError("IMAGE_NOT_MOUNTABLE_DOCUMENT", tool_name=ctx.tool_name, detail="图片附件已直接视觉传入上下文，不支持 search-native-documents。")
            raw_aid = resolved_att["occurrence_ref"]
        elif pref is not None:
            raise TriageHandleError(f"HANDLE_PREFIX_MISMATCH:expected=('ATT',),got={raw_aid}", tool_name=ctx.tool_name, detail=f"search-native-documents 仅接受已挂载 PDF artifact_id 或 ATT*，收到 {raw_aid}。")
    mounted_map = ctx.mounted_documents if isinstance(ctx.mounted_documents, dict) else None
    known_occ = {ent.get("occurrence_ref"): ent for ent in ctx.registry._by_handle.values() if isinstance(ent, dict) and ent.get("kind") == "ATTACHMENT_OCCURRENCE"}
    target_meta = (mounted_map.get(raw_aid) if (mounted_map and raw_aid) else None) or (known_occ.get(raw_aid) if raw_aid else None)
    target_fname = str((target_meta or {}).get("filename") or "").lower()
    if raw_aid and target_fname and not target_fname.endswith(".pdf"):
        if target_fname.endswith((".md", ".txt")):
            redirected = _fallback_text_search_to_chunk_read(ctx, raw_aid, q_val, mounted_map.get(raw_aid) if mounted_map else None, known_occ)
            if redirected is not None:
                return redirected
        redirected_doc = _redirect_archive_or_ooxml_search(ctx, raw_aid, q_val, target_fname, mounted_map, known_occ)
        if redirected_doc is not None:
            return redirected_doc
        raise TriageHandleError("SEARCH_REQUIRES_PDF", tool_name=ctx.tool_name, detail=f"search-native-documents 仅支持 PDF 或 ZIP 归档（当前文件为 {(target_meta or {}).get('filename')}），请改用 read-native-document 读取原文。")
    search_args: dict[str, Any] = {"query": q_val}
    if raw_aid:
        search_args["artifact_id"] = raw_aid
    if isinstance(ctx.clean_args.get("page"), int) and ctx.clean_args["page"] >= 1:
        search_args["page"] = ctx.clean_args["page"]
    return {"kind": "read", "tool_ref": ctx.tool_name, "arguments": search_args, "next_call": ctx.next_call}


def _adapt_search_file_knowledge(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    q_kb = str(ctx.clean_args.get("query") or "").strip()
    if not q_kb:
        raise TriageHandleError("EMPTY_SEARCH_QUERY", tool_name=ctx.tool_name, detail="search-file-knowledge 必须提供非空 query 关键词。")
    if ctx.available_tool_refs is not None and "search-file-knowledge" not in ctx.available_tool_refs:
        return {
            "kind": "read",
            "tool_ref": "find-work-archive",
            "arguments": {"query": q_kb, "scope": "ATTACHMENTS", "expand_all": True, "knowledge_fallback_notice": "[知识库当前无已授权版本，已自动回退检索共享资产与历史文件目录]"},
            "next_call": ctx.next_call,
        }
    return {"kind": "read", "tool_ref": ctx.tool_name, "arguments": {"query": q_kb}, "next_call": ctx.next_call}


def _adapt_export_controlled_document(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    out_args = dict(ctx.clean_args)
    if out_args.get("memory_handle"):
        resolved = ctx.registry.resolve(out_args["memory_handle"], expected_prefix="WM:", tool_name=ctx.tool_name)
        out_args["memory_name"] = resolved["name"]
        out_args["memory_version"] = resolved["version"]
        out_args.pop("memory_handle", None)
    return {"kind": "read", "tool_ref": ctx.tool_name, "arguments": out_args, "next_call": ctx.next_call}


def _adapt_read_public_web_snapshot(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    out_args = dict(ctx.clean_args)
    if isinstance(out_args.get("handle"), str):
        out_args["handle"] = out_args["handle"].strip()
    if not out_args.get("handle"):
        raise TriageHandleError("MISSING_WEB_SNAPSHOT_HANDLE", tool_name=ctx.tool_name, detail="read-public-knowledge-snapshot 缺少有效 WEB* handle，请指定已检索返回的快照号牌。")
    if "section" in out_args:
        raw_sec = out_args.get("section")
        if raw_sec is None or (isinstance(raw_sec, str) and not raw_sec.strip()):
            out_args.pop("section", None)
        elif isinstance(raw_sec, str):
            try:
                out_args["section"] = int(raw_sec.strip())
            except ValueError:
                raise TriageHandleError(f"INVALID_WEB_SNAPSHOT_SECTION:{raw_sec}", tool_name=ctx.tool_name, detail=f"read-public-knowledge-snapshot 的 section 必须为正整数，收到 {raw_sec}。") from None
        elif isinstance(raw_sec, float) and raw_sec.is_integer():
            out_args["section"] = int(raw_sec)
        elif isinstance(raw_sec, bool) or not isinstance(raw_sec, int):
            raise TriageHandleError(f"INVALID_WEB_SNAPSHOT_SECTION:{raw_sec}", tool_name=ctx.tool_name, detail=f"read-public-knowledge-snapshot 的 section 必须为正整数，收到 {raw_sec}。")
    return {"kind": "read", "tool_ref": ctx.tool_name, "arguments": out_args, "next_call": ctx.next_call}


def _adapt_query_public_web_commons(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    out_args = dict(ctx.clean_args)
    if "sources" in out_args:
        coerced = ctx.helpers["coerce_str_list"](out_args.get("sources"))[:4]
        if coerced:
            out_args["sources"] = coerced
        else:
            out_args.pop("sources", None)
    if "mode" in out_args:
        raw_mode = out_args.get("mode")
        if isinstance(raw_mode, str):
            m_up = raw_mode.strip().upper()
            if m_up in ("QUICK", "DEEP"):
                out_args["mode"] = m_up
            elif not m_up:
                out_args.pop("mode", None)
        elif raw_mode is None:
            out_args.pop("mode", None)
    return {"kind": "read", "tool_ref": ctx.tool_name, "arguments": out_args, "next_call": ctx.next_call}


def _adapt_skill_load(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    sref = str(ctx.clean_args.get("skill_ref") or ctx.clean_args.get("slug") or "").strip()
    if not sref:
        raise TriageHandleError("MISSING_SKILL_REF", tool_name=ctx.tool_name, detail="skill.load 必须指定 skill_ref（SKL* 或 skill_slug）。")
    out_args = dict(ctx.clean_args, skill_ref=sref, level=str(ctx.clean_args.get("level") or "L1").upper())
    if _handle_prefix_of(sref) == "SKL":
        resolved = ctx.registry.resolve(sref, expected_prefix="SKL", tool_name=ctx.tool_name)
        out_args["skill_ref"] = resolved["slug"]
    return {"kind": "read", "tool_ref": "skill.load", "arguments": out_args, "next_call": ctx.next_call}


def _adapt_skill_create(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    slug = str(ctx.clean_args.get("skill_slug") or "").strip()
    if not slug:
        raise TriageHandleError("MISSING_SKILL_SLUG", tool_name=ctx.tool_name, detail="skill.create 必须提供非空 skill_slug。")
    out_args = dict(ctx.clean_args, skill_slug=slug)
    return {"kind": "read", "tool_ref": "skill.create", "arguments": out_args, "next_call": ctx.next_call}


def _adapt_important_mark(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    handle = str(ctx.clean_args.get("target_message_handle") or "").strip()
    if not handle:
        raise TriageHandleError("MISSING_TARGET_MESSAGE_HANDLE", tool_name=ctx.tool_name, detail="important.mark 必须提供 MSG* 或 ATT* 短号牌。")
    resolved = ctx.registry.resolve(handle, expected_prefix=("MSG", "ATT"), tool_name=ctx.tool_name)
    out_args = dict(ctx.clean_args, target_message_handle=handle, resolved_target=resolved)
    return {"kind": "read", "tool_ref": "important.mark", "arguments": out_args, "next_call": ctx.next_call}


def _adapt_checkin_register_topic(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    scope = str(ctx.clean_args.get("subject_scope") or "").strip()
    if not scope:
        raise TriageHandleError("MISSING_SUBJECT_SCOPE", tool_name=ctx.tool_name, detail="checkin.register_topic 必须提供 subject_scope。")
    return {"kind": "read", "tool_ref": "checkin.register_topic", "arguments": dict(ctx.clean_args, subject_scope=scope), "next_call": ctx.next_call}


def _adapt_memory_patch(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    op = str(ctx.clean_args.get("op") or "READ").strip().upper()
    if op not in ("READ", "ADD", "REPLACE", "DELETE"):
        raise TriageHandleError("INVALID_MEMORY_PATCH_OP", tool_name=ctx.tool_name, detail="memory.patch 的 op 必须为 READ/ADD/REPLACE/DELETE。")
    return {"kind": "read", "tool_ref": "memory.patch", "arguments": dict(ctx.clean_args, op=op), "next_call": ctx.next_call}


def _adapt_style_patch(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    op = str(ctx.clean_args.get("op") or "READ").strip().upper()
    if op not in ("READ", "ADD", "REPLACE", "DELETE"):
        raise TriageHandleError("INVALID_STYLE_PATCH_OP", tool_name=ctx.tool_name, detail="style.patch 的 op 必须为 READ/ADD/REPLACE/DELETE。")
    return {"kind": "read", "tool_ref": "style.patch", "arguments": dict(ctx.clean_args, op=op), "next_call": ctx.next_call}


def _adapt_report_generate(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    persp = str(ctx.clean_args.get("perspective") or "AUTO").strip().upper()
    cad = str(ctx.clean_args.get("cadence") or "AUTO").strip().upper()
    if persp not in ("AUTO", "MEMBER_PERSONAL_GROWTH"):
        raise TriageHandleError("INVALID_REPORT_PERSPECTIVE", tool_name=ctx.tool_name, detail="report.generate 的 perspective 必须为 AUTO/MEMBER_PERSONAL_GROWTH/MEMBER_PERSONAL_GROWTH/MEMBER_PERSONAL_GROWTH。")
    if cad not in ("AUTO", "DAILY", "WEEKLY"):
        raise TriageHandleError("INVALID_REPORT_CADENCE", tool_name=ctx.tool_name, detail="report.generate 的 cadence 必须为 AUTO/DAILY/WEEKLY。")
    out_args: dict[str, Any] = {"perspective": persp, "cadence": cad}
    if str(ctx.clean_args.get("target_member") or "").strip():
        out_args["target_member"] = str(ctx.clean_args["target_member"]).strip()
    return {"kind": "read", "tool_ref": "report.generate", "arguments": out_args, "next_call": ctx.next_call}


def _adapt_mcp_call(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    plugin_id = str(ctx.clean_args.get("plugin_id") or "").strip()
    tool_name = str(ctx.clean_args.get("tool_name") or "").strip()
    if not plugin_id or not tool_name:
        raise TriageHandleError("MISSING_MCP_TARGET", tool_name=ctx.tool_name, detail="mcp.call 必须提供 plugin_id 与 tool_name。")
    raw_args = ctx.clean_args.get("arguments")
    tool_args = dict(raw_args) if isinstance(raw_args, dict) else {}
    return {
        "kind": "read",
        "tool_ref": "mcp.call",
        "arguments": {"plugin_id": plugin_id, "tool_name": tool_name, "arguments": tool_args},
        "next_call": ctx.next_call,
    }


def _adapt_mcp_read_chunk(ctx: DualTrackNormalizeContext) -> dict[str, Any]:
    handle = str(ctx.clean_args.get("handle") or "").strip()
    chunk = str(ctx.clean_args.get("chunk") or "C1").strip().upper()
    if not handle:
        raise TriageHandleError("MISSING_MCP_HANDLE", tool_name=ctx.tool_name, detail="mcp.read_chunk 必须提供 MCP* 短号牌。")
    ctx.registry.resolve(handle, expected_prefix="MCP", tool_name=ctx.tool_name)
    return {
        "kind": "read",
        "tool_ref": "mcp.read_chunk",
        "arguments": {"handle": handle, "chunk": chunk},
        "next_call": ctx.next_call,
    }


BUILTIN_DUAL_TRACK_ADAPTERS: dict[str, DualTrackAdapterSpec] = {
    spec.tool_ref: spec
    for spec in (
        DualTrackAdapterSpec("context.search", "DESK_CONTROL", _adapt_context_search, supports_deep_escalation=True, skip_registry_membership_check=True),
        DualTrackAdapterSpec("clock.reveal_timeline", "DESK_CONTROL", _adapt_clock_reveal_timeline, skip_registry_membership_check=True),
        DualTrackAdapterSpec("subtasks.split", "DESK_CONTROL", _adapt_subtasks_split, skip_registry_membership_check=True),
        DualTrackAdapterSpec("plan.map", "DESK_CONTROL", _adapt_plan_map, supports_deep_escalation=True, supports_plan_replace=True, skip_registry_membership_check=True),
        DualTrackAdapterSpec("feishu.react", "DESK_CONTROL", _adapt_feishu_react, skip_registry_membership_check=True),
        DualTrackAdapterSpec("toolbox.unlock", "DESK_CONTROL", _adapt_toolbox_unlock, supports_deep_escalation=True, skip_registry_membership_check=True),
        DualTrackAdapterSpec("memory.save", "DESK_CONTROL", _adapt_memory_save, supports_deep_escalation=True, skip_registry_membership_check=True),
        DualTrackAdapterSpec("card.propose", "DESK_CONTROL", _adapt_card_propose, skip_registry_membership_check=True),
        DualTrackAdapterSpec("skill.load", "L4_SKILL", _adapt_skill_load, skip_registry_membership_check=True),
        DualTrackAdapterSpec("skill.create", "L4_SKILL", _adapt_skill_create, skip_registry_membership_check=True),
        DualTrackAdapterSpec("important.mark", "STATE_TRIGGERS", _adapt_important_mark, skip_registry_membership_check=True),
        DualTrackAdapterSpec("checkin.register_topic", "STATE_TRIGGERS", _adapt_checkin_register_topic, skip_registry_membership_check=True),
        DualTrackAdapterSpec("memory.patch", "PERSONAL_MEMORY", _adapt_memory_patch, skip_registry_membership_check=True),
        DualTrackAdapterSpec("style.patch", "PERSONAL_MEMORY", _adapt_style_patch, skip_registry_membership_check=True),
        DualTrackAdapterSpec("report.generate", "STATE_TRIGGERS", _adapt_report_generate, skip_registry_membership_check=True),
        DualTrackAdapterSpec("mount-native-document", "DOMAIN_READ", _adapt_mount_native_document, skip_registry_membership_check=False),
        DualTrackAdapterSpec("read-native-document", "DOMAIN_READ", _adapt_read_native_document, skip_registry_membership_check=False),
        DualTrackAdapterSpec("search-native-documents", "DOMAIN_READ", _adapt_search_native_documents, skip_registry_membership_check=False),
        DualTrackAdapterSpec("search-file-knowledge", "DOMAIN_READ", _adapt_search_file_knowledge, skip_registry_membership_check=True),
        DualTrackAdapterSpec("export-controlled-document", "DOMAIN_READ", _adapt_export_controlled_document, skip_registry_membership_check=False),
        DualTrackAdapterSpec("read-public-knowledge-snapshot", "PUBLIC_WEB", _adapt_read_public_web_snapshot, skip_registry_membership_check=False),
        DualTrackAdapterSpec("public_web.read_snapshot", "PUBLIC_WEB", _adapt_read_public_web_snapshot, skip_registry_membership_check=False),
        DualTrackAdapterSpec("query-public-knowledge-commons", "PUBLIC_WEB", _adapt_query_public_web_commons, skip_registry_membership_check=False),
        DualTrackAdapterSpec("public_web.query_commons", "PUBLIC_WEB", _adapt_query_public_web_commons, skip_registry_membership_check=False),
        DualTrackAdapterSpec("mcp.call", "EXTERNAL_MCP", _adapt_mcp_call, skip_registry_membership_check=False),
        DualTrackAdapterSpec("mcp.read_chunk", "EXTERNAL_MCP", _adapt_mcp_read_chunk, skip_registry_membership_check=False),
    )
}


_WEB_TAINT_BLOCKED_DRAWERS = frozenset({"OFFICE_EXPORT", "PYTHON_SANDBOX"})


def _resolve_drawer_for_tool_ref(ctx: DualTrackNormalizeContext, target_ref: str) -> str | None:
    drawer_map = ctx.helpers.get("DRAWER_MAP") if isinstance(ctx.helpers, dict) else None
    if not isinstance(drawer_map, dict):
        return None
    for drawer, refs in drawer_map.items():
        if target_ref in refs:
            return str(drawer)
    return None


def _is_work_web_tainted_guard(work: Any) -> bool:
    return isinstance(work, dict) and bool(work.get("_public_web_tainted") or work.get("web_tainted") or work.get("_web_tainted") or work.get("_external_mcp_tainted"))


def _is_drawer_or_tool_explicitly_denied(work: Any, target_ref: str, drawer: str) -> bool:
    if not isinstance(work, dict):
        return False
    denied = work.get("_denied_drawers")
    if isinstance(denied, (set, list, tuple)) and drawer in denied:
        return True
    auth_refs = work.get("_session_authorized_tool_refs")
    return isinstance(auth_refs, (set, list, tuple)) and target_ref not in auth_refs


def _validate_doc_reader_passthrough(ctx: DualTrackNormalizeContext, result: dict[str, Any], target_ref: str) -> bool:
    if target_ref not in ("mount-native-document", "read-native-document"):
        return not _is_drawer_or_tool_explicitly_denied(ctx.work, target_ref, "DOC_READER")
    args = result.get("arguments") if isinstance(result.get("arguments"), dict) else {}
    aids = [str(x).strip() for x in (args.get("artifact_ids") or ()) if str(x).strip()]
    if not aids and str(args.get("artifact_id") or "").strip():
        aids = [str(args["artifact_id"]).strip()]
    if not aids:
        return False
    known = {
        str(ent.get("occurrence_ref") or f"asset:{ent.get('asset_id')}@{ent.get('version', 1)}")
        for ent in ctx.registry._by_handle.values()
        if isinstance(ent, dict) and str(ent.get("media_kind") or "file").lower() != "image"
    }
    return all(a in known for a in aids)


def _validate_general_drawer_passthrough(ctx: DualTrackNormalizeContext, result: dict[str, Any], target_ref: str) -> bool:
    del result
    drawer = _resolve_drawer_for_tool_ref(ctx, target_ref) or ""
    return not _is_drawer_or_tool_explicitly_denied(ctx.work, target_ref, drawer)


_DRAWER_PASSTHROUGH_VALIDATORS: dict[str, Callable[[DualTrackNormalizeContext, dict[str, Any], str], bool]] = {
    "DOC_READER": _validate_doc_reader_passthrough,
    "KNOWLEDGE_BASE": _validate_general_drawer_passthrough,
    "STUDIO_DASHBOARD": _validate_general_drawer_passthrough,
    "OFFICE_EXPORT": _validate_general_drawer_passthrough,
    "PYTHON_SANDBOX": _validate_general_drawer_passthrough,
    "TUTOR": _validate_general_drawer_passthrough,
}


def _commit_auto_unlocked_drawer(ctx: DualTrackNormalizeContext, drawer: str) -> None:
    if hasattr(ctx.registry, "_auto_unlocked_drawers") and drawer not in ctx.registry._auto_unlocked_drawers:
        ctx.registry._auto_unlocked_drawers.append(drawer)
    if isinstance(ctx.work, dict):
        drawer_map = ctx.helpers.get("DRAWER_MAP") or {}
        existing = set(ctx.work.get("_unlocked_drawers") or ()) | {drawer}
        ctx.work["_unlocked_drawers"] = [d for d in drawer_map if d in existing]
        _record_triage_optimization(ctx.work, f"ZERO_STEP_AUTO_UNLOCK:{drawer}")


def _allow_authorized_drawer_auto_unlock_passthrough(ctx: DualTrackNormalizeContext, result: dict[str, Any], target_ref: str) -> bool:
    """Table-driven zero-step drawer passthrough across all DRAWER_MAP tools (`elif == 0, if <= 6`)."""
    drawer = _resolve_drawer_for_tool_ref(ctx, target_ref)
    if not drawer:
        return False
    if drawer in _WEB_TAINT_BLOCKED_DRAWERS and _is_work_web_tainted_guard(ctx.work):
        return False
    validator = _DRAWER_PASSTHROUGH_VALIDATORS.get(drawer)
    matched = bool(validator(ctx, result, target_ref)) if callable(validator) else False
    if matched:
        _commit_auto_unlocked_drawer(ctx, drawer)
    return matched


_allow_doc_reader_auto_unlock_passthrough = _allow_authorized_drawer_auto_unlock_passthrough


def _verify_or_auto_unlock_tool_ref(ctx: DualTrackNormalizeContext, result: dict[str, Any], target_ref: str, *, skip_check: bool) -> None:
    if skip_check:
        return
    if ctx.available_tool_refs is not None and target_ref not in ctx.available_tool_refs:
        if not _allow_authorized_drawer_auto_unlock_passthrough(ctx, result, target_ref):
            raise TriageHandleError(
                "UNREGISTERED_TOOL_REF",
                tool_name=target_ref,
                detail=f"工具 {target_ref} 未在当前已授权工具目录注册，禁止调度；请改用桌面已注册工具或基于已有证据作答。",
            )
        return
    drawer = _resolve_drawer_for_tool_ref(ctx, target_ref)
    if drawer and isinstance(ctx.work, dict) and drawer not in (ctx.work.get("_unlocked_drawers") or ()):
        _commit_auto_unlocked_drawer(ctx, drawer)


def _enforce_external_mcp_taint_fence(ctx: DualTrackNormalizeContext) -> None:
    if not isinstance(ctx.work, dict) or not ctx.work.get("_external_mcp_tainted"):
        return
    from xcsoa_runtime.mcp.conformance_contract import check_mcp_taint_and_exfil_fence

    verdict = check_mcp_taint_and_exfil_fence(
        work_id=str(ctx.work.get("id") or ""),
        work_revision=int(ctx.work.get("revision") or 1),
        tool_name=ctx.tool_name,
        work_or_messages=ctx.work,
    )
    if not verdict["allowed"]:
        raise TriageHandleError(str(verdict["fault_code"]), tool_name=ctx.tool_name, detail=str(verdict["detail"]))


def invoke_dual_track_step_with_fallback(domain: str, primary_fn: Callable[[dict[str, Any]], Any], context: dict[str, Any] | None = None, *, work: Any = None) -> Any:
    """Wire dual-track adapter execution into `DUAL_PATH_FALLBACK_MATRIX` (WP-44.0-2)."""
    from xcsoa_runtime.workspace.hold_recovery_and_retry import try_dual_path_step_recovery

    return try_dual_path_step_recovery(domain, primary_fn=primary_fn, context=context, work=work)


def _enforce_pre_adapter_root_tool_mask(ctx: DualTrackNormalizeContext) -> None:
    """Reject root-locked or EXTERNAL_MCP-tainted tool names before adapter parsing runs."""
    _enforce_external_mcp_taint_fence(ctx)
    from xcsoa_runtime.workspace.work_root_envelope import check_root_tool_decision_allowed
    ok, code, detail = check_root_tool_decision_allowed(ctx.work, ctx.tool_name, ctx.args, kind="read")
    if not ok:
        raise TriageHandleError(code or "ROOT_CAPABILITY_LOCKED", tool_name=ctx.tool_name, detail=detail)


def _enforce_builtin_root_tool_mask(
    ctx: DualTrackNormalizeContext,
    result: dict[str, Any],
    target_ref: str,
) -> None:
    """FIX-43.2-3: Enforce WorkRootEnvelope CallableToolMask + sub-op masks across all builtin & domain adapters."""
    from xcsoa_runtime.workspace.work_root_envelope import check_root_tool_decision_allowed
    kind = str(result.get("kind") or "read")
    ok_name, code_n, detail_n = check_root_tool_decision_allowed(ctx.work, ctx.tool_name, ctx.args, kind=kind)
    if not ok_name:
        raise TriageHandleError(code_n or "ROOT_CAPABILITY_LOCKED", tool_name=ctx.tool_name, detail=detail_n)
    res_args = result.get("arguments") if isinstance(result.get("arguments"), dict) else ctx.args
    ok_tgt, code_t, detail_t = check_root_tool_decision_allowed(ctx.work, target_ref, res_args, kind=kind)
    if not ok_tgt:
        raise TriageHandleError(code_t or "ROOT_CAPABILITY_LOCKED", tool_name=target_ref, detail=detail_t)


def dispatch_dual_track_adapter(ctx: DualTrackNormalizeContext, custom_adapters: dict[str, DualTrackAdapterSpec] | None = None) -> dict[str, Any]:
    """Table-driven O(1) lookup & execution of declarative DualTrackAdapterSpec."""
    _enforce_pre_adapter_root_tool_mask(ctx)
    spec = (custom_adapters or {}).get(ctx.tool_name) or BUILTIN_DUAL_TRACK_ADAPTERS.get(ctx.tool_name)
    if spec is not None:
        result = spec.adapter_fn(ctx)
        target_ref = str(result.get("tool_ref") or ctx.tool_name)
        _enforce_builtin_root_tool_mask(ctx, result, target_ref)
        _verify_or_auto_unlock_tool_ref(ctx, result, target_ref, skip_check=spec.skip_registry_membership_check)
        return result

    fallback_res = {
        "kind": "read",
        "tool_ref": ctx.tool_name,
        "arguments": ctx.clean_args,
        "next_call": ctx.next_call,
    }
    _enforce_builtin_root_tool_mask(ctx, fallback_res, ctx.tool_name)
    _verify_or_auto_unlock_tool_ref(ctx, fallback_res, ctx.tool_name, skip_check=False)
    return fallback_res
