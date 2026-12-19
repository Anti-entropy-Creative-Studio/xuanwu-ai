"""Deterministic, zero-`elif` AgentLoop injection state machine & L2 file/quote/redeliver helpers (v1.0.39.0-turtle).

Architectural invariants:
1. Pure table-driven dispatch: zero `elif` across the entire module, `max_fn_if <= 6`.
2. Strict 0-byte `messages[0]` drift: session-frozen system prompt is NEVER mutated; dynamic
   drawers, reading contracts, multi-chunk guidance, DEEP role status, and verified delivery
   ledgers flow exclusively through `TURN_TAIL_ONCE` / `STEP_TAIL_EPHEMERAL`.
3. Zero Gate-3 business-keyword hardcoding: all transitions derive from structural metadata
   (quoted attachments, recalled `ATT*`/`ASSET*`, mounted `DocumentMount`, `coarse_profile.chunks`,
   `outbox_attachment_steps`, verified delivery ledger, and role/edition/chat_type coordinates).
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Callable, Mapping

InjectionPlane = str  # "FROZEN_PREFIX" | "TURN_TAIL_ONCE" | "STEP_TAIL_EPHEMERAL"

NEUTRAL_ATTACHMENT_BADGE_SUFFIX = (
    " ｜ 如需阅读分析正文请调 mount-native-document(artifact_id='ATT*') -> read-native-document（严禁重发充数）；"
    "仅当用户明确要求发原件下载时调 card.propose(card_kind='REDELIVER_FILE', target_handles=['ATT*'])"
)

DOC_READER_DYNAMIC_TAIL_GUIDE = (
    "[已自动就绪 DOC_READER 精读契约]\n"
    "1. 需求先行一步挂载：先明确用户文字诉求；对 1～3 份 .md/.txt/代码附件，第一步直调 mount-native-document(artifact_ids=['ATT1',...], prefetch_chunks=['C1','C2']) 批量挂载并内联取回前两章正文（<=24KB），已覆盖全切片即可直答省第二轮！对 .pdf 先 mount 再按需求词调 search-native-documents / operation='find' 定位命中页后精读，严禁用 card.propose(REDELIVER_FILE) 重发充数。\n"
    "2. 直传图片与序数直绑：聊天直传图片 IMG1..IMGn 已在视觉通道就绪，结合用户文字追问直接看图输出解读，严禁对 IMG* 调 context.search 或 mount-native-document；已列 ATT1..ATTn 且用户指明顺位或引用文件气泡时，按对应句柄一步挂载精读。"
)

VISION_DEMAND_FIRST_TAIL_GUIDE = (
    "[直传图片需求先行契约]\n"
    "当前轮次包含聊天直传图片（IMG*，像素已直接挂入本轮视觉输入）：请先理解用户文字问题（含合并进来的补充追问），直接观察图片内容并将 IMG* 与解读结论一一绑定输出；严禁对已直传图片调用 context.search 或 mount-native-document。"
)

MULTI_CHUNK_DECISION_TAIL_GUIDE = (
    "[多切片文档与复合任务分界规程]\n"
    "- 单文档 1–2 切片或定点查条款：直接按 chunk_id='C1'/'C2' 调用 read-native-document 精读。\n"
    "- 单文档 >=3 切片全篇精读（MAP_CHUNKS）或 >=2 份重文档交叉对比：调用 plan.map 建立分步认知地图，每完成一节点调 memory.save 落盘折叠（若需改图必传 replace_active=true）。\n"
    "- 单轮 >=3 个独立跨模块非文档子问题：调用 subtasks.split 拆解子步骤；切勿用 subtasks.split 替代文档切片精读。"
)

DEEP_ROLE_ACTIVE_TAIL_GUIDE = (
    "[DEEP 深度认知模式已激活]\n"
    "当前调用已运行于 DEEP 深度认知角色，请直接基于已验证证据与工作记忆完成高阶交叉核验与深度综合推演。"
)

DRAWER_DEDICATED_TAIL_GUIDES: dict[str, str] = {
    "KNOWLEDGE_BASE": (
        "[已解锁 KNOWLEDGE_BASE 工作室知识库指引]\n"
        "调用 search-file-knowledge(query=...) 或 context.search(lane='KNOWLEDGE', query=...) 检索已批准知识库；"
        "命中文档后如需精读正文请调用 mount-native-document -> read-native-document。"
    ),
    "STUDIO_DASHBOARD": (
        "[已解锁 STUDIO_DASHBOARD 工作室看板指引]\n"
        "调用 read-registered-dashboard 只读查询成员活跃任务与截止排期；如需新建/指派任务或提醒再调用 card.propose(card_kind='TASK_OR_REMINDER')。"
    ),
}

ATT_HANDLE_PREFIXES = ("ATT", "IMG", "ASSET")

TURN_TAIL_ONCE_SENTINELS: dict[str, str] = {
    "doc_reader_auto_ready": "[已自动就绪 DOC_READER 精读契约]",
    "vision_demand_first_guide": "[直传图片需求先行契约]",
    "multi_chunk_map_guide": "[多切片文档与复合任务分界规程]",
    "kb_drawer_dedicated_guide": "[已解锁 KNOWLEDGE_BASE 工作室知识库指引]",
    "dashboard_drawer_dedicated_guide": "[已解锁 STUDIO_DASHBOARD 工作室看板指引]",
    "deep_role_explicit_feedback": "[DEEP 深度认知模式已激活]",
    "step0_triage_fastpath_hinge": "[Step-0 门牌与分诊首跳互补契约]",
    "lineage_spine_handoff_guide": "[跨纪元 CTX / 跨代 WorkID 血缘承接契约]",
}

RULE_ID_TO_FACET_IDS: dict[str, tuple[str, ...]] = {
    "doc_reader_auto_ready": ("doc_progressive_reading_v2", "07_doc_progressive_reading_v2.md"),
    "multi_chunk_map_guide": ("map_hosting_and_replan_v2", "04_map_hosting_and_replan_v2.md"),
    "step0_triage_fastpath_hinge": ("lineage_hinge_and_triage_complement_v1", "18_lineage_hinge_and_triage_complement_v1.md"),
    "hinge_fold_and_deadlane_guide": ("lineage_hinge_and_triage_complement_v1", "18_lineage_hinge_and_triage_complement_v1.md"),
    "lineage_spine_handoff_guide": ("lineage_hinge_and_triage_complement_v1", "18_lineage_hinge_and_triage_complement_v1.md"),
    "step0_topic_boundary_self_check": ("agentloop_topic_shift_and_ctx_relock_v1", "19_agentloop_topic_shift_and_ctx_relock_v1.md"),
}

_LINEAGE_HINGE_FACET_PATH = Path(__file__).resolve().parent.parent / "prompts" / "18_lineage_hinge_and_triage_complement_v1.md"
_LINEAGE_HINGE_CACHE: list[Any] = [0, {}]
_SECTION_BLOCK_RE = re.compile(r"<!--\s*SECTION:([A-Z0-9_]+)\s*-->(.*?)<!--\s*END:\1\s*-->", re.DOTALL)


def _truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    raw = str(text or "").encode("utf-8")
    if len(raw) <= max_bytes:
        return str(text or "")
    return raw[: max(32, max_bytes - 3)].decode("utf-8", errors="ignore").rstrip() + "…"


def _load_lineage_hinge_section(section_key: str, *, max_bytes: int = 420) -> str:
    if not _LINEAGE_HINGE_FACET_PATH.is_file():
        return ""
    mtime = _LINEAGE_HINGE_FACET_PATH.stat().st_mtime_ns
    if _LINEAGE_HINGE_CACHE[0] != mtime:
        raw = _LINEAGE_HINGE_FACET_PATH.read_text(encoding="utf-8")
        _LINEAGE_HINGE_CACHE[1] = {m.group(1).strip(): m.group(2).strip() for m in _SECTION_BLOCK_RE.finditer(raw)}
        _LINEAGE_HINGE_CACHE[0] = mtime
    body = str(_LINEAGE_HINGE_CACHE[1].get(section_key) or "").strip()
    return _truncate_utf8_bytes(body, max_bytes) if body else ""


def scan_texts_for_emitted_turn_rules(texts: list[str] | tuple[str, ...]) -> set[str]:
    """Detect which TURN_TAIL_ONCE rule_ids were already injected into prior step tool/user contents."""
    found: set[str] = set()
    joined = "\n".join(t for t in texts if isinstance(t, str) and t)
    if not joined:
        return found
    for rid, sentinel in TURN_TAIL_ONCE_SENTINELS.items():
        if sentinel in joined:
            found.add(rid)
    return found


def collect_emitted_turn_rule_ids(
    proj: Mapping[str, Any],
    work: Mapping[str, Any] | None,
    cur_rev: int,
) -> frozenset[str]:
    """Aggregate TURN_TAIL_ONCE rule_ids already emitted in current revision (work ledger + frozen_tool_contents)."""
    emitted: set[str] = {str(x) for x in (proj.get("_emitted_turn_rule_ids") or ()) if x}
    by_rev = (work or {}).get("_emitted_turn_rule_ids_by_rev") or proj.get("_emitted_turn_rule_ids_by_rev")
    if isinstance(by_rev, Mapping):
        emitted.update(str(x) for x in (by_rev.get(str(cur_rev)) or ()) if x)
    step_texts: list[str] = []
    for st in (proj.get("_dual_track_turn_steps") or ()):
        if not isinstance(st, Mapping) or int(st.get("work_revision") or cur_rev) != cur_rev:
            continue
        emitted.update(str(x) for x in (st.get("emitted_turn_rule_ids") or ()) if x)
        step_texts.extend(str(c) for c in (st.get("frozen_tool_contents") or ()) if isinstance(c, str))
    emitted.update(scan_texts_for_emitted_turn_rules(step_texts))
    return frozenset(emitted)


def emitted_turn_facet_ids(emitted_rule_ids: frozenset[str] | set[str]) -> tuple[str, ...]:
    """Return facet IDs whose TURN_TAIL_ONCE contract was already delivered earlier in this revision."""
    out: list[str] = []
    for rid in sorted(emitted_rule_ids):
        for fid in RULE_ID_TO_FACET_IDS.get(rid, ()):
            if fid not in out:
                out.append(fid)
    return tuple(out)


@dataclass(frozen=True)
class TurnInjectionState:
    call_mode: str
    edition_mode: str
    chat_type: str
    model_role: str
    work_revision: int
    step_index: int
    cur_rev_non_image_att_count: int
    quoted_records_count: int
    quoted_non_image_att_count: int
    recalled_archive_att_count: int
    active_mounted_doc_count: int
    max_mounted_doc_chunks: int
    recommended_map_mode: bool
    active_plan_mode: str | None
    explicit_turn_drawers: frozenset[str]
    verified_file_delivery_count: int
    emitted_turn_rule_ids: frozenset[str]
    has_step0_bridge_badges: bool = False
    step0_badge_tier: str = ""
    bypass_f0_active: bool = False
    exhausted_recall_channels: tuple[str, ...] = ()
    hinge_folded_obs_count: int = 0
    has_lineage_spine: bool = False
    public_web_deep_map_active: bool = False
    cur_rev_image_att_count: int = 0
    context_boundary_check_ready: bool = False


@dataclass(frozen=True)
class InjectionRuleSpec:
    rule_id: str
    plane: InjectionPlane
    priority: int
    predicate: Callable[[TurnInjectionState], bool]
    unlock_drawers: tuple[str, ...] = ()
    facet_files: tuple[str, ...] = ()
    tail_renderer: Callable[[TurnInjectionState, Mapping[str, Any]], str] | None = None
    allowed_call_modes: frozenset[str] = frozenset({"FOREGROUND_TURN"})
    allowed_editions: frozenset[str] = frozenset({"ENTERPRISE", "PERSONAL"})
    allowed_chat_types: frozenset[str] = frozenset({"p2p", "group"})
    allowed_roles: frozenset[str] = frozenset({"FAST", "DEEP", "VISION"})


@dataclass(frozen=True)
class TurnInjectionPlan:
    unlock_drawers: tuple[str, ...]
    extra_facet_files: tuple[str, ...]
    tail_blocks: tuple[str, ...]
    emitted_rule_ids: tuple[str, ...]


def _is_non_image_att_dict(item: Any) -> bool:
    if not isinstance(item, Mapping):
        return False
    mk = str(item.get("kind") or item.get("media_kind") or item.get("resource_type") or "file").strip().lower()
    return mk != "image"


def _iter_active_observations(projection: Mapping[str, Any], work: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    cur_rev = int(projection.get("revision") or (work or {}).get("revision") or 1)
    for src in (projection.get("observations") or (), (work or {}).get("observations") or ()):
        for ob in src:
            if not isinstance(ob, dict):
                continue
            oref = str(ob.get("observation_ref") or "")
            if oref and oref in seen:
                continue
            ob_rev = ob.get("revision")
            if src is not projection.get("observations") and ob_rev is not None and int(ob_rev) < max(1, cur_rev - 1):
                continue
            if oref:
                seen.add(oref)
            out.append(ob)
    return out


def _count_recalled_archive_attachments(obs_list: list[dict[str, Any]]) -> int:
    count = 0
    for ob in obs_list:
        res = ob.get("result")
        if not isinstance(res, Mapping):
            continue
        for key in ("items", "attachments", "candidates", "matches"):
            entries = res.get(key)
            if not isinstance(entries, list):
                continue
            count += sum(
                1 for cand in entries
                if isinstance(cand, Mapping)
                and (cand.get("occurrence_ref") or cand.get("asset_id"))
                and _is_non_image_att_dict(cand)
            )
    return count


def _inspect_mounted_docs(obs_list: list[dict[str, Any]]) -> tuple[int, int, bool]:
    mounted = 0
    max_chunks = 0
    rec_map = False
    for ob in obs_list:
        if str(ob.get("output_type") or "") != "DocumentMount":
            continue
        res = ob.get("result") if isinstance(ob.get("result"), Mapping) else {}
        docs = [d for d in (res.get("documents") or ()) if isinstance(d, Mapping)]
        mounted += len(docs)
        for doc in docs:
            cp = doc.get("coarse_profile") if isinstance(doc.get("coarse_profile"), Mapping) else {}
            chunks = cp.get("chunks") if isinstance(cp.get("chunks"), list) else []
            max_chunks = max(max_chunks, len(chunks))
            if cp.get("recommended_mode") == "MAP_CHUNKS" or len(chunks) >= 3:
                rec_map = True
    if mounted >= 2:
        rec_map = True
    return mounted, max_chunks, rec_map


def count_quoted_non_image_attachments(projection: Mapping[str, Any]) -> int:
    recs = projection.get("_quoted_turn_records")
    if not isinstance(recs, list):
        return 0
    return sum(
        1 for rec in recs
        if isinstance(rec, Mapping)
        and isinstance(rec.get("quoted_attachment"), Mapping)
        and _is_non_image_att_dict(rec.get("quoted_attachment"))
    )


def _collect_exhausted_recall_channels(proj: Mapping[str, Any], work: Mapping[str, Any] | None, cur_rev: int) -> tuple[str, ...]:
    by_rev = (work or {}).get("_recall_probe_ledger_by_rev") or proj.get("_recall_probe_ledger_by_rev")
    if not isinstance(by_rev, Mapping):
        return ()
    ledger = by_rev.get(str(int(cur_rev or 1)))
    if not isinstance(ledger, Mapping):
        return ()
    dead = {str(c).strip() for c in (ledger.get("global_dead_channels") or ()) if str(c).strip()}
    for chans in (ledger.get("dead_by_qfp") or {}).values():
        dead.update(str(c).strip() for c in (chans or ()) if str(c).strip())
    return tuple(sorted(dead))


def _is_bypass_f0_for_state(proj: Mapping[str, Any], work: Mapping[str, Any] | None) -> bool:
    if proj.get("_bypass_f0_active"):
        return True
    from xcsoa_runtime.workspace.progressive_recall_state_machine import is_work_bypass_f0_active
    return bool(is_work_bypass_f0_active(work) or is_work_bypass_f0_active(proj))


def _has_lineage_spine_for_state(proj: Mapping[str, Any], work: Mapping[str, Any] | None) -> bool:
    w = work if isinstance(work, Mapping) else {}
    return bool(
        proj.get("context_handoff")
        or proj.get("related_works")
        or w.get("_origin_work_id")
        or w.get("_l3_origin_work_id")
        or w.get("parent_work_id")
        or proj.get("_origin_work_id")
        or proj.get("_l3_origin_work_id")
        or proj.get("parent_work_id")
        or w.get("_lineage_spine_meta")
        or proj.get("_lineage_spine_meta")
    )


def _is_public_web_deep_map_active(proj: Mapping[str, Any], work: Mapping[str, Any] | None) -> bool:
    w = work if isinstance(work, Mapping) else {}
    if str(proj.get("_public_web_tier") or w.get("_public_web_tier") or "").upper() in ("DEEP", "DEEP_WEB_MAP"):
        return True
    try:
        from xcsoa_ext_public_web_kb.route_gate_and_taint import get_active_public_web_turn
        active = get_active_public_web_turn()
        return bool(active is not None and active.grant is not None and str(active.grant.tier or "").upper() in ("DEEP", "DEEP_WEB_MAP"))
    except Exception:
        return False


def derive_turn_injection_state(
    config: Any,
    projection: Mapping[str, Any] | None,
    unlocked_drawers: list[str] | tuple[str, ...] | set[str] | None = (),
    *,
    work: Mapping[str, Any] | None = None,
) -> TurnInjectionState:
    proj = projection if isinstance(projection, Mapping) else {}
    speaker = proj.get("speaker") if isinstance(proj.get("speaker"), Mapping) else {}
    chat_type = "group" if str(speaker.get("conversation_type") or "p2p").strip().lower() == "group" else "p2p"
    edition = str(proj.get("_edition_mode") or (work or {}).get("_edition_mode") or "ENTERPRISE").strip().upper()
    role = str(getattr(config, "configured_role", None) or proj.get("configured_role") or "FAST").strip().upper()
    call_mode = str(proj.get("_prompt_call_mode") or "FOREGROUND_TURN").strip()
    cur_rev = int(proj.get("revision") or (work or {}).get("revision") or 1)
    turn_steps = [s for s in (proj.get("_dual_track_turn_steps") or ()) if isinstance(s, Mapping)]

    obs_list = _iter_active_observations(proj, work)
    mounted_count, max_chunks, rec_map = _inspect_mounted_docs(obs_list)
    recalled_atts = _count_recalled_archive_attachments(obs_list)
    cur_atts = sum(1 for a in (proj.get("attachment_occurrences") or ()) if _is_non_image_att_dict(a))
    cur_imgs = sum(1 for a in (proj.get("attachment_occurrences") or ()) if isinstance(a, Mapping) and str(a.get("kind") or "").lower() == "image")
    quoted_recs = proj.get("_quoted_turn_records") if isinstance(proj.get("_quoted_turn_records"), list) else []
    quoted_non_img = count_quoted_non_image_attachments(proj)
    active_plan = proj.get("_dual_track_full_plan") or proj.get("active_plan") or (work or {}).get("_ephemeral_cognitive_map") or proj.get("_ephemeral_cognitive_map")
    plan_mode = str(active_plan.get("mode")) if isinstance(active_plan, Mapping) and active_plan.get("mode") else None
    verified_delivs = proj.get("_verified_file_deliveries") or (work or {}).get("_verified_file_deliveries") or ()
    emitted_ids = collect_emitted_turn_rule_ids(proj, work, cur_rev)
    explicit_drawers = frozenset(str(d) for d in (unlocked_drawers or ()) if d)

    return TurnInjectionState(
        call_mode=call_mode,
        edition_mode=edition,
        chat_type=chat_type,
        model_role=role,
        work_revision=cur_rev,
        step_index=len(turn_steps),
        cur_rev_non_image_att_count=cur_atts,
        quoted_records_count=len(quoted_recs),
        quoted_non_image_att_count=quoted_non_img,
        recalled_archive_att_count=recalled_atts,
        active_mounted_doc_count=mounted_count,
        max_mounted_doc_chunks=max_chunks,
        recommended_map_mode=rec_map,
        active_plan_mode=plan_mode,
        explicit_turn_drawers=explicit_drawers,
        verified_file_delivery_count=len(verified_delivs) if isinstance(verified_delivs, (list, tuple)) else 0,
        emitted_turn_rule_ids=emitted_ids,
        has_step0_bridge_badges=bool(proj.get("_step0_prefetched_bridge_badges") or (work or {}).get("_step0_prefetched_bridge_badges")),
        step0_badge_tier=str(proj.get("_step0_badge_tier") or (work or {}).get("_step0_badge_tier") or "").strip().upper(),
        bypass_f0_active=_is_bypass_f0_for_state(proj, work),
        exhausted_recall_channels=_collect_exhausted_recall_channels(proj, work, cur_rev),
        hinge_folded_obs_count=sum(1 for ob in obs_list if ob.get("_hinge_folded")),
        has_lineage_spine=_has_lineage_spine_for_state(proj, work),
        public_web_deep_map_active=_is_public_web_deep_map_active(proj, work),
        cur_rev_image_att_count=cur_imgs,
        context_boundary_check_ready=_compute_topic_boundary_ready(call_mode, role, len(turn_steps), len(quoted_recs), proj, work),
    )


def _compute_topic_boundary_ready(
    call_mode: str,
    role: str,
    step_index: int,
    quoted_count: int,
    proj: Mapping[str, Any],
    work: Mapping[str, Any] | None,
) -> bool:
    from xcsoa_runtime.workspace.context_boundary_router import should_inject_step0_topic_boundary_check
    return should_inject_step0_topic_boundary_check(
        call_mode=call_mode,
        model_role=role,
        step_index=step_index,
        quoted_records_count=quoted_count,
        projection=proj,
        work=work,
    )


def _render_step0_topic_boundary_tail(_st: TurnInjectionState, proj: Mapping[str, Any]) -> str:
    from xcsoa_runtime.workspace.context_boundary_router import (
        render_relocked_context_anchor_tail,
        render_step0_topic_boundary_tail_block,
    )
    relock_cue = render_relocked_context_anchor_tail(proj)
    step0_blk = render_step0_topic_boundary_tail_block(proj)
    return "\n\n".join(x for x in (relock_cue, step0_blk) if x)


def _render_relocked_ctx_only_tail(_st: TurnInjectionState, proj: Mapping[str, Any]) -> str:
    from xcsoa_runtime.workspace.context_boundary_router import render_relocked_context_anchor_tail
    return render_relocked_context_anchor_tail(proj)


def _needs_doc_reader(st: TurnInjectionState) -> bool:
    return (
        st.cur_rev_non_image_att_count > 0
        or st.quoted_non_image_att_count > 0
        or st.recalled_archive_att_count > 0
        or st.active_mounted_doc_count > 0
        or "DOC_READER" in st.explicit_turn_drawers
    )


def _render_verified_delivery_tail(_st: TurnInjectionState, proj: Mapping[str, Any]) -> str:
    return format_verified_file_deliveries_ledger(proj.get("_verified_file_deliveries") or ())


def _render_doc_reader_contract(_st: TurnInjectionState, _proj: Mapping[str, Any]) -> str:
    return DOC_READER_DYNAMIC_TAIL_GUIDE


def _render_vision_demand_first_contract(_st: TurnInjectionState, _proj: Mapping[str, Any]) -> str:
    return VISION_DEMAND_FIRST_TAIL_GUIDE


def _render_multi_chunk_guide(_st: TurnInjectionState, _proj: Mapping[str, Any]) -> str:
    return MULTI_CHUNK_DECISION_TAIL_GUIDE


def _render_deep_role_guide(_st: TurnInjectionState, _proj: Mapping[str, Any]) -> str:
    return DEEP_ROLE_ACTIVE_TAIL_GUIDE


def _render_kb_guide(_st: TurnInjectionState, _proj: Mapping[str, Any]) -> str:
    return DRAWER_DEDICATED_TAIL_GUIDES["KNOWLEDGE_BASE"]


def _render_dashboard_guide(_st: TurnInjectionState, _proj: Mapping[str, Any]) -> str:
    return DRAWER_DEDICATED_TAIL_GUIDES["STUDIO_DASHBOARD"]


def _render_step0_triage_fastpath_section(_st: TurnInjectionState, _proj: Mapping[str, Any]) -> str:
    return _load_lineage_hinge_section("STEP0_TRIAGE_FASTPATH", max_bytes=380)


def _render_hinge_fold_and_deadlane_section(_st: TurnInjectionState, _proj: Mapping[str, Any]) -> str:
    return _load_lineage_hinge_section("HINGE_FOLD_AND_DEADLANE", max_bytes=380)


def _render_lineage_spine_handoff_section(_st: TurnInjectionState, _proj: Mapping[str, Any]) -> str:
    return _load_lineage_hinge_section("LINEAGE_SPINE_HANDOFF", max_bytes=380)


def _mapping_or_empty(val: Any) -> Mapping[str, Any]:
    return val if isinstance(val, Mapping) else {}


def _format_lineage_chain_brief(proj: Mapping[str, Any], work: Mapping[str, Any] | None) -> str:
    w = _mapping_or_empty(work)
    hinge = _mapping_or_empty(_mapping_or_empty(proj.get("context_handoff")).get("lineage_hinge"))
    meta = _mapping_or_empty(w.get("_lineage_spine_meta") or proj.get("_lineage_spine_meta"))
    origin = str(hinge.get("origin_work_id") or w.get("_origin_work_id") or proj.get("_origin_work_id") or meta.get("origin_work_id") or w.get("parent_work_id") or proj.get("parent_work_id") or "").strip()
    epochs = [str(c).strip() for c in (hinge.get("epoch_chain") or ()) if str(c).strip()]
    cur_ctx = str(proj.get("_active_context_id") or meta.get("active_ctx_id") or "").strip()
    if cur_ctx and cur_ctx not in epochs:
        epochs.append(cur_ctx)
    parts = [p for p in (origin[:12], "->".join(epochs[-3:])) if p]
    return "->".join(parts) if parts else "当前单轮"


def _recommend_triage_next_hop(state: TurnInjectionState, proj: Mapping[str, Any], work: Mapping[str, Any] | None) -> str:
    if state.bypass_f0_active:
        return "context.search(raw_only=True,expand_handles=['CTX1'])"
    if state.has_step0_bridge_badges:
        hop = str(proj.get("_step0_recommended_hop") or (work or {}).get("_step0_recommended_hop") or "").strip()
        return hop or f"Step-0[{state.step0_badge_tier or 'FASTPATH'}]门牌一步直取"
    if state.exhausted_recall_channels:
        from xcsoa_runtime.workspace.progressive_recall_state_machine import plan_orthogonal_recall_route
        plan = plan_orthogonal_recall_route(dict(work or proj), {})
        return f"切道:{plan.ordered_channels[0]}"
    if state.cur_rev_non_image_att_count > 0 or state.quoted_non_image_att_count > 0 or state.recalled_archive_att_count > 0:
        return "mount-native-document(prefetch_chunks=['C1','C2'])"
    return "按当前证据直答"


def render_lineage_triage_status_line(
    state: TurnInjectionState,
    projection: Mapping[str, Any] | None,
    work: Mapping[str, Any] | None = None,
) -> str:
    """Render compact <=220B `[血缘与分诊态势]` panel line for Triage Desk ledger (`elif == 0`)."""
    proj = projection if isinstance(projection, Mapping) else {}
    active = (
        state.has_step0_bridge_badges
        or state.bypass_f0_active
        or bool(state.exhausted_recall_channels)
        or state.hinge_folded_obs_count > 0
        or state.has_lineage_spine
        or state.cur_rev_non_image_att_count > 0
        or state.quoted_non_image_att_count > 0
    )
    if not active:
        return ""
    chain = _format_lineage_chain_brief(proj, work)
    dead_str = ",".join(state.exhausted_recall_channels[:3]) if state.exhausted_recall_channels else "无"
    next_hop = _recommend_triage_next_hop(state, proj, work)
    line = f"[血缘与分诊态势] 血缘链: {chain} ｜ 本轮已封禁死路: {dead_str} ｜ 分诊建议下一跳: {next_hop}"
    return _truncate_utf8_bytes(line, 220)


def _render_habit_cadence_tail(st: TurnInjectionState, proj: Mapping[str, Any]) -> str:
    if st.chat_type != "p2p" or st.step_index != 0 or proj.get("_public_web_tainted"):
        return ""
    hint = str(proj.get("_v1042_habit_cadence_tail_delta") or "").strip()
    if not hint:
        return ""
    return hint if len(hint.encode("utf-8")) <= 240 else hint.encode("utf-8")[:240].decode("utf-8", errors="ignore")


AGENTLOOP_INJECTION_RULES: tuple[InjectionRuleSpec, ...] = (
    InjectionRuleSpec(
        rule_id="doc_reader_auto_ready",
        plane="TURN_TAIL_ONCE",
        priority=10,
        predicate=_needs_doc_reader,
        unlock_drawers=("DOC_READER",),
        facet_files=("07_doc_progressive_reading_v2.md",),
        tail_renderer=_render_doc_reader_contract,
    ),
    InjectionRuleSpec(
        rule_id="vision_demand_first_guide",
        plane="TURN_TAIL_ONCE",
        priority=12,
        predicate=lambda st: st.cur_rev_image_att_count > 0,
        tail_renderer=_render_vision_demand_first_contract,
    ),
    InjectionRuleSpec(
        rule_id="step0_topic_boundary_self_check",
        plane="STEP_TAIL_EPHEMERAL",
        priority=14,
        predicate=lambda st: st.context_boundary_check_ready,
        tail_renderer=_render_step0_topic_boundary_tail,
        allowed_roles=frozenset({"FAST"}),
    ),
    InjectionRuleSpec(
        rule_id="relocked_context_epoch_anchor_cue",
        plane="STEP_TAIL_EPHEMERAL",
        priority=15,
        predicate=lambda st: st.step_index == 0 and not st.context_boundary_check_ready,
        tail_renderer=_render_relocked_ctx_only_tail,
    ),
    InjectionRuleSpec(
        rule_id="step0_triage_fastpath_hinge",
        plane="TURN_TAIL_ONCE",
        priority=15,
        predicate=lambda st: st.step_index == 0 and st.has_step0_bridge_badges and not st.bypass_f0_active,
        tail_renderer=_render_step0_triage_fastpath_section,
    ),
    InjectionRuleSpec(
        rule_id="multi_chunk_map_guide",
        plane="TURN_TAIL_ONCE",
        priority=20,
        predicate=lambda st: st.max_mounted_doc_chunks >= 2 or st.recommended_map_mode or st.active_plan_mode == "MAP" or st.public_web_deep_map_active,
        facet_files=("04_map_hosting_and_replan_v2.md",),
        tail_renderer=_render_multi_chunk_guide,
    ),
    InjectionRuleSpec(
        rule_id="hinge_fold_and_deadlane_guide",
        plane="STEP_TAIL_EPHEMERAL",
        priority=25,
        predicate=lambda st: bool(st.exhausted_recall_channels) or st.hinge_folded_obs_count > 0,
        tail_renderer=_render_hinge_fold_and_deadlane_section,
    ),
    InjectionRuleSpec(
        rule_id="lineage_spine_handoff_guide",
        plane="TURN_TAIL_ONCE",
        priority=28,
        predicate=lambda st: st.has_lineage_spine,
        tail_renderer=_render_lineage_spine_handoff_section,
    ),
    InjectionRuleSpec(
        rule_id="kb_drawer_dedicated_guide",
        plane="TURN_TAIL_ONCE",
        priority=30,
        predicate=lambda st: "KNOWLEDGE_BASE" in st.explicit_turn_drawers,
        tail_renderer=_render_kb_guide,
    ),
    InjectionRuleSpec(
        rule_id="dashboard_drawer_dedicated_guide",
        plane="TURN_TAIL_ONCE",
        priority=35,
        predicate=lambda st: "STUDIO_DASHBOARD" in st.explicit_turn_drawers,
        tail_renderer=_render_dashboard_guide,
    ),
    InjectionRuleSpec(
        rule_id="deep_role_explicit_feedback",
        plane="TURN_TAIL_ONCE",
        priority=40,
        predicate=lambda st: st.model_role == "DEEP",
        tail_renderer=_render_deep_role_guide,
        allowed_roles=frozenset({"DEEP"}),
    ),
    InjectionRuleSpec(
        rule_id="verified_file_deliveries_ledger",
        plane="STEP_TAIL_EPHEMERAL",
        priority=50,
        predicate=lambda st: st.verified_file_delivery_count > 0,
        tail_renderer=_render_verified_delivery_tail,
    ),
    InjectionRuleSpec(
        rule_id="habit_cadence_hint",
        plane="STEP_TAIL_EPHEMERAL",
        priority=60,
        predicate=lambda st: st.step_index == 0 and st.chat_type == "p2p",
        tail_renderer=_render_habit_cadence_tail,
        allowed_chat_types=frozenset({"p2p"}),
    ),
)


def _rule_matches_state(rule: InjectionRuleSpec, st: TurnInjectionState) -> bool:
    return (
        st.call_mode in rule.allowed_call_modes
        and st.edition_mode in rule.allowed_editions
        and st.chat_type in rule.allowed_chat_types
        and st.model_role in rule.allowed_roles
        and rule.predicate(st)
    )


def compile_turn_injection_plan(
    state: TurnInjectionState,
    projection: Mapping[str, Any] | None,
    rules: tuple[InjectionRuleSpec, ...] = AGENTLOOP_INJECTION_RULES,
) -> TurnInjectionPlan:
    """Zero-`elif` single-pass deterministic evaluator producing drawers, extra facets, and tail blocks."""
    proj = projection if isinstance(projection, Mapping) else {}
    matched = [r for r in sorted(rules, key=lambda x: (x.priority, x.rule_id)) if _rule_matches_state(r, state)]
    drawers: list[str] = []
    facets: list[str] = []
    blocks: list[str] = []
    emitted: list[str] = []
    for rule in matched:
        drawers.extend(d for d in rule.unlock_drawers if d not in drawers)
        facets.extend(f for f in rule.facet_files if f not in facets)
        already_emitted = rule.plane == "TURN_TAIL_ONCE" and rule.rule_id in state.emitted_turn_rule_ids
        if already_emitted or not callable(rule.tail_renderer):
            continue
        rendered = str(rule.tail_renderer(state, proj) or "").strip()
        if rendered:
            blocks.append(rendered)
            emitted.append(rule.rule_id)
    return TurnInjectionPlan(
        unlock_drawers=tuple(drawers),
        extra_facet_files=tuple(facets),
        tail_blocks=tuple(blocks),
        emitted_rule_ids=tuple(emitted),
    )


def collect_active_state_machine_facet_ids(
    projection: Mapping[str, Any] | None,
    unlocked_drawers: list[str] | tuple[str, ...] | set[str] | None = (),
    *,
    work: Mapping[str, Any] | None = None,
    config: Any = None,
) -> tuple[str, ...]:
    """Return canonical facet IDs lit by AgentLoopInjectionStateMachine (prior emitted + currently active rules)."""
    st = derive_turn_injection_state(config, projection, unlocked_drawers, work=work)
    plan = compile_turn_injection_plan(st, projection)
    return emitted_turn_facet_ids(set(st.emitted_turn_rule_ids) | set(plan.emitted_rule_ids))


def compute_auto_unlocked_drawers_for_projection(
    work: Mapping[str, Any] | None,
    projection: Mapping[str, Any] | None,
    existing_drawers: list[str] | tuple[str, ...] | set[str] | None = (),
    config: Any = None,
) -> list[str]:
    """Return merged unlocked drawers including deterministic DOC_READER auto-unlock."""
    base = [str(d) for d in (existing_drawers or ()) if d]
    st = derive_turn_injection_state(config, projection, base, work=work)
    plan = compile_turn_injection_plan(st, projection)
    return list(dict.fromkeys([*base, *plan.unlock_drawers]))


def format_neutral_attachment_handle_badge(minted_pairs: list[tuple[str, str]] | tuple[tuple[str, str], ...]) -> str:
    """Render neutral dual-purpose handle badge guiding both DOC_READER reading and REDELIVER_FILE download."""
    pairs = ", ".join(f"{h}={nm}" for h, nm in list(minted_pairs or ())[:8] if h)
    if not pairs:
        return ""
    return f"\n[已定位附件短号牌: {pairs}{NEUTRAL_ATTACHMENT_BADGE_SUFFIX}]"


def format_verified_file_deliveries_ledger(deliveries: Any) -> str:
    """Render compact L2 receipt ledger of files already verified sent to Feishu in this Work."""
    if not isinstance(deliveries, (list, tuple)) or not deliveries:
        return ""
    lines: list[str] = []
    for item in list(deliveries)[-8:]:
        if not isinstance(item, Mapping):
            continue
        fname = str(item.get("file_name") or item.get("filename") or "file")
        rev = int(item.get("work_revision") or item.get("revision") or 0)
        size = int(item.get("byte_size") or item.get("size") or 0)
        sha8 = str(item.get("sha256") or "")[:8]
        mid = str(item.get("provider_message_id") or "")
        ver_tag = "已远端核验" if item.get("verified_remote_sha256") else "已投递"
        lines.append(f"- 第{rev}轮 {ver_tag}: {fname} ({size} B, sha:{sha8}, msg:{mid})")
    if not lines:
        return ""
    return "[已核验投递文件回执｜严禁无故重复重发已核验文件]\n" + "\n".join(lines)


def _parse_binding_meta_from_step(binding_json: Any) -> dict[str, Any]:
    if not isinstance(binding_json, str) or not binding_json.strip():
        return {}
    try:
        parsed = json.loads(binding_json)
        return parsed if isinstance(parsed, dict) else {}
    except ValueError:
        return {}


def _extract_source_occ_from_binding(
    binding: Mapping[str, Any],
    provider_message_id: str,
    intent_obj: Mapping[str, Any] | None = None,
) -> tuple[str, str, str]:
    """Extract (occurrence_ref, source_message_ref, source_chat_id) from step binding & persisted intent source_bindings."""
    src_chat = str(binding.get("source_chat_id") or "").strip()
    intent_sbs = (intent_obj.get("source_bindings") if isinstance(intent_obj, Mapping) else None) or ()
    all_sbs = [sb for sb in (*(binding.get("source_bindings") or ()), *intent_sbs) if isinstance(sb, Mapping)]
    for sb in all_sbs:
        sc = str(sb.get("source_chat_id") or sb.get("chat_id") or "").strip()
        if sc and not src_chat:
            src_chat = sc
        mref = str(sb.get("source_message_ref") or sb.get("message_ref") or sb.get("message_id") or "").strip()
        if mref:
            ordinal = int(sb.get("ordinal") or sb.get("resource_ordinal") or 0)
            return f"attachment:{mref}:{ordinal}", mref, src_chat
    occ = str(binding.get("occurrence_ref") or "").strip()
    if occ:
        parts = occ.split(":")
        return occ, (parts[1] if len(parts) >= 2 else provider_message_id), src_chat
    return f"attachment:{provider_message_id}:0", provider_message_id, src_chat


def resolve_quoted_outbox_attachment_record(
    *,
    odb_conn: Any,
    qid: str,
    intent_obj: Mapping[str, Any],
    conv_ref: Any,
    cur_wid: str,
    speaker_name: str,
    is_group_topic: bool,
) -> dict[str, Any] | None:
    """Resolve a quoted bot-sent file bubble via `outbox_records` + `outbox_attachment_steps` (never silent None)."""
    operation = str(intent_obj.get("operation") or "").strip().upper()
    if operation != "ATTACHMENT":
        return None
    step_row = None
    try:
        has_steps = odb_conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='outbox_attachment_steps'"
        ).fetchone()
        if has_steps:
            step_row = odb_conn.execute(
                "SELECT s.binding_json, s.file_key, s.artifact_id, s.phase "
                "FROM outbox_records r JOIN outbox_attachment_steps s USING(outbox_id) "
                "WHERE r.provider_message_id=? AND r.state='SENT' ORDER BY s.updated_at_ms DESC LIMIT 1",
                (qid,),
            ).fetchone()
    except Exception:
        step_row = None

    binding = _parse_binding_meta_from_step(step_row[0] if step_row else None)
    file_name = str(
        binding.get("file_name")
        or binding.get("filename")
        or intent_obj.get("file_name")
        or intent_obj.get("object_id")
        or "已发文件"
    ).strip()
    sha256 = str(binding.get("sha256") or binding.get("content_sha256") or intent_obj.get("payload_hash") or "").strip()
    file_key = str((step_row[1] if step_row else "") or binding.get("file_key") or "").strip()
    artifact_id = str((step_row[2] if step_row else "") or intent_obj.get("object_id") or intent_obj.get("payload_ref") or "").strip()
    byte_size = int(binding.get("size") or binding.get("byte_size") or 0)
    occ_ref, src_mref, src_chat_id = _extract_source_occ_from_binding(binding, qid, intent_obj=intent_obj)
    obj_ver = intent_obj.get("object_version")
    t_rev = int(obj_ver) if isinstance(obj_ver, int) else 0
    anchor_sha = sha256 or hashlib.sha256(f"{qid}:{file_name}".encode("utf-8")).hexdigest()
    quoted_desc = (
        f"[机器人已发出文件气泡] 文件名：{file_name}｜大小：{byte_size} B｜sha256：{sha256[:12] or 'pending'}"
        f"｜原件定位：{occ_ref}（如需阅读正文，请直接调用 mount-native-document -> read-native-document）"
    )
    resolved_chat_id = src_chat_id or str(conv_ref or "")
    quoted_att = {
        "kind": "file",
        "media_kind": "file",
        "filename": file_name,
        "file_name": file_name,
        "sha256": sha256,
        "file_key": file_key,
        "artifact_id": artifact_id,
        "occurrence_ref": occ_ref,
        "source_ref": occ_ref,
        "message_ref": src_mref,
        "provider_message_id": qid,
        "chat_id": resolved_chat_id,
        "source_chat_id": src_chat_id,
        "byte_size": byte_size,
        "from_outbox_attachment": True,
    }
    return {
        "quote_target_role": "assistant_attachment",
        "who": "玄武（已发文件气泡）",
        "quoted_text": quoted_desc,
        "quoted_message_ref": qid,
        "target_work_id": cur_wid,
        "turn_revision": t_rev,
        "context_id": "",
        "anchor_sha256": anchor_sha,
        "paired_user_speaker": speaker_name,
        "paired_user_text": "",
        "paired_assistant_text": quoted_desc,
        "is_group_topic": is_group_topic,
        "quoted_attachment": quoted_att,
    }


def extract_redeliver_handles_from_args(args: Mapping[str, Any]) -> list[str]:
    """Normalize singular `target_handle` and plural `target_handles` into a deduplicated ordered list."""
    out: list[str] = []
    raw_list = args.get("target_handles")
    if isinstance(raw_list, (list, tuple)):
        for item in raw_list:
            h = str(item or "").strip()
            if h and h not in out:
                out.append(h)
    for k in ("target_handle", "handle", "artifact_id"):
        val = str(args.get(k) or "").strip()
        if val and val not in out:
            out.append(val)
    return out


def _extract_redeliver_args_from_tc(tc: Any) -> Mapping[str, Any] | None:
    if not isinstance(tc, Mapping):
        return None
    fn = tc.get("function") if isinstance(tc.get("function"), Mapping) else {}
    if str(fn.get("name") or "").strip() != "card.propose":
        return None
    raw_args = fn.get("arguments")
    try:
        args = json.loads(raw_args) if isinstance(raw_args, str) else (dict(raw_args) if isinstance(raw_args, Mapping) else {})
    except ValueError:
        return None
    return args if str(args.get("card_kind") or "").strip() == "REDELIVER_FILE" else None


def collect_redeliver_targets_from_tool_calls(
    raw_tcs: list[Any],
    registry: Any,
    *,
    tool_name: str = "card.propose",
) -> list[dict[str, Any]]:
    """Merge batch `target_handles` and multiple parallel `card.propose(REDELIVER_FILE)` calls into ordered queue."""
    targets: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    for tc in raw_tcs or ():
        args = _extract_redeliver_args_from_tc(tc)
        if args is None:
            continue
        exp_slot = args.get("expected_slot")
        allowed = exp_slot if exp_slot in ATT_HANDLE_PREFIXES else ATT_HANDLE_PREFIXES
        for handle in extract_redeliver_handles_from_args(args):
            resolved = registry.resolve(handle, expected_prefix=allowed, tool_name=tool_name)
            dedup_key = str(resolved.get("occurrence_ref") or resolved.get("asset_id") or handle)
            if dedup_key not in seen_keys:
                seen_keys.add(dedup_key)
                targets.append(dict(resolved, handle=handle))
    return targets


def _archive_directory_signature(ob: Any) -> str | None:
    res = ob.get("result") if isinstance(ob, Mapping) else None
    if not (isinstance(res, Mapping) and res.get("archive_schema") == "WORK_ARCHIVE_READ_V1"):
        return None
    items = res.get("items") if isinstance(res.get("items"), list) else []
    keys = [
        str(it.get("occurrence_ref") or it.get("asset_id") or it.get("message_ref") or "")
        for it in items
        if isinstance(it, Mapping)
    ]
    return "|".join(keys) if keys else None


def collapse_stale_duplicate_archive_observations(
    obs_list: list[dict[str, Any]],
    verified_deliveries: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
) -> list[dict[str, Any]]:
    """Fold superseded identical WorkArchiveDirectory receipts so stale directories stop driving deadloops."""
    if len(obs_list) <= 1 and not verified_deliveries:
        return list(obs_list)
    sigs = [_archive_directory_signature(ob) for ob in obs_list]
    last_idx = {sig: idx for idx, sig in enumerate(sigs) if sig}
    return [ob for idx, ob in enumerate(obs_list) if not (sigs[idx] and last_idx.get(sigs[idx]) != idx)]
