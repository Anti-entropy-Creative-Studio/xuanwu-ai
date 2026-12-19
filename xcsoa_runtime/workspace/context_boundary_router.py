"""v1.0.44.4 Attention-Purity Bidirectional Context-Boundary Router (`AgentLoop` Step-0 + `Calling Memory Desk` Isolation).

Architectural invariants:
- Protects the 3B-active `FAST` sparse MoE (`Qwen4-35B-A3B-oQ4e-mtp`) from cross-topic attention dilution
  when a human switches topics or returns to an earlier topic in natural language without quoting.
- Reusable across P2P private chats and scoped Group Topic threads (`topic_key` isolated under M03 containment),
  while non-threaded main group streams stay untouched.
- Explicit Feishu quote/reply fast-path (`quoted_records_count > 0`) bypasses this router 100% (`0` cards)
  and directly auto-relocks the quoted message's historical `CTX_m`.
- Folded short handles (`CTX*`, `SUM*`, `HL*`, `CBR*`, `MSG*`, `OUT*`) remain 100% intact for `context.search`.
- Injected exclusively via `STEP_TAIL_EPHEMERAL` (`19_agentloop_topic_shift_and_ctx_relock_v1.md`) -> `0-byte`
  drift on `messages[0]` and `FROZEN_TOOLS_ENVELOPE`.
- Step-budget & context-id isolation: triage pre-check steps carry `route_visibility = "INTERNAL_HIDDEN_ROUTE"`,
  `_triage_exempt_step_offset`, and `_triage_clarify_revisions` so `0 bytes` of `<think>` or clarify prompt
  enter old `CTX_k` or new `CTX_{k+1}`, and multi-turn step quota is preserved.
- Strictly table-driven: ZERO `elif`, every function `<= 4` AST branches, ZERO CJK intent hardcoding, ZERO Emoji.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Callable, Mapping

from xcsoa_runtime.channels.feishu.unified_choice_card import build_greyed_out_patch_card
from xcsoa_runtime.workspace.wire_payload_sanitizer import desensitize_wire_text_for_human_surface


_TOPIC_FACET_PATH = Path(__file__).resolve().parent.parent / "prompts" / "19_agentloop_topic_shift_and_ctx_relock_v1.md"
_FACET_CACHE: list[Any] = [0, ""]
_SECTION_RE = re.compile(
    r"<!--\s*SECTION:STEP0_TOPIC_BOUNDARY_SELF_CHECK\s*-->(.*?)<!--\s*END:STEP0_TOPIC_BOUNDARY_SELF_CHECK\s*-->",
    re.DOTALL,
)
_CTX_SWITCH_TAG_RE = re.compile(r"\[CTX_SWITCH\|([^\]]+)\]")
_CTX_ID_RE = re.compile(r"^CTX\d+$")


@dataclass(frozen=True)
class ContextBoundaryProposal:
    route_mode: str
    previous_topic_summary: str
    target_topic_summary: str
    target_context_id: str


def _encode_hint_token(text: str) -> str:
    raw = str(text or "").strip()[:32].encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_hint_token(token: str) -> str:
    s = str(token or "").strip()
    if not s:
        return ""
    pad = "=" * ((4 - (len(s) % 4)) % 4)
    try:
        return base64.urlsafe_b64decode((s + pad).encode("ascii")).decode("utf-8", errors="ignore").strip()
    except Exception:
        return ""


def resolve_canonical_active_context_id(proj: Mapping[str, Any], work: Mapping[str, Any]) -> str:
    """Single source of truth across `_active_context_id` (`Tessera`) and `_active_ctx_id` (`Workspace`)."""
    raw = (
        proj.get("_active_context_id")
        or proj.get("_active_ctx_id")
        or work.get("_active_context_id")
        or work.get("_active_ctx_id")
        or "CTX1"
    )
    return str(raw).strip() or "CTX1"


def resolve_scope_topic_key(proj: Mapping[str, Any], work: Mapping[str, Any]) -> str:
    return str(proj.get("_context_topic_key") or work.get("_context_topic_key") or "").strip()


def _is_card_scope_reusable_for_chat(proj: Mapping[str, Any], work: Mapping[str, Any]) -> bool:
    speaker = proj.get("speaker") if isinstance(proj.get("speaker"), Mapping) else {}
    is_group = str(speaker.get("conversation_type") or work.get("chat_type") or "p2p").strip().lower() == "group"
    return (not is_group) or bool(resolve_scope_topic_key(proj, work))


def load_step0_topic_boundary_prompt_section() -> str:
    """Load `STEP0_TOPIC_BOUNDARY_SELF_CHECK` section from declarative prompt `19_*.md` with mtime cache."""
    if not _TOPIC_FACET_PATH.is_file():
        return ""
    mtime = _TOPIC_FACET_PATH.stat().st_mtime_ns
    if _FACET_CACHE[0] != mtime:
        raw = _TOPIC_FACET_PATH.read_text(encoding="utf-8")
        m = _SECTION_RE.search(raw)
        _FACET_CACHE[1] = m.group(1).strip() if m else ""
        _FACET_CACHE[0] = mtime
    return str(_FACET_CACHE[1] or "")


def _count_prior_visible_turns(proj: Mapping[str, Any], work: Mapping[str, Any]) -> int:
    turns = [
        t for t in (proj.get("dialogue_turns") or ())
        if isinstance(t, Mapping) and str(t.get("visibility_class") or "USER_VISIBLE") != "INTERNAL_HIDDEN_ROUTE"
    ]
    if "dialogue_turns" in proj:
        return len(turns)
    cur_rev = int(proj.get("revision") or work.get("revision") or 1)
    by_rev = proj.get("_route_visibility_by_rev") or work.get("_route_visibility_by_rev")
    vis_map = by_rev if isinstance(by_rev, Mapping) else {}
    hidden_prior = sum(1 for r in range(1, cur_rev) if vis_map.get(str(r)) == "INTERNAL_HIDDEN_ROUTE")
    return max(0, (cur_rev - 1) - hidden_prior)


def should_inject_step0_topic_boundary_check(
    *,
    call_mode: str,
    model_role: str,
    step_index: int,
    quoted_records_count: int,
    projection: Mapping[str, Any] | None,
    work: Mapping[str, Any] | None = None,
) -> bool:
    """Return True only on unquoted Step-0 FAST turns in P2P or scoped Group Topic when active context exists."""
    proj = projection if isinstance(projection, Mapping) else {}
    w = work if isinstance(work, Mapping) else {}
    gate_ok = (
        call_mode == "FOREGROUND_TURN"
        and model_role == "FAST"
        and step_index == 0
        and quoted_records_count == 0
        and _is_card_scope_reusable_for_chat(proj, w)
    )
    if not gate_ok:
        return False
    return _is_eligible_unquoted_multiturn(proj, w)


def _is_eligible_unquoted_multiturn(proj: Mapping[str, Any], work: Mapping[str, Any]) -> bool:
    cur_rev = int(proj.get("revision") or work.get("revision") or 1)
    resolved_rev = int(proj.get("_ctx_triage_resolved_rev") or work.get("_ctx_triage_resolved_rev") or 0)
    already_resolved = (
        resolved_rev == cur_rev
        or bool(work.get("_card_dual_translation_note") or proj.get("_card_dual_translation_note"))
        or bool(proj.get("_disable_topic_boundary_check") or work.get("_disable_topic_boundary_check"))
    )
    if already_resolved:
        return False
    return _count_prior_visible_turns(proj, work) >= 1


def _collect_folded_epoch_badges(proj: Mapping[str, Any], work: Mapping[str, Any]) -> list[str]:
    raw_epochs = (
        proj.get("_known_context_epochs")
        or proj.get("_context_epochs")
        or work.get("_known_context_epochs")
        or ()
    )
    active_cid = resolve_canonical_active_context_id(proj, work)
    lines: list[str] = []
    for ep in list(raw_epochs)[-8:]:
        if isinstance(ep, Mapping) and str(ep.get("context_id") or "") not in ("", active_cid):
            cid = str(ep["context_id"]).strip()
            brief = desensitize_wire_text_for_human_surface(ep.get("summary_brief"), drop_pure_wire=True)[:32]
            lines.append(f"{cid}: {brief or '历史已折叠上下文'}")
    return lines


def _resolve_active_epoch_brief_from_epochs(proj: Mapping[str, Any], work: Mapping[str, Any], active_cid: str) -> str:
    direct = proj.get("_active_context_summary") or work.get("_active_context_summary") or work.get("_one_line_summary")
    if direct:
        return str(direct)
    raw_epochs = proj.get("_known_context_epochs") or proj.get("_context_epochs") or work.get("_known_context_epochs") or ()
    matched = next((ep for ep in reversed(list(raw_epochs)) if isinstance(ep, Mapping) and ep.get("context_id") == active_cid), None)
    return str((matched or {}).get("summary_brief") or work.get("goal") or proj.get("goal") or "")


def render_step0_topic_boundary_tail_block(
    projection: Mapping[str, Any] | None,
    work: Mapping[str, Any] | None = None,
) -> str:
    """Render Step-0 ephemeral tail block with active CTX brief and folded historical `CTX*` handles."""
    base = load_step0_topic_boundary_prompt_section()
    if not base:
        return ""
    proj = projection if isinstance(projection, Mapping) else {}
    w = work if isinstance(work, Mapping) else {}
    active_cid = resolve_canonical_active_context_id(proj, w)
    active_brief = desensitize_wire_text_for_human_surface(
        _resolve_active_epoch_brief_from_epochs(proj, w, active_cid),
        drop_pure_wire=True,
    )[:36]
    folded_badges = _collect_folded_epoch_badges(proj, w)
    folded_line = " ｜ ".join(folded_badges) if folded_badges else "暂无已折叠历史纪元"
    return (
        f"{base}\n"
        f"[当前活跃上下文] {active_cid}：{active_brief or '见上方最近一轮对话'}\n"
        f"[可回锁历史话题纪元短号牌] {folded_line}"
    )


def render_relocked_context_anchor_tail(
    projection: Mapping[str, Any] | None,
    work: Mapping[str, Any] | None = None,
) -> str:
    """Render `[已精准回锁历史话题上下文]` ephemeral anchor cue when `_relocked_ctx_packet` is active."""
    proj = projection if isinstance(projection, Mapping) else {}
    w = work if isinstance(work, Mapping) else {}
    pkt = proj.get("_relocked_ctx_packet") or w.get("_relocked_ctx_packet")
    if not isinstance(pkt, Mapping) or not pkt.get("context_id"):
        return ""
    cid = str(pkt["context_id"]).strip()
    brief = desensitize_wire_text_for_human_surface(pkt.get("summary_brief") or "", drop_pure_wire=True)[:48]
    cbrs = [str(x) for x in (pkt.get("linked_cbr_refs") or ()) if str(x).strip()][:3]
    cbr_hint = f"｜关联连续桥：{', '.join(cbrs)}" if cbrs else ""
    return (
        f"[已精准回锁历史话题上下文 {cid}：{brief or '前序关联话题'}{cbr_hint}] "
        f"请直接顺承该历史上下文回答用户刚才的问题；如需进一步调阅折叠细节可调用 context.search(expand_handles=['{cid}'])。"
    )


def parse_ctx_switch_question_tag(raw_text: str) -> ContextBoundaryProposal | None:
    """Parse `[CTX_SWITCH|mode=...|prev=...|target=...|ctx=...]` emitted dynamically by `FAST`."""
    m = _CTX_SWITCH_TAG_RE.search(str(raw_text or ""))
    if not m:
        return None
    kv: dict[str, str] = {}
    for seg in m.group(1).split("|"):
        if "=" in seg:
            k, v = seg.split("=", 1)
            kv[k.strip().lower()] = v.strip()
    return _validate_ctx_switch_kv(kv)


def _validate_ctx_switch_kv(kv: Mapping[str, str]) -> ContextBoundaryProposal | None:
    mode = str(kv.get("mode") or "SHIFT_TO_NEW_CTX").strip().upper()
    norm_mode = "RELOCK_HISTORICAL_CTX" if mode == "RELOCK_HISTORICAL_CTX" else "SHIFT_TO_NEW_CTX"
    prev_sum = desensitize_wire_text_for_human_surface(kv.get("prev") or "", drop_pure_wire=True)[:28]
    target_sum = desensitize_wire_text_for_human_surface(kv.get("target") or "", drop_pure_wire=True)[:28]
    raw_ctx = str(kv.get("ctx") or "").strip().upper()
    target_cid = raw_ctx if _CTX_ID_RE.fullmatch(raw_ctx) else ""
    if not target_sum:
        return None
    eff_mode = "RELOCK_HISTORICAL_CTX" if (norm_mode == "RELOCK_HISTORICAL_CTX" and target_cid) else "SHIFT_TO_NEW_CTX"
    return ContextBoundaryProposal(
        route_mode=eff_mode,
        previous_topic_summary=prev_sum or "刚刚讨论的话题",
        target_topic_summary=target_sum,
        target_context_id=target_cid,
    )


def _build_shift_new_card_spec(prop: ContextBoundaryProposal) -> tuple[str, list[dict[str, Any]]]:
    enc_target = _encode_hint_token(prop.target_topic_summary)
    enc_prev = _encode_hint_token(prop.previous_topic_summary)
    prompt = (
        f"检测到你现在聊的话题「{prop.target_topic_summary}」与刚才的话题「{prop.previous_topic_summary}」"
        "可能不是同一个场景。是否开启新的上下文并立即为你继续回答？"
    )
    opts = [
        {
            "option_id": "CLARIFY:CTX_NEW",
            "label": f"开启新话题：{prop.target_topic_summary[:18]}",
            "reply_text": f"开启新话题「{prop.target_topic_summary}」并继续回答",
            "action_hint": f"CTX_ROUTE_NEW:{enc_target}:{enc_prev}",
        },
        {
            "option_id": "CLARIFY:CTX_STAY",
            "label": "仍在当前上下文接着聊",
            "reply_text": "继续留在当前上下文回答",
            "action_hint": f"CTX_ROUTE_STAY:{enc_prev}",
        },
    ]
    return prompt, opts


def _build_relock_historical_card_spec(prop: ContextBoundaryProposal) -> tuple[str, list[dict[str, Any]]]:
    enc_target = _encode_hint_token(prop.target_topic_summary)
    enc_prev = _encode_hint_token(prop.previous_topic_summary)
    prompt = (
        f"检测到你现在聊的话题与之前聊过的「{prop.target_topic_summary}」（{prop.target_context_id}）有关联，"
        f"而与刚才的「{prop.previous_topic_summary}」不同。是否精准锁定该历史上下文接着回答？"
    )
    opts = [
        {
            "option_id": f"CLARIFY:CTX_RELOCK:{prop.target_context_id}",
            "label": f"锁定历史话题：{prop.target_topic_summary[:16]}",
            "reply_text": f"锁定历史上下文 {prop.target_context_id}（{prop.target_topic_summary}）继续回答",
            "action_hint": f"CTX_ROUTE_RELOCK:{prop.target_context_id}:{enc_target}:{enc_prev}",
        },
        {
            "option_id": "CLARIFY:CTX_NEW",
            "label": "按全新话题单独开启上下文",
            "reply_text": f"开启新话题「{prop.target_topic_summary}」并继续回答",
            "action_hint": f"CTX_ROUTE_NEW:{enc_target}:{enc_prev}",
        },
        {
            "option_id": "CLARIFY:CTX_STAY",
            "label": "留在当前上下文直接回答",
            "reply_text": "继续留在当前上下文回答",
            "action_hint": f"CTX_ROUTE_STAY:{enc_prev}",
        },
    ]
    return prompt, opts


_CARD_SPEC_BUILDER_TABLE: dict[str, Callable[[ContextBoundaryProposal], tuple[str, list[dict[str, Any]]]]] = {
    "SHIFT_TO_NEW_CTX": _build_shift_new_card_spec,
    "RELOCK_HISTORICAL_CTX": _build_relock_historical_card_spec,
}


def try_adapt_context_switch_clarify(args: Mapping[str, Any], md_text: str = "") -> dict[str, Any] | None:
    """Adapt a Step-0 `[CTX_SWITCH|...]` `card.propose(CLARIFY_CHOICE)` call into an isolated boundary card."""
    raw_q = str(args.get("question") or md_text or "").strip()
    prop = parse_ctx_switch_question_tag(raw_q)
    if prop is None:
        return None
    builder = _CARD_SPEC_BUILDER_TABLE[prop.route_mode]
    prompt, action_opts = builder(prop)
    return {
        "kind": "clarify",
        "question": prompt,
        "options": [o["label"] for o in action_opts],
        "_fence_action_options": action_opts,
        "_card_title": f"正在切换话题：{prop.target_topic_summary}",
        "_allow_free_text_input": False,
        "_is_context_triage_precheck": True,
        "step_budget_exempt": True,
        "route_visibility": "INTERNAL_HIDDEN_ROUTE",
        "visibility_class": "INTERNAL_HIDDEN_ROUTE",
        "_ctx_boundary_proposal": {
            "route_mode": prop.route_mode,
            "previous_topic_summary": prop.previous_topic_summary,
            "target_topic_summary": prop.target_topic_summary,
            "target_context_id": prop.target_context_id,
        },
    }


def apply_context_triage_isolation_on_work(
    live_work: Any,
    dec: dict[str, Any],
    wrev: int,
    *,
    journal_root: Path | None = None,
) -> None:
    """Enforce zero multi-turn quota consumption and zero `<think>` / clarify card pollution on `context_id`."""
    if not isinstance(live_work, dict) or not dec.get("_is_context_triage_precheck"):
        return
    prop = dec.get("_ctx_boundary_proposal") if isinstance(dec.get("_ctx_boundary_proposal"), Mapping) else {}
    triage_revs = [int(x) for x in (live_work.get("_triage_clarify_revisions") or ()) if isinstance(x, int)]
    if int(wrev) not in triage_revs:
        triage_revs.append(int(wrev))
        live_work["_triage_exempt_model_calls"] = int(live_work.get("_triage_exempt_model_calls") or 0) + 1
        live_work["_triage_exempt_step_offset"] = int(live_work.get("_triage_exempt_step_offset") or 0) + 1
    live_work["_triage_clarify_revisions"] = triage_revs[-32:]
    live_work["_last_ctx_boundary_proposal"] = dict(prop)
    _persist_previous_topic_summary_if_ready(live_work, prop, journal_root)


def _persist_previous_topic_summary_if_ready(
    live_work: dict[str, Any],
    prop: Mapping[str, Any],
    journal_root: Path | None,
) -> None:
    prev_sum = str(prop.get("previous_topic_summary") or "").strip()
    cur_cid = resolve_canonical_active_context_id({}, live_work)
    topic_key = resolve_scope_topic_key({}, live_work)
    if not prev_sum:
        return
    live_work["_one_line_summary"] = prev_sum[:24]
    live_work["_active_context_summary"] = prev_sum[:160]
    if journal_root is not None and cur_cid:
        from xcsoa_runtime.workspace.highlight_memory_pool import update_context_epoch_summary_brief
        update_context_epoch_summary_brief(
            Path(journal_root),
            context_id=cur_cid,
            summary_brief=prev_sum,
            summary_source="STEP0_FAST_TRIAGE",
            topic_key=topic_key,
        )


def _resolve_journal_root_from_binding(binding: Any) -> Path | None:
    jroot = getattr(getattr(getattr(getattr(binding, "runtime", None), "controller", None), "journal", None), "root", None)
    return Path(jroot) if jroot is not None else None


def _sync_work_active_ctx_fields(work: dict[str, Any], cid: str, summary: str = "") -> None:
    work["_active_context_id"] = cid
    work["_active_ctx_id"] = cid
    if summary:
        work["_one_line_summary"] = summary[:24]
        work["_active_context_summary"] = summary[:160]


def _fold_prior_revisions_on_work(work: dict[str, Any], *, keep_from_revision: int) -> None:
    """Fold older revisions out of active verbatim dialogue window while preserving short handles on disk."""
    raw_vis = work.get("_route_visibility_by_rev")
    vis_map = dict(raw_vis) if isinstance(raw_vis, Mapping) else {}
    for r in range(1, max(1, int(keep_from_revision))):
        vis_map[str(r)] = "INTERNAL_HIDDEN_ROUTE"
    vis_map[str(int(keep_from_revision))] = "USER_VISIBLE"
    work["_route_visibility_by_rev"] = vis_map


def _extract_relocked_revision_set(wid: str, relocked_epoch: Mapping[str, Any]) -> set[int]:
    rev_map = relocked_epoch.get("work_revisions") if isinstance(relocked_epoch.get("work_revisions"), Mapping) else {}
    exact = rev_map.get(wid)
    if isinstance(exact, list) and exact:
        return {int(x) for x in exact if isinstance(x, int) or str(x).isdigit()}
    spans = relocked_epoch.get("work_revision_spans") if isinstance(relocked_epoch.get("work_revision_spans"), Mapping) else {}
    pair = spans.get(wid)
    return set(range(int(pair[0]), int(pair[1]) + 1)) if (isinstance(pair, list) and len(pair) == 2) else set()


def restore_relocked_revisions_on_work(
    work: dict[str, Any],
    relocked_epoch: Mapping[str, Any],
    *,
    buffered_question_rev: int,
) -> None:
    """Restore exact verbatim turns belonging to relocked `CTX_m` while excluding intervening `CTX_k` turns."""
    wid = str(work.get("id") or "")
    allowed_revs = _extract_relocked_revision_set(wid, relocked_epoch)
    triage_revs = {int(x) for x in (work.get("_triage_clarify_revisions") or ()) if isinstance(x, int)}
    vis_map: dict[str, str] = {}
    for r in range(1, max(1, int(buffered_question_rev))):
        keep = (r in allowed_revs) and (r not in triage_revs)
        vis_map[str(r)] = "USER_VISIBLE" if keep else "INTERNAL_HIDDEN_ROUTE"
    vis_map[str(int(buffered_question_rev))] = "USER_VISIBLE"
    work["_route_visibility_by_rev"] = vis_map


_restore_relocked_revisions_on_work = restore_relocked_revisions_on_work


def handle_ctx_route_new_hint(_actor: Any, binding: Any, work: dict[str, Any], payload: str) -> None:
    """Fold old `CTX_k` (preserving short handles), mint fresh `CTX_{k+1}`, and stage warm transition card patch."""
    parts = str(payload or "").split(":", 1)
    target_sum = _decode_hint_token(parts[0]) or "新开启话题"
    prev_sum = _decode_hint_token(parts[1]) if len(parts) > 1 else ""
    cur_rev = int(work.get("revision") or 1)
    buffered_rev = max(1, cur_rev - 1)
    jroot = _resolve_journal_root_from_binding(binding)
    next_cid = _mint_fresh_epoch_for_topic_shift(jroot, work, target_sum=target_sum, prev_sum=prev_sum, buffered_rev=buffered_rev)
    _fold_prior_revisions_on_work(work, keep_from_revision=buffered_rev)
    _sync_work_active_ctx_fields(work, next_cid, target_sum)
    work["_ctx_triage_resolved_rev"] = cur_rev
    work.pop("_relocked_context_id", None)
    work.pop("_relocked_ctx_packet", None)
    work["_custom_choice_card_patch"] = build_greyed_out_patch_card(
        original_title=f"切换成功｜已开启新话题：{target_sum[:22]}",
        chosen_label=f"开启新话题（{next_cid}）",
        body_text=f"切换成功，已为你开启独立新话题上下文「{target_sum}」（旧话题短号牌已保留归档），正在为你解答…",
        template="green",
    )


def _mint_fresh_epoch_for_topic_shift(
    jroot: Path | None,
    work: dict[str, Any],
    *,
    target_sum: str,
    prev_sum: str,
    buffered_rev: int,
) -> str:
    if jroot is None:
        return "CTX2"
    from xcsoa_runtime.workspace.highlight_memory_pool import (
        ensure_active_context_epoch,
        list_context_epochs,
        update_context_epoch_summary_brief,
    )
    wid = str(work.get("id") or "")
    topic_key = resolve_scope_topic_key({}, work)
    existing = list_context_epochs(jroot, topic_key=topic_key)
    cur_cid = _seed_or_pick_current_epoch_id(jroot, wid, existing, work, prev_sum, buffered_rev, topic_key)
    if cur_cid and prev_sum:
        update_context_epoch_summary_brief(
            jroot, context_id=cur_cid, summary_brief=prev_sum, summary_source="TOPIC_SHIFT_FOLD", topic_key=topic_key,
        )
    ep = ensure_active_context_epoch(
        jroot,
        work_id=wid,
        work_revision=buffered_rev,
        goal=target_sum,
        force_new_epoch=True,
        fold_reason="FAST_STEP0_TOPIC_SHIFT",
        topic_key=topic_key,
    )
    return str(ep.get("context_id") or "CTX2")


def _seed_or_pick_current_epoch_id(
    jroot: Path,
    wid: str,
    existing: list[dict[str, Any]],
    work: Mapping[str, Any],
    prev_sum: str,
    buffered_rev: int,
    topic_key: str,
) -> str:
    if existing:
        return resolve_canonical_active_context_id({}, work) if (work.get("_active_context_id") or work.get("_active_ctx_id")) else str(existing[-1].get("context_id") or "")
    from xcsoa_runtime.workspace.highlight_memory_pool import ensure_active_context_epoch
    seeded = ensure_active_context_epoch(
        jroot, work_id=wid, work_revision=max(1, buffered_rev - 1), goal=prev_sum or "先前讨论话题", topic_key=topic_key,
    )
    return str(seeded.get("context_id") or "CTX1")


def handle_ctx_route_relock_hint(_actor: Any, binding: Any, work: dict[str, Any], payload: str) -> None:
    """Relock historical `CTX_m`, compile its anchor packet for immediate answer, and patch warm transition copy."""
    parts = str(payload or "").split(":", 2)
    target_cid = parts[0].strip().upper() if parts else "CTX1"
    target_sum = _decode_hint_token(parts[1]) if len(parts) > 1 else "历史关联话题"
    prev_sum = _decode_hint_token(parts[2]) if len(parts) > 2 else ""
    cur_rev = int(work.get("revision") or 1)
    buffered_rev = max(1, cur_rev - 1)
    jroot = _resolve_journal_root_from_binding(binding)
    relocked = _apply_historical_epoch_relock(jroot, work, target_cid=target_cid, target_sum=target_sum, prev_sum=prev_sum)
    restore_relocked_revisions_on_work(work, relocked, buffered_question_rev=buffered_rev)
    _sync_work_active_ctx_fields(work, target_cid, target_sum)
    work["_relocked_context_id"] = target_cid
    work["_relocked_ctx_packet"] = relocked
    work["_ctx_triage_resolved_rev"] = cur_rev
    work["_custom_choice_card_patch"] = build_greyed_out_patch_card(
        original_title="切换成功，正在编译过去上下文来回答",
        chosen_label=f"锁定历史话题：{target_sum[:18]}（{target_cid}）",
        body_text=f"切换成功，正在编译过去上下文「{target_sum}」（{target_cid}），我在寻找过往的信息以便于更好回答你…",
        template="green",
    )


def _apply_historical_epoch_relock(
    jroot: Path | None,
    work: dict[str, Any],
    *,
    target_cid: str,
    target_sum: str,
    prev_sum: str,
) -> dict[str, Any]:
    if jroot is None:
        return {"context_id": target_cid, "summary_brief": target_sum, "pinned_source_refs": []}
    from xcsoa_runtime.workspace.highlight_memory_pool import relock_historical_context_epoch
    topic_key = resolve_scope_topic_key({}, work)
    res = relock_historical_context_epoch(
        jroot,
        target_context_id=target_cid,
        work_id=str(work.get("id") or ""),
        work_revision=int(work.get("revision") or 1),
        target_summary=target_sum,
        previous_summary=prev_sum,
        topic_key=topic_key,
    )
    return dict(res) if isinstance(res, Mapping) else {"context_id": target_cid, "summary_brief": target_sum, "pinned_source_refs": []}


def handle_ctx_route_stay_hint(_actor: Any, binding: Any, work: dict[str, Any], payload: str) -> None:
    """Keep active `CTX_k` unchanged, mark Step-0 triage resolved for this turn, and patch warm confirmation copy."""
    prev_sum = _decode_hint_token(payload)
    jroot = _resolve_journal_root_from_binding(binding)
    cur_cid = resolve_canonical_active_context_id({}, work)
    topic_key = resolve_scope_topic_key({}, work)
    if jroot is not None and prev_sum:
        from xcsoa_runtime.workspace.highlight_memory_pool import update_context_epoch_summary_brief
        update_context_epoch_summary_brief(
            jroot, context_id=cur_cid, summary_brief=prev_sum, summary_source="TOPIC_STAY_CONFIRM", topic_key=topic_key,
        )
    _sync_work_active_ctx_fields(work, cur_cid, prev_sum)
    work["_ctx_triage_resolved_rev"] = int(work.get("revision") or 1)
    work.pop("_relocked_context_id", None)
    work.pop("_relocked_ctx_packet", None)
    work["_custom_choice_card_patch"] = build_greyed_out_patch_card(
        original_title="已确认继续沿用当前话题上下文",
        chosen_label=f"继续当前上下文（{cur_cid}）",
        body_text="好的，继续沿用当前话题上下文为你解答刚才的问题…",
        template="wathet",
    )
