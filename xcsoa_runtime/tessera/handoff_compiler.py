"""Deterministic/FAST-assisted 50k Context Handoff Packet compiler within one Work or DERIVED_FROM child.

Zero fabricated SourceRefs: every pinned_source_ref must exist in the verified input dependencies.
"""
from __future__ import annotations

from typing import Any
from xcsoa_runtime.workspace.storage import canonical, digest
from xcsoa_runtime.tessera.context_chain_compiler import estimate_utf8_tokens

HANDOFF_SCHEMA = "XUANWU_HANDOFF_PACKET_V1"
SOFT_HANDOFF_TOKENS = 50_000
MAX_PACKET_TOKENS = 2_500


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def should_rollover_context(measured_input_tokens: int, *, soft_limit: int = SOFT_HANDOFF_TOKENS) -> bool:
    return type(measured_input_tokens) is int and measured_input_tokens >= soft_limit


def hinge_threshold_for(max_input_tokens: int) -> int:
    """Adaptive Level-1 Hinge freeze threshold (~18k on 32k FAST, 38k cap on 262k DEEP)."""
    return min(38_000, max(4_000, int(max_input_tokens * 0.58)))


def handoff_threshold_for(max_input_tokens: int) -> int:
    """Adaptive Level-2 8-section handoff rollover threshold (~24k on 32k FAST, 50k on 262k DEEP)."""
    return min(SOFT_HANDOFF_TOKENS, max(6_000, int(max_input_tokens * 0.76)))


def has_open_human_card(work: dict[str, Any]) -> bool:
    """Block background rollover compaction when an unconfirmed human choice/clarify card is pending."""
    if not isinstance(work, dict):
        return False
    if work.get("pending_choice_card") and not work.get("pending_choice_card_superseded"):
        return True
    if work.get("state") == "PAUSED" and work.get("wait_reason") in ("CLARIFY", "CARD_CONFIRMATION"):
        return True
    return False


def _extract_hinge_source_label(ob: dict[str, Any]) -> str:
    res = ob.get("result") if isinstance(ob.get("result"), dict) else {}
    tool_or_out = str(ob.get("tool_name") or ob.get("tool_ref") or ob.get("output_type") or "tool").strip()
    chan_or_schema = str(res.get("channel") or res.get("archive_schema") or res.get("scope") or "").strip()
    return f"{tool_or_out}/{chan_or_schema}" if chan_or_schema else tool_or_out


def _extract_hinge_handles_brief(ob: dict[str, Any]) -> str:
    res = ob.get("result") if isinstance(ob.get("result"), dict) else {}
    handles: list[str] = []
    rows = list(res.get("items") or ()) + list(res.get("documents") or ()) + list(res.get("passages") or ())
    for item in rows[:4]:
        if isinstance(item, dict):
            h = str(item.get("handle") or item.get("continuity_ref") or item.get("artifact_id") or item.get("bundle_id") or item.get("context_id") or "").strip()
            if h and h not in handles:
                handles.append(h)
    return ",".join(handles[:4]) if handles else "无外部短号牌"


def _build_lineage_hinge_anchor(ob: dict[str, Any], handle: str, raw_len: int, wm_ref: str) -> str:
    src_label = _extract_hinge_source_label(ob)[:48]
    handles_brief = _extract_hinge_handles_brief(ob)[:64]
    sha12 = digest(ob.get("result"))[:12]
    return (
        f"[✓ 血缘铰链 {handle}｜来源:{src_label}｜产出号牌:{handles_brief}｜指纹:{sha12}｜原文已冻结归档（{raw_len}B） -> "
        f"结论已凝练入 {wm_ref}（派生状态，非原始全文）；"
        f"仅核对原字句时调 context.search(expand_handles=[\"{handle}\"])]"
    )


def fold_consumed_observations_hinge(
    observations: list[dict[str, Any]],
    *,
    work_memories: list[str] | tuple[str, ...] = (),
    min_chars: int = 1200,
    keep_latest: int = 1,
) -> tuple[list[dict[str, Any]], int]:
    """Fold consumed long prior-turn tool observations in-place into provenance-bearing Lineage Hinge anchors."""
    if not observations:
        return [], 0
    wm_ref = f"WM:{work_memories[-1]}" if work_memories else "当前工单记忆"
    folded_count = 0
    result: list[dict[str, Any]] = []
    cutoff = max(0, len(observations) - keep_latest)
    for idx, ob in enumerate(observations):
        if not isinstance(ob, dict):
            result.append(ob)
            continue
        if idx < cutoff and not ob.get("_hinge_folded"):
            raw_len = len(canonical(ob.get("result")))
            if raw_len >= min_chars:
                folded_ob = dict(ob)
                folded_ob["_hinge_folded"] = _build_lineage_hinge_anchor(ob, f"E{idx + 1}", raw_len, wm_ref)
                result.append(folded_ob)
                folded_count += 1
                continue
        result.append(ob)
    return result, folded_count


def _collect_lineage_parent_work_ids(work: dict[str, Any], prior_hinge: dict[str, Any]) -> list[str]:
    out: list[str] = [str(x) for x in (prior_hinge.get("parent_work_ids") or ()) if str(x).strip()]
    meta = work.get("_lineage_spine_meta") if isinstance(work.get("_lineage_spine_meta"), dict) else {}
    cands = (
        list(work.get("parent_work_ids") or ())
        + list(work.get("lineage_parent_work_ids") or ())
        + [work.get("parent_work_id"), work.get("derived_from_work_id"), work.get("_l3_parent_work_id"), meta.get("parent_work_id")]
    )
    for item in cands:
        s = str(item or "").strip()
        if s and s != str(work.get("id") or "") and s not in out:
            out.append(s)
    return out[-4:]


def _collect_lineage_epoch_chain(work: dict[str, Any], prior_packet: dict[str, Any] | None, prior_hinge: dict[str, Any]) -> list[str]:
    prior = prior_packet if isinstance(prior_packet, dict) else {}
    cands = (
        list(prior_hinge.get("epoch_chain") or ())
        + [prior.get("folded_context_id"), prior.get("active_context_id")]
        + list(work.get("_folded_context_ids") or ())
        + [work.get("_active_ctx_id")]
    )
    out: list[str] = []
    for cid in cands:
        s = str(cid or "").strip()
        if s and s not in out:
            out.append(s)
    return out[-8:]


def _collect_lineage_cbr_refs(work: dict[str, Any], prior_hinge: dict[str, Any]) -> list[str]:
    out: list[str] = [str(x) for x in (prior_hinge.get("carried_cbr_refs") or ()) if str(x).strip()]
    for ref in list(work.get("_carried_cbr_refs") or ()):
        s = str(ref or "").strip()
        if s and s not in out:
            out.append(s)
    for ob in (work.get("observations") or ()):
        _append_obs_cbr_refs(ob, out)
    return out[:6]


def _append_obs_cbr_refs(ob: Any, out: list[str]) -> None:
    res = ob.get("result") if isinstance(ob, dict) and isinstance(ob.get("result"), dict) else {}
    for item in list(res.get("items") or ())[:6]:
        if isinstance(item, dict):
            cref = str(item.get("continuity_ref") or "").strip()
            if cref and cref not in out:
                out.append(cref)


def _collect_work_exhausted_channels(work: dict[str, Any]) -> list[str]:
    by_rev = work.get("_recall_probe_ledger_by_rev")
    if not isinstance(by_rev, dict):
        return []
    ledger = by_rev.get(str(int(work.get("revision") or 1)))
    if not isinstance(ledger, dict):
        return []
    dead = {str(c).strip() for c in (ledger.get("global_dead_channels") or ()) if str(c).strip()}
    for chans in (ledger.get("dead_by_qfp") or {}).values():
        dead.update(str(c).strip() for c in (chans or ()) if str(c).strip())
    return sorted(dead)


def _build_handoff_lineage_hinge(work: dict[str, Any], prior_packet: dict[str, Any] | None) -> dict[str, Any]:
    prior_hinge = prior_packet.get("lineage_hinge") if isinstance(prior_packet, dict) and isinstance(prior_packet.get("lineage_hinge"), dict) else {}
    meta = work.get("_lineage_spine_meta") if isinstance(work.get("_lineage_spine_meta"), dict) else {}
    origin_work_id = str(
        prior_hinge.get("origin_work_id")
        or work.get("_origin_work_id")
        or work.get("_l3_origin_work_id")
        or meta.get("origin_work_id")
        or work.get("parent_work_id")
        or work.get("id")
        or ""
    )
    return {
        "origin_work_id": origin_work_id,
        "parent_work_ids": _collect_lineage_parent_work_ids(work, prior_hinge),
        "epoch_chain": _collect_lineage_epoch_chain(work, prior_packet, prior_hinge),
        "carried_cbr_refs": _collect_lineage_cbr_refs(work, prior_hinge),
        "exhausted_channels": _collect_work_exhausted_channels(work),
    }


def compile_context_handoff_v2(
    *,
    work: dict[str, Any],
    dialogue_turns: list[dict[str, Any]],
    verified_dependencies: list[dict[str, Any]],
    prior_packet: dict[str, Any] | None = None,
    rejected_paths: list[str] | None = None,
    confirmed_parameters: list[str] | None = None,
    next_actions: list[str] | None = None,
    active_role: str = "FAST",
    reject_unverified_refs: bool = False,
) -> dict[str, Any]:
    """Compile 8-section structured handoff notebook (Sections 1-4 hard host ledger, 5-8 distilled)."""
    base = compile_context_handoff(
        work=work,
        dialogue_turns=dialogue_turns,
        verified_dependencies=verified_dependencies,
        prior_packet=prior_packet,
        reject_unverified_refs=reject_unverified_refs,
    )
    import re
    params = list(confirmed_parameters or ())
    if not params:
        for turn in dialogue_turns:
            txt = f"{turn.get('user_text', '')} {turn.get('assistant_text', '')}"
            for hit in re.findall(r"(?:\b\d{3,5}K\b|\b0\.\d{2,4}\b|\b\d+(?:\.\d+)?(?:ms|GB|kHz|bit|fps)\b)", txt):
                if hit not in params and len(params) < 12:
                    params.append(hit)
    base["sealed_revision_range"] = [1, int(work.get("revision", 1))]
    base["active_role"] = active_role
    base["open_obligations"] = list(base.get("open_loops") or ())
    base["confirmed_parameters"] = params
    base["rejected_paths"] = list(rejected_paths or ())[:6]
    base["next_actions"] = list(next_actions or ())[:5]
    base["lineage_hinge"] = _build_handoff_lineage_hinge(work, prior_packet)
    base["packet_sha256"] = digest({k: v for k, v in base.items() if k != "packet_sha256"})
    return base


def compile_context_handoff(
    *,
    work: dict[str, Any],
    dialogue_turns: list[dict[str, Any]],
    verified_dependencies: list[dict[str, Any]],
    prior_packet: dict[str, Any] | None = None,
    reject_unverified_refs: bool = False,
) -> dict[str, Any]:
    """Build a bounded <=2500-token handoff packet anchored strictly to verified L1 message_refs."""
    legal_refs = {
        dep["message_ref"]: {
            "source_ref": dep["source_ref"],
            "message_ref": dep["message_ref"],
            "message_revision": dep.get("message_revision", 1),
            "content_sha256": dep["content_sha256"],
        }
        for dep in verified_dependencies
        if isinstance(dep, dict)
        and isinstance(dep.get("source_ref"), str)
        and dep["source_ref"]
        and isinstance(dep.get("message_ref"), str)
        and dep["message_ref"]
        and _is_hex64(dep.get("content_sha256"))
    }

    pinned_refs: list[dict[str, Any]] = []
    confirmed_exchanges: list[dict[str, str]] = []
    open_loops: list[str] = []

    if isinstance(prior_packet, dict) and prior_packet.get("schema") == HANDOFF_SCHEMA:
        for old_ref in prior_packet.get("pinned_source_refs", ()):
            if isinstance(old_ref, dict) and old_ref.get("message_ref") in legal_refs and len(pinned_refs) < 16:
                anchor = legal_refs[old_ref["message_ref"]]
                if anchor not in pinned_refs:
                    pinned_refs.append(anchor)
            elif reject_unverified_refs and isinstance(old_ref, dict):
                raise ValueError(f"UNVERIFIED_HANDOFF_SOURCE_REF:{old_ref.get('message_ref')}")
        for old_turn in prior_packet.get("confirmed_exchanges", ())[-4:]:
            if isinstance(old_turn, dict):
                confirmed_exchanges.append(dict(old_turn))

    for turn in dialogue_turns:
        turn_refs = list(turn.get("user_message_refs") or ())
        single_ref = turn.get("user_message_ref")
        if single_ref and single_ref not in turn_refs:
            turn_refs.insert(0, single_ref)
        valid_turn = True
        for mref in turn_refs:
            if mref in legal_refs:
                if len(pinned_refs) < 16:
                    anchor = legal_refs[mref]
                    if anchor not in pinned_refs:
                        pinned_refs.append(anchor)
            else:
                valid_turn = False
                if reject_unverified_refs:
                    raise ValueError(f"UNVERIFIED_HANDOFF_SOURCE_REF:{mref}")
        if not valid_turn and turn_refs:
            continue
        u_txt = (turn.get("user_text") or "").strip()
        a_txt = (turn.get("assistant_text") or "").strip()
        if u_txt and a_txt:
            confirmed_exchanges.append(
                {
                    "turn": str(turn.get("context_turn")),
                    "user_brief": u_txt[:240],
                    "assistant_conclusion": a_txt[:360],
                }
            )
        elif u_txt and not a_txt:
            open_loops.append(u_txt[:240])

    def _make_packet(exchanges: list[dict[str, str]], loops: list[str], pins: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "schema": HANDOFF_SCHEMA,
            "work_id": work["id"],
            "up_to_work_revision": work.get("revision", 1),
            "goal": (work.get("goal") or "")[:300],
            "confirmed_exchanges": exchanges,
            "open_loops": loops,
            "pinned_source_refs": pins,
        }

    kept_loops = open_loops[-5:]
    while len(confirmed_exchanges) > 1:
        candidate = _make_packet(confirmed_exchanges, kept_loops, pinned_refs)
        if estimate_utf8_tokens(canonical(candidate)) <= MAX_PACKET_TOKENS:
            break
        confirmed_exchanges.pop(0)

    packet = _make_packet(confirmed_exchanges, kept_loops, pinned_refs)
    if estimate_utf8_tokens(canonical(packet)) > MAX_PACKET_TOKENS and confirmed_exchanges:
        last = confirmed_exchanges[-1]
        packet = _make_packet(
            [
                {
                    "turn": last["turn"],
                    "user_brief": last["user_brief"][:120],
                    "assistant_conclusion": last["assistant_conclusion"][:180],
                }
            ],
            kept_loops[-2:],
            pinned_refs[:8],
        )
    packet["packet_sha256"] = digest(packet)
    return packet
