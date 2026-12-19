"""OD-06 F0 Summary Markdown formatter, parser & M03-gated tri-anchor expander.

Enforces:
1. Member/multi-user actions occupy primary prose space;
2. Model's own action/proposal is capped to 1 sentence (<= 200 chars);
3. Binds user message_refs + model assistant_output_ids + cross-topic related_bundle_ids;
4. Retains DERIVED SUMMARY — NOT SOURCE OF TRUTH epistemic marker (UM01);
5. Re-verifies M03 authorization on every message_ref during expansion (zero revoked leak).
"""
from __future__ import annotations

import json
from typing import Any, Callable

MAX_MODEL_ONE_LINER_CHARS = 200
DERIVED_MARKER = "DERIVED SUMMARY — NOT SOURCE OF TRUTH"


def clamp_model_one_liner(model_summary: str) -> str:
    """Enforce single-sentence <=200-char cap on model self-action summary."""
    cleaned = " ".join((model_summary or "").strip().splitlines()).strip()
    if not cleaned:
        return "玄武尚未在该片段生成终局方案。"
    for sep in ("。", "；", "！", "？", "\n"):
        pos = cleaned.find(sep)
        if 8 <= pos < MAX_MODEL_ONE_LINER_CHARS:
            cleaned = cleaned[: pos + 1]
            break
    if len(cleaned) > MAX_MODEL_ONE_LINER_CHARS:
        cleaned = cleaned[: MAX_MODEL_ONE_LINER_CHARS - 1] + "…"
    return cleaned


def extract_model_prose_from_f0_markdown(markdown_text: str) -> str:
    """Return the model action section from an F0 Summary .md for <=200-char verification."""
    marker = "## 玄武动作一句话记录\n"
    pos = markdown_text.find(marker)
    if pos == -1:
        return ""
    tail = markdown_text[pos + len(marker) :]
    footer = tail.find("\n\n**")
    if footer != -1:
        tail = tail[:footer]
    return tail.strip()


def render_f0_summary_markdown(
    *,
    bundle_id: str,
    thread_id: str,
    member_actions_markdown: str,
    model_one_liner: str,
    message_refs: list[str],
    assistant_output_ids: list[str],
    related_bundle_ids: list[str] | None = None,
) -> str:
    """Render standard F0 Summary .md with machine-readable tri-anchor header and UM01 derived marker."""
    anchors = {
        "schema": "XUANWU_F0_SUMMARY_MD_V2",
        "bundle_id": bundle_id,
        "thread_id": thread_id,
        "message_refs": list(dict.fromkeys(message_refs)),
        "assistant_output_ids": list(dict.fromkeys(assistant_output_ids)),
        "related_bundle_ids": list(dict.fromkeys(related_bundle_ids or ())),
        "epistemic_status": "DERIVED_NOT_WORLD_FACT",
    }
    member_body = (member_actions_markdown or "").strip() or "- 成员进行了常规沟通。"
    one_liner = clamp_model_one_liner(model_one_liner)
    return (
        f"<!-- XUANWU_F0_ANCHORS: {json.dumps(anchors, ensure_ascii=False, separators=(',', ':'))} -->\n"
        f"# 话题进展摘要（{bundle_id}） — {DERIVED_MARKER}\n\n"
        f"## 成员与并发协作进展\n{member_body}\n\n"
        f"## 玄武动作一句话记录\n{one_liner}\n\n"
        f"**{DERIVED_MARKER}**\n"
    )


def parse_f0_summary_anchors(markdown_text: str) -> dict[str, Any]:
    """Extract bound message_refs, assistant_output_ids, and related_bundle_ids for L2 tool hydration."""
    prefix = "<!-- XUANWU_F0_ANCHORS: "
    suffix = " -->"
    if isinstance(markdown_text, str):
        start = markdown_text.find(prefix)
        if start != -1:
            end = markdown_text.find(suffix, start)
            if end != -1:
                try:
                    data = json.loads(markdown_text[start + len(prefix) : end])
                    if isinstance(data, dict) and data.get("schema") == "XUANWU_F0_SUMMARY_MD_V2":
                        return data
                except ValueError:
                    pass
    return {"message_refs": [], "assistant_output_ids": [], "related_bundle_ids": []}


def expand_f0_summary_with_m03(
    markdown_text: str,
    *,
    read_authorized_message: Callable[[str], dict[str, Any] | None],
    read_authorized_output: Callable[[str], dict[str, Any] | None],
    registry: Any = None,
    strict_reject_on_revoked: bool = False,
) -> dict[str, Any]:
    """Hydrate bound L1 messages and OutputRecords under live M03 authorization.

    Any revoked/unauthorized message_ref is strictly withheld (or raises PermissionError
    when strict_reject_on_revoked=True) so summary expansion never leaks revoked L1 text.
    """
    anchors = parse_f0_summary_anchors(markdown_text)
    messages: list[dict[str, Any]] = []
    outputs: list[dict[str, Any]] = []
    withheld_message_refs: list[str] = []

    for mref in anchors.get("message_refs", ()):
        try:
            row = read_authorized_message(mref)
        except PermissionError:
            if strict_reject_on_revoked:
                raise
            row = None
        if row is None:
            if strict_reject_on_revoked:
                raise PermissionError(f"M03_REVOKED_OR_UNAUTHORIZED_MESSAGE:{mref}")
            withheld_message_refs.append(mref)
            continue
        handle = None
        if registry is not None and hasattr(registry, "register_message"):
            handle = registry.register_message(
                mref,
                source_ref=row.get("source_ref", "chat-current"),
                message_revision=int(row.get("message_revision", 1)),
                content_sha256=row["content_sha256"],
            )
        messages.append(
            {
                "handle": handle,
                "message_ref": mref,
                "author_id": row.get("member_id") or row.get("author_id"),
                "content": row.get("content", ""),
                "content_sha256": row.get("content_sha256"),
                "message_revision": int(row.get("message_revision", 1)),
                "source_version": int(row.get("source_version", 1)),
            }
        )

    for oid in anchors.get("assistant_output_ids", ()):
        out_row = read_authorized_output(oid)
        if out_row is None:
            continue
        handle = None
        if registry is not None and hasattr(registry, "register_output"):
            handle = registry.register_output(
                oid,
                work_id=out_row.get("work_id", ""),
                body_sha256=out_row.get("body_sha256", ""),
            )
        outputs.append(
            {
                "handle": handle,
                "output_id": oid,
                "work_id": out_row.get("work_id"),
                "text": out_row.get("text", ""),
                "body_sha256": out_row.get("body_sha256", ""),
            }
        )

    return {
        "bundle_id": anchors.get("bundle_id"),
        "thread_id": anchors.get("thread_id"),
        "related_bundle_ids": list(anchors.get("related_bundle_ids", ())),
        "messages": messages,
        "assistant_outputs": outputs,
        "withheld_message_refs": withheld_message_refs,
    }


def write_multi_facet_f0_markdowns(
    markdown_store: Any,
    *,
    bundle_id: str,
    thread_id: str,
    facets: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Persist 1..K thematic facet .md files as summaries/<bundle_id>-<facet_sha256>.md."""
    import hashlib
    written: list[dict[str, Any]] = []
    for facet in facets:
        tag = str(facet.get("facet_tag") or "general").strip()
        md_text = render_f0_summary_markdown(
            bundle_id=bundle_id,
            thread_id=thread_id,
            member_actions_markdown=f"### 主题切面：{tag}\n" + str(facet.get("member_actions_markdown") or ""),
            model_one_liner=str(facet.get("model_one_liner") or ""),
            message_refs=list(facet.get("message_refs") or ()),
            assistant_output_ids=list(facet.get("assistant_output_ids") or ()),
            related_bundle_ids=list(facet.get("related_bundle_ids") or ()),
        )
        sha = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
        target = markdown_store._versioned_target(bundle_id, sha)
        art = markdown_store._write_target(target, bundle_id, md_text)
        written.append(
            {
                "bundle_id": bundle_id,
                "facet_tag": tag,
                "relpath": art.relpath,
                "path": str(art.path),
                "sha256": art.sha256,
                "message_refs": list(facet.get("message_refs") or ()),
                "attachment_handles": list(facet.get("attachment_handles") or ()),
                "markdown": md_text,
            }
        )
    try:
        from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
        _ow_tap(tap_id=3, layer_enum=3, origin_db_family="F0_BIDIRECTIONAL_MD", origin_db_relpath=f"derived_cache/{bundle_id}/f0_facets.md", origin_table_or_stream="multi_facet_markdown", origin_primary_key=str(bundle_id), primary_keys={"bundle_id": str(bundle_id), "thread_id": str(thread_id or "")}, payload={"facet_count": len(written), "handles": [w.get("summary_handle") or w.get("facet_tag") for w in written if isinstance(w, dict)]}, fact_plane_bitmap=0b1000)
    except Exception:
        pass
    return written


def compute_f0_rank_score(
    *,
    dense_cosine: float = 0.0,
    lexical_rrf: float = 0.0,
    relation_signal: float = 0.0,
    attachment_nameplate_hit: bool = False,
    continuity_graph_proximity: float | None = None,
) -> float:
    """Compute bounded [0.00, 1.00] topology-boosted 3-way hybrid RRF score (v2 + legacy compatible)."""
    d = max(0.0, min(1.0, float(dense_cosine)))
    l = max(0.0, min(1.0, float(lexical_rrf)))
    if continuity_graph_proximity is not None:
        p = max(0.0, min(1.0, float(continuity_graph_proximity)))
        score = 0.45 * d + 0.30 * l + 0.25 * p
        return round(max(0.0, min(1.0, score)), 4)
    r = max(0.0, min(1.0, float(relation_signal)))
    att_bonus = 0.12 if attachment_nameplate_hit else 0.0
    score = 0.45 * d + 0.30 * l + 0.13 * r + att_bonus
    return round(max(0.0, min(1.0, score)), 4)


def compute_continuity_graph_proximity(
    candidate: dict[str, Any],
    *,
    active_continuity_refs: set[str] | frozenset[str] = frozenset(),
    active_context_ids: set[str] | frozenset[str] = frozenset(),
    active_thread_ids: set[str] | frozenset[str] = frozenset(),
    active_attachment_refs: set[str] | frozenset[str] = frozenset(),
) -> float:
    """Compute [0.0, 1.0] continuity topology proximity along shared CBR_* / CTX* / thread / ATT* bridges."""
    prox = 0.0
    if str(candidate.get("continuity_ref") or "") in active_continuity_refs:
        prox = max(prox, 1.0)
    if str(candidate.get("context_epoch_id") or candidate.get("context_id") or "") in active_context_ids:
        prox = max(prox, 0.85)
    if str(candidate.get("thread_ref") or candidate.get("thread_id") or "") in active_thread_ids:
        prox = max(prox, 0.72)
    cand_atts = {str(a) for a in (candidate.get("attachment_occurrences") or ()) if a}
    if cand_atts and (cand_atts & set(active_attachment_refs)):
        prox = max(prox, 0.90)
    return round(prox, 4)


def format_f0_rank_candidate_line(
    handle: str,
    *,
    score: float,
    facet_tag: str,
    evidence_hint: str,
    attachments: list[str] | tuple[str, ...] = (),
) -> str:
    att_str = ",".join(attachments) if attachments else "无"
    return f"[{handle} | F0_RANK_SCORE={score:.2f} | 主题切面:{facet_tag} | 命中依据:{evidence_hint[:60]} | 关联附件:{att_str}]"


def decide_f0_rank_action(scored_candidates: list[dict[str, Any]]) -> dict[str, Any]:
    """Deterministic 3-tier selector over F0_RANK_SCORE candidates."""
    ordered = sorted(scored_candidates, key=lambda x: float(x.get("f0_rank_score", 0.0)), reverse=True)
    if not ordered:
        _act = {"action": "CONTINUITY_FALLBACK_ASYNC_F0", "top_score": 0.0, "selected": None, "candidates": []}
    else:
        top1 = float(ordered[0].get("f0_rank_score", 0.0))
        top2 = float(ordered[1].get("f0_rank_score", 0.0)) if len(ordered) >= 2 else 0.0
        if top1 >= 0.80 and (len(ordered) == 1 or (top1 - top2) >= 0.15):
            _act = {"action": "DIRECT_PICK", "top_score": top1, "selected": ordered[0], "candidates": ordered[:3]}
        elif len(ordered) >= 2 and top1 >= 0.65 and top2 >= 0.65 and (top1 - top2) < 0.15:
            _act = {"action": "DISAMBIGUATION_CARD", "top_score": top1, "selected": None, "candidates": ordered[:3]}
        elif top1 >= 0.55:
            _act = {"action": "DIRECT_PICK", "top_score": top1, "selected": ordered[0], "candidates": ordered[:3]}
        else:
            _act = {"action": "CONTINUITY_FALLBACK_ASYNC_F0", "top_score": top1, "selected": None, "candidates": ordered[:3]}
    try:
        from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
        _ow_tap(tap_id=3, layer_enum=3, origin_db_family="F0_BIDIRECTIONAL_MD", origin_db_relpath="derived_cache/f0_rank_action.md", origin_table_or_stream="multi_facet_markdown", origin_primary_key=str((_act.get("selected") or {}).get("handle") or _act["action"]), numeric_telemetry={"f0_rank_top1": float(_act["top_score"]), "candidate_count": len(ordered)}, payload={"action": _act["action"], "top_score": _act["top_score"]}, fact_plane_bitmap=0b1000)
    except Exception:
        pass
    return _act
