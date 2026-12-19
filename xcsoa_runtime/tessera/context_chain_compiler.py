"""1-Work-to-N-Contexts lossless dialogue turn pairing over existing L1 and OutputRecords.

No new database, no schema mutation, and zero writes to work_memory.
Pairs committed foreground inputs on one work_id with VISIBLE ASSISTANT_FINAL
bodies in output.sqlite (output_parts) by exact causal (work_id, work_revision).
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone, timedelta
import hashlib
import json
import re
from typing import Any, Callable

_THINK_TAG_RE = re.compile(r"<think>.*?</think>\s*", flags=re.DOTALL)
_CST = timezone(timedelta(hours=8))

_TEMPORAL_CUE_RE = re.compile(
    r"(?:几点|什么时候|几分|隔了多久|多久前|间隔|时间差|哪一?版先|谁先发|刚才.*时间|昨天|上周|前天|最新那版|最早那版)"
)


def strip_residual_think_tags(text: str) -> str:
    if not isinstance(text, str):
        return ""
    cleaned = _THINK_TAG_RE.sub("", text)
    if "<think>" in cleaned:
        cleaned = cleaned.split("<think>", 1)[0]
    return cleaned.strip()


def has_temporal_reveal_cue(text: str) -> bool:
    return bool(isinstance(text, str) and _TEMPORAL_CUE_RE.search(text))


def format_attachment_nameplate(
    *,
    handle: str,
    filename: str,
    sha256: str = "",
    speaker: str = "",
    chat_label: str = "私聊",
    message_handle: str = "",
    media_kind: str = "file",
) -> str:
    sha8 = (sha256 or "")[:8] or "pending"
    who = f"{chat_label}·{speaker}" if speaker else chat_label
    m_part = f" | {message_handle}" if message_handle else ""
    if media_kind == "image":
        return f"[来源:{who}{m_part} | 历史图片 {handle}: {filename or 'image'} | sha:{sha8}]"
    return f"[来源:{who}{m_part} | 附件 {handle}: {filename or 'file'} | sha:{sha8}]"


def _origin_create_ms(row: dict[str, Any] | None, *, fallback_ms: int = 0) -> int:
    """Strictly use immutable origin_create_time_ms (never platform_update_time_ms)."""
    if not isinstance(row, dict):
        return int(fallback_ms or 0)
    origin = row.get("origin") if isinstance(row.get("origin"), dict) else {}
    for val in (
        origin.get("origin_create_time_ms"),
        row.get("origin_create_time_ms"),
        origin.get("message_create_time_ms"),
        origin.get("create_time_ms"),
        row.get("create_time_ms"),
    ):
        if isinstance(val, int) and val > 0:
            return val
    occ = row.get("occurred_at")
    if isinstance(occ, int) and occ > 0:
        return occ
    if isinstance(occ, str) and occ.strip():
        try:
            return int(datetime.fromisoformat(occ.replace("Z", "+00:00")).timestamp() * 1000)
        except ValueError:
            pass
    return int(fallback_ms or 0)


def _fetch_row(sources: Any, ctx: Any, message_ref: str) -> dict[str, Any] | None:
    """Read an M03-authorized L1 row and decode valid Feishu `post` rich-text JSON even if has_resources==False."""
    if sources is None or ctx is None or not isinstance(message_ref, str) or not message_ref:
        return None
    try:
        row = sources.read_message(ctx, "chat-current", message_ref)
    except Exception:
        return None
    if not isinstance(row, dict):
        return None
    out = dict(row)
    raw_content = str(row.get("content") or "")
    from xcsoa_runtime.tessera.tessera_source import extract_feishu_post_plaintext
    post_text = extract_feishu_post_plaintext(raw_content)
    if post_text is not None:
        out["rendered_text"] = post_text
    else:
        out["rendered_text"] = raw_content
    out["origin_create_time_ms"] = _origin_create_ms(row)
    return out


def _render_pure_attachment_text(raw_text: str, *, item: dict[str, Any], row: dict[str, Any] | None, att_index: int) -> str:
    """Ensure pure-file / pure-image turns and Feishu `post` JSON never evaporate in 1D linear messages[]."""
    txt = (raw_text or "").strip()
    origin = (row or {}).get("origin") if isinstance(row, dict) else {}
    resources = (origin or {}).get("resources") or ()
    msg_ref = item.get("message_ref") or ""
    speaker = (row or {}).get("member_id") or ""
    parsed = None
    if txt.startswith("{") and txt.endswith("}"):
        try:
            parsed = json.loads(txt)
        except ValueError:
            parsed = None
    if isinstance(parsed, dict):
        from xcsoa_runtime.tessera.tessera_source import extract_feishu_post_plaintext
        post_plain = extract_feishu_post_plaintext(txt)
        if post_plain is not None:
            return post_plain
    if isinstance(parsed, dict) and ("file_key" in parsed or "image_key" in parsed):
        if "file_key" in parsed:
            fname = str(parsed.get("file_name") or parsed.get("file_key") or "file")
            sha = (row or {}).get("content_sha256") or item.get("input_sha256") or ""
            return format_attachment_nameplate(
                handle=f"ATT{att_index}",
                filename=fname,
                sha256=sha,
                speaker=speaker,
                message_handle=f"MSG{att_index}",
                media_kind="file",
            )
        if "image_key" in parsed:
            ikey = str(parsed.get("image_key") or "image")
            sha = (row or {}).get("content_sha256") or item.get("input_sha256") or ""
            return format_attachment_nameplate(
                handle=f"IMG{att_index}",
                filename=ikey,
                sha256=sha,
                speaker=speaker,
                message_handle=f"MSG{att_index}",
                media_kind="image",
            )
    if not txt and resources:
        res0 = resources[0] if isinstance(resources[0], dict) else {}
        kind = str(res0.get("type") or "file")
        fname = str(res0.get("file_name") or res0.get("file_key") or msg_ref or kind)
        sha = (row or {}).get("content_sha256") or item.get("input_sha256") or ""
        return format_attachment_nameplate(
            handle=f"IMG{att_index}" if kind == "image" else f"ATT{att_index}",
            filename=fname,
            sha256=sha,
            speaker=speaker,
            message_handle=f"MSG{att_index}",
            media_kind=kind,
        )
    return txt


def estimate_utf8_tokens(text: str) -> int:
    if not isinstance(text, str) or not text:
        return 0
    return max(1, len(text.encode("utf-8")) // 3)


def _load_assistant_outputs_for_work(output_records: Any, work_id: str) -> dict[int, dict[str, Any]]:
    """Read VISIBLE ASSISTANT_FINAL outputs keyed by work_revision without mutating output.sqlite."""
    if output_records is None:
        return {}
    by_revision: dict[int, dict[str, Any]] = {}
    with output_records.journal._mutex, closing(output_records._connect()) as db:
        rows = db.execute(
            "SELECT output_id, identity_json, body_state, body_sha256, body "
            "FROM output_parts WHERE body_state='VISIBLE' ORDER BY rowid ASC"
        ).fetchall()
    for row in rows:
        try:
            identity = json.loads(row["identity_json"])
        except (TypeError, ValueError):
            continue
        if (
            identity.get("kind") != "FOREGROUND"
            or identity.get("work_id") != work_id
            or identity.get("channel") != "ASSISTANT_FINAL"
            or row["body"] is None
        ):
            continue
        rev = identity.get("work_revision")
        if type(rev) is int and rev >= 1:
            raw_body = bytes(row["body"]).decode("utf-8", errors="replace")
            by_revision[rev] = {
                "output_id": row["output_id"],
                "work_revision": rev,
                "body_sha256": row["body_sha256"],
                "text": strip_residual_think_tags(raw_body),
            }
    return by_revision


def _map_input_revisions(work: dict[str, Any], journal: Any) -> dict[str, int]:
    """Resolve causal work_revision for each message_ref from Journal events (supports 5s multi-msg batches)."""
    mapping: dict[str, int] = {}
    if journal is None or not hasattr(journal, "_borrow_work_events"):
        return mapping
    wid = work["id"]
    with journal._mutex:
        rows = list(journal._borrow_work_events(wid))
    for row in rows:
        kind = row.get("kind")
        mref = row.get("message_ref")
        if not isinstance(mref, str) or not mref:
            continue
        if kind == "input" and type(row.get("revision")) is int:
            mapping.setdefault(mref, row["revision"])
        elif kind in ("WORK_CREATED", "SUPPLEMENT_RECEIVED", "WORK_REVISION_ADVANCED") and type(
            row.get("work_revision")
        ) is int:
            mapping.setdefault(mref, row["work_revision"])
    return mapping


def _is_shared_topic_relay(ctx: Any, work: dict[str, Any]) -> bool:
    """Allow cross-member continuity ONLY inside an authenticated group Topic (never P2P private)."""
    if getattr(ctx, "chat_type", None) != "group":
        return False
    if work.get("scope_kind") == "TOPIC":
        return True
    msg = getattr(getattr(ctx, "envelope", None), "message", None)
    return bool(msg is not None and (getattr(msg, "thread_id", None) or getattr(msg, "root_id", None)))


def _mask_triage_clarify_output_entry(work: dict[str, Any], rev: int, entry: dict[str, Any] | None) -> dict[str, Any] | None:
    triage_revs = {int(x) for x in (work.get("_triage_clarify_revisions") or ()) if isinstance(x, int)}
    return None if int(rev) in triage_revs else entry


def _resolve_turn_visibility_class(work: dict[str, Any], rev: int) -> str:
    by_rev = work.get("_route_visibility_by_rev")
    if isinstance(by_rev, dict):
        val = by_rev.get(str(int(rev))) or by_rev.get(int(rev))
        if val in ("USER_VISIBLE", "INTERNAL_HIDDEN_ROUTE"):
            return str(val)
    return "USER_VISIBLE"


def compile_work_context_tape(
    ctx: Any,
    work: dict[str, Any],
    output_records: Any,
    sources: Any,
    *,
    token_budget: int = 42_000,
    handoff_packet: dict[str, Any] | None = None,
    journal: Any = None,
    include_current_revision: bool = False,
) -> dict[str, Any]:
    """Compile paired prior turns under the same work_id within token_budget."""
    if sources is not None and hasattr(sources, "require"):
        sources.require(ctx, "READ")
    wid = work["id"]
    if hasattr(sources, "authority") and work.get("member_id") and getattr(ctx, "member_id", None):
        if work["member_id"] != ctx.member_id and not _is_shared_topic_relay(ctx, work):
            raise PermissionError("CROSS_MEMBER_WORK_CONTEXT_TAPE_DENIED")

    current_rev = work.get("revision", 1)
    outputs_by_rev = _load_assistant_outputs_for_work(output_records, wid)
    effective_journal = journal or getattr(output_records, "journal", None)
    rev_by_msg = _map_input_revisions(work, effective_journal)

    # Fix fake-compaction bug: when handoff_packet seals up to R_c, trim earlier turns
    # strictly to rev > max(0, R_c - 2) (8-section handoff notebook + last 2 verbatim turns).
    min_kept_rev = 1
    if isinstance(handoff_packet, dict) and type(handoff_packet.get("up_to_work_revision")) is int:
        rc = int(handoff_packet["up_to_work_revision"])
        min_kept_rev = max(1, rc - 1)

    raw_inputs = [item for item in work.get("inputs", ()) if not item.get("wake_receipt")]
    grouped_by_rev: dict[int, list[dict[str, Any]]] = {}
    fallback_rev = 1
    for item in raw_inputs:
        explicit_rev = item.get("work_revision") or item.get("revision")
        mref = item.get("message_ref")
        if type(explicit_rev) is int and explicit_rev >= 1:
            item_rev = explicit_rev
        elif isinstance(mref, str) and mref in rev_by_msg:
            item_rev = rev_by_msg[mref]
        else:
            item_rev = fallback_rev
            fallback_rev += 1
        if (item_rev < current_rev or include_current_revision) and item_rev >= min_kept_rev:
            grouped_by_rev.setdefault(item_rev, []).append(item)

    prior_turns: list[dict[str, Any]] = []
    dependencies_by_turn: dict[int, list[dict[str, Any]]] = {}

    total_tokens = 0
    if isinstance(handoff_packet, dict):
        total_tokens += estimate_utf8_tokens(json.dumps(handoff_packet, ensure_ascii=False))

    att_counter = 0
    for rev in sorted(grouped_by_rev):
        batch_items = grouped_by_rev[rev]
        batch_refs: list[str] = []
        batch_texts: list[str] = []
        turn_deps: list[dict[str, Any]] = []
        turn_timestamps_ms: list[int] = []
        prev_media_kind: str | None = None
        for item in batch_items:
            msg_ref = item.get("message_ref")
            user_text = item.get("text") or ""
            row = None
            if msg_ref and sources is not None:
                row = sources.read_message(ctx, "chat-current", msg_ref)
                if row is None:
                    continue
                user_text = row.get("content", user_text)
                origin = row.get("origin") or {}
                ts_ms = origin.get("message_create_time_ms")
                if ts_ms is None and row.get("occurred_at"):
                    occ = row["occurred_at"]
                    if isinstance(occ, int):
                        ts_ms = occ
                    elif isinstance(occ, str):
                        try:
                            ts_ms = int(datetime.fromisoformat(occ.replace("Z", "+00:00")).timestamp() * 1000)
                        except ValueError:
                            ts_ms = None
                if isinstance(ts_ms, int) and ts_ms > 0:
                    turn_timestamps_ms.append(ts_ms)
                src_ver = row.get("source_version", item.get("source_version_at_ingest", 1))
                turn_deps.append(
                    {
                        "source_ref": "chat-current",
                        "source_version": src_ver,
                        "version": src_ver,
                        "message_ref": msg_ref,
                        "message_revision": row.get("message_revision", item.get("message_revision", 1)),
                        "content_sha256": row.get("content_sha256", item.get("input_sha256")),
                    }
                )
            rendered_text = _render_pure_attachment_text(user_text, item=item, row=row, att_index=att_counter + 1)
            media_kind = "FILE" if "附件 ATT" in rendered_text else ("IMAGE" if "历史图片 IMG" in rendered_text else "TEXT")
            if media_kind != "TEXT":
                att_counter += 1
            if prev_media_kind is not None and media_kind != prev_media_kind:
                batch_texts.append(f"[MEDIA_BREAK: {prev_media_kind} -> {media_kind}]")
            prev_media_kind = media_kind
            if msg_ref:
                batch_refs.append(msg_ref)
            if rendered_text:
                batch_texts.append(rendered_text)
        if not batch_texts and not batch_refs:
            continue
        assistant_entry = _mask_triage_clarify_output_entry(work, rev, outputs_by_rev.get(rev))
        _w_drafts = work.get("_withheld_draft_texts") if isinstance(work.get("_withheld_draft_texts"), dict) else {}
        fallback_draft = _w_drafts.get(rev) if rev in _w_drafts else _w_drafts.get(str(rev))
        emoji_ack_txt = ""
        if not assistant_entry and not fallback_draft:
            emoji_ack_txt, _ = _lookup_paired_assistant_for_rev(
                work, outputs_by_rev, rev, batch_refs[0] if batch_refs else "", journal
            )
        min_ts = min(turn_timestamps_ms) if turn_timestamps_ms else None
        time_hhmm = (
            datetime.fromtimestamp(min_ts / 1000.0, tz=_CST).strftime("%H:%M")
            if isinstance(min_ts, int) and min_ts > 0
            else ""
        )
        dependencies_by_turn[rev] = turn_deps
        prior_turns.append(
            {
                "work_id": wid,
                "context_turn": rev,
                "user_message_ref": batch_refs[0] if batch_refs else None,
                "user_message_refs": batch_refs,
                "user_text": "\n".join(batch_texts),
                "message_create_time_ms": min_ts,
                "time_hhmm": time_hhmm,
                "was_emoji_ack": bool(emoji_ack_txt),
                "visibility_class": _resolve_turn_visibility_class(work, rev),
                "assistant_output_id": assistant_entry["output_id"] if assistant_entry else None,
                "assistant_body_sha256": assistant_entry["body_sha256"] if assistant_entry else None,
                "assistant_text": (
                    assistant_entry["text"]
                    if assistant_entry
                    else (fallback_draft if fallback_draft is not None else (emoji_ack_txt or None))
                ),
            }
        )

    kept_reversed: list[dict[str, Any]] = []
    rollover_needed = False
    for turn in reversed(prior_turns):
        cost = estimate_utf8_tokens(turn["user_text"]) + estimate_utf8_tokens(turn["assistant_text"] or "")
        if total_tokens + cost > token_budget:
            rollover_needed = True
            break
        total_tokens += cost
        kept_reversed.append(turn)

    kept_turns = list(reversed(kept_reversed))
    dependencies: list[dict[str, Any]] = []
    for turn in kept_turns:
        for dep in dependencies_by_turn.get(turn["context_turn"], ()):
            if dep not in dependencies:
                dependencies.append(dep)

    return {
        "work_id": wid,
        "dialogue_turns": kept_turns,
        "estimated_tape_tokens": total_tokens,
        "context_rollover_recommended": rollover_needed or total_tokens >= 40_000,
        "dependencies": dependencies,
    }


def build_append_only_timeline_sheet(events: list[dict[str, Any]]) -> str:
    """Build append-only 《L2 时间轴显影对照单》 without mutating prior KV-cached messages."""
    lines = ["《L2 时间轴显影对照单》"]
    prev_ms: int | None = None
    for idx, ev in enumerate(events, 1):
        label = str(ev.get("handle") or ev.get("message_ref") or f"MSG{idx}")
        desc = str(ev.get("label") or ev.get("filename") or "").strip()
        ts_ms = ev.get("timestamp_ms")
        if isinstance(ts_ms, int) and ts_ms > 0:
            dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=_CST)
            stamp = dt.strftime("%Y-%m-%d %H:%M:%S")
            gap_note = ""
            if prev_ms is not None and ts_ms >= prev_ms:
                diff_s = int((ts_ms - prev_ms) // 1000)
                if diff_s >= 60:
                    gap_note = f" [间隔 {diff_s // 60} 分 {diff_s % 60} 秒]"
                elif diff_s > 0:
                    gap_note = f" [间隔 {diff_s} 秒]"
            prev_ms = ts_ms
            extra = f"（{desc}）" if desc else ""
            lines.append(f"- {label}{extra} -> {stamp}{gap_note}")
    return "\n".join(lines)


def _append_prefetched_doc_lines(
    doc_lines: list[str],
    doc: dict[str, Any],
    *,
    include_prefetch: bool = True,
) -> bool:
    if not include_prefetch:
        return False
    added = False
    for pc in (doc.get("prefetched_chunks") or ())[:6]:
        if not isinstance(pc, dict) or not pc.get("text"):
            continue
        doc_lines.append(f"[prefetched {pc.get('chunk_id') or 'C?'}]\n{pc['text']}")
        added = True
    return added


def _append_doc_mount_coarse(doc_lines: list[str], cp: Any) -> None:
    if not isinstance(cp, dict):
        return
    doc_lines.append(
        f"coarse_read: format={cp.get('format')} lines={cp.get('total_lines') or cp.get('paragraph_count')} "
        f"est_tokens={cp.get('estimated_tokens')} density={cp.get('overall_density_score')}({cp.get('density_tier')}) "
        f"recommended_mode={cp.get('recommended_mode')} est_map_nodes={cp.get('estimated_map_nodes')}"
    )
    if cp.get("top_high_density_anchors"):
        doc_lines.append("high_density_anchors=" + ", ".join(str(a) for a in cp["top_high_density_anchors"][:6]))
    for ch in (cp.get("chunks") or ())[:12]:
        if isinstance(ch, dict):
            doc_lines.append(
                f"  chunk {ch.get('chunk_id')}: title={ch.get('title')} "
                f"lines={ch.get('line_start')}..{ch.get('line_end')} tokens={ch.get('estimated_tokens')} "
                f"density={ch.get('semantic_density_score')}({ch.get('density_tier')}) "
                f"anchors={','.join(str(x) for x in (ch.get('high_density_anchors') or ())[:4])}"
            )


def _format_document_mount_obs(
    res: dict[str, Any],
    global_e: int,
    tref: str,
    *,
    include_prefetch: bool = True,
) -> str:
    st = res.get("status")
    if st != "FOUND":
        return (
            f"✗ [E{global_e}｜{tref}] status={st} reason={res.get('reason') or 'UNAVAILABLE'} "
            f"requested={json.dumps(res.get('requested') or {}, ensure_ascii=False)}"
        )
    doc_lines = [f"status=FOUND mounted_count={len(res.get('documents') or ())}"]
    has_prefetch = False
    for d in (res.get("documents") or ()):
        if not isinstance(d, dict):
            continue
        doc_lines.append(
            f"document: filename={d.get('filename')} artifact_id={d.get('artifact_id')} "
            f"edition={d.get('sha256')} size={d.get('size')}"
        )
        _append_doc_mount_coarse(doc_lines, d.get("coarse_profile"))
        has_prefetch = _append_prefetched_doc_lines(doc_lines, d, include_prefetch=include_prefetch) or has_prefetch
    cap = 26000 if has_prefetch else 6000
    return f"✓ [E{global_e}｜{tref}] " + "\n".join(doc_lines)[:cap]


def _format_observation_for_model(
    ob: dict[str, Any],
    default_name: str,
    global_e: int,
    *,
    file_handle_badges: dict[str, list[tuple[str, str]]] | None = None,
    work_handle_badges: dict[str, list[tuple[str, str]]] | None = None,
    include_prefetch: bool = True,
) -> str:
    """Format a tool observation for dual-track model consumption without mutating ob['result']."""
    if ob.get("_hinge_folded"):
        return str(ob["_hinge_folded"])
    tref = ob.get("tool_ref") or ob.get("output_type") or default_name
    res = ob.get("result")
    out_type = ob.get("output_type")
    if isinstance(res, dict) and out_type == "PublicWebEvidenceSet":
        parts = [f"status={res.get('status')} mode={res.get('mode')} remaining_turn_budget={res.get('remaining_turn_budget')}"]
        if res.get("receipt_badge"):
            parts.append(str(res["receipt_badge"]))
        if res.get("enveloped_context"):
            parts.append(str(res["enveloped_context"]))
        if res.get("citations_footer"):
            parts.append(str(res["citations_footer"]))
        if res.get("error_sources"):
            parts.append(f"error_sources={json.dumps(res['error_sources'], ensure_ascii=False)}")
        body = "\n".join(p for p in parts if p)
        return f"✓ [E{global_e}｜{tref}] {body[:3600]}"
    if isinstance(res, dict) and out_type == "PublicWebSnapshotPage":
        parts = [
            f"status={res.get('status')} handle={res.get('handle')} section={res.get('section')}/{res.get('total_sections')} "
            f"url={res.get('canonical_url') or ''}"
        ]
        if res.get("enveloped_text"):
            parts.append(str(res["enveloped_text"]))
        body = "\n".join(p for p in parts if p)
        return f"✓ [E{global_e}｜{tref}] {body[:3600]}"
    if isinstance(res, dict) and out_type == "DocumentMount":
        return _format_document_mount_obs(res, global_e, tref, include_prefetch=include_prefetch)
    if isinstance(res, dict) and out_type == "DocumentEvidence":
        ev = res.get("evidence") if isinstance(res.get("evidence"), dict) else {}
        val = ev.get("value") if isinstance(ev.get("value"), dict) else {}
        header = (
            f"status={res.get('status')} artifact_id={ev.get('artifact_id')} "
            f"edition={ev.get('version')} operation={ev.get('operation')}"
        )
        if isinstance(val.get("text"), str):
            loc_meta = {k: v for k, v in val.items() if k != "text"}
            return (
                f"✓ [E{global_e}｜{tref}] {header} locator={json.dumps(loc_meta, ensure_ascii=False)}\n"
                f"{val['text'][:16384]}"
            )
        if isinstance(val.get("lines"), list):
            joined_lines = "\n".join(str(x) for x in val["lines"])
            return (
                f"✓ [E{global_e}｜{tref}] {header} lines={val.get('line_first')}..{val.get('line_last')}\n"
                f"{joined_lines[:16384]}"
            )
    if isinstance(res, dict):
        visible = {k: v for k, v in res.items() if k not in ("_dependencies", "_tessera_view")}
        badge = _render_observation_handle_badges(
            ob,
            global_e=global_e,
            file_handle_badges=file_handle_badges,
            work_handle_badges=work_handle_badges,
        )
        res_str = json.dumps(visible if visible else res, ensure_ascii=False)
        return f"✓ [E{global_e}｜{tref}] {res_str[:3200]}{badge}"
    res_str = json.dumps(res, ensure_ascii=False)
    return f"✓ [E{global_e}｜{tref}] {res_str[:2400]}"


def _resolve_observation_minted_pairs(
    ob: dict[str, Any],
    oref: str,
    cached_map: dict[str, list[tuple[str, str]]] | None,
    populator_fn: Any,
) -> list[tuple[str, str]]:
    from xcsoa_runtime.tessera.host_handle_registry import HostHandleRegistry

    if isinstance(cached_map, dict) and oref in cached_map:
        return cached_map[oref]
    tmp_reg = HostHandleRegistry(work_id="obs", work_revision=1)
    return populator_fn(tmp_reg, {"observations": [dict(ob, observation_ref=oref)]}).get(oref) or []


def _render_observation_handle_badges(
    ob: dict[str, Any],
    *,
    global_e: int,
    file_handle_badges: dict[str, list[tuple[str, str]]] | None = None,
    work_handle_badges: dict[str, list[tuple[str, str]]] | None = None,
) -> str:
    """Format neutral dual-purpose ATT*/ASSET*, WRK*, and archive badges with per-badge error isolation."""
    from xcsoa_runtime.tessera.agentloop_injection_state_machine import format_neutral_attachment_handle_badge
    from xcsoa_runtime.tessera.host_handle_registry import (
        populate_file_handles_from_projection,
        populate_work_handles_from_projection,
    )
    from xcsoa_runtime.tessera.plugin_bus import format_archive_observation_handle_badges

    oref = str(ob.get("observation_ref") or f"ob_{global_e}")
    parts: list[str] = []
    try:
        minted = _resolve_observation_minted_pairs(ob, oref, file_handle_badges, populate_file_handles_from_projection)
        if minted:
            parts.append(format_neutral_attachment_handle_badge(minted).lstrip("\n"))
    except Exception:
        pass
    try:
        w_minted = _resolve_observation_minted_pairs(ob, oref, work_handle_badges, populate_work_handles_from_projection)
        if w_minted:
            wpairs = ", ".join(f"{h}={nm}" for h, nm in w_minted[:8])
            parts.append(f"[可展开工单短号牌: {wpairs}]")
    except Exception:
        pass
    try:
        arch_badge = format_archive_observation_handle_badges(ob)
        if arch_badge:
            parts.append(arch_badge.lstrip("\n"))
    except Exception:
        pass
    return ("\n" + "\n".join(parts)) if parts else ""


_ACCOUNT_TYPE_ZH = {
    "WORK": "工作号",
    "PERSONAL": "个人号",
}

_STUDIO_ROLE_ZH = {
    "CREATIVE_SYSTEMS_DIRECTOR": "工作室主理人兼创意系统总监",
    "DIRECTOR_WORK": "工作室主理人",
    "DIRECTOR": "工作室主理人",
    "OWNER": "工作室主理人",
    "ADMIN": "工作室管理员",
    "MEMBER": "工作室成员",
}

_REDUNDANT_ACCOUNT_SUFFIX_RE = re.compile(
    r"(?:\s*[（(]\s*(?:WORK|PERSONAL)\s*[）)])+",
    re.IGNORECASE,
)


def _clean_human_member_name(name: str) -> str:
    """Strip redundant trailing (WORK)/(PERSONAL) tags and normalize Chinese parentheses."""
    s = str(name or "").strip()
    if not s:
        return ""
    s = _REDUNDANT_ACCOUNT_SUFFIX_RE.sub("", s).strip()
    s = re.sub(r"\s*\(\s*工作号\s*\)", "（工作号）", s)
    s = re.sub(r"\s*\(\s*个人号\s*\)", "（个人号）", s)
    s = re.sub(r"(（工作号）){2,}", "（工作号）", s)
    s = re.sub(r"(（个人号）){2,}", "（个人号）", s)
    return s.strip()


def _humanize_account_type(acct: str) -> str:
    raw = str(acct or "").strip()
    if not raw:
        return ""
    return _ACCOUNT_TYPE_ZH.get(raw.upper(), "")


def _humanize_studio_role(role: str) -> str:
    raw = str(role or "").strip()
    if not raw:
        return ""
    mapped = _STUDIO_ROLE_ZH.get(raw.upper())
    if mapped:
        return mapped
    # Never expose raw uppercase database enum codes like SOME_INTERNAL_ROLE
    if re.fullmatch(r"[A-Z][A-Z0-9_]+", raw):
        return "工作室成员"
    return raw


_WM_MEM_ID_RE = re.compile(r"\bmem_[0-9a-f]{8,}\b")


def _humanize_wm_member_ids(text: str, id_to_name: dict[str, str]) -> str:
    """Display-only substitution of legacy internal mem_... hashes back to human canonical names."""
    if not text or not id_to_name or "mem_" not in text:
        return text
    return _WM_MEM_ID_RE.sub(lambda m: id_to_name.get(m.group(0), m.group(0)), text)


def _format_work_memory_block(projection: dict[str, Any]) -> str:
    wms = projection.get("work_memory")
    if not wms:
        return ""
    roster = projection.get("studio_roster") if isinstance(projection.get("studio_roster"), list) else None
    tctx = projection.get("task_interaction_context") if isinstance(projection.get("task_interaction_context"), dict) else None
    id_map = _build_roster_member_id_map(roster, tctx)
    wm_lines = ["[已选工作记忆]"]
    for wm in wms:
        if isinstance(wm, dict):
            body_txt = _humanize_wm_member_ids(str(wm.get("body") or "")[:1600], id_map)
            wm_lines.append(f"- WM:{wm.get('name')} (v{wm.get('version', 1)}): {body_txt}")
    return "\n".join(wm_lines)


def _build_roster_member_id_map(
    roster: list[dict[str, Any]] | None,
    task_ctx: dict[str, Any] | None,
) -> dict[str, str]:
    id_to_name: dict[str, str] = {}
    for m in roster or ():
        if isinstance(m, dict):
            mid = str(m.get("internal_member_id") or "").strip()
            nm = _clean_human_member_name(m.get("canonical_name") or m.get("display_name") or "")
            if mid and nm:
                id_to_name[mid] = nm
    if task_ctx and isinstance(task_ctx.get("members"), dict):
        for mid, raw_nm in task_ctx["members"].items():
            mid_s = str(mid or "").strip()
            nm = _clean_human_member_name(raw_nm)
            if mid_s and nm and mid_s not in id_to_name:
                id_to_name[mid_s] = nm
    return id_to_name


def _format_roster_member_entry(m: dict[str, Any]) -> str:
    cname = _clean_human_member_name(m.get("canonical_name") or m.get("display_name") or "")
    if not cname:
        return ""
    role_zh = _humanize_studio_role(m.get("studio_role") or "")
    acct_zh = _humanize_account_type(m.get("account_type") or "")
    reach = "可主动私聊发卡" if m.get("p2p_reachable") else "仅群内可见"
    meta = [x for x in (acct_zh if (acct_zh and f"（{acct_zh}）" not in cname) else "", role_zh, reach) if x]
    return f"{cname}（{'，'.join(meta)}）"


def _format_task_interaction_summary_line(
    task_ctx: dict[str, Any],
    id_to_name: dict[str, str],
) -> str:
    kv_pairs = (
        ("local_now_iso", "当前本地时间"),
        ("timezone", "时区"),
        ("project_scope", "项目"),
    )
    tc_parts = [f"{label}={task_ctx[k]}" for k, label in kv_pairs if task_ctx.get(k)]
    if task_ctx.get("reviewers"):
        rev_names: list[str] = []
        for x in task_ctx["reviewers"]:
            sx = str(x or "").strip()
            mapped = id_to_name.get(sx) or (_clean_human_member_name(sx) if (sx and not sx.startswith("mem_")) else "")
            if mapped and mapped not in rev_names:
                rev_names.append(mapped)
        if rev_names:
            tc_parts.append("审核人=" + "、".join(rev_names))
    if task_ctx.get("assigned"):
        tc_parts.append("已指派任务=" + ",".join(str(x) for x in task_ctx["assigned"]))
    if task_ctx.get("editing"):
        tc_parts.append(f"正在修改提案={task_ctx['editing']}")
    return ("任务/提醒/日程上下文：" + "；".join(tc_parts)) if tc_parts else ""


def _format_identity_and_roster_block(projection: dict[str, Any]) -> str:
    """Format M03-authenticated speaker nameplate, active studio roster & task context on user side."""
    speaker = projection.get("speaker") if isinstance(projection.get("speaker"), dict) else None
    roster = projection.get("studio_roster") if isinstance(projection.get("studio_roster"), list) else None
    raw_tc = projection.get("task_interaction_context")
    lho = projection.get("last_host_observation")
    task_ctx = (
        raw_tc
        if isinstance(raw_tc, dict)
        else (lho if isinstance(lho, dict) and lho.get("kind") == "registered_task_interaction" else None)
    )
    if not speaker and not roster and not task_ctx:
        return ""
    id_to_name = _build_roster_member_id_map(roster, task_ctx)
    lines = ["[当前会话身份与逆熵工作室花名册]"]
    if speaker:
        s_name = _clean_human_member_name(speaker.get("canonical_name") or speaker.get("display_name") or "")
        s_acct_zh = _humanize_account_type(speaker.get("account_type") or "")
        s_role_zh = _humanize_studio_role(speaker.get("studio_role") or "")
        s_chat = str(speaker.get("conversation_type") or "").strip()
        parts = [f"当前说话人：{s_name}"]
        parts.extend(
            x
            for x in (
                f"账号类型={s_acct_zh}" if s_acct_zh else "",
                f"身份={s_role_zh}" if s_role_zh else "",
                f"会话类型={'私聊' if s_chat == 'p2p' else '群聊'}" if s_chat else "",
            )
            if x
        )
        lines.append("｜".join(parts))
    if roster:
        r_entries = [e for m in roster if isinstance(m, dict) for e in (_format_roster_member_entry(m),) if e]
        if r_entries:
            lines.append("逆熵工作室活跃成员：" + "；".join(r_entries))
    elif task_ctx and isinstance(task_ctx.get("members"), dict) and task_ctx["members"]:
        m_entries = [
            f"{_clean_human_member_name(name)}（可主动私聊发卡）"
            for _, name in task_ctx["members"].items()
            if _clean_human_member_name(name)
        ]
        if m_entries:
            lines.append("可私聊分派成员：" + "；".join(m_entries))
    if task_ctx:
        tc_line = _format_task_interaction_summary_line(task_ctx, id_to_name)
        if tc_line:
            lines.append(tc_line)
    return "\n".join(lines)


def _format_task_followup_block(projection: dict[str, Any]) -> str:
    """Format L3 scheduled task/self-reminder follow-up wake dossier and instruction."""
    tf = projection.get("task_followup")
    if not isinstance(tf, dict) or not tf:
        return ""
    lines = ["[L3 定时唤醒任务档案]"]
    title = str(tf.get("title") or "").strip()
    tid = str(tf.get("task_id") or "").strip()
    status = str(tf.get("status") or "").strip()
    objective = str(tf.get("objective") or "").strip()
    assignee_id = str(tf.get("assignee_member_id") or "").strip()
    assignee_name = _clean_human_member_name(tf.get("assignee_name") or "")
    issuer_id = str(tf.get("issuer_member_id") or "").strip()
    issuer_name = _clean_human_member_name(tf.get("issuer_name") or "")
    roster = projection.get("studio_roster") if isinstance(projection.get("studio_roster"), list) else ()
    if roster:
        for m in roster:
            if not isinstance(m, dict):
                continue
            mid = str(m.get("internal_member_id") or "")
            nm = _clean_human_member_name(m.get("canonical_name") or m.get("display_name") or "")
            if not assignee_name and mid == assignee_id and nm:
                assignee_name = nm
            if not issuer_name and mid == issuer_id and nm:
                issuer_name = nm
    if title or tid:
        meta_parts = []
        if tid and not tid.startswith("mem_"):
            meta_parts.append(f"任务编号={tid}")
        if status:
            meta_parts.append(f"状态={status}")
        lines.append(f"任务：{title}" + (f"（{'，'.join(meta_parts)}）" if meta_parts else ""))
    if objective:
        lines.append(f"目标：{objective}")
    dl = tf.get("deadline")
    if isinstance(dl, dict):
        lines.append(f"截止：{dl.get('value') or dl.get('raw') or ''}（精度={dl.get('precision') or dl.get('kind') or ''}，时区={dl.get('timezone') or ''}）")
    elif dl:
        lines.append(f"截止：{dl}")
    a_label = assignee_name or ("指定成员" if assignee_id.startswith("mem_") else assignee_id)
    i_label = issuer_name or ("任务发布者" if issuer_id.startswith("mem_") else issuer_id)
    lines.append(f"执行成员：{a_label}｜发布者：{i_label}")
    if tf.get("deliverables"):
        lines.append("交付物：" + "、".join(str(x) for x in tf["deliverables"]))
    pm = tf.get("proposal_message")
    if isinstance(pm, dict) and pm.get("content"):
        lines.append(f"原始要求：{str(pm['content'])[:600]}")
    if tf.get("blocker"):
        lines.append(f"当前阻碍：{json.dumps(tf['blocker'], ensure_ascii=False)}")
    if tf.get("progress"):
        lines.append(f"最近进度：{json.dumps(tf['progress'][-4:], ensure_ascii=False)}")
    if tf.get("history"):
        lines.append(f"任务流转记录：{json.dumps(tf['history'][-4:], ensure_ascii=False)}")
    if projection.get("actions"):
        lines.append("允许动作：" + ", ".join(str(a) for a in projection["actions"]))
    if projection.get("instruction"):
        lines.append("执行要求：" + str(projection["instruction"]))
    return "\n".join(lines)


def _group_work_inputs_by_revision(work: dict[str, Any] | None, journal: Any) -> tuple[dict[int, list[dict[str, Any]]], dict[str, int]]:
    if not isinstance(work, dict):
        return {}, {}
    rev_by_msg = _map_input_revisions(work, journal)
    grouped: dict[int, list[dict[str, Any]]] = {}
    msg_to_rev: dict[str, int] = {}
    fallback_rev = 1
    for item in work.get("inputs") or ():
        if not isinstance(item, dict) or item.get("wake_receipt"):
            continue
        explicit_rev = item.get("work_revision") or item.get("revision")
        mref = item.get("message_ref")
        if type(explicit_rev) is int and explicit_rev >= 1:
            irev = explicit_rev
        elif isinstance(mref, str) and mref in rev_by_msg:
            irev = rev_by_msg[mref]
        else:
            irev = fallback_rev
            fallback_rev += 1
        grouped.setdefault(irev, []).append(item)
        if isinstance(mref, str) and mref:
            msg_to_rev[mref] = irev
    return grouped, msg_to_rev


def _epoch_contains_quote_pin(ep: dict[str, Any], message_ref: str) -> bool:
    pins = {(p.get("message_ref") if isinstance(p, dict) else str(p or "")) for p in (ep.get("pinned_source_refs") or ())}
    return bool(message_ref and message_ref in pins)


def _epoch_contains_work_rev(ep: dict[str, Any], work_id: str, turn_revision: int) -> bool:
    if not work_id or turn_revision <= 0:
        return False
    revs = (ep.get("work_revisions") or {}).get(work_id) if isinstance(ep.get("work_revisions"), dict) else None
    if isinstance(revs, list) and revs:
        return int(turn_revision) in {int(x) for x in revs if isinstance(x, int) or str(x).isdigit()}
    span = (ep.get("work_revision_spans") or {}).get(work_id) if isinstance(ep.get("work_revision_spans"), dict) else None
    return bool(isinstance(span, list) and len(span) == 2 and int(span[0]) <= int(turn_revision) <= int(span[1]))


def _match_epoch_for_quote(epochs: list[dict[str, Any]], work_id: str, message_ref: str, turn_revision: int) -> str:
    by_pin = next((str(ep["context_id"]) for ep in epochs if ep.get("context_id") and _epoch_contains_quote_pin(ep, message_ref)), "")
    if by_pin:
        return by_pin
    by_rev = next((str(ep["context_id"]) for ep in epochs if ep.get("context_id") and _epoch_contains_work_rev(ep, work_id, turn_revision)), "")
    if by_rev:
        return by_rev
    return next((str(ep["context_id"]) for ep in reversed(epochs) if work_id and work_id in (ep.get("work_ids") or ()) and ep.get("context_id")), "")


def _lookup_epoch_id_for_quote(
    journal: Any,
    work_id: str,
    message_ref: str = "",
    *,
    turn_revision: int = 0,
    topic_key: str = "",
) -> str:
    jroot = getattr(journal, "root", None)
    if jroot is None:
        return ""
    try:
        from xcsoa_runtime.workspace.highlight_memory_pool import list_context_epochs
        epochs = list_context_epochs(jroot, topic_key=topic_key)
        return _match_epoch_for_quote(epochs, work_id, message_ref, int(turn_revision or 0))
    except Exception:
        return ""


def _lookup_paired_assistant_for_rev(
    work: dict[str, Any] | None,
    outputs_by_rev: dict[int, dict[str, Any]],
    turn_rev: int,
    message_ref: str,
    journal: Any,
) -> tuple[str, str]:
    oent = outputs_by_rev.get(turn_rev) if turn_rev > 0 else None
    if isinstance(oent, dict) and str(oent.get("text") or "").strip():
        return strip_residual_think_tags(str(oent["text"])).strip(), str(oent.get("body_sha256") or "")
    if isinstance(work, dict) and turn_rev > 0:
        decs = work.get("decision_history") or ()
        provs = work.get("decision_provenance") or ()
        for dec, prov in zip(decs, provs):
            if isinstance(dec, dict) and isinstance(prov, dict) and int(prov.get("revision") or 0) == turn_rev:
                fr = dec.get("feishu_reaction")
                if isinstance(fr, dict) and fr.get("emoji_type"):
                    ans = str(dec.get("answer") or "").strip()
                    return ans or f"（已通过飞书表情 [{fr['emoji_type']}] 确认记录）", ""
    jroot = getattr(journal, "root", None)
    if jroot is not None and message_ref:
        try:
            from xcsoa_runtime.workspace.highlight_memory_pool import load_recent_highlights
            for hl in load_recent_highlights(jroot, limit=32):
                if str(hl.get("message_ref") or "") == message_ref and hl.get("source_kind") == "EMOJI_MEMO":
                    em = str(hl.get("emoji_type") or "OK")
                    return f"（已通过飞书表情 [{em}] 记入近期备忘）", ""
        except Exception:
            pass
    return "", ""


def _collect_paired_user_for_rev(
    ctx: Any,
    sources: Any,
    grouped_inputs: dict[int, list[dict[str, Any]]],
    turn_rev: int,
    deps: list[dict[str, Any]],
) -> tuple[str, str, str]:
    items = grouped_inputs.get(turn_rev) or ()
    texts: list[str] = []
    first_ref = ""
    first_sha = ""
    conv_ref = getattr(ctx, "conversation_ref", None)
    for idx, item in enumerate(items, 1):
        mref = str(item.get("message_ref") or "")
        utxt = str(item.get("text") or "")
        qrow = _fetch_row(sources, ctx, mref) if (sources is not None and mref) else None
        if isinstance(qrow, dict) and qrow.get("chat_id") == conv_ref:
            utxt = str(qrow.get("rendered_text") or qrow.get("content") or utxt)
            src_ver = qrow.get("source_version", 1)
            dep = {
                "source_ref": "chat-current",
                "source_version": src_ver,
                "version": src_ver,
                "message_ref": mref,
                "message_revision": qrow.get("message_revision", 1),
                "content_sha256": qrow.get("content_sha256"),
            }
            if dep.get("content_sha256") and dep not in deps:
                deps.append(dep)
            if not first_sha:
                first_sha = str(qrow.get("content_sha256") or "")
        rendered = _render_pure_attachment_text(utxt, item=item, row=qrow, att_index=idx).strip()
        if mref and not first_ref:
            first_ref = mref
        if not first_sha and item.get("input_sha256"):
            first_sha = str(item["input_sha256"])
        if rendered:
            texts.append(rendered)
    return "\n".join(texts).strip(), first_ref, first_sha


def _is_in_order_tail_quote(rec: dict[str, Any], dialogue_turns: list[dict[str, Any]]) -> bool:
    if not dialogue_turns:
        return False
    tail = dialogue_turns[-1]
    t_wid = str(tail.get("work_id") or "")
    t_rev = int(tail.get("context_turn") or -1)
    r_wid = str(rec.get("target_work_id") or "")
    r_rev = int(rec.get("turn_revision") or 0)
    if r_wid and r_rev > 0 and t_wid == r_wid and t_rev == r_rev:
        return True
    q_mref = str(rec.get("quoted_message_ref") or "")
    tail_refs = {str(x) for x in (tail.get("user_message_refs") or ()) if x}
    if tail.get("user_message_ref"):
        tail_refs.add(str(tail["user_message_ref"]))
    if q_mref and q_mref in tail_refs:
        return True
    if rec.get("quote_target_role") == "assistant":
        q_txt = str(rec.get("quoted_text") or "").strip()
        t_ast = strip_residual_think_tags(str(tail.get("assistant_text") or "")).strip()
        if q_txt and t_ast and q_txt[:200] == t_ast[:200]:
            return True
    return False


def _format_single_quote_record(rec: dict[str, Any], dialogue_turns: list[dict[str, Any]], has_handoff: bool, is_group_topic: bool) -> list[str]:
    who = str(rec.get("who") or "当前成员")
    qtext = str(rec.get("quoted_text") or "")
    speaker_key = "被引用楼层发言人" if is_group_topic else "被引用发言人"
    if is_group_topic:
        out = [f"{speaker_key}：{who}", f"被引用原话：{qtext[:1600]}"]
        p_ast = str(rec.get("paired_assistant_text") or "").strip()
        p_usr = str(rec.get("paired_user_text") or "").strip()
        if rec.get("quote_target_role") == "assistant" and p_usr:
            out.append(f"原楼层触发提问（{rec.get('paired_user_speaker') or '会话成员'}）：{p_usr[:800]}")
        elif rec.get("quote_target_role") == "user" and p_ast:
            out.append(f"原楼层小乌龟响应：{p_ast[:800]}")
        return out
    if _is_in_order_tail_quote(rec, dialogue_turns):
        compact_q = qtext if len(qtext) <= 240 else (qtext[:240] + "…（完整原文已在正上方紧邻轮次）")
        return [
            "引用位置判定：紧接上一轮（顺序承接，原轮上下文已在正上方）",
            f"{speaker_key}：{who}",
            f"被引用原话：{compact_q}",
        ]
    r_rev = int(rec.get("turn_revision") or 0)
    ctx_id = str(rec.get("context_id") or "")
    sha12 = str(rec.get("anchor_sha256") or "")[:12]
    first_active_rev = int(dialogue_turns[0].get("context_turn") or 0) if dialogue_turns else 0
    is_folded = bool(has_handoff and (not dialogue_turns or (r_rev > 0 and r_rev < first_active_rev)))
    loc_parts = []
    if r_rev > 0:
        loc_parts.append(f"第 {r_rev} 轮")
    if ctx_id:
        loc_parts.append(f"上下文 {ctx_id}")
    if sha12:
        loc_parts.append(f"锚点 {sha12}")
    loc_tag = "｜".join(loc_parts) if loc_parts else "前序历史消息"
    mode_desc = "已折叠前序轮次重贴" if is_folded else "跨轮乱序引用重贴"
    out = [
        f"引用位置判定：{mode_desc}（{loc_tag}；保持中间历史不回退，已将原轮完整上下文重贴至最新回复末尾重新处理）",
        f"{speaker_key}：{who}",
        f"被引用原话：{qtext[:1600]}",
        "【原轮完整上下文重贴】",
    ]
    p_usr = str(rec.get("paired_user_text") or "").strip() or (qtext if rec.get("quote_target_role") == "user" else "")
    p_ast = str(rec.get("paired_assistant_text") or "").strip() or (qtext if rec.get("quote_target_role") == "assistant" else "")
    p_sp = str(rec.get("paired_user_speaker") or (who if rec.get("quote_target_role") == "user" else "当前成员"))
    if p_usr:
        out.append(f"- 原轮用户发言（{p_sp}）：{p_usr[:1600]}")
    if p_ast:
        out.append(f"- 原轮小乌龟响应：{p_ast[:1600]}")
    elif rec.get("quote_target_role") == "user":
        out.append("- 原轮小乌龟响应：（当时该消息未单独生成文字回复，现结合本次新指令一并处理）")
    return out


def render_position_aware_quote_context(projection: dict[str, Any]) -> str:
    """Render position-aware quote context against the final compiled dialogue_turns window."""
    records = projection.get("_quoted_turn_records")
    if not isinstance(records, list) or not records:
        return str(projection.get("_quoted_message_context") or "")
    d_turns = [t for t in (projection.get("dialogue_turns") or ()) if isinstance(t, dict)]
    has_handoff = bool(isinstance(projection.get("context_handoff"), dict) and projection.get("context_handoff"))
    is_group_topic = bool(records[0].get("is_group_topic"))
    header = "【引用本话题特定楼层】" if is_group_topic else "【引用本会话前序消息】"
    footer = "【结合上述被引用楼层的本次新需求】" if is_group_topic else "【结合上述被引用原话的本次新需求】"
    lines = [header]
    for rec in records:
        if isinstance(rec, dict):
            lines.extend(_format_single_quote_record(rec, d_turns, has_handoff, is_group_topic))
    lines.append(footer)
    return "\n".join(lines)


def _build_quoted_user_att_item(qid: str, idx: int, res: Any, chat_id: str) -> dict[str, Any] | None:
    if not isinstance(res, dict):
        return None
    kind = str(res.get("type") or "").strip().lower()
    if kind not in ("file", "image"):
        return None
    raw_ord = res.get("ordinal")
    ord_i = raw_ord if type(raw_ord) is int and raw_ord >= 0 else idx
    fkey = str(res.get("file_key") or res.get("image_key") or "").strip()
    fname = str(res.get("file_name") or res.get("filename") or fkey or f"attachment-{ord_i}").strip()
    occ_ref = f"attachment:{qid}:{ord_i}"
    sha = str(res.get("content_sha256") or res.get("sha256") or "").strip()
    return {
        "kind": kind,
        "media_kind": kind,
        "filename": fname,
        "file_name": fname,
        "sha256": sha,
        "file_key": fkey,
        "occurrence_ref": occ_ref,
        "source_ref": occ_ref,
        "message_ref": qid,
        "ordinal": ord_i,
        "chat_id": chat_id,
    }


def _extract_quoted_user_attachments(qid: str, qrow: dict[str, Any], conv_ref: Any) -> dict[str, Any]:
    origin = qrow.get("origin") if isinstance(qrow.get("origin"), dict) else {}
    resources = origin.get("resources") or ()
    chat_id = str(qrow.get("chat_id") or conv_ref or "")
    atts = [
        item for idx, res in enumerate(resources)
        if (item := _build_quoted_user_att_item(qid, idx, res, chat_id)) is not None
    ]
    if not atts:
        return {}
    primary = next((a for a in atts if a["media_kind"] != "image"), atts[0])
    return {"quoted_attachment": primary, "quoted_attachments": atts}


def _append_quoted_attachment_hint(rendered_q: str, att_extra: dict[str, Any]) -> str:
    atts = att_extra.get("quoted_attachments") or ()
    missing = [f"[附件: {a['filename']}]" for a in atts if a.get("filename") and a["filename"] not in rendered_q]
    if not missing:
        return rendered_q
    hint = " ".join(missing)
    return f"{rendered_q} {hint}" if rendered_q else hint


def _resolve_quoted_user_record(
    *,
    qid: str,
    ctx: Any,
    sources: Any,
    conv_ref: Any,
    chat_type: Any,
    ctx_members: set[Any],
    speaker_name: str,
    member_id_to_name: dict[str, str],
    msg_to_rev: dict[str, int],
    grouped_inputs: dict[int, list[dict[str, Any]]],
    work: dict[str, Any] | None,
    own_outputs_by_rev: dict[int, dict[str, Any]],
    eff_journal: Any,
    cur_wid: str,
    is_group_topic: bool,
    deps: list[dict[str, Any]],
) -> dict[str, Any] | None:
    if sources is None:
        return None
    qrow = _fetch_row(sources, ctx, qid)
    if not isinstance(qrow, dict) or qrow.get("chat_id") != conv_ref:
        return None
    row_member = qrow.get("member_id")
    if chat_type == "p2p" and ctx_members and row_member not in ctx_members:
        return None
    raw_qtxt = str(qrow.get("rendered_text") or qrow.get("content") or "")
    rendered_q = _render_pure_attachment_text(
        raw_qtxt,
        item={"message_ref": qid, "input_sha256": qrow.get("content_sha256")},
        row=qrow,
        att_index=1,
    ).strip()
    att_extra = _extract_quoted_user_attachments(qid, qrow, conv_ref)
    rendered_q = _append_quoted_attachment_hint(rendered_q, att_extra)
    if not rendered_q:
        return None
    if row_member in ctx_members:
        who = speaker_name
    else:
        who = member_id_to_name.get(str(row_member or ""), "")
        if not who:
            _res_fn = getattr(sources, "_resolve_member_name", None)
            if callable(_res_fn):
                who = _clean_human_member_name(_res_fn(row_member))
        who = who or "会话成员"
    src_ver = qrow.get("source_version", 1)
    q_sha = str(qrow.get("content_sha256") or "")
    dep = {
        "source_ref": "chat-current",
        "source_version": src_ver,
        "version": src_ver,
        "message_ref": qid,
        "message_revision": qrow.get("message_revision", 1),
        "content_sha256": qrow.get("content_sha256"),
    }
    if dep.get("content_sha256") and dep not in deps:
        deps.append(dep)
    t_rev = int(msg_to_rev.get(qid) or 0)
    p_usr, _, _ = _collect_paired_user_for_rev(ctx, sources, grouped_inputs, t_rev, deps) if t_rev > 0 else ("", "", "")
    p_ast, _ = _lookup_paired_assistant_for_rev(work, own_outputs_by_rev, t_rev, qid, eff_journal)
    t_key_u = str((work or {}).get("_context_topic_key") or "")
    ctx_ep_id = _lookup_epoch_id_for_quote(eff_journal, cur_wid if t_rev > 0 else "", qid, turn_revision=t_rev, topic_key=t_key_u)
    return {
        "quote_target_role": "user",
        "who": who,
        "quoted_text": rendered_q[:1600],
        "quoted_message_ref": qid,
        "target_work_id": cur_wid if t_rev > 0 else "",
        "turn_revision": t_rev,
        "context_id": ctx_ep_id,
        "anchor_sha256": q_sha,
        "paired_user_speaker": who,
        "paired_user_text": (p_usr or rendered_q)[:1600],
        "paired_assistant_text": p_ast[:1600],
        "is_group_topic": is_group_topic,
        **att_extra,
    }


def _resolve_quoted_outbox_assistant_record(
    *,
    qid: str,
    ctx: Any,
    sources: Any,
    outbox_owner: Any,
    cand_out_recs: list[Any],
    conv_ref: Any,
    cur_wid: str,
    grouped_inputs: dict[int, list[dict[str, Any]]],
    eff_journal: Any,
    speaker_name: str,
    is_group_topic: bool,
    deps: list[dict[str, Any]],
) -> dict[str, Any] | None:
    odb_conn = getattr(outbox_owner, "connection", None)
    if odb_conn is None:
        return None
    orow = odb_conn.execute(
        "SELECT a.intent_json FROM outbox_records r JOIN action_runs a USING(action_run_id) "
        "WHERE r.provider_message_id=? AND r.state='SENT' LIMIT 1",
        (qid,),
    ).fetchone()
    if orow is None:
        return None
    intent_obj = json.loads(orow[0]) if isinstance(orow[0], str) else {}
    if intent_obj.get("audience_ref") != conv_ref:
        return None
    from xcsoa_runtime.tessera.agentloop_injection_state_machine import resolve_quoted_outbox_attachment_record
    att_quote = resolve_quoted_outbox_attachment_record(
        odb_conn=odb_conn,
        qid=qid,
        intent_obj=intent_obj,
        conv_ref=conv_ref,
        cur_wid=cur_wid,
        speaker_name=speaker_name,
        is_group_topic=is_group_topic,
    )
    if att_quote is not None:
        return att_quote
    pref = str(intent_obj.get("payload_ref") or "")
    obj_id = str(intent_obj.get("object_id") or "")
    obj_ver = intent_obj.get("object_version")
    target_wid = obj_id[len("work_reply_"):] if obj_id.startswith("work_reply_") else ""
    bot_txt, bot_sha = "", ""
    if pref.startswith("output:"):
        target_oid = pref.split(":", 1)[1]
        for rec_store in cand_out_recs:
            try:
                with rec_store.journal._mutex, closing(rec_store._connect()) as out_db:
                    prow = out_db.execute(
                        "SELECT body, body_sha256 FROM output_parts WHERE output_id=? AND body_state='VISIBLE' LIMIT 1",
                        (target_oid,),
                    ).fetchone()
                if prow is not None and prow["body"] is not None:
                    bot_txt = strip_residual_think_tags(bytes(prow["body"]).decode("utf-8", errors="replace"))
                    bot_sha = str(prow["body_sha256"] or "")
                    if bot_txt:
                        break
            except Exception:
                continue
    if not bot_txt and target_wid and isinstance(obj_ver, int):
        for rec_store in cand_out_recs:
            by_rev = _load_assistant_outputs_for_work(rec_store, target_wid)
            if obj_ver in by_rev:
                bot_txt = str(by_rev[obj_ver].get("text") or "").strip()
                bot_sha = str(by_rev[obj_ver].get("body_sha256") or "")
                if bot_txt:
                    break
    if not bot_txt:
        return None
    t_rev = int(obj_ver) if isinstance(obj_ver, int) else 0
    p_usr, p_mref, _ = (
        _collect_paired_user_for_rev(ctx, sources, grouped_inputs, t_rev, deps)
        if (target_wid and target_wid == cur_wid and t_rev > 0)
        else ("", "", "")
    )
    if not p_usr and target_wid and sources is not None:
        _journals = [j for j in (eff_journal, *(getattr(r, "journal", None) for r in cand_out_recs)) if j is not None]
        for _cand_j in _journals:
            try:
                w_evs = _cand_j.committed_work_events(target_wid)
                mref_cand = next(
                    (
                        str(e.get("message_ref"))
                        for e in reversed(w_evs)
                        if e.get("message_ref") and (not t_rev or int(e.get("revision") or e.get("work_revision") or t_rev) == t_rev)
                    ),
                    "",
                )
                prow_u = _fetch_row(sources, ctx, mref_cand) if mref_cand else None
                if isinstance(prow_u, dict) and prow_u.get("chat_id") == conv_ref:
                    p_usr = str(prow_u.get("rendered_text") or prow_u.get("content") or "").strip()
                    p_mref = mref_cand
                    sv_u = prow_u.get("source_version", 1)
                    dep_u = {
                        "source_ref": "chat-current",
                        "source_version": sv_u,
                        "version": sv_u,
                        "message_ref": mref_cand,
                        "message_revision": prow_u.get("message_revision", 1),
                        "content_sha256": prow_u.get("content_sha256"),
                    }
                    if dep_u.get("content_sha256") and dep_u not in deps:
                        deps.append(dep_u)
                    break
            except Exception:
                continue
    bot_sha = bot_sha or hashlib.sha256(bot_txt.encode("utf-8")).hexdigest()
    t_key_b = str((work or {}).get("_context_topic_key") or "")
    ctx_ep_id = _lookup_epoch_id_for_quote(eff_journal, target_wid or cur_wid, p_mref, turn_revision=t_rev, topic_key=t_key_b)
    return {
        "quote_target_role": "assistant",
        "who": "小乌龟（前序回复）",
        "quoted_text": bot_txt[:1600],
        "quoted_message_ref": qid,
        "target_work_id": target_wid,
        "turn_revision": t_rev,
        "context_id": ctx_ep_id,
        "anchor_sha256": bot_sha,
        "paired_user_speaker": speaker_name,
        "paired_user_text": p_usr[:1600],
        "paired_assistant_text": bot_txt[:1600],
        "is_group_topic": is_group_topic,
    }


def resolve_quoted_turn_context(
    ctx: Any,
    cur_inputs: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    *,
    sources: Any,
    output_records: Any = None,
    peer_output_records: list[Any] | tuple[Any, ...] = (),
    outbox_owner: Any = None,
    projection: dict[str, Any] | None = None,
    work: dict[str, Any] | None = None,
    journal: Any = None,
) -> tuple[str, list[dict[str, Any]]]:
    """Extract M03-scoped quoted original message(s) (parent_id) from L1 chat-current or OutputRecords."""
    if ctx is None:
        return "", []
    proj = projection if isinstance(projection, dict) else {}
    quote_ids: list[str] = []
    deps: list[dict[str, Any]] = []

    def _add_qid(val: Any) -> None:
        if isinstance(val, str):
            s = val.strip()
            if s and s not in quote_ids:
                quote_ids.append(s)

    env_msg = getattr(getattr(ctx, "envelope", None), "message", None)
    env_thread = getattr(env_msg, "thread_id", None) if env_msg is not None else None
    env_root = getattr(env_msg, "root_id", None) if env_msg is not None else None
    is_group_topic = bool(getattr(ctx, "chat_type", None) == "group" and (env_thread or env_root))
    if sources is not None:
        for item in cur_inputs or ():
            if not isinstance(item, dict):
                continue
            mref = item.get("message_ref")
            if isinstance(mref, str) and mref:
                cur_row = _fetch_row(sources, ctx, mref)
                if isinstance(cur_row, dict):
                    orig = cur_row.get("origin") or {}
                    _add_qid(orig.get("parent_id"))
                    if not env_root and orig.get("root_id"):
                        env_root = orig.get("root_id")
                    if not env_thread and orig.get("thread_id"):
                        env_thread = orig.get("thread_id")
                    if getattr(ctx, "chat_type", None) == "group" and (env_thread or env_root):
                        is_group_topic = True
    if env_msg is not None:
        _add_qid(getattr(env_msg, "parent_id", None))

    if not quote_ids:
        return "", []

    cur_input_refs = {
        str(i.get("message_ref")) for i in (cur_inputs or ()) if isinstance(i, dict) and i.get("message_ref")
    }
    # In group topics, parent_id == root_id is structural topic attachment UNLESS the root post carries a file/attachment.
    filtered_qids: list[str] = []
    for qid in quote_ids:
        if qid in cur_input_refs:
            continue
        if is_group_topic and env_root and qid == env_root:
            root_row = _fetch_row(sources, ctx, qid) if sources is not None else None
            root_orig = root_row.get("origin") if isinstance(root_row, dict) and isinstance(root_row.get("origin"), dict) else {}
            if not (root_orig.get("resources") or (isinstance(root_row, dict) and root_row.get("artifact_ref"))):
                continue
        filtered_qids.append(qid)
    quote_ids = filtered_qids
    if not quote_ids:
        return "", []

    speaker = proj.get("speaker") if isinstance(proj.get("speaker"), dict) else {}
    speaker_name = _clean_human_member_name(
        speaker.get("canonical_name") or speaker.get("display_name") or ""
    ) or "当前成员"
    roster = proj.get("studio_roster") if isinstance(proj.get("studio_roster"), list) else ()
    member_id_to_name: dict[str, str] = {}
    for m in roster:
        if isinstance(m, dict):
            nm = _clean_human_member_name(m.get("canonical_name") or m.get("display_name") or "")
            if nm:
                for raw_k in (m.get("internal_member_id"), m.get("open_id")):
                    k_str = str(raw_k or "").strip()
                    if k_str:
                        member_id_to_name[k_str] = nm

    conv_ref = getattr(ctx, "conversation_ref", None)
    chat_type = getattr(ctx, "chat_type", None)
    ctx_members = {x for x in (getattr(ctx, "member_id", None), getattr(ctx, "principal_id", None)) if x}

    eff_journal = journal or getattr(output_records, "journal", None)
    cur_wid = str((work or {}).get("id") or proj.get("work_id") or "")
    grouped_inputs, msg_to_rev = _group_work_inputs_by_revision(work, eff_journal)
    own_outputs_by_rev = _load_assistant_outputs_for_work(output_records, cur_wid) if (output_records is not None and cur_wid) else {}

    extracted_entries: list[tuple[str, str]] = []
    quote_records: list[dict[str, Any]] = []
    for qid in quote_ids[:3]:
        found = False
        user_rec = _resolve_quoted_user_record(
            qid=qid,
            ctx=ctx,
            sources=sources,
            conv_ref=conv_ref,
            chat_type=chat_type,
            ctx_members=ctx_members,
            speaker_name=speaker_name,
            member_id_to_name=member_id_to_name,
            msg_to_rev=msg_to_rev,
            grouped_inputs=grouped_inputs,
            work=work,
            own_outputs_by_rev=own_outputs_by_rev,
            eff_journal=eff_journal,
            cur_wid=cur_wid,
            is_group_topic=is_group_topic,
            deps=deps,
        )
        if isinstance(user_rec, dict):
            extracted_entries.append((user_rec["who"], user_rec["quoted_text"]))
            quote_records.append(user_rec)
            found = True
        cand_out_recs = list({id(r): r for r in (output_records, *(peer_output_records or ())) if r is not None}.values())
        if not found and outbox_owner is not None and conv_ref:
            try:
                bot_rec = _resolve_quoted_outbox_assistant_record(
                    qid=qid,
                    ctx=ctx,
                    sources=sources,
                    outbox_owner=outbox_owner,
                    cand_out_recs=cand_out_recs,
                    conv_ref=conv_ref,
                    cur_wid=cur_wid,
                    grouped_inputs=grouped_inputs,
                    eff_journal=eff_journal,
                    speaker_name=speaker_name,
                    is_group_topic=is_group_topic,
                    deps=deps,
                )
                if isinstance(bot_rec, dict):
                    extracted_entries.append((bot_rec["who"], bot_rec["quoted_text"]))
                    quote_records.append(bot_rec)
            except Exception:
                pass

    if not extracted_entries:
        return "", deps

    if isinstance(projection, dict) and quote_records:
        return _bind_and_render_quote_records(projection, work, quote_records), deps

    if is_group_topic:
        lines = ["【引用本话题特定楼层】"]
        for who, qtext in extracted_entries:
            lines.append(f"被引用楼层发言人：{who}")
            lines.append(f"被引用原话：{qtext}")
        lines.append("【结合上述被引用楼层的本次新需求】")
    else:
        lines = ["【引用本会话前序消息】"]
        for who, qtext in extracted_entries:
            lines.append(f"被引用发言人：{who}")
            lines.append(f"被引用原话：{qtext}")
        lines.append("【结合上述被引用原话的本次新需求】")
    return "\n".join(lines), deps


def _bind_and_render_quote_records(
    projection: dict[str, Any],
    work: dict[str, Any] | None,
    quote_records: list[dict[str, Any]],
) -> str:
    """Attach resolved quote records before _RequestGuard freezes projection and mirror to live work."""
    projection["_quoted_turn_records"] = quote_records
    if isinstance(work, dict):
        work["_quoted_turn_records"] = list(quote_records)
    return render_position_aware_quote_context(projection)


def calibrate_topic_timeline_entries(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group multi-root entries by effective_root_id and calibrate immutable origin_create_time_ms with causal floor."""
    by_root: dict[str, list[dict[str, Any]]] = {}
    for raw in entries or ():
        if not isinstance(raw, dict):
            continue
        item = dict(raw)
        mid = str(item.get("message_id") or item.get("message_ref") or "")
        is_root = bool(item.get("is_root"))
        root_key = str(
            item.get("effective_root_id")
            or (mid if is_root else (item.get("root_id") or mid))
            or "root"
        )
        item["message_id"] = mid
        item["effective_root_id"] = root_key
        item["is_root"] = is_root
        item["origin_create_time_ms"] = int(item.get("origin_create_time_ms") or 0)
        by_root.setdefault(root_key, []).append(item)

    groups: list[dict[str, Any]] = []
    for root_key, grp_items in by_root.items():
        roots = [it for it in grp_items if it["is_root"]]
        replies = [it for it in grp_items if not it["is_root"]]
        roots.sort(key=lambda it: (it["origin_create_time_ms"], it["message_id"]))
        root_ms = roots[0]["origin_create_time_ms"] if roots else min((it["origin_create_time_ms"] for it in grp_items), default=0)
        for r in roots:
            r["calibrated_create_ms"] = r["origin_create_time_ms"]
        replies.sort(key=lambda it: (it["origin_create_time_ms"], it["message_id"]))
        for ordinal, rep in enumerate(replies, 1):
            raw_ms = rep["origin_create_time_ms"]
            rep["calibrated_create_ms"] = max(raw_ms, root_ms + ordinal) if raw_ms <= root_ms else raw_ms
        ordered = sorted(
            [*roots, *replies],
            key=lambda it: (it["calibrated_create_ms"], 0 if it["is_root"] else 1, it["message_id"]),
        )
        groups.append({"root_id": root_key, "root_create_ms": root_ms, "items": ordered})
    groups.sort(key=lambda g: (g["root_create_ms"], g["root_id"]))
    return groups


MAX_TOPIC_TIMELINE_CHARS = 18_000


def _format_topic_timeline_block(projection: dict[str, Any], *, max_total_chars: int = MAX_TOPIC_TIMELINE_CHARS) -> str:
    """Render calibrated single/multi-root topic stream with thermal-aware budget & explicit multi-speaker roles."""
    raw_entries = projection.get("current_topic_timeline")
    if not isinstance(raw_entries, list) or not raw_entries:
        return ""
    thermal = str(projection.get("topic_thermal_state") or "").upper()
    if max_total_chars == MAX_TOPIC_TIMELINE_CHARS:
        if thermal == "COLD":
            max_total_chars = 1_200
        elif thermal == "WARM":
            max_total_chars = 3_200
        elif thermal == "HOT":
            max_total_chars = 12_000
    groups = calibrate_topic_timeline_entries(raw_entries)
    if not groups:
        return ""
    multi_root = len(groups) > 1
    human_speakers = []
    for ent in raw_entries:
        if isinstance(ent, dict) and not ent.get("is_assistant"):
            sp = _clean_human_member_name(str(ent.get("speaker") or ""))
            if sp and sp not in human_speakers:
                human_speakers.append(sp)
    thermal_suffix = ""
    if thermal == "HOT" and len(human_speakers) >= 2:
        thermal_suffix = f"（热态多人协同｜参与成员：{'、'.join(human_speakers[:5])}）"
    elif thermal in ("WARM", "COLD"):
        thermal_suffix = f"（话题温度：{thermal}）"
    group_rendered: list[tuple[str, list[tuple[bool, str]]]] = []
    total_chars = 0
    for g_idx, grp in enumerate(groups, 1):
        header = (
            f"[同话题关联根帖组 #{g_idx}（根帖 {grp['root_id']}）]{thermal_suffix}"
            if multi_root
            else f"[当前话题线性上下文]{thermal_suffix}"
        )
        total_chars += len(header) + 1
        entries_out: list[tuple[bool, str]] = []
        seg_idx = 1
        seq_idx = 0
        prev_mk: str | None = None
        for item in grp["items"]:
            body = str(item.get("text") or "").strip()
            if not body:
                continue
            mk = str(item.get("media_kind") or "TEXT").upper()
            prefix_break = ""
            if prev_mk is not None and mk != prev_mk:
                prefix_break = f"[MEDIA_BREAK: {prev_mk} -> {mk}]\n"
                seg_idx += 1
                seq_idx = 0
            seq_idx += 1
            prev_mk = mk
            seg_tag = f"G{g_idx:03d}-S{seg_idx:02d}-{seq_idx:03d}"
            is_root = bool(item.get("is_root"))
            rep = str(item.get("representation") or "")
            if is_root:
                role_tag = "主帖"
            elif item.get("is_assistant"):
                role_tag = "玄武"
            elif rep == "HOST_CARD_FORM_INPUT" or str(item.get("message_id") or "").startswith("card_input_"):
                role_tag = "卡片补充"
            else:
                role_tag = "跟帖"
            speaker = _clean_human_member_name(str(item.get("speaker") or "")) or ("小乌龟" if item.get("is_assistant") else "成员")
            cap = 1600 if is_root else 1200
            line = f"{prefix_break}[{seg_tag}｜{role_tag}｜{speaker}] {body[:cap]}"
            entries_out.append((is_root, line))
            total_chars += len(line) + 1
        group_rendered.append((header, entries_out))

    if total_chars <= max_total_chars:
        out_lines: list[str] = []
        for header, entries_out in group_rendered:
            out_lines.append(header)
            out_lines.extend(ln for _, ln in entries_out)
        return "\n".join(out_lines).strip()

    return _fold_topic_timeline_groups_to_budget(group_rendered, thermal=thermal, max_total_chars=max_total_chars)


def _fold_topic_timeline_groups_to_budget(
    group_rendered: list[tuple[str, list[tuple[bool, str]]]],
    *,
    thermal: str,
    max_total_chars: int,
) -> str:
    mandatory_chars = sum(
        len(h) + 1 + sum(len(ln) + 1 for is_r, ln in ents if is_r)
        for h, ents in group_rendered
    )
    is_cold_cap = (thermal == "COLD" or max_total_chars <= 1_500)
    rem_budget = max(0 if is_cold_cap else 2000, max_total_chars - mandatory_chars)
    per_grp_budget = (rem_budget // max(1, len(group_rendered))) if is_cold_cap else max(1000, rem_budget // max(1, len(group_rendered)))
    folded_lines: list[str] = []
    for header, entries_out in group_rendered:
        folded_lines.append(header)
        non_roots = [(idx, ln) for idx, (is_r, ln) in enumerate(entries_out) if not is_r]
        keep_non_root_idxs: set[int] = set()
        used = 0
        if non_roots and not is_cold_cap:
            first_idx, first_ln = non_roots[0]
            keep_non_root_idxs.add(first_idx)
            used += len(first_ln) + 1
            for r_idx, r_ln in reversed(non_roots[1:]):
                if used + len(r_ln) + 1 > per_grp_budget and len(keep_non_root_idxs) >= 2:
                    break
                keep_non_root_idxs.add(r_idx)
                used += len(r_ln) + 1
        elif non_roots and is_cold_cap:
            for r_idx, r_ln in reversed(non_roots):
                if used + len(r_ln) + 1 > per_grp_budget:
                    break
                keep_non_root_idxs.add(r_idx)
                used += len(r_ln) + 1
        omitted = len(non_roots) - len(keep_non_root_idxs)
        inserted_fold_marker = False
        for idx, (is_r, ln) in enumerate(entries_out):
            if is_r or idx in keep_non_root_idxs:
                folded_lines.append(ln)
            elif omitted > 0 and not inserted_fold_marker:
                folded_lines.append(f"[... 中段省略 {omitted} 条早期跟帖，主楼与最新回复已完整保留 ...]")
                inserted_fold_marker = True
    return "\n".join(folded_lines).strip()


def _format_same_topic_related_works_block(projection: dict[str, Any]) -> str:
    """Render [同话题关联工单索引] (WRK1..N) for deterministic same-topic cross-member Agent Loop."""
    items = projection.get("same_topic_related_works")
    if not isinstance(items, list) or not items:
        return ""
    state_zh_map = {
        "CLOSED": "已结单",
        "OPEN": "进行中",
        "DONE": "已完成",
        "PAUSED": "等待补充",
        "STOPPED": "已停止",
    }
    lines = ["[同话题关联工单索引]"]
    handles: list[str] = []
    for idx, item in enumerate(items, 1):
        if not isinstance(item, dict) or not item.get("work_id"):
            continue
        handle = str(item.get("handle") or f"WRK{idx}")
        handles.append(handle)
        author = _clean_human_member_name(str(item.get("author_name") or "")) or "会话成员"
        st_raw = str(item.get("state") or "OPEN").upper()
        st_zh = state_zh_map.get(st_raw, "已记录")
        mems = [str(x) for x in (item.get("memory_names") or ()) if x]
        mem_desc = "、".join(mems) if mems else "无独立工作记忆"
        goal_b = str(item.get("goal_brief") or "").replace("\n", " ").strip()[:100]
        out_b = str(item.get("latest_output_brief") or "").replace("\n", " ").strip()[:160]
        segs = [f"{handle}", f"发起人={author}", f"状态={st_zh}", f"工作记忆={mem_desc}"]
        if goal_b:
            segs.append(f"触发需求={goal_b}")
        if out_b:
            segs.append(f"最新输出摘要={out_b}")
        lines.append("[" + "｜".join(segs) + "]")
    if len(lines) <= 1:
        return ""
    ex_h = handles[0] if handles else "WRK1"
    lines.append(
        f"提示：如需读取上述同话题关联工单的完整工作记忆（MEMORY）或详细输出成果（OUTPUT），"
        f"请优先调用 context.search(lane='WORKS', expand_handles=['{ex_h}'])。"
    )
    return "\n".join(lines)


def _format_same_topic_peer_memories_block(projection: dict[str, Any]) -> str:
    """Render verified same-topic peer WM:* memories for multi-member collaborative synthesis (WS-02)."""
    items = projection.get("same_topic_peer_memories")
    if not isinstance(items, list) or not items:
        return ""
    lines = ["[同话题协作成员工作记忆]"]
    for item in items[:6]:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        author = _clean_human_member_name(str(item.get("author_name") or "")) or "会话成员"
        handle = str(item.get("work_handle") or item.get("work_id") or "WRK")
        body = str(item.get("body") or "").strip()[:600]
        if body:
            lines.append(f"- [{handle}｜{author}] WM:{item['name']}(v{item.get('version', 1)}): {body}")
    return "\n".join(lines) if len(lines) > 1 else ""


def _format_symmetric_speaker_prefix(projection: dict[str, Any], turn: dict[str, Any] | None = None) -> str:
    """Build lightweight symmetric [说话人真名｜HH:MM] prefix when M03 speaker symmetry is enabled."""
    if not projection.get("_symmetric_speaker_header"):
        return ""
    sp_obj = projection.get("speaker") if isinstance(projection.get("speaker"), dict) else {}
    sp_name = _clean_human_member_name(
        (turn.get("speaker_name") if isinstance(turn, dict) else "")
        or sp_obj.get("canonical_name")
        or sp_obj.get("display_name")
        or ""
    )
    if not sp_name:
        return ""
    if projection.get("_symmetric_include_hhmm"):
        hhmm = str((turn or {}).get("time_hhmm") or projection.get("_current_turn_hhmm") or "").strip()
        if hhmm:
            return f"[{sp_name}｜{hhmm}] "
    return f"[{sp_name}] "


def _format_cross_topic_group_block(projection: dict[str, Any]) -> str:
    """Render Tier-2 cross-topic whole-group read-only summary ONLY when explicitly populated."""
    items = projection.get("cross_topic_chat_messages")
    if not isinstance(items, list) or not items:
        return ""
    lines = ["[同群跨话题只读汇总（受 M03 同群验权）]"]
    for idx, item in enumerate(items, 1):
        if not isinstance(item, dict):
            continue
        speaker = _clean_human_member_name(str(item.get("speaker") or "")) or "成员"
        topic_tag = str(item.get("thread_id") or item.get("root_id") or "群顶层")
        body = str(item.get("text") or "").strip()
        if body:
            lines.append(f"- #{idx} [{topic_tag}｜{speaker}] {body[:800]}")
    return "\n".join(lines) if len(lines) > 1 else ""


def _append_fold_exempt_slots(handoff: dict[str, Any], handoff_lines: list[str]) -> None:
    """Preserve fold-exempt brainstorm/continuity slots verbatim across CTX* handoff compression."""
    slots = handoff.get("fold_exempt_slots")
    if not isinstance(slots, dict):
        return
    for entry in slots.values():
        if isinstance(entry, dict) and entry.get("fold_exempt") and entry.get("rendered_md"):
            handoff_lines.append(str(entry["rendered_md"]))


def _collect_shared_user_header_parts(
    projection: dict[str, Any],
    *,
    topic_f0_pulse: str,
    include_peer_wm: bool,
    has_session_anchor: bool,
) -> list[str]:
    formatters: list[Callable[[dict[str, Any]], str]] = []
    if not has_session_anchor:
        formatters.append(_format_identity_and_roster_block)
    formatters.extend((_format_task_followup_block, _format_same_topic_related_works_block))
    parts = [blk for fn in formatters if (blk := fn(projection))]
    if topic_f0_pulse:
        parts.append(f"[Topic F0 Pulse] {topic_f0_pulse[:150]}")
    tail_fns: list[Callable[[dict[str, Any]], str]] = [_format_topic_timeline_block, _format_cross_topic_group_block]
    if include_peer_wm:
        tail_fns.insert(0, _format_same_topic_peer_memories_block)
    parts.extend(blk for fn in tail_fns if (blk := fn(projection)))
    return parts


def _build_stepped_user_k_text(
    projection: dict[str, Any],
    prior_refs: set[str],
    *,
    topic_f0_pulse: str,
    frozen_u: Any,
    has_session_anchor: bool,
) -> str:
    if isinstance(frozen_u, str) and frozen_u:
        return frozen_u
    from xcsoa_runtime.tessera.session_prefix_cache_compiler import (
        render_attachment_nameplates,
        render_current_inputs_with_media_breaks,
    )
    parts = _collect_shared_user_header_parts(
        projection, topic_f0_pulse=topic_f0_pulse, include_peer_wm=False, has_session_anchor=has_session_anchor,
    )
    att_parts, seen_att_refs = render_attachment_nameplates(
        projection, prior_refs, filter_current=False, format_att_fn=format_attachment_nameplate,
    )
    parts.extend(att_parts)
    q_blk = render_position_aware_quote_context(projection)
    if q_blk:
        parts.append(q_blk)
    parts.extend(
        render_current_inputs_with_media_breaks(
            projection, prior_refs, seen_att_refs, render_att_fn=_render_pure_attachment_text,
        )
    )
    return "\n\n".join(p for p in parts if p).strip() or "继续。"


def _format_step1_observations_block(projection: dict[str, Any], obs_list: list[dict[str, Any]]) -> str:
    if not obs_list:
        return ""
    fh_badges, wh_badges = _build_projection_handle_badges(projection)
    from xcsoa_runtime.tessera.agentloop_injection_state_machine import collapse_stale_duplicate_archive_observations
    eff_obs = collapse_stale_duplicate_archive_observations(obs_list, projection.get("_verified_file_deliveries") or ())
    lines = ["[工具观测回执]"]
    for idx, ob in enumerate(eff_obs, 1):
        lines.append(_format_observation_for_model(ob, f"tool_{idx}", idx, file_handle_badges=fh_badges, work_handle_badges=wh_badges))
    return "\n".join(lines)


def _step_has_prefetched_mount(step_obs: list[dict[str, Any]]) -> bool:
    return any(
        isinstance(ob, dict)
        and ob.get("output_type") == "DocumentMount"
        and isinstance(ob.get("result"), dict)
        and any(
            isinstance(d, dict) and d.get("prefetched_chunks")
            for d in (ob["result"].get("documents") or ())
        )
        for ob in step_obs
    )


def _make_stepped_obs_formatter(include_prefetch: bool):
    if include_prefetch:
        return _format_observation_for_model

    def _fmt_no_prefetch(ob, default_name, global_e, **kw):
        return _format_observation_for_model(ob, default_name, global_e, include_prefetch=False, **kw)

    return _fmt_no_prefetch


def _append_stepped_turn_messages(
    messages: list[dict[str, Any]],
    projection: dict[str, Any],
    active_steps: list[dict[str, Any]],
    obs_list: list[dict[str, Any]],
    user_k_text: str,
    *,
    ledger_header: str,
    timeline_events: list[dict[str, Any]] | None,
    reveal_timeline: bool,
    eff_tail_delta: str,
) -> None:
    from xcsoa_runtime.tessera.session_prefix_cache_compiler import (
        render_step_tool_body,
        resolve_step_observations,
    )
    resolved_steps = [resolve_step_observations(st, i, active_steps, obs_list) for i, st in enumerate(active_steps)]
    plan_folded = any(wf or any(bool(ob.get("_hinge_folded")) for ob in so) for so, wf in resolved_steps)
    helpers = {
        "build_badges": _build_projection_handle_badges,
        "format_obs": _make_stepped_obs_formatter(not plan_folded),
        "format_non_obs": _format_non_obs_step_receipt,
        "has_temporal_cue": has_temporal_reveal_cue,
        "build_timeline": build_append_only_timeline_sheet,
    }
    obs_index_by_ref = {
        str(ob.get("observation_ref") or ""): idx + 1
        for idx, ob in enumerate(obs_list)
        if isinstance(ob, dict) and ob.get("observation_ref")
    }
    for s_idx, step in enumerate(active_steps):
        tcs = list(step.get("tool_calls") or ())
        a_msg: dict[str, Any] = {"role": "assistant", "content": str(step.get("assistant_content") or ""), "tool_calls": tcs}
        if isinstance(step.get("reasoning_content"), str) and step["reasoning_content"]:
            a_msg["reasoning_content"] = step["reasoning_content"]
        messages.append(a_msg)
        step_obs, obs_was_folded = resolved_steps[s_idx]
        any_hinge_folded = (
            obs_was_folded
            or any(bool(ob.get("_hinge_folded")) for ob in step_obs)
            or (plan_folded and _step_has_prefetched_mount(step_obs))
        )
        is_latest = s_idx == len(active_steps) - 1
        for tc_i, tc in enumerate(tcs):
            tc_name = str(((tc.get("function") or {}).get("name")) or step.get("tool_ref") or "tool")
            body = render_step_tool_body(
                projection=projection, step=step, step_obs=step_obs, obs_was_folded=obs_was_folded,
                any_hinge_folded=any_hinge_folded, obs_index_by_ref=obs_index_by_ref, tc_i=tc_i,
                tc_count=len(tcs), tc_name=tc_name, is_latest_step=is_latest, user_k_text=user_k_text,
                ledger_header=ledger_header, timeline_events=timeline_events, reveal_timeline=reveal_timeline,
                eff_tail_delta=eff_tail_delta, helpers=helpers,
            )
            messages.append({"role": "tool", "tool_call_id": str(tc.get("id") or f"call_{s_idx}_{tc_i}"), "name": tc_name, "content": body})


def compile_1d_linear_messages(
    projection: dict[str, Any],
    *,
    ledger_header: str = "",
    topic_f0_pulse: str = "",
    timeline_events: list[dict[str, Any]] | None = None,
    reveal_timeline: bool = False,
    turn_steps: list[dict[str, Any]] | None = None,
    frozen_user_text: str | None = None,
    tail_delta_prompt: str = "",
) -> list[dict[str, Any]]:
    """Compile projection into 4-layer KV-Cache-locked 1D messages[] (`<= 20` AST branches, 0 `elif`)."""
    from xcsoa_runtime.tessera.session_prefix_cache_compiler import (
        append_step1_tail_annotations,
        compile_dialogue_history_layer,
        compile_handoff_layer,
        compile_session_anchor_layer,
        filter_tail_delta_against_anchor,
        format_correction_context_block,
        render_attachment_nameplates,
        render_current_inputs_with_media_breaks,
    )
    messages = compile_handoff_layer(projection, _append_fold_exempt_slots)
    anchor_msgs, anchor_obj = compile_session_anchor_layer(projection)
    messages.extend(anchor_msgs)
    hist_msgs, prior_refs, has_withheld, last_delivered_rev, withheld_revs = compile_dialogue_history_layer(
        projection,
        strip_anchor_dups=anchor_obj is not None,
        format_speaker_fn=_format_symmetric_speaker_prefix,
        strip_think_fn=strip_residual_think_tags,
    )
    messages.extend(hist_msgs)

    obs_list = [ob for ob in (projection.get("observations") or ()) if isinstance(ob, dict)]
    active_steps = [s for s in (turn_steps or projection.get("_dual_track_turn_steps") or ()) if isinstance(s, dict) and s.get("tool_calls")]
    merged_tail = _merge_tail_deltas(tail_delta_prompt, projection.get("_tail_delta_prompt"))
    eff_tail = filter_tail_delta_against_anchor(projection, anchor_obj, merged_tail)

    if active_steps:
        frozen_u = frozen_user_text if (isinstance(frozen_user_text, str) and frozen_user_text) else projection.get("_dual_track_frozen_user")
        user_k_text = _build_stepped_user_k_text(
            projection, prior_refs, topic_f0_pulse=topic_f0_pulse, frozen_u=frozen_u, has_session_anchor=anchor_obj is not None,
        )
        messages.append({"role": "user", "content": user_k_text})
        _append_stepped_turn_messages(
            messages, projection, active_steps, obs_list, user_k_text,
            ledger_header=ledger_header, timeline_events=timeline_events,
            reveal_timeline=reveal_timeline, eff_tail_delta=eff_tail,
        )
        _emit_compiler_overwatch_tap(projection, messages, step_count=len(active_steps), phase="stepped")
        return messages

    current_parts = _collect_shared_user_header_parts(
        projection, topic_f0_pulse=topic_f0_pulse, include_peer_wm=True, has_session_anchor=anchor_obj is not None,
    )
    att_parts, seen_att_refs = render_attachment_nameplates(
        projection, prior_refs, filter_current=True, format_att_fn=format_attachment_nameplate,
    )
    current_parts.extend(att_parts)
    if projection.get("_card_dual_translation_note"):
        current_parts.append(str(projection["_card_dual_translation_note"]))
    q_tail = render_position_aware_quote_context(projection)
    if q_tail:
        current_parts.append(q_tail)
    current_parts.extend(
        render_current_inputs_with_media_breaks(
            projection, prior_refs, seen_att_refs,
            render_att_fn=_render_pure_attachment_text, format_speaker_fn=_format_symmetric_speaker_prefix,
        )
    )
    current_parts.extend([_format_work_memory_block(projection), format_correction_context_block(projection), _format_step1_observations_block(projection, obs_list), ledger_header])
    if has_withheld or any(r > last_delivered_rev for r in withheld_revs):
        current_parts.append("[合并输出提示：上一轮内部推理结果尚未展示给用户；请结合上一轮已得出的有效结论、工具证据与本轮补充消息，将全部需回答的内容一次性完整合并输出给用户。]")
    user_tail_base = "\n\n".join(p for p in current_parts if p).strip() or "继续。"
    user_tail_text = append_step1_tail_annotations(
        user_tail_base, projection, eff_tail, timeline_events, reveal_timeline,
        {"has_temporal_cue": has_temporal_reveal_cue, "build_timeline": build_append_only_timeline_sheet},
    )
    messages.append({"role": "user", "content": user_tail_text})
    _emit_compiler_overwatch_tap(projection, messages, step_count=0, phase="step1")
    return messages


_NON_OBS_STEP_RECEIPT_TABLE: dict[str, Callable[[str], str]] = {
    "work_memory": lambda _tc: "✓ [执行成功｜memory.save] 已写入当前工单工作记忆（若绑定 MAP 节点已自动勾选折叠并推进至下一节点），请继续下一步。",
    "plan": lambda _tc: "✓ [执行成功｜plan.map] 执行地图已由 Harness 状态机正式托管并在工单账本追踪；请按当前 ▶ 节点执行精读，并在完成后调用 memory.save 保存该节点记忆。",
    "discover": lambda tc: f"✓ [执行成功｜{tc}] 对应抽屉工具已解锁并已加载到当前桌面 tools[]，请立即直接调用对应工具或输出完整实质答复，严禁再次调用 toolbox.unlock。",
    "describe": lambda tc: f"✓ [执行成功｜{tc}] 对应抽屉工具已解锁并已加载到当前桌面 tools[]，请立即直接调用对应工具或输出完整实质答复，严禁再次调用 toolbox.unlock。",
}


def _format_non_obs_step_receipt(dkind: str, tc_name: str, repeat_notice: Any) -> str:
    """Render non-observation step receipt while ALWAYS preserving `repeat_prep_notice` across all `dkind`."""
    base_fn = _NON_OBS_STEP_RECEIPT_TABLE.get(str(dkind or ""))
    base = base_fn(tc_name) if base_fn is not None else f"✓ [执行成功｜{tc_name}] 回执已记录。"
    notice = str(repeat_notice or "").strip()
    if not notice:
        return base
    if str(dkind or "") in ("discover", "describe"):
        return notice
    return f"{base}\n{notice}"


def _merge_tail_deltas(computed_tail: Any, projection_tail: Any) -> str:
    """Merge computed and projection `_tail_delta_prompt` without `or` shadowing or duplicate blocks."""
    a = str(computed_tail or "").strip()
    b = str(projection_tail or "").strip()
    if not a:
        return b
    if not b or b in a:
        return a
    if a in b:
        return b
    return f"{a}\n\n{b}"


def _build_projection_handle_badges(
    projection: dict[str, Any],
) -> tuple[dict[str, list[tuple[str, str]]] | None, dict[str, list[tuple[str, str]]] | None]:
    """Mint consistent ATT*/ASSET* and WRK* badges from a shared HostHandleRegistry."""
    try:
        from xcsoa_runtime.tessera.host_handle_registry import (
            HostHandleRegistry,
            populate_file_handles_from_projection,
            populate_work_handles_from_projection,
        )
        reg = HostHandleRegistry(
            work_id=str(projection.get("work_id") or "obs"),
            work_revision=int(projection.get("revision") or projection.get("work_revision") or 1),
        )
        fh_badges = populate_file_handles_from_projection(reg, projection)
        wh_badges = populate_work_handles_from_projection(reg, projection)
        return fh_badges, wh_badges
    except Exception:
        return None, None


def _emit_compiler_overwatch_tap(projection: dict[str, Any], messages: list[dict[str, Any]], *, step_count: int, phase: str) -> None:
    try:
        from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
        wrev = int(projection.get("revision") or projection.get("work_revision") or 0)
        wid = str(projection.get("work_id") or "w")
        _ow_tap(
            tap_id=8,
            layer_enum=8,
            origin_db_family="TESSERA_1D_CONTEXT_COMPILER",
            origin_db_relpath="workspace/output.sqlite",
            origin_table_or_stream="compiled_1d_messages",
            origin_primary_key=f"{wid}:r{wrev}:{phase}",
            origin_revision_or_gen=wrev,
            primary_keys={"work_id": str(projection.get("work_id") or ""), "work_revision": wrev, "turn_id": f"trn_{wid}_r{wrev}"},
            numeric_telemetry={"message_count": len(messages), "total_chars": sum(len(str(m.get("content") or "")) for m in messages)},
            payload={"role_sequence": [m.get("role") for m in messages], "step_count": step_count},
            fact_plane_bitmap=0b111000,
        )
    except Exception:
        pass
