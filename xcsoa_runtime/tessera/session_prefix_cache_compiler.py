"""v1.0.42.0 WP-42-2: 4-Layer Session Prefix Cache Compiler (`SessionPrefixCacheCompiler`).

Architecture invariants:
- Layer A: Static kernel system prompt (`messages[0]`) + frozen `tools[]` envelope (Token-0 invariant).
- Layer B: Generation-locked `[Session Anchor Context]` `(user_anchor, assistant_ack)` cached per
  `(scope_id, active_context_epoch_id)` — never retroactively mutated when `MEMORY.md` / `STYLE.md`
  changes mid-session or when `studio_roster` shuffles.
- Layer C: Append-only historical dialogue tape (`dialogue_turns` with duplicated memory/style blocks
  stripped from prior `user_1..user_{k-1}`).
- Layer D: Volatile current turn (`user_k` tail delta + active multi-step `assistant`/`tool` messages).
- Strictly ZERO `elif` and every helper function maintains AST `If + IfExp + Match <= 6`.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import time
from typing import Any, Callable


SESSION_ANCHOR_SCHEMA = "XUANWU_SESSION_ANCHOR_V1"
SESSION_ANCHOR_ACK = "已锁定当前会话基线锚点与成员名册，继续推进。"
SEVEN_DAYS_MS = 7 * 86_400_000

SLOT_ORDER_MANIFEST: tuple[dict[str, Any], ...] = (
    {"slot_index": 0, "slot_id": "FROZEN_TOOLS_ENVELOPE", "prefix_frozen": True},
    {"slot_index": 1, "slot_id": "FROZEN_STUDIO_PERSONA", "prefix_frozen": True},
    {"slot_index": 2, "slot_id": "SESSION_ANCHOR_M03_AND_L5", "prefix_frozen": True},
    {"slot_index": 3, "slot_id": "DIALOGUE_AND_B2_RED_RADAR", "prefix_frozen": False},
    {"slot_index": 4, "slot_id": "DYNAMIC_TRIAGE_HINGE_AND_OVERWATCH_TAIL", "prefix_frozen": False},
)

P2P_RADAR_TAG_TABLE: dict[tuple[bool, bool], tuple[str, str]] = {
    (True, True): ("RED_7D_WITH_FILE", "[红标·近7天含文件Work·优先核验]"),
    (True, False): ("RED_7D", "[红标·近7天活跃Work]"),
    (False, True): ("ARCHIVE_WITH_FILE", "[历史含文件Work]"),
    (False, False): ("ARCHIVE", "[历史Work]"),
}


def _coerce_item_ts_ms(item: dict[str, Any]) -> int:
    for key in ("updated_at_ms", "last_interaction_ms", "created_at_ms", "ts_ms", "timestamp_ms"):
        val = item.get(key)
        if isinstance(val, (int, float)) and val > 0:
            return int(val)
    return 0


def _item_file_handles(item: dict[str, Any]) -> list[str]:
    raw = item.get("file_handles") or item.get("attachment_handles") or item.get("attachments") or ()
    out: list[str] = []
    for entry in raw:
        if isinstance(entry, str) and entry.strip():
            out.append(entry.strip())
        if isinstance(entry, dict):
            lbl = str(entry.get("handle") or entry.get("filename") or entry.get("name") or "").strip()
            if lbl:
                out.append(lbl)
    return out[:4]


def _row_allowed_by_root_envelope(row: dict[str, Any], projection: dict[str, Any]) -> bool:
    from xcsoa_runtime.workspace.work_root_envelope import (
        get_work_root_envelope,
        is_chat_id_authorized_by_envelope,
        is_external_web_tainted_record,
    )
    env = get_work_root_envelope(projection)
    if env is None:
        return True
    src_cid = row.get("source_chat_id") or row.get("chat_id") or ""
    if not is_chat_id_authorized_by_envelope(env, src_cid):
        return False
    same_work = bool(row.get("work_id") and str(row.get("work_id")) == str(projection.get("work_id") or ""))
    if (not same_work) and (not env.retrieval_mask.allow_external_web_wm_recall) and is_external_web_tainted_record(row):
        return False
    return True


def _is_substantive_radar_row(row: Any) -> bool:
    if not isinstance(row, dict):
        return False
    return any(
        row.get(k) for k in (
            "title", "goal", "topic", "summary", "filename",
            "updated_at_ms", "last_interaction_ms", "created_at_ms", "ts_ms", "timestamp_ms",
            "file_handles", "attachment_handles", "attachments", "has_file", "is_group_f0_file",
        )
    )


def _collect_radar_candidates(projection: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for key in (
        "b2_radar_works", "recent_works", "work_summaries", "other_work_summaries",
        "same_topic_related_works", "f0_bundles", "related_topic_echoes",
    ):
        val = projection.get(key)
        if isinstance(val, list):
            rows.extend(x for x in val if _is_substantive_radar_row(x) and _row_allowed_by_root_envelope(x, projection))
    return rows


_EPHEMERAL_RADAR_HANDLE_RE = re.compile(r"^(?:ATT|IMG|MSG|OUT|SUM|E):?\d+$", re.IGNORECASE)
_PREFIXED_RADAR_FILE_RE = re.compile(r"^(?:ATT|IMG|MSG|OUT|SUM|E):?\d+:(.+)$", re.IGNORECASE)


def _sanitize_radar_file_labels(raw_handles: list[str], row: dict[str, Any]) -> list[str]:
    candidates = [*list(row.get("filenames") or ()), *raw_handles]
    safe: list[str] = []
    for item in candidates:
        s = str(item or "").strip()
        if not s or _EPHEMERAL_RADAR_HANDLE_RE.match(s):
            continue
        m_pref = _PREFIXED_RADAR_FILE_RE.match(s)
        clean = m_pref.group(1).strip() if m_pref else s
        if clean and clean not in safe:
            safe.append(clean)
    return safe[:4]


def _classify_p2p_radar_row(row: dict[str, Any], now_ms: int) -> tuple[str, str, list[str], str]:
    ts = _coerce_item_ts_ms(row)
    within_7d = bool(ts > 0 and (now_ms - ts) <= SEVEN_DAYS_MS)
    raw_handles = _item_file_handles(row)
    has_file = bool(raw_handles or row.get("filenames") or row.get("has_file") or row.get("has_attachments") or int(row.get("file_count") or 0) > 0)
    safe_files = _sanitize_radar_file_labels(raw_handles, row)
    code, badge = P2P_RADAR_TAG_TABLE[(within_7d, has_file)]
    wid = str(row.get("work_id") or row.get("bundle_id") or row.get("id") or "WORK")
    title = str(row.get("title") or row.get("goal") or row.get("topic") or row.get("summary") or "")[:96]
    file_suffix = f"｜含附件:{','.join(safe_files)}" if safe_files else ""
    return code, f"- {badge} {wid}：{title}{file_suffix}", safe_files, wid


def _build_p2p_b2_red_radar(projection: dict[str, Any], *, now_ms: int) -> dict[str, Any]:
    rows = _collect_radar_candidates(projection)
    if not rows:
        return {"chat_type": "p2p", "markdown": "", "red_7d_count": 0, "red_7d_with_file_count": 0, "file_handles": []}
    buckets: dict[str, list[str]] = {"RED_7D_WITH_FILE": [], "RED_7D": [], "ARCHIVE_WITH_FILE": [], "ARCHIVE": []}
    file_handles: list[str] = []
    for row in rows[:24]:
        code, line, handles, _wid = _classify_p2p_radar_row(row, now_ms)
        buckets[code].append(line)
        file_handles.extend(handles)
    ordered = [*buckets["RED_7D_WITH_FILE"][:5], *buckets["RED_7D"][:5], *buckets["ARCHIVE_WITH_FILE"][:2], *buckets["ARCHIVE"][:2]]
    md = "\n".join(["[B2近7天红标雷达｜私聊]", *ordered]) if ordered else ""
    return {
        "chat_type": "p2p",
        "markdown": md,
        "red_7d_count": len(buckets["RED_7D"]) + len(buckets["RED_7D_WITH_FILE"]),
        "red_7d_with_file_count": len(buckets["RED_7D_WITH_FILE"]),
        "file_handles": list(dict.fromkeys(file_handles))[:8],
    }


def _build_group_b2_red_radar(projection: dict[str, Any], *, now_ms: int) -> dict[str, Any]:
    rows = _collect_radar_candidates(projection)
    roster = _canonical_roster_names(projection)
    sp = projection.get("speaker") if isinstance(projection.get("speaker"), dict) else {}
    sp_id = str(sp.get("member_id") or sp.get("open_id") or sp.get("canonical_name") or "")
    topic_root = str(projection.get("_group_topic_eff_root") or projection.get("topic_root_id") or "")
    same_speaker_works = [
        r for r in rows
        if (not sp_id or str(r.get("speaker_id") or r.get("member_id") or "") in ("", sp_id))
        and (not topic_root or str(r.get("topic_root_id") or r.get("root_id") or "") in ("", topic_root))
    ]
    red_f0_lines: list[str] = []
    file_handles: list[str] = []
    for r in rows[:24]:
        ts = _coerce_item_ts_ms(r)
        handles = _item_file_handles(r)
        has_file = bool(handles or r.get("has_file") or r.get("is_group_f0_file"))
        if has_file and ts > 0 and (now_ms - ts) <= SEVEN_DAYS_MS:
            lbl = str(r.get("title") or r.get("filename") or r.get("bundle_id") or "F0")[:80]
            red_f0_lines.append(f"- [红标·群近7天F0文件] {lbl}" + (f" ({','.join(handles)})" if handles else ""))
            file_handles.extend(handles)
    if not (same_speaker_works or red_f0_lines or roster):
        return {"chat_type": "group", "markdown": "", "speaker_topic_work_count": 0, "participant_count": 0, "red_7d_group_f0_count": 0, "file_handles": []}
    lines = [
        f"[B2近7天红标雷达｜群聊] 同话题发言人关联Work数：{len(same_speaker_works)}｜群活跃参与人数：{len(roster)}"
        + (f"（{'、'.join(roster[:8])}）" if roster else ""),
        *red_f0_lines[:5],
    ]
    return {
        "chat_type": "group",
        "markdown": "\n".join(lines),
        "speaker_topic_work_count": len(same_speaker_works),
        "participant_count": len(roster),
        "red_7d_group_f0_count": len(red_f0_lines),
        "file_handles": list(dict.fromkeys(file_handles))[:8],
    }


PRECOMPILE_RADAR_TABLE: dict[str, Callable[..., dict[str, Any]]] = {
    "p2p": _build_p2p_b2_red_radar,
    "group": _build_group_b2_red_radar,
}


def build_b2_precompile_red_radar(projection: dict[str, Any], *, now_ms: int | None = None) -> dict[str, Any]:
    """FSM-4 B2 differential P2P/Group 7-day red-flag precompile radar (0 elif)."""
    chat_type = _resolve_chat_type(projection)
    eff_now = int(now_ms) if isinstance(now_ms, int) and now_ms > 0 else int(time.time() * 1000)
    return PRECOMPILE_RADAR_TABLE[chat_type](projection, now_ms=eff_now)

_LOCKED_PM_BLOCK_RE = re.compile(
    r"<user_locked_directives\b[^>]*>.*?</user_locked_directives>",
    flags=re.DOTALL | re.IGNORECASE,
)
_STYLE_BLOCK_RE = re.compile(
    r"<(?:assistant_expression_style|persona_style)\b[^>]*>.*?</(?:assistant_expression_style|persona_style)>",
    flags=re.DOTALL | re.IGNORECASE,
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(str(text or "").encode("utf-8")).hexdigest()


def _extract_regex_block(text: str, pattern: re.Pattern[str]) -> str:
    m = pattern.search(str(text or ""))
    return m.group(0).strip() if m else ""


def _strip_regex_block(text: str, pattern: re.Pattern[str]) -> str:
    return re.sub(r"\n{3,}", "\n\n", pattern.sub("", str(text or ""))).strip()


def strip_repeated_memory_blocks_from_history_turn(text: str) -> str:
    """Strip duplicated `<user_locked_directives>` / `<assistant_expression_style>` blocks from old user turns."""
    out = _strip_regex_block(text, _LOCKED_PM_BLOCK_RE)
    return _strip_regex_block(out, _STYLE_BLOCK_RE)


def _canonical_roster_names(projection: dict[str, Any]) -> list[str]:
    names: set[str] = set()
    for item in projection.get("studio_roster") or ():
        if not isinstance(item, dict):
            continue
        raw = str(item.get("canonical_name") or item.get("display_name") or "").strip()
        if raw:
            names.add(raw)
    return sorted(names)


def _resolve_epoch_and_scope(projection: dict[str, Any]) -> tuple[str, str]:
    handoff = projection.get("context_handoff")
    h_epoch = str(handoff.get("active_context_id") or "") if isinstance(handoff, dict) else ""
    epoch_id = str(projection.get("_active_context_id") or h_epoch or "CTX1")
    scope_id = str(projection.get("scope_id") or projection.get("_dream_scope_id") or projection.get("work_id") or "default_scope")
    return scope_id, epoch_id


def _resolve_chat_type(projection: dict[str, Any]) -> str:
    sp = projection.get("speaker")
    raw = str(sp.get("conversation_type") or "") if isinstance(sp, dict) else ""
    return "group" if raw.strip().lower() == "group" else "p2p"


def _has_multi_turn_context(projection: dict[str, Any]) -> bool:
    if list(projection.get("dialogue_turns") or ()):
        return True
    rev = int(projection.get("revision") or projection.get("work_revision") or 1)
    return rev >= 2


def _extract_anchor_components(projection: dict[str, Any]) -> dict[str, str]:
    chat_type = _resolve_chat_type(projection)
    pm_raw = str(projection.get("_v1035_personal_memory_tail_delta") or "")
    st_raw = str(projection.get("_v1036_persona_style_tail_delta") or "")
    pm_block = _extract_regex_block(pm_raw, _LOCKED_PM_BLOCK_RE) if chat_type == "p2p" else ""
    st_block = _extract_regex_block(st_raw, _STYLE_BLOCK_RE) if chat_type == "p2p" else ""
    roster_names = _canonical_roster_names(projection)
    return {
        "chat_type": chat_type,
        "roster_csv": "、".join(roster_names),
        "pm_block": pm_block,
        "pm_sha": _sha256_text(pm_block)[:16] if pm_block else "",
        "st_block": st_block,
        "st_sha": _sha256_text(st_block)[:16] if st_block else "",
    }


def _render_session_anchor_content(scope_id: str, epoch_id: str, comp: dict[str, str]) -> str:
    lines = [f"[Session Anchor Context｜chat_type={comp['chat_type']}｜epoch={epoch_id}]"]
    if comp["roster_csv"]:
        lines.append(f"当前会话成员名册：{comp['roster_csv']}")
    if comp["pm_block"]:
        lines.append(f"<user_locked_directives anchor_sha=\"{comp['pm_sha']}\">\n{comp['pm_block']}\n</user_locked_directives>")
    if comp["st_block"]:
        lines.append(f"<persona_style anchor_sha=\"{comp['st_sha']}\">\n{comp['st_block']}\n</persona_style>")
    return "\n".join(lines)


def _lookup_existing_session_anchor(
    projection: dict[str, Any],
    work: dict[str, Any] | None,
    scope_anchor_store: dict[tuple[str, str], dict[str, Any]] | None,
    scope_id: str,
    epoch_id: str,
) -> dict[str, Any] | None:
    candidates = (
        projection.get("_frozen_session_anchor_v1"),
        work.get("_frozen_session_anchor_v1") if isinstance(work, dict) else None,
        scope_anchor_store.get((scope_id, epoch_id)) if isinstance(scope_anchor_store, dict) else None,
    )
    for cand in candidates:
        if isinstance(cand, dict) and cand.get("scope_id") == scope_id and cand.get("epoch_id") == epoch_id:
            return copy.deepcopy(cand)
    return None


def build_or_reuse_session_anchor(
    projection: dict[str, Any],
    *,
    work: dict[str, Any] | None = None,
    scope_anchor_store: dict[tuple[str, str], dict[str, Any]] | None = None,
    eager_turn1: bool = False,
) -> dict[str, Any] | None:
    """Lock immutable Layer B `[Session Anchor Context]` per `(scope_id, epoch_id)` from Turn 1 & across recycled Works."""
    scope_id, epoch_id = _resolve_epoch_and_scope(projection)
    existing = _lookup_existing_session_anchor(projection, work, scope_anchor_store, scope_id, epoch_id)
    if isinstance(existing, dict):
        if isinstance(work, dict) and "_frozen_session_anchor_v1" not in work:
            work["_frozen_session_anchor_v1"] = copy.deepcopy(existing)
        return existing
    if not (eager_turn1 or bool(projection.get("_eager_turn1_session_anchor")) or _has_multi_turn_context(projection)):
        return None
    return _create_and_store_anchor(projection, work, scope_id, epoch_id, scope_anchor_store=scope_anchor_store)


def _create_and_store_anchor(
    projection: dict[str, Any],
    work: dict[str, Any] | None,
    scope_id: str,
    epoch_id: str,
    *,
    scope_anchor_store: dict[tuple[str, str], dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    comp = _extract_anchor_components(projection)
    if not (comp["roster_csv"] or comp["pm_block"] or comp["st_block"]):
        return None
    user_content = _render_session_anchor_content(scope_id, epoch_id, comp)
    anchor = {
        "schema": SESSION_ANCHOR_SCHEMA,
        "scope_id": scope_id,
        "epoch_id": epoch_id,
        "chat_type": comp["chat_type"],
        "pm_anchor_sha": comp["pm_sha"],
        "style_anchor_sha": comp["st_sha"],
        "user_content": user_content,
        "assistant_ack": SESSION_ANCHOR_ACK,
        "anchor_sha256": _sha256_text(user_content),
    }
    _persist_anchor_to_targets(anchor, work, scope_anchor_store, scope_id, epoch_id)
    return anchor


def _persist_anchor_to_targets(
    anchor: dict[str, Any],
    work: dict[str, Any] | None,
    scope_anchor_store: dict[tuple[str, str], dict[str, Any]] | None,
    scope_id: str,
    epoch_id: str,
) -> None:
    if isinstance(work, dict):
        work["_frozen_session_anchor_v1"] = copy.deepcopy(anchor)
    if isinstance(scope_anchor_store, dict):
        scope_anchor_store[(scope_id, epoch_id)] = copy.deepcopy(anchor)


def filter_tail_delta_against_anchor(
    projection: dict[str, Any],
    anchor: dict[str, Any] | None,
    tail_delta: str,
) -> str:
    """Keep unchanged anchor blocks out of Layer D `user_k` while always preserving mid-session edits & dynamic slots."""
    out = str(tail_delta or "").strip()
    if not out or not isinstance(anchor, dict):
        return out
    pm_block = _extract_regex_block(out, _LOCKED_PM_BLOCK_RE)
    if pm_block and anchor.get("pm_anchor_sha") and _sha256_text(pm_block)[:16] == anchor.get("pm_anchor_sha"):
        out = _strip_regex_block(out, _LOCKED_PM_BLOCK_RE)
    st_block = _extract_regex_block(out, _STYLE_BLOCK_RE)
    if st_block and anchor.get("style_anchor_sha") and _sha256_text(st_block)[:16] == anchor.get("style_anchor_sha"):
        out = _strip_regex_block(out, _STYLE_BLOCK_RE)
    return out


def compile_handoff_layer(
    projection: dict[str, Any],
    append_fold_exempt_fn: Callable[[dict[str, Any], list[str]], None],
) -> list[dict[str, Any]]:
    """Render folded `context_handoff` pair when present."""
    handoff = projection.get("context_handoff")
    if not isinstance(handoff, dict) or not handoff:
        return []
    lines = [_format_handoff_header(handoff, projection)]
    _append_handoff_body_sections(handoff, lines)
    append_fold_exempt_fn(handoff, lines)
    return [
        {"role": "user", "content": "\n".join(lines)},
        {"role": "assistant", "content": "已承接前序交接账本，继续推进当前事项。"},
    ]


def _format_handoff_header(handoff: dict[str, Any], projection: dict[str, Any]) -> str:
    f_cid = handoff.get("folded_context_id")
    if not f_cid:
        return "[前序阶段交接账本]"
    a_cid = handoff.get("active_context_id") or projection.get("_active_context_id")
    f_cnt = handoff.get("folded_turn_count") or len(handoff.get("confirmed_exchanges") or ()) or 1
    return (
        f"[前序阶段交接账本｜当前上下文 {a_cid or 'CTX'}｜前序上下文 {f_cid}（共 {f_cnt} 轮）已折叠归档；"
        f"回溯过往话题优先调 context.search(lane='SUMMARIES', query='核心语义词') 查 F0 摘要；"
        f"仅当用户指出回答有误需核对原话或 F0 未覆盖精确字面参数时，传 raw_only=True 与 expand_handles=['{f_cid}'] 穿透原文]"
    )


def _format_handoff_lineage_spine_line(handoff: dict[str, Any]) -> str:
    lh = handoff.get("lineage_hinge")
    if not isinstance(lh, dict) or not lh:
        return ""
    origin = str(lh.get("origin_work_id") or handoff.get("work_id") or "N/A")
    epochs = [str(x) for x in (lh.get("epoch_chain") or ()) if str(x).strip()]
    epoch_str = " -> ".join(epochs) if epochs else "CTX1"
    cbrs = [str(x) for x in (lh.get("carried_cbr_refs") or ()) if str(x).strip()]
    cbr_str = ", ".join(cbrs) if cbrs else "无"
    return f"血缘脊柱：源头工单 {origin} -> 纪元链 {epoch_str}｜关联连续桥：{cbr_str}"


def _append_handoff_body_sections(handoff: dict[str, Any], lines: list[str]) -> None:
    spine_line = _format_handoff_lineage_spine_line(handoff)
    if spine_line:
        lines.append(spine_line)
    if handoff.get("goal"):
        lines.append(f"目标：{handoff['goal']}")
    for ex in handoff.get("confirmed_exchanges", ())[-6:]:
        lines.append(
            f"- 第 {ex.get('turn', '?')} 轮｜问：{ex.get('user_brief', '')}｜结：{ex.get('assistant_conclusion', '')}"
        )
    list_specs = (
        ("confirmed_parameters", "已敲定参数：", 8),
        ("rejected_paths", "已否决路径：", 5),
        ("open_loops", "未完事项：", 5),
    )
    for key, label, cap in list_specs:
        vals = handoff.get(key)
        if vals:
            lines.append(label + "；".join(str(x) for x in vals[:cap]))


def compile_session_anchor_layer(projection: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Layer B: return `(anchor_messages, anchor_obj)` right after `context_handoff` and before `dialogue_turns`."""
    anchor = build_or_reuse_session_anchor(projection)
    if not isinstance(anchor, dict):
        return [], None
    msgs = [
        {"role": "user", "content": str(anchor["user_content"])},
        {"role": "assistant", "content": str(anchor.get("assistant_ack") or SESSION_ANCHOR_ACK)},
    ]
    return msgs, anchor


def _classify_history_assistant_turn(
    t_rev: int,
    a_txt: str,
    turn: dict[str, Any],
    withheld_revs: set[int],
) -> tuple[str, bool, int]:
    if t_rev in withheld_revs:
        return "[前序内部推理草稿（因用户补充新消息尚未发送至飞书）]\n" + (a_txt or "（已记录前序推理）"), True, 0
    if not a_txt and not turn.get("assistant_output_id") and not turn.get("was_emoji_ack"):
        return "[前序用户消息尚未回复（因补充消息或中断未发送至飞书，请在本轮一并回应）]", True, 0
    if turn.get("was_emoji_ack") and not a_txt:
        return "（已通过飞书表情确认记录）", False, t_rev
    return (a_txt or "（已收到）"), False, t_rev


def compile_dialogue_history_layer(
    projection: dict[str, Any],
    *,
    strip_anchor_dups: bool,
    format_speaker_fn: Callable[..., str],
    strip_think_fn: Callable[[str], str],
) -> tuple[list[dict[str, Any]], set[str], bool, int, set[int]]:
    """Layer C: compile append-only `dialogue_turns` with zero `elif`."""
    withheld_revs: set[int] = {int(r) for r in (projection.get("_withheld_revisions") or ()) if isinstance(r, int)}
    msgs: list[dict[str, Any]] = []
    prior_refs: set[str] = set()
    has_withheld = False
    last_delivered_rev = 0
    for turn in projection.get("dialogue_turns") or ():
        if str(turn.get("visibility_class") or "USER_VISIBLE") == "INTERNAL_HIDDEN_ROUTE":
            continue
        _collect_turn_prior_refs(turn, prior_refs)
        u_txt = str(turn.get("user_text") or "").strip()
        if not u_txt:
            continue
        if strip_anchor_dups:
            u_txt = strip_repeated_memory_blocks_from_history_turn(u_txt) or u_txt
        t_rev = int(turn.get("context_turn") or 0)
        sym = format_speaker_fn(projection, turn)
        msgs.append({"role": "user", "content": (sym + u_txt) if (sym and not u_txt.startswith("[")) else u_txt})
        a_body, turn_withheld, delivered = _classify_history_assistant_turn(
            t_rev, strip_think_fn(str(turn.get("assistant_text") or "")), turn, withheld_revs,
        )
        has_withheld = turn_withheld
        last_delivered_rev = max(last_delivered_rev, delivered)
        msgs.append({"role": "assistant", "content": a_body})
    return msgs, prior_refs, has_withheld, last_delivered_rev, withheld_revs


def _collect_turn_prior_refs(turn: dict[str, Any], prior_refs: set[str]) -> None:
    for ref in turn.get("user_message_refs") or ():
        prior_refs.add(ref)
    if turn.get("user_message_ref"):
        prior_refs.add(turn["user_message_ref"])


def render_current_inputs_with_media_breaks(
    projection: dict[str, Any],
    prior_refs: set[str],
    seen_att_refs: set[str],
    *,
    render_att_fn: Callable[..., str],
    format_speaker_fn: Callable[..., str] | None = None,
) -> list[str]:
    """Render Layer D current-turn inputs preserving `[MEDIA_BREAK: ...]` markers."""
    current_inputs = [
        item for item in (projection.get("inputs") or ())
        if isinstance(item, dict) and item.get("message_ref") not in prior_refs
    ]
    if not current_inputs and projection.get("inputs"):
        current_inputs = [projection["inputs"][-1]]
    parts: list[str] = []
    prev_mk: str | None = None
    for idx, item in enumerate(current_inputs, 1):
        txt = render_att_fn(str(item.get("text") or ""), item=item, row=None, att_index=idx)
        mk = _classify_input_media_kind(txt)
        if prev_mk is not None and mk != prev_mk:
            parts.append(f"[MEDIA_BREAK: {prev_mk} -> {mk}]")
        prev_mk = mk
        _append_one_input_line(parts, projection, item, txt, idx, seen_att_refs, format_speaker_fn)
    return parts


def _classify_input_media_kind(txt: str) -> str:
    if "附件 ATT" in txt:
        return "FILE"
    if "历史图片 IMG" in txt:
        return "IMAGE"
    return "TEXT"


def _append_one_input_line(
    parts: list[str],
    projection: dict[str, Any],
    item: dict[str, Any],
    txt: str,
    idx: int,
    seen_att_refs: set[str],
    format_speaker_fn: Callable[..., str] | None,
) -> None:
    if not txt or (item.get("message_ref") in seen_att_refs and txt.startswith("[来源:")):
        return
    sym = format_speaker_fn(projection) if (idx == 1 and callable(format_speaker_fn)) else ""
    parts.append((sym + txt) if (sym and not txt.startswith("[")) else txt)


def render_attachment_nameplates(
    projection: dict[str, Any],
    prior_refs: set[str],
    *,
    filter_current: bool,
    format_att_fn: Callable[..., str],
) -> tuple[list[str], set[str]]:
    """Render attachment/image nameplates for Layer D user_k."""
    parts: list[str] = []
    seen_refs: set[str] = set()
    selected = {str(x) for x in (projection.get("_selected_targets") or ()) if x}
    withheld_revs = {
        int(r) for r in (projection.get("_withheld_revisions") or ())
        if isinstance(r, int) or (isinstance(r, str) and r.isdigit())
    }
    cur_rev = int(projection.get("work_revision") or projection.get("revision") or 0)
    active_turn_refs = {
        str(inp.get("message_ref") or "")
        for inp in (projection.get("inputs") or ())
        if isinstance(inp, dict)
        and str(inp.get("message_ref") or "")
        and (
            int(inp.get("work_revision") or inp.get("revision") or 0) in withheld_revs
            or (cur_rev > 0 and int(inp.get("work_revision") or inp.get("revision") or 0) == cur_rev)
        )
    }
    has_fresh = any(
        isinstance(a, dict) and (str(a.get("message_ref") or "") not in prior_refs or str(a.get("message_ref") or "") in active_turn_refs)
        for a in (projection.get("attachment_occurrences") or ())
    )
    att_idx = 0
    for att in projection.get("attachment_occurrences") or ():
        if not isinstance(att, dict):
            continue
        att_idx += 1
        mref = str(att.get("message_ref") or "")
        is_current_or_merged = (mref not in prior_refs) or (mref in active_turn_refs)
        if filter_current and not (is_current_or_merged or (not has_fresh and bool(selected) and mref in selected)):
            continue
        seen_refs.add(mref)
        parts.append(
            format_att_fn(
                handle=f"IMG{att_idx}" if att.get("kind") == "image" else f"ATT{att_idx}",
                filename=str(att.get("filename") or att.get("source_ref") or "file"),
                sha256=str(att.get("content_sha256") or ""),
                message_handle=f"MSG{att_idx}",
                media_kind=str(att.get("kind") or "file"),
            )
        )
    return parts, seen_refs


def resolve_step_observations(
    step: dict[str, Any],
    s_idx: int,
    active_steps: list[dict[str, Any]],
    obs_list: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], bool]:
    """Resolve the exact observations produced by `active_steps[s_idx]` with zero `elif`."""
    dkind = str(step.get("decision_kind") or "tool")
    if dkind in ("plan", "work_memory", "discover", "describe"):
        return [], False
    if isinstance(step.get("seen_obs_refs_before"), list):
        return _resolve_step_obs_by_refs(step, s_idx, active_steps, obs_list)
    obs_before = int(step.get("obs_count_before") or 0)
    next_before = (
        int(active_steps[s_idx + 1].get("obs_count_before") or len(obs_list))
        if s_idx + 1 < len(active_steps)
        else len(obs_list)
    )
    return obs_list[obs_before:next_before], False


def _resolve_step_obs_by_refs(
    step: dict[str, Any],
    s_idx: int,
    active_steps: list[dict[str, Any]],
    obs_list: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], bool]:
    before_set = {str(x) for x in step["seen_obs_refs_before"]}
    has_next = s_idx + 1 < len(active_steps)
    if has_next and isinstance(active_steps[s_idx + 1].get("seen_obs_refs_before"), list):
        produced = {str(x) for x in active_steps[s_idx + 1]["seen_obs_refs_before"]} - before_set
        step_obs = [ob for ob in obs_list if str(ob.get("observation_ref") or "") in produced]
        return step_obs, bool(produced and not step_obs)
    step_obs = [ob for ob in obs_list if str(ob.get("observation_ref") or "") not in before_set]
    return step_obs, bool(has_next and not step_obs)


def render_step_tool_body(
    *,
    projection: dict[str, Any],
    step: dict[str, Any],
    step_obs: list[dict[str, Any]],
    obs_was_folded: bool,
    any_hinge_folded: bool,
    obs_index_by_ref: dict[str, int],
    tc_i: int,
    tc_count: int,
    tc_name: str,
    is_latest_step: bool,
    user_k_text: str,
    ledger_header: str,
    timeline_events: list[dict[str, Any]] | None,
    reveal_timeline: bool,
    eff_tail_delta: str,
    helpers: dict[str, Callable[..., Any]],
) -> str:
    """Render one `role='tool'` message content respecting OPT-3 frozen prefix & latest-step tail."""
    frozen_tools = step.get("frozen_tool_contents")
    if not any_hinge_folded and isinstance(frozen_tools, list) and tc_i < len(frozen_tools) and isinstance(frozen_tools[tc_i], str):
        return frozen_tools[tc_i]
    body_parts = _render_tool_primary_parts(
        projection, step, step_obs, obs_was_folded, obs_index_by_ref, tc_i, tc_name, helpers,
    )
    if is_latest_step and tc_i == tc_count - 1:
        _append_latest_tool_tail(
            body_parts, user_k_text, ledger_header, timeline_events, reveal_timeline, eff_tail_delta, helpers,
            projection=projection,
        )
    return "\n\n".join(p for p in body_parts if p).strip() or "✓ [回执已记录]"


def _render_tool_primary_parts(
    projection: dict[str, Any],
    step: dict[str, Any],
    step_obs: list[dict[str, Any]],
    obs_was_folded: bool,
    obs_index_by_ref: dict[str, int],
    tc_i: int,
    tc_name: str,
    helpers: dict[str, Callable[..., Any]],
) -> list[str]:
    if tc_i != 0:
        return [f"✗ [未执行｜{tc_name}] 每步仅执行首条工具调用，此调用未执行，如需请单独调用。"]
    if step_obs:
        return _format_step_obs_parts(projection, step, step_obs, obs_index_by_ref, tc_name, helpers)
    if obs_was_folded:
        return [f"✓ [已折叠归档｜{tc_name}] 本阶段原件切片已完成精读并折叠归档至工作记忆，原始长文已从上下文释放。"]
    dkind = str(step.get("decision_kind") or "tool")
    return [helpers["format_non_obs"](dkind, tc_name, step.get("repeat_prep_notice"))]


def _format_step_obs_parts(
    projection: dict[str, Any],
    step: dict[str, Any],
    step_obs: list[dict[str, Any]],
    obs_index_by_ref: dict[str, int],
    tc_name: str,
    helpers: dict[str, Callable[..., Any]],
) -> list[str]:
    fh_badges, wh_badges = helpers["build_badges"](projection)
    obs_before = int(step.get("obs_count_before") or 0)
    parts = [
        helpers["format_obs"](
            ob, tc_name, obs_index_by_ref.get(str(ob.get("observation_ref") or ""), obs_before + idx + 1),
            file_handle_badges=fh_badges, work_handle_badges=wh_badges,
        )
        for idx, ob in enumerate(step_obs)
    ]
    if step.get("repeat_prep_notice"):
        parts.append(str(step["repeat_prep_notice"]))
    return parts


def _extract_projection_tail_chunks(projection: dict[str, Any] | None, keys: tuple[str, ...]) -> list[str]:
    if not isinstance(projection, dict):
        return []
    return [str(projection[k]) for k in keys if projection.get(k)]


def _append_unique_tail_chunks(
    target_list: list[str],
    candidate_chunks: list[str] | tuple[str, ...],
    already_merged_text: str = "",
) -> None:
    """UM01 single-exit dedup: prevent double-appending dynamic tail blocks already merged in `eff_tail_delta`."""
    merged = str(already_merged_text or "")
    for item in candidate_chunks:
        text = str(item or "").strip()
        if text and text not in merged and text not in target_list:
            target_list.append(text)


def _append_latest_tool_tail(
    body_parts: list[str],
    user_k_text: str,
    ledger_header: str,
    timeline_events: list[dict[str, Any]] | None,
    reveal_timeline: bool,
    eff_tail_delta: str,
    helpers: dict[str, Callable[..., Any]],
    *,
    projection: dict[str, Any] | None = None,
) -> None:
    if (reveal_timeline or helpers["has_temporal_cue"](user_k_text)) and timeline_events:
        body_parts.append(helpers["build_timeline"](timeline_events))
    if ledger_header:
        body_parts.append(ledger_header)
    _append_unique_tail_chunks(
        body_parts,
        _extract_projection_tail_chunks(
            projection,
            ("_cognitive_hinge_workbench_md", "_spotlight_desk_md", "_overwatch_supervisor_tail_feedback"),
        ),
        eff_tail_delta,
    )
    if eff_tail_delta:
        body_parts.append(eff_tail_delta)


def format_correction_context_block(projection: dict[str, Any]) -> str:
    corr = projection.get("correction_context")
    if not isinstance(corr, dict) or not corr:
        return ""
    lines = ["[成员纠偏与已冻结原始回源证据]"]
    tf = corr.get("trigger_feedback") or {}
    md = corr.get("member_decision") or {}
    if tf.get("value") or tf.get("supplement"):
        lines.append(f"- 成员负反馈：{tf.get('value', '')} {tf.get('supplement') or ''}".strip())
    if md.get("supplement"):
        lines.append(f"- 成员补充线索：{md['supplement']}")
    for r_idx, raw_item in enumerate(corr.get("raw_evidence") or (), 1):
        if isinstance(raw_item, dict):
            lines.append(f"- 原始证据 R{r_idx}（{raw_item.get('message_ref', '')}）：{str(raw_item.get('body') or '')[:1200]}")
    return "\n".join(lines)


def append_step1_tail_annotations(
    user_tail_text: str,
    projection: dict[str, Any],
    eff_step1_delta: str,
    timeline_events: list[dict[str, Any]] | None,
    reveal_timeline: bool,
    helpers: dict[str, Callable[..., Any]],
) -> str:
    """Append volatile Layer D tail annotations strictly onto final `user_k` with zero duplication."""
    tail_keys = (
        "_verbatim_backtrack_sheet",
        "_ambiguous_clarify_hint",
        "_serendipitous_echo_cue",
        "_v1043_upcoming_countdown_tail_delta",
        "_semantic_route_note",
        "_step0_prefetched_bridge_badges",
        "_b2_precompile_red_radar_md",
        "_cognitive_hinge_workbench_md",
        "_spotlight_desk_md",
        "_overwatch_supervisor_tail_feedback",
    )
    chunks = [user_tail_text]
    _append_unique_tail_chunks(chunks, _extract_projection_tail_chunks(projection, tail_keys), eff_step1_delta)
    if eff_step1_delta:
        chunks.append(eff_step1_delta)
    if (reveal_timeline or helpers["has_temporal_cue"](user_tail_text)) and timeline_events:
        chunks.append(helpers["build_timeline"](timeline_events))
    return "\n\n".join(c for c in chunks if c)


def compute_prefix_anchor_metrics(
    messages: list[dict[str, Any]],
    *,
    system_prompt: str = "",
    tools: Any = None,
) -> dict[str, Any]:
    """Compute deterministic Token-0 prefix KV-Cache hash over `(system, tools, messages[:-1])`."""
    prefix_msgs = list(messages[:-1]) if len(messages) >= 2 else []
    payload = {
        "system_sha256": _sha256_text(system_prompt) if system_prompt else "",
        "tools_sha256": _sha256_text(json.dumps(tools, ensure_ascii=False, sort_keys=True)) if tools is not None else "",
        "prefix_messages": prefix_msgs,
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    return {
        "prefix_anchor_sha256": _sha256_text(raw),
        "prefix_messages_count": len(prefix_msgs),
        "tools_schema_sha256": payload["tools_sha256"],
    }
