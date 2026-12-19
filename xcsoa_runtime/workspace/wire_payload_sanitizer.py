"""v1.0.44.4 RAW-Preserving Feishu Wire-Payload Desensitizer for Derived Memory & Proactive Surfaces.

Architectural invariants:
- L1 RAW ledger (`ledger.db`, `raw_events`, `messages`, media downloaders) remains 100% byte-identical;
  `{"image_key":"img_v3_..."}`, `{"file_key":"file_v3_..."}`, and rich-text `post` JSON are NEVER mutated in RAW storage.
- Derived human-facing layers (`recent_highlights.jsonl`, `context_epochs.json`, `02:00` overnight reviews,
  Morning Topic Card buttons, and Daily Proactive Greetings) strictly strip raw wire JSON keys and rich-text
  `post` protocol scaffolding while preserving genuine human text segments.
- Strictly table-driven: ZERO `elif` statements; every function maintains AST branch count `<= 4`; ZERO Emoji.
"""
from __future__ import annotations

import json
import re
from typing import Any, Mapping


FEISHU_MEDIA_KEYS: frozenset[str] = frozenset({
    "image_key",
    "file_key",
    "audio_key",
    "media_key",
    "sticker_key",
})

FEISHU_WIRE_ONLY_KEYS: frozenset[str] = FEISHU_MEDIA_KEYS | frozenset({
    "file_name",
    "image_type",
    "duration",
    "width",
    "height",
    "msg_type",
})

FEISHU_POST_ENVELOPE_KEYS: frozenset[str] = frozenset({
    "title",
    "content",
    "zh_cn",
    "en_us",
    "ja_jp",
})

FEISHU_MEDIA_KIND_LABEL_TABLE: tuple[tuple[str, str], ...] = (
    ("image_key", "[图片附件]"),
    ("file_key", "[文件附件]"),
    ("audio_key", "[语音消息]"),
    ("media_key", "[媒体附件]"),
    ("sticker_key", "[表情贴纸]"),
)

_POST_TAG_MEDIA_LABELS: dict[str, str] = {
    "img": "[图片附件]",
    "media": "[媒体附件]",
    "file": "[文件附件]",
    "audio": "[语音消息]",
    "sticker": "[表情贴纸]",
}

_INLINE_WIRE_JSON_RE = re.compile(
    r"\{[^{}]*\"(?:image_key|file_key|audio_key|media_key|sticker_key)\"\s*:\s*\"[^\"]+\"[^{}]*\}"
)
_TRUNCATED_WIRE_JSON_RE = re.compile(
    r"\{[^{}\n｜|]*\"(?:image_key|file_key|audio_key|media_key|sticker_key)\"(?:\s*:\s*(?:\"[^\"\n｜|]*\"?)?)?(?:…|\.{3})?"
)
_BARE_FEISHU_MEDIA_TOKEN_RE = re.compile(
    r"\b(?:img_v[23]_[A-Za-z0-9_-]{8,}|file_v[23]_[A-Za-z0-9_-]{8,})\b"
)
_F0_ANCHOR_PREFIX_RE = re.compile(r"^话题锚点：")
_F0_ANCHOR_META_RE = re.compile(r"｜参与：\d+人[^\n（]*（派生摘要，须结合原引用核验）")
_F0_RESOURCE_EVENT_LINE_RE = re.compile(r"^\s*-\s*\[\d+\]\s+\S+\s+提供了资源事件\s+`[^`]+`\s*[：:]\s*")
_MULTI_SPACE_RE = re.compile(r"\s+")


def _try_parse_json_dict(raw: str) -> dict[str, Any] | None:
    s = raw.strip()
    if not (s.startswith("{") and s.endswith("}")):
        return None
    try:
        obj = json.loads(s)
        return obj if isinstance(obj, dict) else None
    except ValueError:
        return None


def _is_wire_dict_payload(obj: Mapping[str, Any] | None) -> bool:
    if not obj:
        return False
    keys = {str(k) for k in obj.keys()}
    return bool(keys & FEISHU_MEDIA_KEYS) and keys.issubset(FEISHU_WIRE_ONLY_KEYS)


def _select_feishu_post_body(obj: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    if not obj:
        return None
    keys = {str(k) for k in obj.keys()}
    if not keys.issubset(FEISHU_POST_ENVELOPE_KEYS):
        return None
    for loc in ("zh_cn", "en_us", "ja_jp"):
        sub = obj.get(loc)
        if isinstance(sub, Mapping) and isinstance(sub.get("content"), list):
            return sub
    return obj if isinstance(obj.get("content"), list) else None


def _extract_post_node_piece(node: Mapping[str, Any], *, drop_pure_wire: bool) -> str:
    tag = str(node.get("tag") or "").strip().lower()
    txt = str(node.get("text") or node.get("user_name") or "").strip()
    if tag in ("text", "a", "at", "code_block") and txt:
        return txt
    media_lbl = "" if drop_pure_wire else _POST_TAG_MEDIA_LABELS.get(tag, "")
    fname = str(node.get("file_name") or "").strip()
    return f"[文件：{fname[:48]}]" if (not drop_pure_wire and fname and not _BARE_FEISHU_MEDIA_TOKEN_RE.fullmatch(fname)) else media_lbl


def _extract_feishu_post_human_text(post_body: Mapping[str, Any], *, attachment_label: str, drop_pure_wire: bool) -> str:
    parts: list[str] = []
    title = str(post_body.get("title") or "").strip()
    if title:
        parts.append(title)
    for para in (post_body.get("content") or ()):
        row_nodes = para if isinstance(para, list) else ()
        row_txt = " ".join(
            piece for n in row_nodes
            if isinstance(n, Mapping) and (piece := _extract_post_node_piece(n, drop_pure_wire=drop_pure_wire))
        ).strip()
        if row_txt:
            parts.append(row_txt)
    joined = " ".join(parts).strip()
    return joined or ("" if drop_pure_wire else str(attachment_label or "[富文本附件]").strip())


def is_raw_feishu_wire_payload(text: Any) -> bool:
    """Return True iff `text` is a pure Feishu media wire JSON (including media-only `post`) or bare media key."""
    s = str(text or "").strip()
    if not s:
        return False
    parsed = _try_parse_json_dict(s)
    if _is_wire_dict_payload(parsed):
        return True
    post_body = _select_feishu_post_body(parsed)
    if post_body is not None:
        return not bool(_extract_feishu_post_human_text(post_body, attachment_label="", drop_pure_wire=True))
    stripped = _BARE_FEISHU_MEDIA_TOKEN_RE.sub("", _INLINE_WIRE_JSON_RE.sub("", s)).strip(" \t\r\n「」『』\"'，,。.:：;；-")
    return bool(not stripped and (_INLINE_WIRE_JSON_RE.search(s) or _BARE_FEISHU_MEDIA_TOKEN_RE.search(s)))


def _resolve_wire_dict_human_label(obj: Mapping[str, Any], attachment_label: str, drop_pure_wire: bool) -> str:
    if drop_pure_wire:
        return str(attachment_label or "").strip()
    fname = str(obj.get("file_name") or "").strip()
    if fname and not _BARE_FEISHU_MEDIA_TOKEN_RE.fullmatch(fname):
        return f"[文件：{fname[:48]}]"
    matched = [lbl for key, lbl in FEISHU_MEDIA_KIND_LABEL_TABLE if obj.get(key)]
    return str(attachment_label or (matched[0] if matched else "")).strip()


def _has_wire_json_or_token(text: str) -> bool:
    return bool(
        _INLINE_WIRE_JSON_RE.search(text)
        or _TRUNCATED_WIRE_JSON_RE.search(text)
        or _BARE_FEISHU_MEDIA_TOKEN_RE.search(text)
    )


def _strip_f0_derived_scaffold(text: str) -> str:
    kept: list[str] = []
    for raw_line in str(text or "").splitlines():
        line = _F0_ANCHOR_META_RE.sub("", _F0_ANCHOR_PREFIX_RE.sub("", raw_line))
        line = _F0_RESOURCE_EVENT_LINE_RE.sub("", line).strip(" \t\r\n-•·…｜|：:")
        if line:
            kept.append(line)
    return " ".join(kept).strip()


def sanitize_f0_summary_for_highlight(summary_text: str) -> str:
    """Desensitize an F0 derived summary and drop empty boilerplate-only scaffolding."""
    cleaned = desensitize_wire_text_for_human_surface(summary_text, drop_pure_wire=True)
    if not cleaned:
        return ""
    probe = desensitize_wire_text_for_human_surface(_strip_f0_derived_scaffold(summary_text), drop_pure_wire=True)
    return cleaned if probe else ""


def desensitize_wire_text_for_human_surface(
    text: Any,
    *,
    attachment_label: str = "",
    drop_pure_wire: bool = True,
) -> str:
    """Strip Feishu wire JSON / rich-post media scaffolding / bare `img_v3_*` tokens without touching L1 RAW."""
    s = str(text or "").strip()
    if not s:
        return ""
    parsed = _try_parse_json_dict(s)
    if _is_wire_dict_payload(parsed):
        return _resolve_wire_dict_human_label(parsed or {}, attachment_label, drop_pure_wire)
    post_body = _select_feishu_post_body(parsed)
    if post_body is not None:
        s = _extract_feishu_post_human_text(post_body, attachment_label=attachment_label, drop_pure_wire=drop_pure_wire)
    label = str(attachment_label or "")
    cleaned = _BARE_FEISHU_MEDIA_TOKEN_RE.sub("", _TRUNCATED_WIRE_JSON_RE.sub(label, _INLINE_WIRE_JSON_RE.sub(label, s)))
    return _MULTI_SPACE_RE.sub(" ", cleaned).strip(" \t\r\n->")


def sanitize_highlight_candidate_fields(
    user_text: str,
    quoted_parent_text: str = "",
    saved_memory_body: str = "",
    attachment_label: str = "",
) -> dict[str, str]:
    """Desensitize candidate highlight fields before persisting to `recent_highlights.jsonl`."""
    clean_user = desensitize_wire_text_for_human_surface(
        user_text, attachment_label=attachment_label, drop_pure_wire=True,
    )
    clean_quote = desensitize_wire_text_for_human_surface(
        quoted_parent_text, attachment_label="", drop_pure_wire=True,
    )
    clean_mem = desensitize_wire_text_for_human_surface(
        saved_memory_body, attachment_label="", drop_pure_wire=True,
    )
    combined = " ".join(x for x in (clean_user, clean_quote, clean_mem) if x).strip()
    return {
        "clean_user": clean_user,
        "clean_quote": clean_quote,
        "clean_mem": clean_mem,
        "combined": combined,
    }


def heal_poisoned_highlight_row(
    row: Mapping[str, Any],
    *,
    recovered_text: str = "",
) -> tuple[dict[str, Any] | None, bool]:
    """Self-heal or drop an existing `recent_highlights.jsonl` row poisoned with raw `image_key`/`file_key`/`post`."""
    vq = str(row.get("verbatim_user_quote") or "").strip()
    sm = str(row.get("summary") or "").strip()
    qp = str(row.get("quoted_parent_text") or "").strip()
    has_post = _select_feishu_post_body(_try_parse_json_dict(vq)) is not None or _select_feishu_post_body(_try_parse_json_dict(sm)) is not None
    poisoned = (
        has_post
        or is_raw_feishu_wire_payload(vq)
        or is_raw_feishu_wire_payload(sm)
        or _has_wire_json_or_token(vq)
        or _has_wire_json_or_token(sm)
    )
    if not poisoned:
        return dict(row), False
    return _rebuild_or_drop_poisoned_row(row, vq=vq, sm=sm, qp=qp, recovered_text=recovered_text)


def _rebuild_or_drop_poisoned_row(
    row: Mapping[str, Any],
    *,
    vq: str,
    sm: str,
    qp: str,
    recovered_text: str,
) -> tuple[dict[str, Any] | None, bool]:
    clean_rec = desensitize_wire_text_for_human_surface(recovered_text, drop_pure_wire=True)
    clean_vq = clean_rec or desensitize_wire_text_for_human_surface(vq, drop_pure_wire=True)
    clean_qp = desensitize_wire_text_for_human_surface(qp, drop_pure_wire=True)
    clean_sm = sanitize_f0_summary_for_highlight(sm) or clean_vq or clean_qp
    if not clean_sm:
        return None, True
    updated = dict(row)
    updated["verbatim_user_quote"] = (clean_vq or clean_sm)[:280]
    updated["quoted_parent_text"] = clean_qp[:220]
    updated["summary"] = clean_sm[:220]
    return updated, True
