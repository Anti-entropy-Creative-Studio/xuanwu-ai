"""Xuanwu AI Personal Solo — Polymorphic Attachment Extraction & Path-Traversal Fence.

Extracted from `personal_solo_daemon.py` (CV-02 modularity split; Apache-2.0 Open-Core):
- Polymorphic PDF/DOCX/XLSX/PPTX/MD/TXT/CSV/JSON/PY text extraction via frozen native readers.
- Ignores generic `application/octet-stream` headers so real file extensions always resolve.
- Full Feishu Desktop `post` (`content` / `content_v2` / `files`) embedded resource extraction & download.
- Safe 16MB download ceiling with explicit unreadable reason tags (never silent truncation).
- 1-shot token refresh retry on HTTP 401 / 99991663 and per-chat 180s parsed attachment cache.

Zero elif, <= 4 AST branches per function, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
from pathlib import Path
import struct
import threading
import time
from types import MappingProxyType
from typing import Any, Callable, Mapping
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

from xcsoa_runtime.personal_solo_security import (
    FEISHU_TENANT_TOKEN_CACHE,
    _HTTP_IO_ERRORS,
    _direct_opener,
    _fetch_tenant_token,
    _parse_json_dict_safe,
    probe_feishu_tenant_token,
    resolve_feishu_open_base,
)

_FEISHU_RESOURCE_URL_TMPL = "https://open.feishu.cn/open-apis/im/v1/messages/{message_id}/resources/{file_key}?type={res_type}"
_GENERIC_BINARY_MIMES: frozenset[str] = frozenset({
    "",
    "application/octet-stream",
    "binary/octet-stream",
    "application/binary",
    "application/x-download",
})
_EXT_TO_MIME: Mapping[str, str] = MappingProxyType({
    ".pdf": "application/pdf",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".md": "text/markdown",
    ".markdown": "text/markdown",
    ".txt": "text/plain",
    ".csv": "text/plain",
    ".tsv": "text/plain",
    ".json": "text/plain",
    ".jsonl": "text/plain",
    ".log": "text/plain",
    ".html": "text/plain",
    ".htm": "text/plain",
    ".xml": "text/plain",
    ".yml": "text/plain",
    ".yaml": "text/plain",
    ".ini": "text/plain",
    ".cfg": "text/plain",
    ".toml": "text/plain",
    ".py": "text/x-python",
})
MAX_EXTRACTED_ATTACHMENT_CHARS = 6000
MAX_ATTACHMENT_DOWNLOAD_BYTES = 16 * 1024 * 1024
RECENT_ATTACHMENT_TTL_MS = 180_000
_OVERSIZE_SENTINEL = b"__XUANWU_ATTACHMENT_EXCEEDS_16MB__"
_STDLIB_MAX_ZIP_ENTRIES = 2048
_STDLIB_MAX_ZIP_BYTES = 32 * 1024 * 1024
_OOXML_MEMBER_PREFIXES: Mapping[str, tuple[str, ...]] = {
    ".docx": ("word/document.xml",),
    ".xlsx": ("xl/sharedStrings.xml", "xl/worksheets/sheet"),
    ".pptx": ("ppt/slides/slide",),
}
_ATTACHMENT_INTENT_ANCHORS: tuple[str, ...] = (
    "整理附件",
    "总结附件",
    "分析附件",
    "读取附件",
    "看一下附件",
    "看看附件",
    "梳理附件",
    "整理这个文件",
    "总结这个文件",
    "整理这份文件",
    "总结这份文件",
    "整理上面的文件",
    "总结上面的文件",
    "整理刚才的文件",
    "总结刚才的文件",
    "整理文档",
    "总结这份文档",
)
_UNREADABLE_MARKERS: tuple[str, ...] = (
    "[文件附件正文未读取",
    "[合并转发记录：",
    "[用户发送了文件：",
    "[文件附件：正文未读取",
    "[富文本正文未提取到待整理内容]",
)
_ORGANIZE_SHORT_CIRCUIT_CUES: tuple[str, ...] = (
    "整理",
    "总结",
    "概括",
    "提炼",
    "梳理",
    "[富文本正文未提取到待整理内容]",
)
_READABLE_MARKERS: tuple[str, ...] = (
    "[文件附件已解析:",
    "[图片附件已安全清洗:",
)

_CHAT_SERIAL_GUARD = threading.Lock()
_CHAT_LOCKS: dict[str, threading.Lock] = {}
_RECENT_CHAT_ATTACHMENTS: dict[str, dict[str, Any]] = {}
_LAST_RESOURCE_FETCH_META = threading.local()


def evict_recent_chat_attachment(chat_id: str) -> None:
    """Purge cached in-RAM attachment/image on message recall so revoked content cannot be reused."""
    key = str(chat_id or "p2p_owner").strip() or "p2p_owner"
    with _CHAT_SERIAL_GUARD:
        _RECENT_CHAT_ATTACHMENTS.pop(key, None)


def get_chat_turn_serial_lock(chat_id: str) -> threading.Lock:
    """Return per-chat lock so rapid 2-step (file -> '整理附件') messages never race."""
    key = str(chat_id or "p2p_owner").strip() or "p2p_owner"
    with _CHAT_SERIAL_GUARD:
        lk = _CHAT_LOCKS.get(key)
        if lk is None:
            lk = threading.Lock()
            _CHAT_LOCKS[key] = lk
        return lk


def remember_recent_chat_attachment(
    chat_id: str,
    user_text: str,
    image_meta: Mapping[str, Any] | None = None,
    *,
    now_ms: int | None = None,
) -> None:
    """Cache latest parsed attachment or image per chat for 180s 2-step follow-up binding."""
    txt = str(user_text or "")
    has_parsed = any(m in txt for m in _READABLE_MARKERS) or bool(image_meta)
    if not has_parsed:
        return
    ts = int(time.time() * 1000) if now_ms is None else int(now_ms)
    key = str(chat_id or "p2p_owner").strip() or "p2p_owner"
    with _CHAT_SERIAL_GUARD:
        _RECENT_CHAT_ATTACHMENTS[key] = {
            "text": txt,
            "image_meta": dict(image_meta) if isinstance(image_meta, Mapping) else None,
            "ts_ms": ts,
        }


def is_explicit_attachment_request(text: str) -> bool:
    clean = str(text or "").strip()
    return any(anchor in clean for anchor in _ATTACHMENT_INTENT_ANCHORS)


def _clone_opt_mapping(val: Any) -> dict[str, Any] | None:
    if isinstance(val, Mapping):
        return dict(val)
    return None


def _lookup_fresh_cached_attachment(chat_id: str, now_ms: int | None) -> Mapping[str, Any] | None:
    key = str(chat_id or "p2p_owner").strip() or "p2p_owner"
    ts = int(time.time() * 1000) if now_ms is None else int(now_ms)
    with _CHAT_SERIAL_GUARD:
        rec = _RECENT_CHAT_ATTACHMENTS.get(key)
    if isinstance(rec, Mapping) and (ts - int(rec.get("ts_ms") or 0)) <= RECENT_ATTACHMENT_TTL_MS:
        return rec
    return None


def bind_recent_attachment_if_followup(
    chat_id: str,
    effective_text: str,
    image_meta: Mapping[str, Any] | None,
    *,
    now_ms: int | None = None,
) -> tuple[str, dict[str, Any] | None]:
    """Attach recent (<180s) parsed file/image when user sends a follow-up '整理附件' text turn."""
    txt = str(effective_text or "")
    already_has = any(m in txt for m in (*_READABLE_MARKERS, *_UNREADABLE_MARKERS)) or bool(image_meta)
    if already_has or not is_explicit_attachment_request(txt):
        return txt, _clone_opt_mapping(image_meta)
    rec = _lookup_fresh_cached_attachment(chat_id, now_ms)
    if rec is None:
        return txt, None
    cached_txt = str(rec.get("text") or "").strip()
    merged = f"【关联本会话刚上传的附件内容】\n{cached_txt}\n\n{txt}" if cached_txt else txt
    return merged, _clone_opt_mapping(rec.get("image_meta"))

def build_missing_attachment_clarification(effective_text: str, image_meta: Mapping[str, Any] | None) -> str | None:
    """Deterministically block hallucinated chat-history summaries when requested material is missing/unreadable."""
    txt = str(effective_text or "").strip()
    if image_meta or any(m in txt for m in _READABLE_MARKERS):
        return None
    if "[合并转发记录：" in txt and is_explicit_attachment_request(txt):
        return "小乌龟收到了这条合并转发卡片，但飞书长连接不会把合并转发里的子消息或附件正文推过来。麻烦把里面的原文件或文字单独发我一下，我马上帮你梳理。"
    has_unreadable = any(m in txt for m in _UNREADABLE_MARKERS)
    if not is_explicit_attachment_request(txt) and not (has_unreadable and any(w in txt for w in _ORGANIZE_SHORT_CIRCUIT_CUES)):
        return None
    if has_unreadable:
        return "小乌龟看到你发来的附件标记了，但这次没能读出里面的文字正文（可能是扫描版图片 PDF、加密文档、体积超限或飞书资源拉取超时）。麻烦把文件单独重发一次，或者直接发截图/复制关键段落给我，我绝不拿之前的聊天记录凑数。"
    return "小乌龟这轮还没有收到可读的附件或文档正文。请先把需要整理的文件（支持 PDF、Word、Excel、PPT、Markdown、TXT、CSV 等）或图片发进来，我收到后立刻按原件为你梳理，不会拿历史对话代替。"


def _select_post_body(obj: Mapping[str, Any]) -> Mapping[str, Any] | None:
    for loc in ("zh_cn", "en_us", "ja_jp"):
        sub = obj.get(loc)
        if isinstance(sub, Mapping):
            return sub
    return obj if isinstance(obj, Mapping) else None


def _collect_post_paragraphs(body: Mapping[str, Any]) -> list[Any]:
    rows = body.get("content") if isinstance(body.get("content"), list) else body.get("content_v2")
    return list(rows) if isinstance(rows, list) else []


def extract_post_embedded_resources(obj: Mapping[str, Any]) -> list[dict[str, str]]:
    """Extract embedded `file` and `img` resource descriptors from Feishu `post` (`content`, `content_v2`, `files`)."""
    body = _select_post_body(obj)
    if body is None:
        return []
    found: list[dict[str, str]] = []
    for para in _collect_post_paragraphs(body):
        nodes = para if isinstance(para, list) else ()
        for node in nodes:
            _append_post_node_resource(node, found)
    top_files = obj.get("files") if isinstance(obj.get("files"), list) else body.get("files")
    for fnode in (top_files if isinstance(top_files, list) else ()):
        _append_post_file_zone_node(fnode, found)
    return found


def _append_post_node_resource(node: Any, out: list[dict[str, str]]) -> None:
    if not isinstance(node, Mapping):
        return
    tag = str(node.get("tag") or "").strip().lower()
    if tag == "img" and str(node.get("image_key") or "").strip():
        ikey = str(node["image_key"]).strip()
        out.append({"kind": "image", "key": ikey, "file_name": str(node.get("file_name") or f"{ikey}.png")[:64]})
        return
    if tag in ("file", "media", "audio") and str(node.get("file_key") or "").strip():
        fkey = str(node["file_key"]).strip()
        out.append({"kind": "file", "key": fkey, "file_name": str(node.get("file_name") or "未命名文件")[:64]})


def _append_post_file_zone_node(fnode: Any, out: list[dict[str, str]]) -> None:
    if not isinstance(fnode, Mapping) or fnode.get("is_folder"):
        return
    fkey = str(fnode.get("file_key") or "").strip()
    if fkey and not any(r["key"] == fkey for r in out):
        out.append({"kind": "file", "key": fkey, "file_name": str(fnode.get("file_name") or "未命名文件")[:64]})


def _format_post_inline_node(node: Mapping[str, Any], tag_hints: Mapping[str, str]) -> str:
    txt = str(node.get("text") or "").strip()
    if txt:
        return txt
    tag = str(node.get("tag") or "").strip().lower()
    fname = str(node.get("file_name") or "").strip()[:64]
    if tag == "file" and fname:
        return f"[文件附件正文未读取：{fname}]"
    return str(tag_hints.get(tag, "")).strip()


def _flatten_post_paragraph(para: Any, tag_hints: Mapping[str, str]) -> str:
    if not isinstance(para, list):
        return ""
    row = [_format_post_inline_node(n, tag_hints) for n in para if isinstance(n, Mapping)]
    return " ".join(filter(None, row)).strip()


def _extract_post_rich_text(obj: Mapping[str, Any]) -> str:
    body = _select_post_body(obj)
    if body is None:
        return ""
    tag_hints = {
        "img": "[图片附件]",
        "file": "[文件附件正文未读取：请单独重发文件，严禁用历史对话代替]",
        "media": "[媒体附件]",
        "audio": "[语音消息]",
    }
    title = str(body.get("title") or obj.get("title") or "").strip()
    rows = [_flatten_post_paragraph(p, tag_hints) for p in _collect_post_paragraphs(body)]
    parts = list(filter(None, [title, *rows]))
    extra_files = [r["file_name"] for r in extract_post_embedded_resources(obj) if r["kind"] == "file"]
    if extra_files and not any("[文件附件" in p for p in parts):
        parts.append(" ".join(f"[文件附件正文未读取：{fn}]" for fn in extra_files[:4]))
    from xcsoa_runtime.personal_solo_ux_residuals_v1064 import guard_extracted_post_rich_text

    has_emb = bool(extract_post_embedded_resources(obj))
    return guard_extracted_post_rich_text("\n".join(parts).strip(), has_emb)

def _resolve_sandboxed_attachment_bytes(
    obj: Mapping[str, Any],
    attachment_bytes: bytes | None,
    data_root: str | Path | None,
) -> bytes | None:
    if attachment_bytes is not None:
        return bytes(attachment_bytes)
    raw_local = str(obj.get("local_path") or "").strip()
    if not raw_local or data_root is None:
        return None
    sandbox = (Path(str(data_root)).expanduser() / "inbound_attachments").resolve()
    cand = (sandbox / raw_local).resolve() if not Path(raw_local).is_absolute() else Path(raw_local).resolve()
    if not (cand == sandbox or sandbox in cand.parents) or not cand.is_file():
        return None
    try:
        return cand.read_bytes()
    except OSError:
        return None


def _stdlib_parse_safe_xml_text(xml_bytes: bytes) -> str:
    head = xml_bytes[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in head:
        return ""
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return ""
    tokens = [tok.strip() for tok in root.itertext()]
    return " ".join(filter(None, tokens))


def _read_zip_ooxml_chunks(raw_bytes: bytes, prefixes: tuple[str, ...]) -> list[str]:
    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
        infos = zf.infolist()
        if len(infos) > _STDLIB_MAX_ZIP_ENTRIES or sum(i.file_size for i in infos) > _STDLIB_MAX_ZIP_BYTES:
            return []
        names = sorted(i.filename for i in infos)
        members = [n for n in names if n.endswith(".xml") and any(n == p or n.startswith(p) for p in prefixes)]
        return [_stdlib_parse_safe_xml_text(zf.read(m)) for m in members]


def _extract_stdlib_ooxml_spans(ext: str, raw_bytes: bytes) -> list[dict[str, str]]:
    prefixes = _OOXML_MEMBER_PREFIXES.get(ext)
    if not prefixes:
        return []
    try:
        chunks = _read_zip_ooxml_chunks(raw_bytes, prefixes)
    except (zipfile.BadZipFile, OSError, ValueError):
        return []
    joined = "\n".join(filter(None, chunks)).strip()
    if not joined:
        return []
    return [{"raw_span": joined}]


def _resolve_effective_mime(file_name: str, mime_type: str) -> tuple[str, str]:
    ext = Path(file_name).suffix.lower()
    norm_mime = str(mime_type or "").split(";", 1)[0].strip().lower()
    mapped = _EXT_TO_MIME.get(ext, "")
    if norm_mime in _GENERIC_BINARY_MIMES:
        return ext, (mapped or "application/octet-stream")
    return ext, (mapped or norm_mime)


def _extract_spans_with_stdlib_fallback(ext: str, eff_mime: str, raw_bytes: bytes, file_name: str) -> list[dict[str, Any]]:
    from xcsoa_runtime.context.derived.p09_contextual_sidecar import extract_polymorphic_spans

    try:
        return extract_polymorphic_spans(eff_mime, raw_bytes, title=file_name)
    except ImportError:
        return _extract_stdlib_ooxml_spans(ext, raw_bytes)
    except (ValueError, RuntimeError, OSError):
        return _extract_stdlib_ooxml_spans(ext, raw_bytes)


def _extract_file_attachment_text(file_name: str, raw_bytes: bytes, mime_type: str, *, data_root: str | Path | None = None) -> str:
    safe_name = str(file_name or "未命名文件")[:64]
    if raw_bytes == _OVERSIZE_SENTINEL or len(raw_bytes) > MAX_ATTACHMENT_DOWNLOAD_BYTES:
        return f"[文件附件正文未读取：{safe_name}（文件体积超过 16MB 本地安全解析上限，请拆分后重发，严禁用历史对话代替）]"
    ext, eff_mime = _resolve_effective_mime(safe_name, mime_type)
    spans = _extract_spans_with_stdlib_fallback(ext, eff_mime, raw_bytes, safe_name)
    raw_texts = [str(sp.get("raw_span") or "").strip() for sp in spans]
    joined = "\n".join(filter(None, raw_texts))
    if not joined:
        return f"[文件附件正文未读取：{safe_name}（未提取到可读文字层，可能为纯扫描件或暂不支持格式，请重发文字/截图，严禁用历史对话代替）]"
    from xcsoa_runtime.personal_solo_steward_and_tools import cache_and_format_progressive_attachment_doc
    return cache_and_format_progressive_attachment_doc(safe_name, joined, inline_cap=MAX_EXTRACTED_ATTACHMENT_CHARS, data_root=data_root)


def _stdlib_raster_dimensions(fmt: str, raw_bytes: bytes) -> tuple[int, int]:
    if fmt == "PNG" and len(raw_bytes) >= 24:
        w, h = struct.unpack(">II", raw_bytes[16:24])
        return int(w), int(h)
    if fmt == "GIF" and len(raw_bytes) >= 10:
        w, h = struct.unpack("<HH", raw_bytes[6:10])
        return int(w), int(h)
    return 0, 0


def _stdlib_verify_raster_image(raw_bytes: bytes) -> tuple[str, int, int, bytes]:
    from xcsoa_runtime.media.safe_public_image_fetcher import (
        MAX_IMAGE_BYTES,
        MAX_IMAGE_PIXELS,
        SafeImageRejectedError,
        detect_allowed_image_magic,
    )

    if len(raw_bytes) > MAX_IMAGE_BYTES:
        raise SafeImageRejectedError("IMAGE_EXCEEDS_5MB_LIMIT")
    fmt = detect_allowed_image_magic(raw_bytes)
    w, h = _stdlib_raster_dimensions(fmt, raw_bytes)
    if w < 0 or h < 0 or (w * h) > MAX_IMAGE_PIXELS:
        raise SafeImageRejectedError("IMAGE_EXCEEDS_24MP_LIMIT")
    return fmt, w, h, raw_bytes


def _sanitize_image_with_fallback(raw_bytes: bytes) -> tuple[str, int, int, bytes]:
    from xcsoa_runtime.media.safe_public_image_fetcher import sanitize_and_reencode_image

    try:
        return sanitize_and_reencode_image(raw_bytes)
    except ImportError:
        return _stdlib_verify_raster_image(raw_bytes)


def _extract_image_attachment_summary(raw_bytes: bytes) -> str:
    from xcsoa_runtime.media.safe_public_image_fetcher import SafeImageRejectedError

    try:
        fmt, w, h, clean_bytes = _sanitize_image_with_fallback(raw_bytes)
    except (SafeImageRejectedError, ValueError, OSError):
        return "[图片附件未通过安全校验，已隔离]"
    sha_prefix = hashlib.sha256(clean_bytes).hexdigest()[:12]
    return f"[图片附件已安全清洗: {fmt} {w}x{h}, sha256={sha_prefix}]"


def _extract_post_with_downloaded_attachment(
    obj: Mapping[str, Any],
    raw_bytes: bytes,
    mime_type: str,
    *,
    data_root: str | Path | None = None,
) -> str:
    resources = extract_post_embedded_resources(obj)
    first_file = next((r for r in resources if r["kind"] == "file"), None)
    base_txt = _extract_post_rich_text(obj)
    if first_file is not None:
        cleaned_lines = [ln for ln in base_txt.splitlines() if not ln.strip().startswith("[文件附件正文未读取")]
        lead = "\n".join(ln for ln in cleaned_lines if ln.strip()).strip()
        file_block = _extract_file_attachment_text(first_file["file_name"], raw_bytes, mime_type, data_root=data_root)
        return f"{lead}\n\n{file_block}".strip() if lead else file_block
    img_block = _extract_image_attachment_summary(raw_bytes)
    return f"{base_txt}\n\n{img_block}".strip() if base_txt else img_block


def _extract_personal_attachment_summary(
    obj: Mapping[str, Any],
    kind: str,
    attachment_bytes: bytes | None,
    mime_type: str,
    data_root: str | Path | None,
) -> str | None:
    raw_bytes = _resolve_sandboxed_attachment_bytes(obj, attachment_bytes, data_root)
    if raw_bytes is None:
        return None
    if kind == "file":
        file_name = str(obj.get("file_name") or "未命名文件")[:64]
        return _extract_file_attachment_text(file_name, raw_bytes, mime_type, data_root=data_root)
    if kind == "image":
        return _extract_image_attachment_summary(raw_bytes)
    if kind == "post":
        return _extract_post_with_downloaded_attachment(obj, raw_bytes, mime_type, data_root=data_root)
    return None


_VISION_MODEL_TOKENS: tuple[str, ...] = (
    "-vl",
    "vl-",
    "gpt-4o",
    "claude-3",
    "claude-4",
    "gemini",
    "pixtral",
)
_IMAGE_MIME_BY_FMT: Mapping[str, str] = {
    "PNG": "image/png",
    "JPEG": "image/jpeg",
    "JPG": "image/jpeg",
    "WEBP": "image/webp",
    "GIF": "image/gif",
}


def is_vision_capable_model(model_name: str, cfg: Mapping[str, Any] | None = None) -> bool:
    if isinstance(cfg, Mapping) and cfg.get("supports_vision") is True:
        return True
    low = str(model_name or "").strip().lower()
    return any(tok in low for tok in _VISION_MODEL_TOKENS)


def prepare_sanitized_image_attachment(raw_bytes: bytes | None) -> dict[str, Any] | None:
    from xcsoa_runtime.media.safe_public_image_fetcher import SafeImageRejectedError

    if raw_bytes is None or raw_bytes == _OVERSIZE_SENTINEL:
        return None
    try:
        fmt, w, h, clean_bytes = _sanitize_image_with_fallback(raw_bytes)
    except (SafeImageRejectedError, ValueError, OSError):
        return None
    mime = _IMAGE_MIME_BY_FMT.get(str(fmt).upper(), "image/png")
    b64 = base64.b64encode(clean_bytes).decode("ascii")
    return {
        "fmt": str(fmt),
        "width": int(w),
        "height": int(h),
        "mime": mime,
        "sha_prefix": hashlib.sha256(clean_bytes).hexdigest()[:12],
        "data_url": f"data:{mime};base64,{b64}",
        "clean_bytes": clean_bytes,
    }


def extract_sanitized_image_from_inbound(
    raw_content: str,
    msg_type: str,
    attachment_bytes: bytes | None,
    data_root: str | Path | None,
) -> dict[str, Any] | None:
    kind = str(msg_type or "").strip().lower()
    obj = _parse_json_dict_safe(raw_content)
    if kind == "post":
        has_only_img = any(r["kind"] == "image" for r in extract_post_embedded_resources(obj)) and not any(
            r["kind"] == "file" for r in extract_post_embedded_resources(obj)
        )
        return prepare_sanitized_image_attachment(attachment_bytes) if has_only_img else None
    if kind != "image":
        return None
    resolved = _resolve_sandboxed_attachment_bytes(obj, attachment_bytes, data_root)
    return prepare_sanitized_image_attachment(resolved)


def _delegate_text_only_image_prompt(
    tail_text: str,
    image_meta: Mapping[str, Any],
    model_name: str,
    cfg: Mapping[str, Any] | None,
) -> str:
    from xcsoa_runtime.personal_solo_ux_residuals_v1064 import build_text_only_model_image_prompt

    ocr_fn = cfg.get("ocr_runner") if isinstance(cfg, Mapping) and callable(cfg.get("ocr_runner")) else None
    return build_text_only_model_image_prompt(
        tail_text=tail_text,
        image_meta=image_meta,
        model_name=model_name,
        ocr_runner=ocr_fn,
    )


def format_user_turn_content_for_slot(
    tail_text: str,
    image_meta: Mapping[str, Any] | None,
    *,
    model_name: str = "",
    cfg: Mapping[str, Any] | None = None,
) -> str | list[dict[str, Any]]:
    if not image_meta:
        return tail_text
    if is_vision_capable_model(model_name, cfg):
        return [
            {"type": "text", "text": tail_text},
            {"type": "image_url", "image_url": {"url": str(image_meta.get("data_url") or "")}},
        ]
    return _delegate_text_only_image_prompt(tail_text, image_meta, model_name, cfg)


def _open_feishu_resource_once(url: str, token: str) -> tuple[int, bytes | None, str]:
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"}, method="GET")
    try:
        with _direct_opener().open(req, timeout=12.0) as resp:
            ctype = str(resp.headers.get("Content-Type") or "").split(";", 1)[0].strip()
            body = resp.read(MAX_ATTACHMENT_DOWNLOAD_BYTES + 1)
            capped = _OVERSIZE_SENTINEL if len(body) > MAX_ATTACHMENT_DOWNLOAD_BYTES else body
            return int(resp.status), capped, ctype
    except urllib.error.HTTPError as exc:
        return int(exc.code), None, ""
    except _HTTP_IO_ERRORS:
        return 0, None, ""


def _download_feishu_resource_with_status(
    app_id: str,
    app_sec: str,
    message_id: str,
    res_key: str,
    kind: str,
    *,
    domain: str = "",
) -> tuple[int, bytes | None, str]:
    token = _fetch_tenant_token(app_id, app_sec, domain=domain)
    if not token:
        return 401, None, ""
    base = resolve_feishu_open_base(domain=domain)
    url = f"{base}/open-apis/im/v1/messages/{message_id}/resources/{res_key}?type={kind}"
    st, data, ctype = _open_feishu_resource_once(url, token)
    if st == 401:
        FEISHU_TENANT_TOKEN_CACHE.invalidate(app_id)
        refreshed = probe_feishu_tenant_token(app_id, app_sec, use_cache=False, domain=domain)
        new_tok = str(refreshed.get("token") or "")
        st, data, ctype = _open_feishu_resource_once(url, new_tok) if new_tok else (401, None, "")
    return st, data, ctype


def _download_feishu_resource_bytes(
    app_id: str,
    app_sec: str,
    message_id: str,
    res_key: str,
    kind: str,
    *,
    domain: str = "",
) -> tuple[bytes | None, str]:
    _, data, ctype = _download_feishu_resource_with_status(app_id, app_sec, message_id, res_key, kind, domain=domain)
    return data, ctype


def _resolve_resource_target_from_inbound(kind: str, obj: Mapping[str, Any]) -> tuple[str, str]:
    if kind in ("file", "image"):
        rkey = str(obj.get("file_key") or obj.get("image_key") or "").strip()
        return kind, rkey
    if kind == "post":
        resources = extract_post_embedded_resources(obj)
        chosen = next((r for r in resources if r["kind"] == "file"), next(iter(resources), None))
        return (chosen["kind"], chosen["key"]) if chosen is not None else ("", "")
    return "", ""


def _fetch_feishu_resource_recording_meta(
    runtime_ctx: Mapping[str, Any],
    message_id: str,
    raw_content: str,
    msg_type: str,
) -> tuple[bytes | None, str]:
    _LAST_RESOURCE_FETCH_META.info = None
    kind = str(msg_type or "text").strip().lower()
    obj = _parse_json_dict_safe(raw_content)
    eff_kind, res_key = _resolve_resource_target_from_inbound(kind, obj)
    if not eff_kind or not res_key or not str(message_id or "").strip():
        return None, ""
    app_id = str(runtime_ctx.get("feishu_app_id") or "").strip()
    app_sec = str(runtime_ctx.get("feishu_app_secret") or "").strip()
    fetch_ok = bool(app_id and app_sec and runtime_ctx.get("enable_live_resource_fetch"))
    if not fetch_ok:
        _LAST_RESOURCE_FETCH_META.info = (0, False)
        return None, ""
    dom = str(runtime_ctx.get("feishu_domain") or "")
    st, data, ctype = _download_feishu_resource_with_status(app_id, app_sec, message_id, res_key, eff_kind, domain=dom)
    if data is None:
        _LAST_RESOURCE_FETCH_META.info = (st, True)
    return data, ctype


def _fetch_feishu_message_resource_if_configured(
    runtime_ctx: Mapping[str, Any],
    message_id: str,
    raw_content: str,
    msg_type: str,
) -> tuple[bytes | None, str]:
    return _fetch_feishu_resource_recording_meta(runtime_ctx, message_id, raw_content, msg_type)


def _format_unfetched_image_placeholder(_obj: Mapping[str, Any]) -> str:
    from xcsoa_runtime.personal_solo_ux_residuals_v1064 import describe_image_fetch_failure

    meta = getattr(_LAST_RESOURCE_FETCH_META, "info", None)
    _LAST_RESOURCE_FETCH_META.info = None
    if isinstance(meta, tuple) and len(meta) == 2:
        return describe_image_fetch_failure(int(meta[0]), bool(meta[1]))
    return "[用户发送了图片附件]"


def _format_card_inbound_fallback(obj: Mapping[str, Any]) -> str:
    hdr = obj.get("header") if isinstance(obj.get("header"), Mapping) else {}
    title_obj = hdr.get("title") if isinstance(hdr.get("title"), Mapping) else {}
    title = str(title_obj.get("content") or obj.get("title") or "卡片消息").strip()[:120]
    return f"[收到飞书卡片消息：{title}]"


def _parse_inbound_content(
    raw_content: str,
    msg_type: str = "text",
    *,
    attachment_bytes: bytes | None = None,
    mime_type: str = "",
    data_root: str | Path | None = None,
) -> str:
    try:
        obj = json.loads(raw_content or "{}")
    except ValueError:
        return str(raw_content or "").strip()
    if not isinstance(obj, Mapping):
        return str(raw_content or "").strip()
    kind = str(msg_type or "text").strip().lower()
    extracted = _extract_personal_attachment_summary(obj, kind, attachment_bytes, mime_type, data_root)
    if extracted is not None:
        return extracted
    parsers: dict[str, Callable[[Mapping[str, Any]], str]] = {
        "text": lambda d: str(d.get("text") or "").strip(),
        "post": _extract_post_rich_text,
        "image": _format_unfetched_image_placeholder,
        "file": lambda d: f"[用户发送了文件：{str(d.get('file_name') or '未命名文件')[:64]}]",
        "audio": lambda _: "[用户发送了语音消息]",
        "media": lambda _: "[用户发送了媒体附件]",
        "merge_forward": lambda d: f"[合并转发记录：{str(d.get('title') or '聊天记录')[:80]}（飞书长连接未推送子消息正文，请单独发送原文件或复制文字）]",
        "interactive": _format_card_inbound_fallback,
        "card": _format_card_inbound_fallback,
        "share_chat": lambda d: f"[用户分享了群名片：{str(d.get('chat_id') or '群聊')[:64]}]",
    }
    return parsers.get(kind, parsers["text"])(obj)




def _extract_file_ref_from_im_item(item: Mapping[str, Any]) -> dict[str, str] | None:
    mtype = str(item.get("msg_type") or "").strip().lower()
    mid = str(item.get("message_id") or "").strip()
    body_str = str(((item.get("body") or {}).get("content")) or "")
    obj = _parse_json_dict_safe(body_str)
    fkey = str(obj.get("file_key") or "").strip() if mtype == "file" else ""
    if not (mid and fkey):
        return None
    return {"message_id": mid, "file_key": fkey, "file_name": str(obj.get("file_name") or "历史文件.txt")[:64]}


def list_feishu_chat_historical_file_refs(
    app_id: str,
    app_sec: str,
    chat_id: str,
    *,
    domain: str = "",
    page_size: int = 40,
) -> list[dict[str, str]]:
    """Pull recent chat messages via Feishu OpenAPI (`GET /open-apis/im/v1/messages`) to recover historical file_keys."""
    token = _fetch_tenant_token(app_id, app_sec, domain=domain)
    if not (token and chat_id):
        return []
    base = resolve_feishu_open_base(domain=domain)
    url = f"{base}/open-apis/im/v1/messages?container_id_type=chat&container_id={urllib.parse.quote(chat_id)}&page_size={int(page_size)}"
    st, raw, _ = _open_feishu_resource_once(url, token)
    doc = _parse_json_dict_safe(raw.decode("utf-8", errors="replace")) if (st == 200 and isinstance(raw, bytes)) else {}
    items = ((doc.get("data") or {}).get("items")) if isinstance(doc.get("data"), Mapping) else []
    refs = [_extract_file_ref_from_im_item(it) for it in (items if isinstance(items, list) else ()) if isinstance(it, Mapping)]
    return [r for r in refs if r is not None]

__all__ = [
    "list_feishu_chat_historical_file_refs",
    "MAX_ATTACHMENT_DOWNLOAD_BYTES",
    "MAX_EXTRACTED_ATTACHMENT_CHARS",
    "RECENT_ATTACHMENT_TTL_MS",
    "_download_feishu_resource_bytes",
    "_extract_file_attachment_text",
    "_extract_image_attachment_summary",
    "_extract_personal_attachment_summary",
    "_extract_post_rich_text",
    "_fetch_feishu_message_resource_if_configured",
    "_parse_inbound_content",
    "_resolve_sandboxed_attachment_bytes",
    "bind_recent_attachment_if_followup",
    "build_missing_attachment_clarification",
    "extract_post_embedded_resources",
    "extract_sanitized_image_from_inbound",
    "format_user_turn_content_for_slot",
    "get_chat_turn_serial_lock",
    "is_explicit_attachment_request",
    "is_vision_capable_model",
    "prepare_sanitized_image_attachment",
    "remember_recent_chat_attachment",
]
