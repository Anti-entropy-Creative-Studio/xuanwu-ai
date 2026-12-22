"""Xuanwu AI Personal Solo — Polymorphic Attachment Extraction & Path-Traversal Fence.

Extracted from `personal_solo_daemon.py` (CV-02 modularity split; Apache-2.0 Open-Core):
- Polymorphic PDF/DOCX/XLSX/PPTX/MD/TXT text extraction via frozen native readers.
- Safe image re-encoding & SHA-256 summary via `safe_public_image_fetcher`.
- Strict `inbound_attachments/` sandbox containment blocking `../` path traversal.
- Rich `post` message text flattening and optional live Feishu resource download.

Zero elif, <= 4 AST branches per function, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
from pathlib import Path
import struct
from typing import Any, Callable, Mapping
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

from xcsoa_runtime.personal_solo_security import (
    _HTTP_IO_ERRORS,
    _direct_opener,
    _fetch_tenant_token,
    _parse_json_dict_safe,
    resolve_feishu_open_base,
)

_FEISHU_RESOURCE_URL_TMPL = "https://open.feishu.cn/open-apis/im/v1/messages/{message_id}/resources/{file_key}?type={res_type}"
_EXT_TO_MIME: Mapping[str, str] = {
    ".pdf": "application/pdf",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".md": "text/markdown",
    ".txt": "text/plain",
}
MAX_EXTRACTED_ATTACHMENT_CHARS = 6000
_STDLIB_MAX_ZIP_ENTRIES = 2048
_STDLIB_MAX_ZIP_BYTES = 32 * 1024 * 1024
_OOXML_MEMBER_PREFIXES: Mapping[str, tuple[str, ...]] = {
    ".docx": ("word/document.xml",),
    ".xlsx": ("xl/sharedStrings.xml", "xl/worksheets/sheet"),
    ".pptx": ("ppt/slides/slide",),
}


def _extract_post_rich_text(obj: Mapping[str, Any]) -> str:
    body = obj.get("zh_cn") or obj.get("en_us") or obj
    if not isinstance(body, Mapping):
        return ""
    parts: list[str] = []
    title = str(body.get("title") or "").strip()
    if title:
        parts.append(title)
    tag_hints = {"img": "[图片附件]", "file": "[文件附件]", "media": "[媒体附件]", "audio": "[语音消息]"}
    for para in body.get("content") or ():
        nodes = para if isinstance(para, list) else ()
        row = [str(n.get("text") or tag_hints.get(str(n.get("tag") or "").lower(), "")).strip() for n in nodes if isinstance(n, Mapping)]
        joined = " ".join(x for x in row if x)
        if joined:
            parts.append(joined)
    return "\n".join(parts).strip()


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


def _extract_spans_with_stdlib_fallback(ext: str, eff_mime: str, raw_bytes: bytes, file_name: str) -> list[dict[str, Any]]:
    from xcsoa_runtime.context.derived.p09_contextual_sidecar import extract_polymorphic_spans

    try:
        return extract_polymorphic_spans(eff_mime, raw_bytes, title=file_name)
    except ImportError:
        return _extract_stdlib_ooxml_spans(ext, raw_bytes)
    except (ValueError, RuntimeError, OSError):
        return []


def _extract_file_attachment_text(file_name: str, raw_bytes: bytes, mime_type: str) -> str:
    ext = Path(file_name).suffix.lower()
    eff_mime = str(mime_type or "").strip() or _EXT_TO_MIME.get(ext, "application/octet-stream")
    spans = _extract_spans_with_stdlib_fallback(ext, eff_mime, raw_bytes, file_name)
    raw_texts = [str(sp.get("raw_span") or "").strip() for sp in spans]
    joined = "\n".join(filter(None, raw_texts))
    if not joined:
        return f"[用户发送了文件：{file_name[:64]}]"
    return f"[文件附件已解析: {file_name[:64]}]\n{joined[:MAX_EXTRACTED_ATTACHMENT_CHARS]}"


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
        return _extract_file_attachment_text(file_name, raw_bytes, mime_type)
    if kind == "image":
        return _extract_image_attachment_summary(raw_bytes)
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

    if raw_bytes is None:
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
    }


def extract_sanitized_image_from_inbound(
    raw_content: str,
    msg_type: str,
    attachment_bytes: bytes | None,
    data_root: str | Path | None,
) -> dict[str, Any] | None:
    if str(msg_type or "").strip().lower() != "image":
        return None
    obj = _parse_json_dict_safe(raw_content)
    resolved = _resolve_sandboxed_attachment_bytes(obj, attachment_bytes, data_root)
    return prepare_sanitized_image_attachment(resolved)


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
    notice = (
        f"[当前所配模型 {model_name or 'unknown'} 为纯文本接口，不支持图像视觉输入；"
        f"图片已接收并通过安全校验 ({image_meta.get('fmt', 'IMG')} {image_meta.get('width', 0)}x{image_meta.get('height', 0)})]"
    )
    return f"{tail_text}\n\n{notice}"


def _download_feishu_resource_bytes(
    app_id: str,
    app_sec: str,
    message_id: str,
    res_key: str,
    kind: str,
    *,
    domain: str = "",
) -> tuple[bytes | None, str]:
    token = _fetch_tenant_token(app_id, app_sec, domain=domain)
    if not token:
        return None, ""
    base = resolve_feishu_open_base(domain=domain)
    url = f"{base}/open-apis/im/v1/messages/{message_id}/resources/{res_key}?type={kind}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"}, method="GET")
    try:
        with _direct_opener().open(req, timeout=8.0) as resp:
            ctype = str(resp.headers.get("Content-Type") or "").split(";", 1)[0].strip()
            return resp.read(2 * 1024 * 1024), ctype
    except _HTTP_IO_ERRORS:
        return None, ""


def _fetch_feishu_message_resource_if_configured(
    runtime_ctx: Mapping[str, Any],
    message_id: str,
    raw_content: str,
    msg_type: str,
) -> tuple[bytes | None, str]:
    kind = str(msg_type or "text").strip().lower()
    if kind not in ("file", "image") or not str(message_id or "").strip():
        return None, ""
    app_id = str(runtime_ctx.get("feishu_app_id") or "").strip()
    app_sec = str(runtime_ctx.get("feishu_app_secret") or "").strip()
    obj = _parse_json_dict_safe(raw_content)
    res_key = str(obj.get("file_key") or obj.get("image_key") or "").strip()
    if not (app_id and app_sec and res_key) or not bool(runtime_ctx.get("enable_live_resource_fetch")):
        return None, ""
    dom = str(runtime_ctx.get("feishu_domain") or "")
    return _download_feishu_resource_bytes(app_id, app_sec, message_id, res_key, kind, domain=dom)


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
        "image": lambda _: "[用户发送了图片附件]",
        "file": lambda d: f"[用户发送了文件：{str(d.get('file_name') or '未命名文件')[:64]}]",
        "audio": lambda _: "[用户发送了语音消息]",
        "media": lambda _: "[用户发送了媒体附件]",
    }
    return parsers.get(kind, parsers["text"])(obj)


__all__ = [
    "MAX_EXTRACTED_ATTACHMENT_CHARS",
    "_download_feishu_resource_bytes",
    "_extract_file_attachment_text",
    "_extract_image_attachment_summary",
    "_extract_personal_attachment_summary",
    "_extract_post_rich_text",
    "_fetch_feishu_message_resource_if_configured",
    "_parse_inbound_content",
    "_resolve_sandboxed_attachment_bytes",
    "extract_sanitized_image_from_inbound",
    "format_user_turn_content_for_slot",
    "is_vision_capable_model",
    "prepare_sanitized_image_attachment",
]
