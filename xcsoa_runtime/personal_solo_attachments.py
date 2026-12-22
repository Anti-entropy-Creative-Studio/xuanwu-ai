"""Xuanwu AI Personal Solo — Polymorphic Attachment Extraction & Path-Traversal Fence.

Extracted from `personal_solo_daemon.py` (CV-02 modularity split; Apache-2.0 Open-Core):
- Polymorphic PDF/DOCX/XLSX/PPTX/MD/TXT text extraction via frozen native readers.
- Safe image re-encoding & SHA-256 summary via `safe_public_image_fetcher`.
- Strict `inbound_attachments/` sandbox containment blocking `../` path traversal.
- Rich `post` message text flattening and optional live Feishu resource download.

Zero elif, <= 4 AST branches per function, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Mapping
import urllib.request

from xcsoa_runtime.personal_solo_security import (
    _HTTP_IO_ERRORS,
    _direct_opener,
    _fetch_tenant_token,
    _parse_json_dict_safe,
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


def _extract_file_attachment_text(file_name: str, raw_bytes: bytes, mime_type: str) -> str:
    from xcsoa_runtime.context.derived.p09_contextual_sidecar import extract_polymorphic_spans

    ext = Path(file_name).suffix.lower()
    eff_mime = str(mime_type or "").strip() or _EXT_TO_MIME.get(ext, "application/octet-stream")
    try:
        spans = extract_polymorphic_spans(eff_mime, raw_bytes, title=file_name)
    except (ValueError, RuntimeError, OSError):
        return f"[用户发送了文件：{file_name[:64]}]"
    joined = "\n".join(str(sp.get("raw_span") or "").strip() for sp in spans if str(sp.get("raw_span") or "").strip())
    if not joined:
        return f"[用户发送了文件：{file_name[:64]}]"
    return f"[文件附件已解析: {file_name[:64]}]\n{joined[:MAX_EXTRACTED_ATTACHMENT_CHARS]}"


def _extract_image_attachment_summary(raw_bytes: bytes) -> str:
    from xcsoa_runtime.media.safe_public_image_fetcher import SafeImageRejectedError, sanitize_and_reencode_image

    try:
        fmt, w, h, clean_bytes = sanitize_and_reencode_image(raw_bytes)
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


def _download_feishu_resource_bytes(app_id: str, app_sec: str, message_id: str, res_key: str, kind: str) -> tuple[bytes | None, str]:
    token = _fetch_tenant_token(app_id, app_sec)
    if not token:
        return None, ""
    url = _FEISHU_RESOURCE_URL_TMPL.format(message_id=message_id, file_key=res_key, res_type=kind)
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
    return _download_feishu_resource_bytes(app_id, app_sec, message_id, res_key, kind)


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
]
