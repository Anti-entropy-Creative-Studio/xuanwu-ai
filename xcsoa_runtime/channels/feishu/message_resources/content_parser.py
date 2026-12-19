"""
XUANWU Flash C — Feishu Content Parser
Robust, schema-compliant parsing of Feishu IM message content.
Extracts normalized readable text and all referenced multimodal resources (PDF/DOCX/image/MD).
"""
import json
from typing import Tuple, List
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import FeishuResourceRef
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import sanitize_filename


def parse_message_content(message_id: str, msg_type: str, raw_content_str: str) -> Tuple[str, Tuple[FeishuResourceRef, ...]]:
    """
    Parses a Feishu message raw content string into normalized readable text and extracted resources.
    Guaranteed fail-safe: does not throw on unexpected/malformed structures.
    """
    if not raw_content_str or not isinstance(raw_content_str, str):
        return "[空内容]", ()

    try:
        content_dict = json.loads(raw_content_str)
    except Exception:
        # Not JSON or malformed
        return raw_content_str[:1000], ()

    if not isinstance(content_dict, dict):
        return str(content_dict)[:1000], ()

    # Branch by msg_type
    msg_type_lower = (msg_type or "").lower()

    if msg_type_lower == "text":
        return _parse_text(content_dict)
    elif msg_type_lower == "file":
        return _parse_file(message_id, content_dict)
    elif msg_type_lower == "image":
        return _parse_image(message_id, content_dict)
    elif msg_type_lower == "post":
        return _parse_post(message_id, content_dict)
    elif msg_type_lower in ("media", "audio"):
        return _parse_media_or_audio(message_id, msg_type_lower, content_dict)
    elif msg_type_lower in ("interactive", "card"):
        return _parse_card(content_dict)
    elif msg_type_lower == "merge_forward":
        title = str(content_dict.get("title") or content_dict.get("content") or "合并转发聊天记录").strip()[:200]
        return f"[合并转发: {title}]", ()
    elif msg_type_lower == "share_chat":
        cid = str(content_dict.get("chat_id") or "未知群聊").strip()[:120]
        return f"[分享群名片: {cid}]", ()
    elif msg_type_lower == "system":
        return _parse_system(content_dict)
    else:
        # Generic fallback
        return f"[{msg_type} 消息]", ()


def _parse_system(data: dict) -> Tuple[str, Tuple[FeishuResourceRef, ...]]:
    """v1.0.33.9 add-on: render Feishu system dividers (e.g. CTX fold divider) as readable text."""
    params = data.get("params") if isinstance(data.get("params"), dict) else {}
    divider = params.get("divider_text") if isinstance(params.get("divider_text"), dict) else {}
    txt = str(divider.get("text") or data.get("template") or "").strip()[:300]
    return (f"[系统分割线: {txt}]" if txt else "[system 消息]"), ()


def _parse_text(data: dict) -> Tuple[str, Tuple[FeishuResourceRef, ...]]:
    text = data.get("text", "")
    return str(text), ()


def _parse_file(message_id: str, data: dict) -> Tuple[str, Tuple[FeishuResourceRef, ...]]:
    file_key = data.get("file_key")
    file_name = sanitize_filename(data.get("file_name", "unnamed_file"))
    if not file_key:
        return "[文件: 缺少Key]", ()

    res = FeishuResourceRef(
        carrier_message_id=message_id,
        file_key=str(file_key),
        resource_type="file",
        file_name=file_name,
        ordinal=0,
        download_state="REFERENCE_ONLY",
    )
    return f"[文件: {file_name}]", (res,)


def _parse_image(message_id: str, data: dict) -> Tuple[str, Tuple[FeishuResourceRef, ...]]:
    image_key = data.get("image_key")
    if not image_key:
        return "[图片: 缺少Key]", ()

    file_name = f"{sanitize_filename(str(image_key))}.jpg"
    res = FeishuResourceRef(
        carrier_message_id=message_id,
        file_key=str(image_key),
        resource_type="image",
        file_name=file_name,
        ordinal=0,
        download_state="REFERENCE_ONLY",
    )
    return f"[图片: {image_key}]", (res,)


_POST_NON_LOCALE_KEYS = frozenset(("files", "content_v2", "title"))


def _post_documents(data):
    if "content" in data or "content_v2" in data:
        return [data]
    return [doc for key, doc in data.items() if key not in _POST_NON_LOCALE_KEYS and isinstance(doc, dict)]


def _post_doc_paragraphs(document):
    rows = document.get("content") if "content" in document else document.get("content_v2")
    return rows if isinstance(rows, list) else None


def _post_file_nodes(data):
    files = data.get("files", [])
    if isinstance(files, list):
        return [node for node in files if isinstance(node, dict) and not node.get("is_folder")]
    return []


def _post_content(data):
    """Render the preferred locale, retaining resources in signed document and files-zone order."""
    documents = _post_documents(data)
    preferred = next((data[k] for k in ("zh_cn", "en_us", "ja_jp") if k in data and
                      isinstance(data[k], dict)), documents[0] if documents else None)
    resources = []
    text_parts: List[str] = []

    def append_resource(tag, elem):
        is_image = tag == "img"
        key = elem.get("image_key" if is_image else "file_key")
        if not isinstance(key, str) or not key:
            return ""
        hint = ((elem.get("image_name") or elem.get("file_name")) if is_image else elem.get("file_name"))
        default = f"{key}.jpg" if is_image else f"{key}.bin"
        fname = sanitize_filename(hint if isinstance(hint, str) and hint else default)
        resources.append((key, "image" if is_image else "file", fname, isinstance(hint, str) and bool(hint)))
        return f"[内嵌图片: {fname}]" if is_image else f"[内嵌文件: {fname}]"

    for document in documents:
        if document is preferred and document.get("title"):
            text_parts.append(f"# {document['title']}")
        paragraphs = _post_doc_paragraphs(document)
        if not isinstance(paragraphs, list):
            continue
        for paragraph in paragraphs:
            if not isinstance(paragraph, list):
                continue
            parts = []
            for elem in paragraph:
                if not isinstance(elem, dict):
                    continue
                tag = str(elem.get("tag", "")).lower()
                if tag in ("img", "file", "media", "audio"):
                    parts.append(append_resource(tag, elem))
                elif tag == "text":
                    parts.append(str(elem.get("text", "")))
                elif tag == "a":
                    text, href = elem.get("text", ""), elem.get("href", "")
                    parts.append(f"[{text}]({href})" if href else str(text))
                elif tag == "at":
                    parts.append(f"@{elem.get('user_name', elem.get('user_id', 'user'))}")
            if document is preferred and parts:
                text_parts.append("".join(parts))
    for node in _post_file_nodes(data):
        append_resource("file", node)
    return ("\n\n".join(text_parts).strip() or "[富文本内容]"), tuple(resources)


def _parse_post(message_id: str, data: dict) -> Tuple[str, Tuple[FeishuResourceRef, ...]]:
    text, items = _post_content(data)
    return text, tuple(FeishuResourceRef(message_id, key, kind, name, ordinal=i)
                       for i, (key, kind, name, _) in enumerate(items))


def _parse_media_or_audio(message_id: str, msg_type: str, data: dict) -> Tuple[str, Tuple[FeishuResourceRef, ...]]:
    file_key = data.get("file_key")
    if not file_key:
        return f"[{msg_type} 消息]", ()

    fname = sanitize_filename(data.get("file_name", f"{file_key}.{'mp3' if msg_type == 'audio' else 'mp4'}"))
    res = FeishuResourceRef(
        carrier_message_id=message_id,
        file_key=str(file_key),
        resource_type="file",
        file_name=fname,
        ordinal=0,
        download_state="REFERENCE_ONLY",
    )
    return f"[{msg_type}: {fname}]", (res,)


def _collect_card_text(node, parts: list[str], depth: int = 0) -> None:
    if depth > 8 or len(parts) >= 32:
        return
    if isinstance(node, list):
        for item in node:
            _collect_card_text(item, parts, depth + 1)
    elif isinstance(node, dict):
        tag = node.get("tag")
        if tag in ("markdown", "lark_md", "plain_text") and isinstance(node.get("content"), str):
            val = node["content"].strip()
            if val:
                parts.append(val)
        elif tag == "div" and isinstance(node.get("text"), dict):
            _collect_card_text(node["text"], parts, depth + 1)
        for key in ("elements", "body", "fields", "columns", "text"):
            if key in node and key != "text" or (key == "text" and tag != "div"):
                _collect_card_text(node[key], parts, depth + 1)


def _parse_card(data: dict) -> Tuple[str, Tuple[FeishuResourceRef, ...]]:
    header = data.get("header", {})
    title = header.get("title", {}).get("content", "") if isinstance(header, dict) else ""
    desc = data.get("config", {}).get("summary", "") if isinstance(data.get("config"), dict) else ""
    body_parts: list[str] = []
    _collect_card_text(data.get("body") or data.get("elements"), body_parts)
    summary = title or desc or "卡片消息"
    if body_parts:
        joined = "\n".join(dict.fromkeys(body_parts))[:1800]
        return f"[卡片: {summary}]\n{joined}", ()
    return f"[卡片: {summary}]", ()
