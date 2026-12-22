"""Unified one-way outbound wire sanitizer (SSOT supporting `drop_pure_wire` and UTF-16 BMP safety).

Fixes MISS-03: aligns signature with `xcsoa_runtime/workspace/wire_payload_sanitizer.py`.
Zero elif, every function AST <= 4, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

import re

SANITIZE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"<tessera_wire>[\s\S]*?</tessera_wire>"), ""),
    (re.compile(r'\{\s*"image_key"\s*:\s*"img_v[0-9a-zA-Z_-]+"\s*\}'), ""),
    (re.compile(r"\b(?:ATT|IMG|DOC|AUD|VID)[0-9]{1,3}\b"), ""),
    (re.compile(r"\bmem_[0-9a-zA-Z_]{4,48}\b"), ""),
    (re.compile(r"\bCONTINUE_TOP:[0-9a-zA-Z_:-]+\b"), ""),
    (re.compile(r"[ \t]{2,}"), " "),
)
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def to_bmp_safe(text: str) -> str:
    """Replace lone UTF-16 surrogate code points to prevent JSON/Feishu encoding crashes."""
    return _LONE_SURROGATE_RE.sub("\ufffd", str(text or ""))


def desensitize_wire_text_for_human_surface(
    raw_text: str,
    *,
    attachment_label: str = "",
    drop_pure_wire: bool = False,
) -> str:
    cleaned = to_bmp_safe(raw_text)
    for pattern, replacement in SANITIZE_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    result = cleaned.strip()
    if result:
        return result
    return "" if drop_pure_wire else str(attachment_label or "").strip()
