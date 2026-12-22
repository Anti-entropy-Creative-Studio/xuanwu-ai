"""Phase-aware dual-track stream sanitizer and quote/escape-safe JSON tail extractor.

Fixes MISS-05 (bare brace counting truncated JSON containing `{` inside string literals)
and protects user-requested code blocks in FINAL_ANSWER from protocol-tag stripping.

Zero elif, every function AST <= 4, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

import json
import re
from typing import Any, Literal

StreamPhase = Literal["REASONING", "TOOL_CALL", "FINAL_ANSWER"]

_FENCED_CODE_SPLIT_RE = re.compile(r"(```[\s\S]*?```)", re.MULTILINE)
_THINK_BLOCK_RE = re.compile(r"<think>[\s\S]*?</think>")
_XML_TOOL_BLOCK_RE = re.compile(r"<tool_call>[\s\S]*?</tool_call>")
_IM_CONTROL_TOKEN_RE = re.compile(r"<\|im_(?:start|end|sep)\|>")


def _advance_quote_state(ch: str, in_string: bool, escaped: bool) -> tuple[bool, bool]:
    if not in_string:
        return (ch == '"'), False
    if escaped:
        return True, False
    if ch == "\\":
        return True, True
    return (ch != '"'), False


def _find_balanced_object_spans(text: str) -> list[tuple[int, int]]:
    """Forward state machine tracking JSON string quotes & backslash escapes to find top-level {...}."""
    spans: list[tuple[int, int]] = []
    in_str = False
    escaped = False
    depth = 0
    start = -1
    for idx, ch in enumerate(text):
        was_in_str = in_str
        in_str, escaped = _advance_quote_state(ch, in_str, escaped)
        if was_in_str or in_str:
            continue
        depth, start, span = _update_brace_depth(ch, idx, depth, start)
        if span is not None:
            spans.append(span)
    return spans


def _close_brace_span(idx: int, depth: int, start: int) -> tuple[int, int, tuple[int, int] | None]:
    nxt = depth - 1
    if nxt == 0 and start >= 0:
        return 0, -1, (start, idx + 1)
    return nxt, start, None


def _update_brace_depth(ch: str, idx: int, depth: int, start: int) -> tuple[int, int, tuple[int, int] | None]:
    if ch == "{":
        return depth + 1, (idx if depth == 0 else start), None
    if ch == "}" and depth > 0:
        return _close_brace_span(idx, depth, start)
    return depth, start, None


def _try_decode_tool_json(candidate: str) -> dict[str, Any] | None:
    try:
        parsed, _ = json.JSONDecoder().raw_decode(candidate)
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    has_name = "name" in parsed or "tool" in parsed
    has_args = "arguments" in parsed or "args" in parsed
    return parsed if (has_name and has_args) else None


def extract_string_safe_tail_json(text: str) -> tuple[str, dict[str, Any] | None]:
    """Extract trailing tool-call JSON dict immune to `{`/`}` and escaped quotes inside strings."""
    trimmed = str(text or "").rstrip()
    if not trimmed.endswith("}"):
        return text, None
    spans = _find_balanced_object_spans(trimmed)
    if spans and spans[-1][1] == len(trimmed):
        obj = _try_decode_tool_json(trimmed[spans[-1][0]:spans[-1][1]])
        if obj is not None:
            return trimmed[:spans[-1][0]].rstrip(), obj
    return _raw_decode_reverse_fallback(trimmed, text)


def _raw_decode_reverse_fallback(trimmed: str, original: str) -> tuple[str, dict[str, Any] | None]:
    decoder = json.JSONDecoder()
    pos = trimmed.rfind("{")
    attempts = 0
    while pos >= 0 and attempts < 64:
        attempts += 1
        parsed = _decode_exact_tail_tool(decoder, trimmed, pos)
        if parsed is not None:
            return trimmed[:pos].rstrip(), parsed
        pos = trimmed.rfind("{", 0, pos)
    return original, None


def _decode_exact_tail_tool(decoder: json.JSONDecoder, trimmed: str, pos: int) -> dict[str, Any] | None:
    try:
        obj, end_idx = decoder.raw_decode(trimmed, pos)
    except ValueError:
        return None
    if end_idx != len(trimmed) or not isinstance(obj, dict):
        return None
    has_name = "name" in obj or "tool" in obj
    has_args = "arguments" in obj or "args" in obj
    return obj if (has_name and has_args) else None


def _strip_tags_in_prose_segment(segment: str, phase: StreamPhase) -> str:
    cleaned = _IM_CONTROL_TOKEN_RE.sub("", segment)
    if phase == "REASONING":
        return cleaned.replace("<think>", "").replace("</think>", "")
    cleaned = _THINK_BLOCK_RE.sub("", cleaned)
    if "</think>" in cleaned:
        cleaned = cleaned.split("</think>", 1)[1]
    cleaned = cleaned.replace("<think>", "")
    if phase in ("FINAL_ANSWER", "TOOL_CALL"):
        cleaned = _XML_TOOL_BLOCK_RE.sub("", cleaned)
    return cleaned


def sanitize_stream_by_phase(text: str, phase: StreamPhase = "FINAL_ANSWER") -> str:
    """Strip leaked protocol tags strictly outside fenced code blocks for the given stream phase."""
    raw = str(text or "")
    if not raw:
        return ""
    if phase != "FINAL_ANSWER":
        return _strip_tags_in_prose_segment(raw, phase).strip()
    parts = _FENCED_CODE_SPLIT_RE.split(raw)
    rebuilt = [
        part if part.startswith("```") else _strip_tags_in_prose_segment(part, phase)
        for part in parts
    ]
    return "".join(rebuilt).strip()
