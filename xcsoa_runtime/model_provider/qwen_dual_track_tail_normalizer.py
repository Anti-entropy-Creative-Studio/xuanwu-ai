"""Orphan </think> tag stripper and balanced-bracket bare JSON/XML tool-call tail extractor."""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any

THINK_BLOCK_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL)
XML_TOOL_RE = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.DOTALL)


@dataclass(frozen=True, slots=True)
class NormalizedModelTurn:
    clean_text: str
    extracted_thought: str
    extracted_tool_calls: tuple[dict[str, Any], ...]


def _split_orphan_think(raw_text: str) -> tuple[str, str]:
    thoughts = THINK_BLOCK_RE.findall(raw_text)
    stripped = THINK_BLOCK_RE.sub("", raw_text)
    if "</think>" not in stripped:
        return stripped.strip(), "\n".join(t.strip() for t in thoughts if t.strip())
    prefix_thought, remainder = stripped.split("</think>", 1)
    merged = [*(t.strip() for t in thoughts if t.strip()), prefix_thought.replace("<think>", "").strip()]
    return remainder.strip(), "\n".join(m for m in merged if m)


_BRACE_DELTA = {"}": 1, "{": -1}


def _find_matching_open_brace(trimmed: str) -> int:
    depth = 0
    for idx in range(len(trimmed) - 1, -1, -1):
        depth += _BRACE_DELTA.get(trimmed[idx], 0)
        if depth == 0:
            return idx
    return -1


def _extract_balanced_tail_json(text: str) -> tuple[str, dict[str, Any] | None]:
    from xcsoa_runtime.model_provider.stream_phase_sanitizer import extract_string_safe_tail_json
    return extract_string_safe_tail_json(text)


def _try_parse_tool_dict(candidate: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError:
        return None
    is_tool = isinstance(parsed, dict) and ("name" in parsed or "tool" in parsed) and ("arguments" in parsed or "args" in parsed)
    return parsed if is_tool else None


def normalize_qwen_dual_track_output(raw_output: str) -> NormalizedModelTurn:
    from xcsoa_runtime.model_provider.stream_phase_sanitizer import sanitize_stream_by_phase

    body, thought = _split_orphan_think(raw_output)
    tools: list[dict[str, Any]] = []
    for match in XML_TOOL_RE.findall(body):
        parsed = _try_parse_tool_dict(match)
        if parsed is not None:
            tools.append(parsed)
    body = XML_TOOL_RE.sub("", body).strip()
    body, tail_tool = _extract_balanced_tail_json(body)
    if tail_tool is not None:
        tools.append(tail_tool)
    body = sanitize_stream_by_phase(body, "FINAL_ANSWER")
    return NormalizedModelTurn(body, thought, tuple(tools))
