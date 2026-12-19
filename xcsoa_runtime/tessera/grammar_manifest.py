"""Content-neutral loader & regex compiler for declarative linguistic, calendar & security boundary grammars."""
from __future__ import annotations

import json
import pathlib
import re
from typing import Any

_GRAMMAR_CACHE: tuple[int, dict[str, Any], dict[str, re.Pattern[str]]] | None = None


def _default_manifest_path() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parents[1] / "prompts" / "linguistic_and_time_grammars_v2.json"


def load_grammar_manifest(path: pathlib.Path | None = None) -> tuple[dict[str, Any], dict[str, re.Pattern[str]]]:
    """Load declarative UTF-8 JSON grammar tables and compile named regexes with mtime invalidation."""
    global _GRAMMAR_CACHE
    target = path or _default_manifest_path()
    mtime_ns = target.stat().st_mtime_ns
    if path is None and _GRAMMAR_CACHE is not None and _GRAMMAR_CACHE[0] == mtime_ns:
        return _GRAMMAR_CACHE[1], _GRAMMAR_CACHE[2]

    raw = json.loads(target.read_text(encoding="utf-8"))
    compiled: dict[str, re.Pattern[str]] = {}
    for section_name, section in raw.items():
        if not isinstance(section, dict):
            continue
        for key, val in section.items():
            if key.endswith("_regex") and isinstance(val, str):
                compiled[f"{section_name}.{key}"] = re.compile(val, re.IGNORECASE)
    if path is None:
        _GRAMMAR_CACHE = (mtime_ns, raw, compiled)
    return raw, compiled


def get_grammar_section(section_name: str) -> dict[str, Any]:
    raw, _ = load_grammar_manifest()
    sec = raw.get(section_name)
    return sec if isinstance(sec, dict) else {}


def get_compiled_pattern(section_name: str, key: str) -> re.Pattern[str]:
    _, compiled = load_grammar_manifest()
    return compiled[f"{section_name}.{key}"]
