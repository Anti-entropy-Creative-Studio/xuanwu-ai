"""Declarative studio glossary loader, Laya state anchor, and on-demand prompt block renderer."""
from __future__ import annotations

import json
import os
import pathlib
import tempfile
import threading
from typing import Any

GLOSSARY_SCHEMA = "XCSOA_R03_STUDIO_GLOSSARY_V1"
DEFAULT_GLOSSARY_PATH = (
    pathlib.Path(__file__).resolve().parents[2] / "prompts" / "studio_glossary_approved.json"
)
_CACHE_LOCK = threading.RLock()
_GLOSSARY_CACHE: dict[str, tuple[int, dict[str, Any]]] = {}


def resolve_glossary_path(glossary_path: pathlib.Path | str | None = None) -> pathlib.Path:
    if glossary_path is not None:
        return pathlib.Path(glossary_path)
    env_path = os.environ.get("XUANWU_STUDIO_GLOSSARY_PATH", "").strip()
    if env_path:
        return pathlib.Path(env_path)
    return DEFAULT_GLOSSARY_PATH


def load_approved_glossary(glossary_path: pathlib.Path | str | None = None) -> dict[str, Any]:
    """Load approved studio glossary declaratively with mtime cache and zero SHA-256 lock."""
    path = resolve_glossary_path(glossary_path)
    key = str(path)
    if not path.is_file():
        return {"schema": GLOSSARY_SCHEMA, "max_hits_per_turn": 5, "max_prompt_chars": 360, "terms": []}
    with _CACHE_LOCK:
        try:
            st = path.stat()
            cached = _GLOSSARY_CACHE.get(key)
            if cached is not None and cached[0] == st.st_mtime_ns:
                return cached[1]
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return {"schema": GLOSSARY_SCHEMA, "max_hits_per_turn": 5, "max_prompt_chars": 360, "terms": []}
            terms = [t for t in (raw.get("terms") or ()) if isinstance(t, dict) and str(t.get("term") or "").strip()]
            doc = {
                "schema": str(raw.get("schema") or GLOSSARY_SCHEMA),
                "version": str(raw.get("version") or "1.0"),
                "max_hits_per_turn": int(raw.get("max_hits_per_turn") or 5),
                "max_prompt_chars": int(raw.get("max_prompt_chars") or 360),
                "terms": terms,
            }
            _GLOSSARY_CACHE[key] = (st.st_mtime_ns, doc)
            return doc
        except Exception:
            return {"schema": GLOSSARY_SCHEMA, "max_hits_per_turn": 5, "max_prompt_chars": 360, "terms": []}


def match_approved_glossary_terms(
    text: str,
    *,
    glossary_path: pathlib.Path | str | None = None,
    max_hits: int | None = None,
) -> list[dict[str, str]]:
    """Return approved glossary entries whose canonical term or alias appears in `text`."""
    src = str(text or "")
    if not src.strip():
        return []
    doc = load_approved_glossary(glossary_path)
    terms = doc.get("terms") or []
    if not terms:
        return []
    limit = int(max_hits if max_hits is not None else (doc.get("max_hits_per_turn") or 5))
    src_low = src.lower()
    matched: list[dict[str, str]] = []
    seen: set[str] = set()
    # Prefer longer terms first so compound studio terms win over substrings.
    ordered = sorted(terms, key=lambda item: -len(str(item.get("term") or "")))
    for item in ordered:
        term = str(item.get("term") or "").strip()
        meaning = str(item.get("meaning") or "").strip()
        if not term or not meaning or term in seen:
            continue
        aliases = [str(a).strip() for a in (item.get("aliases") or ()) if str(a).strip()]
        candidates = [term, *aliases]
        if any(c.lower() in src_low for c in candidates):
            seen.add(term)
            matched.append({"term": term, "meaning": meaning})
            if len(matched) >= limit:
                break
    return matched


def annotate_state_with_glossary(
    text: str,
    *,
    glossary_path: pathlib.Path | str | None = None,
    max_hits: int = 5,
    max_suffix_chars: int = 260,
) -> tuple[str, tuple[str, ...]]:
    """Append a compact, non-destructive studio glossary hint to Laya state when approved terms match."""
    src = str(text or "")
    hits = match_approved_glossary_terms(src, glossary_path=glossary_path, max_hits=max_hits)
    if not hits:
        return src, ()
    parts: list[str] = []
    used_terms: list[str] = []
    budget = max(40, int(max_suffix_chars))
    total = 0
    for h in hits:
        seg = f"{h['term']}={h['meaning']}"
        if total + len(seg) + 2 > budget and parts:
            break
        parts.append(seg)
        used_terms.append(h["term"])
        total += len(seg) + 2
    if not parts:
        return src, ()
    return f"{src} [studio_glossary: {'; '.join(parts)}]", tuple(used_terms)


def render_matched_glossary_block(
    text: str,
    *,
    glossary_path: pathlib.Path | str | None = None,
    max_hits: int | None = None,
) -> tuple[str, tuple[str, ...]]:
    """Render an on-demand Markdown glossary block bounded strictly to `max_prompt_chars` (<=120 tokens)."""
    doc = load_approved_glossary(glossary_path)
    hits = match_approved_glossary_terms(text, glossary_path=glossary_path, max_hits=max_hits)
    if not hits:
        return "", ()
    max_chars = int(doc.get("max_prompt_chars") or 360)
    lines: list[str] = []
    used: list[str] = []
    total = 0
    for h in hits:
        line = f"- {h['term']}: {h['meaning']}"
        if total + len(line) + 1 > max_chars and lines:
            break
        lines.append(line)
        used.append(h["term"])
        total += len(line) + 1
    return "\n".join(lines), tuple(used)


def promote_approved_glossary_terms(
    approved_entries: list[dict[str, Any]],
    *,
    glossary_path: pathlib.Path | str | None = None,
) -> dict[str, Any]:
    """Atomically merge human-approved jargon entries into `studio_glossary_approved.json`."""
    path = resolve_glossary_path(glossary_path)
    current = load_approved_glossary(path)
    by_term: dict[str, dict[str, Any]] = {
        str(t.get("term") or "").strip(): dict(t)
        for t in (current.get("terms") or ())
        if str(t.get("term") or "").strip()
    }
    added = 0
    updated = 0
    for entry in approved_entries:
        if not isinstance(entry, dict):
            continue
        term = str(entry.get("term") or "").strip()
        meaning = str(entry.get("meaning") or "").strip()
        if not term or not meaning:
            continue
        aliases = sorted({str(a).strip() for a in (entry.get("aliases") or ()) if str(a).strip()})
        record = {"term": term, "meaning": meaning, "aliases": aliases}
        if term in by_term:
            updated += 1
        else:
            added += 1
        by_term[term] = record

    payload = {
        "schema": GLOSSARY_SCHEMA,
        "version": str(current.get("version") or "1.0.20-wo4"),
        "max_hits_per_turn": int(current.get("max_hits_per_turn") or 5),
        "max_prompt_chars": int(current.get("max_prompt_chars") or 360),
        "terms": [by_term[k] for k in sorted(by_term)],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with _CACHE_LOCK:
        fd, tmp_name = tempfile.mkstemp(prefix=".glossary_", suffix=".tmp", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as wf:
                wf.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
                wf.flush()
                os.fsync(wf.fileno())
            os.replace(tmp_name, path)
        finally:
            if os.path.exists(tmp_name):
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
        _GLOSSARY_CACHE.pop(str(path), None)
    return {"path": str(path), "added": added, "updated": updated, "total_terms": len(by_term)}
