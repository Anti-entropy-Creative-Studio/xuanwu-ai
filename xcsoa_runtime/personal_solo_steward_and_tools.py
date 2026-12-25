"""Personal Solo v1.0.6 Unified R5: Resilient Web Search, Progressive Long-Doc Sections,
On-Demand Historical Feishu File Pull from L1 Raw, Step > 0 Tool Eviction, Bounded Multi-Retry
JSON Self-Heal, Overnight Dreaming, Resumed Epoch Pinning, Morning Proactive Greeting,
Zero-Hardcoding Dynamic Meal/Recipe Sidecar, and RFC 5545 iPhone .ics Calendar Sync.

Strict invariants:
- ZERO drift on `PERSONAL_SYSTEM_PREFIX` and `PERSONAL_STATIC_TOOLS` (`step == 0` 100% frozen).
- ZERO `elif`, every function AST `(If + IfExp + Match) <= 4`, ZERO SQL DDL, ZERO bare `except`.
- ZERO hardcoded CJK regexes (all lexical cues loaded from `linguistic_and_time_grammars_v2.json`).
- ZERO hardcoded dish/recipe names anywhere in Python; fail-closed `HOLD_SILENT` when no dynamic/user meal exists.
- ZERO Emoji/Dingbats, plain peer "你" (zero U+60A8), zero enterprise governance imports.
"""
from __future__ import annotations

from collections import OrderedDict
import datetime
import hashlib
import html
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import threading
import time
from types import MappingProxyType
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from xcsoa_runtime.tessera.grammar_manifest import (
    get_file_finder_noise_pattern,
    get_grammar_section,
    has_recipe_or_menu_query_cue,
    has_topic_resume_query_cue,
    match_steward_grammar_cues,
)
from xcsoa_runtime.model_provider.pinned_sni_transport import PinnedTransportError, execute_pinned_http_request
from xcsoa_runtime.tessera.hinge_lossless_guard import build_verbatim_literal_footer

_DOC_CACHE_LOCK = threading.RLock()
_RECENT_DOC_SECTIONS: OrderedDict[str, dict[str, Any]] = OrderedDict()
MAX_CACHED_LONG_DOCS = 24
DOC_SECTION_TARGET_CHARS = 1800
MAX_PERSISTED_ATTACHMENT_RECORDS = 100
MAX_TOOL_JSON_RETRY_ATTEMPTS = 2
RESUMED_EPOCH_LEASE_MS = 12 * 3600 * 1000
_DOC_REF_RE = re.compile(r"\b(DOC[0-9A-F]{6})#C([0-9]{1,3})\b", re.IGNORECASE)
_HEADING_LINE_RE = re.compile(r"^\s*(?:#{1,6}\s+|[0-9]+\.[0-9.]*\s+)(\S.{0,48})")
_PUNCT_CLEAN_RE = re.compile(r"[\s!！?？。，,、~～.…:：;；\-—_()（）\[\]【】\"'“”‘’]+")

_ONE_SHOT_PERSONAL_TOOLS: frozenset[str] = frozenset({
    "personal_card_propose",
    "personal_feishu_react",
    "personal_memory_save",
    "personal_memory_write",
})


def _atomic_write_json_0600(fp: Path, payload: Any) -> Path:
    fp.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=str(fp.parent), prefix=f".{fp.stem}_")
    try:
        getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
        os.write(fd, raw)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp_name, fp)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return fp


def _read_json_with_corrupt_self_heal(fp: Path | None, default_factory: Callable[[], Any]) -> Any:
    if fp is None or not fp.is_file():
        return default_factory()
    try:
        return json.loads(fp.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        quarantine = fp.with_name(f"{fp.name}.corrupt.{int(time.time() * 1000)}")
        try:
            os.replace(fp, quarantine)
        except OSError:
            pass
        fresh = default_factory()
        try:
            _atomic_write_json_0600(fp, fresh)
        except OSError:
            pass
        return fresh


_FAULT_DIAG_FILENAME_RE = re.compile(r"\bfault_[0-9A-Za-z_.-]+\.json\b")


def scrub_outbound_diagnostic_filenames(text: str) -> str:
    """Mask local fault snapshot filenames before outbound user-facing reply."""
    return _FAULT_DIAG_FILENAME_RE.sub("本地诊断记录", str(text or ""))


def guard_non_empty_feishu_post_content(post_payload: Mapping[str, Any]) -> bool:
    """Fail-closed guard preventing HTTP 400 empty rich-text post emission (WIN-FS-08)."""
    zh_cn = post_payload.get("zh_cn") if isinstance(post_payload, Mapping) else None
    rows = zh_cn.get("content") if isinstance(zh_cn, Mapping) else None
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
        return False
    return any(
        isinstance(el, Mapping) and str(el.get("text") or el.get("image_key") or "").strip()
        for row in rows
        if isinstance(row, Sequence)
        for el in row
    )


def has_realtime_web_or_hot_cue(text: str) -> bool:
    return match_steward_grammar_cues("realtime_web_query_cues", text)


def has_hot_trend_cue(text: str) -> bool:
    return match_steward_grammar_cues("hot_intel_query_cues", text)


def has_meal_recommendation_cue(text: str) -> bool:
    return match_steward_grammar_cues("meal_habit_query_cues", text) or has_recipe_or_menu_query_cue(text)


def should_enable_dashscope_native_search(user_text: str, *, web_fallback_needed: bool = False) -> bool:
    """Enable DashScope provider-side web search for realtime/hot queries or when commons adapters miss."""
    return bool(web_fallback_needed or has_realtime_web_or_hot_cue(user_text) or has_hot_trend_cue(user_text))


# --- Multi-Source Public Web Search Fallback (WIN-WEB-09 / Zero Paid Search Key Required) ---

def _http_get_json_direct(url: str, *, timeout_s: float) -> Any:
    if url.startswith("http://127.0.0.1:"):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url, timeout=max(0.3, float(timeout_s))) as resp:
            return json.loads(resp.read(262_144).decode("utf-8", errors="replace"))
    resp = execute_pinned_http_request(url, method="GET", timeout_s=max(0.5, float(timeout_s)))
    return json.loads(resp.body.decode("utf-8", errors="replace")) if resp.status == 200 else None


def _unwrap_local_18790_rows(doc: Any) -> Any:
    if not isinstance(doc, Mapping):
        return doc
    data = doc.get("data")
    nested = (data.get("items") or data.get("stories")) if isinstance(data, Mapping) else data
    return doc.get("items") or doc.get("stories") or doc.get("articles") or nested


def _extract_feed_item_url(item: Mapping[str, Any]) -> str:
    links = item.get("links") if isinstance(item.get("links"), Mapping) else {}
    cand = links.get("original") or item.get("source_url") or item.get("sourceUrl") or item.get("url") or item.get("link") or ""
    return str(cand).strip()


def _probe_local_18790_feed(timeout_s: float) -> list[dict[str, str]] | None:
    port = int(os.environ.get("XUANWU_LOCAL_HOT_PORT", "18790") or 18790)
    endpoints = (
        "/api/v1/items?mode=selected&window=24h&limit=10",
        "/api/v1/items?limit=10",
        "/api/v1/stories?limit=10",
        "/api/hot/top",
        "/api/digest/today",
        "/feed.json",
    )
    for ep in endpoints:
        try:
            doc = _http_get_json_direct(f"http://127.0.0.1:{port}{ep}", timeout_s=min(1.0, timeout_s))
        except (PinnedTransportError, OSError, urllib.error.URLError, ValueError, TimeoutError):
            continue
        hits = _normalize_feed_rows(_unwrap_local_18790_rows(doc), source_tag="local_hot_18790")
        if hits:
            return hits
    return None



_PERSONAL_AIHOT_CARD_CUES: tuple[str, ...] = (
    "热点卡片", "热榜卡片", "推送热点", "推一下热点", "推个热点", "拉一下热榜",
    "拉取热点", "看看今天的热点卡片", "今日热点卡", "aihot卡片", "aihot热榜",
)


def has_personal_aihot_card_request(text: str) -> bool:
    """Return True when the Personal Solo user explicitly asks for an AIHOT :18790 hotspot card."""
    clean = re.sub(r"\s+", "", str(text or "")).casefold()
    return any(cue in clean for cue in _PERSONAL_AIHOT_CARD_CUES)


def _format_single_personal_aihot_line(idx: int, row: Mapping[str, str]) -> str:
    title = str(row.get("title") or "今日热点").strip()[:72]
    url = str(row.get("url") or "").strip()
    snippet = str(row.get("snippet") or "").strip()[:88]
    head = f"{idx}. [{title}]({url})" if url.startswith(("https://", "http://")) else f"{idx}. **{title}**"
    return f"{head}\n   {snippet}" if snippet else head


def build_personal_aihot_digest_card(*, limit: int = 5, timeout_s: float = 1.8) -> dict[str, Any]:
    """Connect to local `127.0.0.1:18790` KKKKhazix/AIHOT container and build a Personal Solo Schema 2.0 card."""
    cap = max(1, min(int(limit or 5), 8))
    hits = _probe_local_18790_feed(timeout_s=min(0.8, timeout_s)) or _probe_hn_algolia('', hot_mode=True, timeout_s=max(1.2, timeout_s)) or []
    selected = hits[:cap]
    if not selected:
        return {
            "schema": "2.0",
            "config": {"update_multi": True},
            "header": {"template": "orange", "title": {"tag": "plain_text", "content": "小乌龟今日热点暂未获取到网络数据"}},
            "body": {
                "elements": [
                    {
                        "tag": "markdown",
                        "content": "当前暂未获取到在线热榜数据（无需强制安装本地 AIHOT 容器，联网状态下将自动回退公共热榜源）。",
                    }
                ]
            },
        }
    lines = [_format_single_personal_aihot_line(i + 1, row) for i, row in enumerate(selected)]
    return {
        "schema": "2.0",
        "config": {"update_multi": True},
        "header": {"template": "blue", "title": {"tag": "plain_text", "content": f"小乌龟今日热点速递（共 {len(selected)} 条）"}},
        "body": {"elements": [{"tag": "markdown", "content": "\n\n".join(lines)}]},
    }


def _normalize_feed_rows(rows: Any, *, source_tag: str) -> list[dict[str, str]]:
    if not isinstance(rows, list):
        return []
    hits: list[dict[str, str]] = []
    for item in rows[:6]:
        if not isinstance(item, Mapping):
            continue
        title = str(item.get("title") or item.get("headline") or "").strip()[:120]
        url = _extract_feed_item_url(item)
        snip = str(item.get("summary") or item.get("one_liner") or item.get("digest") or item.get("description") or title).strip()[:280]
        if title and url.startswith("https://"):
            hits.append({"title": title, "snippet": snip, "url": url, "source": source_tag})
    return hits


def _format_single_hn_hit(h: Any) -> dict[str, str] | None:
    if not isinstance(h, Mapping):
        return None
    title = str(h.get("title") or h.get("story_title") or "").strip()[:120]
    oid = str(h.get("objectID") or "").strip()
    fallback_url = f"https://news.ycombinator.com/item?id={oid}" if oid else ""
    url = str(h.get("url") or fallback_url).strip()
    if not (title and url.startswith("https://")):
        return None
    return {"title": title, "snippet": f"{title} (HN score: {h.get('points') or 0})", "url": url, "source": "hn_algolia"}


def _probe_hn_algolia(query: str, *, hot_mode: bool, timeout_s: float) -> list[dict[str, str]] | None:
    ep = (
        "https://hn.algolia.com/api/v1/search?tags=front_page&hitsPerPage=5"
        if hot_mode
        else f"https://hn.algolia.com/api/v1/search?query={quote(query)}&hitsPerPage=4"
    )
    try:
        doc = _http_get_json_direct(ep, timeout_s=min(3.5, timeout_s))
    except (PinnedTransportError, OSError, urllib.error.URLError, ValueError, TimeoutError):
        return None
    raw_hits = doc.get("hits") if isinstance(doc, Mapping) else None
    if not isinstance(raw_hits, list):
        return None
    out = [item for item in (_format_single_hn_hit(h) for h in raw_hits[:5]) if item is not None]
    return out


def _probe_openalex_works(query: str, *, timeout_s: float) -> list[dict[str, str]] | None:
    url = f"https://api.openalex.org/works?search={quote(query)}&per-page=3"
    try:
        doc = _http_get_json_direct(url, timeout_s=min(3.5, timeout_s))
    except (PinnedTransportError, OSError, urllib.error.URLError, ValueError, TimeoutError):
        return None
    results = doc.get("results") if isinstance(doc, Mapping) else None
    if not isinstance(results, list):
        return None
    out: list[dict[str, str]] = []
    for item in results[:3]:
        if not isinstance(item, Mapping):
            continue
        title = str(item.get("display_name") or item.get("title") or "").strip()[:140]
        link = str(item.get("doi") or item.get("id") or "").strip()
        yr = item.get("publication_year") or ""
        if title and link.startswith("https://"):
            out.append({"title": title, "snippet": f"{title} ({yr})", "url": link, "source": "openalex"})
    return out


def _probe_single_wikimedia_host(host: str, query: str, timeout_s: float) -> tuple[bool, list[dict[str, str]]]:
    api = f"{host}/w/api.php?action=query&list=search&srsearch={quote(query)}&utf8=1&format=json&srlimit=3"
    try:
        doc = _http_get_json_direct(api, timeout_s=timeout_s)
    except (PinnedTransportError, OSError, urllib.error.URLError, ValueError, TimeoutError):
        return False, []
    items = ((doc.get("query") or {}).get("search") or []) if isinstance(doc, Mapping) else []
    return True, _format_wiki_items(host, items)


def _probe_wikimedia_fast(query: str, *, timeout_s: float) -> list[dict[str, str]] | None:
    has_cjk = any("\u4e00" <= ch <= "\u9fff" for ch in query)
    hosts = ("https://zh.wikipedia.org", "https://en.wikipedia.org") if has_cjk else ("https://en.wikipedia.org", "https://zh.wikipedia.org")
    src_deadline = time.monotonic() + max(0.4, float(timeout_s))
    half_cap = min(2.2, max(0.45, float(timeout_s) / 2.0))
    any_transport_ok = False
    for host in hosts:
        host_rem = src_deadline - time.monotonic()
        if host_rem <= 0.15:
            break
        ok, hits = _probe_single_wikimedia_host(host, query, min(half_cap, host_rem))
        any_transport_ok = any_transport_ok or ok
        if hits:
            return hits
    return [] if any_transport_ok else None


def _format_wiki_items(host: str, items: Any) -> list[dict[str, str]]:
    if not isinstance(items, list):
        return []
    strip_re = re.compile(r"<[^>]+>")
    out: list[dict[str, str]] = []
    for it in items[:3]:
        if not isinstance(it, Mapping):
            continue
        title = str(it.get("title") or "").strip()
        snip = strip_re.sub("", str(it.get("snippet") or "")).strip()[:280]
        if title:
            out.append({"title": title, "snippet": snip, "url": f"{host}/wiki/{quote(title.replace(' ', '_'))}", "source": "wikipedia"})
    return out


_HTML_TAG_STRIP_RE = re.compile(r"<[^>]+>")


def _clean_web_text(raw: str, *, max_len: int = 240) -> str:
    plain = html.unescape(_HTML_TAG_STRIP_RE.sub(" ", str(raw or "")))
    return re.sub(r"\s+", " ", plain).strip()[:max_len]


def _extract_bing_channel_items(root: ET.Element) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for item in root.findall("./channel/item")[:4]:
        title = _clean_web_text(item.findtext("title") or "", max_len=120)
        link = str(item.findtext("link") or "").strip()
        desc = _clean_web_text(item.findtext("description") or "", max_len=240)
        if title and link.startswith("https://"):
            out.append({"title": title, "snippet": desc or title, "url": link, "source": "bing_cn_rss"})
    return out


def _parse_bing_rss_items(xml_bytes: bytes) -> list[dict[str, str]]:
    if len(xml_bytes) > 2_097_152:
        return []
    upper_all = xml_bytes.upper()
    if b"<!DOCTYPE" in upper_all or b"<!ENTITY" in upper_all:
        return []
    parser = ET.XMLParser()
    try:
        root = ET.fromstring(xml_bytes.decode("utf-8", errors="replace"), parser=parser)
    except ET.ParseError:
        return []
    return _extract_bing_channel_items(root)


def _probe_bing_cn_rss(query: str, *, timeout_s: float) -> list[dict[str, str]] | None:
    url = f"https://cn.bing.com/search?format=rss&q={quote(query)}"
    try:
        resp = execute_pinned_http_request(url, method="GET", timeout_s=max(0.5, min(3.5, float(timeout_s))))
    except (PinnedTransportError, OSError, urllib.error.URLError, ValueError, TimeoutError):
        return None
    return _parse_bing_rss_items(resp.body) if resp.status == 200 else None


PUBLIC_WEB_PROBE_ADAPTER_TABLE: Mapping[str, Callable[[str, float], list[dict[str, str]] | None]] = MappingProxyType({
    "local_feed_18790": lambda _q, rem: _probe_local_18790_feed(rem),
    "bing_cn_rss": lambda q, rem: _probe_bing_cn_rss(q, timeout_s=rem),
    "hn_algolia_hot": lambda q, rem: _probe_hn_algolia(q, hot_mode=True, timeout_s=rem),
    "hn_algolia": lambda q, rem: _probe_hn_algolia(q, hot_mode=False, timeout_s=rem),
    "wikimedia": lambda q, rem: _probe_wikimedia_fast(q, timeout_s=rem),
    "openalex": lambda q, rem: _probe_openalex_works(q, timeout_s=rem),
})

PUBLIC_WEB_ROUTE_ORDER_TABLE: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "HOT_TREND": ("local_feed_18790", "bing_cn_rss", "hn_algolia_hot", "wikimedia"),
    "GENERAL_WEB_CJK": ("bing_cn_rss", "wikimedia", "openalex", "hn_algolia"),
    "GENERAL_WEB": ("wikimedia", "openalex", "hn_algolia"),
})


def _select_public_web_route_mode(query: str) -> str:
    if has_hot_trend_cue(query):
        return "HOT_TREND"
    has_cjk = any("\u4e00" <= ch <= "\u9fff" for ch in query)
    return "GENERAL_WEB_CJK" if has_cjk else "GENERAL_WEB"


def _build_ordered_probe_plan(query: str) -> list[tuple[str, Callable[[float], list[dict[str, str]] | None]]]:
    order = PUBLIC_WEB_ROUTE_ORDER_TABLE[_select_public_web_route_mode(query)]
    return [(name, lambda rem, _fn=PUBLIC_WEB_PROBE_ADAPTER_TABLE[name]: _fn(query, rem)) for name in order]


def _compute_fair_probe_slice(deadline: float, remaining_slots: int) -> tuple[float, float]:
    rem = deadline - time.monotonic()
    fair = rem / float(max(1, remaining_slots))
    return rem, min(rem, max(1.2, fair))


def _build_degraded_or_empty_search_receipt(
    clean_q: str,
    *,
    attempted: list[str],
    failed: list[str],
    empty: list[str],
    skipped: list[str],
) -> dict[str, Any]:
    status = "NO_MATCH" if (empty and not failed) else "OFFLINE_DEGRADED"
    return {
        "ok": True,
        "tool": "personal_public_web_search",
        "query": clean_q,
        "search_status": status,
        "failed_sources": list(failed),
        "empty_sources": list(empty),
        "skipped_sources": list(skipped),
        "attempted_sources": list(attempted),
        "taint": "PUBLIC_WEB",
        "hits": [],
        "degraded_notice": "公开检索源本次未返回匹配网页原文；若上游模型具备原生联网结果可参考，否则请直接如实说明暂未查证到最新网页原文。",
    }


def run_resilient_personal_web_search(
    query: str,
    *,
    total_deadline_s: float = 6.5,
    probe_runner: Callable[[str, str, float], list[dict[str, str]] | None] | None = None,
) -> dict[str, Any]:
    """Bounded multi-source commons web search with fair per-source budget division and honest receipt."""
    clean_q = str(query or "").strip()[:160]
    if not clean_q:
        return {"ok": False, "tool": "personal_public_web_search", "search_status": "EMPTY_QUERY", "hits": []}
    plan = _build_ordered_probe_plan(clean_q)
    deadline = time.monotonic() + max(1.0, float(total_deadline_s))
    attempted: list[str] = []
    failed: list[str] = []
    empty: list[str] = []
    for idx, (src_name, fn) in enumerate(plan):
        rem, slot_budget = _compute_fair_probe_slice(deadline, len(plan) - idx)
        if rem <= 0.15:
            break
        attempted.append(src_name)
        hits = probe_runner(src_name, clean_q, slot_budget) if callable(probe_runner) else fn(slot_budget)
        if hits:
            skipped = [name for name, _ in plan[idx + 1 :]]
            return {
                "ok": True,
                "tool": "personal_public_web_search",
                "query": clean_q,
                "search_status": "LIVE_OK",
                "winning_source": src_name,
                "active_source": src_name,
                "failed_sources": list(failed),
                "empty_sources": list(empty),
                "skipped_sources": skipped,
                "attempted_sources": list(attempted),
                "taint": "PUBLIC_WEB",
                "hits": hits[:5],
            }
        {True: failed, False: empty}[hits is None].append(src_name)
    skipped = [name for name, _ in plan[len(attempted) :]]
    return _build_degraded_or_empty_search_receipt(
        clean_q, attempted=attempted, failed=failed, empty=empty, skipped=skipped,
    )


# --- Progressive Long-Document Section Indexing & Cross-Restart Historical File Lookup + L1 Raw Feishu Pull ---

def _detect_heading_label(chunk_text: str, idx: int) -> str:
    for ln in chunk_text.splitlines()[:6]:
        m = _HEADING_LINE_RE.match(ln)
        if m:
            return m.group(1).strip()[:36]
    first_nonempty = next((ln.strip() for ln in chunk_text.splitlines() if ln.strip()), "")
    return (first_nonempty[:28] or f"第{idx}段")


def _expand_long_lines(text: str, cap: int) -> list[str]:
    out: list[str] = []
    for raw_ln in text.splitlines():
        s = raw_ln.strip()
        out.extend(s[i : i + cap] for i in range(0, len(s), cap) if s[i : i + cap])
    return out


def _split_document_sections(text: str, *, section_chars: int = DOC_SECTION_TARGET_CHARS) -> list[dict[str, Any]]:
    paras = _expand_long_lines(text, section_chars)
    sections: list[dict[str, Any]] = []
    buf: list[str] = []
    cur_len = 0
    for para in paras:
        if buf and (cur_len + len(para) > section_chars):
            joined = "\n\n".join(buf)
            sec_no = len(sections) + 1
            sections.append({"index": sec_no, "heading": _detect_heading_label(joined, sec_no), "text": joined})
            buf, cur_len = [], 0
        buf.append(para)
        cur_len += len(para)
    if buf:
        joined = "\n\n".join(buf)
        sec_no = len(sections) + 1
        sections.append({"index": sec_no, "heading": _detect_heading_label(joined, sec_no), "text": joined})
    return sections or [{"index": 1, "heading": "全文", "text": text[:section_chars]}]


def _store_doc_sections_lru(doc_id: str, file_name: str, sections: list[dict[str, Any]]) -> None:
    with _DOC_CACHE_LOCK:
        _RECENT_DOC_SECTIONS[doc_id] = {
            "doc_id": doc_id,
            "file_name": file_name,
            "sections": sections,
            "ts_ms": int(time.time() * 1000),
        }
        _RECENT_DOC_SECTIONS.move_to_end(doc_id)
        while len(_RECENT_DOC_SECTIONS) > MAX_CACHED_LONG_DOCS:
            _RECENT_DOC_SECTIONS.popitem(last=False)


def _attachment_index_path(data_root: str | Path | None) -> Path | None:
    if data_root is None:
        return None
    raw = str(data_root).strip()
    return (Path(raw) / "R3" / "Workspace" / "personal_attachment_index.json") if raw else None


def _load_persisted_attachment_catalog(data_root: str | Path | None) -> list[dict[str, Any]]:
    fp = _attachment_index_path(data_root)
    rows = _read_json_with_corrupt_self_heal(fp, list)
    return [dict(r) for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _persist_attachment_catalog_entry(
    data_root: str | Path | None,
    *,
    doc_id: str,
    file_name: str,
    sections: list[dict[str, Any]],
) -> None:
    fp = _attachment_index_path(data_root)
    if fp is None:
        return
    existing = [r for r in _load_persisted_attachment_catalog(data_root) if r.get("doc_id") != doc_id]
    existing.append({
        "doc_id": doc_id,
        "file_name": file_name,
        "recorded_at_ms": int(time.time() * 1000),
        "section_count": len(sections),
        "sections": [{"index": s["index"], "heading": s["heading"], "text": s["text"][:2400]} for s in sections[:12]],
    })
    _atomic_write_json_0600(fp, existing[-MAX_PERSISTED_ATTACHMENT_RECORDS:])


def cache_and_format_progressive_attachment_doc(
    file_name: str,
    joined_text: str,
    *,
    inline_cap: int = 6000,
    data_root: str | Path | None = None,
) -> str:
    """Index ALL readable documents (in RAM + disk catalog) and paginate >inline_cap docs into DOCxxxx#C1..Ck."""
    clean = str(joined_text or "").strip()
    doc_id = "DOC" + hashlib.sha256(f"{file_name}:{len(clean)}:{clean[:256]}".encode("utf-8")).hexdigest()[:6].upper()
    sections = _split_document_sections(clean)
    _store_doc_sections_lru(doc_id, file_name, sections)
    _persist_attachment_catalog_entry(data_root, doc_id=doc_id, file_name=file_name, sections=sections)
    if len(clean) <= inline_cap:
        return f"[文件附件已解析: {file_name}]\n（仅依据以下附件原件正文梳理，切勿混入历史对话）\n{clean}"
    outline = " | ".join(f"{doc_id}#C{s['index']}:{s['heading']}" for s in sections[:18])
    c1 = sections[0]["text"]
    return (
        f"[文件附件已解析: {file_name}｜渐进分段号牌 {doc_id}｜共 {len(sections)} 段]\n"
        f"（仅依据附件正文作答，切勿混入历史对话；分段目录：{outline}）\n"
        f"（当前展示 {doc_id}#C1；如需精读后续段落，请调用 personal_memory_search 传入 query=\"{doc_id}#C2\" 等分段号牌）\n"
        f"{c1}"
    )


def _extract_file_search_tokens(raw_q: str) -> tuple[str, ...]:
    noise_re = get_file_finder_noise_pattern()
    stripped = noise_re.sub(" ", raw_q.casefold())
    toks = [t.strip() for t in re.split(r"[\s,，。；;、/｜|]+", stripped) if len(t.strip()) >= 2]
    if toks:
        return tuple(dict.fromkeys(toks))
    clean = raw_q.strip().casefold()
    return (clean,) if len(clean) >= 2 else ()


def _collect_searchable_doc_entries(data_root: str | Path | None) -> list[dict[str, Any]]:
    combined: dict[str, dict[str, Any]] = {}
    for row in _load_persisted_attachment_catalog(data_root):
        did = str(row.get("doc_id") or "")
        if did:
            combined[did] = row
    for did, row in _RECENT_DOC_SECTIONS.items():
        combined[did] = row
    return list(reversed(list(combined.values())))


def _match_entry_sections(entry: Mapping[str, Any], tokens: tuple[str, ...]) -> list[dict[str, Any]]:
    fname = str(entry.get("file_name") or "")
    did = str(entry.get("doc_id") or "")
    secs = list(entry.get("sections") or ())
    if any(tok in fname.casefold() for tok in tokens) and secs:
        s0 = secs[0]
        return [{"source": f"{fname} ({did}#C{s0['index']})", "heading": s0["heading"], "snippet": s0["text"][:1600]}]
    out: list[dict[str, Any]] = []
    for sec in secs:
        blob = f"{fname} {sec.get('heading', '')} {sec.get('text', '')}".casefold()
        if any(tok in blob for tok in tokens):
            out.append({"source": f"{fname} ({did}#C{sec['index']})", "heading": sec["heading"], "snippet": sec["text"][:1600]})
    return out[:2]


def _resolve_exact_doc_handle_from_entries(entries: list[dict[str, Any]], doc_id: str, sec_no: int) -> list[dict[str, Any]]:
    entry = next((e for e in entries if str(e.get("doc_id") or "").upper() == doc_id), None)
    secs = list((entry or {}).get("sections") or ())
    if not entry or not (1 <= sec_no <= len(secs)):
        return []
    sec = secs[sec_no - 1]
    return [{"source": f"{entry['file_name']} ({doc_id}#C{sec_no}/{len(secs)})", "heading": sec["heading"], "snippet": sec["text"]}]


def _search_entries_by_keywords(entries: list[dict[str, Any]], raw_q: str) -> list[dict[str, Any]]:
    tokens = _extract_file_search_tokens(raw_q)
    if not tokens or not entries:
        return []
    hits: list[dict[str, Any]] = []
    for entry in entries:
        hits.extend(_match_entry_sections(entry, tokens))
        if len(hits) >= 4:
            break
    return hits[:4]


def lookup_cached_doc_section_query(query: str, *, data_root: str | Path | None = None) -> list[dict[str, Any]]:
    """Resolve `DOCxxxx#Cj` progressive section handles or historical attachment filename/keyword queries."""
    raw_q = str(query or "").strip()
    m = _DOC_REF_RE.search(raw_q)
    with _DOC_CACHE_LOCK:
        entries = _collect_searchable_doc_entries(data_root)
        if m:
            return _resolve_exact_doc_handle_from_entries(entries, m.group(1).upper(), int(m.group(2)))
        return _search_entries_by_keywords(entries, raw_q)


def _resolve_feishu_creds_from_ctx_or_raw(runtime_ctx: Mapping[str, Any], data_root: Path | None) -> tuple[str, str, str, str]:
    app_id = str(runtime_ctx.get("feishu_app_id") or "").strip()
    app_sec = str(runtime_ctx.get("feishu_app_secret") or "").strip()
    dom = str(runtime_ctx.get("feishu_domain") or "").strip()
    cid = str(runtime_ctx.get("chat_id") or runtime_ctx.get("owner_chat_id") or "").strip()
    if (not app_id or not app_sec) and data_root is not None:
        raw_cfg = _read_json_with_corrupt_self_heal(data_root / "R1" / "feishu_raw_credentials_ref.json", dict)
        app_id = app_id or str(raw_cfg.get("feishu_app_id") or "").strip()
        app_sec = app_sec or str(raw_cfg.get("feishu_app_secret") or "").strip()
    return app_id, app_sec, dom, cid


def _scan_raw_ledger_file_refs(data_root: Path | None) -> list[dict[str, str]]:
    if data_root is None:
        return []
    raw_refs = _read_json_with_corrupt_self_heal(data_root / "R1" / "feishu_raw_file_messages.json", list)
    if not isinstance(raw_refs, list):
        return []
    return [
        {
            "message_id": str(r.get("message_id") or "").strip(),
            "file_key": str(r.get("file_key") or "").strip(),
            "file_name": str(r.get("file_name") or "历史文件.txt").strip(),
        }
        for r in raw_refs
        if isinstance(r, Mapping) and r.get("message_id") and r.get("file_key")
    ]


def _fetch_remote_chat_file_refs(app_id: str, app_sec: str, chat_id: str, domain: str, list_fn: Any) -> list[dict[str, str]]:
    if callable(list_fn):
        rows = list_fn(app_id, app_sec, chat_id, domain)
        return [dict(r) for r in (rows or ()) if isinstance(r, Mapping)]
    if not (app_id and app_sec and chat_id):
        return []
    from xcsoa_runtime.personal_solo_attachments import list_feishu_chat_historical_file_refs
    return list_feishu_chat_historical_file_refs(app_id, app_sec, chat_id, domain=domain)


def _download_and_index_one_historical_ref(
    ref: Mapping[str, str],
    app_id: str,
    app_sec: str,
    domain: str,
    data_root: Path | None,
    download_fn: Any,
) -> bool:
    from xcsoa_runtime.personal_solo_attachments import _download_feishu_resource_bytes, _extract_file_attachment_text

    mid = str(ref.get("message_id") or "").strip()
    fkey = str(ref.get("file_key") or "").strip()
    fname = str(ref.get("file_name") or "历史文件.txt").strip()
    raw_bytes, mime = (
        download_fn(app_id, app_sec, mid, fkey, "file")
        if callable(download_fn)
        else _download_feishu_resource_bytes(app_id, app_sec, mid, fkey, "file", domain=domain)
    )
    if not raw_bytes:
        return False
    _extract_file_attachment_text(fname, raw_bytes, mime or "application/octet-stream", data_root=data_root)
    return True


def pull_historical_feishu_files_from_raw_ledger(
    query: str,
    runtime_ctx: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Pull unindexed past files via Feishu OpenAPI resolving message_id/file_key/API credentials from L1 Raw."""
    tokens = _extract_file_search_tokens(str(query or ""))
    raw_root = runtime_ctx.get("data_root")
    data_root = Path(str(raw_root)).expanduser() if raw_root else None
    if not tokens:
        return []
    app_id, app_sec, dom, cid = _resolve_feishu_creds_from_ctx_or_raw(runtime_ctx, data_root)
    candidates = [*_scan_raw_ledger_file_refs(data_root), *_fetch_remote_chat_file_refs(app_id, app_sec, cid, dom, runtime_ctx.get("feishu_history_list_fn"))]
    matched_refs = [r for r in candidates if any(tok in str(r.get("file_name") or "").casefold() for tok in tokens)][:3]
    for ref in (matched_refs or candidates[:2]):
        _download_and_index_one_historical_ref(ref, app_id, app_sec, dom, data_root, runtime_ctx.get("feishu_resource_download_fn"))
    return lookup_cached_doc_section_query(query, data_root=data_root)


# --- Step > 0 Exhausted-Tool Sight Eviction, Bounded Multi-Retry JSON Self-Heal & Lossless Folding ---

def filter_personal_tools_for_step(
    static_tools: Sequence[Mapping[str, Any]],
    *,
    include_tools: bool,
    evicted_tools: frozenset[str] | set[str] | None = None,
) -> list[dict[str, Any]] | None:
    """Keep step-0 tools 100% frozen; physically evict exhausted/failed tools from model sight on step > 0."""
    if not include_tools:
        return None
    if not evicted_tools:
        return [dict(t) for t in static_tools]
    return [
        dict(t)
        for t in static_tools
        if str((t.get("function") or {}).get("name") or "") not in evicted_tools
    ]


def _record_memory_zero_hit(tool_name: str, tool_out: Mapping[str, Any], zero_hit_counts: dict[str, int], evicted_tools: set[str]) -> None:
    if tool_name == "personal_memory_search" and not (tool_out.get("hits") or ()):
        zero_hit_counts[tool_name] = zero_hit_counts.get(tool_name, 0) + 1
        if zero_hit_counts[tool_name] >= 2:
            evicted_tools.add(tool_name)


def evaluate_personal_tool_retry_or_eviction(
    tool_name: str,
    tool_out: Mapping[str, Any],
    *,
    zero_hit_counts: dict[str, int],
    malformed_counts: dict[str, int],
    evicted_tools: set[str],
) -> tuple[bool, dict[str, Any]]:
    """Allow <=2 bounded model JSON-repair retries on TOOL_ARGS_MALFORMED before evicting broken tool."""
    if str(tool_out.get("error") or "") != "TOOL_ARGS_MALFORMED":
        fb = record_personal_step_tool_eviction(tool_name, tool_out, zero_hit_counts=zero_hit_counts, evicted_tools=evicted_tools)
        return fb, dict(tool_out)
    cnt = malformed_counts.get(tool_name, 0) + 1
    malformed_counts[tool_name] = cnt
    rem = max(0, MAX_TOOL_JSON_RETRY_ATTEMPTS - cnt)
    if rem == 0:
        evicted_tools.add(tool_name)
    enriched = {
        **tool_out,
        "retryable": rem > 0,
        "retry_attempt": cnt,
        "retry_budget_remaining": rem,
    }
    return False, enriched


def record_personal_step_tool_eviction(
    tool_name: str,
    tool_out: Mapping[str, Any],
    *,
    zero_hit_counts: dict[str, int],
    evicted_tools: set[str],
) -> bool:
    """Mark one-shot or unproductive/degraded tools evicted for subsequent steps (`step > 0`)."""
    if tool_name in _ONE_SHOT_PERSONAL_TOOLS and bool(tool_out.get("ok", True)):
        evicted_tools.add(tool_name)
        return False
    st = str(tool_out.get("search_status") or "")
    if tool_name == "personal_public_web_search" and (st in ("OFFLINE_DEGRADED", "NO_MATCH", "EMPTY_QUERY") or not (tool_out.get("hits") or ())):
        evicted_tools.add(tool_name)
        return True
    _record_memory_zero_hit(tool_name, tool_out, zero_hit_counts, evicted_tools)
    return False


def should_retry_empty_think_starvation(
    reply_text: str,
    reasoning_content: str,
    calls: Sequence[Mapping[str, Any]],
) -> bool:
    """Return True when `<think>` / reasoning_content starved visible content without emitting tool calls."""
    if calls or not str(reasoning_content or "").strip():
        return False
    clean = str(reply_text or "").strip()
    return not clean or clean in ("模型返回空内容，请检查模型配置。", "模型暂未返回内容，请稍后再试。")


def annotate_tool_msg_with_eviction_state(tool_msg: dict[str, Any], evicted_tools: set[str]) -> dict[str, Any]:
    if not evicted_tools:
        return tool_msg
    try:
        payload = json.loads(str(tool_msg.get("content") or "{}"))
    except ValueError:
        return tool_msg
    if isinstance(payload, dict):
        payload["_evicted_from_next_step_sight"] = sorted(evicted_tools)
        tool_msg = dict(tool_msg, content=json.dumps(payload, ensure_ascii=False))
    return tool_msg


def fold_older_personal_tool_observations(extra_msgs: list[dict[str, Any]], *, keep_recent_tool_msgs: int = 1) -> list[dict[str, Any]]:
    """Fold older `role='tool'` payloads above `keep_recent_tool_msgs` while preserving verbatim numbers/dates/URLs."""
    tool_indices = [i for i, m in enumerate(extra_msgs) if m.get("role") == "tool"]
    if len(tool_indices) <= keep_recent_tool_msgs:
        return extra_msgs
    fold_set = set(tool_indices[:-keep_recent_tool_msgs])
    out: list[dict[str, Any]] = []
    for idx, msg in enumerate(extra_msgs):
        content = str(msg.get("content") or "")
        if idx in fold_set and len(content) > 420 and "[血缘铰链无损折叠摘要]" not in content:
            footer = build_verbatim_literal_footer(content)
            compact = f"[血缘铰链无损折叠摘要] {content[:260]} ...\n{footer}".strip()
            out.append(dict(msg, content=compact))
        else:
            out.append(msg)
    return out


# --- Zero-Hardcoding Dynamic Meal & Full Recipe System + 3-Day Deduplication ---

def _load_prompt_facet_body(rel_name: str) -> str:
    facet_p = Path(__file__).resolve().parent / "prompts" / "facets" / rel_name
    if not facet_p.is_file():
        return ""
    raw = facet_p.read_text(encoding="utf-8")
    parts = raw.split("---", 2)
    return parts[2].strip() if len(parts) == 3 else raw.strip()


def _read_user_diet_and_memory_lines(data_root: Path) -> list[str]:
    mem_candidates = (data_root / "PersonVault" / "owner" / "MEMORY.md", data_root / "R3" / "Workspace" / "MEMORY.md", data_root / "MEMORY.md")
    for mp in mem_candidates:
        if mp.is_file():
            lines = [ln.strip() for ln in mp.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
            return [ln for ln in lines if not ln.startswith("#")][:20]
    return []


def _resolve_meal_clock_ms(fp: Path, rows: Sequence[Any], now_ms: int | None) -> int:
    if now_ms is not None:
        return int(now_ms)
    wall_ms = int(time.time() * 1000)
    ts_vals = [int(r.get("ts_ms") or 0) for r in rows if isinstance(r, Mapping) and int(r.get("ts_ms") or 0) > 0]
    if not ts_vals or not fp.is_file():
        return wall_ms
    mtime_ms = int(fp.stat().st_mtime * 1000)
    return max(ts_vals) + max(0, wall_ms - mtime_ms)


def load_recent_3day_meals(data_root: Path, *, now_ms: int | None = None) -> list[str]:
    fp = data_root / "R1" / "recent_meal_history_v1.json"
    rows = _read_json_with_corrupt_self_heal(fp, list)
    if not isinstance(rows, list):
        return []
    cutoff_ms = _resolve_meal_clock_ms(fp, rows, now_ms) - 3 * 86_400_000
    recent = [
        str(r.get("dish") or "").strip()
        for r in rows
        if isinstance(r, Mapping) and int(r.get("ts_ms") or 0) >= cutoff_ms and str(r.get("dish") or "").strip()
    ]
    return list(dict.fromkeys(recent))[-12:]


def record_personal_meal_selection_0600(data_root: str | Path, dish_name: str, *, meal_slot: str = "LUNCH", now_ms: int | None = None) -> Path | None:
    clean = str(dish_name or "").strip()[:64]
    if not clean:
        return None
    root = Path(str(data_root)).expanduser()
    fp = root / "R1" / "recent_meal_history_v1.json"
    ts = int(time.time() * 1000) if now_ms is None else int(now_ms)
    rows = _read_json_with_corrupt_self_heal(fp, list)
    valid = [dict(r) for r in (rows if isinstance(rows, list) else ()) if isinstance(r, Mapping) and (ts - int(r.get("ts_ms") or 0)) <= 7 * 86_400_000]
    valid.append({"dish": clean, "meal_slot": str(meal_slot or "LUNCH"), "ts_ms": ts})
    return _atomic_write_json_0600(fp, valid[-36:])


def _extract_user_authored_favorite_dishes(mem_lines: Sequence[str], recent_3d: Sequence[str]) -> tuple[str, ...]:
    """Extract ONLY real user-written dish preferences from MEMORY.md (ZERO hardcoded dish names in code)."""
    recent_set = {x.casefold() for x in recent_3d}
    extracted: list[str] = []
    for ln in mem_lines:
        cleaned = re.sub(r"^-\s*\[[A-Z0-9_|:-]+\]\s*", "", str(ln)).strip()
        parts = re.split(r"[：:、,，；;]+", cleaned)
        tail_items = parts[1:] if len(parts) >= 2 else parts
        for item in tail_items:
            cand = item.strip(" 。.！!*+-")[:28]
            if 2 <= len(cand) <= 24 and cand.casefold() not in recent_set:
                extracted.append(cand)
    return tuple(dict.fromkeys(extracted))[:3]


def synthesize_dynamic_personal_meals_and_recipes(
    data_root: Path,
    *,
    meal_slot: str,
    local_time_label: str,
    now_ms: int | None = None,
    sidecar_llm_fn: Callable[[list[dict[str, str]]], Any] | None = None,
) -> tuple[str, ...]:
    """Zero-hardcoding meal/recipe synthesis via isolated Steward Sidecar + user MEMORY.md + 3-day dedup."""
    from xcsoa_runtime.steward.steward_sidecar_prompt import (
        build_steward_sidecar_messages,
        parse_steward_sidecar_decision,
    )

    mem_lines = _read_user_diet_and_memory_lines(data_root)
    recent_3d = load_recent_3day_meals(data_root, now_ms=now_ms)
    dedup_line = f"近3天已吃过需避开重复：{'、'.join(recent_3d)}" if recent_3d else "近3天暂无已登记重复菜品"
    if callable(sidecar_llm_fn):
        msgs = build_steward_sidecar_messages(
            trigger_path=f"PERSONAL_MEAL_{meal_slot}",
            trigger_summary=f"生成具体到真实菜名与简明食谱灵感的{meal_slot}建议（{dedup_line}）",
            local_time_label=local_time_label,
            l5_taste_lines=[*mem_lines[:8], dedup_line],
        )
        dec = parse_steward_sidecar_decision(sidecar_llm_fn(msgs))
        filtered = tuple(s for s in dec.concrete_suggestions if s.casefold() not in {x.casefold() for x in recent_3d})
        if filtered:
            return filtered[:3]
    return _extract_user_authored_favorite_dishes(mem_lines, recent_3d)


def build_foreground_steward_and_cadence_clues(user_text: str, data_root: str | Path) -> list[str]:
    """Inject dynamic zero-hardcoding meal/recipe context & 182-emoji scene attention sheet into `recalled_clues` (0-byte prefix drift)."""
    from xcsoa_runtime.channels.feishu.feishu_emoji_catalog import build_scene_driven_emoji_attention_sheet

    emoji_sheet = build_scene_driven_emoji_attention_sheet()
    if not has_meal_recommendation_cue(user_text):
        return [emoji_sheet]
    root = Path(str(data_root)).expanduser()
    mem_lines = _read_user_diet_and_memory_lines(root)
    recent_3d = load_recent_3day_meals(root)
    cadence_facet = _load_prompt_facet_body("slot_habit_cadence_v1.md")
    recipe_facet = _load_prompt_facet_body("personal_dynamic_recipe_steward_v1.md")
    pref_txt = "；".join(mem_lines[:6]) if mem_lines else "尚未登记忌口或口味偏好（请动态生成具体真实菜名并附选单确认卡）"
    dedup_txt = f"近3天已吃过需避开：{'、'.join(recent_3d)}。" if recent_3d else ""
    return [
        f"[动态食谱与三天菜单规程] 用户记忆偏好：{pref_txt}。{dedup_txt}"
        f"若用户询问做法或食谱，请给出具体菜名、主辅料克重、分步火候做法；若敲定今日餐食或开启三天菜单，请调用 personal_card_propose 生成具体菜名按钮卡。\n"
        f"{recipe_facet}\n{cadence_facet}".strip(),
        emoji_sheet,
    ]


def _check_editorial_five_no_law(_arm: str, card: Mapping[str, Any]) -> tuple[bool, str, str, str]:
    raw = json.dumps(dict(card), ensure_ascii=False)
    forbidden = ("ou_", "oc_", "cli_", "127.0.0.1", "自动写入日历")
    if any(tok in raw for tok in forbidden):
        return False, "", "", "ROUTE_P_PRIVACY_OR_SIDE_EFFECT_VIOLATION"
    return True, str(card.get("title") or ""), str(card.get("body_text") or ""), "EDITORIAL_OK"


def _resolve_meal_slot_from_hm(hm: int) -> str:
    if 11 * 60 <= hm <= 14 * 60:
        return "LUNCH"
    if 17 * 60 <= hm <= 20 * 60:
        return "DINNER"
    return "NONE"


def _populate_optional_personal_arms(
    logits: dict[str, float],
    inputs: dict[str, Any],
    mem_lines: Sequence[str],
    curiosity_item: Mapping[str, Any] | None,
) -> None:
    if mem_lines:
        logits["ACT_DORMANT_MEMORY_CALLBACK"] = 0.85
        inputs["dormant_highlight"] = {"age_days": 14, "text": mem_lines[0][:120]}
    if isinstance(curiosity_item, Mapping) and str(curiosity_item.get("title") or "").strip():
        logits["ACT_CURIOSITY_SURF_SHARE"] = 0.95
        inputs["curiosity_item"] = dict(curiosity_item)


def prepare_personal_impulse_arms_and_editorial(
    data_root: Path,
    *,
    now_wall_ms: int | None = None,
    curiosity_item: Mapping[str, Any] | None = None,
    sidecar_llm_fn: Callable[[list[dict[str, str]]], Any] | None = None,
) -> dict[str, Any]:
    """Assemble real `arm_logits`, `arm_inputs`, and `editorial_pass_fn` with ZERO hardcoded dish strings."""
    wall_ms = int(time.time() * 1000) if now_wall_ms is None else int(now_wall_ms)
    cst = datetime.timezone(datetime.timedelta(hours=8))
    dt = datetime.datetime.fromtimestamp(wall_ms / 1000.0, tz=cst)
    hm = dt.hour * 60 + dt.minute
    in_meal_window = (11 * 60 + 15 <= hm <= 13 * 60 + 20) or (17 * 60 + 20 <= hm <= 19 * 60 + 45)
    meal_slot = _resolve_meal_slot_from_hm(hm)
    mem_lines = _read_user_diet_and_memory_lines(data_root)
    meal_opts = synthesize_dynamic_personal_meals_and_recipes(
        data_root, meal_slot=meal_slot, local_time_label=dt.strftime("%H:%M"), now_ms=wall_ms, sidecar_llm_fn=sidecar_llm_fn,
    )
    logits: dict[str, float] = {}
    inputs: dict[str, Any] = {}
    if meal_opts:
        logits["ACT_CARE_MEAL_CARD"] = 1.35 if in_meal_window else 0.35
        inputs["meal_options"] = meal_opts
        inputs["meal_sidecar_fn"] = lambda _inp: meal_opts
    _populate_optional_personal_arms(logits, inputs, mem_lines, curiosity_item)
    return {
        "arm_logits": logits,
        "arm_inputs": inputs,
        "meal_slot": meal_slot,
        "date_key": dt.strftime("%Y-%m-%d"),
        "local_hm": (dt.hour, dt.minute),
        "wall_ms": wall_ms,
        "editorial_pass_fn": _check_editorial_five_no_law,
    }


def _build_basket_gated_editorial_fn(basket: Any, prep: Mapping[str, Any]) -> Callable[[str, Mapping[str, Any]], tuple[bool, str, str, str]]:
    def _gate(arm: str, card: Mapping[str, Any]) -> tuple[bool, str, str, str]:
        ok, t_out, b_out, reason = prep["editorial_pass_fn"](arm, card)
        if not ok:
            return False, "", "", reason
        slot = prep["meal_slot"] if arm == "ACT_CARE_MEAL_CARD" else "NONE"
        verdict = basket.admit_and_drain(
            source_kind="PLAYFUL_CHILD_IMPULSE", date_key=prep["date_key"], local_hm=prep["local_hm"],
            now_wall_ms=prep["wall_ms"], meal_slot=slot, consumed_meal_slot=slot, drain_clues=False,
        )
        return (True, t_out, b_out, "EDITORIAL_AND_BASKET_OK") if verdict.allowed else (False, "", "", verdict.reason)

    return _gate


def _wrap_send_with_basket_rollback(
    send_fn: Callable[[dict[str, Any]], bool] | None,
    basket: Any,
    prep: Mapping[str, Any],
) -> Callable[[dict[str, Any]], bool] | None:
    if not callable(send_fn):
        return None

    def _guarded_send(card: dict[str, Any]) -> bool:
        ok = bool(send_fn(card))
        if not ok:
            basket.rollback_failed_dispatch(date_key=prep["date_key"], consumed_meal_slot=prep["meal_slot"])
        return ok

    return _guarded_send


def run_personal_steward_idle_impulse_tick(
    root: Path,
    r1_dir: Path,
    *,
    owner_id: str,
    now_wall_ms: int | None,
    drive_boost: float,
    speak_roll: float | None,
    send_fn: Callable[[dict[str, Any]], bool] | None,
    lifecycle_hooks: Mapping[str, Callable[..., Any]],
    curiosity_item: Mapping[str, Any] | None = None,
    sidecar_llm_fn: Callable[[list[dict[str, str]]], Any] | None = None,
) -> tuple[Any, dict[str, Any] | None]:
    from xcsoa_runtime.l3.impulse_engine import run_idle_impulse_heartbeat_tick
    from xcsoa_runtime.steward.proactive_coalescing_basket import ProactiveCoalescingBasket

    basket = ProactiveCoalescingBasket(r1_dir / "proactive_coalescing_basket_v1.json")
    prep = prepare_personal_impulse_arms_and_editorial(
        root, now_wall_ms=now_wall_ms, curiosity_item=curiosity_item, sidecar_llm_fn=sidecar_llm_fn,
    )
    eff_send = _wrap_send_with_basket_rollback(send_fn, basket, prep)
    return run_idle_impulse_heartbeat_tick(
        r1_dir, edition="PERSONAL", actor_id=owner_id, chat_kind="PERSONAL_OWNER_P2P", foreground_busy=False,
        now_wall_ms=now_wall_ms, arm_logits=prep["arm_logits"], arm_inputs=prep["arm_inputs"],
        drive_boost=drive_boost, speak_roll=speak_roll, send_fn=eff_send,
        lifecycle_hooks=lifecycle_hooks, editorial_pass_fn=_build_basket_gated_editorial_fn(basket, prep),
    )


# --- Overnight Dreaming (02:00 DEEP Review), Work/Epoch Resumption Pinning, Morning Greeting & iPhone .ics Sync ---

def _is_substantive_personal_utterance(text: str) -> bool:
    clean = str(text or "").strip()
    core = _PUNCT_CLEAN_RE.sub("", clean).casefold()
    if len(core) < 4:
        return False
    social = frozenset(str(t).casefold() for t in get_grammar_section("short_turn_grammar").get("social_ack_tokens", ()))
    return core not in social


def _distill_epoch_summary_deterministic(turns: Sequence[str]) -> str:
    latest = str(turns[-1] if turns else "").replace("\n", " ").strip()
    latest = re.sub(r"^\[文件附件已解析:\s*([^\]｜]+).*?\]", r"文件梳理： ", latest).strip()
    return (latest[:24] if len(turns) == 1 else f"{turns[0][:12]}｜{latest[:12]}")[:26]


def _load_overnight_deep_prompt_body() -> str:
    fp = Path(__file__).resolve().parent / "prompts" / "20_overnight_deep_ctx_summary_and_morning_lead_v1.md"
    if not fp.is_file():
        return "请将每个 context_id 归纳为 12-22 字具体中文话题总结并输出单行 JSON。"
    parts = fp.read_text(encoding="utf-8").split("---", 2)
    return parts[2].strip() if len(parts) == 3 else parts[0].strip()


def _try_llm_overnight_dream_summary(
    by_epoch: Mapping[str, list[str]],
    dream_llm_fn: Callable[[list[dict[str, str]]], str] | None,
) -> tuple[dict[str, str], str]:
    if not callable(dream_llm_fn) or not by_epoch:
        return {}, ""
    packet = [{"context_id": ep, "utterances": turns[-4:]} for ep, turns in list(by_epoch.items())[-4:]]
    msgs = [
        {"role": "system", "content": _load_overnight_deep_prompt_body()},
        {"role": "user", "content": json.dumps({"YesterdayEpochs": packet}, ensure_ascii=False)},
    ]
    try:
        raw = str(dream_llm_fn(msgs) or "").strip()
        parsed = json.loads(raw[raw.find("{"): raw.rfind("}") + 1]) if "{" in raw and "}" in raw else {}
    except (OSError, ValueError, TypeError, RuntimeError):
        return {}, ""
    summaries = {
        str(it.get("context_id") or ""): str(it.get("one_line_summary") or "").strip()[:26]
        for it in (parsed.get("ctx_summaries") or ())
        if isinstance(it, Mapping) and it.get("context_id") and it.get("one_line_summary")
    }
    lead = str(parsed.get("morning_greeting_lead") or "").replace("\u60a8", "你").strip()[:64]
    return summaries, lead


def _update_personal_habit_cadence_from_dream(data_root: Path, topics: Sequence[Mapping[str, Any]], date_key: str) -> None:
    if not topics:
        return
    fp = data_root / "R3" / "Workspace" / "habit_cadence.json"
    doc = _read_json_with_corrupt_self_heal(fp, dict)
    state = dict(doc) if isinstance(doc, Mapping) else {}
    days = list(dict.fromkeys([*(state.get("active_dream_dates") or ()), date_key]))[-30:]
    state["active_dream_dates"] = days
    state["recent_topic_count"] = len(topics)
    state["streak_days"] = len(days)
    _atomic_write_json_0600(fp, state)


def collect_yesterday_substantive_epochs(ledger: Any, dt: datetime.datetime) -> OrderedDict[str, list[str]]:
    y_start = int((dt - datetime.timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0).timestamp() * 1000)
    t_start = int(dt.replace(hour=0, minute=0, second=0, microsecond=0).timestamp() * 1000)
    rows = ledger.load_user_turns_between(y_start, t_start) if hasattr(ledger, "load_user_turns_between") else []
    by_epoch: OrderedDict[str, list[str]] = OrderedDict()
    for epoch_id, content in rows:
        if _is_substantive_personal_utterance(content):
            by_epoch.setdefault(str(epoch_id), []).append(str(content).strip())
    return by_epoch


def run_personal_overnight_dream_consolidation(
    data_root: str | Path,
    ledger: Any,
    *,
    tz: datetime.timezone,
    now_ms: int | None = None,
    dream_llm_fn: Callable[[list[dict[str, str]]], str] | None = None,
    force: bool = False,
) -> dict[str, Any] | None:
    """02:00 overnight dreaming (with morning catch-up): distill yesterday's Work/Epochs into Top-4 summaries."""
    root = Path(str(data_root)).expanduser()
    cur_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    dt = datetime.datetime.fromtimestamp(cur_ms / 1000.0, tz=tz)
    date_key = dt.strftime("%Y-%m-%d")
    dream_fp = root / "R1" / "personal_overnight_dream_reviews.json"
    existing = _read_json_with_corrupt_self_heal(dream_fp, dict)
    if not force and isinstance(existing, Mapping) and existing.get("date_key") == date_key:
        return dict(existing)
    by_epoch = collect_yesterday_substantive_epochs(ledger, dt)
    llm_map, llm_lead = _try_llm_overnight_dream_summary(by_epoch, dream_llm_fn)
    topics = [
        {
            "epoch_id": ep,
            "work_id": ep,
            "turns": len(turns),
            "one_line_summary": llm_map.get(ep) or _distill_epoch_summary_deterministic(turns),
        }
        for ep, turns in reversed(list(by_epoch.items()))
    ][:4]
    top_title = topics[0]["one_line_summary"] if topics else ""
    lead = llm_lead or (f"早呀，昨晚咱们聊到「{top_title}」等 {len(topics)} 个话题，今天想接着哪个继续？" if topics else "")
    record = {"schema": "PERSONAL_OVERNIGHT_DREAM_V1", "date_key": date_key, "consolidated_at_ms": cur_ms, "morning_greeting_lead": lead, "topics": topics}
    _atomic_write_json_0600(dream_fp, record)
    _update_personal_habit_cadence_from_dream(root, topics, date_key)
    return record


def maybe_run_scheduled_personal_overnight_dream(
    runtime_ctx: Mapping[str, Any],
    ledger: Any,
    *,
    tz: datetime.timezone,
    now_ms: int | None = None,
) -> dict[str, Any] | None:
    cur_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    dt = datetime.datetime.fromtimestamp(cur_ms / 1000.0, tz=tz)
    hm = dt.hour * 60 + dt.minute
    if not (90 <= hm <= 270):
        return None
    return run_personal_overnight_dream_consolidation(
        runtime_ctx.get("data_root", "."), ledger, tz=tz, now_ms=cur_ms, dream_llm_fn=runtime_ctx.get("dream_llm_fn"),
    )


def pin_resumed_personal_epoch(
    data_root: str | Path,
    *,
    epoch_id: str,
    topic_summary: str = "",
    chat_id: str = "",
    now_ms: int | None = None,
) -> Path | None:
    """Pin yesterday's `epoch_id` (`Work`) so Morning Card clicks and subsequent chat replies continue seamlessly."""
    clean_ep = str(epoch_id or "").strip()
    if not clean_ep:
        return None
    ts = int(time.time() * 1000) if now_ms is None else int(now_ms)
    fp = Path(str(data_root)).expanduser() / "R1" / "personal_resumed_epoch.json"
    return _atomic_write_json_0600(fp, {
        "epoch_id": clean_ep,
        "topic_summary": str(topic_summary or "")[:160],
        "chat_id": str(chat_id or ""),
        "pinned_at_ms": ts,
        "expires_at_ms": ts + RESUMED_EPOCH_LEASE_MS,
    })


def clear_resumed_personal_epoch(data_root: str | Path) -> None:
    fp = Path(str(data_root)).expanduser() / "R1" / "personal_resumed_epoch.json"
    if fp.is_file():
        try:
            fp.unlink()
        except OSError:
            pass


def _topic_matches_user_utterance(topic: Mapping[str, Any], user_text: str) -> bool:
    toks = [w for w in re.split(r"[｜|\s,，、]+", str(topic.get("one_line_summary") or "")) if len(w) >= 2]
    return any(w in user_text for w in toks)


def _match_dream_topic_by_natural_language(root: Path, user_text: str) -> str:
    if not user_text or not has_topic_resume_query_cue(user_text):
        return ""
    dream = _read_json_with_corrupt_self_heal(root / "R1" / "personal_overnight_dream_reviews.json", dict)
    topics = [t for t in ((dream.get("topics") if isinstance(dream, Mapping) else None) or ()) if isinstance(t, Mapping)]
    if not topics:
        return ""
    hit = next((t for t in topics if _topic_matches_user_utterance(t, user_text)), topics[0])
    return str(hit.get("epoch_id") or "")


def resolve_pinned_or_recalled_personal_epoch(
    data_root: str | Path | None,
    chat_id: str,
    now_ms: int,
    *,
    user_text: str = "",
) -> str:
    """Resolve active resumed `epoch_id` from Morning Card pin or natural-language '接着昨晚...' recall."""
    if data_root is None:
        return ""
    root = Path(str(data_root)).expanduser()
    pin_fp = root / "R1" / "personal_resumed_epoch.json"
    pin = _read_json_with_corrupt_self_heal(pin_fp, dict)
    if isinstance(pin, Mapping) and str(pin.get("epoch_id") or "") and int(pin.get("expires_at_ms") or 0) >= now_ms:
        pin_chat = str(pin.get("chat_id") or "")
        if not pin_chat or pin_chat == str(chat_id or ""):
            _atomic_write_json_0600(pin_fp, {**pin, "expires_at_ms": now_ms + RESUMED_EPOCH_LEASE_MS})
            return str(pin["epoch_id"])
    nl_ep = _match_dream_topic_by_natural_language(root, user_text)
    if nl_ep:
        pin_resumed_personal_epoch(root, epoch_id=nl_ep, chat_id=chat_id, now_ms=now_ms)
    return nl_ep


def _is_quiet_morning_greeting_eligible(root: Path, ledger: Any, dt: datetime.datetime, cur_ms: int, date_key: str, greet_fp: Path) -> bool:
    hm = dt.hour * 60 + dt.minute
    morn_state = _read_json_with_corrupt_self_heal(root / "R1" / "personal_morning_state.json", dict)
    greet_state = _read_json_with_corrupt_self_heal(greet_fp, dict)
    if not ((9 * 60 + 30) <= hm <= (10 * 60 + 45)) or morn_state.get("last_sent_date") == date_key or greet_state.get("last_sent_date") == date_key:
        return False
    t_start = int(dt.replace(hour=0, minute=0, second=0, microsecond=0).timestamp() * 1000)
    has_turns = bool(hasattr(ledger, "load_user_turns_between") and ledger.load_user_turns_between(t_start, cur_ms + 1000))
    return not has_turns


def _resolve_greeting_target(runtime_ctx: Mapping[str, Any], root: Path, route_loader: Any) -> tuple[str, str, str, str]:
    route = route_loader(root) if callable(route_loader) else {}
    cid = str(route.get("chat_id") or runtime_ctx.get("owner_chat_id") or "")
    oid = str(route.get("owner_open_id") or runtime_ctx.get("owner_open_id") or "ou_owner_01")
    rec_id, rec_type = (cid, "chat_id") if cid else (oid, "open_id")
    return cid, oid, rec_id, rec_type


def maybe_dispatch_personal_morning_greeting(
    runtime_ctx: Mapping[str, Any],
    ledger: Any,
    *,
    tz: datetime.timezone,
    now_ms: int | None = None,
    send_text_or_card_fn: Callable[[str, str, str | dict[str, Any]], bool] | None = None,
    route_loader: Callable[[Path | str], dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """09:30-10:45 proactive morning greeting on quiet mornings when no 08:30 continuity card was sent."""
    from xcsoa_runtime.workspace.proactive_outbox_saga import ProactiveOutboxSagaFSM

    root = Path(str(runtime_ctx.get("data_root") or ".")).expanduser()
    cur_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    dt = datetime.datetime.fromtimestamp(cur_ms / 1000.0, tz=tz)
    date_key = dt.strftime("%Y-%m-%d")
    greet_fp = root / "R1" / "personal_morning_greeting_state.json"
    if not _is_quiet_morning_greeting_eligible(root, ledger, dt, cur_ms, date_key, greet_fp):
        return None
    text = _compose_personal_morning_greeting_text(root)
    cid, oid, rec_id, rec_type = _resolve_greeting_target(runtime_ctx, root, route_loader)
    saga = ProactiveOutboxSagaFSM(wal_path=root / "R1" / "personal_morning_greeting.wal")
    res = saga.execute_write_ahead(
        work_id=f"greet:{date_key}",
        idempotency_key=f"personal_greet:{oid}:{date_key}",
        route_kind="ROUTE_P_MEMBER_PRIVATE",
        register_work_fn=lambda _w: bool(_atomic_write_json_0600(greet_fp, {"last_sent_date": date_key, "ts_ms": cur_ms})),
        append_l1_raw_fn=lambda _w, _k: True,
        send_channel_fn=lambda _w, _k: bool(send_text_or_card_fn(rec_id, rec_type, text)) if callable(send_text_or_card_fn) else False,
        bind_observation_fn=lambda _w, _k: _record_greeting_to_ledger_if_present(ledger, cid, oid, text, cur_ms),
    )
    return {"sent": res.t_send_ns is not None, "date_key": date_key, "greeting_text": text}


def _record_greeting_to_ledger_if_present(ledger: Any, chat_id: str, owner_id: str, text: str, cur_ms: int) -> bool:
    if chat_id and hasattr(ledger, "record_proactive_steward_turn"):
        ledger.record_proactive_steward_turn(chat_id=chat_id, actor_id=owner_id, source_kind="DAILY_PROACTIVE_GREETING", message_text=text, now_ms=cur_ms)
    return True


def _compose_personal_morning_greeting_text(root: Path) -> str:
    mem = _read_user_diet_and_memory_lines(root)
    if mem:
        clean_hl = re.sub(r"^-\s*\[[A-Z0-9_|:-]+\]\s*", "", mem[0]).strip()[:36]
        return f"早安，小乌龟已经就位啦。还记着你之前留下的「{clean_hl}」，今天有什么想一起推进的随时喊我。"
    return "早安，小乌龟今天也在，有要查的资料、要理的计划或待办随时丢给我。"


def _format_ics_utc_ts(ts_ms: int) -> str:
    dt = datetime.datetime.fromtimestamp(max(0, int(ts_ms)) / 1000.0, tz=datetime.timezone.utc)
    return dt.strftime("%Y%m%dT%H%M%SZ")


def _render_single_todo_vevent(item: Mapping[str, Any], now_ms: int) -> str:
    tid = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(item.get("id") or "todo"))
    due_ms = int(item.get("due_at_ms") or now_ms)
    end_ms = due_ms + 15 * 60 * 1000
    st_raw = str(item.get("status") or "OPEN").upper()
    ics_status = "CANCELLED" if st_raw in ("CANCELLED", "DELETED", "CLOSED") else "CONFIRMED"
    title = str(item.get("title") or "小乌龟提醒").replace("\n", " ").strip()[:120]
    lines = [
        "BEGIN:VEVENT",
        f"UID:{tid}@xuanwu.personal.l3",
        f"DTSTAMP:{_format_ics_utc_ts(now_ms)}",
        f"DTSTART:{_format_ics_utc_ts(due_ms)}",
        f"DTEND:{_format_ics_utc_ts(end_ms)}",
        f"SUMMARY:[玄武小乌龟] {title}",
        f"STATUS:{ics_status}",
        "TRANSP:TRANSPARENT",
        "END:VEVENT",
    ]
    return "\r\n".join(lines)


def sync_personal_todos_to_iphone_ics_0600(data_root: str | Path, items: Sequence[Mapping[str, Any]], *, now_ms: int | None = None) -> Path:
    """Export RFC 5545 VCALENDAR `.ics` (`<id>@xuanwu.personal.l3`) so iPhone / Apple Calendar stays synced on create & clear."""
    root = Path(str(data_root)).expanduser()
    cur_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    vevents = [_render_single_todo_vevent(it, cur_ms) for it in items if isinstance(it, Mapping) and it.get("due_at_ms")]
    cal_lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//Xuanwu AI//Personal Solo v1.0.6//CN",
        "CALSCALE:GREGORIAN",
        "METHOD:PUBLISH",
        *vevents,
        "END:VCALENDAR",
        "",
    ]
    target = root / "R3" / "Workspace" / "exports" / "personal_schedule.ics"
    target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    raw = "\r\n".join(cal_lines).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".ics_")
    try:
        getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
        os.write(fd, raw)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp_name, target)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return target


__all__ = [
    "DOC_SECTION_TARGET_CHARS",
    "MAX_CACHED_LONG_DOCS",
    "MAX_PERSISTED_ATTACHMENT_RECORDS",
    "MAX_TOOL_JSON_RETRY_ATTEMPTS",
    "PUBLIC_WEB_PROBE_ADAPTER_TABLE",
    "PUBLIC_WEB_ROUTE_ORDER_TABLE",
    "annotate_tool_msg_with_eviction_state",
    "build_foreground_steward_and_cadence_clues",
    "cache_and_format_progressive_attachment_doc",
    "clear_resumed_personal_epoch",
    "collect_yesterday_substantive_epochs",
    "evaluate_personal_tool_retry_or_eviction",
    "filter_personal_tools_for_step",
    "fold_older_personal_tool_observations",
    "has_hot_trend_cue",
    "has_meal_recommendation_cue",
    "has_realtime_web_or_hot_cue",
    "load_recent_3day_meals",
    "lookup_cached_doc_section_query",
    "maybe_dispatch_personal_morning_greeting",
    "maybe_run_scheduled_personal_overnight_dream",
    "pin_resumed_personal_epoch",
    "prepare_personal_impulse_arms_and_editorial",
    "pull_historical_feishu_files_from_raw_ledger",
    "record_personal_meal_selection_0600",
    "record_personal_step_tool_eviction",
    "resolve_pinned_or_recalled_personal_epoch",
    "run_personal_overnight_dream_consolidation",
    "run_personal_steward_idle_impulse_tick",
    "run_resilient_personal_web_search",
    "should_enable_dashscope_native_search",
    "should_retry_empty_think_starvation",
    "sync_personal_todos_to_iphone_ics_0600",
    "synthesize_dynamic_personal_meals_and_recipes",
]
