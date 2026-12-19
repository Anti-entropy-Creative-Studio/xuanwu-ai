"""WO-05: Six standardized zero-auth public commons knowledge adapters and First-Best orchestrator.

All outbound requests pass exclusively through HumanCadenceGovernor + SafeWebFetcher + 4-layer sanitizer.
Six public commons bases (OD-WEB-01):
1. WikimediaArchAdapter (zh/en Wikipedia, Wikidata, ArchWiki)
2. ArxivAdapter (export.arxiv.org Atom API + arxiv.org/html + isolated subprocess PDF fallback)
3. OpenAlexAdapter (api.openalex.org/works + inverted-index abstract reconstruction)
4. EngineeringQAAndHNAdapter (api.stackexchange.com gzip JSON + hn.algolia.com)
5. PackageRegistryAdapter (PyPI, npm, crates.io, proxy.golang.org)
6. OfficialDocsAndRFCAdapter (IETF RFC, MDN JSON API, Python/Rust/GitHub raw docs, /llms.txt + DualKernel SPA)
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import re
from typing import Any
from urllib.parse import quote, urlparse
import xml.etree.ElementTree as ET
import zlib

from .allowlist_policy import OutboundQueryScrubber
from .dual_kernel_client import DualKernelSandboxClient
from .safe_fetcher import FetchOutcome, MAX_TEXT_BYTES, ResponseSizeLimitError, SafeWebFetcher
from .sanitizer_envelope import (
    SanitizedEvidenceResult,
    sanitize_html_and_envelope,
    sanitize_plain_text_and_envelope,
)


@dataclass(frozen=True)
class PublicWebEvidenceItem:
    evidence_id: str  # WEB1, WEB2, WEB3...
    source_base: str  # wikimedia | arxiv | openalex | engineering_qa | package_registry | official_docs
    title: str
    canonical_url: str
    domain: str
    fetched_at: str
    published_at: str
    raw_sha256: str
    clean_sha256: str
    clean_text: str
    enveloped_text: str
    render_engine: str = "static_http"
    from_cache: bool = False
    audit_flags: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AdapterQueryOutcome:
    source_base: str
    status: str  # FOUND | NO_MATCH | SOURCE_UNREACHABLE_SKIPPED | CADENCE_BUDGET_EXHAUSTED | ERROR
    items: tuple[PublicWebEvidenceItem, ...] = ()
    skipped_hosts: tuple[str, ...] = ()
    requests_used: int = 0
    detail: str = ""


def reconstruct_openalex_abstract(inverted_index: dict[str, list[int]] | None) -> str:
    """Reconstruct readable abstract prose from OpenAlex abstract_inverted_index."""
    if not isinstance(inverted_index, dict) or not inverted_index:
        return ""
    pos_map: dict[int, str] = {}
    max_pos = -1
    for word, positions in inverted_index.items():
        if not isinstance(word, str) or not isinstance(positions, list):
            continue
        for pos in positions:
            if isinstance(pos, int) and pos >= 0:
                pos_map[pos] = word
                if pos > max_pos:
                    max_pos = pos
    if max_pos < 0:
        return ""
    tokens = [pos_map[i] for i in range(max_pos + 1) if i in pos_map]
    return " ".join(tokens).strip()


def decode_json_payload(raw_bytes: bytes, *, max_decompressed_bytes: int = MAX_TEXT_BYTES) -> Any:
    """Decode JSON bytes with strict 2MB streaming gzip limit blocking second-stage gzip bombs (SEC-04)."""
    data = raw_bytes
    if len(data) >= 2 and data[0] == 0x1F and data[1] == 0x8B:
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = decompressor.decompress(data, max_decompressed_bytes + 1)
        if len(out) > max_decompressed_bytes or decompressor.unconsumed_tail:
            raise ResponseSizeLimitError("SECOND_STAGE_GZIP_BOMB_BLOCKED")
        tail = decompressor.flush(max_decompressed_bytes - len(out) + 1)
        if len(out) + len(tail) > max_decompressed_bytes:
            raise ResponseSizeLimitError("SECOND_STAGE_GZIP_BOMB_BLOCKED")
        data = out + tail
    return json.loads(data.decode("utf-8", errors="replace"))


def _make_item(
    *,
    evidence_id: str,
    source_base: str,
    title: str,
    canonical_url: str,
    domain: str,
    fetched_at: str,
    published_at: str,
    raw_sha256: str,
    sanitized: SanitizedEvidenceResult,
    render_engine: str = "static_http",
    from_cache: bool = False,
    metadata: dict[str, Any] | None = None,
) -> PublicWebEvidenceItem:
    return PublicWebEvidenceItem(
        evidence_id=evidence_id,
        source_base=source_base,
        title=title[:240],
        canonical_url=canonical_url,
        domain=domain,
        fetched_at=fetched_at,
        published_at=published_at,
        raw_sha256=raw_sha256,
        clean_sha256=sanitized.clean_sha256,
        clean_text=sanitized.clean_text,
        enveloped_text=sanitized.enveloped_text,
        render_engine=render_engine,
        from_cache=from_cache,
        audit_flags=sanitized.audit_flags,
        metadata=dict(metadata or {}),
    )


class WikimediaArchAdapter:
    """Base 1: Wikipedia (zh/en) Action/REST API & ArchWiki API with 1.5s fast skip."""

    source_base = "wikimedia"

    def __init__(self, fetcher: SafeWebFetcher):
        self.fetcher = fetcher

    def search(self, query: str, *, work_id: str = "", prefer_zh: bool | None = None) -> AdapterQueryOutcome:
        is_cjk = bool(re.search(r"[\u4e00-\u9fff]", query)) if prefer_zh is None else prefer_zh
        host = "zh.wikipedia.org" if is_cjk else "en.wikipedia.org"
        if re.search(r"\b(?:archlinux|arch\s*wiki|systemd|pacman|makepkg)\b", query, re.IGNORECASE):
            return self._search_archwiki(query, work_id=work_id)

        url = (
            f"https://{host}/w/api.php?action=query&list=search&srsearch={quote(query)}"
            f"&format=json&utf8=1&srlimit=3"
        )
        res = self.fetcher.fetch(url, headers={"Accept": "application/json"}, work_id=work_id)
        if res.status == "SOURCE_UNREACHABLE_SKIPPED":
            return AdapterQueryOutcome(
                source_base=self.source_base,
                status="SOURCE_UNREACHABLE_SKIPPED",
                skipped_hosts=(host,),
                requests_used=0 if res.from_cache else 1,
                detail=res.error_detail,
            )
        if res.status == "CADENCE_BUDGET_EXHAUSTED":
            return AdapterQueryOutcome(self.source_base, "CADENCE_BUDGET_EXHAUSTED", detail=res.error_detail)
        if res.status != "OK":
            return AdapterQueryOutcome(self.source_base, "ERROR", requests_used=1, detail=res.error_detail)

        try:
            payload = decode_json_payload(res.body)
        except Exception as exc:
            return AdapterQueryOutcome(self.source_base, "ERROR", requests_used=1, detail=str(exc))

        hits = (payload.get("query") or {}).get("search") or []
        if not hits:
            return AdapterQueryOutcome(self.source_base, "NO_MATCH", requests_used=0 if res.from_cache else 1)

        blocks: list[str] = []
        top_title = str(hits[0].get("title") or query)
        for h in hits[:3]:
            t = str(h.get("title") or "")
            snip = re.sub(r"<[^>]+>", "", str(h.get("snippet") or ""))
            ts = str(h.get("timestamp") or "")
            blocks.append(f"### {t}\nUpdated: {ts}\n{snip}")

        san = sanitize_plain_text_and_envelope("\n\n".join(blocks), evidence_id="WEB1", domain=host)
        canon = f"https://{host}/wiki/{quote(top_title.replace(' ', '_'))}"
        item = _make_item(
            evidence_id="WEB1",
            source_base=self.source_base,
            title=f"Wikipedia: {top_title}",
            canonical_url=canon,
            domain=host,
            fetched_at=res.fetched_at,
            published_at=str(hits[0].get("timestamp") or "")[:10],
            raw_sha256=res.raw_sha256,
            sanitized=san,
            from_cache=res.from_cache,
            metadata={"hit_count": len(hits)},
        )
        return AdapterQueryOutcome(
            source_base=self.source_base,
            status="FOUND",
            items=(item,),
            requests_used=0 if res.from_cache else 1,
        )

    def _search_archwiki(self, query: str, *, work_id: str = "") -> AdapterQueryOutcome:
        host = "wiki.archlinux.org"
        url = f"https://{host}/api.php?action=opensearch&search={quote(query)}&limit=3&format=json"
        res = self.fetcher.fetch(url, headers={"Accept": "application/json"}, work_id=work_id)
        if res.status == "SOURCE_UNREACHABLE_SKIPPED":
            return AdapterQueryOutcome(self.source_base, "SOURCE_UNREACHABLE_SKIPPED", skipped_hosts=(host,), requests_used=1)
        if res.status != "OK":
            return AdapterQueryOutcome(self.source_base, "ERROR", requests_used=1, detail=res.error_detail)
        try:
            data = decode_json_payload(res.body)
        except Exception as exc:
            return AdapterQueryOutcome(self.source_base, "ERROR", requests_used=1, detail=str(exc))
        titles = data[1] if isinstance(data, list) and len(data) >= 4 else []
        urls = data[3] if isinstance(data, list) and len(data) >= 4 else []
        if not titles:
            return AdapterQueryOutcome(self.source_base, "NO_MATCH", requests_used=0 if res.from_cache else 1)
        lines = [f"- {t}: {u}" for t, u in zip(titles, urls)]
        san = sanitize_plain_text_and_envelope("\n".join(lines), evidence_id="WEB1", domain=host)
        item = _make_item(
            evidence_id="WEB1",
            source_base=self.source_base,
            title=f"ArchWiki: {titles[0]}",
            canonical_url=str(urls[0]),
            domain=host,
            fetched_at=res.fetched_at,
            published_at="",
            raw_sha256=res.raw_sha256,
            sanitized=san,
            from_cache=res.from_cache,
        )
        return AdapterQueryOutcome(self.source_base, "FOUND", items=(item,), requests_used=0 if res.from_cache else 1)


class ArxivAdapter:
    """Base 2: arXiv Atom API + arxiv.org/html + isolated subprocess PDF fallback."""

    source_base = "arxiv"
    _NS = {"atom": "http://www.w3.org/2005/Atom"}

    def __init__(self, fetcher: SafeWebFetcher):
        self.fetcher = fetcher

    def parse_atom_entries(self, xml_bytes: bytes) -> list[dict[str, Any]]:
        # SEC-04: Pre-scan head 64KB (normalizing UTF-16/UTF-8) to block Billion Laughs / XXE DTD bombs.
        head_raw = xml_bytes[:65536]
        if head_raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            head_text = head_raw.decode("utf-16", errors="ignore")
        else:
            head_text = head_raw.decode("utf-8", errors="ignore")
        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", head_text, re.IGNORECASE):
            raise ValueError("XML_DTD_OR_ENTITY_EXPANSION_FORBIDDEN")
        root = ET.fromstring(xml_bytes)
        entries: list[dict[str, Any]] = []
        for entry in root.findall("atom:entry", self._NS):
            raw_id = (entry.findtext("atom:id", default="", namespaces=self._NS) or "").strip()
            title = re.sub(r"\s+", " ", (entry.findtext("atom:title", default="", namespaces=self._NS) or "")).strip()
            summary = re.sub(r"\s+", " ", (entry.findtext("atom:summary", default="", namespaces=self._NS) or "")).strip()
            published = (entry.findtext("atom:published", default="", namespaces=self._NS) or "").strip()[:10]
            authors = [
                (a.findtext("atom:name", default="", namespaces=self._NS) or "").strip()
                for a in entry.findall("atom:author", self._NS)
            ]
            arxiv_id = raw_id.rsplit("/abs/", 1)[-1] if "/abs/" in raw_id else raw_id
            entries.append(
                {
                    "arxiv_id": arxiv_id,
                    "url": raw_id or f"https://arxiv.org/abs/{arxiv_id}",
                    "title": title,
                    "summary": summary,
                    "published": published,
                    "authors": [a for a in authors if a][:6],
                }
            )
        return entries

    def search(self, query: str, *, work_id: str = "", max_results: int = 3) -> AdapterQueryOutcome:
        # arXiv Atom index is English/ASCII; extract ASCII technical tokens when mixed with CJK prompts.
        ascii_tokens = re.findall(r"[A-Za-z0-9][A-Za-z0-9.\-+]*", query)
        ascii_q = " ".join(ascii_tokens).strip()
        clean_q = ascii_q if len(ascii_q) >= 3 else (re.sub(r"[^\w\s.\-+]", " ", query).strip() or query)
        url = (
            f"https://export.arxiv.org/api/query?search_query=all:{quote(clean_q)}"
            f"&start=0&max_results={min(max(1, max_results), 5)}"
        )
        res = self.fetcher.fetch(url, headers={"Accept": "application/atom+xml"}, work_id=work_id)
        if res.status == "SOURCE_UNREACHABLE_SKIPPED":
            return AdapterQueryOutcome(self.source_base, "SOURCE_UNREACHABLE_SKIPPED", skipped_hosts=("export.arxiv.org",), requests_used=1)
        if res.status == "CADENCE_BUDGET_EXHAUSTED":
            return AdapterQueryOutcome(self.source_base, "CADENCE_BUDGET_EXHAUSTED", detail=res.error_detail)
        if res.status != "OK":
            return AdapterQueryOutcome(self.source_base, "ERROR", requests_used=1, detail=res.error_detail)

        try:
            entries = self.parse_atom_entries(res.body)
        except Exception as exc:
            return AdapterQueryOutcome(self.source_base, "ERROR", requests_used=1, detail=str(exc))
        if not entries:
            return AdapterQueryOutcome(self.source_base, "NO_MATCH", requests_used=0 if res.from_cache else 1)

        blocks: list[str] = []
        for idx, e in enumerate(entries, 1):
            auth_str = ", ".join(e["authors"])
            blocks.append(
                f"## [{idx}] {e['title']}\n"
                f"arXiv: {e['arxiv_id']} | Published: {e['published']} | Authors: {auth_str}\n"
                f"URL: {e['url']}\n"
                f"Abstract: {e['summary']}"
            )
        san = sanitize_plain_text_and_envelope("\n\n".join(blocks), evidence_id="WEB1", domain="export.arxiv.org")
        top = entries[0]
        item = _make_item(
            evidence_id="WEB1",
            source_base=self.source_base,
            title=f"arXiv: {top['title']}",
            canonical_url=top["url"],
            domain="export.arxiv.org",
            fetched_at=res.fetched_at,
            published_at=top["published"],
            raw_sha256=res.raw_sha256,
            sanitized=san,
            from_cache=res.from_cache,
            metadata={"entries": entries},
        )
        return AdapterQueryOutcome(self.source_base, "FOUND", items=(item,), requests_used=0 if res.from_cache else 1)

    def read_paper_fulltext(self, arxiv_id: str, *, work_id: str = "") -> AdapterQueryOutcome:
        """Prefer arxiv.org/html/<id>, falling back to isolated subprocess PDF extraction."""
        clean_id = re.sub(r"[^0-9A-Za-z._/-]", "", arxiv_id.strip())
        html_url = f"https://arxiv.org/html/{clean_id}"
        res = self.fetcher.fetch(html_url, headers={"Accept": "text/html"}, work_id=work_id)
        if res.status == "OK" and res.body:
            san = sanitize_html_and_envelope(
                res.body.decode("utf-8", errors="replace"),
                evidence_id="WEB1",
                domain="arxiv.org",
            )
            if len(san.clean_text) >= 120:
                item = _make_item(
                    evidence_id="WEB1",
                    source_base=self.source_base,
                    title=f"arXiv HTML Fulltext: {clean_id}",
                    canonical_url=res.canonical_url,
                    domain="arxiv.org",
                    fetched_at=res.fetched_at,
                    published_at="",
                    raw_sha256=res.raw_sha256,
                    sanitized=san,
                    from_cache=res.from_cache,
                )
                return AdapterQueryOutcome(self.source_base, "FOUND", items=(item,), requests_used=0 if res.from_cache else 1)

        if self.fetcher.cache is None:
            return AdapterQueryOutcome(self.source_base, "NO_MATCH", requests_used=1, detail="HTML_MISSING_AND_NO_PDF_CACHE")

        pdf_url = f"https://arxiv.org/pdf/{clean_id}.pdf"
        pdf_res = self.fetcher.fetch(pdf_url, headers={"Accept": "application/pdf"}, work_id=work_id)
        if pdf_res.status != "OK":
            return AdapterQueryOutcome(self.source_base, pdf_res.status, requests_used=2, detail=pdf_res.error_detail)
        extracted = self.fetcher.cache.extract_pdf_text_isolated(pdf_res.body, canonical_url=pdf_url)
        san = sanitize_plain_text_and_envelope(extracted["text"], evidence_id="WEB1", domain="arxiv.org")
        item = _make_item(
            evidence_id="WEB1",
            source_base=self.source_base,
            title=f"arXiv PDF Extract: {clean_id}",
            canonical_url=pdf_url,
            domain="arxiv.org",
            fetched_at=pdf_res.fetched_at,
            published_at="",
            raw_sha256=pdf_res.raw_sha256,
            sanitized=san,
            render_engine="isolated_pdf_subprocess",
            from_cache=pdf_res.from_cache,
        )
        return AdapterQueryOutcome(self.source_base, "FOUND", items=(item,), requests_used=2)


class OpenAlexAdapter:
    """Base 3: OpenAlex CC0 scholarly works API (replaces Google Scholar scraping)."""

    source_base = "openalex"

    def __init__(self, fetcher: SafeWebFetcher):
        self.fetcher = fetcher

    def search(self, query: str, *, work_id: str = "", per_page: int = 5) -> AdapterQueryOutcome:
        select_fields = "id,doi,display_name,title,publication_year,cited_by_count,abstract_inverted_index"
        url = (
            f"https://api.openalex.org/works?search={quote(query)}"
            f"&per-page={min(max(1, per_page), 5)}&select={select_fields}"
        )
        res = self.fetcher.fetch(url, headers={"Accept": "application/json"}, work_id=work_id)
        if res.status == "SOURCE_UNREACHABLE_SKIPPED":
            return AdapterQueryOutcome(self.source_base, "SOURCE_UNREACHABLE_SKIPPED", skipped_hosts=("api.openalex.org",), requests_used=1)
        if res.status == "CADENCE_BUDGET_EXHAUSTED":
            return AdapterQueryOutcome(self.source_base, "CADENCE_BUDGET_EXHAUSTED", detail=res.error_detail)
        if res.status != "OK":
            return AdapterQueryOutcome(self.source_base, "ERROR", requests_used=1, detail=res.error_detail)

        try:
            payload = decode_json_payload(res.body)
        except Exception as exc:
            return AdapterQueryOutcome(self.source_base, "ERROR", requests_used=1, detail=str(exc))

        works = payload.get("results") or []
        if not works:
            return AdapterQueryOutcome(self.source_base, "NO_MATCH", requests_used=0 if res.from_cache else 1)

        blocks: list[str] = []
        parsed_works: list[dict[str, Any]] = []
        for idx, w in enumerate(works[:5], 1):
            title = str(w.get("display_name") or w.get("title") or "Untitled")
            year = str(w.get("publication_year") or "")
            cited = int(w.get("cited_by_count") or 0)
            doi = str(w.get("doi") or w.get("id") or "")
            abstract = reconstruct_openalex_abstract(w.get("abstract_inverted_index"))
            parsed_works.append({"title": title, "year": year, "cited_by_count": cited, "doi": doi, "abstract": abstract})
            blocks.append(
                f"## [{idx}] {title}\n"
                f"Year: {year} | Citations: {cited} | DOI/ID: {doi}\n"
                f"Abstract: {abstract or '(No abstract indexed)'}"
            )

        san = sanitize_plain_text_and_envelope("\n\n".join(blocks), evidence_id="WEB1", domain="api.openalex.org")
        top = parsed_works[0]
        item = _make_item(
            evidence_id="WEB1",
            source_base=self.source_base,
            title=f"OpenAlex: {top['title']}",
            canonical_url=top["doi"] if top["doi"].startswith("http") else url,
            domain="api.openalex.org",
            fetched_at=res.fetched_at,
            published_at=top["year"],
            raw_sha256=res.raw_sha256,
            sanitized=san,
            from_cache=res.from_cache,
            metadata={"works": parsed_works},
        )
        return AdapterQueryOutcome(self.source_base, "FOUND", items=(item,), requests_used=0 if res.from_cache else 1)


class EngineeringQAAndHNAdapter:
    """Base 4: Stack Exchange official API (with gzip support) + HN Algolia search API."""

    source_base = "engineering_qa"

    def __init__(self, fetcher: SafeWebFetcher):
        self.fetcher = fetcher

    def search_stackoverflow(self, query: str, *, work_id: str = "") -> AdapterQueryOutcome:
        url = (
            f"https://api.stackexchange.com/2.3/search/advanced?order=desc&sort=relevance"
            f"&site=stackoverflow&accepted=True&pagesize=3&filter=withbody&q={quote(query)}"
        )
        res = self.fetcher.fetch(url, headers={"Accept": "application/json"}, work_id=work_id)
        if res.status == "SOURCE_UNREACHABLE_SKIPPED":
            return AdapterQueryOutcome(self.source_base, "SOURCE_UNREACHABLE_SKIPPED", skipped_hosts=("api.stackexchange.com",), requests_used=1)
        if res.status == "CADENCE_BUDGET_EXHAUSTED":
            return AdapterQueryOutcome(self.source_base, "CADENCE_BUDGET_EXHAUSTED", detail=res.error_detail)
        if res.status != "OK":
            return AdapterQueryOutcome(self.source_base, "ERROR", requests_used=1, detail=res.error_detail)

        try:
            payload = decode_json_payload(res.body)
        except Exception as exc:
            return AdapterQueryOutcome(self.source_base, "ERROR", requests_used=1, detail=str(exc))

        items_raw = payload.get("items") or []
        if not items_raw:
            return AdapterQueryOutcome(self.source_base, "NO_MATCH", requests_used=0 if res.from_cache else 1)

        blocks: list[str] = []
        for idx, q in enumerate(items_raw[:3], 1):
            title = str(q.get("title") or "")
            score = q.get("score", 0)
            link = str(q.get("link") or "")
            body_html = str(q.get("body") or "")
            body_clean = sanitize_html_and_envelope(body_html, evidence_id="WEB1", domain="api.stackexchange.com").clean_text
            blocks.append(f"## [{idx}] {title} (score={score})\nLink: {link}\n{body_clean[:1200]}")

        san = sanitize_plain_text_and_envelope("\n\n".join(blocks), evidence_id="WEB1", domain="api.stackexchange.com")
        top = items_raw[0]
        item = _make_item(
            evidence_id="WEB1",
            source_base=self.source_base,
            title=f"StackOverflow: {top.get('title', query)}",
            canonical_url=str(top.get("link") or url),
            domain="api.stackexchange.com",
            fetched_at=res.fetched_at,
            published_at="",
            raw_sha256=res.raw_sha256,
            sanitized=san,
            from_cache=res.from_cache,
            metadata={"quota_remaining": payload.get("quota_remaining")},
        )
        return AdapterQueryOutcome(self.source_base, "FOUND", items=(item,), requests_used=0 if res.from_cache else 1)

    def search_hn(self, query: str, *, work_id: str = "") -> AdapterQueryOutcome:
        url = f"https://hn.algolia.com/api/v1/search?query={quote(query)}&hitsPerPage=5"
        res = self.fetcher.fetch(url, headers={"Accept": "application/json"}, work_id=work_id)
        if res.status == "SOURCE_UNREACHABLE_SKIPPED":
            return AdapterQueryOutcome(self.source_base, "SOURCE_UNREACHABLE_SKIPPED", skipped_hosts=("hn.algolia.com",), requests_used=1)
        if res.status == "CADENCE_BUDGET_EXHAUSTED":
            return AdapterQueryOutcome(self.source_base, "CADENCE_BUDGET_EXHAUSTED", detail=res.error_detail)
        if res.status != "OK":
            return AdapterQueryOutcome(self.source_base, "ERROR", requests_used=1, detail=res.error_detail)

        try:
            payload = decode_json_payload(res.body)
        except Exception as exc:
            return AdapterQueryOutcome(self.source_base, "ERROR", requests_used=1, detail=str(exc))

        hits = payload.get("hits") or []
        if not hits:
            return AdapterQueryOutcome(self.source_base, "NO_MATCH", requests_used=0 if res.from_cache else 1)

        blocks: list[str] = []
        for idx, h in enumerate(hits[:5], 1):
            title = str(h.get("title") or h.get("story_title") or "HN Post")
            points = h.get("points") or 0
            created = str(h.get("created_at") or "")[:10]
            story_url = str(h.get("url") or f"https://news.ycombinator.com/item?id={h.get('objectID', '')}")
            blocks.append(f"- [{idx}] {title} ({created}, points={points}) — {story_url}")

        san = sanitize_plain_text_and_envelope("\n".join(blocks), evidence_id="WEB1", domain="hn.algolia.com")
        top = hits[0]
        item = _make_item(
            evidence_id="WEB1",
            source_base=self.source_base,
            title=f"HN Discussion: {top.get('title') or query}",
            canonical_url=url,
            domain="hn.algolia.com",
            fetched_at=res.fetched_at,
            published_at=str(top.get("created_at") or "")[:10],
            raw_sha256=res.raw_sha256,
            sanitized=san,
            from_cache=res.from_cache,
        )
        return AdapterQueryOutcome(self.source_base, "FOUND", items=(item,), requests_used=0 if res.from_cache else 1)


class PackageRegistryAdapter:
    """Base 5: Official package registries (PyPI, npm, crates.io, proxy.golang.org)."""

    source_base = "package_registry"

    def __init__(self, fetcher: SafeWebFetcher):
        self.fetcher = fetcher

    def lookup_pypi(self, package_name: str, *, work_id: str = "") -> AdapterQueryOutcome:
        pkg = re.sub(r"[^A-Za-z0-9._-]", "", package_name.strip().lower())
        if not pkg:
            return AdapterQueryOutcome(self.source_base, "NO_MATCH")
        url = f"https://pypi.org/pypi/{quote(pkg)}/json"
        res = self.fetcher.fetch(url, headers={"Accept": "application/json"}, work_id=work_id)
        if res.status == "SOURCE_UNREACHABLE_SKIPPED":
            return AdapterQueryOutcome(self.source_base, "SOURCE_UNREACHABLE_SKIPPED", skipped_hosts=("pypi.org",), requests_used=1)
        if res.status == "CADENCE_BUDGET_EXHAUSTED":
            return AdapterQueryOutcome(self.source_base, "CADENCE_BUDGET_EXHAUSTED", detail=res.error_detail)
        if res.status != "OK":
            return AdapterQueryOutcome(self.source_base, "NO_MATCH" if res.http_status == 404 else "ERROR", requests_used=1, detail=res.error_detail)

        payload = decode_json_payload(res.body)
        info = payload.get("info") or {}
        version = str(info.get("version") or "")
        summary = str(info.get("summary") or "")
        requires_py = str(info.get("requires_python") or "")
        project_urls = info.get("project_urls") or {}
        homepage = str(info.get("home_page") or project_urls.get("Homepage") or project_urls.get("Documentation") or info.get("project_url") or url)
        release_files = (payload.get("releases") or {}).get(version) or []
        release_date = ""
        if release_files and isinstance(release_files[0], dict):
            release_date = str(release_files[0].get("upload_time_iso_8601") or release_files[0].get("upload_time") or "")[:10]

        body = (
            f"PyPI Package: {info.get('name', pkg)}\n"
            f"Latest Version: {version}\n"
            f"Release Date: {release_date or 'unknown'}\n"
            f"Requires Python: {requires_py or 'unspecified'}\n"
            f"Summary: {summary}\n"
            f"Official Link: {homepage}"
        )
        san = sanitize_plain_text_and_envelope(body, evidence_id="WEB1", domain="pypi.org")
        item = _make_item(
            evidence_id="WEB1",
            source_base=self.source_base,
            title=f"PyPI {info.get('name', pkg)} {version}",
            canonical_url=f"https://pypi.org/project/{pkg}/",
            domain="pypi.org",
            fetched_at=res.fetched_at,
            published_at=release_date,
            raw_sha256=res.raw_sha256,
            sanitized=san,
            from_cache=res.from_cache,
            metadata={"registry": "pypi", "package": pkg, "version": version, "release_date": release_date},
        )
        return AdapterQueryOutcome(self.source_base, "FOUND", items=(item,), requests_used=0 if res.from_cache else 1)

    def lookup_npm(self, package_name: str, *, work_id: str = "") -> AdapterQueryOutcome:
        pkg = package_name.strip()
        if not pkg:
            return AdapterQueryOutcome(self.source_base, "NO_MATCH")
        url = f"https://registry.npmjs.org/{quote(pkg, safe='@/')}/latest"
        res = self.fetcher.fetch(url, headers={"Accept": "application/json"}, work_id=work_id)
        if res.status == "SOURCE_UNREACHABLE_SKIPPED":
            return AdapterQueryOutcome(self.source_base, "SOURCE_UNREACHABLE_SKIPPED", skipped_hosts=("registry.npmjs.org",), requests_used=1)
        if res.status != "OK":
            return AdapterQueryOutcome(self.source_base, "NO_MATCH" if res.http_status == 404 else "ERROR", requests_used=1, detail=res.error_detail)
        payload = decode_json_payload(res.body)
        version = str(payload.get("version") or "")
        desc = str(payload.get("description") or "")
        homepage = str(payload.get("homepage") or "")
        body = f"npm Package: {payload.get('name', pkg)}\nLatest Version: {version}\nDescription: {desc}\nHomepage: {homepage}"
        san = sanitize_plain_text_and_envelope(body, evidence_id="WEB1", domain="registry.npmjs.org")
        item = _make_item(
            evidence_id="WEB1",
            source_base=self.source_base,
            title=f"npm {payload.get('name', pkg)} {version}",
            canonical_url=url,
            domain="registry.npmjs.org",
            fetched_at=res.fetched_at,
            published_at="",
            raw_sha256=res.raw_sha256,
            sanitized=san,
            from_cache=res.from_cache,
            metadata={"registry": "npm", "package": pkg, "version": version},
        )
        return AdapterQueryOutcome(self.source_base, "FOUND", items=(item,), requests_used=0 if res.from_cache else 1)

    def lookup_crates(self, crate_name: str, *, work_id: str = "") -> AdapterQueryOutcome:
        crate = re.sub(r"[^A-Za-z0-9_-]", "", crate_name.strip().lower())
        if not crate:
            return AdapterQueryOutcome(self.source_base, "NO_MATCH")
        url = f"https://crates.io/api/v1/crates/{quote(crate)}"
        res = self.fetcher.fetch(url, headers={"Accept": "application/json"}, work_id=work_id)
        if res.status == "SOURCE_UNREACHABLE_SKIPPED":
            return AdapterQueryOutcome(self.source_base, "SOURCE_UNREACHABLE_SKIPPED", skipped_hosts=("crates.io",), requests_used=1)
        if res.status != "OK":
            return AdapterQueryOutcome(self.source_base, "NO_MATCH" if res.http_status == 404 else "ERROR", requests_used=1, detail=res.error_detail)
        payload = decode_json_payload(res.body)
        info = payload.get("crate") or {}
        version = str(info.get("max_stable_version") or info.get("newest_version") or "")
        updated = str(info.get("updated_at") or "")[:10]
        desc = str(info.get("description") or "")
        docs = str(info.get("documentation") or info.get("homepage") or "")
        body = f"Rust Crate: {info.get('name', crate)}\nLatest Version: {version}\nUpdated: {updated}\nDescription: {desc}\nDocs: {docs}"
        san = sanitize_plain_text_and_envelope(body, evidence_id="WEB1", domain="crates.io")
        item = _make_item(
            evidence_id="WEB1",
            source_base=self.source_base,
            title=f"crates.io {info.get('name', crate)} {version}",
            canonical_url=f"https://crates.io/crates/{crate}",
            domain="crates.io",
            fetched_at=res.fetched_at,
            published_at=updated,
            raw_sha256=res.raw_sha256,
            sanitized=san,
            from_cache=res.from_cache,
            metadata={"registry": "crates.io", "package": crate, "version": version},
        )
        return AdapterQueryOutcome(self.source_base, "FOUND", items=(item,), requests_used=0 if res.from_cache else 1)


class OfficialDocsAndRFCAdapter:
    """Base 6: IETF RFC plain text, MDN search/JSON API, /llms.txt probe, static docs & DualKernel SPA fallback."""

    source_base = "official_docs"

    def __init__(self, fetcher: SafeWebFetcher, dual_kernel: DualKernelSandboxClient | None = None):
        self.fetcher = fetcher
        self.dual_kernel = dual_kernel

    def fetch_rfc(self, rfc_number: int | str, *, work_id: str = "") -> AdapterQueryOutcome:
        num = re.sub(r"[^0-9]", "", str(rfc_number))
        if not num:
            return AdapterQueryOutcome(self.source_base, "NO_MATCH")
        url = f"https://www.rfc-editor.org/rfc/rfc{num}.txt"
        res = self.fetcher.fetch(url, headers={"Accept": "text/plain"}, work_id=work_id)
        if res.status == "SOURCE_UNREACHABLE_SKIPPED":
            return AdapterQueryOutcome(self.source_base, "SOURCE_UNREACHABLE_SKIPPED", skipped_hosts=("www.rfc-editor.org",), requests_used=1)
        if res.status == "CADENCE_BUDGET_EXHAUSTED":
            return AdapterQueryOutcome(self.source_base, "CADENCE_BUDGET_EXHAUSTED", detail=res.error_detail)
        if res.status != "OK":
            return AdapterQueryOutcome(self.source_base, "NO_MATCH" if res.http_status == 404 else "ERROR", requests_used=1, detail=res.error_detail)

        raw_text = res.body.decode("utf-8", errors="replace")
        san = sanitize_plain_text_and_envelope(raw_text, evidence_id="WEB1", domain="www.rfc-editor.org")
        title_line = f"IETF RFC {num}"
        for line in raw_text.splitlines()[:40]:
            s = line.strip()
            if s and not s.startswith(("Internet Engineering", "Request for Comments", "Category:", "ISSN:", "Obsoletes:", "Updates:", "Network Working")):
                if len(s) >= 8:
                    title_line = f"RFC {num}: {s[:120]}"
                    break
        item = _make_item(
            evidence_id="WEB1",
            source_base=self.source_base,
            title=title_line,
            canonical_url=url,
            domain="www.rfc-editor.org",
            fetched_at=res.fetched_at,
            published_at="",
            raw_sha256=res.raw_sha256,
            sanitized=san,
            from_cache=res.from_cache,
            metadata={"rfc": num},
        )
        return AdapterQueryOutcome(self.source_base, "FOUND", items=(item,), requests_used=0 if res.from_cache else 1)

    def search_mdn(self, query: str, *, work_id: str = "") -> AdapterQueryOutcome:
        url = f"https://developer.mozilla.org/api/v1/search?q={quote(query)}&locale=en-US"
        res = self.fetcher.fetch(url, headers={"Accept": "application/json"}, work_id=work_id)
        if res.status == "SOURCE_UNREACHABLE_SKIPPED":
            return AdapterQueryOutcome(self.source_base, "SOURCE_UNREACHABLE_SKIPPED", skipped_hosts=("developer.mozilla.org",), requests_used=1)
        if res.status != "OK":
            return AdapterQueryOutcome(self.source_base, "ERROR", requests_used=1, detail=res.error_detail)
        payload = decode_json_payload(res.body)
        docs = payload.get("documents") or []
        if not docs:
            return AdapterQueryOutcome(self.source_base, "NO_MATCH", requests_used=0 if res.from_cache else 1)
        blocks: list[str] = []
        for idx, d in enumerate(docs[:4], 1):
            title = str(d.get("title") or "")
            mdn_url = "https://developer.mozilla.org" + str(d.get("mdn_url") or "")
            summary = str(d.get("summary") or "")
            blocks.append(f"## [{idx}] {title}\nURL: {mdn_url}\n{summary}")
        san = sanitize_plain_text_and_envelope("\n\n".join(blocks), evidence_id="WEB1", domain="developer.mozilla.org")
        top = docs[0]
        top_url = "https://developer.mozilla.org" + str(top.get("mdn_url") or "")
        item = _make_item(
            evidence_id="WEB1",
            source_base=self.source_base,
            title=f"MDN: {top.get('title', query)}",
            canonical_url=top_url,
            domain="developer.mozilla.org",
            fetched_at=res.fetched_at,
            published_at="",
            raw_sha256=res.raw_sha256,
            sanitized=san,
            from_cache=res.from_cache,
        )
        return AdapterQueryOutcome(self.source_base, "FOUND", items=(item,), requests_used=0 if res.from_cache else 1)

    def fetch_doc_url(self, url: str, *, work_id: str = "", probe_llms_txt: bool = False) -> AdapterQueryOutcome:
        """Fetch an allowlisted official doc URL, with optional /llms.txt probe and DualKernel SPA fallback."""
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        used = 0

        if probe_llms_txt and host in self.fetcher.policy.extra_llms_txt_hosts:
            llms_url = f"https://{host}/llms.txt"
            llms_res = self.fetcher.fetch(llms_url, headers={"Accept": "text/plain, text/markdown"}, work_id=work_id)
            used += 0 if llms_res.from_cache else 1
            if llms_res.status == "OK" and llms_res.body:
                san = sanitize_plain_text_and_envelope(llms_res.body.decode("utf-8", errors="replace"), evidence_id="WEB1", domain=host)
                item = _make_item(
                    evidence_id="WEB1",
                    source_base=self.source_base,
                    title=f"{host} llms.txt",
                    canonical_url=llms_url,
                    domain=host,
                    fetched_at=llms_res.fetched_at,
                    published_at="",
                    raw_sha256=llms_res.raw_sha256,
                    sanitized=san,
                    render_engine="llms_txt",
                    from_cache=llms_res.from_cache,
                )
                return AdapterQueryOutcome(self.source_base, "FOUND", items=(item,), requests_used=used)

        res = self.fetcher.fetch(url, headers={"Accept": "text/html, text/plain, application/json"}, work_id=work_id)
        used += 0 if res.from_cache else 1
        if res.status == "SOURCE_UNREACHABLE_SKIPPED":
            return AdapterQueryOutcome(self.source_base, "SOURCE_UNREACHABLE_SKIPPED", skipped_hosts=(host,), requests_used=used)
        if res.status == "CADENCE_BUDGET_EXHAUSTED":
            return AdapterQueryOutcome(self.source_base, "CADENCE_BUDGET_EXHAUSTED", requests_used=used, detail=res.error_detail)
        if res.status != "OK":
            return AdapterQueryOutcome(self.source_base, "ERROR", requests_used=used, detail=res.error_detail)

        raw_str = res.body.decode("utf-8", errors="replace")
        engine = "static_http"
        if "html" in res.content_type:
            san = sanitize_html_and_envelope(raw_str, evidence_id="WEB1", domain=host)
            # If empty SPA shell detected -> escalate to Docker Dual-Kernel without double cadence sleep (RET-02)
            if san.is_spa_empty_shell and self.dual_kernel is not None:
                try:
                    dk = self.dual_kernel.render_spa(res.canonical_url, acquire_cadence=False)
                except TypeError:
                    dk = self.dual_kernel.render_spa(res.canonical_url)
                if dk.status == "OK" and dk.html:
                    san = sanitize_html_and_envelope(dk.html, evidence_id="WEB1", domain=host)
                    engine = f"docker_dual_kernel:{dk.engine}"
                else:
                    engine = f"static_http({dk.status})"
        else:
            san = sanitize_plain_text_and_envelope(raw_str, evidence_id="WEB1", domain=host)

        item = _make_item(
            evidence_id="WEB1",
            source_base=self.source_base,
            title=f"Official Doc: {host}{parsed.path[:60]}",
            canonical_url=res.canonical_url,
            domain=host,
            fetched_at=res.fetched_at,
            published_at="",
            raw_sha256=res.raw_sha256,
            sanitized=san,
            render_engine=engine,
            from_cache=res.from_cache,
        )
        return AdapterQueryOutcome(self.source_base, "FOUND", items=(item,), requests_used=used)


# Regex helpers for deterministic source routing inside CommonsOrchestrator
_RFC_QUERY_RE = re.compile(r"\brfc[\s-]?(\d{3,5})\b", re.IGNORECASE)
_URL_IN_QUERY_RE = re.compile(r"https?://[^\s<>\"'()]+")
_PYPI_HINT_RE = re.compile(r"\b(?:pypi|pip|python\s*包|最新版本)\b", re.IGNORECASE)
_NPM_HINT_RE = re.compile(r"\b(?:npm|node\s*包|typescript|react|vite)\b", re.IGNORECASE)
_CRATES_HINT_RE = re.compile(r"\b(?:crates\.io|cargo|rust\s*crate)\b", re.IGNORECASE)
_PKG_NAME_RE = re.compile(r"\b([a-zA-Z][a-zA-Z0-9._-]{1,40})\b")
_PAPER_HINT_RE = re.compile(r"\b(?:arxiv|paper|论文|预印本|学术|citation|openalex|transformer|attention|benchmark)\b", re.IGNORECASE)
_MDN_HINT_RE = re.compile(r"\b(?:mdn|web\s*api|fetch\s*api|css|html|javascript|dom|cors|service\s*worker)\b", re.IGNORECASE)
_QA_HINT_RE = re.compile(r"\b(?:traceback|exception|error|报错|stackoverflow|hacker\s*news|hn)\b", re.IGNORECASE)
_STUDIO_DOCS_URL_HINTS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"\b(?:sqlite\s+wal|write-ahead\s+logging|sqlite\.org)\b", re.IGNORECASE), "sqlite_docs", "https://www.sqlite.org/wal.html"),
    (re.compile(r"\b(?:pytorch|torch\.compile|docs\.pytorch\.org)\b", re.IGNORECASE), "pytorch_docs", "https://pytorch.org/docs/stable/index.html"),
    (re.compile(r"\b(?:unity|docs\.unity3d\.com)\b", re.IGNORECASE), "unity_docs", "https://docs.unity3d.com/Manual/index.html"),
    (re.compile(r"\b(?:blender|docs\.blender\.org)\b", re.IGNORECASE), "blender_docs", "https://docs.blender.org/manual/en/latest/index.html"),
    (re.compile(r"\b(?:godot|docs\.godotengine\.org)\b", re.IGNORECASE), "godot_docs", "https://docs.godotengine.org/en/stable/index.html"),
    (re.compile(r"\b(?:apple\s+metal|metal\s+shading|developer\.apple\.com)\b", re.IGNORECASE), "apple_docs", "https://developer.apple.com/documentation/metal"),
    (re.compile(r"\b(?:huggingface|transformers\s+docs|huggingface\.co/docs)\b", re.IGNORECASE), "huggingface_docs", "https://huggingface.co/docs"),
    (re.compile(r"\b(?:cmake|cmake\.org)\b", re.IGNORECASE), "cmake_docs", "https://cmake.org/cmake/help/latest/index.html"),
    (re.compile(r"\b(?:go\.dev|pkg\.go\.dev|golang\s+doc)\b", re.IGNORECASE), "go_docs", "https://go.dev/doc/"),
)

_STOP_PKG_WORDS = frozenset({
    "pypi", "pip", "python", "npm", "node", "cargo", "rust", "crate", "crates", "latest",
    "version", "package", "check", "what", "the", "for", "and", "with", "from", "about",
    "query", "search", "find", "info", "docs", "official", "release", "current", "new",
})


def _extract_package_candidate(query: str) -> str | None:
    stripped = _URL_IN_QUERY_RE.sub(" ", query)
    for m in _PKG_NAME_RE.finditer(stripped):
        tok = m.group(1).lower()
        if tok not in _STOP_PKG_WORDS:
            return tok
    return None


def _shingle_set(text: str, k: int = 5) -> set[str]:
    words = re.findall(r"[a-z0-9\u4e00-\u9fff]+", text.lower())
    if len(words) < k:
        return {" ".join(words)} if words else set()
    return {" ".join(words[i : i + k]) for i in range(len(words) - k + 1)}


def _is_near_duplicate(a: str, b: str, threshold: float = 0.80) -> bool:
    sa, sb = _shingle_set(a), _shingle_set(b)
    if not sa or not sb:
        return False
    inter = len(sa & sb)
    union = len(sa | sb)
    return (inter / union) >= threshold


class CommonsOrchestrator:
    """First-Best / Bounded-Quorum serial orchestrator across the 6 public commons bases."""

    def __init__(
        self,
        *,
        fetcher: SafeWebFetcher,
        dual_kernel: DualKernelSandboxClient | None = None,
        scrubber: OutboundQueryScrubber | None = None,
    ):
        self.fetcher = fetcher
        self.dual_kernel = dual_kernel
        self.scrubber = scrubber or OutboundQueryScrubber()
        self.wikimedia = WikimediaArchAdapter(fetcher)
        self.arxiv = ArxivAdapter(fetcher)
        self.openalex = OpenAlexAdapter(fetcher)
        self.eng_qa = EngineeringQAAndHNAdapter(fetcher)
        self.packages = PackageRegistryAdapter(fetcher)
        self.docs = OfficialDocsAndRFCAdapter(fetcher, dual_kernel=dual_kernel)

    def _plan_tasks(self, query: str, *, mode: str, preferred_sources: list[str] | None = None) -> list[tuple[str, Any]]:
        tasks: list[tuple[str, Any]] = []

        # 0. Explicit allowlisted URL inside query -> fetch directly first
        for m in _URL_IN_QUERY_RE.finditer(query):
            raw_u = m.group(0).rstrip(".,;)")
            try:
                self.fetcher.policy.validate_url(raw_u)
                tasks.append(("official_docs_url", lambda u=raw_u, wid="": self.docs.fetch_doc_url(u, work_id=wid)))
            except Exception:
                pass

        # 1. Explicit RFC lookup
        rfc_m = _RFC_QUERY_RE.search(query)
        if rfc_m:
            rfc_num = rfc_m.group(1)
            tasks.append(("rfc", lambda n=rfc_num, wid="": self.docs.fetch_rfc(n, work_id=wid)))

        # 2. Package registry lookup
        if _PYPI_HINT_RE.search(query) or (preferred_sources and "pypi" in preferred_sources):
            pkg = _extract_package_candidate(query)
            if pkg:
                tasks.append(("pypi", lambda p=pkg, wid="": self.packages.lookup_pypi(p, work_id=wid)))
        if _NPM_HINT_RE.search(query) or (preferred_sources and "npm" in preferred_sources):
            pkg = _extract_package_candidate(query)
            if pkg:
                tasks.append(("npm", lambda p=pkg, wid="": self.packages.lookup_npm(p, work_id=wid)))
        if _CRATES_HINT_RE.search(query) or (preferred_sources and "crates" in preferred_sources):
            pkg = _extract_package_candidate(query)
            if pkg:
                tasks.append(("crates", lambda p=pkg, wid="": self.packages.lookup_crates(p, work_id=wid)))

        # 3. Academic / Papers
        if _PAPER_HINT_RE.search(query) or (preferred_sources and ("arxiv" in preferred_sources or "openalex" in preferred_sources)):
            tasks.append(("openalex", lambda q=query, wid="": self.openalex.search(q, work_id=wid)))
            tasks.append(("arxiv", lambda q=query, wid="": self.arxiv.search(q, work_id=wid)))

        # 4. MDN / Web APIs & Studio Official Stack Docs (RET-04)
        if _MDN_HINT_RE.search(query) or (preferred_sources and "mdn" in preferred_sources):
            tasks.append(("mdn", lambda q=query, wid="": self.docs.search_mdn(q, work_id=wid)))

        if not preferred_sources:
            for pat, label, doc_url in _STUDIO_DOCS_URL_HINTS:
                if pat.search(query):
                    tasks.append((label, lambda u=doc_url, wid="": self.docs.fetch_doc_url(u, work_id=wid)))
                    break

        # 5. Engineering Q&A / HN
        if _QA_HINT_RE.search(query) or (preferred_sources and ("stackoverflow" in preferred_sources or "hn" in preferred_sources)):
            tasks.append(("hn", lambda q=query, wid="": self.eng_qa.search_hn(q, work_id=wid)))
            tasks.append(("stackoverflow", lambda q=query, wid="": self.eng_qa.search_stackoverflow(q, work_id=wid)))

        # 6. General fallback commons (OpenAlex + HN + Wikipedia; Wikipedia 1.5s fast-skips if unreachable!)
        if not tasks or (mode == "DEEP" and not preferred_sources):
            existing_names = {name for name, _ in tasks}
            if "wikimedia" not in existing_names:
                tasks.append(("wikimedia", lambda q=query, wid="": self.wikimedia.search(q, work_id=wid)))
            if "openalex" not in existing_names:
                tasks.append(("openalex", lambda q=query, wid="": self.openalex.search(q, work_id=wid)))
            if "hn" not in existing_names:
                tasks.append(("hn", lambda q=query, wid="": self.eng_qa.search_hn(q, work_id=wid)))
            if "arxiv" not in existing_names and mode == "DEEP":
                tasks.append(("arxiv", lambda q=query, wid="": self.arxiv.search(q, work_id=wid)))

        if preferred_sources:
            order_map = {str(s).strip().lower(): idx for idx, s in enumerate(preferred_sources)}
            tasks.sort(key=lambda item: (0 if item[0] in order_map else 1, order_map.get(item[0], 999)))

        return tasks

    def query_commons(
        self,
        raw_query: str,
        *,
        mode: str = "QUICK",
        max_requests: int | None = None,
        work_id: str = "",
        preferred_sources: list[str] | None = None,
        grant: Any = None,
    ) -> dict[str, Any]:
        """Execute First-Best / Bounded-Quorum serial search binding real outbound HTTP count to grant (RET-06)."""
        norm_mode = "DEEP" if str(mode).upper() == "DEEP" else "QUICK"
        if grant is not None:
            budget_cap = min(max(0, int(grant.remaining_requests)), 3)
        else:
            budget_cap = max_requests if max_requests is not None else (3 if norm_mode == "DEEP" else 2)
            budget_cap = min(max(1, int(budget_cap)), 3)
        target_hits = 3 if norm_mode == "DEEP" else 1

        scrubbed = self.scrubber.scrub_or_raise(raw_query)
        tasks = self._plan_tasks(scrubbed.cleaned_query, mode=norm_mode, preferred_sources=preferred_sources)

        collected: list[PublicWebEvidenceItem] = []
        skipped_sources: list[dict[str, str]] = []
        error_sources: list[dict[str, str]] = []
        used_requests = 0
        budget_exhausted = False

        for source_label, fn in tasks:
            # Strict Dijkstra variant V = remaining outbound HTTP budget >= 0 (RET-06)
            if grant is not None and grant.remaining_requests <= 0:
                break
            if used_requests >= budget_cap:
                break
            if len(collected) >= target_hits:
                break

            outcome: AdapterQueryOutcome = fn(wid=work_id)
            real_egress = max(0, int(outcome.requests_used))
            used_requests += real_egress
            # RET-06: Cache hits (real_egress == 0) consume 0 grant points; real outbound HTTP calls decrement grant.
            if grant is not None and real_egress > 0:
                for _ in range(real_egress):
                    if grant.remaining_requests <= 0:
                        break
                    grant.consume_request(work_id=grant.work_id, work_revision=grant.work_revision)

            if outcome.status == "SOURCE_UNREACHABLE_SKIPPED":
                for h in outcome.skipped_hosts or (source_label,):
                    skipped_sources.append({"source": source_label, "host": h, "reason": "SOURCE_UNREACHABLE_SKIPPED"})
                continue
            if outcome.status == "CADENCE_BUDGET_EXHAUSTED":
                budget_exhausted = True
                skipped_sources.append({"source": source_label, "host": source_label, "reason": "CADENCE_BUDGET_EXHAUSTED"})
                break
            if outcome.status == "ERROR":
                error_sources.append({"source": source_label, "detail": outcome.detail or "UPSTREAM_ERROR"})
                continue
            if outcome.status == "FOUND":
                for item in outcome.items:
                    if any(_is_near_duplicate(item.clean_text, prev.clean_text) for prev in collected):
                        continue
                    web_id = f"WEB{len(collected) + 1}"
                    san_re = sanitize_plain_text_and_envelope(item.clean_text, evidence_id=web_id, domain=item.domain)
                    collected.append(
                        PublicWebEvidenceItem(
                            evidence_id=web_id,
                            source_base=item.source_base,
                            title=item.title,
                            canonical_url=item.canonical_url,
                            domain=item.domain,
                            fetched_at=item.fetched_at,
                            published_at=item.published_at,
                            raw_sha256=item.raw_sha256,
                            clean_sha256=san_re.clean_sha256,
                            clean_text=san_re.clean_text,
                            enveloped_text=san_re.enveloped_text,
                            render_engine=item.render_engine,
                            from_cache=item.from_cache,
                            audit_flags=tuple(dict.fromkeys((*item.audit_flags, *san_re.audit_flags))),
                            metadata=item.metadata,
                        )
                    )
                    if len(collected) >= target_hits:
                        break

        if collected:
            overall_status = "FOUND"
        elif budget_exhausted:
            overall_status = "CADENCE_BUDGET_EXHAUSTED"
        elif error_sources and not skipped_sources:
            overall_status = "UPSTREAM_SOURCE_ERROR"
        elif skipped_sources:
            overall_status = "SOURCE_UNREACHABLE_SKIPPED"
        elif error_sources:
            overall_status = "UPSTREAM_SOURCE_ERROR"
        else:
            overall_status = "NO_MATCH"

        return {
            "status": overall_status,
            "mode": norm_mode,
            "cleaned_query": scrubbed.cleaned_query,
            "redacted_categories": list(scrubbed.redacted_categories),
            "requests_used": used_requests,
            "requests_budget": budget_cap,
            "items": collected,
            "skipped_sources": skipped_sources,
            "error_sources": error_sources,
        }
