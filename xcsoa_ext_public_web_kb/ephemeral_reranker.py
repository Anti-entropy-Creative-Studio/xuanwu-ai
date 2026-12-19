"""WO-05 & WO-10: EphemeralWebPassageRanker — pure in-memory :1234 embedding + BM25 + RRF hybrid reranker.

Strictly avoids WEB-TRAP-01 and implements RET-05:
- Never imports or instantiates EphemeralTaskVectorIndex (whose __init__ enforces R03ExpandEvidencePort owner).
- Never reads or writes retrieval.sqlite (zero durable index mutation).
- Connects directly to 127.0.0.1:1234/v1/embeddings (text-embedding-google_embeddinggemma-300m-qat)
  via http.client.HTTPConnection (bypassing system proxy).
- Round-Robin per-source interleaving up to MAX_CHUNKS=36 eliminates first-item chunk starvation (E13).
- 4-gram lexical Jaccard >= 0.82 near-duplicate passage folding prevents cross-source duplicate waste (E01/E05).
- Sharpened hybrid score: 0.65 * max(0.0, cosine) + 0.25 * lexical + 0.10 * rrf_bonus.
- Pure in-memory bounded OrderedDict LRU vector memoization (256 chunk vectors keyed by (model_id, sha256)),
  never persisted to disk, non-serializable (__reduce__/__getstate__ raise TypeError), cleared on purge_work().
- Falls back seamlessly to deterministic BM25 + keyword coverage when :1234 is unavailable.
"""
from __future__ import annotations

from collections import Counter, OrderedDict
from dataclasses import dataclass
import hashlib
import http.client
import json
import math
import re
import socket
import threading
import time
from typing import Any, Callable

from .commons_adapters import PublicWebEvidenceItem
from .sanitizer_envelope import wrap_untrusted_web_evidence


from xcsoa_runtime.model_provider.embedding_endpoint import (
    DEFAULT_EMBEDDING_HOST,
    DEFAULT_EMBEDDING_MODEL,
    resolve_embedding_config,
)

DEFAULT_EMBEDDING_PORT = resolve_embedding_config().port
MAX_CHUNKS = 36
MIN_CHUNK_CHARS = 300
MAX_CHUNK_CHARS = 500
MAX_TOTAL_TOKENS = 2400
VECTOR_LRU_MAX_ENTRIES = 256
NEAR_DUP_JACCARD_THRESHOLD = 0.82
RRF_K = 60.0

_TOKEN_RE = re.compile(r"[a-zA-Z0-9_.-]+|[\u4e00-\u9fff]")


def estimate_tokens(text: str) -> int:
    """Conservative UTF-8 / CJK+ASCII token estimator matching Xuanwu's budget safety margin."""
    if not text:
        return 0
    cjk = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    other = len(text) - cjk
    return max(1, int(cjk * 1.1 + other / 3.2))


def tokenize_for_bm25(text: str) -> list[str]:
    raw = _TOKEN_RE.findall((text or "").lower())
    out: list[str] = list(raw)
    cjk_seq = [t for t in raw if len(t) == 1 and "\u4e00" <= t <= "\u9fff"]
    for i in range(len(cjk_seq) - 1):
        out.append(cjk_seq[i] + cjk_seq[i + 1])
    return out


def _four_gram_shingles(text: str) -> set[str]:
    tokens = _TOKEN_RE.findall((text or "").lower())
    if not tokens:
        return set()
    if len(tokens) < 4:
        return {" ".join(tokens)}
    return {" ".join(tokens[i : i + 4]) for i in range(len(tokens) - 3)}


def _jaccard_4gram(a: str, b: str) -> float:
    sa = _four_gram_shingles(a)
    sb = _four_gram_shingles(b)
    if not sa or not sb:
        return 0.0
    inter = len(sa & sb)
    union = len(sa | sb)
    return inter / max(1, union)


def chunk_document_passages(
    item: PublicWebEvidenceItem,
    *,
    min_chars: int = MIN_CHUNK_CHARS,
    max_chars: int = MAX_CHUNK_CHARS,
) -> list[dict[str, Any]]:
    """Split sanitized evidence text by heading/paragraph into 300-500 char semantic passages."""
    text = (item.clean_text or "").strip()
    if not text:
        return []

    meta_richness = len(item.metadata) + (1 if item.published_at else 0) + (1 if item.title else 0)

    def _entry(piece_text: str) -> dict[str, Any]:
        return {
            "evidence_id": item.evidence_id,
            "domain": item.domain,
            "title": item.title,
            "url": item.canonical_url,
            "text": piece_text,
            "chunk_sha256": hashlib.sha256(piece_text.encode("utf-8")).hexdigest(),
            "meta_richness": meta_richness,
        }

    raw_paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    chunks: list[dict[str, Any]] = []
    buf = ""
    for para in raw_paragraphs:
        if len(para) > max_chars:
            if buf:
                chunks.append(_entry(buf.strip()))
                buf = ""
            start = 0
            while start < len(para):
                end = min(len(para), start + max_chars)
                if end < len(para):
                    cut = max(
                        para.rfind("\n", start, end),
                        para.rfind("。", start, end),
                        para.rfind(". ", start, end),
                        para.rfind(" ", start, end),
                    )
                    if cut > start + min_chars // 2:
                        end = cut + 1
                piece = para[start:end].strip()
                if piece:
                    chunks.append(_entry(piece))
                start = end
            continue

        if not buf:
            buf = para
        elif len(buf) + 2 + len(para) <= max_chars:
            buf = buf + "\n\n" + para
        else:
            chunks.append(_entry(buf.strip()))
            buf = para

    if buf.strip():
        chunks.append(_entry(buf.strip()))
    return chunks


def _round_robin_fair_chunks(
    items: list[PublicWebEvidenceItem] | tuple[PublicWebEvidenceItem, ...],
    *,
    max_chunks: int = MAX_CHUNKS,
    dedup_threshold: float = NEAR_DUP_JACCARD_THRESHOLD,
) -> tuple[list[dict[str, Any]], int]:
    """Interleave chunks round-robin across all sources so WEB1 never starves WEB2/WEB3 (RET-05)."""
    per_source: list[list[dict[str, Any]]] = [chunk_document_passages(it) for it in items]
    per_source = [lst for lst in per_source if lst]
    if not per_source:
        return [], 0

    selected: list[dict[str, Any]] = []
    dedup_dropped = 0
    cursors = [0] * len(per_source)
    active = True

    while active and len(selected) < max_chunks:
        active = False
        for src_idx, src_chunks in enumerate(per_source):
            if len(selected) >= max_chunks:
                break
            while cursors[src_idx] < len(src_chunks):
                cand = src_chunks[cursors[src_idx]]
                cursors[src_idx] += 1
                active = True
                # Fold cross-source near-duplicate passages (4-gram Jaccard >= 0.82), keeping richer metadata.
                dup_idx = None
                for prev_idx, prev in enumerate(selected):
                    if _jaccard_4gram(cand["text"], prev["text"]) >= dedup_threshold:
                        dup_idx = prev_idx
                        break
                if dup_idx is not None:
                    dedup_dropped += 1
                    if cand["meta_richness"] > selected[dup_idx]["meta_richness"]:
                        selected[dup_idx] = cand
                    continue
                selected.append(cand)
                break

    return selected, dedup_dropped


def _cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = 0.0
    na = 0.0
    nb = 0.0
    for a, b in zip(vec_a, vec_b):
        fa, fb = float(a), float(b)
        if not (math.isfinite(fa) and math.isfinite(fb)):
            return 0.0
        dot += fa * fb
        na += fa * fa
        nb += fb * fb
    if na <= 0.0 or nb <= 0.0:
        return 0.0
    return dot / (math.sqrt(na) * math.sqrt(nb))


def _bm25_scores(query: str, docs: list[str], *, k1: float = 1.5, b: float = 0.75) -> list[float]:
    q_terms = tokenize_for_bm25(query)
    if not q_terms or not docs:
        return [0.0] * len(docs)
    tokenized_docs = [tokenize_for_bm25(d) for d in docs]
    n_docs = len(tokenized_docs)
    avgdl = max(1.0, sum(len(d) for d in tokenized_docs) / n_docs)
    df: Counter[str] = Counter()
    for d in tokenized_docs:
        for term in set(d):
            df[term] += 1

    q_unique = set(q_terms)
    scores: list[float] = []
    for d in tokenized_docs:
        tf = Counter(d)
        dl = len(d)
        bm25 = 0.0
        for term in q_terms:
            if tf[term] == 0:
                continue
            idf = math.log(1.0 + (n_docs - df[term] + 0.5) / (df[term] + 0.5))
            denom = tf[term] + k1 * (1.0 - b + b * dl / avgdl)
            bm25 += idf * (tf[term] * (k1 + 1.0)) / max(1e-9, denom)
        coverage = len(q_unique & set(d)) / max(1, len(q_unique))
        scores.append(bm25 + 0.5 * coverage)

    max_s = max(scores) if scores else 0.0
    if max_s > 0.0:
        return [s / max_s for s in scores]
    return scores


def _normalized_rrf_bonus(dense_scores: list[float], lexical_scores: list[float]) -> list[float]:
    n = len(dense_scores)
    if n == 0:
        return []
    dense_order = sorted(range(n), key=lambda i: (-dense_scores[i], i))
    lex_order = sorted(range(n), key=lambda i: (-lexical_scores[i], i))
    dense_rank = {idx: rank + 1 for rank, idx in enumerate(dense_order)}
    lex_rank = {idx: rank + 1 for rank, idx in enumerate(lex_order)}
    raw = [(1.0 / (RRF_K + dense_rank[i])) + (1.0 / (RRF_K + lex_rank[i])) for i in range(n)]
    max_r = max(raw) if raw else 0.0
    if max_r <= 0.0:
        return [0.0] * n
    return [r / max_r for r in raw]


@dataclass(frozen=True)
class RankedWebPassage:
    evidence_id: str
    domain: str
    title: str
    canonical_url: str
    text: str
    enveloped_text: str
    score: float
    cosine_score: float
    lexical_score: float
    estimated_tokens: int


@dataclass(frozen=True)
class RerankOutcome:
    mode: str  # EMBEDDING_HYBRID | BM25_FALLBACK
    embedding_model: str
    total_chunks_considered: int
    total_tokens: int
    passages: tuple[RankedWebPassage, ...]
    dedup_dropped: int = 0
    vector_cache_hits: int = 0
    vector_cache_misses: int = 0
    elapsed_ms: float = 0.0


class EphemeralWebPassageRanker:
    """In-memory transient reranker calling loopback :1234 embeddings with zero durable writes."""

    def __init__(
        self,
        *,
        host: str | None = None,
        port: int | None = None,
        model_id: str | None = None,
        timeout_s: float = 3.0,
        embed_fn: Callable[[list[str]], list[list[float]]] | None = None,
        vector_lru_max_entries: int = VECTOR_LRU_MAX_ENTRIES,
    ):
        cfg = resolve_embedding_config()
        resolved_host = host if host is not None else cfg.host
        resolved_port = int(port) if port is not None else cfg.port
        resolved_model = model_id if model_id is not None else cfg.model
        if resolved_host != "127.0.0.1":
            raise ValueError("EPHEMERAL_RANKER_LOOPBACK_ONLY")
        self.host = resolved_host
        self.port = resolved_port
        self.model_id = resolved_model
        self.timeout_s = float(timeout_s)
        self._embed_fn = embed_fn
        self._vector_lru_max = max(16, int(vector_lru_max_entries))
        self._lru_lock = threading.Lock()
        # Pure-RAM bounded LRU memoization keyed by (model_id, text_sha256); never written to disk (RET-05).
        self._vector_lru: OrderedDict[tuple[str, str], list[float]] = OrderedDict()
        self._transient_vectors: list[list[float]] = []

    def __reduce__(self):
        raise TypeError("EPHEMERAL_WEB_PASSAGE_RANKER_IS_TRANSIENT_NON_SERIALIZABLE")

    def __getstate__(self):
        raise TypeError("EPHEMERAL_WEB_PASSAGE_RANKER_IS_TRANSIENT_NON_SERIALIZABLE")

    def clear_vector_cache(self) -> None:
        """Clear all pure-RAM memoized vectors (called on purge_work or shutdown)."""
        with self._lru_lock:
            self._vector_lru.clear()
        self._transient_vectors.clear()

    def vector_cache_size(self) -> int:
        with self._lru_lock:
            return len(self._vector_lru)

    def _lru_get(self, text_sha: str) -> list[float] | None:
        key = (self.model_id, text_sha)
        with self._lru_lock:
            vec = self._vector_lru.get(key)
            if vec is not None:
                self._vector_lru.move_to_end(key)
            return vec

    def _lru_put(self, text_sha: str, vec: list[float]) -> None:
        key = (self.model_id, text_sha)
        with self._lru_lock:
            self._vector_lru[key] = vec
            self._vector_lru.move_to_end(key)
            while len(self._vector_lru) > self._vector_lru_max:
                self._vector_lru.popitem(last=False)

    def _call_loopback_embeddings(self, texts: list[str]) -> list[list[float]]:
        if self._embed_fn is not None:
            return self._embed_fn(texts)

        payload = json.dumps({"model": self.model_id, "input": texts}, ensure_ascii=False).encode("utf-8")
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout_s)
        try:
            conn.request("POST", "/v1/embeddings", body=payload, headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            if resp.status != 200:
                raise RuntimeError(f"EMBEDDING_HTTP_{resp.status}")
            raw = resp.read(8_000_000)
            data = json.loads(raw.decode("utf-8"))
            rows = sorted(data.get("data") or [], key=lambda r: int(r.get("index", 0)))
            vectors = [row["embedding"] for row in rows]
            if len(vectors) != len(texts):
                raise RuntimeError("EMBEDDING_COUNT_MISMATCH")
            return vectors
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _embed_with_memoization(self, items: list[tuple[str, str]]) -> tuple[list[list[float]], int, int]:
        """Resolve embeddings for [(text_sha256, text), ...] via bounded RAM LRU before calling :1234."""
        resolved: list[list[float] | None] = [None] * len(items)
        miss_positions: list[int] = []
        miss_texts: list[str] = []
        miss_shas: list[str] = []
        hits = 0

        for idx, (sha, txt) in enumerate(items):
            cached = self._lru_get(sha)
            if cached is not None:
                resolved[idx] = cached
                hits += 1
            else:
                miss_positions.append(idx)
                miss_texts.append(txt)
                miss_shas.append(sha)

        misses = len(miss_texts)
        if miss_texts:
            computed = self._call_loopback_embeddings(miss_texts)
            if len(computed) != len(miss_texts):
                raise RuntimeError("EMBEDDING_COUNT_MISMATCH")
            for pos, sha, vec in zip(miss_positions, miss_shas, computed):
                resolved[pos] = vec
                self._lru_put(sha, vec)

        return [v for v in resolved if v is not None], hits, misses

    def rank(
        self,
        query: str,
        items: list[PublicWebEvidenceItem] | tuple[PublicWebEvidenceItem, ...],
        *,
        mode: str = "QUICK",
        max_tokens: int = MAX_TOTAL_TOKENS,
    ) -> RerankOutcome:
        t0 = time.monotonic()
        top_k = 6 if str(mode).upper() == "DEEP" else 4
        chunks, dedup_dropped = _round_robin_fair_chunks(items, max_chunks=MAX_CHUNKS)

        if not chunks:
            return RerankOutcome(
                mode="BM25_FALLBACK",
                embedding_model=self.model_id,
                total_chunks_considered=0,
                total_tokens=0,
                passages=(),
                dedup_dropped=dedup_dropped,
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 3),
            )

        texts = [c["text"] for c in chunks]
        lexical_scores = _bm25_scores(query, texts)
        cosine_scores = [0.0] * len(chunks)
        used_mode = "BM25_FALLBACK"
        cache_hits = 0
        cache_misses = 0

        try:
            try:
                q_sha = hashlib.sha256(f"Q::{query}".encode("utf-8")).hexdigest()
                embed_pairs = [(q_sha, query), *[(c["chunk_sha256"], c["text"]) for c in chunks]]
                vectors, cache_hits, cache_misses = self._embed_with_memoization(embed_pairs)
                self._transient_vectors = list(vectors)
                q_vec = self._transient_vectors[0]
                for idx, d_vec in enumerate(self._transient_vectors[1:]):
                    # RET-05: Sharpened raw clamped cosine [0, 1] instead of flat (sim + 1) / 2.
                    sim = _cosine_similarity(q_vec, d_vec)
                    cosine_scores[idx] = max(0.0, sim)
                used_mode = "EMBEDDING_HYBRID"
            except (OSError, socket.timeout, TimeoutError, http.client.HTTPException, RuntimeError, KeyError, ValueError):
                used_mode = "BM25_FALLBACK"

            rrf_scores = (
                _normalized_rrf_bonus(cosine_scores, lexical_scores)
                if used_mode == "EMBEDDING_HYBRID"
                else [0.0] * len(chunks)
            )

            scored_indices: list[tuple[float, int]] = []
            for idx in range(len(chunks)):
                if used_mode == "EMBEDDING_HYBRID":
                    combined = 0.65 * cosine_scores[idx] + 0.25 * lexical_scores[idx] + 0.10 * rrf_scores[idx]
                else:
                    combined = lexical_scores[idx]
                scored_indices.append((combined, idx))

            scored_indices.sort(key=lambda pair: (-pair[0], pair[1]))

            selected: list[RankedWebPassage] = []
            used_tokens = 0
            for combined, idx in scored_indices:
                if len(selected) >= top_k:
                    break
                ch = chunks[idx]
                tok = estimate_tokens(ch["text"])
                if selected and (used_tokens + tok) > max_tokens:
                    continue
                if not selected and tok > max_tokens:
                    ch_text = ch["text"][: max_tokens * 2]
                    tok = estimate_tokens(ch_text)
                else:
                    ch_text = ch["text"]

                enveloped, _boundary = wrap_untrusted_web_evidence(
                    ch_text,
                    evidence_id=ch["evidence_id"],
                    domain=ch["domain"],
                )
                selected.append(
                    RankedWebPassage(
                        evidence_id=ch["evidence_id"],
                        domain=ch["domain"],
                        title=ch["title"],
                        canonical_url=ch["url"],
                        text=ch_text,
                        enveloped_text=enveloped,
                        score=round(combined, 6),
                        cosine_score=round(cosine_scores[idx], 6),
                        lexical_score=round(lexical_scores[idx], 6),
                        estimated_tokens=tok,
                    )
                )
                used_tokens += tok

            return RerankOutcome(
                mode=used_mode,
                embedding_model=self.model_id,
                total_chunks_considered=len(chunks),
                total_tokens=used_tokens,
                passages=tuple(selected),
                dedup_dropped=dedup_dropped,
                vector_cache_hits=cache_hits,
                vector_cache_misses=cache_misses,
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 3),
            )
        finally:
            # Unconditionally wipe transient working vector list before returning.
            self._transient_vectors.clear()
