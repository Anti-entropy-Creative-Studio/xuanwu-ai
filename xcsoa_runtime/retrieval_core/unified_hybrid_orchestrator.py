"""Unified hybrid retrieval orchestrator closing F0 -> L1..L5 -> 4-Way RRF -> Overwatch EPOCH_V1045_CLEAN.

Fixes MISS-09, MISS-10, ARCH-12, TRAP-07:
- Composite 6-axis recall cache key:
  `(scope_id, principal_id, cabin_epoch, acl_view_version, m03_bitmap_hash, query_sha256)`.
- F0 distillation commit automatically bumps `acl_view_version` for the target scope so
  stale pre-distillation or pre-ratchet cached recalls can NEVER be served.
- Four-way weighted RRF (`Dense`, `FTS5_BM25`, `Exact_Literal_P09`, `Lineage_Recency`)
  bounded via `heapq.nlargest` for predictable P99 latency and bounded memory.
- Strict FTS5 SQL identifier whitelist `^[A-Za-z0-9_]+$`.

Zero elif, every function AST <= 4, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import heapq
import re
import threading
from types import MappingProxyType
from typing import Any, Callable, Mapping, Sequence

_SAFE_FTS_IDENT_RE = re.compile(r"^[A-Za-z0-9_]+$")
RRF_K = 60

FOUR_WAY_WEIGHTS: Mapping[str, float] = MappingProxyType({
    "DENSE_COSINE": 1.15,
    "FTS5_BM25": 1.00,
    "EXACT_LITERAL_P09": 1.10,
    "LINEAGE_RECENCY": 0.85,
})


def is_safe_fts_identifier(table_name: str) -> bool:
    return bool(_SAFE_FTS_IDENT_RE.fullmatch(str(table_name or "")))


def compute_m03_bitmap_hash(bitmap: Mapping[str, int]) -> str:
    canonical = ",".join(f"{k}:{int(v)}" for k, v in sorted(bitmap.items()))
    return hashlib.blake2b(canonical.encode("utf-8"), digest_size=8).hexdigest()


@dataclass(frozen=True, slots=True)
class CompositeRecallCacheKey:
    scope_id: str
    principal_id: str
    cabin_epoch: int
    acl_view_version: int
    m03_bitmap_hash: str
    query_sha256: str


def fuse_four_way_rrf_nlargest(
    *,
    dense_hits: Sequence[Any] = (),
    fts_hits: Sequence[Any] = (),
    literal_p09_hits: Sequence[Any] = (),
    lineage_hits: Sequence[Any] = (),
    top_k: int = 12,
    k: int = RRF_K,
) -> tuple[Any, ...]:
    """Fuse 4 retrieval channels with weighted RRF and return bounded Top-K via heapq.nlargest."""
    channels = (
        ("DENSE_COSINE", dense_hits),
        ("FTS5_BM25", fts_hits),
        ("EXACT_LITERAL_P09", literal_p09_hits),
        ("LINEAGE_RECENCY", lineage_hits),
    )
    scores: dict[str, float] = {}
    exemplars: dict[str, Any] = {}
    for ch_name, rows in channels:
        weight = FOUR_WAY_WEIGHTS[ch_name]
        for rank_idx, item in enumerate(rows, start=1):
            doc_id = str(getattr(item, "doc_id", None) or (item.get("doc_id") if isinstance(item, Mapping) else item))
            scores[doc_id] = scores.get(doc_id, 0.0) + weight / float(k + rank_idx)
            exemplars.setdefault(doc_id, item)
    limit = max(1, int(top_k))
    best = heapq.nlargest(limit, scores.items(), key=lambda kv: (kv[1], kv[0]))
    return tuple((exemplars[doc_id], score) for doc_id, score in best)


class UnifiedHybridOrchestrator:
    """Thread-safe coordinator binding F0 commits, cabin epoch ratchets, composite cache & 4-way RRF."""

    def __init__(self, max_cache_entries: int = 256) -> None:
        self._lock = threading.RLock()
        self._max_entries = max(16, int(max_cache_entries))
        self._scope_versions: dict[str, int] = {}
        self._cache: OrderedDict[CompositeRecallCacheKey, tuple[Any, ...]] = OrderedDict()

    def current_view_version(self, scope_id: str) -> int:
        with self._lock:
            return int(self._scope_versions.get(str(scope_id), 1))

    def notify_f0_distillation_commit(
        self,
        scope_id: str,
        *,
        overwatch_emitter: Callable[[dict[str, Any]], None] | None = None,
    ) -> int:
        """Increment scope acl_view_version on F0 write so stale cache entries miss immediately."""
        sid = str(scope_id)
        with self._lock:
            nxt = self._scope_versions.get(sid, 1) + 1
            self._scope_versions[sid] = nxt
            stale = [k for k in self._cache if k.scope_id == sid and k.acl_view_version < nxt]
            for k in stale:
                self._cache.pop(k, None)
        if callable(overwatch_emitter):
            overwatch_emitter({
                "epoch_partition": "EPOCH_V1045_CLEAN",
                "scope_id": sid,
                "acl_view_version": nxt,
            })
        return nxt

    def recall_four_way_fenced(
        self,
        *,
        scope_id: str,
        principal_id: str,
        cabin_epoch: int,
        m03_bitmap: Mapping[str, int],
        query: str,
        compute_fn: Callable[[], tuple[Any, ...]],
    ) -> tuple[str, tuple[Any, ...]]:
        q_sha = hashlib.blake2b(str(query or "").encode("utf-8"), digest_size=8).hexdigest()
        key = CompositeRecallCacheKey(
            scope_id=str(scope_id),
            principal_id=str(principal_id),
            cabin_epoch=int(cabin_epoch),
            acl_view_version=self.current_view_version(scope_id),
            m03_bitmap_hash=compute_m03_bitmap_hash(m03_bitmap),
            query_sha256=q_sha,
        )
        with self._lock:
            hit = self._cache.get(key)
            if hit is not None:
                self._cache.move_to_end(key)
                return "CACHE_HIT", hit
        computed = tuple(compute_fn())
        if self.current_view_version(scope_id) != key.acl_view_version:
            return "STALE_VIEW_VERSION_DISCARDED", ()
        with self._lock:
            self._cache[key] = computed
            self._cache.move_to_end(key)
            if len(self._cache) > self._max_entries:
                self._cache.popitem(last=False)
        return "COMPUTED_AND_CACHED", computed

    def cache_size(self) -> int:
        with self._lock:
            return len(self._cache)
