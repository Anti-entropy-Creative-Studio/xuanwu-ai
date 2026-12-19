"""Zero ``if-elif`` L3 Playbook matcher over the shared Semantic Initial Router.

Playbooks are declared in ``prompts/l3_playbooks_v1.json``. Each playbook anchor (plus exemplars and
optional F0 habit summaries) is embedded once via the resident ``:1234`` 768-d embedding model and
cached in-process; the query is then scored by dense cosine (sparse char n-gram fallback when the
embedding endpoint is unavailable). The scored playbooks are also fed to
``evaluate_semantic_initial_route`` as ``context_candidates`` so the routing decision record is the same
one used by the rest of the harness.
"""
from __future__ import annotations

from functools import lru_cache
import json
import pathlib
import threading
import urllib.request
from typing import Any, Callable

from xcsoa_runtime.model_provider.embedding_endpoint import (
    DEFAULT_EMBEDDING_MODEL,
    resolve_embedding_config,
)

PLAYBOOKS_PATH = pathlib.Path(__file__).resolve().parents[1] / "prompts" / "l3_playbooks_v1.json"
DEFAULT_EMBEDDING_URL = resolve_embedding_config().url

EmbedFn = Callable[[str], "list[float] | tuple[float, ...]"]


@lru_cache(maxsize=4)
def _load_playbooks_cached(path_str: str, mtime_ns: int) -> dict[str, Any]:
    return json.loads(pathlib.Path(path_str).read_text(encoding="utf-8"))


def load_playbook_catalog(path: pathlib.Path | str | None = None) -> dict[str, Any]:
    p = pathlib.Path(path) if path is not None else PLAYBOOKS_PATH
    return _load_playbooks_cached(str(p), p.stat().st_mtime_ns)


def make_lmstudio_embedding_fn(
    url: str | None = None,
    model: str | None = None,
    *,
    timeout: float = 4.0,
    cache_size: int = 256,
) -> EmbedFn:
    """Return a cached embed(text) callable against the configured loopback /v1/embeddings endpoint.

    Read-only inference only: never loads, unloads or swaps models.
    """
    cfg = resolve_embedding_config()
    target_url = url or cfg.url
    target_model = model or cfg.model
    lock = threading.Lock()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    @lru_cache(maxsize=cache_size)
    def _embed(text: str) -> tuple[float, ...]:
        body = json.dumps({"model": target_model, "input": text}).encode("utf-8")
        req = urllib.request.Request(target_url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        with opener.open(req, timeout=timeout) as resp:  # noqa: S310 - fixed loopback URL, no proxy
            data = json.loads(resp.read().decode("utf-8"))
        vec = ((data.get("data") or [{}])[0]).get("embedding")
        if not isinstance(vec, list) or not vec:
            raise ValueError("EMBEDDING_VECTOR_MISSING")
        return tuple(float(x) for x in vec)

    def embed(text: str) -> tuple[float, ...]:
        with lock:
            return _embed(str(text or "")[:2000])

    embed.cache_info = _embed.cache_info  # type: ignore[attr-defined]
    return embed


def _playbook_texts(pb: dict[str, Any]) -> list[str]:
    return [str(pb.get("semantic_anchor_text") or ""), str(pb.get("title") or ""),
            *[str(x) for x in (pb.get("semantic_exemplars") or ())]]


class L3PlaybookMatcher:
    """Score a fuzzy leader instruction against declarative playbooks (no keyword branches)."""

    def __init__(self, *, catalog: dict[str, Any] | None = None, embed_fn: EmbedFn | None = None) -> None:
        self.catalog = catalog if catalog is not None else load_playbook_catalog()
        self.embed_fn = embed_fn
        self._anchor_vectors: dict[str, list[tuple[float, ...]]] = {}

    @property
    def playbooks(self) -> list[dict[str, Any]]:
        return [pb for pb in (self.catalog.get("playbooks") or ()) if isinstance(pb, dict) and pb.get("playbook_id")]

    def playbook(self, playbook_id: str) -> dict[str, Any] | None:
        return next((pb for pb in self.playbooks if pb["playbook_id"] == playbook_id), None)

    def _safe_embed(self, text: str) -> tuple[float, ...] | None:
        if not callable(self.embed_fn):
            return None
        try:
            vec = self.embed_fn(text)
        except Exception:
            return None
        return tuple(vec) if vec else None

    def _anchors(self, pb: dict[str, Any]) -> list[tuple[float, ...]]:
        pid = pb["playbook_id"]
        if pid not in self._anchor_vectors:
            vecs = [self._safe_embed(t) for t in _playbook_texts(pb) if t]
            self._anchor_vectors[pid] = [v for v in vecs if v]
        return self._anchor_vectors[pid]

    def _score_playbook(self, query: str, q_dense: tuple[float, ...] | None, pb: dict[str, Any],
                        habit_vecs: list[tuple[float, ...]]) -> dict[str, Any]:
        from xcsoa_runtime.context.derived.semantic_initial_router import (
            _char_ngram_vector, _dense_list_cosine, _sparse_cosine,
        )
        q_sparse = _char_ngram_vector(query)
        sparse = max((_sparse_cosine(q_sparse, _char_ngram_vector(t)) for t in _playbook_texts(pb) if t), default=0.0)
        anchors = self._anchors(pb) if q_dense is not None else []
        dense = max((_dense_list_cosine(q_dense, v) for v in anchors), default=0.0) if q_dense is not None else 0.0
        habit = max((_dense_list_cosine(v, a) for v in habit_vecs for a in anchors), default=0.0)
        weight = float((self.catalog.get("matching") or {}).get("f0_habit_weight", 0.15))
        mode = "DENSE_768" if anchors else "SPARSE_NGRAM"
        base = dense if anchors else sparse
        return {"playbook_id": pb["playbook_id"], "dense_cosine": round(dense, 4), "sparse_cosine": round(sparse, 4),
                "habit_boost": round(habit * weight, 4), "score": round(min(1.0, base + habit * weight), 4),
                "mode": mode}

    def match(self, text: str, *, f0_habits: list[str] | tuple[str, ...] = ()) -> dict[str, Any]:
        """Return the best playbook with a router decision record and a pre-filled draft."""
        from xcsoa_runtime.context.derived.semantic_initial_router import evaluate_semantic_initial_route
        query = str(text or "").strip()
        q_dense = self._safe_embed(query) if query else None
        habit_vecs = [v for v in (self._safe_embed(h) for h in f0_habits if h) if v]
        scored = sorted((self._score_playbook(query, q_dense, pb, habit_vecs) for pb in self.playbooks),
                        key=lambda s: (-s["score"], s["playbook_id"]))
        matching = self.catalog.get("matching") or {}
        best = scored[0] if scored else None
        threshold = float(matching.get("dense_match_threshold" if (best and best["mode"] == "DENSE_768")
                                       else "sparse_match_threshold", 0.5))
        candidates = [
            {"handle": s["playbook_id"], "summary": (self.playbook(s["playbook_id"]) or {}).get("semantic_anchor_text", ""),
             "kind": "L3_PLAYBOOK", "dense_cosine": s["score"], "target_ref": s["playbook_id"],
             "action_hint": "L3_COMMIT_CARD:" + s["playbook_id"], "relation_signal": 0.85}
            for s in scored
        ]
        decision = evaluate_semantic_initial_route(query, context_candidates=candidates,
                                                   query_embedding_fn=None) if query else None
        matched = bool(best and best["score"] >= threshold)
        pb = self.playbook(best["playbook_id"]) if matched else None
        return {
            "matched": matched,
            "playbook_id": pb["playbook_id"] if pb else None,
            "playbook": pb,
            "score": best["score"] if best else 0.0,
            "threshold": threshold,
            "mode": best["mode"] if best else "NONE",
            "scored": scored,
            "router_action": getattr(decision, "action", None),
            "router_top_hit_rate": getattr(decision, "top_hit_rate", None),
        }
