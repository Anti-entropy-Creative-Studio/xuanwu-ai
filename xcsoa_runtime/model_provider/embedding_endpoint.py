"""Unified 768-dim OpenAI-compatible `/v1/embeddings` loopback resolver (WP-EMBED-3).

Strictly zero elif chains, <= 4 branches per function, zero Emoji.
Default ports by edition:
- personal_solo -> 127.0.0.1:11234 (never touches production LM Studio :1234)
- enterprise    -> 127.0.0.1:1234  (compatible with resident enterprise server)
"""

from __future__ import annotations

from dataclasses import dataclass
import http.client
import json
import math
import os
from typing import Any

DEFAULT_EMBEDDING_HOST = "127.0.0.1"
DEFAULT_EMBEDDING_MODEL = "text-embedding-google_embeddinggemma-300m-qat"
EXPECTED_EMBEDDING_DIM = 768

EDITION_DEFAULT_PORT: dict[str, int] = {
    "personal_solo": 11234,
    "enterprise": 1234,
}


@dataclass(frozen=True)
class EmbeddingEndpointConfig:
    host: str
    port: int
    model: str
    path: str = "/v1/embeddings"

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}{self.path}"


def _parse_port(raw: str, fallback: int) -> int:
    try:
        val = int(raw)
        return val if 1 <= val <= 65535 else fallback
    except ValueError:
        return fallback


def resolve_embedding_config(
    edition: str | None = None,
    env: dict[str, str] | None = None,
) -> EmbeddingEndpointConfig:
    """Resolve loopback host, port, and model ID from env and edition table."""
    src = os.environ if env is None else env
    ed = str(edition or src.get("XUANWU_EDITION", "personal_solo")).strip().lower()
    default_port = EDITION_DEFAULT_PORT.get(ed, 11234)
    port = _parse_port(src.get("XUANWU_EMBEDDING_PORT", ""), default_port)
    model = src.get("XUANWU_EMBEDDING_MODEL", "").strip() or DEFAULT_EMBEDDING_MODEL
    return EmbeddingEndpointConfig(host=DEFAULT_EMBEDDING_HOST, port=port, model=model)


def _extract_vectors(payload: dict[str, Any]) -> list[list[float]]:
    rows = payload.get("data")
    if not isinstance(rows, list) or not rows:
        raise ValueError("EMBEDDING_RESPONSE_EMPTY_DATA")
    ordered = sorted(rows, key=lambda item: int(item.get("index", 0)) if isinstance(item, dict) else 0)
    vectors: list[list[float]] = []
    for item in ordered:
        vec = item.get("embedding") if isinstance(item, dict) else None
        if not isinstance(vec, list) or not vec:
            raise ValueError("EMBEDDING_VECTOR_MISSING")
        floats = [float(x) for x in vec]
        if not all(math.isfinite(x) for x in floats):
            raise ValueError("EMBEDDING_NON_FINITE_VALUE")
        vectors.append(floats)
    return vectors


def post_embeddings_v1(
    texts: list[str] | str,
    *,
    config: EmbeddingEndpointConfig | None = None,
    timeout_s: float = 10.0,
) -> list[list[float]]:
    """Call loopback OpenAI-compatible POST /v1/embeddings and validate finite floats."""
    cfg = config if config is not None else resolve_embedding_config()
    body = json.dumps({"model": cfg.model, "input": texts}, ensure_ascii=False).encode("utf-8")
    conn = http.client.HTTPConnection(cfg.host, cfg.port, timeout=timeout_s)
    try:
        conn.request("POST", cfg.path, body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status != 200:
            raise RuntimeError(f"EMBEDDING_HTTP_{resp.status}:{raw.decode('utf-8', errors='replace')[:160]}")
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
        return _extract_vectors(parsed)
    finally:
        conn.close()


def check_embedding_health(
    *,
    config: EmbeddingEndpointConfig | None = None,
    expected_dim: int = EXPECTED_EMBEDDING_DIM,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Probe loopback /v1/embeddings and assert expected vector dimensionality."""
    cfg = config if config is not None else resolve_embedding_config()
    try:
        vecs = post_embeddings_v1("xuanwu health probe", config=cfg, timeout_s=timeout_s)
        dim = len(vecs[0]) if vecs else 0
        return {
            "ok": dim == expected_dim,
            "dim": dim,
            "expected_dim": expected_dim,
            "endpoint": cfg.url,
            "model": cfg.model,
        }
    except Exception as exc:
        return {
            "ok": False,
            "dim": 0,
            "expected_dim": expected_dim,
            "endpoint": cfg.url,
            "model": cfg.model,
            "error": str(exc)[:200],
        }
