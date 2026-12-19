"""Contract Test 04: Unified 768-dim /v1/embeddings endpoint, RAG recall, and BM25 fallback."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import tempfile
import threading
import unittest

from xcsoa_ext_public_web_kb.commons_adapters import PublicWebEvidenceItem
from xcsoa_ext_public_web_kb.ephemeral_reranker import EphemeralWebPassageRanker
from xcsoa_runtime.l3.playbook_matcher import L3PlaybookMatcher, make_lmstudio_embedding_fn
from xcsoa_runtime.memory.person_vault_ltm import PersonVaultLTM, embed_text_local_1234
from xcsoa_runtime.model_provider.embedding_endpoint import (
    EXPECTED_EMBEDDING_DIM,
    check_embedding_health,
    resolve_embedding_config,
)
from xcsoa_runtime.supervision.bundled_runtime_supervisor import BundledRuntimeSupervisor


def _deterministic_768_vec(text: str) -> list[float]:
    vec = [0.0] * EXPECTED_EMBEDDING_DIM
    lower = text.lower()
    for ch in lower[:256]:
        idx = ord(ch) % EXPECTED_EMBEDDING_DIM
        vec[idx] += 1.0
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


class _EmbeddingStubHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        _ = (format, args)

    def do_POST(self) -> None:
        if self.path != "/v1/embeddings":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        raw_in = body.get("input", "")
        inputs = raw_in if isinstance(raw_in, list) else [str(raw_in)]
        rows = [{"object": "embedding", "index": i, "embedding": _deterministic_768_vec(str(t))} for i, t in enumerate(inputs)]
        out = json.dumps({"object": "list", "data": rows, "model": body.get("model", "")}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


class TestEmbeddingEndpointAndRecall(unittest.TestCase):
    def test_personal_solo_default_port_is_11234(self) -> None:
        cfg = resolve_embedding_config(edition="personal_solo", env={})
        self.assertEqual(cfg.host, "127.0.0.1")
        self.assertEqual(cfg.port, 11234)
        sup = BundledRuntimeSupervisor("/nonexistent/llama-server", "/nonexistent/model.gguf", config=resolve_embedding_config(edition="enterprise", env={}))
        with self.assertRaises(ValueError):
            sup.start()

    def test_v1_embeddings_768d_and_bm25_fallback(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _EmbeddingStubHandler)
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        prev_port = os.environ.get("XUANWU_EMBEDDING_PORT")
        os.environ["XUANWU_EMBEDDING_PORT"] = str(port)
        try:
            health = check_embedding_health()
            self.assertTrue(health["ok"])
            self.assertEqual(health["dim"], 768)

            vec = embed_text_local_1234("背单词计划与每日复盘")
            self.assertEqual(len(vec), 768)

            embed_fn = make_lmstudio_embedding_fn()
            matcher = L3PlaybookMatcher(embed_fn=embed_fn)
            self.assertEqual(len(embed_fn("每天提醒学习打卡")), 768)
            self.assertIsInstance(matcher.playbooks, list)

            with tempfile.TemporaryDirectory() as td:
                ltm = PersonVaultLTM(workspace_root=Path(td))
                ltm.ensure_initialized("owner")
                self.assertTrue((Path(td) / "PersonVault" / "owner" / "long_term_memory" / "personal.md").is_file())

            items = [
                PublicWebEvidenceItem(
                    evidence_id="s1",
                    source_base="arxiv",
                    title="Quantum Optics",
                    canonical_url="https://example.invalid/1",
                    domain="example.invalid",
                    fetched_at="2026-12-19T00:00:00Z",
                    published_at="2026-12-19",
                    raw_sha256="a" * 64,
                    clean_sha256="b" * 64,
                    clean_text="Quantum harmonic oscillator modes and cavity coupling in superconducting circuits.",
                    enveloped_text="Quantum harmonic oscillator modes and cavity coupling in superconducting circuits.",
                ),
                PublicWebEvidenceItem(
                    evidence_id="s2",
                    source_base="web",
                    title="Cooking Soup",
                    canonical_url="https://example.invalid/2",
                    domain="example.invalid",
                    fetched_at="2026-12-19T00:00:00Z",
                    published_at="2026-12-19",
                    raw_sha256="c" * 64,
                    clean_sha256="d" * 64,
                    clean_text="Boil carrots and potatoes gently for thirty minutes with salt.",
                    enveloped_text="Boil carrots and potatoes gently for thirty minutes with salt.",
                ),
            ]
            ranker = EphemeralWebPassageRanker(port=port)
            dense_res = ranker.rank(query="quantum cavity oscillator", items=items)
            self.assertTrue(dense_res.passages)
            self.assertEqual(dense_res.passages[0].evidence_id, "s1")

            fallback_ranker = EphemeralWebPassageRanker(port=1, timeout_s=0.3)
            bm25_res = fallback_ranker.rank(query="quantum cavity oscillator", items=items)
            self.assertTrue(bm25_res.passages)
            self.assertEqual(bm25_res.passages[0].evidence_id, "s1")
        finally:
            if prev_port is None:
                os.environ.pop("XUANWU_EMBEDDING_PORT", None)
            if prev_port is not None:
                os.environ["XUANWU_EMBEDDING_PORT"] = prev_port
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
