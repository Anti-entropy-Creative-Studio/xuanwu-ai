"""Isolated zero-pollution Stage-A Public Web Knowledge Base extension for Xuanwu R03 V2.3.

Provides a read-only public commons knowledge retrieval subsystem with:
- Strict 6-commons domain allowlist and zero-auth / zero-PII egress policy (WO-01)
- HumanCadenceGovernor with global concurrency=1 and 1.8-3.5s random jitter (WO-01)
- DNS-pinned anti-SSRF SafeWebFetcher with 1.5s fast skip and O_NOFOLLOW WebEphemeralCache (WO-02)
- Four-layer anti-poisoning DOM/Unicode/wire sanitizer and nonce envelope (WO-03)
- Docker dual-kernel (Lightpanda + Headless WebKit) stateless renderer client (WO-04)
- Six public commons adapters and :1234 in-memory ephemeral vector reranker (WO-05)
- Router-governed WebRouteGate and WEB_TAINTED three physical hard locks (WO-06)
- Zero-diff RuntimeToolRegistry host port & turn decorator bridge (WO-07)
"""
from __future__ import annotations

__all__ = [
    "__version__",
]

__version__ = "2.3.0-stage-a-isolated"
