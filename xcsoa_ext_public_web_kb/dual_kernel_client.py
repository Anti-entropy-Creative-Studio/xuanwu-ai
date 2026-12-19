"""WO-04: Host-side read-only client for the 127.0.0.1:18090 Docker dual-kernel sandbox.

Design invariants:
- Strictly communicates with loopback 127.0.0.1:<port> via http.client.HTTPConnection (zero proxy).
- Double-checks AllowlistPolicy and SSRF host rules on host before dispatching to container.
- Fast 0.3s health probe: if Docker container is stopped or unreachable, degrades gracefully
  with SANDBOX_UNAVAILABLE_DEGRADED in <0.5s without stalling or crashing the host.
- All actual render calls pass through HumanCadenceGovernor (concurrency=1 + human jitter).
"""
from __future__ import annotations

from dataclasses import dataclass
import http.client
import json
import socket
import time
from typing import Any

from .allowlist_policy import AllowlistPolicy, DomainNotAllowlistedError
from .cadence_governor import CadenceBudgetExhaustedError, HumanCadenceGovernor
from .safe_fetcher import SSRFBlockedError, _check_url_for_ssrf_host


DEFAULT_SANDBOX_HOST = "127.0.0.1"
DEFAULT_SANDBOX_PORT = 18090
DEFAULT_PROBE_TIMEOUT_S = 0.3
DEFAULT_RENDER_TIMEOUT_MS = 6000
MAX_RENDER_RESPONSE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class DualKernelRenderResult:
    status: str  # OK | SANDBOX_UNAVAILABLE_DEGRADED | RENDER_FAILED | CADENCE_BUDGET_EXHAUSTED
    url: str
    engine: str
    html: str = ""
    elapsed_s: float = 0.0
    error_detail: str = ""


class DualKernelSandboxClient:
    """Loopback client to ops/docker/public_web_dual_kernel (Lightpanda + WebKit)."""

    def __init__(
        self,
        *,
        host: str = DEFAULT_SANDBOX_HOST,
        port: int = DEFAULT_SANDBOX_PORT,
        policy: AllowlistPolicy | None = None,
        governor: HumanCadenceGovernor | None = None,
        probe_timeout_s: float = DEFAULT_PROBE_TIMEOUT_S,
    ):
        if host != "127.0.0.1":
            raise ValueError("DUAL_KERNEL_CLIENT_LOOPBACK_ONLY")
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("DUAL_KERNEL_CLIENT_INVALID_PORT")
        self.host = host
        self.port = port
        self.policy = policy or AllowlistPolicy()
        self.governor = governor or HumanCadenceGovernor()
        self.probe_timeout_s = float(probe_timeout_s)

    def probe_health(self) -> dict[str, Any]:
        """Fast <=0.3s health check against 127.0.0.1:18090/healthz."""
        t0 = time.monotonic()
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.probe_timeout_s)
        try:
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            raw = resp.read(4096)
            if resp.status == 200:
                payload = json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(payload, dict) and payload.get("ok") is True:
                    return {
                        "ok": True,
                        "engines": payload.get("engines", []),
                        "lightpanda_present": bool(payload.get("lightpanda_present", False)),
                        "lightpanda_runnable": bool(payload.get("lightpanda_runnable", False)),
                        "lightpanda_version": str(payload.get("lightpanda_version") or ""),
                        "webkit_pool_ready": bool(payload.get("webkit_pool_ready", False)),
                        "allowed_hosts_count": int(payload.get("allowed_hosts_count") or 0),
                        "elapsed_s": time.monotonic() - t0,
                    }
            return {
                "ok": False,
                "error": f"HTTP_{resp.status}",
                "elapsed_s": time.monotonic() - t0,
            }
        except (OSError, socket.timeout, TimeoutError, http.client.HTTPException, json.JSONDecodeError) as exc:
            return {
                "ok": False,
                "error": f"{type(exc).__name__}",
                "elapsed_s": time.monotonic() - t0,
            }
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def render_spa(
        self,
        url: str,
        *,
        timeout_ms: int = DEFAULT_RENDER_TIMEOUT_MS,
        prefer_engine: str = "auto",
        acquire_cadence: bool = True,
    ) -> DualKernelRenderResult:
        """Render an allowlisted SPA page via Lightpanda -> WebKit cascade with graceful degradation."""
        t0 = time.monotonic()

        # 1. Host-side SSRF + allowlist enforcement BEFORE touching sandbox.
        _check_url_for_ssrf_host(url)
        validated = self.policy.validate_url(url)

        # 2. Fast <=0.3s probe so stopped Docker never stalls Xuanwu.
        health = self.probe_health()
        if not health.get("ok"):
            return DualKernelRenderResult(
                status="SANDBOX_UNAVAILABLE_DEGRADED",
                url=validated.url,
                engine="static_fallback",
                elapsed_s=time.monotonic() - t0,
                error_detail=str(health.get("error") or "SANDBOX_OFFLINE"),
            )

        # 3. Acquire HumanCadenceGovernor exclusive slot unless reusing same-URL fetch lease (RET-02).
        if not acquire_cadence:
            return self._call_render_rpc(
                validated.url,
                timeout_ms=timeout_ms,
                prefer_engine=prefer_engine,
                t0=t0,
            )

        try:
            with self.governor.acquire(host=validated.host):
                return self._call_render_rpc(
                    validated.url,
                    timeout_ms=timeout_ms,
                    prefer_engine=prefer_engine,
                    t0=t0,
                )
        except CadenceBudgetExhaustedError as exc:
            return DualKernelRenderResult(
                status="CADENCE_BUDGET_EXHAUSTED",
                url=validated.url,
                engine="none",
                elapsed_s=time.monotonic() - t0,
                error_detail=str(exc),
            )

    def _call_render_rpc(
        self,
        safe_url: str,
        *,
        timeout_ms: int,
        prefer_engine: str,
        t0: float,
    ) -> DualKernelRenderResult:
        bounded_ms = min(max(int(timeout_ms), 1500), 8000)
        http_timeout = (bounded_ms / 1000.0) + 1.5
        body_bytes = json.dumps(
            {"url": safe_url, "timeout_ms": bounded_ms, "prefer_engine": prefer_engine},
            ensure_ascii=False,
        ).encode("utf-8")

        conn = http.client.HTTPConnection(self.host, self.port, timeout=http_timeout)
        try:
            conn.request(
                "POST",
                "/v1/render",
                body=body_bytes,
                headers={"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            raw = resp.read(MAX_RENDER_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RENDER_RESPONSE_BYTES:
                return DualKernelRenderResult(
                    status="RENDER_FAILED",
                    url=safe_url,
                    engine="none",
                    elapsed_s=time.monotonic() - t0,
                    error_detail="RENDER_RESPONSE_TOO_LARGE",
                )
            payload = json.loads(raw.decode("utf-8", errors="replace"))
            if resp.status == 200 and isinstance(payload, dict) and payload.get("ok") is True:
                _dk_res = DualKernelRenderResult(
                    status="OK",
                    url=safe_url,
                    engine=str(payload.get("engine") or "unknown"),
                    html=str(payload.get("html") or ""),
                    elapsed_s=time.monotonic() - t0,
                )
                try:
                    import hashlib as _hl
                    from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
                    _h_sha = _hl.sha256(_dk_res.html.encode("utf-8", errors="replace")).hexdigest()
                    _fk = "LIGHTPANDA_1_1_0" if "lightpanda" in _dk_res.engine.lower() else "PLAYWRIGHT_WEBKIT_FALLBACK"
                    _ow_tap(tap_id=12, layer_enum=9, origin_db_family="PUBLIC_WEB_18090_WIRE", origin_db_relpath="web_crawler_preclean/raw_wire/dual_kernel.warc.gz", origin_table_or_stream="warc_response_member", origin_primary_key=f"dk:{_h_sha[:24]}", origin_row_sha256=_h_sha, primary_keys={"canonical_url": safe_url}, numeric_telemetry={"http_status": 200, "latency_ms": round(_dk_res.elapsed_s * 1000.0, 2)}, payload={"tap12_stage": "DUAL_KERNEL_RENDER", "canonical_url": safe_url, "final_landed_url": safe_url, "fetch_kernel": _fk, "engine": _dk_res.engine, "rendered_html": _dk_res.html[:262144], "raw_sha256": _h_sha}, fact_plane_bitmap=0b11, ring_name="public_web")
                except Exception:
                    pass
                return _dk_res
            if resp.status == 403:
                err_msg = str((payload or {}).get("error") or "SANDBOX_POLICY_FORBIDDEN")
                if "INTERNAL_HOST" in err_msg or "NON_PUBLIC_IP" in err_msg:
                    raise SSRFBlockedError(err_msg)
                raise DomainNotAllowlistedError(err_msg)
            return DualKernelRenderResult(
                status="RENDER_FAILED",
                url=safe_url,
                engine="none",
                elapsed_s=time.monotonic() - t0,
                error_detail=str((payload or {}).get("error") or f"HTTP_{resp.status}"),
            )
        except (SSRFBlockedError, DomainNotAllowlistedError):
            raise
        except (OSError, socket.timeout, TimeoutError, http.client.HTTPException, json.JSONDecodeError) as exc:
            return DualKernelRenderResult(
                status="SANDBOX_UNAVAILABLE_DEGRADED",
                url=safe_url,
                engine="static_fallback",
                elapsed_s=time.monotonic() - t0,
                error_detail=f"{type(exc).__name__}",
            )
        finally:
            try:
                conn.close()
            except Exception:
                pass
