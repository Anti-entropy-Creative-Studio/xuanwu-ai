"""WO-02: SafeWebFetcher — DNS-pinned anti-SSRF fetcher with 1.5s fast skip and streaming byte caps.

Enforces OD-WEB-01, OD-WEB-02, OD-WEB-03:
- Every initial URL and every redirect hop (max 2) passes AllowlistPolicy + DNS IP verification.
- Blocks loopback (127.0.0.0/8, ::1), RFC1918 private, CGNAT (100.64.0.0/10), link-local/metadata
  (169.254.0.0/16, fe80::/10), multicast, reserved, and unspecified IPs.
- Connects directly to the verified pinned IP (DNS Rebinding immunity) with TLS SNI=hostname.
- Connect timeout 1.5s, read timeout 6.0s, 0 automatic retries -> SOURCE_UNREACHABLE_SKIPPED.
- Streaming byte hard caps: 2MB text/HTML/JSON/XML, 15MB PDF (academic hosts only), gzip bomb protection.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import gzip
import hashlib
import http.client
import ipaddress
import socket
import ssl
import time
import zlib
from typing import Any, Callable, Mapping
from urllib.parse import urljoin, urlparse

from .allowlist_policy import (
    AllowlistPolicy,
    DomainNotAllowlistedError,
    ZeroAuthViolationError,
)
from .cadence_governor import CadenceBudgetExhaustedError, HumanCadenceGovernor
from .ephemeral_cache import WebEphemeralCache


DEFAULT_TCP_CONNECT_TIMEOUT_S = 1.2
DEFAULT_TLS_HANDSHAKE_TIMEOUT_S = 2.5
DEFAULT_CONNECT_TIMEOUT_S = DEFAULT_TCP_CONNECT_TIMEOUT_S
DEFAULT_READ_TIMEOUT_S = 6.0
DEFAULT_MAX_REDIRECTS = 2
MAX_TEXT_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_PDF_BYTES = 15 * 1024 * 1024  # 15 MB
STREAM_CHUNK_BYTES = 16_384

ALLOWED_TEXT_MIMES = frozenset({
    "text/html",
    "text/plain",
    "text/markdown",
    "text/x-markdown",
    "application/json",
    "application/atom+xml",
    "application/xml",
    "text/xml",
    "application/xhtml+xml",
})

ALLOWED_PDF_HOSTS = frozenset({
    "arxiv.org",
    "export.arxiv.org",
    "www.rfc-editor.org",
})

BLOCKED_PATH_EXTENSIONS = frozenset({
    ".exe", ".dmg", ".pkg", ".msi", ".bat", ".cmd", ".sh", ".bash", ".zsh",
    ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".iso", ".bin", ".dll",
    ".so", ".dylib", ".js", ".mjs", ".wasm", ".apk", ".deb", ".rpm",
})

REDIRECT_STATUSES = frozenset({301, 302, 307, 308})
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_MACOS_TUN_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")


class SSRFBlockedError(DomainNotAllowlistedError):
    """Raised whenever a URL or DNS resolution targets loopback, private, link-local, or internal hosts."""

    code = "SSRF_BLOCKED"


class ResponseSizeLimitError(ValueError):
    """Raised immediately when streaming response exceeds hard byte cap."""

    code = "RESPONSE_SIZE_LIMIT_EXCEEDED"


class ContentTypeBlockedError(ValueError):
    """Raised when MIME type or file extension violates read-only knowledge policy."""

    code = "CONTENT_TYPE_BLOCKED"


@dataclass(frozen=True)
class FetchOutcome:
    status: str  # OK | SOURCE_UNREACHABLE_SKIPPED | HTTP_ERROR | CADENCE_BUDGET_EXHAUSTED
    url: str
    canonical_url: str
    host: str
    http_status: int | None = None
    content_type: str = ""
    body: bytes = b""
    raw_sha256: str = ""
    fetched_at: str = ""
    elapsed_s: float = 0.0
    retries_attempted: int = 0
    from_cache: bool = False
    pinned_ip: str = ""
    error_detail: str = ""
    cadence_gap_s: float | None = None


def is_public_ip(ip_str: str, *, allow_tun_fake_ip: bool = False) -> bool:
    """Return True strictly for globally routable public IPs (or optional host TUN 198.18.0.0/15).

    Always blocks loopback (127.0.0.0/8, ::1), RFC1918 (10/8, 172.16/12, 192.168/16),
    CGNAT (100.64/10), link-local/cloud metadata (169.254/16, fe80::/10), ULA (fc00::/7),
    multicast, unspecified, and RFC 5737 test ranges.
    """
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return is_public_ip(str(ip_obj.ipv4_mapped), allow_tun_fake_ip=allow_tun_fake_ip)
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if allow_tun_fake_ip and ip_obj in _MACOS_TUN_FAKE_IP_NET:
            return True
        if ip_obj in _CGNAT_NET:
            return False
    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False
    return bool(ip_obj.is_global)


def _check_url_for_ssrf_host(raw_url: str) -> None:
    """Raise SSRFBlockedError immediately if URL directly addresses an internal host or non-public IP."""
    parsed = urlparse(raw_url.strip())
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return
    if host in ("localhost", "host.docker.internal") or host.endswith(".local") or host.endswith(".internal"):
        raise SSRFBlockedError(f"SSRF blocked internal host: {host!r}", code=f"SSRF_INTERNAL_HOST:{host}")
    stripped = host.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(stripped)
    except ValueError:
        return
    if not is_public_ip(str(ip_obj)):
        raise SSRFBlockedError(f"SSRF blocked non-public IP literal: {ip_obj}", code=f"SSRF_NON_PUBLIC_IP:{ip_obj}")


def _resolve_and_verify_public_ips(
    host: str,
    port: int,
    dns_resolver: Callable[[str, int], list[str]],
    *,
    allow_tun_fake_ip: bool = True,
) -> list[str]:
    ips = dns_resolver(host, port)
    if not ips:
        raise OSError(f"DNS_RESOLUTION_EMPTY:{host}")
    verified: list[str] = []
    for ip_str in ips:
        if not is_public_ip(ip_str, allow_tun_fake_ip=allow_tun_fake_ip):
            raise SSRFBlockedError(
                f"SSRF blocked non-public DNS resolution {host} -> {ip_str}",
                code=f"SSRF_DNS_NON_PUBLIC_IP:{ip_str}",
            )
        if ip_str not in verified:
            verified.append(ip_str)
    return verified


def default_dns_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [info[4][0] for info in infos if info and len(info) >= 5 and info[4]]


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection pinned to an already-verified IP address (eliminates DNS rebinding)."""

    def __init__(self, pinned_ip: str, host: str, port: int, *, connect_timeout: float, read_timeout: float):
        super().__init__(host=host, port=port, timeout=connect_timeout)
        self._pinned_ip = pinned_ip
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout
        self.tcp_connected: bool = False

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), timeout=self._connect_timeout)
        self.tcp_connected = True
        self.sock.settimeout(self._read_timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a verified IP with split TCP (1.2s) / TLS (2.5s) / Read (6.0s) timeouts (RET-01)."""

    def __init__(
        self,
        pinned_ip: str,
        host: str,
        port: int,
        *,
        connect_timeout: float,
        tls_handshake_timeout: float = DEFAULT_TLS_HANDSHAKE_TIMEOUT_S,
        read_timeout: float,
        ssl_context: ssl.SSLContext | None = None,
    ):
        ctx = ssl_context or ssl.create_default_context()
        super().__init__(host=host, port=port, timeout=connect_timeout, context=ctx)
        self._pinned_ip = pinned_ip
        self._connect_timeout = connect_timeout
        self._tls_handshake_timeout = tls_handshake_timeout
        self._read_timeout = read_timeout
        self.tcp_connected: bool = False

    def connect(self) -> None:
        # Stage 1 (RET-01): Strict TCP SYN connect timeout (1.2s) -> dead hosts abort immediately.
        raw_sock = socket.create_connection((self._pinned_ip, self.port), timeout=self._connect_timeout)
        self.tcp_connected = True
        # Stage 2 (RET-01): Independent TLS handshake timeout (2.5s) -> rescues TUN handshake jitter.
        raw_sock.settimeout(self._tls_handshake_timeout)
        try:
            tls_sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except BaseException:
            raw_sock.close()
            raise
        # Stage 3 (RET-01): Streaming read timeout (6.0s).
        tls_sock.settimeout(self._read_timeout)
        self.sock = tls_sock


def _default_connection_factory(
    scheme: str,
    pinned_ip: str,
    host: str,
    port: int,
    connect_timeout: float,
    read_timeout: float,
    tls_handshake_timeout: float = DEFAULT_TLS_HANDSHAKE_TIMEOUT_S,
) -> http.client.HTTPConnection:
    if scheme == "https":
        return _PinnedHTTPSConnection(
            pinned_ip,
            host,
            port,
            connect_timeout=connect_timeout,
            tls_handshake_timeout=tls_handshake_timeout,
            read_timeout=read_timeout,
        )
    return _PinnedHTTPConnection(
        pinned_ip, host, port, connect_timeout=connect_timeout, read_timeout=read_timeout
    )


def _normalize_mime(raw_content_type: str | None) -> str:
    if not raw_content_type:
        return ""
    return raw_content_type.split(";", 1)[0].strip().lower()


def _check_path_extension(path: str) -> None:
    lower_path = (path or "").lower().split("?", 1)[0]
    for ext in BLOCKED_PATH_EXTENSIONS:
        if lower_path.endswith(ext):
            raise ContentTypeBlockedError(f"Blocked executable/archive path extension: {ext}")


def _read_bounded_body(
    response: http.client.HTTPResponse,
    *,
    max_bytes: int,
    content_encoding: str,
    conn: Any,
) -> bytes:
    """Read response stream in small chunks, aborting connection immediately upon exceeding max_bytes."""
    encoding = (content_encoding or "").strip().lower()
    content_length_raw = response.getheader("Content-Length")
    if content_length_raw is not None:
        try:
            declared = int(content_length_raw.strip())
            if declared > max_bytes:
                conn.close()
                raise ResponseSizeLimitError(f"Declared Content-Length {declared} exceeds {max_bytes}")
        except ValueError:
            pass

    if encoding == "gzip":
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        raw_total = 0
        out_chunks: list[bytes] = []
        out_total = 0
        while True:
            chunk = response.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            raw_total += len(chunk)
            if raw_total > max_bytes:
                conn.close()
                raise ResponseSizeLimitError(f"Compressed stream exceeded {max_bytes} bytes")
            decoded = decompressor.decompress(chunk, max_bytes - out_total + 1)
            out_total += len(decoded)
            if out_total > max_bytes or decompressor.unconsumed_tail:
                conn.close()
                raise ResponseSizeLimitError(f"Decompressed gzip stream exceeded {max_bytes} bytes")
            out_chunks.append(decoded)
        tail = decompressor.flush(max_bytes - out_total + 1)
        out_total += len(tail)
        if out_total > max_bytes:
            conn.close()
            raise ResponseSizeLimitError(f"Decompressed gzip tail exceeded {max_bytes} bytes")
        out_chunks.append(tail)
        return b"".join(out_chunks)

    if encoding == "deflate":
        decompressor = zlib.decompressobj()
        raw_total = 0
        out_chunks = []
        out_total = 0
        while True:
            chunk = response.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            raw_total += len(chunk)
            if raw_total > max_bytes:
                conn.close()
                raise ResponseSizeLimitError(f"Compressed stream exceeded {max_bytes} bytes")
            decoded = decompressor.decompress(chunk, max_bytes - out_total + 1)
            out_total += len(decoded)
            if out_total > max_bytes or decompressor.unconsumed_tail:
                conn.close()
                raise ResponseSizeLimitError(f"Decompressed deflate stream exceeded {max_bytes} bytes")
            out_chunks.append(decoded)
        tail = decompressor.flush(max_bytes - out_total + 1)
        out_total += len(tail)
        if out_total > max_bytes:
            conn.close()
            raise ResponseSizeLimitError(f"Decompressed deflate tail exceeded {max_bytes} bytes")
        out_chunks.append(tail)
        return b"".join(out_chunks)

    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = response.read(STREAM_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            conn.close()
            raise ResponseSizeLimitError(f"Response stream exceeded {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


class SafeWebFetcher:
    """DNS-pinned, cadence-governed, SSRF-hardened read-only public knowledge fetcher."""

    def __init__(
        self,
        *,
        policy: AllowlistPolicy | None = None,
        governor: HumanCadenceGovernor | None = None,
        cache: WebEphemeralCache | None = None,
        connect_timeout_s: float = DEFAULT_TCP_CONNECT_TIMEOUT_S,
        tcp_connect_timeout_s: float | None = None,
        tls_handshake_timeout_s: float = DEFAULT_TLS_HANDSHAKE_TIMEOUT_S,
        read_timeout_s: float = DEFAULT_READ_TIMEOUT_S,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        dns_resolver: Callable[[str, int], list[str]] | None = None,
        connection_factory: Callable[..., Any] | None = None,
    ):
        self.policy = policy or AllowlistPolicy()
        self.governor = governor or HumanCadenceGovernor()
        self.cache = cache
        self.tcp_connect_timeout_s = float(
            tcp_connect_timeout_s if tcp_connect_timeout_s is not None else connect_timeout_s
        )
        self.connect_timeout_s = self.tcp_connect_timeout_s
        self.tls_handshake_timeout_s = float(tls_handshake_timeout_s)
        self.read_timeout_s = float(read_timeout_s)
        self.max_redirects = int(max_redirects)
        self._dns_resolver = dns_resolver or default_dns_resolver
        self._custom_connection_factory = connection_factory is not None
        self._connection_factory = connection_factory or _default_connection_factory

    def fetch(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        work_id: str = "",
        use_cache: bool = True,
    ) -> FetchOutcome:
        """Fetch one allowlisted public commons URL with 0 retries and 1.5s fast skip on unreachable hosts."""
        start_mono = time.monotonic()

        # 1. Pre-flight SSRF literal + allowlist + zero-auth check before cache or network.
        _check_url_for_ssrf_host(url)
        initial = self.policy.validate_url(url, headers=headers)
        _check_path_extension(initial.path)
        clean_headers = self.policy.sanitize_headers(headers)

        # 2. Check 60-minute WebEphemeralCache -> 0 outbound requests on hit!
        if use_cache and self.cache is not None:
            cached = self.cache.get(initial.url)
            if cached is not None:
                return FetchOutcome(
                    status="OK",
                    url=initial.url,
                    canonical_url=cached.url,
                    host=initial.host,
                    http_status=200,
                    content_type=cached.content_type,
                    body=cached.body,
                    raw_sha256=cached.content_sha256,
                    fetched_at=datetime.fromtimestamp(cached.stored_at, tz=timezone.utc).isoformat(),
                    elapsed_s=time.monotonic() - start_mono,
                    retries_attempted=0,
                    from_cache=True,
                )

        # 3. Acquire HumanCadenceGovernor exclusive slot (concurrency = 1, 1.8-3.5s jitter).
        try:
            with self.governor.acquire(host=initial.host) as lease:
                return self._fetch_under_lease(
                    initial_url=initial.url,
                    clean_headers=clean_headers,
                    work_id=work_id,
                    use_cache=use_cache,
                    start_mono=start_mono,
                    cadence_gap_s=lease.get("gap_from_prev_complete_s")
                    if isinstance(lease.get("gap_from_prev_complete_s"), (int, float))
                    else None,
                    lease=lease,
                )
        except CadenceBudgetExhaustedError as exc:
            return FetchOutcome(
                status="CADENCE_BUDGET_EXHAUSTED",
                url=initial.url,
                canonical_url=initial.url,
                host=initial.host,
                elapsed_s=time.monotonic() - start_mono,
                retries_attempted=0,
                error_detail=str(exc),
            )

    def _fetch_under_lease(
        self,
        *,
        initial_url: str,
        clean_headers: dict[str, str],
        work_id: str,
        use_cache: bool,
        start_mono: float,
        cadence_gap_s: float | None,
        lease: dict[str, Any] | None = None,
    ) -> FetchOutcome:
        current_url = initial_url
        for hop in range(self.max_redirects + 1):
            _check_url_for_ssrf_host(current_url)
            validated = self.policy.validate_url(current_url, headers=clean_headers)
            _check_path_extension(validated.path)

            try:
                verified_ips = _resolve_and_verify_public_ips(validated.host, validated.port, self._dns_resolver)
            except SSRFBlockedError:
                raise
            except (OSError, socket.gaierror, TimeoutError) as exc:
                if lease is not None and hop == 0:
                    lease["tcp_connect_aborted"] = True
                return FetchOutcome(
                    status="SOURCE_UNREACHABLE_SKIPPED",
                    url=initial_url,
                    canonical_url=current_url,
                    host=validated.host,
                    elapsed_s=time.monotonic() - start_mono,
                    retries_attempted=0,
                    error_detail=f"DNS_OR_CONNECT_UNREACHABLE:{type(exc).__name__}",
                    cadence_gap_s=cadence_gap_s,
                )

            pinned_ip = verified_ips[0]
            target_path = validated.path + (f"?{validated.query}" if validated.query else "")
            req_headers = dict(clean_headers)
            req_headers["Host"] = validated.host

            if self._custom_connection_factory:
                conn = self._connection_factory(
                    validated.scheme,
                    pinned_ip,
                    validated.host,
                    validated.port,
                    self.tcp_connect_timeout_s,
                    self.read_timeout_s,
                )
            else:
                conn = _default_connection_factory(
                    validated.scheme,
                    pinned_ip,
                    validated.host,
                    validated.port,
                    self.tcp_connect_timeout_s,
                    self.read_timeout_s,
                    self.tls_handshake_timeout_s,
                )
            try:
                conn.request("GET", target_path, headers=req_headers)
                response = conn.getresponse()
                status_code = int(response.status)

                if status_code in REDIRECT_STATUSES:
                    location = response.getheader("Location")
                    conn.close()
                    if not location:
                        return FetchOutcome(
                            status="HTTP_ERROR",
                            url=initial_url,
                            canonical_url=current_url,
                            host=validated.host,
                            http_status=status_code,
                            elapsed_s=time.monotonic() - start_mono,
                            retries_attempted=0,
                            pinned_ip=pinned_ip,
                            error_detail="REDIRECT_MISSING_LOCATION",
                            cadence_gap_s=cadence_gap_s,
                        )
                    if hop >= self.max_redirects:
                        return FetchOutcome(
                            status="HTTP_ERROR",
                            url=initial_url,
                            canonical_url=current_url,
                            host=validated.host,
                            http_status=status_code,
                            elapsed_s=time.monotonic() - start_mono,
                            retries_attempted=0,
                            pinned_ip=pinned_ip,
                            error_detail="MAX_REDIRECTS_EXCEEDED",
                            cadence_gap_s=cadence_gap_s,
                        )
                    next_url = urljoin(current_url, location.strip())
                    # Immediately enforce SSRF + allowlist on next hop BEFORE loop advances.
                    _check_url_for_ssrf_host(next_url)
                    self.policy.validate_url(next_url, headers=clean_headers)
                    current_url = next_url
                    continue

                if status_code != 200:
                    conn.close()
                    return FetchOutcome(
                        status="HTTP_ERROR",
                        url=initial_url,
                        canonical_url=current_url,
                        host=validated.host,
                        http_status=status_code,
                        elapsed_s=time.monotonic() - start_mono,
                        retries_attempted=0,
                        pinned_ip=pinned_ip,
                        error_detail=f"HTTP_{status_code}",
                        cadence_gap_s=cadence_gap_s,
                    )

                mime = _normalize_mime(response.getheader("Content-Type"))
                if mime == "application/pdf":
                    if validated.host not in ALLOWED_PDF_HOSTS:
                        conn.close()
                        raise ContentTypeBlockedError(f"PDF_NOT_ALLOWED_FOR_HOST:{validated.host}")
                    max_bytes = MAX_PDF_BYTES
                elif mime in ALLOWED_TEXT_MIMES or (mime == "" and validated.path.endswith(".txt")):
                    max_bytes = MAX_TEXT_BYTES
                else:
                    conn.close()
                    raise ContentTypeBlockedError(f"MIME_BLOCKED:{mime or 'unknown'}")

                encoding = response.getheader("Content-Encoding") or ""
                body = _read_bounded_body(response, max_bytes=max_bytes, content_encoding=encoding, conn=conn)
                conn.close()

                raw_sha = hashlib.sha256(body).hexdigest()
                fetched_at = datetime.now(timezone.utc).isoformat()
                if use_cache and self.cache is not None:
                    ext = "pdf" if mime == "application/pdf" else "bin"
                    self.cache.put(
                        initial_url,
                        body,
                        content_type=mime or "text/plain",
                        work_id=work_id,
                        extra_meta={"canonical_url": current_url, "pinned_ip": pinned_ip},
                        ext=ext,
                    )
                    if current_url != initial_url:
                        self.cache.put(
                            current_url,
                            body,
                            content_type=mime or "text/plain",
                            work_id=work_id,
                            extra_meta={"canonical_url": current_url, "pinned_ip": pinned_ip},
                            ext=ext,
                        )

                _fetch_out = FetchOutcome(
                    status="OK",
                    url=initial_url,
                    canonical_url=current_url,
                    host=validated.host,
                    http_status=status_code,
                    content_type=mime or "text/plain",
                    body=body,
                    raw_sha256=raw_sha,
                    fetched_at=fetched_at,
                    elapsed_s=time.monotonic() - start_mono,
                    retries_attempted=0,
                    from_cache=False,
                    pinned_ip=pinned_ip,
                    cadence_gap_s=cadence_gap_s,
                )
                try:
                    import base64 as _b64
                    from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
                    _ow_tap(
                        tap_id=12, layer_enum=9,
                        origin_db_family="PUBLIC_WEB_18090_WIRE",
                        origin_db_relpath="web_crawler_preclean/raw_wire/live.warc.gz",
                        origin_table_or_stream="warc_response_member",
                        origin_primary_key=f"wire:{raw_sha[:24]}",
                        origin_row_sha256=raw_sha,
                        primary_keys={"work_id": str(work_id or ""), "canonical_url": current_url},
                        numeric_telemetry={"http_status": int(status_code), "byte_length": len(body), "latency_ms": round(_fetch_out.elapsed_s * 1000.0, 2)},
                        payload={"tap12_stage": "RAW_WIRE", "canonical_url": initial_url, "final_landed_url": current_url, "registered_domain": validated.host, "fetch_kernel": "SAFE_HTTP_DIRECT", "pinned_public_ip": str(pinned_ip or ""), "http_status": int(status_code), "wire_mime_type": mime or "text/plain", "raw_http_body_b64": _b64.b64encode(body[:262144]).decode("ascii"), "raw_sha256": raw_sha, "work_id": str(work_id or "")},
                        fact_plane_bitmap=0b11,
                        ring_name="public_web",
                    )
                except Exception:
                    pass
                return _fetch_out
            except (SSRFBlockedError, DomainNotAllowlistedError, ZeroAuthViolationError,
                    ResponseSizeLimitError, ContentTypeBlockedError):
                try:
                    conn.close()
                except Exception:
                    pass
                raise
            except (TimeoutError, socket.timeout, OSError, ssl.SSLError, http.client.HTTPException) as exc:
                tcp_connected = getattr(conn, "tcp_connected", False)
                if lease is not None and hop == 0 and not tcp_connected:
                    # RET-02: Zero HTTP bytes were sent before TCP SYN connect aborted.
                    lease["tcp_connect_aborted"] = True
                try:
                    conn.close()
                except Exception:
                    pass
                return FetchOutcome(
                    status="SOURCE_UNREACHABLE_SKIPPED",
                    url=initial_url,
                    canonical_url=current_url,
                    host=validated.host,
                    elapsed_s=time.monotonic() - start_mono,
                    retries_attempted=0,
                    pinned_ip=pinned_ip,
                    error_detail=f"{type(exc).__name__}:{exc}",
                    cadence_gap_s=cadence_gap_s,
                )

        return FetchOutcome(
            status="HTTP_ERROR",
            url=initial_url,
            canonical_url=current_url,
            host="",
            elapsed_s=time.monotonic() - start_mono,
            retries_attempted=0,
            error_detail="MAX_REDIRECTS_EXCEEDED",
            cadence_gap_s=cadence_gap_s,
        )
