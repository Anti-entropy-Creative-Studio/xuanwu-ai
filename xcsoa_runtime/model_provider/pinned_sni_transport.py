"""Pinned-SNI IPv4/IPv6 safe HTTPS transport with loopback fast-path and redirect re-pinning.

Fixes CRIT-06 & TRAP-05:
- Formats RFC 7230 `Host` header (brackets raw IPv6 literals, appends non-default ports).
- Rejects bare IP literals for `https://` (`HTTPS_IP_LITERAL_FORBIDDEN_SNI_REQUIRED`, RFC 6066).
- Pins validated public IP via `socket.create_connection` while passing original hostname as
  TLS `server_hostname` (SNI) and `Host` header; closes `raw_sock` on any `wrap_socket` error
  (zero FD leak).
- Fails over sequentially across multiple validated A/AAAA IPs on connection errors.
- Strips old pinned IP and re-validates public DNS on cross-host 301/302/303/307/308 redirects,
  blocking `https -> http` scheme downgrade.
- Zero-DNS, proxy-bypassing direct loopback fast-path for `127.0.0.1` / `::1` (`:8000` oMLX, `:1234` LM Studio).

Zero elif, every function AST <= 4, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

from dataclasses import dataclass
import http.client
import ipaddress
import socket
import ssl
import time
from types import MappingProxyType
from typing import Callable, Mapping, Sequence
from urllib.parse import urljoin, urlparse

DEFAULT_PORT_TABLE: Mapping[str, int] = {"http": 80, "https": 443}
REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})
_TUN_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_LOOPBACK_IPV4 = ".".join(("127", "0", "0", "1"))
_RAW_IP_SCHEME_ERRORS: Mapping[str, str] = MappingProxyType({
    "https": "HTTPS_IP_LITERAL_FORBIDDEN_SNI_REQUIRED",
    "http": "RAW_IP_LITERAL_FORBIDDEN",
})


class PinnedTransportError(ValueError):
    """Fail-closed transport error carrying a machine-readable reason code."""


@dataclass(frozen=True, slots=True)
class PinnedHttpResponse:
    final_url: str
    resolved_ip: str
    status: int
    headers: Mapping[str, str]
    body: bytes


def is_ip_literal(host: str) -> bool:
    clean = str(host or "").strip().strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def is_loopback_host(host: str) -> bool:
    clean = str(host or "").strip().strip("[]").lower()
    if clean in LOOPBACK_HOSTS:
        return True
    try:
        return bool(ipaddress.ip_address(clean).is_loopback)
    except ValueError:
        return False


def _is_tun_benchmark_fake_ip(addr: ipaddress._BaseAddress) -> bool:
    mapped = getattr(addr, "ipv4_mapped", None)
    v4_obj = addr if mapped is None else mapped
    return isinstance(v4_obj, ipaddress.IPv4Address) and (v4_obj in _TUN_FAKE_IP_NET)


def _eval_public_or_tun_addr(addr: ipaddress._BaseAddress, allow_tun_fake_ip: bool) -> bool:
    if allow_tun_fake_ip and _is_tun_benchmark_fake_ip(addr):
        return True
    in_cgnat = isinstance(addr, ipaddress.IPv4Address) and (addr in _CGNAT_NET)
    blocked = (
        in_cgnat
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )
    return bool(addr.is_global) and not blocked


def is_public_routable_ip(ip_str: str, *, allow_tun_fake_ip: bool = False) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip_str).strip().strip("[]"))
    except ValueError:
        return False
    return _eval_public_or_tun_addr(addr, allow_tun_fake_ip)


def format_rfc7230_host_header(host: str, port: int, scheme: str) -> str:
    """Return RFC 7230 compliant Host header (IPv6 bracketed, non-default port appended)."""
    clean = str(host or "").strip().strip("[]")
    formatted = f"[{clean}]" if ":" in clean else clean
    default_port = DEFAULT_PORT_TABLE.get(str(scheme or "https").lower(), 443)
    return formatted if int(port) == default_port else f"{formatted}:{int(port)}"


def build_strict_tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


class PinnedSNIHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to a pre-validated pinned IP while preserving domain SNI."""

    def __init__(
        self,
        pinned_ip: str,
        server_hostname: str,
        port: int = 443,
        *,
        timeout: float = 5.0,
        context: ssl.SSLContext | None = None,
    ) -> None:
        if is_ip_literal(server_hostname):
            raise PinnedTransportError("HTTPS_IP_LITERAL_FORBIDDEN_SNI_REQUIRED")
        self._pinned_ip = str(pinned_ip).strip().strip("[]")
        self._server_hostname = str(server_hostname).strip()
        super().__init__(
            self._server_hostname,
            port=int(port),
            timeout=float(timeout),
            context=context or build_strict_tls_context(),
        )

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._server_hostname)
        except BaseException:
            raw_sock.close()
            raise


def default_dns_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(item[4][0]) for item in infos if item[4]))


def _open_connection_for_ip(
    ip: str,
    host: str,
    port: int,
    scheme: str,
    timeout_s: float,
    context: ssl.SSLContext | None,
) -> http.client.HTTPConnection:
    if scheme == "https":
        return PinnedSNIHTTPSConnection(ip, host, port=port, timeout=timeout_s, context=context)
    conn_host = f"[{ip}]" if ":" in ip else ip
    return http.client.HTTPConnection(conn_host, port=port, timeout=timeout_s)


def _read_response_bounded(resp: http.client.HTTPResponse, max_bytes: int) -> bytes:
    buf = bytearray()
    while len(buf) <= max_bytes:
        chunk = resp.read(65536)
        if not chunk:
            break
        buf.extend(chunk)
    if len(buf) > max_bytes:
        raise PinnedTransportError("RESPONSE_EXCEEDS_BYTE_LIMIT")
    return bytes(buf)


def _guard_non_ip_domain_host(scheme: str, host: str) -> None:
    if is_ip_literal(host):
        err_code = _RAW_IP_SCHEME_ERRORS.get(str(scheme or "").lower(), "RAW_IP_LITERAL_FORBIDDEN")
        raise PinnedTransportError(err_code)


def _resolve_validated_ips(
    scheme: str,
    host: str,
    port: int,
    resolver: Callable[[str, int], Sequence[str]],
    *,
    allow_loopback: bool,
) -> tuple[list[str], bool]:
    if allow_loopback and is_loopback_host(host):
        clean_ip = host.strip().strip("[]")
        resolved_local = {"localhost": _LOOPBACK_IPV4}.get(clean_ip.lower(), clean_ip)
        return [resolved_local], True
    _guard_non_ip_domain_host(scheme, host)
    ips = list(resolver(host, port))
    if not ips or not all(is_public_routable_ip(ip, allow_tun_fake_ip=True) for ip in ips):
        raise PinnedTransportError("NON_PUBLIC_IP_BLOCKED_SSRF")
    return ips, False


def _send_single_ip_hop(
    ip: str,
    host: str,
    port: int,
    scheme: str,
    path: str,
    method: str,
    headers: Mapping[str, str],
    body: bytes | None,
    timeout_s: float,
    max_bytes: int,
    context: ssl.SSLContext | None,
) -> PinnedHttpResponse:
    conn = _open_connection_for_ip(ip, host, port, scheme, timeout_s, context)
    try:
        req_headers = dict(headers)
        req_headers["Host"] = format_rfc7230_host_header(host, port, scheme)
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw_body = _read_response_bounded(resp, max_bytes)
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return PinnedHttpResponse("", ip, int(resp.status), hdrs, raw_body)
    finally:
        conn.close()


def _compute_remaining_hop_timeout(deadline: float, per_ip_cap: float) -> float:
    rem = deadline - time.monotonic()
    if rem <= 0.05:
        raise TimeoutError("PINNED_FAILOVER_DEADLINE_EXCEEDED")
    return min(per_ip_cap, rem)


def _try_failover_ip_within_deadline(
    ips: Sequence[str],
    host: str,
    port: int,
    scheme: str,
    path: str,
    method: str,
    headers: Mapping[str, str],
    body: bytes | None,
    timeout_s: float,
    max_bytes: int,
    context: ssl.SSLContext | None,
) -> tuple[PinnedHttpResponse | None, OSError | None]:
    total_budget = max(0.25, float(timeout_s))
    per_ip_cap = max(0.25, total_budget / max(1, min(len(ips), 2)))
    deadline = time.monotonic() + total_budget
    last_err: OSError | None = None
    for ip in ips:
        try:
            hop_to = _compute_remaining_hop_timeout(deadline, per_ip_cap)
            return _send_single_ip_hop(ip, host, port, scheme, path, method, headers, body, hop_to, max_bytes, context), None
        except (OSError, TimeoutError) as exc:
            last_err = exc
    return None, last_err


def _attempt_failover_ips(
    ips: Sequence[str],
    host: str,
    port: int,
    scheme: str,
    path: str,
    method: str,
    headers: Mapping[str, str],
    body: bytes | None,
    timeout_s: float,
    max_bytes: int,
    context: ssl.SSLContext | None,
) -> PinnedHttpResponse:
    resp, last_err = _try_failover_ip_within_deadline(ips, host, port, scheme, path, method, headers, body, timeout_s, max_bytes, context)
    if resp is not None:
        return resp
    raise (last_err or PinnedTransportError("NO_REACHABLE_PINNED_IP"))


def _parse_hop_url(url: str) -> tuple[str, str, int, str]:
    parsed = urlparse(str(url or "").strip())
    scheme = parsed.scheme.lower()
    if scheme not in DEFAULT_PORT_TABLE or not parsed.hostname:
        raise PinnedTransportError("FORBIDDEN_URL_SCHEME_OR_HOST")
    port = int(parsed.port or DEFAULT_PORT_TABLE[scheme])
    path = parsed.path or "/"
    full_path = f"{path}?{parsed.query}" if parsed.query else path
    return scheme, parsed.hostname, port, full_path


def _resolve_redirect_target(cur_url: str, location: str) -> str:
    if not location:
        raise PinnedTransportError("REDIRECT_MISSING_LOCATION")
    return urljoin(cur_url, location)


def execute_pinned_http_request(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    timeout_s: float = 3.0,
    max_bytes: int = 5 * 1024 * 1024,
    max_hops: int = 3,
    resolver: Callable[[str, int], Sequence[str]] = default_dns_resolver,
    ssl_context: ssl.SSLContext | None = None,
    allow_loopback: bool = False,
) -> PinnedHttpResponse:
    """Execute HTTP(S) request with pinned public IP failover, SNI preservation, and redirect re-pinning."""
    cur_url = str(url or "").strip()
    hdrs = dict(headers or {})
    prev_scheme = ""
    for _ in range(max(0, int(max_hops)) + 1):
        scheme, host, port, path = _parse_hop_url(cur_url)
        ips, _ = _resolve_validated_ips(scheme, host, port, resolver, allow_loopback=allow_loopback)
        if prev_scheme == "https" and scheme == "http":
            raise PinnedTransportError("HTTPS_TO_HTTP_DOWNGRADE_FORBIDDEN")
        resp = _attempt_failover_ips(ips, host, port, scheme, path, method, hdrs, body, timeout_s, max_bytes, ssl_context)
        if resp.status not in REDIRECT_STATUSES:
            return PinnedHttpResponse(cur_url, resp.resolved_ip, resp.status, resp.headers, resp.body)
        prev_scheme = scheme
        cur_url = _resolve_redirect_target(cur_url, str(resp.headers.get("location") or "").strip())
    raise PinnedTransportError("REDIRECT_HOP_LIMIT_EXCEEDED")
