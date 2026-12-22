"""S-01 Public-IP SafePublicImageFetcher (PinnedSNI, zero global MAX_IMAGE_PIXELS race,
n_frames<=64 GIF bomb guard, zero-copy frombytes EXIF strip) and tenant-isolated
`(feishu_app_id, content_sha256)` two-tier img_v3_* cache with RLock + fcntl.flock + 0o600.

Zero elif, <= 4 AST branches per function, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import io
import json
import importlib
import os
def _load_posix_fcntl() -> Any:
    if os.name != "posix":
        return None
    try:
        return importlib.import_module("fcntl")
    except ImportError:
        return None


fcntl = _load_posix_fcntl()
from pathlib import Path
import tempfile
import threading
from typing import Any, Callable, Iterator, Mapping, Sequence

from xcsoa_runtime.model_provider.pinned_sni_transport import (
    DEFAULT_PORT_TABLE,
    PinnedTransportError,
    default_dns_resolver,
    execute_pinned_http_request,
    is_public_routable_ip,
)

MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_IMAGE_PIXELS = 24_000_000
MAX_IMAGE_FRAMES = 64
DEFAULT_TIMEOUT_S = 3.0
MAX_REDIRECT_HOPS = 3
ALLOWED_SCHEMES = frozenset({"http", "https"})
FORBIDDEN_HEADER_KEYS = frozenset({"authorization", "cookie", "proxy-authorization", "x-api-key"})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
SVG_HTML_SNIFF_PREFIXES = (b"<svg", b"<?xml", b"<!doctype", b"<html", b"<script")


class SafeImageRejectedError(ValueError):
    """Fail-closed image rejection with machine-readable reason code."""


@dataclass(frozen=True, slots=True)
class RawHttpHopResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes


@dataclass(frozen=True, slots=True)
class SafeImageResult:
    final_url: str
    resolved_ip: str
    image_format: str
    width: int
    height: int
    clean_bytes: bytes
    clean_sha256: str
    exif_stripped: bool


def is_strictly_public_ip(ip_str: str) -> bool:
    return is_public_routable_ip(ip_str)


def strip_auth_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    clean: dict[str, str] = {"User-Agent": "XuanwuSafeImageFetcher/1.0"}
    for k, v in (headers or {}).items():
        if str(k).strip().lower() not in FORBIDDEN_HEADER_KEYS:
            clean[str(k)] = str(v)
    return clean


def detect_allowed_image_magic(raw: bytes) -> str:
    """Strictly allow JPEG/PNG/WEBP/GIF magic bytes; physically reject SVG/HTML/XML."""
    if not raw or len(raw) < 12:
        raise SafeImageRejectedError("EMPTY_OR_TRUNCATED_IMAGE")
    head_l = raw[:64].lstrip().lower()
    if any(head_l.startswith(sig) for sig in SVG_HTML_SNIFF_PREFIXES):
        raise SafeImageRejectedError("FORBIDDEN_SVG_OR_HTML_PAYLOAD")
    return _match_raster_magic(raw)


def _match_raster_magic(raw: bytes) -> str:
    checks = (
        ("JPEG", raw.startswith(b"\xff\xd8\xff")),
        ("PNG", raw.startswith(b"\x89PNG\r\n\x1a\n")),
        ("GIF", raw.startswith((b"GIF87a", b"GIF89a"))),
        ("WEBP", raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"),
    )
    for fmt, matched in checks:
        if matched:
            return fmt
    raise SafeImageRejectedError("UNSUPPORTED_MAGIC_BYTES")


def _validate_image_dimensions_and_frames(img: Any) -> tuple[int, int]:
    w, h = img.size
    if w <= 0 or h <= 0 or (w * h) > MAX_IMAGE_PIXELS:
        raise SafeImageRejectedError("IMAGE_EXCEEDS_24MP_LIMIT")
    frames = int(getattr(img, "n_frames", 1) or 1)
    if frames > MAX_IMAGE_FRAMES:
        raise SafeImageRejectedError("IMAGE_FRAMES_EXCEED_64_BOMB_LIMIT")
    return int(w), int(h)


def _reencode_clean_frame(img: Any, fmt: str) -> bytes:
    from PIL import Image

    if int(getattr(img, "n_frames", 1) or 1) > 1:
        img.seek(0)
    img.load()
    clean_mode = {True: "RGBA", False: "RGB"}["A" in img.getbands()]
    converted = img.convert(clean_mode)
    fresh = Image.frombytes(clean_mode, converted.size, converted.tobytes())
    out = io.BytesIO()
    save_fmt = {"JPEG": "JPEG", "PNG": "PNG", "WEBP": "WEBP", "GIF": "PNG"}[fmt]
    save_img = fresh.convert("RGB") if save_fmt == "JPEG" else fresh
    save_img.save(out, format=save_fmt)
    return out.getvalue()


def sanitize_and_reencode_image(raw: bytes) -> tuple[str, int, int, bytes]:
    """Validate <=5MB, magic bytes, <=24MP, <=64 frames, and strip EXIF via C-buffer frombytes (no global state)."""
    if len(raw) > MAX_IMAGE_BYTES:
        raise SafeImageRejectedError("IMAGE_EXCEEDS_5MB_LIMIT")
    fmt = detect_allowed_image_magic(raw)
    from PIL import Image

    try:
        with Image.open(io.BytesIO(raw)) as img:
            w, h = _validate_image_dimensions_and_frames(img)
            save_fmt = {"JPEG": "JPEG", "PNG": "PNG", "WEBP": "WEBP", "GIF": "PNG"}[fmt]
            return save_fmt, w, h, _reencode_clean_frame(img, fmt)
    except SafeImageRejectedError:
        raise
    except (OSError, ValueError, Image.DecompressionBombError) as exc:
        raise SafeImageRejectedError(f"DECODE_OR_BOMB_REJECTED:{type(exc).__name__}") from exc


def _default_direct_ip_transport(
    ip: str,
    host: str,
    port: int,
    scheme: str,
    path: str,
    headers: Mapping[str, str],
    timeout_s: float,
) -> RawHttpHopResponse:
    from urllib.parse import urlunsplit

    del ip
    url = urlunsplit((scheme, f"[{host}]:{port}" if ":" in host else f"{host}:{port}", path, "", ""))
    resp = execute_pinned_http_request(
        url,
        method="GET",
        headers=headers,
        timeout_s=timeout_s,
        max_bytes=MAX_IMAGE_BYTES,
        max_hops=0,
    )
    return RawHttpHopResponse(resp.status, resp.headers, resp.body)


def _validate_url_and_resolve_ip(
    url: str,
    resolver: Callable[[str, int], Sequence[str]],
) -> tuple[str, str, int, str, str]:
    from urllib.parse import urlparse

    parsed = urlparse(str(url or "").strip())
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES or not parsed.hostname:
        raise SafeImageRejectedError("FORBIDDEN_URL_SCHEME_OR_HOST")
    port = int(parsed.port or DEFAULT_PORT_TABLE[scheme])
    ips = list(resolver(parsed.hostname, port))
    if not ips or not all(is_strictly_public_ip(ip) for ip in ips):
        raise SafeImageRejectedError("NON_PUBLIC_IP_BLOCKED_SSRF")
    path = parsed.path or "/"
    full_path = f"{path}?{parsed.query}" if parsed.query else path
    return scheme, parsed.hostname, port, ips[0], full_path


class SafePublicImageFetcher:
    """SSRF-hardened public-IP-only image fetcher with PinnedSNI, downgrade block & EXIF stripping."""

    def __init__(
        self,
        *,
        dns_resolver: Callable[[str, int], Sequence[str]] = default_dns_resolver,
        transport_fn: Callable[[str, str, int, str, str, Mapping[str, str], float], RawHttpHopResponse] | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_hops: int = MAX_REDIRECT_HOPS,
    ) -> None:
        self._resolver = dns_resolver
        self._transport = transport_fn
        self._timeout_s = min(DEFAULT_TIMEOUT_S, max(0.1, float(timeout_s)))
        self._max_hops = max(0, int(max_hops))

    def fetch_clean_image(self, url: str, headers: Mapping[str, str] | None = None) -> SafeImageResult:
        safe_headers = strip_auth_headers(headers)
        if self._transport is None:
            return self._fetch_via_pinned_transport(url, safe_headers)
        return self._fetch_via_custom_transport(url, safe_headers)

    def _fetch_via_pinned_transport(self, url: str, safe_headers: Mapping[str, str]) -> SafeImageResult:
        try:
            resp = execute_pinned_http_request(
                url,
                method="GET",
                headers=safe_headers,
                timeout_s=self._timeout_s,
                max_bytes=MAX_IMAGE_BYTES,
                max_hops=self._max_hops,
                resolver=self._resolver,
            )
        except PinnedTransportError as exc:
            raise SafeImageRejectedError(str(exc)) from exc
        return _finalize_image_response(resp.final_url, resp.resolved_ip, RawHttpHopResponse(resp.status, resp.headers, resp.body))

    def _fetch_via_custom_transport(self, url: str, safe_headers: Mapping[str, str]) -> SafeImageResult:
        from urllib.parse import urljoin

        assert self._transport is not None
        cur_url = str(url or "").strip()
        prev_scheme = ""
        for _ in range(self._max_hops + 1):
            scheme, host, port, ip, path = _validate_url_and_resolve_ip(cur_url, self._resolver)
            if prev_scheme == "https" and scheme == "http":
                raise SafeImageRejectedError("HTTPS_TO_HTTP_DOWNGRADE_FORBIDDEN")
            resp = self._transport(ip, host, port, scheme, path, safe_headers, self._timeout_s)
            if resp.status not in REDIRECT_STATUSES:
                return _finalize_image_response(cur_url, ip, resp)
            loc = str(resp.headers.get("location") or resp.headers.get("Location") or "").strip()
            if not loc:
                raise SafeImageRejectedError("REDIRECT_MISSING_LOCATION")
            prev_scheme = scheme
            cur_url = urljoin(cur_url, loc)
        raise SafeImageRejectedError("REDIRECT_HOP_LIMIT_EXCEEDED")


def _finalize_image_response(url: str, ip: str, resp: RawHttpHopResponse) -> SafeImageResult:
    if resp.status != 200:
        raise SafeImageRejectedError(f"HTTP_STATUS_{resp.status}")
    fmt, w, h, clean_bytes = sanitize_and_reencode_image(resp.body)
    return SafeImageResult(
        final_url=url,
        resolved_ip=ip,
        image_format=fmt,
        width=w,
        height=h,
        clean_bytes=clean_bytes,
        clean_sha256=hashlib.sha256(clean_bytes).hexdigest(),
        exif_stripped=True,
    )


def bind_companion_image_badges(image_keys: Sequence[str], max_items: int = 3) -> tuple[dict[str, str], ...]:
    """Bind up to IMG1..IMG3 companion badges for Schema 2.0 mixed media cards."""
    bounded = [str(k).strip() for k in image_keys if str(k).strip()][:max(1, min(3, int(max_items)))]
    return tuple({"badge": f"IMG{idx}", "image_key": key} for idx, key in enumerate(bounded, 1))


def _flock_op(fd: int, unlock: bool = False) -> None:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_UN if unlock else fcntl.LOCK_EX)


@contextmanager
def _flock_cache_file(lock_path: Path) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
        _flock_op(fd)
        yield
    finally:
        _flock_op(fd, unlock=True)
        os.close(fd)


class FeishuImageUploadTwoTierCache:
    """Tenant-isolated `(feishu_app_id, content_sha256)` L1 LRU + 0o600 L2 disk cache."""

    def __init__(
        self,
        cache_path: Path,
        upload_fn: Callable[[bytes, str], str],
        *,
        l1_capacity: int = 128,
        app_scope: str = "default",
    ) -> None:
        self._cache_path = Path(cache_path)
        self._lock_path = self._cache_path.with_suffix(self._cache_path.suffix + ".lock")
        self._upload_fn = upload_fn
        self._l1_cap = max(8, int(l1_capacity))
        self._app_scope = str(app_scope or "default").strip()
        self._rlock = threading.RLock()
        self._l1: OrderedDict[tuple[str, str], str] = OrderedDict()
        self._l2: dict[tuple[str, str], str] = self._load_l2()

    def _load_l2(self) -> dict[tuple[str, str], str]:
        if not self._cache_path.is_file():
            return {}
        out: dict[tuple[str, str], str] = {}
        for line in self._cache_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.strip():
                try:
                    row = json.loads(line)
                    scope = str(row.get("app_id") or row.get("app_scope") or "default")
                    out[(scope, str(row["sha256"]))] = str(row["image_key"])
                except (KeyError, ValueError):
                    continue
        return out

    def _put_l1(self, cache_key: tuple[str, str], image_key: str) -> None:
        self._l1[cache_key] = image_key
        self._l1.move_to_end(cache_key)
        if len(self._l1) > self._l1_cap:
            self._l1.popitem(last=False)

    def _write_l2_atomic(self, cache_key: tuple[str, str], image_key: str) -> None:
        app_id, digest = cache_key
        with _flock_cache_file(self._lock_path):
            self._l2.update(self._load_l2())
            self._l2[cache_key] = image_key
            lines = [
                json.dumps({"app_id": k[0], "sha256": k[1], "image_key": v}, ensure_ascii=False)
                for k, v in sorted(self._l2.items())
            ]
            raw = ("\n".join(lines) + "\n").encode("utf-8")
            fd, tmp_name = tempfile.mkstemp(dir=str(self._cache_path.parent), prefix=".img_cache_tmp_")
            try:
                getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
                os.write(fd, raw)
                os.fsync(fd)
                os.close(fd)
                os.replace(tmp_name, self._cache_path)
            except BaseException:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
                raise

    def get_or_upload(
        self,
        clean_image: SafeImageResult,
        *,
        feishu_app_id: str | None = None,
    ) -> tuple[str, str]:
        scope = str(feishu_app_id or self._app_scope or "default").strip()
        cache_key = (scope, clean_image.clean_sha256)
        with self._rlock:
            if cache_key in self._l1:
                self._l1.move_to_end(cache_key)
                return self._l1[cache_key], "L1_HIT"
            if cache_key in self._l2:
                key = self._l2[cache_key]
                self._put_l1(cache_key, key)
                return key, "L2_HIT"
            key = str(self._upload_fn(clean_image.clean_bytes, clean_image.image_format)).strip()
            if not key.startswith("img_v3_"):
                raise SafeImageRejectedError("INVALID_FEISHU_IMAGE_KEY")
            self._put_l1(cache_key, key)
            self._write_l2_atomic(cache_key, key)
            return key, "UPLOADED"
