"""WO-02: WebEphemeralCache — crash-safe O_NOFOLLOW 0o600 temporary cache and isolated PDF reader.

Aligns with integration/business_b/media_cache.py safety primitives while remaining 100% isolated
under <workspace_temp_root>/Temporary/WebEphemeralCache/ (never touching Temporary/MediaCache,
L1 FiveTypeStorage, retrieval.sqlite, or frozen native_readers/).
"""
from __future__ import annotations

from dataclasses import dataclass
try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]
import hashlib
import json
import os
from pathlib import Path
try:
    import resource
except ImportError:
    resource = None  # type: ignore[assignment]
import stat
import subprocess
import sys
import time
from typing import Any, Callable


DEFAULT_TTL_SECONDS = 3600.0  # 60 minutes
MAX_TTL_SECONDS = 6 * 3600.0  # 6 hours hard upper bound
DEFAULT_MAX_TOTAL_BYTES = 512 * 1024 * 1024  # 512 MB
MAX_PDF_BYTES = 15 * 1024 * 1024  # 15 MB
DEFAULT_PDF_MAX_PAGES = 15
DEFAULT_PDF_TIMEOUT_S = 8.0
PDF_WORKER_MEMORY_BYTES = 512 * 1024 * 1024  # 512 MB (SEC-04)
MAX_PDF_EXTRACTED_CHARS = 180_000  # Single PDF char ceiling (SEC-04)

_SAFE_NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


class EphemeralCacheSecurityError(PermissionError):
    """Raised on symlink traversal, unsafe permissions, or path escape attempts."""

    code = "EPHEMERAL_CACHE_SECURITY_ERROR"


class PdfExtractionError(RuntimeError):
    """Raised when isolated PDF text extraction fails or times out."""

    code = "PDF_EXTRACTION_FAILED"


@dataclass(frozen=True)
class CachedWebEntry:
    url: str
    url_sha256: str
    content_sha256: str
    content_type: str
    stored_at: float
    expires_at: float
    size_bytes: int
    body: bytes
    meta: dict[str, Any]


def _validate_single_component(name: str) -> str:
    if (
        not isinstance(name, str)
        or not name
        or name in (".", "..")
        or "/" in name
        or "\\" in name
        or len(name) > 160
        or any(ch not in _SAFE_NAME_CHARS for ch in name)
    ):
        raise EphemeralCacheSecurityError(f"Unsafe cache filename rejected: {name!r}")
    return name


def _open_dir_nofollow(path: Path) -> int:
    flags = os.O_RDONLY | os.O_NOFOLLOW
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise EphemeralCacheSecurityError(f"Refused symlink or invalid cache directory {path}: {exc}") from exc
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        os.close(fd)
        raise EphemeralCacheSecurityError(f"Cache root is not a directory: {path}")
    return fd


def _ensure_private_dir(path: Path) -> None:
    if path.is_symlink():
        raise EphemeralCacheSecurityError(f"Symlink cache path rejected: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise EphemeralCacheSecurityError(f"Symlink cache path detected after mkdir: {path}")
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _fsync_dir_fd(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError:
        pass


def _atomic_write_nofollow(dir_fd: int, filename: str, raw: bytes) -> None:
    safe_name = _validate_single_component(filename)
    tmp_name = f".tmp-{os.getpid()}-{os.urandom(8).hex()}"
    fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        # Verify destination is not a symlink before replacing.
        try:
            st = os.lstat(safe_name, dir_fd=dir_fd)
            if stat.S_ISLNK(st.st_mode):
                raise EphemeralCacheSecurityError(f"Refused overwriting symlink cache entry: {safe_name}")
        except FileNotFoundError:
            pass
        os.replace(tmp_name, safe_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        _fsync_dir_fd(dir_fd)
    except BaseException:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        raise


def _read_nofollow(dir_fd: int, filename: str, *, max_bytes: int) -> bytes | None:
    safe_name = _validate_single_component(filename)
    try:
        fd = os.open(safe_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        # ELOOP (macOS/Linux) when target is a symlink.
        raise EphemeralCacheSecurityError(f"Refused symlink or unsafe read on {safe_name}: {exc}") from exc
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise EphemeralCacheSecurityError(f"Cache entry is not a regular file: {safe_name}")
        if hasattr(os, "getuid") and info.st_uid != os.getuid():
            raise EphemeralCacheSecurityError(f"Cache entry owner mismatch: {safe_name}")
        if info.st_mode & 0o077:
            raise EphemeralCacheSecurityError(f"Cache entry permissions too open: {oct(info.st_mode)}")
        if info.st_size > max_bytes:
            raise EphemeralCacheSecurityError(f"Cache entry exceeds limit ({info.st_size} > {max_bytes})")
        return stream.read(max_bytes + 1)


_ISOLATED_PDF_WORKER = r"""
import json, platform, resource, sys
from pypdf import PdfReader

pdf_path = sys.argv[1]
max_pages = int(sys.argv[2])
cpu_limit = int(float(sys.argv[3]))
mem_limit = int(sys.argv[4])
max_chars = int(sys.argv[5])

try:
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_limit))
except Exception:
    pass
# SEC-04: Prohibit any disk file writes from the isolated PDF extraction subprocess.
try:
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
except Exception:
    pass
# SEC-04: Enforce 512 MB memory cap (RLIMIT_AS on Linux, RLIMIT_DATA with RLIMIT_AS fallback on macOS).
if platform.system() == "Linux":
    try:
        resource.setrlimit(resource.RLIMIT_AS, (mem_limit, mem_limit))
    except Exception:
        pass
else:
    for lim_name in ("RLIMIT_DATA", "RLIMIT_AS"):
        lim_const = getattr(resource, lim_name, None)
        if lim_const is None:
            continue
        try:
            soft, hard = resource.getrlimit(lim_const)
            capped_hard = mem_limit if hard == resource.RLIM_INFINITY or hard > mem_limit else hard
            capped_soft = min(mem_limit, capped_hard)
            resource.setrlimit(lim_const, (capped_soft, capped_hard))
        except Exception:
            pass

reader = PdfReader(pdf_path, strict=False)
pages_out = []
total_pages = len(reader.pages)
pages_visited = 0
accum_chars = 0
truncated = False
for idx in range(min(total_pages, max_pages)):
    pages_visited += 1
    page = reader.pages[idx]
    txt = (page.extract_text() or "").strip()
    if not txt:
        continue
    block = f"--- Page {idx + 1} ---\n{txt}"
    remaining = max_chars - accum_chars
    if remaining <= 0:
        truncated = True
        break
    if len(block) > remaining:
        pages_out.append(block[:remaining])
        accum_chars += remaining
        truncated = True
        break
    pages_out.append(block)
    accum_chars += len(block) + 2

out = {
    "total_pages": total_pages,
    "extracted_pages": pages_visited,
    "truncated": truncated,
    "text": "\n\n".join(pages_out)[:max_chars],
}
sys.stdout.write(json.dumps(out, ensure_ascii=False))
"""


class WebEphemeralCache:
    """Lease-bounded 0o600 O_NOFOLLOW ephemeral cache under Temporary/WebEphemeralCache/."""

    def __init__(
        self,
        workspace_temp_root: Path | str,
        *,
        scope_key: str = "default",
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        clock_fn: Callable[[], float] | None = None,
    ):
        if ttl_seconds <= 0 or ttl_seconds > MAX_TTL_SECONDS:
            raise ValueError("INVALID_EPHEMERAL_CACHE_TTL")
        if max_total_bytes < 1024:
            raise ValueError("INVALID_EPHEMERAL_CACHE_MAX_BYTES")

        self.ttl_seconds = float(ttl_seconds)
        self.max_total_bytes = int(max_total_bytes)
        self._clock = clock_fn or time.time

        base_root = Path(workspace_temp_root)
        if base_root.is_symlink():
            raise EphemeralCacheSecurityError(f"Workspace temp root is a symlink: {base_root}")
        temp_dir = base_root / "Temporary"
        cache_dir = temp_dir / "WebEphemeralCache"
        scope_hash = hashlib.sha256(scope_key.encode("utf-8")).hexdigest()[:16]
        scoped_dir = cache_dir / f"scope-{scope_hash}"

        _ensure_private_dir(base_root)
        _ensure_private_dir(temp_dir)
        _ensure_private_dir(cache_dir)
        _ensure_private_dir(scoped_dir)
        self.root = scoped_dir

    @staticmethod
    def url_key(canonical_url: str) -> str:
        return hashlib.sha256(canonical_url.encode("utf-8")).hexdigest()

    def _body_name(self, key: str, ext: str = "bin") -> str:
        return f"web-{key}.{ext}"

    def _meta_name(self, key: str) -> str:
        return f"web-{key}.meta.json"

    def put(
        self,
        canonical_url: str,
        body: bytes,
        *,
        content_type: str,
        work_id: str = "",
        extra_meta: dict[str, Any] | None = None,
        ext: str = "bin",
    ) -> CachedWebEntry:
        if not isinstance(body, (bytes, bytearray)):
            raise TypeError("Cache body must be bytes")
        raw = bytes(body)
        if len(raw) > self.max_total_bytes:
            raise EphemeralCacheSecurityError("Single item exceeds cache max_total_bytes")

        now = float(self._clock())
        url_sha = self.url_key(canonical_url)
        content_sha = hashlib.sha256(raw).hexdigest()
        meta = {
            "url": canonical_url,
            "url_sha256": url_sha,
            "content_sha256": content_sha,
            "content_type": content_type,
            "work_id": work_id,
            "ext": ext,
            "stored_at": now,
            "expires_at": now + self.ttl_seconds,
            "size_bytes": len(raw),
            "extra": dict(extra_meta or {}),
        }
        meta_bytes = json.dumps(meta, ensure_ascii=False, sort_keys=True).encode("utf-8")

        dir_fd = _open_dir_nofollow(self.root)
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_EX)
            self._sweep_locked(dir_fd, now=now, reserve_bytes=len(raw) + len(meta_bytes))
            _atomic_write_nofollow(dir_fd, self._body_name(url_sha, ext), raw)
            _atomic_write_nofollow(dir_fd, self._meta_name(url_sha), meta_bytes)
        finally:
            os.close(dir_fd)

        return CachedWebEntry(
            url=canonical_url,
            url_sha256=url_sha,
            content_sha256=content_sha,
            content_type=content_type,
            stored_at=now,
            expires_at=now + self.ttl_seconds,
            size_bytes=len(raw),
            body=raw,
            meta=meta,
        )

    def get(self, canonical_url: str) -> CachedWebEntry | None:
        now = float(self._clock())
        url_sha = self.url_key(canonical_url)
        meta_name = self._meta_name(url_sha)

        dir_fd = _open_dir_nofollow(self.root)
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_SH)
            meta_raw = _read_nofollow(dir_fd, meta_name, max_bytes=65536)
            if meta_raw is None:
                return None
            try:
                meta = json.loads(meta_raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None
            if not isinstance(meta, dict) or meta.get("url") != canonical_url:
                return None
            if float(meta.get("expires_at", 0.0)) <= now:
                return None
            ext = str(meta.get("ext") or "bin")
            body_raw = _read_nofollow(dir_fd, self._body_name(url_sha, ext), max_bytes=self.max_total_bytes)
            if body_raw is None:
                return None
            if hashlib.sha256(body_raw).hexdigest() != meta.get("content_sha256"):
                return None
            return CachedWebEntry(
                url=canonical_url,
                url_sha256=url_sha,
                content_sha256=str(meta["content_sha256"]),
                content_type=str(meta.get("content_type") or ""),
                stored_at=float(meta["stored_at"]),
                expires_at=float(meta["expires_at"]),
                size_bytes=len(body_raw),
                body=body_raw,
                meta=meta,
            )
        finally:
            os.close(dir_fd)

    def read_named_file(self, filename: str, *, max_bytes: int = MAX_PDF_BYTES) -> bytes | None:
        """Read a single file inside the cache root using O_NOFOLLOW (rejects symlinks)."""
        dir_fd = _open_dir_nofollow(self.root)
        try:
            return _read_nofollow(dir_fd, filename, max_bytes=max_bytes)
        finally:
            os.close(dir_fd)

    def write_clean_text(self, content_sha256: str, text: str, *, work_id: str = "") -> Path:
        """Persist sanitized/extracted clean text as <sha256>.clean.txt with TTL metadata (SEC-06)."""
        if len(content_sha256) != 64 or any(c not in "0123456789abcdef" for c in content_sha256):
            raise ValueError("INVALID_SHA256_KEY")
        filename = f"{content_sha256}.clean.txt"
        meta_filename = f"{content_sha256}.clean.meta.json"
        raw = text.encode("utf-8")
        now = float(self._clock())
        clean_meta = json.dumps(
            {
                "content_sha256": content_sha256,
                "work_id": work_id,
                "stored_at": now,
                "expires_at": now + self.ttl_seconds,
                "size_bytes": len(raw),
            },
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8")
        dir_fd = _open_dir_nofollow(self.root)
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_EX)
            self._sweep_locked(dir_fd, now=now, reserve_bytes=len(raw) + len(clean_meta))
            _atomic_write_nofollow(dir_fd, filename, raw)
            _atomic_write_nofollow(dir_fd, meta_filename, clean_meta)
        finally:
            os.close(dir_fd)
        return self.root / filename

    def read_clean_text(self, content_sha256: str) -> str | None:
        if len(content_sha256) != 64 or any(c not in "0123456789abcdef" for c in content_sha256):
            return None
        now = float(self._clock())
        dir_fd = _open_dir_nofollow(self.root)
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_SH)
            meta_raw = _read_nofollow(dir_fd, f"{content_sha256}.clean.meta.json", max_bytes=16384)
            if meta_raw is not None:
                try:
                    meta = json.loads(meta_raw.decode("utf-8"))
                    if isinstance(meta, dict) and float(meta.get("expires_at", 0.0)) <= now:
                        return None
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return None
            raw = _read_nofollow(dir_fd, f"{content_sha256}.clean.txt", max_bytes=2 * 1024 * 1024)
            return None if raw is None else raw.decode("utf-8", errors="replace")
        finally:
            os.close(dir_fd)

    def extract_pdf_text_isolated(
        self,
        pdf_bytes: bytes,
        *,
        canonical_url: str = "",
        max_pages: int = DEFAULT_PDF_MAX_PAGES,
        timeout_s: float = DEFAULT_PDF_TIMEOUT_S,
        python_executable: str | None = None,
    ) -> dict[str, Any]:
        """Store <=15MB PDF in cache and extract first N pages in a network-disabled subprocess."""
        if len(pdf_bytes) > MAX_PDF_BYTES:
            raise PdfExtractionError(f"PDF_TOO_LARGE:{len(pdf_bytes)}")
        if not pdf_bytes.startswith(b"%PDF-"):
            raise PdfExtractionError("INVALID_PDF_MAGIC_HEADER")

        content_sha = hashlib.sha256(pdf_bytes).hexdigest()
        existing_clean = self.read_clean_text(content_sha)
        if existing_clean is not None:
            return {
                "content_sha256": content_sha,
                "text": existing_clean,
                "cached": True,
                "clean_file": str(self.root / f"{content_sha}.clean.txt"),
            }

        pdf_filename = f"pdf-{content_sha}.pdf"
        dir_fd = _open_dir_nofollow(self.root)
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_EX)
            self._sweep_locked(dir_fd, now=float(self._clock()), reserve_bytes=len(pdf_bytes))
            _atomic_write_nofollow(dir_fd, pdf_filename, pdf_bytes)
        finally:
            os.close(dir_fd)

        pdf_path = self.root / pdf_filename
        safe_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.root),
            "TMPDIR": str(self.root),
            "PYTHONDONTWRITEBYTECODE": "1",
            "NO_PROXY": "*",
            "no_proxy": "*",
            "HTTP_PROXY": "",
            "HTTPS_PROXY": "",
            "ALL_PROXY": "",
        }
        py_bin = python_executable or sys.executable
        try:
            proc = subprocess.run(
                [
                    py_bin,
                    "-c",
                    _ISOLATED_PDF_WORKER,
                    str(pdf_path),
                    str(int(max_pages)),
                    str(int(max(2, timeout_s))),
                    str(PDF_WORKER_MEMORY_BYTES),
                    str(MAX_PDF_EXTRACTED_CHARS),
                ],
                capture_output=True,
                text=True,
                timeout=timeout_s,
                env=safe_env,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise PdfExtractionError(f"PDF_SUBPROCESS_TIMEOUT:{timeout_s}s") from exc

        if proc.returncode != 0:
            raise PdfExtractionError(f"PDF_SUBPROCESS_FAILED:{proc.returncode}:{proc.stderr[:240]}")

        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise PdfExtractionError("PDF_SUBPROCESS_MALFORMED_OUTPUT") from exc

        text = str(parsed.get("text") or "")[:MAX_PDF_EXTRACTED_CHARS]
        clean_path = self.write_clean_text(content_sha, text)
        if canonical_url:
            self.put(canonical_url, pdf_bytes, content_type="application/pdf", ext="pdf")
        return {
            "content_sha256": content_sha,
            "total_pages": int(parsed.get("total_pages") or 0),
            "extracted_pages": int(parsed.get("extracted_pages") or 0),
            "truncated": bool(parsed.get("truncated", False)),
            "text": text,
            "cached": False,
            "clean_file": str(clean_path),
        }

    def sweep_expired_and_lru(self) -> dict[str, int]:
        dir_fd = _open_dir_nofollow(self.root)
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_EX)
            return self._sweep_locked(dir_fd, now=float(self._clock()), reserve_bytes=0)
        finally:
            os.close(dir_fd)

    def purge_work(self, work_id: str) -> int:
        if not work_id:
            return 0
        removed = 0
        dir_fd = _open_dir_nofollow(self.root)
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_EX)
            for name in list(os.listdir(self.root)):
                if not name.endswith(".meta.json"):
                    continue
                try:
                    raw = _read_nofollow(dir_fd, name, max_bytes=65536)
                except EphemeralCacheSecurityError:
                    continue
                if raw is None:
                    continue
                try:
                    meta = json.loads(raw.decode("utf-8"))
                except Exception:
                    continue
                if meta.get("work_id") != work_id:
                    continue
                targets: set[str] = {name}
                url_sha = str(meta.get("url_sha256") or "")
                content_sha = str(meta.get("content_sha256") or "")
                ext = str(meta.get("ext") or "bin")
                if url_sha:
                    targets.add(self._body_name(url_sha, ext))
                if content_sha:
                    targets.add(f"{content_sha}.clean.txt")
                    targets.add(f"{content_sha}.clean.meta.json")
                    targets.add(f"pdf-{content_sha}.pdf")
                for target in targets:
                    try:
                        os.unlink(target, dir_fd=dir_fd)
                        removed += 1
                    except FileNotFoundError:
                        pass
            _fsync_dir_fd(dir_fd)
        finally:
            os.close(dir_fd)
        return removed

    def _sweep_locked(self, dir_fd: int, *, now: float, reserve_bytes: int) -> dict[str, int]:
        """Atomic Logical Entry Bundle TTL expiration and LRU eviction (SEC-06)."""
        expired_removed = 0
        lru_removed = 0

        file_stats: dict[str, tuple[int, int]] = {}  # name -> (mtime_ns, size)
        for name in list(os.listdir(self.root)):
            if name.startswith(".tmp-"):
                continue
            try:
                st = os.lstat(name, dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            file_stats[name] = (st.st_mtime_ns, st.st_size)

        # Group sibling artifacts into atomic logical bundles:
        #   - web-<url_sha>.meta.json + web-<url_sha>.<ext> (+ linked pdf-<csha>.pdf + <csha>.clean.*)
        #   - <csha>.clean.meta.json + <csha>.clean.txt + pdf-<csha>.pdf
        bundles: dict[str, dict[str, Any]] = {}
        assigned: set[str] = set()

        def _read_meta(meta_name: str) -> dict[str, Any] | None:
            try:
                raw = _read_nofollow(dir_fd, meta_name, max_bytes=65536)
                parsed = json.loads(raw.decode("utf-8")) if raw else None
                return parsed if isinstance(parsed, dict) else None
            except Exception:
                return None

        # 1. Build web-<url_sha> bundles first (including linked content_sha clean/pdf siblings).
        for name in sorted(file_stats):
            if not (name.startswith("web-") and name.endswith(".meta.json")):
                continue
            meta = _read_meta(name)
            members: set[str] = {name}
            expires_at = float(meta.get("expires_at", 0.0)) if meta else 0.0
            if meta:
                url_sha = str(meta.get("url_sha256") or "")
                ext = str(meta.get("ext") or "bin")
                csha = str(meta.get("content_sha256") or "")
                if url_sha:
                    body_fn = self._body_name(url_sha, ext)
                    if body_fn in file_stats:
                        members.add(body_fn)
                if csha:
                    for sib in (f"{csha}.clean.txt", f"{csha}.clean.meta.json", f"pdf-{csha}.pdf"):
                        if sib in file_stats:
                            members.add(sib)
            assigned.update(members)
            bundles[name] = {"members": members, "expires_at": expires_at}

        # 2. Build standalone clean-text / PDF bundles not already linked to a web-<url_sha> bundle.
        for name in sorted(file_stats):
            if name in assigned or not name.endswith(".clean.meta.json"):
                continue
            meta = _read_meta(name)
            csha = name[: -len(".clean.meta.json")]
            members = {name}
            for sib in (f"{csha}.clean.txt", f"pdf-{csha}.pdf"):
                if sib in file_stats and sib not in assigned:
                    members.add(sib)
            expires_at = float(meta.get("expires_at", 0.0)) if meta else 0.0
            assigned.update(members)
            bundles[name] = {"members": members, "expires_at": expires_at}

        # 3. Remaining unlinked regular files become singleton bundles (e.g. orphan .bin/.clean.txt).
        for name in sorted(file_stats):
            if name in assigned:
                continue
            mtime_ns, _sz = file_stats[name]
            mtime_s = mtime_ns / 1_000_000_000.0
            bundles[name] = {"members": {name}, "expires_at": mtime_s + self.ttl_seconds}

        def _unlink_bundle(members: set[str]) -> tuple[int, int]:
            cnt = 0
            freed = 0
            for fn in members:
                if fn not in file_stats:
                    continue
                try:
                    os.unlink(fn, dir_fd=dir_fd)
                    cnt += 1
                    freed += file_stats[fn][1]
                except FileNotFoundError:
                    pass
                file_stats.pop(fn, None)
            return cnt, freed

        # Phase A: Atomic TTL expiry across entire logical bundles.
        live_bundles: list[tuple[int, int, set[str]]] = []  # (bundle_mtime_ns, bundle_size, members)
        total_size = 0
        for _key, binfo in bundles.items():
            members = binfo["members"]
            if float(binfo["expires_at"]) <= now:
                cnt, _freed = _unlink_bundle(members)
                expired_removed += cnt
                continue
            live_members = {fn for fn in members if fn in file_stats}
            if not live_members:
                continue
            b_mtime = max(file_stats[fn][0] for fn in live_members)
            b_size = sum(file_stats[fn][1] for fn in live_members)
            total_size += b_size
            live_bundles.append((b_mtime, b_size, live_members))

        # Phase B: Atomic LRU bundle eviction when exceeding max_total_bytes - reserve_bytes.
        target_cap = max(0, self.max_total_bytes - reserve_bytes)
        if total_size > target_cap:
            live_bundles.sort(key=lambda row: row[0])  # oldest logical bundle first
            for _b_mtime, _b_size, members in live_bundles:
                if total_size <= target_cap:
                    break
                cnt, freed = _unlink_bundle(members)
                total_size = max(0, total_size - freed)
                lru_removed += cnt

        if expired_removed or lru_removed:
            _fsync_dir_fd(dir_fd)
        return {"expired_removed": expired_removed, "lru_removed": lru_removed, "remaining_bytes": total_size}
