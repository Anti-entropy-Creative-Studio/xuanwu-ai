"""Read-only cold M03 peer scope attachment discovery, cloud history fallback, and ephemeral byte cache."""
from __future__ import annotations

from collections import OrderedDict
from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import threading
import time
from typing import Any, Callable

from xcsoa_runtime.channels.feishu.feishu_sandbox import _id, _json, _millis, parse_authenticated_content
from xcsoa_runtime.channels.feishu.registered_history import LIST_URL, MAX_PAGE_BYTES
from xcsoa_runtime.evidence.l1.l1_chat_shards import ShardNamespace, _hash
from xcsoa_runtime.evidence.l1.raw_storage_contract import namespace_hash_for_identity

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_RAW_ID_CLEAN_RE = re.compile(r"\b(?:oc|om|ou|cli|on)_[A-Za-z0-9_-]{6,}\b")


def _verify_no_symlinks(path: Path) -> None:
    aliases = {
        Path("/var"): Path("/private/var"),
        Path("/tmp"): Path("/private/tmp"),
        Path("/etc"): Path("/private/etc"),
    }
    for node in (path, *path.parents):
        if not node.is_symlink():
            continue
        target = aliases.get(node)
        if target is not None and node.resolve() == target:
            continue
        raise PermissionError("EPHEMERAL_CACHE_SYMLINK_REJECTED")


def _open_ro_sqlite(db_path: Path, *, timeout: float = 0.25) -> sqlite3.Connection | None:
    try:
        st = db_path.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
        return None
    conn = sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=timeout)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    return conn


def _read_regular_file_bounded(base_root: Path, relpath: str, *, max_bytes: int, expected_sha256: str) -> bytes | None:
    rel = Path(str(relpath or "").strip())
    if not rel.parts or rel.is_absolute() or any(p in ("", ".", "..") for p in rel.parts):
        return None
    full = base_root / rel
    _verify_no_symlinks(full)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(full, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or not 0 < st.st_size <= max_bytes:
            return None
        with os.fdopen(fd, "rb", closefd=False) as fp:
            data = fp.read(max_bytes + 1)
    finally:
        os.close(fd)
    if len(data) > max_bytes or hashlib.sha256(data).hexdigest() != expected_sha256:
        return None
    return data


class EphemeralAttachmentCache:
    """Task-scoped working cache under Studio/Temporary/AttachmentCache (never bloats Raw/scopes)."""

    def __init__(self, studio_root: Path) -> None:
        self.studio_root = Path(studio_root)
        self.cache_dir = self.studio_root / "Temporary" / "AttachmentCache"
        self._lock = threading.RLock()
        self._key_to_sha: dict[tuple[str, str, str], tuple[str, str, int]] = {}
        self._sha_to_keys: dict[str, set[tuple[str, str, str]]] = {}
        self._sha_meta: dict[str, tuple[str, int]] = {}
        self._sha_chat_ids: dict[str, set[str]] = {}
        self._work_leases: dict[str, set[str]] = {}
        self._hydrate_existing_meta_locked()

    @staticmethod
    def _extract_meta_chat_ids(meta: dict[str, Any]) -> set[str]:
        cids: set[str] = set()
        cid = str(meta.get("chat_id") or "").strip()
        if cid:
            cids.add(cid)
        for extra in (meta.get("chat_ids") or ()):
            s = str(extra or "").strip()
            if s:
                cids.add(s)
        return cids

    def _hydrate_existing_meta_locked(self) -> None:
        """Re-hydrate content-addressed index from existing *.meta.json on boot so restarts keep 0ms cache hits."""
        if not self.cache_dir.is_dir() or self.cache_dir.is_symlink():
            return
        try:
            entries = sorted(os.listdir(self.cache_dir))
        except OSError:
            return
        for entry in entries:
            if not entry.endswith(".meta.json") or entry.startswith("."):
                continue
            sha = entry[:-10]
            if not _HEX64_RE.fullmatch(sha):
                continue
            try:
                meta = json.loads((self.cache_dir / entry).read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(meta, dict):
                continue
            fname = str(meta.get("file_name") or f"{sha[:12]}.bin")
            bsize = int(meta.get("byte_size") or 0)
            self._sha_meta[sha] = (fname, bsize)
            cids = self._extract_meta_chat_ids(meta)
            if cids:
                self._sha_chat_ids.setdefault(sha, set()).update(cids)
            cid, mid, fkey = str(meta.get("chat_id") or ""), str(meta.get("message_id") or ""), str(meta.get("file_key") or "")
            if cid and mid and fkey:
                k = (cid, mid, fkey)
                self._key_to_sha[k] = (sha, fname, bsize)
                self._sha_to_keys.setdefault(sha, set()).add(k)

    @staticmethod
    def _write_all_fd(fd: int, payload: bytes) -> None:
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("SHORT_WRITE_ATTACHMENT_CACHE")
            written += n

    def _ensure_dir(self) -> Path:
        _verify_no_symlinks(self.cache_dir)
        self.studio_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        for d in (self.studio_root / "Temporary", self.cache_dir):
            d.mkdir(mode=0o700, exist_ok=True)
            os.chmod(d, 0o700)
            st = d.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
                raise PermissionError("ATTACHMENT_CACHE_DIR_INVALID")
        return self.cache_dir

    def put(
        self,
        raw_bytes: bytes,
        *,
        work_id: str | None,
        chat_id: str,
        message_id: str,
        file_key: str,
        file_name: str,
    ) -> dict[str, Any]:
        if not isinstance(raw_bytes, bytes) or not raw_bytes:
            raise ValueError("EMPTY_ATTACHMENT_BYTES")
        sha = hashlib.sha256(raw_bytes).hexdigest()
        now_ms = int(time.time() * 1000)
        with self._lock:
            cdir = self._ensure_dir()
            bin_path = cdir / f"{sha}.bin"
            meta_path = cdir / f"{sha}.meta.json"
            if not bin_path.exists():
                tmp_path = cdir / f".tmp-{sha}-{os.getpid()}-{threading.get_ident()}.bin"
                fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
                try:
                    self._write_all_fd(fd, raw_bytes)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.replace(tmp_path, bin_path)
            else:
                os.utime(bin_path, None)
            all_cids = set(self._sha_chat_ids.get(sha) or ())
            if str(chat_id or "").strip():
                all_cids.add(str(chat_id).strip())
            meta = dict(
                sha256=sha,
                byte_size=len(raw_bytes),
                chat_id=chat_id,
                chat_ids=sorted(all_cids),
                message_id=message_id,
                file_key=file_key,
                file_name=file_name,
                updated_at_ms=now_ms,
            )
            meta_tmp = cdir / f".tmp-{sha}-{threading.get_ident()}.meta.json"
            mfd = os.open(meta_tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                self._write_all_fd(mfd, json.dumps(meta, ensure_ascii=False, sort_keys=True).encode("utf-8"))
            finally:
                os.close(mfd)
            os.replace(meta_tmp, meta_path)
            key_t = (chat_id, message_id, file_key)
            self._key_to_sha[key_t] = (sha, file_name, len(raw_bytes))
            self._sha_to_keys.setdefault(sha, set()).add(key_t)
            self._sha_meta[sha] = (file_name, len(raw_bytes))
            if all_cids:
                self._sha_chat_ids[sha] = all_cids
            if work_id:
                self._work_leases.setdefault(str(work_id), set()).add(sha)
        return dict(sha256=sha, byte_size=len(raw_bytes), file_name=file_name, raw_bytes=raw_bytes)

    def get_by_key(
        self,
        chat_id: str,
        message_id: str,
        file_key: str,
        *,
        max_bytes: int,
        work_id: str | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            hit = self._key_to_sha.get((chat_id, message_id, file_key))
            if hit is None:
                return None
            sha, file_name, _ = hit
            raw = _read_regular_file_bounded(self.cache_dir, f"{sha}.bin", max_bytes=max_bytes, expected_sha256=sha)
            if raw is None:
                return None
            if work_id:
                self._work_leases.setdefault(str(work_id), set()).add(sha)
            return dict(sha256=sha, byte_size=len(raw), file_name=file_name, raw_bytes=raw)

    def evict_for_work(self, work_id: str, *, active_outbox_hashes: set[str] | frozenset[str] = frozenset()) -> int:
        wid = str(work_id or "")
        if not wid:
            return 0
        removed = 0
        with self._lock:
            shas = self._work_leases.pop(wid, set())
            if not shas or not self.cache_dir.is_dir() or self.cache_dir.is_symlink():
                return 0
            still_leased = {s for held in self._work_leases.values() for s in held}
            for sha in shas:
                if sha in still_leased or sha in active_outbox_hashes or f"{sha}.bin" in active_outbox_hashes:
                    continue
                removed += self._unlink_pair_locked(sha)
        return removed

    def _known_chat_ids_for_sha_locked(self, sha: str) -> set[str]:
        cids = set(self._sha_chat_ids.get(sha) or ())
        for k in self._sha_to_keys.get(sha, ()):
            if k[0]:
                cids.add(k[0])
        return cids

    def get_by_sha256(
        self,
        sha256: str,
        *,
        max_bytes: int,
        work_id: str | None = None,
        authorized_chat_ids: set[str] | frozenset[str] | tuple[str, ...] | list[str] | None = None,
    ) -> dict[str, Any] | None:
        """Content-addressed 0ms local read with optional fail-closed M03 `authorized_chat_ids` scope guard."""
        sha = str(sha256 or "").strip().lower()
        if not _HEX64_RE.fullmatch(sha) or not self.cache_dir.is_dir() or self.cache_dir.is_symlink():
            return None
        with self._lock:
            known_cids = self._known_chat_ids_for_sha_locked(sha)
            if authorized_chat_ids is not None:
                allowed = {str(c).strip() for c in authorized_chat_ids if str(c).strip()}
                if not known_cids or not (known_cids & allowed):
                    return None
            raw = _read_regular_file_bounded(self.cache_dir, f"{sha}.bin", max_bytes=max_bytes, expected_sha256=sha)
            if raw is None:
                return None
            fname = (self._sha_meta.get(sha) or (f"{sha[:12]}.bin", len(raw)))[0]
            if work_id:
                self._work_leases.setdefault(str(work_id), set()).add(sha)
            sorted_cids = sorted(known_cids)
            return dict(
                sha256=sha,
                byte_size=len(raw),
                file_name=fname,
                raw_bytes=raw,
                chat_id=sorted_cids[0] if sorted_cids else "",
                chat_ids=sorted_cids,
            )

    def release_leases_for_work(self, work_id: str) -> int:
        """Release transient read leases for a completed revision on long-lived P2P Works so sweep_expired can reclaim."""
        wid = str(work_id or "")
        if not wid:
            return 0
        with self._lock:
            released = self._work_leases.pop(wid, set())
            return len(released)

    def _unlink_pair_locked(self, sha: str) -> int:
        if not _HEX64_RE.fullmatch(sha) or not self.cache_dir.is_dir() or self.cache_dir.is_symlink():
            return 0
        did_remove = 0
        for suffix in (".bin", ".meta.json"):
            p = self.cache_dir / (sha + suffix)
            try:
                st = p.lstat()
                if stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid():
                    p.unlink()
                    if suffix == ".bin":
                        did_remove = 1
            except OSError:
                continue
        for k in self._sha_to_keys.pop(sha, ()):
            self._key_to_sha.pop(k, None)
        self._sha_meta.pop(sha, None)
        self._sha_chat_ids.pop(sha, None)
        return did_remove

    def sweep_expired(
        self,
        *,
        ttl_ms: int,
        active_outbox_hashes: set[str] | frozenset[str] = frozenset(),
        scan_budget: int = 128,
    ) -> dict[str, Any]:
        if not self.cache_dir.is_dir() or self.cache_dir.is_symlink():
            return dict(removed=0, skipped_active=0, scanned=0, status="OK")
        cutoff_s = time.time() - max(0.0, float(ttl_ms) / 1000.0)
        removed = 0
        skipped_active = 0
        scanned = 0
        with self._lock:
            still_leased = {s for held in self._work_leases.values() for s in held}
            try:
                entries = sorted(os.listdir(self.cache_dir))
            except OSError:
                return dict(removed=0, skipped_active=0, scanned=0, status="UNREADABLE")
            for entry in entries:
                if not entry.endswith(".bin") or entry.startswith("."):
                    continue
                if scanned >= scan_budget:
                    break
                scanned += 1
                sha = entry[:-4]
                if not _HEX64_RE.fullmatch(sha):
                    continue
                if sha in still_leased or sha in active_outbox_hashes or entry in active_outbox_hashes:
                    skipped_active += 1
                    continue
                p = self.cache_dir / entry
                try:
                    st = p.lstat()
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid():
                    continue
                if st.st_mtime > cutoff_s:
                    continue
                removed += self._unlink_pair_locked(sha)
        return dict(removed=removed, skipped_active=skipped_active, scanned=scanned, status="OK")


class CloudAttachmentDiscoveryIndex:
    """Bounded in-memory metadata registry for Feishu cloud history file discoveries."""

    def __init__(self, max_entries: int = 512) -> None:
        self.max_entries = max_entries
        self._lock = threading.RLock()
        self._items: OrderedDict[tuple[str, int], dict[str, Any]] = OrderedDict()

    def record(self, item: dict[str, Any]) -> None:
        mid = str(item.get("message_ref") or "")
        ordinal = int(item.get("resource_ordinal") or 0)
        if not mid:
            return
        with self._lock:
            key = (mid, ordinal)
            self._items[key] = dict(item)
            self._items.move_to_end(key)
            while len(self._items) > self.max_entries:
                self._items.popitem(last=False)

    def lookup(self, message_id: str, ordinal: int | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if ordinal is not None:
                hit = self._items.get((message_id, int(ordinal)))
                return [dict(hit)] if hit is not None else []
            return [dict(v) for (mid, _), v in self._items.items() if mid == message_id]


@dataclass(frozen=True)
class _ColdPeerContext:
    member_id: str
    principal_id: str
    conversation_ref: str
    chat_type: str
    binding: Any


@dataclass(frozen=True)
class _ColdPeerSummaryItem:
    message_ref: str
    resources: tuple[Any, ...] = ()


@dataclass(frozen=True)
class _ColdPeerSummaryBundle:
    bundle_id: str
    thread_id: str
    items: tuple[_ColdPeerSummaryItem, ...]


@dataclass(frozen=True)
class _ColdPeerSummaryCacheResult:
    body: str
    md_sha256: str


@dataclass(frozen=True)
class _ColdPeerSummaryProjection:
    bundle: _ColdPeerSummaryBundle
    cache_result: _ColdPeerSummaryCacheResult
    score: float


def _cold_peer_summary_candidates_from_db(db_path: Path, max_rows: int) -> list[tuple[str, str, str]]:
    conn = _open_ro_sqlite(db_path)
    if conn is None:
        return []
    out: list[tuple[str, str, str]] = []
    with closing(conn):
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "derived_projections" not in tables:
            return []
        rows = conn.execute(
            "SELECT bundle_id, md_sha256, md_body FROM derived_projections "
            "WHERE cache_status='CURRENT' ORDER BY rowid DESC LIMIT ?",
            (max(1, min(int(max_rows), 32)),),
        ).fetchall()
        for r in rows:
            body = str(r["md_body"] or "")
            if body:
                out.append((str(r["bundle_id"] or ""), str(r["md_sha256"] or ""), body))
    return out


def _cold_peer_summary_candidates_from_md_dir(md_dir: Path, max_files: int) -> list[tuple[str, str, str]]:
    if not md_dir.is_dir():
        return []
    files = sorted(md_dir.rglob("*.md"), key=lambda p: p.stat().st_mtime_ns, reverse=True)
    out: list[tuple[str, str, str]] = []
    for p in files[:max(1, min(int(max_files), 32))]:
        try:
            body = p.read_text(encoding="utf-8")
        except OSError:
            continue
        if not body:
            continue
        sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
        out.append((p.stem, sha, body))
    return out


def _extract_peer_summary_thread_and_mrefs(body: str, fallback_bid: str) -> tuple[str, str, list[str]]:
    from xcsoa_runtime.context.derived.f0_bidirectional_summary import parse_f0_summary_anchors
    tri = parse_f0_summary_anchors(body)
    bid = str(tri.get("bundle_id") or fallback_bid or "")
    tid = str(tri.get("thread_id") or "")
    mrefs = [str(m) for m in (tri.get("message_refs") or ()) if isinstance(m, str) and m]
    if not tid:
        for ln in body.splitlines()[:24]:
            if ln.strip().startswith("- Thread ID:"):
                tid = ln.split(":", 1)[1].strip()
                break
    return bid, tid or bid, mrefs


class ColdPeerScopeView:
    """Lightweight ?mode=ro L1 & F0 reader for unmounted M03-authorized peer group scopes."""

    def __init__(
        self,
        *,
        studio_root: Path,
        database: sqlite3.Connection,
        target: dict[str, Any],
        source: dict[str, Any],
        requester_ctx: Any,
        now_fn: Callable[[], int],
        member_name_resolver: Callable[[str], str] | None = None,
        live_peer_semantic_reader: Callable[..., tuple[Any, str]] | None = None,
    ) -> None:
        self.studio_root = Path(studio_root)
        self.database = database
        self.target = target
        self.source = source
        self.now_fn = now_fn
        self._resolve_member_name = member_name_resolver
        self.live_peer_semantic_reader = live_peer_semantic_reader
        self.requester_chat_type = str(getattr(requester_ctx, "chat_type", "p2p") or "p2p")
        self.namespace = ShardNamespace(*source["namespace"])
        self.chat_id = str(source["chat_id"])
        self.source_ref = str(source["source_ref"])
        self.group_id = str(source["group_id"])
        self.group_root = self.studio_root / "Raw" / "scopes" / self.group_id
        _ns_hash = namespace_hash_for_identity(*self.namespace.key)
        _shard_fname = _hash([*self.namespace.key, self.chat_id]) + ".sqlite"
        _ns_shard = self.group_root / "shards" / _ns_hash / _shard_fname
        _flat_shard = self.group_root / "shards" / _shard_fname
        self.shard_path = _ns_shard if (_ns_shard.is_file() or not _flat_shard.is_file()) else _flat_shard
        self.recovery_path = self.group_root / "sqlite" / "recovery.sqlite"
        self.visibility_path = self.group_root / ".l1" / "publication-visibility.sqlite"
        self.ctx = _ColdPeerContext(
            member_id=requester_ctx.member_id,
            principal_id=requester_ctx.principal_id,
            conversation_ref=self.chat_id,
            chat_type="group",
            binding=requester_ctx.binding,
        )
        self.shard_store = self

    def verify_authorized(self) -> None:
        now = self.now_fn()
        end = self.target.get("expires_at_ms")
        if now < self.target.get("valid_from_ms", 0) or (end is not None and now >= end):
            raise PermissionError("COLD_PEER_SCOPE_EXPIRED")
        if (
            self.target.get("kind") != "group"
            or self.source.get("kind") == "PRIVATE"
            or self.ctx.member_id not in (self.source.get("senders") or ())
        ):
            raise PermissionError("COLD_PEER_SCOPE_NOT_AUTHORIZED")
        if self.source.get("kind") == "DEPARTMENT":
            if isinstance(self.database, (str, Path)):
                ro_db = _open_ro_sqlite(Path(self.database))
                if ro_db is None:
                    raise PermissionError("COLD_PEER_DEPARTMENT_MEMBERSHIP_REQUIRED")
                with closing(ro_db):
                    cnt = ro_db.execute(
                        "SELECT count(*) FROM studio_department_memberships "
                        "WHERE department_id=? AND member_id=? AND status='ACTIVE'",
                        (self.source["scope_id"], self.ctx.member_id),
                    ).fetchone()[0]
            else:
                cnt = self.database.execute(
                    "SELECT count(*) FROM studio_department_memberships "
                    "WHERE department_id=? AND member_id=? AND status='ACTIVE'",
                    (self.source["scope_id"], self.ctx.member_id),
                ).fetchone()[0]
            if cnt != 1:
                raise PermissionError("COLD_PEER_DEPARTMENT_MEMBERSHIP_REQUIRED")

    def require(self, peer_ctx: Any, operation: str = "READ") -> None:
        if operation != "READ" or getattr(peer_ctx, "member_id", None) != self.ctx.member_id:
            raise PermissionError("COLD_PEER_READ_ONLY")
        self.verify_authorized()

    def archive_grant(self, peer_ctx: Any, row: dict[str, Any]) -> bool:
        if not isinstance(row, dict) or row.get("chat_id") != self.chat_id:
            return False
        origin = row.get("origin") or {}
        if self.target.get("allow_group_threads") is True:
            return not origin.get("parent_id") or bool(origin.get("root_id") or origin.get("thread_id"))
        req_thread, req_root = self.target.get("thread"), self.target.get("root")
        if req_thread or req_root:
            return origin.get("thread_id") == req_thread and origin.get("root_id") == req_root
        return not origin.get("thread_id") and not origin.get("root_id") and not origin.get("parent_id")

    def archive_message_page(
        self,
        peer_ctx: Any,
        source_ref: str,
        *,
        before: int = 0,
        limit: int = 16,
        allow: Callable[..., bool] | None = None,
        include_attachments: bool = True,
    ) -> tuple[dict[str, str], int | None]:
        self.require(peer_ctx, "READ")
        if type(before) is not int or before < 0 or limit < 1:
            return {}, None
        capped = min(int(limit), 32)
        conn = _open_ro_sqlite(self.shard_path)
        if conn is None:
            return {}, None
        check_allow = allow or self.archive_grant
        with closing(conn):
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "messages" not in tables or "message_read_metadata" not in tables:
                return {}, None
            art_clause = "" if include_attachments else " AND m.artifact_ref IS NULL"
            rows = conn.execute(
                "SELECT m.rowid, m.message_id, m.sender, d.content_sha256, d.origin_metadata_json "
                "FROM messages m JOIN message_read_metadata d USING(message_id) "
                "WHERE m.rowid < ? AND m.chat_id = ? AND m.deleted = 0"
                + art_clause
                + " AND m.payload_hash = d.payload_hash ORDER BY m.rowid DESC LIMIT ?",
                (before or (2**63 - 1), self.chat_id, capped + 1),
            ).fetchall()
            eligible: dict[str, str] = {}
            for r in rows[:capped]:
                origin = json.loads(r["origin_metadata_json"] or "{}")
                if not origin.get("authenticated_payload_hash"):
                    continue
                if not include_attachments and origin.get("raw_content_type") != "text":
                    continue
                record = dict(
                    message_ref=str(r["message_id"]),
                    member_id=str(r["sender"] or ""),
                    origin=origin,
                    chat_id=self.chat_id,
                )
                if callable(check_allow) and not check_allow(self.ctx, record):
                    continue
                eligible[str(r["message_id"])] = str(r["content_sha256"] or "")
            next_before = int(rows[capped - 1]["rowid"]) if len(rows) > capped else None
            return eligible, next_before

    def _candidate_f0_summary_roots(self) -> tuple[Path, ...]:
        from xcsoa_runtime.context.derived.util import digest_value
        chat_slug = hashlib.sha256(self.chat_id.encode("utf-8")).hexdigest()
        ns_slug = digest_value(list(self.namespace.key))
        return (
            self.studio_root / "Summaries" / "namespaces" / ns_slug / "scopes" / chat_slug,
            self.studio_root / "Summaries" / "scopes" / chat_slug,
            self.group_root / "derived_cache",
        )

    def _load_cold_f0_raw_rows(self, max_rows: int) -> list[tuple[str, str, str]]:
        seen: set[str] = set()
        collected: list[tuple[str, str, str]] = []
        for root in self._candidate_f0_summary_roots():
            rows = _cold_peer_summary_candidates_from_db(root / "derived_cache.sqlite", max_rows)
            if not rows:
                rows = _cold_peer_summary_candidates_from_md_dir(root, max_rows)
            for bid, sha, body in rows:
                key = sha or bid
                if key not in seen:
                    seen.add(key)
                    collected.append((bid, sha, body))
        return collected

    def _authorize_cold_f0_summary(
        self,
        peer_ctx: Any,
        *,
        raw_bid: str,
        sha: str,
        body: str,
        q_terms: list[str],
    ) -> _ColdPeerSummaryProjection | None:
        bid, tid, mrefs = _extract_peer_summary_thread_and_mrefs(body, raw_bid)
        if not mrefs:
            return None
        verified_items: list[_ColdPeerSummaryItem] = []
        for mref in mrefs:
            row = self.read_message(peer_ctx, self.source_ref, mref)
            if row is None:
                return None
            res_tuple = tuple((row.get("origin") or {}).get("resources") or ())
            verified_items.append(_ColdPeerSummaryItem(message_ref=mref, resources=res_tuple))
        body_cf = body.casefold()
        hits = sum(1 for t in q_terms if t and t in body_cf)
        if q_terms and hits == 0:
            return None
        score = round(min(0.92, 0.55 + 0.35 * (hits / max(1, min(len(q_terms), 4)))), 4) if q_terms else 0.60
        eff_sha = sha or hashlib.sha256(body.encode("utf-8")).hexdigest()
        return _ColdPeerSummaryProjection(
            bundle=_ColdPeerSummaryBundle(bundle_id=bid, thread_id=tid, items=tuple(verified_items)),
            cache_result=_ColdPeerSummaryCacheResult(body=body, md_sha256=eff_sha),
            score=score,
        )

    def archive_summaries(
        self,
        peer_ctx: Any,
        query: str,
        digests: dict[str, str] | None,
        limit: int,
    ) -> tuple[list[Any], str]:
        self.require(peer_ctx, "READ")
        if self.target.get("kind") != "group" or self.source.get("kind") == "PRIVATE":
            raise PermissionError("COLD_PEER_PRIVATE_SCOPE_FORBIDDEN")
        if callable(self.live_peer_semantic_reader):
            live_res, live_status = self.live_peer_semantic_reader(peer_ctx, query, None, limit)
            return list(live_res or ()), str(live_status or "NO_MATCH")
        from skill_registry import tokenize_l4_search_query
        raw_q = str(query or "").strip()
        q_terms = [] if raw_q in ("", "*") else [t.casefold() for t in (tokenize_l4_search_query(raw_q) or [raw_q])]
        raw_rows = self._load_cold_f0_raw_rows(max(int(limit or 4) * 4, 16))
        if not raw_rows:
            return [], "NO_COMPLETE_PUBLISHED_THREAD"
        out: list[_ColdPeerSummaryProjection] = []
        for raw_bid, sha, body in raw_rows:
            proj = self._authorize_cold_f0_summary(peer_ctx, raw_bid=raw_bid, sha=sha, body=body, q_terms=q_terms)
            if proj is not None:
                out.append(proj)
        out.sort(key=lambda p: p.score, reverse=True)
        capped = out[:max(1, int(limit or 4))]
        return capped, ("FOUND" if capped else "NO_MATCH")

    def read_message(self, peer_ctx: Any, source_ref: str, message_ref: str) -> dict[str, Any] | None:
        self.require(peer_ctx, "READ")
        if not isinstance(message_ref, str) or not message_ref:
            return None
        conn = _open_ro_sqlite(self.shard_path)
        if conn is None:
            return None
        with closing(conn):
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "messages" not in tables or "message_read_metadata" not in tables:
                return None
            cols = {r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
            if "content" not in cols:
                return None
            rev_col = "m.source_revision" if "source_revision" in cols else "m.revision"
            r = conn.execute(
                f"SELECT m.message_id, m.sender, m.content, {rev_col} AS rev, m.artifact_ref, "
                "d.content_sha256, d.event_time_ms, d.origin_metadata_json "
                "FROM messages m JOIN message_read_metadata d USING(message_id) "
                "WHERE m.message_id = ? AND m.chat_id = ? AND m.deleted = 0 AND m.payload_hash = d.payload_hash "
                "AND length(CAST(m.content AS BLOB)) <= 32768",
                (message_ref, self.chat_id),
            ).fetchone()
            if r is None:
                return None
            origin = json.loads(r["origin_metadata_json"] or "{}")
            if not origin.get("authenticated_payload_hash"):
                return None
            record = dict(
                message_ref=str(r["message_id"]),
                member_id=str(r["sender"] or ""),
                origin=origin,
                chat_id=self.chat_id,
            )
            if not self.archive_grant(self.ctx, record):
                return None
            raw_content = r["content"]
            text = raw_content.decode("utf-8", errors="replace") if isinstance(raw_content, (bytes, bytearray)) else str(raw_content or "")
            rev = int(r["rev"]) if isinstance(r["rev"], int) and r["rev"] >= 1 else 1
            return dict(
                source_ref=self.source_ref,
                message_ref=str(r["message_id"]),
                chat_id=self.chat_id,
                member_id=str(r["sender"] or ""),
                content=text,
                message_revision=rev,
                source_version=rev,
                content_sha256=str(r["content_sha256"] or ""),
                event_time_ms=r["event_time_ms"],
                origin=origin,
                artifact_ref=r["artifact_ref"],
                archival_status="STORED",
            )

    def archive_attachment_candidates(
        self,
        peer_ctx: Any,
        source_ref: str,
        *,
        terms: tuple[str, ...] | list[str] = (),
        root_id: str | None = None,
        thread_id: str | None = None,
        before: int = 0,
        limit: int = 16,
        allow: Callable[..., bool] | None = None,
        storage: Any = None,
        author_ids: tuple[str, ...] | list[str] | None = None,
        file_exts: tuple[str, ...] | list[str] = (),
        name_resolver: Callable[[str], str] | None = None,
    ) -> tuple[list[dict[str, Any]], int | None]:
        self.require(peer_ctx, "READ")
        conn = _open_ro_sqlite(self.shard_path)
        if conn is None:
            return [], None
        resolver = name_resolver or self._resolve_member_name
        norm_authors = tuple(str(a).strip() for a in (author_ids or ()) if str(a).strip())
        norm_exts = {str(e).strip().lstrip(".").casefold() for e in (file_exts or ()) if str(e).strip()}
        lowered_terms = [t.casefold() for t in (terms or ()) if isinstance(t, str) and t.strip()]
        has_struct_anchor = bool(norm_authors or norm_exts)
        sender_sql = f"AND m.sender IN ({','.join('?' for _ in norm_authors)}) " if norm_authors else ""
        out: list[dict[str, Any]] = []
        fallbacks: list[dict[str, Any]] = []
        with closing(conn):
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "messages" not in tables or "message_read_metadata" not in tables:
                return [], None
            cols = {r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
            rev_col = "m.source_revision" if "source_revision" in cols else "m.revision"
            rows = conn.execute(
                f"SELECT m.rowid, m.message_id, m.sender, {rev_col} AS rev, d.content_sha256, "
                "d.event_time_ms, d.origin_metadata_json, m.artifact_ref "
                "FROM messages m JOIN message_read_metadata d USING(message_id) "
                "WHERE m.rowid < ? AND m.chat_id = ? AND m.deleted = 0 AND m.payload_hash = d.payload_hash "
                + sender_sql
                + "AND json_type(d.origin_metadata_json, '$.resources') = 'array' "
                "AND json_array_length(d.origin_metadata_json, '$.resources') > 0 "
                "ORDER BY m.rowid DESC LIMIT ?",
                (before or (2**63 - 1), self.chat_id, *norm_authors, max(limit * 16, 256)),
            ).fetchall()
            for r in rows:
                exact_hits = self._candidates_from_shard_row(
                    r, allow=allow, resolver=resolver, norm_exts=norm_exts, lowered_terms=lowered_terms
                )
                out.extend(exact_hits)
                if len(out) >= limit:
                    return out[:limit], None
                if not exact_hits and has_struct_anchor and lowered_terms and len(fallbacks) < limit:
                    fallbacks.extend(
                        self._candidates_from_shard_row(
                            r, allow=allow, resolver=resolver, norm_exts=norm_exts, lowered_terms=[]
                        )
                    )
        chosen = out if out else fallbacks
        return chosen[:limit], None

    def _candidates_from_shard_row(
        self,
        r: sqlite3.Row,
        *,
        allow: Callable[..., bool] | None,
        resolver: Callable[[str], str] | None,
        norm_exts: set[str],
        lowered_terms: list[str],
    ) -> list[dict[str, Any]]:
        origin = json.loads(r["origin_metadata_json"] or "{}")
        resources = origin.get("resources") or ()
        if not resources or not origin.get("authenticated_payload_hash"):
            return []
        mid = str(r["message_id"])
        author = str(r["sender"] or "")
        record = dict(message_ref=mid, member_id=author, origin=origin, chat_id=self.chat_id)
        if callable(allow) and not allow(self.ctx, record):
            return []
        author_name = str(resolver(author) or "") if callable(resolver) else ""
        rev = int(r["rev"]) if isinstance(r["rev"], int) and r["rev"] >= 1 else 1
        found: list[dict[str, Any]] = []
        for ordinal, res in enumerate(resources):
            if not isinstance(res, dict):
                continue
            fname = str(res.get("file_name") or res.get("name") or "")
            fk = str(res.get("file_key") or "")
            rtype = str(res.get("type") or origin.get("raw_content_type") or "file")
            fext = Path(fname).suffix.lower().lstrip(".") if fname else ""
            if norm_exts and fext not in norm_exts and rtype.casefold() not in norm_exts:
                continue
            if lowered_terms:
                hay = f"{fname} {fext} {rtype} {fk} {mid} {author} {author_name}".casefold()
                if not any(t in hay for t in lowered_terms):
                    continue
            cand = dict(
                candidate_kind="ATTACHMENT_OCCURRENCE",
                occurrence_ref=f"attachment:{mid}:{ordinal}",
                resource_ordinal=ordinal,
                filename=fname,
                file_ext=fext,
                file_key=fk,
                has_file_key=bool(fk),
                resource_type=rtype,
                message_ref=mid,
                message_revision=rev,
                version=rev,
                content_sha256=r["content_sha256"],
                sha256=res.get("sha256"),
                storage_ref_id=r["artifact_ref"] if len(resources) == 1 else None,
                source_ref=self.source_ref,
                chat_id=self.chat_id,
                thread_id=origin.get("thread_id"),
                root_id=origin.get("root_id"),
                author=author,
                event_time_ms=r["event_time_ms"],
                body_injected=False,
            )
            if author_name:
                cand["author_name"] = author_name
            found.append(cand)
        return found

    def pending_attachment_candidates(
        self,
        peer_ctx: Any,
        *,
        root_id: str | None = None,
        thread_id: str | None = None,
        limit: int = 16,
        allow: Callable[..., bool] | None = None,
    ) -> list[dict[str, Any]]:
        self.require(peer_ctx, "READ")
        conn = _open_ro_sqlite(self.recovery_path)
        if conn is None:
            return []
        out: list[dict[str, Any]] = []
        with closing(conn):
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "observations" not in tables:
                return []
            rows = conn.execute(
                "SELECT ob.* FROM observations ob JOIN "
                "(SELECT message_id, max(observation_sequence) seq FROM observations "
                " WHERE state != 'SUPERSEDED' GROUP BY message_id) newest "
                "ON ob.observation_sequence = newest.seq "
                "WHERE ob.state IN ('PENDING_DOWNLOAD', 'PARTIAL', 'PENDING_COMMIT', 'RESOURCE_ACQUISITION_PENDING') "
                "AND json_extract(ob.observation_json, '$.content_state') = 'REPLAYABLE_BODY' "
                "AND json_extract(ob.observation_json, '$.origin.chat_id') = ? "
                "AND json_type(ob.observation_json, '$.origin.resources') = 'array' "
                "AND json_array_length(ob.observation_json, '$.origin.resources') > 0 "
                "ORDER BY ob.observation_sequence DESC LIMIT ?",
                (self.chat_id, max(limit * 16, 256)),
            ).fetchall()
            for row in rows:
                out.extend(self._pending_from_obs_row(row, allow=allow))
                if len(out) >= limit:
                    return out[:limit]
        return out[:limit]

    def _pending_from_obs_row(self, row: sqlite3.Row, *, allow: Callable[..., bool] | None) -> list[dict[str, Any]]:
        saved = json.loads(row["observation_json"] or "{}")
        origin = saved.get("origin") or {}
        if origin.get("chat_id") != self.chat_id:
            return []
        mid = str(row["message_id"])
        author = str(origin.get("sender_id") or "")
        record = dict(message_ref=mid, member_id=author, origin=dict(origin, event_id=row["event_id"]), chat_id=self.chat_id)
        if callable(allow) and not allow(self.ctx, record):
            return []
        author_name = str(self._resolve_member_name(author) or "") if callable(self._resolve_member_name) else ""
        items: list[dict[str, Any]] = []
        for idx, res in enumerate(origin.get("resources") or ()):
            if not isinstance(res, dict):
                continue
            ordinal = int(res.get("ordinal", idx) if isinstance(res.get("ordinal"), int) else idx)
            fname = str(res.get("file_name") or "")
            fk = str(res.get("file_key") or "")
            cand = dict(
                candidate_kind="ATTACHMENT_OCCURRENCE",
                occurrence_ref=f"attachment:{mid}:{ordinal}",
                resource_ordinal=ordinal,
                filename=fname,
                file_ext=Path(fname).suffix.lower().lstrip(".") if fname else "",
                file_key=fk,
                has_file_key=bool(fk),
                resource_type=str(res.get("type") or "file"),
                message_ref=mid,
                version=1,
                chat_id=self.chat_id,
                thread_id=origin.get("thread_id"),
                root_id=origin.get("root_id"),
                author=author,
                event_time_ms=int(origin.get("create_time_ms") or (row["observed_at_ms"] if "observed_at_ms" in row.keys() else 0) or 0),
                acquisition_state="PENDING_DOWNLOAD",
                body_injected=False,
            )
            if author_name:
                cand["author_name"] = author_name
            items.append(cand)
        return items

    def lookup_occurrence(self, message_id: str, ordinal: int, *, max_bytes: int) -> dict[str, Any] | None:
        """Read-only lookup of metadata + already-landed raw bytes (if present) in this peer group."""
        self.verify_authorized()
        from_shard = self._lookup_in_shard(message_id, ordinal, max_bytes=max_bytes)
        if from_shard is not None:
            return from_shard
        return self._lookup_in_recovery(message_id, ordinal, max_bytes=max_bytes)

    def _lookup_in_shard(self, message_id: str, ordinal: int, *, max_bytes: int) -> dict[str, Any] | None:
        conn = _open_ro_sqlite(self.shard_path)
        if conn is None:
            return None
        with closing(conn):
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "messages" not in tables or "message_read_metadata" not in tables:
                return None
            cols = {r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
            rev_col = "m.source_revision" if "source_revision" in cols else "m.revision"
            r = conn.execute(
                f"SELECT m.message_id, m.sender, {rev_col} AS rev, m.artifact_ref, d.origin_metadata_json "
                "FROM messages m JOIN message_read_metadata d USING(message_id) "
                "WHERE m.message_id = ? AND m.chat_id = ? AND m.deleted = 0 AND m.payload_hash = d.payload_hash",
                (message_id, self.chat_id),
            ).fetchone()
            if r is None:
                return None
            origin = json.loads(r["origin_metadata_json"] or "{}")
            resources = origin.get("resources") or ()
            if not 0 <= ordinal < len(resources):
                return None
            record = dict(message_ref=message_id, member_id=r["sender"], origin=origin, chat_id=self.chat_id)
            if not self.archive_grant(self.ctx, record):
                raise PermissionError("HISTORICAL_FILE_ARCHIVE_GRANT_REQUIRED")
            res = resources[ordinal]
            fk = str(res.get("file_key") or "")
            fname = str(res.get("file_name") or "")
            rtype = str(res.get("type") or "file")
            rev = int(r["rev"]) if isinstance(r["rev"], int) and r["rev"] >= 1 else 1
            storage_id = r["artifact_ref"] if len(resources) == 1 else self._lookup_multi_storage_ref(conn, tables, message_id, ordinal, fk)
        raw_bytes, sha = self._read_published_visibility_bytes(storage_id, message_id, fk, max_bytes=max_bytes)
        return dict(
            chat_id=self.chat_id,
            message_id=message_id,
            ordinal=ordinal,
            author=str(r["sender"] or ""),
            version=rev,
            file_key=fk,
            file_name=fname,
            resource_type=rtype,
            raw_bytes=raw_bytes,
            sha256=sha,
        )

    @staticmethod
    def _lookup_multi_storage_ref(conn: sqlite3.Connection, tables: set[str], message_id: str, ordinal: int, file_key: str) -> str | None:
        row = None
        if "message_resources" in tables and "message_resource_sets" in tables:
            row = conn.execute(
                "SELECT mr.binding_json FROM message_resources mr "
                "JOIN message_resource_sets mrs USING(set_ref) "
                "WHERE mrs.message_id = ? AND mr.ordinal = ? AND mr.file_key = ? "
                "ORDER BY mrs.message_revision DESC LIMIT 1",
                (message_id, ordinal, file_key),
            ).fetchone()
        elif "source_message_resources" in tables:
            row = conn.execute(
                "SELECT binding_json FROM source_message_resources WHERE message_id = ? AND resource_ordinal = ? AND file_key = ?",
                (message_id, ordinal, file_key),
            ).fetchone()
        if row is None or not row[0]:
            return None
        binding = json.loads(row[0])
        return binding.get("storage_ref_id") if binding.get("state") == "VERIFIED" else None

    def _read_published_visibility_bytes(self, storage_id: str | None, message_id: str, file_key: str, *, max_bytes: int) -> tuple[bytes | None, str | None]:
        if not storage_id:
            return None, None
        vconn = _open_ro_sqlite(self.visibility_path)
        if vconn is None:
            return None, None
        with closing(vconn):
            tables = {r[0] for r in vconn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "raw_publication_visibility" not in tables:
                return None, None
            loc = vconn.execute(
                "SELECT state, relpath, chat_id, message_id, file_key, content_sha256, byte_size "
                "FROM raw_publication_visibility WHERE storage_ref_id = ?",
                (storage_id,),
            ).fetchone()
        if (
            loc is None
            or loc["state"] not in ("PROMOTED_TO_EVIDENCE", "SHARED_OBSERVED")
            or (loc["chat_id"], loc["message_id"], loc["file_key"]) != (self.chat_id, message_id, file_key)
            or not 0 < int(loc["byte_size"] or 0) <= max_bytes
        ):
            return None, None
        sha = str(loc["content_sha256"] or "")
        raw = _read_regular_file_bounded(self.group_root, str(loc["relpath"]), max_bytes=max_bytes, expected_sha256=sha)
        return (raw, sha) if raw is not None else (None, None)

    def _lookup_in_recovery(self, message_id: str, ordinal: int, *, max_bytes: int) -> dict[str, Any] | None:
        conn = _open_ro_sqlite(self.recovery_path)
        if conn is None:
            return None
        with closing(conn):
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "observations" not in tables:
                return None
            row = conn.execute(
                "SELECT * FROM observations WHERE message_id = ? AND state != 'SUPERSEDED' "
                "ORDER BY observation_sequence DESC LIMIT 1",
                (message_id,),
            ).fetchone()
            if row is None:
                return None
            saved = json.loads(row["observation_json"] or "{}")
            origin = saved.get("origin") or {}
            if origin.get("chat_id") != self.chat_id:
                return None
            record = dict(message_ref=message_id, member_id=origin.get("sender_id"), origin=origin, chat_id=self.chat_id)
            if not self.archive_grant(self.ctx, record):
                raise PermissionError("HISTORICAL_FILE_ARCHIVE_GRANT_REQUIRED")
            resources = origin.get("resources") or ()
            if not 0 <= ordinal < len(resources):
                return None
            res = resources[ordinal]
            fk = str(res.get("file_key") or "")
            fname = str(res.get("file_name") or "")
            rtype = str(res.get("type") or "file")
            raw_bytes, sha = None, None
            if "components" in tables and row["operation_id"]:
                comp = conn.execute(
                    "SELECT raw_path, raw_sha, byte_size FROM components WHERE operation_id = ? AND ordinal = ?",
                    (row["operation_id"], ordinal),
                ).fetchone()
                if comp and comp["raw_path"] and comp["raw_sha"] and 0 < int(comp["byte_size"] or 0) <= max_bytes:
                    sha_cand = str(comp["raw_sha"])
                    raw_cand = _read_regular_file_bounded(self.group_root, str(comp["raw_path"]), max_bytes=max_bytes, expected_sha256=sha_cand)
                    if raw_cand is not None:
                        raw_bytes, sha = raw_cand, sha_cand
        return dict(
            chat_id=self.chat_id,
            message_id=message_id,
            ordinal=ordinal,
            author=str(origin.get("sender_id") or ""),
            version=1,
            file_key=fk,
            file_name=fname,
            resource_type=rtype,
            raw_bytes=raw_bytes,
            sha256=sha,
        )


def resolve_scope_display_label(
    chat_id: str | None,
    *,
    current_chat_id: str | None,
    current_chat_type: str | None,
    database: sqlite3.Connection | None = None,
    sources_by_chat: dict[str, dict[str, Any]] | None = None,
    current_owner_name: str = "",
) -> str:
    """Resolve a human-readable file-library / chat scope label without leaking raw oc_* IDs."""
    cid = str(chat_id or "").strip()
    src = (sources_by_chat or {}).get(cid) or {}
    is_private = src.get("kind") == "PRIVATE" or (cid == current_chat_id and current_chat_type == "p2p")
    if is_private:
        return f"{current_owner_name}的个人会话文件库" if current_owner_name else "当前个人会话文件库"
    chat_title = ""
    for k in ("observed_chat_name", "chat_name", "title", "display_name"):
        val = _RAW_ID_CLEAN_RE.sub("", str(src.get(k) or "")).strip(" -_/")
        if val:
            chat_title = val
            break
    if not chat_title and database is not None and cid:
        try:
            if isinstance(database, (str, Path)):
                ro_db = _open_ro_sqlite(Path(database))
                with closing(ro_db) if ro_db is not None else closing(sqlite3.connect(":memory:")):
                    row = (
                        ro_db.execute(
                            "SELECT observed_chat_name FROM chat_registration_catalog WHERE chat_id = ?",
                            (cid,),
                        ).fetchone()
                        if ro_db is not None
                        else None
                    )
            else:
                row = database.execute(
                    "SELECT observed_chat_name FROM chat_registration_catalog WHERE chat_id = ?",
                    (cid,),
                ).fetchone()
            if row and row[0]:
                cleaned = _RAW_ID_CLEAN_RE.sub("", str(row[0])).strip(" -_/")
                if cleaned:
                    chat_title = cleaned
        except sqlite3.Error:
            pass
    if not chat_title:
        fallback_lbl = _RAW_ID_CLEAN_RE.sub("", str(src.get("label") or "")).strip(" -_/")
        if fallback_lbl:
            chat_title = fallback_lbl
    if chat_title:
        return f"《{chat_title}》群共享文件库"
    return "当前群共享文件库" if cid == current_chat_id else "已授权群共享文件库"


def _fetch_cloud_chat_page(transport: Any, chat_id: str, page_token: str | None, authorize: Callable[[], None]) -> tuple[list[dict[str, Any]], str | None]:
    authorize()
    transport.prepare(timeout=3)
    if transport.session.trust_env is not False:
        raise PermissionError("CLOUD_HISTORY_NO_AMBIENT_PROXY_REQUIRED")
    params: dict[str, Any] = dict(
        container_id_type="chat",
        container_id=chat_id,
        sort_type="ByCreateTimeDesc",
        page_size=50,
    )
    if page_token:
        params["page_token"] = page_token
    reply = transport.session.get(
        LIST_URL,
        params=params,
        stream=True,
        allow_redirects=False,
        timeout=(2.5, 3.0),
        headers={"Authorization": "Bearer " + transport._token, "Accept-Encoding": "identity"},
    )
    try:
        if reply.status_code != 200:
            return [], None
        body = bytearray()
        while len(body) <= MAX_PAGE_BYTES:
            chunk = reply.raw.read(min(65536, MAX_PAGE_BYTES + 1 - len(body)))
            if not chunk:
                break
            body.extend(chunk)
        if len(body) > MAX_PAGE_BYTES:
            return [], None
    finally:
        reply.close()
    doc = _json(bytes(body))
    if not isinstance(doc, dict) or doc.get("code") != 0:
        return [], None
    data = doc.get("data") if isinstance(doc.get("data"), dict) else {}
    items = data.get("items") if isinstance(data.get("items"), list) else []
    next_tok = str(data.get("page_token") or "") if data.get("has_more") is True else ""
    return items, (next_tok or None)


def scan_feishu_cloud_attachments(
    *,
    transport: Any,
    cloud_index: CloudAttachmentDiscoveryIndex,
    authorized_targets: list[tuple[dict[str, Any], dict[str, Any]]],
    requester_member_id: str,
    tenant_key: str,
    authorize: Callable[[], None],
    name_resolver: Callable[[str], str] | None = None,
    shard_terms: tuple[str, ...] | list[str] = (),
    req_exts: tuple[str, ...] | list[str] = (),
    author_filter: str | None = None,
    limit: int = 16,
    max_pages_per_chat: int = 2,
    deadline_s: float = 6.0,
) -> list[dict[str, Any]]:
    """Bounded read-only Feishu im/v1/messages fallback for pre-capture historical attachments."""
    if transport is None or not authorized_targets:
        return []
    deadline = time.monotonic() + max(0.5, float(deadline_s))
    norm_exts = {str(e).strip().lstrip(".").casefold() for e in (req_exts or ()) if str(e).strip()}
    lowered_terms = [t.casefold() for t in (shard_terms or ()) if isinstance(t, str) and t.strip()]
    author_cf = str(author_filter or "").strip().casefold()
    results: list[dict[str, Any]] = []

    for target, source in authorized_targets[:8]:
        if time.monotonic() >= deadline or len(results) >= limit:
            break
        chat_id = str(target.get("chat_id") or "")
        if not _id(chat_id):
            continue
        is_p2p = target.get("kind") == "p2p"
        valid_from_ms = int(target.get("valid_from_ms") or 0)
        token: str | None = None
        for _ in range(max_pages_per_chat):
            if time.monotonic() >= deadline or len(results) >= limit:
                break
            try:
                items, token = _fetch_cloud_chat_page(transport, chat_id, token, authorize)
            except Exception:
                break
            struct_fallbacks: list[dict[str, Any]] = []
            for row in items:
                cands = _extract_cloud_row_candidates(
                    row,
                    chat_id=chat_id,
                    is_p2p=is_p2p,
                    requester_member_id=requester_member_id,
                    tenant_key=tenant_key,
                    valid_from_ms=valid_from_ms,
                    source_ref=str(source.get("source_ref") or "chat-current"),
                    name_resolver=name_resolver,
                )
                for cand in cands:
                    cloud_index.record(cand)
                    if _cloud_candidate_matches(cand, author_cf=author_cf, norm_exts=norm_exts, lowered_terms=lowered_terms):
                        results.append(cand)
                    if (author_cf or norm_exts) and lowered_terms and not results and _cloud_candidate_matches(
                        cand, author_cf=author_cf, norm_exts=norm_exts, lowered_terms=[]
                    ):
                        struct_fallbacks.append(cand)
            if not results and struct_fallbacks:
                results.extend(struct_fallbacks)
            if not token:
                break
    return results[:limit]


def _extract_cloud_row_candidates(
    row: Any,
    *,
    chat_id: str,
    is_p2p: bool,
    requester_member_id: str,
    tenant_key: str,
    valid_from_ms: int,
    source_ref: str,
    name_resolver: Callable[[str], str] | None,
) -> list[dict[str, Any]]:
    if not isinstance(row, dict) or row.get("deleted") is True or row.get("chat_id") != chat_id:
        return []
    mid = str(row.get("message_id") or "")
    kind = str(row.get("msg_type") or "")
    sender = row.get("sender") if isinstance(row.get("sender"), dict) else {}
    sender_id = str(sender.get("id") or "")
    sender_tenant = sender.get("tenant_key")
    if (
        not _id(mid)
        or sender.get("sender_type") != "user"
        or (sender_tenant is not None and sender_tenant != tenant_key)
        or (is_p2p and sender_id != requester_member_id)
        or kind not in ("file", "post", "image", "media", "audio")
    ):
        return []
    try:
        created_ms = _millis(row.get("create_time"))
        content = (row.get("body") or {}).get("content")
        _, resources = parse_authenticated_content(dict(message_type=kind, content=content))
    except Exception:
        return []
    if created_ms < valid_from_ms or not resources:
        return []
    author_name = str(name_resolver(sender_id) or "") if callable(name_resolver) else ""
    out: list[dict[str, Any]] = []
    for ordinal, res in enumerate(resources):
        fname = str(getattr(res, "file_name", "") or "")
        fk = str(getattr(res, "file_key", "") or "")
        rtype = str(getattr(res, "type", "file") or "file")
        if not fk:
            continue
        cand = dict(
            candidate_kind="ATTACHMENT_OCCURRENCE",
            occurrence_ref=f"attachment:{mid}:{ordinal}",
            resource_ordinal=ordinal,
            filename=fname,
            file_ext=Path(fname).suffix.lower().lstrip(".") if fname else "",
            file_key=fk,
            has_file_key=True,
            resource_type=rtype,
            message_ref=mid,
            version=1,
            source_ref=source_ref,
            chat_id=chat_id,
            thread_id=row.get("thread_id") or None,
            root_id=row.get("root_id") or None,
            author=sender_id,
            event_time_ms=created_ms,
            acquisition_state="CLOUD_DISCOVERED",
            body_injected=False,
        )
        if author_name:
            cand["author_name"] = author_name
        out.append(cand)
    return out


def _cloud_candidate_matches(
    cand: dict[str, Any],
    *,
    author_cf: str,
    norm_exts: set[str],
    lowered_terms: list[str],
) -> bool:
    if author_cf:
        a_id = str(cand.get("author") or "").casefold()
        a_nm = str(cand.get("author_name") or "").casefold()
        if author_cf != a_id and author_cf not in a_id and (not a_nm or author_cf not in a_nm):
            return False
    if norm_exts:
        fext = str(cand.get("file_ext") or "").casefold()
        rtype = str(cand.get("resource_type") or "").casefold()
        if fext not in norm_exts and rtype not in norm_exts:
            return False
    if not lowered_terms:
        return True
    hay = " ".join(str(cand.get(k) or "") for k in ("filename", "file_ext", "resource_type", "file_key", "author", "author_name")).casefold()
    return any(t in hay for t in lowered_terms)
