"""64-shard 20-byte binary sidecar lineage index, os.pread O(1) pagination,
three-state TokenTelemetry, and unconditional process-group reaper.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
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
import signal
import struct
import threading
from types import MappingProxyType
from typing import Any, Callable, Iterator, Literal, Mapping

IDX_STRUCT = struct.Struct("<QQI")
IDX_ENTRY_BYTES = IDX_STRUCT.size
SHARD_COUNT = 64
UsageState = Literal["REPORTED", "ESTIMATED", "UNKNOWN_MISSING"]


@dataclass(frozen=True, slots=True)
class TokenTelemetry:
    prompt_tokens: int | None
    completion_tokens: int | None
    usage_state: UsageState


@dataclass(frozen=True, slots=True)
class LineagePageSlice:
    items: tuple[bytes, ...]
    next_cursor: int | None
    shard_id: int
    total_indexed: int


def _parse_optional_int(value: Any) -> int | None:
    valid = isinstance(value, int) and not isinstance(value, bool) and value >= 0
    return value if valid else None


def build_token_telemetry(
    prompt_raw: Any,
    completion_raw: Any,
    estimated: bool = False,
) -> TokenTelemetry:
    p_tok = _parse_optional_int(prompt_raw)
    c_tok = _parse_optional_int(completion_raw)
    present = p_tok is not None and c_tok is not None
    state_table: Mapping[tuple[bool, bool], UsageState] = MappingProxyType({
        (True, False): "REPORTED",
        (True, True): "ESTIMATED",
        (False, False): "UNKNOWN_MISSING",
        (False, True): "UNKNOWN_MISSING",
    })
    state = state_table[(present, estimated)]
    return TokenTelemetry(p_tok if present else None, c_tok if present else None, state)


def shard_id_for_key(routing_key: str) -> int:
    digest8 = hashlib.blake2b(routing_key.encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest8, "little") & (SHARD_COUNT - 1)


def frame_hash64(payload: bytes) -> int:
    digest8 = hashlib.blake2b(payload, digest_size=8).digest()
    return int.from_bytes(digest8, "little")


def _flock_op(fd: int, unlock: bool = False) -> None:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_UN if unlock else fcntl.LOCK_EX)


class ShardedLineageIndex:
    """Manages 64 append-only JSONL shards with 20-byte `<QQI` sidecar `.idx` files."""

    def __init__(self, root_dir: str | Path) -> None:
        self._root = Path(root_dir)
        self._root.mkdir(parents=True, exist_ok=True)
        self._shard_locks: tuple[threading.RLock, ...] = tuple(threading.RLock() for _ in range(SHARD_COUNT))

    def _paths(self, shard_id: int) -> tuple[Path, Path]:
        stem = f"shard_{shard_id & (SHARD_COUNT - 1):02x}"
        return self._root / f"{stem}.jsonl", self._root / f"{stem}.idx"

    @contextmanager
    def _locked_shard(self, shard_id: int) -> Iterator[None]:
        sid = shard_id & (SHARD_COUNT - 1)
        lock_path = self._root / f"shard_{sid:02x}.lock"
        with self._shard_locks[sid]:
            lfd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                getattr(os, "fchmod", lambda *_a: None)(lfd, 0o600)
                _flock_op(lfd)
                yield
            finally:
                _flock_op(lfd, unlock=True)
                os.close(lfd)

    def append_record(self, routing_key: str, record_bytes: bytes) -> tuple[int, int]:
        sid = shard_id_for_key(routing_key)
        data_path, idx_path = self._paths(sid)
        line = record_bytes.rstrip(b"\r\n") + b"\n"
        with self._locked_shard(sid):
            fd = os.open(data_path, os.O_CREAT | os.O_WRONLY, 0o600)
            try:
                getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
                offset = os.lseek(fd, 0, os.SEEK_END)
                os.write(fd, line)
            finally:
                os.close(fd)
            entry = IDX_STRUCT.pack(offset, frame_hash64(line), len(line))
            ifd = os.open(idx_path, os.O_CREAT | os.O_WRONLY, 0o600)
            try:
                getattr(os, "fchmod", lambda *_a: None)(ifd, 0o600)
                slot = os.lseek(ifd, 0, os.SEEK_END) // IDX_ENTRY_BYTES
                os.write(ifd, entry)
            finally:
                os.close(ifd)
            return sid, slot

    def rebuild_sidecar(self, shard_id: int) -> int:
        data_path, idx_path = self._paths(shard_id)
        if not data_path.is_file():
            return 0
        tmp_idx = idx_path.with_suffix(".idx.tmp")
        offset = 0
        count = 0
        with data_path.open("rb") as src, tmp_idx.open("wb") as dst:
            for line in src:
                dst.write(IDX_STRUCT.pack(offset, frame_hash64(line), len(line)))
                offset += len(line)
                count += 1
        os.replace(tmp_idx, idx_path)
        return count

    def _ensure_valid_idx(self, shard_id: int) -> tuple[Path, Path, int]:
        data_path, idx_path = self._paths(shard_id)
        if not data_path.is_file():
            return data_path, idx_path, 0
        idx_ok = idx_path.is_file() and (idx_path.stat().st_size % IDX_ENTRY_BYTES == 0)
        total = idx_path.stat().st_size // IDX_ENTRY_BYTES if idx_ok else self.rebuild_sidecar(shard_id)
        return data_path, idx_path, total

    def _read_and_verify_slice(
        self,
        data_path: Path,
        idx_path: Path,
        safe_cursor: int,
        end_slot: int,
    ) -> tuple[tuple[bytes, ...], bool]:
        span_bytes = (end_slot - safe_cursor) * IDX_ENTRY_BYTES
        ifd = os.open(idx_path, os.O_RDONLY)
        dfd = os.open(data_path, os.O_RDONLY)
        try:
            raw_idx = os.pread(ifd, span_bytes, safe_cursor * IDX_ENTRY_BYTES)
            items: list[bytes] = []
            for byte_off, expected_hash64, byte_len in IDX_STRUCT.iter_unpack(raw_idx):
                chunk = os.pread(dfd, byte_len, byte_off)
                if len(chunk) != byte_len or frame_hash64(chunk) != expected_hash64:
                    return (), False
                items.append(chunk)
            return tuple(items), True
        finally:
            os.close(dfd)
            os.close(ifd)

    def load_lineage_page(self, shard_id: int, cursor: int = 0, limit: int = 50) -> LineagePageSlice:
        sid = shard_id & (SHARD_COUNT - 1)
        safe_cursor = max(0, cursor)
        safe_limit = max(1, min(limit, 500))
        with self._locked_shard(sid):
            data_path, idx_path, total = self._ensure_valid_idx(sid)
            if total == 0 or safe_cursor >= total:
                return LineagePageSlice((), None, sid, total)
            end_slot = min(total, safe_cursor + safe_limit)
            items, intact = self._read_and_verify_slice(data_path, idx_path, safe_cursor, end_slot)
            if not intact:
                total = self.rebuild_sidecar(sid)
                end_slot = min(total, safe_cursor + safe_limit)
                items, _ = self._read_and_verify_slice(data_path, idx_path, safe_cursor, end_slot)
            next_cur = end_slot if end_slot < total else None
            return LineagePageSlice(items, next_cur, sid, total)

    def load_thread_page(self, thread_id: str, cursor: int = 0, limit: int = 50) -> LineagePageSlice:
        return self.load_lineage_page(shard_id_for_key(thread_id), cursor=cursor, limit=limit)


def reap_process_group_unconditionally(
    pgid: int | None,
    receipt_writer: Callable[[], None],
    emergency_spool_path: str | Path,
    sig: int = signal.SIGTERM,
) -> dict[str, Any]:
    """Execute receipt_writer while guaranteeing os.killpg + waitpid in outer finally."""
    receipt_error: str | None = None
    reaped = False
    try:
        receipt_writer()
    except OSError as exc:
        receipt_error = f"{type(exc).__name__}:{exc}"
        _append_emergency_spool(Path(emergency_spool_path), pgid, receipt_error)
    finally:
        reaped = _terminate_pgid_safely(pgid, sig)
    return {"pgid": pgid, "reaped": reaped, "receipt_error": receipt_error}


def _terminate_pgid_safely(pgid: int | None, sig: int) -> bool:
    if pgid is None or pgid <= 1:
        return False
    killed = False
    try:
        os.killpg(pgid, sig)
        killed = True
    except ProcessLookupError:
        killed = False
    try:
        os.waitpid(-pgid, os.WNOHANG)
    except ChildProcessError:
        pass
    return killed


def _append_emergency_spool(spool_path: Path, pgid: int | None, error_text: str) -> None:
    try:
        spool_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"pgid": pgid, "receipt_error": error_text}, ensure_ascii=False) + "\n"
        fd = os.open(spool_path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o644)
        try:
            os.write(fd, payload.encode("utf-8"))
        finally:
            os.close(fd)
    except OSError:
        pass
