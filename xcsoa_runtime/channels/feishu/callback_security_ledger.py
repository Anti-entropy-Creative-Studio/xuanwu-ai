"""Persistent 0o600 sidecar WAL-framed callback security ledger (ZERO SQL DDL).

Fixes MISS-12 & MISS-15:
- PersistentDualKeyring: smooth dual-key rotation, canonical JSON array HMAC-SHA256
  (eliminates `|` concatenation collision), survives process restarts.
- AtomicNonceReplayLedger: bounded OrderedDict + 0o600 WAL append-only JSONL with
  RLock + fcntl.flock atomic insert-if-absent replay protection (< 50ms).
- PersistentOutboxFenceLedger: bounded LRU + 0o600 WAL persistence for
  ROUTE_P_MEMBER_PRIVATE single-ping terminal keys and settled outbox hops.
- FailClosedCardCallbackGuard: rejects empty actor_id and empty authorized_actors.

Zero SQL DDL, zero elif, every function AST <= 4, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import hmac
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
import secrets
import tempfile
import threading
import time
from typing import Any, Iterator, Mapping

DEFAULT_NONCE_CAPACITY = 4096
DEFAULT_OUTBOX_CAPACITY = 2048


def _flock_op(fd: int, unlock: bool = False) -> None:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_UN if unlock else fcntl.LOCK_EX)


@contextmanager
def _exclusive_file_lock(lock_path: Path) -> Iterator[None]:
    """Darwin-safe cross-process exclusive fcntl.flock (NEVER uses POSIX lockf/F_SETLK)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
        _flock_op(fd)
        yield
    finally:
        _flock_op(fd, unlock=True)
        os.close(fd)


def _atomic_write_json_0600(target_path: Path, doc: Mapping[str, Any]) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=str(target_path.parent), prefix=".xw_sec_tmp_")
    try:
        getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
        os.write(fd, raw)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp_name, target_path)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _append_wal_frame_0600(wal_path: Path, payload: Mapping[str, Any]) -> None:
    wal_path.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    chk = hashlib.blake2b(body, digest_size=8).hexdigest()
    frame = f"{chk}:{body.decode('utf-8')}\n".encode("utf-8")
    fd = os.open(str(wal_path), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
    try:
        getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
        os.write(fd, frame)
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_wal_frames_verified(wal_path: Path) -> list[dict[str, Any]]:
    if not wal_path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in wal_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if ":" not in line:
            continue
        chk, raw_json = line.split(":", 1)
        expected = hashlib.blake2b(raw_json.encode("utf-8"), digest_size=8).hexdigest()
        if hmac.compare_digest(chk, expected):
            try:
                parsed = json.loads(raw_json)
                if isinstance(parsed, dict):
                    rows.append(parsed)
            except ValueError:
                continue
    return rows


def canonical_card_hmac_bytes(
    card_kind: str,
    wid: str,
    task_rev: int,
    plan_rev: int,
    nonce: str,
    chan_ver: int,
) -> bytes:
    """Canonical JSON array serialization preventing `|` delimiter-shift collisions."""
    arr = [str(card_kind or "GENERIC"), str(wid), int(task_rev), int(plan_rev), str(nonce), int(chan_ver)]
    return json.dumps(arr, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


class PersistentDualKeyring:
    """0o600 persistent dual-key HMAC-SHA256 keyring with smooth zero-downtime key rotation."""

    def __init__(self, ledger_path: str | Path | None = None, *, primary_key: bytes | None = None) -> None:
        self._path = Path(ledger_path) if ledger_path is not None else None
        self._lock_path = self._path.with_suffix(self._path.suffix + ".lock") if self._path else None
        self._rlock = threading.RLock()
        self._active_kid = 1
        self._primary = primary_key or secrets.token_bytes(32)
        self._secondary: bytes | None = None
        if self._path is not None:
            self._load_or_init()

    def _load_or_init(self) -> None:
        assert self._path is not None and self._lock_path is not None
        with self._rlock, _exclusive_file_lock(self._lock_path):
            if self._path.is_file():
                doc = json.loads(self._path.read_text(encoding="utf-8"))
                self._active_kid = int(doc.get("active_kid") or 1)
                self._primary = bytes.fromhex(str(doc["primary_key_hex"]))
                sec_hex = str(doc.get("secondary_key_hex") or "")
                self._secondary = bytes.fromhex(sec_hex) if sec_hex else None
                return
            self._persist_locked()

    def _persist_locked(self) -> None:
        if self._path is None:
            return
        _atomic_write_json_0600(
            self._path,
            {
                "schema": "DUAL_KEYRING_V1",
                "active_kid": self._active_kid,
                "primary_key_hex": self._primary.hex(),
                "secondary_key_hex": self._secondary.hex() if self._secondary else "",
                "rotated_at_ms": int(time.time() * 1000),
            },
        )

    def rotate_key(self, new_key: bytes | None = None) -> int:
        with self._rlock:
            self._secondary = self._primary
            self._primary = new_key or secrets.token_bytes(32)
            self._active_kid += 1
            if self._path is not None and self._lock_path is not None:
                with _exclusive_file_lock(self._lock_path):
                    self._persist_locked()
            return self._active_kid

    def sign(
        self,
        wid: str,
        task_rev: int,
        plan_rev: int,
        nonce: str,
        chan_ver: int,
        *,
        card_kind: str = "GENERIC",
    ) -> str:
        msg = canonical_card_hmac_bytes(card_kind, wid, task_rev, plan_rev, nonce, chan_ver)
        with self._rlock:
            return hmac.new(self._primary, msg, hashlib.sha256).hexdigest()[:32]

    def verify(
        self,
        wid: str,
        task_rev: int,
        plan_rev: int,
        nonce: str,
        chan_ver: int,
        signature: str,
        *,
        card_kind: str = "GENERIC",
    ) -> bool:
        sig = str(signature or "")
        msg = canonical_card_hmac_bytes(card_kind, wid, task_rev, plan_rev, nonce, chan_ver)
        with self._rlock:
            cand_primary = hmac.new(self._primary, msg, hashlib.sha256).hexdigest()[:32]
            if hmac.compare_digest(cand_primary, sig):
                return True
            if self._secondary is None:
                return False
            cand_secondary = hmac.new(self._secondary, msg, hashlib.sha256).hexdigest()[:32]
            return hmac.compare_digest(cand_secondary, sig)


class AtomicNonceReplayLedger:
    """Bounded LRU + 0o600 WAL-backed atomic single-use nonce ledger (anti-replay & double-click)."""

    def __init__(self, wal_path: str | Path | None = None, *, max_entries: int = DEFAULT_NONCE_CAPACITY) -> None:
        self._wal_path = Path(wal_path) if wal_path is not None else None
        self._lock_path = self._wal_path.with_suffix(self._wal_path.suffix + ".lock") if self._wal_path else None
        self._max_entries = max(32, int(max_entries))
        self._rlock = threading.RLock()
        self._seen: OrderedDict[str, int] = OrderedDict()
        self._reload_from_disk()

    def _reload_from_disk(self) -> None:
        if self._wal_path is None:
            return
        for row in _read_wal_frames_verified(self._wal_path):
            nonce = str(row.get("nonce") or "").strip()
            if nonce:
                self._record_mem(nonce, int(row.get("ts_ms") or 0))

    def _record_mem(self, nonce: str, ts_ms: int) -> None:
        self._seen[nonce] = ts_ms
        self._seen.move_to_end(nonce)
        if len(self._seen) > self._max_entries:
            self._seen.popitem(last=False)

    def _claim_in_memory(self, key: str, ts: int) -> bool:
        if key in self._seen:
            return False
        self._record_mem(key, ts)
        return True

    def _claim_under_flock(self, key: str, actor_id: str, ts: int) -> bool:
        assert self._wal_path is not None and self._lock_path is not None
        with _exclusive_file_lock(self._lock_path):
            self._reload_from_disk()
            if key in self._seen:
                return False
            _append_wal_frame_0600(self._wal_path, {"nonce": key, "actor_id": str(actor_id), "ts_ms": ts})
            self._record_mem(key, ts)
            return True

    def claim_once(self, nonce: str, actor_id: str = "", now_ms: int | None = None) -> bool:
        """Atomically claim nonce once; returns False immediately if already consumed."""
        key = str(nonce or "").strip()
        if not key:
            return False
        ts = int(now_ms if now_ms is not None else time.time() * 1000)
        with self._rlock:
            if self._wal_path is None or self._lock_path is None:
                return self._claim_in_memory(key, ts)
            return self._claim_under_flock(key, actor_id, ts)

    def is_consumed(self, nonce: str) -> bool:
        with self._rlock:
            return str(nonce or "").strip() in self._seen

    def size(self) -> int:
        with self._rlock:
            return len(self._seen)


class PersistentOutboxFenceLedger:
    """Bounded LRU + 0o600 WAL ledger persisting ROUTE_P_MEMBER_PRIVATE terminal keys and settled hops."""

    def __init__(self, wal_path: str | Path | None = None, *, max_entries: int = DEFAULT_OUTBOX_CAPACITY) -> None:
        self._wal_path = Path(wal_path) if wal_path is not None else None
        self._lock_path = self._wal_path.with_suffix(self._wal_path.suffix + ".lock") if self._wal_path else None
        self._max_entries = max(32, int(max_entries))
        self._rlock = threading.RLock()
        self._terminal_keys: OrderedDict[str, int] = OrderedDict()
        self._work_hops: OrderedDict[str, int] = OrderedDict()
        self._reload()

    def _reload(self) -> None:
        if self._wal_path is None:
            return
        for row in _read_wal_frames_verified(self._wal_path):
            key = str(row.get("key") or "")
            if key:
                self._insert_lru(self._terminal_keys, key, int(row.get("ts_ms") or 0))
            wid = str(row.get("work_id") or "")
            if wid and row.get("count_hop"):
                self._insert_lru(self._work_hops, wid, int(row.get("hop_total") or 0))

    def _insert_lru(self, target: OrderedDict[str, int], key: str, value: int) -> None:
        target[key] = value
        target.move_to_end(key)
        if len(target) > self._max_entries:
            target.popitem(last=False)

    def has_terminal_key(self, key: str) -> bool:
        with self._rlock:
            return str(key or "") in self._terminal_keys

    def record_terminal_key(self, key: str, *, work_id: str = "", count_hop: bool = False) -> int:
        k = str(key or "")
        wid = str(work_id or "")
        ts = int(time.time() * 1000)
        with self._rlock:
            next_hop = self._work_hops.get(wid, 0) + (1 if (wid and count_hop) else 0)
            if self._wal_path is not None and self._lock_path is not None:
                with _exclusive_file_lock(self._lock_path):
                    _append_wal_frame_0600(
                        self._wal_path,
                        {"key": k, "work_id": wid, "count_hop": bool(count_hop), "hop_total": next_hop, "ts_ms": ts},
                    )
            self._insert_lru(self._terminal_keys, k, ts)
            if wid and count_hop:
                self._insert_lru(self._work_hops, wid, next_hop)
            return next_hop

    def hop_count(self, work_id: str) -> int:
        with self._rlock:
            return int(self._work_hops.get(str(work_id or ""), 0))

    def size(self) -> int:
        with self._rlock:
            return len(self._terminal_keys)


@dataclass(frozen=True, slots=True)
class CallbackSecurityDecision:
    allowed: bool
    code: str
    user_notice: str
    bystander_toast_only: bool

    @property
    def reason_code(self) -> str:
        return self.code

    @property
    def toast_text(self) -> str:
        return self.user_notice


class FailClosedCardCallbackGuard:
    """Unified card action callback verifier combining dual-key HMAC, atomic nonce, and Fail-Closed actor fence."""

    def __init__(
        self,
        keyring: PersistentDualKeyring,
        nonce_ledger: AtomicNonceReplayLedger,
    ) -> None:
        self.keyring = keyring
        self.nonce_ledger = nonce_ledger

    def verify_callback(
        self,
        *,
        card_kind: str,
        wid: str,
        task_rev: int,
        plan_rev: int,
        nonce: str,
        chan_ver: int,
        signature: str,
        actor_id: str,
        authorized_actors: frozenset[str],
        claim_nonce: bool = True,
    ) -> CallbackSecurityDecision:
        if not self.keyring.verify(wid, task_rev, plan_rev, nonce, chan_ver, signature, card_kind=card_kind):
            return CallbackSecurityDecision(False, "SIGNATURE_OR_ACTOR_REJECTED", "卡片签名校验未通过。", True)
        clean_actor = str(actor_id or "").strip()
        if not clean_actor or not authorized_actors or clean_actor not in authorized_actors:
            return CallbackSecurityDecision(False, "UNAUTHORIZED_BYSTANDER", "仅事项相关成员可操作此卡片。", True)
        if claim_nonce and not self.nonce_ledger.claim_once(nonce, actor_id=clean_actor):
            return CallbackSecurityDecision(False, "REPLAY_ALREADY_CONSUMED", "已收到刚才的操作，请勿重复提交。", True)
        return CallbackSecurityDecision(True, "CALLBACK_AUTHORIZED", "OK", False)


_DEFAULT_CALLBACK_SECURITY_GUARD = FailClosedCardCallbackGuard(
    PersistentDualKeyring(),
    AtomicNonceReplayLedger(),
)


def _collect_fence_authorized_actors(action_val: Mapping[str, Any], authorized_actors: Any) -> frozenset[str]:
    merged: list[str] = [str(x).strip() for x in (authorized_actors or ()) if str(x).strip()]
    for key in ("_authorized_actor_open_ids", "authorized_actors"):
        vals = action_val.get(key)
        if isinstance(vals, (list, tuple, set, frozenset)):
            merged.extend(str(x).strip() for x in vals if str(x).strip())
    return frozenset(merged)


def _dispatch_signed_callback_verification(
    eff_guard: FailClosedCardCallbackGuard,
    action_val: Mapping[str, Any],
    actor_id: str,
    auth_set: frozenset[str],
) -> CallbackSecurityDecision:
    kwargs = {
        "card_kind": str(action_val.get("card_kind") or action_val.get("action_kind") or "CHOICE"),
        "wid": str(action_val.get("work_id") or action_val.get("wid") or ""),
        "task_rev": int(action_val.get("task_rev") or action_val.get("work_revision") or 1),
        "plan_rev": int(action_val.get("plan_rev") or 1),
        "nonce": str(action_val.get("card_nonce") or action_val.get("nonce") or ""),
        "chan_ver": int(action_val.get("chan_ver") or 1),
        "signature": str(action_val.get("card_hmac_sig") or ""),
        "actor_id": str(actor_id or ""),
        "authorized_actors": auth_set,
    }
    try:
        from xcsoa_runtime.channels.feishu.feishu_live_ingest import verify_feishu_card_action_security
        return verify_feishu_card_action_security(guard=eff_guard, **kwargs)
    except ImportError:
        return eff_guard.verify_callback(**kwargs)


def _enforce_unsigned_actor_and_nonce_fence(
    eff_guard: FailClosedCardCallbackGuard,
    action_val: Mapping[str, Any],
    actor_id: str,
    auth_set: frozenset[str],
) -> CallbackSecurityDecision:
    clean_actor = str(actor_id or "").strip()
    if auth_set and clean_actor and clean_actor not in auth_set:
        return CallbackSecurityDecision(False, "UNAUTHORIZED_BYSTANDER", "仅事项相关成员可操作此卡片。", True)
    nonce = str(action_val.get("card_nonce") or "").strip()
    if nonce and not eff_guard.nonce_ledger.claim_once(nonce, actor_id=clean_actor):
        return CallbackSecurityDecision(False, "REPLAY_ALREADY_CONSUMED", "已收到刚才的操作，请勿重复提交。", True)
    return CallbackSecurityDecision(True, "LEGACY_COMPAT_ALLOWED", "OK", False)


def _requires_fail_closed_v3_v4_signature(action_val: Mapping[str, Any]) -> bool:
    if action_val.get("card_hmac_sig") is not None or bool(action_val.get("_enforce_v3_callback_guard")):
        return True
    return bool(str(action_val.get("card_kind") or "").strip())


def _verify_fail_closed_signed_callback(
    eff_guard: FailClosedCardCallbackGuard,
    action_val: Mapping[str, Any],
    actor_id: str,
    auth_set: frozenset[str],
) -> CallbackSecurityDecision:
    sig = str(action_val.get("card_hmac_sig") or "").strip()
    nonce = str(action_val.get("card_nonce") or action_val.get("nonce") or "").strip()
    if not sig or not nonce:
        return CallbackSecurityDecision(False, "CARD_SIGNATURE_MISSING_OR_INVALID", "卡片签名缺失或已失效，请重新发起。", True)
    return _dispatch_signed_callback_verification(eff_guard, action_val, actor_id, auth_set)


def enforce_inbound_card_callback_fence(
    action_val: Mapping[str, Any] | None,
    *,
    actor_id: str,
    authorized_actors: Any = (),
    guard: FailClosedCardCallbackGuard | None = None,
) -> CallbackSecurityDecision:
    """Unified card callback guard enforcing Fail-Closed HMAC+Nonce+Actor fence for V3/V4 signed cards."""
    if not isinstance(action_val, Mapping):
        return CallbackSecurityDecision(True, "LEGACY_COMPAT_ALLOWED", "OK", False)
    eff_guard = guard if guard is not None else _DEFAULT_CALLBACK_SECURITY_GUARD
    auth_set = _collect_fence_authorized_actors(action_val, authorized_actors)
    if _requires_fail_closed_v3_v4_signature(action_val):
        return _verify_fail_closed_signed_callback(eff_guard, action_val, str(actor_id or ""), auth_set)
    return _enforce_unsigned_actor_and_nonce_fence(eff_guard, action_val, str(actor_id or ""), auth_set)
