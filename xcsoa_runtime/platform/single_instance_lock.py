"""Process-level single-instance lock and Feishu App ID duplicate-connection guard.

Strictly zero elif chains, <= 4 branches per function, zero Emoji.
Maintains `instance.lock` plus `app_id_<sha256[:16]>.lock` inside the data root.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import time
from typing import Any

from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock, release_file_lock

FEISHU_SINGLE_DEVICE_NOTICE = (
    "同一个飞书 App ID 同一时刻仅允许一台设备保持长连接；"
    "若在两台设备同时开启，飞书官方 WebSocket 网关会对入站消息做随机负载均衡分流导致丢消息。"
)


class SingleInstanceLockError(RuntimeError):
    """Raised when another active instance already holds the same lock."""

    def __init__(self, code: str, lock_path: Path, holder: dict[str, Any] | None = None) -> None:
        self.code = code
        self.lock_path = lock_path
        self.holder = holder or {}
        super().__init__(f"{code}:{lock_path.name}")


def _read_holder_metadata(lock_path: Path) -> dict[str, Any]:
    if not lock_path.is_file():
        return {}
    try:
        raw = lock_path.read_text(encoding="utf-8", errors="replace").strip()
        obj = json.loads(raw) if raw else {}
        return obj if isinstance(obj, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_holder_metadata(fd: int, payload: dict[str, Any]) -> None:
    encoded = (json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    os.lseek(fd, 0, os.SEEK_SET)
    os.ftruncate(fd, 0)
    os.write(fd, encoded)
    os.fsync(fd)


def _open_and_lock_nonblocking(lock_path: Path, code: str, meta: dict[str, Any]) -> int:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        acquire_file_lock(fd, non_blocking=True)
    except BlockingIOError as exc:
        os.close(fd)
        raise SingleInstanceLockError(code, lock_path, _read_holder_metadata(lock_path)) from exc
    _write_holder_metadata(fd, meta)
    return fd


def _close_locked_fd(fd: int | None) -> None:
    if fd is None or fd < 0:
        return
    try:
        release_file_lock(fd)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


class SingleInstanceLock:
    """Cross-platform single-instance lock with optional Feishu App ID lock."""

    def __init__(self, locks_dir: Path | str, feishu_app_id: str = "") -> None:
        self.locks_dir = Path(locks_dir)
        self.feishu_app_id = feishu_app_id.strip()
        self._instance_fd: int | None = None
        self._app_id_fd: int | None = None

    def instance_lock_path(self) -> Path:
        return self.locks_dir / "instance.lock"

    def app_id_lock_path(self) -> Path | None:
        if not self.feishu_app_id:
            return None
        digest = hashlib.sha256(self.feishu_app_id.encode("utf-8")).hexdigest()[:16]
        return self.locks_dir / f"app_id_{digest}.lock"

    def acquire(self) -> dict[str, Any]:
        meta = {
            "pid": os.getpid(),
            "acquired_at_ms": int(time.time() * 1000),
            "app_id_sha256_prefix": hashlib.sha256(self.feishu_app_id.encode("utf-8")).hexdigest()[:12]
            if self.feishu_app_id
            else "",
        }
        self._instance_fd = _open_and_lock_nonblocking(
            self.instance_lock_path(), "INSTANCE_ALREADY_RUNNING", meta
        )
        app_path = self.app_id_lock_path()
        if app_path is not None:
            try:
                self._app_id_fd = _open_and_lock_nonblocking(
                    app_path, "FEISHU_APP_ID_ALREADY_LOCKED", meta
                )
            except SingleInstanceLockError:
                self.release()
                raise
        return {
            "ok": True,
            "pid": os.getpid(),
            "instance_lock": str(self.instance_lock_path()),
            "app_id_lock": str(app_path) if app_path is not None else "",
            "notice": FEISHU_SINGLE_DEVICE_NOTICE,
        }

    def release(self) -> None:
        _close_locked_fd(self._app_id_fd)
        _close_locked_fd(self._instance_fd)
        self._app_id_fd = None
        self._instance_fd = None

    def __enter__(self) -> SingleInstanceLock:
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        _ = (exc_type, exc, tb)
        self.release()
