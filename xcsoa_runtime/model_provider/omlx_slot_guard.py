"""Cross-process `:8000` oMLX single-slot exclusive guard and mid-turn lease recovery helpers.

Provides:
- `CrossProcessOmlxSlotLock`: combines an in-process `threading.RLock` with kernel `fcntl.flock`
  over a `0o600` `O_NOFOLLOW` lock file (`/private/tmp/xuanwu_omlx_8000_slot.lock`), falling back
  cleanly to the in-process `RLock` when an offline test sandbox restricts filesystem access.
- `refresh_ready_lease_with_bounded_rewarm`: symmetric mid-turn lease refresh that performs at most
  one single-slot re-warm under the exclusive slot guard on recoverable slot-eviction errors
  (`MODEL_NOT_LOADED`, `OMLX_HTTP_507`, `OMLX_HTTP_409`, `MODEL_LOAD_UNCERTAIN`).
- `run_f0_prescore_under_slot_guard`: enforces `select_f0_prescore_role` deferral (TRAP-08) and
  holds the single-slot exclusive guard across the background F0 HTTP inference window.
"""
from __future__ import annotations

from contextlib import contextmanager
from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock, release_file_lock
import os
from pathlib import Path
import threading
import time
from typing import Any, Callable, Iterator, Mapping

RECOVERABLE_MID_TURN_SLOT_CODES: frozenset[str] = frozenset(
    {
        "MODEL_NOT_LOADED",
        "OMLX_HTTP_507",
        "OMLX_HTTP_409",
        "MODEL_LOAD_UNCERTAIN",
    }
)


class CrossProcessOmlxSlotLock:
    """Re-entrant in-process + cross-process `fcntl.flock` exclusive single-slot guard."""

    def __init__(
        self,
        lock_path: Path = Path("/private/tmp/xuanwu_omlx_8000_slot.lock"),
    ) -> None:
        fallback_dir = Path("/tmp") if not Path("/private/tmp").exists() else Path("/private/tmp")
        self.lock_path = fallback_dir / Path(lock_path).name if not lock_path.parent.exists() else Path(lock_path)
        self._thread_lock = threading.RLock()
        self._local = threading.local()

    @contextmanager
    def acquire(
        self,
        *,
        timeout_s: float = 90.0,
        poll_interval_s: float = 0.05,
        stop_event: threading.Event | None = None,
    ) -> Iterator[None]:
        deadline = time.monotonic() + max(float(timeout_s), 0.1)
        thread_acquired = False
        while not thread_acquired:
            if stop_event is not None and stop_event.is_set():
                raise RuntimeError("MODEL_CANCELLED")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("OMLX_8000_SINGLE_SLOT_FLOCK_TIMEOUT")
            thread_acquired = self._thread_lock.acquire(
                blocking=True,
                timeout=min(poll_interval_s, max(0.005, remaining)),
            )
        try:
            depth = getattr(self._local, "depth", 0)
            if depth > 0:
                self._local.depth = depth + 1
                try:
                    yield
                finally:
                    self._local.depth = depth
                return

            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = -1
            try:
                fd = os.open(str(self.lock_path), flags, 0o600)
            except (PermissionError, OSError):
                # Offline sandbox may disallow creating lockfiles outside workspace temp root;
                # fall back cleanly to the already-held in-process RLock.
                self._local.depth = 1
                try:
                    yield
                finally:
                    self._local.depth = 0
                return

            locked = False
            try:
                while True:
                    if stop_event is not None and stop_event.is_set():
                        raise RuntimeError("MODEL_CANCELLED")
                    try:
                        acquire_file_lock(fd, non_blocking=True)
                        locked = True
                        break
                    except BlockingIOError:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise TimeoutError("OMLX_8000_SINGLE_SLOT_FLOCK_TIMEOUT") from None
                        time.sleep(min(poll_interval_s, max(0.005, remaining)))
                self._local.depth = 1
                yield
            finally:
                self._local.depth = 0
                if locked:
                    try:
                        release_file_lock(fd)
                    except OSError:
                        pass
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
        finally:
            self._thread_lock.release()


GLOBAL_OMLX_8000_SLOT_LOCK = CrossProcessOmlxSlotLock()


def is_recoverable_slot_error(exc: BaseException) -> bool:
    code = str(exc).strip()
    return any(tok in code for tok in RECOVERABLE_MID_TURN_SLOT_CODES)


def refresh_ready_lease_with_bounded_rewarm(
    *,
    require_ready_fn: Callable[[], Any],
    rewarm_slot_fn: Callable[[], Any],
    slot_lock: CrossProcessOmlxSlotLock = GLOBAL_OMLX_8000_SLOT_LOCK,
    max_rewarm_attempts: int = 1,
    use_slot_lock: bool = True,
) -> dict[str, Any]:
    """Perform mid-turn ready-lease refresh with at most `max_rewarm_attempts` bounded re-warm."""
    from contextlib import nullcontext

    attempts = 0
    while True:
        try:
            with (slot_lock.acquire() if use_slot_lock else nullcontext()):
                lease = require_ready_fn()
                return {
                    "ok": True,
                    "lease": lease,
                    "rewarmed": attempts > 0,
                    "rewarm_attempts": attempts,
                }
        except (ValueError, RuntimeError) as exc:
            if not is_recoverable_slot_error(exc) or attempts >= max_rewarm_attempts:
                raise
            attempts += 1
            with (slot_lock.acquire() if use_slot_lock else nullcontext()):
                rewarm_slot_fn()


def run_f0_prescore_under_slot_guard(
    *,
    select_role_fn: Callable[..., Mapping[str, Any]],
    message_count: int,
    cross_topic: bool,
    multi_version_files: bool,
    deep_resident: bool,
    foreground_quiet_seconds: float,
    in_night_window: bool,
    configured_role: str,
    execute_http_fn: Callable[[Mapping[str, Any]], Any],
    slot_lock: CrossProcessOmlxSlotLock = GLOBAL_OMLX_8000_SLOT_LOCK,
    use_slot_lock: bool = True,
) -> dict[str, Any]:
    """Enforce TRAP-08 F0 routing deferral and serialize `:8000` F0 HTTP calls under the slot lock."""
    decision = dict(
        select_role_fn(
            message_count,
            cross_topic=cross_topic,
            multi_version_files=multi_version_files,
            deep_resident=deep_resident,
            foreground_quiet_seconds=foreground_quiet_seconds,
            in_night_window=in_night_window,
        )
    )
    if decision.get("deferred") is True:
        return {
            "status": "DEFERRED_BY_TRAP08",
            "routing_decision": decision,
            "http_executed": False,
        }
    target_role = str(decision.get("role") or "FAST")
    if target_role == "DEEP" and configured_role == "FAST" and not deep_resident:
        return {
            "status": "DEFERRED_AWAITING_DEEP_WINDOW",
            "routing_decision": decision,
            "http_executed": False,
        }
    if use_slot_lock:
        with slot_lock.acquire():
            payload = execute_http_fn(decision)
    else:
        payload = execute_http_fn(decision)
    return {
        "status": "EXECUTED",
        "routing_decision": decision,
        "http_executed": True,
        "result": payload,
    }


def _is_foreground_router_busy(router: Any) -> bool:
    if router is None:
        return False
    fg_depth = int(getattr(router, "foreground_queue_depth", 0) or getattr(router, "_active_foreground_count", 0) or 0)
    return fg_depth > 0 or bool(getattr(router, "foreground_busy", False))


def run_overnight_deep_under_slot_guard(
    *,
    router: Any,
    invoke_fn: Callable[[], str],
    acquire_timeout_s: float = 15.0,
) -> str:
    """Execute 02:00 `DEEP` summarization strictly under `:8000` single-slot flock, yielding immediately to foreground."""
    if _is_foreground_router_busy(router):
        return ""
    try:
        with GLOBAL_OMLX_8000_SLOT_LOCK.acquire(timeout_s=acquire_timeout_s):
            return "" if _is_foreground_router_busy(router) else str(invoke_fn() or "")
    except (TimeoutError, RuntimeError, OSError):
        return ""
