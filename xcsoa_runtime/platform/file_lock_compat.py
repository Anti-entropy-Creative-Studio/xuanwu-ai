"""Cross-platform advisory file locking (POSIX fcntl.flock / Windows msvcrt.locking).

Strictly zero elif chains, <= 4 branches per function, zero Emoji.
Replaces bare `import fcntl` across runtime modules so Windows imports never fail.
"""

from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import sys
from typing import Any, Callable, Iterator

_IS_WINDOWS = sys.platform.startswith("win")
_LOCK_BYTES = 1

try:
    import fcntl as _POSIX_FCNTL  # type: ignore[import-not-found]
except ImportError:
    _POSIX_FCNTL = None

try:
    import msvcrt as _WIN_MSVCRT  # type: ignore[import-not-found]
except ImportError:
    _WIN_MSVCRT = None


def _posix_acquire(fd: int, non_blocking: bool, shared: bool) -> None:
    if _POSIX_FCNTL is None:
        return
    base = _POSIX_FCNTL.LOCK_SH if shared else _POSIX_FCNTL.LOCK_EX
    flags = base | (_POSIX_FCNTL.LOCK_NB if non_blocking else 0)
    _POSIX_FCNTL.flock(fd, flags)


def _posix_release(fd: int) -> None:
    if _POSIX_FCNTL is None:
        return
    _POSIX_FCNTL.flock(fd, _POSIX_FCNTL.LOCK_UN)


def _win_acquire(fd: int, non_blocking: bool, shared: bool) -> None:
    _ = shared
    if _WIN_MSVCRT is None:
        return
    mode = _WIN_MSVCRT.LK_NBLCK if non_blocking else _WIN_MSVCRT.LK_LOCK
    os.lseek(fd, 0, os.SEEK_SET)
    try:
        _WIN_MSVCRT.locking(fd, mode, _LOCK_BYTES)
    except OSError as exc:
        raise BlockingIOError(str(exc)) from exc


def _win_release(fd: int) -> None:
    if _WIN_MSVCRT is None:
        return
    os.lseek(fd, 0, os.SEEK_SET)
    _WIN_MSVCRT.locking(fd, _WIN_MSVCRT.LK_UNLCK, _LOCK_BYTES)


_ACQUIRE_TABLE: dict[bool, Callable[[int, bool, bool], None]] = {
    False: _posix_acquire,
    True: _win_acquire,
}

_RELEASE_TABLE: dict[bool, Callable[[int], None]] = {
    False: _posix_release,
    True: _win_release,
}


def _to_fd(target: int | Any) -> int:
    return int(target.fileno()) if hasattr(target, "fileno") else int(target)


def acquire_file_lock(fd: int | Any, *, non_blocking: bool = False, shared: bool = False) -> None:
    """Acquire an OS-level advisory lock on an open file descriptor or file object."""
    _ACQUIRE_TABLE[_IS_WINDOWS](_to_fd(fd), non_blocking, shared)


def release_file_lock(fd: int | Any) -> None:
    """Release an OS-level advisory lock on an open file descriptor or file object."""
    _RELEASE_TABLE[_IS_WINDOWS](_to_fd(fd))


def get_fd_flags_compat(fd: int) -> int:
    """Check whether a descriptor slot is open (POSIX F_GETFD / cross-platform os.fstat)."""
    if _POSIX_FCNTL is not None:
        return int(_POSIX_FCNTL.fcntl(fd, _POSIX_FCNTL.F_GETFD))
    os.fstat(fd)
    return 0


@contextmanager
def exclusive_file_lock(
    lock_path: Path | str,
    *,
    non_blocking: bool = False,
    shared: bool = False,
) -> Iterator[Path]:
    """Open or create `lock_path`, acquire OS file lock, and release cleanly on exit."""
    target = Path(lock_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(target), flags, 0o600)
    try:
        acquire_file_lock(fd, non_blocking=non_blocking, shared=shared)
        try:
            yield target
        finally:
            release_file_lock(fd)
    finally:
        os.close(fd)
