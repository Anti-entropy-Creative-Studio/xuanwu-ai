"""Bundled llama-server (:11234) & personal runtime supervisor with process-group reaping.

Strictly zero elif chains, <= 4 branches per function, zero Emoji.
Never touches external resident ports :8000 or :1234.
On macOS/Linux spawns in its own process group (`start_new_session=True`) and reaps via `os.killpg`.
On Windows uses `CREATE_NEW_PROCESS_GROUP` and terminates cleanly on shutdown.
"""

from __future__ import annotations

import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from typing import Any

from xcsoa_runtime.model_provider.embedding_endpoint import (
    EXPECTED_EMBEDDING_DIM,
    EmbeddingEndpointConfig,
    check_embedding_health,
    resolve_embedding_config,
)

FORBIDDEN_MANAGED_PORTS: frozenset[int] = frozenset({8000, 1234})
_IS_WINDOWS = sys.platform.startswith("win")


def _build_llama_cmd(binary: Path, model_path: Path, cfg: EmbeddingEndpointConfig) -> list[str]:
    return [
        str(binary),
        "--embedding",
        "--pooling",
        "mean",
        "-m",
        str(model_path),
        "--host",
        cfg.host,
        "--port",
        str(cfg.port),
    ]


def _spawn_kwargs() -> dict[str, Any]:
    if _IS_WINDOWS:
        flag = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        return {"creationflags": flag | no_win}
    return {"start_new_session": True}


def _signal_posix(proc: subprocess.Popen[bytes], force: bool) -> None:
    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        os.killpg(os.getpgid(proc.pid), sig)
    except ProcessLookupError:
        return


def _signal_win(proc: subprocess.Popen[bytes], force: bool) -> None:
    action = proc.kill if force else proc.terminate
    action()


_SIGNAL_GROUP_TABLE = {
    False: _signal_posix,
    True: _signal_win,
}


def _reap_process_group(proc: subprocess.Popen[bytes], grace_s: float = 3.0) -> None:
    if proc.poll() is not None:
        return
    _SIGNAL_GROUP_TABLE[_IS_WINDOWS](proc, False)
    try:
        proc.wait(timeout=grace_s)
    except subprocess.TimeoutExpired:
        _SIGNAL_GROUP_TABLE[_IS_WINDOWS](proc, True)


class BundledRuntimeSupervisor:
    """Manage lifecycle of a dedicated local embedding server on loopback :11234."""

    def __init__(
        self,
        llama_binary: Path | str,
        model_gguf: Path | str,
        *,
        config: EmbeddingEndpointConfig | None = None,
        log_path: Path | str | None = None,
    ) -> None:
        self.llama_binary = Path(llama_binary)
        self.model_gguf = Path(model_gguf)
        self.config = config if config is not None else resolve_embedding_config(edition="personal_solo")
        self.log_path = Path(log_path) if log_path is not None else None
        self._proc: subprocess.Popen[bytes] | None = None
        self._log_fh: Any = None

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc is not None and self._proc.poll() is None else None

    def start(self, *, ready_timeout_s: float = 25.0) -> dict[str, Any]:
        if self.config.port in FORBIDDEN_MANAGED_PORTS:
            raise ValueError(f"FORBIDDEN_MANAGED_PORT:{self.config.port}")
        if not self.llama_binary.is_file() or not self.model_gguf.is_file():
            raise FileNotFoundError("BUNDLED_LLAMA_OR_MODEL_MISSING")
        cmd = _build_llama_cmd(self.llama_binary, self.model_gguf, self.config)
        stdout_target = self._open_log()
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=stdout_target,
            stderr=subprocess.STDOUT,
            **_spawn_kwargs(),
        )
        return self._wait_until_ready(ready_timeout_s)

    def _open_log(self) -> Any:
        if self.log_path is None:
            return subprocess.DEVNULL
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_fh = self.log_path.open("ab")
        return self._log_fh

    def _wait_until_ready(self, timeout_s: float) -> dict[str, Any]:
        deadline = time.monotonic() + max(1.0, timeout_s)
        last: dict[str, Any] = {"ok": False, "dim": 0, "expected_dim": EXPECTED_EMBEDDING_DIM}
        while time.monotonic() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                return {"ok": False, "error": f"LLAMA_EXITED_EARLY:{self._proc.returncode}"}
            last = check_embedding_health(config=self.config, timeout_s=2.0)
            if last.get("ok"):
                last["pid"] = self.pid
                return last
            time.sleep(0.35)
        return last

    def stop(self) -> None:
        if self._proc is not None:
            _reap_process_group(self._proc)
            self._proc = None
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except OSError:
                pass
            self._log_fh = None

    def __enter__(self) -> BundledRuntimeSupervisor:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        _ = (exc_type, exc, tb)
        self.stop()
