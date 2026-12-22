"""WP-44.0-1: Kernel process-group fault bulkhead, 3-clock watchdog, and 3-state circuit breaker.

Reuses `isolated_subprocess.py` rather than spawning a parallel runner under `tessera/`.
Guarantees:
- `close_fds=True` (zero inherited SQLite WAL or Feishu socket descriptors).
- Minimal environment allowlist (`BULKHEAD_ENV_ALLOWLIST`) blocking host secrets.
- Bounded non-blocking pipe readers preventing 64 KB OS pipe deadlocks and stdout floods.
- Three-clock watchdog (`connect_timeout_ms`, `idle_heartbeat_ms`, `hard_wall_timeout_ms`).
- Pre-kill hook invocation strictly BEFORE `terminate_process_tree`, plus bounded 3s reap.
- Bounded `BulkheadWorkerPool(max_workers=4)` keeping `studio-runtime_0` unblocked.
- Table-driven 3-state `PluginCircuitBreaker` (`CLOSED -> OPEN -> HALF_OPEN`, 0 `elif`).
"""
from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
import os
from pathlib import Path
import subprocess
import threading
import time
from typing import Any, Callable, Mapping, Sequence

from xcsoa_runtime.execution.isolated_subprocess import (
    attach_windows_job_object,
    close_windows_job_object,
    platform_process_group_kwargs,
    terminate_process_tree,
)

BULKHEAD_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "LANG",
    "LC_ALL",
    "HOME",
    "TMPDIR",
    "TEMP",
    "SYSTEMROOT",
    "PYTHONPATH",
)

_FORBIDDEN_ENV_TOKENS: tuple[str, ...] = (
    "SECRET",
    "SEAL_KEY",
    "HMAC",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PRIVATE_KEY",
    "API_KEY",
)

REASON_TO_FAULT_CODE: Mapping[str, str] = {
    "CONNECT_TIMEOUT": "BULKHEAD_CONNECT_TIMEOUT",
    "IDLE_HEARTBEAT_TIMEOUT": "BULKHEAD_IDLE_HEARTBEAT_TIMEOUT",
    "WALL_TIMEOUT": "BULKHEAD_WALL_TIMEOUT",
    "OUTPUT_QUOTA_EXCEEDED": "BULKHEAD_OUTPUT_OVER_256KB",
    "NONZERO_EXIT": "SUBPROCESS_NONZERO_EXIT",
    "CIRCUIT_OPEN": "BULKHEAD_CIRCUIT_OPEN",
    "CANCELLED": "BULKHEAD_CANCELLED",
    "SPAWN_FAILED": "SUBPROCESS_NONZERO_EXIT",
}

_CIRCUIT_TRANSITION_TABLE: Mapping[tuple[str, str], str] = {
    ("CLOSED", "SUCCESS"): "CLOSED",
    ("CLOSED", "FAILURE"): "CLOSED",
    ("CLOSED", "THRESHOLD_REACHED"): "OPEN",
    ("OPEN", "COOLDOWN_EXPIRED"): "HALF_OPEN",
    ("HALF_OPEN", "SUCCESS"): "CLOSED",
    ("HALF_OPEN", "FAILURE"): "OPEN",
    ("HALF_OPEN", "THRESHOLD_REACHED"): "OPEN",
}

_DEFAULT_CHUNK_READ_BYTES = 8192
_WATCHDOG_POLL_INTERVAL_S = 0.015


@dataclass(frozen=True)
class BulkheadBudgetSpec:
    """Three-clock watchdog and bounded pipe-capture ceilings for one isolated subprocess."""

    connect_timeout_ms: int = 3000
    idle_heartbeat_ms: int = 8000
    hard_wall_timeout_ms: int = 20000
    max_stdout_bytes: int = 262144
    max_stderr_bytes: int = 65536


@dataclass(frozen=True)
class BulkheadRunResult:
    """Structured outcome of one isolated subprocess invocation."""

    ok: bool
    returncode: int | None
    stdout_bytes: bytes
    stderr_bytes: bytes
    stdout_bytes_captured: int
    stderr_bytes_captured: int
    termination_reason: str
    fault_code: str
    step_wall_ms: float
    reap_latency_ms: float
    pid: int | None
    killed: bool
    receipt_id: str = ""
    receipt_ref: str = ""
    receipt: Mapping[str, Any] | None = None


def _is_forbidden_env_key(key: str) -> bool:
    upper = str(key or "").strip().upper()
    return (not upper) or any(tok in upper for tok in _FORBIDDEN_ENV_TOKENS)


def build_sanitized_bulkhead_env(
    approved_extra: Mapping[str, str] | None = None,
    *,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build a minimal child environment retaining only allowlisted and approved sandbox keys."""
    source = os.environ if base_env is None else base_env
    clean = {k: str(source[k]) for k in BULKHEAD_ENV_ALLOWLIST if k in source and source[k] is not None}
    extra = approved_extra or {}
    for k, v in extra.items():
        if not _is_forbidden_env_key(k) and v is not None:
            clean[str(k)] = str(v)
    return clean


@dataclass
class _CircuitEntry:
    state: str = "CLOSED"
    consecutive_failures: int = 0
    opened_at: float = 0.0


class PluginCircuitBreaker:
    """Per-plugin table-driven 3-state circuit breaker (`CLOSED -> OPEN -> HALF_OPEN`)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        cooldown_s: float = 60.0,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        self._threshold = max(1, int(failure_threshold))
        self._cooldown_s = max(0.01, float(cooldown_s))
        self._clock = clock_fn or time.monotonic
        self._lock = threading.Lock()
        self._entries: dict[str, _CircuitEntry] = {}

    def _entry(self, plugin_id: str) -> _CircuitEntry:
        pid = str(plugin_id or "default")
        ent = self._entries.get(pid)
        if ent is None:
            ent = _CircuitEntry()
            self._entries[pid] = ent
        return ent

    def state(self, plugin_id: str) -> str:
        with self._lock:
            return self._entry(plugin_id).state

    def allow_request(self, plugin_id: str) -> tuple[bool, str]:
        with self._lock:
            ent = self._entry(plugin_id)
            if ent.state == "OPEN" and (self._clock() - ent.opened_at) >= self._cooldown_s:
                ent.state = _CIRCUIT_TRANSITION_TABLE[(ent.state, "COOLDOWN_EXPIRED")]
            return ent.state != "OPEN", ent.state

    def record_success(self, plugin_id: str) -> str:
        with self._lock:
            ent = self._entry(plugin_id)
            ent.consecutive_failures = 0
            ent.state = _CIRCUIT_TRANSITION_TABLE.get((ent.state, "SUCCESS"), "CLOSED")
            return ent.state

    def record_failure(self, plugin_id: str) -> str:
        with self._lock:
            ent = self._entry(plugin_id)
            ent.consecutive_failures += 1
            ev = "THRESHOLD_REACHED" if ent.consecutive_failures >= self._threshold else "FAILURE"
            nxt = _CIRCUIT_TRANSITION_TABLE.get((ent.state, ev), ent.state)
            ent.state = nxt
            if nxt == "OPEN":
                ent.opened_at = self._clock()
            return nxt

    def reset(self, plugin_id: str | None = None) -> None:
        with self._lock:
            if plugin_id is None:
                self._entries.clear()
                return
            self._entries.pop(str(plugin_id), None)


class BulkheadWorkerPool:
    """Bounded worker pool (`max_workers=4`) plus live subprocess registry for clean relaunch."""

    def __init__(self, *, max_workers: int = 4) -> None:
        self.max_workers = max(1, int(max_workers))
        self.executor = ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="xuanwu-bulkhead")
        self._lock = threading.Lock()
        self._active: dict[int, tuple[subprocess.Popen, Any]] = {}

    def submit(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Future[Any]:
        return self.executor.submit(fn, *args, **kwargs)

    def track_process(self, proc: subprocess.Popen, job_handle: Any = None) -> None:
        pid = getattr(proc, "pid", None)
        if isinstance(pid, int) and pid > 0:
            with self._lock:
                self._active[pid] = (proc, job_handle)

    def untrack_process(self, proc: subprocess.Popen) -> None:
        pid = getattr(proc, "pid", None)
        if isinstance(pid, int) and pid > 0:
            with self._lock:
                self._active.pop(pid, None)

    def active_pids(self) -> list[int]:
        with self._lock:
            return sorted(self._active)

    def kill_all_active(self, *, wait_timeout: float = 3.0) -> int:
        with self._lock:
            snapshot = list(self._active.items())
            self._active.clear()
        for _, (proc, job_handle) in snapshot:
            terminate_process_tree(proc, job_handle=job_handle, wait_timeout=wait_timeout)
        return len(snapshot)


_DEFAULT_POOL_LOCK = threading.RLock()
_DEFAULT_POOL: BulkheadWorkerPool | None = None
_DEFAULT_BREAKER: PluginCircuitBreaker | None = None


def get_default_bulkhead_pool() -> BulkheadWorkerPool:
    global _DEFAULT_POOL
    with _DEFAULT_POOL_LOCK:
        if _DEFAULT_POOL is None:
            _DEFAULT_POOL = BulkheadWorkerPool(max_workers=4)
        return _DEFAULT_POOL


def get_default_circuit_breaker() -> PluginCircuitBreaker:
    global _DEFAULT_BREAKER
    with _DEFAULT_POOL_LOCK:
        if _DEFAULT_BREAKER is None:
            _DEFAULT_BREAKER = PluginCircuitBreaker(failure_threshold=3, cooldown_s=60.0)
        return _DEFAULT_BREAKER


@dataclass
class _PipeDrainState:
    max_stdout_bytes: int
    max_stderr_bytes: int
    start_mono: float
    stdout_buf: bytearray = field(default_factory=bytearray)
    stderr_buf: bytearray = field(default_factory=bytearray)
    stdout_seen: int = 0
    stderr_seen: int = 0
    got_first_stdout: bool = False
    last_activity_mono: float = 0.0
    stdout_overflowed: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)
    wake: threading.Event = field(default_factory=threading.Event)

    def __post_init__(self) -> None:
        self.last_activity_mono = self.start_mono


def _append_stdout_chunk(state: _PipeDrainState, chunk: bytes, now_mono: float) -> bool:
    with state.lock:
        state.got_first_stdout = True
        state.last_activity_mono = now_mono
        state.stdout_seen += len(chunk)
        rem = state.max_stdout_bytes - len(state.stdout_buf)
        if rem > 0:
            state.stdout_buf.extend(chunk[:rem])
        if state.stdout_seen > state.max_stdout_bytes:
            state.stdout_overflowed = True
            state.wake.set()
            return False
        return True


def _append_stderr_chunk(state: _PipeDrainState, chunk: bytes, now_mono: float) -> None:
    with state.lock:
        state.last_activity_mono = now_mono
        state.stderr_seen += len(chunk)
        state.stderr_buf.extend(chunk)
        excess = len(state.stderr_buf) - state.max_stderr_bytes
        if excess > 0:
            del state.stderr_buf[:excess]


_HANDLED_FAULT_RING: list[tuple[str, str]] = []


def _record_bulkhead_fault(site: str, exc: BaseException) -> None:
    _HANDLED_FAULT_RING.append((site, f"{type(exc).__name__}:{exc}"[:120]))
    if len(_HANDLED_FAULT_RING) > 64:
        del _HANDLED_FAULT_RING[:-64]


def _drain_stdout_loop(stream: Any, state: _PipeDrainState) -> None:
    try:
        while True:
            chunk = stream.read(_DEFAULT_CHUNK_READ_BYTES)
            if not chunk:
                break
            if not _append_stdout_chunk(state, chunk, time.monotonic()):
                break
    except (OSError, ValueError) as exc:
        _record_bulkhead_fault("drain_stdout", exc)
    finally:
        state.wake.set()


def _drain_stderr_loop(stream: Any, state: _PipeDrainState) -> None:
    try:
        while True:
            chunk = stream.read(_DEFAULT_CHUNK_READ_BYTES)
            if not chunk:
                break
            _append_stderr_chunk(state, chunk, time.monotonic())
    except (OSError, ValueError) as exc:
        _record_bulkhead_fault("drain_stderr", exc)


def _spool_bulkhead_emergency_fault(
    proc: subprocess.Popen[Any],
    journal_root: str | Path | None,
    exc: BaseException,
) -> None:
    root = Path(journal_root) if journal_root is not None else Path.cwd()
    spool_path = root / "locks" / "emergency_fault_spool.jsonl"
    detail = f"{type(exc).__name__}:{exc}"
    try:
        from xcsoa_runtime.execution.sharded_lineage_index import _append_emergency_spool

        _append_emergency_spool(spool_path, getattr(proc, "pid", None), detail)
    except ImportError:
        spool_path.parent.mkdir(parents=True, exist_ok=True)
        raw = (json.dumps({"pgid": getattr(proc, "pid", None), "receipt_error": detail}, ensure_ascii=False) + "\n").encode("utf-8")
        fd = os.open(str(spool_path), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
        try:
            os.write(fd, raw)
        finally:
            os.close(fd)


def _reap_process_group_unconditionally(
    proc: subprocess.Popen[Any],
    *,
    job_handle: Any = None,
    wait_timeout: float = 3.0,
) -> bool:
    """Unconditionally kill and reap child process group inside outer finally (AST <= 2)."""
    if proc.poll() is not None:
        close_windows_job_object(job_handle)
        return False
    terminate_process_tree(proc, job_handle=job_handle, wait_timeout=wait_timeout)
    return True


def _write_stdin_and_close(stream: Any, input_bytes: bytes | None) -> None:
    if stream is None:
        return
    try:
        if input_bytes:
            stream.write(input_bytes)
            stream.flush()
    except (OSError, ValueError, BrokenPipeError) as exc:
        _record_bulkhead_fault("write_stdin", exc)
    finally:
        try:
            stream.close()
        except (OSError, ValueError) as exc:
            _record_bulkhead_fault("close_stdin", exc)


def _evaluate_watchdog_reason(
    state: _PipeDrainState,
    budget: BulkheadBudgetSpec,
    now_mono: float,
    stop_event: threading.Event | None,
) -> str:
    if stop_event is not None and stop_event.is_set():
        return "CANCELLED"
    with state.lock:
        overflowed = state.stdout_overflowed
        got_first = state.got_first_stdout
        last_act = state.last_activity_mono
    if overflowed:
        return "OUTPUT_QUOTA_EXCEEDED"
    wall_ms = (now_mono - state.start_mono) * 1000.0
    if wall_ms >= float(budget.hard_wall_timeout_ms):
        return "WALL_TIMEOUT"
    if not got_first and wall_ms >= float(budget.connect_timeout_ms):
        return "CONNECT_TIMEOUT"
    idle_ms = (now_mono - last_act) * 1000.0
    return ("", "IDLE_HEARTBEAT_TIMEOUT")[bool(got_first and idle_ms >= float(budget.idle_heartbeat_ms))]


def _wait_for_exit_or_violation(
    proc: subprocess.Popen,
    state: _PipeDrainState,
    budget: BulkheadBudgetSpec,
    stop_event: threading.Event | None,
) -> str:
    while proc.poll() is None:
        reason = _evaluate_watchdog_reason(state, budget, time.monotonic(), stop_event)
        if reason:
            return reason
        state.wake.wait(timeout=_WATCHDOG_POLL_INTERVAL_S)
        state.wake.clear()
    return ("", "OUTPUT_QUOTA_EXCEEDED")[bool(state.stdout_overflowed)]


def _safe_close_streams(proc: subprocess.Popen) -> None:
    for stream in (proc.stdout, proc.stderr, proc.stdin):
        if stream is not None:
            try:
                stream.close()
            except (OSError, ValueError) as exc:
                _record_bulkhead_fault("close_stream", exc)


def _invoke_pre_kill_receipt(
    *,
    reason: str,
    fault_code: str,
    plugin_id: str,
    step_wall_ms: float,
    state: _PipeDrainState,
    pre_kill_hook: Callable[[dict[str, Any]], Any] | None,
    journal_root: str | Path | None,
    fault_context: Mapping[str, Any] | None,
) -> Mapping[str, Any] | None:
    with state.lock:
        out_cap = len(state.stdout_buf)
        err_raw = bytes(state.stderr_buf)
    snap = {
        "plugin_id": plugin_id,
        "termination_reason": reason,
        "fault_code": fault_code,
        "step_wall_ms": round(step_wall_ms, 3),
        "stdout_bytes_captured": out_cap,
        "raw_stderr": err_raw,
        **dict(fault_context or {}),
    }
    if callable(pre_kill_hook):
        return pre_kill_hook(snap)
    if journal_root is None:
        return None
    from xcsoa_runtime.workspace.fault_receipt_and_lineage import seal_pre_kill_fault_receipt

    return seal_pre_kill_fault_receipt(
        journal_root,
        message_id=str(snap.get("message_id") or ""),
        work_id=str(snap.get("work_id") or ""),
        work_revision=int(snap.get("work_revision") or 1),
        step_seq=int(snap.get("step_seq") or 0),
        tool_call_id=str(snap.get("tool_call_id") or ""),
        plugin_id=plugin_id,
        tool_name=str(snap.get("tool_name") or ""),
        fault_code=fault_code,
        turn_tokens_so_far=snap.get("turn_tokens_so_far"),
        step_wall_ms=step_wall_ms,
        stdout_bytes_captured=out_cap,
        raw_stderr=err_raw,
        tool_args_summary=str(snap.get("tool_args_summary") or ""),
        receipt_id=str(snap.get("receipt_id") or ""),
        host_handle_registry=snap.get("host_handle_registry"),
    )


def _invoke_post_reap_finalize(
    *,
    receipt: Mapping[str, Any] | None,
    exit_code: int | None,
    reap_latency_ms: float,
    post_reap_hook: Callable[[Mapping[str, Any], int | None, float], Any] | None,
    journal_root: str | Path | None,
) -> Mapping[str, Any] | None:
    if not isinstance(receipt, Mapping):
        return receipt
    if callable(post_reap_hook):
        return post_reap_hook(receipt, exit_code, reap_latency_ms)
    rid = str(receipt.get("receipt_id") or "")
    if journal_root is None or not rid:
        return receipt
    from xcsoa_runtime.workspace.fault_receipt_and_lineage import finalize_fault_receipt

    return finalize_fault_receipt(
        journal_root,
        rid,
        exit_code=exit_code,
        reap_latency_ms=round(reap_latency_ms, 3),
    )


def _build_circuit_open_result(plugin_id: str, elapsed_ms: float) -> BulkheadRunResult:
    del plugin_id
    return BulkheadRunResult(
        ok=False,
        returncode=None,
        stdout_bytes=b"",
        stderr_bytes=b"",
        stdout_bytes_captured=0,
        stderr_bytes_captured=0,
        termination_reason="CIRCUIT_OPEN",
        fault_code="BULKHEAD_CIRCUIT_OPEN",
        step_wall_ms=round(elapsed_ms, 3),
        reap_latency_ms=0.0,
        pid=None,
        killed=False,
    )


def _join_reader_threads(threads: tuple[threading.Thread, ...], timeout_s: float) -> None:
    for th in threads:
        th.join(timeout=timeout_s)


def _finalize_kill_and_receipt(
    *,
    proc: subprocess.Popen,
    job_handle: Any,
    reason: str,
    plugin_id: str,
    step_wall_ms: float,
    state: _PipeDrainState,
    pre_kill_hook: Callable[[dict[str, Any]], Any] | None,
    post_reap_hook: Callable[[Mapping[str, Any], int | None, float], Any] | None,
    journal_root: str | Path | None,
    fault_context: Mapping[str, Any] | None,
) -> tuple[bool, float, Mapping[str, Any] | None]:
    fault_code = REASON_TO_FAULT_CODE.get(reason, "SUBPROCESS_NONZERO_EXIT")
    receipt = _invoke_pre_kill_receipt(
        reason=reason,
        fault_code=fault_code,
        plugin_id=plugin_id,
        step_wall_ms=step_wall_ms,
        state=state,
        pre_kill_hook=pre_kill_hook,
        journal_root=journal_root,
        fault_context=fault_context,
    )
    reap_start = time.monotonic()
    terminate_process_tree(proc, job_handle=job_handle, wait_timeout=3.0)
    reap_ms = (time.monotonic() - reap_start) * 1000.0
    final_receipt = _invoke_post_reap_finalize(
        receipt=receipt,
        exit_code=proc.poll(),
        reap_latency_ms=reap_ms,
        post_reap_hook=post_reap_hook,
        journal_root=journal_root,
    )
    return True, reap_ms, final_receipt


def _update_breaker(breaker: PluginCircuitBreaker, plugin_id: str, ok: bool) -> None:
    if ok:
        breaker.record_success(plugin_id)
        return
    breaker.record_failure(plugin_id)


def _finalize_clean_exit(
    *,
    proc: subprocess.Popen,
    job_handle: Any,
    plugin_id: str,
    step_wall_ms: float,
    state: _PipeDrainState,
    pre_kill_hook: Callable[[dict[str, Any]], Any] | None,
    post_reap_hook: Callable[[Mapping[str, Any], int | None, float], Any] | None,
    journal_root: str | Path | None,
    fault_context: Mapping[str, Any] | None,
) -> tuple[str, Mapping[str, Any] | None]:
    close_windows_job_object(job_handle)
    rc = proc.poll()
    if rc == 0:
        return "", None
    receipt = _invoke_pre_kill_receipt(
        reason="NONZERO_EXIT",
        fault_code="SUBPROCESS_NONZERO_EXIT",
        plugin_id=plugin_id,
        step_wall_ms=step_wall_ms,
        state=state,
        pre_kill_hook=pre_kill_hook,
        journal_root=journal_root,
        fault_context=fault_context,
    )
    final_receipt = _invoke_post_reap_finalize(
        receipt=receipt,
        exit_code=rc,
        reap_latency_ms=0.0,
        post_reap_hook=post_reap_hook,
        journal_root=journal_root,
    )
    return "NONZERO_EXIT", final_receipt


def _start_pipe_readers(proc: subprocess.Popen, state: _PipeDrainState) -> tuple[threading.Thread, ...]:
    t_out = threading.Thread(target=_drain_stdout_loop, args=(proc.stdout, state), daemon=True, name="bulkhead-stdout")
    t_err = threading.Thread(target=_drain_stderr_loop, args=(proc.stderr, state), daemon=True, name="bulkhead-stderr")
    t_out.start()
    t_err.start()
    return t_out, t_err


def _assemble_run_result(
    *,
    proc: subprocess.Popen,
    state: _PipeDrainState,
    reason: str,
    killed: bool,
    step_wall_ms: float,
    reap_ms: float,
    receipt: Mapping[str, Any] | None,
) -> BulkheadRunResult:
    out_bytes = bytes(state.stdout_buf[: state.max_stdout_bytes])
    err_bytes = bytes(state.stderr_buf)
    rc = proc.poll()
    fault_code = REASON_TO_FAULT_CODE.get(reason, "") if reason else ""
    rec_map = receipt if isinstance(receipt, Mapping) else {}
    return BulkheadRunResult(
        ok=(not reason and rc == 0),
        returncode=rc,
        stdout_bytes=out_bytes,
        stderr_bytes=err_bytes,
        stdout_bytes_captured=len(out_bytes),
        stderr_bytes_captured=len(err_bytes),
        termination_reason=reason,
        fault_code=fault_code,
        step_wall_ms=round(step_wall_ms, 3),
        reap_latency_ms=round(reap_ms, 3),
        pid=getattr(proc, "pid", None),
        killed=killed,
        receipt_id=str(rec_map.get("receipt_id") or ""),
        receipt_ref=str(rec_map.get("artifact_ref") or ""),
        receipt=receipt if isinstance(receipt, Mapping) else None,
    )


class SubprocessBulkheadRunner:
    """Runs external plugin commands inside a process-group bulkhead with 3-clock watchdog."""

    def __init__(
        self,
        *,
        budget: BulkheadBudgetSpec | None = None,
        circuit_breaker: PluginCircuitBreaker | None = None,
        pool: BulkheadWorkerPool | None = None,
    ) -> None:
        self.budget = budget or BulkheadBudgetSpec()
        self.circuit_breaker = circuit_breaker or get_default_circuit_breaker()
        self.pool = pool or get_default_bulkhead_pool()

    def _run_sync(
        self,
        argv: Sequence[str],
        *,
        plugin_id: str,
        input_bytes: bytes | None,
        cwd: str | Path | None,
        approved_env: Mapping[str, str] | None,
        budget: BulkheadBudgetSpec,
        stop_event: threading.Event | None,
        pre_kill_hook: Callable[[dict[str, Any]], Any] | None,
        post_reap_hook: Callable[[Mapping[str, Any], int | None, float], Any] | None,
        fault_context: Mapping[str, Any] | None,
        journal_root: str | Path | None,
    ) -> BulkheadRunResult:
        start_mono = time.monotonic()
        child_env = build_sanitized_bulkhead_env(approved_env)
        proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd) if cwd is not None else None,
            env=child_env,
            **platform_process_group_kwargs(subprocess),
        )
        job_handle = attach_windows_job_object(proc)
        self.pool.track_process(proc, job_handle)
        state = _PipeDrainState(budget.max_stdout_bytes, budget.max_stderr_bytes, start_mono)
        readers = _start_pipe_readers(proc, state)
        threading.Thread(target=_write_stdin_and_close, args=(proc.stdin, input_bytes), daemon=True, name="bulkhead-stdin").start()
        try:
            reason = _wait_for_exit_or_violation(proc, state, budget, stop_event)
            step_wall_ms = (time.monotonic() - start_mono) * 1000.0
            if reason:
                killed, reap_ms, receipt = _finalize_kill_and_receipt(
                    proc=proc, job_handle=job_handle, reason=reason, plugin_id=plugin_id,
                    step_wall_ms=step_wall_ms, state=state, pre_kill_hook=pre_kill_hook,
                    post_reap_hook=post_reap_hook, journal_root=journal_root, fault_context=fault_context,
                )
            else:
                _join_reader_threads(readers, 1.0)
                killed, reap_ms = False, 0.0
                reason, receipt = _finalize_clean_exit(
                    proc=proc, job_handle=job_handle, plugin_id=plugin_id, step_wall_ms=step_wall_ms,
                    state=state, pre_kill_hook=pre_kill_hook, post_reap_hook=post_reap_hook,
                    journal_root=journal_root, fault_context=fault_context,
                )
            _safe_close_streams(proc)
            _join_reader_threads(readers, 0.5)
            result = _assemble_run_result(
                proc=proc, state=state, reason=reason, killed=killed,
                step_wall_ms=step_wall_ms, reap_ms=reap_ms, receipt=receipt,
            )
            _update_breaker(self.circuit_breaker, plugin_id, result.ok)
            return result
        except OSError as exc:
            _spool_bulkhead_emergency_fault(proc, journal_root, exc)
            raise
        finally:
            _reap_process_group_unconditionally(proc, job_handle=job_handle)
            _safe_close_streams(proc)
            self.pool.untrack_process(proc)

    def run_async(
        self,
        argv: Sequence[str],
        *,
        plugin_id: str = "external",
        input_bytes: bytes | None = None,
        cwd: str | Path | None = None,
        approved_env: Mapping[str, str] | None = None,
        budget: BulkheadBudgetSpec | None = None,
        stop_event: threading.Event | None = None,
        pre_kill_hook: Callable[[dict[str, Any]], Any] | None = None,
        post_reap_hook: Callable[[Mapping[str, Any], int | None, float], Any] | None = None,
        fault_context: Mapping[str, Any] | None = None,
        journal_root: str | Path | None = None,
    ) -> Future[BulkheadRunResult]:
        return self.pool.submit(
            self.run,
            argv,
            plugin_id=plugin_id,
            input_bytes=input_bytes,
            cwd=cwd,
            approved_env=approved_env,
            budget=budget,
            stop_event=stop_event,
            pre_kill_hook=pre_kill_hook,
            post_reap_hook=post_reap_hook,
            fault_context=fault_context,
            journal_root=journal_root,
            wait_via_execution_loop=False,
        )

    def run(
        self,
        argv: Sequence[str],
        *,
        plugin_id: str = "external",
        input_bytes: bytes | None = None,
        cwd: str | Path | None = None,
        approved_env: Mapping[str, str] | None = None,
        budget: BulkheadBudgetSpec | None = None,
        stop_event: threading.Event | None = None,
        pre_kill_hook: Callable[[dict[str, Any]], Any] | None = None,
        post_reap_hook: Callable[[Mapping[str, Any], int | None, float], Any] | None = None,
        fault_context: Mapping[str, Any] | None = None,
        journal_root: str | Path | None = None,
        wait_via_execution_loop: bool = False,
    ) -> BulkheadRunResult:
        t0 = time.monotonic()
        allowed, _ = self.circuit_breaker.allow_request(plugin_id)
        if not allowed:
            return _build_circuit_open_result(plugin_id, (time.monotonic() - t0) * 1000.0)
        eff_budget = budget or self.budget
        kwargs = dict(
            plugin_id=plugin_id, input_bytes=input_bytes, cwd=cwd, approved_env=approved_env,
            budget=eff_budget, stop_event=stop_event, pre_kill_hook=pre_kill_hook,
            post_reap_hook=post_reap_hook, fault_context=fault_context, journal_root=journal_root,
        )
        if wait_via_execution_loop:
            from xcsoa_runtime.tessera.execution_loop import wait_external_bulkhead

            return wait_external_bulkhead(lambda: self._run_sync(argv, **kwargs))
        return self._run_sync(argv, **kwargs)


_DEFAULT_RUNNER: SubprocessBulkheadRunner | None = None


def get_default_bulkhead_runner() -> SubprocessBulkheadRunner:
    global _DEFAULT_RUNNER
    with _DEFAULT_POOL_LOCK:
        if _DEFAULT_RUNNER is None:
            _DEFAULT_RUNNER = SubprocessBulkheadRunner()
        return _DEFAULT_RUNNER
