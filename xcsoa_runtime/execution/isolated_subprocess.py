"""Process-group isolated subprocess runner preventing orphan grandchild leaks.

Runs real child commands in a dedicated POSIX session (`start_new_session=True`)
and reaps the entire process group with SIGKILL + wait() on timeout or any
interrupting exception. If a test harness monkeypatches `subprocess.run` on the
caller's `subprocess` module, delegates cleanly to that patched callable.
"""
from __future__ import annotations

import os
import signal
import subprocess
import time
import types


def _is_real_stdlib_run(fn) -> bool:
    """Detect genuine stdlib subprocess.run without import-time identity capture."""
    return (
        isinstance(fn, types.FunctionType)
        and getattr(fn, "__module__", None) == "subprocess"
        and getattr(fn, "__qualname__", None) == "run"
    )


def _safe_proc_kill(proc: subprocess.Popen) -> None:
    try:
        proc.kill()
    except OSError:
        pass


def _safe_proc_wait(proc: subprocess.Popen, timeout: float) -> None:
    try:
        proc.wait(timeout=timeout)
    except Exception:
        _safe_proc_kill(proc)
        try:
            proc.wait(timeout=1.0)
        except Exception:
            pass


def _attach_nt_job_object(proc: subprocess.Popen):
    """Best-effort Windows Job Object binding with KILL_ON_JOB_CLOSE (returns handle or None)."""
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None

        class _BasicLimit(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class _IoCounters(ctypes.Structure):
            _fields_ = [(n, ctypes.c_uint64) for n in ("r", "w", "o", "rt", "wt", "ot")]

        class _ExtLimit(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _BasicLimit),
                ("IoInfo", _IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        info = _ExtLimit()
        info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok_set = kernel32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
        handle = getattr(proc, "_handle", None)
        ok_assign = bool(ok_set and handle and kernel32.AssignProcessToJobObject(job, int(handle)))
        if not ok_assign:
            kernel32.CloseHandle(job)
            return None
        return job
    except Exception:
        return None


def _close_nt_job_object(job_handle) -> None:
    if not job_handle:
        return
    try:
        import ctypes

        ctypes.windll.kernel32.CloseHandle(job_handle)
    except Exception:
        pass


_JOB_ATTACHERS = {"nt": _attach_nt_job_object}
_JOB_CLOSERS = {"nt": _close_nt_job_object}


def attach_windows_job_object(proc: subprocess.Popen):
    """Bind a child process to a kill-on-close Job Object on Windows; no-op on POSIX."""
    fn = _JOB_ATTACHERS.get(os.name)
    return fn(proc) if callable(fn) else None


def close_windows_job_object(job_handle) -> None:
    """Release a Windows Job Object handle (triggering KILL_ON_JOB_CLOSE on Windows)."""
    fn = _JOB_CLOSERS.get(os.name)
    if callable(fn) and job_handle:
        fn(job_handle)


def _posix_pg_kwargs(subprocess_mod) -> dict:
    del subprocess_mod
    return {"start_new_session": True, "close_fds": True}


def _nt_pg_kwargs(subprocess_mod) -> dict:
    flag = getattr(subprocess_mod, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    no_win = getattr(subprocess_mod, "CREATE_NO_WINDOW", 0x08000000)
    return {"creationflags": flag | no_win, "close_fds": True}


_PG_KWARGS_BUILDERS = {"nt": _nt_pg_kwargs}


def platform_process_group_kwargs(subprocess_mod=subprocess) -> dict:
    """Return cross-platform Popen isolation kwargs with close_fds=True."""
    builder = _PG_KWARGS_BUILDERS.get(os.name, _posix_pg_kwargs)
    return builder(subprocess_mod)


def _kill_posix_tree(pid: int, proc: subprocess.Popen, job_handle) -> None:
    del job_handle
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        _safe_proc_kill(proc)


def _kill_nt_tree(pid: int, proc: subprocess.Popen, job_handle) -> None:
    close_windows_job_object(job_handle)
    try:
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            timeout=3,
            check=False,
        )
    except Exception:
        _safe_proc_kill(proc)


_TREE_KILLERS = {"nt": _kill_nt_tree}


def terminate_process_tree(proc: subprocess.Popen, *, job_handle=None, wait_timeout: float = 3.0) -> None:
    """Kill the child's entire process tree (POSIX killpg / Windows Job Object + taskkill) and reap."""
    pid = getattr(proc, "pid", None)
    if isinstance(pid, int) and pid > 0:
        killer = _TREE_KILLERS.get(os.name, _kill_posix_tree)
        killer(pid, proc, job_handle)
    else:
        close_windows_job_object(job_handle)
        _safe_proc_kill(proc)
    _safe_proc_wait(proc, max(0.2, float(wait_timeout)))


def _terminate_process_group(proc: subprocess.Popen) -> None:
    """Kill the child's entire process group and reap the leader within 3s."""
    terminate_process_tree(proc, wait_timeout=3.0)


def run_isolated_subprocess(
    argv,
    *,
    subprocess_mod=subprocess,
    input=None,
    stdin=None,
    stdout=None,
    stderr=None,
    capture_output: bool = False,
    text: bool | None = None,
    encoding: str | None = None,
    errors: str | None = None,
    timeout: float | None = None,
    check: bool = False,
    cwd=None,
    env=None,
    pass_fds=(),
):
    """Execute one bounded command in its own process group with guaranteed PG kill."""
    run_fn = getattr(subprocess_mod, "run", None)
    if run_fn is not None and not _is_real_stdlib_run(run_fn):
        kwargs = {}
        if input is not None:
            kwargs["input"] = input
        if stdin is not None:
            kwargs["stdin"] = stdin
        if stdout is not None:
            kwargs["stdout"] = stdout
        if stderr is not None:
            kwargs["stderr"] = stderr
        if capture_output:
            kwargs["capture_output"] = True
        if text is not None:
            kwargs["text"] = text
        if encoding is not None:
            kwargs["encoding"] = encoding
        if errors is not None:
            kwargs["errors"] = errors
        if timeout is not None:
            kwargs["timeout"] = timeout
        if check:
            kwargs["check"] = True
        if cwd is not None:
            kwargs["cwd"] = cwd
        if env is not None:
            kwargs["env"] = env
        if pass_fds:
            kwargs["pass_fds"] = pass_fds
        return run_fn(argv, **kwargs)

    if capture_output:
        if stdout is not None or stderr is not None:
            raise ValueError("stdout and stderr arguments may not be used with capture_output.")
        stdout = subprocess.PIPE
        stderr = subprocess.PIPE
    if input is not None:
        if stdin is not None:
            raise ValueError("stdin and input arguments may not both be used.")
        stdin = subprocess.PIPE

    popen_cls = getattr(subprocess_mod, "Popen", subprocess.Popen)
    popen_kwargs = dict(
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
        cwd=cwd,
        env=env,
        text=text,
        encoding=encoding,
        errors=errors,
        **platform_process_group_kwargs(subprocess_mod),
    )
    if pass_fds:
        popen_kwargs["pass_fds"] = pass_fds

    with popen_cls(argv, **popen_kwargs) as proc:
        try:
            out, err = proc.communicate(input=input, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            _terminate_process_group(proc)
            try:
                drain_out, drain_err = proc.communicate(timeout=1)
            except Exception:
                drain_out, drain_err = exc.output, exc.stderr
            raise subprocess.TimeoutExpired(
                exc.cmd,
                exc.timeout,
                output=drain_out if drain_out is not None else exc.output,
                stderr=drain_err if drain_err is not None else exc.stderr,
            ) from None
        except BaseException:
            _terminate_process_group(proc)
            raise
        retcode = proc.poll()
        if retcode is None:
            retcode = proc.wait()
        if check and retcode:
            raise subprocess.CalledProcessError(retcode, argv, output=out, stderr=err)
        return subprocess.CompletedProcess(argv, retcode, out, err)
