"""One temporary Python invocation. Registry/Source own authorization and Journal owns artifacts."""
import ctypes
import ctypes.util
import functools
import json
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class SandboxLimits:
    wall_seconds: float = 6.0
    cpu_seconds: int = 3
    memory_bytes: int = 256 << 20       # address space per process
    processes: int = 12
    disk_bytes: int = 8 << 20          # shared tmpfs for the entire invocation
    output_bytes: int = 256 << 10      # combined capture; terminate on overflow
    preview_bytes: int = 4096           # per stream, on Wire

    def __post_init__(self):
        for name, value in asdict(self).items():
            types = (int, float) if name == 'wall_seconds' else (int,)
            if type(value) not in types or not math.isfinite(value) or value <= 0:
                raise ValueError('SANDBOX_LIMIT_' + name.upper())


def _binary(name):
    path = shutil.which(name, path=os.defpath)
    if not path:
        raise OSError('required isolation component unavailable: ' + name)
    return path


def _safe_name(name):
    return (isinstance(name, str) and 0 < len(os.fsencode(name)) <= 240
            and name not in ('.', '..') and re.fullmatch(r'[\w. +()-]+', name) is not None)


# This query only runs on the administrator's selected interpreter and packages.
# The untrusted source is introduced after all mounts have been constructed.
_RUNTIME_INFO = """
import importlib.util, json, pathlib, sys, sysconfig
packages = {}
for name in sys.argv[1:]:
    spec = importlib.util.find_spec(name)
    if spec and spec.origin:
        p = pathlib.Path(spec.origin)
        packages[name] = str(p.parent if spec.submodule_search_locations else p)
print(json.dumps([sys.version.split()[0], sysconfig.get_path('stdlib'),
                  sysconfig.get_config_var('DESTSHARED'), packages]))
"""


@functools.lru_cache(maxsize=8)
def _runtime(python, packages):
    if sys.platform != 'linux':
        raise OSError('Linux namespace executor unavailable')
    interpreter = str(Path(python or _binary('python3')).resolve(strict=True))
    info = subprocess.check_output([interpreter, '-I', '-c', _RUNTIME_INFO, *packages],
                                   env={}, timeout=5)
    version, stdlib, dynload, installed = json.loads(info)
    mounts = {interpreter: interpreter}
    # Mount individual top-level standard library entries; never expose site-packages
    # directories (or arbitrary host /usr, /etc, /proc, a shell, or HOME).
    for entry in Path(stdlib).iterdir():
        if entry.name not in ('site-packages', 'dist-packages', '__pycache__'):
            mounts[str(entry)] = str(entry)
    libraries = [interpreter, *map(str, Path(dynload).glob('*.so'))]
    if Path(dynload).parent != Path(stdlib):
        mounts[dynload] = dynload
    for name, origin in installed.items():
        path = Path(origin)
        target = name if path.is_dir() else path.name
        mounts['/packages/' + target] = origin
        if path.is_dir():
            libraries.extend(map(str, path.rglob('*.so')))
    # Resolve shared object dependencies once per trusted runtime configuration.
    # ldd is never applied to user files.
    linked = subprocess.check_output([_binary('ldd'), *libraries], env={'LC_ALL': 'C'},
                                     timeout=10, stderr=subprocess.STDOUT).decode()
    for line in linked.splitlines():
        obj = re.search(r'(?:=>\s+|^\s*)(/\S+)\s+\(0x', line)
        if obj:
            mounts[obj[1]] = obj[1]
    return version, interpreter, mounts


@functools.lru_cache(maxsize=1)
def _socket_filter():
    # Deny socket creation in every family, including non-IP sockets and async IO.
    # libseccomp builds an architecture-checked filter for bubblewrap.
    name = ctypes.util.find_library('seccomp')
    if not name:
        raise OSError('libseccomp unavailable')
    lib = ctypes.CDLL(name)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    ctx = lib.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    if not ctx:
        raise OSError('seccomp initialization failed')
    try:
        for syscall in ('socket', 'socketpair', 'socketcall', 'io_uring_setup', 'ptrace',
                        'process_vm_readv', 'process_vm_writev', 'pidfd_getfd', 'keyctl',
                        'request_key', 'add_key', 'bpf', 'perf_event_open'):
            number = lib.seccomp_syscall_resolve_name(syscall.encode())
            if number >= 0 and lib.seccomp_rule_add(ctx, 0x00050001, number, 0) != 0:
                raise OSError('cannot apply seccomp rule: ' + syscall)
        with os.fdopen(os.memfd_create('python-sandbox-filter'), 'w+b') as out:
            if lib.seccomp_export_bpf(ctx, out.fileno()):
                raise OSError('cannot export seccomp filter')
            out.seek(0)
            return out.read()
    finally:
        lib.seccomp_release(ctx)


# The trusted in-namespace supervisor owns one write-only status fd. Popen
# closes it before running user code. Neither /proc nor another route to another
# process's descriptors is available. Raw wait status distinguishes e.g. SIGTERM
# from the ordinary exit code 143, including when the program spawns children.
_BOOTSTRAP = """
import json, os, resource, subprocess, sys, time
fd, cpu, mem, procs, disk = map(int, sys.argv[1:])
def limits():
    for kind, value in ((resource.RLIMIT_CPU, cpu), (resource.RLIMIT_AS, mem),
                        (resource.RLIMIT_NPROC, procs), (resource.RLIMIT_FSIZE, disk),
                        (resource.RLIMIT_NOFILE, 64), (resource.RLIMIT_CORE, 0)):
        resource.setrlimit(kind, (value, value))
def report(data):
    os.write(fd, (json.dumps(data) + '\\n').encode())
child = subprocess.Popen([sys.executable, '-B', '-u', '-S', '/work/source.py'],
                         close_fds=True, preexec_fn=limits)
report({'started_at': time.clock_gettime(time.CLOCK_REALTIME)})
rc = child.wait()
usage = resource.getrusage(resource.RUSAGE_CHILDREN)
report({'returncode': rc, 'reaped_cpu_seconds': usage.ru_utime + usage.ru_stime})
"""


def _worker(base, service_pid):
    """Trusted process in a private user, network and mount namespace."""
    if sys.platform != 'linux':
        raise OSError('Linux namespace sandbox worker unavailable on ' + sys.platform)
    # If the service exits outside the normal Stop path, terminate this mount
    # owner. bubblewrap's parent-death link then tears down its PID namespace.
    if ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0) != 0:
        raise OSError('cannot bind sandbox lifetime to service')
    if os.getppid() != service_pid:
        return
    base = Path(base)
    cfg = json.loads((base / 'config').read_text())
    limits = cfg['limits']
    work = base / 'work'
    # The outer supervisor keeps the private, quota-limited filesystem alive until
    # the PID namespace is gone. Only regular generated files can then leave it.
    subprocess.run([_binary('mount'), '-t', 'tmpfs', '-o',
                    'nodev,nosuid,noexec,nr_inodes=512,size=' + str(limits['disk_bytes']),
                    'tmpfs', str(work)], check=True)
    with (base / 'filter').open('rb') as policy, (base / 'status').open('xb') as status:
        args = [_binary('bwrap'), '--unshare-user', '--uid', '1000', '--gid', '1000',
                '--unshare-ipc', '--unshare-uts', '--unshare-pid', '--disable-userns',
                '--cap-drop', 'ALL', '--die-with-parent', '--seccomp', str(policy.fileno()),
                '--clearenv', '--setenv', 'LANG', 'C.UTF-8', '--setenv', 'HOME', '/work',
                '--setenv', 'PYTHONPATH', '/packages', '--setenv', 'OPENBLAS_NUM_THREADS', '1',
                '--setenv', 'MPLBACKEND', 'Agg', '--dev-bind', '/dev/null', '/dev/null',
                '--bind', str(work), '/work', '--symlink', 'work', '/tmp']
        for dest, src in cfg['mounts'].items():
            args.extend(['--ro-bind', src, dest])
        for src in (base / 'inputs').iterdir():
            args.extend(['--ro-bind', str(src), '/work/' + src.name])
        args += ['--remount-ro', '/', '--chdir', '/work', cfg['python'], '-IS', '-c',
                 _BOOTSTRAP, str(status.fileno()), *map(str, (limits['cpu_seconds'], limits['memory_bytes'],
                                        limits['processes'], limits['disk_bytes']))]
        subprocess.run(args, pass_fds=(policy.fileno(), status.fileno()))
    copied, count = 0, 0
    omitted = []
    for directory, dirs, files in os.walk(work, followlinks=False):
        dirs[:] = [d for d in dirs if _safe_name(d)]
        for name in files:
            src = Path(directory) / name
            rel = src.relative_to(work)
            # Bind targets inside /work are empty mount-point stubs after bwrap exits.
            if len(rel.parts) == 1 and (base / 'inputs' / name).exists():
                continue
            meta = src.lstat()
            if (not _safe_name(name) or not stat.S_ISREG(meta.st_mode)
                    or len(rel.parts) > 8 or len(os.fsencode(rel)) > 240
                    or count >= 16 or copied + meta.st_size > limits['disk_bytes']):
                omitted.append(str(rel)[:256].encode(errors='replace').decode())
                continue
            target = base / 'export' / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, target)
            copied += meta.st_size
            count += 1
    (base / 'result').write_text(json.dumps({'omitted': omitted[:16]}))


def _preview(raw, limit):
    if len(raw) <= limit:
        return raw.decode(errors='replace'), False
    half = limit // 2
    return (raw[:half].decode(errors='replace') + '\n…\n'
            + raw[-(limit - half):].decode(errors='replace')), True


def _kill_group_posix(pid):
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, AttributeError, OSError):
        pass


def _kill_group_windows(pid):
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
        pass


_SANDBOX_KILLERS = {"nt": _kill_group_windows}


def _kill_group(pid):
    killer = _SANDBOX_KILLERS.get(os.name, _kill_group_posix)
    killer(pid)


def _collect(process, stop_requested, limits):
    captured = {'stdout': bytearray(), 'stderr': bytearray()}
    seen = {'stdout': 0, 'stderr': 0}
    total, killed = 0, None
    deadline = time.monotonic() + limits.wall_seconds
    with selectors.DefaultSelector() as sel:
        for name in captured:
            sel.register(getattr(process, name), selectors.EVENT_READ, name)
        try:
            while sel.get_map() or process.poll() is None:
                if killed is None:
                    if stop_requested():
                        killed = 'STOPPED'
                    elif time.monotonic() >= deadline:
                        killed = 'TIMED_OUT'
                    if killed:
                        _kill_group(process.pid)
                for key, _ in sel.select(0.02):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    left = max(0, limits.output_bytes - total)
                    seen[key.data] += len(chunk)
                    captured[key.data].extend(chunk[:left])
                    total += len(chunk)
                    if len(chunk) > left and killed is None:
                        killed = 'OUTPUT_LIMIT'
                        _kill_group(process.pid)
        finally:
            if process.poll() is None:
                _kill_group(process.pid)
            process.wait()
    return killed, captured, seen


class PythonSandbox:
    def __init__(self, limits=None, *, python=None, packages=()):
        self.limits = limits or SandboxLimits()
        self.python = python
        self.packages = tuple(packages)
        if not all(isinstance(p, str) and p.isidentifier() for p in self.packages):
            raise ValueError('SANDBOX_RUNTIME_PACKAGE')

    def run(self, *, work_id, task_id, tool_call_id, source, inputs, input_refs,
            stop_requested, publish):
        raw = source.encode() if isinstance(source, str) else source
        if (not isinstance(raw, bytes) or not isinstance(inputs, dict) or len(inputs) > 32
                or any(not _safe_name(n) or n == 'source.py' or not isinstance(v, bytes)
                       for n, v in inputs.items())
                or len(raw) + sum(map(len, inputs.values())) > self.limits.disk_bytes):
            raise ValueError('SANDBOX_INPUT_BOUND')
        result = dict(version=1, work_id=work_id, task_id=task_id, tool_call_id=tool_call_id,
                      input_refs=list(input_refs), started_at=None, ended_at=None, elapsed_ms=0,
                      status='UNAVAILABLE', exit_code=None, signal=None, stdout='', stderr='',
                      traceback='', stdout_truncated=False, stderr_truncated=False,
                      log_refs={}, output_bytes_observed={}, output_bytes_retained={}, generated_files=[], source_artifact=None, python_version=None)
        start = time.monotonic()
        def finish():
            now = time.clock_gettime(time.CLOCK_REALTIME) if hasattr(time, 'CLOCK_REALTIME') else time.time()
            result.update(ended_at=now, elapsed_ms=round((time.monotonic()-start)*1000))
            return result
        if stop_requested():
            result['status'] = 'STOPPED'
            return finish()
        result['source_artifact'] = publish('source.py', raw)
        with tempfile.TemporaryDirectory(prefix='xuanwu-python-') as temp:
            base = Path(temp)
            for name in ('work', 'inputs', 'export'):
                (base / name).mkdir()
            for name, data in dict(inputs, **{'source.py': raw}).items():
                (base / 'inputs' / name).write_bytes(data)
            try:
                version, python, mounts = _runtime(self.python, self.packages)
                result['python_version'] = version
                (base / 'filter').write_bytes(_socket_filter())
                (base / 'config').write_text(json.dumps(dict(python=python, mounts=mounts,
                                                             limits=asdict(self.limits))))
                args = [_binary('unshare'), '--user', '--map-root-user', '--mount', '--net',
                        '--propagation', 'private', sys.executable, '-IS', __file__, str(base),
                        str(os.getpid())]
                if stop_requested():
                    result['status'] = 'STOPPED'
                    return finish()
                with subprocess.Popen(args, env={}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, start_new_session=True) as proc:
                    killed, streams, seen = _collect(proc, stop_requested, self.limits)
            except (OSError, subprocess.SubprocessError) as e:
                result['stderr'] = str(e)
                return finish()
            facts = {}
            status_file = base / 'status'
            if status_file.exists():
                for line in status_file.read_bytes().splitlines():
                    facts.update(json.loads(line))
            result['started_at'] = facts.get('started_at')
            meta = json.loads((base / 'result').read_text()) if (base / 'result').exists() else {}
            if killed:
                result.update(status=killed, signal=signal.SIGKILL.value)
            elif 'returncode' in facts:
                rc = facts['returncode']
                result.update(status='SUCCESS' if rc == 0 else 'FAILED',
                              reaped_cpu_seconds=facts['reaped_cpu_seconds'],
                              exit_code=rc if rc >= 0 else None, signal=-rc if rc < 0 else None)
                if not meta:
                    result.update(status='FAILED', reason='ARTIFACT_COLLECTION_FAILED')
            elif result['started_at']:
                result.update(status='FAILED', reason='SUPERVISOR_INTERRUPTED')
            result['output_bytes_observed'] = seen
            result['output_bytes_retained'] = {k: len(v) for k, v in streams.items()}
            for name, data in streams.items():
                result[name], truncated = _preview(data, self.limits.preview_bytes)
                result[name + '_truncated'] = truncated or seen[name] > len(data)
                if data and (result[name + '_truncated'] or len(data) > 1200):
                    result['log_refs'][name] = publish(name + '.log', bytes(data))
            err = result['stderr']
            if result['started_at']:
                idx = err.find('Traceback (most recent call last):')
                result['traceback'] = err[idx:] if idx >= 0 else (
                    err if 'SyntaxError:' in err else '')
            for file in sorted((base / 'export').rglob('*')) if meta else ():
                if file.is_file():
                    name = str(file.relative_to(base / 'export'))
                    result['generated_files'].append(dict(name=name, size=file.stat().st_size,
                                                         ref=publish('files/' + name, file.read_bytes())))
            if meta.get('omitted'):
                result['files_omitted'] = meta['omitted']
        return finish()


if __name__ == '__main__':
    _worker(sys.argv[1], int(sys.argv[2]))
