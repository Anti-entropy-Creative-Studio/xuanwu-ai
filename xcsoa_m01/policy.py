"""M01-only audit policy, independent of M00. Defense in depth, not OS sandbox."""
import contextlib
import os
from pathlib import Path
from urllib.parse import urlsplit, unquote

_EVENT_PATH = None
_SEALED = set()

@contextlib.contextmanager
def fd_path(path):
    # Trusted descriptor I/O supplies audit context; not a runtime/model API.
    global _EVENT_PATH
    previous = _EVENT_PATH
    _EVENT_PATH = str(path)
    try: yield
    finally: _EVENT_PATH = previous


def mark_sealed(path):
    _SEALED.add(str(Path(path)))


def under(path, root):
    return path == root or root in path.parents


def install(run_root, implementation_root, pinned_files):
    import sys
    run = Path(run_root).resolve()
    impl = Path(implementation_root).resolve()
    stdlib = Path(os.__file__).resolve().parent
    pins = {str(Path(x).resolve()) for x in pinned_files}
    denials = []
    def deny(code):
        denials.append(code)
        raise PermissionError(code)
    def locate(value):
        if isinstance(value, int): deny("UNSCOPED_FD_EVENT")
        p = Path(os.fsdecode(value))
        if not p.is_absolute():
            if _EVENT_PATH is None: deny("UNSCOPED_RELATIVE_IO")
            p = Path(_EVENT_PATH)
        return p.resolve()
    def readable(p):
        return under(p,impl) or under(p,stdlib) or str(p) in pins
    def writable(p):
        if not under(p,run): deny("OUTSIDE_M01_WRITE_ROOT")
        if any(under(p,Path(x)) for x in _SEALED): deny("SEALED_BUNDLE_WRITE")
    def hook(event,args):
        if event == "open":
            value,mode,flags=args
            p=locate(value)
            write = flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND)
            if write: writable(p)
            elif not readable(p):
                ancestors = set(run.parents) | set(impl.parents) | set(stdlib.parents)
                if not (flags & os.O_DIRECTORY and p in ancestors): deny("UNBOUND_READ")
        elif event == "sqlite3.connect":
            name=os.fsdecode(args[0])
            if name == ":memory:": return
            if str(name).startswith("file:"):
                uri=urlsplit(str(name)); name=unquote(uri.path)
            p=locate(name)
            if not under(p,run) or "BUNDLE" in p.parts: deny("SQLITE_OUTSIDE_DISPOSABLE_ROOT")
            if not any(role in p.parts for role in ("SOURCE","VERIFY","WORK")): deny("SQLITE_ROLE_UNBOUND")
        elif event in {"os.mkdir","os.rmdir","os.remove","os.chmod","os.chown","os.truncate","os.utime"}:
            writable(locate(args[0]))
        elif event in {"os.rename","os.link"}:
            writable(locate(args[0])); writable(locate(args[1]))
        elif event == "os.symlink":
            writable(locate(args[1]))
        elif event in {"os.listdir","os.scandir"}:
            if isinstance(args[0],int): return # reviewed descriptor-only traversal
            if not readable(locate(args[0])): deny("UNBOUND_DIRECTORY_READ")
        elif event.startswith(("socket.","subprocess.","ctypes.")) or event in {
            "os.system","os.fork","os.forkpty","os.posix_spawn","os.exec","os.kill","os.killpg","os.putenv","os.unsetenv"}:
            deny("NETWORK_PROCESS_OR_ENV_BLOCKED")
        elif event == "import" and args[0].split(".")[0] in {
            "bot","studio_state","studio_archive","studio_organization","lark_channel","requests","ctypes"}:
            deny("PRODUCTION_IMPORT_BLOCKED")
    sys.addaudithook(hook)
    return denials
