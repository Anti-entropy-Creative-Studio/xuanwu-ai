"""Scope the installed native reader to its private input/output directory."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import sys
import sysconfig

from .python_sandbox import _binary, _socket_filter


def discover_tesseract():
    """Probe operator-installed tesseract absolute path and TESSDATA_PREFIX."""
    candidates = []
    from_path = shutil.which("tesseract")
    if from_path:
        candidates.append(Path(from_path))
    candidates.extend([Path("/opt/homebrew/bin/tesseract"), Path("/usr/local/bin/tesseract")])
    binary = None
    for candidate in candidates:
        try:
            if candidate.is_file() and os.access(candidate, os.X_OK):
                binary = str(candidate)
                break
        except OSError:
            continue
    tessdata = None
    env_td = os.environ.get("TESSDATA_PREFIX")
    td_candidates = []
    if env_td:
        td_candidates.append(Path(env_td))
    if binary:
        brew = Path(binary).parent.parent
        td_candidates.append(brew / "share" / "tessdata")
        resolved_brew = Path(binary).resolve().parent.parent
        td_candidates.append(resolved_brew / "share" / "tessdata")
    td_candidates.extend([
        Path("/opt/homebrew/share/tessdata"),
        Path("/usr/local/share/tessdata"),
        Path("/usr/share/tesseract-ocr/5/tessdata"),
        Path("/usr/share/tesseract-ocr/4.00/tessdata"),
        Path("/usr/share/tesseract-ocr/tessdata"),
    ])
    for candidate in td_candidates:
        try:
            if candidate.is_dir():
                tessdata = str(candidate.resolve())
                break
        except OSError:
            continue
    return binary, tessdata


@contextmanager
def fixed_reader_command(script, stage):
    """Build the OS invocation from host-owned code and interpreter paths only."""
    python = Path(sys.executable)
    reader = script.parent
    paths = sysconfig.get_paths()
    modules = [Path(paths[key]) for key in ("stdlib", "platstdlib", "purelib", "platlib")]
    installed = [python, python.resolve(), *modules, Path(sys.prefix, "pyvenv.cfg")]
    # OCR is optional. Resolve its binary/data as operator-installed resources.
    ocr, tessdata = discover_tesseract()
    if ocr:
        installed.append(Path(ocr))
        installed.append(Path(ocr).resolve())
    if tessdata:
        installed.append(Path(tessdata))
    if sys.platform == "darwin":
        paths = set(installed + [reader,
                                Path(sys.base_prefix), Path("/System"), Path("/usr/lib"),
                                Path("/Library/Apple"), Path("/dev/null"), stage])
        real = stage.resolve()
        # Homebrew may use either an Intel or an Apple Silicon installation.
        if ocr:
            for root_prefix in (Path(ocr).parent.parent, Path(ocr).resolve().parent.parent):
                paths.update([root_prefix / "Cellar", root_prefix / "opt", root_prefix / "share", root_prefix / "lib", root_prefix / "bin"])
        if tessdata:
            paths.add(Path(tessdata))
        def subpath(path):
            return "(subpath " + json.dumps(str(path.resolve())) + ")"
        allow_read = " ".join(subpath(path) for path in paths if path.exists())
        # libignition opens "/" as its openat directory. Python enumerates only
        # the installed package parent to find native_readers; sibling contents stay private.
        package_parent = json.dumps(str(reader.parent.resolve()))
        profile = ('(version 1)(deny default)(allow process-exec process-fork process-info* '
                   'sysctl-read mach-lookup signal)(allow file-read-metadata)'
                   '(deny syscall-unix (syscall-number SYS_socket SYS_socketpair))'
                   '(allow file-read-data (literal "/") (literal ' + package_parent + '))'
                   '(allow file-read* ' + allow_read + ')(allow file-write* ' + subpath(real) + ')')
        yield [_binary("sandbox-exec"), "-p", profile, str(python), "-I", "-B", str(script)], ()
        return
    if sys.platform != "linux":
        raise OSError("DOCUMENT_ISOLATION_UNAVAILABLE")
    with os.fdopen(os.memfd_create("native-reader-filter"), "w+b") as policy:
        policy.write(_socket_filter())
        policy.seek(0)
        cmd = [_binary("unshare"), "--user", "--map-root-user", "--net", "--", _binary("bwrap"),
               "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
               "--uid", "1000", "--gid", "1000", "--disable-userns", "--cap-drop", "ALL",
               "--die-with-parent", "--seccomp", str(policy.fileno())]
        # Mirror only interpreter resources and installed native libraries. Never
        # share the member's home directory, repository, /proc, or source catalog.
        for path in dict.fromkeys([Path("/lib"), Path("/lib64"), Path("/usr/lib"),
                                   Path("/etc/ld.so.cache"), Path("/usr/share/tesseract-ocr"),
                                   *installed]):
            if path.exists():
                cmd.extend(["--ro-bind", str(path), str(path)])
        program = Path("/program/xcsoa_runtime/artifacts")
        cmd.extend(["--ro-bind", str(reader), str(program / reader.name)])
        if ocr:
            cmd.extend(["--ro-bind", os.path.realpath(ocr), "/bin/tesseract"])
        cmd.extend(["--bind", str(stage), "/work", "--dev-bind", "/dev/null", "/dev/null",
                    "--remount-ro", "/", "--chdir", "/work", "--setenv", "TMPDIR", "/work",
                    str(python), "-I", "-B", str(program / reader.name / script.name)])
        yield cmd, (policy.fileno(),)
