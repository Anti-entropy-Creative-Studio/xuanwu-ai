"""Fixed parser entry point. Only the host-created working directory is an input."""
import json
from hashlib import sha256
from pathlib import Path
import sys

# Isolated Python does not import the working directory or user site-packages.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

if sys.platform == "darwin":
    # The fixed parser uses the standard MIME table, independent of the host web server.
    import mimetypes
    mimetypes.knownfiles = []

from native_readers.document import read_selected


def main():
    request = json.loads(Path("request").read_bytes())
    # Hard limits apply to this worker and its optional fixed OCR child.
    try:
        import resource as _resource
    except ImportError:
        _resource = None
    if _resource is not None:
        _resource.setrlimit(_resource.RLIMIT_CORE, (0, 0))
    if _resource is not None and sys.platform == "linux":
        ceiling = request["memory_bytes"]
        _, existing = _resource.getrlimit(_resource.RLIMIT_AS)
        memory = ceiling if existing == _resource.RLIM_INFINITY else min(existing, ceiling)
        _resource.setrlimit(_resource.RLIMIT_AS, (memory, memory))
    path = Path("input")
    digest, kind, value, media = read_selected(path, request["suffix"], request["operation"], request["locator"])
    receipt = {"protocol": "xuanwu.r02.read/1", "artifact_id": request["artifact_id"],
               "version": request["version"], "sha256": digest, "format": kind,
               "operation": request["operation"], "locator": request["locator"], "value": value,
               "media_sha256": sha256(media).hexdigest() if media else None}
    encoded = json.dumps(receipt, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), allow_nan=False).encode()
    if len(encoded) > request["max_output_bytes"] or len(encoded)+len(media or b"") > request["max_result_bytes"]:
        raise ValueError("NARROW_DOCUMENT_LOCATOR")
    if media is not None:
        Path("image").write_bytes(media)
    Path("receipt").write_bytes(encoded)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Never echo document data, raw paths, or unbounded native library diagnostics.
        import re
        detail = str(exc)
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,74}", detail):
            detail = "DOCUMENT_READER_" + type(exc).__name__
        sys.stderr.write(detail)
        raise SystemExit(2)
