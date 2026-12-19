"""A fixed native read on bytes selected by the Artifact owner.

The caller owns selection, purpose, live authorization and media projection. This
port has no registry, durable source, filename lookup, shell or model call.
"""
import json
import math
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from xcsoa_runtime.execution.fixed_reader import discover_tesseract, fixed_reader_command
from xcsoa_runtime.execution.python_sandbox import SandboxLimits, _collect

PROTOCOL = "xuanwu.r02.read/1"
OPERATIONS = frozenset({"preview", "find", "read", "objects", "render", "corroborate",
                        "glyphs", "aggregate", "recalculate", "layout", "notes", "source_span", "pdf_block", "pdf_geometry", "find_blocks"})


def evidence_state(value):
    """Classify a bounded observation without certifying a semantic conclusion."""
    if not isinstance(value, dict):
        return "INCOMPLETE"
    status = value.get("state", value.get("status"))
    if status not in (None, "PASS", "FOUND", "COMPLETE", "NATIVE_TEXT") or value.get("truncated"):
        return "INCOMPLETE"
    if value.get("ocr_state") in ("OCR_NATIVE_DIFFER", "OCR_UNAVAILABLE", "OCR_LANG_UNAVAILABLE", "NO_OCR_TEXT"):
        return "INCOMPLETE"
    links = value.get("links", ())
    if isinstance(links, dict):
        links = links.values()
    links = (*links, *value.get("media", ()),
             *value.get("chart", {}).get("embedded", {}).values())
    if any(isinstance(link, dict) and not link.get("available") for link in links):
        return "INCOMPLETE"
    return "FOUND"


def read_native_document(data, *, artifact_id, edition, filename, operation, arguments,
                         stop=None, timeout=30.0, max_output_bytes=65536,
                         max_result_bytes=8388608, memory_bytes=None):
    """Return the source-bound receipt and an optional PNG, or raise before delivery."""
    if not isinstance(data, bytes) or not 0 < len(data) <= 128 << 20:
        raise ValueError("SOURCE_BYTE_BUDGET")
    if not artifact_id or not edition or not isinstance(filename, str) or operation not in OPERATIONS:
        raise ValueError("DOCUMENT_REQUEST")
    if (type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0
            or type(max_output_bytes) is not int or not 256 <= max_output_bytes <= 1 << 20
            or type(max_result_bytes) is not int or not 1 <= max_result_bytes <= 32 << 20):
        raise ValueError("DOCUMENT_BUDGET")
    if memory_bytes is None:
        memory_bytes = SandboxLimits().memory_bytes
    if type(memory_bytes) is not int or memory_bytes <= 0:
        raise ValueError("DOCUMENT_MEMORY_BUDGET")
    locator = json.dumps(arguments, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    if not isinstance(arguments, dict) or len(locator.encode()) > 4096:
        raise ValueError("DOCUMENT_LOCATOR_BUDGET")
    cancelled = stop.is_set if stop is not None else lambda: False
    if cancelled():
        raise InterruptedError("DOCUMENT_STOPPED")
    deadline = time.monotonic() + timeout
    with tempfile.TemporaryDirectory(prefix="xuanwu-document-") as temp:
        root = Path(temp)
        (root / "input").write_bytes(data)
        suffix = Path(filename).suffix.lower().lstrip(".")
        request = dict(suffix=suffix, operation=operation, locator=arguments,
                       artifact_id=artifact_id, version=edition, max_output_bytes=max_output_bytes,
                       max_result_bytes=max_result_bytes, memory_bytes=memory_bytes)
        (root / "request").write_text(json.dumps(request, ensure_ascii=False), encoding="utf-8")
        env = {"PATH": os.defpath, "TMPDIR": temp, "TEMP": temp, "TMP": temp,
               "OPENBLAS_NUM_THREADS": "1", "OMP_THREAD_LIMIT": "1"}
        ocr_bin, tessdata = discover_tesseract()
        if ocr_bin:
            env["XUANWU_TESSERACT_BIN"] = ocr_bin
        if tessdata:
            env["TESSDATA_PREFIX"] = tessdata
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("DOCUMENT_TIMED_OUT")
        script = Path(__file__).resolve().parent / "native_readers" / "reader_process.py"
        with fixed_reader_command(script, root) as (command, fds):
            with subprocess.Popen(command, env=env, cwd=temp, pass_fds=fds,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  start_new_session=True) as process:
                limits = SandboxLimits(wall_seconds=remaining, output_bytes=4096)
                killed, streams, _ = _collect(process, cancelled, limits)
        if killed == "STOPPED" or cancelled():
            raise InterruptedError("DOCUMENT_STOPPED")
        if killed == "TIMED_OUT" or time.monotonic() >= deadline:
            raise TimeoutError("DOCUMENT_TIMED_OUT")
        if process.returncode != 0 or killed:
            cause = bytes(streams["stderr"]).decode(errors="replace").strip()
            if not re.fullmatch("[A-Za-z0-9_: ]{1,120}", cause):
                cause = "DOCUMENT_READER_FAILED"
            raise ValueError(cause or "DOCUMENT_READER_FAILED")
        receipt = json.loads((root / "receipt").read_bytes())
        image = root / "image"
        media = image.read_bytes() if image.exists() else None
        if cancelled():
            raise InterruptedError("DOCUMENT_STOPPED")
        if time.monotonic() >= deadline:
            raise TimeoutError("DOCUMENT_TIMED_OUT")
        return receipt, media
