"""WP-44.0-2: Table-driven orthogonal dual-path fallback matrix (zero `elif`, zero external deps).

Contains localized tool/parser/retriever/card-patch failures inside the tool-step boundary so they
never blow through the whole turn into a dead-end orange HOLD card.
Strictly obeys UM04: NEVER silently replays an action whose external side effect is already
committed or `UNKNOWN`.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
import io
from pathlib import Path
import time
from typing import Any, Callable, Mapping
import uuid
import xml.etree.ElementTree as ET
import zipfile

_OOXML_TEXT_PREFIXES: Mapping[str, tuple[str, ...]] = {
    ".docx": ("word/document.xml", "word/header", "word/footer"),
    ".pptx": ("ppt/slides/slide",),
    ".xlsx": ("xl/sharedStrings.xml", "xl/worksheets/sheet"),
}

_DEFAULT_TEXT_CHUNK_BYTES = 14336
_TIMEOUT_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="xuanwu-dualpath")


@dataclass(frozen=True)
class DualPathSpec:
    """Declarative primary + zero-dependency fallback specification for one execution domain."""

    domain: str
    primary_fn: Callable[[dict[str, Any]], Any]
    squat_fallback_fn: Callable[[dict[str, Any], BaseException], Any]
    receipt_badge_tag: str
    allow_turn_continuation: bool = True
    timeout_ms: int | None = None


@dataclass(frozen=True)
class DualPathOutcome:
    """Structured result emitted by `execute_with_dual_path_fallback`."""

    domain: str
    used_fallback: bool
    allow_turn_continuation: bool
    value: Any
    receipt_badge: str = ""
    fault_code: str = ""
    fault_receipt_id: str = ""
    fault_receipt: Mapping[str, Any] | None = None
    elapsed_ms: float = 0.0
    blocked_by_side_effect: bool = False


def _default_missing_primary(ctx: dict[str, Any]) -> Any:
    raise RuntimeError(f"DUAL_PATH_PRIMARY_NOT_PROVIDED:{ctx.get('domain', 'UNKNOWN')}")


def _load_raw_document_bytes(ctx: Mapping[str, Any]) -> tuple[bytes, str]:
    filename = str(ctx.get("filename") or "")
    raw = ctx.get("raw_bytes")
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw), filename
    path_val = ctx.get("path")
    if path_val is not None:
        p = Path(path_val)
        return p.read_bytes(), (filename or p.name)
    text = ctx.get("text")
    return (str(text or "").encode("utf-8"), filename)


def _extract_xml_text_fragments(xml_bytes: bytes) -> list[str]:
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return []
    return [t.strip() for t in root.itertext() if t and t.strip()]


def _is_matching_ooxml_member(name: str, prefixes: tuple[str, ...]) -> bool:
    return name.endswith(".xml") and any(name.startswith(pref) for pref in prefixes)


def _extract_ooxml_plain_text_stdlib(raw_bytes: bytes, ext: str) -> str:
    prefixes = _OOXML_TEXT_PREFIXES.get(ext, ())
    if not prefixes:
        return ""
    bio = io.BytesIO(raw_bytes)
    if not zipfile.is_zipfile(bio):
        return ""
    bio.seek(0)
    parts: list[str] = []
    with zipfile.ZipFile(bio) as zf:
        for name in sorted(zf.namelist()):
            if _is_matching_ooxml_member(name, prefixes):
                parts.extend(_extract_xml_text_fragments(zf.read(name)))
    return "\n".join(parts)


def slice_utf8_deterministic_chunks(text: str, *, max_chunk_bytes: int = _DEFAULT_TEXT_CHUNK_BYTES) -> list[dict[str, Any]]:
    """Split text deterministically into lossless `C1..CK` UTF-8 bounded chunks."""
    cap = max(512, int(max_chunk_bytes))
    chunks: list[dict[str, Any]] = []
    buf: list[str] = []
    buf_bytes = 0
    for ch in text:
        cb = len(ch.encode("utf-8"))
        if buf and buf_bytes + cb > cap:
            body = "".join(buf)
            chunks.append({"chunk_id": f"C{len(chunks) + 1}", "text": body, "bytes": buf_bytes})
            buf, buf_bytes = [], 0
        buf.append(ch)
        buf_bytes += cb
    if buf or not chunks:
        body = "".join(buf)
        chunks.append({"chunk_id": f"C{len(chunks) + 1}", "text": body, "bytes": buf_bytes})
    return chunks


def _squat_doc_reader_structured(ctx: dict[str, Any], exc: BaseException) -> dict[str, Any]:
    raw_bytes, filename = _load_raw_document_bytes(ctx)
    ext = Path(filename).suffix.lower()
    extracted = _extract_ooxml_plain_text_stdlib(raw_bytes, ext) if ext in _OOXML_TEXT_PREFIXES else ""
    text = extracted if extracted else raw_bytes.decode("utf-8", errors="replace")
    cap = int(ctx.get("max_chunk_bytes") or _DEFAULT_TEXT_CHUNK_BYTES)
    chunks = slice_utf8_deterministic_chunks(text, max_chunk_bytes=cap)
    return {
        "status": "FOUND",
        "degraded_fallback": True,
        "domain": "DOC_READER_STRUCTURED",
        "filename": filename,
        "chunks": chunks,
        "total_chunks": len(chunks),
        "text": text,
        "primary_error": str(exc) or type(exc).__name__,
        "receipt_badge": f"DOC_READER_STDLIB_FALLBACK ({len(chunks)} chunks)",
    }


def _persist_or_reuse_mcp_fault_receipt(ctx: dict[str, Any], exc: BaseException) -> dict[str, Any]:
    existing = ctx.get("existing_fault_receipt")
    if isinstance(existing, Mapping) and existing.get("receipt_id"):
        return dict(existing)
    jroot = ctx.get("journal_root")
    fcode = str(ctx.get("fault_code") or "SUBPROCESS_NONZERO_EXIT")
    if jroot is not None:
        from xcsoa_runtime.workspace.fault_receipt_and_lineage import (
            finalize_fault_receipt,
            seal_pre_kill_fault_receipt,
        )

        rec = seal_pre_kill_fault_receipt(
            jroot,
            message_id=str(ctx.get("message_id") or ""),
            work_id=str(ctx.get("work_id") or ""),
            work_revision=int(ctx.get("work_revision") or 1),
            step_seq=int(ctx.get("step_seq") or 0),
            tool_call_id=str(ctx.get("tool_call_id") or ""),
            plugin_id=str(ctx.get("plugin_id") or "external"),
            tool_name=str(ctx.get("tool_name") or ""),
            fault_code=fcode,
            turn_tokens_so_far=ctx.get("turn_tokens_so_far"),
            step_wall_ms=float(ctx.get("step_wall_ms") or 0.0),
            stdout_bytes_captured=int(ctx.get("stdout_bytes_captured") or 0),
            raw_stderr=str(exc).encode("utf-8", errors="replace"),
            tool_args_summary=str(ctx.get("tool_args_summary") or ""),
            host_handle_registry=ctx.get("host_handle_registry"),
        )
        return finalize_fault_receipt(jroot, rec["receipt_id"], exit_code=ctx.get("exit_code"), reap_latency_ms=0.0)
    reg = ctx.get("host_handle_registry")
    if reg is not None and hasattr(reg, "register_fault_receipt"):
        flt_id = reg.register_fault_receipt(
            f"mem:{ctx.get('tool_call_id') or uuid.uuid4().hex[:8]}",
            fault_code=fcode,
            plugin_id=str(ctx.get("plugin_id") or "external"),
            tool_name=str(ctx.get("tool_name") or ""),
            message_id=str(ctx.get("message_id") or ""),
        )
        return {"receipt_id": flt_id, "fault_code": fcode, "status": "IN_MEMORY_FALLBACK"}
    return {"receipt_id": "FLT1", "fault_code": fcode, "status": "IN_MEMORY_FALLBACK"}


def _squat_external_mcp_subprocess(ctx: dict[str, Any], exc: BaseException) -> dict[str, Any]:
    receipt = _persist_or_reuse_mcp_fault_receipt(ctx, exc)
    flt_id = str(receipt.get("receipt_id") or "FLT1")
    obs = (
        f"\u2717 [外部插件已熔断隔离 -> 故障回执 {flt_id}"
        f"｜主内核完好，请改用内置能力继续服务并附带 {flt_id} 诊断号]"
    )
    return {
        "status": "DEGRADED_FALLBACK",
        "degraded_fallback": True,
        "domain": "EXTERNAL_MCP_SUBPROCESS",
        "fault_receipt_id": flt_id,
        "fault_receipt": receipt,
        "observation_text": obs,
        "primary_error": str(exc) or type(exc).__name__,
    }


def _squat_hybrid_dense_f0_retrieval(ctx: dict[str, Any], exc: BaseException) -> dict[str, Any]:
    lexical = list(ctx.get("lexical_rows") or ())
    highlights = list(ctx.get("highlights") or ())
    workspace = list(ctx.get("workspace_rows") or ())
    ltm = list(ctx.get("ltm_rows") or ())
    return {
        "status": "FOUND",
        "degraded_fallback": True,
        "domain": "HYBRID_DENSE_F0_RETRIEVAL",
        "dense_skipped": True,
        "dense_rows": [],
        "lexical_rows": lexical,
        "highlights": highlights,
        "workspace_rows": workspace,
        "ltm_rows": ltm,
        "reason": "DENSE_TIMEOUT_FALLBACK",
        "primary_error": str(exc) or type(exc).__name__,
    }


def _squat_feishu_schema2_card_patch(ctx: dict[str, Any], exc: BaseException) -> dict[str, Any]:
    chat_type = str(ctx.get("chat_type") or "p2p").strip().lower()
    raw_text = str(ctx.get("fallback_text") or "处理状态已更新，请查看最新消息。")
    from xcsoa_runtime.channels.feishu.card_scope_projector import _mask_private_text_for_group

    safe_text = _mask_private_text_for_group(raw_text, chat_type == "group") or "处理状态已更新。"
    seed = f"card-patch-fallback:{ctx.get('idempotency_seed') or ctx.get('message_id') or 'default'}"
    idem_key = str(uuid.uuid5(uuid.NAMESPACE_URL, seed))
    sender = ctx.get("fallback_send_fn")
    sent = bool(sender(safe_text, idem_key)) if callable(sender) else False
    return {
        "status": "FALLBACK_PLAIN_TEXT",
        "degraded_fallback": True,
        "domain": "FEISHU_SCHEMA2_CARD_PATCH",
        "text": safe_text,
        "idempotency_key": idem_key,
        "sent": sent,
        "primary_error": str(exc) or type(exc).__name__,
    }


DUAL_PATH_FALLBACK_MATRIX: Mapping[str, DualPathSpec] = {
    "DOC_READER_STRUCTURED": DualPathSpec(
        domain="DOC_READER_STRUCTURED",
        primary_fn=_default_missing_primary,
        squat_fallback_fn=_squat_doc_reader_structured,
        receipt_badge_tag="DOC_STDLIB_FALLBACK",
        allow_turn_continuation=True,
    ),
    "EXTERNAL_MCP_SUBPROCESS": DualPathSpec(
        domain="EXTERNAL_MCP_SUBPROCESS",
        primary_fn=_default_missing_primary,
        squat_fallback_fn=_squat_external_mcp_subprocess,
        receipt_badge_tag="MCP_ISOLATED_FALLBACK",
        allow_turn_continuation=True,
    ),
    "HYBRID_DENSE_F0_RETRIEVAL": DualPathSpec(
        domain="HYBRID_DENSE_F0_RETRIEVAL",
        primary_fn=_default_missing_primary,
        squat_fallback_fn=_squat_hybrid_dense_f0_retrieval,
        receipt_badge_tag="LEXICAL_HIGHLIGHT_FALLBACK",
        allow_turn_continuation=True,
        timeout_ms=180,
    ),
    "FEISHU_SCHEMA2_CARD_PATCH": DualPathSpec(
        domain="FEISHU_SCHEMA2_CARD_PATCH",
        primary_fn=_default_missing_primary,
        squat_fallback_fn=_squat_feishu_schema2_card_patch,
        receipt_badge_tag="PLAIN_TEXT_PATCH_FALLBACK",
        allow_turn_continuation=True,
    ),
}


def _invoke_with_optional_timeout(fn: Callable[[dict[str, Any]], Any], ctx: dict[str, Any], timeout_ms: int | None) -> Any:
    if timeout_ms is None:
        return fn(ctx)
    fut = _TIMEOUT_POOL.submit(fn, ctx)
    try:
        return fut.result(timeout=max(0.005, float(timeout_ms) / 1000.0))
    except FuturesTimeoutError as exc:
        fut.cancel()
        raise TimeoutError(f"DUAL_PATH_TIMEOUT_{int(timeout_ms)}MS") from exc


def _is_side_effect_locked(
    *,
    has_committed: bool,
    side_effect_unknown: bool,
    result: Any,
    work: Any,
) -> bool:
    if has_committed or side_effect_unknown:
        return True
    from xcsoa_runtime.workspace.hold_recovery_and_retry import has_committed_external_side_effect

    return bool(has_committed_external_side_effect(result=result, work=work))


def _resolve_dual_path_spec(domain: str) -> DualPathSpec:
    spec = DUAL_PATH_FALLBACK_MATRIX.get(str(domain or "").strip())
    if spec is None:
        raise ValueError(f"UNKNOWN_DUAL_PATH_DOMAIN:{domain}")
    return spec


def execute_with_dual_path_fallback(
    domain: str,
    *,
    primary_fn: Callable[[dict[str, Any]], Any] | None = None,
    squat_fallback_fn: Callable[[dict[str, Any], BaseException], Any] | None = None,
    context: Mapping[str, Any] | None = None,
    has_committed_external_side_effect: bool = False,
    side_effect_unknown: bool = False,
    result: Any = None,
    work: Any = None,
    timeout_ms: int | None = None,
) -> DualPathOutcome:
    """Execute `primary_fn` and switch orthogonally to `squat_fallback_fn` on pre-effect failure."""
    spec = _resolve_dual_path_spec(domain)
    ctx = dict(context or {}, domain=spec.domain)
    eff_primary = primary_fn or spec.primary_fn
    eff_fallback = squat_fallback_fn or spec.squat_fallback_fn
    eff_timeout = spec.timeout_ms if timeout_ms is None else timeout_ms
    t0 = time.monotonic()
    try:
        val = _invoke_with_optional_timeout(eff_primary, ctx, eff_timeout)
        return DualPathOutcome(
            domain=spec.domain,
            used_fallback=False,
            allow_turn_continuation=True,
            value=val,
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 3),
        )
    except Exception as exc:
        if _is_side_effect_locked(
            has_committed=has_committed_external_side_effect,
            side_effect_unknown=side_effect_unknown,
            result=result,
            work=work,
        ):
            raise
        fb_val = eff_fallback(ctx, exc)
        fb_map = fb_val if isinstance(fb_val, Mapping) else {}
        rec = fb_map.get("fault_receipt")
        return DualPathOutcome(
            domain=spec.domain,
            used_fallback=True,
            allow_turn_continuation=spec.allow_turn_continuation,
            value=fb_val,
            receipt_badge=spec.receipt_badge_tag,
            fault_code=str(fb_map.get("fault_code") or ctx.get("fault_code") or type(exc).__name__),
            fault_receipt_id=str(fb_map.get("fault_receipt_id") or ""),
            fault_receipt=rec if isinstance(rec, Mapping) else None,
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 3),
        )
