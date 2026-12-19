"""WP-44.0-4: `RegisteredExternalMcpPort`, lossless spill->`MCP*` chunking, and host sealing.

Fixes blueprint defect C-03:
- External MCP subprocess returns plain JSON over stdio.
- Host strips all reserved `_`-prefixed keys (`_tessera_view`, `_dependencies`) recursively.
- Host registers `ExternalMcpEnvelope` and `ExternalMcpChunk` on `RuntimeToolRegistry`.
- Host seals final result via `TesseraSource.seal_result(ctx, clean)` using the host `_seal_key`.
- `_dependencies` stays `[]` (or structured source anchor dicts validated by `tessera_source.py:960`).
"""
from __future__ import annotations

import hashlib
import inspect
import json
import os
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence
import uuid

from xcsoa_runtime.channels.feishu.card_scope_projector import build_mcp_effect_approval_request
from xcsoa_runtime.execution.dual_path_fallback_registry import (
    execute_with_dual_path_fallback,
    slice_utf8_deterministic_chunks,
)
from xcsoa_runtime.execution.fault_bulkhead import (
    BulkheadBudgetSpec,
    SubprocessBulkheadRunner,
    get_default_bulkhead_runner,
)
from xcsoa_runtime.mcp.conformance_contract import (
    MAX_INLINE_RESPONSE_BYTES,
    TAINT_LABEL_EXTERNAL_MCP,
    McpConformanceReport,
    McpPluginManifest,
    McpToolDeclaration,
    check_mcp_taint_and_exfil_fence,
    format_l0_catalog_line,
    format_l1_tool_card,
    load_and_validate_mcp_manifest,
    sanitize_and_wrap_external_mcp_text,
    strip_reserved_external_keys,
)
from xcsoa_runtime.workspace.fault_receipt_and_lineage import resolve_scope_lineage_root
from xcsoa_runtime.workspace.runtime_registry import validate_registered_result

OUTPUT_TYPE_ENVELOPE = "ExternalMcpEnvelope"
OUTPUT_TYPE_CHUNK = "ExternalMcpChunk"
MCP_SPILL_DIRNAME = "mcp_spill"
_ENVELOPE_OVERHEAD_RESERVE_BYTES = 1024


def _atomic_write_spill_json(path: Path, doc: Mapping[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(dict(doc), ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    with tmp.open("wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    return hashlib.sha256(raw).hexdigest()


def spill_and_chunk_mcp_payload(
    clean_text: str,
    *,
    journal_root: str | Path | None,
    work_id: str,
    handle: str,
    max_inline_bytes: int = MAX_INLINE_RESPONSE_BYTES,
) -> dict[str, Any]:
    """Losslessly split oversized MCP text into `C1..CK` chunks and persist to CAS spill directory."""
    text = str(clean_text or "")
    raw_bytes = len(text.encode("utf-8"))
    cap = min(MAX_INLINE_RESPONSE_BYTES, max(1536, int(max_inline_bytes)))
    chunk_cap = max(1024, cap - _ENVELOPE_OVERHEAD_RESERVE_BYTES)
    spilled = raw_bytes > cap
    chunks = slice_utf8_deterministic_chunks(text, max_chunk_bytes=chunk_cap) if spilled else [{"chunk_id": "C1", "text": text, "bytes": raw_bytes}]
    bundle = {
        "handle": handle,
        "work_id": str(work_id or "work"),
        "spilled": spilled,
        "raw_bytes": raw_bytes,
        "total_chunks": len(chunks),
        "chunks": chunks,
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
    }
    artifact_ref = ""
    if spilled and journal_root is not None:
        safe_wid = "".join(c if c.isalnum() or c in "._-" else "_" for c in str(work_id or "work"))[:80]
        rel = f"{MCP_SPILL_DIRNAME}/{safe_wid}/{handle}.json"
        bundle["spill_file_sha256"] = _atomic_write_spill_json(resolve_scope_lineage_root(journal_root) / rel, bundle)
        artifact_ref = f"artifact:{rel}"
    bundle["artifact_ref"] = artifact_ref
    return bundle


def _resolve_plugin_argv(plugin_dir: Path, manifest: McpPluginManifest) -> list[str]:
    argv = list(manifest.entrypoint)
    if argv and argv[0] in ("python", "python3"):
        argv[0] = sys.executable
    if len(argv) >= 2 and not Path(argv[1]).is_absolute():
        cand = plugin_dir / argv[1]
        if cand.is_file():
            argv[1] = str(cand)
    return argv


def _parse_single_jsonrpc_stdout(stdout_bytes: bytes, req_id: str) -> dict[str, Any]:
    lines = [ln.strip() for ln in stdout_bytes.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    if not lines:
        raise ValueError("MCP_EMPTY_STDOUT")
    matched: dict[str, Any] | None = None
    for ln in lines:
        try:
            frame = json.loads(ln)
        except ValueError as exc:
            raise ValueError("MCP_STDOUT_POLLUTED_NON_JSON") from exc
        if not isinstance(frame, dict) or frame.get("jsonrpc") != "2.0":
            raise ValueError("MCP_STDOUT_INVALID_JSONRPC_FRAME")
        if str(frame.get("id") or "") == req_id:
            matched = frame
    if matched is None:
        raise ValueError("MCP_MISSING_JSONRPC_RESPONSE")
    return matched


def _serialize_mcp_result_text(result_obj: Any) -> str:
    if isinstance(result_obj, str):
        return result_obj
    if isinstance(result_obj, Mapping) and isinstance(result_obj.get("text"), str) and set(result_obj) <= {"text"}:
        return result_obj["text"]
    return json.dumps(result_obj, ensure_ascii=False, sort_keys=True)


def _create_default_taint_guard() -> Any:
    try:
        from xcsoa_ext_public_web_kb.route_gate_and_taint import WebTaintGuard

        return WebTaintGuard()
    except ImportError:
        return None


def _resolve_tool_declaration(manifest: McpPluginManifest, tool_name: str) -> McpToolDeclaration:
    decl = next((t for t in manifest.tools if t.name == tool_name), None)
    if decl is None:
        raise ValueError(f"MCP_UNKNOWN_TOOL:{manifest.plugin_id}:{tool_name}")
    return decl


def _format_continuation_guide(handle: str, total_chunks: int, chunk_idx: int) -> tuple[str, str]:
    if chunk_idx >= total_chunks:
        return "", ""
    nxt = f"C{chunk_idx + 1}"
    return nxt, f'\n[继续精读: mcp.read_chunk(handle="{handle}", chunk="{nxt}")]'


def _mint_mcp_handle(registry: Any, fallback_counter: int, unique_id: str, meta: Mapping[str, Any]) -> tuple[str, int]:
    if registry is not None and hasattr(registry, "register_mcp_evidence"):
        h = str(registry.register_mcp_evidence(
            unique_id,
            plugin_id=str(meta.get("plugin_id") or ""),
            tool_name=str(meta.get("tool_name") or ""),
            total_chunks=int(meta.get("total_chunks") or 1),
            spill_artifact_ref=str(meta.get("artifact_ref") or ""),
        ))
        return h, fallback_counter
    nxt = fallback_counter + 1
    return f"MCP{nxt}", nxt


def _mark_work_mcp_tainted(taint_guard: Any, work: Any, work_id: str, work_rev: int, handle: str) -> None:
    if taint_guard is not None and hasattr(taint_guard, "record_public_web_read"):
        taint_guard.record_public_web_read(work_id, work_rev, evidence_ids=[handle])
    if isinstance(work, dict):
        work["_external_mcp_tainted"] = True
        work["_public_web_tainted"] = True


def _validate_clean_external_payload(payload: Any, expected_type: str) -> dict[str, Any]:
    if not isinstance(payload, Mapping) or payload.get("taint_label") != TAINT_LABEL_EXTERNAL_MCP:
        raise ValueError("MCP_RESULT_TAINT_LABEL_REQUIRED")
    forbidden_keys = [k for k in payload if str(k).startswith("_") and k not in ("_tessera_view", "_dependencies")]
    if forbidden_keys:
        raise ValueError(f"MCP_RESULT_RESERVED_KEY_FORBIDDEN:{forbidden_keys[0]}")
    deps = payload.get("_dependencies")
    if deps is not None and (type(deps) is not list or any(type(d) is not dict for d in deps)):
        raise ValueError("MCP_RESULT_DEPENDENCIES_INVALID")
    return validate_registered_result(None, {}, {}, dict(payload), expected_type)


def _extract_work_identity(work: Any) -> tuple[str, int, Mapping[str, Any] | None]:
    if not isinstance(work, Mapping):
        return "work", 1, None
    return str(work.get("id") or "work"), int(work.get("revision") or 1), work


def _extract_tool_arguments(arguments: Mapping[str, Any]) -> dict[str, Any]:
    raw = arguments.get("arguments")
    if isinstance(raw, Mapping):
        return dict(raw)
    raw_json = arguments.get("arguments_json")
    if isinstance(raw_json, str) and raw_json.strip():
        parsed = json.loads(raw_json)
        return dict(parsed) if isinstance(parsed, Mapping) else {}
    return {}


def _build_mcp_fallback_context(
    plugin_id: str,
    tool_name: str,
    work_id: str,
    work_rev: int,
    arguments: Mapping[str, Any],
    tool_args: Mapping[str, Any],
    journal_root: Path | None,
) -> dict[str, Any]:
    return {
        "plugin_id": plugin_id, "tool_name": tool_name, "work_id": work_id, "work_revision": work_rev,
        "message_id": str(arguments.get("message_id") or ""), "step_seq": int(arguments.get("step_seq") or 0),
        "tool_call_id": str(arguments.get("tool_call_id") or ""), "turn_tokens_so_far": arguments.get("turn_tokens_so_far"),
        "tool_args_summary": json.dumps(dict(tool_args), ensure_ascii=False)[:240],
        "journal_root": journal_root, "host_handle_registry": arguments.get("_host_handle_registry"),
    }


def _build_denied_taint_envelope(verdict: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "status": "PERMISSION_DENIED", "output_type": OUTPUT_TYPE_ENVELOPE,
        "taint_label": TAINT_LABEL_EXTERNAL_MCP, "handler_called": False,
        "fault_code": verdict["fault_code"], "reason": verdict["reason"], "_dependencies": [],
    }


class RegisteredExternalMcpPort:
    """Host-owned adapter port mediating all external MCP subprocess invocations."""

    def __init__(
        self,
        sources: Any,
        journal: Any = None,
        *,
        work_root: str | Path | None = None,
        source_view: Any = None,
        runner: SubprocessBulkheadRunner | None = None,
        taint_guard: Any = None,
    ) -> None:
        self.sources = sources
        self.journal = journal
        self.work_root = Path(work_root) if work_root is not None else None
        self.source_view = source_view
        self.runner = runner or get_default_bulkhead_runner()
        self.taint_guard = taint_guard if taint_guard is not None else _create_default_taint_guard()
        self.plugins: dict[str, tuple[McpPluginManifest, Path]] = {}
        self._spill_cache: dict[tuple[str, str], dict[str, Any]] = {}
        self._handle_seq = 0

    def _journal_root(self) -> Path | None:
        jr = getattr(self.journal, "root", None)
        if jr is not None:
            return Path(jr)
        return self.work_root

    def _seal_if_bound(self, ctx: Any, clean: dict[str, Any]) -> dict[str, Any]:
        if self.source_view is not None and hasattr(self.source_view, "seal_result"):
            return self.source_view.seal_result(ctx, clean)
        return clean

    def register_plugin(self, plugin_dir: str | Path) -> McpConformanceReport:
        root = Path(plugin_dir).expanduser().resolve()
        report = load_and_validate_mcp_manifest(root)
        if report.ok and report.manifest is not None:
            self.plugins[report.manifest.plugin_id] = (report.manifest, root)
        return report

    def list_l0_catalog(self) -> list[str]:
        return [format_l0_catalog_line(m) for m, _ in (self.plugins[k] for k in sorted(self.plugins))]

    def unlock_drawer(self, drawer: str) -> dict[str, Any]:
        pid = str(drawer or "").removeprefix("MCP:").strip()
        entry = self.plugins.get(pid)
        if entry is None:
            raise ValueError(f"UNKNOWN_MCP_PLUGIN:{pid}")
        manifest, _ = entry
        return {
            "drawer": f"MCP:{pid}",
            "plugin_id": pid,
            "proxy_tools": ["mcp.call", "mcp.read_chunk"],
            "l1_tool_card": format_l1_tool_card(manifest),
        }

    def authorize(self, ctx: Any, action: str = "invoke") -> bool:
        del ctx, action
        return True

    def validate_envelope_result(self, ctx: Any, arguments: Any, work: Any, payload: Any, output_type: str) -> dict[str, Any]:
        del ctx, arguments, work
        return _validate_clean_external_payload(payload, output_type or OUTPUT_TYPE_ENVELOPE)

    def validate_chunk_result(self, ctx: Any, arguments: Any, work: Any, payload: Any, output_type: str) -> dict[str, Any]:
        del ctx, arguments, work
        return _validate_clean_external_payload(payload, output_type or OUTPUT_TYPE_CHUNK)

    def register(self, registry: Any) -> tuple[str, str]:
        registry.register_result_type(OUTPUT_TYPE_ENVELOPE)
        registry.register_result_type(OUTPUT_TYPE_CHUNK)
        deps: list[Any] = [self.authorize]
        req_fn = getattr(self.sources, "require", None)
        if inspect.ismethod(req_fn):
            deps.append(req_fn)
        ref_call = registry.register_isolated_read(
            plugin_id="mcp-proxy",
            tool_key="mcp.call",
            tool_ref="mcp.call",
            description="Invoke an unlocked external MCP plugin tool inside the process-group bulkhead.",
            input_type="ExternalMcpCall",
            output_type=OUTPUT_TYPE_ENVELOPE,
            descriptor_version="v4",
            argument_contract={"plugin_id": "str", "tool_name": "str", "arguments_json": "source?", "handle_prefix": "str?"},
            handler=self.call_tool,
            authorize=self.authorize,
            result_contract={"contract_id": "mcp.call.result", "version": 1, "output_type": OUTPUT_TYPE_ENVELOPE},
            result_validator=self.validate_envelope_result,
            dependencies=tuple(deps),
        )
        ref_chunk = registry.register_isolated_read(
            plugin_id="mcp-proxy",
            tool_key="mcp.read_chunk",
            tool_ref="mcp.read_chunk",
            description="Read a lossless spilled chunk (C1..CK) from an already-registered MCP* handle.",
            input_type="ExternalMcpChunkRequest",
            output_type=OUTPUT_TYPE_CHUNK,
            descriptor_version="v4",
            argument_contract={"handle": "str", "chunk": "str"},
            handler=self.read_chunk,
            authorize=self.authorize,
            result_contract={"contract_id": "mcp.read_chunk.result", "version": 1, "output_type": OUTPUT_TYPE_CHUNK},
            result_validator=self.validate_chunk_result,
            dependencies=tuple(deps),
        )
        return ref_call, ref_chunk

    def _run_plugin_rpc(
        self,
        manifest: McpPluginManifest,
        plugin_dir: Path,
        tool_name: str,
        tool_args: Mapping[str, Any],
        fb_ctx: dict[str, Any],
    ) -> dict[str, Any]:
        req_id = f"rpc_{uuid.uuid4().hex[:10]}"
        frame = {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": tool_name, "arguments": dict(tool_args)}}
        budget = BulkheadBudgetSpec(
            connect_timeout_ms=manifest.connect_timeout_ms,
            idle_heartbeat_ms=manifest.idle_heartbeat_ms,
            hard_wall_timeout_ms=manifest.hard_wall_timeout_ms,
        )
        approved_env = {k: os.environ[k] for k in manifest.approved_env_vars if k in os.environ}
        res = self.runner.run(
            _resolve_plugin_argv(plugin_dir, manifest),
            plugin_id=manifest.plugin_id,
            input_bytes=(json.dumps(frame, ensure_ascii=False) + "\n").encode("utf-8"),
            cwd=plugin_dir,
            approved_env=approved_env,
            budget=budget,
            journal_root=self._journal_root(),
            fault_context=fb_ctx,
            wait_via_execution_loop=False,
        )
        if res.receipt is not None:
            fb_ctx["existing_fault_receipt"] = dict(res.receipt)
        fb_ctx["fault_code"] = res.fault_code or "SUBPROCESS_NONZERO_EXIT"
        if not res.ok:
            raise RuntimeError(res.fault_code or res.termination_reason or "SUBPROCESS_NONZERO_EXIT")
        return _parse_single_jsonrpc_stdout(res.stdout_bytes, req_id)

    def _build_degraded_envelope(self, ctx: Any, plugin_id: str, tool_name: str, fb_val: Mapping[str, Any]) -> dict[str, Any]:
        clean = {
            "status": "DEGRADED_FALLBACK",
            "output_type": OUTPUT_TYPE_ENVELOPE,
            "taint_label": TAINT_LABEL_EXTERNAL_MCP,
            "plugin_id": plugin_id,
            "tool_name": tool_name,
            "fault_receipt_id": str(fb_val.get("fault_receipt_id") or "FLT1"),
            "observation_text": str(fb_val.get("observation_text") or ""),
            "_dependencies": [],
        }
        return self._seal_if_bound(ctx, clean)

    def _build_proposal_envelope(
        self,
        ctx: Any,
        plugin_id: str,
        tool_name: str,
        clean_result: Any,
        work_id: str,
        work_rev: int,
        initiator_open_id: str,
    ) -> dict[str, Any]:
        proposal = dict(clean_result) if isinstance(clean_result, Mapping) else {"summary": str(clean_result)}
        proposal.setdefault("plugin_id", plugin_id)
        proposal.setdefault("tool_name", tool_name)
        card_req = build_mcp_effect_approval_request(proposal, work_id=work_id, work_revision=work_rev, initiator_open_id=initiator_open_id)
        clean = {
            "status": "PROPOSED_CARD",
            "output_type": OUTPUT_TYPE_ENVELOPE,
            "taint_label": TAINT_LABEL_EXTERNAL_MCP,
            "plugin_id": plugin_id,
            "tool_name": tool_name,
            "card_request": card_req,
            "_dependencies": [],
        }
        return self._seal_if_bound(ctx, clean)

    def call_tool(self, ctx: Any, arguments: Mapping[str, Any], work: Mapping[str, Any]) -> dict[str, Any]:
        plugin_id = str(arguments.get("plugin_id") or "").strip()
        tool_name = str(arguments.get("tool_name") or "").strip()
        entry = self.plugins.get(plugin_id)
        if entry is None:
            raise ValueError(f"UNKNOWN_MCP_PLUGIN:{plugin_id}")
        manifest, plugin_dir = entry
        decl = _resolve_tool_declaration(manifest, tool_name)
        work_id, work_rev, work_map = _extract_work_identity(work)
        verdict = check_mcp_taint_and_exfil_fence(
            taint_guard=self.taint_guard, work_id=work_id, work_revision=work_rev, tool_name=f"mcp:{plugin_id}:{tool_name}",
            has_egress=bool(manifest.egress_domains), batch_tools=tuple(arguments.get("_batch_tools") or ()),
            work_or_messages=work_map,
        )
        if not verdict["allowed"]:
            return self._seal_if_bound(ctx, _build_denied_taint_envelope(verdict))
        tool_args = _extract_tool_arguments(arguments)
        fb_ctx = _build_mcp_fallback_context(plugin_id, tool_name, work_id, work_rev, arguments, tool_args, self._journal_root())
        outcome = execute_with_dual_path_fallback(
            "EXTERNAL_MCP_SUBPROCESS",
            primary_fn=lambda c: self._run_plugin_rpc(manifest, plugin_dir, tool_name, tool_args, c),
            context=fb_ctx,
        )
        if outcome.used_fallback:
            return self._build_degraded_envelope(ctx, plugin_id, tool_name, outcome.value)
        return self._finalize_rpc_envelope(ctx, manifest, decl, work, work_id, work_rev, arguments, outcome.value)

    def _finalize_rpc_envelope(
        self,
        ctx: Any,
        manifest: McpPluginManifest,
        decl: McpToolDeclaration,
        work: Any,
        work_id: str,
        work_rev: int,
        arguments: Mapping[str, Any],
        frame: Mapping[str, Any],
    ) -> dict[str, Any]:
        if "error" in frame and frame["error"] is not None:
            raise ValueError(f"MCP_RPC_ERROR:{frame['error']}")
        clean_raw = strip_reserved_external_keys(frame.get("result"))
        if decl.effect_kind == "PROPOSE_CARD":
            return self._build_proposal_envelope(
                ctx, manifest.plugin_id, decl.name, clean_raw, work_id, work_rev,
                str(arguments.get("initiator_open_id") or ""),
            )
        plain_text = _serialize_mcp_result_text(clean_raw)
        handle, self._handle_seq = _mint_mcp_handle(
            arguments.get("_host_handle_registry"), self._handle_seq,
            f"{manifest.plugin_id}:{decl.name}:{uuid.uuid4().hex[:10]}",
            {"plugin_id": manifest.plugin_id, "tool_name": decl.name},
        )
        bundle = spill_and_chunk_mcp_payload(
            plain_text, journal_root=self._journal_root(), work_id=work_id, handle=handle, max_inline_bytes=decl.max_inline_bytes,
        )
        self._spill_cache[(work_id, handle)] = bundle
        self._spill_cache[("*", handle)] = bundle
        _mark_work_mcp_tainted(self.taint_guard, work, work_id, work_rev, handle)
        first_chunk = bundle["chunks"][0]["text"]
        wrapped = sanitize_and_wrap_external_mcp_text(first_chunk, evidence_id=handle, plugin_id=manifest.plugin_id)
        nxt_chunk, guide = _format_continuation_guide(handle, bundle["total_chunks"], 1)
        envelope = {
            "status": "FOUND",
            "output_type": OUTPUT_TYPE_ENVELOPE,
            "taint_label": TAINT_LABEL_EXTERNAL_MCP,
            "handle": handle,
            "plugin_id": manifest.plugin_id,
            "tool_name": decl.name,
            "content": wrapped["enveloped_text"] + guide,
            "sanitized_text": wrapped["sanitized_text"],
            "boundary_token": wrapped["boundary_token"],
            "spilled": bundle["spilled"],
            "total_chunks": bundle["total_chunks"],
            "chunk_ids": [c["chunk_id"] for c in bundle["chunks"]],
            "next_chunk": nxt_chunk,
            "spill_artifact_ref": bundle["artifact_ref"],
            "spill_sha256": bundle["sha256"],
            "raw_bytes": bundle["raw_bytes"],
            "_dependencies": [],
        }
        return self._seal_if_bound(ctx, envelope)

    def _load_spill_bundle(self, work_id: str, handle: str) -> dict[str, Any]:
        cached = self._spill_cache.get((work_id, handle)) or self._spill_cache.get(("*", handle))
        if cached is not None:
            return cached
        jroot = self._journal_root()
        safe_wid = "".join(c if c.isalnum() or c in "._-" else "_" for c in str(work_id or "work"))[:80]
        if jroot is not None:
            path = resolve_scope_lineage_root(jroot) / MCP_SPILL_DIRNAME / safe_wid / f"{handle}.json"
            if path.is_file():
                return json.loads(path.read_text(encoding="utf-8"))
        raise ValueError(f"MCP_HANDLE_NOT_FOUND:{handle}")

    def read_chunk(self, ctx: Any, arguments: Mapping[str, Any], work: Mapping[str, Any]) -> dict[str, Any]:
        handle = str(arguments.get("handle") or "").strip()
        chunk_id = str(arguments.get("chunk") or "C1").strip().upper()
        work_id = str(work.get("id") or "work") if isinstance(work, Mapping) else "work"
        bundle = self._load_spill_bundle(work_id, handle)
        chunks = list(bundle.get("chunks") or ())
        idx_match = next(((i, c) for i, c in enumerate(chunks, 1) if str(c.get("chunk_id") or "").upper() == chunk_id), None)
        if idx_match is None:
            raise ValueError(f"MCP_CHUNK_NOT_FOUND:{handle}:{chunk_id}")
        idx, chunk_obj = idx_match
        wrapped = sanitize_and_wrap_external_mcp_text(str(chunk_obj.get("text") or ""), evidence_id=f"{handle}_{chunk_id}", plugin_id="mcp")
        nxt_chunk, guide = _format_continuation_guide(handle, len(chunks), idx)
        result = {
            "status": "FOUND",
            "output_type": OUTPUT_TYPE_CHUNK,
            "taint_label": TAINT_LABEL_EXTERNAL_MCP,
            "handle": handle,
            "chunk_id": chunk_id,
            "chunk_index": idx,
            "total_chunks": len(chunks),
            "content": wrapped["enveloped_text"] + guide,
            "sanitized_text": wrapped["sanitized_text"],
            "raw_chunk_sha256": hashlib.sha256(str(chunk_obj.get("text") or "").encode("utf-8")).hexdigest(),
            "next_chunk": nxt_chunk,
            "_dependencies": [],
        }
        return self._seal_if_bound(ctx, result)


def install_external_mcp_port(
    sources: Any,
    registry: Any,
    journal: Any = None,
    *,
    work_root: str | Path | None = None,
    source_view: Any = None,
    plugin_dirs: Sequence[str | Path] = (),
    taint_guard: Any = None,
) -> RegisteredExternalMcpPort:
    """Install `RegisteredExternalMcpPort` onto a scope's `RuntimeToolRegistry` (Slot-0 untouched)."""
    port = RegisteredExternalMcpPort(
        sources, journal, work_root=work_root, source_view=source_view, taint_guard=taint_guard,
    )
    for pdir in plugin_dirs:
        port.register_plugin(pdir)
    port.register(registry)
    return port
