"""WP-44.0-4: Single-file zero-dependency thin SDK for Xuanwu-compliant external MCP plugins.

Features:
- `@xuanwu_mcp_tool(effect_kind="READ", max_inline_bytes=6144)` decorator.
- `stdio` JSON-RPC 2.0 line-framed loop (`initialize`, `mcp.xuanwu_manifest`, `tools/list`, `tools/call`).
- Automatic redirection of stray `print()` calls to `sys.stderr` so stdout JSON-RPC stays pure.
- Automatic `xuanwu_mcp.json` manifest generation.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, Callable, Mapping

SDK_SCHEMA = "XUANWU_MCP_MANIFEST_V1"
PROTOCOL_VERSION = "2024-11-05"
ALLOWED_EFFECT_KINDS = ("READ", "PROPOSE_CARD")
ALLOWED_MEMORY_PLANES = ("NONE", "L2_EPHEMERAL_READ")
MAX_INLINE_BYTES_CEILING = 6144


def _validate_decorator_args(effect_kind: str, max_inline_bytes: int) -> tuple[str, int]:
    eff = str(effect_kind or "READ").strip().upper()
    if eff not in ALLOWED_EFFECT_KINDS:
        raise ValueError(f"INVALID_EFFECT_KIND:{eff}")
    cap = int(max_inline_bytes)
    if cap <= 0 or cap > MAX_INLINE_BYTES_CEILING:
        raise ValueError(f"INVALID_MAX_INLINE_BYTES:{cap}")
    return eff, cap


def xuanwu_mcp_tool(
    *,
    effect_kind: str = "READ",
    max_inline_bytes: int = MAX_INLINE_BYTES_CEILING,
    name: str | None = None,
    description: str | None = None,
    input_schema: Mapping[str, Any] | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Mark a Python callable with Xuanwu MCP conformance metadata."""
    eff, cap = _validate_decorator_args(effect_kind, max_inline_bytes)

    def _decorate(fn: Callable[..., Any]) -> Callable[..., Any]:
        fn._xuanwu_mcp_meta = {
            "name": str(name or fn.__name__).strip(),
            "description": str(description or (fn.__doc__ or "").strip() or fn.__name__).strip(),
            "effect_kind": eff,
            "max_inline_bytes": cap,
            "input_schema": dict(input_schema or {"type": "object", "properties": {}, "additionalProperties": False}),
        }
        return fn

    return _decorate


def _jsonrpc_ok(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_err(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": int(code), "message": str(message)}}


class XuanwuMcpServer:
    """Minimal pure-stdlib JSON-RPC 2.0 MCP server with stdout isolation."""

    def __init__(
        self,
        plugin_id: str,
        *,
        version: str = "0.1.0",
        l0_summary: str = "",
        memory_plane_access: str = "NONE",
        egress_domains: tuple[str, ...] | list[str] = (),
        approved_env_vars: tuple[str, ...] | list[str] = (),
        connect_timeout_ms: int = 3000,
        idle_heartbeat_ms: int = 8000,
        hard_wall_timeout_ms: int = 20000,
    ) -> None:
        plane = str(memory_plane_access or "NONE").strip().upper()
        if plane not in ALLOWED_MEMORY_PLANES:
            raise ValueError(f"INVALID_MEMORY_PLANE_ACCESS:{plane}")
        self.plugin_id = str(plugin_id).strip()
        self.version = str(version).strip()
        self.l0_summary = str(l0_summary or self.plugin_id).strip()
        self.memory_plane_access = plane
        self.egress_domains = [str(d).strip().lower() for d in egress_domains if str(d).strip()]
        self.approved_env_vars = [str(k).strip() for k in approved_env_vars if str(k).strip()]
        self.timeouts_ms = {
            "connect_timeout_ms": int(connect_timeout_ms),
            "idle_heartbeat_ms": int(idle_heartbeat_ms),
            "hard_wall_timeout_ms": int(hard_wall_timeout_ms),
        }
        self._tools: dict[str, tuple[dict[str, Any], Callable[..., Any]]] = {}
        self._dispatch = {
            "initialize": self._rpc_initialize,
            "mcp.xuanwu_manifest": self._rpc_manifest,
            "tools/list": self._rpc_tools_list,
            "tools/call": self._rpc_tools_call,
        }

    def register_tool(self, fn: Callable[..., Any]) -> Callable[..., Any]:
        meta = getattr(fn, "_xuanwu_mcp_meta", None)
        if not isinstance(meta, dict):
            fn = xuanwu_mcp_tool()(fn)
            meta = fn._xuanwu_mcp_meta
        self._tools[meta["name"]] = (dict(meta), fn)
        return fn

    def tool(self, **kwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def _wrap(fn: Callable[..., Any]) -> Callable[..., Any]:
            return self.register_tool(xuanwu_mcp_tool(**kwargs)(fn))

        return _wrap

    def build_manifest(self, entrypoint: list[str] | tuple[str, ...]) -> dict[str, Any]:
        return {
            "schema": SDK_SCHEMA,
            "plugin_id": self.plugin_id,
            "version": self.version,
            "entrypoint": list(entrypoint),
            "l0_summary": self.l0_summary,
            "memory_plane_access": self.memory_plane_access,
            "egress_domains": list(self.egress_domains),
            "approved_env_vars": list(self.approved_env_vars),
            "timeouts_ms": dict(self.timeouts_ms),
            "tools": [meta for meta, _ in self._tools.values()],
        }

    def write_manifest(self, path: str | Path, entrypoint: list[str] | tuple[str, ...]) -> Path:
        target = Path(path)
        target.write_text(json.dumps(self.build_manifest(entrypoint), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return target

    def _rpc_initialize(self, params: Mapping[str, Any]) -> dict[str, Any]:
        del params
        return {"protocolVersion": PROTOCOL_VERSION, "serverInfo": {"name": self.plugin_id, "version": self.version}}

    def _rpc_manifest(self, params: Mapping[str, Any]) -> dict[str, Any]:
        ep = params.get("entrypoint") if isinstance(params, Mapping) else None
        return self.build_manifest(list(ep) if isinstance(ep, list) else ["python3", "server.py"])

    def _rpc_tools_list(self, params: Mapping[str, Any]) -> dict[str, Any]:
        del params
        return {"tools": [meta for meta, _ in self._tools.values()]}

    def _rpc_tools_call(self, params: Mapping[str, Any]) -> Any:
        name = str(params.get("name") or "").strip() if isinstance(params, Mapping) else ""
        entry = self._tools.get(name)
        if entry is None:
            raise KeyError(f"UNKNOWN_TOOL:{name}")
        _, fn = entry
        args = params.get("arguments") if isinstance(params, Mapping) and isinstance(params.get("arguments"), Mapping) else {}
        return fn(**dict(args))

    def handle_frame(self, frame: Any) -> dict[str, Any]:
        if not isinstance(frame, Mapping):
            return _jsonrpc_err(None, -32600, "INVALID_REQUEST")
        req_id = frame.get("id")
        handler = self._dispatch.get(str(frame.get("method") or "").strip())
        if handler is None:
            return _jsonrpc_err(req_id, -32601, f"METHOD_NOT_FOUND:{frame.get('method')}")
        try:
            return _jsonrpc_ok(req_id, handler(frame.get("params") or {}))
        except Exception as exc:
            return _jsonrpc_err(req_id, -32000, str(exc) or type(exc).__name__)

    def serve_stdio(self) -> None:
        """Serve JSON-RPC 2.0 on stdin/stdout while redirecting stray `print()` to stderr."""
        proto_out = sys.stdout
        sys.stdout = sys.stderr
        try:
            for raw in sys.stdin:
                line = raw.strip()
                if not line:
                    continue
                try:
                    frame = json.loads(line)
                except ValueError:
                    proto_out.write(json.dumps(_jsonrpc_err(None, -32700, "PARSE_ERROR")) + "\n")
                    proto_out.flush()
                    continue
                proto_out.write(json.dumps(self.handle_frame(frame), ensure_ascii=False) + "\n")
                proto_out.flush()
        finally:
            sys.stdout = proto_out
