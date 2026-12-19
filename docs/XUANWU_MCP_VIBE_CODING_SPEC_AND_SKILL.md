# Xuanwu MCP Vibe-Coding Specification and Adaptation Skill

This document is a self-contained contract and prompt kit for adapting any open-source MCP
plugin (using Cursor, Claude Code, or Codex) into a Xuanwu-compliant isolated plugin within
the feasible intersection `L1..L5 x Workspace x Tessera`.

## 1. Non-Negotiable Architecture Rules

### 1.1 Memory Plane and Taint (`L1..L5`)
- Declare `memory_plane_access` as `"NONE"` (default) or `"L2_EPHEMERAL_READ"`.
- Never import or open SQLite (`sqlite3`, `apsw`, `aiosqlite`).
- Never read private vault files (`PersonVault`, `MEMORY.md`, `STYLE.md`), host secrets, or raw `os.environ`.
- Every returned payload is tagged `taint_label = "EXTERNAL_MCP"` and wrapped by the host in
  a randomized `<untrusted_external_mcp_evidence>` envelope after L2 invisible-Unicode stripping
  and L3 4-pass protocol-token defanging.
- Once tainted in a turn, `skill.create`, code sandbox execution, and unconfirmed memory writes
  are blocked physically (`handler_called = False`).
- Plugins with non-empty `egress_domains` cannot execute in the same batch as or after a private read
  in the same turn (`MCP_EXFIL_DIODE_BLOCKED`).

### 1.2 Progressive Mount and Side-Effect Fence (`Workspace`)
- External plugin schemas NEVER enter `Slot-0` (`FROZEN_TOOLS_ENVELOPE` or `messages[0]`).
- When locked, the host exposes only one L0 catalog line (`<= 30 tokens`): `MCP:<plugin_id> - <l0_summary>`.
- After `toolbox.unlock(drawer="MCP:<plugin_id>")`, the host mounts only two fixed proxy tools:
  `mcp.call` and `mcp.read_chunk`, plus an L1 tool card (`<= 600 tokens`).
- Every tool must declare `effect_kind`:
  - `"READ"`: pure computation or read-only query with zero external state mutation.
  - `"PROPOSE_CARD"`: returns a structured proposal (`summary`, `proposal_id`, optional metadata);
    the host emits an `MCP_EFFECT_APPROVAL` confirmation card for explicit human click approval.
- Declare explicit `egress_domains` (list of FQDNs, no wildcards, no localhost/loopback; use `[]`
  for local pure-compute plugins).

### 1.3 Budget, Spillover Chunking, and Host Sealing (`Tessera`)
- Bulkhead ceilings:
  - `connect_timeout_ms <= 3000`
  - `idle_heartbeat_ms <= 8000`
  - `hard_wall_timeout_ms <= 20000`
  - `max_stdout_bytes <= 262144` (256 KB; exceeding kills the process group with `BULKHEAD_OUTPUT_OVER_256KB`)
  - `max_stderr_bytes <= 65536` (64 KB)
- Inline return cap: `<= 6144` UTF-8 bytes (`<= 1500` tokens). Payloads above 6144 B (up to 256 KB)
  are losslessly split by the host into `C1..CK`, persisted under `mcp_spill/`, assigned a short
  handle `MCP1..MCPn`, and read onward via `mcp.read_chunk(handle="MCP1", chunk="C2")`.
- Never emit `_tessera_view`, `_dependencies`, or any `_`-prefixed reserved key; the host strips
  all `_`-prefixed keys recursively and seals results via `TesseraSource.seal_result`.

## 2. Manifest Format (`xuanwu_mcp.json`)

```json
{
  "schema": "XUANWU_MCP_MANIFEST_V1",
  "plugin_id": "my-tool",
  "version": "0.1.0",
  "entrypoint": ["python3", "server.py"],
  "l0_summary": "Short capability summary under 30 tokens",
  "memory_plane_access": "NONE",
  "egress_domains": [],
  "approved_env_vars": [],
  "timeouts_ms": {
    "connect_timeout_ms": 3000,
    "idle_heartbeat_ms": 8000,
    "hard_wall_timeout_ms": 20000
  },
  "tools": [
    {
      "name": "ping",
      "description": "Echo a short input",
      "effect_kind": "READ",
      "max_inline_bytes": 6144,
      "input_schema": {
        "type": "object",
        "properties": {
          "query": {"type": "string"}
        },
        "required": ["query"],
        "additionalProperties": false
      }
    }
  ]
}
```

## 3. Thin SDK Example (`xuanwu_mcp_sdk.py`)

Copy `xcsoa_runtime/mcp/xuanwu_mcp_sdk.py` alongside `server.py` (zero external dependencies):

```python
from pathlib import Path
from xuanwu_mcp_sdk import XuanwuMcpServer

server = XuanwuMcpServer(
    plugin_id="my-tool",
    version="0.1.0",
    l0_summary="Echo and inspect plain text",
    memory_plane_access="NONE",
    egress_domains=[],
)


@server.tool(
    effect_kind="READ",
    max_inline_bytes=6144,
    description="Echo input string",
    input_schema={
        "type": "object",
        "properties": {"query": {"type": "string"}},
        "required": ["query"],
        "additionalProperties": False,
    },
)
def echo(query: str) -> dict:
    print("debug log automatically redirected to stderr")
    return {"text": f"echo:{query}"}


if __name__ == "__main__":
    server.serve_stdio()
```

`serve_stdio()` redirects `sys.stdout` to `sys.stderr` so stray `print()` calls from third-party
libraries never corrupt the line-delimited JSON-RPC 2.0 stream on `stdout`.

## 4. Pre-Mount Verification (`xuanwu_mcp_doctor.py`)

Run all 6 admission gates before mounting:

```bash
python3 scripts/xuanwu_mcp_doctor.py /path/to/plugin_dir --json
```

All 6 gates (`manifest_schema`, `token_budgets`, `static_source_scan`, `stdout_purity_handshake`,
`oversize_output_spill`, `timeout_kill_response`) must return `"ok": true`. Pass
`--activate-registry /path/to/mcp_registry.json` to register the plugin only on a clean pass.

## 5. Copy-Paste Prompt for Cursor / Claude Code / Codex

```text
Adapt the target MCP server into a Xuanwu-compliant isolated plugin directory using
`xuanwu_mcp_sdk.py` (pure Python stdlib, single file) and a valid `xuanwu_mcp.json`:
1. Set `schema` to `XUANWU_MCP_MANIFEST_V1`, `memory_plane_access` to `NONE` (or
   `L2_EPHEMERAL_READ`), explicit FQDN `egress_domains` (no wildcards/localhost), and
   `timeouts_ms` within connect<=3000, idle<=8000, wall<=20000.
2. Keep `MCP:<plugin_id> - <l0_summary>` under 30 tokens and the combined L1 tool card
   under 600 tokens.
3. Mark every tool `effect_kind="READ"` (no external writes) or `effect_kind="PROPOSE_CARD"`
   (return a proposal dict instead of mutating external state). Keep `max_inline_bytes <= 6144`.
4. Remove all `sqlite3` imports, raw `os.environ` access, vault paths, and `_`-prefixed keys
   from tool responses. Route all logging through `stderr` via `XuanwuMcpServer.serve_stdio()`.
5. Run `python3 scripts/xuanwu_mcp_doctor.py <plugin_dir> --json` and fix every failed gate
   until `ok` is `true`.
```

## 6. Standard Fault Codes

| Fault Code | Meaning |
| :--- | :--- |
| `BULKHEAD_CONNECT_TIMEOUT` | No initial stdout frame within `connect_timeout_ms`. |
| `BULKHEAD_IDLE_HEARTBEAT_TIMEOUT` | Idle gap exceeded `idle_heartbeat_ms` after start. |
| `BULKHEAD_WALL_TIMEOUT` | Total wall time exceeded `hard_wall_timeout_ms`. |
| `BULKHEAD_OUTPUT_OVER_256KB` | Raw stdout exceeded 262144 bytes; process group terminated. |
| `BULKHEAD_CIRCUIT_OPEN` | Plugin failed 3 consecutive calls; 60s cooldown active. |
| `MCP_TESSERA_CHUNK_BUDGET_EXCEEDED` | Inline payload exceeded 6144 B contract ceiling. |
| `MCP_SCHEMA_CONFORMANCE_REJECTED` | `xuanwu_mcp.json` failed static conformance validation. |
| `MCP_TAINT_FENCE_BLOCKED` | Blocked by `EXTERNAL_MCP` taint lock or exfil diode. |
| `SUBPROCESS_NONZERO_EXIT` | Plugin exited with a non-zero return code. |
