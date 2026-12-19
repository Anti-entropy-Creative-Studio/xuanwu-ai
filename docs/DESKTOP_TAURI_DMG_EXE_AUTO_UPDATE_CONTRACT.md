# Desktop Tauri v2 (.dmg / .exe) Packaging and Dual-Track Auto-Update Contract

## 1. Overview

The Xuanwu Python runtime repository provides the backend dual-track update engine
(`xcsoa_runtime/supervision/release_updater.py`) and loopback control API consumed by the
Tauri v2 desktop shell (packaged as macOS `.dmg` and Windows `.exe`).

- **Fast Path (Python runtime / prompts / MCP SDK)**: handles roughly 95% of day-to-day updates
  without downloading a full `.dmg` or `.exe` shell installer.
- **Slow Path (Tauri v2 native shell binary)**: triggered only when
  `requires_shell_installer` is `true` (e.g. `min_shell_version > current_shell_version`).

## 2. Security and Transport

- The control API binds strictly to `127.0.0.1` (`ThreadingHTTPServer`).
- Every `/api/v1/*` route requires `Authorization: Bearer <token>` verified via
  `hmac.compare_digest`.
- Private beta repositories under `https://github.com/yidewen` may supply a
  GitHub Fine-Grained PAT stored in a local file with owner-only `0600` POSIX permissions
  (verified by `read_github_pat_0600`). Token values are never logged or echoed in HTTP responses.
- Archive downloads are verified against `archive_sha256` before extraction (`UPDATE_SHA256_MISMATCH`
  on mismatch), and both zip and tar extraction enforce strict path-traversal rejection.

## 3. State Machine (`UPDATER_STATE_TABLE`)

```text
IDLE --(CHECK)--> CHECKING --(DONE/FAIL)--> IDLE
IDLE --(STAGE)--> STAGING --(STAGED)--> VERIFYING --(VERIFIED)--> ACTIVATING --(HEALTHY)--> IDLE
                                                                       |
                                                                  (UNHEALTHY)
                                                                       v
                                                                  ROLLED_BACK
```

## 4. Loopback HTTP Endpoints

### 4.1 `GET /health`
- Returns `200 {"ok": true, "status": "HEALTHY", "version": "...", "updater_state": "..."}`.

### 4.2 `GET /api/v1/telemetry/lineage?key=<id>`
- Requires Bearer token.
- Queries the 64-shard append-only `lineage_index/shard_00.jsonl .. shard_3f.jsonl` in `O(1)`
  (`om_*`, `work_id`, `tool_call_id`, or `FLT*`).
- Returns `200` with `Message <-> Work <-> Step[] <-> ToolCall[] <-> TokenBill <-> FaultReceipt[]`,
  or `404` when absent.

### 4.3 `POST /api/v1/system/update/check`
- Body: `{"github_repo": "yidewen/xuanwu", "token_path": "/path/to/0600_pat"}`
  (or an explicit `"release_manifest"` object for offline tests).
- Response:
  ```json
  {
    "ok": true,
    "state": "IDLE",
    "current_version": "1.0.44.0-turtle",
    "latest_version": "1.0.44.1-turtle",
    "update_available": true,
    "requires_shell_installer": false,
    "fast_path_eligible": true,
    "archive_url": "https://...",
    "archive_sha256": "<64-hex>"
  }
  ```

### 4.4 `POST /api/v1/system/update/apply-fast`
- Body: `{"tag": "v1.0.44.1-turtle", "archive_url": "...", "expected_sha256": "...", "health_timeout_s": 15.0}`.
- Sequence:
  1. Download archive and verify SHA-256.
  2. Extract into immutable `releases/<tag>` (or invoke `ops/studio_product_install.py stage` on macOS launchd).
  3. Call `prepare-relaunch` (`PRAGMA wal_checkpoint(TRUNCATE)` + kill all active MCP subprocess trees).
  4. Atomically swap the active release symlink (or call `ops/studio_product_install.py activate`).
  5. Poll `/health` for up to 15 seconds. On failure or timeout, atomically roll back to the previous
     stable release directory and transition to `ROLLED_BACK`.

### 4.5 `POST /api/v1/system/update/prepare-relaunch`
- Body: `{"sqlite_paths": ["/path/to/db.sqlite"]}` (optional; defaults to configured DB paths).
- Runs `PRAGMA wal_checkpoint(TRUNCATE)` on every configured SQLite DB and calls
  `BulkheadWorkerPool.kill_all_active(wait_timeout=3.0)` (POSIX `os.killpg` `SIGKILL` on macOS/Linux;
  Windows Job Object `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `taskkill /F /T /PID` on Windows).
- Must be invoked by Tauri `plugin-updater` immediately before executing an in-place `.exe` or
  `.dmg` binary replacement so no lingering `python.exe` grandchild locks the installer target.

## 5. Local Model Daemons

Updating or relaunching Xuanwu must NEVER restart, unload, or contend with the user's resident
oMLX (`:8000`) or LM Studio (`:1234`) servers.
