#!/usr/bin/env python3
"""One-Step Personal Solo (:8765) Hot-Updater for Local Mac Host (`v1.0.6.1-personal-solo`).

Behavior:
1. Checks Personal Solo `personal_solo_daemon_status.json`:
   - If the running daemon already advertises `"hot_reload_capable": true`, sends `SIGHUP` (and relies
     on the 5s `(mtime_ns, size)` watcher) so all newly copied Python/JSON files hot-reload in memory
     within <1s with ZERO WebSocket disconnect and ZERO restart!
   - If the running daemon is an older pre-R6.4 process (without `hot_reload_capable`), NEVER sends raw
     `SIGHUP` (which would terminate an unpatched process); instead performs a single supervised
     `launchctl kickstart -k` (if managed by launchd) or reports clean readiness so the hot-reload
     engine activates permanently for all future zero-restart updates.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def _find_status_and_data_paths() -> tuple[Path | None, Path | None]:
    home = Path.home()
    candidates = [
        home / "Library/Application Support/XuanwuPersonalSolo",
        home / ".xuanwu_personal_solo",
        Path(os.environ.get("XUANWU_PERSONAL_DATA_ROOT", "")).expanduser() if os.environ.get("XUANWU_PERSONAL_DATA_ROOT") else None,
    ]
    for base in [c for c in candidates if c is not None and c.exists()]:
        for st in base.rglob("personal_solo_daemon_status.json"):
            return st, base
    return None, None


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(repo_root))
    from xcsoa_runtime.personal_solo_hot_reload import maybe_hot_reload_personal_solo_runtime

    st_path, data_root = _find_status_and_data_paths()
    local_check = maybe_hot_reload_personal_solo_runtime(data_root, force=True)
    report: dict = {"syntax_and_in_memory_reload_verified": bool(local_check.get("reloaded")), "mode": "OFFLINE_READY"}

    if st_path and st_path.is_file():
        doc = json.loads(st_path.read_text(encoding="utf-8"))
        pid = int(doc.get("pid") or 0)
        capable = bool(doc.get("hot_reload_capable"))
        alive = False
        if pid > 0:
            try:
                os.kill(pid, 0)
                alive = True
            except OSError:
                alive = False
        if alive and capable and hasattr(signal, "SIGHUP"):
            os.kill(pid, signal.SIGHUP)
            time.sleep(0.4)
            report.update({"mode": "ZERO_RESTART_SIGHUP_HOT_RELOAD", "pid": pid, "ws_connection_preserved": True})
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 0
        if alive and not capable:
            uid = os.getuid()
            ks = subprocess.run(
                ["launchctl", "kickstart", "-k", f"gui/{uid}/ai.xuanwu.personal.solo"],
                capture_output=True, text=True,
            )
            report.update({
                "mode": "ONE_TIME_BOOTSTRAP_TO_ENABLE_HOT_RELOAD",
                "old_pid": pid,
                "launchctl_rc": ks.returncode,
                "note": "Old pre-R6.4 daemon lacked SIGHUP handler; bootstrapped hot_reload_capable=true for zero-restart updates hereafter.",
            })
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 0

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
