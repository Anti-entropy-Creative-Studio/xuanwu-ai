"""Cross-platform upgrade sanitizer and reinstall cleaner for Xuanwu AI Personal Solo.

Strictly table-driven (0 elif, <= 4 branches per function, 0 Emoji).
Protects user ledgers (ledger.db*, output.sqlite*, R3/Workspace/*,
PersonVault/owner/MEMORY.md) across all cleanup modes.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import time
from typing import Any, Callable

from xcsoa_runtime.onboarding_config import (
    CredentialStore,
    SECRET_ACCOUNT_FEISHU_APP_SECRET,
    SECRET_ACCOUNT_MODEL_API_KEY,
    default_credential_store,
)

BUILTIN_APP_VERSION = "1.0.1"
_SEMVER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_LOCAL_ROUTES = frozenset({"local_omlx", "local_ollama", "local_lmstudio"})

PROTECTED_RELATIVE_PATHS: tuple[str, ...] = (
    "ledger.db",
    "output.sqlite",
    "PersonVault/owner/MEMORY.md",
    "R3/Workspace",
    "recent_highlights.jsonl",
)


def parse_semver_tuple(raw: str) -> tuple[int, int, int]:
    """Parse a semantic version string such as v1.0.1-personal-solo -> (1, 0, 1)."""
    match = _SEMVER_RE.search(str(raw or ""))
    if not match:
        return (0, 0, 0)
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def is_overlay_stale(overlay_tag: str, builtin_version: str = BUILTIN_APP_VERSION) -> bool:
    """Return True when an overlay release tag is <= the built-in app version."""
    overlay_ver = parse_semver_tuple(overlay_tag)
    builtin_ver = parse_semver_tuple(builtin_version)
    return overlay_ver <= builtin_ver


def _now_ms() -> int:
    return int(time.time() * 1000)


def _read_json_dict(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _safe_remove_entry(entry: Path) -> bool:
    try:
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry, ignore_errors=True)
            return True
        entry.unlink(missing_ok=True)
        return True
    except Exception:
        return False


def _clear_dir_children(directory: Path) -> list[str]:
    if not directory.is_dir():
        return []
    removed: list[str] = []
    for child in sorted(directory.iterdir()):
        if _safe_remove_entry(child):
            removed.append(child.name)
    return removed


def _terminate_pid_best_effort(pid: int) -> bool:
    if pid <= 0 or pid == os.getpid():
        return False
    try:
        os.kill(pid, signal.SIGTERM)
        return True
    except Exception:
        return False


def _stop_daemon_from_locks(locks_dir: Path) -> list[int]:
    status = _read_json_dict(locks_dir / "personal_solo_daemon_status.json")
    raw_pid = status.get("pid")
    if not isinstance(raw_pid, int):
        return []
    if _terminate_pid_best_effort(raw_pid):
        return [raw_pid]
    return []


def _archive_stale_overlay_dir(releases_dir: Path, tag: str, ts_ms: int) -> str:
    clean_tag = str(tag or "").strip()
    if not clean_tag:
        return ""
    tag_dir = releases_dir / clean_tag
    if not tag_dir.is_dir():
        return ""
    archive_root = releases_dir / "_archived_pre_upgrade"
    archive_root.mkdir(parents=True, exist_ok=True)
    dest = archive_root / f"{clean_tag}_{ts_ms}"
    try:
        shutil.move(str(tag_dir), str(dest))
        return str(dest)
    except Exception:
        return ""


def quarantine_overlay_if_stale(
    data_root: Path,
    builtin_version: str = BUILTIN_APP_VERSION,
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Quarantine active_release.json when its tag is <= builtin_version or forced."""
    releases_dir = data_root / "releases"
    pointer = releases_dir / "active_release.json"
    if not pointer.is_file():
        return {"quarantined": False, "reason": "NO_ACTIVE_POINTER"}
    meta = _read_json_dict(pointer)
    tag = str(meta.get("active_tag") or meta.get("tag") or meta.get("version") or "").strip()
    if not force and not is_overlay_stale(tag, builtin_version):
        return {"quarantined": False, "reason": "OVERLAY_NEWER", "active_tag": tag}
    ts_ms = _now_ms()
    backup = releases_dir / f"quarantined_active_release_{ts_ms}.json"
    shutil.move(str(pointer), str(backup))
    archived = _archive_stale_overlay_dir(releases_dir, tag, ts_ms)
    return {
        "quarantined": True,
        "reason": "FORCED_RESET" if force else "OVERLAY_TAG_LEQ_BUILTIN",
        "stale_tag": tag,
        "builtin_version": builtin_version,
        "pointer_backup": str(backup),
        "archived_dir": archived,
    }


def _is_secret_invalid(value: str | None) -> bool:
    if value is None:
        return True
    stripped = str(value).strip()
    return (not stripped) or ("\x00" in value) or ("\ufffd" in value)


def _delete_corrupt_secret_if_present(store: CredentialStore, account: str, raw: str | None) -> bool:
    if raw is None or not _is_secret_invalid(raw):
        return False
    store.delete_secret(account)
    return True


def _collect_invalid_secrets(cfg: dict[str, Any], store: CredentialStore) -> list[str]:
    missing: list[str] = []
    feishu_secret = store.get_secret(SECRET_ACCOUNT_FEISHU_APP_SECRET)
    if _is_secret_invalid(feishu_secret):
        _delete_corrupt_secret_if_present(store, SECRET_ACCOUNT_FEISHU_APP_SECRET, feishu_secret)
        missing.append(SECRET_ACCOUNT_FEISHU_APP_SECRET)
    route_id = str(cfg.get("model_route_id") or cfg.get("preset") or "").strip().lower()
    if route_id not in _LOCAL_ROUTES:
        model_key = store.get_secret(SECRET_ACCOUNT_MODEL_API_KEY)
        if _is_secret_invalid(model_key):
            _delete_corrupt_secret_if_present(store, SECRET_ACCOUNT_MODEL_API_KEY, model_key)
            missing.append(SECRET_ACCOUNT_MODEL_API_KEY)
    return missing


def heal_false_positive_onboarding(
    data_root: Path,
    store: CredentialStore | None = None,
) -> dict[str, Any]:
    """Quarantine v1.0.0 false-positive onboarding_completed.json when credentials are absent/corrupt."""
    config_dir = data_root / "config"
    marker = config_dir / "onboarding_completed.json"
    if not marker.is_file():
        return {"healed": False, "reason": "NO_COMPLETION_MARKER"}
    cfg = _read_json_dict(config_dir / "onboarding_config.json")
    cred_store = store if store is not None else default_credential_store()
    missing = _collect_invalid_secrets(cfg, cred_store)
    if not missing:
        return {"healed": False, "reason": "CREDENTIALS_VALID"}
    backup = config_dir / "onboarding_completed.v1_0_0_invalid.bak"
    shutil.move(str(marker), str(backup))
    return {
        "healed": True,
        "reason": "MISSING_OR_CORRUPT_CREDENTIALS",
        "invalid_accounts": missing,
        "marker_backup": str(backup),
        "preserved_feishu_app_id": str(cfg.get("feishu_app_id") or ""),
    }


def _clear_webview_cache_dirs(cache_dirs: list[Path]) -> list[str]:
    cleaned: list[str] = []
    for base in cache_dirs:
        if base.is_dir():
            _clear_dir_children(base)
            cleaned.append(str(base))
    return cleaned


def _list_preserved_assets(data_root: Path) -> list[str]:
    present: list[str] = []
    for rel in PROTECTED_RELATIVE_PATHS:
        if (data_root / rel).exists():
            present.append(rel)
    return present


def _mode_upgrade_sanitize(
    data_root: Path,
    builtin_version: str,
    store: CredentialStore,
    webview_cache_dirs: list[Path],
) -> dict[str, Any]:
    config_dir = data_root / "config"
    boot_file = config_dir / "host_boot_version.json"
    prev_meta = _read_json_dict(boot_file)
    prev_version = str(prev_meta.get("version") or "0.0.0")
    version_upgraded = parse_semver_tuple(prev_version) < parse_semver_tuple(builtin_version)
    overlay_result = quarantine_overlay_if_stale(data_root, builtin_version, force=False)
    stopped_pids = _stop_daemon_from_locks(data_root / "locks") if version_upgraded else []
    cleared_locks = _clear_dir_children(data_root / "locks") if version_upgraded else []
    cleared_caches = _clear_webview_cache_dirs(webview_cache_dirs) if version_upgraded else []
    onboarding_result = heal_false_positive_onboarding(data_root, store)
    _write_json_atomic(
        boot_file,
        {
            "version": builtin_version,
            "previous_version": prev_version,
            "upgraded_at_ms": _now_ms(),
            "overlay_quarantined": bool(overlay_result.get("quarantined")),
            "onboarding_healed": bool(onboarding_result.get("healed")),
        },
    )
    return {
        "ok": True,
        "mode": "upgrade-sanitize",
        "previous_version": prev_version,
        "builtin_version": builtin_version,
        "version_upgraded": version_upgraded,
        "stopped_pids": stopped_pids,
        "cleared_locks": cleared_locks,
        "cleared_webview_caches": cleared_caches,
        "overlay_guard": overlay_result,
        "onboarding_heal": onboarding_result,
        "preserved_assets": _list_preserved_assets(data_root),
    }


def _mode_reset_keep_ledger(
    data_root: Path,
    builtin_version: str,
    store: CredentialStore,
    webview_cache_dirs: list[Path],
) -> dict[str, Any]:
    _ = store
    stopped_pids = _stop_daemon_from_locks(data_root / "locks")
    cleared_locks = _clear_dir_children(data_root / "locks")
    overlay_result = quarantine_overlay_if_stale(data_root, builtin_version, force=True)
    cleared_caches = _clear_webview_cache_dirs(webview_cache_dirs)
    marker = data_root / "config" / "onboarding_completed.json"
    marker_backed_up = False
    if marker.is_file():
        shutil.move(str(marker), str(data_root / "config" / "onboarding_completed.reset.bak"))
        marker_backed_up = True
    return {
        "ok": True,
        "mode": "reset-keep-ledger",
        "builtin_version": builtin_version,
        "stopped_pids": stopped_pids,
        "cleared_locks": cleared_locks,
        "cleared_webview_caches": cleared_caches,
        "overlay_guard": overlay_result,
        "onboarding_marker_reset": marker_backed_up,
        "preserved_assets": _list_preserved_assets(data_root),
    }


def _mode_purge_all(
    data_root: Path,
    builtin_version: str,
    store: CredentialStore,
    webview_cache_dirs: list[Path],
) -> dict[str, Any]:
    base = _mode_reset_keep_ledger(data_root, builtin_version, store, webview_cache_dirs)
    deleted_accounts: list[str] = []
    for account in (SECRET_ACCOUNT_MODEL_API_KEY, SECRET_ACCOUNT_FEISHU_APP_SECRET):
        if store.delete_secret(account):
            deleted_accounts.append(account)
    cleared_logs = _clear_dir_children(data_root / "logs")
    cfg_file = data_root / "config" / "onboarding_config.json"
    cfg_removed = _safe_remove_entry(cfg_file) if cfg_file.is_file() else False
    base.update(
        {
            "mode": "purge-all",
            "deleted_secret_accounts": deleted_accounts,
            "cleared_logs": cleared_logs,
            "config_removed": cfg_removed,
        }
    )
    return base


_MODE_HANDLERS: dict[str, Callable[[Path, str, CredentialStore, list[Path]], dict[str, Any]]] = {
    "upgrade-sanitize": _mode_upgrade_sanitize,
    "reset-keep-ledger": _mode_reset_keep_ledger,
    "purge-all": _mode_purge_all,
}


def run_cleanup_mode(
    mode: str,
    data_root: Path,
    *,
    builtin_version: str = BUILTIN_APP_VERSION,
    store: CredentialStore | None = None,
    webview_cache_dirs: list[Path] | None = None,
) -> dict[str, Any]:
    """Dispatch table-driven reinstall cleanup mode."""
    handler = _MODE_HANDLERS.get(str(mode or "").strip().lower())
    if handler is None:
        return {"ok": False, "error": "UNKNOWN_CLEANUP_MODE", "mode": str(mode)}
    cred_store = store if store is not None else default_credential_store()
    caches = list(webview_cache_dirs or [])
    return handler(Path(data_root).expanduser(), builtin_version, cred_store, caches)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Xuanwu AI Personal Solo reinstall and upgrade cleaner")
    parser.add_argument("--mode", required=True, choices=sorted(_MODE_HANDLERS.keys()))
    parser.add_argument("--data-root", required=True)
    parser.add_argument("--builtin-version", default=BUILTIN_APP_VERSION)
    parser.add_argument("--webview-cache-dir", action="append", default=[])
    args = parser.parse_args(argv)
    cache_dirs = [Path(p).expanduser() for p in args.webview_cache_dir if str(p).strip()]
    result = run_cleanup_mode(
        args.mode,
        Path(args.data_root),
        builtin_version=args.builtin_version,
        webview_cache_dirs=cache_dirs,
    )
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
