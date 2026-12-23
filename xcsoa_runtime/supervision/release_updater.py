"""WP-44.0-6: Dual-track release updater FSM and loopback Bearer-authed control API.

Reuses `ops/studio_product_install.py` for launchd immutable releases and supports sandboxed
directory staging (`stage -> verify -> activate -> 15s health probe -> auto-rollback`).
Slow path (`prepare-relaunch`) executes `PRAGMA wal_checkpoint(TRUNCATE)` and terminates all
active external MCP subprocess trees before Tauri `.dmg` / `.exe` swaps binaries.
Zero `elif`, every function `<= 4` AST branches, 0 Emoji.
"""
from __future__ import annotations

import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import tarfile
import threading
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import parse_qs, urlparse
import urllib.request
import uuid
import zipfile

from xcsoa_runtime.execution.fault_bulkhead import BulkheadWorkerPool, get_default_bulkhead_pool
from xcsoa_runtime.workspace.fault_receipt_and_lineage import recall_message_or_fault_lineage
from xcsoa_runtime.workspace.weekly_html_hydration_fsm import (
    DEFAULT_WEEKLY_PERSPECTIVE,
    export_weekly_html_snapshot,
    get_weekly_html_live_state,
)

DEFAULT_GITHUB_REPO = "Anti-entropy-Creative-Studio/xuanwu-ai"
DEFAULT_HEALTH_TIMEOUT_S = 15.0
DEFAULT_UPDATE_CHANNEL = "stable"
PERSONAL_CURRENT_VERSION = "1.0.6.2-personal-solo"
HOTPATCH_ASSET_NAME = "xuanwu_personal_hotpatch.zip"
MANIFEST_ASSET_NAME = "xuanwu_release_manifest.json"

UPDATE_CHANNEL_ENDPOINTS: Mapping[str, str] = {
    "stable": "releases/latest",
    "canary": "releases?per_page=10",
}

UPDATER_STATE_TABLE: Mapping[tuple[str, str], str] = {
    ("IDLE", "CHECK"): "CHECKING",
    ("CHECKING", "DONE"): "IDLE",
    ("CHECKING", "FAIL"): "IDLE",
    ("IDLE", "STAGE"): "STAGING",
    ("STAGING", "STAGED"): "VERIFYING",
    ("STAGING", "FAIL"): "IDLE",
    ("VERIFYING", "VERIFIED"): "ACTIVATING",
    ("VERIFYING", "FAIL"): "ROLLED_BACK",
    ("ACTIVATING", "HEALTHY"): "IDLE",
    ("ACTIVATING", "UNHEALTHY"): "ROLLED_BACK",
    ("ROLLED_BACK", "RESET"): "IDLE",
    ("ROLLED_BACK", "CHECK"): "CHECKING",
    ("ROLLED_BACK", "STAGE"): "STAGING",
}


def read_github_pat_0600(token_path: str | Path | None) -> str:
    """Read an optional GitHub Fine-Grained PAT from a strictly owner-only `0600` regular file."""
    if token_path is None:
        return ""
    path = Path(token_path).expanduser().absolute()
    st = path.lstat()
    posix_bad = hasattr(os, "getuid") and (st.st_uid != os.getuid() or bool(st.st_mode & 0o077))
    if path.is_symlink() or not stat.S_ISREG(st.st_mode) or posix_bad:
        raise PermissionError("PAT_FILE_MODE_0600_REQUIRED")
    return path.read_text(encoding="utf-8").strip()


def _parse_semver_tuple(raw: str) -> tuple[int, ...]:
    cleaned = str(raw or "0").strip().lstrip("vV").split("-", 1)[0]
    parts = [p for p in cleaned.split(".") if p.isdigit()]
    return tuple(int(p) for p in parts) if parts else (0,)


def _prerelease_rank(raw: str) -> tuple[int, str]:
    s = str(raw or "").strip().lstrip("vV")
    if "-" not in s:
        return (1, "")
    suffix = s.split("-", 1)[1].lower()
    if suffix == "personal-solo":
        return (1, "")
    return (0, suffix)


def _is_newer_version(latest: str, current: str) -> bool:
    lat_v = _parse_semver_tuple(latest)
    cur_v = _parse_semver_tuple(current)
    if lat_v != cur_v:
        return lat_v > cur_v
    return _prerelease_rank(latest) > _prerelease_rank(current)


def _extract_github_assets_meta(doc: Mapping[str, Any]) -> dict[str, Any]:
    assets = doc.get("assets") if isinstance(doc.get("assets"), list) else []
    hotpatch_url = ""
    hotpatch_sha = ""
    manifest_url = ""
    installer_url = ""
    for item in assets:
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("name") or "")
        dl = str(item.get("browser_download_url") or "")
        if name == HOTPATCH_ASSET_NAME and dl:
            hotpatch_url = dl
            raw_dig = str(item.get("digest") or "")
            hotpatch_sha = raw_dig.split(":", 1)[1].strip() if raw_dig.startswith("sha256:") else ""
        if name == MANIFEST_ASSET_NAME and dl:
            manifest_url = dl
        if (name.endswith(".dmg") or name.endswith("_setup.exe")) and dl and not installer_url:
            installer_url = dl
    return {
        "hotpatch_url": hotpatch_url,
        "hotpatch_sha": hotpatch_sha,
        "manifest_url": manifest_url,
        "installer_url": installer_url,
    }


def _fetch_github_release_manifest(github_repo: str, token_path: str | Path | None, timeout_s: float) -> dict[str, Any]:
    return _fetch_github_release_for_channel(github_repo, token_path, timeout_s, DEFAULT_UPDATE_CHANNEL)


def _normalize_update_channel(channel: str | None) -> str:
    key = str(channel or DEFAULT_UPDATE_CHANNEL).strip().lower()
    if key not in UPDATE_CHANNEL_ENDPOINTS:
        raise ValueError(f"UNKNOWN_UPDATE_CHANNEL:{key}")
    return key


def _select_release_item(data: Any, channel: str) -> dict[str, Any]:
    if isinstance(data, dict):
        return dict(data)
    if isinstance(data, list) and data and isinstance(data[0], dict):
        if channel == "canary":
            return dict(next((r for r in data if isinstance(r, dict) and r.get("prerelease")), data[0]))
        return dict(data[0])
    return {}


def _fetch_github_release_for_channel(
    github_repo: str,
    token_path: str | Path | None,
    timeout_s: float,
    channel: str,
) -> dict[str, Any]:
    eff_channel = _normalize_update_channel(channel)
    url = f"https://api.github.com/repos/{github_repo}/{UPDATE_CHANNEL_ENDPOINTS[eff_channel]}"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "xuanwu-release-updater"}
    token = read_github_pat_0600(token_path)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=max(1.0, float(timeout_s))) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return _select_release_item(data, eff_channel)


def _checkpoint_sqlite_wal(db_path: Path) -> dict[str, Any]:
    if not db_path.is_file():
        return {"path": str(db_path), "status": "MISSING"}
    with contextlib.closing(sqlite3.connect(str(db_path), timeout=5.0)) as conn:
        row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    busy, log_frames, ckpt = (int(row[0]), int(row[1]), int(row[2])) if row else (0, 0, 0)
    return {"path": str(db_path), "status": "OK", "busy": busy, "log_frames": log_frames, "checkpointed": ckpt}


def _safe_extract_zip(raw_bytes: bytes, dest: Path) -> None:
    root = dest.resolve()
    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
        for member in zf.infolist():
            target = (root / member.filename).resolve()
            if not str(target).startswith(str(root) + os.sep) and target != root:
                raise ValueError(f"ARCHIVE_PATH_TRAVERSAL:{member.filename}")
            zf.extract(member, root)


def _safe_extract_tar(raw_bytes: bytes, dest: Path) -> None:
    root = dest.resolve()
    with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            target = (root / member.name).resolve()
            if not str(target).startswith(str(root) + os.sep) and target != root:
                raise ValueError(f"ARCHIVE_PATH_TRAVERSAL:{member.name}")
        tf.extractall(root, filter="data")


def _extract_release_archive(raw_bytes: bytes, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    if zipfile.is_zipfile(io.BytesIO(raw_bytes)):
        _safe_extract_zip(raw_bytes, dest)
        return
    _safe_extract_tar(raw_bytes, dest)


def _read_archive_bytes(
    *,
    archive_bytes: bytes | None,
    archive_path: str | Path | None,
    archive_url: str | None,
    token_path: str | Path | None,
) -> bytes:
    if archive_bytes is not None:
        return bytes(archive_bytes)
    if archive_path is not None:
        return Path(archive_path).read_bytes()
    if archive_url:
        headers = {"User-Agent": "xuanwu-release-updater"}
        token = read_github_pat_0600(token_path)
        if token:
            headers["Authorization"] = f"Bearer {token}"
        with urllib.request.urlopen(urllib.request.Request(archive_url, headers=headers), timeout=30.0) as resp:
            return resp.read()
    raise ValueError("UPDATE_ARCHIVE_SOURCE_REQUIRED")


def _atomic_switch_symlink(link_path: Path, target_dir: Path) -> None:
    link_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_link = link_path.with_name(f".{link_path.name}.{uuid.uuid4().hex[:8]}.tmp")
    os.symlink(str(target_dir), str(tmp_link))
    os.replace(tmp_link, link_path)


def _poll_health(health_check_fn: Callable[[Path], bool] | None, staged_dir: Path, timeout_s: float, poll_s: float) -> tuple[bool, float, str]:
    t0 = time.monotonic()
    if not callable(health_check_fn):
        return True, 0.0, ""
    deadline = t0 + max(0.02, float(timeout_s))
    last_err = "HEALTH_CHECK_RETURNED_FALSE"
    while True:
        try:
            if bool(health_check_fn(staged_dir)):
                return True, round((time.monotonic() - t0) * 1000.0, 3), ""
        except Exception as exc:
            last_err = str(exc) or type(exc).__name__
        if time.monotonic() >= deadline:
            return False, round((time.monotonic() - t0) * 1000.0, 3), last_err
        time.sleep(max(0.005, min(float(poll_s), 0.25)))


def _default_launchd_install_hook(action: str, tag: str, staged_dir: Path, meta: Mapping[str, Any]) -> dict[str, Any]:
    from types import SimpleNamespace
    from ops.studio_product_install import run_step

    if action == "stage":
        ns = SimpleNamespace(
            command="stage", agent=meta["agent"], destination=str(staged_dir),
            scope_receipt=meta.get("scope_receipt"), warm_plan=meta.get("warm_plan"),
            source_files=meta.get("source_files"), python=meta.get("python"),
            owner_manifest=meta.get("owner_manifest"), owner_sha256=meta.get("owner_sha256"),
            commit=tag,
        )
        return run_step(ns)
    return run_step(SimpleNamespace(command=action, stage=staged_dir))


class ReleaseUpdater:
    """Dual-track update controller backed by `UPDATER_STATE_TABLE` and immutable release directories."""

    def __init__(
        self,
        releases_dir: str | Path,
        *,
        active_link: str | Path | None = None,
        current_version: str = "1.0.44.3-turtle",
        current_shell_version: str = "1.0.0",
        github_repo: str = DEFAULT_GITHUB_REPO,
        token_path: str | Path | None = None,
        bulkhead_pool: BulkheadWorkerPool | None = None,
        sqlite_paths: Sequence[str | Path] = (),
        required_release_marker: str = "release_manifest.json",
    ) -> None:
        self.releases_dir = Path(releases_dir).expanduser().absolute()
        self.active_link = Path(active_link).expanduser().absolute() if active_link is not None else (self.releases_dir.parent / "current")
        self.current_version = str(current_version)
        self.current_shell_version = str(current_shell_version)
        self.github_repo = str(github_repo)
        self.token_path = Path(token_path) if token_path is not None else None
        self.bulkhead_pool = bulkhead_pool or get_default_bulkhead_pool()
        self.sqlite_paths = tuple(Path(p) for p in sqlite_paths)
        self.required_release_marker = str(required_release_marker)
        self.state = "IDLE"
        self.history: list[str] = ["IDLE"]
        self._lock = threading.Lock()

    def _transition(self, event: str) -> str:
        nxt = UPDATER_STATE_TABLE.get((self.state, event))
        if nxt is None:
            raise ValueError(f"INVALID_UPDATER_TRANSITION:{self.state}:{event}")
        self.state = nxt
        self.history.append(nxt)
        return nxt

    def active_target(self) -> Path | None:
        if not self.active_link.is_symlink() and not self.active_link.exists():
            return None
        return self.active_link.resolve()

    def check_update(
        self,
        *,
        release_manifest: Mapping[str, Any] | None = None,
        github_repo: str | None = None,
        token_path: str | Path | None = None,
        channel: str = DEFAULT_UPDATE_CHANNEL,
        timeout_s: float = 5.0,
    ) -> dict[str, Any]:
        with self._lock:
            self._transition("CHECK")
            try:
                eff_channel = _normalize_update_channel(channel)
                doc = dict(release_manifest) if isinstance(release_manifest, Mapping) else _fetch_github_release_for_channel(
                    github_repo or self.github_repo, token_path or self.token_path, timeout_s, eff_channel,
                )
                latest = str(doc.get("tag_name") or doc.get("version") or self.current_version).strip()
                assets_meta = _extract_github_assets_meta(doc)
                min_shell = str(doc.get("min_shell_version") or self.current_shell_version).strip()
                needs_shell = bool(doc.get("requires_shell_installer") or _is_newer_version(min_shell, self.current_shell_version))
                avail = _is_newer_version(latest, self.current_version)
                archive_url = str(doc.get("archive_url") or assets_meta["hotpatch_url"] or doc.get("tarball_url") or "")
                archive_sha = str(doc.get("archive_sha256") or assets_meta["hotpatch_sha"] or "")
                self._transition("DONE")
                return {
                    "ok": True,
                    "state": self.state,
                    "channel": eff_channel,
                    "github_repo": str(github_repo or self.github_repo),
                    "current_version": self.current_version,
                    "latest_version": latest,
                    "update_available": avail,
                    "requires_shell_installer": needs_shell,
                    "fast_path_eligible": bool(avail and not needs_shell),
                    "archive_url": archive_url,
                    "archive_sha256": archive_sha,
                    "manifest_url": assets_meta["manifest_url"],
                    "installer_url": str(doc.get("installer_url") or assets_meta["installer_url"] or doc.get("html_url") or ""),
                    "notes": str(doc.get("body") or doc.get("notes") or "")[:600],
                }
            except Exception as exc:
                self._transition("FAIL")
                return {"ok": False, "state": self.state, "reason": str(exc) or type(exc).__name__}

    def prepare_relaunch(
        self,
        *,
        sqlite_paths: Sequence[str | Path] | None = None,
        wait_timeout: float = 3.0,
    ) -> dict[str, Any]:
        """Drain single-writer SQLite WAL files and terminate all active child subprocess trees."""
        targets = tuple(Path(p) for p in sqlite_paths) if sqlite_paths is not None else self.sqlite_paths
        checkpoints = [_checkpoint_sqlite_wal(p) for p in targets]
        killed = self.bulkhead_pool.kill_all_active(wait_timeout=wait_timeout)
        return {"ok": True, "checkpointed_dbs": checkpoints, "killed_subprocesses": killed}

    def _stage_payload(
        self,
        *,
        tag: str,
        staged_dir: Path,
        archive_bytes: bytes | None,
        archive_path: str | Path | None,
        archive_url: str | None,
        expected_sha256: str,
        install_hook: Callable[..., Any] | None,
        install_meta: Mapping[str, Any] | None,
    ) -> str:
        if callable(install_hook):
            install_hook("stage", tag, staged_dir, install_meta or {})
            return expected_sha256
        raw = _read_archive_bytes(archive_bytes=archive_bytes, archive_path=archive_path, archive_url=archive_url, token_path=self.token_path)
        actual_sha = hashlib.sha256(raw).hexdigest()
        if expected_sha256 and actual_sha.lower() != str(expected_sha256).strip().lower():
            raise ValueError("UPDATE_SHA256_MISMATCH")
        tmp_dir = self.releases_dir / f".stage-{tag}-{uuid.uuid4().hex[:8]}"
        _extract_release_archive(raw, tmp_dir)
        os.rename(tmp_dir, staged_dir)
        return actual_sha

    def _verify_staged_dir(self, staged_dir: Path, *, has_install_hook: bool) -> None:
        if has_install_hook:
            return
        if self.required_release_marker and not (staged_dir / self.required_release_marker).is_file():
            raise ValueError("STAGED_RELEASE_MARKER_MISSING")

    def _rollback_target(
        self,
        *,
        tag: str,
        staged_dir: Path,
        previous: Path | None,
        install_hook: Callable[..., Any] | None,
        install_meta: Mapping[str, Any] | None,
    ) -> None:
        if callable(install_hook):
            install_hook("rollback", tag, staged_dir, install_meta or {})
            return
        if previous is not None:
            _atomic_switch_symlink(self.active_link, previous)

    def _activate_and_rollback_on_failure(
        self,
        *,
        tag: str,
        staged_dir: Path,
        previous: Path | None,
        health_check_fn: Callable[[Path], bool] | None,
        health_timeout_s: float,
        poll_interval_s: float,
        install_hook: Callable[..., Any] | None,
        install_meta: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        prev_tag = previous.name if previous is not None else ""
        if callable(install_hook):
            install_hook("activate", tag, staged_dir, install_meta or {})
        else:
            _atomic_switch_symlink(self.active_link, staged_dir)
        healthy, elapsed_ms, err = _poll_health(health_check_fn, staged_dir, health_timeout_s, poll_interval_s)
        if healthy:
            self._transition("HEALTHY")
            self.current_version = tag
            return {"ok": True, "status": "ACTIVATED", "state": self.state, "active_tag": tag, "previous_tag": prev_tag, "health_elapsed_ms": elapsed_ms}
        self._rollback_target(tag=tag, staged_dir=staged_dir, previous=previous, install_hook=install_hook, install_meta=install_meta)
        self._transition("UNHEALTHY")
        return {"ok": False, "status": "ROLLED_BACK", "state": self.state, "active_tag": prev_tag, "failed_tag": tag, "health_elapsed_ms": elapsed_ms, "reason": err}

    def apply_fast_update(
        self,
        *,
        tag: str,
        archive_bytes: bytes | None = None,
        archive_path: str | Path | None = None,
        archive_url: str | None = None,
        expected_sha256: str = "",
        sqlite_paths: Sequence[str | Path] | None = None,
        health_check_fn: Callable[[Path], bool] | None = None,
        health_timeout_s: float = DEFAULT_HEALTH_TIMEOUT_S,
        poll_interval_s: float = 0.05,
        use_launchd_installer: bool = False,
        install_hook: Callable[..., Any] | None = None,
        install_meta: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run `stage -> verify -> drain -> activate -> health probe (15s auto-rollback)`."""
        clean_tag = str(tag or "").strip()
        eff_hook = _default_launchd_install_hook if (use_launchd_installer and install_hook is None) else install_hook
        with self._lock:
            self.releases_dir.mkdir(parents=True, exist_ok=True)
            staged_dir = self.releases_dir / clean_tag
            previous = self.active_target()
            self._transition("STAGE")
            try:
                sha_hex = self._stage_payload(
                    tag=clean_tag, staged_dir=staged_dir, archive_bytes=archive_bytes,
                    archive_path=archive_path, archive_url=archive_url,
                    expected_sha256=expected_sha256, install_hook=eff_hook, install_meta=install_meta,
                )
                self._transition("STAGED")
                self._verify_staged_dir(staged_dir, has_install_hook=callable(eff_hook))
                self.prepare_relaunch(sqlite_paths=sqlite_paths)
                self._transition("VERIFIED")
            except Exception as exc:
                self._transition("FAIL")
                return {"ok": False, "status": "STAGE_FAILED", "state": self.state, "tag": clean_tag, "reason": str(exc) or type(exc).__name__}
            res = self._activate_and_rollback_on_failure(
                tag=clean_tag, staged_dir=staged_dir, previous=previous,
                health_check_fn=health_check_fn, health_timeout_s=health_timeout_s,
                poll_interval_s=poll_interval_s, install_hook=eff_hook, install_meta=install_meta,
            )
            res["archive_sha256"] = sha_hex
            return res


def _is_bearer_authorized(headers: Mapping[str, str], expected_token: str) -> bool:
    if not expected_token:
        return False
    auth = str(headers.get("Authorization") or headers.get("authorization") or "").strip()
    if not auth.startswith("Bearer "):
        return False
    supplied = auth[7:].strip()
    return hmac.compare_digest(supplied.encode("utf-8"), expected_token.encode("utf-8"))


def _route_health(updater: ReleaseUpdater, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    del query, body
    return 200, {"ok": True, "status": "HEALTHY", "version": updater.current_version, "updater_state": updater.state}


def _route_lineage(updater: ReleaseUpdater, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    del updater, body
    key = (query.get("key") or [""])[0]
    jroot = (query.get("journal_root") or [None])[0]
    res = recall_message_or_fault_lineage(key, journal_root=jroot)
    return (200 if res.get("found") else 404), res


def _route_update_check(updater: ReleaseUpdater, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    del query
    res = updater.check_update(
        release_manifest=body.get("release_manifest"),
        github_repo=body.get("github_repo"),
        token_path=body.get("token_path"),
        channel=str(body.get("channel") or DEFAULT_UPDATE_CHANNEL),
    )
    return (200 if res.get("ok") else 502), res


def _route_update_apply_fast(updater: ReleaseUpdater, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    del query
    res = updater.apply_fast_update(
        tag=str(body.get("tag") or ""),
        archive_path=body.get("archive_path"),
        archive_url=body.get("archive_url"),
        expected_sha256=str(body.get("expected_sha256") or ""),
        health_timeout_s=float(body.get("health_timeout_s") or DEFAULT_HEALTH_TIMEOUT_S),
    )
    return (200 if res.get("ok") else 500), res


def _route_update_prepare_relaunch(updater: ReleaseUpdater, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    del query
    res = updater.prepare_relaunch(sqlite_paths=body.get("sqlite_paths"))
    return 200, res


def _q_first(query: Mapping[str, list[str]], key: str, default: str = "") -> str:
    vals = query.get(key)
    return str(vals[0]) if vals else default


def _parse_bool_param(raw: Any) -> bool:
    return str(raw or "").strip().lower() in ("1", "true", "yes", "on")


def _resolve_loopback_is_leader(query: Mapping[str, list[str]]) -> bool:
    raw = _q_first(query, "is_leader").strip()
    return _parse_bool_param(raw) if raw else True


def _resolve_edition_param(query: Mapping[str, list[str]]) -> str:
    return _q_first(query, "edition_mode") or _q_first(query, "edition") or "enterprise"


def _route_update_status(updater: ReleaseUpdater, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    del query, body
    target = updater.active_target()
    return 200, {
        "ok": True,
        "current_version": updater.current_version,
        "current_shell_version": updater.current_shell_version,
        "updater_state": updater.state,
        "github_repo": updater.github_repo,
        "active_target": str(target) if target is not None else "",
        "channels": list(UPDATE_CHANNEL_ENDPOINTS.keys()),
    }


def _route_weekly_html_live(updater: ReleaseUpdater, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    del updater, body
    params = {
        "journal_root": _q_first(query, "journal_root") or None,
        "period_key": _q_first(query, "period_key") or None,
        "perspective": _q_first(query, "perspective", DEFAULT_WEEKLY_PERSPECTIVE),
        "scope_key": _q_first(query, "scope_key", "default"),
        "chat_type": _q_first(query, "chat_type", "p2p"),
        "is_leader": _resolve_loopback_is_leader(query),
        "edition_mode": _resolve_edition_param(query),
        "since_rev": int(_q_first(query, "since_rev", "0") or 0),
        "include_html": _parse_bool_param(_q_first(query, "include_html")),
        "format": _q_first(query, "format", "json"),
    }
    return get_weekly_html_live_state(params)


def _route_weekly_html_export(updater: ReleaseUpdater, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    del updater, query
    return export_weekly_html_snapshot(body)


def _route_model_route_presets(updater: ReleaseUpdater, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    del updater, body
    from xcsoa_runtime.model_provider.cloud_route_presets import (
        DEFAULT_ROUTE_MODE,
        list_public_provider_presets,
        resolve_cloud_provider_route,
    )
    route_mode = _q_first(query, "route_mode", DEFAULT_ROUTE_MODE)
    preset_id = _q_first(query, "preset_id", "qwen_dashscope")
    try:
        resolved = resolve_cloud_provider_route(route_mode=route_mode, preset_id=preset_id, require_auth=False).to_public_dict()
        return 200, {"ok": True, "presets": list_public_provider_presets(), "resolved_route": resolved}
    except ValueError as exc:
        return 400, {"ok": False, "error": str(exc)}


def _encode_control_api_response(payload: Mapping[str, Any]) -> tuple[str, bytes]:
    sse_body = payload.get("_sse_body")
    if isinstance(sse_body, str):
        return "text/event-stream; charset=utf-8", sse_body.encode("utf-8")
    return "application/json; charset=utf-8", (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")


_API_ROUTES: Mapping[tuple[str, str], Callable[..., tuple[int, dict[str, Any]]]] = {
    ("GET", "/health"): _route_health,
    ("GET", "/api/v1/health"): _route_health,
    ("GET", "/api/v1/telemetry/lineage"): _route_lineage,
    ("GET", "/api/v1/weekly-html/live"): _route_weekly_html_live,
    ("GET", "/api/v1/workspace/weekly-html/live"): _route_weekly_html_live,
    ("GET", "/api/v1/reports/live-state"): _route_weekly_html_live,
    ("POST", "/api/v1/workspace/weekly-html/export"): _route_weekly_html_export,
    ("GET", "/api/v1/system/model-routes/presets"): _route_model_route_presets,
    ("GET", "/api/v1/system/update/status"): _route_update_status,
    ("POST", "/api/v1/system/update/check"): _route_update_check,
    ("POST", "/api/v1/system/update/apply-fast"): _route_update_apply_fast,
    ("POST", "/api/v1/system/update/prepare-relaunch"): _route_update_prepare_relaunch,
}


def dispatch_control_api_request(
    *,
    method: str,
    raw_path: str,
    headers: Mapping[str, str],
    body_bytes: bytes,
    updater: ReleaseUpdater,
    auth_token: str,
) -> tuple[int, dict[str, Any]]:
    """Table-driven loopback control API router requiring Bearer auth for all `/api/v1/*` routes."""
    parsed = urlparse(raw_path)
    route_key = (str(method or "").upper(), parsed.path)
    if parsed.path.startswith("/api/v1/") and not _is_bearer_authorized(headers, auth_token):
        return 401, {"ok": False, "error": "UNAUTHORIZED"}
    handler = _API_ROUTES.get(route_key)
    if handler is None:
        return 404, {"ok": False, "error": "NOT_FOUND"}
    body = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
    return handler(updater, parse_qs(parsed.query), body if isinstance(body, dict) else {})


class _ControlApiHandler(BaseHTTPRequestHandler):
    updater: ReleaseUpdater
    auth_token: str

    def log_message(self, format: str, *args: Any) -> None:
        del format, args

    def _serve(self, method: str) -> None:
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(max(0, min(length, 1048576))) if length > 0 else b""
        status, payload = dispatch_control_api_request(
            method=method, raw_path=self.path, headers=dict(self.headers.items()),
            body_bytes=raw, updater=self.updater, auth_token=self.auth_token,
        )
        content_type, encoded = _encode_control_api_response(payload)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:
        self._serve("GET")

    def do_POST(self) -> None:
        self._serve("POST")


def start_loopback_control_api(
    updater: ReleaseUpdater,
    *,
    auth_token: str,
    port: int = 0,
) -> tuple[ThreadingHTTPServer, threading.Thread, int]:
    """Bind the loopback-only (`127.0.0.1`) control API server on a background daemon thread."""
    handler_cls = type(
        "_BoundControlApiHandler",
        (_ControlApiHandler,),
        {"updater": updater, "auth_token": str(auth_token)},
    )
    server = ThreadingHTTPServer(("127.0.0.1", int(port)), handler_cls)
    actual_port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True, name="xuanwu-control-api")
    thread.start()
    return server, thread, actual_port


def _atomic_write_overlay_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    tmp.write_text(json.dumps(dict(payload), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _read_json_safe(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
        return dict(obj) if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _inject_os_truststore_quiet() -> None:
    try:
        import truststore

        truststore.inject_into_ssl()
    except Exception:
        return


def _fetch_manifest_overlay_meta(manifest_url: str, token_path: str | Path | None) -> dict[str, Any]:
    if not manifest_url:
        return {}
    try:
        headers = {"User-Agent": "xuanwu-release-updater"}
        token = read_github_pat_0600(token_path)
        if token:
            headers["Authorization"] = f"Bearer {token}"
        with urllib.request.urlopen(urllib.request.Request(manifest_url, headers=headers), timeout=8.0) as resp:
            obj = json.loads(resp.read().decode("utf-8"))
            return dict(obj) if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _default_overlay_health_probe(staged_dir: Path) -> bool:
    has_www = (staged_dir / "www" / "index.html").is_file()
    has_src = (staged_dir / "xcsoa_runtime" / "personal_solo_daemon.py").is_file() or (
        staged_dir / "src" / "xcsoa_runtime" / "personal_solo_daemon.py"
    ).is_file()
    return bool(has_www or has_src)


def _discover_user_sqlite_dbs(data_root: Path) -> tuple[Path, ...]:
    ws_dir = data_root / "R3" / "Workspace"
    if not ws_dir.is_dir():
        return ()
    return tuple(sorted(p for p in ws_dir.glob("*.sqlite") if p.is_file()))


def _resolve_overlay_src_dir(staged_dir: Path) -> Path:
    nested = staged_dir / "src"
    return nested if (nested / "xcsoa_runtime").is_dir() else staged_dir


class PersonalOverlayManager:
    """User-space `releases/<tag>/` overlay updater for Personal Solo (.app/.exe stays read-only)."""

    def __init__(
        self,
        data_root: str | Path,
        *,
        builtin_version: str = PERSONAL_CURRENT_VERSION,
        github_repo: str = "",
        channel: str = "",
        token_path: str | Path | None = None,
    ) -> None:
        self.data_root = Path(data_root).expanduser().absolute()
        self.releases_dir = self.data_root / "releases"
        self.active_json = self.releases_dir / "active_release.json"
        self.previous_json = self.releases_dir / "previous_release.json"
        self.builtin_version = str(builtin_version or PERSONAL_CURRENT_VERSION)
        self.token_path = Path(token_path) if token_path is not None else None
        cfg = _read_json_safe(self.data_root / "config" / "onboarding_config.json")
        self.github_repo = str(github_repo or cfg.get("github_repo") or DEFAULT_GITHUB_REPO).strip()
        raw_ch = str(channel or cfg.get("update_channel") or DEFAULT_UPDATE_CHANNEL).strip().lower()
        self.channel = raw_ch if raw_ch in UPDATE_CHANNEL_ENDPOINTS else DEFAULT_UPDATE_CHANNEL

    def active_pointer(self) -> dict[str, Any]:
        return _read_json_safe(self.active_json)

    def previous_pointer(self) -> dict[str, Any]:
        return _read_json_safe(self.previous_json)

    def current_version(self) -> str:
        ptr = self.active_pointer()
        return str(ptr.get("tag") or self.builtin_version)

    def status(self) -> dict[str, Any]:
        ptr = self.active_pointer()
        prev = self.previous_pointer()
        return {
            "ok": True,
            "current_version": self.current_version(),
            "builtin_version": self.builtin_version,
            "active_tag": str(ptr.get("tag") or "builtin"),
            "previous_tag": str(prev.get("tag") or ""),
            "www_dir": str(ptr.get("www_dir") or ""),
            "src_dir": str(ptr.get("src_dir") or ""),
            "github_repo": self.github_repo,
            "channel": self.channel,
            "channels": list(UPDATE_CHANNEL_ENDPOINTS.keys()),
        }

    def _build_updater(self, *, github_repo: str = "", required_marker: str = "") -> ReleaseUpdater:
        return ReleaseUpdater(
            self.releases_dir,
            active_link=self.releases_dir / "current",
            current_version=self.current_version(),
            current_shell_version="1.0.1",
            github_repo=github_repo or self.github_repo,
            token_path=self.token_path,
            sqlite_paths=_discover_user_sqlite_dbs(self.data_root),
            required_release_marker=required_marker,
        )

    def check(
        self,
        *,
        channel: str = "",
        github_repo: str = "",
        release_manifest: Mapping[str, Any] | None = None,
        timeout_s: float = 8.0,
    ) -> dict[str, Any]:
        _inject_os_truststore_quiet()
        eff_repo = str(github_repo or self.github_repo).strip() or DEFAULT_GITHUB_REPO
        eff_ch = str(channel or self.channel).strip().lower()
        updater = self._build_updater(github_repo=eff_repo)
        res = updater.check_update(
            release_manifest=release_manifest,
            github_repo=eff_repo,
            channel=eff_ch,
            timeout_s=timeout_s,
        )
        if res.get("ok") and res.get("manifest_url") and not res.get("archive_sha256"):
            m_doc = _fetch_manifest_overlay_meta(str(res["manifest_url"]), self.token_path)
            res["archive_sha256"] = str(m_doc.get("archive_sha256") or "")
            if m_doc.get("requires_shell_installer"):
                res["requires_shell_installer"] = True
                res["fast_path_eligible"] = False
        res["active_tag"] = str(self.active_pointer().get("tag") or "builtin")
        res["previous_tag"] = str(self.previous_pointer().get("tag") or "")
        return res

    def _record_overlay_pointers(self, tag: str, staged_dir: Path, sha_hex: str, channel: str, repo: str) -> dict[str, Any]:
        prev_existing = self.active_pointer()
        prev_record = prev_existing if prev_existing else {
            "tag": "builtin",
            "www_dir": "",
            "src_dir": "",
            "channel": self.channel,
            "github_repo": self.github_repo,
        }
        _atomic_write_overlay_json(self.previous_json, prev_record)
        www_dir = staged_dir / "www"
        src_dir = _resolve_overlay_src_dir(staged_dir)
        active_record = {
            "tag": tag,
            "release_dir": str(staged_dir),
            "www_dir": str(www_dir) if www_dir.is_dir() else "",
            "src_dir": str(src_dir) if (src_dir / "xcsoa_runtime").is_dir() else "",
            "archive_sha256": sha_hex,
            "channel": channel,
            "github_repo": repo,
            "activated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        _atomic_write_overlay_json(self.active_json, active_record)
        return active_record

    def _restore_pointer_on_rollback(self, prev_record: Mapping[str, Any]) -> str:
        prev_tag = str(prev_record.get("tag") or "builtin")
        if prev_tag == "builtin" or not prev_record.get("release_dir"):
            self.active_json.unlink(missing_ok=True)
            return "builtin"
        _atomic_write_overlay_json(self.active_json, prev_record)
        return prev_tag

    def apply_fast(
        self,
        *,
        tag: str = "",
        archive_bytes: bytes | None = None,
        archive_path: str | Path | None = None,
        archive_url: str | None = None,
        expected_sha256: str = "",
        channel: str = "",
        github_repo: str = "",
        release_manifest: Mapping[str, Any] | None = None,
        health_check_fn: Callable[[Path], bool] | None = None,
        health_timeout_s: float = DEFAULT_HEALTH_TIMEOUT_S,
        poll_interval_s: float = 0.05,
    ) -> dict[str, Any]:
        _inject_os_truststore_quiet()
        eff_repo = str(github_repo or self.github_repo).strip() or DEFAULT_GITHUB_REPO
        eff_ch = str(channel or self.channel).strip().lower()
        target_tag = str(tag or "").strip()
        src_url = archive_url
        sha = str(expected_sha256 or "").strip()
        if archive_bytes is None and archive_path is None and not src_url:
            chk = self.check(channel=eff_ch, github_repo=eff_repo, release_manifest=release_manifest)
            if not chk.get("ok"):
                return {"ok": False, "status": "CHECK_FAILED", "reason": chk.get("reason", "CHECK_ERROR")}
            if chk.get("requires_shell_installer"):
                return {"ok": False, "status": "REQUIRES_SHELL_INSTALLER", "installer_url": chk.get("installer_url", ""), "latest_version": chk.get("latest_version", "")}
            target_tag = target_tag or str(chk.get("latest_version") or "")
            src_url = str(chk.get("archive_url") or "")
            sha = sha or str(chk.get("archive_sha256") or "")
        return self._execute_overlay_apply(
            tag=target_tag,
            archive_bytes=archive_bytes,
            archive_path=archive_path,
            archive_url=src_url,
            expected_sha256=sha,
            channel=eff_ch,
            github_repo=eff_repo,
            health_check_fn=health_check_fn or _default_overlay_health_probe,
            health_timeout_s=health_timeout_s,
            poll_interval_s=poll_interval_s,
        )

    def _execute_overlay_apply(
        self,
        *,
        tag: str,
        archive_bytes: bytes | None,
        archive_path: str | Path | None,
        archive_url: str | None,
        expected_sha256: str,
        channel: str,
        github_repo: str,
        health_check_fn: Callable[[Path], bool],
        health_timeout_s: float,
        poll_interval_s: float,
    ) -> dict[str, Any]:
        prev_snapshot = self.active_pointer() or {"tag": "builtin"}
        updater = self._build_updater(github_repo=github_repo, required_marker="")
        staged_target = self.releases_dir / tag
        if staged_target.exists():
            import shutil

            shutil.rmtree(staged_target)
        res = updater.apply_fast_update(
            tag=tag,
            archive_bytes=archive_bytes,
            archive_path=archive_path,
            archive_url=archive_url,
            expected_sha256=expected_sha256,
            health_check_fn=health_check_fn,
            health_timeout_s=health_timeout_s,
            poll_interval_s=poll_interval_s,
        )
        if not res.get("ok"):
            self._restore_pointer_on_rollback(prev_snapshot)
            res["active_tag"] = str(prev_snapshot.get("tag") or "builtin")
            return res
        active_rec = self._record_overlay_pointers(tag, staged_target, str(res.get("archive_sha256") or ""), channel, github_repo)
        res["overlay"] = active_rec
        res["previous_tag"] = str(prev_snapshot.get("tag") or "builtin")
        res["reload_required"] = True
        return res

    def rollback(self) -> dict[str, Any]:
        prev = self.previous_pointer()
        cur_tag = self.current_version()
        if not prev:
            self.active_json.unlink(missing_ok=True)
            return {
                "ok": True,
                "status": "ROLLED_BACK",
                "active_tag": "builtin",
                "previous_tag": cur_tag,
                "reload_required": True,
                "message": "已恢复至安装包出厂内置基线版本",
            }
        restored = self._restore_pointer_on_rollback(prev)
        return {
            "ok": True,
            "status": "ROLLED_BACK",
            "active_tag": restored,
            "previous_tag": cur_tag,
            "reload_required": True,
            "message": f"已一键回滚至版本 {restored}",
        }


def _dispatch_personal_cli_action(action: str, mgr: PersonalOverlayManager, payload: Mapping[str, Any]) -> dict[str, Any]:
    table: Mapping[str, Callable[[], dict[str, Any]]] = {
        "status": mgr.status,
        "check": lambda: mgr.check(
            channel=str(payload.get("channel") or ""),
            github_repo=str(payload.get("github_repo") or ""),
            release_manifest=payload.get("release_manifest"),
        ),
        "apply-fast": lambda: mgr.apply_fast(
            tag=str(payload.get("tag") or ""),
            archive_path=payload.get("archive_path"),
            archive_url=payload.get("archive_url"),
            expected_sha256=str(payload.get("expected_sha256") or ""),
            channel=str(payload.get("channel") or ""),
            github_repo=str(payload.get("github_repo") or ""),
            release_manifest=payload.get("release_manifest"),
        ),
        "rollback": mgr.rollback,
    }
    fn = table.get(action)
    if fn is None:
        return {"ok": False, "error": f"UNKNOWN_UPDATER_ACTION:{action}"}
    return fn()


def _run_personal_cli(argv: Sequence[str]) -> int:
    import sys
    from xcsoa_runtime.platform.platform_paths import XuanwuPlatformPaths

    action = argv[1] if len(argv) > 1 else "status"
    raw_in = sys.stdin.read().strip() if not sys.stdin.isatty() else ""
    payload = json.loads(raw_in) if raw_in else {}
    data_root = XuanwuPlatformPaths(edition="personal_solo").data_root()
    mgr = PersonalOverlayManager(
        data_root,
        github_repo=str(payload.get("github_repo") or ""),
        channel=str(payload.get("channel") or ""),
    )
    out = _dispatch_personal_cli_action(action, mgr, payload if isinstance(payload, Mapping) else {})
    print(json.dumps(out, ensure_ascii=False))
    return 0 if out.get("ok") else 1


if __name__ == "__main__":
    import sys

    if len(sys.argv) >= 2 and sys.argv[1] == "--personal-cli":
        sys.exit(_run_personal_cli(sys.argv[1:]))
