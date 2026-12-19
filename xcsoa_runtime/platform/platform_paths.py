"""Table-driven cross-platform path resolver for Xuanwu AI (macOS / Windows / Linux).

Strictly zero elif chains, <= 4 branches per function, zero Emoji.
Supports explicit override via XUANWU_DATA_DIR and edition isolation
between enterprise and personal_solo installations.
"""

from __future__ import annotations

import os
from pathlib import Path, PureWindowsPath
import re
import sys
from typing import Callable
import urllib.parse

_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")


def sqlite_readonly_uri(db_path: Path | str, *, immutable: bool = True) -> str:
    """Build an RFC 3986 cross-platform SQLite read-only URI (handles Windows drives & spaces)."""
    raw = str(db_path)
    suffix = "?mode=ro&immutable=1" if immutable else "?mode=ro"
    if _WIN_DRIVE_RE.match(raw):
        normalized = PureWindowsPath(raw).as_posix()
        encoded = urllib.parse.quote(normalized, safe="/:")
        return f"file:///{encoded}{suffix}"
    return f"{Path(raw).resolve().as_uri()}{suffix}"

EDITION_APP_FOLDER: dict[str, str] = {
    "enterprise": "XuanwuAI",
    "personal_solo": "XuanwuAI-Personal",
}

LINUX_APP_FOLDER: dict[str, str] = {
    "enterprise": "xuanwu-ai",
    "personal_solo": "xuanwu-ai-personal",
}


def _normalize_platform(platform_name: str | None) -> str:
    raw = str(platform_name or sys.platform).strip().lower()
    if raw.startswith("darwin"):
        return "darwin"
    if raw.startswith("win") or raw.startswith("cygwin"):
        return "win32"
    return "linux"


def _normalize_edition(edition: str | None) -> str:
    raw = str(edition or os.environ.get("XUANWU_EDITION", "personal_solo")).strip().lower()
    return raw if raw in EDITION_APP_FOLDER else "personal_solo"


def _darwin_data_root(home: Path, edition: str, env: dict[str, str]) -> Path:
    _ = env
    return home / "Library" / "Application Support" / EDITION_APP_FOLDER[edition]


def _win32_data_root(home: Path, edition: str, env: dict[str, str]) -> Path:
    local_app = env.get("LOCALAPPDATA", "").strip()
    base = Path(local_app) if local_app else (home / "AppData" / "Local")
    return base / EDITION_APP_FOLDER[edition]


def _linux_data_root(home: Path, edition: str, env: dict[str, str]) -> Path:
    xdg = env.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg) if xdg else (home / ".local" / "share")
    return base / LINUX_APP_FOLDER[edition]


_DATA_ROOT_RESOLVERS: dict[str, Callable[[Path, str, dict[str, str]], Path]] = {
    "darwin": _darwin_data_root,
    "win32": _win32_data_root,
    "linux": _linux_data_root,
}

_CONFIG_SUBDIR: dict[str, str] = {
    "darwin": "config",
    "win32": "config",
    "linux": "config",
}

_LOGS_SUBDIR: dict[str, str] = {
    "darwin": "logs",
    "win32": "logs",
    "linux": "logs",
}

_BUNDLED_PYTHON_REL: dict[str, tuple[str, ...]] = {
    "darwin": ("runtime", "python", "bin", "python3"),
    "win32": ("runtime", "python", "python.exe"),
    "linux": ("runtime", "python", "bin", "python3"),
}

_BUNDLED_LLAMA_REL: dict[str, tuple[str, ...]] = {
    "darwin": ("runtime", "llama", "llama-server"),
    "win32": ("runtime", "llama", "llama-server.exe"),
    "linux": ("runtime", "llama", "llama-server"),
}


class XuanwuPlatformPaths:
    """Resolve standard data, config, log, and bundled runtime locations."""

    def __init__(
        self,
        edition: str | None = None,
        platform_name: str | None = None,
        env: dict[str, str] | None = None,
        home_dir: Path | None = None,
        resources_dir: Path | None = None,
    ) -> None:
        self.platform = _normalize_platform(platform_name)
        self.edition = _normalize_edition(edition)
        self._env = dict(os.environ) if env is None else dict(env)
        self._home = home_dir if home_dir is not None else Path.home()
        self._resources = resources_dir

    def data_root(self) -> Path:
        override = self._env.get("XUANWU_DATA_DIR", "").strip()
        if override:
            return Path(override).expanduser()
        studio_override = self._env.get("XUANWU_STUDIO_DATA_DIR", "").strip()
        if studio_override:
            return Path(studio_override).expanduser()
        return _DATA_ROOT_RESOLVERS[self.platform](self._home, self.edition, self._env)

    def config_root(self) -> Path:
        override = self._env.get("XUANWU_CONFIG_DIR", "").strip()
        if override:
            return Path(override).expanduser()
        return self.data_root() / _CONFIG_SUBDIR[self.platform]

    def logs_root(self) -> Path:
        override = self._env.get("XUANWU_LOGS_DIR", "").strip()
        if override:
            return Path(override).expanduser()
        return self.data_root() / _LOGS_SUBDIR[self.platform]

    def locks_root(self) -> Path:
        return self.data_root() / "locks"

    def runtime_root(self) -> Path:
        if self._resources is not None:
            return self._resources
        env_res = self._env.get("XUANWU_RESOURCES_DIR", "").strip()
        if env_res:
            return Path(env_res).expanduser()
        return Path(__file__).resolve().parents[2]

    def bundled_python_path(self) -> Path:
        return self.runtime_root().joinpath(*_BUNDLED_PYTHON_REL[self.platform])

    def bundled_llama_server_path(self) -> Path:
        return self.runtime_root().joinpath(*_BUNDLED_LLAMA_REL[self.platform])

    def bundled_models_dir(self) -> Path:
        return self.runtime_root() / "models"

    def bundled_scripts_dir(self) -> Path:
        return self.runtime_root() / "scripts"

    def ensure_dirs(self) -> dict[str, Path]:
        dirs = {
            "data": self.data_root(),
            "config": self.config_root(),
            "logs": self.logs_root(),
            "locks": self.locks_root(),
        }
        for path in dirs.values():
            path.mkdir(parents=True, exist_ok=True)
        return dirs
