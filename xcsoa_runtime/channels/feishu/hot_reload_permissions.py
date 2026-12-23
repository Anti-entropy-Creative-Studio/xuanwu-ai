"""Zero-Restart Mtime-Cached Runtime Permissions, Card Allowlist & Choreography Policy Loader.

Supports hot-reloading declarative permissions, card allowlists, audience choreography, and feature flags
from built-in `runtime_permissions_and_cards_v1.json` overlaid with an optional 0600 runtime override JSON
(`<XUANWU_DATA_ROOT>/config/runtime_permissions_override.json` or `XUANWU_RUNTIME_PERMISSIONS_OVERRIDE`),
without mutating immutable `release/` binaries or breaking the 26,959-byte Slot-0 KV-Cache seal.
Zero elif, <= 4 AST branches per function.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import threading
from typing import Any, Mapping

_CACHE_LOCK = threading.RLock()
_MANIFEST_CACHE: dict[str, tuple[tuple[int, int, int, int], dict[str, Any]]] = {}


def _builtin_permissions_path() -> Path:
    return Path(__file__).resolve().parents[2] / "prompts" / "runtime_permissions_and_cards_v1.json"


def _resolve_override_path(data_root: Path | str | None = None) -> Path | None:
    env_p = str(os.environ.get("XUANWU_RUNTIME_PERMISSIONS_OVERRIDE") or "").strip()
    if env_p:
        return Path(env_p).expanduser()
    eff_root = data_root or os.environ.get("XUANWU_DATA_ROOT") or ""
    return (Path(str(eff_root)).expanduser() / "config" / "runtime_permissions_override.json") if str(eff_root).strip() else None


def _stat_sig(path: Path | None) -> tuple[int, int]:
    if path is None or not path.is_file():
        return (0, 0)
    st = path.stat()
    return (int(st.st_mtime_ns), int(st.st_size))


def _read_json_dict_safe(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return {}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {}
    return dict(loaded) if isinstance(loaded, Mapping) else {}


def _merge_single_value(base_val: Any, val: Any) -> Any:
    if isinstance(base_val, Mapping) and isinstance(val, Mapping):
        return {**base_val, **val}
    if isinstance(base_val, list) and isinstance(val, list):
        return list(dict.fromkeys([*base_val, *val]))
    return val


def _merge_manifest_layers(base: Mapping[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, val in override.items():
        merged[key] = _merge_single_value(merged.get(key), val)
    return merged


def load_runtime_permissions_manifest(*, data_root: Path | str | None = None) -> dict[str, Any]:
    """Return hot-reloaded merged runtime permissions manifest keyed by (builtin_stat, override_stat)."""
    base_p = _builtin_permissions_path()
    over_p = _resolve_override_path(data_root)
    cache_key = f"{base_p}::{over_p or ''}"
    sig = (*_stat_sig(base_p), *_stat_sig(over_p))
    with _CACHE_LOCK:
        hit = _MANIFEST_CACHE.get(cache_key)
        if hit is not None and hit[0] == sig:
            return hit[1]
        merged = _merge_manifest_layers(_read_json_dict_safe(base_p), _read_json_dict_safe(over_p))
        _MANIFEST_CACHE[cache_key] = (sig, merged)
        return merged


def load_hot_card_kind_allowlist(kind_group: str = "shared", *, data_root: Path | str | None = None) -> frozenset[str]:
    """Return hot-reloadable card_kind allowlist ('shared' or 'personal_only') without daemon restart."""
    manifest = load_runtime_permissions_manifest(data_root=data_root)
    field_map = {"shared": "shared_card_kinds", "personal_only": "personal_only_card_kinds"}
    seq = manifest.get(field_map.get(kind_group, "shared_card_kinds")) or ()
    return frozenset(str(x).strip().upper() for x in seq if str(x).strip())
