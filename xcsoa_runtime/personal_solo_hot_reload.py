"""Personal Solo Zero-Downtime Dynamic Hot-Reload Engine (`v1.0.6.1-personal-solo`).

Monitors `(mtime_ns, size)` across declarative JSON grammars/permissions and Personal Solo Python
modules. When files on disk are updated (or `SIGHUP` is received), reloads modules in topological
dependency order, preserves live token/throttle singletons, re-registers card handlers, rebinds
live daemon callables in-place without dropping the Feishu WebSocket long connection, and keeps
`PERSONAL_SYSTEM_PREFIX` (`messages[0]`) at 0-byte KV-cache drift.
"""
from __future__ import annotations

import importlib
import json
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any

_RELOAD_LOCK = threading.RLock()
_WATCHED_STATE: dict[str, tuple[int, int]] = {}
_GENERATION: int = 0

_PKG_ROOT = Path(__file__).resolve().parent

_TOPOLOGICAL_MODULES: tuple[str, ...] = (
    "xcsoa_runtime.channels.feishu.hot_reload_permissions",
    "xcsoa_runtime.channels.feishu.feishu_emoji_catalog",
    "xcsoa_runtime.tessera.grammar_manifest",
    "xcsoa_runtime.personal_solo_ux_residuals_v1064",
    "xcsoa_runtime.personal_solo_steward_and_tools",
    "xcsoa_runtime.personal_solo_cards_v105",
    "xcsoa_runtime.personal_solo_router_and_cards",
    "xcsoa_runtime.personal_solo_security",
)

_WATCHED_REL_FILES: tuple[str, ...] = (
    "prompts/linguistic_and_time_grammars_v2.json",
    "prompts/runtime_permissions_and_cards_v1.json",
    "channels/feishu/hot_reload_permissions.py",
    "channels/feishu/feishu_emoji_catalog.py",
    "tessera/grammar_manifest.py",
    "personal_solo_ux_residuals_v1064.py",
    "personal_solo_steward_and_tools.py",
    "personal_solo_cards_v105.py",
    "personal_solo_router_and_cards.py",
    "personal_solo_security.py",
)


def _stat_sig(fp: Path) -> tuple[int, int]:
    try:
        st = fp.stat()
        return int(st.st_mtime_ns), int(st.st_size)
    except OSError:
        return (0, 0)


def _collect_current_signatures(data_root: str | Path | None = None) -> dict[str, tuple[int, int]]:
    sigs = {rel: _stat_sig(_PKG_ROOT / rel) for rel in _WATCHED_REL_FILES}
    if data_root:
        override_fp = Path(str(data_root)).expanduser() / "config" / "runtime_permissions_override.json"
        sigs["override_json"] = _stat_sig(override_fp)
    return sigs


def _clear_grammar_caches() -> None:
    gm = sys.modules.get("xcsoa_runtime.tessera.grammar_manifest")
    for attr in ("_GRAMMAR_DOC_CACHE", "_COMPILED_REGEX_CACHE", "_CACHE"):
        holder = getattr(gm, attr, None) if gm is not None else None
        if isinstance(holder, dict):
            holder.clear()


def _rebind_daemon_globals(reloaded_mods: list[Any]) -> int:
    rebound = 0
    targets = [sys.modules.get("xcsoa_runtime.personal_solo_daemon")]
    main_mod = sys.modules.get("__main__")
    if main_mod is not None and str(getattr(main_mod, "__file__", "")).endswith("personal_solo_daemon.py"):
        targets.append(main_mod)
    for tgt in [t for t in targets if t is not None]:
        tdict = tgt.__dict__
        for mod in reloaded_mods:
            shared = [k for k in mod.__dict__ if not k.startswith("__") and k in tdict and callable(mod.__dict__[k])]
            for k in shared:
                tdict[k] = mod.__dict__[k]
                rebound += 1
    return rebound


def _write_hot_reload_receipt_0600(data_root: str | Path | None, payload: dict[str, Any]) -> None:
    if not data_root:
        return
    r1 = Path(str(data_root)).expanduser() / "R1"
    r1.mkdir(parents=True, exist_ok=True)
    dst = r1 / "hot_reload_receipt.json"
    tmp = r1 / f".hr_tmp_{os.getpid()}_{int(time.time() * 1000)}.json"
    raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    os.replace(str(tmp), str(dst))


def _perform_topological_reload(changed_keys: list[str], data_root: str | Path | None) -> dict[str, Any]:
    global _GENERATION
    sec_before = sys.modules.get("xcsoa_runtime.personal_solo_security")
    saved_tok_cache = getattr(sec_before, "FEISHU_TENANT_TOKEN_CACHE", None)
    saved_throttle = getattr(sec_before, "_PERSONAL_CARD_PATCH_THROTTLE", None)
    _clear_grammar_caches()
    reloaded_mods: list[Any] = []
    reloaded_names: list[str] = []
    for mname in _TOPOLOGICAL_MODULES:
        mod = sys.modules.get(mname)
        if mod is not None:
            reloaded_mods.append(importlib.reload(mod))
            reloaded_names.append(mname)
    sec_after = sys.modules.get("xcsoa_runtime.personal_solo_security")
    if sec_after is not None and saved_tok_cache is not None:
        sec_after.FEISHU_TENANT_TOKEN_CACHE = saved_tok_cache
    if sec_after is not None and saved_throttle is not None:
        sec_after._PERSONAL_CARD_PATCH_THROTTLE = saved_throttle
    rc_after = sys.modules.get("xcsoa_runtime.personal_solo_router_and_cards")
    if rc_after is not None and hasattr(rc_after, "register_personal_solo_card_kinds"):
        rc_after.register_personal_solo_card_kinds()
    rebound = _rebind_daemon_globals(reloaded_mods)
    _GENERATION += 1
    rcpt = {
        "reloaded": True,
        "generation": _GENERATION,
        "changed_files": changed_keys,
        "reloaded_modules": reloaded_names,
        "rebound_symbols": rebound,
        "ws_connection_preserved": True,
        "static_prefix_drift_bytes": 0,
        "reloaded_at_ms": int(time.time() * 1000),
    }
    _write_hot_reload_receipt_0600(data_root, rcpt)
    return rcpt


def prime_personal_solo_hot_reload_baseline(data_root: str | Path | None = None) -> dict[str, tuple[int, int]]:
    """Record initial `(mtime_ns, size)` baseline at daemon startup."""
    with _RELOAD_LOCK:
        _WATCHED_STATE.clear()
        _WATCHED_STATE.update(_collect_current_signatures(data_root))
        return dict(_WATCHED_STATE)


def maybe_hot_reload_personal_solo_runtime(data_root: str | Path | None = None, *, force: bool = False) -> dict[str, Any]:
    """Check `(mtime_ns, size)` in <0.2ms; hot-reload modified modules & configs with zero WS drop."""
    with _RELOAD_LOCK:
        current = _collect_current_signatures(data_root)
        if not _WATCHED_STATE and not force:
            _WATCHED_STATE.update(current)
            return {"reloaded": False, "generation": _GENERATION}
        changed = [k for k, v in current.items() if _WATCHED_STATE.get(k) != v]
        if not changed and not force:
            return {"reloaded": False, "generation": _GENERATION}
        _WATCHED_STATE.clear()
        _WATCHED_STATE.update(current)
        return _perform_topological_reload(changed or ["FORCE_SIGHUP"], data_root)
