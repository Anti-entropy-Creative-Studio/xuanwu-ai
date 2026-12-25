"""Personal Solo first-run onboarding config, keychain bridge, Feishu permission JSON, and 4-step self-check.

Strictly zero elif chains, <= 4 branches per function, zero Emoji.
Credentials (model API key, Feishu App Secret) are stored exclusively in the OS keychain
(`ai.xuanwu.personal.credentials` on macOS / Windows Credential Manager) or injected store;
config JSON on disk holds only non-sensitive endpoints and masked previews.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import datetime
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Callable, Protocol
import urllib.parse

from xcsoa_runtime.model_provider.embedding_endpoint import (
    EXPECTED_EMBEDDING_DIM,
    EmbeddingEndpointConfig,
    check_embedding_health,
    resolve_embedding_config,
)
from xcsoa_runtime.platform.platform_paths import XuanwuPlatformPaths
from xcsoa_runtime.platform.single_instance_lock import (
    FEISHU_SINGLE_DEVICE_NOTICE,
    SingleInstanceLock,
)

KEYCHAIN_SERVICE = "ai.xuanwu.personal.credentials"
SECRET_ACCOUNT_MODEL_API_KEY = "model_api_key"
SECRET_ACCOUNT_FEISHU_APP_SECRET = "feishu_app_secret"
ENV_SECRET_FALLBACK_KEYS: dict[str, str] = {
    SECRET_ACCOUNT_MODEL_API_KEY: "XUANWU_MODEL_API_KEY",
    SECRET_ACCOUNT_FEISHU_APP_SECRET: "XUANWU_FEISHU_APP_SECRET",
}


def resolve_secret_with_env_fallback(
    store: CredentialStore | None,
    account: str,
    *,
    env: dict[str, str] | Any | None = None,
) -> str:
    """Read secret from OS credential store first, falling back read-only to env vars on headless Linux."""
    secret = str(store.get_secret(account) or "").strip() if store is not None else ""
    if secret:
        return secret
    env_key = ENV_SECRET_FALLBACK_KEYS.get(str(account or "").strip(), "")
    if not env_key:
        return ""
    eff_env = os.environ if env is None else env
    return str(eff_env.get(env_key) or "").strip()
WIN32_CRED_TYPE_GENERIC = 1
WIN32_CRED_PERSIST_LOCAL_MACHINE = 2
FEISHU_MINIMAL_SCOPES: tuple[str, ...] = (
    "im:message",
    "im:message.p2p_msg:readonly",
    "im:message:send_as_bot",
    "im:message:update",
    "im:resource",
    "im:message.reactions:write_only",
)

MODEL_PRESETS: dict[str, dict[str, Any]] = {
    "qwen_dashscope": {
        "label": "通义千问 (DashScope API · 与本地同构双模)",
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "model": "qwen4-35b-a3b",
        "fast_model": "qwen4-35b-a3b",
        "deep_model": "qwen3.8-flash",
        "supported_models": ("qwen4-35b-a3b", "qwen3.8-flash", "qwen4-max", "qwen-plus", "qwen-max"),
        "needs_key": True,
    },
    "local_omlx": {
        "label": "本地 oMLX (OpenAI 兼容 · 单槽双模)",
        "base_url": "http://127.0.0.1:8000/v1",
        "model": "Qwen4-35B-A3B-oQ4e-mtp",
        "fast_model": "Qwen4-35B-A3B-oQ4e-mtp",
        "deep_model": "Qwen3.8-Flash-Next-oQ4e-mtp",
        "supported_models": ("Qwen4-35B-A3B-oQ4e-mtp", "Qwen3.8-Flash-Next-oQ4e-mtp"),
        "needs_key": False,
    },
    "local_ollama": {
        "label": "本地 Ollama (OpenAI 兼容 · 双模)",
        "base_url": "http://127.0.0.1:11434/v1",
        "model": "qwen3:14b",
        "fast_model": "qwen3:14b",
        "deep_model": "qwen3:32b",
        "supported_models": ("qwen3:14b", "qwen3:32b"),
        "needs_key": False,
    },
    "cloud_openai_compat": {
        "label": "云端 OpenAI 兼容 API",
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-4.1-mini",
        "fast_model": "gpt-4.1-mini",
        "deep_model": "gpt-4.1",
        "supported_models": ("gpt-4.1-mini", "gpt-4.1"),
        "needs_key": True,
    },
}


def resolve_dual_model_names(
    preset: str,
    *,
    model_name: str = "",
    fast_model_name: str = "",
    deep_model_name: str = "",
) -> tuple[str, str, str]:
    """Resolve `(preset_key, fast_model, deep_model)` with backward-compatible single-model fallback."""
    preset_key = preset if preset in MODEL_PRESETS else "cloud_openai_compat"
    meta = MODEL_PRESETS[preset_key]
    fast = str(fast_model_name or model_name or meta["fast_model"]).strip()
    explicit_deep = str(deep_model_name or "").strip()
    if explicit_deep:
        return preset_key, fast, explicit_deep
    is_custom_single = bool(model_name.strip()) and preset_key == "cloud_openai_compat" and not fast_model_name.strip()
    deep = fast if is_custom_single else str(meta["deep_model"]).strip()
    return preset_key, fast, deep or fast


def resolve_dual_model_slots(cfg: dict[str, Any], *, api_key: str = "") -> dict[str, Any]:
    """Bind FAST (daytime chat / routing / BG_F0_MICRO) and DEEP (heavy reasoning / 02:00 overnight) slots."""
    preset_key, fast, deep = resolve_dual_model_names(
        str(cfg.get("preset") or "qwen_dashscope"),
        model_name=str(cfg.get("model_name") or ""),
        fast_model_name=str(cfg.get("fast_model_name") or ""),
        deep_model_name=str(cfg.get("deep_model_name") or ""),
    )
    meta = MODEL_PRESETS[preset_key]
    base_url = str(cfg.get("model_base_url") or meta["base_url"]).strip().rstrip("/")
    is_dashscope = preset_key == "qwen_dashscope" or "dashscope.aliyuncs.com" in base_url
    return {
        "preset": preset_key,
        "base_url": base_url,
        "shared_api_key_configured": bool(str(api_key or "").strip()),
        "supported_models": list(meta["supported_models"]),
        "FAST": {
            "role": "FAST",
            "model": fast,
            "base_url": base_url,
            "enable_thinking": False if is_dashscope else None,
            "tasks": ("daytime_chat", "step0_routing", "bg_f0_micro"),
        },
        "DEEP": {
            "role": "DEEP",
            "model": deep,
            "base_url": base_url,
            "enable_thinking": True if is_dashscope else None,
            "tasks": ("deep_reasoning", "overnight_fushengmeng_0200"),
        },
    }


class CredentialStore(Protocol):
    def set_secret(self, account: str, secret: str) -> bool: ...
    def get_secret(self, account: str) -> str: ...
    def delete_secret(self, account: str) -> bool: ...


class InMemoryCredentialStore:
    """Deterministic credential store for offline contract tests."""

    def __init__(self) -> None:
        self._data: dict[str, str] = {}

    def set_secret(self, account: str, secret: str) -> bool:
        self._data[account] = secret
        return True

    def get_secret(self, account: str) -> str:
        return self._data.get(account, "")

    def delete_secret(self, account: str) -> bool:
        self._data.pop(account, None)
        return True


class MacOSKeychainStore:
    """macOS Keychain wrapper using `/usr/bin/security` under ai.xuanwu.personal.credentials."""

    def __init__(self, service: str = KEYCHAIN_SERVICE) -> None:
        self.service = service

    def set_secret(self, account: str, secret: str) -> bool:
        res = subprocess.run(
            ["/usr/bin/security", "add-generic-password", "-U", "-s", self.service, "-a", account, "-w", secret],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return res.returncode == 0

    def get_secret(self, account: str) -> str:
        res = subprocess.run(
            ["/usr/bin/security", "find-generic-password", "-s", self.service, "-a", account, "-w"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return res.stdout.strip() if res.returncode == 0 else ""

    def delete_secret(self, account: str) -> bool:
        res = subprocess.run(
            ["/usr/bin/security", "delete-generic-password", "-s", self.service, "-a", account],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return res.returncode == 0


def mask_secret(secret: str) -> str:
    clean = str(secret or "").strip()
    if not clean:
        return ""
    if len(clean) <= 6:
        return "******"
    return f"{clean[:3]}...{clean[-3:]}"


def build_feishu_minimal_permissions_json() -> str:
    """Return Feishu Open Platform batch-import permissions JSON for Personal Solo."""
    payload = {
        "scopes": {
            "tenant": list(FEISHU_MINIMAL_SCOPES),
            "user": [],
        }
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    raw = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    with tmp.open("wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _default_model_probe(base_url: str, api_key: str) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(base_url)
    host = parsed.hostname or ""
    if not host:
        return {"ok": False, "error": "INVALID_MODEL_BASE_URL"}
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    path = parsed.path.rstrip("/") + "/models"
    conn = conn_cls(host, port, timeout=5.0)
    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        return {"ok": 200 <= resp.status < 300, "status": resp.status, "endpoint": f"{base_url.rstrip('/')}/models"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:180], "endpoint": f"{base_url.rstrip('/')}/models"}
    finally:
        conn.close()


@dataclass
class OnboardingStateManager:
    paths: XuanwuPlatformPaths
    credentials: CredentialStore

    def config_path(self) -> Path:
        return self.paths.config_root() / "onboarding_config.json"

    def completed_path(self) -> Path:
        return self.paths.config_root() / "onboarding_completed.json"

    def save_config(
        self,
        *,
        preset: str,
        model_base_url: str = "",
        model_name: str = "",
        fast_model_name: str = "",
        deep_model_name: str = "",
        model_api_key: str = "",
        feishu_app_id: str = "",
        feishu_app_secret: str = "",
        embedding_port: int = 11234,
    ) -> dict[str, Any]:
        self.paths.ensure_dirs()
        from xcsoa_runtime.personal_solo_ux_residuals_v1064 import (
            compute_onboarding_config_fingerprint,
            persist_and_verify_secret,
        )

        persist_and_verify_secret(self.credentials, "model_api_key", model_api_key)
        persist_and_verify_secret(self.credentials, "feishu_app_secret", feishu_app_secret)
        preset_key, fast_m, deep_m = resolve_dual_model_names(
            preset,
            model_name=model_name,
            fast_model_name=fast_model_name,
            deep_model_name=deep_model_name,
        )
        resolved_base = str(model_base_url or MODEL_PRESETS[preset_key]["base_url"]).strip()
        record = {
            "schema": "xuanwu.personal_solo.onboarding.v1",
            "edition": "personal_solo",
            "preset": preset_key,
            "model_base_url": resolved_base,
            "model_name": fast_m,
            "fast_model_name": fast_m,
            "deep_model_name": deep_m,
            "supported_models": list(MODEL_PRESETS[preset_key]["supported_models"]),
            "model_api_key_masked": mask_secret(model_api_key),
            "feishu_app_id": feishu_app_id.strip(),
            "feishu_app_secret_masked": mask_secret(feishu_app_secret),
            "embedding_host": "127.0.0.1",
            "embedding_port": int(embedding_port),
            "keychain_service": KEYCHAIN_SERVICE,
            "single_device_notice": FEISHU_SINGLE_DEVICE_NOTICE,
            "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        eff_api = model_api_key or resolve_secret_with_env_fallback(self.credentials, "model_api_key")
        eff_sec = feishu_app_secret or resolve_secret_with_env_fallback(self.credentials, "feishu_app_secret")
        record["config_fingerprint"] = compute_onboarding_config_fingerprint(record, eff_api, eff_sec)
        _atomic_write_json(self.config_path(), record)
        return record

    def load_config(self) -> dict[str, Any]:
        cp = self.config_path()
        if not cp.is_file():
            return {}
        return json.loads(cp.read_text(encoding="utf-8"))

    def _run_verified_four_step_probes(
        self,
        cfg: Mapping[str, Any],
        api_key: str,
        app_secret: str,
        embedding_probe: Callable[[EmbeddingEndpointConfig], dict[str, Any]] | None,
        model_probe: Callable[[str, str], dict[str, Any]] | None,
        feishu_probe: Callable[[str, str], dict[str, Any]] | None,
    ) -> dict[str, Any]:
        step1 = self._check_storage_and_lock(cfg.get("feishu_app_id", ""))
        emb_cfg = resolve_embedding_config(
            edition="personal_solo",
            env={"XUANWU_EMBEDDING_PORT": str(cfg.get("embedding_port", 11234))},
        )
        step2 = (embedding_probe or (lambda c: check_embedding_health(config=c, expected_dim=EXPECTED_EMBEDDING_DIM)))(emb_cfg)
        step3 = (model_probe or _default_model_probe)(cfg.get("model_base_url", ""), api_key)
        step4 = self._check_feishu(cfg.get("feishu_app_id", ""), app_secret, feishu_probe)
        all_ok = bool(step1.get("ok") and step2.get("ok") and step3.get("ok") and step4.get("ok"))
        result = {
            "ok": all_ok,
            "config_fingerprint": str(cfg.get("config_fingerprint") or ""),
            "steps": {
                "1_paths_and_single_instance": step1,
                "2_embedding_768d": step2,
                "3_primary_model": step3,
                "4_feishu_handshake": step4,
            },
            "completed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        if all_ok:
            _atomic_write_json(self.completed_path(), result)
        return result

    def run_four_step_selfcheck(
        self,
        *,
        embedding_probe: Callable[[EmbeddingEndpointConfig], dict[str, Any]] | None = None,
        model_probe: Callable[[str, str], dict[str, Any]] | None = None,
        feishu_probe: Callable[[str, str], dict[str, Any]] | None = None,
        expected_fingerprint: str = "",
    ) -> dict[str, Any]:
        from xcsoa_runtime.personal_solo_ux_residuals_v1064 import verify_selfcheck_config_fingerprint

        cfg = self.load_config()
        api_key = resolve_secret_with_env_fallback(self.credentials, "model_api_key")
        app_secret = resolve_secret_with_env_fallback(self.credentials, "feishu_app_secret")
        mismatch = verify_selfcheck_config_fingerprint(cfg, api_key, app_secret, expected_fingerprint)
        if mismatch is not None:
            return mismatch
        return self._run_verified_four_step_probes(cfg, api_key, app_secret, embedding_probe, model_probe, feishu_probe)

    def _check_storage_and_lock(self, feishu_app_id: str) -> dict[str, Any]:
        dirs = self.paths.ensure_dirs()
        with SingleInstanceLock(dirs["locks"], feishu_app_id=feishu_app_id) as lk:
            _ = lk
            return {"ok": True, "data_root": str(dirs["data"]), "locks_dir": str(dirs["locks"])}

    def _check_feishu(
        self,
        app_id: str,
        app_secret: str,
        probe: Callable[[str, str], dict[str, Any]] | None,
    ) -> dict[str, Any]:
        if not app_id or not app_secret:
            return {"ok": False, "error": "FEISHU_CREDENTIALS_MISSING"}
        if probe is not None:
            return probe(app_id, app_secret)
        return {"ok": False, "error": "FEISHU_LIVE_PROBE_NOT_CONFIGURED"}


class _Win32FileTime(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


class _Win32CredentialW(ctypes.Structure):
    _fields_ = [
        ("Flags", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("TargetName", ctypes.c_wchar_p),
        ("Comment", ctypes.c_wchar_p),
        ("LastWritten", _Win32FileTime),
        ("CredentialBlobSize", ctypes.c_uint32),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", ctypes.c_uint32),
        ("AttributeCount", ctypes.c_uint32),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", ctypes.c_wchar_p),
        ("UserName", ctypes.c_wchar_p),
    ]


def encode_win32_credential_blob(secret: str) -> bytes:
    """Encode secret as UTF-16LE without BOM matching Rust Win32 CredWriteW."""
    return str(secret or "").encode("utf-16-le")


def decode_win32_credential_blob(raw: bytes) -> str:
    """Decode UTF-16LE credential blob (with UTF-8 fallback for legacy entries)."""
    if not raw:
        return ""
    if len(raw) % 2 == 0:
        try:
            decoded = raw.decode("utf-16-le")
            if "\x00" not in decoded:
                return decoded
        except UnicodeDecodeError:
            pass
    return raw.decode("utf-8", errors="replace")


class WindowsCredentialManagerStore:
    """Native Windows Credential Manager bridge via ctypes.windll.advapi32 (zero PowerShell/cmdkey)."""

    def __init__(self, service: str = KEYCHAIN_SERVICE, advapi32: Any = None) -> None:
        self.service = service
        self._advapi32 = advapi32

    def target_name(self, account: str) -> str:
        return f"{self.service}:{account}"

    def _lib(self) -> Any:
        if self._advapi32 is not None:
            return self._advapi32
        windll = getattr(ctypes, "windll", None)
        if windll is None:
            return None
        lib = windll.advapi32
        lib.CredWriteW.argtypes = [ctypes.POINTER(_Win32CredentialW), ctypes.c_uint32]
        lib.CredWriteW.restype = ctypes.c_int
        lib.CredReadW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.POINTER(_Win32CredentialW))]
        lib.CredReadW.restype = ctypes.c_int
        lib.CredDeleteW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
        lib.CredDeleteW.restype = ctypes.c_int
        lib.CredFree.argtypes = [ctypes.c_void_p]
        lib.CredFree.restype = None
        self._advapi32 = lib
        return lib

    def set_secret(self, account: str, secret: str) -> bool:
        lib = self._lib()
        if lib is None:
            return False
        blob = encode_win32_credential_blob(secret)
        buf = (ctypes.c_ubyte * max(1, len(blob))).from_buffer_copy(blob or b"\x00")
        cred = _Win32CredentialW()
        cred.Type = WIN32_CRED_TYPE_GENERIC
        cred.TargetName = self.target_name(account)
        cred.UserName = str(account)
        cred.CredentialBlobSize = len(blob)
        cred.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
        cred.Persist = WIN32_CRED_PERSIST_LOCAL_MACHINE
        return bool(lib.CredWriteW(ctypes.byref(cred), 0))

    def get_secret(self, account: str) -> str:
        lib = self._lib()
        if lib is None:
            return ""
        cred_ptr = ctypes.POINTER(_Win32CredentialW)()
        ok = lib.CredReadW(self.target_name(account), WIN32_CRED_TYPE_GENERIC, 0, ctypes.byref(cred_ptr))
        if not ok or not cred_ptr:
            return ""
        try:
            cred = cred_ptr.contents
            size = int(cred.CredentialBlobSize or 0)
            if size <= 0 or not cred.CredentialBlob:
                return ""
            raw = ctypes.string_at(cred.CredentialBlob, size)
            return decode_win32_credential_blob(raw)
        finally:
            lib.CredFree(cred_ptr)

    def delete_secret(self, account: str) -> bool:
        lib = self._lib()
        if lib is None:
            return False
        lib.CredDeleteW(self.target_name(account), WIN32_CRED_TYPE_GENERIC, 0)
        return True


_CREDENTIAL_STORE_TABLE: dict[str, Callable[[], CredentialStore]] = {
    "darwin": MacOSKeychainStore,
    "win32": WindowsCredentialManagerStore,
}


def default_credential_store(platform_name: str | None = None) -> CredentialStore:
    key = str(platform_name or sys.platform).strip().lower()
    factory = _CREDENTIAL_STORE_TABLE.get(key, InMemoryCredentialStore)
    return factory()
