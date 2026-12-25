"""v1.0.44.1: Optional dual-mode OpenAI-compatible cloud routing presets (Qwen DashScope).

Keeps the local `:8000` oMLX runtime as the unchanged default (`route_mode="local_only"`),
preserves Slot-0 (`messages[0]` and `tools`) byte-for-byte (`PREFIX_DRIFT_BYTES == 0`),
and reads optional cloud credentials strictly from an owner-only `0600` regular file or
the declared environment variable (never logging or echoing secret bytes).
Zero `elif`, every function `<= 4` AST branches, 0 Emoji.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import stat
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlparse
import urllib.request

DEFAULT_LOCAL_OMLX_BASE_URL = "http://127.0.0.1:8000/v1"
DEFAULT_LOCAL_OMLX_MODEL = "Qwen4-35B-A3B-oQ4e-mtp"
DEFAULT_LOCAL_OMLX_DEEP_MODEL = "Qwen3.8-Flash-Next-oQ4e-mtp"
DEFAULT_DASHSCOPE_BASE_URL = "https://dashscope.aliyuncs.com/compatible-mode/v1"
DEFAULT_DASHSCOPE_FAST_MODEL = "qwen4-35b-a3b"
DEFAULT_DASHSCOPE_DEEP_MODEL = "qwen3.8-flash"
DEFAULT_DASHSCOPE_MODEL = DEFAULT_DASHSCOPE_FAST_MODEL
DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434/v1"
DEFAULT_OLLAMA_FAST_MODEL = "qwen3:14b"
DEFAULT_OLLAMA_DEEP_MODEL = "qwen3:32b"
DEFAULT_OPENAI_COMPAT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_OPENAI_COMPAT_FAST_MODEL = "gpt-4.1-mini"
DEFAULT_OPENAI_COMPAT_DEEP_MODEL = "gpt-4.1"
DEFAULT_ROUTE_MODE = "local_only"
_DASHSCOPE_KEY_ENV = "DASHSCOPE_" + "API_KEY"
_OPENAI_KEY_ENV = "OPENAI_" + "API_KEY"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


@dataclass(frozen=True)
class CloudProviderPreset:
    """Immutable provider routing preset aligned with Frontend Portal v3.8."""

    preset_id: str
    label: str
    provider_family: str
    wire_protocol: str
    base_url: str
    chat_completions_path: str
    default_model: str
    supported_models: tuple[str, ...]
    api_key_env_var: str
    default_timeout_s: float
    requires_tls: bool
    is_local: bool
    fast_model: str = ""
    deep_model: str = ""


CLOUD_PROVIDER_PRESETS: Mapping[str, CloudProviderPreset] = {
    "qwen_dashscope": CloudProviderPreset(
        preset_id="qwen_dashscope",
        label="通义千问 (DashScope API · 与本地同构双模)",
        provider_family="dashscope",
        wire_protocol="openai_chat_completions",
        base_url=DEFAULT_DASHSCOPE_BASE_URL,
        chat_completions_path="/chat/completions",
        default_model=DEFAULT_DASHSCOPE_FAST_MODEL,
        supported_models=(
            "qwen4-35b-a3b",
            "qwen3.8-flash",
            "qwen4-max",
            "qwen-plus",
            "qwen-max",
            "qwen-turbo",
            "qwen-long",
        ),
        api_key_env_var=_DASHSCOPE_KEY_ENV,
        default_timeout_s=30.0,
        requires_tls=True,
        is_local=False,
        fast_model=DEFAULT_DASHSCOPE_FAST_MODEL,
        deep_model=DEFAULT_DASHSCOPE_DEEP_MODEL,
    ),
    "local_omlx": CloudProviderPreset(
        preset_id="local_omlx",
        label="本地 oMLX (OpenAI 兼容 · 单槽双模)",
        provider_family="omlx",
        wire_protocol="openai_chat_completions",
        base_url=DEFAULT_LOCAL_OMLX_BASE_URL,
        chat_completions_path="/chat/completions",
        default_model=DEFAULT_LOCAL_OMLX_MODEL,
        supported_models=(DEFAULT_LOCAL_OMLX_MODEL, DEFAULT_LOCAL_OMLX_DEEP_MODEL),
        api_key_env_var="",
        default_timeout_s=60.0,
        requires_tls=False,
        is_local=True,
        fast_model=DEFAULT_LOCAL_OMLX_MODEL,
        deep_model=DEFAULT_LOCAL_OMLX_DEEP_MODEL,
    ),
    "local_ollama": CloudProviderPreset(
        preset_id="local_ollama",
        label="本地 Ollama (OpenAI 兼容 · 双模)",
        provider_family="ollama",
        wire_protocol="openai_chat_completions",
        base_url=DEFAULT_OLLAMA_BASE_URL,
        chat_completions_path="/chat/completions",
        default_model=DEFAULT_OLLAMA_FAST_MODEL,
        supported_models=(DEFAULT_OLLAMA_FAST_MODEL, DEFAULT_OLLAMA_DEEP_MODEL),
        api_key_env_var="",
        default_timeout_s=60.0,
        requires_tls=False,
        is_local=True,
        fast_model=DEFAULT_OLLAMA_FAST_MODEL,
        deep_model=DEFAULT_OLLAMA_DEEP_MODEL,
    ),
    "cloud_openai_compat": CloudProviderPreset(
        preset_id="cloud_openai_compat",
        label="云端 OpenAI 兼容 API",
        provider_family="openai_compat",
        wire_protocol="openai_chat_completions",
        base_url=DEFAULT_OPENAI_COMPAT_BASE_URL,
        chat_completions_path="/chat/completions",
        default_model=DEFAULT_OPENAI_COMPAT_FAST_MODEL,
        supported_models=(DEFAULT_OPENAI_COMPAT_FAST_MODEL, DEFAULT_OPENAI_COMPAT_DEEP_MODEL),
        api_key_env_var=_OPENAI_KEY_ENV,
        default_timeout_s=30.0,
        requires_tls=True,
        is_local=False,
        fast_model=DEFAULT_OPENAI_COMPAT_FAST_MODEL,
        deep_model=DEFAULT_OPENAI_COMPAT_DEEP_MODEL,
    ),
}

ROUTE_MODE_TABLE: Mapping[str, str] = {
    "local_only": "local_only",
    "local_with_cloud_fallback": "local_with_cloud_fallback",
    "cloud_primary": "cloud_primary",
}

_ACTIVE_TARGET_TABLE: Mapping[tuple[str, bool], str] = {
    ("local_only", True): "local",
    ("local_only", False): "local",
    ("local_with_cloud_fallback", True): "local",
    ("local_with_cloud_fallback", False): "cloud",
    ("cloud_primary", True): "cloud",
    ("cloud_primary", False): "cloud",
}


@dataclass(frozen=True)
class ResolvedModelRoute:
    """Resolved non-secret model routing decision with Slot-0 preservation guarantee."""

    route_mode: str
    active_preset_id: str
    fallback_preset_id: str
    base_url: str
    endpoint_url: str
    model: str
    wire_protocol: str
    is_local: bool
    auth_configured: bool
    auth_source: str
    timeout_s: float
    slot0_prefix_preserved: bool = True

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize non-secret routing metadata for control APIs and diagnostics."""
        return {
            "route_mode": self.route_mode,
            "active_preset_id": self.active_preset_id,
            "fallback_preset_id": self.fallback_preset_id,
            "base_url": self.base_url,
            "endpoint_url": self.endpoint_url,
            "model": self.model,
            "wire_protocol": self.wire_protocol,
            "is_local": self.is_local,
            "auth_configured": self.auth_configured,
            "auth_source": self.auth_source,
            "timeout_s": self.timeout_s,
            "slot0_prefix_preserved": self.slot0_prefix_preserved,
        }


def read_provider_key_file_0600(key_file: str | Path) -> str:
    """Read a provider credential strictly from an owner-only `0600` non-symlink regular file."""
    path = Path(key_file).expanduser().absolute()
    st = path.lstat()
    posix_bad = hasattr(os, "getuid") and (st.st_uid != os.getuid() or bool(st.st_mode & 0o077))
    if path.is_symlink() or not stat.S_ISREG(st.st_mode) or posix_bad:
        raise PermissionError("PROVIDER_KEY_FILE_MODE_0600_REQUIRED")
    return path.read_text(encoding="utf-8").strip()


def _nonempty_secret_result(secret: str, source: str) -> tuple[str, str]:
    if secret:
        return secret, source
    return "", "missing"


def read_provider_api_key(
    preset: CloudProviderPreset,
    *,
    key_file: str | Path | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    """Resolve `(secret, source)` where source is `file_0600`, `env`, `none_required`, or `missing`."""
    if preset.is_local:
        return "", "none_required"
    if key_file is not None and str(key_file).strip():
        return _nonempty_secret_result(read_provider_key_file_0600(key_file), "file_0600")
    source_env = os.environ if env is None else env
    env_val = str(source_env.get(preset.api_key_env_var) or "").strip() if preset.api_key_env_var else ""
    return _nonempty_secret_result(env_val, "env")


def _validate_base_url(preset: CloudProviderPreset, raw_url: str | None, *, allow_insecure_loopback: bool) -> str:
    candidate = str(raw_url or preset.base_url).strip().rstrip("/")
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"INVALID_PROVIDER_BASE_URL:{preset.preset_id}")
    if preset.requires_tls and parsed.scheme != "https":
        if not (allow_insecure_loopback and parsed.hostname in _LOOPBACK_HOSTS):
            raise ValueError(f"CLOUD_ROUTE_TLS_REQUIRED:{preset.preset_id}")
    return candidate


PRESET_ID_ALIASES: Mapping[str, str] = {
    "local_readonly": "local_omlx",
    "local": "local_omlx",
    "dashscope": "qwen_dashscope",
}


def _lookup_preset(preset_id: str) -> CloudProviderPreset:
    raw_key = str(preset_id or "qwen_dashscope").strip()
    key = PRESET_ID_ALIASES.get(raw_key, raw_key)
    preset = CLOUD_PROVIDER_PRESETS.get(key)
    if preset is None:
        raise ValueError(f"UNKNOWN_CLOUD_PROVIDER_PRESET:{raw_key}")
    return preset


def _build_local_route(
    *,
    mode: str,
    fallback_id: str,
    local_base_url: str,
    local_model: str,
) -> ResolvedModelRoute:
    local_preset = CLOUD_PROVIDER_PRESETS["local_omlx"]
    base = _validate_base_url(local_preset, local_base_url, allow_insecure_loopback=True)
    return ResolvedModelRoute(
        route_mode=mode,
        active_preset_id=local_preset.preset_id,
        fallback_preset_id=fallback_id,
        base_url=base,
        endpoint_url=base + local_preset.chat_completions_path,
        model=str(local_model or local_preset.default_model).strip(),
        wire_protocol=local_preset.wire_protocol,
        is_local=True,
        auth_configured=True,
        auth_source="none_required",
        timeout_s=local_preset.default_timeout_s,
    )


def _build_cloud_route(
    *,
    mode: str,
    preset: CloudProviderPreset,
    model: str | None,
    base_url: str | None,
    key_file: str | Path | None,
    env: Mapping[str, str] | None,
    allow_insecure_loopback: bool,
    require_auth: bool,
) -> ResolvedModelRoute:
    base = _validate_base_url(preset, base_url, allow_insecure_loopback=allow_insecure_loopback)
    secret, auth_src = read_provider_api_key(preset, key_file=key_file, env=env)
    if require_auth and not secret:
        raise ValueError(f"CLOUD_ROUTE_API_KEY_REQUIRED:{preset.preset_id}")
    return ResolvedModelRoute(
        route_mode=mode,
        active_preset_id=preset.preset_id,
        fallback_preset_id="local_omlx" if mode == "cloud_primary" else "",
        base_url=base,
        endpoint_url=base + preset.chat_completions_path,
        model=str(model or preset.default_model).strip(),
        wire_protocol=preset.wire_protocol,
        is_local=False,
        auth_configured=bool(secret),
        auth_source=auth_src,
        timeout_s=preset.default_timeout_s,
    )


def resolve_cloud_provider_route(
    *,
    route_mode: str = DEFAULT_ROUTE_MODE,
    preset_id: str = "qwen_dashscope",
    model: str | None = None,
    base_url: str | None = None,
    key_file: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    local_base_url: str = DEFAULT_LOCAL_OMLX_BASE_URL,
    local_model: str = DEFAULT_LOCAL_OMLX_MODEL,
    local_healthy: bool = True,
    allow_insecure_loopback: bool = False,
    require_auth: bool = True,
) -> ResolvedModelRoute:
    """Resolve the active local/cloud route via pure table dispatch (`local_only` default)."""
    mode = ROUTE_MODE_TABLE.get(str(route_mode or DEFAULT_ROUTE_MODE).strip())
    if mode is None:
        raise ValueError(f"UNKNOWN_ROUTE_MODE:{route_mode}")
    preset = _lookup_preset(preset_id)
    target = _ACTIVE_TARGET_TABLE[(mode, bool(local_healthy))]
    if target == "local":
        fb = preset.preset_id if mode == "local_with_cloud_fallback" else ""
        return _build_local_route(mode=mode, fallback_id=fb, local_base_url=local_base_url, local_model=local_model)
    return _build_cloud_route(
        mode=mode, preset=preset, model=model, base_url=base_url, key_file=key_file,
        env=env, allow_insecure_loopback=allow_insecure_loopback, require_auth=require_auth,
    )


def list_public_provider_presets(
    *,
    env: Mapping[str, str] | None = None,
    key_files: Mapping[str, str | Path] | None = None,
) -> list[dict[str, Any]]:
    """Return safe, non-secret provider preset metadata for control APIs and Portal v3.4."""
    kf_map = key_files if isinstance(key_files, Mapping) else {}
    out: list[dict[str, Any]] = []
    for preset in CLOUD_PROVIDER_PRESETS.values():
        secret, auth_src = _probe_preset_auth_safe(preset, key_file=kf_map.get(preset.preset_id), env=env)
        out.append({
            "preset_id": preset.preset_id,
            "label": preset.label,
            "provider_family": preset.provider_family,
            "wire_protocol": preset.wire_protocol,
            "base_url": preset.base_url,
            "baseUrl": preset.base_url,
            "default_model": preset.default_model,
            "defaultModel": preset.default_model,
            "fast_model": preset.fast_model or preset.default_model,
            "fastModel": preset.fast_model or preset.default_model,
            "deep_model": preset.deep_model or preset.default_model,
            "deepModel": preset.deep_model or preset.default_model,
            "supported_models": list(preset.supported_models),
            "api_key_env_var": preset.api_key_env_var,
            "is_local": preset.is_local,
            "requires_tls": preset.requires_tls,
            "auth_configured": bool(secret) if not preset.is_local else True,
            "auth_source": auth_src,
        })
    return out


def _probe_preset_auth_safe(
    preset: CloudProviderPreset,
    *,
    key_file: str | Path | None,
    env: Mapping[str, str] | None,
) -> tuple[str, str]:
    try:
        return read_provider_api_key(preset, key_file=key_file, env=env)
    except (OSError, PermissionError):
        return "", "invalid_key_file"


def _attach_optional_chat_fields(
    payload: dict[str, Any],
    *,
    tools: Sequence[Mapping[str, Any]] | None,
    enable_thinking: bool | None,
    tool_choice: str | None,
) -> None:
    if tools is not None:
        payload["tools"] = [dict(t) for t in tools]
    if tool_choice in ("auto", "none"):
        payload["tool_choice"] = tool_choice
    if enable_thinking is not None:
        payload["enable_thinking"] = bool(enable_thinking)


def _apply_dashscope_native_search_flag(
    payload: dict[str, Any],
    endpoint_url: str,
    enable_search: bool | None,
    *,
    force_search: bool = False,
) -> None:
    if not (enable_search or force_search):
        return
    if "dashscope.aliyuncs.com" not in str(endpoint_url or "").lower():
        return
    payload["enable_search"] = True
    payload["search_options"] = {"forced_search": bool(force_search), "search_strategy": "turbo"}


def build_dashscope_chat_request(
    route: ResolvedModelRoute,
    messages: Sequence[Mapping[str, Any]],
    *,
    tools: Sequence[Mapping[str, Any]] | None = None,
    temperature: float = 0.3,
    max_tokens: int = 2048,
    stream: bool = False,
    api_key: str = "",
    enable_thinking: bool | None = None,
    tool_choice: str | None = None,
    enable_search: bool | None = None,
    force_search: bool = False,
) -> dict[str, Any]:
    """Build an OpenAI-compatible request without mutating Slot-0 `messages[0]` or `tools`."""
    payload: dict[str, Any] = {
        "model": route.model,
        "messages": [dict(m) for m in messages],
        "temperature": float(temperature),
        "max_tokens": int(max_tokens),
        "stream": bool(stream),
    }
    _attach_optional_chat_fields(payload, tools=tools, enable_thinking=enable_thinking, tool_choice=tool_choice)
    _apply_dashscope_native_search_flag(payload, route.endpoint_url, enable_search, force_search=force_search)
    headers = {"Content-Type": "application/json", "User-Agent": "xuanwu-model-router/1.0.44.1"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    return {"url": route.endpoint_url, "headers": headers, "payload": payload, "timeout_s": route.timeout_s}


def _default_json_transport(req_spec: Mapping[str, Any]) -> dict[str, Any]:
    raw = json.dumps(req_spec["payload"], ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        str(req_spec["url"]),
        data=raw,
        headers=dict(req_spec.get("headers") or {}),
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=max(1.0, float(req_spec.get("timeout_s") or 30.0))) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return dict(data) if isinstance(data, dict) else {}


class DashScopeCompatibleAdapter:
    """Optional dual-mode adapter dispatching local oMLX by default with DashScope fallback/switch."""

    def __init__(
        self,
        *,
        route_mode: str = DEFAULT_ROUTE_MODE,
        preset_id: str = "qwen_dashscope",
        model: str | None = None,
        base_url: str | None = None,
        key_file: str | Path | None = None,
        env: Mapping[str, str] | None = None,
        local_base_url: str = DEFAULT_LOCAL_OMLX_BASE_URL,
        local_model: str = DEFAULT_LOCAL_OMLX_MODEL,
        allow_insecure_loopback: bool = False,
        transport_fn: Callable[[Mapping[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self.route_mode = str(route_mode or DEFAULT_ROUTE_MODE)
        self.preset_id = str(preset_id or "qwen_dashscope")
        self.model = model
        self.base_url = base_url
        self.key_file = key_file
        self.env = env
        self.local_base_url = local_base_url
        self.local_model = local_model
        self.allow_insecure_loopback = bool(allow_insecure_loopback)
        self.transport_fn = transport_fn or _default_json_transport

    def resolve_route(self, *, local_healthy: bool = True, require_auth: bool = True) -> ResolvedModelRoute:
        return resolve_cloud_provider_route(
            route_mode=self.route_mode,
            preset_id=self.preset_id,
            model=self.model,
            base_url=self.base_url,
            key_file=self.key_file,
            env=self.env,
            local_base_url=self.local_base_url,
            local_model=self.local_model,
            local_healthy=local_healthy,
            allow_insecure_loopback=self.allow_insecure_loopback,
            require_auth=require_auth,
        )

    def _call_cloud(
        self,
        route: ResolvedModelRoute,
        messages: Sequence[Mapping[str, Any]],
        *,
        tools: Sequence[Mapping[str, Any]] | None,
        temperature: float,
        max_tokens: int,
    ) -> dict[str, Any]:
        preset = _lookup_preset(route.active_preset_id)
        secret, _ = read_provider_api_key(preset, key_file=self.key_file, env=self.env)
        if not secret:
            raise ValueError(f"CLOUD_ROUTE_API_KEY_REQUIRED:{preset.preset_id}")
        req_spec = build_dashscope_chat_request(
            route, messages, tools=tools, temperature=temperature, max_tokens=max_tokens, api_key=secret,
        )
        return self.transport_fn(req_spec)

    def invoke_with_dual_route(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        local_fn: Callable[[], dict[str, Any]] | None = None,
        tools: Sequence[Mapping[str, Any]] | None = None,
        temperature: float = 0.3,
        max_tokens: int = 2048,
    ) -> dict[str, Any]:
        """Run local `:8000` oMLX by default; fall back to or switch to DashScope per `route_mode`."""
        route = self.resolve_route(local_healthy=True, require_auth=(self.route_mode == "cloud_primary"))
        if not route.is_local:
            resp = self._call_cloud(route, messages, tools=tools, temperature=temperature, max_tokens=max_tokens)
            return {"used_fallback": False, "route": route.to_public_dict(), "response": resp}
        if not callable(local_fn):
            raise ValueError("LOCAL_PROVIDER_CALLABLE_REQUIRED")
        return self._invoke_local_with_optional_fallback(local_fn, route, messages, tools=tools, temperature=temperature, max_tokens=max_tokens)

    def _invoke_local_with_optional_fallback(
        self,
        local_fn: Callable[[], dict[str, Any]],
        local_route: ResolvedModelRoute,
        messages: Sequence[Mapping[str, Any]],
        *,
        tools: Sequence[Mapping[str, Any]] | None,
        temperature: float,
        max_tokens: int,
    ) -> dict[str, Any]:
        try:
            return {"used_fallback": False, "route": local_route.to_public_dict(), "response": local_fn()}
        except Exception as exc:
            if self.route_mode != "local_with_cloud_fallback":
                raise
            fb_route = self.resolve_route(local_healthy=False, require_auth=True)
            resp = self._call_cloud(fb_route, messages, tools=tools, temperature=temperature, max_tokens=max_tokens)
            return {
                "used_fallback": True,
                "fallback_reason": type(exc).__name__,
                "route": fb_route.to_public_dict(),
                "response": resp,
            }


def resolve_runtime_model_route_from_options(
    options: Mapping[str, Any] | None,
    *,
    env: Mapping[str, str] | None = None,
) -> ResolvedModelRoute:
    """Read optional `model_route` configuration from runtime options (defaults to `local_only`)."""
    opts = options if isinstance(options, Mapping) else {}
    cfg = opts.get("model_route") if isinstance(opts.get("model_route"), Mapping) else {}
    return resolve_cloud_provider_route(
        route_mode=str(cfg.get("route_mode") or DEFAULT_ROUTE_MODE),
        preset_id=str(cfg.get("preset_id") or "qwen_dashscope"),
        model=cfg.get("model"),
        base_url=cfg.get("base_url"),
        key_file=cfg.get("key_file"),
        env=env,
        require_auth=False,
    )
