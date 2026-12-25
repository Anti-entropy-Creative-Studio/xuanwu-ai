"""Xuanwu AI Personal Solo — Direct Feishu TLS/Token Transport, Fail-Closed Signed Card Actions,
and Proactive P2P Outbound Delivery (CV-02 & CV-07; Apache-2.0 Open-Core).

Zero elif, <= 4 AST branches per function, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import sys
import tempfile
import threading
import time
from types import MappingProxyType
from typing import Any, Callable, Mapping, MutableMapping
import urllib.error
import urllib.parse
import urllib.request

from xcsoa_runtime.channels.feishu.card_scope_projector import should_allow_feishu_status_card_patch
from xcsoa_runtime.channels.feishu.card_signing_helper import stamp_outbound_card_actions
from xcsoa_runtime.model_provider.dual_track_output_pipeline import converge_transitional_status_card
from xcsoa_runtime.personal_solo_cards_v105 import (
    V105_CARD_KINDS,
    extract_sdk_card_action_payload,
    guard_non_empty_feishu_post_content,
    scrub_outbound_diagnostic_filenames,
)
from xcsoa_runtime.personal_solo_router_and_cards import (
    GLOBAL_CARD_PROTOCOL_REGISTRY,
    L3_BATCH_CANCEL_CARD_KIND,
    PERSONAL_PREFS_CARD_KIND,
    _verify_personal_card_action_security,
    build_personal_solo_preference_card,
    claim_due_personal_reminders,
    is_preference_intent,
    load_open_personal_reminders,
)
from xcsoa_runtime.surfaces.declarative_projector import CardPatchThrottleGate
from xcsoa_runtime.tessera.grammar_manifest import is_schedule_cancel_clear_intent
from xcsoa_runtime.workspace.business_task_plugin import build_batch_clear_obligations_outcome

FEISHU_DIRECT_NO_PROXY_ENTRIES: tuple[str, ...] = (
    "open.feishu.cn",
    "msg-frontier.feishu.cn",
    ".feishu.cn",
    "open.larksuite.com",
    "msg-frontier.larksuite.com",
    ".larksuite.com",
    "127.0.0.1",
    "localhost",
)
FEISHU_OPEN_BASE_BY_DOMAIN: Mapping[str, str] = {
    "feishu": "https://open.feishu.cn",
    "lark": "https://open.larksuite.com",
}
_FEISHU_DOMAIN_ALIASES: Mapping[str, str] = {
    "feishu": "feishu",
    "feishu.cn": "feishu",
    "open.feishu.cn": "feishu",
    "lark": "lark",
    "larksuite": "lark",
    "larksuite.com": "lark",
    "open.larksuite.com": "lark",
}
PROXY_ENV_KEYS: tuple[str, ...] = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)
FEISHU_WS_ENDPOINT_URL = "https://open.feishu.cn/callback/ws/endpoint"
FEISHU_TOKEN_URL = "https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal"
FEISHU_REPLY_URL_TMPL = "https://open.feishu.cn/open-apis/im/v1/messages/{message_id}/reply"
FEISHU_PATCH_URL_TMPL = "https://open.feishu.cn/open-apis/im/v1/messages/{message_id}"
FEISHU_CREATE_MSG_URL_TMPL = "https://open.feishu.cn/open-apis/im/v1/messages?receive_id_type={receive_id_type}"
FEISHU_TOKEN_EXPIRE_SKEW_S = 300.0
FEISHU_TOKEN_MIN_TTL_S = 60.0
FEISHU_TOKEN_DEFAULT_EXPIRE_S = 7200.0
FEISHU_DETERMINISTIC_TOKEN_DENY_CODES: frozenset[str] = frozenset({"21001", "10003", "10014", "99991663"})
FEISHU_TOKEN_EVICT_CODES: frozenset[str] = frozenset({"99991663", "99991661"})
FEISHU_DELIVERY_DENY_CODES: frozenset[str] = frozenset({"21001", "99991661", "99991663", "10014", "10003", "230001", "230002", "230027"})
FEISHU_TOKEN_ERROR_HINTS: Mapping[str, str] = {
    "21001": (
        "飞书平台策略（错误码 21001）禁止当前账号签发机器人发送令牌（常见于豆包关联号或个人模式飞书号）。"
        "请在飞书免费创建或切换为『团队/企业组织』身份后重新创建自建应用。"
    ),
    "10003": "飞书 App ID 或 App Secret 校验未通过（错误码 10003），请核对飞书开放平台凭证页。",
    "10014": "飞书 App ID 或 App Secret 校验未通过（错误码 10014），请核对飞书开放平台凭证页。",
    "99991663": "飞书出站令牌已失效或应用未授权（错误码 99991663），请核对飞书应用发布状态与机器人能力。",
}
DELIVERY_STATUS_PENDING = "PENDING_SEND"
DELIVERY_STATUS_DELIVERED = "DELIVERED"
DELIVERY_STATUS_DENIED_POLICY = "DENIED_POLICY"
DELIVERY_STATUS_FAILED_HTTP = "FAILED_HTTP"
DELIVERY_STATUS_UNKNOWN_TIMEOUT = "UNKNOWN_TIMEOUT"
_LOG_ID_RE = re.compile(r"[A-Za-z0-9_-]{8,64}")
_NUMERIC_CODE_RE = re.compile(r"[0-9]{1,9}")
_LAST_HTTP_META = threading.local()
_LAST_OUTBOUND_FAILURE = threading.local()
_PERSONAL_CARD_PATCH_THROTTLE = CardPatchThrottleGate(min_interval_ms=300)
_HTTP_IO_ERRORS = (OSError, urllib.error.URLError, http.client.HTTPException, TimeoutError, ValueError, RuntimeError)


def _now_ms() -> int:
    return int(time.time() * 1000)


def _normalize_feishu_domain_token(raw: Any) -> str:
    clean = str(raw or "").strip().lower()
    stripped = re.sub(r"^https?://", "", clean).split("/", 1)[0].strip()
    return _FEISHU_DOMAIN_ALIASES.get(stripped, "feishu")


def resolve_feishu_domain_key(
    cfg: Mapping[str, Any] | None = None,
    *,
    domain: str = "",
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve normalized Feishu/Lark domain key (`feishu` or `lark`) via pure lookup table."""
    eff_env = os.environ if env is None else env
    raw = str(domain or eff_env.get("XUANWU_FEISHU_DOMAIN") or (cfg or {}).get("feishu_domain") or "feishu")
    return _normalize_feishu_domain_token(raw)


def resolve_feishu_open_base(
    cfg: Mapping[str, Any] | None = None,
    *,
    domain: str = "",
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve open API base URL honoring XUANWU_FEISHU_OPEN_BASE_URL or domain table."""
    eff_env = os.environ if env is None else env
    raw_base = str(eff_env.get("XUANWU_FEISHU_OPEN_BASE_URL") or (cfg or {}).get("feishu_open_base_url") or "").strip().rstrip("/")
    if raw_base.startswith(("https://", "http://")):
        return raw_base
    return FEISHU_OPEN_BASE_BY_DOMAIN[resolve_feishu_domain_key(cfg, domain=domain, env=env)]


def apply_direct_feishu_no_proxy(
    env: MutableMapping[str, str] | None = None,
    *,
    strip_proxy: bool = True,
) -> str:
    """Inject Feishu domains into NO_PROXY and optionally clear HTTP(S)_PROXY vars."""
    target = os.environ if env is None else env
    if strip_proxy:
        for key in PROXY_ENV_KEYS:
            target.pop(key, None)
    existing = [x.strip() for x in str(target.get("NO_PROXY") or target.get("no_proxy") or "").split(",") if x.strip()]
    merged = list(dict.fromkeys([*existing, *FEISHU_DIRECT_NO_PROXY_ENTRIES]))
    joined = ",".join(merged)
    target["NO_PROXY"] = joined
    target["no_proxy"] = joined
    return joined


def inject_system_truststore(importer: Callable[[str], Any] | None = None) -> dict[str, Any]:
    """Attach OS native root certificate store via `truststore.inject_into_ssl()` when available."""
    try:
        mod = importer("truststore") if importer is not None else __import__("truststore")
        mod.inject_into_ssl()
        return {"ok": True, "backend": "truststore"}
    except (ImportError, OSError, ValueError, RuntimeError, AttributeError) as exc:
        return {"ok": False, "backend": "stdlib_ssl", "reason": str(exc)[:160]}


def _direct_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
    )


def _sanitize_log_id(raw: Any) -> str:
    val = str(raw or "").strip()
    return val if _LOG_ID_RE.fullmatch(val) else "NONE"


def _extract_resp_log_id(headers: Any) -> str:
    if headers is None or not hasattr(headers, "get"):
        return "NONE"
    return _sanitize_log_id(headers.get("x-tt-logid") or headers.get("X-Tt-Logid") or "")


def _parse_json_dict_safe(raw_text: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw_text)
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _http_json_request(
    method: str,
    url: str,
    payload: Mapping[str, Any],
    *,
    headers: Mapping[str, str] | None = None,
    timeout_s: float = 12.0,
) -> tuple[int, dict[str, Any]]:
    _LAST_HTTP_META.log_id = "NONE"
    raw = json.dumps(dict(payload), ensure_ascii=False).encode("utf-8")
    req_headers = {"Content-Type": "application/json", **dict(headers or {})}
    req = urllib.request.Request(url, data=raw, headers=req_headers, method=method)
    try:
        with _direct_opener().open(req, timeout=timeout_s) as resp:
            _LAST_HTTP_META.log_id = _extract_resp_log_id(resp.headers)
            return int(resp.status), _parse_json_dict_safe(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        _LAST_HTTP_META.log_id = _extract_resp_log_id(exc.headers)
        raw_err = exc.read().decode("utf-8", errors="replace")
        return int(exc.code), _parse_json_dict_safe(raw_err)


def _http_post_json(
    url: str,
    payload: Mapping[str, Any],
    *,
    headers: Mapping[str, str] | None = None,
    timeout_s: float = 12.0,
) -> tuple[int, dict[str, Any]]:
    return _http_json_request("POST", url, payload, headers=headers, timeout_s=timeout_s)


def _classify_feishu_endpoint_body(status: int, body: Mapping[str, Any]) -> dict[str, Any]:
    raw_code = body.get("code", -1)
    is_num = isinstance(raw_code, (int, float, str)) and str(raw_code).lstrip("-").isdigit()
    code = int(raw_code) if is_num else -1
    data = body.get("data") if isinstance(body.get("data"), Mapping) else {}
    ws_url = str(data.get("URL") or data.get("url") or "").strip()
    if status == 200 and code == 0 and ws_url.startswith("wss://"):
        return {
            "ok": True,
            "ws_url": ws_url,
            "client_config": dict(data.get("ClientConfig") or {}),
            "message": "本地长连接已与飞书网关握手连通，请回飞书后台保存事件与回调",
        }
    detail = str(body.get("msg") or body.get("message") or f"HTTP_{status}_CODE_{code}").strip()
    return {
        "ok": False,
        "code": code,
        "http_status": status,
        "error": detail,
        "message": f"飞书网关拒绝长连接握手：{detail}",
    }


def probe_feishu_ws_endpoint(
    app_id: str,
    app_secret: str,
    *,
    post_fn: Callable[..., tuple[int, dict[str, Any]]] | None = None,
    timeout_s: float = 10.0,
    domain: str = "",
) -> dict[str, Any]:
    """Request real `POST /callback/ws/endpoint` bypassing proxies with system root CA."""
    aid = str(app_id or "").strip()
    sec = str(app_secret or "").strip()
    if not aid or not sec:
        return {
            "ok": False,
            "error": "FEISHU_CREDENTIALS_MISSING",
            "message": "请先填写飞书 App ID 与 App Secret 后再启动本地长连接握手",
        }
    sender = post_fn or _http_post_json
    ws_url = f"{resolve_feishu_open_base(domain=domain)}/callback/ws/endpoint"
    try:
        status, body = sender(
            ws_url,
            {"AppID": aid, "AppSecret": sec},
            headers={"locale": "zh"},
            timeout_s=timeout_s,
        )
        return _classify_feishu_endpoint_body(status, body)
    except _HTTP_IO_ERRORS as exc:
        return {
            "ok": False,
            "error": str(exc)[:200],
            "message": f"无法直连飞书长连接网关：{str(exc)[:140]}",
        }


def _sanitize_feishu_code(raw: Any) -> str:
    if isinstance(raw, bool):
        return "UNKNOWN"
    code = str(raw).strip() if raw is not None else ""
    return code if _NUMERIC_CODE_RE.fullmatch(code) else "UNKNOWN"


def _safe_expire_seconds(raw: Any) -> float:
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return FEISHU_TOKEN_DEFAULT_EXPIRE_S
    return val if val > 0.0 else FEISHU_TOKEN_DEFAULT_EXPIRE_S


def _build_token_error_hint(status: int, safe_code: str) -> str:
    preset = FEISHU_TOKEN_ERROR_HINTS.get(safe_code)
    if preset:
        return preset
    return f"飞书出站令牌请求未通过（HTTP {status} / 错误码 {safe_code}），请检查飞书应用发布状态与机器人能力。"


def _is_timeout_exception(exc: BaseException) -> bool:
    if isinstance(exc, TimeoutError):
        return True
    reason = getattr(exc, "reason", None)
    return isinstance(reason, TimeoutError) or "timed out" in str(exc).lower()


class FeishuTenantTokenCache:
    """Thread-safe in-memory TTL cache for Feishu tenant_access_token."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[tuple[str, str], tuple[str, float]] = {}

    @staticmethod
    def _make_key(app_id: str, app_secret: str) -> tuple[str, str]:
        sec_hash = hashlib.sha256(str(app_secret or "").encode("utf-8")).hexdigest()[:16]
        return str(app_id or "").strip(), sec_hash

    def get(self, app_id: str, app_secret: str, *, now_mono: float | None = None) -> str:
        key = self._make_key(app_id, app_secret)
        now = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and now < entry[1]:
                return entry[0]
            self._entries.pop(key, None)
            return ""

    def set(
        self,
        app_id: str,
        app_secret: str,
        token: str,
        expire_s: Any = FEISHU_TOKEN_DEFAULT_EXPIRE_S,
        *,
        now_mono: float | None = None,
    ) -> None:
        clean_tok = str(token or "").strip()
        if not clean_tok:
            return
        ttl = max(FEISHU_TOKEN_MIN_TTL_S, _safe_expire_seconds(expire_s) - FEISHU_TOKEN_EXPIRE_SKEW_S)
        now = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            self._entries[self._make_key(app_id, app_secret)] = (clean_tok, now + ttl)

    def invalidate(self, app_id: str) -> int:
        aid = str(app_id or "").strip()
        with self._lock:
            victims = [k for k in self._entries if k[0] == aid]
            for k in victims:
                self._entries.pop(k, None)
            return len(victims)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


FEISHU_TENANT_TOKEN_CACHE = FeishuTenantTokenCache()


def _classify_token_probe_result(
    status: int,
    body: Any,
    app_id: str,
    app_secret: str,
    cache: FeishuTenantTokenCache,
    fallback_log_id: str,
) -> dict[str, Any]:
    doc = body if isinstance(body, Mapping) else {}
    safe_code = _sanitize_feishu_code(doc.get("code"))
    safe_log = _sanitize_log_id(doc.get("log_id") or doc.get("x_tt_logid") or fallback_log_id)
    token = doc.get("tenant_access_token")
    if status == 200 and safe_code == "0" and isinstance(token, str) and token.strip():
        clean_tok = token.strip()
        cache.set(app_id, app_secret, clean_tok, doc.get("expire"))
        return {
            "ok": True, "token": clean_tok, "cached": False, "http_status": 200,
            "code": "0", "log_id": safe_log, "deterministic_deny": False, "human_hint": "",
        }
    return {
        "ok": False, "token": "", "cached": False, "http_status": int(status),
        "code": safe_code, "log_id": safe_log,
        "deterministic_deny": safe_code in FEISHU_DETERMINISTIC_TOKEN_DENY_CODES,
        "human_hint": _build_token_error_hint(int(status), safe_code),
    }


def probe_feishu_tenant_token(
    app_id: str,
    app_secret: str,
    *,
    post_fn: Callable[..., tuple[int, dict[str, Any]]] | None = None,
    cache: FeishuTenantTokenCache | None = None,
    use_cache: bool = True,
    timeout_s: float = 10.0,
    domain: str = "",
) -> dict[str, Any]:
    """Request or reuse cached Feishu tenant_access_token with sanitized error classification."""
    aid = str(app_id or "").strip()
    sec = str(app_secret or "").strip()
    eff_cache = FEISHU_TENANT_TOKEN_CACHE if cache is None else cache
    cached_tok = eff_cache.get(aid, sec) if use_cache else ""
    if cached_tok:
        return {
            "ok": True, "token": cached_tok, "cached": True, "http_status": 200,
            "code": "0", "log_id": "CACHED", "deterministic_deny": False, "human_hint": "",
        }
    _LAST_HTTP_META.log_id = "NONE"
    sender = post_fn or _http_post_json
    token_url = f"{resolve_feishu_open_base(domain=domain)}/open-apis/auth/v3/tenant_access_token/internal"
    try:
        status, body = sender(token_url, {"app_id": aid, "app_secret": sec}, timeout_s=timeout_s)
    except _HTTP_IO_ERRORS as exc:
        is_to = _is_timeout_exception(exc)
        return {
            "ok": False, "token": "", "cached": False, "http_status": 0,
            "code": "TIMEOUT" if is_to else "UNKNOWN", "log_id": "NONE",
            "timeout": is_to, "deterministic_deny": False,
            "human_hint": "飞书出站令牌请求超时，请检查网络连接。",
        }
    return _classify_token_probe_result(int(status), body, aid, sec, eff_cache, getattr(_LAST_HTTP_META, "log_id", "NONE"))


def _record_outbound_failure(
    *,
    stage: str,
    http_status: int,
    safe_code: str,
    safe_log_id: str,
    human_hint: str,
    timeout: bool = False,
) -> None:
    is_denied = safe_code in FEISHU_DELIVERY_DENY_CODES or http_status in (401, 403)
    d_status = DELIVERY_STATUS_UNKNOWN_TIMEOUT if timeout else (DELIVERY_STATUS_DENIED_POLICY if is_denied else DELIVERY_STATUS_FAILED_HTTP)
    _LAST_OUTBOUND_FAILURE.info = {
        "stage": stage, "http_status": int(http_status), "code": safe_code,
        "log_id": safe_log_id, "status": d_status, "human_hint": human_hint,
    }


def _fetch_tenant_token(app_id: str, app_secret: str, *, domain: str = "") -> str:
    res = probe_feishu_tenant_token(app_id, app_secret, domain=domain)
    if res.get("ok"):
        return str(res.get("token") or "")
    safe_code = str(res.get("code") or "UNKNOWN")
    safe_log = str(res.get("log_id") or "NONE")
    status = int(res.get("http_status") or 0)
    print(f"FEISHU_TENANT_TOKEN_FAILED http={status} code={safe_code} log_id={safe_log}", file=sys.stderr)
    _record_outbound_failure(
        stage="tenant_token", http_status=status, safe_code=safe_code, safe_log_id=safe_log,
        human_hint=str(res.get("human_hint") or ""), timeout=bool(res.get("timeout")),
    )
    return ""


def _is_retryable_token_expiry(status: int, body: Any) -> bool:
    doc = body if isinstance(body, Mapping) else {}
    safe_code = _sanitize_feishu_code(doc.get("code"))
    return int(status) == 401 or safe_code in FEISHU_TOKEN_EVICT_CODES or safe_code == "99991668"


def _feishu_authed_json_with_refresh(
    method: str,
    url: str,
    payload: Mapping[str, Any],
    *,
    app_id: str,
    app_secret: str,
    domain: str = "",
    timeout_s: float = 12.0,
) -> tuple[int, dict[str, Any]] | None:
    token = _fetch_tenant_token(app_id, app_secret, domain=domain)
    if not token:
        return None
    status, body = _http_json_request(method, url, payload, headers={"Authorization": f"Bearer {token}"}, timeout_s=timeout_s)
    if _is_retryable_token_expiry(status, body):
        FEISHU_TENANT_TOKEN_CACHE.invalidate(app_id)
        refreshed = probe_feishu_tenant_token(app_id, app_secret, use_cache=False, domain=domain)
        new_tok = str(refreshed.get("token") or "")
        if new_tok:
            return _http_json_request(method, url, payload, headers={"Authorization": f"Bearer {new_tok}"}, timeout_s=timeout_s)
    return status, body


def _handle_outbound_http_result(app_id: str, stage: str, status: int, body: Any) -> tuple[bool, Mapping[str, Any]]:
    doc = body if isinstance(body, Mapping) else {}
    safe_code = _sanitize_feishu_code(doc.get("code"))
    if status == 200 and safe_code == "0":
        return True, doc
    if _is_retryable_token_expiry(status, doc):
        FEISHU_TENANT_TOKEN_CACHE.invalidate(app_id)
    safe_log = _sanitize_log_id(doc.get("log_id") or doc.get("x_tt_logid") or getattr(_LAST_HTTP_META, "log_id", "NONE"))
    print(f"FEISHU_OUTBOUND_FAILED stage={stage} http={status} code={safe_code} log_id={safe_log}", file=sys.stderr)
    _record_outbound_failure(
        stage=stage, http_status=int(status), safe_code=safe_code, safe_log_id=safe_log,
        human_hint=_build_token_error_hint(int(status), safe_code),
    )
    return False, doc


def _extract_replied_card_mid(ok: bool, doc: Mapping[str, Any], fallback_mid: str) -> str:
    if not ok:
        return ""
    data = doc.get("data")
    if isinstance(data, Mapping) and data.get("message_id"):
        return str(data["message_id"])
    return fallback_mid


def _reply_feishu_text(app_id: str, app_secret: str, message_id: str, reply_text: str, *, domain: str = "") -> bool:
    _LAST_OUTBOUND_FAILURE.info = None
    if not message_id:
        return False
    reply_url = f"{resolve_feishu_open_base(domain=domain)}/open-apis/im/v1/messages/{message_id}/reply"
    clean_reply = scrub_outbound_diagnostic_filenames(reply_text)
    try:
        res = _feishu_authed_json_with_refresh(
            "POST", reply_url, {"content": json.dumps({"text": clean_reply}, ensure_ascii=False), "msg_type": "text"},
            app_id=app_id, app_secret=app_secret, domain=domain, timeout_s=12.0,
        )
    except _HTTP_IO_ERRORS as exc:
        _record_outbound_failure(stage="reply_text", http_status=0, safe_code="TIMEOUT" if _is_timeout_exception(exc) else "UNKNOWN", safe_log_id="NONE", human_hint="飞书文本发送超时，送达状态未知，已暂停自动重发。", timeout=True)
        return False
    if res is None:
        return False
    ok, _ = _handle_outbound_http_result(app_id, "reply_text", int(res[0]), res[1])
    return ok


def _reply_feishu_card(app_id: str, app_secret: str, message_id: str, card_obj: Mapping[str, Any], *, domain: str = "") -> str:
    _LAST_OUTBOUND_FAILURE.info = None
    if not message_id:
        return ""
    reply_url = f"{resolve_feishu_open_base(domain=domain)}/open-apis/im/v1/messages/{message_id}/reply"
    try:
        res = _feishu_authed_json_with_refresh(
            "POST", reply_url, {"content": json.dumps(dict(card_obj), ensure_ascii=False), "msg_type": "interactive"},
            app_id=app_id, app_secret=app_secret, domain=domain, timeout_s=12.0,
        )
    except _HTTP_IO_ERRORS as exc:
        _record_outbound_failure(stage="reply_card", http_status=0, safe_code="TIMEOUT" if _is_timeout_exception(exc) else "UNKNOWN", safe_log_id="NONE", human_hint="飞书卡片发送超时，送达状态未知，已暂停自动重发。", timeout=True)
        return ""
    if res is None:
        return ""
    ok, doc = _handle_outbound_http_result(app_id, "reply_card", int(res[0]), res[1])
    return _extract_replied_card_mid(ok, doc, message_id)


def _patch_feishu_card(app_id: str, app_secret: str, card_message_id: str, card_obj: Mapping[str, Any], *, domain: str = "") -> bool:
    _LAST_OUTBOUND_FAILURE.info = None
    if not card_message_id:
        return False
    patch_url = f"{resolve_feishu_open_base(domain=domain)}/open-apis/im/v1/messages/{card_message_id}"
    try:
        res = _feishu_authed_json_with_refresh(
            "PATCH", patch_url, {"content": json.dumps(dict(card_obj), ensure_ascii=False)},
            app_id=app_id, app_secret=app_secret, domain=domain, timeout_s=12.0,
        )
    except _HTTP_IO_ERRORS as exc:
        _record_outbound_failure(stage="patch_card", http_status=0, safe_code="TIMEOUT" if _is_timeout_exception(exc) else "UNKNOWN", safe_log_id="NONE", human_hint="飞书卡片更新超时，送达状态未知，已暂停自动重发。", timeout=True)
        return False
    if res is None:
        return False
    ok, _ = _handle_outbound_http_result(app_id, "patch_card", int(res[0]), res[1])
    return ok


FEISHU_REACTION_EMOJI_TABLE: Mapping[str, str] = MappingProxyType({
    "OK": "OK",
    "THUMBSUP": "THUMBSUP",
    "DONE": "DONE",
    "HEART": "HEART",
    "HUG": "HUG",
    "FACEPALM": "FACEPALM",
    "CRY": "CRY",
    "SOB": "SOB",
    "LIKE": "THUMBSUP",
})
FEISHU_REACTION_PERM_DENY_CODES: frozenset[str] = frozenset({"99991672", "99991663", "99991668", "230002", "230027"})


def _react_feishu_message(
    app_id: str,
    app_secret: str,
    message_id: str,
    emoji_type: str,
    *,
    domain: str = "",
    post_fn: Callable[..., tuple[int, dict[str, Any]]] | None = None,
) -> tuple[bool, str]:
    """Attach native Feishu emoji reaction; returns (False, 'PERMISSION_DENIED') when scope missing."""
    norm_emoji = FEISHU_REACTION_EMOJI_TABLE.get(str(emoji_type or "OK").strip().upper(), "OK")
    token = _fetch_tenant_token(app_id, app_secret, domain=domain)
    if not token or not message_id:
        return False, "TOKEN_OR_MESSAGE_MISSING"
    url = f"{resolve_feishu_open_base(domain=domain)}/open-apis/im/v1/messages/{message_id}/reactions"
    sender = post_fn or _http_post_json
    try:
        status, body = sender(url, {"reaction_type": {"emoji_type": norm_emoji}}, headers={"Authorization": f"Bearer {token}"}, timeout_s=8.0)
    except _HTTP_IO_ERRORS:
        return False, "NETWORK_ERROR"
    safe_code = _sanitize_feishu_code((body if isinstance(body, Mapping) else {}).get("code"))
    if int(status) == 200 and safe_code == "0":
        return True, "OK"
    if int(status) in (401, 403) or safe_code in FEISHU_REACTION_PERM_DENY_CODES:
        return False, "PERMISSION_DENIED"
    return False, safe_code


def _delete_feishu_message(app_id: str, app_secret: str, message_id: str, *, domain: str = "") -> bool:
    """Best-effort retract of a transitional status card when REACT_ONLY succeeds."""
    token = _fetch_tenant_token(app_id, app_secret, domain=domain)
    if not token or not message_id:
        return False
    url = f"{resolve_feishu_open_base(domain=domain)}/open-apis/im/v1/messages/{message_id}"
    try:
        status, body = _http_json_request("DELETE", url, {}, headers={"Authorization": f"Bearer {token}"}, timeout_s=8.0)
    except _HTTP_IO_ERRORS:
        return False
    return int(status) == 200 and _sanitize_feishu_code(body.get("code")) == "0"


def _encode_mapping_p2p_body(payload: Mapping[str, Any]) -> tuple[str, str]:
    if "zh_cn" in payload:
        if not guard_non_empty_feishu_post_content(payload):
            raise ValueError("EMPTY_FEISHU_POST_CONTENT_BLOCKED")
        return "post", json.dumps(dict(payload), ensure_ascii=False)
    return "interactive", json.dumps(dict(payload), ensure_ascii=False)


def _encode_proactive_p2p_body(content_or_card: str | Mapping[str, Any]) -> tuple[str, str]:
    if isinstance(content_or_card, Mapping):
        return _encode_mapping_p2p_body(content_or_card)
    return "text", json.dumps({"text": scrub_outbound_diagnostic_filenames(str(content_or_card))}, ensure_ascii=False)


def _send_feishu_proactive_p2p(
    app_id: str,
    app_secret: str,
    receive_id: str,
    content_or_card: str | Mapping[str, Any],
    *,
    receive_id_type: str = "chat_id",
    domain: str = "",
) -> str:
    """Send proactive P2P text or Schema 2.0 interactive card to active Personal Solo owner."""
    _LAST_OUTBOUND_FAILURE.info = None
    if not receive_id:
        return ""
    msg_type, encoded = _encode_proactive_p2p_body(content_or_card)
    create_url = f"{resolve_feishu_open_base(domain=domain)}/open-apis/im/v1/messages?receive_id_type={receive_id_type}"
    try:
        res = _feishu_authed_json_with_refresh(
            "POST", create_url, {"receive_id": str(receive_id), "msg_type": msg_type, "content": encoded},
            app_id=app_id, app_secret=app_secret, domain=domain, timeout_s=12.0,
        )
    except _HTTP_IO_ERRORS as exc:
        _record_outbound_failure(stage="proactive_p2p", http_status=0, safe_code="TIMEOUT" if _is_timeout_exception(exc) else "UNKNOWN", safe_log_id="NONE", human_hint="主动私聊发送超时。", timeout=True)
        return ""
    if res is None:
        return ""
    ok, doc = _handle_outbound_http_result(app_id, "proactive_p2p", int(res[0]), res[1])
    data = doc.get("data") if ok and isinstance(doc.get("data"), Mapping) else {}
    return str(data.get("message_id") or "")


def _read_status_file_safe(status_path: Path) -> dict[str, Any]:
    if not status_path.is_file():
        return {}
    return _parse_json_dict_safe(status_path.read_text(encoding="utf-8", errors="replace"))


def _write_status_file(status_path: Path, state: str, detail: Mapping[str, Any]) -> None:
    import datetime as _dt

    status_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "state": state,
        "pid": os.getpid(),
        "heartbeat_ts_ms": _now_ms(),
        "updated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        **dict(detail),
    }
    tmp = status_path.with_name(f".{status_path.name}.tmp.{os.getpid()}")
    tmp.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, status_path)


def _sync_outbound_error_to_status_file(
    data_root: str | Path,
    outbound_error: Mapping[str, Any] | None,
    *,
    last_receipt: Mapping[str, Any] | None = None,
) -> None:
    from xcsoa_runtime.personal_solo_ux_residuals_v1064 import resolve_status_state_for_outbound_sync

    status_path = Path(data_root).expanduser() / "locks" / "personal_solo_daemon_status.json"
    existing = _read_status_file_safe(status_path)
    merged = {
        **existing,
        "outbound_token_ok": (outbound_error is None),
        "last_outbound_error": dict(outbound_error) if outbound_error is not None else None,
        "last_delivery_receipt": dict(last_receipt) if last_receipt is not None else existing.get("last_delivery_receipt"),
    }
    state = resolve_status_state_for_outbound_sync(existing, merged)
    _write_status_file(status_path, state, merged)


def _merge_preserved_outbound_fields(status_path: Path, detail: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(detail)
    existing = _read_status_file_safe(status_path)
    for key in ("last_outbound_error", "last_delivery_receipt"):
        if key not in out and key in existing:
            out[key] = existing[key]
    return out


def is_daemon_status_healthy(
    status: Mapping[str, Any],
    *,
    expected_app_id: str,
    expected_pid: int | None = None,
    now_ms: int | None = None,
    max_stale_ms: int = 15_000,
) -> bool:
    """Validate that a daemon status snapshot represents a live, current-generation CONNECTED heartbeat."""
    if str(status.get("state") or "") != "CONNECTED":
        return False
    if str(status.get("feishu_app_id") or "") != str(expected_app_id or ""):
        return False
    if expected_pid is not None and int(status.get("pid") or 0) != int(expected_pid):
        return False
    hb = int(status.get("heartbeat_ts_ms") or 0)
    ref_now = _now_ms() if now_ms is None else int(now_ms)
    return hb > 0 and (ref_now - hb) <= max_stale_ms


def _consume_last_outbound_failure(delivery_mode: str) -> dict[str, Any]:
    info = getattr(_LAST_OUTBOUND_FAILURE, "info", None)
    _LAST_OUTBOUND_FAILURE.info = None
    if isinstance(info, Mapping):
        return dict(info)
    return {
        "stage": delivery_mode or "reply",
        "http_status": 0,
        "code": "UNKNOWN",
        "log_id": "NONE",
        "status": DELIVERY_STATUS_FAILED_HTTP,
        "human_hint": "飞书出站发送未获成功回执，请检查飞书应用授权与网络状态。",
    }


def _finalize_delivery_outcome(
    runtime_ctx: Mapping[str, Any],
    store: Any,
    *,
    message_id: str,
    output_id: str,
    sent: bool,
    delivery_mode: str,
    attempt: int = 1,
    now_ms: int | None = None,
) -> dict[str, Any]:
    if sent:
        receipt = store.record_delivery_receipt(
            message_id=message_id, output_id=output_id, status=DELIVERY_STATUS_DELIVERED,
            stage="delivered", attempt=attempt, delivery_mode=delivery_mode, now_ms=now_ms,
        )
        getattr(store, "commit_delivered_turn_highlight", lambda *_a: None)(message_id)
        _sync_outbound_error_to_status_file(runtime_ctx["data_root"], None, last_receipt=receipt)
        return {"delivery_status": DELIVERY_STATUS_DELIVERED, "outbound_error": None}
    fail = _consume_last_outbound_failure(delivery_mode)
    receipt = store.record_delivery_receipt(
        message_id=message_id, output_id=output_id, status=str(fail.get("status") or DELIVERY_STATUS_FAILED_HTTP),
        stage=str(fail.get("stage") or "reply"), attempt=attempt, delivery_mode=delivery_mode,
        error_code=str(fail.get("code") or "UNKNOWN"), log_id=str(fail.get("log_id") or "NONE"),
        human_hint=str(fail.get("human_hint") or ""), now_ms=now_ms,
    )
    store.write_fault_receipt(
        message_id, "FEISHU_DELIVERY_FAILED",
        f"status={receipt['status']} stage={receipt['stage']} code={receipt['error_code']} log_id={receipt['log_id']}",
    )
    err_snapshot = {
        "code": receipt["error_code"], "status": receipt["status"], "stage": receipt["stage"],
        "log_id": receipt["log_id"], "ts_ms": receipt["ts_ms"], "human_hint": receipt["human_hint"],
    }
    _sync_outbound_error_to_status_file(runtime_ctx["data_root"], err_snapshot, last_receipt=receipt)
    return {"delivery_status": receipt["status"], "outbound_error": err_snapshot}


def _sanitize_token_probe_public(tok_probe: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "ok": bool(tok_probe.get("ok")),
        "http_status": int(tok_probe.get("http_status") or 0),
        "code": str(tok_probe.get("code") or "UNKNOWN"),
        "log_id": str(tok_probe.get("log_id") or "NONE"),
        "deterministic_deny": bool(tok_probe.get("deterministic_deny")),
        "human_hint": str(tok_probe.get("human_hint") or ""),
    }


def _probe_outbound_token_if_ws_ok(ctx: Mapping[str, Any], ws_probe: Mapping[str, Any]) -> dict[str, Any]:
    if ws_probe.get("ok"):
        dom = str(ctx.get("feishu_domain") or "")
        return probe_feishu_tenant_token(ctx["feishu_app_id"], ctx["feishu_app_secret"], use_cache=False, domain=dom)
    return {
        "ok": False, "code": "WS_SKIPPED", "http_status": 0, "log_id": "NONE",
        "deterministic_deny": False, "human_hint": "",
    }


def _append_highlight_line(path: Path, record: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(dict(record), ensure_ascii=False) + "\n")


def _should_patch_personal_card(open_mid: str, res: Mapping[str, Any], *, now_ms: int | None = None) -> bool:
    if not open_mid or not res.get("card_patch"):
        return False
    status = str(res.get("status") or "").upper()
    terminal_states = ("UPDATED", "NO_CHANGE", "CANCELLED", "BATCH_CANCELLED", "BATCH_PARTIAL_CLOUD_DEGRADED", "BATCH_CANCEL_ABORTED", "DONE", "FAILED", "ARMED", "SNOOZED", "COMPLETED", "MEMORY_UNDONE", "CHOICE_SELECTED", "RETRY_QUEUED", "MORNING_CONTINUE", "MORNING_FRESH")
    is_terminal = status in terminal_states
    ts = _now_ms() if now_ms is None else int(now_ms)
    return _PERSONAL_CARD_PATCH_THROTTLE.allow_patch(open_mid, now_ms=ts, is_terminal=is_terminal)


def _extract_card_action_triad(action_payload: Any) -> tuple[Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]]:
    unpacked = extract_sdk_card_action_payload(action_payload)
    action = unpacked["action"]
    return action, action["value"], action["form_value"]


def _dispatch_registered_personal_card(
    runtime_ctx: Mapping[str, Any],
    store: Any,
    spec: Any,
    val: Mapping[str, Any],
    form_val: Mapping[str, Any],
    open_mid: str,
    event_nonce: str,
    actor_id: str,
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool] | None,
    *,
    defer_patch: bool = False,
) -> dict[str, Any]:
    explicit_secret = str(runtime_ctx.get("pref_hmac_secret") or "")
    if spec.kind != L3_BATCH_CANCEL_CARD_KIND:
        blocked = _verify_personal_card_action_security(
            runtime_ctx["data_root"], val, explicit_secret, fallback_nonce=event_nonce, actor_id=actor_id,
        )
        if blocked is not None:
            return blocked
    res = spec.handler(
        data_root=runtime_ctx["data_root"],
        action_val=val,
        form_value=form_val,
        hmac_secret=explicit_secret,
    )
    _maybe_sync_cloud_cancel_after_card(runtime_ctx, res)
    if (not defer_patch) and _should_patch_personal_card(open_mid, res):
        patcher = card_patch_fn or _patch_feishu_card
        patcher(str(runtime_ctx.get("feishu_app_id") or ""), str(runtime_ctx.get("feishu_app_secret") or ""), open_mid, res["card_patch"])
    _append_highlight_line(store.highlights_path, {"kind": spec.kind.lower(), "status": res.get("status"), "ts_ms": _now_ms()})
    return res


def handle_personal_card_action(
    runtime_ctx: Mapping[str, Any],
    action_payload: Any,
    *,
    store: Any,
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool] | None = None,
    defer_patch: bool = False,
) -> dict[str, Any]:
    """Fail-Closed Feishu interactive card callback dispatcher (supports dict & real lark_oapi SDK objects)."""
    unpacked = extract_sdk_card_action_payload(action_payload)
    action = unpacked["action"]
    val, form_val = action["value"], action["form_value"]
    open_mid = unpacked["open_message_id"]
    event_nonce = unpacked["event_id"]
    actor_id = unpacked["operator_open_id"]
    spec = GLOBAL_CARD_PROTOCOL_REGISTRY.resolve(dict(val))
    registered_kinds = frozenset({PERSONAL_PREFS_CARD_KIND, L3_BATCH_CANCEL_CARD_KIND}) | V105_CARD_KINDS
    if spec is not None and spec.kind in registered_kinds:
        return _dispatch_registered_personal_card(
            runtime_ctx, store, spec, val, form_val, open_mid, event_nonce, actor_id, card_patch_fn, defer_patch=defer_patch,
        )
    blocked = _verify_personal_card_action_security(
        runtime_ctx["data_root"], val, str(runtime_ctx.get("pref_hmac_secret") or ""), fallback_nonce=event_nonce, actor_id=actor_id,
    )
    if blocked is not None:
        return blocked
    _append_highlight_line(
        store.highlights_path,
        {"kind": "card_action", "tag": str(action.get("tag") or ""), "value": dict(val), "ts_ms": _now_ms()},
    )
    return {"toast": {"type": "success", "content": "已收到卡片动作并写入本地账本"}}



_PERSONAL_L3_CLOUD_MARKERS: tuple[str, ...] = (
    "L3 履约｜", "[玄武L3", "提醒｜", "小乌龟提醒｜", "每日持续打卡督学契约",
)


def _matches_personal_l3_cloud_orphan(ev: Mapping[str, Any]) -> bool:
    if str(ev.get("status") or "").strip().lower() == "cancelled":
        return False
    blob = f"{ev.get('summary') or ''} {ev.get('description') or ''}"
    return any(m in blob for m in _PERSONAL_L3_CLOUD_MARKERS)


def _scan_single_personal_calendar_orphans(
    base: str,
    cal_id: str,
    token: str,
    anchor: int,
) -> tuple[bool, list[dict[str, str]]]:
    enc_cid = urllib.parse.quote(str(cal_id or "primary").strip(), safe="")
    url = f"{base}/open-apis/calendar/v4/calendars/{enc_cid}/events?anchor_time={anchor}&page_size=50"
    code, doc = _http_json_request("GET", url, headers={"Authorization": f"Bearer {token}"}, timeout_s=3.5)
    ok = (code == 200 and int(doc.get("code", -1)) == 0 and isinstance(doc.get("data"), Mapping))
    items = ((doc.get("data") or {}).get("items") or []) if ok else []
    hits = [
        {"calendar_id": cal_id, "calendar_event_id": str(ev.get("event_id") or "").strip(), "summary": str(ev.get("summary") or "飞书云端提醒日程").strip()}
        for ev in items
        if isinstance(ev, Mapping) and str(ev.get("event_id") or "").strip() and _matches_personal_l3_cloud_orphan(ev)
    ]
    return ok, hits


def probe_personal_feishu_cloud_l3_orphans_with_status(
    app_id: str,
    app_secret: str,
    *,
    domain: str = "",
) -> tuple[list[dict[str, str]], bool]:
    """Scan all accessible Personal Solo Feishu calendars (`primary` + app calendars) and return `(orphans, probe_ok)`."""
    from xcsoa_runtime.personal_solo_ux_residuals_v1064 import discover_personal_feishu_calendar_ids

    if not (app_id.strip() and app_secret.strip()):
        return [], False
    token = _fetch_tenant_token(app_id, app_secret, domain=domain)
    if not token:
        return [], False
    base = resolve_feishu_open_base(domain=domain)
    anchor = int(time.time()) - 86400
    cal_ids = discover_personal_feishu_calendar_ids(base, token, _http_json_request)
    found: list[dict[str, str]] = []
    any_ok = False
    seen_eids: set[str] = set()
    for cid in cal_ids:
        ok, hits = _scan_single_personal_calendar_orphans(base, cid, token, anchor)
        any_ok = any_ok or ok
        for row in hits:
            if row["calendar_event_id"] not in seen_eids:
                seen_eids.add(row["calendar_event_id"])
                found.append(row)
    return found, any_ok


def probe_personal_feishu_cloud_l3_orphans(app_id: str, app_secret: str, *, domain: str = "") -> list[dict[str, str]]:
    """Best-effort scan of Personal Solo's Feishu calendars for residual Xuanwu/Turtle L3 recurring events."""
    return probe_personal_feishu_cloud_l3_orphans_with_status(app_id, app_secret, domain=domain)[0]


def _sync_and_reconcile_personal_cloud_cancel(runtime_ctx: Mapping[str, Any], res: Any) -> None:
    from xcsoa_runtime.channels.feishu.unified_choice_card import build_greyed_out_patch_card
    from xcsoa_runtime.personal_solo_ux_residuals_v1064 import reconcile_personal_batch_disarm_cloud_receipt

    rem_refs = res.get("remote_calendar_event_refs") if isinstance(res, dict) else None
    if not isinstance(res, dict) or not isinstance(rem_refs, list) or not rem_refs:
        return
    deleted = delete_personal_feishu_cloud_l3_orphans(
        str(runtime_ctx.get("feishu_app_id") or ""),
        str(runtime_ctx.get("feishu_app_secret") or ""),
        rem_refs,
        domain=str(runtime_ctx.get("feishu_domain") or ""),
    )
    reconcile_personal_batch_disarm_cloud_receipt(
        res,
        deleted_cloud_count=deleted,
        patch_builder_fn=build_greyed_out_patch_card,
        now_ms=_now_ms(),
    )


def _maybe_sync_cloud_cancel_after_card(runtime_ctx: Mapping[str, Any], res: Any) -> None:
    _sync_and_reconcile_personal_cloud_cancel(runtime_ctx, res)


def delete_personal_feishu_cloud_l3_orphans(
    app_id: str,
    app_secret: str,
    refs: Sequence[Mapping[str, Any]],
    *,
    domain: str = "",
) -> int:
    """Delete confirmed Xuanwu/Turtle cloud orphan events from Personal Solo's Feishu calendar."""
    valid_refs = [r for r in (refs or ()) if isinstance(r, Mapping) and str(r.get("calendar_event_id") or "").strip()]
    token = _fetch_tenant_token(app_id, app_secret, domain=domain) if (valid_refs and app_id.strip() and app_secret.strip()) else ""
    if not token:
        return 0
    base = resolve_feishu_open_base(domain=domain)
    deleted = 0
    for r in valid_refs:
        cid = urllib.parse.quote(str(r.get("calendar_id") or "primary").strip(), safe="")
        eid = urllib.parse.quote(str(r.get("calendar_event_id") or "").strip(), safe="")
        code, doc = _http_json_request("DELETE", f"{base}/open-apis/calendar/v4/calendars/{cid}/events/{eid}?need_notification=false", headers={"Authorization": f"Bearer {token}"}, timeout_s=4.0)
        deleted += int(code == 200 and int(doc.get("code", -1)) == 0)
    return deleted


def _handle_solo_schedule_clear_intent(
    runtime_ctx: Mapping[str, Any],
    *,
    sender_open_id: str,
    message_id: str,
    user_text: str,
    reply_fn: Callable[[str, str, str, str], bool],
    card_reply_fn: Callable[[str, str, str, Mapping[str, Any]], str],
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool],
    status_card_id: str = "",
) -> dict[str, Any]:
    from xcsoa_runtime.personal_solo_cards_v105 import PERSONAL_REMINDER_CARD_KIND, build_personal_batch_cancel_confirm_card
    from xcsoa_runtime.personal_solo_ux_residuals_v1064 import build_solo_direct_clear_outcome

    del user_text
    app_id = str(runtime_ctx["feishu_app_id"])
    app_sec = str(runtime_ctx["feishu_app_secret"])
    dom = str(runtime_ctx.get("feishu_domain") or "")
    reminders = load_open_personal_reminders(runtime_ctx["data_root"])
    cloud_orphans, cloud_ok = probe_personal_feishu_cloud_l3_orphans_with_status(app_id, app_sec, domain=dom)
    outcome = build_solo_direct_clear_outcome(
        data_root=runtime_ctx["data_root"],
        sender_open_id=sender_open_id,
        explicit_secret=str(runtime_ctx.get("pref_hmac_secret") or ""),
        local_reminders=reminders,
        cloud_orphans=cloud_orphans,
        cloud_probe_ok=cloud_ok,
        card_builder_fn=build_personal_batch_cancel_confirm_card,
    )
    confirm_card = outcome.get("confirm_card")
    if isinstance(confirm_card, dict):
        if status_card_id:
            should_allow_feishu_status_card_patch(status_card_id, stage="done", is_terminal=True)
            ok, mode = converge_transitional_status_card(
                status_card_id=status_card_id,
                patch_fn=lambda cid, c: card_patch_fn(app_id, app_sec, cid, c),
                answer_text=outcome["answer"],
                terminal_card=confirm_card,
            )
            return {"ok": ok, "card_kind": PERSONAL_REMINDER_CARD_KIND, "delivery_mode": mode, "matched_count": outcome["matched_count"], "answer": outcome["answer"], "confirm_card": confirm_card}
        mid = card_reply_fn(app_id, app_sec, message_id, confirm_card)
        return {"ok": bool(mid), "card_kind": PERSONAL_REMINDER_CARD_KIND, "card_message_id": mid, "matched_count": outcome["matched_count"], "answer": outcome["answer"], "confirm_card": confirm_card}
    if status_card_id:
        should_allow_feishu_status_card_patch(status_card_id, stage="done", is_terminal=True)
        ok, mode = converge_transitional_status_card(
            status_card_id=status_card_id,
            patch_fn=lambda cid, c: card_patch_fn(app_id, app_sec, cid, c),
            answer_text=outcome["answer"],
        )
        return {"ok": ok, "matched_count": 0, "delivery_mode": mode, "answer": outcome["answer"]}
    sent = reply_fn(app_id, app_sec, message_id, outcome["answer"])
    return {"ok": sent, "matched_count": 0, "delivery_mode": "text", "answer": outcome["answer"]}


def _try_dispatch_solo_card_shortcut(
    runtime_ctx: Mapping[str, Any],
    *,
    sender_open_id: str,
    effective_chat: str,
    message_id: str,
    user_text: str,
    reply_fn: Callable[[str, str, str, str], bool],
    card_reply_fn: Callable[[str, str, str, Mapping[str, Any]], str],
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool],
) -> dict[str, Any] | None:
    if is_preference_intent(user_text):
        card = build_personal_solo_preference_card(
            owner_open_id=sender_open_id,
            chat_id=effective_chat,
            data_root=runtime_ctx["data_root"],
            hmac_secret=str(runtime_ctx.get("pref_hmac_secret") or ""),
        )
        mid = card_reply_fn(str(runtime_ctx["feishu_app_id"]), str(runtime_ctx["feishu_app_secret"]), message_id, card)
        return {"ok": bool(mid), "card_kind": PERSONAL_PREFS_CARD_KIND, "card_message_id": mid}
    if is_schedule_cancel_clear_intent(user_text):
        return _handle_solo_schedule_clear_intent(
            runtime_ctx, sender_open_id=sender_open_id, message_id=message_id, user_text=user_text,
            reply_fn=reply_fn, card_reply_fn=card_reply_fn, card_patch_fn=card_patch_fn,
        )
    from xcsoa_runtime.personal_solo_steward_and_tools import build_personal_aihot_digest_card, has_personal_aihot_card_request
    if has_personal_aihot_card_request(user_text):
        hcard = build_personal_aihot_digest_card(limit=5)
        mid = card_reply_fn(str(runtime_ctx["feishu_app_id"]), str(runtime_ctx["feishu_app_secret"]), message_id, hcard)
        return {"ok": bool(mid), "card_kind": "AIHOT_DIGEST", "card_message_id": mid}
    return None


def save_owner_p2p_route_0600(
    data_root: Path | str,
    *,
    chat_id: str,
    owner_open_id: str,
    now_ms: int | None = None,
) -> Path | None:
    """Atomically persist latest authorized owner P2P route under 0o600 permissions."""
    cid = str(chat_id or "").strip()
    oid = str(owner_open_id or "").strip()
    if not (cid or oid):
        return None
    target = Path(str(data_root)).expanduser() / "R3" / "Workspace" / "owner_p2p_route.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    ts = _now_ms() if now_ms is None else int(now_ms)
    raw = (json.dumps({"chat_id": cid, "owner_open_id": oid, "updated_at_ms": ts}, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".xw_route_tmp_")
    try:
        getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
        os.write(fd, raw)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp_name, target)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return target


def load_owner_p2p_route(data_root: Path | str) -> dict[str, Any]:
    target = Path(str(data_root)).expanduser() / "R3" / "Workspace" / "owner_p2p_route.json"
    if not target.is_file():
        return {}
    return _parse_json_dict_safe(target.read_text(encoding="utf-8", errors="replace"))


def _resolve_due_reminder_recipient(runtime_ctx: Mapping[str, Any], route: Mapping[str, Any]) -> tuple[str, str]:
    chat_id = str(route.get("chat_id") or runtime_ctx.get("owner_chat_id") or "").strip()
    if chat_id:
        return chat_id, "chat_id"
    open_id = str(route.get("owner_open_id") or runtime_ctx.get("owner_open_id") or "").strip()
    return open_id, "open_id"


def _dispatch_one_due_reminder(
    runtime_ctx: Mapping[str, Any],
    item: Mapping[str, Any],
    receive_id: str,
    receive_id_type: str,
    send_fn: Callable[[str, str, str], bool | str] | None,
) -> bool:
    title = str(item.get("title") or "定时待办").strip()
    when_txt = str(item.get("remind_at_local") or "").strip()
    msg = f"定时提醒：{title}" + (f"（设定时间 {when_txt}）" if when_txt else "")
    if callable(send_fn):
        try:
            return bool(send_fn(receive_id, receive_id_type, msg))
        except _HTTP_IO_ERRORS as exc:
            print(f"PERSONAL_REMINDER_SEND_FAILED id={item.get('id')} err={str(exc)[:120]}", file=sys.stderr)
            return False
    app_id = str(runtime_ctx.get("feishu_app_id") or "").strip()
    app_sec = str(runtime_ctx.get("feishu_app_secret") or "").strip()
    if not (app_id and app_sec and receive_id):
        return False
    dom = str(runtime_ctx.get("feishu_domain") or "")
    return bool(_send_feishu_proactive_p2p(app_id, app_sec, receive_id, msg, receive_id_type=receive_id_type, domain=dom))


def scan_and_dispatch_due_personal_reminders(
    runtime_ctx: Mapping[str, Any],
    *,
    now_ms: int | None = None,
    send_fn: Callable[[str, str, str], bool | str] | None = None,
) -> list[dict[str, Any]]:
    """Scan OPEN due reminders (t(State) < t(Send)) and dispatch proactive P2P reminders."""
    data_root = runtime_ctx.get("data_root")
    if not data_root:
        return []
    claimed = claim_due_personal_reminders(data_root, now_ms=now_ms)
    if not claimed:
        return []
    route = load_owner_p2p_route(data_root)
    receive_id, receive_id_type = _resolve_due_reminder_recipient(runtime_ctx, route)
    receipts: list[dict[str, Any]] = []
    for item in claimed:
        sent = _dispatch_one_due_reminder(runtime_ctx, item, receive_id, receive_id_type, send_fn)
        receipts.append({
            "id": str(item.get("id") or ""),
            "title": str(item.get("title") or ""),
            "due_at_ms": item.get("due_at_ms"),
            "reminded_at_ms": item.get("reminded_at_ms"),
            "receive_id": receive_id,
            "receive_id_type": receive_id_type,
            "sent": sent,
        })
    return receipts


__all__ = [
    "DELIVERY_STATUS_DELIVERED",
    "DELIVERY_STATUS_DENIED_POLICY",
    "DELIVERY_STATUS_FAILED_HTTP",
    "DELIVERY_STATUS_PENDING",
    "DELIVERY_STATUS_UNKNOWN_TIMEOUT",
    "FEISHU_CREATE_MSG_URL_TMPL",
    "FEISHU_DELIVERY_DENY_CODES",
    "FEISHU_DETERMINISTIC_TOKEN_DENY_CODES",
    "FEISHU_DIRECT_NO_PROXY_ENTRIES",
    "FEISHU_OPEN_BASE_BY_DOMAIN",
    "FEISHU_PATCH_URL_TMPL",
    "FEISHU_REACTION_EMOJI_TABLE",
    "FEISHU_REACTION_PERM_DENY_CODES",
    "FEISHU_REPLY_URL_TMPL",
    "FEISHU_TENANT_TOKEN_CACHE",
    "FEISHU_TOKEN_DEFAULT_EXPIRE_S",
    "FEISHU_TOKEN_ERROR_HINTS",
    "FEISHU_TOKEN_EVICT_CODES",
    "FEISHU_TOKEN_EXPIRE_SKEW_S",
    "FEISHU_TOKEN_MIN_TTL_S",
    "FEISHU_TOKEN_URL",
    "FEISHU_WS_ENDPOINT_URL",
    "FeishuTenantTokenCache",
    "PROXY_ENV_KEYS",
    "_HTTP_IO_ERRORS",
    "_LAST_HTTP_META",
    "_LAST_OUTBOUND_FAILURE",
    "_PERSONAL_CARD_PATCH_THROTTLE",
    "_build_token_error_hint",
    "_classify_feishu_endpoint_body",
    "_classify_token_probe_result",
    "_consume_last_outbound_failure",
    "_delete_feishu_message",
    "_direct_opener",
    "_dispatch_registered_personal_card",
    "_extract_card_action_triad",
    "_extract_resp_log_id",
    "_fetch_tenant_token",
    "_finalize_delivery_outcome",
    "_handle_outbound_http_result",
    "_handle_solo_schedule_clear_intent",
    "_http_json_request",
    "_http_post_json",
    "_is_timeout_exception",
    "_merge_preserved_outbound_fields",
    "_parse_json_dict_safe",
    "_patch_feishu_card",
    "_probe_outbound_token_if_ws_ok",
    "_react_feishu_message",
    "_read_status_file_safe",
    "_record_outbound_failure",
    "_reply_feishu_card",
    "_reply_feishu_text",
    "_safe_expire_seconds",
    "_sanitize_feishu_code",
    "_sanitize_log_id",
    "_sanitize_token_probe_public",
    "_send_feishu_proactive_p2p",
    "_should_patch_personal_card",
    "_sync_outbound_error_to_status_file",
    "_try_dispatch_solo_card_shortcut",
    "_write_status_file",
    "apply_direct_feishu_no_proxy",
    "handle_personal_card_action",
    "inject_system_truststore",
    "is_daemon_status_healthy",
    "load_owner_p2p_route",
    "probe_feishu_tenant_token",
    "probe_feishu_ws_endpoint",
    "resolve_feishu_domain_key",
    "resolve_feishu_open_base",
    "save_owner_p2p_route_0600",
    "scan_and_dispatch_due_personal_reminders",
]
