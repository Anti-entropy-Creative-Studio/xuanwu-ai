#!/usr/bin/env python3
"""Xuanwu AI Personal Solo (Apache-2.0) Background Feishu WS & Dual-Model Daemon.

Strict invariants:
- Zero `elif` chains, every function <= 4 AST branches, zero Emoji, zero honorifics.
- First-line direct Feishu NO_PROXY injection + OS native root CA (`truststore.inject_into_ssl()`).
- Reads `model_api_key` and `feishu_app_secret` exclusively from OS Keychain
  (`ai.xuanwu.personal.credentials`), never writing plaintext secrets to disk.
- Binds FAST (`daytime_chat`, `step0_routing`, `bg_f0_micro`) and DEEP (`deep_reasoning`,
  `overnight_fushengmeng_0200`) model slots from `onboarding_config.json` with single API key
  and `messages[0]` static system prefix 0-byte drift.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
from pathlib import Path
import signal
import ssl
import sys
import threading
import time
from typing import Any, Callable, Mapping, MutableMapping
import urllib.error
import urllib.request

FEISHU_DIRECT_NO_PROXY_ENTRIES: tuple[str, ...] = (
    "open.feishu.cn",
    "msg-frontier.feishu.cn",
    ".feishu.cn",
    ".larksuite.com",
    "127.0.0.1",
    "localhost",
)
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
PERSONAL_SYSTEM_PREFIX = (
    "你是玄武 AI 个人版单主理人助手，优先基于本地记忆与已验证事实简洁、准确作答。"
)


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
    except Exception as exc:
        return {"ok": False, "backend": "stdlib_ssl", "reason": str(exc)[:160]}


# First-line network and OS root CA bootstrap prior to runtime imports.
apply_direct_feishu_no_proxy(strip_proxy=False)
_TRUSTSTORE_BOOT_STATUS = inject_system_truststore()

from xcsoa_runtime.auth_personal_solo import PersonalSoloAuthAdapter
from xcsoa_runtime.model_provider.cloud_route_presets import (
    ResolvedModelRoute,
    build_dashscope_chat_request,
)
from xcsoa_runtime.model_provider.embedding_endpoint import resolve_embedding_config
from xcsoa_runtime.onboarding_config import (
    KEYCHAIN_SERVICE,
    CredentialStore,
    OnboardingStateManager,
    default_credential_store,
    resolve_dual_model_slots,
)
from xcsoa_runtime.platform.platform_paths import XuanwuPlatformPaths
from xcsoa_runtime.platform.single_instance_lock import SingleInstanceLock


def _direct_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
    )


def _http_post_json(
    url: str,
    payload: Mapping[str, Any],
    *,
    headers: Mapping[str, str] | None = None,
    timeout_s: float = 12.0,
) -> tuple[int, dict[str, Any]]:
    raw = json.dumps(dict(payload), ensure_ascii=False).encode("utf-8")
    req_headers = {"Content-Type": "application/json", **dict(headers or {})}
    req = urllib.request.Request(url, data=raw, headers=req_headers, method="POST")
    try:
        with _direct_opener().open(req, timeout=timeout_s) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
            return int(resp.status), body if isinstance(body, dict) else {}
    except urllib.error.HTTPError as exc:
        raw_err = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw_err)
        except ValueError:
            parsed = {"msg": raw_err[:200]}
        return int(exc.code), parsed if isinstance(parsed, dict) else {"msg": raw_err[:200]}


def _classify_feishu_endpoint_body(status: int, body: Mapping[str, Any]) -> dict[str, Any]:
    code = int(body.get("code", -1)) if isinstance(body.get("code"), (int, float, str)) and str(body.get("code")).lstrip("-").isdigit() else -1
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
    try:
        status, body = sender(
            FEISHU_WS_ENDPOINT_URL,
            {"AppID": aid, "AppSecret": sec},
            headers={"locale": "zh"},
            timeout_s=timeout_s,
        )
        return _classify_feishu_endpoint_body(status, body)
    except Exception as exc:
        return {
            "ok": False,
            "error": str(exc)[:200],
            "message": f"无法直连飞书长连接网关：{str(exc)[:140]}",
        }


def load_daemon_runtime_context(
    *,
    paths: XuanwuPlatformPaths | None = None,
    credentials: CredentialStore | None = None,
) -> dict[str, Any]:
    """Load non-secret onboarding config and inject OS Keychain secrets in memory only."""
    plat = paths if paths is not None else XuanwuPlatformPaths(edition="personal_solo")
    store = credentials if credentials is not None else default_credential_store()
    mgr = OnboardingStateManager(paths=plat, credentials=store)
    cfg = mgr.load_config()
    api_key = store.get_secret("model_api_key")
    feishu_secret = store.get_secret("feishu_app_secret")
    slots = resolve_dual_model_slots(cfg, api_key=api_key)
    emb_cfg = resolve_embedding_config(
        edition="personal_solo",
        env={"XUANWU_EMBEDDING_PORT": str(cfg.get("embedding_port", 11234))},
    )
    return {
        "data_root": str(plat.data_root()),
        "config": cfg,
        "keychain_service": KEYCHAIN_SERVICE,
        "feishu_app_id": str(cfg.get("feishu_app_id") or "").strip(),
        "feishu_app_secret": feishu_secret,
        "model_api_key": api_key,
        "dual_slots": slots,
        "embedding_url": emb_cfg.url,
        "truststore": dict(_TRUSTSTORE_BOOT_STATUS),
        "no_proxy": os.environ.get("NO_PROXY", ""),
    }


def build_slot_chat_request(
    runtime_ctx: Mapping[str, Any],
    *,
    role: str,
    user_text: str,
    system_prefix: str = PERSONAL_SYSTEM_PREFIX,
) -> dict[str, Any]:
    """Build OpenAI-compatible chat request for FAST or DEEP slot with 0-byte system prefix drift."""
    role_key = "DEEP" if str(role or "").upper() == "DEEP" else "FAST"
    slot = dict(runtime_ctx["dual_slots"][role_key])
    base = str(slot["base_url"]).rstrip("/")
    is_local = "127.0.0.1" in base or "localhost" in base
    route = ResolvedModelRoute(
        route_mode="local_only" if is_local else "cloud_primary",
        active_preset_id=str(runtime_ctx["dual_slots"]["preset"]),
        fallback_preset_id="",
        base_url=base,
        endpoint_url=f"{base}/chat/completions",
        model=str(slot["model"]),
        wire_protocol="openai_chat_completions",
        is_local=is_local,
        auth_configured=bool(runtime_ctx.get("model_api_key")) or is_local,
        auth_source="keychain" if runtime_ctx.get("model_api_key") else "none_required",
        timeout_s=45.0,
    )
    messages = [
        {"role": "system", "content": system_prefix},
        {"role": "user", "content": str(user_text or "").strip()},
    ]
    return build_dashscope_chat_request(
        route,
        messages,
        api_key=str(runtime_ctx.get("model_api_key") or ""),
        enable_thinking=slot.get("enable_thinking"),
    )


def _extract_reply_text(resp_body: Mapping[str, Any]) -> str:
    choices = resp_body.get("choices")
    if not isinstance(choices, list) or not choices:
        return "模型暂未返回内容，请稍后再试。"
    msg = choices[0].get("message") if isinstance(choices[0], Mapping) else {}
    text = str((msg or {}).get("content") or "").strip()
    return text or "模型返回空内容，请检查模型配置。"


def _fetch_tenant_token(app_id: str, app_secret: str) -> str:
    status, body = _http_post_json(
        FEISHU_TOKEN_URL,
        {"app_id": app_id, "app_secret": app_secret},
        timeout_s=10.0,
    )
    if status == 200 and int(body.get("code", -1)) == 0:
        return str(body.get("tenant_access_token") or "").strip()
    return ""


def _reply_feishu_text(app_id: str, app_secret: str, message_id: str, reply_text: str) -> bool:
    token = _fetch_tenant_token(app_id, app_secret)
    if not token or not message_id:
        return False
    status, body = _http_post_json(
        FEISHU_REPLY_URL_TMPL.format(message_id=message_id),
        {"content": json.dumps({"text": reply_text}, ensure_ascii=False), "msg_type": "text"},
        headers={"Authorization": f"Bearer {token}"},
        timeout_s=12.0,
    )
    return status == 200 and int(body.get("code", -1)) == 0


def _write_status_file(status_path: Path, state: str, detail: Mapping[str, Any]) -> None:
    status_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "state": state,
        "pid": os.getpid(),
        "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        **dict(detail),
    }
    tmp = status_path.with_name(f".{status_path.name}.tmp.{os.getpid()}")
    tmp.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, status_path)


def _parse_p2p_text(raw_content: str) -> str:
    try:
        obj = json.loads(raw_content or "{}")
        return str(obj.get("text") or "").strip()
    except ValueError:
        return str(raw_content or "").strip()


def _handle_p2p_message(
    runtime_ctx: Mapping[str, Any],
    auth: PersonalSoloAuthAdapter,
    *,
    chat_type: str,
    sender_open_id: str,
    message_id: str,
    raw_content: str,
) -> dict[str, Any]:
    verdict = auth.authorize_event(
        event_type="im.message.receive_v1",
        chat_type=chat_type,
        sender_open_id=sender_open_id,
    )
    if not verdict.get("allowed"):
        return {"ok": False, "reason": verdict.get("reason", "DENIED")}
    user_text = _parse_p2p_text(raw_content)
    if not user_text:
        return {"ok": False, "reason": "EMPTY_MESSAGE"}
    role = "DEEP" if user_text.startswith("/deep") else "FAST"
    req_spec = build_slot_chat_request(runtime_ctx, role=role, user_text=user_text)
    _, body = _http_post_json(req_spec["url"], req_spec["payload"], headers=req_spec["headers"], timeout_s=45.0)
    reply_text = _extract_reply_text(body)
    sent = _reply_feishu_text(
        str(runtime_ctx["feishu_app_id"]),
        str(runtime_ctx["feishu_app_secret"]),
        message_id,
        reply_text,
    )
    return {"ok": sent, "role": role, "reply_chars": len(reply_text)}


def _build_lark_event_handler(runtime_ctx: Mapping[str, Any], auth: PersonalSoloAuthAdapter) -> Any:
    import lark_oapi as lark

    def _on_message(data: Any) -> None:
        ev = getattr(data, "event", None)
        msg = getattr(ev, "message", None)
        sender = getattr(ev, "sender", None)
        sid = getattr(getattr(sender, "sender_id", None), "open_id", "") or ""
        chat_type = str(getattr(msg, "chat_type", "") or "")
        mid = str(getattr(msg, "message_id", "") or "")
        content = str(getattr(msg, "content", "") or "")
        threading.Thread(
            target=_handle_p2p_message,
            args=(runtime_ctx, auth),
            kwargs={"chat_type": chat_type, "sender_open_id": sid, "message_id": mid, "raw_content": content},
            daemon=True,
        ).start()

    return (
        lark.EventDispatcherHandler.builder("", "")
        .register_p2_im_message_receive_v1(_on_message)
        .build()
    )


def run_personal_solo_daemon(*, check_only: bool = False) -> int:
    """Start the Personal Solo Feishu WS daemon with OS Keychain secrets and direct TLS."""
    apply_direct_feishu_no_proxy(strip_proxy=True)
    trust = inject_system_truststore()
    ctx = load_daemon_runtime_context()
    ctx["truststore"] = trust
    probe = probe_feishu_ws_endpoint(ctx["feishu_app_id"], ctx["feishu_app_secret"])
    if check_only:
        print(json.dumps({"handshake": probe, "dual_slots": ctx["dual_slots"], "truststore": trust}, ensure_ascii=False))
        return 0 if probe.get("ok") else 1
    if not probe.get("ok"):
        print(json.dumps(probe, ensure_ascii=False), file=sys.stderr)
        return 2
    return _serve_feishu_long_connection(ctx)


def _serve_feishu_long_connection(ctx: Mapping[str, Any]) -> int:
    import lark_oapi as lark

    paths = XuanwuPlatformPaths(edition="personal_solo")
    dirs = paths.ensure_dirs()
    status_file = dirs["locks"] / "personal_solo_daemon_status.json"
    auth = PersonalSoloAuthAdapter(data_root=dirs["data"])
    auth.vault.ensure_layout()
    stop_ev = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop_ev.set())
    signal.signal(signal.SIGINT, lambda *_: stop_ev.set())
    with SingleInstanceLock(dirs["locks"], feishu_app_id=str(ctx["feishu_app_id"])):
        _write_status_file(
            status_file,
            "CONNECTED",
            {
                "feishu_app_id": ctx["feishu_app_id"],
                "fast_model": ctx["dual_slots"]["FAST"]["model"],
                "deep_model": ctx["dual_slots"]["DEEP"]["model"],
                "truststore": ctx["truststore"],
            },
        )
        client = lark.ws.Client(
            str(ctx["feishu_app_id"]),
            str(ctx["feishu_app_secret"]),
            event_handler=_build_lark_event_handler(ctx, auth),
            log_level=lark.LogLevel.INFO,
        )
        ws_thread = threading.Thread(target=client.start, daemon=True)
        ws_thread.start()
        while not stop_ev.is_set() and ws_thread.is_alive():
            time.sleep(0.5)
        _write_status_file(status_file, "STOPPED", {"feishu_app_id": ctx["feishu_app_id"]})
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Xuanwu AI Personal Solo Feishu WS Daemon")
    parser.add_argument("--check-handshake", action="store_true", help="Verify Feishu WS endpoint and exit")
    args = parser.parse_args()
    return run_personal_solo_daemon(check_only=bool(args.check_handshake))


if __name__ == "__main__":
    sys.exit(main())
