#!/usr/bin/env python3
"""Xuanwu AI Personal Solo (Apache-2.0) Background Feishu WS & Dual-Model Daemon.

Strict invariants:
- Zero `elif` chains, every function <= 4 AST branches, zero Emoji, zero honorifics.
- First-line direct Feishu NO_PROXY injection + OS native root CA (`truststore.inject_into_ssl()`).
- Reads `model_api_key` and `feishu_app_secret` exclusively from OS Keychain / Win32 CredMan
  (`ai.xuanwu.personal.credentials`), never writing plaintext secrets to disk.
- Persists every inbound P2P turn and assistant reply to local L1 `ledger.db`, `output.sqlite`,
  `recent_highlights.jsonl`, and 64-shard `lineage_index` / `token_bills`.
- Keeps `messages[0]` static system prefix 0-byte drift while injecting epoch history and
  `:11234` hybrid memory recall (auto-fallback BM25 when offline) in trailing turns.
- Publishes `STARTING` -> `CONNECTED` only after live WS startup stability with 5s heartbeat lease.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import sqlite3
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
FEISHU_PATCH_URL_TMPL = "https://open.feishu.cn/open-apis/im/v1/messages/{message_id}"
PERSONAL_SYSTEM_PREFIX = (
    "你是玄武 AI 个人版单主理人助手，优先基于本地记忆与已验证事实简洁、准确作答。"
)
EPOCH_IDLE_CLOSE_MS = 90 * 60 * 1000
EPOCH_MAX_SPAN_MS = 24 * 60 * 60 * 1000
HEARTBEAT_INTERVAL_S = 5.0
SHARD_COUNT = 64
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
DELIVERY_RETRY_COOLDOWN_MS = 60_000
_TOKEN_SPLIT_RE = re.compile(r"[A-Za-z0-9_]+|[\u4e00-\u9fff]")
_LOG_ID_RE = re.compile(r"[A-Za-z0-9_-]{8,64}")
_NUMERIC_CODE_RE = re.compile(r"[0-9]{1,9}")
_LAST_HTTP_META = threading.local()
_LAST_OUTBOUND_FAILURE = threading.local()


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
from xcsoa_runtime.model_provider.dual_track_output_pipeline import converge_transitional_status_card
from xcsoa_runtime.personal_solo_router_and_cards import (
    GLOBAL_CARD_PROTOCOL_REGISTRY,
    L3_BATCH_CANCEL_CARD_KIND,
    MAX_TOOL_STEPS,
    PERSONAL_PREFS_CARD_KIND,
    PERSONAL_STATIC_TOOLS,
    PREF_HMAC_DEFAULT,
    PersonalAutoStickyCache,
    auto_select_personal_slot_role,
    build_personal_final_card,
    build_personal_solo_preference_card,
    build_personal_status_trace_card,
    compute_static_prefix_sha256,
    execute_personal_tool_call,
    is_preference_intent,
    load_open_personal_reminders,
    should_deliver_interactive_card,
)
from xcsoa_runtime.tessera.grammar_manifest import is_schedule_cancel_clear_intent
from xcsoa_runtime.workspace.business_task_plugin import build_batch_clear_obligations_outcome
from xcsoa_runtime.platform.platform_paths import XuanwuPlatformPaths
from xcsoa_runtime.platform.single_instance_lock import SingleInstanceLock


def _now_ms() -> int:
    return int(time.time() * 1000)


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


def _shard_index(seed: str) -> int:
    digest = hashlib.sha256(str(seed or "").encode("utf-8")).digest()
    return int.from_bytes(digest[:2], "big") % SHARD_COUNT


def _tokenize_overlap(text: str) -> set[str]:
    return {tok.lower() for tok in _TOKEN_SPLIT_RE.findall(str(text or ""))}


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if na > 0.0 and nb > 0.0 else 0.0


def _fetch_embeddings_best_effort(embedding_url: str, texts: list[str], timeout_s: float = 1.5) -> list[list[float]]:
    if not embedding_url or not texts:
        return []
    try:
        status, body = _http_post_json(
            embedding_url,
            {"model": "embeddinggemma-300m-qat", "input": texts},
            timeout_s=timeout_s,
        )
        rows = body.get("data") if status == 200 and isinstance(body.get("data"), list) else []
        vecs = [r.get("embedding") for r in rows if isinstance(r, Mapping) and isinstance(r.get("embedding"), list)]
        return vecs if len(vecs) == len(texts) else []
    except Exception:
        return []


def _append_jsonl_line(path: Path, record: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(dict(record), ensure_ascii=False) + "\n")


class PersonalSoloLedgerStore:
    """Append-only local L1 ledger, output ledger, 64-shard lineage/billing, and hybrid recall."""

    def __init__(self, data_root: Path | str) -> None:
        self.data_root = Path(data_root).expanduser()
        self.ledger_path = self.data_root / "ledger.db"
        self.output_path = self.data_root / "output.sqlite"
        self.highlights_path = self.data_root / "recent_highlights.jsonl"
        self.delivery_receipts_path = self.data_root / "Workspace" / "delivery_receipts.jsonl"
        self.shards_root = self.data_root / "R3" / "Workspace" / "Shards"
        self._lock = threading.Lock()
        self._init_schemas()

    @contextmanager
    def _connect(self, db_path: Path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path), timeout=5.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schemas(self) -> None:
        with self._connect(self.ledger_path) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS messages ("
                "message_id TEXT PRIMARY KEY, chat_id TEXT NOT NULL, sender_id TEXT NOT NULL, "
                "role TEXT NOT NULL, content TEXT NOT NULL, msg_type TEXT NOT NULL, "
                "created_at_ms INTEGER NOT NULL, epoch_id TEXT NOT NULL)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_messages_chat_ts ON messages(chat_id, created_at_ms)")
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        with self._connect(self.output_path) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS outputs ("
                "output_id TEXT PRIMARY KEY, message_id TEXT NOT NULL, model_slot TEXT NOT NULL, "
                "model_name TEXT NOT NULL, reply_text TEXT NOT NULL, latency_ms INTEGER NOT NULL, "
                "prompt_tokens INTEGER NOT NULL, completion_tokens INTEGER NOT NULL, "
                "cached_tokens INTEGER NOT NULL, created_at_ms INTEGER NOT NULL, "
                "route_reason TEXT NOT NULL DEFAULT '', fallback_from TEXT NOT NULL DEFAULT '', "
                "reasoning_content TEXT NOT NULL DEFAULT '')"
            )
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def _resolve_epoch_id(self, conn: sqlite3.Connection, chat_id: str, now_ms: int) -> str:
        row = conn.execute(
            "SELECT epoch_id, created_at_ms FROM messages WHERE chat_id=? ORDER BY created_at_ms DESC LIMIT 1",
            (chat_id,),
        ).fetchone()
        if not row:
            return f"EP-{now_ms}"
        last_epoch, last_ts = str(row[0]), int(row[1])
        first_row = conn.execute(
            "SELECT MIN(created_at_ms) FROM messages WHERE chat_id=? AND epoch_id=?",
            (chat_id, last_epoch),
        ).fetchone()
        first_ts = int(first_row[0]) if first_row and first_row[0] else last_ts
        expired = (now_ms - last_ts > EPOCH_IDLE_CLOSE_MS) or (now_ms - first_ts > EPOCH_MAX_SPAN_MS)
        return f"EP-{now_ms}" if expired else last_epoch

    def record_user_message(
        self,
        *,
        message_id: str,
        chat_id: str,
        sender_id: str,
        content: str,
        msg_type: str = "text",
        now_ms: int | None = None,
    ) -> tuple[bool, str]:
        ts = _now_ms() if now_ms is None else int(now_ms)
        with self._lock, self._connect(self.ledger_path) as conn:
            epoch_id = self._resolve_epoch_id(conn, chat_id, ts)
            cur = conn.execute(
                "INSERT OR IGNORE INTO messages "
                "(message_id, chat_id, sender_id, role, content, msg_type, created_at_ms, epoch_id) "
                "VALUES (?, ?, ?, 'user', ?, ?, ?, ?)",
                (message_id, chat_id, sender_id, content, msg_type, ts, epoch_id),
            )
            inserted = cur.rowcount == 1
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            return inserted, epoch_id

    def record_delivery_receipt(
        self,
        *,
        message_id: str,
        output_id: str,
        status: str,
        stage: str = "reply",
        attempt: int = 1,
        delivery_mode: str = "",
        error_code: str = "",
        log_id: str = "",
        human_hint: str = "",
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        ts = _now_ms() if now_ms is None else int(now_ms)
        mid = str(message_id or "").strip()
        rec = {
            "schema": "XUANWU_DELIVERY_RECEIPT_V1",
            "message_id": mid,
            "reply_message_id": f"reply:{mid}",
            "output_id": str(output_id or ""),
            "status": str(status or DELIVERY_STATUS_PENDING),
            "stage": str(stage or "reply"),
            "attempt": max(1, int(attempt)),
            "delivery_mode": str(delivery_mode or ""),
            "error_code": str(error_code or ""),
            "log_id": str(log_id or ""),
            "human_hint": str(human_hint or "")[:240],
            "ts_ms": ts,
        }
        with self._lock:
            _append_jsonl_line(self.delivery_receipts_path, rec)
        return rec

    def latest_delivery_receipts(self) -> dict[str, dict[str, Any]]:
        if not self.delivery_receipts_path.is_file():
            return {}
        latest: dict[str, dict[str, Any]] = {}
        for line in self.delivery_receipts_path.read_text(encoding="utf-8", errors="replace").splitlines():
            obj = _parse_json_dict_safe(line)
            mid = str(obj.get("message_id") or "").strip()
            if mid:
                latest[mid] = obj
        return latest

    def latest_delivery_receipt(self, message_id: str) -> dict[str, Any] | None:
        return self.latest_delivery_receipts().get(str(message_id or "").strip())

    def undelivered_reply_message_ids(self) -> frozenset[str]:
        return frozenset(
            f"reply:{mid}"
            for mid, rec in self.latest_delivery_receipts().items()
            if str(rec.get("status") or "") != DELIVERY_STATUS_DELIVERED
        )

    def load_latest_output_for_message(self, message_id: str) -> dict[str, Any] | None:
        with self._connect(self.output_path) as conn:
            row = conn.execute(
                "SELECT output_id, model_slot, model_name, reply_text, route_reason, fallback_from "
                "FROM outputs WHERE message_id=? ORDER BY created_at_ms DESC LIMIT 1",
                (str(message_id or ""),),
            ).fetchone()
        if not row:
            return None
        return {
            "output_id": str(row[0]),
            "model_slot": str(row[1]),
            "model_name": str(row[2]),
            "reply_text": str(row[3]),
            "route_reason": str(row[4]),
            "fallback_from": str(row[5]),
        }

    def load_recent_epoch_history(
        self,
        chat_id: str,
        epoch_id: str,
        *,
        exclude_message_id: str = "",
        limit: int = 12,
    ) -> list[dict[str, str]]:
        blocked = self.undelivered_reply_message_ids()
        with self._connect(self.ledger_path) as conn:
            rows = conn.execute(
                "SELECT message_id, role, content FROM messages "
                "WHERE chat_id=? AND epoch_id=? ORDER BY created_at_ms DESC LIMIT ?",
                (chat_id, epoch_id, limit + len(blocked) + 4),
            ).fetchall()
        filtered = [r for r in reversed(rows) if str(r[0]) != exclude_message_id and str(r[0]) not in blocked][-limit:]
        return [{"role": str(r[1]), "content": str(r[2])} for r in filtered]

    def _collect_recall_candidates(self, current_epoch_id: str) -> list[str]:
        candidates: list[str] = []
        blocked = self.undelivered_reply_message_ids()
        with self._connect(self.ledger_path) as conn:
            rows = conn.execute(
                "SELECT message_id, role, content FROM messages WHERE epoch_id!=? ORDER BY created_at_ms DESC LIMIT 40",
                (current_epoch_id,),
            ).fetchall()
            candidates.extend(
                f"[{r[1]}] {str(r[2])[:220]}"
                for r in rows
                if str(r[0]) not in blocked and str(r[2] or "").strip()
            )
        mem_file = self.data_root / "PersonVault" / "owner" / "MEMORY.md"
        if mem_file.is_file():
            for ln in mem_file.read_text(encoding="utf-8", errors="replace").splitlines():
                if ln.lstrip().startswith("- [M"):
                    candidates.append(ln.strip()[:220])
        return candidates[:48]

    def recall_hybrid_memory(
        self,
        query: str,
        *,
        embedding_url: str,
        current_epoch_id: str,
        top_k: int = 3,
    ) -> list[str]:
        candidates = self._collect_recall_candidates(current_epoch_id)
        if not candidates or not str(query or "").strip():
            return []
        vecs = _fetch_embeddings_best_effort(embedding_url, [query, *candidates[:16]], timeout_s=1.5)
        if vecs:
            q_vec = vecs[0]
            scored = [(_cosine_similarity(q_vec, v), txt) for v, txt in zip(vecs[1:], candidates[:16])]
            scored.sort(key=lambda pair: pair[0], reverse=True)
            return [txt for score, txt in scored[:top_k] if score >= 0.25]
        q_toks = _tokenize_overlap(query)
        bm25 = [(len(q_toks & _tokenize_overlap(txt)) / max(1, len(q_toks)), txt) for txt in candidates]
        bm25.sort(key=lambda pair: pair[0], reverse=True)
        return [txt for score, txt in bm25[:top_k] if score > 0.0]

    def record_assistant_reply(
        self,
        *,
        message_id: str,
        chat_id: str,
        epoch_id: str,
        model_slot: str,
        model_name: str,
        user_text: str,
        reply_text: str,
        latency_ms: int,
        usage: Mapping[str, Any] | None = None,
        route_reason: str = "",
        fallback_from: str = "",
        reasoning_content: str = "",
    ) -> dict[str, Any]:
        ts = _now_ms()
        u = dict(usage or {})
        prompt_tok = int(u.get("prompt_tokens") or 0)
        comp_tok = int(u.get("completion_tokens") or 0)
        details = u.get("prompt_tokens_details") if isinstance(u.get("prompt_tokens_details"), Mapping) else {}
        cached_tok = int(u.get("cached_tokens") or details.get("cached_tokens") or 0)
        output_id = f"out_{message_id}_{ts}"
        with self._lock:
            with self._connect(self.ledger_path) as conn:
                conn.execute(
                    "INSERT OR IGNORE INTO messages "
                    "(message_id, chat_id, sender_id, role, content, msg_type, created_at_ms, epoch_id) "
                    "VALUES (?, ?, 'assistant', 'assistant', ?, 'text', ?, ?)",
                    (f"reply:{message_id}", chat_id, reply_text, ts, epoch_id),
                )
                conn.commit()
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            with self._connect(self.output_path) as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO outputs "
                    "(output_id, message_id, model_slot, model_name, reply_text, latency_ms, "
                    "prompt_tokens, completion_tokens, cached_tokens, created_at_ms, "
                    "route_reason, fallback_from, reasoning_content) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        output_id, message_id, model_slot, model_name, reply_text, int(latency_ms),
                        prompt_tok, comp_tok, cached_tok, ts,
                        str(route_reason or ""), str(fallback_from or ""), str(reasoning_content or "")[:8000],
                    ),
                )
                conn.commit()
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        shard = f"shard_{_shard_index(message_id):02d}.jsonl"
        highlight = {
            "epoch_id": epoch_id,
            "message_id": message_id,
            "model_slot": model_slot,
            "route_reason": str(route_reason or ""),
            "fallback_from": str(fallback_from or ""),
            "user_brief": user_text[:120],
            "reply_brief": reply_text[:160],
            "created_at_ms": ts,
        }
        _append_jsonl_line(self.highlights_path, highlight)
        _append_jsonl_line(
            self.shards_root / "lineage_index" / shard,
            {"output_id": output_id, "message_id": message_id, "epoch_id": epoch_id, "chat_id": chat_id, "ts_ms": ts},
        )
        _append_jsonl_line(
            self.shards_root / "token_bills" / shard,
            {
                "output_id": output_id,
                "message_id": message_id,
                "model_slot": model_slot,
                "model_name": model_name,
                "route_reason": str(route_reason or ""),
                "fallback_from": str(fallback_from or ""),
                "latency_ms": int(latency_ms),
                "prompt_tokens": prompt_tok,
                "completion_tokens": comp_tok,
                "cached_tokens": cached_tok,
                "ts_ms": ts,
            },
        )
        return {"output_id": output_id, "shard": shard, "cached_tokens": cached_tok}

    def write_fault_receipt(self, message_id: str, stage: str, detail: str) -> Path:
        ts = _now_ms()
        receipt_dir = self.data_root / "logs" / "fault_receipts"
        receipt_dir.mkdir(parents=True, exist_ok=True)
        path = receipt_dir / f"fault_{ts}_{os.getpid()}.json"
        payload = {
            "schema": "XUANWU_FAULT_RECEIPT_V1",
            "message_id": str(message_id or ""),
            "stage": str(stage or "UNKNOWN"),
            "detail": str(detail or "")[:240],
            "created_at_ms": ts,
        }
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return path


def build_slot_chat_request(
    runtime_ctx: Mapping[str, Any],
    *,
    role: str,
    user_text: str,
    system_prefix: str = PERSONAL_SYSTEM_PREFIX,
    history: list[dict[str, str]] | None = None,
    recalled_clues: list[str] | None = None,
    extra_messages: list[dict[str, Any]] | None = None,
    include_tools: bool = True,
    tool_choice: str | None = None,
) -> dict[str, Any]:
    """Build OpenAI-compatible chat request for FAST or DEEP slot with 0-byte prefix & tools drift."""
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
    tail_user = str(user_text or "").strip()
    if recalled_clues:
        clue_block = "\n".join(f"- {c}" for c in recalled_clues[:3])
        tail_user = f"{tail_user}\n\n[本地记忆线索]\n{clue_block}"
    messages: list[dict[str, Any]] = [{"role": "system", "content": system_prefix}]
    messages.extend({"role": str(h["role"]), "content": str(h["content"])} for h in (history or []) if h.get("content"))
    messages.append({"role": "user", "content": tail_user})
    if extra_messages:
        messages.extend(extra_messages)
    return build_dashscope_chat_request(
        route,
        messages,
        tools=list(PERSONAL_STATIC_TOOLS) if include_tools else None,
        api_key=str(runtime_ctx.get("model_api_key") or ""),
        enable_thinking=slot.get("enable_thinking"),
        tool_choice=tool_choice,
    )


def _extract_reply_and_reasoning(resp_body: Mapping[str, Any]) -> tuple[str, str, list[dict[str, Any]]]:
    choices = resp_body.get("choices")
    if not isinstance(choices, list) or not choices:
        return "模型暂未返回内容，请稍后再试。", "", []
    msg = choices[0].get("message") if isinstance(choices[0], Mapping) else {}
    text = str((msg or {}).get("content") or "").strip()
    reasoning = str((msg or {}).get("reasoning_content") or "").strip()
    raw_calls = (msg or {}).get("tool_calls")
    calls = [dict(c) for c in raw_calls if isinstance(c, Mapping)] if isinstance(raw_calls, list) else []
    return (text or "模型返回空内容，请检查模型配置。"), reasoning, calls


def _extract_reply_text(resp_body: Mapping[str, Any]) -> str:
    text, _, _ = _extract_reply_and_reasoning(resp_body)
    return text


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
            "ok": True,
            "token": clean_tok,
            "cached": False,
            "http_status": 200,
            "code": "0",
            "log_id": safe_log,
            "deterministic_deny": False,
            "human_hint": "",
        }
    return {
        "ok": False,
        "token": "",
        "cached": False,
        "http_status": int(status),
        "code": safe_code,
        "log_id": safe_log,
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
) -> dict[str, Any]:
    """Request or reuse cached Feishu tenant_access_token with sanitized error classification."""
    aid = str(app_id or "").strip()
    sec = str(app_secret or "").strip()
    eff_cache = FEISHU_TENANT_TOKEN_CACHE if cache is None else cache
    cached_tok = eff_cache.get(aid, sec) if use_cache else ""
    if cached_tok:
        return {
            "ok": True,
            "token": cached_tok,
            "cached": True,
            "http_status": 200,
            "code": "0",
            "log_id": "CACHED",
            "deterministic_deny": False,
            "human_hint": "",
        }
    _LAST_HTTP_META.log_id = "NONE"
    sender = post_fn or _http_post_json
    try:
        status, body = sender(FEISHU_TOKEN_URL, {"app_id": aid, "app_secret": sec}, timeout_s=timeout_s)
    except Exception as exc:
        is_to = _is_timeout_exception(exc)
        return {
            "ok": False,
            "token": "",
            "cached": False,
            "http_status": 0,
            "code": "TIMEOUT" if is_to else "UNKNOWN",
            "log_id": "NONE",
            "timeout": is_to,
            "deterministic_deny": False,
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
        "stage": stage,
        "http_status": int(http_status),
        "code": safe_code,
        "log_id": safe_log_id,
        "status": d_status,
        "human_hint": human_hint,
    }


def _fetch_tenant_token(app_id: str, app_secret: str) -> str:
    res = probe_feishu_tenant_token(app_id, app_secret)
    if res.get("ok"):
        return str(res.get("token") or "")
    safe_code = str(res.get("code") or "UNKNOWN")
    safe_log = str(res.get("log_id") or "NONE")
    status = int(res.get("http_status") or 0)
    print(f"FEISHU_TENANT_TOKEN_FAILED http={status} code={safe_code} log_id={safe_log}", file=sys.stderr)
    _record_outbound_failure(
        stage="tenant_token",
        http_status=status,
        safe_code=safe_code,
        safe_log_id=safe_log,
        human_hint=str(res.get("human_hint") or ""),
        timeout=bool(res.get("timeout")),
    )
    return ""


def _handle_outbound_http_result(app_id: str, stage: str, status: int, body: Any) -> tuple[bool, Mapping[str, Any]]:
    doc = body if isinstance(body, Mapping) else {}
    safe_code = _sanitize_feishu_code(doc.get("code"))
    if status == 200 and safe_code == "0":
        return True, doc
    if status == 401 or safe_code in FEISHU_TOKEN_EVICT_CODES:
        FEISHU_TENANT_TOKEN_CACHE.invalidate(app_id)
    safe_log = _sanitize_log_id(doc.get("log_id") or doc.get("x_tt_logid") or getattr(_LAST_HTTP_META, "log_id", "NONE"))
    print(f"FEISHU_OUTBOUND_FAILED stage={stage} http={status} code={safe_code} log_id={safe_log}", file=sys.stderr)
    _record_outbound_failure(
        stage=stage,
        http_status=int(status),
        safe_code=safe_code,
        safe_log_id=safe_log,
        human_hint=_build_token_error_hint(int(status), safe_code),
    )
    return False, doc


def _reply_feishu_text(app_id: str, app_secret: str, message_id: str, reply_text: str) -> bool:
    _LAST_OUTBOUND_FAILURE.info = None
    token = _fetch_tenant_token(app_id, app_secret)
    if not token or not message_id:
        return False
    try:
        status, body = _http_post_json(
            FEISHU_REPLY_URL_TMPL.format(message_id=message_id),
            {"content": json.dumps({"text": reply_text}, ensure_ascii=False), "msg_type": "text"},
            headers={"Authorization": f"Bearer {token}"},
            timeout_s=12.0,
        )
    except Exception as exc:
        _record_outbound_failure(stage="reply_text", http_status=0, safe_code="TIMEOUT" if _is_timeout_exception(exc) else "UNKNOWN", safe_log_id="NONE", human_hint="飞书文本发送超时，送达状态未知，已暂停自动重发。", timeout=True)
        return False
    ok, _ = _handle_outbound_http_result(app_id, "reply_text", int(status), body)
    return ok


def _reply_feishu_card(app_id: str, app_secret: str, message_id: str, card_obj: Mapping[str, Any]) -> str:
    _LAST_OUTBOUND_FAILURE.info = None
    token = _fetch_tenant_token(app_id, app_secret)
    if not token or not message_id:
        return ""
    try:
        status, body = _http_post_json(
            FEISHU_REPLY_URL_TMPL.format(message_id=message_id),
            {"content": json.dumps(dict(card_obj), ensure_ascii=False), "msg_type": "interactive"},
            headers={"Authorization": f"Bearer {token}"},
            timeout_s=12.0,
        )
    except Exception as exc:
        _record_outbound_failure(stage="reply_card", http_status=0, safe_code="TIMEOUT" if _is_timeout_exception(exc) else "UNKNOWN", safe_log_id="NONE", human_hint="飞书卡片发送超时，送达状态未知，已暂停自动重发。", timeout=True)
        return ""
    ok, doc = _handle_outbound_http_result(app_id, "reply_card", int(status), body)
    if not ok:
        return ""
    data = doc.get("data") if isinstance(doc.get("data"), Mapping) else {}
    return str(data.get("message_id") or message_id)


def _patch_feishu_card(app_id: str, app_secret: str, card_message_id: str, card_obj: Mapping[str, Any]) -> bool:
    _LAST_OUTBOUND_FAILURE.info = None
    token = _fetch_tenant_token(app_id, app_secret)
    if not token or not card_message_id:
        return False
    try:
        status, body = _http_json_request(
            "PATCH",
            FEISHU_PATCH_URL_TMPL.format(message_id=card_message_id),
            {"content": json.dumps(dict(card_obj), ensure_ascii=False)},
            headers={"Authorization": f"Bearer {token}"},
            timeout_s=12.0,
        )
    except Exception as exc:
        _record_outbound_failure(stage="patch_card", http_status=0, safe_code="TIMEOUT" if _is_timeout_exception(exc) else "UNKNOWN", safe_log_id="NONE", human_hint="飞书卡片更新超时，送达状态未知，已暂停自动重发。", timeout=True)
        return False
    ok, _ = _handle_outbound_http_result(app_id, "patch_card", int(status), body)
    return ok


def _read_status_file_safe(status_path: Path) -> dict[str, Any]:
    if not status_path.is_file():
        return {}
    return _parse_json_dict_safe(status_path.read_text(encoding="utf-8", errors="replace"))


def _sync_outbound_error_to_status_file(
    data_root: str | Path,
    outbound_error: Mapping[str, Any] | None,
    *,
    last_receipt: Mapping[str, Any] | None = None,
) -> None:
    status_path = Path(data_root).expanduser() / "locks" / "personal_solo_daemon_status.json"
    existing = _read_status_file_safe(status_path)
    state = str(existing.get("state") or "CONNECTED")
    merged = {
        **existing,
        "last_outbound_error": dict(outbound_error) if outbound_error is not None else None,
        "last_delivery_receipt": dict(last_receipt) if last_receipt is not None else existing.get("last_delivery_receipt"),
    }
    _write_status_file(status_path, state, merged)


def _merge_preserved_outbound_fields(status_path: Path, detail: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(detail)
    existing = _read_status_file_safe(status_path)
    for key in ("last_outbound_error", "last_delivery_receipt"):
        if key not in out and key in existing:
            out[key] = existing[key]
    return out


def _write_status_file(status_path: Path, state: str, detail: Mapping[str, Any]) -> None:
    status_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "state": state,
        "pid": os.getpid(),
        "heartbeat_ts_ms": _now_ms(),
        "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        **dict(detail),
    }
    tmp = status_path.with_name(f".{status_path.name}.tmp.{os.getpid()}")
    tmp.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, status_path)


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


def _extract_post_rich_text(obj: Mapping[str, Any]) -> str:
    body = obj.get("zh_cn") or obj.get("en_us") or obj
    if not isinstance(body, Mapping):
        return ""
    parts: list[str] = []
    title = str(body.get("title") or "").strip()
    if title:
        parts.append(title)
    tag_hints = {"img": "[图片附件]", "file": "[文件附件]", "media": "[媒体附件]", "audio": "[语音消息]"}
    for para in body.get("content") or ():
        nodes = para if isinstance(para, list) else ()
        row = [str(n.get("text") or tag_hints.get(str(n.get("tag") or "").lower(), "")).strip() for n in nodes if isinstance(n, Mapping)]
        joined = " ".join(x for x in row if x)
        if joined:
            parts.append(joined)
    return "\n".join(parts).strip()


def _parse_inbound_content(raw_content: str, msg_type: str = "text") -> str:
    try:
        obj = json.loads(raw_content or "{}")
    except ValueError:
        return str(raw_content or "").strip()
    if not isinstance(obj, Mapping):
        return str(raw_content or "").strip()
    kind = str(msg_type or "text").strip().lower()
    parsers: dict[str, Callable[[Mapping[str, Any]], str]] = {
        "text": lambda d: str(d.get("text") or "").strip(),
        "post": _extract_post_rich_text,
        "image": lambda _: "[用户发送了图片附件]",
        "file": lambda d: f"[用户发送了文件：{str(d.get('file_name') or '未命名文件')[:64]}]",
        "audio": lambda _: "[用户发送了语音消息]",
        "media": lambda _: "[用户发送了媒体附件]",
    }
    return parsers.get(kind, parsers["text"])(obj)


def handle_card_action(
    runtime_ctx: Mapping[str, Any],
    action_payload: Mapping[str, Any],
    *,
    ledger: PersonalSoloLedgerStore | None = None,
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    """Dispatch Feishu interactive card callback through GLOBAL_CARD_PROTOCOL_REGISTRY."""
    store = ledger if ledger is not None else PersonalSoloLedgerStore(runtime_ctx["data_root"])
    action = action_payload.get("action") if isinstance(action_payload.get("action"), Mapping) else {}
    val = action.get("value") if isinstance(action.get("value"), Mapping) else {}
    form_val = action.get("form_value") if isinstance(action.get("form_value"), Mapping) else {}
    spec = GLOBAL_CARD_PROTOCOL_REGISTRY.resolve(dict(val))
    registered_kinds = frozenset({PERSONAL_PREFS_CARD_KIND, L3_BATCH_CANCEL_CARD_KIND})
    if spec is not None and spec.kind in registered_kinds:
        res = spec.handler(
            data_root=runtime_ctx["data_root"],
            action_val=val,
            form_value=form_val,
            hmac_secret=str(runtime_ctx.get("pref_hmac_secret") or PREF_HMAC_DEFAULT),
        )
        open_mid = str(action_payload.get("open_message_id") or "").strip()
        if open_mid and res.get("card_patch"):
            patcher = card_patch_fn or _patch_feishu_card
            patcher(str(runtime_ctx.get("feishu_app_id") or ""), str(runtime_ctx.get("feishu_app_secret") or ""), open_mid, res["card_patch"])
        _append_jsonl_line(store.highlights_path, {"kind": spec.kind.lower(), "status": res.get("status"), "ts_ms": _now_ms()})
        return res
    _append_jsonl_line(
        store.highlights_path,
        {"kind": "card_action", "tag": str(action.get("tag") or ""), "value": dict(val), "ts_ms": _now_ms()},
    )
    return {"toast": {"type": "success", "content": "已收到卡片动作并写入本地账本"}}


def _post_slot_with_fallback(
    runtime_ctx: Mapping[str, Any],
    *,
    role: str,
    user_text: str,
    history: list[dict[str, str]],
    recalled_clues: list[str],
    extra_messages: list[dict[str, Any]],
    post_fn: Callable[..., tuple[int, dict[str, Any]]],
    tool_choice: str | None = None,
) -> tuple[str, str, int, dict[str, Any]]:
    req_spec = build_slot_chat_request(
        runtime_ctx, role=role, user_text=user_text, history=history, recalled_clues=recalled_clues, extra_messages=extra_messages, tool_choice=tool_choice
    )
    try:
        status, body = post_fn(req_spec["url"], req_spec["payload"], headers=req_spec["headers"], timeout_s=45.0)
        if role == "DEEP" and status in (404, 429, 503):
            fb = build_slot_chat_request(
                runtime_ctx, role="FAST", user_text=user_text, history=history, recalled_clues=recalled_clues, extra_messages=extra_messages, tool_choice=tool_choice
            )
            fb_status, fb_body = post_fn(fb["url"], fb["payload"], headers=fb["headers"], timeout_s=45.0)
            return "FAST", "DEEP", fb_status, fb_body
        return role, "", status, body
    except Exception:
        if role != "DEEP":
            raise
        fb = build_slot_chat_request(
            runtime_ctx, role="FAST", user_text=user_text, history=history, recalled_clues=recalled_clues, extra_messages=extra_messages, tool_choice=tool_choice
        )
        fb_status, fb_body = post_fn(fb["url"], fb["payload"], headers=fb["headers"], timeout_s=45.0)
        return "FAST", "DEEP", fb_status, fb_body


def _run_model_tool_loop(
    runtime_ctx: Mapping[str, Any],
    *,
    initial_role: str,
    user_text: str,
    history: list[dict[str, str]],
    recalled_clues: list[str],
    post_fn: Callable[..., tuple[int, dict[str, Any]]],
    on_tool_step: Callable[[int, str, list[str]], None] | None = None,
) -> dict[str, Any]:
    extra_msgs: list[dict[str, Any]] = []
    completed_tools: list[str] = []
    eff_role, fb_from = initial_role, ""
    reply_text, reasoning = "", ""
    usage: dict[str, Any] = {}
    for step in range(MAX_TOOL_STEPS + 1):
        step_choice = "none" if step >= MAX_TOOL_STEPS else None
        eff_role, step_fb, _, body = _post_slot_with_fallback(
            runtime_ctx, role=eff_role, user_text=user_text, history=history, recalled_clues=recalled_clues, extra_messages=extra_msgs, post_fn=post_fn, tool_choice=step_choice
        )
        fb_from = fb_from or step_fb
        usage = dict(body.get("usage")) if isinstance(body.get("usage"), Mapping) else usage
        reply_text, reasoning, calls = _extract_reply_and_reasoning(body)
        if not calls or step >= MAX_TOOL_STEPS:
            break
        extra_msgs.append({"role": "assistant", "content": "", "tool_calls": calls})
        for call in calls[:2]:
            fn = call.get("function") if isinstance(call.get("function"), Mapping) else {}
            tname = str(fn.get("name") or "")
            if on_tool_step is not None:
                on_tool_step(len(completed_tools) + 1, tname, completed_tools)
            tool_out = execute_personal_tool_call(tname, fn.get("arguments"), runtime_ctx)
            completed_tools.append(tname)
            extra_msgs.append({"role": "tool", "tool_call_id": str(call.get("id") or f"call_{step}"), "content": json.dumps(tool_out, ensure_ascii=False)})
    return {
        "effective_role": eff_role,
        "fallback_from": fb_from,
        "reply_text": reply_text,
        "reasoning_content": reasoning,
        "usage": usage,
        "completed_tools": completed_tools,
    }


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
    app_id = str(runtime_ctx["feishu_app_id"])
    app_sec = str(runtime_ctx["feishu_app_secret"])
    reminders = load_open_personal_reminders(runtime_ctx["data_root"])
    outcome = build_batch_clear_obligations_outcome(
        user_text=user_text,
        task_ctx={"issuer_open_id": sender_open_id, "member_id": "mem_owner"},
        studio_roster=list(runtime_ctx.get("studio_roster") or ()),
        local_reminders=reminders,
    )
    if int(outcome.get("matched_count") or 0) > 0 and isinstance(outcome.get("confirm_card"), dict):
        if status_card_id:
            ok, mode = converge_transitional_status_card(
                status_card_id=status_card_id,
                patch_fn=lambda cid, c: card_patch_fn(app_id, app_sec, cid, c),
                answer_text=outcome["answer"],
                terminal_card=outcome["confirm_card"],
            )
            return {"ok": ok, "card_kind": L3_BATCH_CANCEL_CARD_KIND, "delivery_mode": mode, "matched_count": outcome["matched_count"], "answer": outcome["answer"]}
        mid = card_reply_fn(app_id, app_sec, message_id, outcome["confirm_card"])
        return {"ok": bool(mid), "card_kind": L3_BATCH_CANCEL_CARD_KIND, "card_message_id": mid, "matched_count": outcome["matched_count"], "answer": outcome["answer"]}
    if status_card_id:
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
            hmac_secret=str(runtime_ctx.get("pref_hmac_secret") or PREF_HMAC_DEFAULT),
        )
        mid = card_reply_fn(str(runtime_ctx["feishu_app_id"]), str(runtime_ctx["feishu_app_secret"]), message_id, card)
        return {"ok": bool(mid), "card_kind": PERSONAL_PREFS_CARD_KIND, "card_message_id": mid}
    if is_schedule_cancel_clear_intent(user_text):
        return _handle_solo_schedule_clear_intent(
            runtime_ctx,
            sender_open_id=sender_open_id,
            message_id=message_id,
            user_text=user_text,
            reply_fn=reply_fn,
            card_reply_fn=card_reply_fn,
            card_patch_fn=card_patch_fn,
        )
    return None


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
    store: PersonalSoloLedgerStore,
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
            message_id=message_id,
            output_id=output_id,
            status=DELIVERY_STATUS_DELIVERED,
            stage="delivered",
            attempt=attempt,
            delivery_mode=delivery_mode,
            now_ms=now_ms,
        )
        _sync_outbound_error_to_status_file(runtime_ctx["data_root"], None, last_receipt=receipt)
        return {"delivery_status": DELIVERY_STATUS_DELIVERED, "outbound_error": None}
    fail = _consume_last_outbound_failure(delivery_mode)
    receipt = store.record_delivery_receipt(
        message_id=message_id,
        output_id=output_id,
        status=str(fail.get("status") or DELIVERY_STATUS_FAILED_HTTP),
        stage=str(fail.get("stage") or "reply"),
        attempt=attempt,
        delivery_mode=delivery_mode,
        error_code=str(fail.get("code") or "UNKNOWN"),
        log_id=str(fail.get("log_id") or "NONE"),
        human_hint=str(fail.get("human_hint") or ""),
        now_ms=now_ms,
    )
    store.write_fault_receipt(
        message_id,
        "FEISHU_DELIVERY_FAILED",
        f"status={receipt['status']} stage={receipt['stage']} code={receipt['error_code']} log_id={receipt['log_id']}",
    )
    err_snapshot = {
        "code": receipt["error_code"],
        "status": receipt["status"],
        "stage": receipt["stage"],
        "log_id": receipt["log_id"],
        "ts_ms": receipt["ts_ms"],
        "human_hint": receipt["human_hint"],
    }
    _sync_outbound_error_to_status_file(runtime_ctx["data_root"], err_snapshot, last_receipt=receipt)
    return {"delivery_status": receipt["status"], "outbound_error": err_snapshot}


def _safe_deliver_final_response(
    runtime_ctx: Mapping[str, Any],
    *,
    message_id: str,
    status_card_id: str,
    reply_text: str,
    effective_role: str,
    route_reason: str,
    used_tools: bool,
    reply_fn: Callable[[str, str, str, str], bool],
    card_reply_fn: Callable[[str, str, str, Mapping[str, Any]], str],
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool],
) -> tuple[bool, str]:
    _LAST_OUTBOUND_FAILURE.info = None
    try:
        return _deliver_final_response(
            runtime_ctx,
            message_id=message_id,
            status_card_id=status_card_id,
            reply_text=reply_text,
            effective_role=effective_role,
            route_reason=route_reason,
            used_tools=used_tools,
            reply_fn=reply_fn,
            card_reply_fn=card_reply_fn,
            card_patch_fn=card_patch_fn,
        )
    except Exception as exc:
        is_to = _is_timeout_exception(exc)
        _record_outbound_failure(
            stage="deliver_reply",
            http_status=0,
            safe_code="TIMEOUT" if is_to else "UNKNOWN",
            safe_log_id="NONE",
            human_hint="飞书发送连接中断或超时，送达结果未知，已暂停自动重发。",
            timeout=True,
        )
        return False, "timeout"


def _handle_duplicate_inbound_recovery(
    runtime_ctx: Mapping[str, Any],
    store: PersonalSoloLedgerStore,
    *,
    message_id: str,
    reply_fn: Callable[[str, str, str, str], bool],
    now_ms: int | None = None,
) -> dict[str, Any]:
    prev = store.latest_delivery_receipt(message_id)
    cur_ts = _now_ms() if now_ms is None else int(now_ms)
    can_retry = (
        isinstance(prev, Mapping)
        and str(prev.get("status") or "") == DELIVERY_STATUS_DENIED_POLICY
        and int(prev.get("attempt") or 1) < 2
        and (cur_ts - int(prev.get("ts_ms") or 0)) >= DELIVERY_RETRY_COOLDOWN_MS
    )
    saved = store.load_latest_output_for_message(message_id) if can_retry else None
    if not can_retry or not saved or not saved.get("reply_text"):
        return {
            "ok": True,
            "duplicate": True,
            "recovered": False,
            "message_id": message_id,
            "delivery_status": str((prev or {}).get("status") or DELIVERY_STATUS_DELIVERED),
        }
    _LAST_OUTBOUND_FAILURE.info = None
    try:
        sent = bool(reply_fn(str(runtime_ctx["feishu_app_id"]), str(runtime_ctx["feishu_app_secret"]), message_id, saved["reply_text"]))
    except Exception:
        _record_outbound_failure(stage="recovery_reply", http_status=0, safe_code="TIMEOUT", safe_log_id="NONE", human_hint="补投恢复超时，结果未知，已停止重发。", timeout=True)
        sent = False
    outcome = _finalize_delivery_outcome(
        runtime_ctx, store, message_id=message_id, output_id=saved["output_id"], sent=sent, delivery_mode="text_recovery", attempt=2, now_ms=cur_ts
    )
    return {
        "ok": sent,
        "duplicate": True,
        "recovered": sent,
        "reused_output": True,
        "message_id": message_id,
        "output_id": saved["output_id"],
        "delivery_status": outcome["delivery_status"],
    }


def _handle_p2p_message(
    runtime_ctx: Mapping[str, Any],
    auth: PersonalSoloAuthAdapter,
    *,
    chat_type: str,
    sender_open_id: str,
    message_id: str,
    raw_content: str,
    chat_id: str = "",
    msg_type: str = "text",
    ledger: PersonalSoloLedgerStore | None = None,
    sticky_cache: PersonalAutoStickyCache | None = None,
    post_fn: Callable[..., tuple[int, dict[str, Any]]] | None = None,
    reply_fn: Callable[[str, str, str, str], bool] | None = None,
    card_reply_fn: Callable[[str, str, str, Mapping[str, Any]], str] | None = None,
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool] | None = None,
    now_ms: int | None = None,
) -> dict[str, Any]:
    verdict = auth.authorize_event(
        event_type="im.message.receive_v1",
        chat_type=chat_type,
        sender_open_id=sender_open_id,
    )
    if not verdict.get("allowed"):
        return {"ok": False, "reason": verdict.get("reason", "DENIED")}
    user_text = _parse_inbound_content(raw_content, msg_type=msg_type)
    if not user_text:
        return {"ok": False, "reason": "EMPTY_MESSAGE"}
    store = ledger or PersonalSoloLedgerStore(runtime_ctx["data_root"])
    effective_chat = str(chat_id or sender_open_id or "p2p_owner")
    inserted, epoch_id = store.record_user_message(
        message_id=message_id,
        chat_id=effective_chat,
        sender_id=sender_open_id,
        content=user_text,
        msg_type=msg_type,
        now_ms=now_ms,
    )
    eff_reply = reply_fn or _reply_feishu_text
    if not inserted:
        return _handle_duplicate_inbound_recovery(runtime_ctx, store, message_id=message_id, reply_fn=eff_reply, now_ms=now_ms)
    eff_card_reply = card_reply_fn or _reply_feishu_card
    eff_card_patch = card_patch_fn or _patch_feishu_card
    shortcut = _try_dispatch_solo_card_shortcut(
        runtime_ctx,
        sender_open_id=sender_open_id,
        effective_chat=effective_chat,
        message_id=message_id,
        user_text=user_text,
        reply_fn=eff_reply,
        card_reply_fn=eff_card_reply,
        card_patch_fn=eff_card_patch,
    )
    if shortcut is not None:
        return shortcut
    return _dispatch_model_and_reply(
        runtime_ctx,
        store,
        message_id=message_id,
        chat_id=effective_chat,
        epoch_id=epoch_id,
        user_text=user_text,
        msg_type=msg_type,
        sticky_cache=sticky_cache,
        post_fn=post_fn or _http_post_json,
        reply_fn=eff_reply,
        card_reply_fn=eff_card_reply,
        card_patch_fn=eff_card_patch,
        now_ms=now_ms,
    )


def _deliver_final_response(
    runtime_ctx: Mapping[str, Any],
    *,
    message_id: str,
    status_card_id: str,
    reply_text: str,
    effective_role: str,
    route_reason: str,
    used_tools: bool,
    reply_fn: Callable[[str, str, str, str], bool],
    card_reply_fn: Callable[[str, str, str, Mapping[str, Any]], str],
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool],
) -> tuple[bool, str]:
    app_id = str(runtime_ctx["feishu_app_id"])
    app_sec = str(runtime_ctx["feishu_app_secret"])
    use_card = should_deliver_interactive_card(reply_text, model_role=effective_role, used_tools=used_tools)
    final_card = build_personal_final_card(reply_text, model_role=effective_role, route_reason=route_reason) if use_card else None
    if status_card_id:
        return converge_transitional_status_card(
            status_card_id=status_card_id,
            patch_fn=lambda cid, c: card_patch_fn(app_id, app_sec, cid, c),
            answer_text=reply_text,
            terminal_card=final_card,
            model_role=effective_role,
            route_reason=route_reason,
        )
    if final_card is not None:
        return bool(card_reply_fn(app_id, app_sec, message_id, final_card)), "interactive_reply"
    return reply_fn(app_id, app_sec, message_id, reply_text), "text"


def _dispatch_model_and_reply(
    runtime_ctx: Mapping[str, Any],
    store: PersonalSoloLedgerStore,
    *,
    message_id: str,
    chat_id: str,
    epoch_id: str,
    user_text: str,
    msg_type: str = "text",
    sticky_cache: PersonalAutoStickyCache | None = None,
    post_fn: Callable[..., tuple[int, dict[str, Any]]],
    reply_fn: Callable[[str, str, str, str], bool],
    card_reply_fn: Callable[[str, str, str, Mapping[str, Any]], str],
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool],
    now_ms: int | None = None,
) -> dict[str, Any]:
    route_dec = auto_select_personal_slot_role(
        user_text, msg_type=msg_type, sticky_cache=sticky_cache, topic_key=f"{chat_id}:{epoch_id}"
    )
    role = route_dec["role"]
    clean_text = route_dec["clean_text"]
    status_card_id = ""
    if role == "DEEP":
        init_card = build_personal_status_trace_card(
            stage="model", step_no=1, current_tool="深度推理与上下文检索", completed_steps=[], model_role="DEEP"
        )
        status_card_id = card_reply_fn(str(runtime_ctx["feishu_app_id"]), str(runtime_ctx["feishu_app_secret"]), message_id, init_card)

    def _on_tool(step_no: int, tool_name: str, done_list: list[str]) -> None:
        if not status_card_id:
            return
        upd = build_personal_status_trace_card(stage="tool", step_no=step_no, current_tool=tool_name, completed_steps=done_list, model_role=role)
        card_patch_fn(str(runtime_ctx["feishu_app_id"]), str(runtime_ctx["feishu_app_secret"]), status_card_id, upd)

    history = store.load_recent_epoch_history(chat_id, epoch_id, exclude_message_id=message_id)
    clues = store.recall_hybrid_memory(clean_text, embedding_url=str(runtime_ctx.get("embedding_url") or ""), current_epoch_id=epoch_id)
    t0 = time.monotonic()
    try:
        out = _run_model_tool_loop(
            runtime_ctx, initial_role=role, user_text=clean_text, history=history, recalled_clues=clues, post_fn=post_fn, on_tool_step=_on_tool
        )
    except Exception as exc:
        receipt = store.write_fault_receipt(message_id, "MODEL_INVOKE", str(exc))
        out = {
            "effective_role": role,
            "fallback_from": "",
            "reply_text": f"本地调度主模型时遇到临时异常，已写入黑匣子回执（{receipt.name}），请稍后重试。",
            "reasoning_content": "",
            "usage": {},
            "completed_tools": [],
        }
    latency_ms = int((time.monotonic() - t0) * 1000)
    eff_role = out["effective_role"]
    slot_meta = runtime_ctx["dual_slots"][eff_role]
    rec = store.record_assistant_reply(
        message_id=message_id,
        chat_id=chat_id,
        epoch_id=epoch_id,
        model_slot=eff_role,
        model_name=str(slot_meta.get("model") or ""),
        user_text=clean_text,
        reply_text=out["reply_text"],
        latency_ms=latency_ms,
        usage=out["usage"],
        route_reason=route_dec["route_reason"],
        fallback_from=out["fallback_from"],
        reasoning_content=out["reasoning_content"],
    )
    store.record_delivery_receipt(
        message_id=message_id,
        output_id=rec["output_id"],
        status=DELIVERY_STATUS_PENDING,
        stage="pre_send",
        attempt=1,
        now_ms=now_ms,
    )
    sent, delivery_mode = _safe_deliver_final_response(
        runtime_ctx,
        message_id=message_id,
        status_card_id=status_card_id,
        reply_text=out["reply_text"],
        effective_role=eff_role,
        route_reason=route_dec["route_reason"],
        used_tools=bool(out["completed_tools"]),
        reply_fn=reply_fn,
        card_reply_fn=card_reply_fn,
        card_patch_fn=card_patch_fn,
    )
    outcome = _finalize_delivery_outcome(
        runtime_ctx,
        store,
        message_id=message_id,
        output_id=rec["output_id"],
        sent=sent,
        delivery_mode=delivery_mode,
        attempt=1,
        now_ms=now_ms,
    )
    return {
        "ok": sent,
        "role": eff_role,
        "route_reason": route_dec["route_reason"],
        "fallback_from": out["fallback_from"],
        "delivery_mode": delivery_mode,
        "delivery_status": outcome["delivery_status"],
        "outbound_error": outcome["outbound_error"],
        "epoch_id": epoch_id,
        "reply_chars": len(out["reply_text"]),
        "output_id": rec["output_id"],
    }


def _build_lark_event_handler(
    runtime_ctx: Mapping[str, Any],
    auth: PersonalSoloAuthAdapter,
    executor: ThreadPoolExecutor,
    ledger: PersonalSoloLedgerStore,
) -> Any:
    import lark_oapi as lark

    sticky_cache = PersonalAutoStickyCache()

    def _on_message(data: Any) -> None:
        ev = getattr(data, "event", None)
        msg = getattr(ev, "message", None)
        sender = getattr(ev, "sender", None)
        sid = getattr(getattr(sender, "sender_id", None), "open_id", "") or ""
        executor.submit(
            _handle_p2p_message,
            runtime_ctx,
            auth,
            chat_type=str(getattr(msg, "chat_type", "") or ""),
            sender_open_id=sid,
            message_id=str(getattr(msg, "message_id", "") or ""),
            raw_content=str(getattr(msg, "content", "") or ""),
            chat_id=str(getattr(msg, "chat_id", "") or ""),
            msg_type=str(getattr(msg, "message_type", "") or "text"),
            ledger=ledger,
            sticky_cache=sticky_cache,
        )

    def _on_card(ev: Any) -> Any:
        inner = getattr(ev, "event", None)
        ctx_obj = getattr(inner, "context", None)
        payload = {
            "action": getattr(inner, "action", {}) or {},
            "open_message_id": str(getattr(ctx_obj, "open_message_id", "") or ""),
        }
        return handle_card_action(runtime_ctx, payload, ledger=ledger)

    builder = lark.EventDispatcherHandler.builder("", "").register_p2_im_message_receive_v1(_on_message)
    if hasattr(builder, "register_p2_card_action_trigger"):
        builder = builder.register_p2_card_action_trigger(_on_card)
    return builder.build()


def _sanitize_token_probe_public(tok_probe: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "ok": bool(tok_probe.get("ok")),
        "http_status": int(tok_probe.get("http_status") or 0),
        "code": str(tok_probe.get("code") or "UNKNOWN"),
        "log_id": str(tok_probe.get("log_id") or "NONE"),
        "deterministic_deny": bool(tok_probe.get("deterministic_deny")),
        "human_hint": str(tok_probe.get("human_hint") or ""),
    }


def _write_startup_stopped_status(
    ctx: Mapping[str, Any],
    *,
    last_error: str,
    outbound_token_ok: bool | None = None,
    outbound_error_code: str = "",
    last_outbound_error: Mapping[str, Any] | None = None,
) -> None:
    paths = XuanwuPlatformPaths(edition="personal_solo")
    dirs = paths.ensure_dirs()
    detail: dict[str, Any] = {"feishu_app_id": ctx["feishu_app_id"], "last_error": last_error}
    if outbound_token_ok is not None:
        detail["outbound_token_ok"] = outbound_token_ok
        detail["outbound_error_code"] = outbound_error_code
        detail["last_outbound_error"] = dict(last_outbound_error) if last_outbound_error else None
    _write_status_file(dirs["locks"] / "personal_solo_daemon_status.json", "STOPPED", detail)


def _check_startup_outbound_token_gate(ctx: Mapping[str, Any], tok_probe: Mapping[str, Any]) -> int | None:
    if tok_probe.get("ok"):
        ctx["outbound_token_ok"] = True
        return None
    pub = _sanitize_token_probe_public(tok_probe)
    err_snap = {
        "code": pub["code"],
        "status": DELIVERY_STATUS_DENIED_POLICY if pub["deterministic_deny"] else DELIVERY_STATUS_FAILED_HTTP,
        "stage": "startup_token_probe",
        "log_id": pub["log_id"],
        "ts_ms": _now_ms(),
        "human_hint": pub["human_hint"],
    }
    if pub["deterministic_deny"]:
        _write_startup_stopped_status(
            ctx,
            last_error=pub["human_hint"],
            outbound_token_ok=False,
            outbound_error_code=pub["code"],
            last_outbound_error=err_snap,
        )
        print(f"FEISHU_TENANT_TOKEN_FAILED http={pub['http_status']} code={pub['code']} log_id={pub['log_id']}", file=sys.stderr)
        return 2
    ctx["outbound_token_ok"] = False
    ctx["startup_outbound_error"] = err_snap
    return None


def _probe_outbound_token_if_ws_ok(ctx: Mapping[str, Any], ws_probe: Mapping[str, Any]) -> dict[str, Any]:
    if ws_probe.get("ok"):
        return probe_feishu_tenant_token(ctx["feishu_app_id"], ctx["feishu_app_secret"], use_cache=False)
    return {
        "ok": False,
        "code": "WS_SKIPPED",
        "http_status": 0,
        "log_id": "NONE",
        "deterministic_deny": False,
        "human_hint": "",
    }


def run_personal_solo_daemon(*, check_only: bool = False) -> int:
    """Start the Personal Solo Feishu WS daemon with OS Keychain secrets and direct TLS."""
    apply_direct_feishu_no_proxy(strip_proxy=True)
    trust = inject_system_truststore()
    ctx = load_daemon_runtime_context()
    ctx["truststore"] = trust
    probe = probe_feishu_ws_endpoint(ctx["feishu_app_id"], ctx["feishu_app_secret"])
    tok_probe = _probe_outbound_token_if_ws_ok(ctx, probe)
    if check_only:
        print(json.dumps({"handshake": probe, "outbound_token": _sanitize_token_probe_public(tok_probe), "dual_slots": ctx["dual_slots"], "truststore": trust}, ensure_ascii=False))
        return 0 if (probe.get("ok") and tok_probe.get("ok")) else 1
    if not probe.get("ok"):
        _write_startup_stopped_status(ctx, last_error=str(probe.get("error") or probe.get("message") or "HANDSHAKE_FAILED"))
        print(json.dumps(probe, ensure_ascii=False), file=sys.stderr)
        return 2
    gate_rc = _check_startup_outbound_token_gate(ctx, tok_probe)
    if gate_rc is not None:
        return gate_rc
    return _serve_feishu_long_connection(ctx)


def _serve_feishu_long_connection(ctx: Mapping[str, Any]) -> int:
    import lark_oapi as lark

    paths = XuanwuPlatformPaths(edition="personal_solo")
    dirs = paths.ensure_dirs()
    status_file = dirs["locks"] / "personal_solo_daemon_status.json"
    ledger = PersonalSoloLedgerStore(dirs["data"])
    auth = PersonalSoloAuthAdapter(data_root=dirs["data"])
    auth.vault.ensure_layout()
    stop_ev = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop_ev.set())
    signal.signal(signal.SIGINT, lambda *_: stop_ev.set())
    gen_id = f"gen-{os.getpid()}-{_now_ms()}"
    base_meta = {
        "generation_id": gen_id,
        "started_at_ms": _now_ms(),
        "feishu_app_id": ctx["feishu_app_id"],
        "fast_model": ctx["dual_slots"]["FAST"]["model"],
        "deep_model": ctx["dual_slots"]["DEEP"]["model"],
        "truststore": ctx["truststore"],
        "outbound_token_ok": bool(ctx.get("outbound_token_ok", True)),
        "last_error": "",
    }
    init_meta = {**base_meta, "last_outbound_error": ctx.get("startup_outbound_error")}
    ws_err: list[str] = []
    executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="xw-solo-msg")
    with SingleInstanceLock(dirs["locks"], feishu_app_id=str(ctx["feishu_app_id"])):
        _write_status_file(status_file, "STARTING", init_meta)
        try:
            client = lark.ws.Client(
                str(ctx["feishu_app_id"]),
                str(ctx["feishu_app_secret"]),
                event_handler=_build_lark_event_handler(ctx, auth, executor, ledger),
                log_level=lark.LogLevel.INFO,
            )

            def _run_ws() -> None:
                try:
                    client.start()
                except Exception as exc:
                    ws_err.append(str(exc)[:200])

            ws_thread = threading.Thread(target=_run_ws, daemon=True)
            ws_thread.start()
            _monitor_ws_with_heartbeat(ws_thread, stop_ev, status_file, base_meta, ws_err)
        finally:
            executor.shutdown(wait=False)
            final_err = ws_err[0] if ws_err else ""
            _write_status_file(status_file, "STOPPED", _merge_preserved_outbound_fields(status_file, {**base_meta, "last_error": final_err}))
    return 1 if ws_err else 0


def _monitor_ws_with_heartbeat(
    ws_thread: threading.Thread,
    stop_ev: threading.Event,
    status_file: Path,
    base_meta: Mapping[str, Any],
    ws_err: list[str],
) -> None:
    settle_deadline = time.monotonic() + 0.6
    while time.monotonic() < settle_deadline and not stop_ev.is_set() and ws_thread.is_alive():
        time.sleep(0.1)
    if stop_ev.is_set() or not ws_thread.is_alive() or ws_err:
        return
    _write_status_file(status_file, "CONNECTED", _merge_preserved_outbound_fields(status_file, base_meta))
    last_hb = time.monotonic()
    while not stop_ev.is_set() and ws_thread.is_alive():
        time.sleep(0.5)
        if time.monotonic() - last_hb >= HEARTBEAT_INTERVAL_S:
            _write_status_file(status_file, "CONNECTED", _merge_preserved_outbound_fields(status_file, base_meta))
            last_hb = time.monotonic()


def main() -> int:
    parser = argparse.ArgumentParser(description="Xuanwu AI Personal Solo Feishu WS Daemon")
    parser.add_argument("--check-handshake", action="store_true", help="Verify Feishu WS endpoint and exit")
    args = parser.parse_args()
    return run_personal_solo_daemon(check_only=bool(args.check_handshake))


if __name__ == "__main__":
    sys.exit(main())
