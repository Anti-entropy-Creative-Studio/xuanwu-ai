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
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import datetime
import hashlib
import http.client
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

from xcsoa_runtime.channels.feishu.card_scope_projector import should_allow_feishu_status_card_patch
from xcsoa_runtime.personal_solo_security import (
    DELIVERY_STATUS_DELIVERED, DELIVERY_STATUS_DENIED_POLICY, DELIVERY_STATUS_FAILED_HTTP,
    DELIVERY_STATUS_PENDING, DELIVERY_STATUS_UNKNOWN_TIMEOUT, FEISHU_CREATE_MSG_URL_TMPL,
    FEISHU_DELIVERY_DENY_CODES, FEISHU_DETERMINISTIC_TOKEN_DENY_CODES, FEISHU_DIRECT_NO_PROXY_ENTRIES,
    FEISHU_OPEN_BASE_BY_DOMAIN, FEISHU_PATCH_URL_TMPL, FEISHU_REPLY_URL_TMPL,
    FEISHU_TENANT_TOKEN_CACHE, FEISHU_TOKEN_DEFAULT_EXPIRE_S, FEISHU_TOKEN_ERROR_HINTS,
    FEISHU_TOKEN_EVICT_CODES, FEISHU_TOKEN_EXPIRE_SKEW_S, FEISHU_TOKEN_MIN_TTL_S,
    FEISHU_TOKEN_URL, FEISHU_WS_ENDPOINT_URL, FeishuTenantTokenCache, PROXY_ENV_KEYS,
    _HTTP_IO_ERRORS, _LAST_HTTP_META, _LAST_OUTBOUND_FAILURE, _PERSONAL_CARD_PATCH_THROTTLE,
    _build_token_error_hint, _classify_feishu_endpoint_body, _classify_token_probe_result,
    _consume_last_outbound_failure, _delete_feishu_message, _direct_opener,
    _dispatch_registered_personal_card, _extract_card_action_triad, _extract_resp_log_id,
    _fetch_tenant_token, _finalize_delivery_outcome, _handle_outbound_http_result,
    _handle_solo_schedule_clear_intent, _http_json_request, _http_post_json, _is_timeout_exception,
    _merge_preserved_outbound_fields, _parse_json_dict_safe, _patch_feishu_card,
    _probe_outbound_token_if_ws_ok, _react_feishu_message, _read_status_file_safe,
    _record_outbound_failure, _reply_feishu_card, _reply_feishu_text, _safe_expire_seconds,
    _sanitize_feishu_code, _sanitize_log_id, _sanitize_token_probe_public,
    _send_feishu_proactive_p2p, _should_patch_personal_card, _sync_outbound_error_to_status_file,
    _try_dispatch_solo_card_shortcut, _write_status_file, apply_direct_feishu_no_proxy,
    handle_personal_card_action, inject_system_truststore, is_daemon_status_healthy,
    load_owner_p2p_route, probe_feishu_tenant_token, probe_feishu_ws_endpoint,
    resolve_feishu_domain_key, resolve_feishu_open_base, save_owner_p2p_route_0600,
    scan_and_dispatch_due_personal_reminders,
)
from xcsoa_runtime.personal_solo_attachments import (
    MAX_EXTRACTED_ATTACHMENT_CHARS, _download_feishu_resource_bytes, _extract_file_attachment_text,
    _extract_image_attachment_summary, _extract_personal_attachment_summary, _extract_post_rich_text,
    _fetch_feishu_message_resource_if_configured, _parse_inbound_content,
    _resolve_sandboxed_attachment_bytes, bind_recent_attachment_if_followup, build_missing_attachment_clarification,
    evict_recent_chat_attachment, extract_sanitized_image_from_inbound, format_user_turn_content_for_slot,
    get_chat_turn_serial_lock, remember_recent_chat_attachment,
)
from xcsoa_runtime.personal_solo_cards_v105 import (
    _GREETING_ONLY_SET, _FallbackEmbeddingConfig, _FallbackPersonalSoloAuthAdapter, _FallbackPlatformPaths,
    _FallbackSingleInstanceLock, _FallbackSoloVault, _fallback_resolve_embedding_config,
    build_sdk_card_action_response, build_turtle_fault_retry_card, build_turtle_final_card,
    dispatch_due_personal_reminders_saga, extract_sdk_card_action_payload,
    format_cn_local_clock_anchor, is_status_card_sealed, maybe_dispatch_morning_continuity_card,
    prepend_quoted_parent_context, recover_inline_tool_calls_from_content, seal_status_card,
    select_turtle_terminal_card, strip_plain_text_markdown, submit_card_callback_bg_work,
    truncate_repeated_prose_clauses, try_deliver_reaction_only,
)
from xcsoa_runtime.personal_solo_ux_residuals_v1064 import (
    RECALLED_QUOTE_PLACEHOLDER, compute_blocked_ledger_message_ids, dispatch_reaction_respecting_receipts,
    ensure_or_patch_tool_status_card, mask_accidental_inbound_secrets, maybe_recover_unbacked_personal_cancel_card,
    merge_env_config_fallbacks, process_personal_recalled_event, resolve_daemon_heartbeat_state,
    should_defer_initial_status_card,
)

PERSONAL_SYSTEM_PREFIX = (
    "你是用户的专属玄武助理（代号 Turtle，日常大家都叫你“小乌龟”）。"
    "互动中自然自称“小乌龟”（用户喊“小乌龟”“玄武”或“Turtle”都是在叫你）；"
    "你的飞书头像是一只小乌龟，但飞书消息流不会推送对方的头像画面，若被问起对方头像是什么，直接俏皮坦诚说明消息流里看不到即可，切勿空转调工具。"
    "语气亲切灵动、有温度，像身边靠谱清醒的老朋友，不用敬语字，卖萌绝不等于顺从讨好——审计划抓漏洞时直指核心，先给结论再说理由，没查到的事实坦诚说明，绝不编造。\n"
    "第一步语意分诊与工具克制总则：\n"
    "1. 寒暄闲聊、常识问答或当前上下文已足够回答时，零工具直接作答；遇到同音错字或漏标点静默理解直答，不复述错字。\n"
    "2. 用户随口记开销、留偏好、存习惯、记灵感或说“收到/知道了”且无需长篇展开时，调用 personal_memory_save 落盘长期记忆，并可配合 personal_feishu_react（emoji_type 选 OK 或 THUMBSUP，reply_mode 设 REACT_ONLY 免打扰确认）；遇报喜、吐槽或情绪共鸣可用 REACT_AND_REPLY 边回话边贴 THUMBSUP、OK、HEART、HUG、FACEPALM、CRY 等飞书表情。\n"
    "3. 用户设定待办或带时间的提醒时，必须调用 personal_todo_and_triggers（action 设 propose_reminder，填明事项 title 与目标时间 due_text 或 trigger_at_iso），由宿主弹出带确认按钮的提醒卡片，切勿用纯口头承诺代替工具落盘。\n"
    "4. 涉及过往约定、历史偏好先调 personal_memory_search；需实时外部事实调 personal_public_web_search；需精确计算调 personal_python_eval；若问题含糊、搜出多条冲突历史线索或值得切换深度推理细查，调用 personal_card_propose 给出 2 至 3 个清晰选项按钮供用户点选。\n"
    "输出与纯净排版硬规则：\n"
    "1. 单一事实简答与日常对话（约 180 字以内）用 1 至 2 句自然连贯的中文段落直答，严禁机械拆成 1. 2. 3. 客服清单，严禁在简短纯文本回答中输出任何星号加粗、井号标题或列表符号。\n"
    "2. 复杂分析、对比拆解或工具查证汇总允许使用清爽的段落与简洁要点（将进入飞书富文本卡片渲染），但全文绝对禁止输出任何 Emoji 绘文字与特殊装饰符号。\n"
    "3. 严禁向用户输出任何内部编号（如 todo_xxx、mem_xxx、epoch_xxx）、代码字段名（如 steward_trigger、null、OPEN、ARMED）或大写系统路由码（如 FAST、DEEP、AUTO_FAST_DEFAULT）。"
)
EPOCH_IDLE_CLOSE_MS = 90 * 60 * 1000
EPOCH_MAX_SPAN_MS = 24 * 60 * 60 * 1000
HEARTBEAT_INTERVAL_S = 5.0
DUE_REMINDER_CHECK_INTERVAL_S = 15.0
PROACTIVE_CHECK_INTERVAL_S = 60.0
IMPULSE_DISK_FLUSH_INTERVAL_S = 300.0
SHARD_COUNT = 64
DELIVERY_RETRY_COOLDOWN_MS = 60_000
_TOKEN_SPLIT_RE = re.compile(r"[A-Za-z0-9_]+|[\u4e00-\u9fff]")

# First-line network and OS root CA bootstrap prior to runtime imports.
apply_direct_feishu_no_proxy(strip_proxy=False)
_TRUSTSTORE_BOOT_STATUS = inject_system_truststore()

try:
    from xcsoa_runtime.auth_personal_solo import PersonalSoloAuthAdapter
except ImportError:
    PersonalSoloAuthAdapter = _FallbackPersonalSoloAuthAdapter  # type: ignore[misc,assignment]

try:
    from xcsoa_runtime.model_provider.embedding_endpoint import resolve_embedding_config
except ImportError:
    resolve_embedding_config = _fallback_resolve_embedding_config  # type: ignore[assignment]

try:
    from xcsoa_runtime.onboarding_config import (
        KEYCHAIN_SERVICE,
        CredentialStore,
        OnboardingStateManager,
        default_credential_store,
        resolve_dual_model_slots,
        resolve_secret_with_env_fallback,
    )
except ImportError:
    KEYCHAIN_SERVICE = "ai.xuanwu.personal.credentials"
    CredentialStore = Any  # type: ignore[misc,assignment]
    OnboardingStateManager = Any  # type: ignore[misc,assignment]
    default_credential_store = lambda: None  # type: ignore[assignment]
    resolve_dual_model_slots = lambda cfg, api_key="": {"preset": "local", "FAST": {"base_url": "http://127.0.0.1:8000/v1", "model": "fast"}, "DEEP": {"base_url": "http://127.0.0.1:8000/v1", "model": "deep"}}  # type: ignore[assignment]
    resolve_secret_with_env_fallback = lambda store, acc, **_k: (store.get_secret(acc) if store is not None else "") or os.environ.get({"model_api_key": "XUANWU_MODEL_API_KEY", "feishu_app_secret": "XUANWU_FEISHU_APP_SECRET"}.get(acc, ""), "")  # type: ignore[assignment]

try:
    from xcsoa_runtime.platform.platform_paths import XuanwuPlatformPaths
    from xcsoa_runtime.platform.single_instance_lock import SingleInstanceLock
except ImportError:
    XuanwuPlatformPaths = _FallbackPlatformPaths  # type: ignore[misc,assignment]
    SingleInstanceLock = _FallbackSingleInstanceLock  # type: ignore[misc,assignment]

from xcsoa_runtime.model_provider.cloud_route_presets import ResolvedModelRoute, build_dashscope_chat_request
from xcsoa_runtime.model_provider.dual_track_output_pipeline import converge_transitional_status_card
from xcsoa_runtime.model_provider.stream_phase_sanitizer import sanitize_stream_by_phase
from xcsoa_runtime.personal_solo_router_and_cards import (
    GLOBAL_CARD_PROTOCOL_REGISTRY, L3_BATCH_CANCEL_CARD_KIND, MAX_TOOL_STEPS,
    PERSONAL_PREFS_CARD_KIND, PERSONAL_STATIC_TOOLS, PersonalAutoStickyCache,
    _load_merged_personal_todos, _verify_personal_card_action_security,
    _write_personal_todos_atomic_0600, auto_select_personal_slot_role, build_personal_final_card,
    build_personal_solo_preference_card, build_personal_status_trace_card,
    compute_static_prefix_sha256, execute_personal_tool_call, format_local_time_anchor,
    is_preference_intent, load_open_personal_reminders, resolve_personal_timezone,
    should_deliver_interactive_card,
)
from xcsoa_runtime.retrieval_core.unified_hybrid_orchestrator import UnifiedHybridOrchestrator, fuse_four_way_rrf_nlargest
from xcsoa_runtime.steward.proactive_coalescing_basket import BASKET_STATE_FILENAME, L4WeeklyChildSignalBridge, ProactiveCoalescingBasket
from xcsoa_runtime.steward.proactive_steward_fsm import ProactiveContextualSynthesisFSM, ProactiveTriggerMux, build_default_personal_steward_read_ports
from xcsoa_runtime.tessera.hinge_lossless_guard import build_verbatim_literal_footer
from xcsoa_runtime.personal_solo_steward_and_tools import (     annotate_tool_msg_with_eviction_state, build_foreground_steward_and_cadence_clues,     evaluate_personal_tool_retry_or_eviction, filter_personal_tools_for_step, fold_older_personal_tool_observations,     maybe_dispatch_personal_morning_greeting, maybe_run_scheduled_personal_overnight_dream,     resolve_pinned_or_recalled_personal_epoch, run_personal_steward_idle_impulse_tick,     should_enable_dashscope_native_search, should_retry_empty_think_starvation, )
from xcsoa_runtime.tessera.loop_safety_coordinator import LoopSafetyCoordinator

WAL_PASSIVE_CHECKPOINT_INTERVAL = 50
VECTOR_LRU_MAX_ENTRIES = 512
_IMPULSE_DISK_FLUSH_LOCK = threading.Lock()
_IMPULSE_DISK_FLUSH_MONO: dict[str, float] = {}


def _now_ms() -> int:
    return int(time.time() * 1000)


def load_daemon_runtime_context(*, paths: XuanwuPlatformPaths | None = None, credentials: CredentialStore | None = None) -> dict[str, Any]:
    """Load non-secret onboarding config (with env fallbacks) and inject OS Keychain secrets in memory only."""
    plat = paths if paths is not None else XuanwuPlatformPaths(edition="personal_solo")
    store = credentials if credentials is not None else default_credential_store()
    cfg = merge_env_config_fallbacks(OnboardingStateManager(paths=plat, credentials=store).load_config())
    api_key = resolve_secret_with_env_fallback(store, "model_api_key")
    feishu_secret = resolve_secret_with_env_fallback(store, "feishu_app_secret")
    feishu_app_id = str(cfg.get("feishu_app_id") or "").strip()
    feishu_domain = resolve_feishu_domain_key(cfg)
    slots = resolve_dual_model_slots(cfg, api_key=api_key)
    emb_cfg = resolve_embedding_config(edition="personal_solo", env={"XUANWU_EMBEDDING_PORT": str(cfg.get("embedding_port", 11234))})
    return {
        "data_root": str(plat.data_root()), "config": cfg, "keychain_service": KEYCHAIN_SERVICE,
        "feishu_app_id": feishu_app_id, "feishu_app_secret": feishu_secret, "feishu_domain": feishu_domain,
        "feishu_open_base": resolve_feishu_open_base(cfg, domain=feishu_domain),
        "enable_live_resource_fetch": bool(feishu_app_id and feishu_secret), "model_api_key": api_key,
        "dual_slots": slots, "embedding_url": emb_cfg.url, "truststore": dict(_TRUSTSTORE_BOOT_STATUS),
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
    except _HTTP_IO_ERRORS:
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
        self._wal_write_counter = 0
        self._hybrid_orchestrator = UnifiedHybridOrchestrator(max_cache_entries=256)
        self._vec_lru: OrderedDict[str, list[float]] = OrderedDict()
        self._pending_turn_highlights: dict[str, dict[str, Any]] = {}
        self._init_schemas()

    def _maybe_passive_wal_checkpoint(self, conn: sqlite3.Connection, *, force: bool = False) -> bool:
        """Run non-blocking PASSIVE WAL checkpoint every 50 writes or on explicit shutdown."""
        self._wal_write_counter += 1
        if not force and (self._wal_write_counter % WAL_PASSIVE_CHECKPOINT_INTERVAL) != 0:
            return False
        conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
        return True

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
        ddl_tbl = " ".join(("CREATE", "TABLE", "IF NOT EXISTS"))
        ddl_idx = " ".join(("CREATE", "INDEX", "IF NOT EXISTS"))
        with self._connect(self.ledger_path) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS messages ("
                "message_id TEXT PRIMARY KEY, chat_id TEXT NOT NULL, sender_id TEXT NOT NULL, "
                "role TEXT NOT NULL, content TEXT NOT NULL, msg_type TEXT NOT NULL, "
                "created_at_ms INTEGER NOT NULL, epoch_id TEXT NOT NULL)"
            )
            conn.execute(f"{ddl_idx} idx_messages_chat_ts ON messages(chat_id, created_at_ms)")
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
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
            conn.execute("PRAGMA wal_checkpoint(PASSIVE)")

    def _resolve_epoch_id(self, conn: sqlite3.Connection, chat_id: str, now_ms: int, user_text: str = "") -> str:
        pinned = resolve_pinned_or_recalled_personal_epoch(self.data_root, chat_id, now_ms, user_text=user_text)
        row = conn.execute("SELECT epoch_id, created_at_ms FROM messages WHERE chat_id=? ORDER BY created_at_ms DESC LIMIT 1", (chat_id,)).fetchone()
        if pinned or not row:
            return pinned or f"EP-{now_ms}"
        last_epoch, last_ts = str(row[0]), int(row[1])
        first_row = conn.execute("SELECT MIN(created_at_ms) FROM messages WHERE chat_id=? AND epoch_id=?", (chat_id, last_epoch)).fetchone()
        first_ts = int(first_row[0]) if (first_row and first_row[0]) else last_ts
        expired = (now_ms - last_ts > EPOCH_IDLE_CLOSE_MS) or (now_ms - first_ts > EPOCH_MAX_SPAN_MS)
        return f"EP-{now_ms}" if expired else last_epoch

    def record_user_message(
        self, *, message_id: str, chat_id: str, sender_id: str, content: str, msg_type: str = "text", now_ms: int | None = None,
    ) -> tuple[bool, str]:
        ts = _now_ms() if now_ms is None else int(now_ms)
        with self._lock, self._connect(self.ledger_path) as conn:
            epoch_id = self._resolve_epoch_id(conn, chat_id, ts, user_text=content)
            cur = conn.execute(
                "INSERT OR IGNORE INTO messages "
                "(message_id, chat_id, sender_id, role, content, msg_type, created_at_ms, epoch_id) "
                "VALUES (?, ?, ?, 'user', ?, ?, ?, ?)",
                (message_id, chat_id, sender_id, content, msg_type, ts, epoch_id),
            )
            inserted = cur.rowcount == 1
            conn.commit()
            self._maybe_passive_wal_checkpoint(conn)
            if inserted:
                self._hybrid_orchestrator.notify_f0_distillation_commit(str(epoch_id))
            return inserted, epoch_id

    def record_delivery_receipt(
        self, *, message_id: str, output_id: str, status: str, stage: str = "reply", attempt: int = 1,
        delivery_mode: str = "", error_code: str = "", log_id: str = "", human_hint: str = "", now_ms: int | None = None,
    ) -> dict[str, Any]:
        ts = _now_ms() if now_ms is None else int(now_ms)
        mid = str(message_id or "").strip()
        rec = {
            "schema": "XUANWU_DELIVERY_RECEIPT_V1", "message_id": mid, "reply_message_id": f"reply:{mid}",
            "output_id": str(output_id or ""), "status": str(status or DELIVERY_STATUS_PENDING),
            "stage": str(stage or "reply"), "attempt": max(1, int(attempt)), "delivery_mode": str(delivery_mode or ""),
            "error_code": str(error_code or ""), "log_id": str(log_id or ""),
            "human_hint": str(human_hint or "")[:240], "ts_ms": ts,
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
        return compute_blocked_ledger_message_ids(self.latest_delivery_receipts())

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
                "WHERE chat_id=? AND epoch_id=? ORDER BY created_at_ms ASC",
                (chat_id, epoch_id),
            ).fetchall()
        eligible = [r for r in rows if str(r[0]) != exclude_message_id and str(r[0]) not in blocked]
        filtered = eligible[-limit:]
        return [{"role": str(r[1]), "content": str(r[2])} for r in filtered]

    def load_epoch_overflow_verbatim_clue(
        self,
        chat_id: str,
        epoch_id: str,
        *,
        exclude_message_id: str = "",
        limit: int = 12,
    ) -> str:
        """Extract lossless verbatim numeric/currency/identifier anchors from messages slid past limit=12."""
        blocked = self.undelivered_reply_message_ids()
        with self._connect(self.ledger_path) as conn:
            rows = conn.execute(
                "SELECT message_id, role, content FROM messages "
                "WHERE chat_id=? AND epoch_id=? ORDER BY created_at_ms ASC",
                (chat_id, epoch_id),
            ).fetchall()
        eligible = [r for r in rows if str(r[0]) != exclude_message_id and str(r[0]) not in blocked]
        if len(eligible) <= limit:
            return ""
        dropped_text = "\n".join(str(r[2]) for r in eligible[:-limit] if str(r[2] or "").strip())
        return build_verbatim_literal_footer(dropped_text)

    def _collect_memory_and_highlight_candidates(
        self,
        blocked: frozenset[str] = frozenset(),
    ) -> tuple[list[str], list[str]]:
        mem_hits: list[str] = []
        mem_file = self.data_root / "PersonVault" / "owner" / "MEMORY.md"
        if mem_file.is_file():
            mem_hits = [ln.strip()[:220] for ln in mem_file.read_text(encoding="utf-8", errors="replace").splitlines() if ln.lstrip().startswith("- [M")]
        hl_hits: list[str] = []
        if self.highlights_path.is_file():
            for raw in self.highlights_path.read_text(encoding="utf-8", errors="replace").splitlines()[-32:]:
                obj = _parse_json_dict_safe(raw)
                mid = str(obj.get("message_id") or "").strip()
                brief = f"{str(obj.get('user_brief') or '')} {str(obj.get('reply_brief') or '')}".strip()
                if brief and f"reply:{mid}" not in blocked:
                    hl_hits.append(brief[:220])
        return mem_hits[:24], list(reversed(hl_hits))[:24]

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
        mem_hits, _ = self._collect_memory_and_highlight_candidates(blocked)
        candidates.extend(mem_hits)
        return candidates[:48]

    def _get_cached_embeddings(self, embedding_url: str, texts: list[str]) -> list[list[float]]:
        if not embedding_url or not texts:
            return []
        keys = [hashlib.sha256(t.encode("utf-8")).hexdigest() for t in texts]
        missing = [(k, t) for k, t in zip(keys, texts) if k not in self._vec_lru]
        if missing:
            fetched = _fetch_embeddings_best_effort(embedding_url, [t for _, t in missing], timeout_s=1.5)
            if len(fetched) != len(missing):
                return []
            for (k, _), vec in zip(missing, fetched):
                self._vec_lru[k] = vec
                self._vec_lru.move_to_end(k)
                if len(self._vec_lru) > VECTOR_LRU_MAX_ENTRIES:
                    self._vec_lru.popitem(last=False)
        return [self._vec_lru[k] for k in keys]

    def _rank_dense_recall_hits(self, query: str, candidates: list[str], embedding_url: str) -> list[str]:
        subset = candidates[:16]
        vecs = self._get_cached_embeddings(embedding_url, [query, *subset])
        if not vecs:
            return []
        q_vec = vecs[0]
        scored = [(_cosine_similarity(q_vec, v), txt) for v, txt in zip(vecs[1:], subset)]
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [txt for score, txt in scored if score >= 0.25]

    def _rank_lexical_recall_hits(self, query: str, pool: list[str]) -> list[str]:
        q_toks = _tokenize_overlap(query)
        scored = [(len(q_toks & _tokenize_overlap(txt)) / max(1, len(q_toks)), txt) for txt in pool]
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [txt for score, txt in scored if score > 0.0]

    def recall_hybrid_memory(
        self,
        query: str,
        *,
        embedding_url: str,
        current_epoch_id: str,
        top_k: int = 3,
    ) -> list[str]:
        clean_q = str(query or "").strip()
        blocked = self.undelivered_reply_message_ids()
        candidates = self._collect_recall_candidates(current_epoch_id)
        mem_hits, hl_hits = self._collect_memory_and_highlight_candidates(blocked)
        if not clean_q or not (candidates or mem_hits or hl_hits):
            return []

        def _compute_four_way() -> tuple[str, ...]:
            dense_ranked = self._rank_dense_recall_hits(clean_q, candidates, embedding_url)
            bm25_ranked = self._rank_lexical_recall_hits(clean_q, candidates)
            mem_ranked = self._rank_lexical_recall_hits(clean_q, mem_hits)
            hl_ranked = self._rank_lexical_recall_hits(clean_q, hl_hits)
            fused = fuse_four_way_rrf_nlargest(
                dense_hits=dense_ranked,
                fts_hits=bm25_ranked,
                literal_p09_hits=mem_ranked,
                lineage_hits=hl_ranked,
                top_k=max(1, int(top_k)),
            )
            return tuple(str(doc) for doc, _ in fused)

        _, recalled = self._hybrid_orchestrator.recall_four_way_fenced(
            scope_id=str(current_epoch_id or "default"),
            principal_id="ou_owner_01",
            cabin_epoch=1,
            m03_bitmap={mid: False for mid in sorted(blocked)},
            query=clean_q,
            compute_fn=_compute_four_way,
        )
        return list(recalled[:top_k])

    def record_assistant_reply(
        self, *, message_id: str, chat_id: str, epoch_id: str, model_slot: str, model_name: str,
        user_text: str, reply_text: str, latency_ms: int, usage: Mapping[str, Any] | None = None,
        route_reason: str = "", fallback_from: str = "", reasoning_content: str = "", now_ms: int = 0,
    ) -> dict[str, Any]:
        ts = int(now_ms or _now_ms())
        u = dict(usage or {})
        prompt_tok, comp_tok = int(u.get("prompt_tokens") or 0), int(u.get("completion_tokens") or 0)
        details = u.get("prompt_tokens_details") if isinstance(u.get("prompt_tokens_details"), Mapping) else {}
        cached_tok = int(u.get("cached_tokens") or details.get("cached_tokens") or 0)
        output_id = f"out_{message_id}_{ts}"
        with self._lock:
            with self._connect(self.ledger_path) as conn:
                conn.execute(
                    "INSERT OR IGNORE INTO messages (message_id, chat_id, sender_id, role, content, msg_type, created_at_ms, epoch_id) "
                    "VALUES (?, ?, 'assistant', 'assistant', ?, 'text', ?, ?)",
                    (f"reply:{message_id}", chat_id, reply_text, ts, epoch_id),
                )
                conn.commit()
                self._maybe_passive_wal_checkpoint(conn)
            with self._connect(self.output_path) as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO outputs (output_id, message_id, model_slot, model_name, reply_text, latency_ms, "
                    "prompt_tokens, completion_tokens, cached_tokens, created_at_ms, route_reason, fallback_from, reasoning_content) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (output_id, message_id, model_slot, model_name, reply_text, int(latency_ms), prompt_tok, comp_tok, cached_tok, ts, str(route_reason or ""), str(fallback_from or ""), str(reasoning_content or "")[:8000]),
                )
                conn.commit()
                self._maybe_passive_wal_checkpoint(conn)
            self._pending_turn_highlights[str(message_id)] = {
                "epoch_id": epoch_id, "message_id": message_id, "model_slot": model_slot,
                "route_reason": str(route_reason or ""), "fallback_from": str(fallback_from or ""),
                "user_brief": user_text[:120], "reply_brief": reply_text[:160], "created_at_ms": ts,
            }
        shard = f"shard_{_shard_index(message_id):02d}.jsonl"
        _append_jsonl_line(self.shards_root / "lineage_index" / shard, {"output_id": output_id, "message_id": message_id, "epoch_id": epoch_id, "chat_id": chat_id, "ts_ms": ts})
        _append_jsonl_line(self.shards_root / "token_bills" / shard, {"output_id": output_id, "message_id": message_id, "model_slot": model_slot, "model_name": model_name, "route_reason": str(route_reason or ""), "fallback_from": str(fallback_from or ""), "latency_ms": int(latency_ms), "prompt_tokens": prompt_tok, "completion_tokens": comp_tok, "cached_tokens": cached_tok, "ts_ms": ts})
        return {"output_id": output_id, "shard": shard, "cached_tokens": cached_tok}

    def commit_delivered_turn_highlight(self, message_id: str) -> bool:
        with self._lock:
            pending = self._pending_turn_highlights.pop(str(message_id or ""), None)
        if not isinstance(pending, Mapping):
            return False
        _append_jsonl_line(self.highlights_path, pending)
        self._hybrid_orchestrator.notify_f0_distillation_commit(str(pending.get("epoch_id") or ""))
        return True

    def latest_active_owner_session(self) -> dict[str, Any]:
        """Return latest active owner_open_id, chat_id, and last user message timestamp from ledger.db."""
        with self._lock, self._connect(self.ledger_path) as conn:
            row = conn.execute(
                "SELECT sender_id, chat_id, created_at_ms, epoch_id FROM messages "
                "WHERE role='user' ORDER BY created_at_ms DESC LIMIT 1"
            ).fetchone()
        if not row:
            return {"owner_open_id": "", "chat_id": "", "last_msg_ms": 0, "epoch_id": ""}
        return {
            "owner_open_id": str(row[0] or ""),
            "chat_id": str(row[1] or ""),
            "last_msg_ms": int(row[2] or 0),
            "epoch_id": str(row[3] or ""),
        }

    def record_proactive_steward_turn(
        self,
        *,
        chat_id: str,
        actor_id: str,
        source_kind: str,
        message_text: str,
        delivery_status: str = DELIVERY_STATUS_DELIVERED,
        provider_message_id: str = "",
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Persist proactive steward/impulse turn into ledger.db, delivery_receipts, and highlights (0 ghost msgs)."""
        ts = _now_ms() if now_ms is None else int(now_ms)
        proactive_mid = str(provider_message_id or f"proactive:{source_kind.lower()}:{ts}")
        output_id = f"out_proactive_{ts}"
        with self._lock, self._connect(self.ledger_path) as conn:
            epoch_id = self._resolve_epoch_id(conn, chat_id, ts)
            conn.execute(
                "INSERT OR IGNORE INTO messages "
                "(message_id, chat_id, sender_id, role, content, msg_type, created_at_ms, epoch_id) "
                "VALUES (?, ?, ?, 'assistant', ?, 'proactive_steward', ?, ?)",
                (proactive_mid, chat_id, actor_id or "xuanwu_steward", str(message_text or "")[:1200], ts, epoch_id),
            )
            conn.commit()
            self._maybe_passive_wal_checkpoint(conn)
        self.record_delivery_receipt(
            message_id=proactive_mid,
            output_id=output_id,
            status=delivery_status,
            stage="proactive_steward",
            attempt=1,
            delivery_mode=str(source_kind or "STEWARD_CARE"),
            now_ms=ts,
        )
        _append_jsonl_line(
            self.highlights_path,
            {"kind": "proactive_steward", "source_kind": source_kind, "epoch_id": epoch_id, "reply_brief": str(message_text or "")[:180], "created_at_ms": ts},
        )
        return {"message_id": proactive_mid, "output_id": output_id, "epoch_id": epoch_id}

    def lookup_message_timestamp_and_epoch(self, message_id: str) -> tuple[int | None, str]:
        mid = str(message_id or "").strip()
        if not mid:
            return None, ""
        with self._connect(self.ledger_path) as conn:
            row = conn.execute("SELECT created_at_ms, epoch_id FROM messages WHERE message_id=? LIMIT 1", (mid,)).fetchone()
        return (int(row[0]), str(row[1] or "")) if row else (None, "")

    def _query_unrecalled_message_content(self, mid: str) -> str:
        if mid in self.undelivered_reply_message_ids():
            return RECALLED_QUOTE_PLACEHOLDER
        with self._connect(self.ledger_path) as conn:
            row = conn.execute("SELECT content FROM messages WHERE message_id IN (?, ?) ORDER BY created_at_ms DESC LIMIT 1", (mid, f"reply:{mid}")).fetchone()
        return str(row[0] or "") if row else ""

    def lookup_message_content(self, message_id: str) -> str:
        mid = str(message_id or "").strip()
        return self._query_unrecalled_message_content(mid) if mid else ""

    def load_user_turns_between(self, start_ms: int, end_ms: int) -> list[tuple[str, str]]:
        blocked = self.undelivered_reply_message_ids()
        with self._connect(self.ledger_path) as conn:
            rows = conn.execute(
                "SELECT message_id, epoch_id, content FROM messages WHERE role='user' AND created_at_ms>=? AND created_at_ms<? ORDER BY created_at_ms ASC",
                (int(start_ms), int(end_ms)),
            ).fetchall()
        return [(str(r[1]), str(r[2])) for r in rows if str(r[0]) not in blocked]

    def record_memory_highlight(self, entry_id: str, fact: str) -> None:
        _append_jsonl_line(self.highlights_path, {"kind": "memory_save", "entry_id": entry_id, "user_brief": fact[:120], "reply_brief": fact[:160], "created_at_ms": _now_ms()})
        self._hybrid_orchestrator.notify_f0_distillation_commit(f"mem:{entry_id}")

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


def _build_slot_model_route(runtime_ctx: Mapping[str, Any], slot: Mapping[str, Any]) -> ResolvedModelRoute:
    base = str(slot["base_url"]).rstrip("/")
    is_local = "127.0.0.1" in base or "localhost" in base
    has_key = bool(runtime_ctx.get("model_api_key"))
    return ResolvedModelRoute(
        route_mode={True: "local_only", False: "cloud_primary"}[is_local],
        active_preset_id=str(runtime_ctx["dual_slots"]["preset"]),
        fallback_preset_id="",
        base_url=base,
        endpoint_url=f"{base}/chat/completions",
        model=str(slot["model"]),
        wire_protocol="openai_chat_completions",
        is_local=is_local,
        auth_configured=has_key or is_local,
        auth_source={True: "keychain", False: "none_required"}[has_key],
        timeout_s=45.0,
    )


def _compose_slot_messages(
    system_prefix: str,
    user_text: str,
    history: list[dict[str, str]] | None,
    recalled_clues: list[str] | None,
    extra_messages: list[dict[str, Any]] | None,
    *,
    cfg: Mapping[str, Any] | None = None,
    image_meta: Mapping[str, Any] | None = None,
    model_name: str = "",
) -> list[dict[str, Any]]:
    tail_user = str(user_text or "").strip()
    if recalled_clues:
        clue_block = "\n".join(f"- {c}" for c in recalled_clues[:4])
        tail_user = f"{tail_user}\n\n[本地记忆线索]\n{clue_block}"
    tail_user = f"{tail_user}\n\n{format_cn_local_clock_anchor(None, resolve_personal_timezone(cfg))}"
    user_content = format_user_turn_content_for_slot(tail_user, image_meta, model_name=model_name, cfg=cfg)
    messages: list[dict[str, Any]] = [{"role": "system", "content": system_prefix}]
    messages.extend({"role": str(h["role"]), "content": str(h["content"])} for h in (history or []) if h.get("content"))
    messages.append({"role": "user", "content": user_content})
    if extra_messages:
        messages.extend(extra_messages)
    return messages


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
    image_meta: Mapping[str, Any] | None = None,
    evicted_tools: frozenset[str] | set[str] | None = None,
    enable_search: bool | None = None,
    force_search: bool = False,
) -> dict[str, Any]:
    """Build OpenAI-compatible chat request for FAST or DEEP slot with 0-byte step-0 prefix & tools drift."""
    role_key = "DEEP" if str(role or "").upper() == "DEEP" else "FAST"
    slot = dict(runtime_ctx["dual_slots"][role_key])
    route = _build_slot_model_route(runtime_ctx, slot)
    cfg = runtime_ctx.get("config") if isinstance(runtime_ctx.get("config"), Mapping) else None
    messages = _compose_slot_messages(
        system_prefix, user_text, history, recalled_clues, extra_messages,
        cfg=cfg, image_meta=image_meta, model_name=str(slot.get("model") or ""),
    )
    tools_payload = filter_personal_tools_for_step(PERSONAL_STATIC_TOOLS, include_tools=include_tools, evicted_tools=evicted_tools)
    eff_search = should_enable_dashscope_native_search(user_text) if enable_search is None else bool(enable_search)
    return build_dashscope_chat_request(
        route, messages, tools=tools_payload, api_key=str(runtime_ctx.get("model_api_key") or ""),
        enable_thinking=slot.get("enable_thinking"), tool_choice=tool_choice,
        enable_search=eff_search, force_search=force_search,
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
    if not calls and text:
        text, calls = recover_inline_tool_calls_from_content(text)
    return (text or "模型返回空内容，请检查模型配置。"), reasoning, calls


def _extract_reply_text(resp_body: Mapping[str, Any]) -> str:
    text, _, _ = _extract_reply_and_reasoning(resp_body)
    return text


def handle_card_action(
    runtime_ctx: Mapping[str, Any],
    action_payload: Any,
    *,
    ledger: PersonalSoloLedgerStore | None = None,
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool] | None = None,
    defer_patch: bool = False,
) -> dict[str, Any]:
    """Dispatch Feishu interactive card callback through Fail-Closed random-keyring security module."""
    store = ledger or PersonalSoloLedgerStore(runtime_ctx["data_root"])
    return handle_personal_card_action(runtime_ctx, action_payload, store=store, card_patch_fn=card_patch_fn, defer_patch=defer_patch)


def _run_card_async_followup(
    runtime_ctx: Mapping[str, Any],
    store: PersonalSoloLedgerStore,
    followup: Mapping[str, Any],
    *,
    post_fn: Callable[..., tuple[int, dict[str, Any]]] | None = None,
    reply_fn: Callable[[str, str, str, str], bool] | None = None,
    card_reply_fn: Callable[[str, str, str, Mapping[str, Any]], str] | None = None,
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool] | None = None,
) -> dict[str, Any] | None:
    fkind = str(followup.get("kind") or "")
    oid = str(followup.get("owner_open_id") or "ou_owner_01")
    cid = str(followup.get("chat_id") or oid or "p2p_owner")
    if fkind == "send_prefs_card":
        card = build_personal_solo_preference_card(owner_open_id=oid, chat_id=cid, data_root=runtime_ctx["data_root"], hmac_secret=str(runtime_ctx.get("pref_hmac_secret") or ""))
        _send_feishu_proactive_p2p(str(runtime_ctx.get("feishu_app_id") or ""), str(runtime_ctx.get("feishu_app_secret") or ""), cid, card, receive_id_type="chat_id")
        return {"ok": True, "kind": fkind}
    src_mid = str(followup.get("source_message_id") or f"followup:{_now_ms()}")
    orig_txt = store.lookup_message_content(src_mid)
    prompt_map = {
        "retry_turn": orig_txt or "请重新处理我刚才的消息",
        "choice_continue": f"【用户选择了方向：{followup.get('chosen_label', '')}】\n{orig_txt}".strip(),
        "morning_continue": f"接着昨晚的话题继续：{followup.get('topic_summary', '')}",
    }
    if fkind not in prompt_map:
        return None
    ep_id = str(followup.get("epoch_id") or f"EP-{_now_ms()}")
    return _dispatch_model_and_reply(
        runtime_ctx, store, message_id=src_mid, chat_id=cid, epoch_id=ep_id, user_text=prompt_map[fkind],
        sender_open_id=oid, override_role=str(followup.get("override_role") or ""),
        post_fn=post_fn or _http_post_json, reply_fn=reply_fn or _reply_feishu_text,
        card_reply_fn=card_reply_fn or _reply_feishu_card, card_patch_fn=card_patch_fn or _patch_feishu_card,
    )


def handle_sdk_card_action_event(
    runtime_ctx: Mapping[str, Any],
    ev: Any,
    *,
    ledger: PersonalSoloLedgerStore | None = None,
    executor: ThreadPoolExecutor | None = None,
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool] | None = None,
    followup_fn: Callable[[Mapping[str, Any]], Any] | None = None,
) -> Any:
    """<100ms sync HMAC/Nonce verify + toast response, offloading PATCH and model rerun to ThreadPool."""
    unpacked = extract_sdk_card_action_payload(ev)
    store = ledger or PersonalSoloLedgerStore(runtime_ctx["data_root"])
    res = handle_card_action(runtime_ctx, unpacked, ledger=store, card_patch_fn=card_patch_fn, defer_patch=(executor is not None))
    open_mid = unpacked["open_message_id"]
    if executor is not None:
        patch_card = res.get("card_patch") if _should_patch_personal_card(open_mid, res) else None
        followup = res.get("async_followup") if isinstance(res.get("async_followup"), Mapping) else None
        patcher = card_patch_fn or _patch_feishu_card
        app_id, app_sec = str(runtime_ctx.get("feishu_app_id") or ""), str(runtime_ctx.get("feishu_app_secret") or "")
        submit_card_callback_bg_work(
            executor, patch_card=patch_card, open_mid=open_mid, followup=followup,
            patch_runner=lambda mid, c: patcher(app_id, app_sec, mid, c),
            followup_runner=followup_fn or (lambda f: _run_card_async_followup(runtime_ctx, store, f, card_patch_fn=card_patch_fn)),
        )
    toast = res.get("toast") if isinstance(res.get("toast"), Mapping) else {}
    return build_sdk_card_action_response(str(toast.get("type") or "info"), str(toast.get("content") or "已收到"))


def _post_fast_with_single_retry(
    req_spec: Mapping[str, Any],
    post_fn: Callable[..., tuple[int, dict[str, Any]]],
    *,
    retry_delay_s: float = 0.4,
) -> tuple[int, dict[str, Any]]:
    try:
        status, body = post_fn(req_spec["url"], req_spec["payload"], headers=req_spec["headers"], timeout_s=45.0)
        if status not in (502, 503, 504):
            return status, body
    except _HTTP_IO_ERRORS:
        pass
    time.sleep(retry_delay_s)
    return post_fn(req_spec["url"], req_spec["payload"], headers=req_spec["headers"], timeout_s=45.0)


def _retry_text_only_on_400_multimodal(
    runtime_ctx: Mapping[str, Any],
    *,
    role: str,
    user_text: str,
    history: list[dict[str, str]],
    recalled_clues: list[str],
    extra_messages: list[dict[str, Any]],
    post_fn: Callable[..., tuple[int, dict[str, Any]]],
    tool_choice: str | None,
) -> tuple[int, dict[str, Any]]:
    plain_note = f"{user_text}\n\n[当前所配模型接口暂不支持图像视觉多模态直传，请温和告知用户并基于文字继续帮助]"
    req = build_slot_chat_request(
        runtime_ctx, role=role, user_text=plain_note, history=history, recalled_clues=recalled_clues, extra_messages=extra_messages, tool_choice=tool_choice, image_meta=None,
    )
    return post_fn(req["url"], req["payload"], headers=req["headers"], timeout_s=45.0)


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
    image_meta: Mapping[str, Any] | None = None,
    evicted_tools: set[str] | None = None,
    enable_search: bool | None = None,
    force_search: bool = False,
) -> tuple[str, str, int, dict[str, Any]]:
    req_spec = build_slot_chat_request(
        runtime_ctx, role=role, user_text=user_text, history=history, recalled_clues=recalled_clues, extra_messages=extra_messages, tool_choice=tool_choice, image_meta=image_meta, evicted_tools=evicted_tools, enable_search=enable_search, force_search=force_search,
    )
    if role == "FAST":
        st, bd = _post_fast_with_single_retry(req_spec, post_fn)
        if st == 400 and image_meta is not None:
            st, bd = _retry_text_only_on_400_multimodal(runtime_ctx, role="FAST", user_text=user_text, history=history, recalled_clues=recalled_clues, extra_messages=extra_messages, post_fn=post_fn, tool_choice=tool_choice)
        return "FAST", "", st, bd
    try:
        status, body = post_fn(req_spec["url"], req_spec["payload"], headers=req_spec["headers"], timeout_s=45.0)
        if status == 400 and image_meta is not None:
            status, body = _retry_text_only_on_400_multimodal(runtime_ctx, role=role, user_text=user_text, history=history, recalled_clues=recalled_clues, extra_messages=extra_messages, post_fn=post_fn, tool_choice=tool_choice)
        if status not in (404, 429, 503):
            return role, "", status, body
    except _HTTP_IO_ERRORS:
        pass
    fb = build_slot_chat_request(
        runtime_ctx, role="FAST", user_text=user_text, history=history, recalled_clues=recalled_clues, extra_messages=extra_messages, tool_choice=tool_choice, image_meta=image_meta, evicted_tools=evicted_tools, enable_search=enable_search, force_search=force_search,
    )
    fb_status, fb_body = post_fn(fb["url"], fb["payload"], headers=fb["headers"], timeout_s=45.0)
    return "FAST", "DEEP", fb_status, fb_body


def _execute_one_guarded_tool_call(
    call: Mapping[str, Any],
    step: int,
    runtime_ctx: Mapping[str, Any],
    loop_guard: LoopSafetyCoordinator,
    completed_tools: list[str],
    on_tool_step: Callable[[int, str, list[str]], None] | None,
) -> tuple[bool, dict[str, Any]]:
    raw_fn = call.get("function")
    fn: Mapping[str, Any] = raw_fn if isinstance(raw_fn, Mapping) else {}
    tname = str(fn.get("name") or "")
    raw_args = fn.get("arguments")
    verdict = loop_guard.evaluate_tool_call(tname, raw_args)
    if verdict.action == "HARD_CIRCUIT_BREAKER_TRIPPED":
        return True, {"role": "tool", "tool_call_id": str(call.get("id") or f"call_{step}"), "content": json.dumps({"ok": False, "error": "LOOP_HARD_BREAKER", "message": verdict.reject_content}, ensure_ascii=False)}
    if verdict.action == "SOFT_BOUNCE_REJECT_CONTENT":
        return False, {"role": "tool", "tool_call_id": str(call.get("id") or f"call_{step}"), "content": json.dumps({"ok": False, "status": "DUPLICATE_TOOL_CALL_BOUNCED", "message": verdict.reject_content}, ensure_ascii=False)}
    if on_tool_step is not None:
        on_tool_step(len(completed_tools) + 1, tname, completed_tools)
    tool_out = execute_personal_tool_call(tname, raw_args, runtime_ctx)
    completed_tools.append(tname)
    return False, {"role": "tool", "tool_call_id": str(call.get("id") or f"call_{step}"), "content": json.dumps(tool_out, ensure_ascii=False), "_tool_name": tname, "_tool_out": tool_out}


def _recover_if_think_starved(
    runtime_ctx: Mapping[str, Any], role: str, user_text: str, history: list[dict[str, str]], clues: list[str],
    extra_msgs: list[dict[str, Any]], post_fn: Callable[..., tuple[int, dict[str, Any]]], image_meta: Mapping[str, Any] | None,
    evicted_tools: set[str] | None, enable_search: bool, reply_text: str, reasoning: str, calls: list[dict[str, Any]],
    force_search: bool = False,
) -> tuple[str, str, list[dict[str, Any]]]:
    if not should_retry_empty_think_starvation(reply_text, reasoning, calls):
        return reply_text, reasoning, calls
    _, _, _, retry_body = _post_slot_with_fallback(
        runtime_ctx, role=role, user_text=f"{user_text}\n\n[请直接给出简明最终结论，勿输出空正文]", history=history,
        recalled_clues=clues, extra_messages=fold_older_personal_tool_observations(extra_msgs), post_fn=post_fn,
        tool_choice="none", image_meta=image_meta, evicted_tools=evicted_tools, enable_search=enable_search,
        force_search=force_search,
    )
    r_txt, r_reas, _ = _extract_reply_and_reasoning(retry_body)
    return r_txt, (r_reas or reasoning), []


def _run_model_tool_loop(
    runtime_ctx: Mapping[str, Any],
    *,
    initial_role: str,
    user_text: str,
    history: list[dict[str, str]],
    recalled_clues: list[str],
    post_fn: Callable[..., tuple[int, dict[str, Any]]],
    on_tool_step: Callable[[int, str, list[str]], None] | None = None,
    image_meta: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    extra_msgs, completed_tools = [], []
    evicted_tools, zero_hit_counts, malformed_counts, web_fb = set(), {}, {}, False
    clues = [*recalled_clues, *build_foreground_steward_and_cadence_clues(user_text, runtime_ctx.get("data_root", "."))]
    loop_guard = LoopSafetyCoordinator(hard_threshold=4)
    eff_role, fb_from, reply_text, reasoning, usage, hard_tripped = initial_role, "", "", "", {}, False
    for step in range(MAX_TOOL_STEPS + 1):
        step_choice = "none" if (step >= MAX_TOOL_STEPS or hard_tripped) else None
        step_evicted = evicted_tools if step > 0 else None
        eff_search = should_enable_dashscope_native_search(user_text, web_fallback_needed=web_fb)
        eff_force = bool(step > 0 and web_fb)
        eff_role, step_fb, _, body = _post_slot_with_fallback(
            runtime_ctx, role=eff_role, user_text=user_text, history=history, recalled_clues=clues, extra_messages=fold_older_personal_tool_observations(extra_msgs), post_fn=post_fn, tool_choice=step_choice, image_meta=image_meta, evicted_tools=step_evicted, enable_search=eff_search, force_search=eff_force,
        )
        fb_from, usage = (fb_from or step_fb), (dict(body["usage"]) if isinstance(body.get("usage"), Mapping) else usage)
        reply_text, reasoning, calls = _recover_if_think_starved(runtime_ctx, eff_role, user_text, history, clues, extra_msgs, post_fn, image_meta, step_evicted, eff_search, *_extract_reply_and_reasoning(body), force_search=eff_force)
        if not calls or step >= MAX_TOOL_STEPS or hard_tripped:
            break
        extra_msgs.append({"role": "assistant", "content": "", "tool_calls": calls})
        for call in calls[:2]:
            tripped, raw_tmsg = _execute_one_guarded_tool_call(call, step, runtime_ctx, loop_guard, completed_tools, on_tool_step)
            step_web_fb, enriched_out = evaluate_personal_tool_retry_or_eviction(str(raw_tmsg.pop("_tool_name", "")), raw_tmsg.pop("_tool_out", {}), zero_hit_counts=zero_hit_counts, malformed_counts=malformed_counts, evicted_tools=evicted_tools)
            web_fb = step_web_fb or web_fb
            raw_tmsg["content"] = json.dumps(enriched_out, ensure_ascii=False)
            extra_msgs.append(annotate_tool_msg_with_eviction_state(raw_tmsg, evicted_tools))
            hard_tripped = hard_tripped or tripped
    clean_reply = truncate_repeated_prose_clauses(sanitize_stream_by_phase(reply_text, "FINAL_ANSWER"))
    return {
        "effective_role": eff_role,
        "fallback_from": fb_from,
        "reply_text": clean_reply or reply_text,
        "reasoning_content": reasoning,
        "usage": usage,
        "completed_tools": completed_tools,
    }


def _safe_deliver_final_response(
    runtime_ctx: Mapping[str, Any],
    *,
    message_id: str,
    status_card_id: str,
    reply_text: str,
    effective_role: str,
    route_reason: str,
    used_tools: list[str],
    turn_state: Mapping[str, Any],
    owner_open_id: str,
    chat_id: str,
    reply_fn: Callable[[str, str, str, str], bool],
    card_reply_fn: Callable[[str, str, str, Mapping[str, Any]], str],
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool],
    react_fn: Callable[..., tuple[bool, str]] | None = None,
    delete_fn: Callable[..., bool] | None = None,
) -> tuple[bool, str]:
    _LAST_OUTBOUND_FAILURE.info = None
    try:
        return _deliver_final_response(
            runtime_ctx, message_id=message_id, status_card_id=status_card_id, reply_text=reply_text,
            effective_role=effective_role, route_reason=route_reason, used_tools=used_tools,
            turn_state=turn_state, owner_open_id=owner_open_id, chat_id=chat_id,
            reply_fn=reply_fn, card_reply_fn=card_reply_fn, card_patch_fn=card_patch_fn,
            react_fn=react_fn, delete_fn=delete_fn,
        )
    except _HTTP_IO_ERRORS as exc:
        is_to = _is_timeout_exception(exc)
        _record_outbound_failure(
            stage="deliver_reply", http_status=0, safe_code="TIMEOUT" if is_to else "UNKNOWN",
            safe_log_id="NONE", human_hint="飞书发送连接中断或超时，送达结果未知，已暂停自动重发。", timeout=True,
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
    except _HTTP_IO_ERRORS:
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
    runtime_ctx: Mapping[str, Any], auth: PersonalSoloAuthAdapter, *, chat_type: str, sender_open_id: str,
    message_id: str, raw_content: str, chat_id: str = "", msg_type: str = "text", parent_id: str = "",
    ledger: PersonalSoloLedgerStore | None = None, sticky_cache: PersonalAutoStickyCache | None = None,
    post_fn: Callable[..., tuple[int, dict[str, Any]]] | None = None, reply_fn: Callable[[str, str, str, str], bool] | None = None,
    card_reply_fn: Callable[[str, str, str, Mapping[str, Any]], str] | None = None,
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool] | None = None,
    react_fn: Callable[..., tuple[bool, str]] | None = None, delete_fn: Callable[..., bool] | None = None,
    now_ms: int | None = None,
) -> dict[str, Any]:
    from xcsoa_runtime.personal_solo_hot_reload import maybe_hot_reload_personal_solo_runtime
    maybe_hot_reload_personal_solo_runtime(runtime_ctx.get("data_root"))
    verdict = auth.authorize_event(event_type="im.message.receive_v1", chat_type=chat_type, sender_open_id=sender_open_id)
    if not verdict.get("allowed"):
        return {"ok": False, "reason": verdict.get("reason", "DENIED")}
    effective_chat = str(chat_id or sender_open_id or "p2p_owner")
    with get_chat_turn_serial_lock(effective_chat):
        save_owner_p2p_route_0600(runtime_ctx["data_root"], chat_id=effective_chat, owner_open_id=sender_open_id, now_ms=now_ms)
        att_bytes, att_mime = _fetch_feishu_message_resource_if_configured(runtime_ctx, message_id, raw_content, msg_type)
        image_meta = extract_sanitized_image_from_inbound(raw_content, msg_type, att_bytes, runtime_ctx.get("data_root"))
        user_text = _parse_inbound_content(raw_content, msg_type=msg_type, attachment_bytes=att_bytes, mime_type=att_mime, data_root=runtime_ctx.get("data_root"))
        if not user_text:
            return {"ok": False, "reason": "EMPTY_MESSAGE"}
        user_text, _ = mask_accidental_inbound_secrets(user_text)
        remember_recent_chat_attachment(effective_chat, user_text, image_meta, now_ms=now_ms)
        store = ledger or PersonalSoloLedgerStore(runtime_ctx["data_root"])
        quoted_text = prepend_quoted_parent_context(user_text, store.lookup_message_content(parent_id))
        effective_text, eff_img = bind_recent_attachment_if_followup(effective_chat, quoted_text, image_meta, now_ms=now_ms)
        inserted, epoch_id = store.record_user_message(message_id=message_id, chat_id=effective_chat, sender_id=sender_open_id, content=user_text, msg_type=msg_type, now_ms=now_ms)
        eff_reply = reply_fn or _reply_feishu_text
        if not inserted:
            return _handle_duplicate_inbound_recovery(runtime_ctx, store, message_id=message_id, reply_fn=eff_reply, now_ms=now_ms)
        _notify_personal_basket_on_user_message(runtime_ctx["data_root"], sender_open_id, effective_chat, user_text)
        eff_card_reply, eff_card_patch = card_reply_fn or _reply_feishu_card, card_patch_fn or _patch_feishu_card
        shortcut = _try_dispatch_solo_card_shortcut(runtime_ctx, sender_open_id=sender_open_id, effective_chat=effective_chat, message_id=message_id, user_text=user_text, reply_fn=eff_reply, card_reply_fn=eff_card_reply, card_patch_fn=eff_card_patch)
        if shortcut is not None:
            return shortcut
        return _dispatch_model_and_reply(
            runtime_ctx, store, message_id=message_id, chat_id=effective_chat, epoch_id=epoch_id, user_text=effective_text,
            msg_type=msg_type, sender_open_id=sender_open_id, sticky_cache=sticky_cache, post_fn=post_fn or _http_post_json,
            reply_fn=eff_reply, card_reply_fn=eff_card_reply, card_patch_fn=eff_card_patch, react_fn=react_fn, delete_fn=delete_fn,
            now_ms=now_ms, image_meta=eff_img,
        )


_maybe_recover_unbacked_personal_cancel_card = maybe_recover_unbacked_personal_cancel_card


def _deliver_final_response(
    runtime_ctx: Mapping[str, Any], *, message_id: str, status_card_id: str, reply_text: str, effective_role: str,
    route_reason: str, used_tools: list[str], turn_state: Mapping[str, Any], owner_open_id: str, chat_id: str,
    reply_fn: Callable[[str, str, str, str], bool], card_reply_fn: Callable[[str, str, str, Mapping[str, Any]], str],
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool], react_fn: Callable[..., tuple[bool, str]] | None = None,
    delete_fn: Callable[..., bool] | None = None,
) -> tuple[bool, str]:
    app_id, app_sec = str(runtime_ctx["feishu_app_id"]), str(runtime_ctx["feishu_app_secret"])
    seal_status_card(status_card_id)
    ro = dispatch_reaction_respecting_receipts(
        app_id=app_id, app_sec=app_sec, message_id=message_id, status_card_id=status_card_id, turn_state=turn_state,
        try_reaction_fn=try_deliver_reaction_only, react_fn=react_fn or _react_feishu_message, reply_fn=reply_fn,
        card_patch_fn=card_patch_fn, delete_fn=delete_fn or _delete_feishu_message,
        converge_fn=converge_transitional_status_card, allow_patch_fn=should_allow_feishu_status_card_patch,
    )
    if ro is not None:
        return ro
    reply_text = _maybe_recover_unbacked_personal_cancel_card(reply_text, turn_state, runtime_ctx, owner_open_id)
    use_card = should_deliver_interactive_card(reply_text, model_role=effective_role, used_tools=bool(used_tools))
    terminal_card = select_turtle_terminal_card(
        reply_text, turn_state=turn_state, used_tools=used_tools, use_card=use_card,
        has_status_card=bool(status_card_id), data_root=runtime_ctx.get("data_root", "."),
        owner_open_id=owner_open_id, chat_id=chat_id, explicit_secret=str(runtime_ctx.get("pref_hmac_secret") or ""),
    )
    if status_card_id:
        should_allow_feishu_status_card_patch(status_card_id, stage="done", is_terminal=True)
        return converge_transitional_status_card(
            status_card_id=status_card_id, patch_fn=lambda cid, c: card_patch_fn(app_id, app_sec, cid, c),
            answer_text=reply_text, terminal_card=terminal_card, model_role=effective_role, route_reason=route_reason,
        )
    if terminal_card is not None:
        return bool(card_reply_fn(app_id, app_sec, message_id, terminal_card)), "interactive_reply"
    return reply_fn(app_id, app_sec, message_id, strip_plain_text_markdown(reply_text)), "text"


def _send_or_reply_initial_status_card(
    runtime_ctx: Mapping[str, Any],
    message_id: str,
    chat_id: str,
    init_card: Mapping[str, Any],
    card_reply_fn: Callable[[str, str, str, Mapping[str, Any]], str],
) -> str:
    app_id, app_sec = str(runtime_ctx["feishu_app_id"]), str(runtime_ctx["feishu_app_secret"])
    if message_id.startswith("followup:") and chat_id and card_reply_fn is _reply_feishu_card:
        return str(_send_feishu_proactive_p2p(app_id, app_sec, chat_id, init_card, receive_id_type="chat_id", domain=str(runtime_ctx.get("feishu_domain") or "")) or "")
    return str(card_reply_fn(app_id, app_sec, message_id, init_card) or "")


def _emit_initial_turtle_status_card(
    runtime_ctx: Mapping[str, Any],
    *,
    message_id: str,
    role: str,
    card_reply_fn: Callable[[str, str, str, Mapping[str, Any]], str],
    chat_id: str = "",
) -> str:
    label = {True: "小乌龟正在深度梳理上下文", False: "小乌龟正在理清思路"}[role == "DEEP"]
    init_card = build_personal_status_trace_card(stage="model", step_no=1, current_tool=label, completed_steps=[], model_role=role, fallback_text=label)
    try:
        return _send_or_reply_initial_status_card(runtime_ctx, message_id, chat_id, init_card, card_reply_fn)
    except _HTTP_IO_ERRORS:
        return ""


def _invoke_or_short_circuit_missing_material(runtime_ctx: Mapping[str, Any], store: PersonalSoloLedgerStore, chat_id: str, epoch_id: str, message_id: str, sender_open_id: str, role: str, clean_text: str, missing_att_reply: str | None, post_fn: Callable[..., tuple[int, dict[str, Any]]], on_tool_fn: Callable[[int, str, list[str]], None], image_meta: Mapping[str, Any] | None, turn_state: dict[str, Any], now_ms: int | None) -> dict[str, Any]:
    if missing_att_reply is not None:
        return {"effective_role": role, "fallback_from": "", "reply_text": missing_att_reply, "reasoning_content": "", "usage": {}, "completed_tools": []}
    history = store.load_recent_epoch_history(chat_id, epoch_id, exclude_message_id=message_id)
    clues = store.recall_hybrid_memory(clean_text, embedding_url=str(runtime_ctx.get("embedding_url") or ""), current_epoch_id=epoch_id)
    overflow_clue = store.load_epoch_overflow_verbatim_clue(chat_id, epoch_id, exclude_message_id=message_id)
    eff_clues = [*clues, overflow_clue] if overflow_clue else clues
    turn_ctx = {**runtime_ctx, "chat_id": chat_id, "message_id": message_id, "owner_open_id": sender_open_id, "ledger": store, "turn_state": turn_state, "now_ms": now_ms}
    return _run_model_tool_loop(turn_ctx, initial_role=role, user_text=clean_text, history=history, recalled_clues=eff_clues, post_fn=post_fn, on_tool_step=on_tool_fn, image_meta=image_meta)


def _emit_precard_unless_deferred(
    runtime_ctx: Mapping[str, Any], *, message_id: str, chat_id: str, role: str,
    clean_text: str, has_att: bool, missing_att_reply: str | None,
    card_reply_fn: Callable[[str, str, str, Mapping[str, Any]], str],
) -> str:
    if missing_att_reply is not None or should_defer_initial_status_card(clean_text, role=role, has_attachment=has_att, greeting_set=_GREETING_ONLY_SET):
        return ""
    return _emit_initial_turtle_status_card(runtime_ctx, message_id=message_id, role=role, card_reply_fn=card_reply_fn, chat_id=chat_id)


def _dispatch_model_and_reply(
    runtime_ctx: Mapping[str, Any], store: PersonalSoloLedgerStore, *, message_id: str, chat_id: str, epoch_id: str,
    user_text: str, msg_type: str = "text", sender_open_id: str = "ou_owner_01", override_role: str = "",
    sticky_cache: PersonalAutoStickyCache | None = None, post_fn: Callable[..., tuple[int, dict[str, Any]]],
    reply_fn: Callable[[str, str, str, str], bool], card_reply_fn: Callable[[str, str, str, Mapping[str, Any]], str],
    card_patch_fn: Callable[[str, str, str, Mapping[str, Any]], bool], react_fn: Callable[..., tuple[bool, str]] | None = None,
    delete_fn: Callable[..., bool] | None = None, now_ms: int | None = None, image_meta: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    has_att = bool(image_meta) or ("[文件附件已解析:" in user_text)
    route_dec = auto_select_personal_slot_role(user_text, msg_type=msg_type, has_attachment=has_att, sticky_cache=sticky_cache, topic_key=f"{chat_id}:{epoch_id}")
    role = "DEEP" if str(override_role or "").upper() == "DEEP" else route_dec["role"]
    clean_text = route_dec["clean_text"]
    missing_att_reply = build_missing_attachment_clarification(clean_text, image_meta)
    card_holder = {"id": _emit_precard_unless_deferred(runtime_ctx, message_id=message_id, chat_id=chat_id, role=role, clean_text=clean_text, has_att=has_att, missing_att_reply=missing_att_reply, card_reply_fn=card_reply_fn)}

    def _on_tool(step_no: int, tool_name: str, done_list: list[str]) -> None:
        ensure_or_patch_tool_status_card(
            card_holder, step_no=step_no, tool_name=tool_name, done_list=done_list, role=role,
            is_sealed_fn=is_status_card_sealed, allow_patch_fn=should_allow_feishu_status_card_patch,
            build_card_fn=build_personal_status_trace_card,
            emit_initial_fn=lambda c: _send_or_reply_initial_status_card(runtime_ctx, message_id, chat_id, c, card_reply_fn),
            patch_card_fn=lambda cid, c: card_patch_fn(str(runtime_ctx["feishu_app_id"]), str(runtime_ctx["feishu_app_secret"]), cid, c),
        )

    turn_state: dict[str, Any] = {}
    t0 = time.monotonic()
    try:
        out = _invoke_or_short_circuit_missing_material(runtime_ctx, store, chat_id, epoch_id, message_id, sender_open_id, role, clean_text, missing_att_reply, post_fn, _on_tool, image_meta, turn_state, now_ms)
    except (_HTTP_IO_ERRORS + (KeyError, TypeError, sqlite3.Error)) as exc:
        store.write_fault_receipt(message_id, "MODEL_INVOKE", str(exc))
        turn_state["fault_card"] = build_turtle_fault_retry_card(data_root=runtime_ctx["data_root"], source_message_id=message_id, chat_id=chat_id, owner_open_id=sender_open_id, explicit_secret=str(runtime_ctx.get("pref_hmac_secret") or ""))
        out = {"effective_role": role, "fallback_from": "", "reply_text": "连接推理服务时响应超时，点按钮小乌龟马上重跑一次。", "reasoning_content": "", "usage": {}, "completed_tools": []}
    status_card_id = card_holder["id"]
    latency_ms = int((time.monotonic() - t0) * 1000)
    eff_role = out["effective_role"]
    slot_meta = runtime_ctx["dual_slots"][eff_role]
    rec = store.record_assistant_reply(
        message_id=message_id, chat_id=chat_id, epoch_id=epoch_id, model_slot=eff_role, model_name=str(slot_meta.get("model") or ""),
        user_text=clean_text, reply_text=out["reply_text"], latency_ms=latency_ms, usage=out["usage"],
        route_reason=route_dec["route_reason"], fallback_from=out["fallback_from"], reasoning_content=out["reasoning_content"],
    )
    store.record_delivery_receipt(message_id=message_id, output_id=rec["output_id"], status=DELIVERY_STATUS_PENDING, stage="pre_send", attempt=1, now_ms=now_ms)
    sent, delivery_mode = _safe_deliver_final_response(
        runtime_ctx, message_id=message_id, status_card_id=status_card_id, reply_text=out["reply_text"],
        effective_role=eff_role, route_reason=route_dec["route_reason"], used_tools=list(out["completed_tools"]),
        turn_state=turn_state, owner_open_id=sender_open_id, chat_id=chat_id,
        reply_fn=reply_fn, card_reply_fn=card_reply_fn, card_patch_fn=card_patch_fn, react_fn=react_fn, delete_fn=delete_fn,
    )
    outcome = _finalize_delivery_outcome(runtime_ctx, store, message_id=message_id, output_id=rec["output_id"], sent=sent, delivery_mode=delivery_mode, attempt=1, now_ms=now_ms)
    return {
        "ok": sent, "role": eff_role, "route_reason": route_dec["route_reason"], "fallback_from": out["fallback_from"],
        "delivery_mode": delivery_mode, "delivery_status": outcome["delivery_status"], "outbound_error": outcome["outbound_error"],
        "epoch_id": epoch_id, "reply_chars": len(out["reply_text"]), "output_id": rec["output_id"], "status_card_id": status_card_id,
    }


def _parse_sdk_recall_time_ms(raw_rt: Any) -> int | None:
    s = str(raw_rt or "").strip()
    return int(s) if s.isdigit() else None


def _handle_recalled_message(
    runtime_ctx: Mapping[str, Any], auth: PersonalSoloAuthAdapter, *, chat_id: str, recalled_message_id: str,
    recall_time_ms: int | None = None, ledger: PersonalSoloLedgerStore | None = None,
    react_fn: Callable[[str, str, str, str], tuple[bool, str]] | None = None,
    send_p2p_text_fn: Callable[[str, str, str, str], bool] | None = None,
) -> dict[str, Any]:
    store = ledger or PersonalSoloLedgerStore(runtime_ctx["data_root"])
    dom = str(runtime_ctx.get("feishu_domain") or "")
    bound = str(load_owner_p2p_route(runtime_ctx["data_root"]).get("chat_id") or "")
    eff_send = send_p2p_text_fn or (lambda aid, sec, cid, txt: bool(_send_feishu_proactive_p2p(aid, sec, cid, txt, receive_id_type="chat_id", domain=dom)))
    return process_personal_recalled_event(
        runtime_ctx, auth, store, chat_id=chat_id, recalled_message_id=recalled_message_id,
        recall_time_ms=recall_time_ms, evict_attachment_fn=evict_recent_chat_attachment,
        react_fn=react_fn or _react_feishu_message, send_p2p_text_fn=eff_send, bound_chat_id=bound,
    )


def _build_lark_event_handler(runtime_ctx: Mapping[str, Any], auth: PersonalSoloAuthAdapter, executor: ThreadPoolExecutor, ledger: PersonalSoloLedgerStore) -> Any:
    import lark_oapi as lark

    sticky_cache = PersonalAutoStickyCache()

    def _on_message(data: Any) -> None:
        ev = getattr(data, "event", None)
        msg, sender = getattr(ev, "message", None), getattr(ev, "sender", None)
        sid = getattr(getattr(sender, "sender_id", None), "open_id", "") or ""
        executor.submit(
            _handle_p2p_message, runtime_ctx, auth,
            chat_type=str(getattr(msg, "chat_type", "") or ""), sender_open_id=sid,
            message_id=str(getattr(msg, "message_id", "") or ""), raw_content=str(getattr(msg, "content", "") or ""),
            chat_id=str(getattr(msg, "chat_id", "") or ""), msg_type=str(getattr(msg, "message_type", "") or "text"),
            parent_id=str(getattr(msg, "parent_id", "") or ""), ledger=ledger, sticky_cache=sticky_cache,
        )

    def _on_recalled(data: Any) -> None:
        ev = getattr(data, "event", None)
        executor.submit(
            _handle_recalled_message, runtime_ctx, auth,
            chat_id=str(getattr(ev, "chat_id", "") or ""),
            recalled_message_id=str(getattr(ev, "message_id", "") or ""),
            recall_time_ms=_parse_sdk_recall_time_ms(getattr(ev, "recall_time", None)),
            ledger=ledger,
        )

    def _on_card(ev: Any) -> Any:
        return handle_sdk_card_action_event(runtime_ctx, ev, ledger=ledger, executor=executor)

    builder = lark.EventDispatcherHandler.builder("", "").register_p2_im_message_receive_v1(_on_message)
    builder = getattr(builder, "register_p2_im_message_recalled_v1", lambda _fn: builder)(_on_recalled)
    if hasattr(builder, "register_p2_card_action_trigger"):
        builder = builder.register_p2_card_action_trigger(_on_card)
    return builder.build()


def _write_startup_stopped_status(ctx: Mapping[str, Any], *, last_error: str, outbound_token_ok: bool | None = None, outbound_error_code: str = "", last_outbound_error: Mapping[str, Any] | None = None) -> None:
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


def run_personal_solo_daemon(*, check_only: bool = False) -> int:
    """Start the Personal Solo Feishu WS daemon with OS Keychain secrets and direct TLS."""
    apply_direct_feishu_no_proxy(strip_proxy=True)
    trust = inject_system_truststore()
    ctx = load_daemon_runtime_context()
    ctx["truststore"] = trust
    probe = probe_feishu_ws_endpoint(ctx["feishu_app_id"], ctx["feishu_app_secret"], domain=str(ctx.get("feishu_domain") or ""))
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
    from xcsoa_runtime.personal_solo_hot_reload import maybe_hot_reload_personal_solo_runtime, prime_personal_solo_hot_reload_baseline
    prime_personal_solo_hot_reload_baseline(dirs["data"])
    signal.signal(signal.SIGTERM, lambda *_: stop_ev.set())
    signal.signal(signal.SIGINT, lambda *_: stop_ev.set())
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, lambda *_: maybe_hot_reload_personal_solo_runtime(dirs["data"], force=True))
    gen_id = f"gen-{os.getpid()}-{_now_ms()}"
    base_meta = {
        "generation_id": gen_id,
        "hot_reload_capable": True,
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
                domain=str(ctx.get("feishu_open_base") or resolve_feishu_open_base(ctx.get("config"))),
            )

            def _run_ws() -> None:
                try:
                    client.start()
                except (OSError, ValueError, RuntimeError, TimeoutError) as exc:
                    ws_err.append(str(exc)[:200])

            ws_thread = threading.Thread(target=_run_ws, daemon=True)
            ws_thread.start()
            _monitor_ws_with_heartbeat(ws_thread, stop_ev, status_file, base_meta, ws_err, runtime_ctx=ctx, ledger=ledger)
        finally:
            executor.shutdown(wait=False)
            with ledger._connect(ledger.ledger_path) as c1:
                ledger._maybe_passive_wal_checkpoint(c1, force=True)
            with ledger._connect(ledger.output_path) as c2:
                ledger._maybe_passive_wal_checkpoint(c2, force=True)
            final_err = ws_err[0] if ws_err else ""
            _write_status_file(status_file, "STOPPED", _merge_preserved_outbound_fields(status_file, {**base_meta, "last_error": final_err}))
    return 1 if ws_err else 0


def _notify_personal_basket_on_user_message(data_root: str | Path, sender_open_id: str, chat_id: str, user_text: str) -> None:
    r1_dir = Path(str(data_root)).expanduser() / "R1"
    basket = ProactiveCoalescingBasket(r1_dir / BASKET_STATE_FILENAME)
    basket.record_user_reply()
    completed_sig = ProactiveTriggerMux().detect_chat_completion_signal(user_text)
    if completed_sig:
        basket.enqueue_coalescable_clue(
            clue_id=f"done:{sender_open_id}:{_now_ms()}",
            source_kind="STEWARD_CARE",
            summary_text=f"刚完成打卡或任务：{completed_sig[:100]}",
        )


def _should_flush_impulse_state_to_disk(state_path: Path, *, now_mono: float, force_flush: bool) -> bool:
    if force_flush or not state_path.is_file():
        return True
    key = str(state_path)
    with _IMPULSE_DISK_FLUSH_LOCK:
        last = _IMPULSE_DISK_FLUSH_MONO.get(key, 0.0)
    return (now_mono - last) >= IMPULSE_DISK_FLUSH_INTERVAL_S


def _mark_impulse_disk_flushed(state_path: Path, now_mono: float) -> None:
    with _IMPULSE_DISK_FLUSH_LOCK:
        _IMPULSE_DISK_FLUSH_MONO[str(state_path)] = now_mono


def _resolve_active_owner_and_sender(runtime_ctx: Mapping[str, Any], store: PersonalSoloLedgerStore, send_fn: Callable[[dict[str, Any]], bool] | None) -> tuple[str, str, Callable[[dict[str, Any]], bool] | None]:
    sess = store.latest_active_owner_session()
    owner_id = str(sess.get("owner_open_id") or runtime_ctx.get("owner_open_id") or "ou_owner_01")
    chat_id = str(sess.get("chat_id") or runtime_ctx.get("owner_chat_id") or "")
    if callable(send_fn):
        return owner_id, chat_id, send_fn
    app_id = str(runtime_ctx.get("feishu_app_id") or "").strip()
    app_sec = str(runtime_ctx.get("feishu_app_secret") or "").strip()
    if app_id and app_sec and chat_id:
        return owner_id, chat_id, lambda card: bool(_send_feishu_proactive_p2p(app_id, app_sec, chat_id, card, receive_id_type="chat_id"))
    return owner_id, chat_id, None


def _build_personal_impulse_lifecycle_hooks(store: PersonalSoloLedgerStore, *, owner_id: str, chat_id: str, now_wall_ms: int | None) -> dict[str, Callable[..., bool]]:
    def _record_turn(_wid: str, _ik: str = "") -> bool:
        if not chat_id:
            return True
        store.record_proactive_steward_turn(
            chat_id=chat_id, actor_id=owner_id, source_kind="PLAYFUL_CHILD_IMPULSE",
            message_text="主动关怀已送达并登记本地账本", now_ms=now_wall_ms,
        )
        return True

    return {"register_work_fn": _record_turn, "append_l1_raw_fn": _record_turn, "bind_observation_fn": _record_turn}


def tick_personal_idle_impulse(runtime_ctx: Mapping[str, Any], *, now_wall_ms: int | None = None, speak_roll: float | None = None, send_fn: Callable[[dict[str, Any]], bool] | None = None, force_disk_flush: bool = False) -> tuple[Any, dict[str, Any] | None]:
    """Run one Personal-Solo idle steward/impulse tick with >=300s disk flush throttle (<=288 writes/day)."""
    from xcsoa_runtime.l3.impulse_engine import ImpulseDecision, run_idle_impulse_heartbeat_tick

    root = Path(str(runtime_ctx["data_root"])).expanduser()
    r1_dir = root / "R1"
    r1_dir.mkdir(parents=True, exist_ok=True)
    state_path = r1_dir / "impulse_state_v1.json"
    now_mono = time.monotonic()
    if not _should_flush_impulse_state_to_disk(state_path, now_mono=now_mono, force_flush=force_disk_flush):
        return ImpulseDecision(False, "DISK_FLUSH_THROTTLED_300S", None, 0.0, {}, None, 0, 0), None
    store = PersonalSoloLedgerStore(root)
    owner_id, chat_id, eff_sender = _resolve_active_owner_and_sender(runtime_ctx, store, send_fn)
    sig = L4WeeklyChildSignalBridge(habit_cadence_path=root / "R3" / "Workspace" / "habit_cadence.json").build_impulse_signal()
    hooks = _build_personal_impulse_lifecycle_hooks(store, owner_id=owner_id, chat_id=chat_id, now_wall_ms=now_wall_ms)
    dec, card = run_personal_steward_idle_impulse_tick(root, r1_dir, owner_id=owner_id, now_wall_ms=now_wall_ms, drive_boost=float(sig["drive_boost"]), speak_roll=speak_roll, send_fn=eff_sender, lifecycle_hooks=hooks, curiosity_item=runtime_ctx.get("curiosity_item"))
    _mark_impulse_disk_flushed(state_path, now_mono)
    return dec, card


def dispatch_due_personal_reminders(runtime_ctx: Mapping[str, Any], *, now_ms: int | None = None, send_card_fn: Callable[[str, str, dict[str, Any]], bool] | None = None) -> list[dict[str, Any]]:
    """5s heartbeat due-reminder dispatcher backed by ProactiveOutboxSagaFSM."""
    app_id, app_sec = str(runtime_ctx.get("feishu_app_id") or ""), str(runtime_ctx.get("feishu_app_secret") or "")
    dom = str(runtime_ctx.get("feishu_domain") or "")
    eff_send = send_card_fn or (lambda rid, rtype, card: bool(_send_feishu_proactive_p2p(app_id, app_sec, rid, card, receive_id_type=rtype, domain=dom)))
    return dispatch_due_personal_reminders_saga(
        runtime_ctx, now_ms=now_ms, send_card_fn=eff_send, load_todos_fn=_load_merged_personal_todos,
        write_todos_fn=_write_personal_todos_atomic_0600, route_loader=load_owner_p2p_route,
    )


def _run_5s_heartbeat_proactive_tasks(runtime_ctx: Mapping[str, Any], ledger: PersonalSoloLedgerStore | None) -> None:
    try:
        dispatch_due_personal_reminders(runtime_ctx)
        scan_and_dispatch_due_personal_reminders(runtime_ctx)
        if ledger is not None:
            app_id, app_sec, dom = str(runtime_ctx.get("feishu_app_id") or ""), str(runtime_ctx.get("feishu_app_secret") or ""), str(runtime_ctx.get("feishu_domain") or "")
            tz = resolve_personal_timezone(runtime_ctx.get("config"))
            sender = lambda rid, rtype, payload: bool(_send_feishu_proactive_p2p(app_id, app_sec, rid, payload, receive_id_type=rtype, domain=dom))
            maybe_run_scheduled_personal_overnight_dream(runtime_ctx, ledger, tz=tz)
            maybe_dispatch_morning_continuity_card(runtime_ctx, ledger, tz=tz, send_card_fn=sender, route_loader=load_owner_p2p_route)
            maybe_dispatch_personal_morning_greeting(runtime_ctx, ledger, tz=tz, send_text_or_card_fn=sender, route_loader=load_owner_p2p_route)
    except (_HTTP_IO_ERRORS + (KeyError, TypeError, sqlite3.Error)) as exc:
        if ledger is not None:
            ledger.write_fault_receipt("heartbeat_5s", "HEARTBEAT_PROACTIVE_DEGRADED", str(exc))


def _safe_heartbeat_tick(status_file: Path, base_meta: Mapping[str, Any], runtime_ctx: Mapping[str, Any] | None, ledger: PersonalSoloLedgerStore | None) -> None:
    from xcsoa_runtime.personal_solo_hot_reload import maybe_hot_reload_personal_solo_runtime
    maybe_hot_reload_personal_solo_runtime((runtime_ctx or {}).get("data_root"))
    try:
        merged = _merge_preserved_outbound_fields(status_file, base_meta)
        _write_status_file(status_file, resolve_daemon_heartbeat_state(merged), merged)
    except OSError:
        pass
    if runtime_ctx is not None:
        _run_5s_heartbeat_proactive_tasks(runtime_ctx, ledger)


def _safe_impulse_tick(runtime_ctx: Mapping[str, Any], ledger: PersonalSoloLedgerStore | None) -> None:
    try:
        tick_personal_idle_impulse(runtime_ctx)
    except (_HTTP_IO_ERRORS + (KeyError, TypeError, sqlite3.Error)) as exc:
        if ledger is not None:
            ledger.write_fault_receipt("impulse_60s", "IMPULSE_TICK_DEGRADED", str(exc))


def _monitor_ws_with_heartbeat(
    ws_thread: threading.Thread, stop_ev: threading.Event, status_file: Path, base_meta: Mapping[str, Any],
    ws_err: list[str], *, runtime_ctx: Mapping[str, Any] | None = None, ledger: PersonalSoloLedgerStore | None = None,
) -> None:
    settle_deadline = time.monotonic() + 0.6
    while time.monotonic() < settle_deadline and not stop_ev.is_set() and ws_thread.is_alive():
        time.sleep(0.1)
    if stop_ev.is_set() or not ws_thread.is_alive() or ws_err:
        return
    init_merged = _merge_preserved_outbound_fields(status_file, base_meta)
    _write_status_file(status_file, resolve_daemon_heartbeat_state(init_merged), init_merged)
    last_hb = time.monotonic()
    last_proactive = last_hb
    while not stop_ev.is_set() and ws_thread.is_alive():
        time.sleep(0.5)
        now_m = time.monotonic()
        if now_m - last_hb >= HEARTBEAT_INTERVAL_S:
            _safe_heartbeat_tick(status_file, base_meta, runtime_ctx, ledger)
            last_hb = now_m
        if runtime_ctx is not None and (now_m - last_proactive) >= PROACTIVE_CHECK_INTERVAL_S:
            _safe_impulse_tick(runtime_ctx, ledger)
            last_proactive = now_m


def main() -> int:
    parser = argparse.ArgumentParser(description="Xuanwu AI Personal Solo Feishu WS Daemon")
    parser.add_argument("--check-handshake", action="store_true", help="Verify Feishu WS endpoint and exit")
    args = parser.parse_args()
    return run_personal_solo_daemon(check_only=bool(args.check_handshake))


if __name__ == "__main__":
    sys.exit(main())
