"""Xuanwu AI Personal Solo v1.0.6.4 — Beta Testers Residual Closure & Feishu Calendar Clear Helpers.

Covers WP-SOLO-01..06 (Apache-2.0 cleanroom, pure Python 3 standard library):
- WP-SOLO-01: Env config fallbacks (`XUANWU_FEISHU_APP_ID` + model vars), inbound plaintext secret
  redaction before SQLite/cloud inference, local CLI OCR fallback for text-only models, and HTTP 403
  `im:resource` attribution.
- WP-SOLO-02: Structured receipt preservation (`memory_receipt` / `reminder_card` / `choice_card` /
  `fault_card`) when `personal_feishu_react(REACT_ONLY)` is co-emitted.
- WP-SOLO-03: `im.message.recalled_v1` <=3s silent / >3s `EYES` + light reply once per epoch and
  zero-DDL context revocation across history, attachments, quotes, and 02:00 overnight dreaming.
- WP-SOLO-04: Adaptive lazy status card (`WIN-CARD-07` vs `#91` greeting zero flash) and empty-shell
  `post` organize sentinel (`WIN-FS-08`).
- WP-SOLO-05: Keychain write-readback verification, config generation fingerprint gate, and honest
  `DEGRADED_OUTBOUND_BLOCKED` daemon heartbeat state (`WIN-SETUP-05`, `WIN-WS-03`, `S01..S03`).
- WP-SOLO-06: Personal `OPEN / ARMED / PENDING_CONFIRM` reminder & multi-calendar Feishu cloud orphan
  direct clear card without `L3Kernel` double-stamping, plus post-DELETE honest cloud receipt.

Strict R03 invariants:
- ZERO `elif`, every function AST `(If + IfExp + Match) <= 4`, ZERO SQL DDL, ZERO bare `except`.
- ZERO Emoji/Dingbats, ZERO U+60A8, ZERO enterprise governance imports or markers.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from types import MappingProxyType
from typing import Any, Callable, Mapping

_ENV_CFG_OVERRIDES: Mapping[str, str] = MappingProxyType({
    "feishu_app_id": "XUANWU_FEISHU_APP_ID",
    "model_base_url": "XUANWU_MODEL_BASE_URL",
    "model_name": "XUANWU_MODEL_NAME",
    "fast_model_name": "XUANWU_FAST_MODEL",
    "deep_model_name": "XUANWU_DEEP_MODEL",
})

_ACCIDENTAL_SECRET_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{20,}|xuanwu_pat_[A-Za-z0-9_-]{16,})\b"
)
_FEISHU_IMG_FETCH_HINTS: Mapping[int, str] = MappingProxyType({
    403: "飞书应用尚未开通「获取消息中的资源文件（im:resource）」权限并发布版本，暂时拉取不到原图字节。",
    401: "飞书应用访问凭证刷新未通过，暂时拉取不到图片资源。",
    0: "连接飞书媒体资源网关超时，暂时未能拉回原图字节。",
})

_STRUCTURED_RECEIPT_TURN_KEYS: tuple[str, ...] = (
    "memory_receipt",
    "reminder_card",
    "choice_card",
    "fault_card",
)

RECALL_TYPO_SILENT_WINDOW_MS = 3_000
RECALL_LIGHT_REPLY_TEXT = "撤回啦，我当没看见。"
RECALL_STATUS_MARKER = "RECALLED_BY_USER"
RECALLED_QUOTE_PLACEHOLDER = "[被引用的原消息已被撤回]"
_ACKED_RECALL_EPOCHS: set[str] = set()
_MAX_TRACKED_RECALL_EPOCHS = 512

_LIGHT_NO_PRECARD_MAX_CHARS = 10
UNREADABLE_EMPTY_POST_SENTINEL = "[富文本正文未提取到待整理内容]"
_POST_ORGANIZE_STRIP_RE = re.compile(
    r"(?:请|帮我|麻烦|帮忙)?(?:整理|总结|概括|提炼|梳理)(?:一下|下)?(?:这段|上面|上述|这份|此)?(?:内容|文字|材料|富文本|文章|记录)?[：:，,。！!\s]*"
)

SELFCHECK_HUMAN_HINTS: Mapping[str, str] = MappingProxyType({
    "KEYCHAIN_WRITE_FAILED": "系统凭据库（钥匙串 / Windows 凭据管理器）拒绝写入新密钥，请检查系统凭据权限或以当前登录用户重试。",
    "CONFIG_GENERATION_MISMATCH": "磁盘上的配置文件与刚才提交的表单版本不一致（新配置尚未落盘成功），已阻止使用旧残留配置继续自检。",
    "FEISHU_CREDENTIALS_MISSING": "尚未读取到有效的飞书 App ID 或 App Secret，请先点击保存配置后再运行自检。",
    "MODEL_HTTP_401_403": "模型接口返回鉴权或模型名拒绝（401/403），请核对 API Key 是否有效以及所填模型名称是否在当前套餐授权列表中。",
})

ACTIVE_PERSONAL_REMINDER_STATES: frozenset[str] = frozenset({"OPEN", "ARMED", "PENDING_CONFIRM"})
_UNBACKED_CANCEL_LIE_RE = re.compile(
    r"(?:这就|现在|马上|立刻|已经|已)?(?:帮|替|为)?(?:你)?(?:把)?[^。！？!\n]{0,20}(?:提醒|日程)[^。！？!\n]{0,12}(?:全部)?(?:关掉|关闭|清除|删掉|删除|取消)|(?:两件事|这几件事)(?:一起|一并)办"
)


def merge_env_config_fallbacks(cfg: Mapping[str, Any] | None, env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Backfill missing onboarding_config fields from environment variables for container/Linux deployments."""
    eff_env = os.environ if env is None else env
    merged = dict(cfg or {})
    for cfg_key, env_key in _ENV_CFG_OVERRIDES.items():
        cur_val = str(merged.get(cfg_key) or "").strip()
        env_val = str(eff_env.get(env_key) or "").strip()
        merged[cfg_key] = cur_val or env_val
    return merged


def mask_accidental_inbound_secrets(raw_text: str) -> tuple[str, bool]:
    """Redact accidental plaintext API keys before L1 ledger write and cloud model inference."""
    txt = str(raw_text or "")
    if not _ACCIDENTAL_SECRET_RE.search(txt):
        return txt, False
    redacted = _ACCIDENTAL_SECRET_RE.sub("[已自动遮蔽敏感密钥]", txt)
    notice = "\n[系统安全提示：检测到消息中包含疑似明文密钥，已在写入本地账本和发送给模型前自动遮蔽；请改在玄武配置向导或系统环境变量中安全录入。]"
    return f"{redacted}{notice}", True


def _write_temp_ocr_png(clean_image_bytes: bytes) -> Path:
    fd, tmp_str = tempfile.mkstemp(prefix=".xw_ocr_", suffix=".png")
    chmod_fn = getattr(os, "fchmod", None)
    if callable(chmod_fn):
        chmod_fn(fd, 0o600)
    try:
        os.write(fd, clean_image_bytes)
    finally:
        os.close(fd)
    return Path(tmp_str)


def _run_tesseract_cli_ocr(clean_image_bytes: bytes, timeout_s: float = 4.5) -> str:
    tess_bin = shutil.which("tesseract")
    if not tess_bin or not clean_image_bytes:
        return ""
    tmp_path = _write_temp_ocr_png(clean_image_bytes)
    try:
        proc = subprocess.run(
            [tess_bin, str(tmp_path), "stdout", "-l", "chi_sim+eng", "--psm", "6"],
            capture_output=True,
            text=True,
            timeout=max(1.0, float(timeout_s)),
            check=False,
        )
        return str(proc.stdout or "").strip()[:2400] if proc.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError, ValueError):
        return ""
    finally:
        tmp_path.unlink(missing_ok=True)


def build_text_only_model_image_prompt(
    *,
    tail_text: str,
    image_meta: Mapping[str, Any],
    model_name: str,
    ocr_runner: Callable[[bytes], str] | None = None,
) -> str:
    raw_b = image_meta.get("clean_bytes")
    runner = ocr_runner or _run_tesseract_cli_ocr
    ocr_txt = runner(bytes(raw_b)) if isinstance(raw_b, (bytes, bytearray)) else ""
    spec = f"{image_meta.get('fmt', 'IMG')} {image_meta.get('width', 0)}x{image_meta.get('height', 0)}"
    eff_model = model_name or "unknown"
    if ocr_txt:
        return (
            f"{tail_text}\n\n"
            f"[用户发来图片（{spec}）。当前模型 {eff_model} 为纯文本接口，已通过本地文字识别提取出图中文本如下，请直接据此解答：]\n"
            f"{ocr_txt}"
        )
    return (
        f"{tail_text}\n\n"
        f"[系统说明：用户发来了一张图片（{spec}），图片已成功接收；但当前配置的模型 {eff_model} 为纯文本接口模型（不支持直接看图），"
        "且当前运行环境未安装本地图片文字识别组件。请用温和口语如实告诉用户：图片收到了，但当前所接的模型只能读文字看不见画面；"
        "建议在配置里切换到支持视觉的模型，或把截图里的报错文字复制发过来。严禁编造图中内容。]"
    )


def describe_image_fetch_failure(http_status: int, fetch_enabled: bool) -> str:
    if not fetch_enabled:
        return "[收到图片消息，但当前运行环境未配置飞书 App ID 或 App Secret（如环境变量 XUANWU_FEISHU_APP_ID），无法拉取原图。请补齐凭证后重发。]"
    reason = _FEISHU_IMG_FETCH_HINTS.get(int(http_status), f"飞书图片资源接口返回异常状态（HTTP {int(http_status)}），未能拉取原图。")
    return f"[收到图片消息，但{reason}请用大白话如实提示用户检查飞书后台 im:resource 权限或重发文字说明，严禁假装看懂了图片。]"


def has_structured_turn_receipt(turn_state: Mapping[str, Any]) -> bool:
    return any(bool(turn_state.get(k)) for k in _STRUCTURED_RECEIPT_TURN_KEYS)


def dispatch_reaction_respecting_receipts(
    *,
    app_id: str,
    app_sec: str,
    message_id: str,
    status_card_id: str,
    turn_state: Mapping[str, Any],
    try_reaction_fn: Callable[..., tuple[bool, str] | None],
    react_fn: Callable[..., tuple[bool, str]],
    **passthrough_kwargs: Any,
) -> tuple[bool, str] | None:
    reaction = turn_state.get("reaction")
    if not isinstance(reaction, Mapping):
        return None
    if has_structured_turn_receipt(turn_state):
        react_fn(app_id, app_sec, message_id, str(reaction.get("emoji_type") or "OK"))
        return None
    return try_reaction_fn(
        app_id,
        app_sec,
        message_id=message_id,
        status_card_id=status_card_id,
        reaction=reaction,
        react_fn=react_fn,
        **passthrough_kwargs,
    )


def reset_tracked_recall_epochs() -> None:
    _ACKED_RECALL_EPOCHS.clear()


def _mark_recall_epoch_acked(epoch_id: str) -> bool:
    """Return True if this epoch had NOT been acked yet, and atomically mark it acked."""
    key = str(epoch_id or "").strip() or "default_epoch"
    if key in _ACKED_RECALL_EPOCHS:
        return False
    if len(_ACKED_RECALL_EPOCHS) >= _MAX_TRACKED_RECALL_EPOCHS:
        _ACKED_RECALL_EPOCHS.clear()
    _ACKED_RECALL_EPOCHS.add(key)
    return True


def handle_feishu_message_recalled_event(
    *,
    app_id: str,
    app_sec: str,
    chat_id: str,
    recalled_message_id: str,
    recall_time_ms: int,
    msg_created_at_ms: int | None,
    epoch_id: str,
    revoke_context_fn: Callable[[str, str, int], None],
    react_fn: Callable[[str, str, str, str], tuple[bool, str]],
    send_p2p_text_fn: Callable[[str, str, str, str], bool],
) -> dict[str, Any]:
    mid = str(recalled_message_id or "").strip()
    cid = str(chat_id or "").strip()
    if not mid or not cid:
        return {"ok": False, "action": "IGNORED_EMPTY_ID"}
    revoke_context_fn(cid, mid, int(recall_time_ms))
    elapsed_ms = (int(recall_time_ms) - int(msg_created_at_ms)) if msg_created_at_ms is not None else 0
    if msg_created_at_ms is None or elapsed_ms <= RECALL_TYPO_SILENT_WINDOW_MS:
        return {"ok": True, "action": "SILENT_WITHIN_3S", "elapsed_ms": elapsed_ms, "revoked": True}
    if not _mark_recall_epoch_acked(epoch_id):
        return {"ok": True, "action": "SILENT_EPOCH_ALREADY_ACKED", "elapsed_ms": elapsed_ms, "revoked": True}
    react_fn(app_id, app_sec, mid, "EYES")
    sent = bool(send_p2p_text_fn(app_id, app_sec, cid, RECALL_LIGHT_REPLY_TEXT))
    return {"ok": True, "action": "ACKED_OVER_3S", "elapsed_ms": elapsed_ms, "sent": sent, "revoked": True}


def compute_blocked_ledger_message_ids(latest_receipts: Mapping[str, Mapping[str, Any]]) -> frozenset[str]:
    blocked: set[str] = set()
    for mid, rec in latest_receipts.items():
        st = str(rec.get("status") or "")
        if st == RECALL_STATUS_MARKER:
            blocked.add(mid)
            blocked.add(f"reply:{mid}")
        if st != "DELIVERED":
            blocked.add(f"reply:{mid}")
    return frozenset(blocked)


def process_personal_recalled_event(
    runtime_ctx: Mapping[str, Any],
    auth: Any,
    store: Any,
    *,
    chat_id: str,
    recalled_message_id: str,
    recall_time_ms: int | None = None,
    evict_attachment_fn: Callable[[str], None] | None = None,
    react_fn: Callable[[str, str, str, str], tuple[bool, str]] | None = None,
    send_p2p_text_fn: Callable[[str, str, str, str], bool] | None = None,
    bound_chat_id: str = "",
) -> dict[str, Any]:
    sess = store.latest_active_owner_session()
    eff_bound = str(bound_chat_id or sess.get("chat_id") or "").strip()
    verdict = auth.authorize_event(
        event_type="im.message.recalled_v1",
        chat_type="p2p",
        sender_open_id="",
        chat_id=chat_id,
        bound_chat_id=eff_bound,
    )
    if not verdict.get("allowed"):
        return {"ok": False, "reason": verdict.get("reason", "DENIED")}
    ts = int(time.time() * 1000) if recall_time_ms is None else int(recall_time_ms)
    created_ms, epoch_id = store.lookup_message_timestamp_and_epoch(recalled_message_id)

    def _revoke(cid: str, mid: str, r_ts: int) -> None:
        store.record_delivery_receipt(
            message_id=mid,
            output_id="",
            status=RECALL_STATUS_MARKER,
            stage="message_recalled",
            now_ms=r_ts,
        )
        if callable(evict_attachment_fn):
            evict_attachment_fn(cid)

    return handle_feishu_message_recalled_event(
        app_id=str(runtime_ctx.get("feishu_app_id") or ""),
        app_sec=str(runtime_ctx.get("feishu_app_secret") or ""),
        chat_id=chat_id,
        recalled_message_id=recalled_message_id,
        recall_time_ms=ts,
        msg_created_at_ms=created_ms,
        epoch_id=epoch_id or str(sess.get("epoch_id") or "default_epoch"),
        revoke_context_fn=_revoke,
        react_fn=react_fn or (lambda *_a: (False, "NO_REACT_FN")),
        send_p2p_text_fn=send_p2p_text_fn or (lambda *_a: False),
    )


def should_defer_initial_status_card(
    clean_text: str,
    *,
    role: str,
    has_attachment: bool,
    greeting_set: frozenset[str],
) -> bool:
    norm = str(clean_text or "").strip().lower().rstrip("。！!？?～~")
    if has_attachment or str(role).upper() == "DEEP":
        return False
    return (norm in greeting_set) and (len(norm) <= _LIGHT_NO_PRECARD_MAX_CHARS)


def ensure_or_patch_tool_status_card(
    card_holder: dict[str, str],
    *,
    step_no: int,
    tool_name: str,
    done_list: list[str],
    role: str,
    is_sealed_fn: Callable[[str], bool],
    allow_patch_fn: Callable[..., bool],
    build_card_fn: Callable[..., dict[str, Any]],
    emit_initial_fn: Callable[[dict[str, Any]], str],
    patch_card_fn: Callable[[str, dict[str, Any]], bool],
) -> None:
    upd = build_card_fn(stage="tool", step_no=step_no, current_tool=tool_name, completed_steps=done_list, model_role=role)
    cur_id = str(card_holder.get("id") or "").strip()
    if not cur_id:
        card_holder["id"] = str(emit_initial_fn(upd) or "").strip()
        return
    if not is_sealed_fn(cur_id) and allow_patch_fn(cur_id, stage="tool", is_terminal=False):
        patch_card_fn(cur_id, upd)


def guard_extracted_post_rich_text(extracted_text: str, has_embedded_resources: bool) -> str:
    clean = str(extracted_text or "").strip()
    if has_embedded_resources:
        return clean
    residual = _POST_ORGANIZE_STRIP_RE.sub("", clean).strip()
    if not clean or (len(clean) <= 24 and not residual):
        return f"{clean} {UNREADABLE_EMPTY_POST_SENTINEL}".strip()
    return clean


def compute_onboarding_config_fingerprint(cfg: Mapping[str, Any], api_key: str, app_secret: str) -> str:
    canonical = "|".join((
        str(cfg.get("preset") or "").strip(),
        str(cfg.get("model_base_url") or "").strip(),
        str(cfg.get("fast_model_name") or "").strip(),
        str(cfg.get("deep_model_name") or "").strip(),
        str(cfg.get("feishu_app_id") or "").strip(),
        hashlib.sha256(str(api_key or "").encode("utf-8")).hexdigest()[:16],
        hashlib.sha256(str(app_secret or "").encode("utf-8")).hexdigest()[:16],
    ))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


def persist_and_verify_secret(store: Any, account: str, secret_val: str) -> None:
    clean = str(secret_val or "").strip()
    if not clean:
        return
    wrote = bool(store.set_secret(account, clean))
    readback = str(store.get_secret(account) or "").strip()
    if not wrote or readback != clean:
        raise RuntimeError(f"KEYCHAIN_WRITE_FAILED:{account}")


def verify_selfcheck_config_fingerprint(
    cfg: Mapping[str, Any],
    api_key: str,
    app_secret: str,
    expected_fingerprint: str,
) -> dict[str, Any] | None:
    exp = str(expected_fingerprint or "").strip()
    if not exp:
        return None
    actual = compute_onboarding_config_fingerprint(cfg, api_key, app_secret)
    stored = str(cfg.get("config_fingerprint") or "").strip()
    if actual != exp or (stored and stored != exp):
        return {
            "ok": False,
            "error": "CONFIG_GENERATION_MISMATCH",
            "human_hint": SELFCHECK_HUMAN_HINTS["CONFIG_GENERATION_MISMATCH"],
            "steps": {},
        }
    return None


def resolve_daemon_heartbeat_state(merged_meta: Mapping[str, Any]) -> str:
    last_err = merged_meta.get("last_outbound_error")
    err_blocked = isinstance(last_err, Mapping) and bool(last_err.get("code") or last_err.get("status"))
    if merged_meta.get("outbound_token_ok") is False or err_blocked:
        return "DEGRADED_OUTBOUND_BLOCKED"
    return "CONNECTED"


def resolve_status_state_for_outbound_sync(existing: Mapping[str, Any], merged: Mapping[str, Any]) -> str:
    if str(existing.get("state") or "") == "STOPPED":
        return "STOPPED"
    return resolve_daemon_heartbeat_state(merged)


def disarm_personal_todo_item_in_place(item: dict[str, Any], target_ids: set[str]) -> bool:
    item_id = str(item.get("id") or "").strip()
    if item_id not in target_ids or str(item.get("status") or "").strip().upper() == "CANCELLED":
        return False
    item["status"] = "CANCELLED"
    trig = item.get("steward_trigger")
    if isinstance(trig, dict):
        trig["armed"] = False
    return True


def discover_personal_feishu_calendar_ids(
    base_url: str,
    token: str,
    http_json_fn: Callable[..., tuple[int, Mapping[str, Any]]],
) -> tuple[str, ...]:
    code, doc = http_json_fn(
        "GET",
        f"{base_url}/open-apis/calendar/v4/calendars?page_size=50",
        headers={"Authorization": f"Bearer {token}"},
        timeout_s=3.5,
    )
    raw_list = ((doc.get("data") or {}).get("calendar_list") or ()) if (code == 200 and int(doc.get("code", -1)) == 0) else ()
    extra = [
        str(c.get("calendar_id") or "").strip()
        for c in raw_list
        if isinstance(c, Mapping) and str(c.get("type") or "").lower() != "deleted" and str(c.get("calendar_id") or "").strip()
    ]
    return tuple(dict.fromkeys(["primary", *extra]))


def build_solo_direct_clear_outcome(
    *,
    data_root: Path | str,
    sender_open_id: str,
    explicit_secret: str,
    local_reminders: list[dict[str, Any]],
    cloud_orphans: list[dict[str, str]],
    cloud_probe_ok: bool,
    card_builder_fn: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    total = len(local_reminders) + len(cloud_orphans)
    if total > 0:
        card = card_builder_fn(
            data_root=data_root,
            matched_items=local_reminders,
            owner_open_id=sender_open_id,
            explicit_secret=explicit_secret,
            remote_calendar_event_refs=cloud_orphans,
        )
        return {
            "matched_count": total,
            "confirm_card": card,
            "answer": f"已查到 {total} 项活跃个人提醒与飞书日程，请点击下方卡片确认关闭：",
        }
    empty_msg = (
        "当前未查到待关闭的活跃个人提醒或飞书云端日程。"
        if cloud_probe_ok
        else "本地当前无待关闭的活跃提醒；飞书云端日历接口暂未授权或离线未核验（请确认飞书后台日历读写删除权限已创建版本并发布）。"
    )
    return {"matched_count": 0, "confirm_card": None, "answer": empty_msg}


def reconcile_personal_batch_disarm_cloud_receipt(
    res: dict[str, Any],
    *,
    deleted_cloud_count: int,
    patch_builder_fn: Callable[..., dict[str, Any]],
    now_ms: int,
) -> dict[str, Any]:
    rem_refs = res.get("remote_calendar_event_refs")
    req_cloud = len(rem_refs) if isinstance(rem_refs, list) else 0
    if res.get("status") != "BATCH_CANCELLED" or req_cloud == 0:
        return res
    local_closed = int(res.get("cancelled_count") or 0)
    res["calendar_cancelled_count"] = int(deleted_cloud_count)
    if int(deleted_cloud_count) >= req_cloud:
        ok_txt = f"已全部关闭 {local_closed} 项本地提醒，并同步删除 {deleted_cloud_count} 项飞书云端日程"
        res["card_patch"] = patch_builder_fn(original_title=ok_txt, chosen_label=ok_txt, now_ms=now_ms, template="grey")
        res["toast"] = {"type": "success", "content": ok_txt[:80]}
        return res
    warn_txt = (
        f"已关闭 {local_closed} 项本地提醒；飞书云端日程删除 {deleted_cloud_count}/{req_cloud} 项"
        "（请核对飞书后台 calendar:calendar.event:delete 权限是否已发布版本生效）"
    )
    res["status"] = "BATCH_PARTIAL_CLOUD_DEGRADED"
    res["card_patch"] = patch_builder_fn(
        original_title="本地提醒已关闭（云端日程待核验权限）",
        chosen_label=f"本地已关闭 {local_closed} 项，云端删除 {deleted_cloud_count}/{req_cloud} 项",
        body_text=warn_txt,
        now_ms=now_ms,
        template="orange",
    )
    res["toast"] = {"type": "warning", "content": f"本地已关 {local_closed} 项，飞书云端删除 {deleted_cloud_count}/{req_cloud} 项"}
    return res


def maybe_recover_unbacked_personal_cancel_card(
    reply_text: str,
    turn_state: Any,
    runtime_ctx: Mapping[str, Any],
    owner_open_id: str,
) -> str:
    if not isinstance(turn_state, dict) or isinstance(turn_state.get("reminder_card"), dict):
        return reply_text
    if not _UNBACKED_CANCEL_LIE_RE.search(str(reply_text or "")):
        return reply_text
    from xcsoa_runtime.personal_solo_cards_v105 import build_personal_batch_cancel_confirm_card
    from xcsoa_runtime.personal_solo_router_and_cards import load_open_personal_reminders

    rems = load_open_personal_reminders(runtime_ctx.get("data_root", "."))
    if not rems:
        return "当前没有查到待关闭的活跃个人提醒或日程，无需重复关闭。"
    turn_state["reminder_card"] = build_personal_batch_cancel_confirm_card(
        data_root=runtime_ctx.get("data_root", "."),
        matched_items=rems,
        owner_open_id=owner_open_id,
        explicit_secret=str(runtime_ctx.get("pref_hmac_secret") or ""),
    )
    return "已查到待关闭的活跃个人提醒，请点击下方卡片确认后统一关闭："
