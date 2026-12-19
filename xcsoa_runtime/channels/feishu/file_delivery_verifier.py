"""Feishu outbound file delivery remote readback verifier & sequential multi-file queue runner (v1.0.39.0-turtle).

Zero `elif`, `max_fn_if <= 6`, O(64KB) streaming SHA-256 & byte-size verification without disk pollution,
keeping underlying `FeishuReplyTransport.session` strictly at `max_retries=0`.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any, Callable, Mapping

_OM_RE = re.compile(r"om_[A-Za-z0-9_-]+")
RETRYABLE_HTTP_STATUSES = frozenset({429, 500, 502, 503, 504})
RETRYABLE_FEISHU_CODES = frozenset({99991400, 99991401, 11232, 230020})
DEFAULT_VERIFY_BACKOFF_S: tuple[float, ...] = (0.8, 1.6, 3.2)
DEFAULT_DELIVERY_RETRY_BACKOFF_S: tuple[float, ...] = (0.8, 1.6)
DEFAULT_INTER_FILE_THROTTLE_S: float = 0.2


def _is_retryable_verify_result(result: Mapping[str, Any]) -> bool:
    if result.get("verified") is True:
        return False
    reason = str(result.get("reason") or "")
    http_status = result.get("http_status")
    provider_code = result.get("provider_code")
    return (
        reason in ("RATE_LIMITED", "MESSAGE_NOT_READY", "RESOURCE_STREAM_TRANSIENT", "NETWORK_TRANSIENT")
        or http_status in RETRYABLE_HTTP_STATUSES
        or provider_code in RETRYABLE_FEISHU_CODES
    )


def _parse_file_key_from_message_item(item: Mapping[str, Any]) -> str:
    body = item.get("body")
    raw_content = body.get("content") if isinstance(body, Mapping) else ""
    if isinstance(raw_content, Mapping):
        return str(raw_content.get("file_key") or "").strip()
    if not isinstance(raw_content, str) or not raw_content.strip():
        return ""
    try:
        parsed = json.loads(raw_content)
        return str(parsed.get("file_key") or "").strip() if isinstance(parsed, Mapping) else ""
    except ValueError:
        return ""


def _unpack_open_handle(handle: Any) -> tuple[int, Callable[[int], bytes], Callable[[], Any]]:
    if isinstance(handle, Mapping):
        return int(handle.get("status") or 0), handle["read_chunk"], handle["close"]
    return int(getattr(handle, "status", 0) or 0), handle.read_chunk, handle.close


def _stream_verify_remote_file_bytes(
    transport: Any,
    *,
    message_id: str,
    file_key: str,
    expected_sha256: str,
    expected_size: int,
    max_bytes: int,
    idle_timeout_s: float = 10.0,
    deadline_s: float = 20.0,
) -> dict[str, Any]:
    from xcsoa_runtime.channels.feishu.message_resources.resource_downloader import resource_url

    url = resource_url(message_id, file_key, "file")
    handle = transport.open(
        url,
        connect_timeout=5.0,
        idle_timeout=idle_timeout_s,
        deadline_s=deadline_s,
    )
    status, read_chunk, close_fn = _unpack_open_handle(handle)
    try:
        if status != 200:
            reason = "RATE_LIMITED" if status in RETRYABLE_HTTP_STATUSES else f"RESOURCE_HTTP_{status}"
            return {"verified": False, "reason": reason, "http_status": status}
        hasher = hashlib.sha256()
        total = 0
        limit = max(int(expected_size or 0), int(max_bytes or 30_000_000))
        while True:
            chunk = read_chunk(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                return {"verified": False, "reason": "REMOTE_SIZE_EXCEEDS_CAP", "remote_size": total}
            hasher.update(chunk)
        remote_sha = hasher.hexdigest()
        size_ok = total == int(expected_size)
        sha_ok = remote_sha == str(expected_sha256)
        if not (size_ok and sha_ok):
            return {
                "verified": False,
                "reason": "REMOTE_SHA_OR_SIZE_MISMATCH",
                "remote_size": total,
                "expected_size": int(expected_size),
                "remote_sha256": remote_sha,
                "expected_sha256": str(expected_sha256),
            }
        return {
            "verified": True,
            "reason": "OK",
            "http_status": 200,
            "file_key": file_key,
            "remote_size": total,
            "remote_sha256": remote_sha,
        }
    finally:
        close_fn()


def _ensure_transport_token(transport: Any) -> str:
    if not getattr(transport, "prepared", False) or not getattr(transport, "_token", None):
        prep = getattr(transport, "prepare", None)
        if callable(prep):
            prep(timeout=5)
    return str(getattr(transport, "_token", "") or "")


def _parse_json_mapping(resp: Any, status: int) -> Mapping[str, Any]:
    if status != 200:
        return {}
    raw = resp.json()
    return raw if isinstance(raw, Mapping) else {}


def _validate_message_lookup_response(resp: Any, *, chat_id: str, message_id: str) -> tuple[str | None, dict[str, Any] | None]:
    status = int(getattr(resp, "status_code", 0) or 0)
    if status in RETRYABLE_HTTP_STATUSES:
        return None, {"verified": False, "reason": "RATE_LIMITED", "http_status": status}
    data = _parse_json_mapping(resp, status)
    code = data.get("code")
    if code in RETRYABLE_FEISHU_CODES:
        return None, {"verified": False, "reason": "RATE_LIMITED", "http_status": status, "provider_code": code}
    items = (data.get("data") or {}).get("items", [])
    if status != 200 or code != 0 or len(items) != 1:
        return None, {"verified": False, "reason": "MESSAGE_NOT_READY", "http_status": status, "provider_code": code}
    item = items[0]
    meta_ok = (
        item.get("message_id") == message_id
        and item.get("chat_id") == chat_id
        and item.get("deleted") is False
        and item.get("msg_type") == "file"
    )
    file_key = _parse_file_key_from_message_item(item) if meta_ok else ""
    if not meta_ok or not file_key:
        return None, {"verified": False, "reason": "MESSAGE_METADATA_MISMATCH", "msg_type": item.get("msg_type")}
    return file_key, None


def verify_file_delivery_once(
    transport: Any,
    *,
    chat_id: str,
    message_id: str,
    expected_sha256: str,
    expected_size: int,
    expected_file_name: str | None = None,
    max_bytes: int = 30_000_000,
) -> dict[str, Any]:
    """Single read-only Feishu verification pass checking existence, deleted==False, msg_type=='file', size & SHA-256."""
    del expected_file_name
    if not isinstance(message_id, str) or _OM_RE.fullmatch(message_id) is None:
        return {"verified": False, "reason": "INVALID_MESSAGE_ID"}
    token = _ensure_transport_token(transport)
    if not token:
        return {"verified": False, "reason": "TRANSPORT_TOKEN_UNAVAILABLE"}
    try:
        resp = transport.session.get(
            f"https://open.feishu.cn/open-apis/im/v1/messages/{message_id}",
            headers={"Authorization": "Bearer " + token},
            timeout=15,
            allow_redirects=False,
        )
        file_key, err = _validate_message_lookup_response(resp, chat_id=chat_id, message_id=message_id)
        if err is not None or not file_key:
            return err or {"verified": False, "reason": "MESSAGE_METADATA_MISMATCH"}
        return _stream_verify_remote_file_bytes(
            transport,
            message_id=message_id,
            file_key=file_key,
            expected_sha256=expected_sha256,
            expected_size=expected_size,
            max_bytes=max_bytes,
        )
    except Exception as exc:
        return {"verified": False, "reason": "NETWORK_TRANSIENT", "error_class": type(exc).__name__}


def verify_file_delivery_with_backoff(
    transport: Any,
    *,
    chat_id: str,
    message_id: str,
    expected_sha256: str,
    expected_size: int,
    expected_file_name: str | None = None,
    max_bytes: int = 30_000_000,
    backoff_delays: tuple[float, ...] = DEFAULT_VERIFY_BACKOFF_S,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Run remote file readback verification with bounded exponential backoff on Feishu rate limits / transient lags."""
    delays = tuple(backoff_delays or ())
    last_res: dict[str, Any] = {"verified": False, "reason": "UNATTEMPTED"}
    for attempt in range(len(delays) + 1):
        res = verify_file_delivery_once(
            transport,
            chat_id=chat_id,
            message_id=message_id,
            expected_sha256=expected_sha256,
            expected_size=expected_size,
            expected_file_name=expected_file_name,
            max_bytes=max_bytes,
        )
        res["attempts"] = attempt + 1
        last_res = res
        if res.get("verified") is True or not _is_retryable_verify_result(res) or attempt >= len(delays):
            return res
        sleep_fn(float(delays[attempt]))
    return last_res


def build_verified_file_delivery_receipt(
    *,
    handle: str,
    file_name: str,
    byte_size: int,
    sha256: str,
    provider_message_id: str,
    chat_id: str,
    work_revision: int,
    verify_result: Mapping[str, Any],
) -> dict[str, Any]:
    """Construct compact persistent receipt recorded on `work['_verified_file_deliveries']`."""
    return {
        "handle": str(handle or ""),
        "file_name": str(file_name or ""),
        "byte_size": int(byte_size or 0),
        "sha256": str(sha256 or ""),
        "provider_message_id": str(provider_message_id or ""),
        "chat_id": str(chat_id or ""),
        "work_revision": int(work_revision or 1),
        "verified_remote_sha256": bool(verify_result.get("verified")),
        "verify_reason": str(verify_result.get("reason") or ""),
        "verify_attempts": int(verify_result.get("attempts") or 1),
    }


def record_verified_file_delivery_on_work(work: dict[str, Any], receipt: Mapping[str, Any]) -> None:
    """Append verified delivery receipt onto `work['_verified_file_deliveries']` (bounded to latest 24 entries)."""
    existing = work.get("_verified_file_deliveries")
    ledger = [dict(x) for x in existing if isinstance(x, Mapping)] if isinstance(existing, list) else []
    key = (str(receipt.get("sha256") or ""), str(receipt.get("provider_message_id") or ""))
    if not any((str(x.get("sha256") or ""), str(x.get("provider_message_id") or "")) == key for x in ledger):
        ledger.append(dict(receipt))
    work["_verified_file_deliveries"] = ledger[-24:]


def should_retry_file_delivery_attempt(deliv: Mapping[str, Any] | None) -> bool:
    """Retry only when upload/send failed or remote readback did not verify a valid file (prevents duplicate spam)."""
    if not isinstance(deliv, Mapping):
        return True
    ver = deliv.get("remote_verification")
    verified = isinstance(ver, Mapping) and ver.get("verified") is True
    return not (deliv.get("outbox_state") == "SENT" and verified)


def run_bounded_file_delivery_with_retry(
    attempt_fn: Callable[[int], dict[str, Any] | None],
    *,
    backoff_delays: tuple[float, ...] = DEFAULT_DELIVERY_RETRY_BACKOFF_S,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any] | None:
    """Bounded upload/send + remote readback verification loop (up to 3 attempts, 0.8s -> 1.6s backoff, elif==0)."""
    delays = tuple(backoff_delays or ())
    last_deliv: dict[str, Any] | None = None
    for attempt in range(1, len(delays) + 2):
        res = attempt_fn(attempt)
        if res is None:
            return None
        res["delivery_attempts"] = attempt
        last_deliv = res
        if not should_retry_file_delivery_attempt(res) or attempt > len(delays):
            return res
        sleep_fn(float(delays[attempt - 1]))
    return last_deliv


def format_partial_file_delivery_notice(
    *,
    requested_count: int,
    verified_sent_count: int,
    failed_items: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...],
) -> str:
    """Format an honest follow-up notice when partial multi-file deliveries fail after bounded retries."""
    if int(verified_sent_count) >= int(requested_count) or not failed_items:
        return ""
    lines = [
        f"文件发送核验提示：本次共请求发送 {int(requested_count)} 份文件，"
        f"其中 {int(verified_sent_count)} 份已通过飞书远端回读校验送达，"
        f"以下 {len(failed_items)} 份经重试后仍未确认送达："
    ]
    for idx, item in enumerate(failed_items[:8], 1):
        fname = str(item.get("file_name") or "未命名文件")
        reason = str(item.get("reason") or "REMOTE_VERIFY_FAILED")
        lines.append(f"{idx}. {fname}（原因：{reason}）")
    return "\n".join(lines)
