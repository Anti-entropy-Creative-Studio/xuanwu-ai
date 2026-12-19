"""W11: verified Feishu card / task callback -> original ``submit_wake`` request.

What this is
------------
A transport-level adapter. It verifies a signed card callback, extracts the
approved control action, and produces the exact arguments for the *existing*
``RuntimeAssembly.submit_wake(ctx, wake_id=..., goal=..., owner_receipt=...)``.

What this is not
----------------
No scheduler, no Task state store, no retry loop and no sender. The wake id is
derived from the platform event so a duplicate callback cannot open a second
wake; whether a wake actually starts is decided by the original runtime.

Transport fact worth recording: the SDK long connection delivers
``MessageType.CARD`` frames and the WS client returns early for them
(``lark_channel/ws/client.py``: ``elif message_type == MessageType.CARD: return``).
Card callbacks therefore cannot ride the socket; they need the signed HTTP
callback path, which is what ``verify_card_callback`` implements.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any, Callable, Optional

from xcsoa_runtime.auth import AccessDenied, FeishuCaptureBinding, Verdict, identifier
from xcsoa_runtime.channels.feishu.feishu_runtime_adapter import CaptureAdmission
from xcsoa_runtime.channels.feishu.feishu_sandbox import SandboxRejected

APPROVED_ACTIONS = frozenset({
    "TASK_REPLY", "TASK_SUBMIT", "TASK_REVIEW_APPROVE", "TASK_REVIEW_REJECT",
    "TASK_NUDGE", "TASK_CANCEL",
})
_MAX_BODY = 262144


class WakeAdapterError(ValueError):
    pass


@dataclass(frozen=True)
class CardCallbackFrame:
    event_id: str
    open_id: str
    chat_id: str
    message_id: str
    action: str
    task_ref: str
    note: str
    event_time_ms: int
    payload_sha256: str

    def to_dict(self) -> dict:
        return {"event_id": self.event_id, "open_id": self.open_id,
                "chat_id": self.chat_id, "message_id": self.message_id,
                "action": self.action, "task_ref": self.task_ref,
                "note": self.note, "event_time_ms": self.event_time_ms,
                "payload_sha256": self.payload_sha256}


def _signature_ok(raw_body: bytes, headers: dict, *, encryption_key: bytes,
                  verification_token: Optional[str], now_ms: int) -> bool:
    if type(headers) is not dict or type(raw_body) is not bytes:
        return False
    lowered = {k.lower(): v for k, v in headers.items() if type(k) is str}
    ts = lowered.get("x-lark-request-timestamp")
    nonce = lowered.get("x-lark-request-nonce")
    signature = lowered.get("x-lark-signature")
    if not (type(ts) is str and type(nonce) is str and type(signature) is str):
        return False
    try:
        if abs(now_ms - int(ts) * 1000) > 300000:
            return False
        expected = hashlib.sha256((ts + nonce).encode() + encryption_key + raw_body).hexdigest()
    except (ValueError, UnicodeError):
        return False
    if not hmac.compare_digest(signature, expected):
        return False
    return True


def verify_card_callback(raw_body: bytes, headers: dict, *, binding: FeishuCaptureBinding,
                         admission: CaptureAdmission, encryption_key: bytes,
                         verification_token: Optional[str], clock) -> CardCallbackFrame:
    """Authenticate one card callback; nothing is read before the signature passes."""
    from xcsoa_runtime.auth import utc_ms

    if type(binding) is not FeishuCaptureBinding:
        raise WakeAdapterError("ORIGINAL_CAPTURE_BINDING_REQUIRED")
    if type(admission) is not CaptureAdmission:
        raise WakeAdapterError("EXPLICIT_ADMISSION_REQUIRED")
    if type(encryption_key) is not bytes or not encryption_key:
        raise WakeAdapterError("EXPLICIT_WEBHOOK_KEY_REQUIRED")
    if type(raw_body) is not bytes or not 1 <= len(raw_body) <= _MAX_BODY:
        raise SandboxRejected("CARD_CALLBACK_SIZE_INVALID")
    if hasattr(clock, "now"):
        now_ms = int(utc_ms(clock))
    elif callable(clock):
        now_ms = int(clock())
    else:
        raise WakeAdapterError("CLOCK_REQUIRED")
    admission.validate(now_ms)
    if binding.status != "ACTIVE":
        raise AccessDenied("BINDING_NOT_ACTIVE", Verdict.DENY)
    if not _signature_ok(raw_body, headers, encryption_key=encryption_key,
                         verification_token=verification_token, now_ms=now_ms):
        raise AccessDenied("FEISHU_SIGNATURE_OR_FRESHNESS", Verdict.DENY)

    payload = json.loads(raw_body.decode("utf-8"))
    if type(payload) is not dict:
        raise SandboxRejected("CARD_CALLBACK_SHAPE_INVALID")
    if verification_token is not None:
        header_block = payload.get("header") if type(payload.get("header")) is dict else {}
        token = payload.get("token", header_block.get("token"))
        if type(token) is not str or not hmac.compare_digest(token, verification_token):
            raise AccessDenied("FEISHU_TOKEN_MISMATCH", Verdict.DENY)
    event = payload.get("event")
    if type(event) is not dict:
        raise SandboxRejected("CARD_CALLBACK_SHAPE_INVALID")
    operator = event.get("operator")
    open_id = (operator or {}).get("open_id") if type(operator) is dict else None
    if not identifier(open_id) or open_id not in admission.approved_senders:
        raise AccessDenied("SENDER_NOT_IN_CAPTURE_ADMISSION", Verdict.DENY)
    action_block = event.get("action")
    if type(action_block) is not dict:
        raise SandboxRejected("CARD_ACTION_REQUIRED")
    value = action_block.get("value")
    if type(value) is not dict:
        raise SandboxRejected("CARD_ACTION_VALUE_REQUIRED")
    action = value.get("action")
    if action not in APPROVED_ACTIONS:
        raise WakeAdapterError(f"CARD_ACTION_NOT_APPROVED:{action}")
    task_ref = value.get("task_ref")
    if not identifier(task_ref):
        raise SandboxRejected("CARD_TASK_REF_INVALID")
    chat_id = event.get("open_chat_id") or event.get("chat_id") or admission.chat_id
    if chat_id != admission.chat_id:
        raise AccessDenied("CHAT_SCOPE_MISMATCH", Verdict.DENY)
    message_id = event.get("open_message_id") or event.get("message_id") or ""
    if not identifier(message_id):
        raise SandboxRejected("CARD_MESSAGE_ID_INVALID")
    note = value.get("note", "")
    if type(note) is not str or len(note) > 4096:
        raise SandboxRejected("CARD_NOTE_INVALID")
    event_id = payload.get("header", {}).get("event_id") if type(payload.get("header")) is dict else None
    if not identifier(event_id):
        raise SandboxRejected("CARD_EVENT_ID_INVALID")
    return CardCallbackFrame(
        event_id=event_id, open_id=open_id, chat_id=chat_id, message_id=message_id,
        action=action, task_ref=task_ref, note=note, event_time_ms=int(now_ms),
        payload_sha256=hashlib.sha256(raw_body).hexdigest())


def wake_identity(frame: CardCallbackFrame) -> str:
    """Stable id so a duplicate callback cannot open a second wake."""
    return "wake:" + hashlib.sha256(
        f"{frame.event_id}|{frame.action}|{frame.task_ref}".encode()).hexdigest()[:32]


def build_wake_call(frame: CardCallbackFrame) -> dict:
    """The exact kwargs for the original ``submit_wake``; no side effect here."""
    goal = f"{frame.action}:{frame.task_ref}"
    if frame.note:
        goal = f"{goal}:{frame.note[:512]}"
    return {"wake_id": wake_identity(frame),
            "goal": goal,
            "owner_receipt": {"kind": "FEISHU_CARD_CALLBACK",
                              "event_id": frame.event_id,
                              "action": frame.action,
                              "task_ref": frame.task_ref,
                              "open_id": frame.open_id,
                              "chat_id": frame.chat_id,
                              "message_id": frame.message_id,
                              "payload_sha256": frame.payload_sha256}}


def submit_wake(runtime, ctx, frame: CardCallbackFrame) -> dict:
    """Call the original runtime once; return a typed receipt, never a Task state."""
    if runtime is None or not callable(getattr(runtime, "submit_wake", None)):
        raise WakeAdapterError("ORIGINAL_RUNTIME_SUBMIT_WAKE_REQUIRED")
    if ctx is None:
        raise WakeAdapterError("AUTHENTICATED_CONTEXT_REQUIRED")
    if getattr(ctx, "member_id", None) != frame.open_id:
        # The callback operator must be the identity the context was issued for.
        raise AccessDenied("WAKE_OPERATOR_CONTEXT_MISMATCH", Verdict.DENY)
    call = build_wake_call(frame)
    result = runtime.submit_wake(ctx, **call)
    return {"status": "SUBMITTED", "wake_id": call["wake_id"],
            "result": result if type(result) in (dict, str, int, type(None)) else str(type(result).__name__),
            "model_calls_here": 0, "outbox_dispatched": False}
