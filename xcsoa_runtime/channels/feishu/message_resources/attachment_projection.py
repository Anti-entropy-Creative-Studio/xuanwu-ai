"""W8/W9: attachment/occurrence projection for Topic root, thread reply and post.

Three independent axes, because they are different facts:

  key_state          : KEY_KNOWN | KEY_MISSING   (was a platform resource key present)
  byte_state         : NOT_REQUESTED | PENDING | VERIFIED | READ_FAILED
  download_authority : NOT_REQUESTED | AUTHORIZED | DENIED

Plus ``revision_state``: ``KNOWN`` only when the platform supplied a source
revision, otherwise ``UNKNOWN`` (never backfilled with a local version).

Hard rules
----------
* A resource key never implies bytes.
* ``INGEST``/``READ`` never imply download. Bytes may only be recorded as
  ``VERIFIED`` when the original M03 owner returned a *fresh, valid*
  ``ATTACHMENT_DOWNLOAD`` decision for this exact context and chat. A caller
  that hands over bytes without that decision is refused outright — obtaining
  them already crossed the boundary.
* Verified bytes never imply a second occurrence. Occurrence ordinal, author
  identity, thread/root/parent ids are carried through untouched so two
  same-key images never collapse into one durable fact.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Mapping, Sequence

from xcsoa_runtime.auth import AccessDenied, Verdict

KEY_KNOWN = "KEY_KNOWN"
KEY_MISSING = "KEY_MISSING"
NOT_REQUESTED = "NOT_REQUESTED"
PENDING = "PENDING"
VERIFIED = "VERIFIED"
READ_FAILED = "READ_FAILED"

DOWNLOAD_NOT_REQUESTED = "NOT_REQUESTED"
DOWNLOAD_AUTHORIZED = "AUTHORIZED"
DOWNLOAD_DENIED = "DENIED"

REVISION_KNOWN = "KNOWN"
REVISION_UNKNOWN = "UNKNOWN"

VALID_ROLES = frozenset({"TOPIC_ROOT", "THREAD_REPLY", "NESTED_THREAD_REPLY",
                         "CHAT_MESSAGE"})

_DOWNLOAD_OPERATION = "ATTACHMENT_DOWNLOAD"


class DownloadGate:
    """Fresh ``ATTACHMENT_DOWNLOAD`` decision from the original M03 owner.

    Fail-closed: any missing method, exception, non-ALLOW verdict, invalid or
    stale decision, or chat mismatch yields ``permitted is False``. The gate is
    evaluated once and is not ambient — it is bound to one context and one chat.
    """

    def __init__(self, authority, ctx, chat_id: str) -> None:
        if not callable(getattr(authority, "authorize", None)) or not callable(
                getattr(authority, "valid_decision", None)):
            raise ValueError("ORIGINAL_ATTACHMENT_AUTHORITY_REQUIRED")
        if ctx is None:
            raise ValueError("AUTHENTICATED_CONTEXT_REQUIRED")
        if type(chat_id) is not str or not chat_id:
            raise ValueError("CHAT_ID_REQUIRED")
        self._authority = authority
        self._ctx = ctx
        self._chat_id = chat_id
        self._permitted, self._reason = self._evaluate()

    def _evaluate(self) -> tuple:
        try:
            decision = self._authority.authorize(self._ctx, _DOWNLOAD_OPERATION,
                                                 self._chat_id)
        except Exception as exc:
            return False, f"DOWNLOAD_AUTH_ERROR:{type(exc).__name__}"
        try:
            valid = bool(self._authority.valid_decision(
                decision, self._ctx, _DOWNLOAD_OPERATION, self._chat_id))
        except Exception as exc:
            return False, f"DOWNLOAD_VALIDATION_ERROR:{type(exc).__name__}"
        if getattr(decision, "decision", None) is not Verdict.ALLOW:
            return False, str(getattr(decision, "reason_code", "DOWNLOAD_DENIED"))
        if not valid:
            return False, "DOWNLOAD_DECISION_NOT_CURRENT"
        return True, "AUTHORIZED"

    @property
    def permitted(self) -> bool:
        return self._permitted

    @property
    def reason(self) -> str:
        return self._reason

    @property
    def chat_id(self) -> str:
        return self._chat_id

    def require(self) -> None:
        if not self._permitted:
            raise AccessDenied("ATTACHMENT_DOWNLOAD_AUTHORITY_REQUIRED",
                               Verdict.DENY)


@dataclass(frozen=True)
class AttachmentProjection:
    message_id: str
    chat_id: str
    sender_id: str
    role: str
    thread_id: str | None
    root_id: str | None
    parent_id: str | None
    ordinal: int
    primary_ordinal: int
    is_duplicate_key_occurrence: bool
    resource_key: str
    resource_type: str
    file_name: str
    key_state: str
    byte_state: str
    byte_length: int | None
    byte_sha256: str | None
    download_authority: str = DOWNLOAD_NOT_REQUESTED
    download_reason: str = ""
    source_revision: str | None = None
    revision_state: str = REVISION_UNKNOWN

    @property
    def is_verified(self) -> bool:
        return self.byte_state == VERIFIED

    def to_dict(self) -> dict:
        return {"message_id": self.message_id, "chat_id": self.chat_id,
                "sender_id": self.sender_id, "role": self.role,
                "thread_id": self.thread_id, "root_id": self.root_id,
                "parent_id": self.parent_id, "ordinal": self.ordinal,
                "primary_ordinal": self.primary_ordinal,
                "is_duplicate_key_occurrence": self.is_duplicate_key_occurrence,
                "resource_key": self.resource_key,
                "resource_type": self.resource_type, "file_name": self.file_name,
                "key_state": self.key_state, "byte_state": self.byte_state,
                "byte_length": self.byte_length, "byte_sha256": self.byte_sha256,
                "download_authority": self.download_authority,
                "download_reason": self.download_reason,
                "source_revision": self.source_revision,
                "revision_state": self.revision_state}


def project_attachments(
    *,
    message,
    occurrences: Sequence,
    role: str,
    download_gate: DownloadGate | None = None,
    provided_bytes: Mapping[str, bytes] | None = None,
    read_errors: Mapping[str, str] | None = None,
) -> tuple[AttachmentProjection, ...]:
    """Project ledger occurrences into explicit key/byte/authority facts.

    ``provided_bytes``/``read_errors`` describe what the download owner already
    attempted. Supplying either without a permitted gate raises ``AccessDenied``:
    this function never invents bytes and never accepts un-authorised ones.
    """
    if role not in VALID_ROLES:
        raise ValueError("TOPOLOGY_ROLE_REQUIRED")
    attempted = bool(provided_bytes) or bool(read_errors)
    if download_gate is not None and type(download_gate) is not DownloadGate:
        raise ValueError("ORIGINAL_DOWNLOAD_GATE_REQUIRED")
    if attempted:
        if download_gate is None:
            raise AccessDenied("ATTACHMENT_DOWNLOAD_AUTHORITY_REQUIRED", Verdict.DENY)
        download_gate.require()

    supplied = dict(provided_bytes or {})
    errors = dict(read_errors or {})
    message_id = str(getattr(message, "message_id", ""))
    chat_id = str(getattr(message, "chat_id", ""))
    sender_id = (getattr(message, "sender_id", None)
                 or getattr(message, "sender_open_id", None) or "")
    thread_id = getattr(message, "thread_id", None)
    root_id = getattr(message, "root_id", None)
    parent_id = getattr(message, "parent_id", None)
    revision = getattr(message, "source_revision", None)
    revision_state = REVISION_KNOWN if revision not in (None, "") else REVISION_UNKNOWN

    if download_gate is None:
        authority_state, authority_reason = DOWNLOAD_NOT_REQUESTED, ""
    elif download_gate.permitted:
        authority_state, authority_reason = DOWNLOAD_AUTHORIZED, download_gate.reason
    else:
        authority_state, authority_reason = DOWNLOAD_DENIED, download_gate.reason

    out: list[AttachmentProjection] = []
    for occurrence in occurrences:
        key = str(getattr(occurrence, "file_key", "") or "")
        key_state = KEY_KNOWN if key else KEY_MISSING
        body = supplied.get(key)
        if key and key in errors:
            byte_state, length, digest = READ_FAILED, None, None
        elif type(body) is bytes and body:
            byte_state, length, digest = VERIFIED, len(body), hashlib.sha256(body).hexdigest()
        elif body is None:
            byte_state, length, digest = PENDING, None, None
        else:
            # b"" is an explicit empty read: never VERIFIED.
            byte_state, length, digest = READ_FAILED, 0, None
        out.append(AttachmentProjection(
            message_id=message_id, chat_id=chat_id, sender_id=str(sender_id), role=role,
            thread_id=thread_id, root_id=root_id, parent_id=parent_id,
            ordinal=int(getattr(occurrence, "ordinal", 0)),
            primary_ordinal=int(getattr(occurrence, "primary_key_ordinal", 0)),
            is_duplicate_key_occurrence=bool(
                getattr(occurrence, "is_duplicate_key_occurrence", False)),
            resource_key=key, resource_type=str(getattr(occurrence, "resource_type", "")),
            file_name=str(getattr(occurrence, "file_name", "")),
            key_state=key_state, byte_state=byte_state,
            byte_length=length, byte_sha256=digest,
            download_authority=authority_state, download_reason=authority_reason,
            source_revision=(None if revision in (None, "") else str(revision)),
            revision_state=revision_state))
    return tuple(out)


def summarize(projections: Sequence[AttachmentProjection]) -> dict:
    """Counts per state; used by Host receipts, never as a permission proof."""
    result = {"occurrences": len(projections), "by_byte_state": {}, "by_key": {},
              "roles": {}, "by_download_authority": {}, "by_revision_state": {}}
    for item in projections:
        result["by_byte_state"][item.byte_state] = \
            result["by_byte_state"].get(item.byte_state, 0) + 1
        result["by_key"][item.resource_key] = result["by_key"].get(item.resource_key, 0) + 1
        result["roles"][item.role] = result["roles"].get(item.role, 0) + 1
        result["by_download_authority"][item.download_authority] = \
            result["by_download_authority"].get(item.download_authority, 0) + 1
        result["by_revision_state"][item.revision_state] = \
            result["by_revision_state"].get(item.revision_state, 0) + 1
    return result
