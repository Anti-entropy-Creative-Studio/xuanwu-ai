"""
XUANWU Flash C-R2 — Feishu IM Data Models & Evidence Representation
Defines normalized message, thread, and resource evidence structures.
Preserves provenance, strict identifiers, and pagination coverage state.
"""
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Tuple, Optional, Dict, Any, List


DOWNLOAD_STATES = frozenset({
    "REFERENCE_ONLY",
    "DOWNLOADED_VERIFIED",
    "ACCESS_DENIED",
    "UNAVAILABLE",
    "UNKNOWN",
    # Bytes were retrieved but the storage owner already holds different bytes at
    # the same StorageRef. Nothing is overwritten; the conflict is returned so the
    # L1 Source Owner can allocate a new version / StorageRef and a supersede link.
    "CONFLICT_HOLD",
})

RESOURCE_TYPES = frozenset({"file", "image"})

SAFE_IDENTIFIER_PATTERN = re.compile(r"^[a-zA-Z0-9_\-]+$")


def validate_safe_identifier(name: str, field_name: str = "IDENTIFIER") -> str:
    """Validates that an identifier contains only safe alphanumeric and _ - characters."""
    if not name or not isinstance(name, str):
        raise ValueError(f"INVALID_{field_name}: EMPTY_OR_NON_STRING")
    if name in (".", "..") or "/" in name or "\\" in name:
        raise ValueError(f"INVALID_{field_name}: PATH_TRAVERSAL_DETECTED")
    if not SAFE_IDENTIFIER_PATTERN.match(name):
        raise ValueError(f"INVALID_{field_name}: UNSAFE_CHARACTERS_DETECTED: {name!r}")
    if len(name) > 128:
        raise ValueError(f"INVALID_{field_name}: LENGTH_EXCEEDS_128_CHARS")
    return name


def sanitize_filename(name: str) -> str:
    """Sanitize filename to prevent directory traversal or control characters."""
    if not name:
        return "unnamed_resource"
    # Remove path separators and relative markers
    cleaned = name.replace("\\", "/").split("/")[-1]
    safe = "".join(c for c in cleaned if c.isalnum() or c in "._- ")
    safe = safe.strip(". ")
    if not safe or safe in (".", ".."):
        return "unnamed_resource"
    return safe


@dataclass(frozen=True)
class DownloadAuthorizationContext:
    """Caller-supplied request hint. It is never a credential and never a grant.

    The fields below only describe *what the caller believes it is asking for*.
    Authority is decided exclusively by the existing M03 ``InboundAuthority``
    through ``authorization_gate.SourceAuthorizationGate``. Earlier revisions
    exposed ``is_trusted_origin``/``auth_token``/``proof_signature`` on this
    object; because any caller could set them they were removed rather than
    left in place as an authorisation-looking API.
    """
    scope_id: str
    carrier_message_id: str
    file_key: str
    resource_type: str = "file"
    caller_principal: Optional[str] = None

    def __post_init__(self):
        validate_safe_identifier(self.scope_id, "SCOPE_ID")
        validate_safe_identifier(self.carrier_message_id, "CARRIER_MESSAGE_ID")
        validate_safe_identifier(self.file_key, "FILE_KEY")


@dataclass(frozen=True)
class FeishuResourceRef:
    """Represents a multimodal resource (attachment/image) carried by a Feishu message."""
    carrier_message_id: str
    file_key: str
    resource_type: str  # 'file' | 'image'
    file_name: str
    ordinal: int = 0
    download_state: str = "REFERENCE_ONLY"
    local_storage_path: Optional[Path] = None
    byte_size: Optional[int] = None
    content_sha256: Optional[str] = None
    mime_type: Optional[str] = None
    error_code: Optional[str] = None
    retryable: bool = False
    # Opaque L1 registration id for the published object, content-derived.
    storage_ref_id: Optional[str] = None

    def __post_init__(self):
        if not self.carrier_message_id:
            raise ValueError("CARRIER_MESSAGE_ID_REQUIRED")
        if not self.file_key:
            raise ValueError("FILE_KEY_REQUIRED")
        if self.resource_type not in RESOURCE_TYPES:
            raise ValueError(f"INVALID_RESOURCE_TYPE: {self.resource_type}")
        if self.download_state not in DOWNLOAD_STATES:
            raise ValueError(f"INVALID_DOWNLOAD_STATE: {self.download_state}")
        if self.ordinal < 0:
            raise ValueError("ORDINAL_MUST_BE_NON_NEGATIVE")
        if self.download_state == "DOWNLOADED_VERIFIED":
            if self.local_storage_path is None or self.content_sha256 is None or self.byte_size is None:
                raise ValueError("DOWNLOADED_VERIFIED_REQUIRES_PATH_SIZE_AND_SHA256")

    def with_download_result(self, *, state: str, local_path: Optional[Path] = None,
                             byte_size: Optional[int] = None, sha256: Optional[str] = None,
                             mime: Optional[str] = None, error_code: Optional[str] = None,
                             retryable: bool = False,
                             storage_ref_id: Optional[str] = None) -> "FeishuResourceRef":
        return FeishuResourceRef(
            carrier_message_id=self.carrier_message_id,
            file_key=self.file_key,
            resource_type=self.resource_type,
            file_name=self.file_name,
            ordinal=self.ordinal,
            download_state=state,
            local_storage_path=local_path,
            byte_size=byte_size,
            content_sha256=sha256,
            mime_type=mime,
            error_code=error_code,
            retryable=retryable,
            storage_ref_id=storage_ref_id,
        )

    def to_dict(self) -> dict:
        return {
            "carrier_message_id": self.carrier_message_id,
            "file_key": self.file_key,
            "resource_type": self.resource_type,
            "file_name": self.file_name,
            "ordinal": self.ordinal,
            "download_state": self.download_state,
            "local_storage_path": str(self.local_storage_path) if self.local_storage_path else None,
            "byte_size": self.byte_size,
            "content_sha256": self.content_sha256,
            "mime_type": self.mime_type,
            "error_code": self.error_code,
            "retryable": self.retryable,
            "storage_ref_id": self.storage_ref_id,
        }


@dataclass(frozen=True)
class FeishuRawMessage:
    """Normalized Feishu message evidence retaining exact platform provenance."""
    message_id: str
    chat_id: str
    chat_type: str  # 'p2p' | 'group'
    sender_open_id: str
    sender_type: str  # 'user' | 'app'
    msg_type: str  # 'text', 'file', 'image', 'post', etc.
    content_text: str
    raw_content_json: str
    create_time_ms: int
    update_time_ms: Optional[int] = None
    deleted: bool = False
    updated: bool = False
    root_id: Optional[str] = None
    parent_id: Optional[str] = None
    thread_id: Optional[str] = None
    # Platform revision evidence only. None means UNKNOWN: this adapter never
    # infers an edit count from ``updated`` or from two differing timestamps.
    source_revision: Optional[int] = None
    source_version: Optional[int] = None
    resources: Tuple[FeishuResourceRef, ...] = field(default_factory=tuple)

    def __post_init__(self):
        if not self.message_id:
            raise ValueError("MESSAGE_ID_REQUIRED")
        if not self.chat_id:
            raise ValueError("CHAT_ID_REQUIRED")
        if self.chat_type not in ("p2p", "group"):
            raise ValueError(f"INVALID_CHAT_TYPE: {self.chat_type}")
        if not self.sender_open_id:
            raise ValueError("SENDER_OPEN_ID_REQUIRED")
        if self.create_time_ms < 0:
            raise ValueError("CREATE_TIME_MUST_BE_NON_NEGATIVE")
        if self.source_revision is not None and (
                type(self.source_revision) is not int or self.source_revision < 1):
            raise ValueError("SOURCE_REVISION_INVALID")

    def to_dict(self) -> dict:
        return {
            "message_id": self.message_id,
            "chat_id": self.chat_id,
            "chat_type": self.chat_type,
            "sender_open_id": self.sender_open_id,
            "sender_type": self.sender_type,
            "msg_type": self.msg_type,
            "content_text": self.content_text,
            "raw_content_json": self.raw_content_json,
            "create_time_ms": self.create_time_ms,
            "update_time_ms": self.update_time_ms,
            "deleted": self.deleted,
            "updated": self.updated,
            "root_id": self.root_id,
            "parent_id": self.parent_id,
            "thread_id": self.thread_id,
            "source_revision": self.source_revision,
            "source_version": self.source_version,
            "resources": [r.to_dict() for r in self.resources],
        }


@dataclass(frozen=True)
class FeishuThread:
    """Represents a coherent topic/thread topology in Feishu.

    ``root_state`` is the honest statement about the platform root:
      VERIFIED      - the root message was obtained from the platform and its
                      identity matches the thread's declared root.
      ROOT_MISSING  - the thread listing carries replies but the root could not
                      be read. ``root_message`` stays None; a reply is never
                      promoted to root and ``coverage`` is at best PARTIAL.
      NOT_APPLICABLE- the thread produced no messages at all.
    """
    thread_id: str
    chat_id: str
    root_message: Optional[FeishuRawMessage]
    replies: Tuple[FeishuRawMessage, ...]
    authors: Tuple[str, ...]
    all_resources: Tuple[FeishuResourceRef, ...]
    coverage: str = "COMPLETE"  # 'COMPLETE' | 'PARTIAL'
    has_more: bool = False
    next_page_token: Optional[str] = None
    missing_report: Optional[str] = None
    root_state: str = "VERIFIED"
    excluded_rows: tuple = ()
    history_pages: tuple = ()

    def __post_init__(self):
        if self.root_state not in ("VERIFIED", "ROOT_MISSING", "ROOT_AMBIGUOUS",
                                   "NOT_APPLICABLE"):
            raise ValueError(f"INVALID_ROOT_STATE: {self.root_state}")
        if self.root_state in ("ROOT_MISSING", "ROOT_AMBIGUOUS") and self.root_message is not None:
            raise ValueError("ROOT_UNPROVEN_MUST_NOT_CARRY_A_ROOT")
        if self.root_state in ("ROOT_MISSING", "ROOT_AMBIGUOUS") and self.coverage == "COMPLETE":
            raise ValueError("ROOT_UNPROVEN_MUST_REPORT_PARTIAL")

    @property
    def total_messages(self) -> int:
        return (1 if self.root_message else 0) + len(self.replies)

    def to_dict(self) -> dict:
        result = {
            "thread_id": self.thread_id,
            "chat_id": self.chat_id,
            "root_message": self.root_message.to_dict() if self.root_message else None,
            "root_state": self.root_state,
            "replies": [r.to_dict() for r in self.replies],
            "authors": list(self.authors),
            "all_resources": [res.to_dict() for res in self.all_resources],
            "total_messages": self.total_messages,
            "coverage": self.coverage,
            "has_more": self.has_more,
            "next_page_token": self.next_page_token,
            "missing_report": self.missing_report,
        }
        if self.excluded_rows or self.history_pages:
            result["excluded_rows"] = [asdict(row) for row in self.excluded_rows]
            result["history_pages"] = [asdict(page) for page in self.history_pages]
        return result


@dataclass(frozen=True)
class PageResult:
    """Encapsulates a paginated query result from Feishu IM message API.

    ``authorization_state`` records *why* a page is empty. A page returned
    without a trusted READ grant is ``DENIED_NO_TRUSTED_AUTHORITY`` and must not
    be read as "this chat has no messages".
    """
    items: Tuple[FeishuRawMessage, ...]
    has_more: bool
    page_token: Optional[str] = None
    authorization_state: str = "GRANTED"
    coverage: str = "COMPLETE"
    excluded_rows: tuple = ()
    page_provenance: object = None
