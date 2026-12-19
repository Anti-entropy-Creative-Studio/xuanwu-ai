"""Offline M4 Feishu Ingress Integration Coordinator.

Wires Feishu SDK/Webhook capture -> M03 Capture/Reply authorities -> L1 Raw
(FiveTypeStorage + ChatShardStore) in an isolated test boundary without
starting a production host, mutating M03 ACL, altering L1 SQLite DDL, or
invoking the formal Outbox owner.
"""
from __future__ import annotations

from collections import defaultdict, deque
from contextlib import closing
from dataclasses import asdict, dataclass, replace
import hashlib
import hmac
import json
import re
import sqlite3
import threading
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

try:
    from integration.business_b.automatic_inbound_host import (
        AutomaticIngestHold,
        AutomaticRawConfig,
        AutomaticRawInboundHost,
    )
except ImportError:
    class AutomaticIngestHold(RuntimeError):
        pass

    class AutomaticRawConfig:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.args = args
            self.kwargs = dict(kwargs)

    class AutomaticRawInboundHost:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.args = args
            self.kwargs = dict(kwargs)

try:
    from m03_registration.governance_fence import GovernanceFenceError
except ImportError:
    class GovernanceFenceError(PermissionError):
        pass

try:
    from scripts.studio_automatic_raw_host import (
        assemble_installed_sdk_local_webhook_host,
        assemble_local_webhook_host,
    )
except ImportError:
    def assemble_installed_sdk_local_webhook_host(*args: Any, **kwargs: Any) -> Any:
        _ = (args, kwargs)
        raise RuntimeError("PERSONAL_SOLO_USES_WS_LONG_CONNECTION")

    def assemble_local_webhook_host(*args: Any, **kwargs: Any) -> Any:
        _ = (args, kwargs)
        raise RuntimeError("PERSONAL_SOLO_USES_WS_LONG_CONNECTION")
from xcsoa_runtime.evidence.l1.five_type_storage import (
    SYNTHETIC_PLATFORM_WITNESS, UNOBSERVED_PLATFORM_ACK,
    StorageHold, _platform_report,
)
from xcsoa_runtime.channels.feishu.feishu_live_ingest import M03MetadataUnavailable
from xcsoa_runtime.auth import (
    AccessDenied,
    AuthContext,
    FeishuCaptureAuthority,
    FeishuCaptureBinding,
    FeishuOwnerReplyAuthority,
    InboundAuthority,
    Verdict,
    identifier,
    utc_ms,
)
from xcsoa_runtime.channels.feishu.feishu_reply_gate import (
    ReplyGatePolicy,
    _allowed,
    _json,
    _mentioned,
)
from xcsoa_runtime.channels.feishu.feishu_runtime_adapter import (
    CaptureAdmission,
    FeishuCaptureAdapter,
)
from xcsoa_runtime.channels.feishu.feishu_sandbox import (
    SandboxRejected,
    verify_webhook_signature,
)
from xcsoa_runtime.channels.feishu.message_resources.content_parser import (
    _post_content, parse_message_content,
)
from xcsoa_runtime.channels.feishu.message_resources.thread_topology_parser import (
    evaluate_inbound_gate,
)
from xcsoa_runtime.evidence.l1.l1_bridge import to_l1_origin_from_envelope


class TopologyIdentityError(ValueError):
    """Raised when a Topic Root or Thread Reply carries incoherent/cross-chat refs."""


@dataclass(frozen=True)
class ResourceOccurrence:
    """Occurrence-level resource identity preserving repeated same-key order in a message."""

    occurrence_id: str
    message_id: str
    chat_id: str
    thread_id: Optional[str]
    root_id: Optional[str]
    parent_id: Optional[str]
    sender_open_id: str
    ordinal: int
    file_key: str
    resource_type: str
    file_name: str
    is_duplicate_key_occurrence: bool
    primary_key_ordinal: int


@dataclass(frozen=True)
class TopicThreadClassification:
    """Topology and multi-author summary for an inbound message."""

    message_id: str
    chat_id: str
    thread_id: Optional[str]
    root_id: Optional[str]
    parent_id: Optional[str]
    sender_open_id: str
    role: str
    root_message_id: Optional[str]
    authors_in_thread: Tuple[str, ...]
    author_count_in_thread: int


@dataclass(frozen=True)
class ReplyGateOutcome:
    """Explicit separation between L1 silent ingest and Reply/Outbox eligibility."""

    gate_reason: str
    reply_requested: bool
    reply_allowed: bool
    m03_reply_permitted: bool
    work_dispatched: bool
    outbox_dispatched: bool
    outbox_intent: Optional[str]
    blocked_reason: Optional[str]


_DUPLICATE_REPLY_GATE = ReplyGateOutcome(
    gate_reason="DUPLICATE_EVENT_REPLY_SUPPRESSED",
    reply_requested=False,
    reply_allowed=False,
    m03_reply_permitted=False,
    work_dispatched=False,
    outbox_dispatched=False,
    outbox_intent=None,
    blocked_reason="DUPLICATE_DELIVERY_SUPPRESSED",
)


@dataclass(frozen=True)
class LifecycleEventFrame:
    """Verified offline representation of Feishu edit/recall lifecycle webhooks."""

    event_id: str
    event_type: str
    message_id: str
    chat_id: str
    sender_open_id: str
    event_time_ms: int
    payload_hash: str
    raw_content_type: str
    raw_content: Optional[str]
    content_text: str
    recall_type: Optional[str] = None
    upstream_capture_supported: bool = False


REDELIVERY_WINDOW_STATES = frozenset({"UNKNOWN", "OPEN", "EXPIRED",
                                      "CLOSED_BY_PLATFORM_ACK"})
LIVE_PLATFORM_CONFIRMED = "LIVE_PLATFORM_CONFIRMED"


@dataclass(frozen=True)
class PlatformAckObservation:
    """An independently witnessed platform ACK/NACK, never a callback return.

    The default is deliberately ``UNKNOWN``: a webhook handler returning HTTP
    200, a consumer returning a value or a WebSocket frame being consumed says
    nothing about whether Feishu acknowledged the event or whether its
    redelivery window is still open.
    """

    event_id: str
    transport: str
    state: str
    source: str
    observed_at_ms: Optional[int]
    redelivery_window_state: str
    redelivery_deadline_ms: Optional[int]
    qualification: str
    inferred_from_callback_return: bool
    witness_ref: Optional[str]
    schema: str = "PlatformAckObservationV1"
    reported_state: str = "UNKNOWN"
    reported_window_state: str = "UNKNOWN"
    reported_deadline_ms: Optional[int] = None
    history_status: str = "UNKNOWN"
    payload_hash: Optional[str] = None
    message_id: Optional[str] = None


@dataclass(frozen=True)
class CaptureEvidenceGap:
    """An explicit difference between delivery evidence and L1 body evidence."""

    event_id: str
    message_id: Optional[str]
    chat_id: Optional[str]
    payload_hash: Optional[str]
    transport: str
    gap_kind: str
    l1_capture_status: str
    application_acknowledged: bool
    platform_ack_state: str
    platform_acked_without_capture: bool
    f14_delivery_class: str
    error_code: Optional[str]
    detail: Optional[str]
    schema: str = "CaptureEvidenceGapV1"
    reported_ack_without_capture: bool = False


def normalize_platform_ack_witness(
    witness: Any,
    *,
    event_id: str,
    transport: str,
    is_synthetic_provider: bool = True,
) -> PlatformAckObservation:
    """Normalize one independent platform-ACK witness.

    ``witness is None`` means "not observed". Every callback/return-shaped
    source is refused outright: those values describe what *our* consumer did,
    not what the platform committed. A synthetic provider can never qualify as
    ``LIVE_PLATFORM_CONFIRMED`` even if its dictionary claims so.
    """
    if type(event_id) is not str or not event_id:
        raise ValueError("PLATFORM_ACK_EVENT_ID_REQUIRED")
    if type(transport) is not str or not transport:
        raise ValueError("PLATFORM_ACK_TRANSPORT_REQUIRED")
    if witness is None:
        return PlatformAckObservation(
            event_id=event_id, transport=transport, state="UNKNOWN",
            source="NOT_OBSERVED", observed_at_ms=None,
            redelivery_window_state="UNKNOWN", redelivery_deadline_ms=None,
            qualification=UNOBSERVED_PLATFORM_ACK,
            inferred_from_callback_return=False, witness_ref=None)
    if type(witness) is PlatformAckObservation:
        witness = asdict(witness)
    if type(witness) is not dict:
        raise ValueError("PLATFORM_ACK_OBSERVATION_INVALID")
    if witness.get("event_id", event_id) != event_id or witness.get("transport", transport) != transport:
        raise ValueError("PLATFORM_ACK_IDENTITY_CONFLICT")
    source = witness.get("source", "UNKNOWN")
    if type(source) is not str:
        raise ValueError("PLATFORM_ACK_SOURCE_INVALID")
    state, qualification = _platform_report(witness, synthetic=is_synthetic_provider)
    window = witness.get("reported_window_state", witness.get("redelivery_window_state", "UNKNOWN"))
    if window not in REDELIVERY_WINDOW_STATES:
        raise ValueError("PLATFORM_REDELIVERY_WINDOW_STATE_INVALID")
    observed_at = witness.get("observed_at_ms")
    if observed_at is not None and (type(observed_at) is not int or observed_at < 0):
        raise ValueError("PLATFORM_ACK_OBSERVED_AT_INVALID")
    deadline = witness.get("reported_deadline_ms", witness.get("redelivery_deadline_ms"))
    if deadline is not None and (type(deadline) is not int or deadline < 0):
        raise ValueError("PLATFORM_REDELIVERY_DEADLINE_INVALID")
    witness_ref = witness.get("witness_ref")
    if witness_ref is not None and type(witness_ref) is not str:
        raise ValueError("PLATFORM_ACK_WITNESS_REF_INVALID")
    return PlatformAckObservation(
        event_id=event_id, transport=transport, state="UNKNOWN", reported_state=state, source=source,
        payload_hash=witness.get("payload_hash"), message_id=witness.get("message_id"),
        reported_window_state=window, reported_deadline_ms=deadline,
        observed_at_ms=observed_at, redelivery_window_state="UNKNOWN",
        redelivery_deadline_ms=None, qualification=qualification,
        inferred_from_callback_return=False, witness_ref=witness_ref)


@dataclass(frozen=True)
class M4IngressLedgerEntry:
    """Structured ingest + error audit record for M4 acceptance verification."""

    event_id: str
    message_id: Optional[str]
    chat_id: str
    chat_type: Optional[str]
    event_type: str
    path: str
    outcome_status: str
    l1_intake_state: Optional[str]
    origin_present: bool
    origin_field_count: int
    reply_gate: Optional[ReplyGateOutcome]
    topology: Optional[TopicThreadClassification]
    occurrences: Tuple[ResourceOccurrence, ...]
    pending_resource_keys: Tuple[str, ...]
    error_code: Optional[str]
    upstream_delta_needed: Tuple[str, ...] = ()
    duplicate_delivery: bool = False
    application_ack: Optional[Dict[str, Any]] = None
    platform_ack: Optional[PlatformAckObservation] = None
    workspace_admission_state: str = "NOT_EVALUATED"
    business_completion_state: str = "NOT_ESTABLISHED_AT_INGRESS"
    f14_delivery_class: str = "CURRENT_WITHIN_WINDOW"
    capture_gap: Optional[CaptureEvidenceGap] = None


def _sender_id(message: Any) -> str:
    return (
        getattr(message, "sender_id", None)
        or getattr(message, "sender_open_id", None)
        or ""
    )


def _raw_post_items(raw_content):
    try:
        data = json.loads(raw_content)
    except (ValueError, TypeError):
        return ()
    return _post_content(data)[1] if isinstance(data, dict) else ()


def _extract_post_image_names(raw_content_str: Optional[str]) -> Dict[int, str]:
    return {i: name for i, (_, _, name, has_name) in enumerate(_raw_post_items(raw_content_str)) if has_name}


def extract_resource_occurrences(
    message: Any,
    *,
    raw_content_override: Optional[str] = None,
) -> Tuple[ResourceOccurrence, ...]:
    """Extract ordered occurrence records linking repeated post refs to L1 file_keys."""
    message_id = str(getattr(message, "message_id", ""))
    chat_id = str(getattr(message, "chat_id", ""))
    thread_id = getattr(message, "thread_id", None)
    root_id = getattr(message, "root_id", None)
    parent_id = getattr(message, "parent_id", None)
    sender_open_id = _sender_id(message)
    raw_content_type = _extract_raw_content_type(
        str(getattr(message, "raw_content_type", None) or getattr(message, "msg_type", None) or "text").strip()
    )
    raw_content = raw_content_override if raw_content_override is not None else (
        getattr(message, "raw_content", None) or getattr(message, "raw_content_json", None)
    )
    msg_resources = tuple(getattr(message, "resources", ()) or ())
    parsed = _raw_post_items(raw_content) if raw_content_type == "post" else ()
    if msg_resources and len(msg_resources) >= len(parsed) and (
            [r.file_key for r in msg_resources] != [item[0] for item in parsed]):
        # Signed resources remain authoritative for older/unsupported post shapes.
        parsed = ()

    raw_items: List[Tuple[str, str, str]] = []
    if parsed:
        by_key = defaultdict(deque)
        for resource in msg_resources:
            by_key[resource.file_key].append(resource)
        for key, kind, name, has_name in parsed:
            matches = by_key.get(key)
            if matches:
                resource = matches.popleft()
                kind = getattr(resource, "type", None) or getattr(resource, "resource_type", kind)
                if not has_name and resource.file_name:
                    name = resource.file_name
            raw_items.append((key, kind, name))
    else:
        for resource in msg_resources:
            kind = getattr(resource, "type", None) or getattr(resource, "resource_type", "file")
            raw_items.append((str(resource.file_key), str(kind), str(resource.file_name)))

    seen_first: Dict[str, int] = {}
    occurrences: List[ResourceOccurrence] = []
    for ordinal, (file_key, rtype, fname) in enumerate(raw_items):
        first = seen_first.setdefault(file_key, ordinal)
        occurrences.append(
            ResourceOccurrence(
                occurrence_id=f"{message_id}:occ:{ordinal}:{file_key}",
                message_id=message_id,
                chat_id=chat_id,
                thread_id=thread_id,
                root_id=root_id,
                parent_id=parent_id,
                sender_open_id=sender_open_id,
                ordinal=ordinal,
                file_key=file_key,
                resource_type=rtype,
                file_name=fname,
                is_duplicate_key_occurrence=(ordinal != first),
                primary_key_ordinal=first,
            )
        )
    return tuple(occurrences)


class ThreadTopologyIndex:
    """In-memory coherence index checking Topic Root / Thread Reply / Author bindings."""

    def __init__(self) -> None:
        self._msg_chat: Dict[str, str] = {}
        self._msg_thread: Dict[str, Optional[str]] = {}
        self._msg_sender: Dict[str, str] = {}
        self._thread_authors: Dict[str, List[str]] = {}

    def classify_and_validate(self, message: Any, *, record: bool = True) -> TopicThreadClassification:
        """Validate thread/root/parent coherence and return classified role & authors."""
        message_id = str(getattr(message, "message_id", ""))
        chat_id = str(getattr(message, "chat_id", ""))
        thread_id = getattr(message, "thread_id", None)
        root_id = getattr(message, "root_id", None)
        parent_id = getattr(message, "parent_id", None)
        sender = _sender_id(message)

        if message_id:
            known_chat = self._msg_chat.get(message_id)
            if known_chat is not None and known_chat != chat_id:
                raise TopologyIdentityError("MESSAGE_ID_CHAT_CONFLICT")
            known_sender = self._msg_sender.get(message_id)
            if known_sender and sender and known_sender != sender:
                raise TopologyIdentityError("MESSAGE_ID_SENDER_CONFLICT")

        if parent_id and not root_id:
            raise TopologyIdentityError("PARENT_WITHOUT_ROOT")
        if parent_id and parent_id == message_id:
            raise TopologyIdentityError("SELF_PARENT_REFERENCE")
        if root_id:
            known_chat = self._msg_chat.get(root_id)
            if known_chat is not None and known_chat != chat_id:
                raise TopologyIdentityError("CROSS_CHAT_THREAD_SPLICE")
            known_thread = self._msg_thread.get(root_id)
            if known_thread is not None and thread_id is not None and known_thread != thread_id:
                raise TopologyIdentityError("CROSS_THREAD_ID_MISMATCH")
        if parent_id:
            parent_chat = self._msg_chat.get(parent_id)
            if parent_chat is not None and parent_chat != chat_id:
                raise TopologyIdentityError("CROSS_CHAT_PARENT_SPLICE")

        if root_id and root_id != message_id:
            role = "THREAD_REPLY" if (parent_id is None or parent_id == root_id) else "NESTED_THREAD_REPLY"
            root_message_id: Optional[str] = root_id
        elif thread_id:
            role = "TOPIC_ROOT"
            root_message_id = message_id
        else:
            role = "CHAT_MESSAGE"
            root_message_id = None

        scope_key = thread_id or root_message_id or f"chat:{chat_id}:msg:{message_id}"
        authors = list(self._thread_authors.get(scope_key, ()))
        if sender and sender not in authors:
            authors.append(sender)
        if record:
            self._msg_chat[message_id] = chat_id
            self._msg_thread[message_id] = thread_id
            if sender:
                self._msg_sender[message_id] = sender
            self._thread_authors[scope_key] = authors
        return TopicThreadClassification(
            message_id=message_id,
            chat_id=chat_id,
            thread_id=thread_id,
            root_id=root_id,
            parent_id=parent_id,
            sender_open_id=sender,
            role=role,
            root_message_id=root_message_id,
            authors_in_thread=tuple(authors),
            author_count_in_thread=len(authors),
        )


def _extract_raw_content_type(raw_content_type: str) -> str:
    return (raw_content_type or "text").lower()


def evaluate_m4_reply_gate(
    envelope: Any,
    ctx: AuthContext,
    authority: Any,
    policy: ReplyGatePolicy,
    raw_body: Optional[bytes],
    *,
    inbound_authority: Optional[InboundAuthority] = None,
    inbound_ctx: Optional[AuthContext] = None,
    owner_reply_authority: Optional[FeishuOwnerReplyAuthority] = None,
    capture_adapter: Optional[FeishuCaptureAdapter] = None,
    is_recalled: bool = False,
    is_duplicate: bool = False,
    current_work_listener: bool = False,
    registered_group_followup: bool = False,
) -> ReplyGateOutcome:
    """Separate silent L1 ingest from Reply/Outbox triggers without weakening M03 ACL."""
    if getattr(envelope.message, "payload_hash_domain", None) == "FEISHU_HISTORY_ROW_SHA256":
        if (not envelope.message.history_reply_enabled or
                ctx.chat_type == "group" and policy.bot_open_id not in envelope.message.history_mention_ids):
            return ReplyGateOutcome("HISTORY_ARCHIVE_ONLY", False, False, False, False, False, None, None)
        current_work_listener = registered_group_followup = False
    if is_recalled:
        return ReplyGateOutcome(
            gate_reason="MESSAGE_RECALLED_INGEST_ONLY",
            reply_requested=False,
            reply_allowed=False,
            m03_reply_permitted=False,
            work_dispatched=False,
            outbox_dispatched=False,
            outbox_intent=None,
            blocked_reason="RECALLED_MESSAGE_SUPPRESSED",
        )
    if is_duplicate:
        return _DUPLICATE_REPLY_GATE

    msg = envelope.message
    chat_type = getattr(msg, "chat_type", None) or getattr(envelope, "chat_type", "group")
    mentioned = _mentioned(envelope, policy, raw_body)
    text_stripped = (getattr(msg, "content_text", "") or "").strip()

    if inbound_authority is not None and inbound_ctx is not None:
        inbound_decision = evaluate_inbound_gate(
            chat_id=msg.chat_id,
            message_id=msg.message_id,
            chat_type=chat_type,
            mentioned_bot=mentioned,
            auth_context=inbound_ctx,
            authority=inbound_authority,
        )
        if inbound_decision.ingest_decision != "INGEST_ALLOWED":
            return ReplyGateOutcome(
                gate_reason=inbound_decision.reason,
                reply_requested=False,
                reply_allowed=False,
                m03_reply_permitted=False,
                work_dispatched=False,
                outbox_dispatched=False,
                outbox_intent=None,
                blocked_reason=inbound_decision.reason,
            )

    # A configured command is interpreted before any reactive branch: p2p or a
    # bot mention must never lend ordinary REPLY authority to a command word.
    # The command decision and the reply decision stay two separate authorities.
    is_command = text_stripped in policy.commands
    if is_command and not _allowed(authority, ctx, "STATE_COMMAND"):
        return ReplyGateOutcome(
            gate_reason="COMMAND_NOT_AUTHORIZED",
            reply_requested=False,
            reply_allowed=False,
            m03_reply_permitted=False,
            work_dispatched=False,
            outbox_dispatched=False,
            outbox_intent=None,
            blocked_reason="STATE_COMMAND_NOT_AUTHORIZED",
        )

    if chat_type == "p2p" and policy.reply_private:
        requested, reason = True, "PRIVATE_REACTIVE"
    elif chat_type == "group" and policy.reply_mentions and mentioned:
        requested, reason = True, "BOT_MENTION"
    elif (chat_type == "group" and policy.reply_registered_scope
          and isinstance(authority, FeishuCaptureAuthority)
          and authority.registered_reply_matches(envelope)):
        requested, reason = True, "REGISTERED_REACTIVE_SCOPE"
    elif chat_type == "group" and registered_group_followup and policy.reply_mentions:
        requested, reason = True, "REGISTERED_GROUP_FOLLOWUP"
    elif chat_type == "group" and current_work_listener is True:
        # The original M4 bridge supplies this only after reading a durable
        # Work-bound incremental seal. All current M03/REPLY checks below still
        # apply; a listener is a trigger, never an authorization grant.
        requested, reason = True, "CURRENT_WORK_LISTENER"
    elif is_command:
        requested, reason = True, "AUTHORIZED_COMMAND"
    else:
        return ReplyGateOutcome(
            gate_reason="SILENT_INGEST",
            reply_requested=False,
            reply_allowed=False,
            m03_reply_permitted=False,
            work_dispatched=False,
            outbox_dispatched=False,
            outbox_intent=None,
            blocked_reason=None,
        )

    raw_type = _extract_raw_content_type(getattr(msg, "raw_content_type", "text"))
    image_eligible = (raw_type == 'image' and policy.static_image_work and
                      len(msg.resources) == 1 and msg.resources[0].type == 'image')
    document_eligible = (raw_type == 'file' and policy.document_work
                         and isinstance(authority, FeishuCaptureAuthority)
                         and authority.document_download_allowed(ctx))
    if not (image_eligible or document_eligible) and (raw_type not in ("text", "post") or (raw_type == "post" and not text_stripped)):
        return ReplyGateOutcome(
            gate_reason="ATTACHMENT_ARCHIVE_ONLY",
            reply_requested=requested,
            reply_allowed=False,
            m03_reply_permitted=False,
            work_dispatched=False,
            outbox_dispatched=False,
            outbox_intent=None,
            blocked_reason="NON_TEXT_ARCHIVE_ONLY",
        )

    m03_reply_permitted = False
    blocked_reason: Optional[str] = None
    outbox_intent: Optional[str] = None

    if isinstance(authority, FeishuOwnerReplyAuthority):
        if chat_type == "p2p":
            try:
                dec = authority.authorize(ctx, "REPLY", msg.chat_id)
                # A REPLY result counts only as a valid decision for this exact
                # context; a bare ALLOW flag is not proof of reply eligibility.
                m03_reply_permitted = bool(
                    authority.valid_decision(dec, ctx, "REPLY", msg.chat_id)
                    and dec.decision is Verdict.ALLOW
                )
                if not m03_reply_permitted:
                    blocked_reason = getattr(dec, "reason_code", "OWNER_REPLY_DENIED")
            except Exception as exc:
                m03_reply_permitted = False
                blocked_reason = f"OWNER_REPLY_DENIED:{type(exc).__name__}:{exc}"
        else:
            blocked_reason = "CAPTURE_AUTHORITY_NO_REPLY_GRANT"
            outbox_intent = f"DEFERRED_PENDING_M3_REPLY_GRANT:{reason}"
    elif isinstance(authority, FeishuCaptureAuthority):
        if authority.has_registered_replies:
            m03_reply_permitted = _allowed(authority, ctx, "REPLY")
            if not m03_reply_permitted:
                blocked_reason = "REGISTERED_REPLY_SCOPE_DENIED"
        elif chat_type == "p2p" and owner_reply_authority is not None:
            reply_adapter = getattr(owner_reply_authority, "capture_adapter", None) or capture_adapter
            if reply_adapter is None:
                blocked_reason = "OWNER_REPLY_ADAPTER_MISSING"
            else:
                try:
                    reply_ctx = owner_reply_authority.begin(envelope, reply_adapter)
                    dec = owner_reply_authority.authorize(reply_ctx, "REPLY", msg.chat_id)
                    m03_reply_permitted = bool(
                        owner_reply_authority.valid_decision(
                            dec, reply_ctx, "REPLY", msg.chat_id
                        )
                        and dec.decision is Verdict.ALLOW
                    )
                    if not m03_reply_permitted:
                        blocked_reason = getattr(dec, "reason_code", "OWNER_REPLY_DENIED")
                except Exception as exc:
                    m03_reply_permitted = False
                    blocked_reason = f"OWNER_REPLY_DENIED:{type(exc).__name__}:{exc}"
        elif chat_type == "group":
            if inbound_authority is not None and inbound_ctx is not None:
                try:
                    dec = inbound_authority.authorize(inbound_ctx, "REPLY", msg.chat_id)
                    m03_reply_permitted = bool(
                        inbound_authority.valid_decision(dec, inbound_ctx, "REPLY", msg.chat_id)
                        and dec.decision is Verdict.ALLOW
                    )
                    if not m03_reply_permitted:
                        blocked_reason = getattr(dec, "reason_code", "CAPTURE_AUTHORITY_NO_REPLY_GRANT")
                        outbox_intent = f"DEFERRED_PENDING_M3_REPLY_GRANT:{reason}"
                except Exception as exc:
                    m03_reply_permitted = False
                    blocked_reason = f"REPLY_AUTH_ERROR:{type(exc).__name__}"
                    outbox_intent = f"DEFERRED_PENDING_M3_REPLY_GRANT:{reason}"
            else:
                blocked_reason = "CAPTURE_AUTHORITY_NO_REPLY_GRANT"
                outbox_intent = f"DEFERRED_PENDING_M3_REPLY_GRANT:{reason}"
        else:
            blocked_reason = "P2P_OWNER_REPLY_GRANT_REQUIRED"
            outbox_intent = f"DEFERRED_PENDING_OWNER_GRANT:{reason}"
    elif isinstance(authority, InboundAuthority):
        # C07/C09: reply eligibility is always a fresh, valid REPLY decision on
        # this exact chat. A verified STATE_COMMAND never substitutes for REPLY,
        # so an authorised command alone can never become READY_FOR_FORMAL_OUTBOX.
        try:
            dec = authority.authorize(ctx, "REPLY", msg.chat_id)
            m03_reply_permitted = bool(
                authority.valid_decision(dec, ctx, "REPLY", msg.chat_id)
                and dec.decision is Verdict.ALLOW
            )
            if not m03_reply_permitted:
                blocked_reason = getattr(dec, "reason_code", "REPLY_POLICY_DENIED")
        except Exception as exc:
            m03_reply_permitted = False
            blocked_reason = f"REPLY_AUTH_ERROR:{type(exc).__name__}"
    else:
        blocked_reason = "UNSUPPORTED_AUTHORITY_FOR_REPLY"

    if m03_reply_permitted and outbox_intent is None:
        outbox_intent = f"READY_FOR_FORMAL_OUTBOX:{reason}"

    return ReplyGateOutcome(
        gate_reason=reason,
        reply_requested=requested,
        reply_allowed=m03_reply_permitted,
        m03_reply_permitted=m03_reply_permitted,
        work_dispatched=False,
        outbox_dispatched=False,
        outbox_intent=outbox_intent,
        blocked_reason=blocked_reason,
    )


def _lifecycle_event_time_ms(value: Any) -> int:
    if type(value) is int and value >= 0:
        return value
    if type(value) is str and re.fullmatch(r"[0-9]{1,16}", value):
        return int(value)
    raise SandboxRejected("EVENT_TIME_INVALID")


def verify_and_extract_lifecycle_webhook(
    raw_body: bytes,
    headers: Dict[str, str],
    *,
    binding: FeishuCaptureBinding,
    admission: Any,
    encryption_key: bytes,
    verification_token: Optional[str],
    clock: Any,
) -> LifecycleEventFrame:
    """Authenticate signed edit/recall webhooks whose event types FeishuCaptureAdapter rejects."""
    now_ms = int(utc_ms(clock))
    if type(binding) is not FeishuCaptureBinding or type(admission) is not CaptureAdmission:
        raise SandboxRejected("EXPLICIT_FEISHU_CAPTURE_CONFIGURATION_REQUIRED")
    admission.validate(now_ms)
    if binding.status != "ACTIVE":
        raise AccessDenied("BINDING_NOT_ACTIVE", Verdict.DENY)
    if not verify_webhook_signature(
        raw_body,
        headers,
        encryption_key=encryption_key,
        received_at_ms=now_ms,
    ):
        raise AccessDenied("FEISHU_SIGNATURE_OR_FRESHNESS", Verdict.DENY)
    payload = _json(raw_body.decode("utf-8"))
    if type(payload) is not dict or payload.get("schema") != "2.0":
        raise SandboxRejected("UNSUPPORTED_EVENT_ENVELOPE")
    header = payload.get("header")
    event = payload.get("event")
    if type(header) is not dict or type(event) is not dict:
        raise SandboxRejected("UNSUPPORTED_EVENT_ENVELOPE")
    if verification_token is not None:
        token = header.get("token")
        if type(token) is not str or not hmac.compare_digest(token, verification_token):
            raise AccessDenied("FEISHU_TOKEN_MISMATCH", Verdict.DENY)
    if header.get("tenant_key") != binding.tenant_id or header.get("app_id") != binding.app_id:
        raise SandboxRejected("EVENT_BINDING_OR_TYPE_MISMATCH")
    event_id = header.get("event_id")
    if not identifier(event_id):
        raise SandboxRejected("UNSUPPORTED_EVENT_ENVELOPE")
    event_type = header.get("event_type")
    if event_type not in ("im.message.recalled_v1", "im.message.message_edit_v1"):
        raise SandboxRejected("UNSUPPORTED_LIFECYCLE_EVENT_TYPE")

    sender = event.get("sender")
    if type(sender) is dict:
        sid = sender.get("sender_id")
        if type(sid) is not dict:
            raise SandboxRejected("SENDER_IDENTITY_UNRESOLVED")
        sender_open_id_value = sid.get("open_id")
        sender_tenant = sender.get("tenant_key")
        if sender_tenant is not None and sender_tenant != binding.tenant_id:
            raise SandboxRejected("SENDER_IDENTITY_UNRESOLVED")
    else:
        sender_open_id_value = event.get("operator_open_id")
    if not identifier(sender_open_id_value) or sender_open_id_value not in admission.approved_senders:
        raise AccessDenied("SENDER_NOT_IN_CAPTURE_ADMISSION", Verdict.DENY)
    sender_open_id = sender_open_id_value

    msg = event.get("message") if type(event.get("message")) is dict else event
    chat_id_value = msg.get("chat_id") if "chat_id" in msg else event.get("chat_id")
    message_id_value = msg.get("message_id") if "message_id" in msg else event.get("message_id")
    if (not identifier(message_id_value) or not identifier(chat_id_value)
            or chat_id_value != admission.chat_id):
        raise AccessDenied("CHAT_SCOPE_MISMATCH", Verdict.DENY)
    chat_id = chat_id_value
    message_id = message_id_value

    payload_hash = hashlib.sha256(raw_body).hexdigest()
    raw_type_value = msg.get("message_type")
    if raw_type_value is not None and type(raw_type_value) is not str:
        raise SandboxRejected("MESSAGE_SHAPE_UNSUPPORTED")
    raw_content_type = raw_type_value or ("recalled" if event_type == "im.message.recalled_v1" else "text")
    raw_content_value = msg.get("content")
    if raw_content_value is not None and type(raw_content_value) is not str:
        raise SandboxRejected("TEXT_CONTENT_INVALID")
    raw_content = raw_content_value
    content_text = ""
    if event_type == "im.message.message_edit_v1" and raw_content is not None:
        content_text, _ = parse_message_content(message_id, raw_content_type, raw_content)
    event_time_ms = now_ms
    for candidate in (msg.get("update_time"), event.get("recall_time"), header.get("create_time")):
        if candidate is not None:
            event_time_ms = _lifecycle_event_time_ms(candidate)
            break
    recall_value = event.get("recall_type")
    return LifecycleEventFrame(
        event_id=event_id,
        event_type=event_type,
        message_id=message_id,
        chat_id=chat_id,
        sender_open_id=sender_open_id,
        event_time_ms=event_time_ms,
        payload_hash=payload_hash,
        raw_content_type=raw_content_type,
        raw_content=raw_content,
        content_text=content_text,
        recall_type=recall_value if event_type == "im.message.recalled_v1" and type(recall_value) is str and recall_value else None,
        upstream_capture_supported=False,
    )


class M4FeishuIngressCoordinator:
    """Offline M4 ingress integration harness composing existing Host, M03, and L1 Raw."""

    def __init__(
        self,
        *,
        config: AutomaticRawConfig,
        capture_adapter: FeishuCaptureAdapter,
        authority: Any,
        storage: Any,
        reply_policy: ReplyGatePolicy,
        encryption_key: bytes,
        verification_token: Optional[str] = None,
        use_installed_sdk: bool = False,
        sdk_dispatcher_factory: Optional[Callable[[Callable[[Any], None]], Any]] = None,
        sdk_request_factory: Optional[Callable[..., Any]] = None,
        resource_bytes_provider: Optional[Callable[[Any], Optional[Dict[str, bytes]]]] = None,
        inbound_authority: Optional[InboundAuthority] = None,
        inbound_ctx_provider: Optional[Callable[[Any], Optional[AuthContext]]] = None,
        owner_reply_authority: Optional[FeishuOwnerReplyAuthority] = None,
        reply_intent_observer: Optional[Callable[[AuthContext, ReplyGateOutcome], None]] = None,
        lifecycle_sink: Optional[Callable[[LifecycleEventFrame], Dict[str, Any]]] = None,
        committed_intake_observer: Optional[Callable[[AuthContext, Dict[str, Any], ReplyGateOutcome], Any]] = None,
        platform_ack_observer: Optional[Callable[[bytes, str], Any]] = None,
    ) -> None:
        self.capture_adapter = capture_adapter
        self.authority = authority
        self.storage = storage
        self.reply_policy = reply_policy
        self.group_followup = None
        self.encryption_key = encryption_key
        self.verification_token = verification_token
        self.resource_bytes_provider = resource_bytes_provider
        self.inbound_authority = inbound_authority
        self.inbound_ctx_provider = inbound_ctx_provider
        self.owner_reply_authority = owner_reply_authority
        self.reply_intent_observer = reply_intent_observer
        self.lifecycle_sink = lifecycle_sink
        if committed_intake_observer is not None and not callable(committed_intake_observer):
            raise ValueError('EXPLICIT_COMMITTED_INTAKE_OBSERVER_REQUIRED')
        self.committed_intake_observer = committed_intake_observer
        if platform_ack_observer is not None and not callable(platform_ack_observer):
            raise ValueError('EXPLICIT_PLATFORM_ACK_OBSERVER_REQUIRED')
        self.platform_ack_observer = platform_ack_observer

        self.topology = ThreadTopologyIndex()
        self.ledger: List[M4IngressLedgerEntry] = []
        self.error_ledger: List[Dict[str, Any]] = []
        self.unbound_retained: List[Dict[str, Any]] = []
        self.reply_intents: List[Tuple[str, ReplyGateOutcome]] = []
        self._committed_events: Dict[Tuple[str, str], str] = {}
        self._active_call: Optional[Dict[str, Any]] = None
        self.use_installed_sdk = use_installed_sdk
        self._live01_input = None
        self._live01_delivery = None
        self._live01_lock = threading.Lock()

        if use_installed_sdk and sdk_dispatcher_factory is None:
            app = assemble_installed_sdk_local_webhook_host(
                config=config,
                capture_adapter=capture_adapter,
                authority=authority,
                consume=self._consume_authenticated,
                encryption_key=encryption_key,
                verification_token=verification_token or "",
                retain_unbound=self._retain_unbound_handler,
            )
            self.host = getattr(app, "ingress", app)
        else:
            built = assemble_local_webhook_host(
                config=config,
                capture_adapter=capture_adapter,
                authority=authority,
                consume=self._consume_authenticated,
                sdk_dispatcher_factory=sdk_dispatcher_factory,
                sdk_request_factory=sdk_request_factory,
                retain_unbound=self._retain_unbound_handler,
            )
            self.host = getattr(built, "ingress", built)

        if getattr(storage, "delivery_history_available", False):
            self.reconcile_platform_acks()

    def _lazy_dict(self, name: str) -> Dict[str, Any]:
        store = self.__dict__.get(name)
        if store is None:
            store = {}
            self.__dict__[name] = store
        return store

    @property
    def _captured_events(self) -> set:
        """Durable-capture facts per delivery, separate from committed Work."""
        return self.__dict__.setdefault("_captured_events_store", set())

    @property
    def missing_capture_gaps(self) -> Dict[str, CaptureEvidenceGap]:
        return self._lazy_dict("_missing_capture_gaps_store")

    @property
    def resolved_capture_gaps(self) -> Dict[str, Dict[str, Any]]:
        return self._lazy_dict("_resolved_capture_gaps_store")

    @property
    def _platform_ack_observations(self) -> Dict[str, PlatformAckObservation]:
        return self._lazy_dict("_platform_ack_observations_store")

    @property
    def _unsettled_deliveries(self) -> Dict[Any, str]:
        return self._lazy_dict("_unsettled_deliveries_store")

    def record_platform_ack_observation(
        self,
        witness: Any,
        *,
        event_id: Optional[str] = None,
        transport: str = "UNKNOWN",
        raw_body: Optional[bytes] = None,
        is_synthetic_provider: bool = True,
    ) -> PlatformAckObservation:
        """Retain a scoped transport report for comparison with L1 capture."""
        if event_id is None and raw_body is not None:
            event_id = self._peek_field(raw_body, "event_id") or None
        if event_id is None:
            raise ValueError("PLATFORM_ACK_EVENT_ID_REQUIRED")
        observation = normalize_platform_ack_witness(
            witness, event_id=event_id, transport=transport,
            is_synthetic_provider=is_synthetic_provider)
        if observation.reported_state != "UNKNOWN":
            scope = getattr(getattr(self.storage, "session", None), "chat_id", None)
            if type(witness) is dict and witness.get("chat_id", scope) != scope:
                raise ValueError("PLATFORM_ACK_SCOPE_CONFLICT")
            if raw_body is not None:
                if (self._peek_field(raw_body, "event_id") != event_id
                        or self._peek_msg_field(raw_body, "chat_id") != scope):
                    raise ValueError("PLATFORM_ACK_SCOPE_CONFLICT")
                body_hash = hashlib.sha256(raw_body).hexdigest()
                message_id = self._peek_msg_field(raw_body, "message_id")
                if (observation.payload_hash not in (None, body_hash)
                        or observation.message_id not in (None, message_id)):
                    raise ValueError("PLATFORM_ACK_IDENTITY_CONFLICT")
                observation = replace(observation, payload_hash=body_hash, message_id=message_id)
        if observation.reported_state == "UNKNOWN":
            return self._platform_ack_observations.get(event_id, observation)
        remember = getattr(self.storage, "remember_delivery_evidence", None)
        if remember is not None:
            stored = remember(event_id, "platform", asdict(observation))
            observation = replace(PlatformAckObservation(**stored), history_status="RECOVERY_RECORDED")
        self._platform_ack_observations[event_id] = observation
        gap = self.missing_capture_gaps.get(event_id)
        if gap is not None:
            self.missing_capture_gaps[event_id] = replace(gap,
                payload_hash=observation.payload_hash or gap.payload_hash,
                message_id=observation.message_id or gap.message_id)
        return observation

    def _record_delivery_platform_ack(
        self,
        raw_body: bytes,
        witness: Any,
        *,
        transport: str,
        call: Dict[str, Any],
    ) -> Optional[PlatformAckObservation]:
        event_id = self._peek_field(raw_body, "event_id") or None
        if event_id is None:
            return None
        supplied = witness
        if supplied is None and self.platform_ack_observer is not None:
            try:
                supplied = self.platform_ack_observer(raw_body, transport)
            except Exception as exc:  # an observer outage is UNKNOWN, not an ACK
                self._record_error("PLATFORM_ACK_OBSERVER_UNAVAILABLE",
                                   f"{type(exc).__name__}:{exc}", raw_body=raw_body)
                supplied = None
        try:
            observation = self.record_platform_ack_observation(
                supplied, event_id=event_id, transport=transport, raw_body=raw_body)
        except (ValueError, TypeError) as exc:
            self._record_error("PLATFORM_ACK_WITNESS_REJECTED", str(exc), raw_body=raw_body)
            raise
        call["platform_ack"] = observation
        return observation

    def _inspect_capture(self, event_id: Optional[str], *, payload_hash: Optional[str] = None,
                         message_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        inspect = getattr(self.storage, "inspect_application_capture", None)
        if not callable(inspect) or not event_id:
            return None
        try:
            return inspect(event_id=event_id, payload_hash=payload_hash,
                           message_id=message_id)
        except (StorageHold, OSError, ValueError, KeyError):
            return dict(schema="ApplicationCaptureInspectionV1", event_id=event_id,
                        status="CAPTURE_CORRUPT_OR_MISMATCH", acknowledged=False,
                        application_ack=None, capture_receipt=None,
                        permission_effect="NONE", content_disclosed=False)

    def _verified_application_ack(self, intake_res: Dict[str, Any],
                                  envelope: Any) -> Optional[Dict[str, Any]]:
        event_id = getattr(envelope, "event_id", None)
        message = getattr(envelope, "message", None)
        inspection = self._inspect_capture(
            event_id, payload_hash=getattr(envelope, "payload_hash", None),
            message_id=getattr(message, "message_id", None))
        if inspection is None:
            return None
        ack = inspection.get("application_ack")
        if not inspection.get("acknowledged") or not ack or not ack.get("acknowledged"):
            raise StorageHold("CAPTURE_BODY_MISSING_OR_MISMATCH")
        supplied = intake_res.get("application_ack")
        if supplied is not None and supplied != ack:
            raise StorageHold("CAPTURE_READBACK_MISMATCH")
        return ack

    def _resolve_capture_gap(self, event_id: Optional[str], application_ack: Optional[Dict[str, Any]],
                             f14_delivery_class: str) -> None:
        if not event_id or not application_ack or not application_ack.get("acknowledged"):
            return
        missing = self.missing_capture_gaps
        gap = missing.get(event_id)
        if (gap is not None and gap.reported_ack_without_capture
                and getattr(self.storage, "delivery_history_available", False)):
            unreadable = []
            current = self.storage.delivery_evidence("platform", event_id, unreadable=unreadable).get(event_id)
            if unreadable or current is None:
                return
            gap = replace(gap, payload_hash=current.get("payload_hash") or gap.payload_hash,
                          message_id=current.get("message_id") or gap.message_id)
            missing[event_id] = gap
        if (gap is not None and gap.payload_hash in (None, application_ack["authenticated_payload_hash"])
                and gap.message_id in (None, application_ack["message_id"])):
            del missing[event_id]
            self.resolved_capture_gaps[event_id] = dict(
                event_id=event_id, gap_kind="CAPTURE_GAP_RESOLVED",
                source_gap_kind=gap.gap_kind, application_ack=application_ack,
                f14_delivery_class=f14_delivery_class,
                resolution="LEGITIMATE_REDELIVERY_COMPLETED_L1_BODY_CAPTURE")

    def _capture_gap(self, *, event_id: str, message_id: Optional[str],
                     chat_id: Optional[str], payload_hash: Optional[str],
                     transport: str, gap_kind: str, inspection: Optional[Dict[str, Any]],
                     f14_delivery_class: str, error_code: Optional[str],
                     detail: Optional[str],
                     application_ack: Optional[Dict[str, Any]] = None) -> CaptureEvidenceGap:
        platform_ack = self._platform_ack_observations.get(event_id)
        platform_state = platform_ack.state if platform_ack is not None else "UNKNOWN"
        ack = application_ack if application_ack is not None else (inspection or {}).get(
            "application_ack")
        acknowledged = bool(ack and ack.get("acknowledged"))
        return CaptureEvidenceGap(
            event_id=event_id, message_id=message_id, chat_id=chat_id,
            payload_hash=payload_hash, transport=transport, gap_kind=gap_kind,
            l1_capture_status=(inspection or {}).get("status", "INSPECTION_UNAVAILABLE"),
            application_acknowledged=acknowledged, platform_ack_state=platform_state,
            platform_acked_without_capture=False,
            reported_ack_without_capture=bool(platform_ack and not acknowledged
                and platform_ack.reported_state == "PLATFORM_ACK_OBSERVED"),
            f14_delivery_class=f14_delivery_class, error_code=error_code,
            detail=detail)

    def _rejected_delivery_class(self, error: BaseException, raw_body=None, headers=None) -> str:
        code = str(getattr(error, "reason_code", None) or error)
        if "SIGNATURE_OR_FRESHNESS" in code:
            timestamp = next((v for k, v in (headers or {}).items()
                              if k.lower() == "x-lark-request-timestamp"), None)
            if not isinstance(timestamp, str) or not re.fullmatch(r"[0-9]{1,13}", timestamp):
                return "UNKNOWN"
            stamp = int(timestamp) * 1000
            if (utc_ms(self.capture_adapter.clock) - stamp > 300000 and
                    verify_webhook_signature(raw_body, headers, encryption_key=self.encryption_key,
                                             received_at_ms=stamp)):
                return "LATE_FIRST_DELIVERY_UNCAPTURED"
            return "UNKNOWN"
        if any(token in code for token in ("EXPIRED", "EVENT_TOO_OLD", "STALE_DELIVERY")):
            return "LATE_FIRST_DELIVERY_UNCAPTURED"
        if any(token in code for token in ("FRESHNESS", "OUTSIDE_WINDOW", "RETENTION_NOT_ADMITTED", "REPLAY_WINDOW")):
            return "UNKNOWN"
        return "CURRENT_WITHIN_WINDOW"

    def _note_capture_failure(self, raw_body: bytes, error: BaseException, *,
                              transport: str, f14_class: str = "CURRENT_WITHIN_WINDOW") -> None:
        """Record a failed delivery without ever claiming a durable ACK."""
        event_id = self._peek_field(raw_body, "event_id")
        if not event_id:
            return
        message_id = self._peek_msg_field(raw_body, "message_id")
        chat_id = self._peek_msg_field(raw_body, "chat_id")
        payload_hash = hashlib.sha256(raw_body).hexdigest() if raw_body else None
        inspection = self._inspect_capture(event_id, payload_hash=payload_hash,
                                           message_id=message_id)
        ack = (inspection or {}).get("application_ack")
        if ack and ack.get("acknowledged"):
            # Capture really happened; remember it so a retry after a
            # downstream failure is not misread as a duplicate delivery.
            if (self._active_call or {}).get("f14_delivery_class") == "CURRENT_WITHIN_WINDOW":
                self._captured_events.add(event_id)
            self._resolve_capture_gap(event_id, ack, "CURRENT_WITHIN_WINDOW")
            return
        code = getattr(error, "reason_code", None) or type(error).__name__
        gap = self._capture_gap(
            event_id=event_id, message_id=message_id, chat_id=chat_id,
            payload_hash=payload_hash, transport=transport,
            gap_kind=("LATE_DELIVERY_REJECTED_UNCAPTURED" if f14_class == "LATE_FIRST_DELIVERY_UNCAPTURED"
                      else "PRE_CAPTURE_FAILURE"),
            inspection=inspection, f14_delivery_class=f14_class,
            error_code=str(code), detail=str(error)[:500])
        self.missing_capture_gaps[event_id] = gap

    def _delivery_class(self, envelope: Any) -> str:
        prior = self._inspect_capture(envelope.event_id, payload_hash=envelope.payload_hash,
                                      message_id=envelope.message.message_id)
        return ("RETAINED_CAPTURE_REENTRY" if prior and prior["acknowledged"]
                else "CURRENT_WITHIN_WINDOW")

    def _platform_ack_for(self, event_id: Optional[str], transport: str) -> Optional[PlatformAckObservation]:
        if not event_id:
            return None
        observation = self._platform_ack_observations.get(event_id)
        if observation is not None:
            return observation
        return normalize_platform_ack_witness(None, event_id=event_id, transport=transport)

    def reconcile_platform_acks(self, observed_deliveries: Any = None) -> Dict[str, Any]:
        """Compare local transport reports with the original L1 capture on this scope."""
        load = getattr(self.storage, "delivery_evidence", None)
        unreadable = []
        if observed_deliveries is None:
            if load is not None:
                self._platform_ack_observations.clear()
                for event_id, item in load("platform", unreadable=unreadable).items():
                    self._platform_ack_observations[event_id] = replace(PlatformAckObservation(**item),
                        history_status="RECOVERY_RECORDED")
            observed_deliveries = self._platform_ack_observations.values()
        reports = []
        for item in observed_deliveries:
            if type(item) is PlatformAckObservation:
                item = asdict(item)
            if type(item) is not dict:
                raise ValueError("PLATFORM_ACK_OBSERVATION_INVALID")
            reports.append(item)
        result = self.storage.reconcile_platform_observations(reports)
        for row in result["records"]:
            event_id = row["event_id"]
            if row["application_acknowledged"]:
                self._resolve_capture_gap(event_id, row["application_ack"], "CURRENT_WITHIN_WINDOW")
            elif row["reported_ack_without_capture"]:
                self.resolved_capture_gaps.pop(event_id, None)
                gap = self.missing_capture_gaps.get(event_id) or self._capture_gap(event_id=event_id, message_id=row["message_id"], chat_id=self.storage.session.chat_id,
                    payload_hash=row["payload_hash"], transport=row["transport"], gap_kind="REPORTED_ACK_WITHOUT_CAPTURE",
                    inspection={"status": row["l1_capture_status"]}, f14_delivery_class="UNKNOWN",
                    error_code="PLATFORM_ACKED_WITHOUT_L1_CAPTURE", detail=None)
                self.missing_capture_gaps[event_id] = replace(gap,
                    message_id=row["message_id"] or gap.message_id, payload_hash=row["payload_hash"] or gap.payload_hash,
                    l1_capture_status=row["l1_capture_status"], platform_ack_state=row["platform_ack_state"],
                    reported_ack_without_capture=True)
        if unreadable:
            unknown_keys = {item["local_ref"].rsplit("/", 1)[-1] for item in unreadable}
            for event_id in tuple(self.resolved_capture_gaps):
                if hashlib.sha256(event_id.encode()).hexdigest() in unknown_keys:
                    del self.resolved_capture_gaps[event_id]
        result["unknown_platform_acks"].extend(unreadable)
        result["resolved_capture_gaps"] = list(self.resolved_capture_gaps.values())
        result["observation_history"] = ("LOCAL_RECORDS_ONLY" if
            getattr(self.storage, "delivery_history_available", False) else "UNKNOWN")
        result["recorded_missing_count"] = (len(result["missing_captures"])
            if not unreadable and result["observation_history"] == "LOCAL_RECORDS_ONLY" else None)
        return result

    def restrict_to_live01_private_input(self, *, chat_id, member_id):
        """Tighten this empty M4 owner to the one J01 participant and message."""
        with self._live01_lock:
            admission = self.capture_adapter.admission
            if (self._live01_input is not None or self.ledger or self._active_call is not None
                    or (admission.chat_id, admission.approved_senders) != (chat_id, (member_id,))):
                raise ValueError("LIVE01_EXACT_UNUSED_M4_OWNER_REQUIRED")
            self._live01_input = (chat_id, member_id)

    def _check_live01_input(self, ctx):
        if getattr(self, "_live01_input", None) is None:
            return
        from xcsoa_runtime.channels.feishu.feishu_ws_transport import LIVE01_PROMPT

        envelope = ctx.envelope
        message = envelope.message
        if (ctx.chat_type != "p2p" or ctx.ingest_only
                or self._live01_input != (ctx.conversation_ref, ctx.member_id)
                or message.raw_content_type != "text" or message.resources
                or message.content_text != LIVE01_PROMPT):
            raise AccessDenied("LIVE01_PRIVATE_INPUT_OUTSIDE_WINDOW", Verdict.DENY)
        key = (envelope.event_id, message.message_id, envelope.payload_hash)
        with self._live01_lock:
            if self._live01_delivery is None:
                self._live01_delivery = key
            elif self._live01_delivery != key:
                raise AccessDenied("LIVE01_SINGLE_INPUT_SPENT", Verdict.DENY)

    def _retain_unbound_handler(self, envelope: Any, *, adapter: Any, fault_hook: Any = None) -> Any:
        if self._live01_input is not None:
            raise AccessDenied("LIVE01_UNBOUND_RETENTION_DISABLED", Verdict.DENY)
        res = self.storage.retain_unbound(envelope, adapter=adapter, fault_hook=fault_hook)
        call = self._active_call or {}
        call["unbound_retained"] = True
        call["intake_result"] = res
        call["f14_delivery_class"] = "RETAINED_CAPTURE_METADATA_ONLY"
        platform_ack = (call.get("platform_ack")
                        or self._platform_ack_for(envelope.event_id, "WEBHOOK"))
        inspection = self._inspect_capture(
            envelope.event_id, payload_hash=envelope.payload_hash,
            message_id=getattr(envelope.message, "message_id", None))
        gap = self._capture_gap(
            event_id=envelope.event_id, message_id=getattr(envelope.message, "message_id", None),
            chat_id=envelope.chat_id, payload_hash=envelope.payload_hash, transport="WEBHOOK",
            gap_kind="RETAINED_METADATA_ONLY", inspection=inspection,
            f14_delivery_class="RETAINED_CAPTURE_METADATA_ONLY",
            error_code="M03_UNBOUND_SCOPE",
            detail="retained without body; no application capture ACK")
        call["capture_gap"] = gap
        self.missing_capture_gaps[envelope.event_id] = gap
        self.unbound_retained.append(
            {
                "event_id": envelope.event_id,
                "message_id": getattr(envelope.message, "message_id", None),
                "chat_id": envelope.chat_id,
                "observation_ref": res.get("observation_ref"),
                "state": res.get("state"),
            }
        )
        return res

    @staticmethod
    def _capture_latch_allowed(call: Dict[str, Any], intake_res: Dict[str, Any]) -> bool:
        """May this delivery suppress a later retry as a committed duplicate?

        Capture alone is not enough. The downstream observer must have reached
        a durable terminal state. A transient bridge error, an admission
        pending or a current-READ requirement must leave the delivery retryable.
        """
        if call.get("consume_error") is not None:
            return False
        if intake_res.get("state") == "HOLD":
            return False
        if "runtime_receipt" not in call:
            return True
        receipt = call.get("runtime_receipt")
        if type(receipt) is not dict:
            return False
        return receipt.get("status") in ("HANDLED", "CAPTURE_ONLY", "ARCHIVED_ONLY",
                                         "DUPLICATE", "DEFERRED_MODEL_WAIT")

    def _workspace_admission_state(self, call: Dict[str, Any], ctx: AuthContext) -> str:
        if call.get("application_ack") is None:
            return "NOT_EVALUATED"
        if getattr(ctx, "ingest_only", False):
            return "CAPTURE_ONLY"
        receipt = call.get("runtime_receipt")
        if type(receipt) is not dict:
            return ("CAPTURE_ONLY" if getattr(self, "committed_intake_observer", None) is None
                    else "UNADMITTED")
        status = receipt.get("status")
        if status == "CAPTURE_ONLY":
            return "CAPTURE_ONLY"
        if receipt.get("work_id"):
            return "ADMITTED_WORK"
        if (status in ("ADMISSION_PENDING", "PROJECTION_PENDING", "HANDLING_UNKNOWN")
                or receipt.get("reason") == "PRIOR_OBSERVER_SETTLED"):
            return "UNKNOWN"
        if status in ("ARCHIVED_ONLY", "DUPLICATE"):
            return "ARCHIVED_ONLY"
        return "UNADMITTED"

    @staticmethod
    def _business_completion_state(call: Dict[str, Any]) -> str:
        receipt = call.get("runtime_receipt")
        if type(receipt) is not dict:
            return "NOT_ESTABLISHED_AT_INGRESS"
        completion = receipt.get("business_completion")
        if type(completion) is str and completion:
            return completion
        dispatch = receipt.get("dispatch")
        if type(dispatch) is dict and dispatch.get("status") == "DEFERRED_MODEL_WAIT":
            return "DEFERRED_MODEL_WAIT"
        return "NOT_ESTABLISHED_AT_INGRESS"

    def _consume_authenticated(self, ctx: AuthContext) -> Any:
        call = self._active_call if self._active_call is not None else {}
        # Retain the original issued context only for this active host call.
        # It is not serialized into the ledger or cached as a future grant.
        call["source_context"] = ctx
        try:
            self._check_live01_input(ctx)
            raw_body: Optional[bytes] = call.get("raw_body")
            explicit_bytes = call.get("resource_bytes")
            fault_hook = call.get("fault_hook")
            msg = ctx.envelope.message

            binding_id = str(
                getattr(getattr(ctx.envelope, "binding", None), "binding_id", None)
                or getattr(ctx.envelope, "binding_id", "")
            )
            delivery_key = (binding_id, ctx.envelope.event_id)
            event_id = ctx.envelope.event_id
            prior_hash = self._committed_events.get(delivery_key)
            durable_history = getattr(self.storage, "delivery_history_available", False)
            buffered = self._unsettled_deliveries.get(delivery_key)
            if durable_history:
                if buffered is not None:
                    # A failed publication/readback can only supplement its original position.
                    expected, observed = buffered
                    self.storage.remember_delivery_evidence(event_id, "workspace", observed, expected=expected)
                    self._unsettled_deliveries.pop(delivery_key, None)
                position = self.storage._delivery_records("workspace", event_id).get(event_id, (0, None))
                previous = position[1]
            else:
                previous = buffered
            captured_before = event_id in self._captured_events or previous is not None
            f14_delivery_class = self._delivery_class(ctx.envelope)
            call["f14_delivery_class"] = f14_delivery_class
            call["platform_ack"] = (call.get("platform_ack")
                                    or self._platform_ack_for(ctx.envelope.event_id,
                                                              call.get("transport", "UNKNOWN")))

            self.topology.classify_and_validate(msg, record=False)
            occurrences = extract_resource_occurrences(msg)

            provider = self.resource_bytes_provider if explicit_bytes is None else None
            options = {"resource_bytes_provider": provider} if provider is not None else {}
            followup = getattr(self, 'group_followup', None)
            live_registered_turn = bool(followup and call.get('transport') == 'WEBSOCKET'
                and f14_delivery_class == 'CURRENT_WITHIN_WINDOW' and not captured_before
                and not ctx.ingest_only and ctx.chat_type == 'group'
                and msg.payload_hash_domain == 'PLATFORM_BODY_BYTES_SHA256'
                and not msg.platform_update_time_ms
                and (not (msg.thread_id or msg.root_id or msg.parent_id) or followup.allow_group_threads or bool(msg.parent_id)))
            if (live_registered_turn and msg.raw_content_type in ('text', 'post') and msg.content_text.strip()
                    and not json.loads(raw_body)['event']['message'].get('mentions')
                    and not msg.content_text.lstrip().startswith(('{', '/'))):
                try:
                    bot_oid = getattr(self.reply_policy, 'bot_open_id', None)
                    call['group_followup'] = followup.eligible(ctx, bot_open_id=bot_oid)
                except (PermissionError, ValueError, sqlite3.Error):
                    call['group_followup'] = False
            intake_res = self.storage.ingest_authenticated(
                ctx, resource_bytes=explicit_bytes, fault_hook=fault_hook, **options
            )
            if intake_res.get("capture_receipt") is None:
                raise StorageHold("CAPTURE_BODY_MISSING_OR_MISMATCH")
            # The real store must prove the body by readback before any ACK is
            # shown to a consumer. A capture fact is not a Work admission.
            application_ack = self._verified_application_ack(intake_res, ctx.envelope)
            self._captured_events.add(event_id)
            call["application_ack"] = application_ack
            self._resolve_capture_gap(ctx.envelope.event_id, application_ack,
                                      f14_delivery_class)
            topology = self.topology.classify_and_validate(msg)

            is_duplicate = (
                (prior_hash is not None and prior_hash == ctx.envelope.payload_hash)
                or (intake_res.get("state") == "DUPLICATE" and not captured_before)
            )

            provided_keys = set(explicit_bytes or {})
            pending_keys = intake_res.get("pending_resource_keys", tuple(
                r.file_key for r in msg.resources if r.file_key not in provided_keys
            ))

            inbound_ctx = self.inbound_ctx_provider(ctx) if self.inbound_ctx_provider else None
            reply_gate = evaluate_m4_reply_gate(
                ctx.envelope,
                ctx,
                self.authority,
                self.reply_policy,
                raw_body,
                inbound_authority=self.inbound_authority,
                inbound_ctx=inbound_ctx,
                owner_reply_authority=self.owner_reply_authority,
                capture_adapter=self.capture_adapter,
                is_duplicate=is_duplicate,
                registered_group_followup=call.get('group_followup', False),
            )
            observer = getattr(self, 'committed_intake_observer', None)
            # A cold exact capture alone does not prove an opaque callback never ran.
            # The original Runtime bridge can resolve that cut from its own Journal.
            withheld = None
            if previous == 'HANDLING_UNKNOWN':
                withheld = 'PRIOR_INGRESS_HANDLING_UNKNOWN'
            elif previous == 'PRIOR_OBSERVER_RESULT_UNAVAILABLE':
                withheld = previous
            elif observer is not None and durable_history:
                from xcsoa_runtime.channels.feishu.m4_runtime_bridge import M4CommittedRuntimeBridge
                if not isinstance(observer, M4CommittedRuntimeBridge):
                    if previous in ('ADMISSION_PENDING', 'PROJECTION_PENDING'):
                        written = []
                        try:
                            claimed = self.storage.remember_delivery_evidence(
                                event_id, 'workspace', None, take_pending=True,
                                expected=position, claim_written=written.append)
                        except Exception:
                            # This caller has not invoked the observer. Only its own confirmed
                            # Raw revision may be returned to the prior Pending on warm retry.
                            if written:
                                self._unsettled_deliveries[delivery_key] = (written[0], previous)
                            raise
                        if claimed is None:
                            withheld = 'PRIOR_OBSERVER_RESULT_UNAVAILABLE'
                        else:
                            position = claimed
                    elif previous == "SETTLED":
                        withheld = 'PRIOR_OBSERVER_SETTLED'
                    elif (not captured_before and prior_hash is None
                            and f14_delivery_class == "RETAINED_CAPTURE_REENTRY"):
                        withheld = 'PRIOR_OBSERVER_RESULT_UNAVAILABLE'
                    if withheld:
                        self._captured_events.discard(event_id)
            if observer is not None and withheld:
                settled = withheld == 'PRIOR_OBSERVER_SETTLED'
                call['runtime_receipt'] = dict(
                    status='DUPLICATE' if settled else 'HANDLING_UNKNOWN', raw_status='STORED',
                    handling_status='SETTLED' if settled else 'UNKNOWN', work_id=None,
                    input_revision=None, checkpoint_ref=None, journal_ref=None, reason=withheld)
            elif observer is not None:
                observed_intake = intake_res
                if f14_delivery_class == "RETAINED_CAPTURE_REENTRY" and application_ack:
                    observed_intake = dict(intake_res, prior_capture_ref=application_ack["capture_ref"])
                call['runtime_receipt'] = observer(ctx, observed_intake, reply_gate)
            receipt = call.get('runtime_receipt')
            if live_registered_turn and type(receipt) is dict and not is_duplicate and application_ack:
                followup.remember(ctx, reply_gate, receipt)
            if type(receipt) is dict and receipt.get('status') == 'DUPLICATE':
                reply_gate = _DUPLICATE_REPLY_GATE
                is_duplicate = True
            elif type(receipt) is dict and receipt.get('status') == 'HANDLED' and receipt.get('work_id'):
                reply_gate = replace(reply_gate, work_dispatched=True)
            if type(receipt) is dict and not withheld:
                status = receipt.get('status')
                if receipt.get('reason') == 'CURRENT_READ_REQUIRED':
                    status = 'ADMISSION_PENDING'
                unsettled = status in ('HANDLING_UNKNOWN', 'ADMISSION_PENDING', 'PROJECTION_PENDING')
                if unsettled or (previous is not None and self._capture_latch_allowed(call, intake_res)):
                    if durable_history:
                        observed = status if unsettled else "SETTLED"
                        if position[1] != observed:
                            self._unsettled_deliveries[delivery_key] = (position, observed)
                            self.storage.remember_delivery_evidence(event_id, 'workspace', observed, expected=position)
                            self._unsettled_deliveries.pop(delivery_key, None)
                    elif unsettled:
                        self._unsettled_deliveries[delivery_key] = status
                    else:
                        self._unsettled_deliveries.pop(delivery_key, None)
            if reply_gate.reply_requested:
                self.reply_intents.append((msg.message_id, reply_gate))
                if self.reply_intent_observer is not None:
                    self.reply_intent_observer(ctx, reply_gate)
            call["topology"] = topology
            call["occurrences"] = occurrences
            call["pending_keys"] = tuple(dict.fromkeys(pending_keys))
            call["reply_gate"] = reply_gate
            call["intake_result"] = intake_res
            call["duplicate_delivery"] = is_duplicate
            # IGS-F05: only a durable downstream terminal state may latch the
            # delivery. A failed bridge or a pending admission stays retryable.
            if self._capture_latch_allowed(call, intake_res):
                self._committed_events.setdefault(delivery_key, ctx.envelope.payload_hash)
                self._captured_events.discard(event_id)
            return intake_res
        except Exception as exc:
            committed = getattr(exc, "m4_committed_runtime_receipt", None)
            if committed is not None:
                call["runtime_receipt"] = committed
            call["consume_error"] = exc
            raise

    def _origin_status(self, message_id: Optional[str], *, context=None) -> Tuple[bool, int]:
        if not message_id:
            return False, 0
        call = self._active_call if isinstance(self._active_call, dict) else {}
        ctx = context if context is not None else call.get("source_context")
        if ctx is None:
            return False, 0
        try:
            session = self.storage.session
            read_origin = getattr(session.store, "message_origin", None)
            if not callable(read_origin):
                return False, 0
            data = read_origin(ctx, session.source_ref, message_id)
            if type(data) is dict:
                return bool(data), len(data)
        except Exception:
            return False, 0
        return False, 0

    def _append_failure_entry(
        self,
        raw_body: bytes,
        *,
        path: str,
        outcome_status: str,
        error_code: str,
        detail: str,
        ledger_error_code: Optional[str] = None,
        call: Optional[Dict[str, Any]] = None,
    ) -> M4IngressLedgerEntry:
        self._record_error(error_code, detail, raw_body=raw_body)
        call = call or {}
        application_ack = call.get("application_ack")
        inspection = None
        if application_ack is None:
            event_id = self._peek_field(raw_body, "event_id")
            inspection = self._inspect_capture(
                event_id, payload_hash=hashlib.sha256(raw_body).hexdigest() if raw_body else None,
                message_id=self._peek_msg_field(raw_body, "message_id"))
            if inspection is not None and inspection.get("acknowledged"):
                application_ack = inspection.get("application_ack")
        platform_ack = (call.get("platform_ack") or self._platform_ack_for(
            self._peek_field(raw_body, "event_id"), call.get("transport", "WEBHOOK")))
        f14_class = call.get("f14_delivery_class", "CURRENT_WITHIN_WINDOW")
        capture_gap = call.get("capture_gap")
        if application_ack is None and capture_gap is None:
            capture_gap = self._capture_gap(
                event_id=self._peek_field(raw_body, "event_id"),
                message_id=self._peek_msg_field(raw_body, "message_id"),
                chat_id=self._peek_msg_field(raw_body, "chat_id"),
                payload_hash=hashlib.sha256(raw_body).hexdigest() if raw_body else None,
                transport=call.get("transport", "WEBHOOK"),
                gap_kind="PRE_CAPTURE_FAILURE", inspection=inspection,
                f14_delivery_class=f14_class, error_code=error_code, detail=detail)
        entry = M4IngressLedgerEntry(
            event_id=self._peek_field(raw_body, "event_id"),
            message_id=self._peek_msg_field(raw_body, "message_id"),
            chat_id=self._peek_msg_field(raw_body, "chat_id") or "",
            chat_type=self._peek_msg_field(raw_body, "chat_type"),
            event_type="im.message.receive_v1",
            path=path,
            outcome_status=outcome_status,
            l1_intake_state=None,
            origin_present=False,
            origin_field_count=0,
            reply_gate=None,
            topology=None,
            occurrences=(),
            pending_resource_keys=(),
            error_code=ledger_error_code or error_code,
            application_ack=application_ack,
            platform_ack=platform_ack,
            workspace_admission_state=(self._workspace_admission_state(call, call.get("source_context"))
                if call.get("runtime_receipt") else "UNADMITTED" if application_ack else "NOT_EVALUATED"),
            business_completion_state="NOT_ESTABLISHED_AT_INGRESS",
            f14_delivery_class=f14_class,
            capture_gap=capture_gap,
        )
        self.ledger.append(entry)
        return entry

    def _finalize_ingress(
        self, call: Dict[str, Any], raw_body: bytes, *, path: str, host_status: Any
    ) -> Dict[str, Any]:
        """Shared ledger tail for every admitted transport (webhook and WebSocket)."""
        intake_res = call.get("intake_result") or {}
        platform_ack = (call.get("platform_ack") or self._platform_ack_for(
            self._peek_field(raw_body, "event_id"), call.get("transport", "WEBHOOK")))
        if call.get("unbound_retained"):
            application_ack = None
            gap = call.get("capture_gap")
            if gap is None:
                gap = self._capture_gap(
                    event_id=self._peek_field(raw_body, "event_id"),
                    message_id=self._peek_msg_field(raw_body, "message_id"),
                    chat_id=self._peek_msg_field(raw_body, "chat_id"),
                    payload_hash=hashlib.sha256(raw_body).hexdigest() if raw_body else None,
                    transport=call.get("transport", "WEBHOOK"),
                    gap_kind="RETAINED_METADATA_ONLY",
                    inspection=self._inspect_capture(self._peek_field(raw_body, "event_id")),
                    f14_delivery_class="RETAINED_CAPTURE_METADATA_ONLY",
                    error_code="M03_UNBOUND_SCOPE",
                    detail="retained without body; no application capture ACK")
                self.missing_capture_gaps[self._peek_field(raw_body, "event_id")] = gap
            entry = M4IngressLedgerEntry(
                event_id=self._peek_field(raw_body, "event_id"),
                message_id=self._peek_msg_field(raw_body, "message_id"),
                chat_id=self._peek_msg_field(raw_body, "chat_id") or "",
                chat_type=self._peek_msg_field(raw_body, "chat_type"),
                event_type="im.message.receive_v1",
                path="HOST->M03_DENIED->RETAIN_UNBOUND",
                outcome_status="UNBOUND_RETAINED",
                l1_intake_state=intake_res.get("state"),
                origin_present=False,
                origin_field_count=0,
                reply_gate=None,
                topology=None,
                occurrences=(),
                pending_resource_keys=(),
                error_code="M03_UNBOUND_SCOPE",
                application_ack=application_ack,
                platform_ack=platform_ack,
                workspace_admission_state="UNADMITTED",
                business_completion_state="NOT_ESTABLISHED_AT_INGRESS",
                f14_delivery_class="RETAINED_CAPTURE_METADATA_ONLY",
                capture_gap=gap,
            )
            self.ledger.append(entry)
            return {"host_status": host_status, "intake": intake_res, "ledger_entry": entry,
                    "application_ack": application_ack,
                    "platform_ack": asdict(platform_ack) if platform_ack is not None else None,
                    "workspace_admission_state": "UNADMITTED",
                    "business_completion_state": "NOT_ESTABLISHED_AT_INGRESS",
                    "f14_delivery_class": "RETAINED_CAPTURE_METADATA_ONLY"}

        msg_id = self._peek_msg_field(raw_body, "message_id")
        origin_present, origin_fields = self._origin_status(
            msg_id, context=call.get("source_context"))
        deltas = []
        if not origin_present and intake_res.get("state") == "APPLIED":
            deltas.append("FT-ORIGIN-01")
        occurrences = call.get("occurrences", ())

        entry = M4IngressLedgerEntry(
            event_id=self._peek_field(raw_body, "event_id"),
            message_id=msg_id,
            chat_id=self._peek_msg_field(raw_body, "chat_id") or "",
            chat_type=self._peek_msg_field(raw_body, "chat_type"),
            event_type="im.message.receive_v1",
            path=path,
            outcome_status="INGESTED",
            l1_intake_state=intake_res.get("state"),
            origin_present=origin_present,
            origin_field_count=origin_fields,
            reply_gate=call.get("reply_gate"),
            topology=call.get("topology"),
            occurrences=occurrences,
            pending_resource_keys=call.get("pending_keys", ()),
            error_code=None,
            upstream_delta_needed=tuple(deltas),
            duplicate_delivery=bool(call.get("duplicate_delivery", False)),
            application_ack=call.get("application_ack"),
            platform_ack=platform_ack,
            workspace_admission_state=(
                call.get("workspace_admission_state")
                or self._workspace_admission_state(call, call.get("source_context"))),
            business_completion_state=self._business_completion_state(call),
            f14_delivery_class=call.get("f14_delivery_class", "CURRENT_WITHIN_WINDOW"),
            capture_gap=None,
        )
        self.ledger.append(entry)
        result = {"host_status": host_status, "intake": intake_res, "ledger_entry": entry,
                  "application_ack": entry.application_ack,
                  "platform_ack": asdict(platform_ack) if platform_ack is not None else None,
                  "workspace_admission_state": entry.workspace_admission_state,
                  "business_completion_state": entry.business_completion_state,
                  "f14_delivery_class": entry.f14_delivery_class}
        if "runtime_receipt" in call:
            result["runtime_receipt"] = call["runtime_receipt"]
        return result

    def receive_webhook(
        self,
        raw_body: bytes,
        headers: Dict[str, str],
        *,
        resource_bytes: Optional[Dict[str, bytes]] = None,
        fault_hook: Any = None,
        platform_ack_witness: Any = None,
    ) -> Dict[str, Any]:
        """Process a signed Feishu webhook through SDK/Host -> M03 -> L1 Raw & Reply Gate.

        ``platform_ack_witness`` is an *independent* platform observation. The
        default (``None``) is ``UNKNOWN``; returning 200 from this method never
        becomes a platform ACK.
        """
        call: Dict[str, Any] = {
            "raw_body": raw_body,
            "resource_bytes": resource_bytes,
            "fault_hook": fault_hook,
            "transport": "WEBHOOK",
        }
        prev = self._active_call
        self._active_call = call
        try:
            self._record_delivery_platform_ack(
                raw_body, platform_ack_witness, transport="WEBHOOK", call=call)
            try:
                host_res = self.host.receive_webhook(raw_body, headers)
            except SandboxRejected as exc:
                if str(exc) == "EVENT_BINDING_OR_TYPE_MISMATCH":
                    return self._try_lifecycle_fallback(raw_body, headers, original_error=exc)
                self._record_error("WEBHOOK_SANDBOX_REJECTED", str(exc), raw_body=raw_body)
                self._note_capture_failure(
                    raw_body, exc, transport="WEBHOOK",
                    f14_class=self._rejected_delivery_class(exc, raw_body, headers))
                raise
            except AutomaticIngestHold as exc:
                consume_err = call.get("consume_error")
                if isinstance(consume_err, TopologyIdentityError):
                    err_code = str(consume_err)
                    self._append_failure_entry(
                        raw_body,
                        path="WEBHOOK->SDK_HOST->M03->TOPOLOGY_REJECTED",
                        outcome_status="REJECTED_TOPOLOGY",
                        error_code="TopologyIdentityError",
                        detail=err_code,
                        ledger_error_code=err_code,
                        call=call,
                    )
                    raise consume_err
                active_err = consume_err or exc
                err_name = type(active_err).__name__
                self._note_capture_failure(raw_body, active_err, transport="WEBHOOK")
                self._append_failure_entry(
                    raw_body,
                    path="WEBHOOK->SDK_HOST->M03->CONSUMER_FAILED_RETRYABLE",
                    outcome_status="FAILED_RETRYABLE",
                    error_code=err_name,
                    detail=str(active_err),
                    ledger_error_code=f"{err_name}:{active_err}",
                    call=call,
                )
                raise active_err
            except (AccessDenied, GovernanceFenceError, TopologyIdentityError, PermissionError, ValueError, RuntimeError) as exc:
                self._note_capture_failure(
                    raw_body, exc, transport="WEBHOOK",
                    f14_class=self._rejected_delivery_class(exc, raw_body, headers))
                if call.get("runtime_receipt") is not None:
                    self._append_failure_entry(raw_body, path="WEBHOOK->SDK_HOST->M03->CONSUMER_FAILED",
                        outcome_status="CONSUMER_FAILED", error_code=type(exc).__name__,
                        detail=str(exc), call=call)
                else:
                    self._record_error(type(exc).__name__, str(exc), raw_body=raw_body)
                raise
            except Exception as exc:
                self._record_error(type(exc).__name__, str(exc), raw_body=raw_body)
                self._note_capture_failure(raw_body, exc, transport="WEBHOOK")
                self._append_failure_entry(
                    raw_body,
                    path="WEBHOOK->SDK_HOST->M03->CONSUMER_FAILED_RETRYABLE",
                    outcome_status="FAILED_RETRYABLE",
                    error_code=type(exc).__name__,
                    detail=str(exc),
                    ledger_error_code=f"{type(exc).__name__}:{exc}",
                    call=call,
                )
                raise

            if getattr(host_res, "status", None) == "CONSUMER_UNAVAILABLE":
                self._append_failure_entry(
                    raw_body,
                    path="WEBHOOK->SDK_HOST->CONSUMER_UNAVAILABLE",
                    outcome_status="FAILED_RETRYABLE",
                    error_code="CONSUMER_UNAVAILABLE",
                    detail="Host returned CONSUMER_UNAVAILABLE",
                    call=call,
                )
                raise AutomaticIngestHold("CONSUMER_UNAVAILABLE")

            return self._finalize_ingress(
                call, raw_body,
                path="WEBHOOK->SDK_HOST->M03->L1_RAW+REPLY_GATE",
                host_status=host_res.status)
        finally:
            self._active_call = prev

    def receive_transport(
        self,
        raw_body: bytes,
        *,
        attestation: Any,
        resource_bytes: Optional[Dict[str, bytes]] = None,
        fault_hook: Any = None,
        platform_ack_witness: Any = None,
    ) -> Dict[str, Any]:
        """Admit one long-connection frame; its proof is the transport attestation.

        No HTTP signature is checked here and none is claimed: the SDK client
        authenticated the socket. Everything downstream is identical to the
        webhook path (same adapter, same M03 authority, same L1 Raw, same gate).
        Consuming a frame is not a platform ACK; the default stays ``UNKNOWN``.
        """
        call: Dict[str, Any] = {
            "raw_body": raw_body,
            "resource_bytes": resource_bytes,
            "fault_hook": fault_hook,
            "transport": "WEBSOCKET",
        }
        prev = self._active_call
        self._active_call = call
        try:
            self._record_delivery_platform_ack(
                raw_body, platform_ack_witness, transport="WEBSOCKET", call=call)
            try:
                envelope = self.capture_adapter.accept_transport(raw_body, attestation)
                ctx = self.authority.begin(envelope, self.capture_adapter)
                self._consume_authenticated(ctx)
            except TopologyIdentityError as exc:
                self._note_capture_failure(raw_body, exc, transport="WEBSOCKET")
                self._append_failure_entry(
                    raw_body,
                    path="WEBSOCKET->SDK_WS_HOST->M03->TOPOLOGY_REJECTED",
                    outcome_status="REJECTED_TOPOLOGY",
                    error_code="TopologyIdentityError",
                    detail=str(exc),
                    ledger_error_code=str(exc),
                    call=call,
                )
                raise
            except (StorageHold, M03MetadataUnavailable) as exc:
                self._note_capture_failure(raw_body, exc, transport="WEBSOCKET")
                self._append_failure_entry(
                    raw_body,
                    path="WEBSOCKET->SDK_WS_HOST->M03->CONSUMER_FAILED_RETRYABLE",
                    outcome_status="FAILED_RETRYABLE",
                    error_code=type(exc).__name__,
                    detail=str(exc),
                    ledger_error_code=f"{type(exc).__name__}:{exc}",
                    call=call,
                )
                raise
            except (AccessDenied, SandboxRejected, GovernanceFenceError,
                    PermissionError, ValueError, RuntimeError) as exc:
                self._note_capture_failure(
                    raw_body, exc, transport="WEBSOCKET",
                    f14_class=self._rejected_delivery_class(exc))
                self._append_failure_entry(
                    raw_body,
                    path="WEBSOCKET->M03_OR_TRANSPORT_REJECTED",
                    outcome_status="REJECTED_TRANSPORT",
                    error_code=type(exc).__name__,
                    detail=str(exc),
                    call=call,
                )
                raise
            except Exception as exc:
                self._note_capture_failure(raw_body, exc, transport="WEBSOCKET")
                self._append_failure_entry(
                    raw_body,
                    path="WEBSOCKET->M03_OR_TRANSPORT_REJECTED",
                    outcome_status="FAILED_RETRYABLE",
                    error_code=type(exc).__name__,
                    detail=str(exc),
                    call=call,
                )
                raise

            result = self._finalize_ingress(
                call, raw_body,
                path="WEBSOCKET->SDK_WS_HOST->M03->L1_RAW+REPLY_GATE",
                host_status="CONSUMED")
            gate = call.get("reply_gate")
            observer = getattr(self, "committed_intake_observer", None)
            if gate is not None and gate.work_dispatched:
                admission = "DISPATCHED"
            elif gate is not None and gate.reply_allowed and observer is None:
                admission = "NO_BOUND_RUNTIME"
            elif gate is not None and gate.reply_requested:
                admission = "DENIED_BY_GATE"
            else:
                admission = "NOT_REQUESTED"
            result["work_admission"] = admission
            result["transport"] = "WEBSOCKET"
            if admission == "NO_BOUND_RUNTIME":
                self.error_ledger.append({
                    "code": "NO_BOUND_RUNTIME",
                    "event_id": result["ledger_entry"].event_id,
                    "message_id": result["ledger_entry"].message_id,
                    "detail": "reply permitted but no committed_intake_observer is wired",
                })
            return result
        finally:
            self._active_call = prev

    def _try_lifecycle_fallback(
        self,
        raw_body: bytes,
        headers: Dict[str, str],
        *,
        original_error: SandboxRejected,
    ) -> Dict[str, Any]:
        """Verify and classify edit/recall webhooks rejected by upstream FeishuCaptureAdapter."""
        if self._live01_input is not None:
            raise original_error
        try:
            frame = verify_and_extract_lifecycle_webhook(
                raw_body,
                headers,
                binding=self.capture_adapter.binding,
                admission=self.capture_adapter.admission,
                encryption_key=self.encryption_key,
                verification_token=self.verification_token,
                clock=self.capture_adapter.clock,
            )
        except Exception:
            self._record_error("WEBHOOK_SANDBOX_REJECTED", str(original_error), raw_body=raw_body)
            raise original_error

        gate = ReplyGateOutcome(
            gate_reason="LIFECYCLE_SILENT_INGEST",
            reply_requested=False,
            reply_allowed=False,
            m03_reply_permitted=False,
            work_dispatched=False,
            outbox_dispatched=False,
            outbox_intent=None,
            blocked_reason=f"LIFECYCLE_{frame.event_type}_SUPPRESSED",
        )
        deltas = (
            "FEISHU_CAPTURE_ADAPTER_LIFECYCLE_EVENT_TYPE",
            "FIVETYPE_STORAGE_REVISION_AND_RECALL_TOMBSTONE_SUPPORT",
        )
        sink_result: Optional[Dict[str, Any]] = None
        outcome_status = "LIFECYCLE_VERIFIED_UPSTREAM_DELTA_REQUIRED"
        l1_intake_state: Optional[str] = None
        origin_present = False
        origin_field_count = 0
        error_code: Optional[str] = "UPSTREAM_CAPTURE_LIFECYCLE_UNSUPPORTED"
        path = "WEBHOOK->M4_LIFECYCLE_VERIFIER->ISOLATED_DELTA"

        if self.lifecycle_sink is not None:
            sink_result = self.lifecycle_sink(frame)
            outcome_status = "LIFECYCLE_APPLIED_TO_ISOLATED_SINK"
            l1_intake_state = sink_result.get("state")
            origin_present = bool(sink_result.get("origin_present", False))
            origin_field_count = int(sink_result.get("origin_field_count", 0))
            error_code = None
            path = "WEBHOOK->M4_LIFECYCLE_VERIFIER->ISOLATED_REVISION_SINK"

        entry = M4IngressLedgerEntry(
            event_id=frame.event_id,
            message_id=frame.message_id,
            chat_id=frame.chat_id,
            chat_type=None,
            event_type=frame.event_type,
            path=path,
            outcome_status=outcome_status,
            l1_intake_state=l1_intake_state,
            origin_present=origin_present,
            origin_field_count=origin_field_count,
            reply_gate=gate,
            topology=None,
            occurrences=(),
            pending_resource_keys=(),
            error_code=error_code,
            upstream_delta_needed=deltas,
        )
        self.ledger.append(entry)
        if error_code is not None:
            self.error_ledger.append(
                {
                    "code": error_code,
                    "event_type": frame.event_type,
                    "message_id": frame.message_id,
                    "upstream_delta": list(deltas),
                }
            )
        return {"lifecycle_frame": frame, "sink_result": sink_result, "ledger_entry": entry}

    def recover_key_only(
        self,
        ctx: AuthContext,
        observation_ref: str,
        resource_bytes: Dict[str, bytes],
        *,
        fault_hook: Any = None,
    ) -> Dict[str, Any]:
        """Complete a previously PENDING_DOWNLOAD / PARTIAL key-only observation via bind_pending."""
        res = self.storage.bind_pending(
            ctx,
            observation_ref,
            resource_bytes=resource_bytes,
            fault_hook=fault_hook,
        )
        msg = ctx.envelope.message
        origin_present, origin_fields = self._origin_status(msg.message_id, context=ctx)
        entry = M4IngressLedgerEntry(
            event_id=ctx.envelope.event_id,
            message_id=msg.message_id,
            chat_id=msg.chat_id,
            chat_type=getattr(msg, "chat_type", None),
            event_type="key_only_bind_pending",
            path="KEY_ONLY_RECOVERY->BIND_PENDING->L1_RAW",
            outcome_status="RECOVERED_BOUND",
            l1_intake_state=res.get("state"),
            origin_present=origin_present,
            origin_field_count=origin_fields,
            reply_gate=None,
            topology=None,
            occurrences=extract_resource_occurrences(msg),
            pending_resource_keys=(),
            error_code=None,
        )
        self.ledger.append(entry)
        return {"intake": res, "ledger_entry": entry}

    def _record_error(self, code: str, detail: str, *, raw_body: bytes) -> None:
        self.error_ledger.append(
            {
                "code": code,
                "detail": detail,
                "event_id": self._peek_field(raw_body, "event_id"),
                "message_id": self._peek_msg_field(raw_body, "message_id"),
                "chat_id": self._peek_msg_field(raw_body, "chat_id"),
            }
        )

    @staticmethod
    def _peek_field(raw_body: bytes, key: str) -> str:
        try:
            return str(json.loads(raw_body.decode("utf-8")).get("header", {}).get(key) or "")
        except Exception:
            return ""

    @staticmethod
    def _peek_msg_field(raw_body: bytes, key: str) -> Optional[str]:
        try:
            data = json.loads(raw_body.decode("utf-8"))
            val = data.get("event", {}).get("message", {}).get(key)
            if val is None:
                val = data.get("event", {}).get(key)
            return str(val) if val is not None else None
        except Exception:
            return None

    def ledger_snapshot(self) -> Dict[str, Any]:
        """Serialize ingress, reply-gate, topology, occurrence, and error ledgers."""
        if getattr(self.storage, "delivery_history_available", False):
            self.reconcile_platform_acks()
        return {
            "entries": [asdict(e) for e in self.ledger],
            "errors": list(self.error_ledger),
            "unbound_retained": list(self.unbound_retained),
            "reply_intent_count": len(self.reply_intents),
            "outbox_dispatched_count": sum(
                1 for e in self.ledger if e.reply_gate and e.reply_gate.outbox_dispatched
            ),
            "platform_ack_observations": [asdict(o)
                                          for o in self._platform_ack_observations.values()],
            "missing_capture_gaps": [asdict(g) for g in self.missing_capture_gaps.values()],
            "resolved_capture_gaps": list(self.resolved_capture_gaps.values()),
        }


# ---------------------------------------------------------------------------
# v1.0.33.9 DEF-02: lossless Schema 2.0 ``action.form_value`` extraction for card callbacks.
# ---------------------------------------------------------------------------
CARD_FORM_FIELD_LIMITS: Dict[str, int] = {
    "feedback_supplement": 1000,
    "feedback_note": 2000,
    "pass_standard_text": 1000,
    "requires_leader_review": 16,
    "schedule_override_text": 200,
    "review_note": 800,
    "supplement_text": 2000,
}


@dataclass(frozen=True)
class CardActionEnvelope:
    """Normalised card click: routing ``value`` plus bounded, whitespace-trimmed ``form_value``."""

    action_tag: str
    value: Dict[str, Any]
    form_value: Dict[str, str]

    @property
    def feedback_supplement(self) -> Optional[str]:
        text = self.form_value.get("feedback_supplement") or self.form_value.get("feedback_note") or ""
        return text or None


def extract_card_form_value(action: Any) -> Dict[str, str]:
    """Return known ``form_value`` fields trimmed and bounded; unknown keys and non-strings are dropped."""
    form = action.get("form_value") if isinstance(action, dict) else None
    if not isinstance(form, dict):
        return {}
    out: Dict[str, str] = {}
    for key, limit in CARD_FORM_FIELD_LIMITS.items():
        raw = form.get(key)
        if isinstance(raw, (int, float, bool)):
            raw = str(raw).lower() if isinstance(raw, bool) else str(raw)
        if isinstance(raw, str) and raw.strip():
            out[key] = raw.strip()[:limit]
    return out


def normalize_card_action_envelope(action: Any) -> CardActionEnvelope:
    act = action if isinstance(action, dict) else {}
    value = act.get("value") if isinstance(act.get("value"), dict) else {}
    return CardActionEnvelope(action_tag=str(act.get("tag") or ""), value=dict(value),
                              form_value=extract_card_form_value(act))
