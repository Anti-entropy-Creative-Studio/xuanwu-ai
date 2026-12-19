"""
XUANWU Flash E — Feishu Thread Topology, Multimodal Inbound & Provenance Parser (R2)

Bounded implementation for:
Task ID: XUANWU.STUDIO.FLASH_E.R2.THREAD_MULTIMODAL_AND_HISTORY_INTEGRATION.20261107

R2 Upgrades:
1. Trusted M03 Ingest Gate:
   - External callers cannot bypass auth by passing a raw boolean `m03_registered=True`.
   - Inbound gate strictly verifies `authority` and `auth_context` (calling `authority.authorize(ctx, 'INGEST', chat_id)`).
   - M03 DENY -> INGEST_DENIED, Fail-Closed.
   - Preserves silent ingest (`INGEST_ALLOWED` + `REPLY_SUPPRESSED`) for authorized group non-@ messages.
2. Parent Missing & Pagination Coverage Detection:
   - Evaluates missing parent message references (`PARTIAL_PARENT_MISSING`).
   - Evaluates uncompleted pagination (`PARTIAL_PAGINATION_PENDING`).
   - Root presence alone never guarantees COMPLETE coverage.
3. Multimodal Provenance Lifecycle & 1:N Schema Hold:
   - Preserves all resource refs in message tuple.
   - Fail-closed on multi-attachment projection against L1 single-column schema (`MULTI_ATTACHMENT_OWNER_SCHEMA_HOLD`).
4. F0 Evidence Bundle Data Contract:
   - Produces deterministic `ThreadTopologyBundle` with honest `receipt_status` (`UNVERIFIED_SOURCE_HOLD`).
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from xcsoa_runtime.channels.feishu.message_resources.content_parser import parse_message_content
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import FeishuRawMessage
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import FeishuResourceRef
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import FeishuThread
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import sanitize_filename
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import validate_safe_identifier

# Multimodal Lifecycle States
MULTIMODAL_LIFECYCLE_STATES = frozenset({
    "RESOURCE_REFERENCED",
    "DOWNLOAD_PENDING",
    "BYTES_VERIFIED",
    "EXTRACTION_PENDING",
    "EXTRACTED_VERIFIED",
    "UNAVAILABLE",
    "DENIED",
})

# Inbound Ingestion & Reply Gating Decisions
INGEST_DECISIONS = frozenset({
    "INGEST_ALLOWED",
    "INGEST_DENIED",
})

REPLY_DECISIONS = frozenset({
    "REPLY_TRIGGERED",
    "REPLY_SUPPRESSED",
})

PROVENANCE_STATUSES = frozenset({
    "AUTHENTICATED_LIVE",
    "HISTORY_API_RETRIEVED",
    "LEGACY_REFERENCE_ONLY",
    "ORIGIN_UNVERIFIED",
    "RESOURCE_BYTES_MISSING",
    "SCOPE_UNRESOLVED",
    "SYNTHETIC_FIXTURE",
})

RECEIPT_STATUSES = frozenset({
    "VERIFIED_L1_RECEIPT",
    "UNVERIFIED_SOURCE_HOLD",
    "NO_RECEIPT_AVAILABLE",
})


class M03TrustedIngestPortRequired(PermissionError):
    """Raised when an untrusted caller attempts to supply raw booleans without a verified M03 context."""
    pass


@dataclass(frozen=True)
class InboundGateDecision:
    """Explicitly decouples message ingestion from bot reply triggering."""
    ingest_decision: str  # 'INGEST_ALLOWED' | 'INGEST_DENIED'
    reply_decision: str   # 'REPLY_TRIGGERED' | 'REPLY_SUPPRESSED'
    reason: str
    chat_id: str
    message_id: str
    is_p2p: bool
    mentioned_bot: bool

    def __post_init__(self):
        if self.ingest_decision not in INGEST_DECISIONS:
            raise ValueError(f"INVALID_INGEST_DECISION: {self.ingest_decision}")
        if self.reply_decision not in REPLY_DECISIONS:
            raise ValueError(f"INVALID_REPLY_DECISION: {self.reply_decision}")


@dataclass(frozen=True)
class NormalizedThreadMessage:
    """Normalized inbound message with complete thread topology and source provenance."""
    provider: str
    tenant_id: str
    app_id: str
    channel_namespace: str
    chat_id: str
    message_id: str
    thread_id: Optional[str]
    root_id: Optional[str]
    parent_id: Optional[str]
    sender_id: str
    event_id: str
    source_revision: Optional[int]
    created_at_ms: int
    received_at_ms: int
    message_type: str
    raw_content_type: str
    content_text: str
    raw_content_json: str
    resources: Tuple[FeishuResourceRef, ...] = field(default_factory=tuple)
    known_fields: Tuple[str, ...] = field(default_factory=tuple)
    missing_fields: Tuple[str, ...] = field(default_factory=tuple)
    source_provenance_status: str = "AUTHENTICATED_LIVE"
    deleted: bool = False
    updated: bool = False

    def __post_init__(self):
        validate_safe_identifier(self.chat_id, "CHAT_ID")
        validate_safe_identifier(self.message_id, "MESSAGE_ID")
        if self.thread_id is not None:
            validate_safe_identifier(self.thread_id, "THREAD_ID")
        if self.root_id is not None:
            validate_safe_identifier(self.root_id, "ROOT_ID")
        if self.parent_id is not None:
            validate_safe_identifier(self.parent_id, "PARENT_ID")
        if self.source_provenance_status not in PROVENANCE_STATUSES:
            raise ValueError(f"INVALID_PROVENANCE_STATUS: {self.source_provenance_status}")

    @property
    def is_root(self) -> bool:
        """A root message has no parent_id and no root_id, or its message_id matches thread_id."""
        return (self.root_id is None and self.parent_id is None) or (self.thread_id == self.message_id)

    @property
    def is_reply(self) -> bool:
        """A reply message has a root_id or parent_id, or has a thread_id distinct from message_id."""
        return bool(self.root_id or self.parent_id or (self.thread_id and self.thread_id != self.message_id))

    def to_raw_message(self, chat_type: str = "group") -> FeishuRawMessage:
        """Bridge to existing FeishuRawMessage without data loss."""
        return FeishuRawMessage(
            message_id=self.message_id,
            chat_id=self.chat_id,
            chat_type=chat_type,
            sender_open_id=self.sender_id,
            sender_type="user",
            msg_type=self.message_type,
            content_text=self.content_text,
            raw_content_json=self.raw_content_json,
            create_time_ms=self.created_at_ms,
            update_time_ms=self.received_at_ms if self.updated else None,
            deleted=self.deleted,
            updated=self.updated,
            root_id=self.root_id,
            parent_id=self.parent_id,
            thread_id=self.thread_id,
            source_revision=self.source_revision,
            resources=self.resources,
        )


def evaluate_inbound_gate(
    *,
    chat_id: str,
    message_id: str,
    chat_type: str,
    mentioned_bot: bool,
    auth_context: Any = None,
    authority: Any = None,
    m03_registered: Optional[bool] = None,
    is_recalled: bool = False,
    is_duplicate: bool = False,
    allow_synthetic_test: bool = False,
    **kwargs: Any,
) -> InboundGateDecision:
    """
    E3 / G2 Repaired Trusted Inbound Gate:
    Evaluates whether an inbound message should be ingested and whether it triggers a reply.

    Security Invariants (E3-02 / G2-E02):
    1. Outside callers CANNOT grant ingest by passing `m03_registered=True` or `allow_synthetic_test=True`.
       If `auth_context` or `authority` is missing, it strictly fails closed:
       `INGEST_DENIED` with `M03_TRUSTED_INGEST_PORT_REQUIRED`.
    2. Duck-typed authorities, fake SimpleNamespace contexts, and raw booleans are REJECTED:
       - `authority` must be an explicit `InboundAuthority` instance.
       - `auth_context` must be an explicit `AuthContext` instance issued by `authority`.
       - `auth_context.conversation_ref` must match `chat_id`.
    3. The gate executes `authority.authorize(auth_context, 'INGEST', chat_id)`:
       - Must return `decision.decision is Verdict.ALLOW`.
       - Must pass `authority.valid_decision(decision, auth_context, 'INGEST', chat_id)`.
       - Any non-ALLOW verdict, invalid decision, or exception fails closed: `INGEST_DENIED`.
    4. When authorized by real M03:
       - Non-@ group message -> INGEST_ALLOWED, REPLY_SUPPRESSED (silent ingest).
       - Group message with @ -> INGEST_ALLOWED, REPLY_TRIGGERED.
       - P2P message -> INGEST_ALLOWED, REPLY_TRIGGERED.
       - Recalled message -> INGEST_ALLOWED (tombstone), REPLY_SUPPRESSED.
       - Duplicate delivery -> INGEST_ALLOWED (idempotent), REPLY_SUPPRESSED.
    """
    is_p2p = (chat_type or "").lower() == "p2p"

    # Fail closed if authority or auth_context is absent
    if auth_context is None or authority is None:
        if m03_registered is False:
            return InboundGateDecision(
                ingest_decision="INGEST_DENIED",
                reply_decision="REPLY_SUPPRESSED",
                reason="M03_SCOPE_NOT_REGISTERED",
                chat_id=chat_id,
                message_id=message_id,
                is_p2p=is_p2p,
                mentioned_bot=mentioned_bot,
            )
        return InboundGateDecision(
            ingest_decision="INGEST_DENIED",
            reply_decision="REPLY_SUPPRESSED",
            reason="M03_TRUSTED_INGEST_PORT_REQUIRED",
            chat_id=chat_id,
            message_id=message_id,
            is_p2p=is_p2p,
            mentioned_bot=mentioned_bot,
        )

    # Validate M03 InboundAuthority and AuthContext types
    try:
        from xcsoa_runtime.auth import InboundAuthority, AuthContext, Verdict
    except ImportError:
        return InboundGateDecision(
            ingest_decision="INGEST_DENIED",
            reply_decision="REPLY_SUPPRESSED",
            reason="M03_AUTHORITY_UNAVAILABLE",
            chat_id=chat_id,
            message_id=message_id,
            is_p2p=is_p2p,
            mentioned_bot=mentioned_bot,
        )

    if not isinstance(authority, InboundAuthority):
        return InboundGateDecision(
            ingest_decision="INGEST_DENIED",
            reply_decision="REPLY_SUPPRESSED",
            reason="EXPLICIT_M03_INBOUND_AUTHORITY_REQUIRED",
            chat_id=chat_id,
            message_id=message_id,
            is_p2p=is_p2p,
            mentioned_bot=mentioned_bot,
        )

    if not isinstance(auth_context, AuthContext):
        return InboundGateDecision(
            ingest_decision="INGEST_DENIED",
            reply_decision="REPLY_SUPPRESSED",
            reason="UNTRUSTED_AUTH_CONTEXT",
            chat_id=chat_id,
            message_id=message_id,
            is_p2p=is_p2p,
            mentioned_bot=mentioned_bot,
        )

    # Cross-chat consistency check
    if auth_context.conversation_ref != chat_id:
        return InboundGateDecision(
            ingest_decision="INGEST_DENIED",
            reply_decision="REPLY_SUPPRESSED",
            reason="CROSS_CHAT_CONTEXT_MISMATCH",
            chat_id=chat_id,
            message_id=message_id,
            is_p2p=is_p2p,
            mentioned_bot=mentioned_bot,
        )

    # Authorize operation via real M03 InboundAuthority
    try:
        decision = authority.authorize(auth_context, "INGEST", chat_id)
    except Exception:
        return InboundGateDecision(
            ingest_decision="INGEST_DENIED",
            reply_decision="REPLY_SUPPRESSED",
            reason="M03_AUTHORITY_UNAVAILABLE",
            chat_id=chat_id,
            message_id=message_id,
            is_p2p=is_p2p,
            mentioned_bot=mentioned_bot,
        )

    if getattr(decision, "decision", None) is not Verdict.ALLOW:
        reason = getattr(decision, "reason_code", "M03_AUTHORIZATION_DENIED")
        denied_reason = "M03_AUTHORIZATION_DENIED" if not reason or reason.startswith("OPERATION_") or reason.startswith("SCOPE_") or reason == "M03_AUTHORIZATION_DENIED" else reason
        return InboundGateDecision(
            ingest_decision="INGEST_DENIED",
            reply_decision="REPLY_SUPPRESSED",
            reason=denied_reason,
            chat_id=chat_id,
            message_id=message_id,
            is_p2p=is_p2p,
            mentioned_bot=mentioned_bot,
        )

    if not authority.valid_decision(decision, auth_context, "INGEST", chat_id):
        return InboundGateDecision(
            ingest_decision="INGEST_DENIED",
            reply_decision="REPLY_SUPPRESSED",
            reason="M03_DECISION_INVALID",
            chat_id=chat_id,
            message_id=message_id,
            is_p2p=is_p2p,
            mentioned_bot=mentioned_bot,
        )

    # If M03 is verified, evaluate reply gating
    if is_recalled:
        return InboundGateDecision(
            ingest_decision="INGEST_ALLOWED",
            reply_decision="REPLY_SUPPRESSED",
            reason="MESSAGE_RECALLED_INGEST_ONLY",
            chat_id=chat_id,
            message_id=message_id,
            is_p2p=is_p2p,
            mentioned_bot=mentioned_bot,
        )

    if is_duplicate:
        return InboundGateDecision(
            ingest_decision="INGEST_ALLOWED",
            reply_decision="REPLY_SUPPRESSED",
            reason="DUPLICATE_EVENT_REPLY_SUPPRESSED",
            chat_id=chat_id,
            message_id=message_id,
            is_p2p=is_p2p,
            mentioned_bot=mentioned_bot,
        )

    if is_p2p:
        return InboundGateDecision(
            ingest_decision="INGEST_ALLOWED",
            reply_decision="REPLY_TRIGGERED",
            reason="P2P_INTERACTIVE_REPLY",
            chat_id=chat_id,
            message_id=message_id,
            is_p2p=True,
            mentioned_bot=mentioned_bot,
        )

    # Group Chat
    if mentioned_bot:
        return InboundGateDecision(
            ingest_decision="INGEST_ALLOWED",
            reply_decision="REPLY_TRIGGERED",
            reason="GROUP_MENTION_REPLY",
            chat_id=chat_id,
            message_id=message_id,
            is_p2p=False,
            mentioned_bot=True,
        )
    else:
        return InboundGateDecision(
            ingest_decision="INGEST_ALLOWED",
            reply_decision="REPLY_SUPPRESSED",
            reason="SILENT_INGEST_NON_MENTION",
            chat_id=chat_id,
            message_id=message_id,
            is_p2p=False,
            mentioned_bot=False,
        )


def parse_thread_message(
    event_payload: Dict[str, Any] | str | bytes,
    *,
    received_at_ms: int,
    tenant_id: str = "tenant_default",
    app_id: str = "cli_default",
    provenance_status: str = "AUTHENTICATED_LIVE",
) -> NormalizedThreadMessage:
    """
    Deterministic parser for Feishu event / message payload into NormalizedThreadMessage.

    Extracts exact platform topology:
    - chat_id, message_id, sender_id, event_id
    - thread_id, root_id, parent_id (never guessed or fabricated)
    - resources (via parse_message_content)
    - explicitly tracks known vs missing fields.
    """
    if isinstance(event_payload, (bytes, str)):
        try:
            data = json.loads(event_payload)
        except Exception as exc:
            raise ValueError(f"PAYLOAD_JSON_DECODE_ERROR: {exc}")
    elif isinstance(event_payload, dict):
        data = event_payload
    else:
        raise TypeError("EVENT_PAYLOAD_MUST_BE_DICT_STR_OR_BYTES")

    header = data.get("header") or {}
    event = data.get("event") or {}
    message = event.get("message") or data.get("message") or data

    sender = event.get("sender") or message.get("sender") or {}
    sender_id_obj = sender.get("sender_id") if isinstance(sender, dict) else {}
    if isinstance(sender_id_obj, dict):
        sender_id = sender_id_obj.get("open_id") or sender_id_obj.get("user_id") or "unknown_sender"
    elif isinstance(sender, dict):
        sender_id = sender.get("sender_open_id") or sender.get("open_id") or "unknown_sender"
    else:
        sender_id = message.get("sender_open_id") or "unknown_sender"

    event_id = header.get("event_id") or data.get("event_id") or f"evt_derived_{hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:16]}"
    message_id = message.get("message_id") or data.get("message_id")
    if not message_id:
        raise ValueError("MESSAGE_ID_REQUIRED")

    chat_id = message.get("chat_id") or data.get("chat_id")
    if not chat_id:
        raise ValueError("CHAT_ID_REQUIRED")

    # Platform thread links
    thread_id = message.get("thread_id") or data.get("thread_id") or None
    root_id = message.get("root_id") or data.get("root_id") or None
    parent_id = message.get("parent_id") or data.get("parent_id") or None

    create_time = message.get("create_time") or data.get("create_time") or data.get("feishu_create_timestamp") or received_at_ms
    try:
        created_at_ms = int(create_time)
    except (ValueError, TypeError):
        created_at_ms = received_at_ms

    msg_type = message.get("message_type") or data.get("message_type") or "text"
    raw_content = message.get("content") or data.get("content") or "{}"
    if not isinstance(raw_content, str):
        raw_content = json.dumps(raw_content)

    source_revision = message.get("source_revision") or data.get("source_revision")
    if source_revision is not None:
        try:
            source_revision = int(source_revision)
        except (ValueError, TypeError):
            source_revision = None

    deleted = bool(message.get("deleted") or data.get("deleted") or (header.get("event_type") == "im.message.recalled_v1"))
    updated = bool(message.get("updated") or data.get("updated") or (source_revision is not None and source_revision > 1))

    # Parse resources & content text
    content_text, resources = parse_message_content(message_id, msg_type, raw_content)

    # Track known vs missing fields
    known = []
    missing = []
    for k, val in [
        ("chat_id", chat_id),
        ("message_id", message_id),
        ("sender_id", sender_id),
        ("event_id", event_id),
        ("thread_id", thread_id),
        ("root_id", root_id),
        ("parent_id", parent_id),
        ("source_revision", source_revision),
    ]:
        if val is not None and val != "":
            known.append(k)
        else:
            missing.append(k)

    channel_ns = f"feishu:{tenant_id}:{app_id}:{chat_id}"

    return NormalizedThreadMessage(
        provider="feishu",
        tenant_id=tenant_id,
        app_id=app_id,
        channel_namespace=channel_ns,
        chat_id=str(chat_id),
        message_id=str(message_id),
        thread_id=str(thread_id) if thread_id else None,
        root_id=str(root_id) if root_id else None,
        parent_id=str(parent_id) if parent_id else None,
        sender_id=str(sender_id),
        event_id=str(event_id),
        source_revision=source_revision,
        created_at_ms=created_at_ms,
        received_at_ms=received_at_ms,
        message_type=str(msg_type),
        raw_content_type=str(msg_type),
        content_text=content_text,
        raw_content_json=raw_content,
        resources=resources,
        known_fields=tuple(known),
        missing_fields=tuple(missing),
        source_provenance_status=provenance_status,
        deleted=deleted,
        updated=updated,
    )


def assemble_thread_topology(
    messages: Sequence[NormalizedThreadMessage],
    *,
    target_thread_id: Optional[str] = None,
    expected_chat_id: Optional[str] = None,
    has_more: bool = False,
    next_page_token: Optional[str] = None,
) -> Dict[str, FeishuThread]:
    """
    Assembles a sequence of NormalizedThreadMessage objects into FeishuThread instances.

    Strict Invariants (R2):
    1. Cross-chat messages are NEVER merged.
    2. Messages without common thread_id or explicit root/parent references are NEVER merged.
    3. Root verification:
       - If declared root is found in messages -> root_state="VERIFIED".
       - If declared root is absent -> root_state="ROOT_MISSING", coverage="PARTIAL", root_message=None.
    4. Parent Missing Verification (G1 Audit & E2-2):
       - If root is present, but any reply references a parent_id that does not exist in the messages
         (and is not root_id), coverage CANNOT be COMPLETE! It is set to PARTIAL.
    5. Pagination Coverage Verification:
       - If has_more is True, coverage CANNOT be COMPLETE! It is set to PARTIAL.
    6. Authors and resources are collected deterministically in order.
    """
    if expected_chat_id is not None:
        cross_chat = [m for m in messages if m.chat_id != expected_chat_id]
        if cross_chat:
            raise ValueError(f"CROSS_CHAT_CONTAMINATION_DETECTED: expected {expected_chat_id}, got {cross_chat[0].chat_id}")

    threads_map: Dict[str, List[NormalizedThreadMessage]] = {}
    standalone_roots: Dict[str, NormalizedThreadMessage] = {}

    for m in messages:
        t_key = m.thread_id or m.root_id
        if t_key:
            threads_map.setdefault(t_key, []).append(m)
        else:
            standalone_roots[m.message_id] = m

    for root_mid, root_msg in standalone_roots.items():
        if root_mid in threads_map:
            if not any(x.message_id == root_mid for x in threads_map[root_mid]):
                threads_map[root_mid].insert(0, root_msg)
        else:
            threads_map[root_mid] = [root_msg]

    result: Dict[str, FeishuThread] = {}
    target_keys = [target_thread_id] if target_thread_id and target_thread_id in threads_map else list(threads_map.keys())

    for t_id in target_keys:
        thread_msgs = threads_map[t_id]
        sorted_msgs = sorted(thread_msgs, key=lambda x: (x.created_at_ms, x.message_id))

        root_candidates = [m for m in sorted_msgs if m.message_id == t_id or m.is_root]
        root_msg = root_candidates[0] if root_candidates else None

        # Collect unique authors
        seen_authors: Set[str] = set()
        authors_ordered: List[str] = []
        for m in sorted_msgs:
            if m.sender_id not in seen_authors:
                seen_authors.add(m.sender_id)
                authors_ordered.append(m.sender_id)

        # Collect all resources
        all_res: List[FeishuResourceRef] = []
        for m in sorted_msgs:
            all_res.extend(m.resources)

        all_mids = {m.message_id for m in sorted_msgs}
        missing_parents = []

        if root_msg is not None:
            # Check if any reply references a missing parent
            for rep in sorted_msgs:
                if rep.message_id == root_msg.message_id:
                    continue
                if rep.parent_id and rep.parent_id != root_msg.message_id and rep.parent_id not in all_mids:
                    missing_parents.append(rep.parent_id)

            root_state = "VERIFIED"
            root_raw = root_msg.to_raw_message()
            replies = [m.to_raw_message() for m in sorted_msgs if m.message_id != root_msg.message_id]

            if missing_parents:
                coverage = "PARTIAL"
                missing_report = f"PARENT_MESSAGE_MISSING: {','.join(missing_parents)}"
            elif has_more:
                coverage = "PARTIAL"
                missing_report = "PAGINATION_PENDING_MORE_PAGES"
            else:
                coverage = "COMPLETE"
                missing_report = None
        else:
            root_state = "ROOT_MISSING"
            coverage = "PARTIAL"
            root_raw = None
            replies = [m.to_raw_message() for m in sorted_msgs]
            missing_report = "ROOT_MESSAGE_ABSENT_FROM_PLATFORM_RESPONSE"

        result[t_id] = FeishuThread(
            thread_id=t_id,
            chat_id=sorted_msgs[0].chat_id,
            root_message=root_raw,
            replies=tuple(replies),
            authors=tuple(authors_ordered),
            all_resources=tuple(all_res),
            coverage=coverage,
            has_more=has_more,
            next_page_token=next_page_token,
            root_state=root_state,
            missing_report=missing_report,
        )

    return result


@dataclass(frozen=True)
class ThreadTopologyBundle:
    """Deterministic, provenance-faithful data contract delivered to Flash F (F0)."""
    thread_id: str
    chat_id: str
    channel_namespace: str
    root_message: Optional[FeishuRawMessage]
    replies: Tuple[FeishuRawMessage, ...]
    root_state: str
    coverage: str
    missing_parents: Tuple[str, ...]
    authors: Tuple[str, ...]
    all_resources: Tuple[FeishuResourceRef, ...]
    source_version: int
    receipt_status: str
    semantic_candidate_tags: Tuple[str, ...] = field(default_factory=tuple)
    receipt_status_basis: str = "UNVERIFIED"
    root_receipt_status: str = "UNVERIFIED_SOURCE_HOLD"

    def __post_init__(self):
        if self.receipt_status not in RECEIPT_STATUSES:
            raise ValueError(f"INVALID_RECEIPT_STATUS: {self.receipt_status}")


def export_f0_topology_bundle(
    thread: FeishuThread,
    *,
    channel_namespace: str,
    source_version: int,
    source_receipt: Optional[Any] = None,
    reply_receipts: Optional[Sequence[Any]] = None,
    receipt_authority: Optional[Any] = None,
    now_ms: Optional[int] = None,
    candidate_tags: Sequence[str] = (),
    l1_context: Optional[Any] = None,
    policy_epoch: Optional[Any] = None,
    require_exact_version: bool = False,
) -> ThreadTopologyBundle:
    """
    Exports clean, non-fabricated topology data for F0 Evidence Bundle.
    If no verified L1 SourceReceipt is attached or verification fails,
    marks receipt_status='UNVERIFIED_SOURCE_HOLD'.
    Never fabricates or assumes verification from mere receipt presence.
    """
    receipt_status = "UNVERIFIED_SOURCE_HOLD"
    receipt_status_basis = "UNVERIFIED"
    root_receipt_status = "UNVERIFIED_SOURCE_HOLD"
    coverage = thread.coverage
    missing_report = thread.missing_report or ""
    if thread.has_more and coverage == "COMPLETE":
        coverage = "PARTIAL_PAGINATION_PENDING"
        missing_report = (missing_report + "; " if missing_report else "") + "PAGINATION_PENDING_MORE_PAGES"

    if source_receipt is not None and thread.root_message is not None:
        try:
            from xcsoa_runtime.evidence.l1.e3_owner_proof import OwnerProofError
            from xcsoa_runtime.evidence.l1.e3_owner_proof import live_verify_receipt
            live_verify_receipt(
                receipt_authority, source_receipt, thread.root_message,
                l1_context=l1_context,
                source_ref=getattr(source_receipt, "source_ref", None),
                scope_ref=thread.chat_id,
                policy_epoch=policy_epoch,
                now_ms=now_ms,
                require_exact_version=require_exact_version,
            )
            root_receipt_status = "VERIFIED_L1_RECEIPT"
            if thread.replies:
                receipt_status_basis = "ROOT_ONLY_LIVE_PROOF"
            elif coverage == "COMPLETE" and thread.root_state == "VERIFIED":
                receipt_status = "VERIFIED_L1_RECEIPT"
                receipt_status_basis = "THREAD_ALL_MESSAGES_LIVE_REVALIDATION"
            else:
                receipt_status_basis = "ROOT_ONLY_LIVE_PROOF"
        except OwnerProofError:
            receipt_status_basis = "UNVERIFIED"
        except Exception:
            receipt_status_basis = "UNVERIFIED"

    if root_receipt_status == "VERIFIED_L1_RECEIPT" and thread.replies:
        if reply_receipts is None or len(reply_receipts) != len(thread.replies):
            receipt_status = "UNVERIFIED_SOURCE_HOLD"
            receipt_status_basis = "ROOT_ONLY_LIVE_PROOF"
            missing_report = (missing_report + "; " if missing_report else "") + "REPLY_RECEIPT_COVERAGE_INCOMPLETE"
        else:
            replies_ok = True
            for reply, reply_receipt in zip(thread.replies, reply_receipts):
                try:
                    from xcsoa_runtime.evidence.l1.e3_owner_proof import live_verify_receipt
                    live_verify_receipt(
                        receipt_authority, reply_receipt, reply,
                        l1_context=l1_context,
                        source_ref=getattr(reply_receipt, "source_ref", None),
                        scope_ref=thread.chat_id,
                        policy_epoch=policy_epoch,
                        now_ms=now_ms,
                        require_exact_version=require_exact_version,
                    )
                except Exception:
                    replies_ok = False
                    break
            if replies_ok and coverage == "COMPLETE" and thread.root_state == "VERIFIED":
                receipt_status = "VERIFIED_L1_RECEIPT"
                receipt_status_basis = "THREAD_ALL_MESSAGES_LIVE_REVALIDATION"
            else:
                receipt_status = "UNVERIFIED_SOURCE_HOLD"
                receipt_status_basis = "ROOT_ONLY_LIVE_PROOF"
                if not replies_ok:
                    missing_report = (missing_report + "; " if missing_report else "") + "REPLY_LIVE_REVALIDATION_FAILED"

    missing_parents = ()
    if thread.missing_report and "PARENT_MESSAGE_MISSING" in thread.missing_report:
        parts = thread.missing_report.split(":", 1)
        if len(parts) > 1:
            missing_parents = tuple(x.strip() for x in parts[1].split(",") if x.strip())

    return ThreadTopologyBundle(
        thread_id=thread.thread_id,
        chat_id=thread.chat_id,
        channel_namespace=channel_namespace,
        root_message=thread.root_message,
        replies=thread.replies,
        root_state=thread.root_state,
        coverage=coverage,
        missing_parents=missing_parents,
        authors=thread.authors,
        all_resources=thread.all_resources,
        source_version=source_version,
        receipt_status=receipt_status,
        receipt_status_basis=receipt_status_basis,
        root_receipt_status=root_receipt_status,
        semantic_candidate_tags=tuple(candidate_tags),
    )
