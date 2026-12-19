"""
XUANWU L1 — Feishu -> L1 / F0 Bridge (R3)

The bridge only *translates* an already-authorised, already-parsed message into
the shapes the existing owners accept. It decides nothing:

* ``to_l1_ingest_payload`` produces exactly ``ChatShardStore.PAYLOAD_FIELDS``.
  ``source_revision`` is passed through unchanged, including ``None`` (UNKNOWN);
  ``ChatShardStore._order`` already handles that as ``ORDER_UNKNOWN`` rather than
  inventing an ordering.
* ``to_l1_origin_from_context`` takes the payload hash domain from the
  authenticated envelope. ``to_l1_origin`` keeps its historical fixture default
  so the frozen R2 test file still runs byte-for-byte, but production callers
  must use the context form.
* ``to_f0_evidence_message`` refuses to build an ``EvidenceMessage`` when the
  adapter has no proven source version or revision. The strict F0 consumer
  requires ``int >= 1``; filling in ``1`` would convert UNKNOWN into a verified
  fact, so the bridge raises instead.

No absolute workspace path is injected into ``sys.path`` here. If a caller wants
to resolve the F0 package from a known root it must say so explicitly through
``XUANWU_F0_EVIDENCE_ROOT``.
"""
import os
import sys
from dataclasses import replace
from typing import Any, Dict, Optional, Tuple

from xcsoa_runtime.channels.feishu.message_resources.feishu_models import FeishuRawMessage
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import FeishuResourceRef


class SourceVersionUnknown(ValueError):
    """Raised when a strict consumer demands a version the source cannot prove."""


def ensure_f0_importable(root: Optional[str] = None) -> None:
    """Optionally expose a caller-approved F0 root. Never guesses a location."""
    candidate = root or os.environ.get("XUANWU_F0_EVIDENCE_ROOT")
    if candidate and candidate not in sys.path:
        sys.path.insert(0, candidate)


# Honour an explicit operator-provided F0 root at import time so a consumer can
# import the strict F0 types directly. Absent the variable nothing is added and
# no Mac workspace path is guessed.
ensure_f0_importable()


def to_l1_ingest_payload(msg: FeishuRawMessage, source_ref: str = "chat-current",
                         *, artifact_ref: Optional[str] = None) -> Dict[str, Any]:
    """Transform a parsed message into ``ChatShardStore.PAYLOAD_FIELDS``.

    ``artifact_ref`` is the L1 registration handle for a published raw object -
    normally ``FeishuResourceRef.storage_ref_id`` from an authorised download.
    Leaving it ``None`` means "this message carries no registered attachment",
    which is correct for text-only messages but is a gap for resource messages.
    """
    if artifact_ref is not None and (
            type(artifact_ref) is not str or not artifact_ref
            or len(artifact_ref) > 256 or any(c in artifact_ref for c in ("/", "\\"))
            or artifact_ref in (".", "..")):
        raise ValueError("ARTIFACT_REF_INVALID")
    return {
        "source_ref": source_ref,
        "message_id": msg.message_id,
        "chat_id": msg.chat_id,
        "sender": msg.sender_open_id,
        "content": msg.content_text,
        "artifact_ref": artifact_ref,
        "source_revision": msg.source_revision,
        "event_time_ms": msg.create_time_ms,
        "deleted": bool(msg.deleted),
        "representation": "SDK_NORMALIZED",
    }


def to_l1_origin(
    msg: FeishuRawMessage,
    event_id: str,
    authenticated_payload_hash: str,
    authenticated_at: int,
    hash_domain: str = "SYNTHETIC_SIGNED_PAYLOAD_SHA256",
) -> Dict[str, Any]:
    """Historical fixture form. Production callers use the context form."""
    return _origin(msg, authenticated_payload_hash, authenticated_at, hash_domain)


def to_l1_origin_from_context(
    msg: FeishuRawMessage,
    context,
    *,
    authenticated_at: Optional[int] = None,
) -> Dict[str, Any]:
    """Origin built from the M03/transport envelope, not from a literal domain.

    ``authenticated_payload_hash`` and the hash domain must match what
    ``ChatShardStore.ingest_authenticated`` compares against
    ``ctx.envelope.payload_hash`` and ``ctx.envelope.message.payload_hash_domain``.
    """
    envelope = getattr(context, "envelope", None)
    if envelope is None:
        raise ValueError("AUTHENTICATED_ENVELOPE_REQUIRED")
    domain = getattr(getattr(envelope, "message", None), "payload_hash_domain", None)
    if not domain:
        raise ValueError("AUTHENTICATED_HASH_DOMAIN_UNAVAILABLE")
    return _origin(
        msg,
        envelope.payload_hash,
        authenticated_at if authenticated_at is not None else int(context.authenticated_at),
        domain,
    )


def to_l1_origin_from_envelope(
    context,
    *,
    thread_fields: Optional[Dict[str, Any]] = None,
    fallback_authenticated_at: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Build the 6- or 9-field origin directly from ``ctx.envelope`` for L1 raw wiring.

    Always reads ``raw_content_type``, ``raw_content``, and ``resources`` from
    ``ctx.envelope.message`` rather than coerced storage models so ``ChatShardStore``
    business-content verification preserves exact transport fidelity (FT-ORIGIN-01).
    """
    envelope = getattr(context, "envelope", None)
    if envelope is None:
        return None
    payload_hash = getattr(envelope, "payload_hash", None)
    if not payload_hash:
        return None
    env_msg = getattr(envelope, "message", None)
    auth_at = getattr(envelope, "authenticated_at", None)
    if type(auth_at) is not int:
        ctx_auth = getattr(context, "authenticated_at", None)
        auth_at = ctx_auth if type(ctx_auth) is int else fallback_authenticated_at
    if type(auth_at) is not int:
        return None
    if thread_fields is None:
        resolved_thread = {
            "thread_id": getattr(env_msg, "thread_id", None) if env_msg is not None else None,
            "root_id": getattr(env_msg, "root_id", None) if env_msg is not None else None,
            "parent_id": getattr(env_msg, "parent_id", None) if env_msg is not None else None,
        }
    else:
        resolved_thread = thread_fields
    origin: Dict[str, Any] = {
        "authenticated_payload_hash": getattr(envelope, "payload_hash", None),
        "hash_domain": getattr(
            env_msg, "payload_hash_domain", "SYNTHETIC_SIGNED_PAYLOAD_SHA256"
        ),
        "thread_id": resolved_thread["thread_id"],
        "root_id": resolved_thread["root_id"],
        "parent_id": resolved_thread["parent_id"],
        "authenticated_at": auth_at,
    }
    if (
        env_msg is not None
        and hasattr(env_msg, "raw_content_type")
        and hasattr(env_msg, "resources")
    ):
        origin["raw_content_type"] = env_msg.raw_content_type
        origin["raw_content"] = getattr(env_msg, "raw_content", None)
        origin["resources"] = [
            {"type": r.type, "file_key": r.file_key, "file_name": r.file_name}
            for r in env_msg.resources
        ]
    return origin


def _origin(msg: FeishuRawMessage, payload_hash: str, authenticated_at: int,
            hash_domain: str) -> Dict[str, Any]:
    resources = [
        {"type": r.resource_type, "file_key": r.file_key, "file_name": r.file_name}
        for r in msg.resources
    ]
    return {
        "authenticated_payload_hash": payload_hash,
        "hash_domain": hash_domain,
        "thread_id": msg.thread_id,
        "root_id": msg.root_id,
        "parent_id": msg.parent_id,
        "authenticated_at": authenticated_at,
        "raw_content_type": msg.msg_type,
        "raw_content": msg.raw_content_json,
        "resources": resources,
    }


def to_f0_resource_refs(resources: Tuple[FeishuResourceRef, ...]) -> Tuple[Any, ...]:
    """Convert adapter resource refs into real F0 ``ResourceRef`` objects."""
    ensure_f0_importable()
    from xcsoa_runtime.context.derived.bundle import ResourceRef

    return tuple(
        ResourceRef(
            carrier_message_ref=r.carrier_message_id,
            resource_key=r.file_key,
            resource_type=r.resource_type,
            ordinal=r.ordinal,
            download_state=_f0_download_state(r.download_state),
            content_sha256=r.content_sha256,
            resource_name=r.file_name,
        )
        for r in resources
    )


def _f0_download_state(adapter_state: str) -> str:
    """Map adapter states onto the four states the strict F0 consumer declares."""
    if adapter_state == "DOWNLOADED_VERIFIED":
        return "DOWNLOADED_VERIFIED"
    if adapter_state == "REFERENCE_ONLY":
        return "REFERENCE_ONLY_NOT_DOWNLOADED"
    # A conflict hold, a denial, an unavailable transport or an unknown outcome
    # all mean "no verified bytes are available to this consumer".
    return "UNAVAILABLE"


def to_f0_evidence_message(msg: FeishuRawMessage, receipt=None, *,
                           source_ref: str = "chat-current",
                           authority=None, ctx=None,
                           now_ms: Optional[int] = None) -> Any:
    """Convert to a real F0 ``EvidenceMessage``, but only on proven L1 facts.

    Order matters. An UNKNOWN version is reported as ``SourceVersionUnknown``
    (the message simply carries no version evidence). A *claimed* version with
    no ``SourceReceipt`` is ``SourceReceiptRequired`` - an arbitrary caller can
    no longer write ``version=999`` and obtain a verified derived object.

    Freshness gate (R6). ``verify`` alone compares a message against a receipt,
    which an old receipt still satisfies. A consumer that wants a *current* proof
    must supply both ``authority`` (an ``L1ReceiptAuthority``) and ``ctx`` (the
    authorised L1 context); the bridge then re-reads L1 with
    ``L1ReceiptAuthority.revalidate`` before building anything. Supplying only
    one of the two is rejected rather than silently downgraded.

    Passing neither is the historical, point-in-time mode. It is accepted so the
    frozen R2 fixtures still run, and it is **not** a freshness guarantee. R6.1
    narrows it further: a receipt that carries ``expires_at`` or
    ``policy_epoch`` asserts something only the live owner can confirm, so the
    point-in-time path is refused for it (``L1_LIVE_REVALIDATION_REQUIRED``).
    A production issuer should always set a TTL, which makes its receipts
    structurally unable to be consumed without revalidation.
    """
    if msg.source_version is None:
        raise SourceVersionUnknown("SOURCE_VERSION_UNKNOWN")
    if msg.source_revision is None:
        raise SourceVersionUnknown("SOURCE_REVISION_UNKNOWN")

    from xcsoa_runtime.evidence.l1.l1_source_receipt import HostClockIntegrationHold
    from xcsoa_runtime.evidence.l1.l1_source_receipt import L1ReceiptAuthority
    from xcsoa_runtime.evidence.l1.l1_source_receipt import SourceReceiptError

    if (authority is None) != (ctx is None):
        raise SourceReceiptError("L1_REVALIDATION_CONTEXT_INCOMPLETE")
    if authority is not None:
        now_ms = authority.resolve_now_ms(now_ms)
    L1ReceiptAuthority.verify(receipt, msg, source_ref=source_ref,
                              now_ms=now_ms)
    revalidation = None
    if authority is not None:
        if (receipt.has_freshness_claim
                and getattr(authority, "clock_mode", "UNINJECTED") != "INJECTED"):
            # R6.2: a freshness-bearing receipt is only as good as the clock it
            # is measured against. Without an owner/Host clock the caller owns
            # time, and a strict consumer must not accept that.
            raise HostClockIntegrationHold(
                "HOST_CLOCK_INTEGRATION_HOLD: freshness-bearing receipt needs an "
                "injected owner clock, authority is UNINJECTED")
        revalidation = authority.revalidate(receipt, ctx, now_ms=now_ms,
                                            watermark=True)
    elif receipt.has_freshness_claim:
        # The receipt asserts an expiry and/or a policy epoch. Those can only be
        # honoured against the live owner, so a point-in-time call is refused
        # rather than silently downgraded to "trust me".
        raise SourceReceiptError(
            "L1_LIVE_REVALIDATION_REQUIRED: receipt carries "
            f"expires_at={receipt.expires_at} policy_epoch={receipt.policy_epoch}")

    # R6.3 B-R62-N3: the caller's resource list is a *projection request*, not
    # evidence. Nothing enters F0 unless this receipt proves exactly it.
    covered = _covered_resources(msg, receipt, revalidation)

    ensure_f0_importable()
    from xcsoa_runtime.context.derived.bundle import EvidenceMessage

    claim_status = (
        "OBSERVED_EVENT"
        if msg.msg_type in ("file", "image")
        else "SPEAKER_CLAIM_NOT_WORLD_FACT"
    )

    return EvidenceMessage(
        message_ref=msg.message_id,
        source_ref=source_ref,
        author_id=msg.sender_open_id,
        text=msg.content_text,
        source_version=receipt.source_version,
        revision=receipt.message_revision,
        created_at_ms=msg.create_time_ms,
        thread_id=msg.thread_id,
        root_id=msg.root_id,
        parent_id=msg.parent_id,
        resource_refs=to_f0_resource_refs(covered),
        claim_key=None,
        claim_value=None,
        claim_status=claim_status,
        source_receipt=receipt,
    )


def _covered_resources(msg: FeishuRawMessage, receipt, revalidation):
    """Return only the resources this receipt actually proves.

    R6.3 ``B-R62-N3``. A receipt issued with ``attachment=None`` is a
    **text-only projection**, even if the message is registered to an artifact.
    It can produce an EvidenceMessage with no resources, and nothing else.

    A receipt issued with an ``AttachmentClaim`` proves exactly one object.
    The caller may ask to project it; it may not add, rename or re-hash it. The
    output ``download_state`` is set from the proof, never copied from the
    caller's string, so ``DOWNLOADED_VERIFIED`` is an owner fact.

    Multi-attachment messages cannot be represented: ``messages.artifact_ref``
    is one column. Asking for two resources raises
    ``MULTI_ATTACHMENT_OWNER_SCHEMA_PENDING`` rather than silently trusting the
    caller for the second one.
    """
    from xcsoa_runtime.evidence.l1.l1_source_receipt import AttachmentProofOmitted
    from xcsoa_runtime.evidence.l1.l1_source_receipt import MultiAttachmentOwnerSchemaPending
    from xcsoa_runtime.evidence.l1.l1_source_receipt import ResourceCoverageError
    from xcsoa_runtime.evidence.l1.l1_source_receipt import ResourceCoverageMismatch
    from xcsoa_runtime.evidence.l1.l1_source_receipt import ResourceCoveragePartial

    resources = tuple(msg.resources)
    claim = getattr(receipt, "attachment", None)
    coverage = getattr(receipt, "attachment_coverage", None)

    if claim is None:
        if resources:
            raise AttachmentProofOmitted(
                "ATTACHMENT_PROOF_OMITTED: the receipt is a text-only projection "
                f"(coverage={coverage}, registered={getattr(receipt, 'artifact_ref', None)}) "
                f"but {len(resources)} resource(s) were projected")
        return ()
    if coverage != "ATTACHMENT_VERIFIED":
        raise ResourceCoverageError(
            f"RECEIPT_ATTACHMENT_COVERAGE_INCONSISTENT: claim present but "
            f"coverage={coverage}")
    if revalidation is None:
        # A point-in-time receipt may still match an old message object; it is
        # not a *current* byte proof. Resource projection is therefore only
        # allowed through the live owner path.
        raise ResourceCoverageError(
            "L1_LIVE_REVALIDATION_REQUIRED_FOR_ATTACHMENT: byte proof cannot be "
            "projected without a live L1 owner check")
    if claim.storage_ref_id != getattr(receipt, "artifact_ref", None):
        # A point-in-time receipt is not token-checked here. Refuse a swapped
        # claim whose StorageRef is not the registration the receipt names.
        raise ResourceCoverageMismatch(
            "RECEIPT_ATTACHMENT_NOT_REGISTERED: claim names a different artifact "
            "than the receipt")
    if not resources:
        raise ResourceCoveragePartial(
            "RESOURCE_COVERAGE_PARTIAL: the receipt proves an attachment that the "
            "caller did not project")
    if len(resources) != 1:
        raise MultiAttachmentOwnerSchemaPending(
            "MULTI_ATTACHMENT_OWNER_SCHEMA_PENDING: messages.artifact_ref is a "
            f"single column; {len(resources)} resources were projected")
    resource = resources[0]
    problems = []
    if resource.carrier_message_id != receipt.message_ref:
        problems.append("CARRIER")
    if resource.file_key != claim.file_key:
        problems.append("FILE_KEY")
    if resource.resource_type != claim.resource_type:
        problems.append("RESOURCE_TYPE")
    if (resource.content_sha256 is not None
            and resource.content_sha256 != claim.content_sha256):
        problems.append("CONTENT_SHA256")
    if (resource.storage_ref_id is not None
            and resource.storage_ref_id != claim.storage_ref_id):
        problems.append("STORAGE_REF_ID")
    if resource.byte_size is not None and resource.byte_size != claim.byte_size:
        problems.append("BYTE_SIZE")
    if resource.download_state != "DOWNLOADED_VERIFIED":
        problems.append("DOWNLOAD_STATE")
    if problems:
        raise ResourceCoverageMismatch(
            "RESOURCE_COVERAGE_MISMATCH: " + ",".join(problems))
    if revalidation is not None and not revalidation.attachment_proof:
        # The live owner no longer stands behind the bytes, so the point-in-time
        # receipt must not be promoted to a verified resource.
        raise ResourceCoverageMismatch(
            "ATTACHMENT_PROOF_NOT_CURRENT: live revalidation proved body only")
    # Build the projection from the proof, not from the caller's strings.
    return (replace(
        resource,
        ordinal=0,
        download_state="DOWNLOADED_VERIFIED",
        local_storage_path=claim.path,
        content_sha256=claim.content_sha256,
        byte_size=claim.byte_size,
        storage_ref_id=claim.storage_ref_id,
        error_code=None,
        retryable=False,
    ),)
