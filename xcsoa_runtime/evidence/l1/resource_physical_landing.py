"""Additive resource commit protocol of the original RawPhysicalSession.

All keys come from an original authenticated/persisted source. No second source
owner or permission callback is installed; the existing M03 and Raw owners run.
"""
import hashlib
from contextlib import ExitStack
from pathlib import Path

from xcsoa_runtime.channels.feishu.message_resources.authorization_gate import SourceAuthorizationGate
from xcsoa_runtime.evidence.l1.l1_source_receipt import SourceReceiptError
from xcsoa_runtime.evidence.l1.raw_storage_contract import StagedBytes
from xcsoa_runtime.evidence.l1.raw_storage_contract import STAGING_DIRNAME
from xcsoa_runtime.evidence.l1.resource_source_receipt import resource_data
from xcsoa_runtime.evidence.l1.resource_source_receipt import authority_ready
from xcsoa_runtime.evidence.l1 import source_message_resources as registration

#: The recovery refusal type is defined next to the sealed-set reader that first
#: needs it; re-exported here so a caller of this module has one import for the
#: call and the refusal it must catch.
CrossAuthorPublicationHold = registration.CrossAuthorPublicationHold


def _admit(session, ctx, operation="READ"):
    from xcsoa_runtime.evidence.l1.raw_physical_landing import TRUSTED_AUTHORIZATION
    if session.authorization_mode != TRUSTED_AUTHORIZATION:
        raise PermissionError("TRUSTED_ORIGINAL_RESOURCE_SESSION_REQUIRED")
    session._validate_context(ctx, operation)
    gate = SourceAuthorizationGate(session.authority)
    if operation == "INGEST" and getattr(ctx, "ingest_only", False):
        gate.authorize_ingest(ctx, source_ref=session.source_ref)
    else:
        gate.authorize_read(ctx)
    authority_ready(session.receipt_auth, ctx, operation=operation,
                    source_ref=session.source_ref)
    expect = getattr(session.store.authorize, "expect", None)
    if callable(expect):
        expect(ctx, operation=operation)


def source_revision_of(message):
    """The platform revision this source message carries, or ``None``.

    W19-RES-13. The multi-resource ingest used to write a hardcoded ``None``,
    which is right only while no transport retains a revision and wrong the
    moment one does: the value would be dropped before L1 could order a
    resource-set change by it, and the row would say "revision unknown" about a
    message whose revision was known.

    This forwards the evidence and nothing more. The current transport has no
    such field (``FeishuInboundMessage`` carries ``platform_update_time_ms`` but
    no revision), so today the answer is ``None`` for every real message - that
    is the honest value, and this function does not invent one. Deriving a count
    from ``updated`` or from two differing timestamps stays forbidden, exactly as
    ``FeishuRawMessage`` documents.

    A present value is validated the same way the message model validates it, so
    a caller cannot launder ``True``, ``0`` or a string through this seam.
    """
    revision = getattr(message, "source_revision", None)
    if revision is None:
        return None
    if type(revision) is not int or revision < 1:
        raise ValueError("SOURCE_REVISION_INVALID")
    return revision


def provision(session, ctx):
    session._require_writable()
    _admit(session, ctx, "INGEST")
    result = registration.initialize(session.store, ctx, session.source_ref)
    session.receipt_auth._activate_resource_mode(ctx, session.source_ref)
    return result


def register(session, ctx):
    session._require_writable()
    _admit(session, ctx, "INGEST")
    # Read-only schema admission before committing any canonical event.
    with session.store._connection(ctx, session.source_ref, metadata_only=True) as (db, _):
        registration.require_schema(db)
    session.receipt_auth._activate_resource_mode(ctx, session.source_ref)
    m = ctx.envelope.message
    minimum = 1 if m.raw_content_type == "post" else 2
    if not minimum <= len(m.resources) <= 64:
        raise ValueError("MULTI_RESOURCE_SOURCE_REQUIRED")
    event_time = getattr(m, "platform_update_time_ms", None)
    event_time = m.create_time if event_time is None else event_time
    payload = dict(source_ref=session.source_ref, chat_id=session.chat_id, message_id=m.message_id,
        sender=ctx.member_id, content=m.body_text, artifact_ref=None,
        source_revision=source_revision_of(m),
        event_time_ms=event_time,
        deleted=False, representation="SDK_NORMALIZED")
    origin = dict(authenticated_payload_hash=ctx.envelope.payload_hash,
        hash_domain=getattr(m, "payload_hash_domain", "SYNTHETIC_SIGNED_PAYLOAD_SHA256"),
        thread_id=getattr(m, "thread_id", None), root_id=getattr(m, "root_id", None),
        parent_id=getattr(m, "parent_id", None), authenticated_at=ctx.envelope.authenticated_at,
        raw_content_type=m.raw_content_type, raw_content=getattr(m, "raw_content", None),
        resources=[dict(type=r.type, file_key=r.file_key, file_name=r.file_name) for r in m.resources])
    result = session.store.ingest_authenticated(ctx, (session.namespace.binding_id, ctx.envelope.event_id),
                                               payload, origin=origin)
    if result["normalization_status"] not in {"APPLIED", "UNCHANGED"}:
        raise ValueError("RESOURCE_SOURCE_INGEST_NOT_CURRENT")
    _admit(session, ctx, "INGEST")
    return registration.register(session.store, ctx, session.source_ref, issuer=session.receipt_auth)


def _entry(registered, ordinal):
    if type(ordinal) is not int or not 0 <= ordinal < len(registered["resources"]):
        raise ValueError("RESOURCE_ORDINAL_INVALID")
    return registered["resources"][ordinal]


def _discard_binding_stage(session, binding):
    rel = Path(binding["stage_relpath"])
    if len(rel.parts) != 2 or rel.parts[0] != STAGING_DIRNAME:
        raise ValueError("OWNED_RESOURCE_STAGE_PATH_REQUIRED")
    session.raw_mgr.discard_staged(StagedBytes(path=session.raw_mgr.raw_root / rel,
        size=binding["byte_size"], sha256=binding["content_sha256"]))


def _finish(session, ctx, message_id, ordinal, *, staged=None, fault_hook=None):
    # The existing M03 writer transaction covers all local publication and
    # commit steps. A saved INTENT never re-creates a removed DOWNLOAD action.
    _admit(session, ctx, "INGEST")
    port = getattr(session.authority, "authorization_fence", None)
    if not callable(port):
        raise PermissionError("ORIGINAL_OWNER_DOWNLOAD_RELEASE_PORT_REQUIRED")
    with port(ctx, "ATTACHMENT_DOWNLOAD"):
        _finish_registered(session, ctx, message_id, ordinal, staged=staged, fault_hook=fault_hook)
    return read(session, ctx, message_id, resource_ordinal=ordinal)


def _finish_registered(session, ctx, message_id, ordinal, *, staged=None, fault_hook=None):
    _admit(session, ctx, "INGEST")
    gate = SourceAuthorizationGate(session.authority)
    def current_source():
        return gate.check_registered_download(ctx, receipt_authority=session.receipt_auth,
            source_ref=session.source_ref, message_id=message_id, resource_ordinal=ordinal)
    registered, entry = current_source()
    binding, metadata = entry["binding"], registered["metadata"]
    if ctx.member_id != metadata["member_id"]:
        raise PermissionError("RESOURCE_RECOVERY_AUTHOR_REQUIRED")
    if binding is None:
        raise ValueError("RESOURCE_DOWNLOAD_PENDING")
    if binding["state"] == "VERIFIED":
        _discard_binding_stage(session, binding)
        return
    existing = session.raw_mgr.visibility_locator(binding["storage_ref_id"])
    if existing is not None and existing["state"] == "REVOKED_VISIBILITY":
        raise PermissionError("RESOURCE_VISIBILITY_WITHDRAWN")
    target = session.raw_mgr.absolute_path_for_relpath(binding["raw_relpath"])
    if existing is None:
        if staged is None:
            path = session.raw_mgr.absolute_path_for_relpath(binding["stage_relpath"])
            staged = StagedBytes(path=path, size=binding["byte_size"], sha256=binding["content_sha256"])
        current_source()
        session.raw_mgr.publish_staged(staged, target, storage_ref_id=binding["storage_ref_id"],
            chat_id=session.chat_id, message_id=message_id, file_key=entry["file_key"],
            namespace_hash=session.namespace_hash, resource_type=entry["storage_type"],
            now_ms=metadata["source_event_time_ms"])
    session._fault(fault_hook, "resource_after_publish")
    current_source()
    registration.binding_state(session.store, ctx, session.source_ref, message_id, ordinal, "PUBLISHED",
                               issuer=session.receipt_auth)
    receipt = session.receipt_auth.issue_resource(ctx, session.source_ref, message_id, resource_ordinal=ordinal)
    session._fault(fault_hook, "resource_after_receipt")
    _admit(session, ctx, "INGEST")
    current_source()
    if not session.raw_mgr.mark_evidence_committed(binding["storage_ref_id"], namespace_hash=session.namespace_hash,
            chat_id=session.chat_id, message_id=message_id, file_key=entry["file_key"],
            content_sha256=binding["content_sha256"], byte_size=binding["byte_size"], resource_type=entry["storage_type"]):
        raise PermissionError("RESOURCE_RAW_COMMIT_REJECTED")
    registration.binding_state(session.store, ctx, session.source_ref, message_id, ordinal, "VERIFIED",
                               issuer=session.receipt_auth)
    session._fault(fault_hook, "resource_after_commit")
    session.receipt_auth.revalidate_resource(receipt, ctx)
    _discard_binding_stage(session, binding)


def _attachment_target(session, registered, entry):
    metadata = registered["metadata"]
    name = entry["file_name"]
    if not name:
        first = next(item for item in registered["resources"] if item["file_key"] == entry["file_key"])
        name = f"resource-{first['ordinal']}.bin"
    return session.raw_mgr.resolve_attachment_path(scope_id=session.chat_id,
        event_time_ms=metadata["source_event_time_ms"], message_id=metadata["message_id"],
        file_key=entry["file_key"], file_name=name, namespace_hash=session.namespace_hash)


def prepare(session, ctx, *, resource_ordinal, raw_bytes, fault_hook=None):
    session._require_writable()
    _admit(session, ctx, "INGEST")
    if type(raw_bytes) is not bytes or len(raw_bytes) > 100 * 1024 * 1024:
        raise ValueError("EXACT_BOUNDED_RESOURCE_BYTES_REQUIRED")
    registered = register(session, ctx)
    entry = _entry(registered, resource_ordinal)
    gate = SourceAuthorizationGate(session.authority)
    grant = gate.authorize(ctx, message_id=registered["metadata"]["message_id"],
        file_key=entry["file_key"], resource_type=entry["transport_type"])
    digest = hashlib.sha256(raw_bytes).hexdigest()
    previous = entry["binding"]
    if previous and (previous["content_sha256"] != digest or previous["byte_size"] != len(raw_bytes)):
        raise ValueError("REGISTERED_RESOURCE_BYTES_CONFLICT")
    if previous and previous["state"] == "VERIFIED":
        return dict(state="VERIFIED", message_id=registered["metadata"]["message_id"], resource_ordinal=resource_ordinal)
    if previous and (previous["state"] == "PUBLISHED"
            or session.raw_mgr.absolute_path_for_relpath(previous["stage_relpath"]).is_file()):
        return dict(state=previous["state"], message_id=registered["metadata"]["message_id"],
                    resource_ordinal=resource_ordinal)
    staged = session.raw_mgr.stage_bytes(raw_bytes, expected_sha256=digest)
    intent = False
    try:
        metadata = registered["metadata"]
        sid = session.raw_mgr.storage_ref_id(session.chat_id, metadata["message_id"], entry["file_key"],
            digest, entry["storage_type"], namespace_hash=session.namespace_hash)
        target = _attachment_target(session, registered, entry)
        plan = dict(storage_ref_id=sid, content_sha256=digest, byte_size=len(raw_bytes),
            raw_relpath=str(Path(target).relative_to(session.raw_mgr.raw_root)),
            stage_relpath=str(staged.path.relative_to(session.raw_mgr.raw_root)), state="INTENT")
        plan["registration_mac"] = registration.owner_mac(session.receipt_auth, session.store,
                                                        registration.binding_payload(registered, entry, plan))
        gate.reauthorize(grant, ctx)
        registration.binding_intent(session.store, ctx, session.source_ref, metadata["message_id"],
            resource_ordinal, plan, issuer=session.receipt_auth)
        intent = True
        session._fault(fault_hook, "resource_after_intent")
        gate.reauthorize(grant, ctx)
        return dict(state="INTENT", message_id=metadata["message_id"], resource_ordinal=resource_ordinal,
                    content_sha256=digest, byte_size=len(raw_bytes), resource_set_sha256=registered["resource_set_sha256"])
    finally:
        if not intent:
            session.raw_mgr.discard_staged(staged)


def write(session, ctx, *, resource_ordinal, raw_bytes, fault_hook=None):
    value = prepare(session, ctx, resource_ordinal=resource_ordinal, raw_bytes=raw_bytes, fault_hook=fault_hook)
    return _finish(session, ctx, value["message_id"], resource_ordinal, fault_hook=fault_hook)


def read(session, ctx, message_id, *, resource_ordinal, anchor=None, require_anchor=False):
    _admit(session, ctx)
    if require_anchor and anchor is None:
        raise ValueError("RESOURCE_ANCHOR_REQUIRED")
    if anchor is None:
        anchor = session.receipt_auth.issue_resource(ctx, session.source_ref, message_id,
                                                     resource_ordinal=resource_ordinal).to_anchor()
    if anchor.get("message_ref") != message_id or anchor.get("resource_ordinal") != resource_ordinal:
        raise ValueError("EXACT_RESOURCE_ANCHOR_REQUIRED")
    session.receipt_auth.revalidate_resource_anchor(anchor, ctx=ctx, scope_ref=session.chat_id)
    registered, entry, data, _ = resource_data(session.receipt_auth, ctx, session.source_ref,
                                             message_id, resource_ordinal)
    prepared = dict(state="VERIFIED", message_id=message_id, source_ref=session.source_ref,
        resource_ordinal=resource_ordinal, file_key=entry["file_key"], resource_type=entry["storage_type"],
        transport_type=entry["transport_type"], resource_set_sha256=registered["resource_set_sha256"],
        storage_ref_id=entry["binding"]["storage_ref_id"], content_sha256=entry["binding"]["content_sha256"],
        byte_size=entry["binding"]["byte_size"], receipt_anchor=anchor, bytes=data)
    session.receipt_auth.revalidate_resource_anchor(anchor, ctx=ctx, scope_ref=session.chat_id)
    _admit(session, ctx)
    port = getattr(session.authority, "read_release_fence", None)
    if not callable(port):
        raise PermissionError("ORIGINAL_OWNER_READ_RELEASE_PORT_REQUIRED")
    from integration.business_b.source_serialization import original_source_release_fence
    # Reserve the original source/visibility writers after entering M03, then
    # reverify the explicit resource proof. Keep both reservations alive until
    # the original M03 context has actually committed its release transaction.
    try:
        with ExitStack() as source_reservations:
            with port(ctx):
                source_reservations.enter_context(original_source_release_fence(
                    session.receipt_auth, ctx=ctx, anchors=(anchor,)))
                session.receipt_auth.revalidate_resource_anchor(anchor, ctx=ctx, scope_ref=session.chat_id)
    except SourceReceiptError as exc:
        raise PermissionError("RESOURCE_SOURCE_RELEASE_REVALIDATION_DENIED:" + str(exc)) from exc
    return prepared


def cross_author_publication_plan(session, ctx, *, decision, source_ctx, message_id,
                                  resource_ordinal, raw_bytes, expected_set_sha256):
    """Verify one cross-author recovery fully, then refuse to commit it.

    Authorization for a non-author already exists: RES-15 asks the original M03
    owner and issues an opaque decision. No write edge ever accepted that
    decision, and this function still does not write one - the original L1 Owner
    has not said who may publish historic bytes when the requester is not the
    original sender (D05). What it does instead is remove every *other* possible
    reason to doubt the recovery, so the remaining reason is a decision and not
    an unknown:

    * access: the decision is re-asked of the original owner at the download
      fence, never trusted because it is an object of the right class;
    * identity: message, revision, version, ordinal, ``file_key``, author,
      source event and payload hash are compared against the original sealed
      ``rs1:`` set - not against the caller, and not against the decision alone;
    * content: the supplied bytes must match the sealed hash and size exactly, so
      a truncated or substituted body cannot become the historical bytes;
    * provenance: the requester is recorded as the requester. It can never be
      written as the author, which is the one thing a "current request" would
      otherwise be able to do to a historical origin.

    An occurrence that has never had bytes is refused rather than published: with
    no original hash there is nothing to check the bytes against, so accepting
    them would let this request *become* the origin. That case needs the same D05
    contract as the commit itself.
    """
    from m03_registration.historical_resource import (DELIVERY_PURPOSE,
                                                      HistoricalOccurrenceDecisionV1,
                                                      revalidate_historical_occurrence)
    from xcsoa_runtime.auth import Verdict

    if type(decision) is not HistoricalOccurrenceDecisionV1:
        raise registration.CrossAuthorPublicationHold(
            "CROSS_AUTHOR_SOURCE_ACCESS_REQUIRED")
    if decision.decision is not Verdict.ALLOW or decision.purpose != DELIVERY_PURPOSE:
        raise registration.CrossAuthorPublicationHold(
            "CROSS_AUTHOR_SOURCE_ACCESS_REQUIRED")
    # Read admission of the *requesting* principal; the original owner is asked
    # again below for the source side.
    _admit(session, ctx, "READ")

    sealed = registration.sealed_occurrence(
        session.store, ctx, session.source_ref, message_id, resource_ordinal,
        issuer=session.receipt_auth, expected_set_sha256=expected_set_sha256)
    identity = decision.source_identity
    if identity.message_ref != sealed["message_id"]:
        raise registration.CrossAuthorPublicationHold("CROSS_AUTHOR_MESSAGE_MISMATCH")
    if identity.ordinal != resource_ordinal:
        raise registration.CrossAuthorPublicationHold("CROSS_AUTHOR_ORDINAL_MISMATCH")
    if identity.file_key != sealed["file_key"]:
        raise registration.CrossAuthorPublicationHold("CROSS_AUTHOR_FILE_KEY_MISMATCH")
    if identity.message_revision != sealed["message_revision"]:
        raise registration.CrossAuthorPublicationHold("CROSS_AUTHOR_REVISION_CHANGED")
    if identity.source_version != sealed["source_version"]:
        raise registration.CrossAuthorPublicationHold(
            "CROSS_AUTHOR_SOURCE_VERSION_CHANGED")
    if identity.author_id != sealed["author_id"]:
        raise registration.CrossAuthorPublicationHold(
            "CROSS_AUTHOR_SOURCE_AUTHOR_MISMATCH")
    if (decision.resource_set_sha256 is not None
            and decision.resource_set_sha256 != sealed["resource_set_sha256"]):
        raise registration.CrossAuthorPublicationHold(
            "CROSS_AUTHOR_SET_DIGEST_MISMATCH")

    if revalidate_historical_occurrence(ctx, decision, source_ctx=source_ctx,
                                        phase="before_download") is not True:
        raise registration.CrossAuthorPublicationHold(
            "CROSS_AUTHOR_SOURCE_ACCESS_NOT_CURRENT")

    if sealed["siblings_in_flight"]:
        raise registration.CrossAuthorPublicationHold("CROSS_AUTHOR_SET_IN_FLIGHT")
    if sealed["bytes_state"] == "VERIFIED":
        # The original owner already reports these bytes as published and
        # locatable, so there is nothing to recover; a second write would be a
        # second publication of one occurrence.
        raise registration.CrossAuthorPublicationHold(
            "CROSS_AUTHOR_OCCURRENCE_ALREADY_VERIFIED")
    if type(raw_bytes) is not bytes:
        raise registration.CrossAuthorPublicationHold(
            "CROSS_AUTHOR_EXACT_BYTES_REQUIRED")
    if sealed["content_sha256"] is None or sealed["byte_size"] is None:
        raise registration.CrossAuthorPublicationHold(
            "CROSS_AUTHOR_FIRST_PUBLICATION_REQUIRES_D05")
    if sealed["byte_size"] > decision.max_bytes:
        raise registration.CrossAuthorPublicationHold(
            "CROSS_AUTHOR_EXCEEDS_HOST_BOUND")
    if len(raw_bytes) != sealed["byte_size"]:
        raise registration.CrossAuthorPublicationHold(
            "CROSS_AUTHOR_BYTES_SIZE_MISMATCH")
    if hashlib.sha256(raw_bytes).hexdigest() != sealed["content_sha256"]:
        raise registration.CrossAuthorPublicationHold(
            "CROSS_AUTHOR_BYTES_SHA_MISMATCH")
    if ctx.member_id == sealed["author_id"]:
        # The author has the original edge; this port must not become a second
        # one, or "cross-author" would quietly widen into "anyone".
        raise registration.CrossAuthorPublicationHold("CROSS_AUTHOR_NOT_APPLICABLE")

    publication_fence = revalidate_historical_occurrence(
        ctx, decision, source_ctx=source_ctx, phase="before_publish")
    reasons = ["D05_REQUIRED"]
    if publication_fence is not True:
        # Reported as its own reason: the original owner still calls these bytes
        # unverified, so even with D05 the publish fence would refuse today.
        reasons.append("ORIGINAL_OWNER_CONTENT_NOT_VERIFIED")
    return dict(schema="W19_CROSS_AUTHOR_PUBLICATION_PLAN_V1",
                state="VERIFIED_NOT_COMMITTED", commit="NOT_COMMITTED",
                reasons=reasons,
                revalidated_phases={"before_download": True,
                                    "before_publish": bool(publication_fence)},
                set_ref=sealed["set_ref"],
                resource_set_sha256=sealed["resource_set_sha256"],
                message_id=sealed["message_id"],
                message_revision=sealed["message_revision"],
                source_version=sealed["source_version"],
                original_event_id=sealed["original_event_id"],
                authenticated_payload_hash=sealed["authenticated_payload_hash"],
                original_author_id=sealed["author_id"],
                requester_id=ctx.member_id,
                ordinal=sealed["ordinal"],
                file_key=sealed["file_key"],
                transport_type=sealed["transport_type"],
                source_binding_state=sealed["bytes_state"],
                content_sha256=sealed["content_sha256"],
                byte_size=sealed["byte_size"],
                max_bytes=decision.max_bytes,
                decision_reason=decision.reason_code,
                decision_expires_at_ms=decision.expires_at_ms)


def recover(session, ctx, message_id):
    session._require_writable()
    _admit(session, ctx, "INGEST")
    registered = registration.read(session.store, ctx, session.source_ref, message_id, issuer=session.receipt_auth)
    results = []
    for entry in registered["resources"]:
        try:
            value = _finish(session, ctx, message_id, entry["ordinal"])
            results.append({k: v for k, v in value.items() if k != "bytes"})
        except (ValueError, OSError, PermissionError) as exc:
            results.append(dict(resource_ordinal=entry["ordinal"], state="PENDING", reason=type(exc).__name__))
    return tuple(results)
