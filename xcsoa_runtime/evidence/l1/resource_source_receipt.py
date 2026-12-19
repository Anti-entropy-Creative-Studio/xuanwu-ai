"""Resource proofs from the existing keyed L1 issuer, explicitly versioned.

The public port accepts only source/message/ordinal, never caller claims/rows.
It re-reads original registered source, HMAC registration, locator and bytes.
"""
import base64
from dataclasses import dataclass, replace
import hashlib
import hmac
import json
import re

from xcsoa_runtime.evidence.l1.l1_source_receipt import AttachmentClaim
from xcsoa_runtime.evidence.l1.l1_source_receipt import SourceReceipt
from xcsoa_runtime.evidence.l1.l1_source_receipt import SourceReceiptError
from xcsoa_runtime.evidence.l1.l1_source_receipt import SourceReceiptMismatch
from xcsoa_runtime.evidence.l1.l1_source_receipt import SourceReceiptStale
from xcsoa_runtime.evidence.l1.l1_source_receipt import _ISSUER
from xcsoa_runtime.evidence.l1.raw_storage_contract import namespace_hash_for_identity
from xcsoa_runtime.evidence.l1 import source_message_resources as registration

SCHEMA = "L1_SOURCE_RESOURCE_RECEIPT_V1"
PREFIX = "L1RS1"


@dataclass(frozen=True, kw_only=True)
class ResourceSourceReceipt(SourceReceipt):
    resource_set_sha256: str
    resource_ordinal: int
    authenticated_origin_sha256: str

    def to_anchor(self):
        value = super().to_anchor()
        value.update(schema_version=SCHEMA, resource_set_sha256=self.resource_set_sha256,
            resource_ordinal=self.resource_ordinal, authenticated_origin_sha256=self.authenticated_origin_sha256,
            parent_artifact_ref=None)
        return value


def _payload(anchor):
    return {k: v for k, v in anchor.items() if k != "source_receipt_id"}


def _epoch(authority):
    if authority._resource_authority is None:
        raise SourceReceiptError("ORIGINAL_RESOURCE_M03_AUTHORITY_REQUIRED")
    # The original governance helper reads its original shared connection;
    # no caller ctx epoch, private cache or independently maintained counter.
    from m03_registration.governance import current_epoch
    return str(current_epoch(authority._resource_authority.archive.connection))


def authority_ready(authority, ctx, *, operation="READ", source_ref=None):
    from xcsoa_runtime.channels.feishu.message_resources.authorization_gate import SourceAuthorizationGate
    from m03_registration.governance import mutation_epoch_guard_enabled, assert_mutation_epoch_guard
    owner = authority._resource_authority
    if owner is None or not callable(getattr(owner, "read_release_fence", None)):
        raise SourceReceiptError("ORIGINAL_CLOCKED_GUARDED_RESOURCE_AUTHORITY_REQUIRED")
    gate = SourceAuthorizationGate(owner)
    if operation == "INGEST" and getattr(ctx, "ingest_only", False):
        gate.authorize_ingest(ctx, source_ref=source_ref)
    else:
        gate.authorize_read(ctx)
    if not mutation_epoch_guard_enabled(owner.archive.connection):
        raise SourceReceiptError("RESOURCE_MUTATION_GUARD_REQUIRED")
    assert_mutation_epoch_guard(owner.archive.connection)


def _mint(authority, payload):
    if authority._key is None or authority.clock_mode != "INJECTED":
        raise SourceReceiptError("KEYED_CLOCKED_ORIGINAL_RESOURCE_ISSUER_REQUIRED")
    raw = registration.canonical(payload).encode()
    encoded = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    mac = hmac.new(authority._key, (PREFIX + "." + encoded).encode(), hashlib.sha256).hexdigest()
    return PREFIX + "." + encoded + "." + mac


def _parse(authority, anchor):
    if type(anchor) is not dict or anchor.get("schema_version") != SCHEMA:
        raise SourceReceiptMismatch("EXPLICIT_RESOURCE_RECEIPT_VERSION_REQUIRED")
    token = anchor.get("source_receipt_id")
    if type(token) is not str or len(token) > 16384:
        raise SourceReceiptMismatch("RESOURCE_RECEIPT_TOKEN_INVALID")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != PREFIX or not re.fullmatch("[0-9a-f]{64}", parts[2]):
        raise SourceReceiptMismatch("RESOURCE_RECEIPT_TOKEN_INVALID")
    expected = hmac.new(authority._key or b"", (PREFIX + "." + parts[1]).encode(), hashlib.sha256).hexdigest()
    if authority._key is None or not hmac.compare_digest(expected, parts[2]):
        raise SourceReceiptMismatch("RESOURCE_RECEIPT_SEAL_INVALID")
    try:
        raw = base64.b64decode(parts[1] + "=" * (-len(parts[1]) % 4), altchars=b"-_", validate=True)
        payload = json.loads(raw)
        if registration.canonical(payload).encode() != raw or payload != _payload(anchor):
            raise ValueError()
    except (ValueError, TypeError, UnicodeError):
        raise SourceReceiptMismatch("RESOURCE_RECEIPT_ANCHOR_CHANGED") from None
    return payload


def resource_data(authority, ctx, source_ref, message_ref, ordinal, *, verified=True):
    authority_ready(authority, ctx)
    authority._activate_resource_mode(ctx, source_ref)
    registered = registration.read(authority._store, ctx, source_ref, message_ref, issuer=authority)
    if type(ordinal) is not int or not 0 <= ordinal < len(registered["resources"]):
        raise SourceReceiptMismatch("RESOURCE_ORDINAL_INVALID")
    entry = registered["resources"][ordinal]
    binding = entry["binding"]
    if binding is None or binding.get("state") not in ({"VERIFIED"} if verified else {"PUBLISHED", "VERIFIED"}):
        raise SourceReceiptMismatch("RESOURCE_BYTES_NOT_REGISTERED")
    metadata = registered["metadata"]
    ns_hash = namespace_hash_for_identity(*metadata["namespace"])
    sid = authority._storage.storage_ref_id(metadata["chat_id"], message_ref, entry["file_key"],
        binding["content_sha256"], entry["storage_type"], namespace_hash=ns_hash)
    if sid != binding["storage_ref_id"]:
        raise SourceReceiptMismatch("RESOURCE_STORAGE_REF_CHANGED")
    loc = authority._storage.visibility_locator(sid)
    allowed = {"PROMOTED_TO_EVIDENCE", "SHARED_OBSERVED"}
    if not verified:
        allowed.add("PUBLISHED_UNCOMMITTED")
    expected = dict(namespace_hash=ns_hash, chat_id=metadata["chat_id"], message_id=message_ref,
        file_key=entry["file_key"], resource_type=entry["storage_type"], content_sha256=binding["content_sha256"],
        byte_size=binding["byte_size"], relpath=binding["raw_relpath"])
    if loc is None or loc.get("state") not in allowed or any(loc.get(k) != v for k, v in expected.items()):
        raise SourceReceiptMismatch("RESOURCE_LOCATOR_OR_VISIBILITY_CHANGED")
    data = authority._storage.read_published_bytes(binding["raw_relpath"])
    if hashlib.sha256(data).hexdigest() != binding["content_sha256"] or len(data) != binding["byte_size"]:
        raise SourceReceiptMismatch("RESOURCE_PHYSICAL_BYTES_CHANGED")
    final = registration.read(authority._store, ctx, source_ref, message_ref, issuer=authority)
    latest = authority._storage.visibility_locator(sid)
    if final["set_ref"] != registered["set_ref"] or final["resources"][ordinal] != entry:
        raise SourceReceiptStale("RESOURCE_SOURCE_MOVED_DURING_READ")
    if latest is None or latest.get("state") not in allowed or any(latest.get(k) != v for k, v in expected.items()):
        raise SourceReceiptMismatch("RESOURCE_VISIBILITY_MOVED_DURING_READ")
    return registered, entry, data, latest


def issue(authority, ctx, source_ref, message_ref, *, resource_ordinal, ttl_ms=None):
    registered, entry, _, _ = resource_data(authority, ctx, source_ref, message_ref, resource_ordinal, verified=False)
    ttl_ms = 60_000 if ttl_ms is None else ttl_ms
    if type(ttl_ms) is not int or ttl_ms <= 0:
        raise SourceReceiptError("RESOURCE_RECEIPT_TTL_INVALID")
    now = authority._resolve_now(None, label="now_ms")
    metadata, binding = registered["metadata"], entry["binding"]
    claim = AttachmentClaim(storage_ref_id=binding["storage_ref_id"], file_key=entry["file_key"],
        content_sha256=binding["content_sha256"], byte_size=binding["byte_size"],
        path=authority._storage.absolute_path_for_relpath(binding["raw_relpath"]),
        resource_type=entry["storage_type"], publication=None)
    receipt = ResourceSourceReceipt(message_ref=message_ref, source_ref=source_ref, chat_id=metadata["chat_id"],
        member_id=metadata["member_id"], source_version=registered["source_version"],
        message_revision=metadata["message_revision"], content_sha256=metadata["content_sha256"],
        issued_at=now, expires_at=now + ttl_ms,
        policy_epoch=_epoch(authority),
        provider=metadata["namespace"][0], binding_id=metadata["namespace"][1], tenant_id=metadata["namespace"][2],
        app_id=metadata["namespace"][3], attachment=claim, artifact_ref=None,
        attachment_coverage="ATTACHMENT_VERIFIED", issuer=_ISSUER,
        resource_set_sha256=registered["resource_set_sha256"], resource_ordinal=resource_ordinal,
        authenticated_origin_sha256=metadata["authenticated_origin_sha256"])
    receipt.temporal_bounds()
    return replace(receipt, receipt_id=_mint(authority, _payload(receipt.to_anchor())))


def revalidate_anchor(authority, anchor, *, ctx, scope_ref, policy_epoch=None):
    if authority.clock_mode != "INJECTED":
        raise SourceReceiptError("ORIGINAL_RESOURCE_CLOCK_REQUIRED")
    payload = _parse(authority, anchor)
    if (scope_ref != ctx.conversation_ref or payload.get("scope_ref") != scope_ref
            or payload.get("chat_id") != scope_ref or payload.get("parent_artifact_ref") is not None):
        raise SourceReceiptMismatch("RESOURCE_RECEIPT_SCOPE_MISMATCH")
    now = authority._resolve_now(None, label="now_ms")
    start, stop = payload.get("issued_at_ms"), payload.get("expires_at_ms")
    from xcsoa_runtime.evidence.l1.l1_source_receipt import MAX_RECEIPT_TTL_MS
    if (type(start) is not int or type(stop) is not int or not start <= now < stop
            or not 0 < stop - start <= MAX_RECEIPT_TTL_MS):
        raise SourceReceiptStale("RESOURCE_RECEIPT_EXPIRED_OR_INVALID_WINDOW")
    if authority._resource_authority is None:
        raise SourceReceiptError("ORIGINAL_RESOURCE_M03_AUTHORITY_REQUIRED")
    epoch = _epoch(authority)
    if payload.get("policy_epoch") != epoch or policy_epoch is not None and str(policy_epoch) != epoch:
        raise SourceReceiptStale("RESOURCE_RECEIPT_POLICY_EPOCH_CHANGED")
    registered, entry, _, locator = resource_data(authority, ctx, payload["source_ref"], payload["message_ref"],
                                                  payload["resource_ordinal"])
    metadata, binding = registered["metadata"], entry["binding"]
    expected = dict(schema_version=SCHEMA, message_ref=metadata["message_id"], source_ref=metadata["source_ref"],
        member_id=metadata["member_id"], author_id=metadata["member_id"], scope_ref=metadata["chat_id"],
        chat_id=metadata["chat_id"], message_revision=metadata["message_revision"],
        content_sha256=metadata["content_sha256"], provider=metadata["namespace"][0], binding_id=metadata["namespace"][1],
        tenant_id=metadata["namespace"][2], app_id=metadata["namespace"][3], attachment_coverage="ATTACHMENT_VERIFIED",
        resource_set_sha256=registered["resource_set_sha256"], resource_ordinal=entry["ordinal"],
        authenticated_origin_sha256=metadata["authenticated_origin_sha256"],
        attachment_claim=dict(storage_ref_id=binding["storage_ref_id"], file_key=entry["file_key"],
            content_sha256=binding["content_sha256"], byte_size=binding["byte_size"], resource_type=entry["storage_type"]))
    if any(payload.get(k) != v for k, v in expected.items()):
        raise SourceReceiptMismatch("RESOURCE_RECEIPT_SOURCE_BINDING_CHANGED")
    if type(payload.get("source_version")) is not int or not 1 <= payload["source_version"] <= registered["source_version"]:
        raise SourceReceiptStale("RESOURCE_RECEIPT_WATERMARK_INVALID")
    return dict(schema=SCHEMA, message_ref=metadata["message_id"], source_ref=metadata["source_ref"],
        source_version=registered["source_version"], message_revision=metadata["message_revision"],
        content_sha256=metadata["content_sha256"], storage_ref_id=binding["storage_ref_id"],
        artifact_ref=binding["storage_ref_id"], parent_artifact_ref=None, resource_ordinal=entry["ordinal"],
        resource_set_sha256=registered["resource_set_sha256"], publication_visibility=locator["state"],
        basis="SEALED_ORIGINAL_RESOURCE_OWNER")


def revalidate(authority, receipt, ctx):
    if type(receipt) is not ResourceSourceReceipt or receipt.issuer is not _ISSUER:
        raise SourceReceiptMismatch("ORIGINAL_RESOURCE_RECEIPT_REQUIRED")
    return revalidate_anchor(authority, receipt.to_anchor(), ctx=ctx, scope_ref=ctx.conversation_ref)
