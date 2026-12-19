"""E3 consumer proof over the original D3 keyed, live L1 owner.

This module is a consumer adapter, not a second L1 owner, ACL, receipt ledger
or key manager. It requires the exact D3 L1ReceiptAuthority implementation,
its exact ChatShardStore, a keyed owner seal and a real AuthContext, then calls
the owner's revalidate_anchor against the live source.
"""
from __future__ import annotations

import hashlib
from typing import Any, Optional


class OwnerProofError(ValueError):
    """Stable fail-closed error for an E3 source-proof refusal."""


def _d3_classes():
    from xcsoa_runtime.evidence.l1.l1_source_receipt import AnchorVerification
    from xcsoa_runtime.evidence.l1.l1_source_receipt import L1ReceiptAuthority
    from xcsoa_runtime.evidence.l1.l1_source_receipt import SourceReceipt
    from xcsoa_runtime.auth import AuthContext
    from xcsoa_runtime.evidence.l1.l1_chat_shards import ChatShardStore
    return (AnchorVerification, L1ReceiptAuthority, SourceReceipt,
            AuthContext, ChatShardStore)


def _field(message: Any, name: str, default: Any = None) -> Any:
    from collections.abc import Mapping
    if isinstance(message, Mapping):
        return message.get(name, default)
    return getattr(message, name, default)


def _build_anchor(receipt: Any, message: Any, *, source_ref: str,
                  scope_ref: str) -> dict:
    mid = _field(message, "message_ref") or _field(message, "message_id")
    chat = _field(message, "chat_id") or scope_ref
    author = (_field(message, "author_id") or _field(message, "member_id")
              or _field(message, "sender_open_id") or _field(message, "sender_id"))
    content = _field(message, "content") or _field(message, "content_text") or ""
    computed_sha = hashlib.sha256(str(content).encode("utf-8")).hexdigest()
    provided_sha = _field(message, "content_sha256")
    if provided_sha is not None and provided_sha != computed_sha:
        raise OwnerProofError("L1_CONTENT_HASH_MISMATCH")
    content_sha = computed_sha
    version = _field(message, "source_version")
    revision = _field(message, "message_revision")
    if revision is None:
        revision = _field(message, "source_revision")
    if not mid or not chat or not author:
        raise OwnerProofError("L1_SOURCE_IDENTITY_FIELDS_REQUIRED")
    if not isinstance(version, int) or version < 1:
        raise OwnerProofError("L1_SOURCE_VERSION_REQUIRED")
    if not isinstance(revision, int) or revision < 1:
        raise OwnerProofError("L1_MESSAGE_REVISION_REQUIRED")
    if not isinstance(content_sha, str) or len(content_sha) != 64:
        raise OwnerProofError("L1_CONTENT_SHA256_REQUIRED")
    return {
        "message_ref": mid,
        "source_ref": source_ref,
        "scope_ref": chat,
        "chat_id": chat,
        "author_id": author,
        "member_id": author,
        "source_version": version,
        "message_revision": revision,
        "content_sha256": content_sha,
        "source_receipt_id": getattr(receipt, "receipt_id", ""),
        "deleted": 0,
    }


def live_verify_receipt(authority: Any, receipt: Any, message: Any, *,
                        l1_context: Any, source_ref: Optional[str] = None,
                        scope_ref: Optional[str] = None,
                        policy_epoch: Optional[Any] = None,
                        now_ms: Optional[int] = None,
                        require_exact_version: bool = False):
    """Return the owner AnchorVerification or raise OwnerProofError.

    There is no static verify fallback and no dict/True acceptance.
    """
    AnchorVerification, L1ReceiptAuthority, SourceReceipt, AuthContext, ChatShardStore = _d3_classes()
    if authority is None or type(authority) is not L1ReceiptAuthority:
        raise OwnerProofError("D3_OWNER_PROOF_PORT_REQUIRED")
    if type(authority).revalidate_anchor is not L1ReceiptAuthority.revalidate_anchor:
        raise OwnerProofError("D3_OWNER_PROOF_PORT_REQUIRED")
    if type(getattr(authority, "_store", None)) is not ChatShardStore:
        raise OwnerProofError("D3_OWNER_PROOF_PORT_REQUIRED")
    key = getattr(authority, "_key", None)
    if not isinstance(key, bytes) or len(key) != 32:
        raise OwnerProofError("D3_OWNER_KEYED_PROOF_REQUIRED")
    try:
        seal_mode = L1ReceiptAuthority.seal_mode.fget(authority)
    except Exception as exc:
        raise OwnerProofError("D3_OWNER_KEYED_PROOF_REQUIRED") from exc
    if seal_mode != "HMAC_SHA256_OWNER_KEY":
        raise OwnerProofError("D3_OWNER_KEYED_PROOF_REQUIRED")
    if l1_context is None or type(l1_context) is not AuthContext:
        raise OwnerProofError("L1_TRUSTED_CONTEXT_REQUIRED")
    if type(receipt) is not SourceReceipt:
        raise OwnerProofError("SOURCE_RECEIPT_SHAPE_NOT_PROOF")
    if not getattr(receipt, "receipt_id", ""):
        raise OwnerProofError("SOURCE_RECEIPT_ID_REQUIRED")

    src = source_ref or getattr(receipt, "source_ref", "") or ""
    scope = scope_ref or _field(message, "chat_id") or ""
    anchor = _build_anchor(receipt, message, source_ref=src, scope_ref=scope)
    kwargs = dict(ctx=l1_context, scope_ref=scope,
                  policy_epoch=policy_epoch, now_ms=now_ms)
    import inspect
    signature = inspect.signature(type(authority).revalidate_anchor)
    if "require_exact_version" in signature.parameters:
        kwargs["require_exact_version"] = require_exact_version
    try:
        result = type(authority).revalidate_anchor(authority, anchor, **kwargs)
    except OwnerProofError:
        raise
    except Exception as exc:
        raise OwnerProofError(
            "L1_LIVE_SOURCE_REVALIDATION_FAILED: " + str(exc).split(":", 1)[0]
        ) from exc

    if type(result) is not AnchorVerification:
        raise OwnerProofError("L1_ANCHOR_VERIFICATION_DTO_REQUIRED")
    expected = {
        "receipt_id": anchor["source_receipt_id"],
        "message_ref": anchor["message_ref"],
        "source_ref": anchor["source_ref"],
        "chat_id": anchor["chat_id"],
        "member_id": anchor["member_id"],
        "source_version": anchor["source_version"],
        "message_revision": anchor["message_revision"],
        "content_sha256": anchor["content_sha256"],
    }
    for name, value in expected.items():
        if getattr(result, name, None) != value:
            raise OwnerProofError("L1_ANCHOR_DTO_MISMATCH: " + name)
    if getattr(result, "basis", None) != "SEALED_OWNER_TOKEN":
        raise OwnerProofError("L1_SEALED_OWNER_TOKEN_REQUIRED")
    visibility = getattr(result, "publication_visibility", "UNRECORDED")
    if visibility == "REVOKED_VISIBILITY":
        raise OwnerProofError("L1_PUBLICATION_REVOKED")
    if (getattr(result, "artifact_ref", None) is not None
            and visibility in ("UNRECORDED", "UNVERIFIED_NO_STORAGE")):
        raise OwnerProofError("L1_PUBLICATION_VISIBILITY_UNPROVEN")
    if policy_epoch is not None and getattr(result, "policy_epoch", None) is not None:
        if str(result.policy_epoch) != str(policy_epoch):
            raise OwnerProofError("L1_POLICY_EPOCH_MISMATCH")
    if not isinstance(getattr(result, "verified_at", None), int) or result.verified_at <= 0:
        raise OwnerProofError("L1_VERIFIED_AT_INVALID")
    return result
