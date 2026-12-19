"""SourceReceipt consumer ports and an explicitly synthetic L1 fixture.

A receipt is data, never authority by itself. Every F0 use resolves its ID back
to the fixture's private ledger and compares the current source, policy epoch,
expiry and recall state. Production must provide the equivalent L1 owner port.
"""
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import hashlib
import hmac
import threading
from typing import Any, Dict, Optional, Protocol, Tuple

from xcsoa_runtime.context.derived.authorization import SyntheticCachePolicy
from xcsoa_runtime.context.derived.util import identifier
from xcsoa_runtime.auth import (
    AuthContext,
    InboundAuthority,
    PreAccessDecision,
    Verdict,
)


class SourceReceiptError(PermissionError):
    pass


class SourceReceiptStale(SourceReceiptError):
    pass


class SourceReceiptExpired(SourceReceiptError):
    pass


class SourceReceiptSealInvalid(SourceReceiptError):
    pass


class SourceReceiptNamespaceMismatch(SourceReceiptError):
    pass


@dataclass(frozen=True)
class SourceReceipt:
    receipt_id: str
    message_ref: str
    source_ref: str
    scope_ref: str
    author_id: str
    source_version: int
    message_revision: int
    content_sha256: str
    policy_epoch: int
    source_epoch: int
    revocation_epoch: int
    revocation_state: str
    issued_at_ms: int
    expires_at_ms: int
    binding_id: str = ""
    artifact_ref: Optional[str] = None
    attachment_coverage: str = "TEXT_ONLY"
    seal_hmac: str = ""
    chat_id: str = ""


class SourceReceiptResolverPort(Protocol):
    def revalidate_anchor(self, anchor: dict, *, ctx: Any = None,
                          scope_ref: str = None, policy_epoch: int = None,
                          now_ms: int = None,
                          require_exact_version: bool = False) -> bool:
        ...


class SourceReceiptResolver:
    """Formal F0 consumer port for validating L1 SourceReceipts and anchors.

    Distinguishes:
    1. Message Anchor Validity: checks whether a single message reference remains
       valid (not deleted, revision intact, content hash intact, author intact,
       artifact intact, receipt HMAC and temporal window valid, watermark valid).
    2. Thread Coverage Freshness: checks whether a thread as a whole has new replies,
       recalls, edits, or attachment mutations.
    """

    def __init__(self, authority=None, *, secret_key: Optional[bytes] = None,
                 require_sealed: bool = False,
                 allow_synthetic: bool = False):
        self.authority = authority
        self.secret_key = secret_key
        self.require_sealed = bool(require_sealed)
        self.allow_synthetic = bool(allow_synthetic)
        self.last_denial = None
        self._trusted_owner = False
        self._trusted_store = None
        self._anchor_dto_type = None
        if not self.allow_synthetic:
            self._trusted_owner = self._assess_owner()

    def _assess_owner(self):
        """Bind the formal resolver to the original L1 owner object.

        A same-named method is not an authority. The owner must be the exact
        L1ReceiptAuthority implementation, its revalidate_anchor must be the
        class implementation (not an instance monkey-patch), and its private
        store must be an exact ChatShardStore with a 32-byte owner key.
        """
        if self.authority is None:
            return False
        try:
            from xcsoa_runtime.evidence.l1.l1_source_receipt import AnchorVerification
            from xcsoa_runtime.evidence.l1.l1_source_receipt import L1ReceiptAuthority
            from xcsoa_runtime.evidence.l1.l1_chat_shards import ChatShardStore
        except Exception:
            return False
        if type(self.authority) is not L1ReceiptAuthority:
            return False
        if type(self.authority).revalidate_anchor is not L1ReceiptAuthority.revalidate_anchor:
            return False
        store = getattr(self.authority, "_store", None)
        if type(store) is not ChatShardStore:
            return False
        key = getattr(self.authority, "_key", None)
        if not isinstance(key, bytes) or len(key) != 32:
            return False
        try:
            seal_mode = L1ReceiptAuthority.seal_mode.fget(self.authority)
        except Exception:
            return False
        if seal_mode != "HMAC_SHA256_OWNER_KEY":
            return False
        self._trusted_store = store
        self._anchor_dto_type = AnchorVerification
        return True

    def is_trusted(self):
        return bool(self._trusted_owner)

    def assert_store(self, store):
        """True only when this resolver and the reader share the owner store."""
        if self.allow_synthetic:
            return False
        return bool(self._trusted_owner and store is self._trusted_store)

    def revalidate_anchor(self, anchor: dict, *, ctx: Any = None,
                          scope_ref: Optional[str] = None,
                          policy_epoch: Optional[int] = None,
                          now_ms: Optional[int] = None,
                          require_exact_version: bool = False) -> bool:
        self.last_denial = None
        if not isinstance(anchor, dict):
            raise SourceReceiptError("ANCHOR_DICT_REQUIRED")
        required_keys = ("message_ref", "source_ref", "source_version",
                         "message_revision", "content_sha256")
        if any(k not in anchor or anchor[k] is None for k in required_keys):
            raise SourceReceiptError("SOURCE_RECEIPT_ANCHOR_REQUIRED_KEYS_MISSING")

        receipt_id = anchor.get("source_receipt_id")
        if not receipt_id:
            raise SourceReceiptError("SOURCE_RECEIPT_REQUIRED_OR_UNKNOWN")

        # Check deleted / recalled status
        if anchor.get("deleted") not in (0, False, None):
            raise SourceReceiptStale("SOURCE_MESSAGE_DELETED")
        if anchor.get("recalled"):
            raise SourceReceiptStale("SOURCE_MESSAGE_RECALLED")

        # Check expiration
        if "expires_at_ms" in anchor and now_ms is not None:
            if now_ms >= anchor["expires_at_ms"]:
                raise SourceReceiptExpired("SOURCE_RECEIPT_EXPIRED")

        # Check scope / namespace
        if scope_ref is not None and "scope_ref" in anchor and anchor["scope_ref"] != scope_ref:
            raise SourceReceiptNamespaceMismatch("SOURCE_RECEIPT_SCOPE_MISMATCH")

        # Check policy epoch
        if policy_epoch is not None and "policy_epoch" in anchor:
            if anchor["policy_epoch"] != policy_epoch:
                raise SourceReceiptStale("SOURCE_RECEIPT_POLICY_EPOCH_STALE")

        # Check sealed HMAC if present or required
        has_seal = "seal_hmac" in anchor and bool(anchor["seal_hmac"])
        is_l1_token = isinstance(receipt_id, str) and receipt_id.startswith("L1R63.")

        if self.authority is None and self.require_sealed and not has_seal:
            raise SourceReceiptSealInvalid("SEAL_HMAC_REQUIRED")

        if has_seal:
            if not self.secret_key:
                raise SourceReceiptSealInvalid("SEAL_KEY_UNAVAILABLE")
            expected_mac = hmac.new(
                self.secret_key,
                f"{receipt_id}:{anchor['message_ref']}:{anchor['content_sha256']}:{anchor.get('expires_at_ms', 0)}".encode(),
                hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(anchor["seal_hmac"], expected_mac):
                raise SourceReceiptSealInvalid("RECEIPT_SEAL_INVALID")
        elif self.require_sealed and self.authority is not None and not is_l1_token:
            if not getattr(self.authority, "require_sealed", False) and not hasattr(self.authority, "_key"):
                raise SourceReceiptSealInvalid("SEAL_HMAC_REQUIRED")

        # Authority validation or fail-closed
        if self.authority is not None:
            if not hasattr(self.authority, "revalidate_anchor"):
                raise SourceReceiptError("AUTHORITY_MISSING_REVALIDATE_PORT")
            trusted = self._trusted_owner
            try:
                # Flash C/D authority accepts ctx, scope_ref, policy_epoch, now_ms
                kwargs = dict(scope_ref=scope_ref, policy_epoch=policy_epoch)
                if now_ms is not None:
                    kwargs["now_ms"] = now_ms
                if ctx is not None:
                    kwargs["ctx"] = ctx
                import inspect
                if trusted:
                    call = type(self.authority).revalidate_anchor
                else:
                    call = self.authority.revalidate_anchor
                sig = inspect.signature(call)
                if "require_exact_version" in sig.parameters:
                    kwargs["require_exact_version"] = require_exact_version
                if trusted:
                    res = call(self.authority, anchor, **kwargs)
                else:
                    res = call(anchor, **kwargs)
            except SourceReceiptError:
                raise
            except Exception as exc:
                exc_name = type(exc).__name__
                msg = str(exc)
                upper_msg = msg.upper()
                if exc_name in ("ReceiptSealInvalid", "ReceiptSealRequired", "ReceiptSealUnverifiable", "ReceiptSealError") or "SEAL" in upper_msg:
                    raise SourceReceiptSealInvalid(f"RECEIPT_SEAL_INVALID: {msg}") from exc
                if exc_name in ("SourceReceiptExpired", "ReceiptExpired") or "EXPIRED" in upper_msg:
                    raise SourceReceiptExpired(f"SOURCE_RECEIPT_EXPIRED: {msg}") from exc
                if exc_name in ("SourceReceiptStale", "PolicyEpochChanged", "PolicyEpochMismatch") or "STALE" in upper_msg or "CHANGED" in upper_msg or "ROLLED_BACK" in upper_msg or "MOVED" in upper_msg:
                    raise SourceReceiptStale(f"SOURCE_RECEIPT_STALE: {msg}") from exc
                if exc_name in ("SourceReceiptMismatch",) or "MISMATCH" in upper_msg:
                    raise SourceReceiptNamespaceMismatch(f"SOURCE_RECEIPT_MISMATCH: {msg}") from exc
                raise SourceReceiptError(f"ANCHOR_REVALIDATION_FAILED: {exc}") from exc

            # An untrusted owner is never evidence, even when it reports success.
            if not self.allow_synthetic and not trusted:
                self.last_denial = "L1_TRUSTED_ASSEMBLY_PORT_REQUIRED"
                return False

            # Strict fail-closed: None, False, 0, or malformed result cannot evaluate to True
            if res is None or res is False:
                return False

            if self.allow_synthetic:
                if res is True:
                    if self.require_sealed and not has_seal:
                        raise SourceReceiptSealInvalid("SEAL_HMAC_REQUIRED")
                    return True

                # AnchorVerification DTO from L1ReceiptAuthority
                if hasattr(res, "verified_at") and getattr(res, "receipt_id", None) == receipt_id:
                    if self.require_sealed:
                        basis = getattr(res, "basis", "")
                        if basis != "SEALED_OWNER_TOKEN":
                            raise SourceReceiptSealInvalid("SEALED_OWNER_TOKEN_REQUIRED")
                    return True

                # Dict verification result is synthetic-only.
                if isinstance(res, dict) and res.get("status") in ("VERIFIED", "VALID"):
                    if self.require_sealed:
                        basis = res.get("basis", "")
                        seal_verified = res.get("seal_verified", False)
                        if basis != "SEALED_OWNER_TOKEN" and not seal_verified:
                            raise SourceReceiptSealInvalid("SEALED_OWNER_TOKEN_REQUIRED")
                    return True

                return False

            # Formal path: only the original owner's exact AnchorVerification DTO.
            if type(res) is not self._anchor_dto_type:
                self.last_denial = "L1_ANCHOR_VERIFICATION_DTO_REQUIRED"
                return False
            expected = {
                "receipt_id": receipt_id,
                "message_ref": anchor["message_ref"],
                "source_ref": anchor["source_ref"],
                "content_sha256": anchor["content_sha256"],
                "source_version": anchor["source_version"],
                "message_revision": anchor["message_revision"],
            }
            author = anchor.get("author_id") or anchor.get("member_id")
            if author is not None:
                expected["member_id"] = author
            for name, value in expected.items():
                if getattr(res, name, None) != value:
                    self.last_denial = f"L1_ANCHOR_DTO_MISMATCH: {name}"
                    return False
            if scope_ref is not None and getattr(res, "chat_id", None) != scope_ref:
                self.last_denial = "L1_ANCHOR_SCOPE_MISMATCH"
                return False
            if getattr(res, "basis", None) != "SEALED_OWNER_TOKEN":
                self.last_denial = "L1_SEALED_OWNER_TOKEN_REQUIRED"
                return False
            visibility = getattr(res, "publication_visibility", "UNRECORDED")
            if visibility == "REVOKED_VISIBILITY":
                self.last_denial = "L1_PUBLICATION_REVOKED"
                return False
            if (getattr(res, "artifact_ref", None) is not None
                    and visibility in ("UNRECORDED", "UNVERIFIED_NO_STORAGE")):
                self.last_denial = "L1_PUBLICATION_VISIBILITY_UNPROVEN"
                return False
            if policy_epoch is not None and getattr(res, "policy_epoch", None) is not None:
                if str(res.policy_epoch) != str(policy_epoch):
                    self.last_denial = "L1_POLICY_EPOCH_MISMATCH"
                    return False
            if not isinstance(getattr(res, "verified_at", None), int) or res.verified_at <= 0:
                self.last_denial = "L1_VERIFIED_AT_INVALID"
                return False
            return True

        # Authority is None
        if self.require_sealed and not has_seal:
            raise SourceReceiptSealInvalid("SEAL_HMAC_REQUIRED")

        if not (self.secret_key and has_seal):
            raise SourceReceiptError("SOURCE_RECEIPT_AUTHORITY_UNAVAILABLE")

        return True


class SyntheticSourceReceiptAuthority:
    """Private-ledger synthetic issuer/revalidator; not a production owner."""

    synthetic_only = True

    def __init__(self):
        self._records = {}
        self._sources = {}
        self._sequence = 0
        self._lock = threading.RLock()
        self.now_ms = 0

    def advance_to(self, now_ms):
        if type(now_ms) is not int or now_ms < self.now_ms:
            raise ValueError("SYNTHETIC_CLOCK_MONOTONIC_REQUIRED")
        with self._lock:
            self.now_ms = now_ms

    def issue(self, message, *, scope_ref, policy_epoch, expires_at_ms):
        with self._lock:
            now = self.now_ms
            for value in (message.source_version, message.revision, policy_epoch):
                if type(value) is not int or value < 1:
                    raise SourceReceiptError("SOURCE_REVISION_OR_EPOCH_UNKNOWN")
            if type(expires_at_ms) is not int or expires_at_ms <= now:
                raise SourceReceiptError("SOURCE_RECEIPT_EXPIRY_INVALID")
            content_sha = hashlib.sha256(message.text.encode("utf-8")).hexdigest()
            current = self._sources.get(message.message_ref)
            if current is None:
                current = dict(message_ref=message.message_ref,
                    source_ref=message.source_ref, scope_ref=scope_ref,
                    author_id=message.author_id, source_version=message.source_version,
                    message_revision=message.revision, content_sha256=content_sha,
                    source_epoch=1, revocation_epoch=0, deleted=False,
                    available_until_ms=expires_at_ms)
                self._sources[message.message_ref] = current
            expected_current = (message.source_ref, scope_ref, message.author_id,
                message.source_version, message.revision, content_sha)
            actual_current = (current["source_ref"], current["scope_ref"],
                current["author_id"], current["source_version"],
                current["message_revision"], current["content_sha256"])
            if actual_current != expected_current or current["deleted"]:
                raise SourceReceiptError("SOURCE_STATE_CONFLICT_OR_RECALLED")
            if current["available_until_ms"] <= now:
                raise SourceReceiptError("SOURCE_NO_LONGER_AVAILABLE")
            self._sequence += 1
            receipt_id = hashlib.sha256(
                f"SYNTHETIC_R5_RECEIPT:{self._sequence}:{message.message_ref}".encode()
            ).hexdigest()
            receipt = SourceReceipt(receipt_id, message.message_ref,
                message.source_ref, scope_ref, message.author_id,
                message.source_version, message.revision, content_sha,
                policy_epoch, current["source_epoch"], current["revocation_epoch"],
                "ACTIVE_AT_ISSUE", now, expires_at_ms)
            self._records[receipt_id] = receipt
            return receipt

    def revalidate(self, receipt, *, scope_ref, policy_epoch):
        with self._lock:
            if (not isinstance(receipt, SourceReceipt)
                    or self._records.get(receipt.receipt_id) != receipt):
                raise SourceReceiptError("UNREGISTERED_OR_FORGED_SOURCE_RECEIPT")
            self._revalidate_id(receipt.receipt_id, scope_ref, policy_epoch)
            return True

    def _revalidate_id(self, receipt_id, scope_ref, policy_epoch,
                        require_exact_version=False):
        receipt = self._records.get(receipt_id)
        if receipt is None:
            raise SourceReceiptError("SOURCE_RECEIPT_NOT_REGISTERED")
        current = self._sources.get(receipt.message_ref)
        if current is None or current["deleted"]:
            raise SourceReceiptError("SOURCE_RECALLED_OR_UNAVAILABLE")
        now = self.now_ms
        if now >= receipt.expires_at_ms or now >= current["available_until_ms"]:
            raise SourceReceiptExpired("SOURCE_RECEIPT_EXPIRED")
        if receipt.scope_ref != scope_ref or receipt.policy_epoch != policy_epoch:
            raise SourceReceiptError("SOURCE_RECEIPT_SCOPE_OR_POLICY_STALE")

        # Binding / namespace check
        if getattr(receipt, "binding_id", "") and current.get("binding_id"):
            if receipt.binding_id != current["binding_id"]:
                raise SourceReceiptNamespaceMismatch("SOURCE_RECEIPT_NAMESPACE_MISMATCH")

        # Artifact ref check
        if getattr(receipt, "artifact_ref", None) is not None:
            if current.get("artifact_ref") != receipt.artifact_ref:
                raise SourceReceiptStale("SOURCE_ATTACHMENT_CHANGED")

        # Source version watermark vs exact
        current_ver = current["source_version"]
        receipt_ver = receipt.source_version
        if current_ver < receipt_ver:
            raise SourceReceiptStale("SOURCE_VERSION_ROLLED_BACK")
        if require_exact_version and current_ver != receipt_ver:
            raise SourceReceiptStale("SOURCE_RECEIPT_STALE")

        # Revisions and contents must strictly match
        if current["message_revision"] != receipt.message_revision:
            raise SourceReceiptStale("SOURCE_REVISION_CHANGED")
        if current["content_sha256"] != receipt.content_sha256:
            raise SourceReceiptStale("SOURCE_CONTENT_CHANGED")

    def revalidate_anchor(self, anchor, *, scope_ref, policy_epoch,
                          require_exact_version=False):
        with self._lock:
            receipt_id = anchor.get("source_receipt_id") if isinstance(anchor, dict) else None
            receipt = self._records.get(receipt_id)
            if receipt is None:
                raise SourceReceiptError("SOURCE_RECEIPT_REQUIRED_OR_UNKNOWN")

            if anchor.get("message_ref") != receipt.message_ref:
                raise SourceReceiptError("SOURCE_RECEIPT_ANCHOR_MISMATCH")
            if anchor.get("source_ref") != receipt.source_ref:
                raise SourceReceiptError("SOURCE_RECEIPT_ANCHOR_MISMATCH")
            if anchor.get("author_id") != receipt.author_id:
                raise SourceReceiptError("SOURCE_RECEIPT_ANCHOR_MISMATCH")
            if anchor.get("message_revision") != receipt.message_revision:
                raise SourceReceiptError("SOURCE_RECEIPT_ANCHOR_MISMATCH")
            if anchor.get("content_sha256") != receipt.content_sha256:
                raise SourceReceiptError("SOURCE_RECEIPT_ANCHOR_MISMATCH")

            anchor_ver = anchor.get("source_version", 0)
            if require_exact_version:
                if anchor_ver != receipt.source_version:
                    raise SourceReceiptError("SOURCE_RECEIPT_ANCHOR_MISMATCH")
            else:
                if anchor_ver < receipt.source_version:
                    raise SourceReceiptError("SOURCE_RECEIPT_ANCHOR_MISMATCH")

            # Check HMAC if present
            if "seal_hmac" in anchor:
                if anchor["seal_hmac"] != getattr(receipt, "seal_hmac", ""):
                    raise SourceReceiptSealInvalid("RECEIPT_SEAL_INVALID")

            self._revalidate_id(receipt_id, scope_ref, policy_epoch,
                                require_exact_version=require_exact_version)
            return True

    def bump_chat_version(self, message_ref, new_source_version):
        """Simulate an unrelated message in the chat advancing the chat source version."""
        with self._lock:
            current = self._sources[message_ref]
            if type(new_source_version) is not int or new_source_version < current["source_version"]:
                raise ValueError("SOURCE_VERSION_CANNOT_DECREASE")
            current["source_version"] = new_source_version

    def edit(self, message_ref, *, source_version, message_revision, text):
        with self._lock:
            current = self._sources[message_ref]
            if type(source_version) is not int or source_version < 1:
                raise SourceReceiptError("SOURCE_VERSION_UNKNOWN")
            if type(message_revision) is not int or message_revision < 1:
                raise SourceReceiptError("SOURCE_REVISION_UNKNOWN")
            current.update(source_version=source_version,
                message_revision=message_revision,
                content_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest())
            current["source_epoch"] += 1
            current["revocation_epoch"] += 1

    def mark_revision_unknown(self, message_ref):
        with self._lock:
            current = self._sources[message_ref]
            current["message_revision"] = None
            current["source_epoch"] += 1

    def recall(self, message_ref):
        with self._lock:
            current = self._sources[message_ref]
            current["deleted"] = True
            current["source_epoch"] += 1
            current["revocation_epoch"] += 1

    def expire(self, message_ref):
        with self._lock:
            current = self._sources[message_ref]
            current["available_until_ms"] = self.now_ms
            current["source_epoch"] += 1
            current["revocation_epoch"] += 1


class SourceFencePolicy:
    """Formal F0 authorization policy port backed by M03 + L1 / SourceReceiptResolver.

    Implements the four methods DerivedEvidenceService consumes:
    ``authorize_scope``, ``policy_epoch``, ``authorize_sources``, and ``publication_fence``.
    """

    synthetic_only = False
    publication_fence_qualification = "M03_COMMIT_WITH_ORIGINAL_SOURCE_WRITERS_RESERVED / L1_SOURCE_RECEIPT_RESOLVER"

    def __init__(self, *, resolver=None, inbound=None, fence=None,
                 l1_ctx=None, epoch=1, require_sealed=False):
        self.resolver = resolver
        self.inbound = inbound
        self.fence = fence
        self.l1_ctx = l1_ctx
        self._epoch = epoch
        self.require_sealed = require_sealed
        self._lock = threading.RLock()
        self.last_scope_denial = None

    def _trusted_m03_port(self):
        """Validate the injected object as the original M03 decision owner.

        F0 consumes the owner's own AuthContext, PreAccessDecision and
        valid_decision implementation. A same-named method or a simple
        decision='ALLOW' object is not an authority.
        """
        if self.inbound is None or self.l1_ctx is None:
            return False, "M03_TRUSTED_SCOPE_PORT_REQUIRED"
        if not isinstance(self.inbound, InboundAuthority):
            return False, "M03_TRUSTED_SCOPE_PORT_REQUIRED"
        implementation = getattr(type(self.inbound), "valid_decision", None)
        if implementation is not InboundAuthority.valid_decision:
            return False, "M03_TRUSTED_SCOPE_PORT_REQUIRED"
        bound = getattr(self.inbound, "valid_decision", None)
        if not callable(bound) or getattr(bound, "__self__", None) is not self.inbound:
            return False, "M03_TRUSTED_SCOPE_PORT_REQUIRED"
        if type(self.l1_ctx) is not AuthContext or self.l1_ctx.issuer is None:
            return False, "M03_TRUSTED_SCOPE_PORT_REQUIRED"
        return True, None

    def permit(self, subject, scope):
        """Manual permit is strictly prohibited on formal policy.

        Formal policy delegates authorization exclusively to M03. Manual bypasses
        are no-ops and never grant authorization.
        """
        pass

    def authorize_scope(self, subject, scope):
        self.last_scope_denial = None
        trusted, reason = self._trusted_m03_port()
        if not trusted:
            self.last_scope_denial = reason
            return False
        ctx = self.l1_ctx
        if type(subject) is not str or not subject or subject != ctx.member_id:
            self.last_scope_denial = "M03_SUBJECT_MISMATCH"
            return False
        if type(scope) is not str or not scope or scope != ctx.conversation_ref:
            self.last_scope_denial = "M03_SCOPE_MISMATCH"
            return False
        try:
            dec = self.inbound.authorize(ctx, "READ", scope)
        except Exception:
            self.last_scope_denial = "M03_AUTHORITY_UNAVAILABLE"
            return False
        if type(dec) is not PreAccessDecision:
            self.last_scope_denial = "M03_DECISION_DTO_REQUIRED"
            return False
        if dec.decision is not Verdict.ALLOW:
            self.last_scope_denial = "M03_DECISION_NOT_ALLOW"
            return False
        if (dec.context is not ctx or dec.operation != "READ"
                or dec.object_ref != scope):
            self.last_scope_denial = "M03_DECISION_BINDING_MISMATCH"
            return False
        if dec.issuer is None or dec.issuer is not ctx.issuer:
            self.last_scope_denial = "M03_DECISION_ISSUER_UNTRUSTED"
            return False
        try:
            proof = self.inbound.valid_decision(dec, ctx, "READ", scope)
        except Exception:
            self.last_scope_denial = "M03_VALID_DECISION_FAILED"
            return False
        if proof is not True:
            self.last_scope_denial = "M03_VALID_DECISION_REQUIRED"
            return False
        return True

    def policy_epoch(self, subject, scope):
        if self.fence is not None and hasattr(self.fence, "connection"):
            from m03_registration.governance import current_epoch
            return current_epoch(self.fence.connection)
        return self._epoch

    def authorize_sources(self, subject, scope, message_refs, anchors=None):
        if type(message_refs) not in (tuple, list) or not message_refs:
            return False
        if anchors is None or type(anchors) not in (tuple, list) or len(anchors) != len(message_refs):
            return False
        if any(not identifier(ref) or type(anchor) is not dict
               or anchor.get("message_ref") != ref
               for ref, anchor in zip(message_refs, anchors)):
            return False
        if not self.authorize_scope(subject, scope):
            return False
        if self.resolver is None:
            return False
        if (type(self.resolver) is not SourceReceiptResolver
                or self.resolver.is_trusted() is not True):
            return False
        epoch = self.policy_epoch(subject, scope)
        try:
            for anchor in anchors:
                ok = self.resolver.revalidate_anchor(
                    anchor, ctx=self.l1_ctx, scope_ref=scope,
                    policy_epoch=epoch)
                if ok is not True:
                    return False
            return True
        except SourceReceiptError:
            return False

    @contextmanager
    def publication_fence(self, subject, scope, message_refs, *, anchors=None):
        if not self.authorize_sources(subject, scope, message_refs, anchors=anchors):
            raise SourceReceiptError("SOURCE_AUTHORIZATION_DENIED_BEFORE_FENCE")
        if self.fence is not None and self.l1_ctx is not None:
            from integration.business_b.source_serialization import original_source_release_fence
            with ExitStack() as source_locks, self.fence.release_fence(self.l1_ctx, action="RELEASE_CONTEXT",
                                          target_ref=scope, scope_ref=scope) as permit:
                source_locks.enter_context(original_source_release_fence(
                    self.resolver.authority, ctx=self.l1_ctx, anchors=anchors))
                if not self.authorize_sources(subject, scope, message_refs, anchors=anchors):
                    raise SourceReceiptError("SOURCE_AUTHORIZATION_DENIED_IN_FENCE")
                yield permit
                if not self.authorize_sources(subject, scope, message_refs, anchors=anchors):
                    raise SourceReceiptError("SOURCE_AUTHORIZATION_CHANGED_DURING_FENCE")
        else:
            raise SourceReceiptError("CROSS_OWNER_RELEASE_FENCE_HOLD: RELEASE_FENCE_REQUIRED")


class SyntheticSourceFencePolicy(SyntheticCachePolicy):
    """R5 synthetic policy requiring current receipts at every source gate."""

    synthetic_only = True
    publication_fence_qualification = "SYNTHETIC_R5_RECEIPT_LEDGER_FENCE"

    def __init__(self, authority, epoch=1):
        if not isinstance(authority, SyntheticSourceReceiptAuthority):
            raise ValueError("SYNTHETIC_RECEIPT_AUTHORITY_REQUIRED")
        super().__init__(epoch=epoch)
        self.authority = authority
        # All fixture source writes and F0 fences share one serialization point.
        self.authority._lock = self._lock

    def authorize_sources(self, subject, scope, message_refs, anchors=None):
        with self._lock:
            if not super().authorize_sources(subject, scope, message_refs, anchors=anchors):
                return False
            if type(anchors) not in (tuple, list) or len(anchors) != len(message_refs):
                return False
            try:
                for anchor in anchors:
                    res = self.authority.revalidate_anchor(anchor, scope_ref=scope,
                        policy_epoch=self.policy_epoch(subject, scope))
                    if res is False:
                        return False
            except SourceReceiptError:
                return False
            return True

    @contextmanager
    def publication_fence(self, subject, scope, message_refs, *, anchors=None):
        with super().publication_fence(subject, scope, message_refs, anchors=anchors) as lease:
            # The parent has already called this class's receipt-aware gate while
            # holding the shared lock. Keep the lease open for the entire publish.
            yield lease
