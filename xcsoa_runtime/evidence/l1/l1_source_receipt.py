"""
XUANWU L1 — Source receipts for the L1 -> F0 bridge (R4)

The bridge used to accept whatever ``source_version`` / ``source_revision`` an
arbitrary caller put on a ``FeishuRawMessage`` and turn it into an F0
``EvidenceMessage``. A caller could therefore assert ``version=999,
revision=999`` and obtain a "verified" derived object with no provenance.

A ``SourceReceipt`` can only be produced by ``L1ReceiptAuthority.issue()``,
which reads the message back **from the existing ``ChatShardStore``** under an
authorized context and hashes the stored body. The receipt is sealed with a
module-private issuer object, so a caller cannot construct an acceptable one:

* version and revision come from the L1 store, not from the message object;
* the content hash is recomputed from the stored body;
* an attachment claim is verified against the **bytes on disk**, and its
  ``storage_ref_id`` is recomputed rather than trusted.

This module issues receipts; it does not become a second source owner. The
store remains the authority, and ``ChatShardStore`` is not modified.
"""
import base64
import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Optional

from xcsoa_runtime.evidence.l1.raw_storage_contract import PublicationResult
from xcsoa_runtime.evidence.l1.raw_storage_contract import RawStorageManager
from xcsoa_runtime.evidence.l1.raw_storage_contract import namespace_hash_for_identity


class SourceReceiptError(ValueError):
    """Base class for every receipt failure."""


class SourceReceiptRequired(SourceReceiptError):
    """No receipt was supplied where the strict F0 consumer needs one."""


class SourceReceiptMismatch(SourceReceiptError):
    """The receipt does not describe the message it is attached to."""


class L1MessageNotStored(SourceReceiptError):
    """The L1 owner has no stored message for this reference."""


class SourceReceiptStale(SourceReceiptMismatch):
    """The receipt was valid once, but L1 has moved on since it was issued."""


class SourceReceiptExpired(SourceReceiptMismatch):
    """The receipt carries an expiry and that expiry has passed."""


class SourceReceiptNotYetValid(SourceReceiptMismatch):
    """The receipt's issued_at is later than the time it is being checked at."""


class SourceReceiptClockMismatch(SourceReceiptMismatch):
    """A caller tried to move the clock an owner clock already fixed."""


class HostClockIntegrationHold(SourceReceiptError):
    """No trusted owner/Host clock is wired, so a strict consumer must refuse."""
    code = "HOST_CLOCK_INTEGRATION_HOLD"


class PolicyEpochUnavailable(SourceReceiptError):
    """The receipt is bound to a policy epoch but no resolver can confirm it."""

    code = "POLICY_EPOCH_UNVERIFIABLE"


class ReceiptSealError(SourceReceiptMismatch):
    """The receipt's owner seal is missing, unverifiable or wrong."""


class ReceiptSealRequired(ReceiptSealError):
    """A keyed owner refuses an unsealed token: that is a downgrade attempt."""


class ReceiptSealUnverifiable(ReceiptSealError):
    """A token claims an owner seal but this authority holds no key."""


class ReceiptSealInvalid(ReceiptSealError):
    """The token's MAC does not match its payload."""


class AttachmentProofOmitted(SourceReceiptMismatch):
    """A caller projected resources through a receipt that never proved them.

    R6.3 ``B-R62-N3``: a receipt issued with ``attachment=None`` for a message
    that *is* registered to an artifact is a **text-only projection**. It says
    nothing about bytes, so it cannot carry a resource into F0.
    """
    code = "ATTACHMENT_PROOF_OMITTED"


class ResourceCoverageError(SourceReceiptError):
    """Base class for a resource projection the receipt does not support."""
    code = "RESOURCE_COVERAGE_ERROR"


class ResourceCoverageMismatch(SourceReceiptMismatch, ResourceCoverageError):
    """The projected resources are not exactly the resources the receipt covers."""

    code = "RESOURCE_COVERAGE_MISMATCH"


class ResourceCoveragePartial(ResourceCoverageError):
    """The proof covers an attachment that the caller did not project.

    A partial projection is not silently completed from the claim: the consumer
    must decide, so this is a typed HOLD rather than a best-effort output.
    """
    code = "RESOURCE_COVERAGE_PARTIAL"


class MultiAttachmentOwnerSchemaPending(ResourceCoverageError):
    """More than one resource is projected, but L1 stores one ``artifact_ref``.

    ``messages.artifact_ref`` is a single column. Until the L1 Source Owner
    defines a multi-attachment registration, a receipt can prove at most one
    attachment and the bridge refuses to invent coverage for the rest.
    """
    code = "MULTI_ATTACHMENT_OWNER_SCHEMA_PENDING"


_MISSING = object()

#: Prefix and version of the stable L1 receipt anchor (``SourceReceipt.receipt_id``).
#: The anchor is a self-contained sealed token, not a registry key: no second
#: receipt ledger exists on either side of the L1/F0 boundary.
RECEIPT_ANCHOR_PREFIX = "L1R63"
RECEIPT_ANCHOR_VERSION = "2"
_RECEIPT_ANCHOR_SEPARATOR = "\x1f"
_RECEIPT_ANCHOR_B64 = "utf-8"

_ISSUER = object()

#: Upper bound on a receipt's lifetime. A receipt is a point-in-time source
#: proof, not a lease; anything longer than a day cannot be re-verified usefully.
#: The real cross-owner lease TTL is a separate decision - see
#: ``PENDING_CROSS_OWNER_INTERFACE`` in the R6.2 handoff.
MAX_RECEIPT_TTL_MS = 24 * 60 * 60 * 1000


class SyntheticClock:
    """Explicit clock for isolated tests and for hosts that inject one.

    ``source`` says where the time came from. Production must inject an
    owner/Host clock; an authority without one reports ``UNINJECTED`` and the
    strict F0 consumer refuses freshness-bearing receipts.
    """

    source = "SYNTHETIC"

    def __init__(self, now_ms: int):
        _coerce_ms(now_ms, "clock.now_ms")
        self._now = int(now_ms)

    def now_ms(self) -> int:
        return self._now

    def advance(self, delta_ms: int) -> int:
        _coerce_ms(delta_ms, "advance")
        self._now += int(delta_ms)
        return self._now

    def set(self, now_ms: int) -> int:
        _coerce_ms(now_ms, "clock.set")
        self._now = int(now_ms)
        return self._now


def _now_ms() -> int:
    import time
    return int(time.time() * 1000)


def _coerce_ms(value, label: str) -> int:
    """Strict integer coercion for every time field and time argument."""
    if type(value) is bool or type(value) is not int:
        raise SourceReceiptError(f"INVALID_TIME_TYPE: {label} must be int, "
                                 f"got {type(value).__name__}")
    if value < 0:
        raise SourceReceiptError(f"INVALID_TIME_VALUE: {label} must be non-negative")
    return int(value)


def _check_window(receipt, now: int) -> None:
    """Half-open validity window: ``issued_at <= now < expires_at``.

    R6.1 used ``now > expires_at`` and never looked at ``issued_at``, so a
    receipt was still valid at *exactly* its expiry and a receipt dated in the
    future was valid before it existed. ``B-R61-N2``.

    The upper bound is exclusive because an expiry is a deadline, not a
    duration; the lower bound is inclusive because a receipt is valid the
    instant it is issued.
    """
    issued, expires = receipt.temporal_bounds()
    if now < issued:
        raise SourceReceiptNotYetValid(
            f"RECEIPT_NOT_YET_VALID: issued_at={issued} now={now}")
    if expires is not None and now >= expires:
        raise SourceReceiptExpired(
            f"RECEIPT_EXPIRED: expires_at={expires} now={now}")


@dataclass(frozen=True)
class AttachmentClaim:
    """What the download path believes it published.

    ``resource_type`` participates in ``storage_ref_id``, so a message whose
    attachment changes from ``file`` to ``image`` cannot reuse the same StorageRef
    identifier: the recomputed id no longer matches the recorded one.
    """
    storage_ref_id: str
    file_key: str
    content_sha256: str
    byte_size: int
    path: Path
    resource_type: str = "file"
    #: The publication the download returned. Supplying it lets the owner close
    #: the revocable window once the receipt proves L1 accepted these bytes.
    publication: Optional["PublicationResult"] = field(default=None, repr=False)


@dataclass(frozen=True)
class SourceReceipt:
    """Proof that the L1 owner holds this exact message at this exact version.

    ``expires_at`` and ``policy_epoch`` are optional. When an issuer sets them,
    the receipt stops being a point-in-time statement: ``verify`` refuses it once
    expired, and the F0 bridge refuses to consume it without a live revalidation.
    A receipt that carries neither keeps the R4-era meaning and is documented as
    not being a freshness guarantee.
    """
    message_ref: str
    source_ref: str
    chat_id: str
    member_id: str
    source_version: int
    message_revision: int
    content_sha256: str
    issued_at: int
    attachment: Optional[AttachmentClaim] = None
    expires_at: Optional[int] = None
    policy_epoch: Optional[str] = None
    # -- R6.3 anchor and coverage ------------------------------------------
    #: Stable, sealed anchor for this exact source state. It is minted by the
    #: owner, survives process restart and names no ledger row. F0 mirrors it
    #: into ``EvidenceItem.anchor()["source_receipt_id"]`` and L1 re-derives it
    #: from the live source, so an old anchor cannot silently follow a new
    #: version.
    receipt_id: str = ""
    #: L1 namespace the receipt was issued in. Part of the anchor so a receipt
    #: from one shard namespace cannot be replayed into another.
    provider: str = ""
    binding_id: str = ""
    tenant_id: str = ""
    app_id: str = ""
    #: The artifact the message was **registered** against when the receipt was
    #: issued, whether or not the caller asked for an attachment proof. ``None``
    #: means the message carried no registered artifact at that moment.
    artifact_ref: Optional[str] = None
    #: ``TEXT_ONLY`` means "body proof only"; ``ATTACHMENT_VERIFIED`` means the
    #: receipt additionally covers the bytes named by ``attachment``. The naming
    #: is deliberate: a partial proof must not be read as a full resource proof.
    attachment_coverage: str = "TEXT_ONLY"
    #: State observed by the owner at issue time. Cross-process revocation
    #: state is still an owner gap (see ``REVOCATION_STATE_PROCESS_LOCAL``).
    revocation_state: str = "ACTIVE_AT_ISSUE"
    revocation_epoch: int = 0
    issuer: object = field(repr=False, compare=False, default=None)

    @property
    def author_id(self) -> str:
        """Canonical author ID alias to member_id."""
        return self.member_id

    def to_anchor(self) -> dict:
        """Export canonical F0 anchor representation with schema version."""
        anchor = {
            "schema_version": "L1_SOURCE_RECEIPT_V2",
            "message_ref": self.message_ref,
            "source_ref": self.source_ref,
            "author_id": self.author_id,
            "member_id": self.member_id,
            "scope_ref": self.chat_id,
            "chat_id": self.chat_id,
            "source_version": self.source_version,
            "message_revision": self.message_revision,
            "content_sha256": self.content_sha256,
            "source_receipt_id": self.receipt_id,
            "issued_at_ms": self.issued_at,
            "expires_at_ms": self.expires_at,
            "provider": self.provider,
            "binding_id": self.binding_id,
            "tenant_id": self.tenant_id,
            "app_id": self.app_id,
            "policy_epoch": self.policy_epoch,
            "attachment_coverage": self.attachment_coverage,
        }
        if self.covers_attachment:
            anchor["attachment_claim"] = {
                "storage_ref_id": self.attachment.storage_ref_id,
                "file_key": self.attachment.file_key,
                "content_sha256": self.attachment.content_sha256,
                "byte_size": self.attachment.byte_size,
                "resource_type": self.attachment.resource_type,
            }
        return anchor

    @property
    def has_freshness_claim(self) -> bool:
        """True when this receipt asserts properties only a live check can honour."""
        return self.expires_at is not None or self.policy_epoch is not None

    @property
    def covers_attachment(self) -> bool:
        """True only when the receipt actually proved an attachment's bytes."""
        return (self.attachment is not None
                and self.attachment_coverage == "ATTACHMENT_VERIFIED")

    def temporal_bounds(self):
        """``(issued_at, expires_at)`` after validating the window itself.

        R6.2 makes the window half-open: ``issued_at <= now < expires_at``. An
        inverted or malformed window is rejected here rather than at each call
        site, so a receipt can never be "valid" because a check was skipped.
        """
        issued = _coerce_ms(self.issued_at, "issued_at")
        if self.expires_at is None:
            return issued, None
        expires = _coerce_ms(self.expires_at, "expires_at")
        if expires <= issued:
            raise SourceReceiptError(
                f"INVALID_RECEIPT_WINDOW: expires_at={expires} <= issued_at={issued}")
        if expires - issued > MAX_RECEIPT_TTL_MS:
            raise SourceReceiptError(
                f"RECEIPT_TTL_EXCEEDS_MAXIMUM: {expires - issued} > {MAX_RECEIPT_TTL_MS}")
        return issued, expires


@dataclass(frozen=True)
class RevalidationResult:
    """What the owner says is true *now* for a receipt.

    ``attachment_proof`` is false for a text-only projection even when the
    message currently carries a registered artifact. Consumers must not infer
    resource integrity from the absence of an exception.
    """
    receipt_id: str
    message_ref: str
    artifact_ref: Optional[str]
    attachment_proof: bool
    text_projection_only: bool
    attachment_coverage: str
    source_version: int
    message_revision: int
    policy_epoch: Optional[str]
    checked_at: int


@dataclass(frozen=True)
class AnchorVerification:
    """Result of re-deriving a receipt anchor from the live L1 source."""
    receipt_id: str
    message_ref: str
    source_ref: str
    chat_id: str
    member_id: str
    source_version: int
    message_revision: int
    content_sha256: str
    artifact_ref: Optional[str]
    attachment_coverage: str
    policy_epoch: Optional[str]
    issued_at: int
    expires_at: Optional[int]
    verified_at: int
    provider: str = ""
    binding_id: str = ""
    tenant_id: str = ""
    app_id: str = ""
    #: Durable L1 visibility for the anchor's StorageRef. ``UNRECORDED`` means
    #: no visibility proof exists; a strict consumer must HOLD.
    publication_visibility: str = "UNRECORDED"
    #: ``SEALED_OWNER_TOKEN`` when a keyed MAC was checked; ``CURRENT_STATE``
    #: when the owner has no key and can only prove "this is the current truth".
    basis: str = "CURRENT_STATE_ONLY"


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _token_field(value) -> str:
    """Encode one anchor field; the separator is forbidden in every value."""
    if value is None:
        return "-"
    text = str(value)
    if _RECEIPT_ANCHOR_SEPARATOR in text:
        raise SourceReceiptError("RECEIPT_ANCHOR_FIELD_INVALID")
    return text


def _anchor_payload(receipt: "SourceReceipt", seal_mode: str) -> bytes:
    fields = (
        RECEIPT_ANCHOR_VERSION,
        _token_field(receipt.provider),
        _token_field(receipt.binding_id),
        _token_field(receipt.tenant_id),
        _token_field(receipt.app_id),
        _token_field(receipt.source_ref),
        _token_field(receipt.message_ref),
        _token_field(receipt.chat_id),
        _token_field(receipt.member_id),
        _token_field(receipt.source_version),
        _token_field(receipt.message_revision),
        _token_field(receipt.content_sha256),
        _token_field(receipt.artifact_ref),
        _token_field(receipt.attachment_coverage),
        _token_field(receipt.policy_epoch),
        _token_field(receipt.issued_at),
        _token_field(receipt.expires_at),
        _token_field(receipt.revocation_epoch),
        _token_field(receipt.revocation_state),
        _token_field(seal_mode),
    )
    return _RECEIPT_ANCHOR_SEPARATOR.join(fields).encode(_RECEIPT_ANCHOR_B64)


def _mint_anchor(receipt: "SourceReceipt", key: Optional[bytes]) -> str:
    mode = "KEYED" if key is not None else "UNKEYED"
    payload = _anchor_payload(receipt, mode)
    mac = hmac.new(key, payload, hashlib.sha256).digest()[:16] if key else b""
    return ".".join((RECEIPT_ANCHOR_PREFIX,
                     _b64e(payload),
                     _b64e(mac) if mac else "-"))


def _parse_anchor(token: str) -> dict:
    """Decode an anchor token without trusting any of its fields."""
    if type(token) is not str or not token.startswith(RECEIPT_ANCHOR_PREFIX + "."):
        raise SourceReceiptMismatch("RECEIPT_ANCHOR_MALFORMED")
    parts = token.split(".")
    if len(parts) != 3:
        raise SourceReceiptMismatch("RECEIPT_ANCHOR_MALFORMED")
    try:
        payload = _b64d(parts[1])
        mac = b"" if parts[2] == "-" else _b64d(parts[2])
    except Exception as exc:
        raise SourceReceiptMismatch("RECEIPT_ANCHOR_MALFORMED") from exc
    try:
        fields = payload.decode(_RECEIPT_ANCHOR_B64).split(_RECEIPT_ANCHOR_SEPARATOR)
    except UnicodeDecodeError as exc:
        raise SourceReceiptMismatch("RECEIPT_ANCHOR_MALFORMED") from exc

    if fields and fields[0] == "2" and len(fields) == 20:
        names = ("version", "provider", "binding_id", "tenant_id", "app_id",
                 "source_ref", "message_ref", "chat_id", "member_id",
                 "source_version", "message_revision", "content_sha256",
                 "artifact_ref", "attachment_coverage", "policy_epoch", "issued_at",
                 "expires_at", "revocation_epoch", "revocation_state", "seal_mode")
        parsed = dict(zip(names, fields))
    elif fields and fields[0] == "1" and len(fields) == 17:
        names = ("version", "binding_id", "source_ref", "message_ref", "chat_id",
                 "member_id", "source_version", "message_revision", "content_sha256",
                 "artifact_ref", "attachment_coverage", "policy_epoch", "issued_at",
                 "expires_at", "revocation_epoch", "revocation_state", "seal_mode")
        parsed = dict(zip(names, fields))
        parsed["provider"] = ""
        parsed["tenant_id"] = ""
        parsed["app_id"] = ""
    else:
        raise SourceReceiptMismatch("RECEIPT_ANCHOR_VERSION_UNSUPPORTED")

    parsed["_payload"] = payload
    parsed["_mac"] = mac
    for name in ("source_version", "message_revision", "issued_at",
                 "revocation_epoch"):
        try:
            parsed[name] = int(parsed[name])
        except ValueError as exc:
            raise SourceReceiptMismatch("RECEIPT_ANCHOR_MALFORMED") from exc
    parsed["expires_at"] = (None if parsed["expires_at"] == "-"
                            else int(parsed["expires_at"]))
    parsed["artifact_ref"] = (None if parsed["artifact_ref"] == "-"
                              else parsed["artifact_ref"])
    parsed["policy_epoch"] = (None if parsed["policy_epoch"] == "-"
                              else parsed["policy_epoch"])
    return parsed


def _load_receipt_key(path) -> bytes:
    """Load an already bootstrapped owner key; never create or repair it."""
    from .storage_identity import load_receipt_key, StorageIdentityError
    try:
        return load_receipt_key(path)
    except (StorageIdentityError, OSError) as exc:
        raise SourceReceiptError(str(exc)) from None


class L1ReceiptAuthority:
    """Reads L1 and issues sealed receipts. Holds no data of its own."""

    def __init__(self, store, storage: Optional[RawStorageManager] = None, *,
                 policy_epoch_resolver=None, clock=None,
                 receipt_key_path=None, resource_authority=None):
        from xcsoa_runtime.evidence.l1.l1_chat_shards import ChatShardStore

        if not isinstance(store, ChatShardStore):
            raise ValueError("EXPLICIT_CHAT_SHARD_STORE_REQUIRED")
        if storage is not None and not isinstance(storage, RawStorageManager):
            raise ValueError("EXPLICIT_RAW_STORAGE_MANAGER_REQUIRED")
        self._store = store
        self._storage = storage
        if resource_authority is not None:
            from xcsoa_runtime.auth import InboundAuthority
            if not isinstance(resource_authority, InboundAuthority):
                raise ValueError("ORIGINAL_RESOURCE_M03_AUTHORITY_REQUIRED")
        self._resource_authority = resource_authority
        # M03 owns the policy epoch; L1 only carries it. Without a resolver the
        # epoch cannot be bound, which is reported as a cross-owner interface
        # gap rather than silently ignored.
        self._policy_epoch_resolver = policy_epoch_resolver
        if clock is not None and not callable(getattr(clock, "now_ms", None)):
            raise ValueError("CLOCK_MUST_EXPOSE_now_ms()")
        self._clock = clock
        # R6.3: the owner's anchor key. Without one the anchor still names
        # current truth but cannot prove issuance; with one the token is a MAC
        # over the exact facts, so a caller cannot mint one that the owner will
        # accept. The key is provisioned per owner, never per receipt.
        self._receipt_key_path = receipt_key_path
        self._key = _load_receipt_key(receipt_key_path) if receipt_key_path else None
        if receipt_key_path is not None:
            from .storage_identity import safe_path, validate_storage
            bound_root = safe_path(Path(receipt_key_path).parent.parent)
            store_root = safe_path(store.root)
            identity, _ = validate_storage(bound_root)
            legacy_sources = (identity['layout_mode'] == 'LEGACY_V1'
                              and store_root == bound_root / 'sources')
            if not store_root.is_relative_to(bound_root / "shards") and not legacy_sources:
                raise SourceReceiptError("RECEIPT_SOURCE_STORAGE_ROOT_MISMATCH")
            if storage is not None and storage.storage_root != bound_root:
                raise SourceReceiptError("RECEIPT_RAW_STORAGE_ROOT_MISMATCH")

    @property
    def seal_mode(self) -> str:
        """``HMAC_SHA256_OWNER_KEY`` or ``UNKEYED``."""
        return "HMAC_SHA256_OWNER_KEY" if self._key is not None else "UNKEYED"

    @property
    def clock_mode(self) -> str:
        """``INJECTED`` when an owner/Host clock was supplied, else ``UNINJECTED``.

        Without an injected clock, an explicit ``now_ms`` argument is the only
        time source, which means the caller controls time. That is acceptable for
        isolated tests and is exactly why a strict consumer must refuse it - see
        ``to_f0_evidence_message``.
        """
        return "INJECTED" if self._clock is not None else "UNINJECTED"

    def resolve_now_ms(self, now_ms=None) -> int:
        """The owner's answer to "what time is it", for consumers to reuse.

        ``verify`` is static because it only compares facts. A consumer that has
        an authority should resolve the clock once and pass the same value to
        both ``verify`` and ``revalidate``, so the two cannot disagree.
        """
        return self._resolve_now(now_ms, label="now_ms")

    def _resolve_now(self, now_ms, *, label: str) -> int:
        """One place that decides what "now" means.

        With an injected clock the clock wins and a conflicting argument is an
        error, so a caller cannot walk a receipt past its expiry by passing a
        different number. Without one, the explicit value is used when given and
        the system clock otherwise.
        """
        if self._clock is not None:
            trusted = _coerce_ms(self._clock.now_ms(), "clock.now_ms")
            if now_ms is not None and _coerce_ms(now_ms, label) != trusted:
                raise SourceReceiptClockMismatch(
                    f"CLOCK_OVERRIDE_REFUSED: {label}={now_ms} owner_clock={trusted}")
            return trusted
        if now_ms is None:
            return _now_ms()
        return _coerce_ms(now_ms, label)

    # -- issuance ----------------------------------------------------------
    def issue_from_row(self, row: dict, *,
                       attachment: Optional[AttachmentClaim] = None,
                       now_ms: Optional[int] = None,
                       ttl_ms: Optional[int] = None) -> SourceReceipt:
        """Issue a real sealed SourceReceipt directly from an authorized snapshot row."""
        if row is None:
            raise L1MessageNotStored("L1_MESSAGE_NOT_STORED")
        if row.get("archival_status") != "STORED":
            raise L1MessageNotStored(
                f"L1_MESSAGE_NOT_STORED: {row.get('archival_status')}")
        if row.get("message_revision") is None:
            raise L1MessageNotStored("L1_MESSAGE_REVISION_UNKNOWN")

        if attachment is not None:
            self._verify_attachment(row, row["message_ref"], attachment)
        if "artifact_ref" not in row:
            raise SourceReceiptError("ATTACHMENT_REGISTRATION_UNAVAILABLE")
        registered = row["artifact_ref"]
        coverage = ("ATTACHMENT_VERIFIED" if attachment is not None
                    else "TEXT_ONLY")
        if attachment is not None and attachment.storage_ref_id != registered:
            raise SourceReceiptMismatch("ATTACHMENT_NOT_REGISTERED_FOR_MESSAGE")

        if ttl_ms is not None and (type(ttl_ms) is bool or type(ttl_ms) is not int
                                    or ttl_ms <= 0):
            raise SourceReceiptError("RECEIPT_TTL_MUST_BE_A_POSITIVE_INT")
        if ttl_ms is not None and ttl_ms > MAX_RECEIPT_TTL_MS:
            raise SourceReceiptError(
                f"RECEIPT_TTL_EXCEEDS_MAXIMUM: {ttl_ms} > {MAX_RECEIPT_TTL_MS}")

        if now_ms is not None or self._clock is not None:
            issued_at = self._resolve_now(now_ms, label="now_ms")
        else:
            issued_at = _now_ms()
        receipt = SourceReceipt(
            message_ref=row["message_ref"],
            source_ref=row["source_ref"],
            chat_id=row["chat_id"],
            member_id=row["member_id"],
            source_version=int(row["source_version"]),
            message_revision=int(row["message_revision"]),
            content_sha256=row["content_sha256"],
            issued_at=issued_at,
            attachment=attachment,
            expires_at=(issued_at + ttl_ms) if ttl_ms is not None else None,
            policy_epoch=self._policy_epoch(),
            provider=str(row.get("provider", "")),
            binding_id=str(row.get("binding_id", "")),
            tenant_id=str(row.get("tenant_id", "")),
            app_id=str(row.get("app_id", "")),
            artifact_ref=registered,
            attachment_coverage=coverage,
            issuer=_ISSUER,
        )
        return replace(receipt, receipt_id=_mint_anchor(receipt, self._key))

    def issue(self, ctx, source_ref: str, message_ref: str, *,
              attachment: Optional[AttachmentClaim] = None,
              now_ms: Optional[int] = None,
              ttl_ms: Optional[int] = None) -> SourceReceipt:
        row = self._store.read_message(ctx, source_ref, message_ref)
        if row is None:
            raise L1MessageNotStored(f"L1_MESSAGE_NOT_STORED: {message_ref}")
        return self.issue_from_row(row, attachment=attachment, now_ms=now_ms, ttl_ms=ttl_ms)

    def issue_resource(self, ctx, source_ref, message_ref, *, resource_ordinal, ttl_ms=None):
        """Explicit new version; consumes original persisted resource registration."""
        from xcsoa_runtime.evidence.l1.resource_source_receipt import issue
        return issue(self, ctx, source_ref, message_ref, resource_ordinal=resource_ordinal, ttl_ms=ttl_ms)

    def _activate_resource_mode(self, ctx, source_ref):
        """Explicit optional source mode consumes the live ORIGINAL M03 epoch."""
        from xcsoa_runtime.channels.feishu.message_resources.authorization_gate import SourceAuthorizationGate
        from xcsoa_runtime.evidence.l1 import source_message_resources
        from m03_registration.governance import current_epoch
        if self._resource_authority is None:
            raise SourceReceiptError("ORIGINAL_RESOURCE_M03_AUTHORITY_REQUIRED")
        gate = SourceAuthorizationGate(self._resource_authority)
        if getattr(ctx, "ingest_only", False):
            # Writer path: verify INGEST for this exact source binding. The
            # store connection below is opened by the same operation-mode-aware
            # authorizer, so no member READ scope is consumed.
            gate.authorize_ingest(ctx, source_ref=source_ref)
        else:
            gate.authorize_read(ctx)
        with self._store._connection(ctx, source_ref, metadata_only=True) as (db, _):
            source_message_resources.require_schema(db)
        self._policy_epoch_resolver = lambda: str(current_epoch(self._resource_authority.archive.connection))

    def revalidate_resource(self, receipt, ctx):
        from xcsoa_runtime.evidence.l1.resource_source_receipt import revalidate
        return revalidate(self, receipt, ctx)

    def revalidate_resource_anchor(self, anchor, *, ctx, scope_ref, policy_epoch=None):
        from xcsoa_runtime.evidence.l1.resource_source_receipt import revalidate_anchor
        return revalidate_anchor(self, anchor, ctx=ctx, scope_ref=scope_ref, policy_epoch=policy_epoch)

    def _policy_epoch(self) -> Optional[str]:
        if self._policy_epoch_resolver is None:
            return None
        epoch = self._policy_epoch_resolver()
        return None if epoch is None else str(epoch)

    def _verify_attachment(self, row, message_ref, claim: AttachmentClaim) -> None:
        """Prove the claim names an attachment this message is *registered* to.

        R6.1 verified the claim against itself and against the bytes on disk.
        That is self-consistency, not provenance: a text message with
        ``artifact_ref=None`` could be paired with any file on disk and the
        receipt was issued. ``B-R61-N1``.

        R6.2 puts the owner's registration first. ``read_message`` now returns
        the row's ``artifact_ref`` under the same authorisation and snapshot as
        the body, and the claim must equal it exactly. A hash match is a
        necessary condition and nothing more.
        """
        if self._storage is None:
            raise SourceReceiptError("STORAGE_VERIFIER_REQUIRED")
        if not isinstance(claim, AttachmentClaim):
            raise SourceReceiptMismatch("ATTACHMENT_CLAIM_REQUIRED")
        if "artifact_ref" not in row:
            # An owner that cannot answer "which artifact is registered here"
            # cannot prove provenance. Fail closed rather than fall through.
            raise SourceReceiptError("ATTACHMENT_REGISTRATION_UNAVAILABLE")
        registered = row["artifact_ref"]
        if registered is None:
            raise SourceReceiptMismatch(
                "MESSAGE_CARRIES_NO_REGISTERED_ATTACHMENT")
        if registered != claim.storage_ref_id:
            raise SourceReceiptMismatch(
                f"ATTACHMENT_NOT_REGISTERED_FOR_MESSAGE: "
                f"registered={registered} claim={claim.storage_ref_id}")
        # G10: a StorageRef is namespace-scoped. The expected id must be
        # recomputed with the same trusted namespace hash the writer used, so
        # two tenants with identical chat/message/file/content cannot share a
        # StorageRef or its physical locator. Legacy rows without namespace
        # metadata keep the old formula (namespace_hash=None).
        row_ns_hash = namespace_hash_for_identity(
            row.get("provider"), row.get("binding_id"),
            row.get("tenant_id"), row.get("app_id"))
        expected_id = RawStorageManager.storage_ref_id(
            row["chat_id"], message_ref, claim.file_key, claim.content_sha256,
            claim.resource_type, namespace_hash=row_ns_hash)
        if claim.storage_ref_id != expected_id:
            raise SourceReceiptMismatch("STORAGE_REF_ID_MISMATCH")
        path = Path(claim.path)
        if not path.is_file():
            raise SourceReceiptMismatch("PUBLISHED_OBJECT_MISSING")
        if not self._storage.verify_published(path, claim.content_sha256):
            raise SourceReceiptMismatch("PUBLISHED_BYTES_DO_NOT_MATCH_CLAIM")
        if claim.publication is not None and self._storage.publication_state(
                claim.publication) == "REVOKED_VISIBILITY":
            # The bytes are still on disk - R6.1 never deletes published Raw -
            # but the storage owner has withdrawn them. Presence is not
            # authorisation.
            raise SourceReceiptMismatch("ATTACHMENT_PUBLICATION_WITHDRAWN")
        if claim.publication is not None:
            # L1 has now accepted these bytes as evidence, so the storage owner
            # closes the revocable window: a later revocation withdraws
            # visibility and can no longer delete the original.
            self._storage.promote_to_evidence(claim.publication)

    # -- freshness ---------------------------------------------------------
    def revalidate(self, receipt, ctx, *, now_ms: Optional[int] = None,
                   watermark: bool = False):
        """Re-read the trusted L1 source and refuse anything that has moved.

        ``verify`` is a point-in-time proof: it compares a message object with a
        receipt, and an old receipt still matches an old message. This method
        asks the *owner* what is true now, and checks every fact the receipt
        asserts:

        * the receipt's own anchor still describes the receipt it was issued
          for (a caller cannot extend ``expires_at`` and keep the anchor);
        * the message is still stored (a recall makes ``read_message`` return
          ``None``);
        * the chat is still the same chat;
        * the author is still the same member;
        * the source version, revision and content hash are unchanged;
        * the *registration* is unchanged, whether or not an attachment was
          claimed. R6.3 ``B-R62-N3``: omission must not hide a later swap;
        * any attachment still exists, still hashes to the recorded value, and
          still recomputes to the recorded ``storage_ref_id`` - which now also
          binds the resource type;
        * the policy epoch, when the receipt carries one, still matches;
        * the receipt has not expired, when it carries an expiry.

        Returns ``RevalidationResult``. ``attachment_proof`` is false for a
        text-only projection even when the message is registered to an
        artifact; callers must not read "no exception" as "bytes proven".
        Anything the owner cannot answer fails closed rather than defaulting to
        "unchanged".
        """
        if not isinstance(receipt, SourceReceipt) or receipt.issuer is not _ISSUER:
            raise SourceReceiptMismatch("UNSEALED_SOURCE_RECEIPT")
        self._verify_receipt_anchor(receipt)

        now = self._resolve_now(now_ms, label="now_ms")
        _check_window(receipt, now)
        self._check_policy_epoch(receipt)

        row = self._store.read_message(ctx, receipt.source_ref, receipt.message_ref)
        if row is None:
            raise SourceReceiptStale("L1_MESSAGE_NO_LONGER_STORED")
        if row["chat_id"] != receipt.chat_id:
            raise SourceReceiptMismatch(
                f"L1_CHAT_CHANGED: {receipt.chat_id} -> {row['chat_id']}")
        if row["member_id"] != receipt.member_id:
            raise SourceReceiptMismatch(
                f"L1_AUTHOR_CHANGED: {receipt.member_id} -> {row['member_id']}")
        live_version = int(row["source_version"])
        if not watermark:
            if live_version != receipt.source_version:
                raise SourceReceiptStale(
                    f"L1_VERSION_MOVED: {receipt.source_version} -> {live_version}")
        else:
            if receipt.source_version < 1:
                raise SourceReceiptError("SOURCE_VERSION_INVALID")
            if live_version < receipt.source_version:
                raise SourceReceiptStale(
                    f"L1_VERSION_ROLLED_BACK: {receipt.source_version} > {live_version}")
        if row.get("message_revision") is None:
            raise SourceReceiptStale("L1_REVISION_HISTORY_LOST")
        if int(row["message_revision"]) != receipt.message_revision:
            raise SourceReceiptStale("L1_REVISION_MOVED")
        if row["content_sha256"] != receipt.content_sha256:
            raise SourceReceiptStale("L1_CONTENT_CHANGED")

        if "artifact_ref" not in row:
            raise SourceReceiptError("ATTACHMENT_REGISTRATION_UNAVAILABLE")
        registered = row["artifact_ref"]
        if registered != receipt.artifact_ref:
            # The message is registered to a different artifact than it was at
            # issue time. This invalidates a text-only receipt too: otherwise
            # "issue with attachment=None, swap the registration" would leave
            # a body-only proof looking current across a resource change.
            raise SourceReceiptStale(
                f"L1_ATTACHMENT_REGISTRATION_CHANGED: "
                f"{receipt.artifact_ref} -> {registered}")

        attachment_proof = False
        if receipt.attachment is not None:
            # Re-verify against the bytes on disk, not against the claim.
            self._verify_attachment(row, receipt.message_ref, receipt.attachment)
            attachment_proof = True
            if self._storage is not None:
                visibility = self._storage.visibility_state(
                    receipt.attachment.storage_ref_id)
                if visibility == "REVOKED_VISIBILITY":
                    raise SourceReceiptMismatch(
                        "ATTACHMENT_PUBLICATION_WITHDRAWN: durable L1 visibility "
                        "is REVOKED_VISIBILITY")

        return RevalidationResult(
            receipt_id=receipt.receipt_id,
            message_ref=receipt.message_ref,
            artifact_ref=registered,
            attachment_proof=attachment_proof,
            text_projection_only=not attachment_proof,
            attachment_coverage=receipt.attachment_coverage,
            source_version=int(row["source_version"]),
            message_revision=int(row["message_revision"]),
            policy_epoch=receipt.policy_epoch,
            checked_at=now,
        )

    def _verify_receipt_anchor(self, receipt) -> None:
        """Re-derive the receipt's own token and compare every field.

        A ``SourceReceipt`` is frozen, but ``dataclasses.replace`` keeps the old
        ``receipt_id``. Without this check a caller could take a genuine receipt
        and extend ``expires_at`` or widen ``attachment_coverage``; the token
        would still look genuine. Re-minting from the receipt's current fields
        makes the anchor an integrity check over the receipt itself.
        """
        if not receipt.receipt_id:
            raise ReceiptSealInvalid("RECEIPT_ANCHOR_MISSING")
        expected = _mint_anchor(receipt, self._key)
        if not hmac.compare_digest(expected, receipt.receipt_id):
            raise ReceiptSealInvalid(
                "RECEIPT_ANCHOR_MISMATCH: receipt fields were altered after issue")

    def _check_policy_epoch(self, receipt) -> None:
        current = self._policy_epoch()
        if receipt.policy_epoch is None:
            if current is not None:
                # The receipt predates epoch binding. It cannot be called
                # current against a resolver that now has an epoch.
                raise SourceReceiptStale(
                    "POLICY_EPOCH_UNBOUND_STALE: receipt carries no policy epoch "
                    f"but L1 is now bound to {current}")
            return
        if self._policy_epoch_resolver is None:
            raise PolicyEpochUnavailable(
                "POLICY_EPOCH_UNVERIFIABLE: receipt is epoch-bound but no resolver "
                "is configured (PENDING_CROSS_OWNER_INTERFACE)")
        if current != receipt.policy_epoch:
            raise SourceReceiptStale(
                f"POLICY_EPOCH_CHANGED: {receipt.policy_epoch} -> {current}")

    # -- anchor verification (F0-facing) -----------------------------------
    def revalidate_anchor(self, anchor, *, ctx=None, scope_ref=None,
                          policy_epoch=None, now_ms=None,
                          require_exact_version: bool = False,
                          watermark: bool = True, **kwargs):
        """Re-derive an F0 anchor from the live L1 source, with no ledger.

        F0's ``EvidenceItem.anchor()`` only carries the source facts plus
        ``source_receipt_id``. R6.3 makes that id a sealed, self-describing
        token: the owner decodes it, checks its MAC, re-reads L1 and re-derives
        every field. Nothing is stored between processes, so a restart cannot
        resurrect a receipt the source has moved away from.

        ``ctx`` is the current authorised L1 context. A production F0 adapter
        must pass the M03-issued context on every call; a per-request context
        captured in an adapter is a review-only convenience.
        """
        if not watermark:
            require_exact_version = True
        if ctx is None:
            raise SourceReceiptMismatch(
                "ANCHOR_CONTEXT_REQUIRED: live L1 revalidation needs the current "
                "authorised context")
        if isinstance(anchor, SourceReceipt):
            anchor = anchor.to_anchor()
        elif type(anchor) is not dict:
            raise SourceReceiptMismatch("RECEIPT_ANCHOR_REQUIRED")
        token = anchor.get("source_receipt_id")
        parsed = _parse_anchor(token)
        if parsed["seal_mode"] == "KEYED":
            if self._key is None:
                raise ReceiptSealUnverifiable(
                    "RECEIPT_SEAL_UNVERIFIABLE: anchor is keyed but this authority "
                    "has no owner key")
            expected = hmac.new(self._key, parsed["_payload"],
                                hashlib.sha256).digest()[:16]
            if not hmac.compare_digest(expected, parsed["_mac"]):
                raise ReceiptSealInvalid("RECEIPT_SEAL_INVALID")
        elif self._key is not None:
            raise ReceiptSealRequired(
                "RECEIPT_SEAL_REQUIRED: keyed authority refuses an unkeyed anchor")
        elif parsed["_mac"]:
            raise ReceiptSealInvalid("RECEIPT_SEAL_UNEXPECTED")

        anchor_facts = [
            ("message_ref", parsed["message_ref"]),
            ("source_ref", parsed["source_ref"]),
            ("source_version", parsed["source_version"]),
            ("message_revision", parsed["message_revision"]),
            ("content_sha256", parsed["content_sha256"]),
        ]
        for name, expected in anchor_facts:
            if anchor.get(name) != expected:
                raise SourceReceiptMismatch(
                    f"RECEIPT_ANCHOR_FIELD_MISMATCH: {name}")

        # Author ID verification: allows "author_id" or "member_id"
        actual_author = anchor.get("author_id") if "author_id" in anchor else anchor.get("member_id")
        if actual_author != parsed["member_id"]:
            raise SourceReceiptMismatch("RECEIPT_ANCHOR_FIELD_MISMATCH: author_id")

        now = self._resolve_now(now_ms, label="now_ms")
        issued = _coerce_ms(parsed["issued_at"], "issued_at")
        expires = (None if parsed["expires_at"] is None
                   else _coerce_ms(parsed["expires_at"], "expires_at"))
        if now < issued:
            raise SourceReceiptNotYetValid(
                f"RECEIPT_NOT_YET_VALID: issued_at={issued} now={now}")
        if expires is not None:
            if expires <= issued:
                raise SourceReceiptError(
                    f"INVALID_RECEIPT_WINDOW: expires_at={expires} <= issued_at={issued}")
            if expires - issued > MAX_RECEIPT_TTL_MS:
                raise SourceReceiptError("RECEIPT_TTL_EXCEEDS_MAXIMUM")
            if now >= expires:
                raise SourceReceiptExpired(
                    f"RECEIPT_EXPIRED: expires_at={expires} now={now}")

        if parsed["policy_epoch"] is None:
            current_epoch = self._policy_epoch()
            if current_epoch is not None:
                raise SourceReceiptStale(
                    "POLICY_EPOCH_UNBOUND_STALE: anchor carries no policy epoch")
        else:
            if self._policy_epoch_resolver is None:
                raise PolicyEpochUnavailable(
                    "POLICY_EPOCH_UNVERIFIABLE: anchor is epoch-bound but no resolver")
            current_epoch = self._policy_epoch()
            if current_epoch != parsed["policy_epoch"]:
                raise SourceReceiptStale(
                    f"POLICY_EPOCH_CHANGED: {parsed['policy_epoch']} -> {current_epoch}")
        if policy_epoch is not None and str(policy_epoch) != parsed["policy_epoch"]:
            raise SourceReceiptStale(
                f"POLICY_EPOCH_MISMATCH: consumer={policy_epoch} "
                f"anchor={parsed['policy_epoch']}")
        if scope_ref is not None and str(scope_ref) != parsed["chat_id"]:
            raise SourceReceiptMismatch(
                f"RECEIPT_ANCHOR_SCOPE_MISMATCH: {scope_ref} != {parsed['chat_id']}")

        if hasattr(ctx, "binding") and ctx.binding is not None:
            b = ctx.binding
            for ns_key in ("provider", "binding_id", "tenant_id", "app_id"):
                b_val = getattr(b, ns_key, None)
                if parsed.get(ns_key) and b_val and parsed[ns_key] != b_val:
                    raise SourceReceiptMismatch(
                        f"RECEIPT_NAMESPACE_MISMATCH: context {ns_key} {b_val} != anchor {parsed[ns_key]}")

        row = self._store.read_message(ctx, parsed["source_ref"], parsed["message_ref"])
        if row is None:
            raise SourceReceiptStale("L1_MESSAGE_NO_LONGER_STORED")
        if row.get("deleted", 0) != 0:
            raise SourceReceiptStale("L1_MESSAGE_NO_LONGER_STORED")
        if row["chat_id"] != parsed["chat_id"]:
            raise SourceReceiptMismatch(
                f"L1_CHAT_CHANGED: {parsed['chat_id']} -> {row['chat_id']}")
        if row["member_id"] != parsed["member_id"]:
            raise SourceReceiptMismatch(
                f"L1_AUTHOR_CHANGED: {parsed['member_id']} -> {row['member_id']}")
        for ns_key in ("provider", "binding_id", "tenant_id", "app_id"):
            if parsed.get(ns_key) and row.get(ns_key) and parsed[ns_key] != row[ns_key]:
                raise SourceReceiptMismatch(
                    f"RECEIPT_NAMESPACE_MISMATCH: {ns_key} {parsed[ns_key]} != {row[ns_key]}")
            if hasattr(ctx, "binding") and ctx.binding is not None:
                b_val = getattr(ctx.binding, ns_key, None)
                if b_val and row.get(ns_key) and b_val != row[ns_key]:
                    raise SourceReceiptMismatch(
                        f"RECEIPT_NAMESPACE_MISMATCH: context {ns_key} {b_val} != stored {row[ns_key]}")

        # V1 legacy anchor cross-tenant defense
        if parsed.get("version") == "1":
            row_tenant = row.get("tenant_id")
            ctx_tenant = getattr(getattr(ctx, "binding", None), "tenant_id", None)
            if (row_tenant or ctx_tenant) and not kwargs.get("allow_v1_legacy_migration", False):
                raise SourceReceiptMismatch("V1_ANCHOR_CANNOT_PROVE_NAMESPACE_TENANT")

        live_version = int(row["source_version"])
        anchor_version = parsed["source_version"]
        if anchor_version < 1:
            raise SourceReceiptError("SOURCE_VERSION_INVALID")
        if anchor_version > live_version:
            raise SourceReceiptStale(
                f"L1_VERSION_ROLLED_BACK: {anchor_version} > {live_version}")
        if require_exact_version and anchor_version != live_version:
            raise SourceReceiptStale(
                f"L1_VERSION_MOVED: {anchor_version} -> {live_version}")

        if row.get("message_revision") is None:
            raise SourceReceiptStale("L1_REVISION_HISTORY_LOST")
        if int(row["message_revision"]) != parsed["message_revision"]:
            raise SourceReceiptStale("L1_REVISION_MOVED")
        if row["content_sha256"] != parsed["content_sha256"]:
            raise SourceReceiptStale("L1_CONTENT_CHANGED")

        if row.get("artifact_ref", _MISSING) != parsed["artifact_ref"]:
            raise SourceReceiptStale(
                f"L1_ATTACHMENT_REGISTRATION_CHANGED: "
                f"{parsed['artifact_ref']} -> {row.get('artifact_ref')}")

        visibility = "UNRECORDED"
        if parsed["artifact_ref"] is not None:
            if self._storage is None:
                # An anchor-only verifier may lack the storage owner. The anchor
                # itself is still valid; visibility is unproven and a strict
                # C01/F0 consumer must HOLD on this value.
                visibility = "UNVERIFIED_NO_STORAGE"
            else:
                visibility = self._storage.visibility_state(parsed["artifact_ref"])
                if visibility == "REVOKED_VISIBILITY":
                    raise SourceReceiptMismatch(
                        "ATTACHMENT_PUBLICATION_WITHDRAWN: durable L1 visibility "
                        "is REVOKED_VISIBILITY")

        return AnchorVerification(
            receipt_id=token,
            message_ref=parsed["message_ref"],
            source_ref=parsed["source_ref"],
            chat_id=parsed["chat_id"],
            member_id=parsed["member_id"],
            source_version=parsed["source_version"],
            message_revision=parsed["message_revision"],
            content_sha256=parsed["content_sha256"],
            artifact_ref=parsed["artifact_ref"],
            attachment_coverage=parsed["attachment_coverage"],
            policy_epoch=parsed["policy_epoch"],
            issued_at=issued,
            expires_at=expires,
            verified_at=now,
            provider=parsed.get("provider", ""),
            binding_id=parsed.get("binding_id", ""),
            tenant_id=parsed.get("tenant_id", ""),
            app_id=parsed.get("app_id", ""),
            publication_visibility=visibility,
            basis=("SEALED_OWNER_TOKEN" if self._key is not None
                   else "CURRENT_STATE_ONLY"),
        )

    # -- verification ------------------------------------------------------
    @staticmethod
    def verify(receipt, msg, *, source_ref: Optional[str] = None,
               now_ms: Optional[int] = None) -> None:
        """Does this receipt describe *this* message, and is it still valid?

        It answers with the message object it is handed, so every field it can
        compare is compared. R6 omitted the author: a caller could pair a genuine
        receipt with a message object whose ``sender_open_id`` was someone else
        and the receipt was accepted. ``member_id`` is the L1 row's ``sender``
        column, so this is an owner-supplied fact, not a caller assertion.
        """
        if receipt is None:
            raise SourceReceiptRequired("L1_SOURCE_RECEIPT_REQUIRED")
        if not isinstance(receipt, SourceReceipt) or receipt.issuer is not _ISSUER:
            raise SourceReceiptMismatch("UNSEALED_SOURCE_RECEIPT")
        _check_window(receipt, _coerce_ms(now_ms, "now_ms") if now_ms is not None else _now_ms())
        if receipt.message_ref != msg.message_id:
            raise SourceReceiptMismatch("RECEIPT_MESSAGE_MISMATCH")
        if receipt.chat_id != msg.chat_id:
            raise SourceReceiptMismatch("RECEIPT_CHAT_MISMATCH")
        if receipt.member_id != msg.sender_open_id:
            raise SourceReceiptMismatch(
                f"RECEIPT_AUTHOR_MISMATCH: receipt={receipt.member_id} "
                f"message={msg.sender_open_id}")
        if source_ref is not None and receipt.source_ref != source_ref:
            raise SourceReceiptMismatch("RECEIPT_SOURCE_MISMATCH")
        expected_hash = hashlib.sha256(msg.content_text.encode("utf-8")).hexdigest()
        if receipt.content_sha256 != expected_hash:
            raise SourceReceiptMismatch("RECEIPT_CONTENT_MISMATCH")
        if msg.source_version != receipt.source_version:
            raise SourceReceiptMismatch(
                f"CLAIMED_VERSION_NOT_FROM_L1: claimed={msg.source_version} "
                f"l1={receipt.source_version}")
        if msg.source_revision != receipt.message_revision:
            raise SourceReceiptMismatch(
                f"CLAIMED_REVISION_NOT_FROM_L1: claimed={msg.source_revision} "
                f"l1={receipt.message_revision}")
