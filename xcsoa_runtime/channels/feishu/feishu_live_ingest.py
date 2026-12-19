"""W11b: live Feishu ingest into CB3's formal Raw SourceGroup.

Wires the real SDK long connection to the real M03 owner and the real
``XuanwuAI-Personal/Raw/scopes/<group>`` created by CB3.

Identity is checked before anything is written: the reconstructed
``SchemaPlan`` must produce exactly the approved ``group_id``; otherwise the
host refuses to start. Nothing here creates a second Raw, a second authority or
a second consumer.
"""
from __future__ import annotations

import json
import hashlib
import logging
import os
import threading
import traceback
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

# The historical CLI uses these defaults; registered hosts pass the authenticated site explicitly.
from xcsoa_runtime.platform.platform_paths import XuanwuPlatformPaths
STUDIO_ROOT = XuanwuPlatformPaths(edition="personal_solo").data_root()
ORG_DB = (Path.home()/"Developer/feishu-local-ai/XUANWU_R1_B1B_20261111"
          /"coordination/local-organization/organization.sqlite")
CHAT_ID = "oc_test_fixture_13"
BINDING_ID = "2ad4ab201175ba0ae60fdc2d01a6ce15"
TENANT_ID = "19fafbff1ecc9b8e"
APP_ID = "cli_test_fixture_02"
SOURCE_REF = "chat-current"
ROSTER_TTL_MS = 24 * 60 * 60 * 1000  # bounded: a static roster is never permanent
ROSTER_PATH = STUDIO_ROOT/"Summaries/飞书群ID和成员ID/CB3_W15_ROSTER_CAPTURE_COMMUNICATION.json"
EXPECTED_GROUP_ID = ("8060f49df334faf2befb04f8e027bc2844eb128535d4f5"
                     "ebf99b8e8409390722")


class LiveIngestError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# W19-HOST-04/05: one bounded M03 metadata read discipline
# ---------------------------------------------------------------------------
#
# Every M03 metadata read on this path goes through ONE borrowed
# ``sqlite3.Connection`` opened with ``check_same_thread=False``, because the SDK
# delivers frames on the thread it started. That makes two failures real rather
# than hypothetical:
#
#   * a transient ``database is locked`` / cross-thread error while another
#     reader holds the same connection;
#   * a read that fails and is then reported as a *value* - epoch 1, "no change
#     row", "nothing stored".
#
# The second one is the dangerous one: an epoch is a permission statement, so a
# failed read must never answer "1". These helpers therefore do two things and
# nothing else: they serialize every metadata read on one re-entrant lock, and
# they turn a ``sqlite3.Error`` into a typed refusal that names the operation and
# the sqlite class. They never retry, never open a second connection, never
# migrate anything and never change an assertion of the original owner.
_M03_METADATA_LOCK = threading.RLock()


class M03MetadataUnavailable(LiveIngestError):
    """An M03 metadata read could not be performed; it did not return 'none'.

    ``operation`` names the read (``M03_EPOCH_READ``, ``M4_RECEIPT_ISSUE``, ...)
    and ``sqlite_class`` the original error class, so a caller can tell a busy
    database from a programming error without parsing a traceback. The code is
    stable and greppable; the message is diagnostic only.
    """

    def __init__(self, operation: str, sqlite_class: str, detail: str = "") -> None:
        self.operation = operation
        self.sqlite_class = sqlite_class
        self.code = "M03_METADATA_UNAVAILABLE:%s:%s" % (operation, sqlite_class)
        self.detail = detail
        super().__init__(self.code + ((":" + detail) if detail else ""))


def m03_metadata_read(operation: str, read, *, connection=None):
    """Run one metadata read under the single bounded M03 lock.

    ``read`` is a callable returning the metadata value. A ``sqlite3.Error`` is
    re-raised as :class:`M03MetadataUnavailable`; anything else propagates
    unchanged, because a defect in the caller is not a database condition. The
    lock is released on every path - a failed read must not block the next one.
    """
    if not callable(read):
        raise TypeError("M03_METADATA_READ_CALLABLE_REQUIRED")
    with _M03_METADATA_LOCK:
        try:
            return read()
        except sqlite3.Error as exc:
            raise M03MetadataUnavailable(
                operation, type(exc).__name__, str(exc)[:160]) from exc


def _fence_current(fence) -> bool:
    """Ask the original physical witness; an unreadable witness is stale.

    ``GovernanceFileFence`` already answers ``False`` when it cannot read the
    file family. A witness that *raises* is the same fact stated less politely:
    it cannot witness, so nothing behind it may be read. The error is therefore
    converted into the typed metadata refusal instead of being suppressed into a
    successful read.
    """
    try:
        return fence() is True
    except Exception as exc:                       # noqa: BLE001 - fail closed
        raise M03MetadataUnavailable(
            "M03_METADATA_FENCE", type(exc).__name__, str(exc)[:160]) from exc


def policy_epoch_for(connection, *, fence=None, operation: str = "M03_EPOCH_READ") -> int:
    """Read the original M03 policy epoch, or refuse by name.

    Three outcomes, deliberately distinguishable:

    * the epoch is stored -> that epoch;
    * the database is **empty** (no tables at all) -> ``1``, the original
      schema's own meaning for a registry that never stored any policy. This is
      a genuine answer about an empty database, not a fallback;
    * anything else - the table exists without the row, the database has tables
      but no ``registration_meta``, or the read raises -> a typed
      :class:`M03MetadataUnavailable`. A corrupt, unrecognised or unreadable
      epoch must not become ``1``: a downgraded epoch would let a stale
      declaration look current.

    W01W correction: "no ``registration_meta``" used to be enough to answer
    ``1``, and it was read from a *separate* ``sqlite_master`` query. On one
    shared ``check_same_thread=False`` connection a concurrent reader could
    observe a partial table list (27 tables, then 5) and the reader answered
    ``1`` for a registry whose epoch was 4 - the exact false downgrade this
    function exists to prevent. Both facts are now read in ONE statement, so the
    answer is a single snapshot, and "no table" alone is no longer treated as
    "epoch 1".
    """
    if not isinstance(connection, sqlite3.Connection):
        raise M03MetadataUnavailable(operation, "ConnectionRequired",
                                     "an original sqlite3.Connection is required")
    if fence is not None and _fence_current(fence) is not True:
        raise M03MetadataUnavailable("M03_METADATA_FENCE", "GovernanceStale",
                                     "the physical witness is not current")

    def read():
        try:
            row = connection.execute(
                "SELECT (SELECT count(*) FROM sqlite_master WHERE type='table'),"
                "       (SELECT value FROM registration_meta"
                "         WHERE key='policy_epoch')").fetchone()
        except sqlite3.OperationalError as exc:
            if "no such table: registration_meta" not in str(exc):
                raise
            # The metadata table is absent. That is only "epoch 1" if the whole
            # database is empty; a registry that has tables but no metadata is a
            # schema this code does not understand, and guessing 1 would be the
            # downgrade this function forbids.
            tables = connection.execute(
                "SELECT count(*) FROM sqlite_master WHERE type='table'"
            ).fetchone()[0]
            if tables:
                raise M03MetadataUnavailable(
                    operation, "SchemaUnrecognised",
                    "M03_SCHEMA_UNRECOGNISED:%s tables without registration_meta"
                    % tables) from exc
            return 1
        if row is None:                            # pragma: no cover - defensive
            raise M03MetadataUnavailable(
                operation, "RowUnreadable", "M03_EPOCH_ROW_UNREADABLE")
        if row[1] is None:
            raise M03MetadataUnavailable(
                operation, "RowMissing",
                "M03_EPOCH_ROW_MISSING:registration_meta exists without policy_epoch")
        try:
            return int(row[1])
        except (TypeError, ValueError) as exc:
            raise M03MetadataUnavailable(
                operation, "ValueInvalid", str(exc)[:160]) from exc

    return m03_metadata_read(operation, read)


@dataclass(frozen=True)
class PilotIdentity:
    chat_id: str
    binding_id: str
    tenant_id: str
    app_id: str
    source_ref: str
    group_id: str
    approved_senders: tuple
    department_id: str
    # Capture time of the platform roster this admission is derived from. The
    # admission window is bound to it, never to "forever": a static JSON file is
    # not a long-term grant.
    roster_captured_at_ms: int = 0
    roster_expires_at_ms: int = 0
    roster_capture_source: str = ""
    # W19-HOST-02: the provider is a source fact, not a module constant. The
    # default keeps every W11/W18 caller byte-identical.
    provider: str = "FEISHU"


def read_pilot_identity(db_path: Path = ORG_DB) -> PilotIdentity:
    """Read the ACTIVE pilot binding and its roster; never mutates the registry."""
    from xcsoa_runtime.platform.platform_paths import sqlite_readonly_uri
    db = sqlite3.connect(sqlite_readonly_uri(db_path, immutable=False), uri=True)
    db.row_factory = sqlite3.Row
    try:
        row = db.execute(
            "SELECT chat_id, binding_id, scope_type, scope_id, status "
            "FROM organization_chat_bindings WHERE chat_id=? AND status='ACTIVE'",
            (CHAT_ID,)).fetchone()
        if row is None:
            raise LiveIngestError("NO_ACTIVE_PILOT_BINDING")
        # INGEST admission is a CHAT-level fact: who is currently in this chat,
        # as captured from the platform. It is deliberately not the department
        # membership list (那是 READ/检索授权) 也不是全 registry 身份表.
        from xcsoa_runtime.channels.feishu.feishu_live_ingest import ROSTER_PATH
        roster = json.loads(ROSTER_PATH.read_text())
        # A roster for another app/tenant/chat proves nothing about this source.
        if (roster.get("app_id") != APP_ID or roster.get("tenant_id") != TENANT_ID
                or roster.get("chat_id") != CHAT_ID
                or roster.get("capture_source") != "FEISHU_SDK_CHAT_MEMBERS"):
            raise LiveIngestError("ROSTER_SOURCE_MISMATCH")
        captured = int(roster.get("captured_at_ms") or 0)
        age_ms = _now_ms() - captured
        if captured <= 0 or age_ms > ROSTER_TTL_MS:
            raise LiveIngestError(
                f"ROSTER_STALE:{age_ms}ms>ttl={ROSTER_TTL_MS}ms — re-capture via Feishu chat members API")
        senders = tuple(roster["members"])
    finally:
        db.close()
    return PilotIdentity(chat_id=row["chat_id"], binding_id=row["binding_id"],
                         tenant_id=TENANT_ID, app_id=APP_ID, source_ref=SOURCE_REF,
                         group_id=EXPECTED_GROUP_ID, approved_senders=senders,
                         department_id=row["scope_id"],
                         roster_captured_at_ms=captured,
                         roster_expires_at_ms=captured + ROSTER_TTL_MS,
                         roster_capture_source=roster["capture_source"])


def build_plan(identity: PilotIdentity, *, studio_root: Path | None = None):
    from xcsoa_runtime.evidence.l1.schema_bootstrap import SchemaPlan
    from xcsoa_runtime.workspace_prototype.l1_chat_shards import ShardNamespace

    namespace = ShardNamespace(identity.provider, identity.binding_id,
                               identity.tenant_id, identity.app_id)
    plan = SchemaPlan(studio_root or STUDIO_ROOT, namespace, identity.chat_id,
                      identity.source_ref,
                      f"m03-chat-binding:{identity.binding_id}",
                      "BOUND_BY_ORIGINAL_OWNER")
    if plan.group_id != identity.group_id:
        raise LiveIngestError(
            f"SOURCE_GROUP_IDENTITY_MISMATCH:{plan.group_id}!={identity.group_id}")
    return plan


def admission_for(identity: PilotIdentity):
    """Admission window bound to the real platform capture time, never forever."""
    from xcsoa_runtime.channels.feishu.feishu_runtime_adapter import CaptureAdmission
    return CaptureAdmission(identity.chat_id, identity.approved_senders,
                            f"CB3_ROSTER_CAPTURE:{identity.roster_captured_at_ms}",
                            identity.roster_expires_at_ms)


# -- W19-AUTH-04: consume an Owner-approved roster document -------------------
#
# The pilot path above reads a bare JSON roster file. That is exactly the G04
# defect: any JSON with the right app/tenant/chat and a fresh ``captured_at_ms``
# buys a 24h admission, with no signature, no anchor and no proof that the last
# page was read. This seam replaces the *input* with an Owner-verified document,
# the M03 platform attestation and the M03 roster authority, and keeps the
# output a bounded capture admission only:
#
#   * the reader/key are injected by the original Host Owner, never by an event
#     or a model, and a bare dict/JSON document is refused;
#   * the approved anchor, the approved document fingerprint and the coverage
#     receipt are checked against the verified document, not trusted because
#     the caller said so;
#   * ``RosterAuthority(require_platform=True)`` re-checks future/TTL/issuer, so
#     a synthetic or re-labelled document cannot become platform truth;
#   * the admission expiry is ``min(witness expiry, approved window)`` and is
#     re-derived from the document capture time, so re-reading the same file
#     never renews it;
#   * nothing here grants READ/REPLY: the roster only says who may be *ingested*
#     from this chat, and ``build_authority`` still holds an INGEST-only policy.
#
# D01 is PROPOSED_CANDIDATE_FROZEN_FOR_OWNER: there is no evidence of an
# original owner production reader, signing key, coverage receipt or accepted
# interface, so this is an isolated candidate. Wiring it into a live host stays
# HOLD until that acceptance exists.

APPROVED_ROSTER_SCHEMA = "XUANWU_FEISHU_ROSTER_ATTESTATION_V1"
ROSTER_COVERAGE_COMPLETE = "COMPLETE"
ROSTER_COVERAGE_INCOMPLETE = "INCOMPLETE"
ROSTER_COVERAGE_UNKNOWN = "UNKNOWN"
ROSTER_COVERAGE_STATES = frozenset({ROSTER_COVERAGE_COMPLETE,
                                    ROSTER_COVERAGE_INCOMPLETE,
                                    ROSTER_COVERAGE_UNKNOWN})
ROSTER_READER_METHODS = ("read_roster_bundle", "verify_roster_document")


class ApprovedRosterError(RuntimeError):
    """Refusal from the approved-roster seam; carries an explicit code only."""

    def __init__(self, code: str, *, detail: str = "") -> None:
        super().__init__(code + (":" + detail if detail else ""))
        self.code = code
        self.detail = detail


class RosterCoverageHold(ApprovedRosterError):
    """The source cannot prove a complete page set: no admission may be issued."""


@dataclass(frozen=True)
class ApprovedRosterSource:
    """The source the caller asks for. It is a request, never the proof."""

    binding_id: str
    chat_id: str
    app_id: str
    tenant_id: str
    anchor_ref: str
    approved_until_ms: int
    document_sha256: str = ""
    provider: str = "FEISHU"

    def __post_init__(self) -> None:
        for name in ("binding_id", "chat_id", "app_id", "tenant_id",
                     "anchor_ref", "provider"):
            value = getattr(self, name)
            if not _identifier(value):
                raise ApprovedRosterError("ROSTER_SOURCE_FIELD_INVALID", detail=name)
        if type(self.approved_until_ms) is not int or self.approved_until_ms <= 0:
            raise ApprovedRosterError("ROSTER_APPROVAL_WINDOW_REQUIRED")
        if self.document_sha256 and not _hex(self.document_sha256, 64):
            raise ApprovedRosterError("ROSTER_DOCUMENT_FINGERPRINT_INVALID")

    def namespace(self) -> tuple:
        return (self.provider, self.binding_id, self.tenant_id, self.app_id)


@dataclass(frozen=True)
class RosterSourceApproval:
    """Approval metadata held by the original Owner alongside the document."""

    anchor_ref: str
    document_sha256: str
    approved_until_ms: int
    coverage: str = ROSTER_COVERAGE_UNKNOWN
    coverage_receipt_ref: str = ""

    def __post_init__(self) -> None:
        if not _identifier(self.anchor_ref):
            raise ApprovedRosterError("ROSTER_ANCHOR_REQUIRED")
        if not _hex(self.document_sha256, 64):
            raise ApprovedRosterError("ROSTER_DOCUMENT_FINGERPRINT_INVALID")
        if type(self.approved_until_ms) is not int or self.approved_until_ms <= 0:
            raise ApprovedRosterError("ROSTER_APPROVAL_WINDOW_REQUIRED")
        if self.coverage not in ROSTER_COVERAGE_STATES:
            raise ApprovedRosterError("ROSTER_COVERAGE_STATE_INVALID")
        if type(self.coverage_receipt_ref) is not str:
            raise ApprovedRosterError("ROSTER_COVERAGE_RECEIPT_INVALID")


@dataclass(frozen=True)
class RosterSourceBundle:
    """What the trusted reader returns: the signed document plus its approval."""

    document: dict
    approval: RosterSourceApproval


@dataclass(frozen=True)
class VerifiedRosterSnapshot:
    """A verified document reduced to the identity facts an admission may use."""

    namespace: tuple
    chat_id: str
    anchor_ref: str
    document_sha256: str
    captured_at_ms: int
    expires_at_ms: int
    approved_until_ms: int
    coverage: str
    coverage_receipt_ref: str
    members: tuple
    witness_id: str
    authority_kind: str
    admission: Any


def _require_trusted_reader(trusted_reader) -> None:
    if trusted_reader is None:
        raise ApprovedRosterError("TRUSTED_ROSTER_READER_REQUIRED")
    for name in ROSTER_READER_METHODS:
        if not callable(getattr(trusted_reader, name, None)):
            raise ApprovedRosterError("TRUSTED_ROSTER_READER_REQUIRED", detail=name)


def read_approved_roster(config: ApprovedRosterSource, *, trusted_reader,
                         clock_ms) -> VerifiedRosterSnapshot:
    """Consume one Owner-approved roster document into a bounded admission.

    ``trusted_reader`` is the original Owner's custody object: it reads the
    signed document and verifies it with a key this seam never sees. A plain
    dict, a JSON string or an unsigned document is refused here. Coverage must
    be explicitly COMPLETE with a receipt; anything else is a HOLD rather than a
    quietly assumed complete roster.
    """
    if type(config) is not ApprovedRosterSource:
        raise ApprovedRosterError("APPROVED_ROSTER_SOURCE_REQUIRED")
    _require_trusted_reader(trusted_reader)
    if not callable(clock_ms):
        raise ApprovedRosterError("TRUSTED_CLOCK_REQUIRED")
    clock_now = clock_ms()
    if type(clock_now) is not int or clock_now < 0:
        raise ApprovedRosterError("TRUSTED_CLOCK_INVALID")

    bundle = trusted_reader.read_roster_bundle(config=config)
    if type(bundle) is not RosterSourceBundle:
        raise ApprovedRosterError("ROSTER_SOURCE_BUNDLE_REQUIRED")
    if type(bundle.approval) is not RosterSourceApproval:
        raise ApprovedRosterError("ROSTER_APPROVAL_OBJECT_REQUIRED")
    try:
        document = trusted_reader.verify_roster_document(bundle.document)
    except ApprovedRosterError:
        raise
    except Exception as exc:                      # unsigned / tampered / schema
        raise ApprovedRosterError("ROSTER_DOCUMENT_NOT_VERIFIED") from exc
    if type(document) is not dict:
        raise ApprovedRosterError("ROSTER_DOCUMENT_OBJECT_REQUIRED")

    approval = bundle.approval
    if approval.anchor_ref != config.anchor_ref:
        raise ApprovedRosterError("ROSTER_ANCHOR_MISMATCH")
    if (document.get("app_id") != config.app_id
            or document.get("tenant_id") != config.tenant_id
            or document.get("chat_id") != config.chat_id):
        raise ApprovedRosterError("ROSTER_NAMESPACE_MISMATCH")

    from m03_registration.roster_capture import to_platform_attestation
    try:
        attestation = to_platform_attestation(document)
    except Exception as exc:                      # missing/mistyped evidence
        raise ApprovedRosterError("ROSTER_DOCUMENT_SCHEMA_INVALID") from exc

    if attestation.snapshot_sha256 != approval.document_sha256:
        raise ApprovedRosterError("ROSTER_DOCUMENT_FINGERPRINT_MISMATCH")
    if config.document_sha256 and attestation.snapshot_sha256 != config.document_sha256:
        raise ApprovedRosterError("ROSTER_DOCUMENT_FINGERPRINT_MISMATCH")
    if approval.coverage == ROSTER_COVERAGE_INCOMPLETE:
        raise RosterCoverageHold("ROSTER_COVERAGE_INCOMPLETE")
    if approval.coverage != ROSTER_COVERAGE_COMPLETE:
        raise RosterCoverageHold("ROSTER_COVERAGE_UNKNOWN")
    if not _identifier(approval.coverage_receipt_ref):
        raise RosterCoverageHold("ROSTER_COVERAGE_RECEIPT_REQUIRED")
    # The caller may ask for a shorter window than the Owner approved, never a
    # longer one: the effective bound is the intersection of both.
    approved_until_ms = min(config.approved_until_ms, approval.approved_until_ms)
    if clock_now >= approved_until_ms:
        raise ApprovedRosterError("ROSTER_APPROVAL_WINDOW_EXPIRED")

    # Identity/issuer/time stay the original M03 checks: require_platform means
    # only a captured platform attestation can produce a FEISHU_PLATFORM
    # witness, and issue/verify enforce future-dating, TTL and issuer identity.
    from m03_registration.contracts import RosterAuthority
    authority = RosterAuthority(
        expected_app_id=config.app_id, expected_tenant_id=config.tenant_id,
        issuer_label="CAPTURED_ROSTER_DOCUMENT", synthetic_only=False,
        roster_ttl_ms=ROSTER_TTL_MS, max_ttl_ms=ROSTER_TTL_MS,
        require_platform=True, platform_attestation=attestation)
    payload = {"app_id": config.app_id, "tenant_id": config.tenant_id,
               "chat_id": config.chat_id,
               "members": [{"open_id": value} for value in attestation.members]}
    witness = authority.issue(payload, now_ms=clock_now)
    check = authority.verify(witness, now_ms=clock_now, source_payload=payload)
    if not check.fresh:
        raise ApprovedRosterError("ROSTER_WITNESS_NOT_FRESH", detail=check.reason)

    from xcsoa_runtime.channels.feishu.feishu_runtime_adapter import CaptureAdmission
    expires_at_ms = min(witness.expires_at_ms, approved_until_ms)
    if expires_at_ms <= clock_now:
        raise ApprovedRosterError("ROSTER_ADMISSION_WINDOW_EMPTY")
    members = tuple(sorted(witness.witnessed_open_ids))
    admission = CaptureAdmission(
        config.chat_id, members,
        f"ROSTER_WITNESS:{witness.witness_id}:{attestation.snapshot_sha256}",
        expires_at_ms)
    admission.validate(clock_now)
    return VerifiedRosterSnapshot(
        namespace=config.namespace(), chat_id=config.chat_id,
        anchor_ref=approval.anchor_ref, document_sha256=attestation.snapshot_sha256,
        captured_at_ms=witness.captured_at_ms, expires_at_ms=expires_at_ms,
        approved_until_ms=approved_until_ms, coverage=approval.coverage,
        coverage_receipt_ref=approval.coverage_receipt_ref, members=members,
        witness_id=witness.witness_id, authority_kind=witness.authority_kind,
        admission=admission)



def ingest_authorizer(owner, identity: PilotIdentity):
    """Formal M03 INGEST decision; no local boolean stands in for it."""
    from xcsoa_runtime.auth import Verdict

    def authorize_ingest(ctx, ref):
        if ref != identity.source_ref:
            return False
        decision = owner.authorize(ctx, "INGEST", identity.chat_id)
        return decision.decision is Verdict.ALLOW

    return authorize_ingest


def build_authority(identity: PilotIdentity, *, policy_profile: str = "w11-capture",
                    owner_database=None, owner_governance_ref=None):
    """Original M03 owner over the real registry; capture policy is INGEST/READ.

    ``owner_database`` is the original Owner's already-opened registry
    connection for one approved source (W19-HOST-02). When it is supplied it is
    *borrowed*: this function never opens, migrates or closes it, and the
    returned parts record that the close responsibility stays with the Owner.
    When it is omitted the W11 pilot behaviour is unchanged, byte for byte.
    """
    from studio_archive import MessageArchive
    from studio_organization import StudioOrganizationStore
    from xcsoa_runtime.auth import (
        FeishuCaptureBinding, FeishuIngestAuthority, InboundPolicy)
    from xcsoa_runtime.channels.feishu.feishu_runtime_adapter import (
        FeishuCaptureAdapter, GovernanceFileFence)
    from xcsoa_runtime.channels.feishu.sdk_preflight import probe

    borrowed = owner_database is not None
    db = owner_database if borrowed else sqlite3.connect(
        str(ORG_DB), check_same_thread=False)
    # The original M03 registry code applies this same convention to every
    # connection it uses (m03_registration.canonical_registry); it is idempotent
    # and writes no row, so borrowing it stays a read-only borrowing.
    db.row_factory = sqlite3.Row
    archive = MessageArchive(db)
    organization = StudioOrganizationStore(db)
    # Group capture is INGEST-only: it must never imply READ/REPLY/DOWNLOAD.
    policy = InboundPolicy(policy_profile, 1, frozenset({"INGEST"}))
    binding = FeishuCaptureBinding(identity.binding_id, identity.provider,
                                   identity.tenant_id,
                                   identity.app_id, "APP", "ACTIVE",
                                   policy.profile_id, 1)
    admission = admission_for(identity)
    # The encryption key is only used by the webhook signature path; the WS path
    # never reads it. A fixed non-secret placeholder keeps the adapter usable.
    adapter = FeishuCaptureAdapter(binding, _Clock(), admission=admission,
                                   encryption_key=b"w11-pilot-transport-placeholder",
                                   verification_token=None, extended_content=True)
    authority = FeishuIngestAuthority(
        archive, organization, _Clock(), binding, policy, adapter=adapter,
        governance_fence=GovernanceFileFence(
            str(owner_governance_ref) if owner_governance_ref is not None
            else str(ORG_DB)))
    return {"db": db, "archive": archive, "organization": organization,
            "policy": policy, "binding": binding, "admission": admission,
            "adapter": adapter, "authority": authority, "sdk": probe(digest=False),
            "database_borrowed": borrowed}


class _Clock:
    def now(self) -> int:
        import time
        return int(time.time())

    def now_ms(self) -> int:
        import time
        return int(time.time() * 1000)


def _owner_epoch(parts: dict) -> int:
    """The Owner's current epoch, read against the Owner's own witness.

    The witness is the original ``GovernanceFileFence`` the authority already
    holds; when the parts carry an authority we use exactly that one, so the
    metadata read and the permission decision cannot disagree about which
    database is current.
    """
    fence = getattr(parts.get("authority"), "governance_fence", None)
    return policy_epoch_for(parts["db"], fence=fence)


def build_storage(identity: PilotIdentity, parts: dict, ctx, *, studio_root=None,
                  approved=None):
    """Open the original Raw writer on one exact, already-initialised source.

    ``approved`` is an :class:`ApprovedRawSource` from
    ``approved_raw_source_for``. Supplying it does not create anything: every
    check below runs before the first storage object exists, and the writer is
    still ``create=False`` / ``REOPEN``, so a missing or different group is a
    refusal rather than an empty database.
    """
    from FLASH_C_MESSAGE_RESOURCE_ADAPTER_SOURCE.authorization_gate import SourceAuthorizationGate
    from FLASH_C_MESSAGE_RESOURCE_ADAPTER_SOURCE.raw_physical_landing import RawPhysicalSession
    from integration.business_b.core import FenceAwareSourceAuthorizer
    from integration.business_b.five_type_storage import FiveTypeStorage
    from m03_registration.registry_resolver import M03RegistryResolver, RegistryNamespace

    plan = build_plan(identity, studio_root=studio_root)
    # W19-HOST-02: identity was already checked by build_plan (the recomputed
    # group digest must equal the approved one). The remaining facts are the
    # ones a caller could otherwise swap silently.
    if approved is not None:
        if plan.group_id != approved.group_id:
            raise LiveIngestError("APPROVED_SOURCE_GROUP_MISMATCH")
        if str(plan.studio_root) != approved.studio_root:
            raise LiveIngestError("UNAPPROVED_STUDIO_ROOT")
        if [plan.chat_id, plan.source_ref] != [approved.chat_id, approved.source_ref]:
            raise LiveIngestError("APPROVED_SOURCE_BINDING_MISMATCH")
        # W19-HOST-04: the epoch that decides this writer's permission is read
        # through the bounded typed reader, against the same physical witness the
        # Owner's authority uses. An unreadable epoch refuses here instead of
        # comparing against a downgraded 1.
        if str(_owner_epoch(parts)) != str(approved.policy_epoch):
            raise LiveIngestError("POLICY_EPOCH_MISMATCH")
    if approved is None:
        registry = RegistryNamespace("FEISHU", "Feishu", "open_id",
                                     "W11_CB4_PILOT", 1)
    else:
        registry = RegistryNamespace(identity.provider, "Feishu", "open_id",
                                     approved.registry_label, 1)
    owner = parts["authority"]
    resolver = M03RegistryResolver(owner, namespace=registry)
    session = RawPhysicalSession(
        plan.group_root, plan.namespace, identity.chat_id, authority=owner,
        policy_epoch=str(_owner_epoch(parts)), clock=_Clock(),
        authorize=FenceAwareSourceAuthorizer(owner, ctx, identity.source_ref),
        authorize_ingest=ingest_authorizer(owner, identity),
        require_trusted_authority=True,
        session_mode="REOPEN", layout_mode="SOURCE_GROUP_V1")
    storage = FiveTypeStorage(
        plan.sqlite_root, session=session, gate=SourceAuthorizationGate(owner),
        create=False, media_routes=True, require_read_release_fence=True,
        automatic_intake=True, registry_resolver=resolver,
        # Formal Raw was initialised as Schema v3 (layout.format == 3, media_routes
        # true). v3 == resource_set_proofs=True; passing False asks for v2 and the
        # layout marker check rejects it.
        resource_set_proofs=True)
    return {"plan": plan, "session": session, "storage": storage, "resolver": resolver}


def run(seconds: int = 45, connect_seconds: float = 30.0) -> dict:
    from xcsoa_runtime.channels.feishu import feishu_live_transport as lt
    from xcsoa_runtime.channels.feishu import feishu_ws_transport as wst

    identity = read_pilot_identity()
    plan = build_plan(identity)
    parts = build_authority(identity)
    holder: dict = {}
    adapter = parts["adapter"]

    receipt = {"identity": {"chat_id": identity.chat_id, "binding_id": identity.binding_id,
                            "group_id": plan.group_id,
                            "approved_senders": len(identity.approved_senders)},
               "sdk_status": parts["sdk"].status, "stages": [],
               "frames": 0, "committed": 0, "held": 0, "rejected": 0,
               "messages": []}

    def stage(name: str, detail: Any = "") -> None:
        receipt["stages"].append({"stage": name, "detail": detail})

    stage("IDENTITY", {"group_id": plan.group_id, "match": plan.group_id == EXPECTED_GROUP_ID})
    stage("STORAGE_DEFERRED", {"root": str(plan.group_root),
                               "why": "session opens on the first authenticated context"})

    creds = lt.load_credentials(str(Path.home()/"Developer/feishu-local-ai/.env"))
    handler = None
    client = None
    try:
        from lark_channel.ws.client import Client
        client = Client(creds.app_id, creds.secret_for_sdk(), auto_reconnect=False,
                        handshake_timeout=10.0,
                        event_handler=_make_handler(parts, holder, identity, receipt, stage))
        stage("CREDENTIALS", {"app_id_fingerprint": creds.app_id_fingerprint})
        ws_host = wst.FeishuWebSocketHost.__new__(wst.FeishuWebSocketHost)
        # Attestation needs the live client; build it directly (same rules).
        ws_host.attestation = wst.issue_websocket_attestation(
            client, connection_id="w11-cb3-pilot", established_at_ms=_now_ms(),
            require_installed_site=True, clock=_now_ms)
        parts["attestation"] = ws_host.attestation
        stage("ATTESTATION", ws_host.attestation.to_dict())
        import threading, time
        errors = []
        def _run_start():
            try:
                client.start()
            except BaseException as exc:           # noqa: BLE001
                errors.append(type(exc).__name__)
        thread = threading.Thread(target=_run_start, name="w11-ingest", daemon=True)
        thread.start()
        deadline = time.monotonic() + connect_seconds
        while time.monotonic() < deadline:
            if getattr(client, "_conn", None) is not None:
                break
            if errors:
                break
            time.sleep(0.05)
        if getattr(client, "_conn", None) is None:
            stage("CONNECT_FAILED", errors[0] if errors else "connect_timeout")
            receipt["error"] = errors[0] if errors else "connect_timeout"
        else:
            stage("CONNECTED", {"conn_id": getattr(client, "_conn_id", None)})
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                time.sleep(0.1)
            stage("WINDOW_CLOSED", {"frames": receipt["frames"]})
            committed_ids = [m["message_id"] for m in receipt["messages"]
                             if m.get("state") == "APPLIED" and m.get("message_id")]
            if committed_ids:
                # Disconnect first: the read-back must not ride a live session.
                try:
                    if client is not None:
                        import asyncio
                        loop = getattr(client, "_loop", None)
                        if loop is not None and not loop.is_closed():
                            asyncio.run_coroutine_threadsafe(
                                client._disconnect(), loop).result(timeout=5)
                except Exception:
                    pass
                receipt["read_back"] = read_back_commits(identity, committed_ids)
                stage("READ_BACK", {"messages": len(receipt["read_back"])})
    except Exception as exc:                       # noqa: BLE001
        stage("FAILED", f"{type(exc).__name__}")
        receipt["error"] = type(exc).__name__
    finally:
        try:
            if client is not None:
                import asyncio
                loop = getattr(client, "_loop", None)
                if loop is not None and not loop.is_closed():
                    asyncio.run_coroutine_threadsafe(client._disconnect(), loop).result(timeout=5)
        except Exception:
            pass
        parts["db"].close()
    return receipt


def record_stage(receipt: dict, stages: list, name: str, detail: Any = "") -> None:
    """One ordered, greppable ledger entry per pipeline stage."""
    entry = {"stage": name, "detail": detail, "at_ms": _now_ms()}
    stages.append(entry)
    receipt.setdefault("stages", []).append(entry)


def record_exception(receipt: dict, stages: list, stage: str, exc: BaseException) -> None:
    """Class + bounded traceback tail. Never the payload, never a token."""
    frames = traceback.format_exception(type(exc), exc, exc.__traceback__)
    tail = [line.strip()[:160] for line in frames[-3:]]
    entry = {"stage": stage, "error_class": type(exc).__name__,
             "traceback_tail": tail, "at_ms": _now_ms()}
    receipt.setdefault("errors", []).append(entry)
    record_stage(receipt, stages, stage, type(exc).__name__)


def _now_ms() -> int:
    import time
    return int(time.time() * 1000)


def read_back_commits(identity: PilotIdentity, message_ids: list) -> list:
    """Re-open the same SourceGroup read-only and read the committed rows back.

    Proves durability across a host restart without any authorization claim:
    this is a metadata read of the original journal, not a READ grant.
    """
    if not message_ids:
        return []
    plan = build_plan(identity)
    journal = plan.sqlite_root / "recovery.sqlite"
    if not journal.is_file():
        return []
    from xcsoa_runtime.platform.platform_paths import sqlite_readonly_uri
    db = sqlite3.connect(sqlite_readonly_uri(journal, immutable=False), uri=True)
    try:
        marks = ",".join("?" for _ in message_ids)
        rows = db.execute(
            "SELECT o.operation_id, o.message_id, o.revision, o.state, "
            "  (SELECT c.sequence FROM changes c WHERE "
            "     json_extract(c.event_json,'$.receipt_ref')='s4:'||o.operation_id) "
            "FROM operations o WHERE o.message_id IN (" + marks + ") "
            "ORDER BY o.message_id, o.revision", tuple(message_ids)).fetchall()
    finally:
        db.close()
    return [{"operation_id": r[0], "message_id": r[1], "revision": r[2],
             "state": r[3], "change_sequence": r[4]} for r in rows]


def _read_back_change(storage, operation_id, message_id) -> dict:
    """Durable change row for one committed operation, for the receipt ledger.

    The sealed L1 anchor is a 60s-lived flow token, so the durable identity is
    the persisted ``receipt_ref`` (``s4:<operation_id>``) plus its fingerprint.
    No body, token or path is returned.
    """
    import hashlib
    if storage is None or not operation_id:
        return {}

    def read():
        from xcsoa_runtime.platform.platform_paths import sqlite_readonly_uri
        db = sqlite3.connect(sqlite_readonly_uri(storage.journal, immutable=False), uri=True)
        try:
            return db.execute(
                "SELECT sequence, event_json FROM changes "
                "WHERE json_extract(event_json,'$.receipt_ref')=? "
                "   OR json_extract(event_json,'$.message_ref')=? "
                "ORDER BY sequence DESC LIMIT 1",
                ("s4:" + operation_id, message_id or "")).fetchone()
        finally:
            db.close()

    # W19-HOST-04: a failed read is not "no change row". The ledger must be able
    # to say "this row could not be read" instead of reporting a durable commit
    # as if it had no sequence at all.
    row = m03_metadata_read("M03_CHANGE_ROW_READ", read)
    if row is None:
        return {}
    event = json.loads(row[1])
    return {"change_sequence": row[0],
            "receipt_ref": event.get("receipt_ref"),
            "revision": event.get("revision"),
            "receipt_fingerprint": hashlib.sha256(
                str(event.get("receipt_ref")).encode()).hexdigest()[:16]}


# The long-connection path never reads a webhook encryption key: the SDK
# authenticated the socket once. This placeholder exists only because the
# original coordinator's constructor has that parameter; it is deliberately not
# the real key and is never used as a secret on this transport.
WS_TRANSPORT_ONLY_PLACEHOLDER_KEY = b"w19-host-04-transport-only-placeholder"


def _resolve_coordinator(parts, holder, identity, receipt, stages, envelope):
    """The one original M4 coordinator this SDK callback is allowed to use.

    A Host that has published a processing scope injects ``parts["coordinator"]``
    (and usually ``parts["storage"]`` and ``parts["bridge"]``); this function
    then hands that exact object back and constructs nothing.

    A pilot without a Host composes the *same* original coordinator class over
    its own storage and without a committed-intake observer, which is the
    capture-only case: the Raw commit and the derived feed still happen, but no
    READ consumer exists, so no Work can be created. Building that coordinator
    needs one storage, and opening that storage needs one authenticated context,
    so the issuer is consulted exactly once — for the bootstrap only.
    """
    from integration.business_b.automatic_inbound_host import AutomaticRawConfig
    from xcsoa_runtime.channels.feishu.feishu_m4_ingress import (
        M4FeishuIngressCoordinator)
    from xcsoa_runtime.channels.feishu.feishu_reply_gate import ReplyGatePolicy

    coordinator = parts.get("coordinator") or holder.get("coordinator")
    if coordinator is not None:
        holder["storage"] = getattr(coordinator, "storage", None)
        return coordinator

    storage = parts.get("storage") or holder.get("storage")
    if storage is None:
        if envelope is None:
            raise LiveIngestError("M4_STORAGE_BOOTSTRAP_CONTEXT_REQUIRED")
        ctx = parts["authority"].begin(envelope, parts["adapter"])
        record_stage(receipt, stages, "AUTH_BEGIN",
                     {"ingest_only": getattr(ctx, "ingest_only", None),
                      "why": "STORAGE_BOOTSTRAP_ONCE"})
        holder.update(build_storage(identity, parts, ctx))
        record_stage(receipt, stages, "STORAGE_OPEN", str(holder["plan"].group_root))
        storage = holder["storage"]
    if not callable(getattr(storage, "ingest_authenticated", None)):
        raise LiveIngestError("ORIGINAL_L1_STORAGE_REQUIRED")

    bot_open_id = parts.get("bot_open_id") or os.environ.get("XUANWU_BOT_OPEN_ID", "")
    if not bot_open_id:
        # The reply gate needs the bot identity. Without it no gate can be
        # evaluated, so the frame is held instead of being captured under an
        # invented bot.
        raise LiveIngestError("BOT_OPEN_ID_REQUIRED")
    coordinator = M4FeishuIngressCoordinator(
        config=AutomaticRawConfig(enabled=True, local_test_only=True),
        capture_adapter=parts["adapter"], authority=parts["authority"],
        storage=storage,
        reply_policy=ReplyGatePolicy(bot_open_id=bot_open_id,
                                     reply_private=False, reply_mentions=True),
        encryption_key=WS_TRANSPORT_ONLY_PLACEHOLDER_KEY,
        committed_intake_observer=parts.get("bridge"))
    record_stage(receipt, stages, "M4_COORDINATOR",
                 {"observer": ("BOUND_BRIDGE" if parts.get("bridge") is not None
                               else "CAPTURE_ONLY_NO_READ_CONSUMER"),
                  "storage": "HOST_SUPPLIED" if parts.get("storage") is not None
                             else "PILOT_BOOTSTRAP"})
    holder["coordinator"] = coordinator
    holder["storage"] = storage
    return coordinator


def _coordinator_outcome(coordinator):
    """The original ledger's own last outcome; never a guess from the exception."""
    ledger = getattr(coordinator, "ledger", None)
    if not ledger:
        return ""
    outcome = getattr(ledger[-1], "outcome_status", None)
    return outcome if type(outcome) is str else ""


def _make_handler(parts, holder, identity, receipt, stage, mode: str = "LIVE"):
    """SDK dispatcher: the first product code any real frame touches.

    Stages are recorded separately so a failure is attributable to
    SDK_HANDLER / CLASSIFY / AUTH_BEGIN / INGEST_AUTH / RAW_WRITE.
    """
    stages = receipt.setdefault("stage_log", [])
    receipt.setdefault("mode", mode)

    class _H:
        def _do_without_validation(self, payload):
            receipt["frames"] += 1
            record_stage(receipt, stages, "SDK_HANDLER", len(payload) if payload else 0)
            try:
                meta = json.loads(payload.decode("utf-8"))["event"]["message"]
                kind = classify_message(
                    chat_type=meta.get("chat_type", "group"),
                    message_type=meta.get("message_type", ""),
                    thread_id=meta.get("thread_id"), root_id=meta.get("root_id"),
                    parent_id=meta.get("parent_id"),
                    mentioned=mentioned_from_payload(
                        payload, os.environ.get("XUANWU_BOT_OPEN_ID", "")))
            except Exception as exc:               # noqa: BLE001
                receipt["rejected"] += 1
                record_exception(receipt, stages, "CLASSIFY", exc)
                return None
            record_stage(receipt, stages, "CLASSIFY", kind["kind"])
            if not kind["ingest"]:
                receipt["skipped"] = receipt.get("skipped", 0) + 1
                record_stage(receipt, stages, "SKIPPED", kind["reason"])
                return None
            # A private chat is its own Raw source. It must never be written into
            # the department group's SourceGroup, so it HOLDs here until its own
            # (chat_id, source_ref) landing exists.
            if kind["kind"] == P2P:
                target = source_target_for(chat_type="p2p",
                                           chat_id=meta.get("chat_id") or "")
                if target["group_id"] == EXPECTED_GROUP_ID:
                    raise LiveIngestError("P2P_REUSES_GROUP_SOURCE_GROUP")
                receipt["held"] += 1
                record_stage(receipt, stages, "ROUTE_HOLD",
                             {"reason": "P2P_SOURCE_GROUP_NOT_PROVISIONED",
                              "p2p_group_id": target["group_id"][:16]})
                return None
            try:
                if parts.get("admission") is not None:
                    parts["admission"].validate(_now_ms())
                    record_stage(receipt, stages, "ADMISSION", "CURRENT")
            except Exception as exc:               # noqa: BLE001
                receipt["rejected"] += 1
                record_exception(receipt, stages, "ADMISSION", exc)
                return None
            # Authenticity is the transport attestation. It is checked here for
            # attributable pilot staging and again inside the coordinator, which
            # is the authoritative check.
            try:
                envelope = parts["adapter"].accept_transport(payload, parts["attestation"])
            except Exception as exc:               # noqa: BLE001
                receipt["rejected"] += 1
                record_exception(receipt, stages, "SOURCE_VERIFY", exc)
                return None
            record_stage(receipt, stages, "SOURCE_VERIFY", "OK")
            # W19-HOST-04: the SDK callback no longer writes Raw itself. From
            # here on the original M4 coordinator owns admission, the reply gate
            # and the committed-intake observer, and only its own receipt is
            # allowed to say what happened to this frame.
            try:
                coordinator = _resolve_coordinator(parts, holder, identity,
                                                   receipt, stages, envelope)
            except Exception as exc:               # noqa: BLE001
                receipt["held"] += 1
                record_exception(receipt, stages, "M4_COORDINATOR", exc)
                return None
            try:
                result = coordinator.receive_transport(
                    payload, attestation=parts["attestation"],
                    resource_bytes=parts.get("resource_bytes"),
                    fault_hook=parts.get("fault_hook"))
            except Exception as exc:               # noqa: BLE001
                # The Raw commit may already be durable. A later failure is a
                # HOLD on this frame; it is never a reason to write again, to
                # replay, or to report the frame as committed.
                if _coordinator_outcome(coordinator).startswith("REJECTED"):
                    receipt["rejected"] += 1
                else:
                    receipt["held"] += 1
                record_exception(receipt, stages, "M4_TRANSPORT", exc)
                return None
            intake = dict(result.get("intake") or {})
            runtime_receipt = dict(result.get("runtime_receipt") or {})
            ledger_entry = result.get("ledger_entry")
            state = intake.get("state")
            record_stage(receipt, stages, "M4_TRANSPORT", {
                "path": getattr(ledger_entry, "path", None),
                "state": state,
                "work_admission": result.get("work_admission"),
                "runtime_status": runtime_receipt.get("status"),
            })
            if state == "APPLIED":
                receipt["committed"] += 1
                record_stage(receipt, stages, "RAW_WRITE", "APPLIED")
            else:
                receipt["held"] += 1
                record_stage(receipt, stages, "RAW_WRITE", state)
            change = _read_back_change(holder.get("storage"),
                                       intake.get("operation_id"),
                                       getattr(envelope.message, "message_id", None))
            if change:
                record_stage(receipt, stages, "CHANGE_SEQUENCE", change.get("change_sequence"))
            receipt["messages"].append({
                "mode": mode,
                "classification": kind["kind"],
                "wake_candidate": kind["expensive_wake"],
                "event_id": getattr(envelope, "event_id", None),
                "message_id": getattr(envelope.message, "message_id", None),
                "chat_id": getattr(envelope.message, "chat_id", None),
                "message_revision": getattr(envelope.message,
                                            "platform_update_time_ms", None),
                "state": state,
                "observation_ref": intake.get("observation_ref"),
                "operation_id": intake.get("operation_id"),
                "change_sequence": (change or {}).get("change_sequence"),
                "receipt_ref": (change or {}).get("receipt_ref"),
                "receipt_fingerprint": (change or {}).get("receipt_fingerprint"),
                "thread_id": getattr(envelope.message, "thread_id", None),
                "root_id": getattr(envelope.message, "root_id", None),
                "parent_id": getattr(envelope.message, "parent_id", None),
                # The M4 receipt is the only source of truth about Work; a frame
                # never reports a Work it did not actually receive.
                "raw_path": getattr(ledger_entry, "path", None),
                "work_admission": result.get("work_admission"),
                "runtime_status": runtime_receipt.get("status"),
                "work_id": runtime_receipt.get("work_id"),
                "transport": result.get("transport"),
            })
            return None

        def do(self, request):
            raise LiveIngestError("WS_HOST_REJECTS_HTTP_ENTRY")

    return _H()


# ---------------------------------------------------------------------------
# HostPlan: read-only validation of an already-approved configuration
# ---------------------------------------------------------------------------
MANIFEST_SCHEMA = "XUANWU_HOST_MANIFEST_V1"
PLAN_SCHEMA = "XUANWU_HOST_PLAN_V1"
MANIFEST_MAX_BYTES = 64 * 1024

SCOPE_KINDS = frozenset({"DEPARTMENT", "STUDIO", "PRIVATE"})
SOURCE_PIN_KINDS = frozenset({"RESTORED_W18_SOURCE"})

# Explicit whitelists. Anything else is reported, never silently accepted.
MANIFEST_FIELDS = frozenset({
    "schema", "source_pin", "source_group", "approved", "owner_ports",
    "retrieval_descriptor_ref", "provider_role_refs", "sdk_ref",
    "interpreter_ref", "lease_ref", "gate_refs",
})
SOURCE_PIN_FIELDS = frozenset({"commit", "tree", "kind"})
SOURCE_GROUP_FIELDS = frozenset({
    "studio_root", "provider", "binding_id", "tenant_id", "app_id",
    "chat_id", "source_ref", "scope_kind", "expected_group_id",
    "private_owner_ref",
})
APPROVED_FIELDS = frozenset({"source_group_id", "source_pin"})
OWNER_PORT_FIELDS = frozenset({"registry_ref", "binding_ref", "approval_anchor_ref"})

# A manifest is configuration, never a secret store. Presence of any of these
# names is rejected before the value is even looked at.
SECRET_KEY_MARKERS = ("secret", "token", "password", "passwd", "private_key",
                      "key_file", "access_key", "credential")


def _identifier(value, limit: int = 512) -> bool:
    return (type(value) is str and 0 < len(value) <= limit
            and not any(c.isspace() or ord(c) < 0x21 for c in value))


def _hex(value, length: int) -> bool:
    return (type(value) is str and len(value) == length
            and all(c in "0123456789abcdef" for c in value))


def _reject_unknown(mapping, allowed, prefix, add) -> None:
    if type(mapping) is not dict:
        add("INVALID_FIELD:" + (prefix or "<root>"))
        return
    for key in sorted(mapping, key=str):
        name = str(key).lower()
        if any(marker in name for marker in SECRET_KEY_MARKERS):
            continue          # reported once, as SECRET_FIELD_REJECTED
        if type(key) is not str:
            add("INVALID_FIELD:" + (prefix or "<root>"))
        elif key not in allowed:
            add("UNKNOWN_FIELD:" + (prefix + "." + key if prefix else key))


def _secret_key_path(value, prefix: str = "") -> Optional[str]:
    if type(value) is dict:
        for key, child in value.items():
            name = str(key).lower()
            path = prefix + "." + str(key) if prefix else str(key)
            if any(marker in name for marker in SECRET_KEY_MARKERS):
                return path
            found = _secret_key_path(child, path)
            if found is not None:
                return found
    elif type(value) is list:
        for index, child in enumerate(value):
            found = _secret_key_path(child, prefix + "[" + str(index) + "]")
            if found is not None:
                return found
    return None


def _string_list(value) -> bool:
    return (type(value) is list and bool(value)
            and all(_identifier(item) for item in value))


def _projection(manifest: dict) -> dict:
    """The non-sensitive subset the fingerprint is computed over."""
    group = manifest.get("source_group")
    group = group if type(group) is dict else {}
    pin = manifest.get("source_pin")
    pin = pin if type(pin) is dict else {}
    ports = manifest.get("owner_ports")
    ports = ports if type(ports) is dict else {}
    approved = manifest.get("approved")
    approved = approved if type(approved) is dict else {}
    approved_pin = approved.get("source_pin")
    approved_pin = approved_pin if type(approved_pin) is dict else {}
    return {
        "schema": MANIFEST_SCHEMA,
        "source_pin": {name: pin.get(name) for name in sorted(SOURCE_PIN_FIELDS)},
        "source_group": {name: group.get(name) for name in sorted(SOURCE_GROUP_FIELDS)},
        "approved": {
            "source_group_id": approved.get("source_group_id"),
            "source_pin": {name: approved_pin.get(name)
                           for name in sorted(SOURCE_PIN_FIELDS)},
        },
        "owner_ports": {name: ports.get(name) for name in sorted(OWNER_PORT_FIELDS)},
        "retrieval_descriptor_ref": manifest.get("retrieval_descriptor_ref"),
        "provider_role_refs": manifest.get("provider_role_refs"),
        "sdk_ref": manifest.get("sdk_ref"),
        "interpreter_ref": manifest.get("interpreter_ref"),
        "lease_ref": manifest.get("lease_ref"),
        "gate_refs": manifest.get("gate_refs"),
    }


def host_plan_from_manifest(manifest: dict) -> dict:
    """Validate an approved configuration and return a HostPlan.

    Pure by construction: no SQLite connection, no socket, no SDK client, no
    directory creation, no default path. ``READY_TO_ASSEMBLE`` only means the
    configuration is internally consistent and every declared reference is
    present — it is not a schema gate, a run qualification or an Installed
    approval, and the function mints no authority.
    """
    missing_refs: list = []
    mismatches: list = []

    def add(code: str) -> None:
        mismatches.append(code)

    if type(manifest) is not dict:
        raise LiveIngestError("MANIFEST_MUST_BE_AN_OBJECT")

    _reject_unknown(manifest, MANIFEST_FIELDS, "", add)
    secret_path = _secret_key_path(manifest)
    if secret_path is not None:
        # Report the field path only; never echo the value.
        add("SECRET_FIELD_REJECTED:" + secret_path)
    if manifest.get("schema") != MANIFEST_SCHEMA:
        add("MANIFEST_SCHEMA_UNSUPPORTED")

    pin = manifest.get("source_pin")
    if type(pin) is not dict:
        add("SOURCE_PIN_INVALID")
    else:
        _reject_unknown(pin, SOURCE_PIN_FIELDS, "source_pin", add)
        if not (_hex(pin.get("commit"), 40) and _hex(pin.get("tree"), 40)):
            add("SOURCE_PIN_INVALID")
        if pin.get("kind") not in SOURCE_PIN_KINDS:
            add("SOURCE_PIN_KIND_UNSUPPORTED")

    group = manifest.get("source_group")
    if type(group) is not dict:
        add("SOURCE_GROUP_REQUIRED")
        group = {}
    else:
        _reject_unknown(group, SOURCE_GROUP_FIELDS, "source_group", add)

    for name in ("provider", "binding_id", "tenant_id", "app_id", "chat_id",
                 "source_ref"):
        if not _identifier(group.get(name)):
            missing_refs.append("source_group." + name)
    scope_kind = group.get("scope_kind")
    if scope_kind not in SCOPE_KINDS:
        add("SCOPE_KIND_UNSUPPORTED")
    if not _hex(group.get("expected_group_id"), 64):
        missing_refs.append("source_group.expected_group_id")

    root = group.get("studio_root")
    if type(root) is not str or not root:
        missing_refs.append("source_group.studio_root")
    elif not Path(root).is_absolute() or ".." in Path(root).parts:
        add("APPROVED_ROOT_UNSAFE")

    if scope_kind == "PRIVATE":
        if not _identifier(group.get("private_owner_ref")):
            missing_refs.append("source_group.private_owner_ref")
    elif group.get("private_owner_ref") not in (None, ""):
        add("PRIVATE_OWNER_REF_WITHOUT_PRIVATE_SCOPE")

    approved = manifest.get("approved")
    if type(approved) is not dict:
        add("APPROVED_GROUP_REQUIRED")
        approved = {}
    else:
        _reject_unknown(approved, APPROVED_FIELDS, "approved", add)
    approved_id = approved.get("source_group_id")
    if not _hex(approved_id, 64):
        missing_refs.append("approved.source_group_id")

    approved_pin = approved.get("source_pin")
    if type(approved_pin) is not dict:
        add("APPROVED_SOURCE_PIN_REQUIRED")
        approved_pin = {}
    else:
        _reject_unknown(approved_pin, SOURCE_PIN_FIELDS, "approved.source_pin", add)
    for name in ("commit", "tree"):
        if not _hex(approved_pin.get(name), 40):
            missing_refs.append("approved.source_pin." + name)
    if (type(pin) is dict and _hex(pin.get("commit"), 40)
            and _hex(pin.get("tree"), 40)
            and _hex(approved_pin.get("commit"), 40)
            and _hex(approved_pin.get("tree"), 40)
            and (pin.get("commit") != approved_pin.get("commit")
                 or pin.get("tree") != approved_pin.get("tree"))):
        add("SOURCE_PIN_NOT_APPROVED")

    actual_group_id = None
    if all(_identifier(group.get(name)) for name in
           ("provider", "binding_id", "tenant_id", "app_id", "chat_id", "source_ref")):
        try:
            from xcsoa_runtime.evidence.l1.schema_bootstrap import source_group_id
            from xcsoa_runtime.workspace_prototype.l1_chat_shards import ShardNamespace

            namespace = ShardNamespace(group["provider"], group["binding_id"],
                                       group["tenant_id"], group["app_id"])
            actual_group_id = source_group_id(namespace, group["chat_id"],
                                              group["source_ref"])
        except Exception:                          # noqa: BLE001
            add("GROUP_DIGEST_UNAVAILABLE")
    if (actual_group_id is not None
            and _hex(group.get("expected_group_id"), 64)
            and actual_group_id != group["expected_group_id"]):
        add("GROUP_DIGEST_MISMATCH")
    if actual_group_id is not None and _hex(approved_id, 64):
        if scope_kind == "PRIVATE":
            if actual_group_id == approved_id:
                add("PRIVATE_REUSES_APPROVED_GROUP")
        elif actual_group_id != approved_id:
            add("GROUP_NOT_APPROVED")

    ports = manifest.get("owner_ports")
    if type(ports) is not dict:
        add("OWNER_PORTS_REQUIRED")
        ports = {}
    else:
        _reject_unknown(ports, OWNER_PORT_FIELDS, "owner_ports", add)
    for name in ("registry_ref", "binding_ref"):
        if not _identifier(ports.get(name)):
            missing_refs.append("owner_ports." + name)
    if ports.get("approval_anchor_ref") not in (None, "") \
            and not _identifier(ports.get("approval_anchor_ref")):
        add("INVALID_FIELD:owner_ports.approval_anchor_ref")

    for name in ("retrieval_descriptor_ref", "sdk_ref", "interpreter_ref", "lease_ref"):
        if not _identifier(manifest.get(name)):
            missing_refs.append(name)
    for name in ("provider_role_refs", "gate_refs"):
        if not _string_list(manifest.get(name)):
            missing_refs.append(name)

    projection = _projection(manifest)
    fingerprint = hashlib.sha256(
        json.dumps(projection, sort_keys=True, separators=(",", ":"),
                   ensure_ascii=False).encode("utf-8")).hexdigest()
    missing_refs = sorted(set(missing_refs))
    mismatches = sorted(set(mismatches))
    return {
        "schema": PLAN_SCHEMA,
        "status": "HOLD" if (missing_refs or mismatches) else "READY_TO_ASSEMBLE",
        "authority": "NONE",
        "fingerprint": fingerprint,
        "plan": {
            "group_id": actual_group_id or group.get("expected_group_id"),
            "studio_root": root,
            "chat_id": group.get("chat_id"),
            "source_ref": group.get("source_ref"),
            "scope_kind": scope_kind,
            "namespace": {name: group.get(name) for name in
                          ("provider", "binding_id", "tenant_id", "app_id")},
            "source_pin": {"commit": pin.get("commit"), "tree": pin.get("tree")}
            if type(pin) is dict else None,
        },
        "missing_refs": missing_refs,
        "mismatches": mismatches,
        "note": ("READY_TO_ASSEMBLE is not a schema gate, a run qualification or "
                 "an Installed switch; no admission token is issued."),
    }


def load_manifest(path) -> dict:
    """Read one bounded JSON object; never a directory, URL or secret file."""
    target = Path(path)
    if not target.is_file():
        raise LiveIngestError("MANIFEST_NOT_FOUND")
    if target.stat().st_size > MANIFEST_MAX_BYTES:
        raise LiveIngestError("MANIFEST_TOO_LARGE")
    try:
        value = json.loads(target.read_text())
    except Exception:                              # noqa: BLE001
        raise LiveIngestError("MANIFEST_NOT_JSON") from None
    if type(value) is not dict:
        raise LiveIngestError("MANIFEST_MUST_BE_AN_OBJECT")
    return value


def plan_only(manifest_path) -> dict:
    """Explicit read-only preflight entry. Never opens the SDK, DB or Raw."""
    return host_plan_from_manifest(load_manifest(manifest_path))


# ---------------------------------------------------------------------------
# W19-HOST-02: reopen ONE Owner-approved Raw source through the original writer
# ---------------------------------------------------------------------------
#
# HOST-01 answers "is this configuration internally consistent?". This seam
# answers a different question: "may this process attach a writer to that exact
# already-initialised source?" It adds no authority, no schema, no key and no
# second Raw. The approved source comes from the original Owner as data — never
# from a chat/group name, never from a model, never from the event payload — and
# the one thing this seam is allowed to do is REOPEN the original writer's
# existing five-type layout, or refuse.
APPROVED_SOURCES_SCHEMA = "XUANWU_APPROVED_RAW_SOURCES_V1"
ATTACH_SCHEMA = "W19_RAW_ATTACH_V1"

APPROVED_MANIFEST_FIELDS = frozenset({"schema", "opened_by", "approved_roots",
                                      "sources"})
APPROVED_SOURCE_FIELDS = frozenset({
    "scope_kind", "provider", "binding_id", "tenant_id", "app_id", "chat_id",
    "source_ref", "group_id", "key_ref", "writer_ref", "binding_reference",
    "binding_status", "policy_profile", "policy_epoch", "registry_label",
    "approved_senders", "roster_captured_at_ms", "roster_expires_at_ms",
    "roster_capture_source", "private_owner_ref", "approval_anchor_ref",
})


@dataclass(frozen=True)
class ApprovedRawSource:
    """One Owner-approved SourceGroup binding; a fact record, not a permission."""

    scope_kind: str
    provider: str
    binding_id: str
    tenant_id: str
    app_id: str
    chat_id: str
    source_ref: str
    group_id: str
    studio_root: str
    key_ref: str
    writer_ref: str
    binding_reference: str
    binding_status: str
    policy_profile: str
    policy_epoch: int
    registry_label: str
    approved_senders: tuple
    roster_captured_at_ms: int
    roster_expires_at_ms: int
    roster_capture_source: str
    private_owner_ref: str = ""
    approval_anchor_ref: str = ""
    opened_by: str = ""

    @property
    def namespace(self) -> tuple:
        return (self.provider, self.binding_id, self.tenant_id, self.app_id)

    def identity(self) -> PilotIdentity:
        """The original ``PilotIdentity``, rebuilt only from approved facts."""
        return PilotIdentity(
            chat_id=self.chat_id, binding_id=self.binding_id,
            tenant_id=self.tenant_id, app_id=self.app_id,
            source_ref=self.source_ref, group_id=self.group_id,
            approved_senders=tuple(self.approved_senders),
            department_id=self.private_owner_ref,
            roster_captured_at_ms=self.roster_captured_at_ms,
            roster_expires_at_ms=self.roster_expires_at_ms,
            roster_capture_source=self.roster_capture_source,
            provider=self.provider)

    def to_dict(self) -> dict:
        return {"schema": "W19_APPROVED_RAW_SOURCE_V1", **{
            name: getattr(self, name) for name in (
                "scope_kind", "provider", "binding_id", "tenant_id", "app_id",
                "chat_id", "source_ref", "group_id", "studio_root", "key_ref",
                "writer_ref", "binding_reference", "binding_status",
                "policy_profile", "policy_epoch", "registry_label",
                "roster_captured_at_ms", "roster_expires_at_ms",
                "roster_capture_source", "private_owner_ref",
                "approval_anchor_ref", "opened_by")},
            "approved_senders": list(self.approved_senders)}


# In-process writer claim. This is NOT a durable fact source and never replaces
# the on-disk schema/identity checks: it only stops this process from opening a
# second writer on one group root, which the original owners do not prevent.
_WRITER_CLAIMS: dict = {}
_WRITER_LOCK = threading.Lock()


def _claim_raw_writer(group_root: str, writer_ref: str) -> str:
    with _WRITER_LOCK:
        holder = _WRITER_CLAIMS.get(group_root)
        if holder is None:
            _WRITER_CLAIMS[group_root] = writer_ref
            return "CLAIMED"
        if holder == writer_ref:
            return "SAME_WRITER_ALREADY_HELD"
    raise LiveIngestError("DUAL_WRITER_HOLD:" + group_root)


def release_raw_writer_claim(group_root, writer_ref: str) -> bool:
    """Release only the claim this writer holds; never someone else's."""
    with _WRITER_LOCK:
        if _WRITER_CLAIMS.get(str(group_root)) == writer_ref:
            _WRITER_CLAIMS.pop(str(group_root), None)
            return True
    return False


def _approved_source_entry(entry, seen: set) -> None:
    if type(entry) is not dict:
        raise LiveIngestError("APPROVED_SOURCE_ENTRY_INVALID")
    for key in sorted(entry, key=str):
        if type(key) is not str or key not in APPROVED_SOURCE_FIELDS:
            raise LiveIngestError("APPROVED_SOURCE_FIELD_UNKNOWN:" + str(key))
    if entry.get("scope_kind") not in SCOPE_KINDS:
        raise LiveIngestError("APPROVED_SCOPE_KIND_UNSUPPORTED")
    for name in ("provider", "binding_id", "tenant_id", "app_id", "chat_id",
                 "source_ref", "writer_ref", "binding_reference",
                 "binding_status", "policy_profile", "registry_label"):
        if not _identifier(entry.get(name)):
            raise LiveIngestError("APPROVED_SOURCE_FIELD_MISSING:" + name)
    if not _hex(entry.get("group_id"), 64):
        raise LiveIngestError("APPROVED_GROUP_DIGEST_REQUIRED")
    if not _hex(entry.get("key_ref"), 64):
        raise LiveIngestError("SOURCE_KEY_REF_MISSING")
    if type(entry.get("policy_epoch")) is not int:
        raise LiveIngestError("APPROVED_POLICY_EPOCH_REQUIRED")
    if not _string_list(entry.get("approved_senders")):
        raise LiveIngestError("APPROVED_SENDERS_REQUIRED")
    captured = entry.get("roster_captured_at_ms")
    expires = entry.get("roster_expires_at_ms")
    if type(captured) is not int or type(expires) is not int or captured <= 0 \
            or expires <= captured:
        raise LiveIngestError("APPROVED_ROSTER_WINDOW_REQUIRED")
    if not _identifier(entry.get("roster_capture_source")):
        raise LiveIngestError("APPROVED_ROSTER_SOURCE_REQUIRED")
    if entry["scope_kind"] == "PRIVATE":
        if not _identifier(entry.get("private_owner_ref")):
            raise LiveIngestError("PRIVATE_SOURCE_NOT_APPROVED")
    elif entry.get("private_owner_ref") not in (None, ""):
        raise LiveIngestError("PRIVATE_OWNER_REF_WITHOUT_PRIVATE_SCOPE")
    if entry.get("approval_anchor_ref") not in (None, "") \
            and not _identifier(entry.get("approval_anchor_ref")):
        raise LiveIngestError("APPROVAL_ANCHOR_INVALID")
    identity = (entry["scope_kind"], entry["chat_id"], entry["source_ref"])
    if identity in seen:
        raise LiveIngestError("DUPLICATE_APPROVED_SOURCE:" + "|".join(identity))
    seen.add(identity)


def approved_raw_source_for(host_plan: dict, manifest: dict, *,
                            opened_key_ids=()):
    """Resolve the ONE approved source for a HostPlan; pure, opens nothing.

    ``opened_key_ids`` are the key identities the original Owner actually
    opened for this wave. A ``key_ref`` that is absent, or that names a key the
    Owner did not open, is a HOLD — the key itself is never read here.
    """
    if type(host_plan) is not dict or host_plan.get("schema") != PLAN_SCHEMA:
        raise LiveIngestError("HOST_PLAN_REQUIRED")
    if host_plan.get("status") != "READY_TO_ASSEMBLE":
        raise LiveIngestError("HOST_PLAN_NOT_READY")
    # HOST-01 mints no authority; a plan carrying any is not a plan.
    if host_plan.get("authority") != "NONE":
        raise LiveIngestError("HOST_PLAN_MINTED_AUTHORITY")
    plan = host_plan.get("plan")
    if type(plan) is not dict:
        raise LiveIngestError("HOST_PLAN_INCOMPLETE")
    scope_kind = plan.get("scope_kind")
    if scope_kind not in SCOPE_KINDS:
        raise LiveIngestError("SCOPE_KIND_UNSUPPORTED")

    if type(manifest) is not dict:
        raise LiveIngestError("APPROVED_SOURCES_REQUIRED")
    if manifest.get("schema") != APPROVED_SOURCES_SCHEMA:
        raise LiveIngestError("APPROVED_SOURCES_SCHEMA_UNSUPPORTED")
    for key in sorted(manifest, key=str):
        if type(key) is not str or key not in APPROVED_MANIFEST_FIELDS:
            raise LiveIngestError("APPROVED_MANIFEST_FIELD_UNKNOWN:" + str(key))
    if not _identifier(manifest.get("opened_by")):
        raise LiveIngestError("APPROVED_SOURCES_OPENER_REQUIRED")
    roots = manifest.get("approved_roots")
    # Filesystem roots are not provider identifiers. In particular, an exact
    # approved Mac path may contain spaces. Keep absolute-path/traversal
    # checks here and the original physical root/namespace checks at attach.
    if (type(roots) is not list or not roots
            or any(type(path) is not str or not path or len(path) > 4096
                   or any(ord(ch) < 32 or ord(ch) == 127 for ch in path)
                   or not Path(path).is_absolute() or ".." in Path(path).parts
                   for path in roots)):
        raise LiveIngestError("APPROVED_ROOTS_REQUIRED")
    sources = manifest.get("sources")
    if type(sources) is not list or not sources:
        raise LiveIngestError("APPROVED_SOURCES_REQUIRED")
    seen: set = set()
    for entry in sources:
        _approved_source_entry(entry, seen)

    studio_root = plan.get("studio_root")
    if type(studio_root) is not str or not studio_root:
        raise LiveIngestError("APPROVED_STUDIO_ROOT_REQUIRED")
    if str(Path(studio_root)) not in {str(Path(root)) for root in roots}:
        raise LiveIngestError("UNAPPROVED_STUDIO_ROOT")

    namespace = plan.get("namespace")
    if type(namespace) is not dict:
        raise LiveIngestError("HOST_PLAN_NAMESPACE_REQUIRED")
    chat_id, source_ref = plan.get("chat_id"), plan.get("source_ref")

    matches = [entry for entry in sources
               if entry["scope_kind"] == scope_kind
               and entry["chat_id"] == chat_id
               and entry["source_ref"] == source_ref]
    if not matches:
        # A P2P/private scope without its own approved source keeps the HOLD it
        # already had in the pilot handler; it may never borrow the department.
        if scope_kind == "PRIVATE":
            raise LiveIngestError("PRIVATE_SOURCE_NOT_APPROVED")
        raise LiveIngestError("SOURCE_NOT_APPROVED")
    if len(matches) > 1:
        raise LiveIngestError("AMBIGUOUS_APPROVED_SOURCE")
    entry = matches[0]
    if [entry[name] for name in ("provider", "binding_id", "tenant_id", "app_id")] \
            != [namespace.get(name) for name in
                ("provider", "binding_id", "tenant_id", "app_id")]:
        raise LiveIngestError("APPROVED_NAMESPACE_MISMATCH")

    from xcsoa_runtime.evidence.l1.schema_bootstrap import source_group_id
    from xcsoa_runtime.workspace_prototype.l1_chat_shards import ShardNamespace

    digest = source_group_id(ShardNamespace(*[entry[name] for name in (
        "provider", "binding_id", "tenant_id", "app_id")]), chat_id, source_ref)
    if entry["group_id"] != digest:
        raise LiveIngestError("GROUP_DIGEST_MISMATCH")
    if plan.get("group_id") not in (None, digest):
        raise LiveIngestError("HOST_PLAN_GROUP_DIGEST_MISMATCH")

    # A private source must be its own source: it may not name the group any
    # department/studio scope of the same wave already owns.
    if scope_kind == "PRIVATE":
        for other in sources:
            if other["scope_kind"] != "PRIVATE" and other["group_id"] == entry["group_id"]:
                raise LiveIngestError("PRIVATE_REUSES_APPROVED_GROUP")

    opened = {str(key) for key in (opened_key_ids or ())}
    if entry["key_ref"] not in opened:
        raise LiveIngestError("SOURCE_KEY_REF_NOT_OPENED")

    return ApprovedRawSource(
        scope_kind=entry["scope_kind"],
        provider=entry["provider"], binding_id=entry["binding_id"],
        tenant_id=entry["tenant_id"], app_id=entry["app_id"],
        chat_id=entry["chat_id"], source_ref=entry["source_ref"],
        group_id=entry["group_id"], studio_root=str(Path(studio_root)),
        key_ref=entry["key_ref"], writer_ref=entry["writer_ref"],
        binding_reference=entry["binding_reference"],
        binding_status=entry["binding_status"],
        policy_profile=entry["policy_profile"],
        policy_epoch=entry["policy_epoch"],
        registry_label=entry["registry_label"],
        approved_senders=tuple(entry["approved_senders"]),
        roster_captured_at_ms=entry["roster_captured_at_ms"],
        roster_expires_at_ms=entry["roster_expires_at_ms"],
        roster_capture_source=entry["roster_capture_source"],
        private_owner_ref=entry.get("private_owner_ref") or "",
        approval_anchor_ref=entry.get("approval_anchor_ref") or "",
        opened_by=manifest["opened_by"])


class AttachedRawSource:
    """One REOPENed original writer plus exactly what this seam must close."""

    schema = ATTACH_SCHEMA

    def __init__(self, *, source, plan, identity, parts, writer_claim):
        self.source = source
        self.plan = plan
        self.identity = identity
        self.parts = parts
        self.writer_claim = writer_claim
        self.authority = parts["authority"]
        self.adapter = parts["adapter"]
        self.session = parts["session"]
        self.storage = parts["storage"]
        self.resolver = parts["resolver"]
        # The M03 registry connection arrived already open from the Owner; this
        # seam must never close it.
        self.borrowed = {"database": bool(parts.get("database_borrowed")),
                         "database_closed_by": "ORIGINAL_OWNER",
                         "key_ref": source.key_ref,
                         "key_closed_by": "ORIGINAL_OWNER"}
        self.owns = ("session", "storage", "writer_claim")
        self._closed = False
        self._r3_host = None

    @property
    def group_root(self) -> str:
        return str(self.plan.group_root)

    def to_dict(self) -> dict:
        return {
            "schema": ATTACH_SCHEMA,
            "status": "ATTACHED",
            "source": self.source.to_dict(),
            "group_root": self.group_root,
            "group_id": self.plan.group_id,
            "scope_kind": self.source.scope_kind,
            "authority": ("ORIGINAL_M03_OWNER_CAPTURE_ONLY" if self.authority.ingest_only
                          else "ORIGINAL_M03_OWNER_CAPTURE_INGEST_PORT"),
            "session_mode": self.session.session_mode,
            "layout_mode": self.session.initializer.layout_mode,
            "create": False,
            "writer_claim": self.writer_claim,
            "borrowed": dict(self.borrowed),
            "owns": list(self.owns),
            "note": ("This is the original capture writer. It grants no READ; "
                     "no Runtime/F0/model is constructed here."),
        }

    def close(self) -> dict:
        with _WRITER_LOCK:
            if self._closed:
                return {"status": "ALREADY_CLOSED"}
            if self._r3_host is not None:
                return {"status": "HOLD", "reason": "R3_HOST_STILL_ATTACHED"}
            self._closed = True
        released = release_raw_writer_claim(self.group_root,
                                            self.source.writer_ref)
        for name in ("storage", "session"):
            owner = getattr(self, name, None)
            closer = getattr(owner, "close", None)
            if callable(closer):
                closer()
        return {"status": "CLOSED", "writer_claim_released": released,
                "database_closed": False}


def _capture_owner_parts(source, owner, database, governance_ref):
    """Check the original authority and physical Registry before issuing any context."""
    from m03_registration.governance_fence import assert_original_inbound_authority
    from xcsoa_runtime.auth import FeishuCaptureAuthority
    from xcsoa_runtime.channels.feishu.feishu_runtime_adapter import FeishuCaptureAdapter

    if (type(owner) is not FeishuCaptureAuthority
            or owner.archive.connection is not database or owner.organization.connection is not database):
        raise LiveIngestError("ORIGINAL_M03_CAPTURE_OWNER_REQUIRED")
    adapter = owner.capture_adapter
    binding = owner.binding
    if (type(adapter) is not FeishuCaptureAdapter or adapter.binding != binding
            or (binding.provider, binding.binding_id, binding.tenant_id, binding.app_id)
            != (source.provider, source.binding_id, source.tenant_id, source.app_id)
            or owner.policy.profile_id != source.policy_profile
            or adapter.admission.chat_id != source.chat_id
            or set(adapter.admission.approved_senders) != set(source.approved_senders)
            or adapter.admission.expires_at_ms > source.roster_expires_at_ms):
        raise LiveIngestError("ORIGINAL_M03_CAPTURE_BINDING_MISMATCH")
    assert_original_inbound_authority(owner, database)
    registered_path = m03_metadata_read(
        "R3_CAPTURE_DB_BINDING",
        lambda: next((row[2] for row in database.execute("PRAGMA database_list") if row[1] == "main"), None),
        connection=database)
    if not registered_path or Path(registered_path) != Path(governance_ref):
        raise LiveIngestError("ORIGINAL_OWNER_GOVERNANCE_REF_REQUIRED")
    return {"db": database, "archive": owner.archive, "organization": owner.organization,
            "policy": owner.policy, "binding": binding, "admission": adapter.admission,
            "adapter": adapter, "authority": owner, "database_borrowed": True}


def _borrow_capture_owner(source, owner, database, governance_ref, ctx):
    """Accept an already issued M03 INGEST decision on that same authority."""
    from xcsoa_runtime.auth import AuthContext, Verdict

    parts = _capture_owner_parts(source, owner, database, governance_ref)
    if type(ctx) is not AuthContext:
        raise LiveIngestError("CURRENT_INGEST_CONTEXT_REQUIRED")
    decision = owner.authorize(ctx, "INGEST", source.chat_id)
    if (decision.decision is not Verdict.ALLOW
            or not owner.valid_decision(decision, ctx, "INGEST", source.chat_id)):
        raise LiveIngestError("CURRENT_INGEST_CONTEXT_REQUIRED")
    return parts


def attach_raw_source_from_approved_plan(host_plan: dict, manifest: dict, *,
                                         ctx, owner_database,
                                         owner_governance_ref=None,
                                         opened_key_ids=(),
                                         owner_authority=None, schema_plan=None):
    """Attach the original INGEST writer to the ONE approved source.

    Every check below happens before the first storage object is constructed, so
    a wrong namespace, chat, group digest, key, root or writer is a refusal and
    never an empty database or a fresh key. The R3 caller may supply its
    already opened original M03 owner for INGEST. The legacy capture-only
    entry still requires an ingest-only context. Both only reopen Raw.
    """
    if ctx is None:
        raise LiveIngestError("CURRENT_INGEST_CONTEXT_REQUIRED")
    if owner_database is None:
        raise LiveIngestError("ORIGINAL_OWNER_DATABASE_REQUIRED")
    if owner_governance_ref is None:
        # The fence must witness the same database the Owner opened; falling
        # back to the pilot path would witness a different authority.
        raise LiveIngestError("ORIGINAL_OWNER_GOVERNANCE_REF_REQUIRED")
    source = approved_raw_source_for(host_plan, manifest,
                                     opened_key_ids=opened_key_ids)
    if getattr(ctx, "conversation_ref", None) != source.chat_id:
        raise LiveIngestError("CTX_SOURCE_MISMATCH")
    if owner_authority is None and not getattr(ctx, "ingest_only", False):
        raise LiveIngestError("CAPTURE_ONLY_INGEST_CONTEXT_REQUIRED")
    if getattr(ctx, "member_id", None) not in tuple(source.approved_senders):
        raise LiveIngestError("SENDER_NOT_APPROVED")

    identity = source.identity()
    plan = build_plan(identity, studio_root=Path(source.studio_root))
    if plan.group_id != source.group_id:
        raise LiveIngestError("APPROVED_SOURCE_GROUP_MISMATCH")
    parts = None
    if owner_authority is not None:
        parts = _borrow_capture_owner(source, owner_authority, owner_database,
                                      owner_governance_ref, ctx)
    if schema_plan is not None:
        from xcsoa_runtime.evidence.l1.schema_bootstrap import SchemaPlan, validate_schema
        if (type(schema_plan) is not SchemaPlan or parts is None
                or schema_plan.group_root != plan.group_root
                or schema_plan.binding_reference != source.binding_reference):
            raise LiveIngestError("LIVE01_PRIVATE_SCHEMA_OWNER_MISMATCH")
        # The original M03/INGEST proof above is required before L1 verifies
        # its own signed ready marker and the actual key identity.
        if validate_schema(schema_plan)["key_id"] != source.key_ref:
            raise LiveIngestError("LIVE01_PRIVATE_SCHEMA_KEY_MISMATCH")
    claim = _claim_raw_writer(str(plan.group_root), source.writer_ref)
    if parts is not None and claim != "CLAIMED":
        raise LiveIngestError("R3_ORIGINAL_WRITER_ALREADY_ATTACHED")
    try:
        if parts is None:
            parts = build_authority(identity, policy_profile=source.policy_profile,
                                    owner_database=owner_database,
                                    owner_governance_ref=owner_governance_ref)
        opened = build_storage(identity, parts, ctx,
                               studio_root=Path(source.studio_root),
                               approved=source)
    except BaseException:
        release_raw_writer_claim(str(plan.group_root), source.writer_ref)
        raise
    return AttachedRawSource(source=source, plan=opened["plan"],
                             identity=identity, parts={**parts, **opened},
                             writer_claim=claim)


# ---------------------------------------------------------------------------
# W19-HOST-03: publish the ONE approved processing scope
# ---------------------------------------------------------------------------
#
# HOST-02 attaches the capture writer. That authority is INGEST-only and can
# never become a READ grant, so the processing side needs its own, separate
# edge: the Host Integrator already holds a *current READ* context from the
# original M03 owner plus the frozen M5 ports, and needs exactly one thing —
# publish those ports through the original assembler so the commit notification
# and the existing F0 worker finally reach the scope that reads them.
#
# This seam therefore:
#
# 1. verifies the original Owner *object identities* (one L1/M03 authority, one
#    M5 service) and the scope/namespace/root/descriptor consistency BEFORE any
#    construction;
# 2. gates on the original ``RuntimeSources.require(READ)`` and refuses an
#    INGEST-only context outright — capture never widens into READ;
# 3. consumes the frozen M5 ports by calling the original
#    ``assemble_production_scope(require_read=True)`` and hangs the original
#    ``attach_preprocessing_binding`` on the *existing* serial executor;
# 4. on failure withdraws only what this call published (the preprocessing
#    binding) and leaves the assembler's own exact restore in charge of the
#    index/service — no second transaction, no compensating database.
#
# It creates no ACL, no second worker, no second Raw/Summary store, no scheduler
# and no key. A missing approved domain or summary root is a refusal, never a
# freshly created substitute.
APPROVED_PROCESSING_SCHEMA = "W19_APPROVED_PROCESSING_SCOPE_V1"
POLICY_EPOCH_PREFIX = "POLICY_EPOCH:"
PROCESSING_WORKER_SETTLE_TIMEOUT_S = 5.0
PROCESSING_DESCRIPTOR_FIELDS = frozenset({
    "domain_id", "domain_kind", "m03_binding_ref", "m03_binding_revision"})


def _descriptor_epoch(revision):
    """The committed ``POLICY_EPOCH:<n>`` head of a descriptor revision, or None."""
    if type(revision) is not str or not revision.startswith(POLICY_EPOCH_PREFIX):
        return None
    head = revision.split(";", 1)[0][len(POLICY_EPOCH_PREFIX):]
    return int(head) if head.isdigit() else None


def _approved_domain_path(retrieval_root, descriptor):
    """The exact physical file the approved descriptor names; never created here."""
    return (Path(retrieval_root) / descriptor["domain_kind"].lower()
            / descriptor["domain_id"] / "retrieval.sqlite")


def _require_real_directory(path, code):
    """An existing, absolute, symlink-free directory; nothing is ever created."""
    target = Path(path)
    if not target.is_absolute() or ".." in target.parts:
        raise LiveIngestError(code + "_ABSOLUTE_REQUIRED")
    for part in (target, *target.parents):
        if part.is_symlink():
            raise LiveIngestError(code + "_SYMLINK_REJECTED")
    if not target.is_dir():
        raise LiveIngestError(code + "_MISSING")
    return target


def _detach_own_preprocessing_binding(controller, feed_id, binding) -> str:
    """G07 rollback: restore exactly the pre-attempt tick registrations.

    Only the entry this call installed is removed, and only while it still
    points at this very binding. The summarizer stop event belongs to the
    Owner's M5 service and is deliberately NOT set here: a failed publication
    must not stop a worker it never owned.
    """
    jobs = getattr(controller, "_host_tick_jobs", None)
    lock = getattr(controller, "lock", None)
    if not isinstance(jobs, dict) or lock is None:
        return "DETACH_UNAVAILABLE"
    key = "F0_PREPROCESS:" + str(feed_id)
    with lock:
        entry = jobs.get(key)
        if entry is None or getattr(entry[0], "__self__", None) is not binding:
            return "DETACH_REFUSED_NOT_OURS"
        jobs.pop(key, None)
    with binding.lock:
        binding.closed = True
        if binding.future is not None:
            binding.future.cancel()
    return "DETACHED"


@dataclass(frozen=True)
class ApprovedProcessingReceipt:
    """The registered binding plus the descriptor/owner identity that produced it."""

    scope_key: tuple
    chat_id: str
    member_id: str
    namespace: tuple
    descriptor: dict
    retrieval_root: str
    db_path: str
    read_gate: str
    ctx_ingest_only: bool
    owner_identity: dict
    preprocessing: dict
    worker_count: int
    attached_here: bool
    schema: str = APPROVED_PROCESSING_SCHEMA

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "status": "ATTACHED",
            "scope_key": list(self.scope_key),
            "chat_id": self.chat_id,
            "member_id": self.member_id,
            "namespace": list(self.namespace),
            "descriptor": dict(self.descriptor),
            "retrieval_root": self.retrieval_root,
            "db_path": self.db_path,
            "read_gate": self.read_gate,
            "ctx_ingest_only": self.ctx_ingest_only,
            "owner_identity": dict(self.owner_identity),
            "preprocessing": dict(self.preprocessing),
            "worker_count": self.worker_count,
            "attached_here": self.attached_here,
            "second_worker": False,
            "second_transaction": False,
            "note": ("One approved domain published through the original assembler "
                     "on the original READ gate. The capture/INGEST authority is "
                     "not consulted and not widened; no store, key, ACL or worker "
                     "is created here."),
        }


def attach_approved_processing_scope(
    host, *,
    shared_io_lock=None,
    ctx,
    registration,
    descriptor,
    retrieval_root,
    namespace,
    route,
    scope,
    chat_id,
    member_id,
    runtime,
    storage,
    coordinator,
    preprocessing,
    service,
    source_feed,
    authorization_for,
    context_provider,
    executor=None,
    preprocessing_binding=None,
    current_context=None,
    provenance=None,
    scope_summary_store=None,
    scope_summary_facade=None,
    replay_webhook_signer=None,
    embedding_profile=None,
    embedding_studio_control=None,
    copy_budget=4096,
    resident_poll=False,
):
    """Publish the ONE approved processing scope for a current READ context.

    ``ctx`` must be the original M03 current READ context for exactly
    ``chat_id``/``member_id``; an INGEST-only context is refused before any
    derived read. ``runtime`` is the Host's already-attached original
    ``RuntimeAssembly`` — this seam never attaches a new runtime, opens a
    journal or creates a work store. ``executor`` is the existing serial
    executor; when ``preprocessing_binding`` is supplied the Owner already
    attached it and this call will not attach a second one.

    ``current_context`` is what the background worker asks for on every tick
    (the original ``tick_preprocessing`` re-checks READ each time). It defaults
    to ``context_provider``; supply the Host's own worker-side provider when the
    two differ, because a provider that mutates shared fence state is not safe
    to call while the assembler is still verifying the publication context.
    """
    from concurrent.futures import ThreadPoolExecutor

    from xcsoa_runtime.context.derived.scope_mapping import ScopeRoute
    from xcsoa_runtime.context.derived.scope_route import require_request_scope
    from xcsoa_runtime.context.preprocessing import WorkspacePreprocessing
    from xcsoa_runtime.evidence.l1.five_type_storage import FiveTypeStorage
    from xcsoa_runtime.workspace.live_pipeline_host import (
        ScopeRuntimeBinding, attach_preprocessing_binding)
    from xcsoa_runtime.workspace.runtime_assembly import RuntimeAssembly
    from xcsoa_runtime.workspace.scope_binding_assembler import (
        assemble_production_scope)

    # -- 1. original Owner object identity, no construction yet --------------
    if not callable(getattr(host, "register_scope", None)):
        raise LiveIngestError("ORIGINAL_PIPELINE_HOST_REQUIRED")
    if ctx is None:
        raise LiveIngestError("CURRENT_READ_CONTEXT_REQUIRED")
    if type(runtime) is not RuntimeAssembly:
        raise LiveIngestError("ORIGINAL_ATTACHED_RUNTIME_REQUIRED")
    if type(storage) is not FiveTypeStorage:
        raise LiveIngestError("ORIGINAL_L1_STORAGE_REQUIRED")
    if type(preprocessing) is not WorkspacePreprocessing:
        raise LiveIngestError("ORIGINAL_WORKSPACE_PREPROCESSING_REQUIRED")
    session = getattr(storage, "session", None)
    if session is None or getattr(runtime, "sources", None) is None:
        raise LiveIngestError("ORIGINAL_L1_STORAGE_REQUIRED")
    if (runtime.authority is not session.authority
            or runtime.sources.shard_store is not session.store):
        raise LiveIngestError("SINGLE_L1_M03_OWNER_VIOLATION")
    if getattr(preprocessing, "service", None) is not service:
        raise LiveIngestError("SINGLE_M5_SERVICE_REQUIRED")

    # -- 2. descriptor / epoch / namespace / root consistency ----------------
    if type(descriptor) is not dict:
        raise LiveIngestError("APPROVED_DESCRIPTOR_REQUIRED")
    for name in sorted(PROCESSING_DESCRIPTOR_FIELDS):
        if name not in descriptor:
            raise LiveIngestError("APPROVED_DESCRIPTOR_INCOMPLETE:" + name)
    for name in ("domain_id", "m03_binding_ref", "m03_binding_revision"):
        if type(descriptor[name]) is not str or not descriptor[name]:
            raise LiveIngestError("APPROVED_DESCRIPTOR_INVALID:" + name)
    if type(descriptor["domain_kind"]) is not str or not descriptor["domain_kind"] \
            or descriptor["domain_kind"] != descriptor["domain_kind"].upper():
        raise LiveIngestError("APPROVED_DOMAIN_KIND_INVALID")

    connection = getattr(registration, "connection", None)
    if connection is None:
        raise LiveIngestError("ORIGINAL_M03_REGISTRATION_REQUIRED")
    from m03_registration.governance import current_epoch
    epoch = current_epoch(connection)
    approved_epoch = _descriptor_epoch(descriptor["m03_binding_revision"])
    if approved_epoch is None:
        raise LiveIngestError("APPROVED_DESCRIPTOR_EPOCH_REQUIRED")
    if approved_epoch != epoch:
        # A descriptor bound to an older policy epoch names a domain the owner
        # no longer authorises. Refuse instead of opening or minting anything.
        raise LiveIngestError(
            "APPROVED_DESCRIPTOR_EPOCH_STALE:%d!=%d" % (approved_epoch, epoch))

    session_namespace = tuple(getattr(session, "namespace").key)
    if tuple(namespace) != session_namespace:
        raise LiveIngestError("PROCESSING_NAMESPACE_MISMATCH")
    ctx_namespace = _ctx_namespace(ctx)
    if ctx_namespace is not None and tuple(ctx_namespace) != session_namespace:
        raise LiveIngestError("PROCESSING_CTX_NAMESPACE_MISMATCH")
    if getattr(ctx, "conversation_ref", None) != chat_id \
            or getattr(ctx, "member_id", None) != member_id:
        raise LiveIngestError("PROCESSING_CONTEXT_SCOPE_MISMATCH")

    root = _require_real_directory(retrieval_root, "APPROVED_RETRIEVAL_ROOT")
    domain_path = _approved_domain_path(root, descriptor)
    if not domain_path.is_file() or domain_path.is_symlink():
        # create=False only: a missing approved domain is never created here.
        raise LiveIngestError("APPROVED_DOMAIN_NOT_PROVISIONED")
    if scope_summary_store is not None:
        summary_root = getattr(scope_summary_store, "root", None)
        if summary_root is None:
            raise LiveIngestError("APPROVED_SUMMARY_ROOT_MISSING")
        _require_real_directory(summary_root, "APPROVED_SUMMARY_ROOT")

    # -- 3. original M03 READ gate, before any derived read -----------------
    if getattr(ctx, "ingest_only", False):
        raise LiveIngestError("INGEST_ONLY_CONTEXT_CANNOT_READ")
    if not isinstance(route, ScopeRoute):
        raise LiveIngestError("EXPLICIT_SCOPE_ROUTE_REQUIRED")
    require_request_scope(route, scope_ref=chat_id)
    # A current READ for this chat does not authorize crossing the private
    # boundary in either the logical route or the physical Retrieval domain.
    private = ctx.chat_type == "p2p"
    if (private != (route.privacy_class == "PRIVATE")
            or private != (descriptor["domain_kind"] == "PRIVATE")):
        raise LiveIngestError("PROCESSING_PRIVACY_CLASS_MISMATCH")
    runtime.sources.require(ctx, "READ")

    if not isinstance(getattr(host, "_bindings", None), dict):
        raise LiveIngestError("ORIGINAL_PIPELINE_HOST_REQUIRED")
    if scope in host._bindings:
        raise LiveIngestError("DUPLICATE_SCOPE_RUNTIME_BINDING")

    # -- 4. the one existing serial worker; never a second one --------------
    controller = runtime.controller
    jobs = getattr(controller, "_host_tick_jobs", None)
    feed_id = getattr(preprocessing, "feed_id", None)
    if not isinstance(jobs, dict) or not isinstance(feed_id, str) or not feed_id:
        raise LiveIngestError("ORIGINAL_PREPROCESSING_QUEUE_REQUIRED")
    tick_key = "F0_PREPROCESS:" + feed_id
    attached_here = preprocessing_binding is None
    if attached_here and tick_key in jobs:
        # One feed publishes to exactly one worker; the original controller
        # registry is the arbiter, so a second attach is refused here first.
        raise LiveIngestError("DUPLICATE_F0_WORKER_REFUSED")
    if not attached_here:
        entry = jobs.get(tick_key)
        if entry is None or getattr(entry[0], "__self__", None) is not preprocessing_binding:
            # A binding the controller does not know is not the F0 owner of
            # this feed, and adopting it would publish a second worker.
            raise LiveIngestError("FOREIGN_F0_WORKER_REFUSED")

    binding = preprocessing_binding
    if attached_here:
        worker_context = context_provider if current_context is None else current_context
        if not callable(worker_context):
            raise LiveIngestError("ORIGINAL_WORKER_CONTEXT_PROVIDER_REQUIRED")
        if type(executor) is not ThreadPoolExecutor or getattr(
                executor, "_max_workers", 0) != 1:
            raise LiveIngestError("EXISTING_SERIAL_EXECUTOR_REQUIRED")
        binding = attach_preprocessing_binding(
            runtime, preprocessing, current_context=worker_context,
            executor=executor, io_lock=shared_io_lock, defer_initial_tick=resident_poll)
        # The resident service polls this same durable feed after intake. Starting
        # catch-up during attachment would race publication on the M03 connection
        # and make entry depend on draining unrelated pending jobs.
        if not resident_poll:
            try:
                binding.flush(timeout_s=PROCESSING_WORKER_SETTLE_TIMEOUT_S)
            except BaseException:
                _detach_own_preprocessing_binding(controller, feed_id, binding)
                raise
    elif type(executor) is ThreadPoolExecutor and getattr(
            executor, "_max_workers", 0) != 1:
        raise LiveIngestError("EXISTING_SERIAL_EXECUTOR_REQUIRED")

    # -- 5. original assembler publication, exact restore on failure --------
    try:
        dense = {}
        if embedding_profile is not None:
            from xcsoa_runtime.context.derived.embedding_port import (TransportEmbeddingAdapter, EmbeddingInputRejected,
                EmbeddingResponseRejected, EmbeddingUnavailable)
            from xcsoa_runtime.model_provider.p3_model_admission import RunBudget
            from xcsoa_runtime.workspace.storage import digest
            if type(embedding_profile) is not dict or set(embedding_profile) not in (
                    {'manifest','instance_id','port'}, {'manifest','instance_id','port','native_binding'}):
                raise LiveIngestError('EMBEDDING_PROFILE_CONFIGURATION_REQUIRED')
            budget = getattr(runtime.controller.provider, 'budget', None)
            if type(budget) is not RunBudget:
                raise LiveIngestError('EMBEDDING_ORIGINAL_BUDGET_REQUIRED')
            owner = budget.embedding_owner(runtime, profile_sha256=digest(embedding_profile['manifest']),
                                           studio_control=embedding_studio_control)
            try:
                dense = TransportEmbeddingAdapter.bind_loopback(**embedding_profile, operation_owner=owner)
            except (EmbeddingInputRejected, EmbeddingResponseRejected, EmbeddingUnavailable, FileNotFoundError) as exc:
                # Only an unqualified optional native registration can fall back at
                # binding. Never convert an in-flight failure or a sponsor denial.
                if 'native_binding' not in embedding_profile or (
                        not isinstance(exc, FileNotFoundError) and str(exc) not in {
                            'EMBEDDING_ARTIFACT_DRIFT', 'NATIVE_EMBEDDING_ARTIFACT_PATH',
                            'EMBEDDING_MATH_DOMAIN_MISMATCH', 'EMBEDDING_CAPABILITY_UNAVAILABLE',
                            'NATIVE_EMBEDDING_PROFILE_MISMATCH'}):
                    raise
                logging.getLogger(__name__).warning('Native embedding registration declined, using lexical retrieval')
        from xcsoa_runtime.context.derived.retrieval_hybrid import RANKING_THREAD_DIVERSIFIED
        registered = assemble_production_scope(
            host, descriptor=descriptor, retrieval_root=root,
            namespace=namespace, route=route, scope=scope, chat_id=chat_id,
            member_id=member_id, runtime=runtime, storage=storage,
            coordinator=coordinator, preprocessing=preprocessing,
            source_feed=source_feed, service=service,
            authorization_for=authorization_for,
            context_provider=context_provider, provenance=provenance,
            preprocessing_binding=binding,
            replay_webhook_signer=replay_webhook_signer,
            scope_summary_store=scope_summary_store,
            scope_summary_facade=scope_summary_facade,
            copy_budget=copy_budget, auto_dispatch=False, require_read=True,
            ranking=RANKING_THREAD_DIVERSIFIED, **dense)
    except BaseException:
        if attached_here:
            # Withdraw only this call's own publication; the assembler has
            # already restored the M5 service index and closed its store.
            _detach_own_preprocessing_binding(controller, feed_id, binding)
        raise

    if type(registered) is not ScopeRuntimeBinding:      # pragma: no cover
        raise LiveIngestError("ASSEMBLER_RETURNED_FOREIGN_BINDING")
    published = host.retrieval_domain_of(scope)
    owner_binding = getattr(runtime.authority, "binding", None)
    return ApprovedProcessingReceipt(
        scope_key=tuple(scope.key),
        chat_id=chat_id,
        member_id=member_id,
        namespace=session_namespace,
        descriptor=dict(descriptor),
        retrieval_root=str(root),
        db_path=str(published.get("db_path")),
        read_gate="ORIGINAL_RUNTIME_SOURCES_REQUIRE_READ",
        ctx_ingest_only=False,
        owner_identity={
            "provider": getattr(owner_binding, "provider", None),
            "binding_id": getattr(owner_binding, "binding_id", None),
            "tenant_id": getattr(owner_binding, "tenant_id", None),
            "app_id": getattr(owner_binding, "app_id", None),
            "authority_type": type(runtime.authority).__name__,
            "policy_epoch": epoch,
        },
        preprocessing={"feed_id": feed_id, "tick_job_key": tick_key,
                       "attached_here": attached_here,
                       "executor_max_workers": 1},
        worker_count=len([key for key in jobs if key.startswith("F0_PREPROCESS:")]),
        attached_here=attached_here,
    )


@dataclass(frozen=True)
class ApprovedHostProcessing:
    """Explicit existing Owner inputs for the one R3 processing scope."""

    owner_ports: Any
    registration: Any
    read_fence: Any
    read_context: Any
    provider: Any
    directory_factory: Any
    descriptor: dict
    retrieval_root: Path
    route: Any
    preprocessing: Any
    source_feed: Any
    executor: Any
    executor_factory: Any = None
    context_compiler_factory: Any = None
    terminal_outcome_provider: Optional[Callable[..., Any]] = None
    episode_verifier: Optional[Callable[..., bool]] = None
    decision_protocol: Any = None
    embedding_profile: Optional[dict] = None
    embedding_studio_control: Any = None
    scope_guard: Optional[Callable[[], None]] = None
    resident_poll: bool = False


@contextmanager
def run_approved_host(manifest, *, approved_sources, opened_key_ids, raw,
                      coordinator, outbox, resource_delivery, clock_ms,
                      processing=None, reply_sender=None, provenance=None, intake_callback=None,
                      ordinary_chat_only=False, designated_book=False, shared_chat_host=None, shared_io_lock=None):
    """Assemble the R3 Host on preopened Owners, without starting a listener.

    The approved Raw writer, M03, M11 and file handles remain borrowed.
    Passing no processing port leaves the original coordinator in capture-only
    mode. The separate M03 READ port is consulted only for eligible events.
    Terminal receipts are optional and require both original Owner ports.
    """
    from contextlib import ExitStack
    from integration.business_b.core import FenceAwareSourceAuthorizer
    from m03_registration.governance_fence import GovernanceFenceAuthority, GovernanceFenceError
    from xcsoa_runtime.auth import AccessDenied, FeishuOwnerReplyAuthority
    from xcsoa_runtime.channels.feishu.feishu_m4_ingress import M4FeishuIngressCoordinator
    from xcsoa_runtime.context.preprocessing import WorkspacePreprocessing
    from xcsoa_runtime.context.runtime_sources import RuntimeSources
    from xcsoa_runtime.evidence.l1.source_candidate_feed import L1SourceCandidateFeed
    from xcsoa_runtime.workspace.live_pipeline_host import LivePipelineHost
    from xcsoa_runtime.workspace.runtime_assembly import RuntimeOwnerPorts, RuntimeScope, attach_runtime

    if type(ordinary_chat_only) is not bool or type(designated_book) is not bool:
        raise LiveIngestError("EXPLICIT_ORDINARY_CHAT_RESTRICTION_REQUIRED")
    if ordinary_chat_only:
        from xcsoa_runtime.execution.outbox import OutboxOwner
        if type(outbox) is not OutboxOwner or getattr(resource_delivery,"outbox",None) is not outbox:
            raise LiveIngestError("ORDINARY_CHAT_EXACT_OUTBOX_OWNER_REQUIRED")

    plan = host_plan_from_manifest(manifest)
    source = approved_raw_source_for(plan, approved_sources, opened_key_ids=opened_key_ids)
    if designated_book and (not ordinary_chat_only or source.scope_kind != "PRIVATE"):
        raise LiveIngestError("DESIGNATED_BOOK_PRIVATE_HOST_REQUIRED")
    if (type(raw) is not AttachedRawSource or raw.source != source
            or raw.plan.group_id != source.group_id or raw.session is not raw.storage.session
            or raw.session.authority is not raw.authority):
        raise LiveIngestError("APPROVED_ORIGINAL_RAW_SOURCE_REQUIRED")
    registered_replies = getattr(raw.authority, 'has_registered_replies', False)
    if (type(coordinator) is not M4FeishuIngressCoordinator
            or coordinator.storage is not raw.storage or coordinator.authority is not raw.authority
            or coordinator.capture_adapter is not raw.adapter or coordinator.use_installed_sdk
            or coordinator.committed_intake_observer is not None):
        raise LiveIngestError("ORIGINAL_UNATTACHED_ISOLATED_COORDINATOR_REQUIRED")
    if source.scope_kind == "PRIVATE" and coordinator.owner_reply_authority is not None:
        private_reply = coordinator.owner_reply_authority
        if (type(private_reply) is not FeishuOwnerReplyAuthority
                or not private_reply.bound_to_r3_capture(raw.authority)):
            raise LiveIngestError("R3_P2P_ORIGINAL_REPLY_GRANT_REQUIRED")
    if processing is not None:
        if type(processing) is not ApprovedHostProcessing:
            raise LiveIngestError("ORIGINAL_PROCESSING_PORTS_REQUIRED")
        terminal_ports = (processing.terminal_outcome_provider, processing.episode_verifier)
        if any(port is not None for port in terminal_ports) and not all(map(callable, terminal_ports)):
            raise LiveIngestError("R3_ORIGINAL_TERMINAL_OWNER_PORTS_REQUIRED")

    if shared_chat_host is None:
        host = LivePipelineHost(outbox=outbox, resource_delivery=resource_delivery,
                                clock_ms=clock_ms, provenance=provenance, intake_callback=intake_callback)
        host._r3_source = raw
        host._r3_coordinator = coordinator
        host._r3_lease_ref = manifest["lease_ref"]
    else:
        host = shared_chat_host
        if (type(host) is not LivePipelineHost or (not ordinary_chat_only and not registered_replies)
                or designated_book or processing is None
                or raw._r3_host is not host or host._r3_source is not raw or host.outbox is not outbox
                or host._r3_lease_ref != manifest["lease_ref"] or getattr(host, "_r3_closing", False)):
            raise LiveIngestError("SHARED_CHAT_ORIGINAL_HOST_REQUIRED")
    if reply_sender is not None:
        if (processing is None or type(reply_sender) is not ApprovedReplySender
                or (reply_sender.provider, reply_sender.binding_reference,
                    reply_sender.policy_profile, reply_sender.policy_epoch)
                != (source.provider, source.binding_reference, source.policy_profile, source.policy_epoch)):
            raise LiveIngestError("ORIGINAL_M11_APPROVED_SCOPE_REQUIRED")
        inject_approved_reply_sender(host, reply_sender, expected_chat_id=source.chat_id)

    with _WRITER_LOCK:
        if (raw._closed or raw._r3_host is not shared_chat_host or raw.writer_claim != "CLAIMED"
                or _WRITER_CLAIMS.get(raw.group_root) != source.writer_ref):
            raise LiveIngestError("SINGLE_R3_ORIGINAL_WRITER_REQUIRED")
        if ordinary_chat_only:
            # Only tighten, on the same already-owned Writer and M11. Closing a
            # pilot never widens these objects for late calls on borrowed ports.
            raw.session.restrict_to_ordinary_chat()
            if not designated_book:
                outbox.restrict_to_ordinary_chat()
        raw._r3_host = host

    def release_root():
        with _WRITER_LOCK:
            raw._r3_host = None

    cleanup = ExitStack()
    if shared_chat_host is None:
        cleanup.callback(release_root)
    try:
        if processing is not None:
            ports, fence = processing.owner_ports, processing.read_fence
            if (type(ports) is not RuntimeOwnerPorts or ports.owned_resources
                    or type(ports.sources) is not RuntimeSources
                    or ports.sources.authority is not raw.authority
                    or ports.sources.adapter is not raw.adapter
                    or ports.sources.shard_store is not raw.session.store
                    or ports.sources._source_receipt_authority is not raw.session.receipt_auth
                    or type(fence) is not GovernanceFenceAuthority or fence.inbound is not raw.authority
                    or fence.connection is not raw.parts["db"]
                    or getattr(processing.registration, "connection", None) is not fence.connection):
                raise LiveIngestError("SINGLE_L1_M03_OWNER_VIOLATION")
            feed, preprocessing = processing.source_feed, processing.preprocessing
            if (type(feed) is not L1SourceCandidateFeed or feed.store is not raw.session.store
                    or feed.receipt_authority is not raw.session.receipt_auth
                    or feed.source_ref != source.source_ref
                    or type(preprocessing) is not WorkspacePreprocessing
                    or preprocessing.source is not raw.storage or preprocessing.governance_fence is not fence
                    or type(raw.session.store.authorize) is not FenceAwareSourceAuthorizer):
                raise LiveIngestError("ORIGINAL_L1_F0_SOURCE_REQUIRED")
            seed = ports.sources.require(processing.read_context, "READ")
            if (seed.ingest_only or seed.conversation_ref != source.chat_id
                    or seed.member_id not in source.approved_senders
                    or (seed.chat_type == "p2p") != (source.scope_kind == "PRIVATE")
                    or RuntimeScope.from_context(seed) != ports.scope
                    or type(processing.descriptor) is not dict
                    or processing.descriptor.get("m03_binding_ref") != manifest["retrieval_descriptor_ref"]):
                raise LiveIngestError("CURRENT_APPROVED_READ_SCOPE_REQUIRED")
            # Reissue the current READ through the same M03/epoch owner rather
            # than reusing a capture context or minting a second authority.
            seed = fence.begin(seed.envelope, raw.adapter)
            ports.sources.require(seed, "READ")
            original_ctx = ports.sources.context()
            original_feed_ctx = feed.ctx
            original_index = preprocessing.service.retrieval_index
            tick_present = "tick" in vars(preprocessing)
            original_tick = vars(preprocessing).get("tick")
            source_authorizer = raw.session.store.authorize
            original_source_ctx = source_authorizer._ctx
            original_operation = source_authorizer._operation

            def current_read_context():
                if processing.scope_guard is not None:
                    processing.scope_guard()
                raw_cur = getattr(runtime.sources, "_context", None)
                if (
                    raw_cur is not None
                    and not getattr(raw_cur, "ingest_only", False)
                    and hasattr(raw.adapter, "renew_queued_envelope")
                    and getattr(raw_cur, "envelope", None) is not None
                    and hasattr(raw.adapter, "clock")
                ):
                    from xcsoa_runtime.auth import utc_ms as _f0_utc_ms
                    now_c = _f0_utc_ms(raw.adapter.clock)
                    if now_c >= int(getattr(raw_cur, "expires_at", 0)) - 15_000:
                        max_age = max(
                            1_800_000,
                            int(raw.adapter.admission.expires_at_ms - raw_cur.envelope.authenticated_at),
                        )
                        fresh_env = raw.adapter.renew_queued_envelope(raw_cur.envelope, max_queue_age_ms=max_age)
                        fresh = fence.begin(fresh_env, raw.adapter)
                        if (
                            fresh.member_id != raw_cur.member_id
                            or fresh.conversation_ref != raw_cur.conversation_ref
                            or fresh.audience_ref != raw_cur.audience_ref
                            or fresh.purpose != raw_cur.purpose
                        ):
                            raise PermissionError("PREPROCESSING_CONTEXT_RENEWAL_SCOPE_MISMATCH")
                        ports.sources.require(fresh, "READ")
                        runtime.sources.set_context(fresh)
                current = runtime.sources.context()
                source_authorizer.expect(current)
                feed.ctx = current
                return current

            def restore_borrowed():
                ports.sources._context = original_ctx
                feed.ctx = original_feed_ctx
                source_authorizer.expect(original_source_ctx, operation=original_operation)
                preprocessing.service.retrieval_index = original_index
                if tick_present:
                    preprocessing.tick = original_tick
                else:
                    vars(preprocessing).pop("tick", None)
                coordinator.committed_intake_observer = None

            # Attachment reads existing checkpoint inputs through the borrowed L1
            # owner, which requires this exact reissued READ context.
            try:
                ports.sources.set_context(seed)
                protocol = processing.decision_protocol
                sealed_text = (ordinary_chat_only or registered_replies) and raw.storage._layout.get('seal_schema') == 'SealProposalV1'
                if sealed_text and protocol is None:
                    from xcsoa_runtime.workspace.protocols import RuntimeReadProtocol
                    protocol = RuntimeReadProtocol(assistant_live=True, light_next_call_requests=True)
                runtime = attach_runtime(
                    ports.workspace_root, authority=raw.authority, adapter=raw.adapter,
                    scope=ports.scope, initial_context=seed, provider=processing.provider,
                    directory_factory=processing.directory_factory, owner_ports=ports,
                    executor_factory=processing.executor_factory,
                    decision_protocol=protocol,
                    context_compiler_factory=processing.context_compiler_factory,
                    episode_verifier=processing.episode_verifier,
                    checkpoint_wake_owner=None if ordinary_chat_only else outbox)
            except BaseException:
                restore_borrowed()
                raise
            cleanup.callback(runtime.close)
            cleanup.callback(restore_borrowed)
            feed.ctx = seed
            receipt = attach_approved_processing_scope(
                host, ctx=seed, registration=processing.registration, shared_io_lock=shared_io_lock,
                descriptor=processing.descriptor, retrieval_root=processing.retrieval_root,
                namespace=raw.session.namespace.key, route=processing.route, scope=ports.scope,
                chat_id=source.chat_id, member_id=seed.member_id, runtime=runtime,
                storage=raw.storage, coordinator=coordinator, preprocessing=preprocessing,
                service=preprocessing.service, source_feed=feed, executor=processing.executor,
                authorization_for=preprocessing.authorization_for, context_provider=current_read_context,
                embedding_profile=processing.embedding_profile, embedding_studio_control=processing.embedding_studio_control,
                resident_poll=processing.resident_poll)
            binding = host._bindings[ports.scope]
            binding.terminal_outcome_provider = processing.terminal_outcome_provider
            cleanup.callback(binding.retrieval_index.store.close)

            def withdraw_processing():
                coordinator.committed_intake_observer = None
                job = binding.preprocessing_binding
                _detach_own_preprocessing_binding(runtime.controller, preprocessing.feed_id, job)
                if job.future is not None and not job.future.cancelled():
                    job.future.result()
                host._bindings.pop(ports.scope)
                host._by_chat_member.pop((binding.chat_id, binding.member_id))
                scopes = host._by_chat[binding.chat_id]
                scopes.remove(binding)
                if not scopes:
                    host._by_chat.pop(binding.chat_id)

            if not receipt.attached_here:
                raise LiveIngestError("R3_ORIGINAL_PREPROCESSING_ATTACHMENT_REQUIRED")
            cleanup.callback(withdraw_processing)
            if sealed_text:
                runtime.enable_ingress_seals()
                def release_seal_owner():
                    if raw.storage._seal_host is host and len(host._bindings) == 1:
                        raw.storage._seal_host = None
                cleanup.callback(release_seal_owner)

            def admit_committed(capture_ctx, intake, reply_gate):
                held = {"status": "CAPTURE_ONLY", "work_id": None, "model_calls": 0,
                        "work_requested": False, "outbox_dispatched": False}
                if (capture_ctx.ingest_only
                        or (intake.get("state") not in ("APPLIED", "PARTIAL")
                            and not (sealed_text and intake.get("state") == "WAITING_SEAL"))
                        or RuntimeScope.from_context(capture_ctx) != ports.scope):
                    return held

                message = capture_ctx.envelope.message
                if (getattr(message, "payload_hash_domain", None) == "FEISHU_HISTORY_ROW_SHA256"
                        and not message.history_reply_enabled):
                    # No Workspace terminal claim before a later human decision.
                    # The caller separately notifies F0 of the durable source.
                    return held
                choice = message.body_text.strip() if message.raw_content_type == "text" else ""
                group_feedback = (
                    capture_ctx.chat_type == "group"
                    and getattr(host.intake_callback, "group_work_status_feedback", False) is True
                    and reply_sender is not None and host.reply_sender is reply_sender.sender
                    and choice in ("解决了", "没解决", "找错了")
                )
                if group_feedback:
                    # Neither a bare choice nor a replay should enter the model
                    # path. A signed reply must point directly at the receipt.
                    if (intake["state"] != "APPLIED" or not message.parent_id or not message.root_id
                            or reply_gate.gate_reason == "DUPLICATE_EVENT_REPLY_SUPPRESSED"):
                        return held
                elif not reply_gate.reply_allowed:
                    return held

                with binding.io_lock:
                    try:
                        read = fence.begin(capture_ctx.envelope, raw.adapter)
                        runtime.sources.require(read, "READ")
                    except (AccessDenied, GovernanceFenceError, ValueError, sqlite3.Error):
                        return {**held, "reason": "CURRENT_READ_REQUIRED"}
                    if (reply_gate.gate_reason == 'REGISTERED_GROUP_FOLLOWUP'
                            and coordinator.group_followup.pending()):
                        # This member's durable candidate cannot interrupt or revise an active Task.
                        return {**held, 'status': 'GROUP_FOLLOWUP_PENDING', 'group_followup_pending': True}
                    if not group_feedback:
                        feed.ctx = read
                        return read

                    from xcsoa_runtime.workspace.storage import digest

                    controller = runtime.controller
                    try:
                        reply_ctx = host._verify_reply_authority(binding, read)
                        history = outbox.history(reply_ctx, operation="CAPTURE_REPLY")
                        matches = [row for row in history["rows"]
                                   if row["provider_message_id"] == message.parent_id]
                        if not history["complete"] or len(matches) != 1:
                            return held
                        row = matches[0]
                        if (row["state"] != "SENT" or row["action_state"] != "SUCCEEDED"
                                or row["attempt"] != 1 or row["subject_id"] != read.member_id):
                            return held
                        intent = outbox._intent(row)
                        prefix = "work_reply_"
                        if not intent.object_id.startswith(prefix):
                            return held
                        work_id = intent.object_id.removeprefix(prefix)
                        work = controller.works.get(work_id)
                        work_ctx = controller._external_contexts.get(work_id)
                        if (work is None or work_ctx is None or work["state"] != "DONE"
                                or work["revision"] != intent.object_version
                                or RuntimeScope.from_context(work_ctx) != ports.scope
                                or intent.recipient_binding_id != getattr(
                                    reply_ctx, "recipient_binding_id", reply_ctx.binding.binding_id)
                                or intent.audience_ref != binding.chat_id
                                or intent.payload_ref != f"payload_{work_id}"
                                or intent.payload_hash != digest({
                                    "work_id": work_id,
                                    "answer": (work.get("result") or {}).get("answer"),
                                    "chat_id": binding.chat_id,
                                })):
                            return held
                        source_message = work_ctx.envelope.message.message_id

                        def feedback_in_time():
                            # On the original SENT/SUCCEEDED row these two
                            # timestamps both come from M11's provider result.
                            confirmed_at = row["updated_at"]
                            work_at = work_ctx.envelope.message.create_time
                            received_at = read.envelope.authenticated_at
                            now = clock_ms()
                            times = (
                                work_at, confirmed_at, message.create_time, message.event_source_time_ms,
                                received_at, now, work_ctx.expires_at, read.expires_at,
                            )
                            # Group feedback uses the original authorities'
                            # remaining lifetimes. The private GO card window
                            # is not a group policy.
                            return (all(type(value) is int and value > 0 for value in times)
                                    and confirmed_at == row["action_updated_at"]
                                    and work_at <= confirmed_at <= message.create_time
                                    <= message.event_source_time_ms <= received_at <= now
                                    < min(work_ctx.expires_at, read.expires_at))

                        if not feedback_in_time():
                            return held

                        def terminal_source():
                            saved_ctx, saved_op = source_authorizer._ctx, source_authorizer._operation
                            try:
                                source_authorizer.expect(read)
                                anchor = runtime.sources.reference(read, source_message)
                            finally:
                                source_authorizer.expect(saved_ctx, operation=saved_op)
                            anchor.pop("source_version")
                            return anchor

                        anchor = terminal_source()
                        if anchor not in intent.source_bindings:
                            return held

                        def current():
                            if not feedback_in_time():
                                return False
                            runtime.sources.require(read, "READ")
                            current_reply = host._verify_reply_authority(binding, read)
                            current_history = outbox.history(current_reply, operation="CAPTURE_REPLY")
                            current_matches = [entry for entry in current_history["rows"]
                                               if entry["provider_message_id"] == message.parent_id]
                            return (current_history["complete"] and current_matches == [row]
                                    and terminal_source() == anchor)

                        feedback = controller.feedback(
                            choice, ctx=read, current=current,
                            text_reply={
                                "work_id": work_id, "work_revision": intent.object_version,
                                "outbox_id": row["outbox_id"], "intent_sha256": row["input_hash"],
                                "source": anchor,
                            },
                        )
                    except (AccessDenied, GovernanceFenceError, PermissionError, ValueError, sqlite3.Error):
                        # Neither a failed current read nor an unresolvable
                        # parent is authority to create an unrelated Work.
                        return held
                    return {**held, "status": "FEEDBACK_" + feedback["status"]}

            # Keep the registered reader and the writer bound to the same bridge.
            # The callback still requires a newly issued READ before any Work admission.
            binding.bridge._registered_admission = (binding.io_lock, admit_committed)
            cleanup.callback(setattr, binding.bridge, "_registered_admission", None)

        yield host
    finally:
        with host._lock:
            if shared_chat_host is None:
                host._r3_closing = True
            if any(entry["state"] in ("STARTING", "STARTED")
                   for entry in host._live_transport_store().values()):
                # Caller-owned consumer: defer cleanup to confirmed detach.
                host._r3_cleanup = cleanup
                raise LiveIngestError("LIVE_TRANSPORT_MUST_STOP_FIRST")
        cleanup.close()


# ---------------------------------------------------------------------------
# W19-HOST-06: bounded replay of the original pending recovery
# ---------------------------------------------------------------------------
#
# The original L1 owner already knows how to finish a pending observation
# (``FiveTypeStorage.bind_pending``) and already exposes the committed change
# feed (``changes_since``). What was missing is a Host maintenance edge that
# (a) only fires for a legally committed M03 revision that is still current,
# (b) obtains a *fresh* original context for exactly that sender, (c) calls the
# original ``recover`` once, and (d) wakes downstream only for changes that the
# feed actually reports as new.
#
# It never writes a body: the only bytes that can be committed here are the ones
# the original retention already holds. A metadata-only observation therefore
# stays NEEDS_RECAPTURE instead of being filled in with a sample text.
RECOVERY_SCHEMA = "W19_SENDER_RECOVERY_V1"
RECOVERY_MAX_RESULTS = 512


def _receipt_value(receipt, name):
    """Read one field from a CommitResult-like object or from its dict form."""
    if type(receipt) is dict:
        return receipt.get(name)
    return getattr(receipt, name, None)


def _revision_affected_members(description) -> set:
    """Member ids the original M03 revision says it touched."""
    refs = set()
    event = description.get("event") if type(description) is dict else None
    affected = event.get("affected") if type(event) is dict else None
    for item in affected or ():
        if type(item) is not dict:
            continue
        for name in ("member_id", "scope_id"):
            value = item.get(name)
            if type(value) is str and value:
                refs.add(value)
    return refs


def _identity_space(ref):
    """The part of an external id before its first separator (``ou`` in ``ou_…``)."""
    if type(ref) is not str or "_" not in ref:
        return ""
    return ref.split("_", 1)[0]


def _ctx_namespace(ctx):
    """The original binding identities the context was issued under, if exposed."""
    candidates = (getattr(ctx, "binding", None),
                  getattr(getattr(ctx, "envelope", None), "binding", None))
    for binding in candidates:
        if binding is None:
            continue
        values = tuple(getattr(binding, name, None) for name in
                       ("provider", "binding_id", "tenant_id", "app_id"))
        if all(type(value) is str and value for value in values):
            return values
    return None


def _observation_prior_ref(storage, observation_ref):
    """Read the original journal row's prior_ref; never invent one."""
    reader = getattr(storage, "_observation", None)
    if not callable(reader) or type(observation_ref) is not str or not observation_ref:
        return None, "UNAVAILABLE"
    try:
        saved = json.loads(reader(observation_ref)["observation_json"])
    except Exception:                              # noqa: BLE001
        return None, "UNAVAILABLE"
    prior = saved.get("prior_observation_ref")
    if type(prior) is str and prior:
        return prior, "READ_FROM_ORIGINAL_OBSERVATION"
    return None, "NO_PRIOR"


@dataclass(frozen=True)
class SenderRecoveryReceipt:
    """One bounded recovery attempt; every value is an original fact or None."""

    sender_ref: str
    chat_id: str
    source_ref: str
    namespace: tuple
    epoch: int
    revision_id: int
    trigger_status: str
    status: str
    observations: tuple
    cursor_before: int
    cursor_after: int
    new_change_keys: tuple
    new_change_count: int
    notified: int
    notification_state: str
    attribution: str
    ctx_ingest_only: bool
    ctx_expiry_state: str
    fabricated_body: bool = False
    schema: str = RECOVERY_SCHEMA

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "sender_ref": self.sender_ref,
            "chat_id": self.chat_id,
            "source_ref": self.source_ref,
            "namespace": list(self.namespace),
            "epoch": self.epoch,
            "revision_id": self.revision_id,
            "trigger_status": self.trigger_status,
            "status": self.status,
            "observations": list(self.observations),
            "cursor_before": self.cursor_before,
            "cursor_after": self.cursor_after,
            "new_change_keys": list(self.new_change_keys),
            "new_change_count": self.new_change_count,
            "notified": self.notified,
            "notification_state": self.notification_state,
            "attribution": self.attribution,
            "ctx_ingest_only": self.ctx_ingest_only,
            "ctx_expiry_state": self.ctx_expiry_state,
            "fabricated_body": False,
            "note": ("One original recover call for one sender. States are the "
                     "original APPLIED/PENDING_*/NEEDS_RECAPTURE values; no body "
                     "is written when the original retention has none."),
        }


def _validate_recovery_inputs(storage, sender_ref, cursor, notify, registration):
    session = getattr(storage, "session", None)
    if session is None or not callable(getattr(storage, "recover", None)) or not callable(getattr(storage, "changes_since", None)):
        raise LiveIngestError("RECOVERY_STORAGE_REQUIRED")
    if not _identifier(sender_ref):
        raise LiveIngestError("RECOVERY_SENDER_REQUIRED")
    if type(cursor) is not int or cursor < 0:
        raise LiveIngestError("RECOVERY_CURSOR_INVALID")
    if notify is not None and not callable(notify):
        raise LiveIngestError("RECOVERY_NOTIFY_NOT_CALLABLE")
    connection = getattr(registration, "connection", None)
    if connection is None or not callable(getattr(registration, "describe_revision", None)):
        raise LiveIngestError("RECOVERY_REGISTRATION_REQUIRED")
    return session, connection


def _validate_recovery_receipt_fields(revision_receipt):
    trigger_status = _receipt_value(revision_receipt, "status")
    if trigger_status is None:
        raise LiveIngestError("REVISION_RECEIPT_REQUIRED")
    if trigger_status != "COMMITTED":
        raise LiveIngestError("REVISION_NOT_COMMITTED:" + str(trigger_status))
    revision_id = _receipt_value(revision_receipt, "revision_id")
    receipt_epoch = _receipt_value(revision_receipt, "policy_epoch")
    if type(revision_id) is not int or revision_id < 1 or type(receipt_epoch) is not int:
        raise LiveIngestError("REVISION_RECEIPT_INVALID")
    return trigger_status, revision_id, receipt_epoch


def _validate_recovery_revision_epoch(revision_receipt, registration, connection, session):
    from m03_registration.governance import current_epoch
    trigger_status, revision_id, receipt_epoch = _validate_recovery_receipt_fields(revision_receipt)
    epoch = int(current_epoch(connection))
    if receipt_epoch != epoch:
        raise LiveIngestError("STALE_EPOCH:%s!=%s" % (receipt_epoch, epoch))
    try:
        description = registration.describe_revision(revision_id)
    except Exception:                              # noqa: BLE001
        raise LiveIngestError("REVISION_UNKNOWN:" + str(revision_id)) from None
    _check_revision_row_and_session_epoch(description, revision_id, epoch, session)
    return trigger_status, revision_id, epoch, description


def _check_revision_row_and_session_epoch(description, revision_id, epoch, session):
    row = description.get("revision") if type(description) is dict else None
    if type(row) is not dict:
        raise LiveIngestError("REVISION_UNKNOWN:" + str(revision_id))
    if row.get("status") != "COMMITTED":
        raise LiveIngestError("REVISION_NOT_COMMITTED:" + str(row.get("status")))
    if int(row.get("policy_epoch") or 0) != epoch:
        raise LiveIngestError("STALE_EPOCH:%s!=%s" % (row.get("policy_epoch"), epoch))
    session_epoch = getattr(session, "policy_epoch", None)
    if session_epoch is not None and str(session_epoch) != str(epoch):
        raise LiveIngestError("SESSION_EPOCH_STALE:%s!=%s" % (session_epoch, epoch))


def _extract_recovery_session_binding(session):
    ns_obj = getattr(session, "namespace", None)
    namespace = tuple(ns_obj.key) if ns_obj is not None else ()
    chat_id = getattr(session, "chat_id", None)
    source_ref = getattr(session, "source_ref", None)
    if not namespace or type(chat_id) is not str or type(source_ref) is not str:
        raise LiveIngestError("RECOVERY_SESSION_INCOMPLETE")
    return namespace, chat_id, source_ref


def _resolve_recovery_attribution(description, sender_ref: str) -> str:
    affected = _revision_affected_members(description)
    if sender_ref in affected:
        return "MATCHED"
    if not affected:
        return "UNATTRIBUTED"
    if _identity_space(sender_ref) in {_identity_space(item) for item in affected}:
        raise LiveIngestError("REVISION_SENDER_MISMATCH:" + sender_ref)
    return "OTHER_ID_SPACE_ONLY"


def _validate_recovery_ingest_context(ctx_provider, sender_ref, chat_id, namespace, session):
    ctx = ctx_provider(sender_ref) if callable(ctx_provider) else None
    if ctx is None:
        raise LiveIngestError("CURRENT_INGEST_CONTEXT_REQUIRED")
    if getattr(ctx, "member_id", None) != sender_ref:
        raise LiveIngestError("CTX_SENDER_MISMATCH")
    if getattr(ctx, "conversation_ref", None) != chat_id:
        raise LiveIngestError("CTX_SOURCE_MISMATCH")
    ctx_ns = _ctx_namespace(ctx)
    if ctx_ns is not None and tuple(ctx_ns) != namespace:
        raise LiveIngestError("CTX_NAMESPACE_MISMATCH")
    return ctx, _verify_recovery_ctx_expiry(ctx, session)


def _verify_recovery_ctx_expiry(ctx, session) -> str:
    now_ms = getattr(getattr(session, "clock", None), "now_ms", None)
    expires_at = getattr(ctx, "expires_at", None)
    if callable(now_ms) and type(expires_at) is int:
        if expires_at <= int(now_ms()):
            raise LiveIngestError("STALE_CTX:%s<=%s" % (expires_at, int(now_ms())))
        return "CURRENT"
    return "UNVERIFIED"


def _classify_recovery_observations_status(storage, ctx, observations) -> str:
    if not observations:
        pending = getattr(storage, "_recovery_pending", None)
        return "PENDING" if (callable(pending) and pending(ctx)) else "NO_PENDING"
    states = {item.get("state") for item in observations}
    if "APPLIED" in states:
        return "APPLIED"
    if "NEEDS_RECAPTURE" in {item.get("content_state") for item in observations}:
        return "NEEDS_RECAPTURE"
    if any(str(state).startswith("PENDING") or state == "PARTIAL" for state in states):
        return "PENDING"
    return "HOLD"


def recover_sender_after_approved_revision(storage, ctx_provider, *, sender_ref,
                                           revision_receipt, registration,
                                           cursor=0, notify=None):
    """Replay the original pending recovery once for one sender (`<= 12` AST branches, 0 `elif`)."""
    session, connection = _validate_recovery_inputs(storage, sender_ref, cursor, notify, registration)
    trigger_status, revision_id, epoch, description = _validate_recovery_revision_epoch(
        revision_receipt, registration, connection, session,
    )
    namespace, chat_id, source_ref = _extract_recovery_session_binding(session)
    attribution = _resolve_recovery_attribution(description, sender_ref)
    ctx, expiry_state = _validate_recovery_ingest_context(ctx_provider, sender_ref, chat_id, namespace, session)

    raw_results = storage.recover(ctx)
    if type(raw_results) is not list:
        raise LiveIngestError("RECOVERY_RESULT_INVALID")
    observations = []
    for item in raw_results[:RECOVERY_MAX_RESULTS]:
        if type(item) is not dict:
            continue
        ref = item.get("observation_ref")
        prior_ref, prior_state = _observation_prior_ref(storage, ref)
        observations.append({
            "observation_ref": ref,
            "state": item.get("state"),
            "content_state": item.get("content_state"),
            "operation_id": item.get("operation_id"),
            "observation_sequence": item.get("observation_sequence"),
            "reason": item.get("reason"),
            "prior_observation_ref": prior_ref,
            "prior_ref_state": prior_state,
        })

    cursor_after, events = storage.changes_since(cursor)
    events = list(events)
    change_keys = tuple(event.get("event_key") for event in events)
    notified = 0
    notification_state = "NOT_CONFIGURED"
    if notify is not None:
        notification_state = "NONE_NEW" if not events else "DELIVERED"
        for event in events:
            notify(event)
            notified += 1

    status = _classify_recovery_observations_status(storage, ctx, observations)
    return SenderRecoveryReceipt(
        sender_ref=sender_ref, chat_id=chat_id, source_ref=source_ref,
        namespace=namespace, epoch=epoch, revision_id=revision_id,
        trigger_status=trigger_status, status=status,
        observations=tuple(observations), cursor_before=cursor,
        cursor_after=cursor_after,
        new_change_keys=change_keys, new_change_count=len(events),
        notified=notified, notification_state=notification_state,
        attribution=attribution,
        ctx_ingest_only=bool(getattr(ctx, "ingest_only", False)),
        ctx_expiry_state=expiry_state)


def main(argv=None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="W11 live ingest into CB3 Raw")
    parser.add_argument("--seconds", type=int, default=45)
    parser.add_argument("--json-out", default=None)
    # A plan is pure configuration validation. Live ingest is a separate,
    # explicit opt-in; no argument combination silently starts production.
    parser.add_argument("--plan-only", action="store_true")
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--manifest", default=None)
    args = parser.parse_args(argv)
    if args.plan_only and args.live:
        parser.error("--plan-only and --live are mutually exclusive")
    if not args.plan_only and not args.live:
        parser.error("explicit --plan-only or --live is required")
    if args.plan_only:
        if not args.manifest:
            parser.error("--manifest is required with --plan-only")
        plan = plan_only(args.manifest)
        text = json.dumps(plan, indent=2, ensure_ascii=False)
        if args.json_out:
            Path(args.json_out).write_text(text)
        print(text)
        return 0 if plan["status"] == "READY_TO_ASSEMBLE" else 4
    receipt = run(seconds=args.seconds)
    text = json.dumps(receipt, indent=2, ensure_ascii=False)
    if args.json_out:
        Path(args.json_out).write_text(text)
    print(text)
    return 0 if receipt.get("committed") else 3


# ---------------------------------------------------------------------------
# Message classification (W11b item 4)
# ---------------------------------------------------------------------------
GROUP_PLAIN = "GROUP_PLAIN"
GROUP_MENTION = "GROUP_MENTION"
P2P = "P2P"
THREAD_REPLY = "THREAD_REPLY"
SYSTEM = "SYSTEM"
UNSUPPORTED = "UNSUPPORTED"

SUPPORTED_TYPES = frozenset({"text", "post", "file", "image", "audio", "media"})


_SUPPORTED_CLASSIFY_REASON_TABLE = {
    ("p2p", False, False, False, False): (P2P, "PRIVATE_REACTIVE"),
    ("p2p", True, False, False, False): (P2P, "PRIVATE_REACTIVE"),
    ("group", True, True, False, False): (THREAD_REPLY, "THREAD_MENTION"),
    ("group", True, True, True, False): (THREAD_REPLY, "THREAD_MENTION"),
    ("group", True, True, False, True): (THREAD_REPLY, "THREAD_MENTION"),
    ("group", True, True, True, True): (THREAD_REPLY, "THREAD_MENTION"),
    ("group", True, False, True, False): (THREAD_REPLY, "THREAD_QUOTE_BOT"),
    ("group", True, False, True, True): (THREAD_REPLY, "THREAD_QUOTE_BOT"),
    ("group", True, False, False, True): (THREAD_REPLY, "THREAD_TOPIC_FOLLOWUP"),
    ("group", True, False, False, False): (THREAD_REPLY, "THREAD_SILENT"),
    ("group", False, True, False, False): (GROUP_MENTION, "BOT_MENTION"),
    ("group", False, True, True, False): (GROUP_MENTION, "BOT_MENTION"),
    ("group", False, True, False, True): (GROUP_MENTION, "BOT_MENTION"),
    ("group", False, True, True, True): (GROUP_MENTION, "BOT_MENTION"),
    ("group", False, False, True, False): (GROUP_PLAIN, "THREAD_QUOTE_BOT"),
    ("group", False, False, False, True): (GROUP_PLAIN, "THREAD_TOPIC_FOLLOWUP"),
    ("group", False, False, False, False): (GROUP_PLAIN, "SILENT_INGEST"),
}


def _classify_supported_via_wake_table(
    *,
    chat_type: str,
    message_type: str,
    thread_id: Any,
    root_id: Any,
    parent_id: Any,
    mentioned: bool,
    parent_is_bot: bool,
    root_is_bot: bool,
    active_topic_followup: bool,
    has_companion_text: bool,
    chat_id: str | None,
    sender_id: str | None,
    create_time_ms: int,
) -> dict:
    from xcsoa_runtime.channels.feishu.feishu_reply_gate import (
        WakeSignature,
        compute_ungated_batch_correlation_id,
        evaluate_ingress_wake_table,
    )
    is_thread = any(x not in (None, "") for x in (thread_id, root_id, parent_id))
    is_reply_bot = bool(parent_id not in (None, "") and parent_is_bot)
    is_root_bot = bool(root_id not in (None, "") and root_is_bot)
    is_pure_media = message_type in ("file", "image", "media") and not has_companion_text
    sig = WakeSignature(
        chat_type=chat_type,
        has_explicit_bot_at=bool(mentioned),
        is_reply_to_bot_msg=is_reply_bot,
        is_under_bot_root_topic=is_root_bot,
        is_in_active_member_at_topic=bool(active_topic_followup),
        is_pure_media_or_file=is_pure_media,
    )
    wake_eval = evaluate_ingress_wake_table(sig)
    is_grp = chat_type != "p2p"
    norm_chat = "group" if is_grp else "p2p"
    lookup = (
        norm_chat,
        is_grp and is_thread,
        is_grp and bool(mentioned),
        is_grp and is_reply_bot,
        is_grp and bool(is_root_bot or active_topic_followup),
    )
    kind, reason = _SUPPORTED_CLASSIFY_REASON_TABLE.get(lookup, (GROUP_PLAIN, "SILENT_INGEST"))
    out = {
        "kind": kind,
        "ingest": True,
        "expensive_wake": bool(wake_eval["wake"]),
        "reason": reason,
        "wake_class": wake_eval["wake_class"],
        "hold_action": wake_eval["action"],
        "hold_window_ms": wake_eval["hold_window_ms"],
    }
    if not wake_eval["wake"] and chat_id and sender_id:
        out["batch_correlation_id"] = compute_ungated_batch_correlation_id(
            chat_id=chat_id,
            sender_id=sender_id,
            create_time_ms=create_time_ms,
            thread_id=thread_id,
            root_id=root_id,
        )
    return out


def classify_message(*, chat_type: str, message_type: str, thread_id, root_id,
                     parent_id, mentioned: bool, parent_is_bot: bool = False,
                     root_is_bot: bool = False, active_topic_followup: bool = False,
                     has_companion_text: bool = True, chat_id: str | None = None,
                     sender_id: str | None = None, create_time_ms: int = 0) -> dict:
    """Decide ingestion and wake eligibility from attested fields only.

    ``expensive_wake`` is a *candidate* flag: the Reply Gate and M03 still decide.
    A plain group message is always ingested and never wakes the model.
    """
    if message_type == "system":
        return {"kind": SYSTEM, "ingest": False, "expensive_wake": False,
                "reason": "SYSTEM_EVENT_NOT_A_MESSAGE"}
    if message_type not in SUPPORTED_TYPES:
        return {"kind": UNSUPPORTED, "ingest": False, "expensive_wake": False,
                "reason": f"MESSAGE_TYPE_UNSUPPORTED:{message_type}"}
    return _classify_supported_via_wake_table(
        chat_type=chat_type,
        message_type=message_type,
        thread_id=thread_id,
        root_id=root_id,
        parent_id=parent_id,
        mentioned=mentioned,
        parent_is_bot=parent_is_bot,
        root_is_bot=root_is_bot,
        active_topic_followup=active_topic_followup,
        has_companion_text=has_companion_text,
        chat_id=chat_id,
        sender_id=sender_id,
        create_time_ms=create_time_ms,
    )


def mentioned_from_payload(payload: bytes, bot_open_id: str) -> bool:
    """Structured open_id only; never a display-name or '@' text guess."""
    import json
    try:
        body = json.loads(payload.decode("utf-8"))
        mentions = body["event"]["message"].get("mentions") or []
    except Exception:
        return False
    from xcsoa_runtime.channels.feishu.feishu_sandbox import mentions_bot
    return mentions_bot(mentions, bot_open_id)


# ---------------------------------------------------------------------------
# C: a private chat is its own source, never the pilot group
# ---------------------------------------------------------------------------
def source_target_for(*, chat_type: str, chat_id: str, source_ref: str = "chat-current") -> dict:
    """Derive the Raw SourceGroup key for one conversation.

    A P2P chat must get its own ``(chat_id, source_ref)`` pair: reusing the
    department group would put private evidence into a shared Raw. The group id
    is a pure function of the namespace plus these two fields, so two different
    chats can never collide.
    """
    from xcsoa_runtime.evidence.l1.schema_bootstrap import source_group_id
    from xcsoa_runtime.workspace_prototype.l1_chat_shards import ShardNamespace

    if chat_type not in ("group", "p2p"):
        raise LiveIngestError("CHAT_TYPE_REQUIRED")
    if type(chat_id) is not str or not chat_id.startswith("oc_"):
        raise LiveIngestError("CHAT_ID_INVALID")
    namespace = ShardNamespace("FEISHU", BINDING_ID, TENANT_ID, APP_ID)
    return {"chat_type": chat_type, "chat_id": chat_id, "source_ref": source_ref,
            "group_id": source_group_id(namespace, chat_id, source_ref),
            "shared_group": chat_id == CHAT_ID}


# ---------------------------------------------------------------------------
# W19-HOST-05: inject the ONE approved M11 reply sender into the ONE Host
#
# G01 as measured on this pin: ``LivePipelineHost`` accepts ``reply_sender``, but
# no composition in the tree supplies it, so the reply branch is dead
# (``work["state"] == "DONE" and deliver_reply and self.reply_sender is not None``)
# and a finished Work's answer never reaches the original M11 Outbox. Nothing
# binds the port to the original M11, nothing states its provider profile/mode,
# and nothing prevents a synthetic callable from being presented as the real one.
#
# This section adds that single injection seam. It is deliberately not a second
# reply authority, not a second Outbox, not a second sender registry and not a
# retry scheduler:
#
# * the port stays a plain callable owned by M11. The declaration only records
#   *which* M11 owner issued it, with which provider profile and which mode, so
#   a port that cannot name them is refused instead of guessed;
# * the ONE Host is injected exactly once. A Host that already carries a
#   different port is refused instead of overwritten, and re-injecting the same
#   port is an acknowledgement rather than a write;
# * the reply context is the original M03 one. The Host's own
#   ``_verify_reply_authority`` re-issues the fresh READ/REPLY decision, and the
#   destination must be the context's own conversation, so a roster member or a
#   reactive ``OwnerReplyGrant`` can never be widened into a proactive target;
# * the request id and source refs are caller-supplied stable facts and the
#   answer is read from the completed Work, never from a clock, a random default
#   or a model. Repeating the same request therefore re-reads the original
#   Outbox row instead of reserving a second one;
# * this seam never writes an ACK. ``ack_recorded`` is always False here: an XW
#   member acknowledgement is a different fact that only a real provider
#   response can create, and an UNKNOWN delivery is reported, never re-sent.
# ---------------------------------------------------------------------------
REPLY_SENDER_SCHEMA = "W19_APPROVED_REPLY_SENDER_V1"
REPLY_INJECTION_SCHEMA = "W19_HOST_REPLY_SENDER_INJECTION_V1"
REPLY_DISPATCH_SCHEMA = "W19_HOST_APPROVED_REPLY_V1"
REPLY_SENDER_FIELDS = frozenset({
    "schema", "sender_ref", "provider", "provider_profile", "provider_mode",
    "m11_owner_ref", "binding_reference", "policy_profile", "policy_epoch",
    "chat_id",
})
REPLY_SENDER_MODES = frozenset({"REACTIVE"})
PROACTIVE_REPLY_MODE = "PROACTIVE"
REPLY_SOURCE_REF_KEYS = ("source_ref", "material_ref", "ref", "artifact_ref")
REPLY_SOURCE_HASH_KEYS = ("content_sha256", "material_sha256", "sha256")


@dataclass(frozen=True)
class ApprovedReplySender:
    """The ONE original M11 reply port plus the declaration of what it is.

    ``sender`` is the original callable and is never copied, wrapped, proxied or
    re-issued here. ``to_dict()`` deliberately omits it: a declaration is
    auditable data, a port is a live capability.
    """

    sender: Any
    sender_ref: str
    provider: str
    provider_profile: str
    provider_mode: str
    m11_owner_ref: str
    binding_reference: str
    policy_profile: str
    policy_epoch: int
    chat_id: str

    def to_dict(self) -> dict:
        return {
            "schema": REPLY_SENDER_SCHEMA,
            "sender_ref": self.sender_ref,
            "provider": self.provider,
            "provider_profile": self.provider_profile,
            "provider_mode": self.provider_mode,
            "m11_owner_ref": self.m11_owner_ref,
            "binding_reference": self.binding_reference,
            "policy_profile": self.policy_profile,
            "policy_epoch": self.policy_epoch,
            "chat_id": self.chat_id,
        }


def _reply_sender_ref(declaration: dict) -> str:
    facts = {name: declaration[name] for name in sorted(REPLY_SENDER_FIELDS)
             if name not in ("schema", "sender_ref")}
    body = json.dumps(facts, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")
    return "reply-" + hashlib.sha256(body).hexdigest()[:32]


def approved_reply_sender_for(declaration, *, sender, expected_provider=None,
                              expected_binding_reference=None,
                              expected_policy_profile=None,
                              expected_chat_id=None,
                              policy_epoch=None, connection=None,
                              fence=None) -> ApprovedReplySender:
    """Validate one M11 sender declaration before any Host is touched.

    Every mismatch is refused by name here, so the caller learns which fact is
    wrong instead of discovering it during a send. ``policy_epoch`` (when given)
    must be the caller's current original M03 epoch: a sender declared against a
    superseded policy is stale, not merely older.

    W19-HOST-05: when the caller passes the Owner's own ``connection`` the epoch
    is read here, under the bounded M03 lock, instead of being taken on trust.
    A supplied ``policy_epoch`` that disagrees with that read is refused rather
    than silently overriding it, and an unreadable epoch is a typed refusal -
    never an implicit 1, which would make a stale declaration look current.
    """
    if type(declaration) is not dict:
        raise LiveIngestError("REPLY_SENDER_DECLARATION_REQUIRED")
    secret = _secret_key_path(declaration)
    if secret is not None:
        raise LiveIngestError("SECRET_FIELD_REJECTED:" + secret)
    if declaration.get("schema") != REPLY_SENDER_SCHEMA:
        raise LiveIngestError("REPLY_SENDER_SCHEMA_REQUIRED")
    unknown = sorted(str(key) for key in declaration if key not in REPLY_SENDER_FIELDS)
    if unknown:
        raise LiveIngestError("REPLY_SENDER_UNKNOWN_FIELD:" + unknown[0])
    missing = sorted(REPLY_SENDER_FIELDS - set(declaration) - {"sender_ref"})
    if missing:
        raise LiveIngestError("REPLY_SENDER_FIELD_REQUIRED:" + missing[0])
    if not callable(sender):
        raise LiveIngestError("ORIGINAL_M11_REPLY_SENDER_REQUIRED")

    provider = declaration.get("provider")
    if not _identifier(provider):
        raise LiveIngestError("REPLY_SENDER_PROVIDER_REQUIRED")
    if expected_provider is not None and provider != expected_provider:
        raise LiveIngestError("REPLY_SENDER_PROVIDER_MISMATCH")
    profile = declaration.get("provider_profile")
    if not _identifier(profile):
        raise LiveIngestError("REPLY_PROVIDER_PROFILE_REQUIRED")

    mode = declaration.get("provider_mode")
    if not _identifier(mode):
        raise LiveIngestError("REPLY_PROVIDER_MODE_REQUIRED")
    if mode == PROACTIVE_REPLY_MODE:
        # A proactive target is a different capability with its own accepted
        # policy; a reply port can never be relabelled into one.
        raise LiveIngestError("PROACTIVE_REPLY_MODE_NOT_APPROVED")
    if mode not in REPLY_SENDER_MODES:
        raise LiveIngestError("REPLY_PROVIDER_MODE_UNSUPPORTED")

    owner_ref = declaration.get("m11_owner_ref")
    if not _identifier(owner_ref):
        raise LiveIngestError("ORIGINAL_M11_OWNER_REF_REQUIRED")
    binding_reference = declaration.get("binding_reference")
    if not _identifier(binding_reference):
        raise LiveIngestError("REPLY_SENDER_BINDING_REFERENCE_REQUIRED")
    if (expected_binding_reference is not None
            and binding_reference != expected_binding_reference):
        raise LiveIngestError("REPLY_SENDER_BINDING_MISMATCH")
    policy_profile = declaration.get("policy_profile")
    if not _identifier(policy_profile):
        raise LiveIngestError("REPLY_POLICY_PROFILE_REQUIRED")
    if expected_policy_profile is not None and policy_profile != expected_policy_profile:
        raise LiveIngestError("REPLY_POLICY_PROFILE_MISMATCH")

    declared_epoch = declaration.get("policy_epoch")
    if type(declared_epoch) is not int or declared_epoch < 1:
        raise LiveIngestError("REPLY_POLICY_EPOCH_REQUIRED")
    if connection is not None:
        # The Owner's own read wins, and an unreadable epoch refuses here.
        current = policy_epoch_for(connection, fence=fence,
                                   operation="REPLY_EPOCH_READ")
        if policy_epoch is not None and policy_epoch != current:
            raise LiveIngestError(
                "REPLY_POLICY_EPOCH_DISAGREES_WITH_OWNER:%s!=%s"
                % (policy_epoch, current))
        policy_epoch = current
    if policy_epoch is not None and declared_epoch != policy_epoch:
        raise LiveIngestError("REPLY_POLICY_EPOCH_STALE")

    chat_id = declaration.get("chat_id")
    if not _identifier(chat_id) or not chat_id.startswith("oc_"):
        raise LiveIngestError("REPLY_SENDER_CHAT_REQUIRED")
    if expected_chat_id is not None and chat_id != expected_chat_id:
        raise LiveIngestError("REPLY_SENDER_CHAT_MISMATCH")

    sender_ref = declaration.get("sender_ref")
    if sender_ref is None:
        sender_ref = _reply_sender_ref(declaration)
    elif not _identifier(sender_ref):
        raise LiveIngestError("REPLY_SENDER_REF_INVALID")

    return ApprovedReplySender(
        sender=sender, sender_ref=sender_ref, provider=provider,
        provider_profile=profile, provider_mode=mode, m11_owner_ref=owner_ref,
        binding_reference=binding_reference, policy_profile=policy_profile,
        policy_epoch=declared_epoch, chat_id=chat_id)


def inject_approved_reply_sender(host, approved, *, expected_chat_id=None) -> dict:
    """Install the ONE approved M11 sender on the ONE Host, exactly once.

    The Host keeps accepting ``reply_sender=`` at construction time; this seam is
    for the existing Host built without one. It never builds a Host, never opens
    an Outbox and never replaces a port that is already installed: a second
    sender would be a second truth about who speaks for this scope.
    """
    from xcsoa_runtime.workspace.live_pipeline_host import LivePipelineHost

    if type(approved) is not ApprovedReplySender:
        raise LiveIngestError("APPROVED_REPLY_SENDER_REQUIRED")
    if type(host) is not LivePipelineHost:
        raise LiveIngestError("ORIGINAL_HOST_REQUIRED")
    if not callable(approved.sender):
        raise LiveIngestError("ORIGINAL_M11_REPLY_SENDER_REQUIRED")
    if expected_chat_id is not None and approved.chat_id != expected_chat_id:
        raise LiveIngestError("REPLY_SENDER_CHAT_MISMATCH")

    installed = host.reply_sender
    if installed is approved.sender:
        state = "ALREADY_INJECTED"
    elif installed is not None:
        raise LiveIngestError("REPLY_SENDER_ALREADY_INSTALLED")
    else:
        host.reply_sender = approved.sender
        state = "INJECTED"
    return {
        "schema": REPLY_INJECTION_SCHEMA,
        "state": state,
        "installed_this_call": state == "INJECTED",
        "host_type": type(host).__name__,
        "bound_scope_count": len(getattr(host, "_bindings", {}) or {}),
        "sender": approved.to_dict(),
        "note": ("The port itself is unchanged and still owned by M11. This "
                 "seam records the injection only; it creates no Outbox row, "
                 "sends nothing and cannot re-label a synthetic port as LIVE."),
    }


def _require_stable_source_bindings(source_bindings) -> tuple:
    if type(source_bindings) is not tuple or not 1 <= len(source_bindings) <= 128:
        raise LiveIngestError("STABLE_SOURCE_BINDINGS_REQUIRED")
    for item in source_bindings:
        if type(item) is not dict or not item:
            raise LiveIngestError("STABLE_SOURCE_BINDINGS_REQUIRED")
        refs = [item[key] for key in REPLY_SOURCE_REF_KEYS if key in item]
        hashes = [item[key] for key in REPLY_SOURCE_HASH_KEYS if key in item]
        if (not refs or not hashes
                or any(type(value) is not str or not value for value in refs)
                or any(not _hex(value, 64) for value in hashes)
                or any(type(item[key]) is not int or item[key] < 1
                       for key in ("source_version", "message_revision") if key in item)):
            raise LiveIngestError("STABLE_SOURCE_BINDINGS_REQUIRED")
    return tuple(dict(item) for item in source_bindings)


def dispatch_approved_reply(host, approved, *, scope, work_id, request_id,
                            source_bindings, ctx=None, destination_ref=None,
                            expected_chat_id=None) -> dict:
    """Hand one finished Work's answer to the original M11 Outbox, once.

    The only write is ``LivePipelineHost._dispatch_reply_outbox`` - the existing
    single reply path - which reserves/claims/attempts and records the original
    receipt. This function adds no attempt, no second intent, no ACK and no
    re-send; it only refuses everything that would widen the reply scope.
    """
    from contextlib import nullcontext
    from xcsoa_runtime.workspace.live_pipeline_host import LivePipelineHost

    if type(approved) is not ApprovedReplySender:
        raise LiveIngestError("APPROVED_REPLY_SENDER_REQUIRED")
    if type(host) is not LivePipelineHost:
        raise LiveIngestError("ORIGINAL_HOST_REQUIRED")
    if host.reply_sender is not approved.sender:
        # No approved port on this Host means no reply capability at all: report
        # NOT_CONFIGURED rather than inventing a synthetic receipt.
        raise LiveIngestError("REPLY_SENDER_NOT_CONFIGURED")
    if not _identifier(work_id):
        raise LiveIngestError("WORK_ID_REQUIRED")
    if not _identifier(request_id):
        # A stable request id is business identity; a per-call random default
        # would turn every retry into a new Outbox row.
        raise LiveIngestError("STABLE_REPLY_REQUEST_ID_REQUIRED")

    binding = (getattr(host, "_bindings", {}) or {}).get(scope)
    if binding is None:
        raise LiveIngestError("NO_BOUND_RUNTIME_FOR_SCOPE")
    if expected_chat_id is not None and approved.chat_id != expected_chat_id:
        raise LiveIngestError("REPLY_SENDER_CHAT_MISMATCH")
    if approved.chat_id != binding.chat_id:
        raise LiveIngestError("REPLY_SENDER_CHAT_MISMATCH")

    # Use the same original scope lock as dispatch_work and F0 for an R3
    # reply. Its current context and Outbox admission read the Owner's shared
    # M03 connection. Legacy wrappers keep their existing entry contract.
    active = binding.io_lock if getattr(host, "_r3_coordinator", None) is not None else nullcontext()
    with active:
        return _dispatch_approved_reply_in_scope(
            host, binding, approved, scope=scope, work_id=work_id, request_id=request_id,
            source_bindings=source_bindings, ctx=ctx, destination_ref=destination_ref)


def _dispatch_approved_reply_in_scope(host, binding, approved, *, scope, work_id, request_id,
                                      source_bindings, ctx, destination_ref):
    from xcsoa_runtime.auth import AuthContext
    from xcsoa_runtime.workspace.storage import digest

    controller = binding.runtime.controller
    work = controller.works.get(work_id)
    if work is None:
        raise LiveIngestError("WORK_NOT_FOUND_IN_SCOPE")
    if work.get("state") != "DONE":
        raise LiveIngestError("WORK_NOT_COMPLETED")
    result = work.get("result")
    answer = result.get("answer") if isinstance(result, dict) else None
    if type(answer) is not str or not answer.strip():
        raise LiveIngestError("COMPLETED_ANSWER_REQUIRED")
    authenticated = work.get("authenticated_scope")
    if authenticated is not None and authenticated != digest(list(scope.key)):
        raise LiveIngestError("TRUSTED_WORK_SCOPE_REQUIRED")

    if ctx is None:
        provider = getattr(binding, "context_provider", None)
        if not callable(provider):
            raise LiveIngestError("REPLY_CONTEXT_PROVIDER_REQUIRED")
        ctx = provider()
    if type(ctx) is not AuthContext:
        raise LiveIngestError("ORIGINAL_M03_REPLY_CONTEXT_REQUIRED")
    if getattr(ctx, "ingest_only", False):
        # A capture-only context can never be widened into a reply.
        raise LiveIngestError("CAPTURE_CONTEXT_CANNOT_REPLY")
    if (ctx.conversation_ref != binding.chat_id
            or getattr(ctx, "audience_ref", None) != binding.chat_id
            or getattr(ctx, "member_id", None) != binding.member_id):
        raise LiveIngestError("REPLY_CONTEXT_SCOPE_MISMATCH")
    if destination_ref is None:
        destination_ref = ctx.conversation_ref
    if destination_ref != ctx.conversation_ref:
        # resolve_send_target refuses every destination that is not the context's
        # own conversation; state it here so the refusal is attributable.
        raise LiveIngestError("REPLY_DESTINATION_MUST_BE_OWN_CONVERSATION")

    work_ctx = getattr(controller, "_external_contexts", {}) or {}
    work_ctx = work_ctx.get(work_id)
    if work_ctx is not None and (
            getattr(work_ctx, "member_id", None) != binding.member_id
            or getattr(work_ctx, "conversation_ref", None) != destination_ref):
        # The Work was driven for another member/chat; replying here would give
        # that member's conversation this scope's send capability.
        raise LiveIngestError("WORK_REPLY_CONTEXT_MISMATCH")

    # W19-HOST-05: this is a fresh original M03 decision, i.e. a metadata read on
    # the Owner's shared registry connection. It runs under the one bounded M03
    # lock; a store that cannot answer refuses as a typed unavailability instead
    # of surfacing as a raw sqlite error or, worse, as a denial that looks like a
    # policy answer.
    try:
        reply_ctx = m03_metadata_read(
            "REPLY_AUTHORITY_READ",
            lambda: host._verify_reply_authority(binding, ctx))
    except M03MetadataUnavailable as exc:
        raise LiveIngestError(
            "REPLY_AUTHORITY_UNAVAILABLE:%s" % exc.sqlite_class) from exc
    if (reply_ctx.conversation_ref != destination_ref
            or getattr(reply_ctx, "member_id", None) != binding.member_id):
        raise LiveIngestError("REPLY_CONTEXT_RETARGETED")

    stable = _require_stable_source_bindings(source_bindings)
    original = host._dispatch_reply_outbox(
        binding, reply_ctx, work_id=work_id, answer=answer,
        source_bindings=stable, request_id=request_id)
    outbox_id = original.get("outbox_id")
    attempt = None
    attempt_read = "READ"
    row_state = (original.get("row") or {}).get("state")
    try:
        records = host.outbox.records(reply_ctx, outbox_id)
    except Exception as exc:                       # noqa: BLE001 - facts only
        # The send already happened; a failed *read-back* must not be reported as
        # "no attempt". State which read failed instead of dropping the fact.
        records = None
        attempt_read = "UNAVAILABLE:" + type(exc).__name__
    if isinstance(records, dict):
        attempt = (records.get("OutboxRecord") or {}).get("attempt")
    return {
        "schema": REPLY_DISPATCH_SCHEMA,
        "status": original.get("status"),
        "outbox_id": outbox_id,
        "outbox_state": row_state,
        "provider_message_id": original.get("provider_message_id"),
        "attempt": attempt,
        "attempt_read": attempt_read,
        "resent": bool(original.get("resent")),
        "ack_recorded": False,
        "work_id": work_id,
        "work_revision": work.get("revision"),
        "request_id": request_id,
        "destination_ref": destination_ref,
        "sender": approved.to_dict(),
        "original_receipt": {key: value for key, value in original.items()
                             if key != "row"},
        "note": ("status/outbox_id/provider_message_id are the original M11 "
                 "receipt. No ACK is recorded, an UNKNOWN delivery is reported "
                 "as-is, and a repeated request re-reads this same row."),
    }


# ---------------------------------------------------------------------------
# W19-HOST-07: the ONE controlled live-transport wiring
# ---------------------------------------------------------------------------
#
# HOST-02 attaches the approved capture writer and never starts a session. The
# live long connection, by contrast, exists today only as the free-standing
# pilot driver ``run()``: it reads a Mac path, builds its own authority and
# calls ``client.start()`` on a thread it creates. ``LivePipelineHost`` had no
# edge into it at all, so nothing could answer "is this scope's transport
# prepared, who is its single consumer, and was it ever allowed to connect".
#
# This seam is that edge and only that edge. It cannot connect by construction:
# no code below imports the SDK, builds an authority, opens storage, provisions
# a directory or dials anything. A wiring is a *declaration* - one approved
# source fact plus the three Live gates - and the start decision is answered by
# the original Owner's own verifier, never by a flag, a default or a
# caller-supplied boolean. Opening real ingress stays outside this packet, so a
# decision may be ``READY_TO_CONNECT`` while ``connected`` remains False.
#
# D10 / Owner approval / the physical M03 host / a single durable consumer are
# Live post-gates. Nothing here grants them; it only refuses to pretend.

LIVE_TRANSPORT_SCHEMA = "HOST_LIVE_TRANSPORT_WIRING_V1"
LIVE_TRANSPORT_STATES = frozenset({"PREPARED", "DETACHED"})
LIVE_START_GATES = ("OWNER_APPROVAL", "INSTALLED_SDK_SITE", "PHYSICAL_M03_HOST")
LIVE_TRANSPORT_NOTE = (
    "PREPARED means declared, not connected: no SDK client, no socket, no "
    "storage and no directory is created. READY_TO_CONNECT still reports "
    "connected=False because opening live ingress is outside this packet.")


def _stable_sha256(value) -> str:
    """Digest of a canonical JSON form; used for identity, never for secrets."""
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"),
                   ensure_ascii=False).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class LiveTransportWiring:
    """One prepared transport over an already approved capture source."""

    schema: str
    scope_ref: str
    group_id: str
    group_root: str
    chat_id: str
    source_ref: str
    writer_ref: str
    source_sha256: str
    sdk_facts: object = None
    physical_host_ref: str = ""
    owner_approval_ref: str = ""
    state: str = "PREPARED"
    connected: bool = False

    def as_dict(self) -> dict:
        return {
            "schema": self.schema,
            "scope_ref": self.scope_ref,
            "group_id": self.group_id,
            "group_root": self.group_root,
            "chat_id": self.chat_id,
            "source_ref": self.source_ref,
            "writer_ref": self.writer_ref,
            "source_sha256": self.source_sha256,
            "sdk_facts": (self.sdk_facts.to_dict()
                          if callable(getattr(self.sdk_facts, "to_dict", None))
                          else None),
            "physical_host_ref": self.physical_host_ref or None,
            "owner_approval_ref": self.owner_approval_ref or None,
            "state": self.state,
            "connected": False,
            "gates": list(LIVE_START_GATES),
            "note": LIVE_TRANSPORT_NOTE,
        }


def prepare_live_transport(source, *, scope_ref, sdk_facts=None,
                           physical_host_ref=None, owner_approval_ref=None):
    """Declare one live transport over ``source``; assemble and connect nothing.

    ``source`` must be the exact ``ApprovedRawSource`` fact record the original
    Owner already produced. The group identity is re-derived here with the same
    original ``build_plan`` check HOST-02 uses, so a hand-edited chat/digest is
    a refusal instead of a second writer. The three Live gates are recorded as
    declared references only - ``start_live_transport`` re-checks them through
    the Owner's verifier and never trusts these strings.
    """
    if type(source) is not ApprovedRawSource:
        raise LiveIngestError("ORIGINAL_APPROVED_SOURCE_REQUIRED")
    if not _identifier(scope_ref):
        raise LiveIngestError("SCOPE_REF_REQUIRED")
    if sdk_facts is not None:
        from xcsoa_runtime.channels.feishu.feishu_ws_transport import SdkSiteFacts
        if type(sdk_facts) is not SdkSiteFacts:
            raise LiveIngestError("SDK_SITE_FACTS_REQUIRED")
    for name, value in (("physical_host_ref", physical_host_ref),
                        ("owner_approval_ref", owner_approval_ref)):
        if value is not None and not _identifier(value):
            raise LiveIngestError("LIVE_GATE_REFERENCE_INVALID:" + name)
    identity = source.identity()
    plan = build_plan(identity, studio_root=Path(source.studio_root))
    if plan.group_id != source.group_id:
        raise LiveIngestError(
            f"SOURCE_GROUP_IDENTITY_MISMATCH:{plan.group_id}!={source.group_id}")
    return LiveTransportWiring(
        schema=LIVE_TRANSPORT_SCHEMA, scope_ref=scope_ref,
        group_id=source.group_id, group_root=str(plan.group_root),
        chat_id=source.chat_id, source_ref=source.source_ref,
        writer_ref=source.writer_ref,
        source_sha256=_stable_sha256(source.to_dict()),
        sdk_facts=sdk_facts,
        physical_host_ref=physical_host_ref or "",
        owner_approval_ref=owner_approval_ref or "")


def live_transport_gate_reasons(wiring, *, verifier=None) -> tuple:
    """The exact reasons a start may not proceed; empty only when all hold."""
    from xcsoa_runtime.channels.feishu.feishu_ws_transport import SITE_INSTALLED
    if type(wiring) is not LiveTransportWiring:
        raise LiveIngestError("PREPARED_LIVE_WIRING_REQUIRED")
    reasons = []
    if verifier is None:
        # There is no default approval and no self-approval: the original Owner
        # must supply the verifier that re-decides its own approval.
        reasons.append("LIVE_START_APPROVAL_VERIFIER_REQUIRED")
    elif not wiring.owner_approval_ref:
        reasons.append("OWNER_APPROVAL_REQUIRED")
    elif verifier(wiring) is not True:
        reasons.append("LIVE_START_NOT_APPROVED")
    facts = wiring.sdk_facts
    if facts is None:
        reasons.append("SDK_SITE_REQUIRED")
    elif getattr(facts, "source", None) != SITE_INSTALLED:
        # A test double can never qualify a live transport.
        reasons.append("INSTALLED_SDK_SITE_REQUIRED")
    if not wiring.physical_host_ref:
        reasons.append("PHYSICAL_M03_HOST_REQUIRED")
    return tuple(reasons)


def live_transport_start_decision(wiring, *, verifier=None) -> dict:
    """Answer the start question; never start and never open ingress."""
    reasons = live_transport_gate_reasons(wiring, verifier=verifier)
    return {
        "schema": LIVE_TRANSPORT_SCHEMA,
        "status": "HOLD" if reasons else "READY_TO_CONNECT",
        "reasons": list(reasons),
        "scope_ref": wiring.scope_ref,
        "group_id": wiring.group_id,
        "state": wiring.state,
        "connected": False,
        "external_send": "NOT_OPENED",
        "gates": list(LIVE_START_GATES),
        "note": LIVE_TRANSPORT_NOTE,
    }


def live01_private_schema_plan(manifest):
    """Translate an exact PRIVATE HostPlan into the original L1 SchemaPlan.

    This is the pre-key step: it never reads/creates a key or grants maintenance
    authority. The original L1 initializer creates the key under G-SCHEMA;
    the resulting signed ready marker supplies the key identity for attachment.
    """
    from xcsoa_runtime.evidence.l1.schema_bootstrap import SchemaPlan
    from xcsoa_runtime.workspace_prototype.l1_chat_shards import ShardNamespace

    host = host_plan_from_manifest(manifest)
    plan = host["plan"]
    if plan["scope_kind"] != "PRIVATE":
        raise LiveIngestError("LIVE01_SINGLE_PRIVATE_SOURCE_REQUIRED")
    if host["status"] != "READY_TO_ASSEMBLE":
        if "PRIVATE_REUSES_APPROVED_GROUP" in host["mismatches"]:
            raise LiveIngestError("PRIVATE_REUSES_APPROVED_GROUP")
        raise LiveIngestError("HOST_PLAN_NOT_READY")
    ns = plan["namespace"]
    schema = SchemaPlan(
        Path(plan["studio_root"]), ShardNamespace(
            ns["provider"], ns["binding_id"], ns["tenant_id"], ns["app_id"]),
        plan["chat_id"], plan["source_ref"], manifest["owner_ports"]["binding_ref"],
        "BOUND_BY_ORIGINAL_OWNER",
    )
    schema.require_bound()
    if schema.group_id != plan["group_id"]:
        raise LiveIngestError("HOST_PLAN_GROUP_DIGEST_MISMATCH")
    return schema


def read_live01_site(site):
    """Qualify the Operator's pinned SDK files; this record conveys no GO."""
    from xcsoa_runtime.channels.feishu.feishu_ws_transport import read_pinned_sdk_site_facts

    if (type(site) is not dict or set(site) != {
            "source_pin", "sdk_ref", "interpreter_ref", "sdk_site",
            "interpreter", "interpreter_sha256", "sdk_sha256", "physical_host_ref"}
            or type(site["source_pin"]) is not dict
            or set(site["source_pin"]) != SOURCE_PIN_FIELDS
            or not all(_hex(site["source_pin"][field], 40) for field in ("commit", "tree"))
            or site["source_pin"]["kind"] not in SOURCE_PIN_KINDS
            or not all(_identifier(site[field]) for field in (
                "sdk_ref", "interpreter_ref", "physical_host_ref"))):
        raise LiveIngestError("EXACT_LIVE01_SITE_BINDING_REQUIRED")
    return read_pinned_sdk_site_facts(
        site["sdk_site"], interpreter=site["interpreter"],
        interpreter_sha256=site["interpreter_sha256"], sdk_sha256=site["sdk_sha256"])


@contextmanager
def run_approved_live01_site(manifest, *, approved_sources, opened_key_ids, site,
                             registry_path, approved_registry_path, lease,
                             approved_lease_root, approved_go_sha256,
                             bind_m03_owner, bind_original_ports):
    """Prepare one ordinary P2P Host on the exact Site and held original lease.

    Use only with an already approved existing registry and Raw group (or their
    isolated test equivalents). The Operator holds and releases the original
    ConsumerLease. M03 opens and closes one handle, which the Owner's factories
    lend to the original Authority, Registration and Host. This entry attaches
    wiring without a start verifier: a Site dry run never authorizes ingress.
    """
    from m03_registration.canonical_registry import open_r3_registry
    from xcsoa_runtime.workspace.live_pipeline_host import LivePipelineHost

    facts = read_live01_site(site)
    if any(site[field] != manifest.get(field) for field in ("source_pin", "sdk_ref", "interpreter_ref")):
        raise LiveIngestError("LIVE01_HOST_SITE_BINDING_MISMATCH")
    plan = host_plan_from_manifest(manifest)
    source = approved_raw_source_for(plan, approved_sources, opened_key_ids=opened_key_ids)
    if source.scope_kind != "PRIVATE" or len(source.approved_senders) != 1:
        raise LiveIngestError("LIVE01_SINGLE_PRIVATE_SOURCE_REQUIRED")
    schema = live01_private_schema_plan(manifest)
    if (source.binding_reference != schema.binding_reference
            or source.binding_status != schema.binding_status
            or source.private_owner_ref != manifest["source_group"]["private_owner_ref"]):
        raise LiveIngestError("LIVE01_PRIVATE_SCHEMA_OWNER_MISMATCH")

    lease_stamp = LivePipelineHost._consumer_lease_stamp(lease)
    if (lease_stamp is None or lease.path != Path(approved_lease_root) / ".bot.lock"
            or lease.scope_id != manifest["lease_ref"]
            or not _hex(approved_go_sha256, 64) or lease.go_sha256 != approved_go_sha256):
        raise LiveIngestError("LIVE01_ORIGINAL_OPERATOR_LEASE_REQUIRED")

    with open_r3_registry(registry_path, expected=approved_registry_path) as database:
        owner, context = bind_m03_owner(database, source)
        with _run_current_live01_host(manifest, approved_sources=approved_sources, opened_key_ids=opened_key_ids,
                site=site, registry_path=registry_path, lease=lease, lease_stamp=lease_stamp,
                database=database, owner=owner, context=context, bind_original_ports=bind_original_ports,
                facts=facts, plan=plan, source=source, schema=schema) as attached:
            yield attached


@contextmanager
def _run_current_live01_host(manifest, *, approved_sources, opened_key_ids, site, registry_path, lease,
                             lease_stamp, database, owner, context, bind_original_ports, facts, plan,
                             source, schema, ordinary_trial=False, designated_book=False):
    """Bind the existing Raw and Workspace owners to a fresh private context."""
    from contextlib import closing
    from xcsoa_runtime.workspace.live_pipeline_host import LivePipelineHost

    if getattr(context, "chat_type", None) != "p2p" or (designated_book and not ordinary_trial):
        raise LiveIngestError("LIVE01_CURRENT_P2P_CONTEXT_REQUIRED")
    raw = attach_raw_source_from_approved_plan(
        plan, approved_sources, ctx=context, owner_database=database,
        owner_governance_ref=str(registry_path), opened_key_ids=opened_key_ids,
        owner_authority=owner, schema_plan=schema)
    with closing(raw), bind_original_ports(raw) as ports:
        if (type(ports) is not dict
                or type(ports.get("processing")) is not ApprovedHostProcessing
                or type(ports.get("reply_sender")) is not ApprovedReplySender
                or not ports["processing"].terminal_outcome_provider):
            raise LiveIngestError("LIVE01_ORIGINAL_PROCESSING_AND_REPLY_REQUIRED")
        if read_live01_site(site) != facts:
            raise LiveIngestError("LIVE01_SDK_SITE_CHANGED_DURING_ASSEMBLY")
        if LivePipelineHost._consumer_lease_stamp(lease) != lease_stamp:
            raise LiveIngestError("LIVE01_ORIGINAL_OPERATOR_LEASE_LOST")
        from xcsoa_runtime.channels.feishu.feishu_m4_ingress import M4FeishuIngressCoordinator

        coordinator = ports.get("coordinator")
        if type(coordinator) is not M4FeishuIngressCoordinator:
            raise LiveIngestError("LIVE01_ORIGINAL_M4_OWNER_REQUIRED")
        if not ordinary_trial:
            coordinator.restrict_to_live01_private_input(
                chat_id=source.chat_id, member_id=source.approved_senders[0])
        with run_approved_host(
                manifest, approved_sources=approved_sources, opened_key_ids=opened_key_ids,
                raw=raw, ordinary_chat_only=True, designated_book=designated_book, **ports) as host:
            scope = ports["processing"].owner_ports.scope
            wiring = prepare_live_transport(
                source, scope_ref=lease.scope_id, sdk_facts=facts,
                physical_host_ref=site["physical_host_ref"])
            attached = host.attach_live_transport(scope, wiring)
            if attached["status"] != "ATTACHED":
                raise LiveIngestError(attached.get("reason", "LIVE01_ORIGINAL_WIRING_REQUIRED"))
            try:
                yield host, host.start_live_transport(scope)
            finally:
                host.detach_live_transport(scope)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
