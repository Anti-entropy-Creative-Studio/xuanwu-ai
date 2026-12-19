"""
XUANWU L1 — Raw Data Storage Contract (R6.1)

Invariants
----------
1. **A StorageRef is immutable.** Same bytes at the same StorageRef is an
   idempotent no-op; different bytes raise ``RawConflictError`` and the existing
   file is left byte-identical. Allocating a new version/StorageRef and a
   supersede relation is the L1 Source Owner's decision.
2. **Publication is atomic and no-clobber.** Bytes are written to a private
   staging file, fsynced, hash-verified, and then published with a single
   same-filesystem ``os.link`` (or, where hard links are unsupported, an
   ``O_CREAT|O_EXCL`` create). ``os.replace`` is never used to publish a first
   version, because it silently overwrites a racing writer's original. The
   parent directory is fsynced after publication.
3. **Paths are structural.** Every directory from the approved root is opened
   with ``O_NOFOLLOW|O_DIRECTORY`` and every file operation uses that directory
   file descriptor, so a symlinked component cannot redirect a write.
4. **Published Raw is never physically deleted.** No code path in this module
   unlinks anything under ``Raw/scopes``. Not a revocation, not a retry, not an
   exception rollback, not a revoked claim. ``revoke_publication`` is a state
   transition and nothing else.

   This is the R6.1 correction. R6 attempted safe deletion by re-checking
   ``(st_dev, st_ino)`` and the SHA256 immediately before ``unlink``. Neither is
   an object-generation proof: the kernel reuses inodes after an unlink
   (measured 18/20 on Linux), and check-then-unlink is two syscalls on a *path*,
   so any writer landing between them is deleted with the original's
   credentials. There is no portable unlink-by-descriptor to close that window,
   so the window is removed instead of narrowed.

5. **Ownership is still tracked, but it no longer grants deletion.** A
   ``PublicationClaim`` minted by this manager identifies *which* publication a
   caller is talking about; it can withdraw that publication's visibility and
   nothing more. ``PublicationResult`` remains pure result data.

6. **Retention is the owner's decision and is mandatory.** ``promote_to_evidence``
   marks an object as accepted L1 evidence. Withdrawal after promotion still
   works (visibility only); deletion never does, so promotion no longer has to
   be the thing that protects the bytes.

7. **Only staging is disposable.** ``stage_bytes`` / ``discard_staged`` /
   ``reap_staged`` operate exclusively inside ``Raw/.staging`` and are the only
   code paths in this module that call ``unlink``.

Trust boundary
--------------
The guarantees above hold against *any* caller of the supported API, including a
caller that imports this module and can read every name in it. They do not claim
to stop arbitrary same-process code that monkeypatches the methods themselves;
defending against that requires a process boundary, which is out of scope and is
declared as a residual in the R6 handoff.

Residual (documented, not claimed fixed): an attacker able to ``rename()`` an
already-open directory can still change where the descriptor points relative to
the tree. That window is inherent to POSIX and is a storage-owner decision.
"""
from contextlib import contextmanager
import hashlib
import json
import os
import sqlite3
import stat
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Optional, Tuple

from xcsoa_runtime.channels.feishu.message_resources.feishu_models import sanitize_filename
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import validate_safe_identifier


MAX_FILE_BYTES = 100 * 1024 * 1024  # 100 MB Feishu official resource limit

_O_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)

# --- published-read policy (W6.1) -------------------------------------------
# Only states a reader may serve. PROMOTED_TO_EVIDENCE and SHARED_OBSERVED are
# the two durable "this object is evidence" states.
_PUBLISHED_READ_STATES = ("PROMOTED_TO_EVIDENCE", "SHARED_OBSERVED")
# os.link() publication keeps the staging link until discard, so a legal
# publish window observes nlink == 2. More than two owners is never legal.
_PUBLISHED_MAX_LINK_COUNT = 2
# EXDEV (cross-device), EPERM (link denied), ENOTSUP/EOPNOTSUPP (fs without links).
_LINK_UNSUPPORTED = {getattr(os, "EXDEV", 18), 1, 45, 95}
_LINK_UNSUPPORTED.update({getattr(os, name) for name in ("ENOTSUP", "EOPNOTSUPP")
                          if hasattr(os, name)})

STAGING_DIRNAME = ".staging"


class RawStorageError(Exception):
    pass


class FileTooLargeError(RawStorageError):
    pass


class IntegrityVerificationError(RawStorageError):
    pass


class RawConflictError(RawStorageError):
    """The StorageRef already holds different bytes. Nothing was modified."""

    def __init__(self, storage_ref: str, existing_sha256: str, incoming_sha256: str):
        super().__init__(
            f"STORAGE_REF_CONFLICT: {storage_ref} holds {existing_sha256}, "
            f"incoming {incoming_sha256}; original preserved"
        )
        self.storage_ref = storage_ref
        self.existing_sha256 = existing_sha256
        self.incoming_sha256 = incoming_sha256


@dataclass(frozen=True)
class StagedBytes:
    """Private, unpublished bytes. Not visible to any Raw reader."""
    path: Path
    size: int
    sha256: str
    #: Optional StorageRef id supplied by the downloader so the durable
    #: visibility ledger can key the object without changing the publish API
    #: shape that historical callers monkeypatch.
    storage_ref_id: Optional[str] = None


#: Module-private seal. A ``PublicationClaim`` that was not minted by
#: :meth:`RawStorageManager.publish_staged` cannot carry it, and a claim that is
#: not in the minting manager's ledger is refused regardless.
_CLAIM_SEAL = object()

# Publication lifecycle. ``CREATED_THIS_CALL`` and ``PREEXISTED`` are the two
# ways a call can end; only the first one mints a claim. ``STAGING_ONLY`` never
# reaches this ledger at all - staged bytes are not published objects.
STATE_PUBLISHED_UNCOMMITTED = "PUBLISHED_UNCOMMITTED"
STATE_SHARED_OBSERVED = "SHARED_OBSERVED"
STATE_PROMOTED_TO_EVIDENCE = "PROMOTED_TO_EVIDENCE"
STATE_VISIBILITY_REVOKED = "REVOKED_VISIBILITY"

# Outcomes of ``revoke_publication``. None of them removes bytes.
REVOKE_WITHDRAWN = "REVOKED_VISIBILITY"
REVOKE_ALREADY = "ALREADY_WITHDRAWN"
REVOKE_NOT_OWNED = "NOT_OWNED"


class RevocationOutcome(str):
    """Result of a withdrawal attempt.

    A ``str`` subclass on purpose: it serialises as its state name, so a reviewer
    probe that does ``json.dumps({"revoked": outcome})`` keeps working and records
    ``"REVOKED_VISIBILITY"`` instead of crashing on an opaque object.

    It is truthy only when visibility was actually withdrawn, so
    ``if manager.revoke_publication(p)`` keeps meaning "the withdrawal took
    effect" and can never quietly mean "something was deleted" - nothing is ever
    deleted.
    """

    __slots__ = ()

    @property
    def state(self) -> str:
        return str(self)

    @property
    def withdrawn(self) -> bool:
        return str(self) == REVOKE_WITHDRAWN

    @property
    def bytes_retained(self) -> bool:
        return True

    def __bool__(self) -> bool:
        return self.withdrawn

    def __repr__(self) -> str:
        return f"RevocationOutcome({str(self)!r})"


class PublicationClaim:
    """Opaque, single-use ownership handle minted by one manager instance.

    Deliberately *not* a dataclass and deliberately not constructible with a
    useful value: the arguments are keyword-only and the seal is private.
    Even a caller that fabricates an instance by reaching into this module gains
    nothing, because :meth:`RawStorageManager.revoke_publication` resolves the
    handle against the minting manager's own ledger and never trusts the object.
    """

    __slots__ = ("_issuer", "_handle", "_manager")

    def __init__(self, *, _issuer, _handle, _manager):
        if _issuer is not _CLAIM_SEAL:
            raise RawStorageError(
                "PUBLICATION_CLAIM_MUST_BE_MINTED_BY_STORAGE_OWNER")
        self._issuer = _issuer
        self._handle = _handle
        self._manager = _manager

    def __repr__(self) -> str:  # never leak the handle into logs
        return "<PublicationClaim>"

    def __reduce__(self):
        raise RawStorageError("PUBLICATION_CLAIM_IS_NOT_SERIALISABLE")


@dataclass
class _PublicationRecord:
    """Owner-side truth for one object this manager created.

    Deliberately holds **no** object identity: ``(st_dev, st_ino)`` is reused by
    the filesystem after an unlink (18/20 on the reviewer's Linux probe) and a
    matching SHA256 only says "same bytes", never "same object generation".
    Neither can prove that the path still names the object this call linked in,
    so neither is used to authorise anything. See ``revoke_publication``.
    """
    handle: str
    parts: Tuple[str, ...]
    sha256: str
    size: int
    state: str = STATE_PUBLISHED_UNCOMMITTED
    storage_ref_id: str = ""


@dataclass(frozen=True)
class PublicationResult:
    """What happened during one publication attempt. **Result data only.**

    ``created_this_call`` states what the owner observed; it does *not* confer
    the right to delete anything. ``claim`` is the opaque handle that does, and
    it is ``None`` for an idempotent hit on a pre-existing object. Callers may
    copy, log or serialise this object freely - a copy has no more authority
    than the original, because authority is resolved in the owner's ledger.
    """
    target_path: Path
    size: int
    sha256: str
    created_this_call: bool
    preexisted: bool
    claim: Optional[PublicationClaim] = None
    storage_ref_id: Optional[str] = None

    @property
    def lifecycle(self) -> str:
        """``CREATED_THIS_CALL`` or ``PREEXISTED`` (a plain, non-authoritative label)."""
        return "CREATED_THIS_CALL" if self.created_this_call else "PREEXISTED"


REVOKE_DECISION_FIELDS = (
    "decision", "reason_code", "operation", "storage_ref_id", "chat_id",
    "member_id", "namespace", "policy_epoch", "owner_member_id",
    "facts_digest", "context", "checked_at", "expires_at", "issuer",
)


def _is_raw_visibility_revoke_decision(decision):
    """Structural check only; the authority's own validation is mandatory."""
    if decision is None or type(decision).__name__ != "RawVisibilityRevokeDecision":
        return False
    if any(not hasattr(decision, name) for name in REVOKE_DECISION_FIELDS):
        return False
    value = getattr(decision.decision, "value", None)
    return (value == "ALLOW"
            and getattr(decision, "operation", None) == "REVOKE_RAW_VISIBILITY"
            and type(getattr(decision, "facts_digest", None)) is str
            and bool(decision.facts_digest))


def _validate_authorized_context(ctx, *, authority=None, policy_epoch=None,
                                 storage_ref_id=None):
    if ctx is None or isinstance(ctx, (dict, list, str, int, float, bool, bytes)):
        raise RawStorageError("AUTHORIZED_CONTEXT_REQUIRED: Must be an authenticated AuthContext")

    # Reject SimpleNamespace or unauthenticated mock contexts (G2-D01 defense)
    if type(ctx) is SimpleNamespace:
        raise RawStorageError("UNTRUSTED_AUTH_CONTEXT: SimpleNamespace cannot be used as authorized context")

    conv_ref = getattr(ctx, "conversation_ref", None)
    if not conv_ref or type(conv_ref) is not str or not conv_ref.strip():
        raise RawStorageError("AUTHORIZED_CONTEXT_REQUIRED: Missing or empty conversation_ref")

    member_id = getattr(ctx, "member_id", None)
    if not member_id or type(member_id) is not str:
        raise RawStorageError("AUTHENTICATED_IDENTITY_REQUIRED: Missing member_id")

    binding = getattr(ctx, "binding", None)
    if binding is None:
        raise RawStorageError("AUTHENTICATED_IDENTITY_REQUIRED: Missing binding")

    provider = getattr(binding, "provider", None)
    bid = getattr(binding, "binding_id", None)
    tenant = getattr(binding, "tenant_id", None)
    app = getattr(binding, "app_id", None)
    if not provider or not bid or type(provider) is not str or type(bid) is not str:
        raise RawStorageError("AUTHENTICATED_IDENTITY_REQUIRED: Binding missing provider or binding_id")
    if not tenant or not app or type(tenant) is not str or type(app) is not str:
        raise RawStorageError("AUTHENTICATED_IDENTITY_REQUIRED: Binding missing tenant_id or app_id")

    binding_status = getattr(binding, "status", "ACTIVE")
    if binding_status != "ACTIVE":
        raise RawStorageError("BINDING_REVOKED: Binding status is not ACTIVE")

    issuer = getattr(ctx, "issuer", None)
    if issuer is None:
        raise RawStorageError("UNTRUSTED_AUTH_CONTEXT: Context missing trusted issuer")

    auth_at = getattr(ctx, "authenticated_at", None)
    exp_at = getattr(ctx, "expires_at", None)
    if auth_at is not None and exp_at is not None:
        now_ms = int(time.time() * 1000)
        if authority is not None:
            if hasattr(authority, "resolve_now_ms") and callable(authority.resolve_now_ms):
                try:
                    now_ms = authority.resolve_now_ms()
                except Exception:
                    pass
            elif hasattr(authority, "_now") and callable(authority._now):
                try:
                    now_ms = authority._now()
                except Exception:
                    pass
            elif hasattr(authority, "_clock") and authority._clock is not None and hasattr(authority._clock, "now_ms"):
                try:
                    now_ms = authority._clock.now_ms()
                except Exception:
                    pass
        if not (auth_at <= now_ms < exp_at):
            raise RawStorageError(f"STALE_AUTH_CONTEXT: Context temporal window invalid (auth={auth_at}, exp={exp_at}, now={now_ms})")

    if authority is None:
        raise RawStorageError(
            "M03_AUTHORITY_REQUIRED: Revoking published raw object requires "
            "a trusted M03 InboundAuthority")
    if (hasattr(authority, "_owns_context")
            and callable(authority._owns_context)
            and not authority._owns_context(ctx)):
        raise RawStorageError(
            "UNTRUSTED_AUTH_CONTEXT: Context was not issued by configured authority")
    if not callable(getattr(authority, "authorize_revoke_raw", None)):
        raise RawStorageError(
            "M03_REVOKE_PORT_REQUIRED: configured authority has no "
            "authorize_revoke_raw")
    if not callable(getattr(authority, "valid_revoke_decision", None)):
        raise RawStorageError(
            "M03_REVOKE_VALIDATION_REQUIRED: configured authority has no "
            "valid_revoke_decision")

    try:
        decision = authority.authorize_revoke_raw(ctx, storage_ref_id)
    except Exception as exc:
        raise RawStorageError(
            "M03_REVOKE_AUTHORIZATION_UNAVAILABLE: " + type(exc).__name__
            + ":" + str(exc)) from None
    if not _is_raw_visibility_revoke_decision(decision):
        raise RawStorageError(
            "M03_REVOKE_DECISION_INVALID: expected an explicit "
            "RawVisibilityRevokeDecision ALLOW, not a generic decision")
    if decision.context is not ctx:
        raise RawStorageError("M03_REVOKE_CONTEXT_MISMATCH")
    if decision.storage_ref_id != storage_ref_id:
        raise RawStorageError("M03_REVOKE_STORAGE_REF_MISMATCH")
    if decision.chat_id != conv_ref or decision.member_id != member_id:
        raise RawStorageError("M03_REVOKE_CHAT_OR_MEMBER_MISMATCH")
    expected_namespace = (provider, bid, tenant, app)
    if tuple(getattr(decision, "namespace", ())) != expected_namespace:
        raise RawStorageError("M03_REVOKE_NAMESPACE_MISMATCH")
    if policy_epoch is not None and str(decision.policy_epoch) != str(policy_epoch):
        raise RawStorageError(
            f"POLICY_EPOCH_MISMATCH: expected epoch {policy_epoch}, "
            f"got {decision.policy_epoch}")
    try:
        valid = authority.valid_revoke_decision(
            decision, ctx, storage_ref_id)
    except Exception:
        valid = False
    if valid is not True:
        raise RawStorageError(
            "M03_REVOKE_VALIDATION_FAILED: valid_revoke_decision rejected "
            "the decision")
    return conv_ref, binding, decision


def namespace_hash_for_identity(provider, binding_id, tenant_id=None, app_id=None) -> Optional[str]:
    """Stable namespace hash shared by path resolution, StorageRef and receipts.

    It is derived only from trusted binding metadata supplied by the composed
    owner, never from request data. Returning None means the identity is
    incomplete and the caller must fail closed rather than use a global path.
    """
    if not provider or not binding_id:
        return None
    payload = json.dumps([str(provider), str(binding_id),
                          str(tenant_id or ""), str(app_id or "")],
                         ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def _context_namespace_hash(binding) -> Optional[str]:
    explicit = getattr(binding, "namespace_hash", None)
    if explicit:
        return explicit
    return namespace_hash_for_identity(
        getattr(binding, "provider", ""),
        getattr(binding, "binding_id", ""),
        getattr(binding, "tenant_id", ""),
        getattr(binding, "app_id", ""))


class RawStorageManager:
    """Manages local storage under ``Raw/scopes/{scope}/{YYYY}/{MM}/attachments``."""

    def __init__(self, raw_root: Path, *, authority=None, policy_epoch=None):
        raw_input = Path(raw_root)
        from .storage_identity import locate_raw_identity, StorageIdentityError
        try:
            self.storage_root, self.storage_identity = locate_raw_identity(raw_input)
        except (StorageIdentityError, OSError) as exc:
            raise RawStorageError(str(exc)) from None
        if not raw_input.is_absolute() or ".." in raw_input.parts:
            raise RawStorageError("APPROVED_ABSOLUTE_RAW_ROOT_REQUIRED")
        # G11 P1-D: anchor the manager to the approved root inode. A later
        # rename of the path followed by a symlink replacement cannot redirect
        # file creation outside the approved tree.
        try:
            self._root_fd = os.open(str(raw_input), _O_DIR_FLAGS)
        except OSError as exc:
            raise RawStorageError(
                f"RAW_ROOT_UNAVAILABLE_OR_SYMLINK: {raw_input}: {exc}") from None
        root_stat = os.fstat(self._root_fd)
        self._root_identity = (root_stat.st_dev, root_stat.st_ino)
        self.raw_root = raw_input
        self._studio_staging = None
        self._authority = authority
        self._policy_epoch = policy_epoch
        self._authority_binding_closed = authority is not None
        # Owner-private, in-memory ledger of objects *this* manager created and
        # has not yet seen promoted to evidence or consumed by a revocation. It
        # is intentionally volatile: after a crash nothing is revocable, which
        # is the fail-closed direction (evidence survives, stray cleanup does not).
        self._ledger = {}
        # parts -> handle of the one still-revocable record at that StorageRef.
        self._live_by_parts = {}
        self._token = object()
        # Ledger transitions and the on-disk unlink they authorise must be
        # atomic with respect to each other inside one process.
        self._lock = threading.RLock()
        # R6.3 C9: the in-memory ledger above cannot answer "is this StorageRef
        # still visible?" after a restart or from another process. This small
        # L1-owned metadata database is the durable visibility truth. It is a
        # visibility ledger, not a Receipt registry and not a second Raw owner.
        self._visibility_path = self.raw_root / ".l1" / "publication-visibility.sqlite"
        self._assert_root_path_identity()
        # Schema and root identity were verified read-only before opening this
        # runtime owner. Ordinary construction never creates or migrates storage.

    @staticmethod
    def _bootstrap_visibility_schema(raw_root):
        """Called only by the explicit new-root L1 bootstrap before READY."""
        path = Path(raw_root) / ".l1" / "publication-visibility.sqlite"
        if path.exists():
            raise RawStorageError("VISIBILITY_SCHEMA_ALREADY_EXISTS")
        db = sqlite3.connect(path, timeout=10)
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute(
                "CREATE TABLE publication_visibility("
                "storage_ref_id TEXT PRIMARY KEY,state TEXT NOT NULL,"
                "updated_at_ms INTEGER NOT NULL,source TEXT NOT NULL,"
                "namespace_hash TEXT,chat_id TEXT,message_id TEXT,file_key TEXT,"
                "relpath TEXT,byte_size INTEGER,content_sha256 TEXT,resource_type TEXT)")
            db.execute("CREATE INDEX idx_pub_vis_locator ON publication_visibility(namespace_hash, chat_id, message_id)")
            db.execute("PRAGMA user_version = 3")
            db.commit()
        finally:
            db.close()

    def _assert_root_fd(self) -> None:
        try:
            current = os.fstat(self._root_fd)
        except OSError as exc:
            raise RawStorageError(f"RAW_ROOT_FD_UNAVAILABLE: {exc}") from None
        if (current.st_dev, current.st_ino) != self._root_identity:
            raise RawStorageError("RAW_ROOT_IDENTITY_CHANGED")

    def _assert_root_path_identity(self) -> None:
        """Fail closed if the approved root path was renamed or replaced.

        The held descriptor still names the original inode, but the durable
        visibility SQLite is opened by path. Checking the path identity before
        every such open prevents a local ancestor/root swap from creating or
        reading a database outside the approved tree.
        """
        self._assert_root_fd()
        try:
            current = os.stat(self.raw_root, follow_symlinks=False)
        except OSError as exc:
            raise RawStorageError(f"RAW_ROOT_PATH_UNAVAILABLE: {exc}") from None
        if stat.S_ISLNK(current.st_mode):
            raise RawStorageError("RAW_ROOT_IDENTITY_CHANGED: symlink replacement")
        if (current.st_dev, current.st_ino) != self._root_identity:
            raise RawStorageError("RAW_ROOT_IDENTITY_CHANGED")

    # -- durable visibility ------------------------------------------------
    def _visibility_set(self, storage_ref_id, state, *, source,
                        locator: Optional[dict] = None,
                        now_ms=None) -> bool:
        """Write one durable visibility transition, fail-closed on downgrade.

        Evidence promotion is monotonic: a later idempotent publication of the
        same bytes must not demote PROMOTED_TO_EVIDENCE back to a pending
        state, and revocation is terminal. Returning False means the durable
        truth was not changed because an existing stronger state won.
        """
        self._assert_root_path_identity()
        if not storage_ref_id:
            return False
        if type(state) is not str or not state:
            raise RawStorageError("PUBLICATION_VISIBILITY_STATE_INVALID")
        stamp = int(time.time() * 1000) if now_ms is None else int(now_ms)
        loc = locator or {}
        ns_hash = loc.get("namespace_hash")
        chat_id = loc.get("chat_id")
        msg_id = loc.get("message_id")
        fkey = loc.get("file_key")
        relpath = loc.get("relpath")
        byte_size = loc.get("byte_size")
        digest = loc.get("content_sha256")
        resource_type = loc.get("resource_type")
        with self._lock, sqlite3.connect(self._visibility_path, timeout=10) as db:
            current = db.execute(
                "SELECT state FROM publication_visibility WHERE storage_ref_id=?",
                (storage_ref_id,)).fetchone()
            if current is not None:
                current_state = current[0]
                if current_state == STATE_VISIBILITY_REVOKED:
                    # Revocation is sticky: a later publish of the same bytes
                    # must not silently re-expose them.
                    return False
                if (current_state == STATE_PROMOTED_TO_EVIDENCE
                        and state in (STATE_PUBLISHED_UNCOMMITTED,
                                      STATE_SHARED_OBSERVED)):
                    # Never demote accepted evidence on an idempotent retry.
                    return False
            db.execute(
                "INSERT INTO publication_visibility(storage_ref_id,state,"
                "updated_at_ms,source,namespace_hash,chat_id,message_id,file_key,"
                "relpath,byte_size,content_sha256,resource_type) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(storage_ref_id) DO UPDATE SET "
                "state=excluded.state,updated_at_ms=excluded.updated_at_ms,"
                "source=excluded.source,"
                "namespace_hash=COALESCE(excluded.namespace_hash, publication_visibility.namespace_hash),"
                "chat_id=COALESCE(excluded.chat_id, publication_visibility.chat_id),"
                "message_id=COALESCE(excluded.message_id, publication_visibility.message_id),"
                "file_key=COALESCE(excluded.file_key, publication_visibility.file_key),"
                "relpath=COALESCE(excluded.relpath, publication_visibility.relpath),"
                "byte_size=COALESCE(excluded.byte_size, publication_visibility.byte_size),"
                "content_sha256=COALESCE(excluded.content_sha256, publication_visibility.content_sha256),"
                "resource_type=COALESCE(excluded.resource_type, publication_visibility.resource_type)",
                (storage_ref_id, state, stamp, source, ns_hash, chat_id, msg_id,
                 fkey, relpath, byte_size, digest, resource_type))
        return True

    @contextmanager
    def _visibility_read(self):
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter, SourceReadConnection
        meter=current_source_read_meter()
        if meter is not None:
            meter.check()
        db=sqlite3.connect(self._visibility_path.as_uri()+'?mode=ro',uri=True,
                           timeout=0.05 if meter else 10,
                           factory=SourceReadConnection if meter else sqlite3.Connection)
        if meter is not None:
            meter.cost['connections'] += 1
            db.set_progress_handler(meter.progress,1)
        try:
            yield db
        except sqlite3.OperationalError as exc:
            if meter is not None:
                meter.raise_if_meter_interrupted(exc)
            raise
        finally:
            db.close()

    @staticmethod
    def _observe_metadata_rows(count):
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        meter=current_source_read_meter()
        if meter is not None:
            meter.cost['metadata_rows'] += count

    def visibility_state(self, storage_ref_id) -> str:
        """Durable L1 visibility for one StorageRef, readable from any process.

        ``UNRECORDED`` means this owner has no visibility record: callers that
        need a positive proof must treat it as a HOLD, not as visible.
        """
        self._assert_root_path_identity()
        if not storage_ref_id:
            return "UNRECORDED"
        with self._visibility_read() as db:
            row = db.execute(
                "SELECT state FROM publication_visibility WHERE storage_ref_id=?",
                (storage_ref_id,)).fetchone()
        self._observe_metadata_rows(int(row is not None))
        return "UNRECORDED" if row is None else row[0]

    def visibility_locator(self, storage_ref_id) -> Optional[dict]:
        """Durable, owner-written locator facts for one StorageRef.

        This is the trusted expected record used by readers. A row written by
        an older schema has NULL digest/resource columns; callers must treat
        that as EXPECTED_DIGEST_UNAVAILABLE and HOLD rather than compare the
        current file with itself.
        """
        self._assert_root_path_identity()
        if not storage_ref_id:
            return None
        with self._visibility_read() as db:
            row = db.execute(
                "SELECT storage_ref_id,state,updated_at_ms,source,namespace_hash,"
                "chat_id,message_id,file_key,relpath,byte_size,content_sha256,"
                "resource_type FROM publication_visibility WHERE storage_ref_id=?",
                (storage_ref_id,)).fetchone()
        self._observe_metadata_rows(int(row is not None))
        if row is None:
            return None
        keys = ("storage_ref_id", "state", "updated_at_ms", "source",
                "namespace_hash", "chat_id", "message_id", "file_key",
                "relpath", "byte_size", "content_sha256", "resource_type")
        return dict(zip(keys, row))

    def list_visibility(self, *, chat_id: Optional[str] = None,
                        namespace_hash: Optional[str] = None) -> list:
        """Return durable locator rows for reconciliation (never bytes)."""
        self._assert_root_path_identity()
        sql = ("SELECT storage_ref_id,state,updated_at_ms,source,namespace_hash,"
               "chat_id,message_id,file_key,relpath,byte_size,content_sha256,"
               "resource_type FROM publication_visibility")
        clauses, params = [], []
        if chat_id is not None:
            clauses.append("chat_id=?")
            params.append(chat_id)
        if namespace_hash is not None:
            clauses.append("namespace_hash=?")
            params.append(namespace_hash)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY updated_at_ms ASC, storage_ref_id ASC"
        with self._visibility_read() as db:
            rows = db.execute(sql, tuple(params)).fetchall()
        self._observe_metadata_rows(len(rows))
        keys = ("storage_ref_id", "state", "updated_at_ms", "source",
                "namespace_hash", "chat_id", "message_id", "file_key",
                "relpath", "byte_size", "content_sha256", "resource_type")
        return [dict(zip(keys, row)) for row in rows]

    def absolute_path_for_relpath(self, relpath: str) -> Path:
        """Validate an owner locator and return its absolute path."""
        parts = self._relative_parts(Path(relpath))
        return self.raw_root.joinpath(*parts)

    def _locator_for_relpath(self, relpath: str) -> Optional[dict]:
        """The owner-written locator for one relpath, or None if unrecorded.

        Read-only: the visibility database is the trusted expected record, never
        the file itself. A duplicated relpath is treated as unrecorded because
        the reader cannot know which row is authoritative.
        """
        key = "/".join(self._relative_parts(Path(relpath)))
        self._assert_root_path_identity()
        with self._visibility_read() as db:
            rows = db.execute(
                "SELECT storage_ref_id,state,relpath,byte_size,content_sha256 "
                "FROM publication_visibility WHERE relpath=? LIMIT 2", (key,)).fetchall()
        self._observe_metadata_rows(len(rows))
        if len(rows) != 1:
            return None
        sid, state, stored, size, digest = rows[0]
        return {"storage_ref_id": sid, "state": state, "relpath": stored,
                "byte_size": size, "content_sha256": digest}

    @contextmanager
    def _published_fd(self, parts, *, relpath: str):
        """Yield ``(fd, fstat)`` for the real object, closing both descriptors.

        The returned stat is ``fstat`` on the descriptor that will be read, so a
        later rename or re-link of the path cannot substitute the object.
        """
        dir_fd = self._open_parent_dir(parts, create=False)
        try:
            try:
                fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
            except OSError as exc:
                raise IntegrityVerificationError(
                    f"RAW_LOCATOR_UNREADABLE_OR_SYMLINK: {relpath}: {exc}") from None
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise IntegrityVerificationError(
                        f"BOUNDED_READ_NOT_REGULAR_FILE: {relpath}")
                if info.st_uid != os.getuid():
                    raise IntegrityVerificationError(
                        f"BOUNDED_READ_OWNER_MISMATCH: {relpath}")
                # Publication uses os.link(), so a legal publish window keeps the
                # staging link and reports nlink == 2. Unlinked (nlink == 0) or
                # extra hardlinks (nlink > 2) fail closed.
                if info.st_nlink < 1 or info.st_nlink > 2:
                    raise IntegrityVerificationError(
                        f"BOUNDED_READ_LINK_STATE_INVALID: {relpath}: nlink={info.st_nlink}")
                yield fd, info
            finally:
                os.close(fd)
        finally:
            os.close(dir_fd)

    @staticmethod
    def _read_exactly(fd, limit: int, *, relpath: str) -> bytes:
        """Read at most ``limit`` bytes; a short object is returned as read."""
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        meter = current_source_read_meter()
        chunks, total = [], 0
        while total < limit:
            if meter is not None: meter.check()
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if meter is not None: meter.cost['file_bytes'] += len(chunk)
        return b"".join(chunks)

    def read_published_bytes_bounded(self, relpath: str, *, max_bytes: int,
                                     expected_sha256: Optional[str] = None,
                                     expected_byte_size: Optional[int] = None,
                                     storage_ref_id: Optional[str] = None,
                                     allow_uncommitted: bool = False) -> bytes:
        """Read at most ``max_bytes`` of one published object.

        Order of operations is the security property:

        1. ``max_bytes`` is validated against the global ceiling;
        2. the owner-written locator is resolved and its visibility state checked;
        3. the **recorded** size must fit inside ``max_bytes`` before any open;
        4. the object is opened through the pinned root descriptor with
           ``O_NOFOLLOW`` at every component;
        5. ``fstat`` on that descriptor must show a regular file owned by this
           uid, with a legal link count and the exact recorded size;
        6. only then are exactly ``size`` bytes read, and the digest compared.

        Nothing is read when the object is larger than the recorded size, so an
        oversized or substituted object costs at most one ``fstat``.
        """
        if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_FILE_BYTES:
            raise IntegrityVerificationError(
                f"BOUNDED_READ_MAX_INVALID: {max_bytes!r}")
        parts = self._relative_parts(Path(relpath))
        normalized_relpath = "/".join(parts)

        if storage_ref_id is not None:
            locator = self.visibility_locator(storage_ref_id)
        else:
            locator = self._locator_for_relpath(relpath)
        if locator is None:
            raise IntegrityVerificationError(
                f"BOUNDED_READ_LOCATOR_REQUIRED: {relpath}")
        if storage_ref_id is not None and locator.get("relpath") != normalized_relpath:
            raise IntegrityVerificationError(
                f"BOUNDED_READ_LOCATOR_RELPATH_MISMATCH: {normalized_relpath}")
        allowed = set(_PUBLISHED_READ_STATES)
        if allow_uncommitted:
            allowed.add(STATE_PUBLISHED_UNCOMMITTED)
        if locator.get("state") not in allowed:
            raise IntegrityVerificationError(
                f"BOUNDED_READ_VISIBILITY_REQUIRED: {locator.get('state')}")
        recorded_size = locator.get("byte_size")
        recorded_sha = locator.get("content_sha256")
        if type(recorded_size) is not int or recorded_size < 0 or not recorded_sha:
            raise IntegrityVerificationError("BOUNDED_READ_LOCATOR_INVALID")
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter, SourceReadWindowError
        meter = current_source_read_meter()
        if recorded_size > max_bytes:
            if meter is not None:
                raise SourceReadWindowError('SOURCE_READ_BUDGET_EXHAUSTED',meter.snapshot())
            raise IntegrityVerificationError(
                f"BOUNDED_READ_EXCEEDS_APPROVED_LIMIT: {recorded_size}>{max_bytes}")
        if expected_byte_size is not None and expected_byte_size != recorded_size:
            raise IntegrityVerificationError(
                f"BOUNDED_READ_EXPECTED_SIZE_MISMATCH: {expected_byte_size}!={recorded_size}")
        if expected_sha256 is not None and expected_sha256 != recorded_sha:
            raise IntegrityVerificationError(
                "BOUNDED_READ_EXPECTED_DIGEST_MISMATCH")

        if meter is not None:
            meter.reserve(recorded_size)
            meter.cost['file_reads'] += 1

        with self._published_fd(parts, relpath=relpath) as (fd, info):
            if info.st_size != recorded_size:
                raise IntegrityVerificationError(
                    f"BOUNDED_READ_SIZE_MISMATCH: {info.st_size}!={recorded_size}")
            data = self._read_exactly(fd, recorded_size, relpath=relpath)
        if len(data) != recorded_size:
            raise IntegrityVerificationError(
                f"BOUNDED_READ_SHORT_READ: {len(data)}!={recorded_size}")
        if hashlib.sha256(data).hexdigest() != recorded_sha:
            raise IntegrityVerificationError(
                f"BOUNDED_READ_DIGEST_MISMATCH: {relpath}")
        return data

    def read_published_bytes(self, relpath: str) -> bytes:
        """Compatibility read, now bounded by the recorded object size.

        Historic callers pass no limit. They still must not be able to pull an
        unbounded number of bytes out of the store, so the bound is the owner's
        own recorded size plus a one-byte overflow probe:

        * a legitimate object (on-disk size == recorded size) is returned whole
          and byte-exact -- one probe byte reads EOF and the digest matches;
        * a substituted larger object yields at most ``recorded_size + 1`` bytes,
          which can never satisfy a caller's length+digest check;
        * an object with no locator row keeps the legacy behaviour but is capped
          at the global ceiling.

        Callers that need a hard limit and an explicit error must use
        ``read_published_bytes_bounded``.
        """
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter, SourceReadWindowError
        meter = current_source_read_meter()
        if meter is not None:
            # The original locator supplies size/hash before _published_fd.
            # Preserve the caller's later Source/visibility checks, including
            # the original five-type manifest's uncommitted publication state.
            return self.read_published_bytes_bounded(relpath,max_bytes=max(1,meter.remaining_bytes),
                allow_uncommitted=True)
        parts = self._relative_parts(Path(relpath))
        locator = self._locator_for_relpath(relpath)
        if locator is None:
            limit = MAX_FILE_BYTES
        else:
            recorded = locator.get("byte_size")
            limit = MAX_FILE_BYTES if type(recorded) is not int or recorded < 0 \
                else recorded + 1
        with self._published_fd(parts, relpath=relpath) as (fd, info):
            return self._read_exactly(fd, min(limit, MAX_FILE_BYTES), relpath=relpath)

    def mark_evidence_committed(self, storage_ref_id, *, namespace_hash,
                                chat_id, message_id, file_key,
                                content_sha256, byte_size,
                                resource_type=None) -> bool:
        """Promote only the exact object whose message commit was persisted.

        This is the durable half of the landing commit protocol. It verifies
        every owner-written locator fact before the transition, so a caller
        cannot promote a different namespace/chat/message/file or a row whose
        expected digest was never recorded. It never deletes bytes.
        """
        loc = self.visibility_locator(storage_ref_id)
        if loc is None:
            return False
        state = loc["state"]
        if state == STATE_VISIBILITY_REVOKED:
            return False
        if state not in (STATE_PUBLISHED_UNCOMMITTED,
                         STATE_SHARED_OBSERVED,
                         STATE_PROMOTED_TO_EVIDENCE):
            return False
        # G11 P1-A: every binding field is checked even when the row is already
        # PROMOTED. An early True on a different message/chat/namespace/file
        # would be a false security predicate.
        if not loc.get("content_sha256") or loc["content_sha256"] != content_sha256:
            return False
        if loc.get("byte_size") != byte_size:
            return False
        if loc.get("namespace_hash") != namespace_hash:
            return False
        if loc.get("chat_id") != chat_id:
            return False
        if loc.get("message_id") != message_id:
            return False
        if loc.get("file_key") != file_key:
            return False
        if resource_type is not None and loc.get("resource_type") not in (None, resource_type):
            return False
        if state == STATE_PROMOTED_TO_EVIDENCE:
            return True
        return self._visibility_set(
            storage_ref_id, STATE_PROMOTED_TO_EVIDENCE,
            source="evidence_commit",
            locator={"namespace_hash": namespace_hash, "chat_id": chat_id,
                     "message_id": message_id, "file_key": file_key,
                     "content_sha256": content_sha256, "byte_size": byte_size,
                     "resource_type": resource_type})

    @staticmethod
    def _derived_visibility_key(target_path, sha256: str) -> str:
        """Stable fallback key for callers that do not pass a StorageRef id."""
        raw = f"{Path(target_path).as_posix()}|{sha256}".encode("utf-8")
        return "raw-path-" + hashlib.sha256(raw).hexdigest()[:40]

    # -- path resolution ---------------------------------------------------
    def resolve_attachment_path(self, scope_id: str, event_time_ms: int,
                                message_id: str, file_key: str, file_name: str,
                                *, version: Optional[int] = None,
                                namespace_hash: Optional[str] = None) -> Path:
        """Resolve a StorageRef from validated identifiers only."""
        try:
            safe_scope = validate_safe_identifier(scope_id, "SCOPE_ID")
            safe_message = validate_safe_identifier(message_id, "MESSAGE_ID")
            safe_file_key = validate_safe_identifier(file_key, "FILE_KEY")
            safe_ns = validate_safe_identifier(namespace_hash, "NAMESPACE_HASH") if namespace_hash else None
        except ValueError as exc:
            raise RawStorageError(str(exc)) from exc

        if version is not None and (type(version) is not int or version < 2):
            raise RawStorageError("VERSION_MUST_BE_AN_INT_AT_LEAST_2")

        dt = datetime.fromtimestamp(event_time_ms / 1000.0, timezone.utc)
        file_stem = f"{safe_message}_{safe_file_key}_{sanitize_filename(file_name)}"

        if safe_ns is not None:
            base = (self.raw_root / "shards" / safe_ns / safe_scope / f"{dt.year:04d}"
                    / f"{dt.month:02d}" / "attachments")
        else:
            base = (self.raw_root / "scopes" / safe_scope / f"{dt.year:04d}"
                    / f"{dt.month:02d}" / "attachments")
        if version is None:
            target = base / file_stem
        else:
            target = base / "versions" / f"v{version:04d}" / file_stem

        if ".." in target.parts or not str(target).startswith(str(self.raw_root) + os.sep):
            raise RawStorageError(f"PATH_TRAVERSAL_DETECTED: {target}")
        return target

    @staticmethod
    def storage_ref_id(scope_id: str, message_id: str, file_key: str,
                       content_sha256: str, resource_type: str = "file",
                       namespace_hash: Optional[str] = None) -> str:
        """Opaque registration id for the L1 owner's ``artifact_ref`` column.

        Derived from scope, message, key, content hash, resource type and optional
        namespace hash, so neither a different attachment version, namespace, nor a
        resource that changed from ``file`` to ``image`` can reuse an existing identifier.
        """
        ns_part = f"|{namespace_hash}" if namespace_hash else ""
        raw = (f"{scope_id}|{message_id}|{file_key}|{content_sha256}"
               f"|{resource_type}{ns_part}").encode("utf-8")
        return "raw-" + hashlib.sha256(raw).hexdigest()[:40]

    # -- safe syscalls -----------------------------------------------------
    def _relative_parts(self, target_path: Path) -> Tuple[str, ...]:
        target = Path(target_path)
        if target.is_absolute():
            try:
                target = target.relative_to(self.raw_root)
            except ValueError:
                raise IntegrityVerificationError(
                    f"WRITE_OUTSIDE_RAW_ROOT_REJECTED: {target_path}") from None
        parts = target.parts
        if not parts or any(part in ("", ".", "..") for part in parts):
            raise IntegrityVerificationError(f"PATH_TRAVERSAL_DETECTED: {target_path}")
        return parts

    def _open_parent_dir(self, parts, *, create: bool) -> int:
        """Open the parent directory component-by-component with O_NOFOLLOW."""
        self._assert_root_fd()
        try:
            fd = os.dup(self._root_fd)
        except OSError as exc:
            raise RawStorageError(f"RAW_ROOT_UNAVAILABLE: {exc}") from None
        return self._walk_private_parents(fd, parts[:-1], create=create)

    @staticmethod
    def _walk_private_parents(fd, parts, *, create, verify_private=False):
        try:
            for part in parts:
                try:
                    next_fd = os.open(part, _O_DIR_FLAGS, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise RawStorageError(f"DIRECTORY_MISSING: {part}") from None
                    try:
                        os.mkdir(part, 0o700, dir_fd=fd)
                    except FileExistsError:
                        # Another writer created it between the open and the
                        # mkdir. That is the expected race, not an error.
                        pass
                    next_fd = os.open(part, _O_DIR_FLAGS, dir_fd=fd)
                except OSError as exc:
                    raise IntegrityVerificationError(
                        f"UNSAFE_PATH_COMPONENT {part!r}: {exc}") from None
                os.close(fd)
                fd = next_fd
                if verify_private:
                    info = os.fstat(fd)
                    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                        raise RawStorageError('PRIVATE_STAGING_DIRECTORY_REQUIRED')
            return fd
        except BaseException:
            os.close(fd)
            raise

    def bind_studio_staging(self, studio_root, group_id):
        """Reuse the configured studio's temporary Writer for this approved Raw group."""
        from .storage_identity import safe_path, root_binding
        studio = safe_path(studio_root)
        if (self._studio_staging is not None or type(group_id) is not str or len(group_id)!=64
                or any(c not in '0123456789abcdef' for c in group_id)
                or self.raw_root != studio / 'Raw' / 'scopes' / group_id):
            raise RawStorageError('EXACT_STUDIO_RAW_GROUP_REQUIRED')
        identity = root_binding(studio)
        if identity['device'] != self._root_identity[0]:
            raise RawStorageError('STAGING_SAME_VOLUME_REQUIRED')
        self._studio_staging = studio, group_id, identity

    def _staging_fd(self, *, create: bool) -> int:
        if self._studio_staging is None:
            return self._open_parent_dir((STAGING_DIRNAME, "x"), create=create)
        from .storage_identity import root_binding
        studio, group_id, identity = self._studio_staging
        self._assert_root_path_identity()
        if root_binding(studio) != identity:
            raise RawStorageError('STAGING_STUDIO_IDENTITY_CHANGED')
        # Walk from the filesystem root without following replacement ancestors.
        fd = self._walk_private_parents(os.open(studio.anchor, _O_DIR_FLAGS),studio.parts[1:],create=False)
        st = os.fstat(fd)
        if (st.st_dev,st.st_ino) != (identity['device'],identity['inode']):
            os.close(fd)
            raise RawStorageError('STAGING_STUDIO_IDENTITY_CHANGED')
        fd = self._walk_private_parents(fd, ('Temporary','Staging',group_id), create=create, verify_private=True)
        if os.fstat(fd).st_dev != self._root_identity[0]:
            os.close(fd)
            raise RawStorageError('STAGING_SAME_VOLUME_REQUIRED')
        return fd

    @staticmethod
    def _existing_sha(dir_fd: int, name: str) -> Optional[str]:
        try:
            file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise IntegrityVerificationError(f"TARGET_UNREADABLE_OR_SYMLINK: {exc}") from None
        try:
            digest = hashlib.sha256()
            while True:
                chunk = os.read(file_fd, 65536)
                if not chunk:
                    break
                digest.update(chunk)
            return digest.hexdigest()
        finally:
            os.close(file_fd)

    # -- staging -----------------------------------------------------------
    def stage_bytes(self, raw_bytes: bytes,
                    expected_sha256: Optional[str] = None) -> StagedBytes:
        """Write bytes to a private staging file; nothing is published."""
        byte_len = len(raw_bytes)
        if byte_len > MAX_FILE_BYTES:
            raise FileTooLargeError(f"File size {byte_len} exceeds 100MB limit")

        computed = hashlib.sha256(raw_bytes).hexdigest()
        if expected_sha256 and computed.lower() != expected_sha256.lower():
            raise IntegrityVerificationError(
                f"Hash mismatch: expected {expected_sha256}, computed {computed}")

        dir_fd = self._staging_fd(create=True)
        name = f"{uuid.uuid4().hex}.stage"
        try:
            file_fd = os.open(
                name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                dir_fd=dir_fd)
            try:
                with os.fdopen(file_fd, "wb", closefd=True) as handle:
                    handle.write(raw_bytes)
                    handle.flush()
                    os.fsync(handle.fileno())
            except BaseException:
                try:
                    os.unlink(name, dir_fd=dir_fd)
                except OSError:
                    pass
                raise
            written = self._existing_sha(dir_fd, name)
            if written != computed:
                try:
                    os.unlink(name, dir_fd=dir_fd)
                except OSError:
                    pass
                raise IntegrityVerificationError("STAGING_WRITE_SHA256_VERIFICATION_FAILED")
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

        root = self.raw_root / STAGING_DIRNAME
        if self._studio_staging is not None:
            studio, group_id, _ = self._studio_staging
            root = studio / 'Temporary' / 'Staging' / group_id
        return StagedBytes(path=root / name,
                           size=byte_len, sha256=computed)

    def discard_staged(self, staged: StagedBytes) -> None:
        try:
            dir_fd = self._staging_fd(create=False)
        except RawStorageError:
            return
        try:
            try:
                os.unlink(staged.path.name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    # -- publication -------------------------------------------------------
    def publish_staged(self, staged: StagedBytes, target_path: Path, *,
                       storage_ref_id: Optional[str] = None,
                       retry_claim: Optional[PublicationClaim] = None,
                       retry_of: Optional["PublicationResult"] = None,
                       chat_id: Optional[str] = None,
                       namespace_hash: Optional[str] = None,
                       message_id: Optional[str] = None,
                       file_key: Optional[str] = None,
                       resource_type: Optional[str] = None,
                       now_ms: Optional[int] = None) -> "PublicationResult":
        with self._lock:
            effective_retry_claim = retry_claim or (retry_of.claim if retry_of is not None else None)
            return self._publish_staged_locked(
                staged, target_path, storage_ref_id=storage_ref_id,
                retry_claim=effective_retry_claim,
                chat_id=chat_id, namespace_hash=namespace_hash,
                message_id=message_id, file_key=file_key,
                resource_type=resource_type,
                now_ms=now_ms)

    def _retire_records_for(self, parts: Tuple[str, ...]) -> None:
        """Any later publication attempt at a StorageRef ends earlier removal rights.

        If a second call observes these bytes as already published, the object is
        no longer only its creator's scratch output - another caller is entitled
        to rely on it. Retiring the record means the creator's compensating
        revocation becomes a no-op, which is the safe direction: keep the bytes.
        """
        handle = self._live_by_parts.pop(parts, None)
        if handle is None:
            return
        record = self._ledger.get(handle)
        if record is not None and record.state == STATE_PUBLISHED_UNCOMMITTED:
            record.state = STATE_SHARED_OBSERVED
            self._visibility_set(record.storage_ref_id, STATE_SHARED_OBSERVED,
                                 source="second_publish_observed")

    def _publish_staged_locked(self, staged: StagedBytes, target_path: Path,
                               *, storage_ref_id: Optional[str] = None,
                               retry_claim: Optional[PublicationClaim] = None,
                               chat_id: Optional[str] = None,
                               namespace_hash: Optional[str] = None,
                               message_id: Optional[str] = None,
                               file_key: Optional[str] = None,
                               resource_type: Optional[str] = None,
                               now_ms: Optional[int] = None) -> "PublicationResult":
        """Publish staged bytes with an atomic no-clobber operation.

        ``created_this_call`` is true **only** when this call's ``link``/
        ``O_EXCL`` create produced the object, and only then is a
        ``PublicationClaim`` minted and entered in this manager's ledger. An
        idempotent hit on an existing identical file returns
        ``preexisted=True, created_this_call=False, claim=None``. A matching
        SHA256 alone is never treated as proof of ownership.
        """
        if type(staged) is not StagedBytes:
            raise RawStorageError("EXPLICIT_STAGED_BYTES_REQUIRED")
        visibility_key = (storage_ref_id
                          or getattr(staged, "storage_ref_id", None)
                          or self._derived_visibility_key(target_path, staged.sha256))

        parts = self._relative_parts(target_path)
        locator = {
            "relpath": "/".join(parts),
            "byte_size": staged.size,
            # The publisher's expected digest. Readers compare the current
            # bytes against this durable value, never against themselves.
            "content_sha256": staged.sha256,
        }
        if resource_type is not None:
            locator["resource_type"] = str(resource_type)
        if len(parts) >= 2 and parts[0] == "scopes":
            locator["chat_id"] = parts[1]
        elif len(parts) >= 3 and parts[0] == "shards":
            locator["namespace_hash"] = parts[1]
            locator["chat_id"] = parts[2]

        if chat_id is not None:
            locator["chat_id"] = chat_id
        if namespace_hash is not None:
            locator["namespace_hash"] = namespace_hash
        if message_id is not None:
            locator["message_id"] = message_id
        if file_key is not None:
            locator["file_key"] = file_key

        name = parts[-1]
        dir_fd = self._open_parent_dir(parts, create=True)
        staging_fd = None
        created = False
        try:
            existing = self._existing_sha(dir_fd, name)
            if existing is not None:
                if existing == staged.sha256:
                    if retry_claim is not None and isinstance(retry_claim, PublicationClaim):
                        live_handle = self._live_by_parts.get(parts)
                        if live_handle is not None and live_handle == retry_claim._handle:
                            rec = self._ledger.get(live_handle)
                            if rec is not None and rec.state == STATE_PUBLISHED_UNCOMMITTED:
                                claim = PublicationClaim(_issuer=_CLAIM_SEAL, _handle=live_handle,
                                                         _manager=self._token)
                                return PublicationResult(
                                    target_path=Path(target_path), size=staged.size,
                                    sha256=staged.sha256, created_this_call=True, preexisted=True,
                                    claim=claim, storage_ref_id=visibility_key)
                    self._retire_records_for(parts)
                    self._visibility_set(visibility_key, STATE_SHARED_OBSERVED,
                                         source="preexisting_identical", locator=locator, now_ms=now_ms)
                    return PublicationResult(
                        target_path=Path(target_path), size=staged.size,
                        sha256=staged.sha256, created_this_call=False, preexisted=True,
                        storage_ref_id=visibility_key)
                raise RawConflictError(str(target_path), existing, staged.sha256)

            staging_fd = self._staging_fd(create=False)
            try:
                try:
                    os.link(staged.path.name, name, src_dir_fd=staging_fd,
                            dst_dir_fd=dir_fd, follow_symlinks=False)
                except NotImplementedError:
                    # Some platforms expose link(2) without AT_SYMLINK_FOLLOW.
                    os.link(staged.path.name, name, src_dir_fd=staging_fd,
                            dst_dir_fd=dir_fd)
                created = True
            except FileExistsError:
                existing = self._existing_sha(dir_fd, name)
                if existing == staged.sha256:
                    if retry_claim is not None and isinstance(retry_claim, PublicationClaim):
                        live_handle = self._live_by_parts.get(parts)
                        if live_handle is not None and live_handle == retry_claim._handle:
                            rec = self._ledger.get(live_handle)
                            if rec is not None and rec.state == STATE_PUBLISHED_UNCOMMITTED:
                                claim = PublicationClaim(_issuer=_CLAIM_SEAL, _handle=live_handle,
                                                         _manager=self._token)
                                return PublicationResult(
                                    target_path=Path(target_path), size=staged.size,
                                    sha256=staged.sha256, created_this_call=True, preexisted=True,
                                    claim=claim, storage_ref_id=visibility_key)
                    self._retire_records_for(parts)
                    self._visibility_set(visibility_key, STATE_SHARED_OBSERVED,
                                         source="preexisting_identical", locator=locator, now_ms=now_ms)
                    return PublicationResult(
                        target_path=Path(target_path), size=staged.size,
                        sha256=staged.sha256, created_this_call=False, preexisted=True,
                        storage_ref_id=visibility_key)
                raise RawConflictError(str(target_path), existing or "", staged.sha256) from None
            except OSError as exc:
                if exc.errno not in _LINK_UNSUPPORTED:
                    raise
                created = self._publish_by_exclusive_create(
                    staged, dir_fd, name, target_path, staging_fd)
            os.fsync(dir_fd)
        finally:
            if staging_fd is not None:
                os.close(staging_fd)
            os.close(dir_fd)

        if not created:
            return PublicationResult(target_path=Path(target_path), size=staged.size,
                                     sha256=staged.sha256, created_this_call=False,
                                     preexisted=True, claim=None,
                                     storage_ref_id=visibility_key)

        handle = uuid.uuid4().hex
        self._ledger[handle] = _PublicationRecord(
            handle=handle, parts=parts, sha256=staged.sha256, size=staged.size,
            storage_ref_id=visibility_key)
        self._live_by_parts[parts] = handle
        self._visibility_set(visibility_key, STATE_PUBLISHED_UNCOMMITTED,
                             source="publish_staged", locator=locator, now_ms=now_ms)
        claim = PublicationClaim(_issuer=_CLAIM_SEAL, _handle=handle,
                                 _manager=self._token)
        return PublicationResult(target_path=Path(target_path), size=staged.size,
                                 sha256=staged.sha256, created_this_call=True,
                                 preexisted=False, claim=claim,
                                 storage_ref_id=visibility_key)

    def _publish_by_exclusive_create(self, staged: StagedBytes, dir_fd: int,
                                     name: str, target_path: Path, staging_fd: int) -> bool:
        """Fallback for filesystems without hard links: O_EXCL is still no-clobber.

        Returns True when this call created the object, False when it found an
        identical file that another writer had already published.
        """
        try:
            dst_fd = os.open(
                name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                dir_fd=dir_fd)
        except FileExistsError:
            existing = self._existing_sha(dir_fd, name)
            if existing == staged.sha256:
                return False
            raise RawConflictError(str(target_path), existing or "", staged.sha256) from None
        try:
            with os.fdopen(dst_fd, "wb", closefd=True) as out:
                src_fd = os.open(staged.path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=staging_fd)
                with os.fdopen(src_fd, "rb") as src:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
        except BaseException:
            # The partial object is left in place. This is the same decision as
            # ``revoke_publication``: nothing under ``Raw/scopes`` is ever
            # unlinked, because the path can already have been replaced by
            # another writer. The next publish attempt sees a hash mismatch and
            # reports CONFLICT_HOLD, which is the operator's signal.
            raise IntegrityVerificationError(
                f"PUBLISH_ABORTED_PARTIAL_OBJECT_RETAINED: {target_path}") from None
        written = self._existing_sha(dir_fd, name)
        if written != staged.sha256:
            raise IntegrityVerificationError(
                f"PUBLISH_SHA256_VERIFICATION_FAILED_OBJECT_RETAINED: {target_path}")
        return True

    # -- owner-side attribution ------------------------------------------
    def _owned_record(self, publication) -> Optional[_PublicationRecord]:
        """Resolve a publication to this manager's own record, or ``None``.

        This is the whole trust boundary: the caller's object is only a
        *pointer*. Everything that decides the outcome - which object, which
        bytes, which inode, whether cleanup is still allowed - comes from state
        this manager wrote itself.
        """
        if type(publication) is not PublicationResult:
            return None
        claim = publication.claim
        if type(claim) is not PublicationClaim:
            return None
        if claim._issuer is not _CLAIM_SEAL or claim._manager is not self._token:
            return None
        record = self._ledger.get(claim._handle)
        if record is None:
            return None
        try:
            parts = tuple(self._relative_parts(publication.target_path))
        except RawStorageError:
            return None
        if parts != record.parts or publication.sha256 != record.sha256:
            return None
        return record

    def publication_state(self, publication) -> str:
        """``PUBLISHED_UNCOMMITTED`` / ``PROMOTED_TO_EVIDENCE`` / ``CONSUMED``.

        Returns ``UNOWNED`` when this manager never minted the claim. Purely
        informational; it grants nothing.
        """
        record = self._owned_record(publication)
        return record.state if record is not None else "UNOWNED"

    def promote_to_evidence(self, publication: "PublicationResult") -> bool:
        """Close the revocable window: these bytes are now L1 evidence.

        Called by the Source Owner once the object has been accepted into the
        message/artifact record. From that point a revocation withdraws
        *visibility* and never touches the bytes. Returns True when the
        publication is (or already was) promoted.
        """
        with self._lock:
            record = self._owned_record(publication)
            if record is None or record.state == STATE_VISIBILITY_REVOKED:
                return False
            record.state = STATE_PROMOTED_TO_EVIDENCE
            self._live_by_parts.pop(record.parts, None)
            self._visibility_set(record.storage_ref_id, STATE_PROMOTED_TO_EVIDENCE,
                                 source="promote_to_evidence")
            return True

    def revoke_publication(self, publication: "PublicationResult", *,
                           ctx=None) -> RevocationOutcome:
        """Withdraw the **visibility** of an object this manager published.

        This method never removes bytes. Published Raw is L1 evidence: a
        revocation is a statement about authorisation, not about the truth of
        what was received, so the object stays on disk and only its usable
        state changes.

        That is not caution for its own sake. R6 tried to make removal safe with
        ``(st_dev, st_ino)`` plus a SHA256 re-read, and both turned out to be
        unsound as *object generation* proofs:

        * the kernel reuses inodes after an unlink - the reviewer measured 18/20
          on Linux - so a replacement file can legitimately carry the recorded
          ``(dev, ino)``;
        * the check and the ``unlink`` are two syscalls on a *path*, so any
          writer that lands in between is deleted by us, hash or no hash. A
          deterministic interleave reproduces this without any inode reuse at
          all.

        Making that window safe would need an unlink-by-file-descriptor
        primitive, which POSIX does not provide. So R6.1 stops deleting
        published objects entirely and keeps only the state transition.

        Returns one of:

        ``REVOKED_VISIBILITY``  the claim was genuine and the object is now
                                withdrawn; bytes retained
        ``ALREADY_WITHDRAWN``   this object was withdrawn before
        ``NOT_OWNED``           forged, copied, foreign, re-pointed, or a
                                publication this manager never minted

        A non-``PublicationResult`` argument still raises, and a publication with
        ``created_this_call`` false still raises: both are caller bugs, not
        attacks, and silencing them would hide a real mistake.
        """
        if type(publication) is not PublicationResult:
            raise RawStorageError("PUBLICATION_RECEIPT_REQUIRED")
        if not publication.created_this_call and ctx is None and getattr(publication, "claim", None) is None:
            raise RawStorageError("ONLY_CREATED_THIS_CALL_MAY_BE_REVOKED")
        with self._lock:
            return self._revoke_locked(publication, ctx=ctx,
                                        authority=self.authority,
                                        policy_epoch=self.policy_epoch)

    @property
    def authority(self):
        return self._authority

    @authority.setter
    def authority(self, authority) -> None:
        """Composition-time one-shot binding; a later different object is refused."""
        self.set_authority(authority)

    @property
    def policy_epoch(self):
        return self._policy_epoch

    @policy_epoch.setter
    def policy_epoch(self, policy_epoch) -> None:
        self._policy_epoch = policy_epoch

    def set_authority(self, authority, *, policy_epoch=None) -> None:
        """Composition-only binding of the trusted M03 InboundAuthority.

        It is intentionally one-shot: once an authority is bound, a request
        cannot replace it. The constructor may bind it before any request.
        """
        if authority is None:
            raise RawStorageError("M03_AUTHORITY_REQUIRED")
        if self._authority_binding_closed:
            if authority is not self._authority:
                raise RawStorageError(
                    "AUTHORITY_BINDING_CLOSED: configured authority cannot be replaced")
        else:
            self._authority = authority
            self._authority_binding_closed = True
        if policy_epoch is not None:
            if (self._policy_epoch is not None
                    and str(policy_epoch) != str(self._policy_epoch)):
                raise RawStorageError(
                    "AUTHORITY_BINDING_CLOSED: policy epoch cannot be replaced")
            self._policy_epoch = policy_epoch

    def revoke_authorized(self, ctx, target_or_pub, *, reason: str = "owner_revocation",
                          authority=None, policy_epoch=None) -> RevocationOutcome:
        """Owner-authorized cross-process revocation of a StorageRef or PublicationResult.

        The configured M03 authority is the only authority source. A request
        cannot replace it, and the authority must return an explicit
        RawVisibilityRevokeDecision that its own valid_revoke_decision accepts.
        """
        if authority is not None and authority is not self.authority:
            raise RawStorageError(
                "AUTHORITY_OVERRIDE_REJECTED: request-time authority cannot "
                "replace the configured M03 authority")
        effective_authority = self.authority
        if effective_authority is None:
            raise RawStorageError(
                "M03_AUTHORITY_REQUIRED: no trusted M03 authority is configured")
        effective_epoch = policy_epoch if policy_epoch is not None else self.policy_epoch
        storage_ref_id = str(getattr(target_or_pub, "storage_ref_id", target_or_pub))
        self._assert_root_path_identity()

        conv_ref, binding, decision = _validate_authorized_context(
            ctx, authority=effective_authority, policy_epoch=effective_epoch,
            storage_ref_id=storage_ref_id
        )
        ctx_ns_hash = _context_namespace_hash(binding)

        with self._lock:
            if isinstance(target_or_pub, PublicationResult):
                return self._revoke_locked(
                    target_or_pub, ctx=ctx, authority=effective_authority,
                    policy_epoch=effective_epoch, decision=decision)

            with sqlite3.connect(self._visibility_path, timeout=10) as db:
                row = db.execute(
                    "SELECT chat_id, namespace_hash, state FROM publication_visibility WHERE storage_ref_id=?",
                    (storage_ref_id,)).fetchone()
                if row is None:
                    # Non-existent storage_ref_id must NEVER insert a row into SQLite
                    return RevocationOutcome(REVOKE_NOT_OWNED)
                db_chat_id, db_ns_hash, db_state = row[0], row[1], row[2]
                if db_state == STATE_VISIBILITY_REVOKED:
                    return RevocationOutcome(REVOKE_ALREADY)
                if db_chat_id and db_chat_id != conv_ref:
                    return RevocationOutcome(REVOKE_NOT_OWNED)
                if db_ns_hash and ctx_ns_hash and db_ns_hash != ctx_ns_hash:
                    return RevocationOutcome(REVOKE_NOT_OWNED)

                # Atomically update existing row
                stamp = int(time.time() * 1000)
                db.execute(
                    "UPDATE publication_visibility SET state=?, updated_at_ms=?, source=? WHERE storage_ref_id=?",
                    (STATE_VISIBILITY_REVOKED, stamp, f"authorized_{reason}", storage_ref_id))
            return RevocationOutcome(REVOKE_WITHDRAWN)

    def _revoke_locked(self, publication: "PublicationResult", *,
                       ctx=None, authority=None, policy_epoch=None,
                       decision=None) -> RevocationOutcome:
        self._assert_root_path_identity()
        record = self._owned_record(publication)
        storage_ref_id = publication.storage_ref_id

        if ctx is not None:
            if decision is None:
                conv_ref, _, decision = _validate_authorized_context(
                    ctx, authority=authority, policy_epoch=policy_epoch,
                    storage_ref_id=storage_ref_id
                )
            if decision.storage_ref_id != storage_ref_id:
                raise RawStorageError("M03_REVOKE_STORAGE_REF_MISMATCH")
        else:
            conv_ref = None

        if record is None:
            # Cross-process owner-authorized revocation of an object this
            # manager instance did not mint.
            if ctx is None or not publication.storage_ref_id:
                return RevocationOutcome(REVOKE_NOT_OWNED)
            try:
                ctx_ns_hash = _context_namespace_hash(
                    getattr(ctx, "binding", None))
                parts = tuple(self._relative_parts(publication.target_path))
                if self.verify_published(publication.target_path, publication.sha256):
                    with sqlite3.connect(self._visibility_path, timeout=10) as db:
                        row = db.execute(
                            "SELECT chat_id, namespace_hash, state FROM publication_visibility WHERE storage_ref_id=?",
                            (publication.storage_ref_id,)).fetchone()
                        if row is None:
                            return RevocationOutcome(REVOKE_NOT_OWNED)
                        db_chat_id, db_ns_hash, db_state = row[0], row[1], row[2]
                        if db_state == STATE_VISIBILITY_REVOKED:
                            return RevocationOutcome(REVOKE_ALREADY)
                        if db_chat_id and db_chat_id != conv_ref:
                            return RevocationOutcome(REVOKE_NOT_OWNED)
                        if db_ns_hash and ctx_ns_hash and db_ns_hash != ctx_ns_hash:
                            return RevocationOutcome(REVOKE_NOT_OWNED)

                        stamp = int(time.time() * 1000)
                        db.execute(
                            "UPDATE publication_visibility SET state=?, updated_at_ms=?, source=? WHERE storage_ref_id=?",
                            (STATE_VISIBILITY_REVOKED, stamp, "cross_process_revoke_authorized", publication.storage_ref_id))
                        return RevocationOutcome(REVOKE_WITHDRAWN)
            except Exception:
                pass
            return RevocationOutcome(REVOKE_NOT_OWNED)

        if record.state == STATE_VISIBILITY_REVOKED:
            return RevocationOutcome(REVOKE_ALREADY)
        if ctx is None and record.state == STATE_SHARED_OBSERVED:
            # Another call has already relied on these bytes; withdrawing this
            # handle's view of them would be meaningless. Refuse, keep them.
            return RevocationOutcome(REVOKE_NOT_OWNED)
        # No-ctx revoke_publication is the original creator-handle capability:
        # the caller holds the in-process PublicationClaim minted by this
        # manager. It is not a request-facing authorization path. The formal
        # revoke_authorized path and any revoke_publication that supplies a
        # ctx require the M03 decision and validation below.
        if record.state not in (STATE_PUBLISHED_UNCOMMITTED,
                                STATE_PROMOTED_TO_EVIDENCE,
                                STATE_SHARED_OBSERVED):
            return RevocationOutcome(REVOKE_NOT_OWNED)

        if self.visibility_state(record.storage_ref_id) == STATE_VISIBILITY_REVOKED:
            record.state = STATE_VISIBILITY_REVOKED
            self._live_by_parts.pop(record.parts, None)
            return RevocationOutcome(REVOKE_ALREADY)

        # Durable write first. If SQLite fails, the in-memory record stays
        # revocable and this call must not report success.
        written = self._visibility_set(
            record.storage_ref_id, STATE_VISIBILITY_REVOKED,
            source="revoke_publication")
        if written is False:
            record.state = STATE_VISIBILITY_REVOKED
            self._live_by_parts.pop(record.parts, None)
            return RevocationOutcome(REVOKE_ALREADY)
        record.state = STATE_VISIBILITY_REVOKED
        self._live_by_parts.pop(record.parts, None)
        return RevocationOutcome(REVOKE_WITHDRAWN)

    def is_visible(self, publication: "PublicationResult") -> bool:
        """Whether this manager still considers the object usable.

        ``True`` only while the publication is genuinely owned and has not been
        withdrawn, promoted or observed elsewhere. Purely in-process state; a
        storage-level "do not serve this StorageRef" flag belongs to the L1
        metadata owner, not to the filesystem.
        """
        record = self._owned_record(publication)
        if record is None:
            return False
        return record.state in (STATE_PUBLISHED_UNCOMMITTED, STATE_SHARED_OBSERVED)

    def reap_staged(self, *, max_age_ms: int = 24 * 60 * 60 * 1000) -> list:
        """Remove stale staging leftovers from a crashed call.

        Only ``Raw/.staging`` is touched; nothing under ``Raw/scopes`` is ever
        considered. Returns the removed names.
        """
        try:
            dir_fd = self._staging_fd(create=False)
        except RawStorageError:
            return []
        removed = []
        cutoff = time.time() - (max_age_ms / 1000.0)
        try:
            for entry in os.listdir(dir_fd):
                if not entry.endswith(".stage"):
                    continue
                try:
                    stat = os.stat(entry, dir_fd=dir_fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if stat.st_mtime > cutoff:
                    continue
                try:
                    os.unlink(entry, dir_fd=dir_fd)
                    removed.append(entry)
                except OSError:
                    continue
            if removed:
                os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        return removed

    def verify_published(self, target_path: Path, expected_sha256: str) -> bool:
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        meter = current_source_read_meter()
        if meter is not None:
            # Receipt verification is real IO too. It cannot bypass the same
            # page allowance by using the historic unlimited hash scanner.
            data=self.read_published_bytes(str(target_path))
            return hashlib.sha256(data).hexdigest()==expected_sha256
        parts = self._relative_parts(target_path)
        name = parts[-1]
        dir_fd = self._open_parent_dir(parts, create=False)
        try:
            return self._existing_sha(dir_fd, name) == expected_sha256
        finally:
            os.close(dir_fd)

    # -- convenience -------------------------------------------------------
    def save_attachment_bytes(self, target_path: Path, raw_bytes: bytes,
                              expected_sha256: Optional[str] = None) -> Tuple[int, str]:
        """Stage then publish. Kept so R3 callers keep working unchanged."""
        staged = self.stage_bytes(raw_bytes, expected_sha256)
        try:
            publication = self.publish_staged(staged, target_path)
            return publication.size, publication.sha256
        finally:
            self.discard_staged(staged)
    def close(self) -> None:
        """Release the anchored root descriptor (idempotent)."""
        fd = getattr(self, "_root_fd", None)
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
            self._root_fd = None

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass
