"""
XUANWU L1 - Raw v1 Physical Initialization and Persistent Landing Engine (G10)

Task ID: XUANWU.STUDIO.G10.L1_RAW_PHYSICAL_LANDING_TRUST_AND_RECOVERY_REPAIR.20261108
Role: L1 Raw Storage Implementer / Persistent Evidence Security Engineer / SQLite Recovery Engineer

G10 invariants:
1. Physical isolation: every directory and file resides under an approved absolute
   data_root. The raw user-supplied path is validated before any resolve(); a symlink
   root or a user-controlled symlink ancestor is rejected. Locator reads use
   dirfd + O_NOFOLLOW and never follow a symlink.
2. Canonical L1 reuse: ChatShardStore, RawStorageManager, L1ReceiptAuthority and the
   M03 InboundAuthority remain the only owners. There is no second registry, ACL or
   storage runtime.
3. Expected digest binding: the publisher persists its expected SHA256, byte length,
   namespace, chat, message and file key in the existing publication visibility
   ledger. A reader compares the current bytes against that durable record; it never
   compares a freshly read hash against the same file and calls that proof.
4. Commit protocol: stage -> publish (pending) -> message SQLite commit -> receipt ->
   promote to evidence. A crash or failure before promotion leaves the original bytes
   on disk and the object in a non-consumable pending state. The reader refuses it.
   This is crash-consistent, reconciliation-based eventual consistency, not a claim
   that two SQLite databases and a filesystem form one atomic transaction.
5. Author binding: the stored author is the authenticated AuthContext member. A
   caller-supplied sender that disagrees is rejected before any bytes are published.
   The signed envelope is never mutated to manufacture consistency.
6. Key lifecycle: initialize_new_storage and reopen_existing_storage are distinct.
   Existing data without its receipt key enters RECOVERY/HOLD; a new key is never
   generated silently.
7. Namespace isolation: StorageRef and physical locator are namespace-bound through
   RawStorageManager.resolve_attachment_path(namespace_hash=...). Cross-namespace
   reads are rejected.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import uuid
from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock
import json
import os
from pathlib import Path
import sqlite3
import stat
import time
from typing import Any, Callable, Dict, List, Optional

from xcsoa_runtime.evidence.l1.raw_storage_contract import RawStorageManager
from xcsoa_runtime.evidence.l1.raw_storage_contract import PublicationClaim
from xcsoa_runtime.evidence.l1.raw_storage_contract import PublicationResult
from xcsoa_runtime.evidence.l1.raw_storage_contract import RevocationOutcome
from xcsoa_runtime.evidence.l1.raw_storage_contract import RawStorageError
from xcsoa_runtime.evidence.l1.raw_storage_contract import RawConflictError
from xcsoa_runtime.evidence.l1.raw_storage_contract import IntegrityVerificationError
from xcsoa_runtime.evidence.l1.raw_storage_contract import STATE_PUBLISHED_UNCOMMITTED
from xcsoa_runtime.evidence.l1.raw_storage_contract import STATE_SHARED_OBSERVED
from xcsoa_runtime.evidence.l1.raw_storage_contract import STATE_PROMOTED_TO_EVIDENCE
from xcsoa_runtime.evidence.l1.raw_storage_contract import STATE_VISIBILITY_REVOKED
from xcsoa_runtime.evidence.l1.raw_storage_contract import REVOKE_WITHDRAWN
from xcsoa_runtime.evidence.l1.raw_storage_contract import REVOKE_ALREADY
from xcsoa_runtime.evidence.l1.l1_bridge import to_l1_origin_from_envelope
from xcsoa_runtime.evidence.l1.raw_storage_contract import REVOKE_NOT_OWNED
from xcsoa_runtime.evidence.l1.raw_storage_contract import namespace_hash_for_identity
from xcsoa_runtime.evidence.l1.l1_source_receipt import L1ReceiptAuthority
from xcsoa_runtime.evidence.l1.l1_source_receipt import AttachmentClaim
from xcsoa_runtime.evidence.l1.l1_source_receipt import SourceReceipt
from xcsoa_runtime.evidence.l1.l1_source_receipt import SourceReceiptError
from xcsoa_runtime.evidence.l1.l1_source_receipt import SourceReceiptMismatch
from xcsoa_runtime.evidence.l1.l1_source_receipt import SyntheticClock
from xcsoa_runtime.evidence.l1.l1_source_receipt import MultiAttachmentOwnerSchemaPending
from xcsoa_runtime.evidence.l1.l1_chat_shards import ChatShardStore
from xcsoa_runtime.evidence.l1.l1_chat_shards import ShardNamespace
from xcsoa_runtime.evidence.l1.l1_chat_shards import DELIVERY_INDEX_TABLES
from xcsoa_runtime.evidence.l1.l1_chat_shards import SHARD_TABLES
from xcsoa_runtime.evidence.l1.l1_chat_shards import _identifier
from xcsoa_runtime.evidence.l1.l1_chat_shards import _hash
from xcsoa_runtime.auth import AuthContext, ProviderBinding, InboundAuthority


SYNTHETIC_AUTHORIZATION = "SYNTHETIC_LOCAL_DEMO"
TRUSTED_AUTHORIZATION = "TRUSTED_INJECTED"
MIXED_AUTHORIZATION_HOLD = "MIXED_AUTHORIZATION_HOLD"

# The macOS system aliases are owned by the platform, not by the caller. They
# are the only symlinks that may appear in an ancestor of a temporary test root;
# any symlink below that prefix is treated as an attack.
_PLATFORM_SYMLINK_ALIASES = {
    Path("/var"): Path("/private/var"),
    Path("/tmp"): Path("/private/tmp"),
    Path("/etc"): Path("/private/etc"),
}

_PENDING_STATES = (STATE_PUBLISHED_UNCOMMITTED, STATE_SHARED_OBSERVED)


@contextmanager
def _closing_connect(*args, **kwargs):
    conn = sqlite3.connect(*args, **kwargs)
    try:
        yield conn
    finally:
        try:
            conn.close()
        except Exception:
            pass


class RawLandingError(Exception):
    """Base exception for Raw physical landing operations."""
    pass


class PhysicalSecurityError(RawLandingError):
    """Raised on symlink, path traversal, or permission boundary violation."""
    pass


class EvidenceIntegrityError(RawLandingError):
    """Raised when on-disk bytes or database records fail verification."""
    pass


@dataclass(frozen=True)
class EvidenceLandingRecord:
    """Immutable record returned upon successful landing of an Evidence file."""
    message_id: str
    chat_id: str
    source_ref: str
    storage_ref_id: Optional[str]
    target_path: Optional[str]
    content_sha256: str
    byte_size: int
    receipt: SourceReceipt
    source_version: int
    revision: int
    visibility_state: str
    landed_at_ms: int
    #: Set only when the durable evidence commit succeeded but a later
    #: in-memory bookkeeping step failed. The object is readable; the caller
    #: must not treat this as "not committed" and must not delete the bytes.
    post_commit_warning: Optional[str] = None
    evidence_scope: str = "UNSPECIFIED"
    formal_evidence: bool = False


@dataclass(frozen=True)
class VerifiedEvidencePayload:
    """Full evidence payload returned only after the trusted chain passes."""
    message_id: str
    chat_id: str
    sender_id: str
    text_content: str
    storage_ref_id: Optional[str]
    target_path: Optional[str]
    raw_bytes: bytes
    content_sha256: str
    byte_size: int
    source_version: int
    revision: int
    receipt_anchor: Dict[str, Any]
    visibility_state: str
    verified: bool
    evidence_scope: str = "UNSPECIFIED"
    formal_evidence: bool = False


@dataclass(frozen=True)
class PhysicalDefaultAuthority:
    """Synthetic authority for standalone local demonstrations only.

    It is deliberately permissive and MUST NOT be installed into a trusted C01
    composition root. The session exposes authorization_mode so a caller cannot
    mistake this object for production authorization.
    """
    mode: str = SYNTHETIC_AUTHORIZATION

    def _owns_context(self, ctx) -> bool:
        return True

    def authorize_revoke_raw(self, ctx, storage_ref_id: str) -> bool:
        return True


class RawPhysicalStorageInitializer:
    """Manages physical initialization, directory structure, permissions, and health audit."""

    def __init__(self, data_root: Path, *, layout_mode="LEGACY_V1", fault_hook=None):
        from .storage_identity import LAYOUTS
        if layout_mode not in LAYOUTS:
            raise PhysicalSecurityError("STORAGE_LAYOUT_UNSUPPORTED")
        self.layout_mode = layout_mode
        self.fault_hook = fault_hook
        self.raw_input_path = Path(data_root)
        self.data_root: Optional[Path] = None
        self.shards_root: Optional[Path] = None
        self.raw_root: Optional[Path] = None
        self.keys_root: Optional[Path] = None
        self.receipt_key_path: Optional[Path] = None

    # -- path validation ---------------------------------------------------
    def _verify_safe_path(self, path: Path) -> None:
        for candidate in (path, *path.parents):
            if not candidate.is_symlink():
                continue
            alias = _PLATFORM_SYMLINK_ALIASES.get(candidate)
            if alias is not None:
                try:
                    if candidate.resolve() == alias:
                        continue
                except OSError:
                    pass
            raise PhysicalSecurityError("SYMLINK_REJECTED: " + str(candidate))

    def _prepare_root_path(self) -> Path:
        """Validate the user-supplied path BEFORE resolving it."""
        p = self.raw_input_path
        if not p.is_absolute():
            raise PhysicalSecurityError("APPROVED_ABSOLUTE_DATA_ROOT_REQUIRED")
        if ".." in p.parts:
            raise PhysicalSecurityError("PATH_TRAVERSAL_DETECTED: " + str(p))
        self._verify_safe_path(p)
        resolved = p.resolve()
        if not resolved.is_absolute() or ".." in resolved.parts:
            raise PhysicalSecurityError("APPROVED_ABSOLUTE_DATA_ROOT_REQUIRED")
        self.data_root = resolved
        self.shards_root = resolved / "shards"
        self.raw_root = resolved / "Raw" if self.layout_mode == "LEGACY_V1" else resolved
        self.keys_root = resolved / "keys"
        self.receipt_key_path = self.keys_root / "receipt.key"
        return resolved

    def _storage_exists(self) -> bool:
        raw_root = self.raw_root
        shards_root = self.shards_root
        if raw_root is None or shards_root is None:
            return False
        if (raw_root / ".l1" / "publication-visibility.sqlite").exists():
            return True
        if (shards_root / "delivery-index.sqlite").exists():
            return True
        if shards_root.is_dir():
            try:
                if any(shards_root.glob("*.sqlite")):
                    return True
            except OSError:
                pass
        if raw_root.is_dir():
            try:
                for _entry in os.scandir(raw_root):
                    return True
            except OSError:
                pass
        return False

    def _assert_owner(self) -> None:
        if self.data_root is None or not self.data_root.is_dir():
            raise PhysicalSecurityError("DATA_ROOT_DIRECTORY_UNAVAILABLE")
        stat_info = self.data_root.stat()
        if stat_info.st_uid != os.getuid():
            raise PhysicalSecurityError("DATA_ROOT_UID_MISMATCH")

    def _fault(self, stage):
        if self.fault_hook is not None:
            self.fault_hook(stage)

    @contextmanager
    def _maintenance_lock(self, *, existing=False):
        """Lock outside the not-yet-created root; never unlink a lock inode."""
        from .storage_identity import safe_path
        parent = self.data_root.parent
        safe_path(parent)
        if not existing:
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        name = '.l1-bootstrap-' + hashlib.sha256(str(self.data_root).encode()).hexdigest() + '.lock'
        fd = os.open(parent / name, os.O_NOFOLLOW | (os.O_RDONLY if existing else os.O_RDWR | os.O_CREAT), 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600:
                raise PhysicalSecurityError("BOOTSTRAP_LOCK_IDENTITY_INVALID")
            acquire_file_lock(fd)
            self._verify_safe_path(self.data_root)
            yield
        finally:
            os.close(fd)

    def _assert_new_empty(self):
        if self.data_root.exists():
            if not self.data_root.is_dir() or any(self.data_root.iterdir()):
                raise PhysicalSecurityError("DATA_ROOT_NOT_EMPTY_FOR_INITIALIZATION")
            self._assert_owner()

    def _establish_database_identity(self, storage_uuid, key_id):
        for path in (self.shards_root / 'delivery-index.sqlite',
                     self.raw_root / '.l1' / 'publication-visibility.sqlite'):
            with _closing_connect(path, timeout=10) as db:
                db.execute("CREATE TABLE l1_storage_identity(storage_uuid TEXT NOT NULL, key_id TEXT NOT NULL, schema_family TEXT NOT NULL)")
                db.execute("INSERT INTO l1_storage_identity VALUES(?,?,?)", (storage_uuid, key_id, 'RAW_PHYSICAL_V1'))
                db.commit()

    def _ready_document(self, storage_uuid, key, *, recovery_reference=None):
        from .storage_identity import FORMAT, root_binding, key_id, schema_record, sign
        doc = {'format': FORMAT, 'phase': 'READY', 'schema_family': 'RAW_PHYSICAL_V1',
               'layout_mode': self.layout_mode, 'storage_uuid': storage_uuid,
               'root_binding': root_binding(self.data_root), 'key_id': key_id(key),
               'schemas': {'delivery': schema_record(self.shards_root / 'delivery-index.sqlite'),
                           'visibility': schema_record(self.raw_root / '.l1' / 'publication-visibility.sqlite')}}
        if recovery_reference is not None:
            doc['recovery_reference'] = recovery_reference
        return sign(doc, key)

    def initialize_new_storage(self) -> Dict[str, Any]:
        """The only key creation capability: explicit NEW_EMPTY bootstrap.

        READY here names the Raw/Source core only. A five-type Schema Gate must
        additionally validate its own original layout before publishing success.
        A failed/crashed bootstrap leaves INCOMPLETE and is never auto-retried.
        """
        from .storage_identity import (MANIFEST_NAME, FORMAT, write_new,
            publish_manifest, canonical, key_id, fsync_directory)
        self._prepare_root_path()
        self._assert_new_empty()  # no chmod, mkdir, key IO or DDL before this
        with self._maintenance_lock():
            self._assert_new_empty()
            self.data_root.mkdir(mode=0o700, exist_ok=True)
            os.chmod(self.data_root, 0o700)
            self._assert_owner()
            storage_uuid = str(uuid.uuid4())
            write_new(self.data_root / MANIFEST_NAME, canonical({
                'format': FORMAT, 'phase': 'INCOMPLETE', 'storage_uuid': storage_uuid,
                'layout_mode': self.layout_mode}))
            self._fault('after_incomplete_manifest')
            for directory in (self.shards_root, self.raw_root, self.keys_root,
                              self.raw_root / '.staging', self.raw_root / '.l1'):
                directory.mkdir(mode=0o700, exist_ok=True)
                os.chmod(directory, 0o700)
            key = os.urandom(32)
            write_new(self.receipt_key_path, key)
            self._fault('after_key_created')
            with _closing_connect(self.shards_root / 'delivery-index.sqlite', timeout=10) as db:
                db.execute('PRAGMA journal_mode=WAL')
                db.execute('PRAGMA synchronous=FULL')
                db.execute('CREATE TABLE event_routes(event_id TEXT PRIMARY KEY,payload_hash TEXT NOT NULL,shard_fingerprint TEXT NOT NULL)')
                db.execute('CREATE TABLE message_routes(message_id TEXT PRIMARY KEY,shard_fingerprint TEXT NOT NULL)')
                db.commit()
            self._fault('after_delivery_schema')
            RawStorageManager._bootstrap_visibility_schema(self.raw_root)
            self._fault('after_visibility_schema')
            self._establish_database_identity(storage_uuid, key_id(key))
            for path in (self.shards_root / 'delivery-index.sqlite', self.raw_root / '.l1' / 'publication-visibility.sqlite'):
                os.chmod(path, 0o600)
            fsync_directory(self.shards_root)
            fsync_directory(self.raw_root / '.l1')
            self._fault('before_ready')
            publish_manifest(self.data_root, self._ready_document(storage_uuid, key))
            fsync_directory(self.data_root.parent)
        return self.reopen_existing_storage()

    def reopen_existing_storage(self) -> Dict[str, Any]:
        """Load-only admission, including key/root/schema identity, before writers."""
        from .storage_identity import validate_storage, StorageIdentityError
        self._prepare_root_path()
        try:
            self.storage_identity, _ = validate_storage(self.data_root, layout_mode=self.layout_mode)
        except (StorageIdentityError, OSError, sqlite3.DatabaseError) as exc:
            raise PhysicalSecurityError(str(exc)) from None
        return self.inventory()

    def open_or_initialize(self) -> Dict[str, Any]:
        """Deprecated compatibility loader: creation now requires explicit bootstrap."""
        return self.reopen_existing_storage()

    def initialize(self, *, create: bool = False) -> Dict[str, Any]:
        """Compatibility spelling with explicit create capability, never auto-detect."""
        return self.initialize_new_storage() if create else self.reopen_existing_storage()

    def rebind_restored_storage(self, *, expected_manifest_sha256, expected_key_id,
                                recovery_reference):
        """Explicit maintenance after verified M1 copy, never a normal REOPEN.

        Digests must come from the independently retained verified bundle, not
        be calculated from the candidate restoration and passed back as trust.
        Preserve key, storage UUID, DB bytes and Receipt seals; change only the
        physical root binding. Writer control and current authorization remain
        responsibilities of the original Operations/Governance owners.
        """
        from .storage_identity import (MANIFEST_NAME, protected_read, validate_storage,
            key_id, root_binding, sign, publish_manifest, StorageIdentityError)
        self._prepare_root_path()
        if not recovery_reference or not isinstance(recovery_reference, str):
            raise PhysicalSecurityError('EXPLICIT_RECOVERY_REFERENCE_REQUIRED')
        try:
            with self._maintenance_lock():
                encoded = protected_read(self.data_root / MANIFEST_NAME)
                if hashlib.sha256(encoded).hexdigest() != expected_manifest_sha256:
                    raise PhysicalSecurityError('RESTORE_MANIFEST_IDENTITY_MISMATCH')
                doc, key = validate_storage(self.data_root, layout_mode=self.layout_mode, check_root=False)
                if key_id(key) != expected_key_id:
                    raise PhysicalSecurityError('RESTORE_KEY_IDENTITY_MISMATCH')
                doc['root_binding'] = root_binding(self.data_root)
                # The explicit relocation establishes a new physical root. Its
                # APFS evidence is collected at the next registered opening.
                doc.pop('apfs_mount', None)
                doc.pop('apfs_recovery', None)
                doc['recovery_reference'] = recovery_reference
                publish_manifest(self.data_root, sign(doc, key))
        except (StorageIdentityError, OSError, sqlite3.DatabaseError) as exc:
            raise PhysicalSecurityError(str(exc)) from None
        return self.reopen_existing_storage()

    def adopt_existing_storage(self, *, expected_key_id, recovery_reference):
        """Explicit legacy maintenance; caller must supply independently kept key ID.

        No new key, automatic upgrade or accepted schema drift. Without retained
        original-key evidence the only supported outcome is RECOVERY_HOLD.
        """
        from .storage_identity import (MANIFEST_NAME, key_bytes, key_id, readonly_db,
            publish_manifest, root_binding, StorageIdentityError)
        self._prepare_root_path()
        if not recovery_reference or not isinstance(recovery_reference, str):
            raise PhysicalSecurityError('EXPLICIT_RECOVERY_REFERENCE_REQUIRED')
        try:
            with self._maintenance_lock():
                if (self.data_root / MANIFEST_NAME).exists():
                    raise PhysicalSecurityError('IDENTITY_ALREADY_PRESENT_USE_REOPEN_OR_RECOVERY')
                self._assert_owner()
                root_binding(self.data_root)  # reject unsafe legacy mode before additive DDL
                key = key_bytes(self.receipt_key_path)
                if key_id(key) != expected_key_id:
                    raise PhysicalSecurityError('LEGACY_ORIGINAL_KEY_EVIDENCE_MISMATCH')
                self._validate_legacy_schema()
                storage_uuid = str(uuid.uuid4())
                # Publish INCOMPLETE before the first additive identity write.
                from .storage_identity import write_new, canonical, FORMAT
                write_new(self.data_root / MANIFEST_NAME, canonical({
                    'format': FORMAT, 'phase': 'INCOMPLETE', 'storage_uuid': storage_uuid,
                    'layout_mode': self.layout_mode, 'recovery_reference': recovery_reference}))
                self._establish_database_identity(storage_uuid, key_id(key))
                publish_manifest(self.data_root, self._ready_document(storage_uuid, key,
                    recovery_reference=recovery_reference))
        except (StorageIdentityError, OSError, sqlite3.DatabaseError) as exc:
            raise PhysicalSecurityError(str(exc)) from None
        return self.reopen_existing_storage()

    def _validate_legacy_schema(self):
        from .storage_identity import readonly_db
        expectations = [
            (self.shards_root / 'delivery-index.sqlite', 0,
             {'event_routes': [('event_id','TEXT'),('payload_hash','TEXT'),('shard_fingerprint','TEXT')],
              'message_routes': [('message_id','TEXT'),('shard_fingerprint','TEXT')]}, set()),
            (self.raw_root / '.l1' / 'publication-visibility.sqlite', 3,
             {'publication_visibility': [('storage_ref_id','TEXT'),('state','TEXT'),('updated_at_ms','INTEGER'),('source','TEXT'),
                ('namespace_hash','TEXT'),('chat_id','TEXT'),('message_id','TEXT'),('file_key','TEXT'),('relpath','TEXT'),
                ('byte_size','INTEGER'),('content_sha256','TEXT'),('resource_type','TEXT')]}, {'idx_pub_vis_locator'})]
        for path, version, tables, indexes in expectations:
            with readonly_db(path) as db:
                if db.execute('PRAGMA user_version').fetchone()[0] != version or db.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
                    raise PhysicalSecurityError('LEGACY_SCHEMA_UNSUPPORTED')
                actual = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
                actual_indexes = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'")}
                if actual != set(tables) or actual_indexes != indexes:
                    raise PhysicalSecurityError('LEGACY_SCHEMA_UNSUPPORTED')
                if db.execute("SELECT 1 FROM sqlite_master WHERE type IN ('trigger','view')").fetchone():
                    raise PhysicalSecurityError('LEGACY_SCHEMA_UNSUPPORTED')
                for table, expected in tables.items():
                    rows = db.execute('PRAGMA table_info("'+table+'")').fetchall()
                    if [(r[1],r[2].upper()) for r in rows] != expected:
                        raise PhysicalSecurityError('LEGACY_SCHEMA_UNSUPPORTED')
                    # Historical schemas use a nullable TEXT primary key and
                    # required routing/state fields; no alternate constraints.
                    required = (set(range(1, len(rows))) if table != 'publication_visibility'
                                else {1, 2, 3})
                    if any(row[3] != int(i in required) or row[4] is not None
                           or row[5] != int(i == 0) for i, row in enumerate(rows)):
                        raise PhysicalSecurityError('LEGACY_SCHEMA_UNSUPPORTED')
                    if db.execute('PRAGMA foreign_key_list("'+table+'")').fetchall():
                        raise PhysicalSecurityError('LEGACY_SCHEMA_UNSUPPORTED')
                    # Reject hidden/generated columns and extra UNIQUE indexes.
                    if len(db.execute('PRAGMA table_xinfo("'+table+'")').fetchall()) != len(rows):
                        raise PhysicalSecurityError('LEGACY_SCHEMA_UNSUPPORTED')
                    index_rows = db.execute('PRAGMA index_list("'+table+'")').fetchall()
                    if len(index_rows) != (2 if table == 'publication_visibility' else 1):
                        raise PhysicalSecurityError('LEGACY_SCHEMA_UNSUPPORTED')
                    for idx in index_rows:
                        expected_index = (0, 'c', 0) if idx[1] == 'idx_pub_vis_locator' else (1, 'pk', 0)
                        if (idx[2], idx[3], idx[4]) != expected_index:
                            raise PhysicalSecurityError('LEGACY_SCHEMA_UNSUPPORTED')
                        cols = [r[2] for r in db.execute('PRAGMA index_info("'+idx[1]+'")')]
                        if idx[3] == 'pk' and cols != [expected[0][0]]:
                            raise PhysicalSecurityError('LEGACY_SCHEMA_UNSUPPORTED')
                    sql = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()[0].upper()
                    if any(word in sql for word in ('CHECK', 'COLLATE', 'GENERATED', 'WITHOUT ROWID', 'STRICT', 'REFERENCES')):
                        raise PhysicalSecurityError('LEGACY_SCHEMA_UNSUPPORTED')
                if indexes and [r[2] for r in db.execute('PRAGMA index_info(idx_pub_vis_locator)')] != ['namespace_hash','chat_id','message_id']:
                    raise PhysicalSecurityError('LEGACY_SCHEMA_UNSUPPORTED')

    def inventory(self) -> Dict[str, Any]:
        """Inspect all physical on-disk files, schemas, sizes, and SQLite integrity."""
        self._prepare_root_path()
        self._verify_safe_path(self.data_root)
        items = []
        sqlite_integrity = {}

        for root, dirs, files in os.walk(self.data_root):
            for d in dirs:
                dp = Path(root) / d
                if dp.is_symlink():
                    raise PhysicalSecurityError("SYMLINK_DETECTED_IN_TREE: " + str(dp))
            for f in sorted(files):
                # SQLite WAL sidecars are transient runtime files, not storage
                # objects. Counting them made repeated initialization unstable.
                if f.endswith("-wal") or f.endswith("-shm"):
                    continue
                fp = Path(root) / f
                if fp.is_symlink():
                    raise PhysicalSecurityError("SYMLINK_DETECTED_IN_TREE: " + str(fp))
                st = fp.stat()
                rel = fp.relative_to(self.data_root).as_posix()
                entry = {
                    "relpath": rel,
                    "size_bytes": st.st_size,
                    "mode_octal": oct(stat.S_IMODE(st.st_mode)),
                    "is_sqlite": f.endswith(".sqlite"),
                }
                if f.endswith(".sqlite"):
                    try:
                        with _closing_connect(fp.as_uri() + "?mode=ro", uri=True, timeout=5) as db:
                            check = db.execute("PRAGMA integrity_check").fetchone()
                            integrity_result = check[0] if check else "EMPTY"
                            schema = [
                                (row[0], row[1]) for row in db.execute(
                                    "SELECT type, name FROM sqlite_master WHERE type IN ('table', 'index') ORDER BY name"
                                ).fetchall()
                            ]
                    except Exception as exc:
                        integrity_result = "ERROR: " + str(exc)
                        schema = []
                    entry["integrity"] = integrity_result
                    entry["schema_entities"] = schema
                    sqlite_integrity[rel] = integrity_result
                items.append(entry)

        return {
            "status": "INITIALIZED_VERIFIED",
            "data_root": str(self.data_root),
            "shards_root": str(self.shards_root),
            "raw_root": str(self.raw_root),
            "keys_root": str(self.keys_root),
            "file_count": len(items),
            "files": items,
            "sqlite_integrity": sqlite_integrity,
        }



class RawPhysicalSession:
    """Active physical read/write session against real disk storage."""

    def __init__(self, data_root: Path, namespace: ShardNamespace, chat_id: str,
                 *, source_ref: str = "chat-current",
                 authority=None, policy_epoch: Optional[str] = None,
                 clock=None, authorize=None, authorize_ingest=None,
                 require_trusted_authority: bool = False,
                 session_mode: str = "AUTO_COMPAT", layout_mode: str = "LEGACY_V1"):
        if session_mode not in ("AUTO_COMPAT", "CREATE", "REOPEN", "READ_ONLY"):
            raise PhysicalSecurityError("SESSION_MODE_INVALID")
        if require_trusted_authority:
            if (authority is None or isinstance(authority, PhysicalDefaultAuthority)
                    or authorize is None or authorize_ingest is None):
                # Fail before creating any storage or key when the caller asks
                # for a trusted composition that is not actually present.
                raise PhysicalSecurityError(
                    "TRUSTED_AUTHORIZATION_REQUIRED: C01_COMPOSITION_HOLD")
            if session_mode not in ("REOPEN", "READ_ONLY"):
                raise PhysicalSecurityError(
                    "TRUSTED_SESSION_MODE_REQUIRED: use REOPEN or READ_ONLY")
        if layout_mode == "SOURCE_GROUP_V1" and session_mode == "CREATE":
            raise PhysicalSecurityError("SOURCE_GROUP_EXPLICIT_SCHEMA_BOOTSTRAP_REQUIRED")
        self.session_mode = session_mode
        self.initializer = RawPhysicalStorageInitializer(Path(data_root), layout_mode=layout_mode)
        self._storage_ready = False
        self._runtime_built = False
        if session_mode == "CREATE":
            self.initializer._prepare_root_path()
            if self.initializer._storage_exists():
                raise PhysicalSecurityError("STORAGE_ALREADY_EXISTS_USE_REOPEN")
            self.initializer.initialize_new_storage()
            self._storage_ready = True
        elif session_mode in ("REOPEN", "READ_ONLY"):
            self.initializer.reopen_existing_storage()
            self._storage_ready = True
        else:
            # Compatibility/development entry: an existing root is opened; a
            # missing root stays uncreated until a write/provision call. A bare
            # read can therefore never create a root, SQLite file or key.
            self.initializer._prepare_root_path()
            if self.initializer._storage_exists():
                self.initializer.reopen_existing_storage()
                self._storage_ready = True
        self.data_root = self.initializer.data_root
        self.namespace = namespace
        self.chat_id = _identifier(chat_id)
        self.source_ref = source_ref
        self.policy_epoch = policy_epoch
        self._resource_clock_explicit = clock is not None
        self.clock = clock or SyntheticClock(int(time.time() * 1000))
        self.namespace_hash = namespace_hash_for_identity(
            namespace.provider, namespace.binding_id,
            namespace.tenant_id, namespace.app_id)
        if not self.namespace_hash:
            raise PhysicalSecurityError("NAMESPACE_IDENTITY_REQUIRED")

        if authorize is None and authorize_ingest is None:
            self._authorize = lambda ctx, ref, field: ("ALLOW", 1)
            self._authorize_ingest = lambda ctx, ref: True
            self.authorization_mode = SYNTHETIC_AUTHORIZATION
        elif authorize is not None and authorize_ingest is not None:
            self._authorize = authorize
            self._authorize_ingest = authorize_ingest
            self.authorization_mode = TRUSTED_AUTHORIZATION
        else:
            self._authorize = authorize or (lambda ctx, ref, field: ("ALLOW", 1))
            self._authorize_ingest = authorize_ingest or (lambda ctx, ref: True)
            self.authorization_mode = MIXED_AUTHORIZATION_HOLD

        if authority is None:
            self.authority = PhysicalDefaultAuthority()
        else:
            self.authority = authority
        if require_trusted_authority:
            if (self.authorization_mode != TRUSTED_AUTHORIZATION
                    or isinstance(self.authority, PhysicalDefaultAuthority)):
                raise PhysicalSecurityError(
                    "TRUSTED_AUTHORIZATION_REQUIRED: C01_COMPOSITION_HOLD")

        if self.authorization_mode == SYNTHETIC_AUTHORIZATION:
            self.evidence_scope = "SYNTHETIC_LOCAL_DEMO / NOT_FORMAL_EVIDENCE"
        else:
            self.evidence_scope = "TRUSTED_INJECTED / C01_COMPOSITION_PENDING"

        self.raw_mgr = None
        self.store = None
        self.receipt_auth = None
        self.namespace_store_root = None
        if self._storage_ready:
            self._build_runtime()

    def _build_runtime(self) -> None:
        if self._runtime_built:
            return
        from .storage_identity import validate_runtime_schema, StorageIdentityError
        try:
            validate_runtime_schema(self.data_root, self.initializer.storage_identity,
                namespace=self.namespace, chat_id=self.chat_id, source_ref=self.source_ref)
        except StorageIdentityError as exc:
            raise PhysicalSecurityError(str(exc)) from None
        self.raw_mgr = RawStorageManager(
            self.initializer.raw_root,
            authority=self.authority,
            policy_epoch=self.policy_epoch,
        )
        # G9-D06: ChatShardStore has a namespace-wide delivery index keyed by
        # message_id. Sharing one root across namespaces therefore turns the
        # same chat/message identifiers in two tenants into MESSAGE_CONFLICT.
        # The store root is namespace-scoped; its schema and owner are unchanged.
        self.namespace_store_root = (
            self.initializer.shards_root / self.namespace_hash)
        self.store = ChatShardStore(
            root=self.namespace_store_root,
            namespace=self.namespace,
            sources={self.source_ref: self.chat_id},
            authorize=self._authorize,
            authorize_ingest=self._authorize_ingest,
            create=(self.session_mode != "READ_ONLY"),
        )
        from xcsoa_runtime.auth import InboundAuthority
        self.receipt_auth = L1ReceiptAuthority(
            store=self.store,
            storage=self.raw_mgr,
            policy_epoch_resolver=(lambda: str(self.policy_epoch)) if self.policy_epoch is not None else None,
            clock=self.clock,
            receipt_key_path=self.initializer.receipt_key_path,
            resource_authority=(self.authority if isinstance(self.authority, InboundAuthority)
                                and self._resource_clock_explicit else None),
        )
        self._runtime_built = True

    def _ensure_initialized(self, *, create: bool) -> None:
        """Open or create storage only at the caller-declared lifecycle point."""
        if not self._storage_ready:
            if not create:
                raise PhysicalSecurityError(
                    "DATA_ROOT_MISSING_READ_ONLY: " + str(self.data_root))
            # A runtime write does not carry bootstrap authority. Call the
            # explicit initializer before constructing this session.
            self.initializer.reopen_existing_storage()
            self.data_root = self.initializer.data_root
            self._storage_ready = True
        self._build_runtime()

    def _require_writable(self) -> None:
        if self.session_mode == "READ_ONLY":
            raise RawLandingError("SESSION_READ_ONLY")

    def _validate_context(self, ctx, operation: str) -> None:
        """Local D/L1 validity check, not an identity issuer.

        M03/C01 still own context issuance and production READ/INGEST grants.
        This closes the synthetic-demo hole where an expired or issuer-less
        context could write or read evidence, without creating a second ACL.
        """
        if not isinstance(ctx, AuthContext):
            raise RawLandingError("AUTHENTICATED_CONTEXT_REQUIRED: " + operation)
        member = getattr(ctx, "member_id", None)
        if type(member) is not str or not member:
            raise RawLandingError("AUTHENTICATED_MEMBER_REQUIRED: " + operation)
        binding = getattr(ctx, "binding", None)
        if binding is None:
            raise RawLandingError("AUTHENTICATED_BINDING_REQUIRED: " + operation)
        for attr in ("provider", "binding_id", "tenant_id", "app_id"):
            if getattr(binding, attr, None) != getattr(self.namespace, attr, None):
                raise RawLandingError("NAMESPACE_BINDING_MISMATCH: " + operation)
        if getattr(ctx, "issuer", None) is None:
            raise RawLandingError("UNTRUSTED_AUTH_CONTEXT: missing issuer")
        auth_at = getattr(ctx, "authenticated_at", None)
        exp_at = getattr(ctx, "expires_at", None)
        if type(auth_at) is not int or type(exp_at) is not int:
            raise RawLandingError("AUTH_CONTEXT_TIME_UNAVAILABLE")
        try:
            if self.authorization_mode == SYNTHETIC_AUTHORIZATION:
                # The demo clock must track wall time; a fixed SyntheticClock
                # created before the context would reject a fresh context by
                # one millisecond and would not expire a stale one.
                now_ms = int(time.time() * 1000)
            else:
                now_ms = int(self.clock.now_ms())
        except Exception:
            raise RawLandingError("AUTH_CLOCK_UNAVAILABLE") from None
        if not (auth_at <= now_ms < exp_at):
            raise RawLandingError(
                "STALE_AUTH_CONTEXT: auth=" + str(auth_at)
                + " exp=" + str(exp_at) + " now=" + str(now_ms))
        if self.authorization_mode != SYNTHETIC_AUTHORIZATION:
            owns = getattr(self.authority, "_owns_context", None)
            if callable(owns) and not owns(ctx):
                raise RawLandingError(
                    "UNTRUSTED_AUTH_CONTEXT: context not issued by configured authority")
            if operation == "READ" and isinstance(self.authority, InboundAuthority):
                self.authority.check_guarded_read(ctx)

    def provision_chat(self, ctx: AuthContext) -> Dict[str, Any]:
        self._require_writable()
        self._validate_context(ctx, "INGEST")
        self._ensure_initialized(create=True)
        return self.store.provision_authenticated(ctx)

    def provision_resource_evidence(self, ctx):
        from xcsoa_runtime.evidence.l1.resource_physical_landing import provision
        return provision(self, ctx)

    def refresh_authorized_epoch(self, ctx):
        """Rebind runtime proof issuance to original M03 after a fresh admission.

        Equivalent to reopening this same scoped session with its current
        original Owner epoch. Neither historical rows nor old receipts change.
        A stale/ABA context cannot reach the metadata update.
        """
        from xcsoa_runtime.channels.feishu.message_resources.authorization_gate import SourceAuthorizationGate
        from m03_registration.governance import (
            current_epoch, mutation_epoch_guard_enabled, assert_mutation_epoch_guard,
        )
        if self.authorization_mode != TRUSTED_AUTHORIZATION:
            raise PhysicalSecurityError("TRUSTED_EPOCH_REFRESH_REQUIRED")
        self._validate_context(ctx, "READ")
        SourceAuthorizationGate(self.authority).authorize_read(ctx)
        connection = self.authority.archive.connection
        if not mutation_epoch_guard_enabled(connection):
            raise PhysicalSecurityError("GUARDED_OWNER_EPOCH_REFRESH_REQUIRED")
        assert_mutation_epoch_guard(connection)
        port = getattr(self.authority, "read_release_fence", None)
        if not callable(port):
            raise PhysicalSecurityError("OWNER_EPOCH_REFRESH_FENCE_REQUIRED")
        old = self.policy_epoch
        with port(ctx):
            epoch = str(current_epoch(connection))
            self.policy_epoch = epoch
            self.raw_mgr.policy_epoch = epoch
            self.receipt_auth._policy_epoch_resolver = lambda: str(current_epoch(connection))
            return dict(owner="ORIGINAL_M03", old_policy_epoch=old, current_policy_epoch=epoch,
                        historical_evidence_changed=False, permission_effect="NONE")

    def register_resource_set(self, ctx):
        from xcsoa_runtime.evidence.l1.resource_physical_landing import register
        return register(self, ctx)

    def write_resource_evidence(self, ctx, *, resource_ordinal, raw_bytes, fault_hook=None):
        from xcsoa_runtime.evidence.l1.resource_physical_landing import write
        return write(self, ctx, resource_ordinal=resource_ordinal, raw_bytes=raw_bytes, fault_hook=fault_hook)

    def prepare_resource_evidence(self, ctx, *, resource_ordinal, raw_bytes, fault_hook=None):
        from xcsoa_runtime.evidence.l1.resource_physical_landing import prepare
        return prepare(self, ctx, resource_ordinal=resource_ordinal, raw_bytes=raw_bytes, fault_hook=fault_hook)

    def read_resource_evidence(self, ctx, message_id, *, resource_ordinal, anchor=None, require_anchor=False):
        from xcsoa_runtime.evidence.l1.resource_physical_landing import read
        return read(self, ctx, message_id, resource_ordinal=resource_ordinal, anchor=anchor, require_anchor=require_anchor)

    def recover_resource_evidence(self, ctx, message_id):
        from xcsoa_runtime.evidence.l1.resource_physical_landing import recover
        return recover(self, ctx, message_id)

    def restrict_to_ordinary_chat(self):
        # One-way effect limit for this original pilot lifetime.
        self._ordinary_chat_only = True
        self.store._ordinary_chat_only = True

    def _require_historical_publication(self):
        if getattr(self, '_ordinary_chat_only', False):
            raise PermissionError('ORDINARY_CHAT_HISTORICAL_PUBLICATION_DISABLED')

    def finish_delegated_occurrence(self, requester, *, decision, source_ctx, message_id,
                                    resource_ordinal, raw_bytes, expected_set_sha256):
        """Complete exactly the original author's pending publication for one selected occurrence.

        The authenticated author must already have staged these exact bytes. Delivery READ
        alone cannot originate a new binding, retarget it, or advance a sibling INTENT.
        """
        from . import resource_physical_landing as landing
        from . import source_message_resources as registration
        self._require_historical_publication()
        self._require_writable()
        connection = self.authority.archive.connection
        def revision():
            return (connection.execute('PRAGMA data_version').fetchone()[0], connection.total_changes)
        cut = revision()
        plan = landing.cross_author_publication_plan(self, requester, decision=decision, source_ctx=source_ctx,
                message_id=message_id, resource_ordinal=resource_ordinal, raw_bytes=raw_bytes,
                expected_set_sha256=expected_set_sha256)
        if (plan['source_binding_state'] != 'INTENT' or source_ctx.member_id != plan['original_author_id']
                or source_ctx.envelope.event_id != plan['original_event_id']
                or source_ctx.envelope.payload_hash != plan['authenticated_payload_hash']):
            raise PermissionError('ORIGINAL_AUTHOR_PUBLICATION_INTENT_REQUIRED')
        # Hold the original M03 writer reservation, with the same governance cut at
        # decision and entry, then finish the owner's already-staged bytes exactly once.
        with self.authority.authorization_fence(source_ctx, 'ATTACHMENT_DOWNLOAD'):
            if cut != revision():
                raise PermissionError('HISTORICAL_DECISION_GOVERNANCE_CHANGED')
            landing._admit(self, source_ctx, 'INGEST')
            current = registration.sealed_occurrence(self.store, source_ctx, self.source_ref,
                message_id, resource_ordinal, issuer=self.receipt_auth, expected_set_sha256=expected_set_sha256)
            if (current['bytes_state'] != 'INTENT' or current['content_sha256'] != plan['content_sha256']
                    or current['byte_size'] != plan['byte_size'] or current['siblings_in_flight']):
                raise PermissionError('ORIGINAL_AUTHOR_PUBLICATION_INTENT_CHANGED')
            landing._finish_registered(self, source_ctx, message_id, resource_ordinal)
        result = landing.read(self, requester, message_id, resource_ordinal=resource_ordinal)
        return dict(state='VERIFIED', requester_id=requester.member_id, author_id=source_ctx.member_id,
                    message_ref=message_id, resource_ordinal=resource_ordinal,
                    content_sha256=result['content_sha256'], byte_size=result['byte_size'])

    def publish_historical_occurrence(self, ctx, *, registered, entry, raw_bytes,
                                      fault_hook=None):
        """Publish one sealed occurrence's bytes without an inbound envelope.

        W19-RES-14. The original ``prepare``/``finish`` pair is bound to the
        *current* envelope: it re-registers the sealed set from ``ctx.envelope``
        and writes the binding through ``binding_intent``, which refuses every
        context that is not the original event. A historical message has no such
        envelope, so a backfill could never start.

        What replaces the envelope is not a weaker check but a narrower one: the
        caller has already read the **original L1 sealed set**, and the bytes must
        match the hash that set pins. This method therefore performs only the
        physical landing of an occurrence whose identity was proven upstream:

        * no new authority: the session must still be the trusted original one,
          and the context is admitted READ-first;
        * a withdrawn visibility is refused rather than re-published over;
        * the binding is written with the L1 owner's own key (``owner_mac`` over
          ``binding_payload``), so ``_read`` validates it exactly like a binding
          written by ``binding_intent``;
        * on any failure the staged object is discarded, so a refused backfill
          leaves no half-published byte behind.
        """
        self._require_historical_publication()
        from pathlib import Path as _Path
        from xcsoa_runtime.channels.feishu.message_resources.authorization_gate import (
            SourceAuthorizationGate)
        from xcsoa_runtime.evidence.l1 import source_message_resources as registration

        if self.authorization_mode != TRUSTED_AUTHORIZATION:
            raise PermissionError("TRUSTED_ORIGINAL_RESOURCE_SESSION_REQUIRED")
        self._validate_context(ctx, "READ")
        SourceAuthorizationGate(self.authority).authorize_read(ctx)
        if type(raw_bytes) is not bytes or not raw_bytes or len(raw_bytes) > 100 * 1024 * 1024:
            raise ValueError("EXACT_BOUNDED_RESOURCE_BYTES_REQUIRED")
        metadata = registered["metadata"]
        digest = hashlib.sha256(raw_bytes).hexdigest()
        sid = self.raw_mgr.storage_ref_id(
            self.chat_id, metadata["message_id"], entry["file_key"], digest,
            entry["storage_type"], namespace_hash=self.namespace_hash)
        from xcsoa_runtime.evidence.l1.resource_physical_landing import _attachment_target
        target = _attachment_target(self, registered, entry)
        staged = self.raw_mgr.stage_bytes(raw_bytes, expected_sha256=digest)
        try:
            existing = self.raw_mgr.visibility_locator(sid)
            if existing is not None and existing["state"] == "REVOKED_VISIBILITY":
                raise PermissionError("RESOURCE_VISIBILITY_WITHDRAWN")
            if existing is None:
                self.raw_mgr.publish_staged(
                    staged, target, storage_ref_id=sid, chat_id=self.chat_id,
                    message_id=metadata["message_id"], file_key=entry["file_key"],
                    namespace_hash=self.namespace_hash,
                    resource_type=entry["storage_type"],
                    now_ms=metadata["source_event_time_ms"])
            self._fault(fault_hook, "resource_after_publish")
            if not self.raw_mgr.mark_evidence_committed(
                    sid, namespace_hash=self.namespace_hash, chat_id=self.chat_id,
                    message_id=metadata["message_id"], file_key=entry["file_key"],
                    content_sha256=digest, byte_size=len(raw_bytes),
                    resource_type=entry["storage_type"]):
                raise PermissionError("RESOURCE_RAW_COMMIT_REJECTED")
            self._fault(fault_hook, "resource_after_commit")
        finally:
            self.raw_mgr.discard_staged(staged)

        binding = dict(storage_ref_id=sid, content_sha256=digest,
                       byte_size=len(raw_bytes),
                       raw_relpath=str(_Path(target).relative_to(self.raw_mgr.raw_root)),
                       stage_relpath=str(staged.path.relative_to(self.raw_mgr.raw_root)),
                       state="VERIFIED")
        binding["registration_mac"] = registration.owner_mac(
            self.receipt_auth, self.store,
            registration.binding_payload(registered, entry, binding))
        with self.store._connection(ctx, self.source_ref, write=True) as (db, _):
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("UPDATE message_resources SET binding_json=? "
                           "WHERE set_ref=? AND ordinal=?",
                           (registration.canonical(binding), registered["set_ref"],
                            entry["ordinal"]))
                db.commit()
            except BaseException:
                db.rollback()
                raise
        return dict(state="VERIFIED", message_id=metadata["message_id"],
                    resource_ordinal=entry["ordinal"], file_key=entry["file_key"],
                    content_sha256=digest, byte_size=len(raw_bytes),
                    raw_relpath=binding["raw_relpath"],
                    resource_set_sha256=registered["resource_set_sha256"])

    # -- write -------------------------------------------------------------
    def _resolve_thread_fields(self, ctx, thread_id, root_id, parent_id):
        env = getattr(ctx, "envelope", None)
        env_msg = getattr(env, "message", None)
        requested = {"thread_id": thread_id, "root_id": root_id, "parent_id": parent_id}
        resolved = {}
        sources = {}
        for name, value in requested.items():
            env_value = getattr(env_msg, name, None)
            if self.authorization_mode == SYNTHETIC_AUTHORIZATION:
                # Never fabricate a signed thread field. The synthetic demo
                # records only what the envelope actually contains; a request
                # hint without an authenticated source is UNAVAILABLE, not a
                # claim. Trusted mode below turns that into a HOLD.
                resolved[name] = env_value
                sources[name] = "ENVELOPE" if env_value is not None else "UNAVAILABLE"
            else:
                if value is not None and env_value is not None and value != env_value:
                    raise RawLandingError(
                        "TRUSTED_THREAD_SOURCE_CONFLICT: " + name)
                if value is not None and env_value is None:
                    raise RawLandingError(
                        "TRUSTED_THREAD_SOURCE_REQUIRED: " + name)
                resolved[name] = env_value
                sources[name] = "ENVELOPE"
        return resolved, sources, env

    @staticmethod
    def _fault(hook: Optional[Callable[[str], None]], stage: str) -> None:
        if hook is not None:
            hook(stage)

    def write_file_evidence(
        self,
        ctx: AuthContext,
        *,
        message_id: str,
        event_id: str,
        sender_id: Optional[str],
        text_content: str,
        file_name: str,
        raw_bytes: bytes,
        event_time_ms: int,
        file_key: Optional[str] = None,
        resource_type: str = "file",
        revision: int = 1,
        root_id: Optional[str] = None,
        parent_id: Optional[str] = None,
        thread_id: Optional[str] = None,
        inject_pre_commit_fault: bool = False,
        inject_sqlite_fault: bool = False,
        fault_hook: Optional[Callable[[str], None]] = None,
    ) -> EvidenceLandingRecord:
        """Land real bytes and the message under the G10 commit protocol."""
        self._require_writable()
        self._validate_context(ctx, "INGEST")
        self._ensure_initialized(create=True)
        if type(raw_bytes) is not bytes:
            raise RawLandingError("RAW_BYTES_MUST_BE_BYTES")
        if len(raw_bytes) > 100 * 1024 * 1024:
            raise RawLandingError("FILE_EXCEEDS_100MB_LIMIT")

        # G9-D03: the author comes from the authenticated context, never from
        # the request. Reject a mismatch before publishing any bytes.
        authenticated_author = getattr(ctx, "member_id", None)
        if type(authenticated_author) is not str or not authenticated_author:
            raise RawLandingError("AUTHENTICATED_AUTHOR_REQUIRED")
        if sender_id is not None and sender_id != authenticated_author:
            raise RawLandingError(
                "AUTHOR_IDENTITY_MISMATCH: authenticated=" + authenticated_author
                + " requested=" + str(sender_id))
        sender = authenticated_author

        thread_fields, thread_sources, env = self._resolve_thread_fields(
            ctx, thread_id, root_id, parent_id)

        fkey = file_key or (
            "fk_" + str(int(time.time() * 1000)) + "_"
            + hashlib.sha256(raw_bytes).hexdigest()[:12])
        content_sha256 = hashlib.sha256(raw_bytes).hexdigest()

        storage_ref_id = self.raw_mgr.storage_ref_id(
            self.chat_id, message_id, fkey, content_sha256,
            resource_type=resource_type, namespace_hash=self.namespace_hash)
        target_path = self.raw_mgr.resolve_attachment_path(
            scope_id=self.chat_id,
            event_time_ms=event_time_ms,
            message_id=message_id,
            file_key=fkey,
            file_name=file_name,
            namespace_hash=self.namespace_hash,
        )

        # Phase 1: stage + publish. The object is durable but NON-consumable.
        staged = self.raw_mgr.stage_bytes(raw_bytes, expected_sha256=content_sha256)
        try:
            self._fault(fault_hook, "after_stage")
            if inject_pre_commit_fault:
                raise RawLandingError("FAULT_INJECTED_BEFORE_PUBLISH")
            pub = self.raw_mgr.publish_staged(
                staged,
                target_path,
                storage_ref_id=storage_ref_id,
                chat_id=self.chat_id,
                message_id=message_id,
                file_key=fkey,
                namespace_hash=self.namespace_hash,
                resource_type=resource_type,
                now_ms=event_time_ms,
            )
            self._fault(fault_hook, "after_publish")
        finally:
            self.raw_mgr.discard_staged(staged)

        # Phase 2: message SQLite commit. A failure here leaves the published
        # bytes in PUBLISHED_UNCOMMITTED and the reader refuses them.
        if inject_sqlite_fault:
            raise RawLandingError("FAULT_INJECTED_DURING_SQLITE_INGEST")
        self._fault(fault_hook, "before_ingest")

        payload = {
            "source_ref": self.source_ref,
            "chat_id": self.chat_id,
            "message_id": message_id,
            "sender": sender,
            "content": text_content,
            "artifact_ref": storage_ref_id,
            "source_revision": revision,
            "event_time_ms": event_time_ms,
            "deleted": False,
            "representation": "SDK_NORMALIZED",
        }

        origin = to_l1_origin_from_envelope(
            ctx,
            thread_fields=thread_fields,
            fallback_authenticated_at=event_time_ms,
        )

        ingest_res = self.store.ingest_authenticated(
            ctx, (self.namespace.binding_id, event_id), payload, origin=origin)
        self._fault(fault_hook, "after_ingest")
        if ingest_res.get("normalization_status") not in ("APPLIED", "SUPERSEDED"):
            raise RawLandingError("CHAT_SHARD_INGEST_NOT_APPLIED: " + repr(ingest_res))

        # Phase 3: receipt. It re-reads the message and re-hashes the bytes
        # against the expected digest; a failure leaves the object pending.
        claim = AttachmentClaim(
            storage_ref_id=storage_ref_id,
            file_key=fkey,
            content_sha256=content_sha256,
            byte_size=len(raw_bytes),
            path=target_path,
            resource_type=resource_type,
            publication=None,
        )
        self._fault(fault_hook, "before_receipt")
        receipt = self.receipt_auth.issue(
            ctx, self.source_ref, message_id, attachment=claim, ttl_ms=3600_000)
        self._fault(fault_hook, "after_receipt")

        # Phase 4: promote only after message + receipt succeeded.
        self._fault(fault_hook, "before_promote")
        committed = self.raw_mgr.mark_evidence_committed(
            storage_ref_id,
            namespace_hash=self.namespace_hash,
            chat_id=self.chat_id,
            message_id=message_id,
            file_key=fkey,
            content_sha256=content_sha256,
            byte_size=len(raw_bytes),
            resource_type=resource_type,
        )
        if not committed:
            raise RawLandingError("EVIDENCE_COMMIT_STATE_REJECTED: " + storage_ref_id)
        post_commit_warning = None
        try:
            self.raw_mgr.promote_to_evidence(pub)
        except Exception as exc:
            # Durable promotion already happened in mark_evidence_committed.
            # A later in-memory bookkeeping failure must not turn a committed
            # object into a false "not committed" response. The object stays
            # readable; retry is idempotent through the durable state.
            post_commit_warning = type(exc).__name__ + ": " + str(exc)
        self._fault(fault_hook, "after_promote")

        return EvidenceLandingRecord(
            message_id=message_id,
            chat_id=self.chat_id,
            source_ref=self.source_ref,
            storage_ref_id=storage_ref_id,
            target_path=str(target_path),
            content_sha256=content_sha256,
            byte_size=len(raw_bytes),
            receipt=receipt,
            source_version=ingest_res["source_version"],
            revision=revision,
            visibility_state=STATE_PROMOTED_TO_EVIDENCE,
            landed_at_ms=int(time.time() * 1000),
            post_commit_warning=post_commit_warning,
            evidence_scope=self.evidence_scope,
            formal_evidence=False,
        )


    # -- read --------------------------------------------------------------
    def read_file_evidence(self, ctx: AuthContext, message_id: str, *,
                           anchor: Optional[dict] = None,
                           require_anchor: bool = False) -> VerifiedEvidencePayload:
        """Verify original source facts and fence a guarded M03 byte/text return.

        Disk I/O precedes the bounded M03 release section. Any M03 revocation
        committed during that read invalidates the original issued context.
        L1/Raw visibility remain separate databases, not one global transaction.
        """
        payload = self._read_file_evidence(
            ctx, message_id, anchor=anchor, require_anchor=require_anchor)
        if isinstance(self.authority, InboundAuthority):
            with self.authority.read_release_fence(ctx):
                self._validate_context(ctx, "READ")
                if (payload.storage_ref_id is not None
                        and self.raw_mgr.visibility_state(payload.storage_ref_id)
                        != STATE_PROMOTED_TO_EVIDENCE):
                    raise PermissionError("RAW_VISIBILITY_CHANGED_DURING_READ")
                return payload
        return payload

    def verify_written_evidence(self, ctx: AuthContext, message_id: str) -> Dict[str, Any]:
        """Writer-side proof that the bytes just published are the expected ones.

        This is not a read surface: it returns only digest, size and receipt
        anchor, never the body or the locator. It is fenced with INGEST, so a
        capture-only context can verify its own commit without acquiring the
        member READ view.
        """
        self._validate_context(ctx, "INGEST")
        payload = self._read_file_evidence(ctx, message_id)
        if isinstance(self.authority, InboundAuthority):
            with self.authority.ingest_fence(ctx):
                state = (None if payload.storage_ref_id is None
                         else self.raw_mgr.visibility_state(payload.storage_ref_id))
                if (payload.storage_ref_id is not None
                        and state != STATE_PROMOTED_TO_EVIDENCE):
                    raise PermissionError("RAW_VISIBILITY_CHANGED_DURING_INGEST")
                return dict(source_ref=self.source_ref, message_id=payload.message_id,
                            content_sha256=payload.content_sha256,
                            byte_size=payload.byte_size,
                            receipt_anchor=payload.receipt_anchor,
                            visibility_state=payload.visibility_state)
        return dict(source_ref=self.source_ref, message_id=payload.message_id,
                    content_sha256=payload.content_sha256,
                    byte_size=payload.byte_size,
                    receipt_anchor=payload.receipt_anchor,
                    visibility_state=payload.visibility_state)

    def _read_file_evidence(self, ctx: AuthContext, message_id: str, *,
                            anchor: Optional[dict] = None,
                            require_anchor: bool = False) -> VerifiedEvidencePayload:
        """Verify the full trusted chain, not the file against itself.

        Checks: stored message/authorization, durable StorageRef locator,
        namespace/chat/message/file association, expected SHA256 and size,
        current bytes read with O_NOFOLLOW, current visibility, current
        revision/source state, and a real keyed SourceReceipt (re-issued or
        revalidated from an anchor).
        """
        self._validate_context(ctx, "READ")
        self._ensure_initialized(create=False)
        row = self.store.read_message(ctx, self.source_ref, message_id)
        if row is None:
            raise EvidenceIntegrityError("MESSAGE_NOT_STORED_IN_SHARD: " + message_id)

        storage_ref_id = row.get("artifact_ref")
        if storage_ref_id is None:
            receipt = self.receipt_auth.issue(
                ctx, self.source_ref, message_id, attachment=None, ttl_ms=3600_000)
            return VerifiedEvidencePayload(
                message_id=message_id, chat_id=row["chat_id"],
                sender_id=row["member_id"], text_content=row["content"],
                storage_ref_id=None, target_path=None, raw_bytes=b"",
                content_sha256=row["content_sha256"], byte_size=0,
                source_version=row["source_version"],
                revision=row["message_revision"], receipt_anchor=receipt.to_anchor(),
                visibility_state="TEXT_ONLY", verified=True,
                evidence_scope=self.evidence_scope, formal_evidence=False)

        loc = self.raw_mgr.visibility_locator(storage_ref_id)
        if loc is None:
            raise EvidenceIntegrityError(
                "NO_LOCATOR_RECORD_FOR_STORAGE_REF: " + str(storage_ref_id))
        state = loc.get("state")
        if state == STATE_VISIBILITY_REVOKED:
            raise PermissionError("RAW_VISIBILITY_REVOKED: " + str(storage_ref_id))
        if state != STATE_PROMOTED_TO_EVIDENCE:
            raise EvidenceIntegrityError(
                "RAW_VISIBILITY_NOT_EVIDENCE: " + str(state))

        if loc.get("namespace_hash") != self.namespace_hash:
            raise EvidenceIntegrityError("RAW_NAMESPACE_MISMATCH")
        if loc.get("chat_id") != self.chat_id:
            raise EvidenceIntegrityError("RAW_CHAT_MISMATCH")
        if loc.get("message_id") != message_id:
            raise EvidenceIntegrityError("RAW_MESSAGE_ASSOCIATION_MISMATCH")
        file_key = loc.get("file_key")
        if not file_key:
            raise EvidenceIntegrityError("RAW_FILE_KEY_MISSING")
        expected_sha = loc.get("content_sha256")
        expected_size = loc.get("byte_size")
        if not expected_sha or type(expected_sha) is not str:
            raise EvidenceIntegrityError(
                "EXPECTED_DIGEST_UNAVAILABLE: legacy visibility row")
        if expected_size is None:
            raise EvidenceIntegrityError("EXPECTED_BYTE_SIZE_UNAVAILABLE")
        relpath = loc.get("relpath")
        if not relpath:
            raise EvidenceIntegrityError("RAW_LOCATOR_RELPATH_MISSING")

        try:
            raw_bytes = self.raw_mgr.read_published_bytes(relpath)
        except IntegrityVerificationError as exc:
            raise EvidenceIntegrityError(
                "ON_DISK_RAW_FILE_MISSING: " + str(relpath) + ": " + str(exc)) from None
        byte_size = len(raw_bytes)
        content_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        if byte_size != expected_size:
            raise EvidenceIntegrityError(
                "RAW_BYTES_SIZE_MISMATCH: expected=" + str(expected_size)
                + " actual=" + str(byte_size))
        if content_sha256 != expected_sha:
            raise EvidenceIntegrityError(
                "RAW_BYTES_DIGEST_MISMATCH: expected=" + str(expected_sha)
                + " actual=" + content_sha256)
        target_path = self.raw_mgr.absolute_path_for_relpath(relpath)
        if not self.raw_mgr.verify_published(target_path, expected_sha):
            raise EvidenceIntegrityError("RAW_STORAGE_VERIFY_PUBLISHED_FAILED")

        claim = AttachmentClaim(
            storage_ref_id=storage_ref_id,
            file_key=file_key,
            content_sha256=expected_sha,
            byte_size=expected_size,
            path=target_path,
            resource_type=loc.get("resource_type") or "file",
            publication=None,
        )
        receipt = self.receipt_auth.issue(
            ctx, self.source_ref, message_id, attachment=claim, ttl_ms=3600_000)
        if (receipt.attachment is None
                or receipt.attachment.content_sha256 != expected_sha):
            raise EvidenceIntegrityError("SOURCE_RECEIPT_DIGEST_MISMATCH")
        if int(receipt.message_revision) != int(row["message_revision"]):
            raise EvidenceIntegrityError("SOURCE_RECEIPT_REVISION_MISMATCH")

        if anchor is not None:
            verified = self.receipt_auth.revalidate_anchor(
                anchor, ctx=ctx, scope_ref=self.chat_id)
            if (verified.message_ref != message_id
                    or verified.content_sha256 != row["content_sha256"]
                    or verified.artifact_ref != storage_ref_id
                    or int(verified.message_revision) != int(row["message_revision"])):
                raise EvidenceIntegrityError("RECEIPT_ANCHOR_STATE_MISMATCH")
        elif require_anchor:
            raise EvidenceIntegrityError("RECEIPT_ANCHOR_REQUIRED")

        return VerifiedEvidencePayload(
            message_id=message_id,
            chat_id=row["chat_id"],
            sender_id=row["member_id"],
            text_content=row["content"],
            storage_ref_id=storage_ref_id,
            target_path=str(target_path),
            raw_bytes=raw_bytes,
            content_sha256=content_sha256,
            byte_size=byte_size,
            source_version=row["source_version"],
            revision=row["message_revision"],
            receipt_anchor=receipt.to_anchor(),
            visibility_state=self.raw_mgr.visibility_state(storage_ref_id),
            verified=True,
            evidence_scope=self.evidence_scope,
            formal_evidence=False,
        )

    # -- reconciliation ----------------------------------------------------
    def reconcile(self, ctx: AuthContext) -> List[Dict[str, Any]]:
        """Classify every durable object for this chat/namespace."""
        self._validate_context(ctx, "READ")
        self._ensure_initialized(create=False)
        report = []
        for loc in self.raw_mgr.list_visibility(
                chat_id=self.chat_id, namespace_hash=self.namespace_hash):
            message_id = loc.get("message_id")
            message_present = False
            message_error = None
            try:
                if message_id:
                    message_present = self.store.read_message(
                        ctx, self.source_ref, message_id) is not None
            except Exception as exc:
                message_error = type(exc).__name__
            bytes_present = False
            digest_ok = False
            if loc.get("relpath") and loc.get("content_sha256"):
                try:
                    data = self.raw_mgr.read_published_bytes(loc["relpath"])
                    bytes_present = True
                    digest_ok = (
                        hashlib.sha256(data).hexdigest() == loc["content_sha256"]
                        and (loc.get("byte_size") is None
                             or len(data) == loc["byte_size"]))
                except Exception:
                    pass
            state = loc.get("state")
            if state == STATE_VISIBILITY_REVOKED:
                classification = "REVOKED_BYTES_RETAINED"
            elif state == STATE_PROMOTED_TO_EVIDENCE and not message_present:
                classification = "EVIDENCE_WITHOUT_MESSAGE_HOLD"
            elif state == STATE_PROMOTED_TO_EVIDENCE and not digest_ok:
                classification = "EVIDENCE_DIGEST_MISMATCH_HOLD"
            elif state in _PENDING_STATES and not bytes_present:
                classification = "BYTES_MISSING_HOLD"
            elif state in _PENDING_STATES and message_present and digest_ok:
                classification = "COMMITTED_PENDING_PROMOTION"
            elif state in _PENDING_STATES and not message_present:
                classification = "ORPHAN_BYTES_HOLD"
            else:
                classification = "UNKNOWN_HOLD"
            entry = dict(loc)
            entry.update({
                "message_present": message_present,
                "message_error": message_error,
                "bytes_present": bytes_present,
                "digest_ok": digest_ok,
                "classification": classification,
            })
            report.append(entry)
        return report

    def recover_incomplete(self, ctx: AuthContext) -> List[Dict[str, Any]]:
        """Promote only objects whose message and bytes are both proven."""
        self._require_writable()
        self._validate_context(ctx, "INGEST")
        self._ensure_initialized(create=False)
        report = self.reconcile(ctx)
        for entry in report:
            if entry["classification"] != "COMMITTED_PENDING_PROMOTION":
                continue
            try:
                claim = AttachmentClaim(
                    storage_ref_id=entry["storage_ref_id"],
                    file_key=entry["file_key"],
                    content_sha256=entry["content_sha256"],
                    byte_size=entry["byte_size"],
                    path=self.raw_mgr.absolute_path_for_relpath(entry["relpath"]),
                    resource_type=entry.get("resource_type") or "file",
                    publication=None,
                )
                self.receipt_auth.issue(
                    ctx, self.source_ref, entry["message_id"],
                    attachment=claim, ttl_ms=3600_000)
                promoted = self.raw_mgr.mark_evidence_committed(
                    entry["storage_ref_id"],
                    namespace_hash=entry["namespace_hash"],
                    chat_id=entry["chat_id"],
                    message_id=entry["message_id"],
                    file_key=entry["file_key"],
                    content_sha256=entry["content_sha256"],
                    byte_size=entry["byte_size"],
                    resource_type=entry.get("resource_type"),
                )
                entry["recovery"] = "PROMOTED" if promoted else "COMMIT_REJECTED_HOLD"
            except Exception as exc:
                entry["recovery"] = "RECOVERY_HOLD: " + type(exc).__name__
        return report

    # -- revocation --------------------------------------------------------
    def revoke_evidence(self, ctx: AuthContext, storage_ref_id: str, *,
                        reason: str = "owner_revocation") -> RevocationOutcome:
        """Withdraw visibility while retaining original bytes."""
        self._require_writable()
        self._validate_context(ctx, "REVOKE")
        self._ensure_initialized(create=False)
        loc = self.raw_mgr.visibility_locator(storage_ref_id)
        target_path = None
        if loc and loc.get("relpath"):
            try:
                target_path = self.raw_mgr.absolute_path_for_relpath(loc["relpath"])
            except Exception:
                target_path = None
        outcome = self.raw_mgr.revoke_authorized(
            ctx, storage_ref_id, reason=reason)
        if target_path is not None and target_path.exists() and not target_path.is_file():
            raise EvidenceIntegrityError("INVARIANT_VIOLATION_RAW_FILE_REMOVED_ON_REVOKE")
        return outcome

    def close(self):
        try:
            self.store.close()
        except Exception:
            pass
        try:
            self.raw_mgr.close()
        except Exception:
            pass
