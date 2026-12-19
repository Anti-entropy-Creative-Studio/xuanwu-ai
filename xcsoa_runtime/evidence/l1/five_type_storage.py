"""Opt-in L1 five-type routing and replay, using the existing source owners.

The per-chat shard, RawStorageManager and L1ReceiptAuthority remain authoritative.
These five databases are rebuildable indexes, never permission or receipt owners.
Legacy multi-resource reads remain partial. Explicit layout3 uses the original
keyed resource issuer and Source/Raw reservations for each returned resource.
No SDK, network, model, background worker, migration or automatic activation.
"""
from contextlib import contextmanager, ExitStack, nullcontext
from dataclasses import replace
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
from time import monotonic_ns

from FLASH_C_MESSAGE_RESOURCE_ADAPTER_SOURCE.authorization_gate import SourceAuthorizationGate
from FLASH_C_MESSAGE_RESOURCE_ADAPTER_SOURCE.feishu_models import FeishuRawMessage, FeishuResourceRef
from FLASH_C_MESSAGE_RESOURCE_ADAPTER_SOURCE.l1_bridge import to_l1_ingest_payload, to_l1_origin_from_envelope, to_f0_evidence_message
from FLASH_C_MESSAGE_RESOURCE_ADAPTER_SOURCE.l1_source_receipt import AttachmentClaim, SourceReceiptError
from FLASH_C_MESSAGE_RESOURCE_ADAPTER_SOURCE.raw_physical_landing import (
    RawPhysicalSession, TRUSTED_AUTHORIZATION,
)
from xcsoa_runtime.workspace_prototype.l1_chat_shards import ShardNamespace
from xcsoa_runtime.evidence.l1.raw_storage_contract import MAX_FILE_BYTES, RawConflictError, RawStorageError


TYPES = {"A": "Text", "B": "Image", "C": "Video", "D": "Voice", "E": "File"}
INGRESS_SEAL_SCHEMA = """
                    CREATE TABLE deferred_captures(
                        capture_ref TEXT PRIMARY KEY, observation_ref TEXT NOT NULL UNIQUE REFERENCES observations(observation_ref),
                        observation_sequence INTEGER NOT NULL UNIQUE, group_key TEXT NOT NULL,
                        batch_ref TEXT NOT NULL, admitted_at_ms INTEGER NOT NULL,
                        latest_legal_interaction_ms INTEGER NOT NULL, portal_release INTEGER NOT NULL,
                        continuity_ref TEXT NOT NULL, segment_ref TEXT NOT NULL, segment_number INTEGER NOT NULL,
                        segment_sequence INTEGER NOT NULL, media_kind TEXT NOT NULL, media_break INTEGER NOT NULL,
                        seal_batch_ref TEXT REFERENCES sealed_capture_batches(batch_ref));
                    CREATE INDEX deferred_group_cut ON deferred_captures(group_key,observation_sequence);
                    CREATE INDEX deferred_batch_cut ON deferred_captures(batch_ref,observation_sequence);
                    CREATE TABLE sealed_capture_batches(
                        batch_ref TEXT PRIMARY KEY, group_key TEXT NOT NULL, cut_sequence INTEGER NOT NULL,
                        proposal_sha256 TEXT NOT NULL, manifest_ref TEXT NOT NULL, manifest_sha256 TEXT NOT NULL,
                        seal_reason TEXT NOT NULL, sealed_at_ms INTEGER NOT NULL,
                        UNIQUE(group_key,cut_sequence));
                    """

RESOURCE_ROUTES = {"image": "B", "file": "E"}


CALLBACK_RETURN_SOURCES = frozenset({"CALLBACK_RETURN", "CONSUMER_RETURNED", "CONSUMED",
                                     "LOCAL_HTTP_200_RETURN", "BRIDGE_RETURN"})
SYNTHETIC_PLATFORM_WITNESS = "SYNTHETIC_TRANSPORT_WITNESS_NOT_LIVE_PLATFORM"
UNOBSERVED_PLATFORM_ACK = "UNOBSERVED_CALLBACK_RETURN_NOT_PLATFORM_ACK"
UNVERIFIED_PLATFORM_REPORT = "UNVERIFIED_TRANSPORT_REPORT_NOT_LIVE_PLATFORM"


def _platform_report(report, *, synthetic=False):
    """The current SDK exposes no independently verifiable remote settlement receipt."""
    state = report.get("reported_state") or report.get("state", report.get("platform_ack_state", "UNKNOWN"))
    source = report.get("source", "UNKNOWN")
    if (source in CALLBACK_RETURN_SOURCES or state in CALLBACK_RETURN_SOURCES
            or report.get("inferred_from_callback_return")):
        raise ValueError("PLATFORM_ACK_CANNOT_BE_INFERRED_FROM_CALLBACK_RETURN")
    if state not in ("UNKNOWN", "PLATFORM_ACK_OBSERVED", "PLATFORM_NACK_OR_RETRY_SCHEDULED", "PLATFORM_REJECTED"):
        raise ValueError("PLATFORM_ACK_STATE_INVALID")
    if state == "UNKNOWN" or source in ("", "UNKNOWN", "NOT_OBSERVED") or not report.get("witness_ref"):
        return "UNKNOWN", UNOBSERVED_PLATFORM_ACK
    qualification = report.get("qualification", report.get("platform_ack_qualification"))
    if synthetic or qualification == SYNTHETIC_PLATFORM_WITNESS:
        return state, SYNTHETIC_PLATFORM_WITNESS
    return state, UNVERIFIED_PLATFORM_REPORT


_DELIVERY_STATUS_RANK = {"ADMISSION_PENDING": 1, "PROJECTION_PENDING": 1,
                         "SETTLED": 2, "HANDLING_UNKNOWN": 3}


class StorageHold(RuntimeError):
    """An explicit incomplete, conflicting or unavailable source condition."""


_SEAL_POSITION_FIELDS = ("continuity_ref", "segment_ref", "segment_number", "segment_sequence", "media_break")


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _sha(value):
    return hashlib.sha256(value).hexdigest()


def _platform_revision_conflict(recorded, captured):
    """Do two known platform revisions disagree?

    W19-RES-14. Both sides are *evidence*, never a guess: ``recorded`` is what the
    operation persisted (``source_facts.platform_revision``, forwarded by
    W19-RES-13) and ``captured`` is what the retained observation belongs to.
    ``None`` on either side means unknown, which is not a conflict - the caller
    reports unknown as unknown instead of refusing a legitimate backfill.
    """
    if recorded is None or captured is None:
        return False
    return recorded != captured


class FiveTypeStorage:
    """One explicit trusted session, one namespace/chat, five physical databases.

    ``resource_bytes`` is an Owner/Host acquisition port, keyed by exact file_key.
    It is not provenance or authority: every resource is bound to the current
    M03 context and only the existing source writer may register/prove its bytes.
    Recovery never persists AuthContext objects or treats a journal as a grant.
    """

    _RECOVERY_PAGE_SIZE = 64

    def __init__(self, root, *, session, gate, create=False, media_routes=False,
                 require_read_release_fence=False, registry_resolver=None,
                 automatic_intake=False, resource_set_proofs=False, seal_routing=None):
        if (not isinstance(session, RawPhysicalSession)
                or session.authorization_mode != TRUSTED_AUTHORIZATION
                or not isinstance(gate, SourceAuthorizationGate)
                or session.authority is not gate.authority
                or session.receipt_auth is None
                or session.receipt_auth.seal_mode != "HMAC_SHA256_OWNER_KEY"):
            raise StorageHold("TRUSTED_EXISTING_L1_OWNERS_REQUIRED")
        if session.initializer.layout_mode == 'SOURCE_GROUP_V1':
            if create:
                raise StorageHold("SOURCE_GROUP_USE_SCHEMA_MAINTENANCE")
            from .schema_bootstrap import SchemaPlan, READY_FILE, validate_schema
            try:
                ready = json.loads((session.data_root / READY_FILE).read_text())
                binding = ready['plan']
                plan = SchemaPlan(Path(binding['studio_root']), session.namespace,
                    session.chat_id, session.source_ref, binding['binding_reference'],
                    binding['binding_status'])
                if plan.group_root != session.data_root or Path(root) != plan.sqlite_root:
                    raise StorageHold("SOURCE_GROUP_SESSION_ROOT_MISMATCH")
                validate_schema(plan)
            except StorageHold:
                raise
            except Exception as error:
                raise StorageHold("SOURCE_GROUP_SCHEMA_IDENTITY_HOLD") from error
        self.session, self.gate = session, gate
        if create:
            session._require_writable()
        if type(media_routes) is not bool:
            raise ValueError("MEDIA_OPTIN_MUST_BE_BOOLEAN")
        if type(require_read_release_fence) is not bool:
            raise ValueError("READ_RELEASE_REQUIREMENT_MUST_BE_BOOLEAN")
        self.media_routes = media_routes
        self.require_read_release_fence = require_read_release_fence
        if type(automatic_intake) is not bool:
            raise ValueError("AUTOMATIC_INTAKE_OPTIN_MUST_BE_BOOLEAN")
        self.automatic_intake = automatic_intake
        self._recovery_cursors = {}
        self.registry_resolver = registry_resolver
        if type(resource_set_proofs) is not bool or resource_set_proofs and not automatic_intake:
            raise StorageHold("RESOURCE_PROOF_EXPLICIT_AUTOMATIC_OPTIN_REQUIRED")
        self.resource_set_proofs = resource_set_proofs
        if resource_set_proofs and (not callable(getattr(session, "write_resource_evidence", None))
                or session.receipt_auth._resource_authority is not session.authority):
            raise StorageHold("ORIGINAL_RESOURCE_PROOF_OWNER_REQUIRED")
        if automatic_intake:
            from m03_registration.registry_resolver import M03RegistryResolver
            if (type(registry_resolver) is not M03RegistryResolver
                    or registry_resolver.inbound is not session.authority):
                raise StorageHold("ORIGINAL_M03_REGISTRY_RESOLVER_REQUIRED")
        elif registry_resolver is not None:
            raise StorageHold("REGISTRY_RESOLVER_REQUIRES_AUTOMATIC_OPTIN")
        self.root = Path(root)
        if (not self.root.is_absolute() or ".." in self.root.parts
                or not self.root.is_relative_to(session.data_root)):
            raise StorageHold("APPROVED_SESSION_SUBROOT_REQUIRED")
        self._no_links(self.root)
        if create:
            if self.root.exists():
                raise StorageHold("LAYOUT_EXISTS_USE_REOPEN")
            self.root.mkdir(parents=True, mode=0o700)
        if not self.root.is_dir() or self.root.stat().st_uid != os.getuid():
            raise StorageHold("LAYOUT_UNAVAILABLE")
        self._identity = self._identity_of(self.root)
        self.paths = {k: self.root / f"{k}_{v}.sqlite" for k, v in TYPES.items()}
        self.journal = self.root / "recovery.sqlite"
        self.marker = self.root / "layout.json"
        self._schema_version = 3 if resource_set_proofs else 2 if automatic_intake else 1
        self._layout = {"format": self._schema_version, "namespace": list(session.namespace.key),
                        "chat_id": session.chat_id, "source_ref": session.source_ref,
                        "media_routes": media_routes}
        # A distinct layout marker keeps older bind/recover readers off staged captures.
        if seal_routing is None and not create and self.marker.is_file():
            seal_routing = json.loads(self.marker.read_text()).get("seal_schema") == "SealProposalV1"
        self._seal_host = None
        if seal_routing:
            if not automatic_intake:
                raise StorageHold("SEAL_REQUIRES_AUTOMATIC_CAPTURE")
            self._layout.update(seal_schema="SealProposalV1", seal_layout_revision=1)
            if not create and self.marker.is_file():
                cut = json.loads(self.marker.read_text()).get("legacy_observation_cut")
                if type(cut) is int and cut >= 0:
                    self._layout["legacy_observation_cut"] = cut
        if create:
            self._initialize()
        else:
            if not self.marker.is_file() or json.loads(self.marker.read_text()) != self._layout:
                raise StorageHold("LAYOUT_IDENTITY_MISMATCH_OR_INCOMPLETE")
        self._assert_paths()
        for path in [self.journal, *self.paths.values()]:
            with self._db(path) as db:
                if db.execute("PRAGMA user_version").fetchone()[0] != self._schema_version:
                    raise StorageHold("UNSUPPORTED_LAYOUT_SCHEMA")
        if automatic_intake:
            # No implicit upgrade of old mirrors or a missing recovery table.
            with self._db(self.journal) as db:
                tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not {"observations", "observation_operations"} <= tables:
                    raise StorageHold("AUTOMATIC_OBSERVATION_SCHEMA_MISSING")

    @classmethod
    def bootstrap_empty_schema(cls, root, *, storage_root, namespace, chat_id,
                               source_ref="chat-current", media_routes=True,
                               automatic_intake=True, resource_set_proofs=True, seal_routing=False):
        """Maintenance-only creation of the original empty schema, no data grant.

        The L1 key/bootstrap owner must already have established a READY source
        group. This seam shares `_initialize` with the authenticated runtime;
        it never constructs an AuthContext, writes a message or signs a receipt.
        Runtime opens still go through the normal trusted-session constructor.
        """
        from .raw_physical_landing import RawPhysicalStorageInitializer
        if not isinstance(namespace, ShardNamespace):
            raise StorageHold("ORIGINAL_NAMESPACE_TYPE_REQUIRED")
        if (type(chat_id) is not str or not chat_id or len(chat_id) > 512
                or type(source_ref) is not str or not source_ref):
            raise StorageHold("SOURCE_BINDING_REQUIRED")
        if any(type(x) is not bool for x in
               (media_routes, automatic_intake, resource_set_proofs)):
            raise StorageHold("EXPLICIT_SCHEMA_OPTIONS_REQUIRED")
        if resource_set_proofs and not automatic_intake:
            raise StorageHold("RESOURCE_PROOF_EXPLICIT_AUTOMATIC_OPTIN_REQUIRED")
        storage_root, root = Path(storage_root), Path(root)
        if (not storage_root.is_absolute() or ".." in storage_root.parts
                or root != storage_root / "sqlite"):
            raise StorageHold("SOURCE_GROUP_SQLITE_ROOT_REQUIRED")
        RawPhysicalStorageInitializer(storage_root,
            layout_mode="SOURCE_GROUP_V1").reopen_existing_storage()
        cls._no_links(root)
        if root.exists():
            raise StorageHold("LAYOUT_EXISTS_USE_REOPEN")
        root.mkdir(mode=0o700)
        obj = cls.__new__(cls)
        obj.root = root
        obj._identity = obj._identity_of(root)
        obj.paths = {k: root / f"{k}_{v}.sqlite" for k, v in TYPES.items()}
        obj.journal, obj.marker = root / "recovery.sqlite", root / "layout.json"
        obj.automatic_intake = automatic_intake
        obj._schema_version = 3 if resource_set_proofs else 2 if automatic_intake else 1
        obj._layout = {"format": obj._schema_version, "namespace": list(namespace.key),
                       "chat_id": chat_id, "source_ref": source_ref,
                       "media_routes": media_routes}
        if seal_routing:
            if not automatic_intake:
                raise StorageHold("SEAL_REQUIRES_AUTOMATIC_CAPTURE")
            obj._layout.update(seal_schema="SealProposalV1", seal_layout_revision=1)
        obj._initialize()
        return dict(obj._layout)

    @staticmethod
    def _identity_of(path):
        st = path.stat()
        return st.st_dev, st.st_ino

    @staticmethod
    def _no_links(path):
        for part in [path, *path.parents]:
            if part.is_symlink():
                raise StorageHold("SYMLINK_PATH_REJECTED")

    def _assert_paths(self):
        self._no_links(self.root)
        if self._identity_of(self.root) != self._identity:
            raise StorageHold("LAYOUT_ROOT_CHANGED")
        for p in (self.marker, self.journal, *self.paths.values()):
            # All layout files and SQLite sidecars share this verified root.
            # Recheck their individual entries on every database open.
            if p.parent != self.root:
                self._no_links(p.parent)
            # One lstat of the layout entry checks both its kind and any
            # symlink. Probe only the three named sidecars, never the directory.
            try:
                mode = os.lstat(p).st_mode
            except FileNotFoundError:
                mode = 0
            if stat.S_ISLNK(mode):
                raise StorageHold("SYMLINK_PATH_REJECTED")
            for suffix in ("-wal", "-shm", "-journal"):
                if os.path.islink(os.fspath(p) + suffix):
                    raise StorageHold("SYMLINK_PATH_REJECTED")
            if not stat.S_ISREG(mode):
                raise StorageHold("LAYOUT_FILE_MISSING")

    @contextmanager
    def _db(self, path, *, write=False, timeout=5.0, begin_immediate=True):
        if write:
            self.session._require_writable()
        self._assert_paths()
        from .l1_chat_shards import current_source_read_meter, SourceReadConnection
        meter = current_source_read_meter()
        if meter is not None:
            meter.check()
            timeout=min(timeout,0.05)
        db = sqlite3.connect(path.as_uri() + ("?mode=rw" if write else "?mode=ro"), uri=True, timeout=timeout,
                             factory=SourceReadConnection if meter else sqlite3.Connection)
        db.row_factory = sqlite3.Row
        if meter is not None:
            meter.cost['connections'] += 1
            db.set_progress_handler(meter.progress,1)
        try:
            db.execute("PRAGMA foreign_keys=ON")
            if write:
                db.execute("PRAGMA synchronous=FULL")
                if begin_immediate:
                    db.execute("BEGIN IMMEDIATE")
            yield db
            if write:
                db.commit()
        except BaseException as exc:
            if write:
                db.rollback()
            if meter is not None and isinstance(exc, sqlite3.OperationalError):
                meter.raise_if_meter_interrupted(exc)
            raise
        finally:
            db.close()

    def _initialize(self):
        # New isolated layout only. Never ALTER an existing/source database.
        schemas = {self.journal: """
            CREATE TABLE operations(
                operation_id TEXT PRIMARY KEY, event_id TEXT NOT NULL,
                auth_hash TEXT NOT NULL, message_id TEXT NOT NULL,
                revision INTEGER NOT NULL, message_sha TEXT NOT NULL,
                manifest_path TEXT NOT NULL, manifest_sha TEXT NOT NULL,
                source_facts TEXT, state TEXT NOT NULL,
                UNIQUE(message_id,revision));
            CREATE TABLE deliveries(event_id TEXT PRIMARY KEY, operation_id TEXT NOT NULL
                REFERENCES operations(operation_id), auth_hash TEXT NOT NULL);
            CREATE TABLE components(
                component_id TEXT PRIMARY KEY, operation_id TEXT NOT NULL
                REFERENCES operations(operation_id), kind TEXT NOT NULL,
                ordinal INTEGER NOT NULL, file_key TEXT, raw_path TEXT, raw_sha TEXT,
                byte_size INTEGER, state TEXT NOT NULL, row_sha TEXT, error TEXT);
            CREATE INDEX message_components ON components(operation_id,kind,ordinal);
            CREATE TABLE changes(sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_key TEXT NOT NULL UNIQUE, event_json TEXT NOT NULL);
            """}
        for path in self.paths.values():
            schemas[path] = """
                CREATE TABLE components(component_id TEXT PRIMARY KEY,
                    operation_id TEXT NOT NULL, message_id TEXT NOT NULL,
                    revision INTEGER NOT NULL, payload_json TEXT NOT NULL,
                    payload_sha TEXT NOT NULL);
                CREATE INDEX component_messages ON components(message_id,revision);
                """
        if self.automatic_intake:
            schemas[self.journal] += """
                CREATE TABLE observations(
                    observation_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    observation_ref TEXT NOT NULL UNIQUE,
                    capture_ref TEXT NOT NULL,
                    event_id TEXT NOT NULL, auth_hash TEXT NOT NULL,
                    message_id TEXT NOT NULL, ingress_sha TEXT NOT NULL,
                    observation_json TEXT NOT NULL, observation_sha TEXT NOT NULL,
                    manifest_path TEXT NOT NULL, manifest_sha TEXT NOT NULL,
                    state TEXT NOT NULL, operation_id TEXT, error TEXT);
                CREATE INDEX observation_message ON observations(message_id,observation_sequence);
                CREATE INDEX observation_capture ON observations(capture_ref,observation_sequence);
                CREATE TABLE observation_operations(
                    operation_id TEXT PRIMARY KEY REFERENCES operations(operation_id),
                    observation_ref TEXT NOT NULL UNIQUE REFERENCES observations(observation_ref));
                """
            if self._layout.get("seal_schema"):
                schemas[self.journal] += INGRESS_SEAL_SCHEMA
            for path in self.paths.values():
                schemas[path] += """
                    CREATE TABLE inbound_components(
                        component_ref TEXT PRIMARY KEY,
                        observation_ref TEXT NOT NULL, message_id TEXT NOT NULL,
                        ordinal INTEGER NOT NULL, file_key TEXT,
                        payload_json TEXT NOT NULL, payload_sha TEXT NOT NULL);
                    CREATE INDEX inbound_observation ON inbound_components(observation_ref);
                    """
        for path, schema in schemas.items():
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            db = sqlite3.connect(path)
            try:
                db.execute("PRAGMA journal_mode=DELETE")
                db.execute("PRAGMA synchronous=FULL")
                db.executescript(schema + f"PRAGMA user_version={self._schema_version};")
                db.commit()
            finally:
                db.close()
        with self.marker.open("x") as f:
            f.write(_json(self._layout))
            f.flush()
            os.fsync(f.fileno())
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @staticmethod
    def _fault(hook, stage):
        if hook is not None:
            hook(stage)

    @staticmethod
    def _write_operation(ctx):
        """The M03 operation this context must present to write.

        A capture-only context was issued without any member READ scope, so a
        write must be verified as INGEST. Member contexts keep the historical
        READ-verified write path.
        """
        return "INGEST" if getattr(ctx, "ingest_only", False) else "READ"

    def _context(self, ctx, *, operation="READ"):
        # M03 check occurs before opening any type/journal database.
        if operation == "INGEST":
            self.gate.authorize_ingest(ctx, source_ref=self.session.source_ref)
        elif operation == "READ":
            self.gate.authorize_read(ctx)
        else:
            raise StorageHold("CONTEXT_OPERATION_UNSUPPORTED")
        if (ShardNamespace.from_context(ctx) != self.session.namespace
                or ctx.conversation_ref != self.session.chat_id):
            raise PermissionError("STORAGE_SCOPE_MISMATCH")
        expect = getattr(self.session.store.authorize, "expect", None)
        if callable(expect):
            expect(ctx, operation=operation)
        # Long-lived sessions must reissue CURRENT proofs after an approved
        # Owner mutation. Only a genuine freshly authorized context can reach
        # this point; old/ABA contexts fail the original gate above. The
        # refresh port is READ-only, so it never runs for a capture writer:
        # that path is already re-checked by the owner on every call.
        renew = getattr(self.session, "refresh_authorized_epoch", None)
        if (operation == "READ" and callable(renew)
                and callable(getattr(self.session.authority, "read_release_fence", None))):
            from m03_registration import governance
            guard = getattr(governance, "mutation_epoch_guard_enabled", None)
            connection = self.session.authority.archive.connection
            if callable(guard) and guard(connection):
                epoch = str(governance.current_epoch(connection))
                if str(self.session.policy_epoch) != epoch:
                    renew(ctx)

    def renew_authorization(self, ctx):
        """Explicit D/Host binding to original current M03; never an epoch arg."""
        self._context(ctx)
        renew = getattr(self.session, "refresh_authorized_epoch", None)
        if not callable(renew):
            raise StorageHold("ORIGINAL_SESSION_EPOCH_REFRESH_PORT_REQUIRED")
        return renew(ctx)

    @property
    def read_release_qualification(self):
        if callable(getattr(self.session.authority, "read_release_fence", None)):
            return "OWNER_READ_RELEASE_PORT_GUARD_STATE_DEFINED_BY_OWNER"
        return "HISTORICAL_OWNER_WITHOUT_READ_RELEASE_PORT"

    def _release_result(self, ctx, prepared, *, annotate=False):
        """Only publish an already prepared value in the original Owner fence.

        No Raw/hash/type-database I/O is performed in this section. The Owner
        owns the persisted guard, context epoch and transaction linearization.
        This does not make separate L1/Raw visibility transactions atomic.
        """
        if self.resource_set_proofs:
            records = ((prepared,) if type(prepared) is dict else
                       prepared if type(prepared) in (tuple, list) else ())
            records = tuple(r for r in records if type(r) is dict and r.get("source_receipt")
                            and "components" in r)
            if any(r.get("resource_proof_version") == "L1_SOURCE_RESOURCE_RECEIPT_V1" for r in records):
                return self._release_resource_result(ctx, prepared, records, annotate=annotate)
        owner = self.session.authority
        port = getattr(owner, "read_release_fence", None)
        if callable(port):
            if annotate:
                prepared["read_release_qualification"] = self.read_release_qualification
            with port(ctx):
                _rel = prepared
            return _rel
        if self.require_read_release_fence:
            raise StorageHold("OWNER_READ_RELEASE_FENCE_REQUIRED")
        # Discover opt-in only through the original Owner's public helper.
        # Never interpret caller ctx fields/epochs or create a B guard registry.
        from m03_registration import governance
        guard_probe = getattr(governance, "mutation_epoch_guard_enabled", None)
        if callable(guard_probe):
            try:
                guarded = guard_probe(owner.archive.connection)
            except Exception:
                raise StorageHold("OWNER_READ_GUARD_STATE_UNAVAILABLE") from None
            if guarded:
                raise StorageHold("GUARDED_OWNER_READ_RELEASE_FENCE_REQUIRED")
        if annotate:
            prepared["read_release_qualification"] = self.read_release_qualification
        self._context(ctx)
        return prepared

    def _release_resource_result(self, ctx, prepared, records, *, annotate):
        """Explicit V3 release: original source/Raw reservations through M03 commit."""
        from .source_serialization import original_source_release_fence
        parents = tuple(record["source_receipt"] for record in records)
        resources = tuple(anchor for record in records for anchor in record.get("resource_receipts", ()))
        port = getattr(self.session.authority, "read_release_fence", None)
        if not callable(port):
            raise StorageHold("ORIGINAL_RESOURCE_READ_RELEASE_FENCE_REQUIRED")
        if annotate:
            prepared["read_release_qualification"] = self.read_release_qualification
        try:
            with ExitStack() as reservations:
                with port(ctx):
                    reservations.enter_context(original_source_release_fence(
                        self.session.receipt_auth, ctx=ctx, anchors=parents + resources))
                    for anchor in parents:
                        self.session.receipt_auth.revalidate_anchor(anchor, ctx=ctx, scope_ref=self.session.chat_id)
                    for anchor in resources:
                        self.session.receipt_auth.revalidate_resource_anchor(anchor, ctx=ctx,
                            scope_ref=self.session.chat_id)
        except SourceReceiptError as exc:
            raise PermissionError("RESOURCE_SOURCE_RELEASE_REVALIDATION_DENIED:" + str(exc)) from exc
        return prepared

    def _message(self, ctx, message, *, allow_unknown_revision=False, download_keys=None):
        self._context(ctx, operation=self._write_operation(ctx))
        if type(message) is not FeishuRawMessage:
            raise StorageHold("NORMALIZED_MESSAGE_REQUIRED")
        m = ctx.envelope.message
        fields = [(message.message_id, m.message_id), (message.chat_id, m.chat_id),
                  (message.chat_type, m.chat_type), (message.sender_open_id, m.sender_id),
                  (message.sender_open_id, ctx.member_id), (message.content_text, m.body_text),
                  (message.msg_type, m.raw_content_type), (message.create_time_ms, m.create_time)]
        for name in ("thread_id", "root_id", "parent_id"):
            fields.append((getattr(message, name), getattr(m, name, None)))
        raw = getattr(m, "raw_content", None)
        fields.append((message.raw_content_json, raw if raw is not None else "{}"))
        fields.append((message.update_time_ms, getattr(m, "platform_update_time_ms", None)))
        transport = [{"type": r.type, "file_key": r.file_key, "file_name": r.file_name} for r in m.resources]
        if any(r["type"] in {"audio", "video"} for r in transport) and not self.media_routes:
            raise StorageHold("MEDIA_RESOURCE_ROUTE_OPTIN_REQUIRED")
        expected = [("file" if r.type in {"audio", "video"} else r.type, r.file_key, r.file_name)
                    for r in m.resources]
        actual = [(r.resource_type, r.file_key, r.file_name) for r in message.resources]
        if any(a != b for a, b in fields) or actual != expected:
            raise PermissionError("AUTHENTICATED_MESSAGE_MISMATCH")
        if message.deleted or message.updated:
            raise StorageHold("MUTATION_REQUIRES_SOURCE_OWNER_EVENT_CONTRACT")
        if message.source_revision is None and not allow_unknown_revision:
            raise StorageHold("PLATFORM_REVISION_UNKNOWN")
        signed_revision = getattr(m, "source_revision", None)
        if signed_revision is not None and signed_revision != message.source_revision:
            raise PermissionError("AUTHENTICATED_REVISION_MISMATCH")
        if signed_revision is None and ctx.binding.provider != "SYNTHETIC" and not allow_unknown_revision:
            raise StorageHold("ADAPTER_DID_NOT_RETAIN_SOURCE_REVISION")
        keys = {}
        for ordinal, (r, source) in enumerate(zip(message.resources, transport)):
            descriptor = (source["type"], source["file_name"])
            if (r.carrier_message_id != message.message_id or r.ordinal != ordinal
                    or keys.setdefault(r.file_key, descriptor) != descriptor or r.download_state != "REFERENCE_ONLY"
                    or any(x is not None for x in (r.storage_ref_id, r.local_storage_path,
                                                   r.content_sha256, r.byte_size))):
                raise StorageHold("AMBIGUOUS_OR_CALLER_CLAIMED_RESOURCE")
            if download_keys is None or r.file_key in download_keys:
                self.gate.authorize(ctx, message_id=message.message_id,
                                    file_key=r.file_key, resource_type=source["type"])
        normalized = message.to_dict()
        normalized["_transport_resources"] = transport
        normalized["_source_revision_basis"] = ("AUTHENTICATED_OBSERVATION" if allow_unknown_revision else
            "AUTHENTICATED_ADAPTER" if signed_revision is not None else "SYNTHETIC_HOST_DECLARED")
        if allow_unknown_revision or hasattr(m, "platform_update_time_ms"):
            normalized["_platform_update_time_ms"] = getattr(m, "platform_update_time_ms", None)
        return normalized

    @staticmethod
    def normalize_authenticated(ctx, *, source_revision):
        """Narrow media adapter: transport audio/video -> existing file-byte proof.

        Original transport types remain in the Raw manifest and control C/D routing.
        A real Host must retain source_revision/topology in its trusted envelope;
        synthetic fixtures explicitly declare revisions without a Live claim.
        """
        return FiveTypeStorage._normalize_inbound(ctx.envelope.message, source_revision=source_revision)

    @staticmethod
    def _normalize_inbound(m, *, source_revision=None):
        return FeishuRawMessage(
            message_id=m.message_id, chat_id=m.chat_id, chat_type=m.chat_type,
            sender_open_id=m.sender_id, sender_type="user", msg_type=m.raw_content_type,
            content_text=m.body_text, raw_content_json=getattr(m, "raw_content", None) or "{}",
            create_time_ms=m.create_time, source_revision=source_revision,
            update_time_ms=getattr(m, "platform_update_time_ms", None),
            thread_id=getattr(m, "thread_id", None), root_id=getattr(m, "root_id", None),
            parent_id=getattr(m, "parent_id", None), resources=tuple(
                FeishuResourceRef(m.message_id, r.file_key,
                                  "file" if r.type in {"audio", "video"} else r.type,
                                  r.file_name, ordinal=i) for i, r in enumerate(m.resources)))

    def _registry(self, ctx, *, operation="READ", resolved=True):
        if not self.automatic_intake:
            raise StorageHold("AUTOMATIC_INTAKE_NOT_CONFIGURED")
        # A capture-only context has no READ view by construction. Its write
        # path still needs the same facts, so the registry observation is taken
        # as INGEST (the only operation the Owner issues for it). Read APIs are
        # already READ-gated by `_context` before they get here.
        if getattr(ctx, "ingest_only", False) and operation == "READ":
            operation = "INGEST"
        from m03_registration.registry_resolver import RegistryObservation, canonical_registry_digest
        from m03_registration.contracts import digest_value
        value = self.registry_resolver.resolve(ctx, operation=operation)
        if type(value) is not RegistryObservation:
            raise StorageHold("ORIGINAL_REGISTRY_OBSERVATION_REQUIRED")
        data = value.to_dict()
        facts = data["facts"]
        provider = facts["provider"]
        if (facts["schema"] != "M03_REGISTRY_FACTS_V1"
                or facts["permission_effect"] != "NONE"
                or provider["runtime_provider"] != ctx.binding.provider
                or provider["provider_binding_id"] != ctx.binding.binding_id
                or provider["app_id"] != ctx.binding.app_id
                or provider["tenant_id"] != ctx.binding.tenant_id
                or provider["provider_id"] != ctx.member_id
                or data["facts_sha256"] != canonical_registry_digest(facts)
                or data["observation_sha256"] != digest_value({
                    "facts": facts, "observed_at_ms": data["observed_at_ms"]})):
            raise StorageHold("REGISTRY_OBSERVATION_BINDING_MISMATCH")
        if resolved and not value.resolved:
            raise StorageHold("REGISTRY_PENDING_RESOLUTION")
        return data

    def _require_automatic(self):
        if not self.automatic_intake:
            raise StorageHold("AUTOMATIC_INTAKE_NOT_CONFIGURED")

    def _observation(self, ref, *, connection=None):
        self._require_automatic()
        if (type(ref) is not str or not ref.startswith("obs06:") or len(ref) != 70
                or any(c not in "0123456789abcdef" for c in ref[6:])):
            raise StorageHold("OBSERVATION_REFERENCE_INVALID")
        with (self._db(self.journal) if connection is None else nullcontext(connection)) as db:
            row = db.execute("SELECT * FROM observations WHERE observation_ref=?", (ref,)).fetchone()
        if row is None:
            raise StorageHold("OBSERVATION_MISSING")
        result = dict(row)
        if _sha(result["observation_json"].encode()) != result["observation_sha"]:
            raise StorageHold("OBSERVATION_DIGEST_MISMATCH")
        return result

    def _operation_observation(self, opid, *, connection=None):
        if not self.automatic_intake:
            return None
        with (self._db(self.journal) if connection is None else nullcontext(connection)) as db:
            row = db.execute("SELECT observation_ref FROM observation_operations WHERE operation_id=?",
                             (opid,)).fetchone()
            if row is None:
                raise StorageHold("AUTOMATIC_OPERATION_OBSERVATION_MISSING")
            return self._observation(row[0], connection=db)

    @staticmethod
    def _captured_normalized(envelope):
        m = envelope.message
        message = FiveTypeStorage._normalize_inbound(m)
        normalized = message.to_dict()
        normalized["_transport_resources"] = [dict(type=r.type, file_key=r.file_key,
                                                    file_name=r.file_name) for r in m.resources]
        normalized["_source_revision_basis"] = "AUTHENTICATED_OBSERVATION"
        normalized["_platform_update_time_ms"] = getattr(m, "platform_update_time_ms", None)
        return normalized

    def _capture_ref(self, envelope):
        return "obs06:" + _sha(_json([*self.session.namespace.key, self.session.chat_id,
                                      envelope.event_id, envelope.payload_hash]).encode())

    def _capture(self, envelope, *, retention, include_body=True):
        m, b = envelope.message, envelope.binding
        if ((b.provider, b.binding_id, b.tenant_id, b.app_id) != self.session.namespace.key
                or m.chat_id != self.session.chat_id or envelope.chat_id != m.chat_id
                or envelope.sender_id != m.sender_id or envelope.chat_type != m.chat_type):
            raise PermissionError("CAPTURE_NAMESPACE_OR_ORIGIN_MISMATCH")
        normalized = self._captured_normalized(envelope)
        if any(r["type"] in {"audio", "video"} for r in normalized["_transport_resources"]) and not self.media_routes:
            raise StorageHold("MEDIA_RESOURCE_ROUTE_OPTIN_REQUIRED")
        resources = [dict(type=r["type"], file_key=r["file_key"], file_name=r["file_name"],
                          ordinal=i, download_state="PENDING_DOWNLOAD",
                          content_sha256=None, byte_size=None)
                     for i, r in enumerate(normalized["_transport_resources"])]
        origin = dict(event_id=envelope.event_id, message_id=m.message_id,
            chat_id=m.chat_id, chat_type=m.chat_type,
            thread_id=getattr(m, "thread_id", None), root_id=getattr(m, "root_id", None),
            parent_id=getattr(m, "parent_id", None),
            provider=b.provider, provider_binding_id=b.binding_id, binding_version=b.version,
            tenant_id=b.tenant_id, app_id=b.app_id, sender_id=m.sender_id,
            sender_id_type=self.registry_resolver.namespace.external_id_type,
            provider_sender_ids=[list(pair) for pair in getattr(m, "provider_sender_ids", ())],
            source_ref=self.session.source_ref,
            original_event_ref=envelope.event_id,
            authenticated_payload_hash=envelope.payload_hash,
            payload_hash_domain=getattr(m, "payload_hash_domain", "SYNTHETIC_SIGNED_PAYLOAD_SHA256"),
            message_create_time_ms=m.create_time,
            platform_event_time_ms=getattr(m, "event_source_time_ms", getattr(m, "event_time_ms", None)),
            platform_update_time_ms=getattr(m, "platform_update_time_ms", None),
            platform_source_revision=None, platform_source_revision_state="UNKNOWN",
            message_type=m.raw_content_type, content_sha256=_sha(m.body_text.encode()),
            raw_content_sha256=_sha(normalized["raw_content_json"].encode()), resources=resources)
        normalized_sha = _sha(_json(normalized).encode())
        ingress_sha = _sha(_json(dict(origin=origin, normalized_sha256=normalized_sha)).encode())
        return dict(capture_ref=self._capture_ref(envelope), ingress_sha=ingress_sha, origin=origin,
                    received_at_ms=envelope.authenticated_at, retention=retention,
                    normalized_sha256=normalized_sha,
                    normalized=normalized if include_body else None,
                    **({"original_raw_content": getattr(m, "raw_content", None)}
                       if normalized["raw_content_json"] == "{}" and include_body else {}))

    @contextmanager
    def _observation_write(self, admission):
        if admission is None:
            with self._db(self.journal, write=True) as db:
                yield db, None
            return
        from xcsoa_runtime.workspace.runtime_assembly import RuntimeAssembly
        ctx, workspace_plan, timing = admission
        with self.session.authority.ingest_fence(ctx):
            self.session.authority._require_authorized(ctx, "INGEST")
            with self._db(self.journal, write=True, timeout=0, begin_immediate=False) as db:
                plan = workspace_plan(db)
                # The Host returns an integer millisecond, without its submillisecond phase.
                # Bound the actual write slot and retry an empty reservation if the two ends
                # would assign different members or windows. Never call the Host inside SQL.
                for _ in range(2):
                    before_ns = monotonic_ns()
                    wall_ms = self._seal_host.clock_ms()
                    sampled_ns = monotonic_ns()
                    if sampled_ns - before_ns >= 1_000_000:
                        continue
                    db.execute("BEGIN IMMEDIATE")
                    acquired_ns = monotonic_ns()
                    earliest = wall_ms + (acquired_ns - sampled_ns) // 1_000_000
                    latest = wall_ms + (acquired_ns - before_ns + 999_999) // 1_000_000
                    position = RuntimeAssembly._ingress_position_at_write(plan, earliest)
                    limit = RuntimeAssembly._ingress_position_at_write(plan, latest)
                    if (position["group_key"], position["batch_ref"]) == (limit["group_key"], limit["batch_ref"]):
                        # Use the later possible tick until a post-commit Host observation
                        # proves a tighter bound. A crash must not release an early seal.
                        yield db, limit
                        if "new_observation_ref" in limit:
                            timing.update(ref=limit["new_observation_ref"], earliest=earliest, latest=latest,
                                          prior_anchor=position["latest_legal_interaction_ms"])
                        return
                    db.rollback()
                # A durable receipt can still be issued for the body while membership waits.
                db.execute("BEGIN IMMEDIATE")
                yield db, None

    def _persist_observation(self, capture, registry, *, prior_ref=None, fault_hook=None, admission=None):
        origin = capture["origin"]
        resolved = registry is not None and registry["facts"]["resolution_state"] == "RESOLVED"
        ref = (capture["capture_ref"] if prior_ref is None else "obs06:" + _sha(_json([
            capture["capture_ref"], registry["facts_sha256"]]).encode()))
        with self._db(self.journal) as db:
            conflict = db.execute("SELECT auth_hash,ingress_sha FROM observations WHERE event_id=? LIMIT 1",
                                  (origin["event_id"],)).fetchone()
            existing = db.execute("SELECT observation_ref FROM observations WHERE observation_ref=?", (ref,)).fetchone()
        if conflict and tuple(conflict) != (origin["authenticated_payload_hash"], capture["ingress_sha"]):
            raise StorageHold("AUTHENTICATED_DELIVERY_CONFLICT")
        if existing:
            result = self._observation(ref)
            # Repair only from the currently supplied exact bytes. Publication is
            # no-clobber, including when a corrupt file still occupies the locator.
            try:
                self._capture_manifest(result)
            except RawStorageError:
                try:
                    (self.session.raw_mgr.raw_root / result["manifest_path"]).lstat()
                except FileNotFoundError:
                    pass
                else:
                    raise
                saved = json.loads(result["observation_json"])
                if capture["normalized"] is None or saved["content_state"] != "REPLAYABLE_BODY":
                    raise
                original = dict(capture, retention=saved["retention"], received_at_ms=saved["received_at_ms"])
                data = _json(original).encode()
                if _sha(data) != result["manifest_sha"]:
                    raise StorageHold("CAPTURE_MANIFEST_BINDING_MISMATCH")
                repaired, _ = self._object(data, name=Path(result["manifest_path"]).name)
                if repaired != result["manifest_path"]:
                    raise StorageHold("CAPTURE_MANIFEST_BINDING_MISMATCH")
                self._capture_manifest(result)
            if admission is not None and capture["normalized"] is not None and resolved:
                with self._observation_write(admission) as (db, position):
                    if position is not None:
                        self._admit_member(db, ref, position)
            return result
        if capture["normalized"] is None:
            manifest_path, manifest_sha = self._object(_json(capture).encode())
        else:
            # The first Raw publication survives a crash before the Observation INSERT.
            # Keep the original event/scope identity even when a redelivery arrives later.
            manager = self.session.raw_mgr
            name = "capture-" + _sha(_json([*self.session.namespace.key, self.session.chat_id,
                                            origin["event_id"]]).encode())
            data = _json(capture).encode()
            while True:
                try:
                    manifest_path, manifest_sha = self._object(data, name=name)
                    break
                except RawConflictError as conflict:
                    manifest_path = str(Path(conflict.storage_ref).relative_to(manager.raw_root))
                    manifest_sha = conflict.existing_sha256
                    locator = manager._locator_for_relpath(manifest_path)
                    if locator is None:
                        raw = self._raw(manifest_path, manifest_sha)
                    else:
                        raw = manager.read_published_bytes_bounded(
                            manifest_path, max_bytes=MAX_FILE_BYTES, expected_sha256=manifest_sha,
                            allow_uncommitted=True)
                    original = json.loads(raw)
                    if any(original.get(k) != capture[k] for k in
                           ("capture_ref", "origin", "ingress_sha", "normalized_sha256", "normalized")):
                        raise StorageHold("AUTHENTICATED_DELIVERY_CONFLICT") from conflict
                    if locator is not None:
                        # Complete a potentially interrupted directory sync even on a later delivery.
                        manifest_path, manifest_sha = self._object(raw, name=name)
                        capture = original
                        break
                    # The interrupted file has no Owner publication record. Keep it as evidence.
                    # Use this delivery's admission in the next deterministic Raw location.
                    name = "capture-" + _sha(_json([name, manifest_sha]).encode())
        value = dict(schema="L1_SOURCE_OBSERVATION_V1", origin=origin,
                     received_at_ms=capture["received_at_ms"], retention=capture["retention"],
                     registry_observation=registry, prior_observation_ref=prior_ref,
                     resolution_state="RESOLVED" if resolved else "PENDING_RESOLUTION",
                     content_state="REPLAYABLE_BODY" if capture["normalized"] is not None else "NEEDS_RECAPTURE")
        data = _json(value)
        self._fault(fault_hook, "after_observation_raw")
        admit = admission is not None and capture["normalized"] is not None and resolved
        inserted_obs = False
        obs_position = None
        with self._observation_write(admission if admit else None) as (db, position):
            obs_position = position
            conflict = db.execute("SELECT auth_hash,ingress_sha FROM observations WHERE event_id=? LIMIT 1",
                                  (origin["event_id"],)).fetchone()
            if conflict and tuple(conflict) != (origin["authenticated_payload_hash"], capture["ingress_sha"]):
                raise StorageHold("AUTHENTICATED_DELIVERY_CONFLICT")
            before_changes = db.total_changes
            db.execute("INSERT OR IGNORE INTO observations(observation_ref,capture_ref,event_id,auth_hash,"
                "message_id,ingress_sha,observation_json,observation_sha,manifest_path,manifest_sha,state) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (ref, capture["capture_ref"], origin["event_id"],
                origin["authenticated_payload_hash"], origin["message_id"], capture["ingress_sha"],
                data, _sha(data.encode()), manifest_path, manifest_sha,
                "PENDING_COMMIT" if resolved else "PENDING_RESOLUTION"))
            inserted_obs = db.total_changes != before_changes
            if position is not None:
                self._admit_member(db, ref, position)
        result = self._observation(ref)
        if inserted_obs:
            try:
                from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
                _ow_tap(
                    tap_id=1,
                    layer_enum=1,
                    origin_db_family="L1_FIVE_TYPE_SQLITE",
                    origin_db_relpath=f"five_type/{getattr(self, 'media_type', 'observations')}.sqlite",
                    origin_table_or_stream="observations",
                    origin_primary_key=str(ref),
                    origin_revision_or_gen=int(obs_position or 0) if isinstance(obs_position, int) else 0,
                    origin_row_sha256=str(capture.get("ingress_sha") or ""),
                    payload={"message_id": str(origin.get("message_id") or ""), "admitted": bool(admit)},
                    fact_plane_bitmap=0b111,
                )
            except Exception:
                pass
        self._fault(fault_hook, "after_observation_journal")
        return result

    def _capture_manifest(self, observation):
        value = json.loads(self._raw(observation["manifest_path"], observation["manifest_sha"]))
        public = json.loads(observation["observation_json"])
        origin = value["origin"]
        if (origin != public["origin"] or value["capture_ref"] != observation["capture_ref"]
                or value["received_at_ms"] != public["received_at_ms"]
                or value["retention"] != public["retention"]
                or _sha(_json(dict(origin=origin, normalized_sha256=value["normalized_sha256"])).encode()) != observation["ingress_sha"]
                or (value["normalized"] is not None
                    and _sha(_json(value["normalized"]).encode()) != value["normalized_sha256"])
                or (value["normalized"] is None) != (public["content_state"] == "NEEDS_RECAPTURE")):
            raise StorageHold("CAPTURE_MANIFEST_BINDING_MISMATCH")
        return value

    @contextmanager
    def _manifest_connections(self, *, check_text_component):
        """Keep this validation cut local to the two original, read-only SQLite owners."""
        paths = [self.journal, self.paths["A"]] if check_text_component else [self.journal]
        before = [self._identity_of(path) for path in paths]
        with ExitStack() as handles:
            connections = [handles.enter_context(self._db(path)) for path in paths]
            def generations():
                return [db.execute("PRAGMA data_version").fetchone()[0] for db in connections]
            initial = generations()
            yield connections
            self._assert_paths()
            if before != [self._identity_of(path) for path in paths] or generations() != initial:
                raise StorageHold("CURRENT_SOURCE_OBSERVATION_CHANGED")

    def _verify_observed_manifests(self, ctx, message_id, historical, *, check_text_component=False, connections=None):
        """Verify the two independent physical manifests for one disclosed source."""
        with (self._db(self.journal) if connections is None else nullcontext(connections[0])) as db:
            op = db.execute("SELECT * FROM operations WHERE message_id=? AND source_facts "
                "IS NOT NULL AND state IN ('APPLIED','PARTIAL') ORDER BY revision DESC LIMIT 1",
                (message_id,)).fetchone()
            latest = db.execute("SELECT observation_ref FROM observations WHERE message_id=? "
                "AND state!='SUPERSEDED' ORDER BY observation_sequence DESC LIMIT 1",
                (message_id,)).fetchone()
            if op is None or op["state"] != "APPLIED" or latest is None:
                raise StorageHold("CURRENT_COMPLETE_OPERATION_REQUIRED")
            observation = self._operation_observation(op["operation_id"], connection=db)
            if check_text_component:
                parts = self._components(op["operation_id"], connection=db)
        if (observation["observation_ref"] != latest[0] or observation["state"] != "APPLIED"
                or observation["operation_id"] != op["operation_id"]
                or json.loads(observation["observation_json"]) != historical):
            raise StorageHold("CURRENT_SOURCE_OBSERVATION_CHANGED")
        message = self._manifest(op)
        self._capture_manifest(observation)
        origin = historical["origin"]
        if (message.message_id != message_id or message.chat_id != ctx.conversation_ref
                or message.sender_open_id != origin["sender_id"]
                or _sha(message.content_text.encode()) != origin["content_sha256"]):
            raise StorageHold("CURRENT_SOURCE_MANIFEST_BINDING_CHANGED")

        if check_text_component:
            if (message.resources or len(parts) != 1 or parts[0]["kind"] != "A"
                    or parts[0]["state"] != "APPLIED"):
                raise StorageHold("CURRENT_TEXT_COMPONENT_REQUIRED")
            part = parts[0]
            with (self._db(self.paths["A"]) if connections is None else nullcontext(connections[1])) as db:
                row = db.execute("SELECT payload_sha,payload_json FROM components WHERE component_id=?",
                    (part["component_id"],)).fetchone()
            expected = self._row_payload(op, message, part, json.loads(op["source_facts"]), ctx)
            if (row is None or row[0] != part["row_sha"] or _sha(row[1].encode()) != row[0]
                    or json.loads(row[1]) != expected):
                raise StorageHold("TYPE_SOURCE_BINDING_MISMATCH")
            return op, observation, message, parts

    def _capture_receipt(self, observation):
        manifest = self._capture_manifest(observation)
        body = manifest["normalized"]
        if body is None:
            return None
        origin = manifest["origin"]
        if (observation["event_id"] != origin["event_id"] or observation["auth_hash"] != origin["authenticated_payload_hash"]
                or observation["message_id"] != origin["message_id"]
                or body["message_id"] != origin["message_id"] or body["chat_id"] != origin["chat_id"]
                or body["sender_open_id"] != origin["sender_id"]
                or _sha(body["content_text"].encode()) != origin["content_sha256"]
                or _sha(body["raw_content_json"].encode()) != origin["raw_content_sha256"]
                or body["_transport_resources"] != [{k:r[k] for k in ("type","file_key","file_name")}
                                                     for r in origin["resources"]]):
            raise StorageHold("CAPTURE_MANIFEST_BINDING_MISMATCH")
        saved = json.loads(observation["observation_json"])
        facts = saved["registry_observation"]["facts"]
        return dict(schema="CaptureReceiptV2", namespace=list(self.session.namespace.key),
                    chat_id=origin["chat_id"], event_id=origin["event_id"], message_id=origin["message_id"],
                    capture_ref=observation["capture_ref"], observation_ref=observation["observation_ref"],
                    observation_sha256=observation["observation_sha"], observation_sequence=observation["observation_sequence"],
                    manifest_ref=observation["manifest_path"], manifest_sha256=observation["manifest_sha"],
                    authenticated_payload_hash=origin["authenticated_payload_hash"], hash_domain=origin["payload_hash_domain"],
                    normalized_sha256=manifest["normalized_sha256"], body_sha256=origin["content_sha256"],
                    source_ref=origin["source_ref"], source_revision=origin["platform_source_revision"],
                    source_revision_state=origin["platform_source_revision_state"], policy_epoch=facts["source_version"]["policy_epoch"],
                    retention=manifest["retention"], permission_effect="NONE")

    def _application_capture_ack(self, observation, receipt=None, *, with_receipt=False):
        """Bind the application ACK to the original verified CaptureReceiptV2."""
        verified = self._capture_receipt(observation)
        if receipt is not None and receipt != verified:
            raise StorageHold("CAPTURE_MANIFEST_BINDING_MISMATCH")
        if verified is None:
            return (None, None) if with_receipt else None
        saved = json.loads(observation["observation_json"])
        origin = saved["origin"]
        if (origin["chat_id"] != self.session.chat_id
                or origin["sender_id_type"] != self.registry_resolver.namespace.external_id_type
                or [origin["provider"], origin["provider_binding_id"], origin["tenant_id"], origin["app_id"]]
                    != verified["namespace"]):
            raise StorageHold("CAPTURE_MANIFEST_BINDING_MISMATCH")
        ack = {k: verified[k] for k in (
            "namespace", "chat_id", "event_id", "message_id", "capture_ref", "observation_ref",
            "observation_sha256", "observation_sequence", "manifest_ref", "manifest_sha256",
            "authenticated_payload_hash", "hash_domain", "normalized_sha256", "body_sha256",
            "source_ref", "policy_epoch")}
        ack.update(schema="ApplicationCaptureAckV1", ack_kind="APPLICATION_CAPTURE_DURABLE_ACK",
                    acknowledged=True, commitment_scope="L1_DURABLE_CAPTURE_ONLY",
                    stages=["RAW_PUBLISHED", "OBSERVATION_COMMITTED", "READBACK_VERIFIED"],
                    sender_id=origin["sender_id"], sender_id_type=origin["sender_id_type"],
                    raw_content_sha256=origin["raw_content_sha256"], retention_basis=saved["retention"]["basis"],
                    resource_keys=[r["file_key"] for r in origin["resources"] if r.get("file_key") is not None],
                    platform_ack_implied=False, workspace_admission_implied=False,
                    business_completion_implied=False, permission_effect="NONE")
        return (verified, ack) if with_receipt else ack

    def history_overlap_receipt(self, ctx, *, from_live=False):
        """Resolve an exact message already captured by the other delivery path.

        A same-WS retry still goes through its original M4 reconciliation. A
        same-history pending capture is retried at the original L1 position.
        """
        self._context(ctx, operation=self._write_operation(ctx))
        self._registry(ctx, operation="INGEST")
        message = ctx.envelope.message
        with self._db(self.journal) as db:
            row = db.execute("SELECT * FROM observations WHERE message_id=? AND state!='SUPERSEDED' "
                             "ORDER BY observation_sequence DESC LIMIT 1", (message.message_id,)).fetchone()
        if row is None:
            return None
        origin = json.loads(row["observation_json"])["origin"]
        if from_live and origin["payload_hash_domain"] != "FEISHU_HISTORY_ROW_SHA256":
            return None
        if ((origin["sender_id"], origin["chat_id"], origin["message_create_time_ms"],
             origin["message_type"], origin["thread_id"], origin["root_id"], origin["parent_id"]) !=
                (message.sender_id, message.chat_id, message.create_time, message.raw_content_type,
                 message.thread_id, message.root_id, message.parent_id)
                or origin["raw_content_sha256"] != _sha((message.raw_content or "{}").encode())):
            raise StorageHold("HISTORY_OVERLAP_CONTENT_OR_IDENTITY_CONFLICT")
        original = self.inspect_application_capture(event_id=row["event_id"],
            payload_hash=row["auth_hash"], message_id=message.message_id)
        if not original["acknowledged"]:
            raise StorageHold("HISTORY_OVERLAP_RAW_NOT_DURABLE")
        if row["state"] not in ("APPLIED", "PARTIAL"):
            if not from_live and row["event_id"] == ctx.envelope.event_id:
                return None
            raise StorageHold("HISTORY_OVERLAP_ROUTING_PENDING")
        retention = json.loads(row["observation_json"])["retention"]
        return dict(original["application_ack"],
                    history_confirmation_pending=retention.get("history_reply_enabled") is False)

    def inspect_application_capture(self, *, event_id, payload_hash=None, message_id=None):
        """Read-only inspection of what L1 can *prove* for one delivery event.

        Only the journal and the Raw manager are consulted. No body text,
        ``raw_content_json``, token or permission object is returned. A missing
        Observation with a published deterministic Raw manifest is reported as
        an orphan, never as a durable capture.
        """
        self._require_automatic()
        if type(event_id) is not str or not event_id:
            raise ValueError("CAPTURE_INSPECTION_EVENT_ID_REQUIRED")
        if payload_hash is not None and type(payload_hash) is not str:
            raise ValueError("CAPTURE_INSPECTION_PAYLOAD_HASH_INVALID")
        if message_id is not None and type(message_id) is not str:
            raise ValueError("CAPTURE_INSPECTION_MESSAGE_ID_INVALID")
        with self._db(self.journal) as db:
            chosen = db.execute(
                "SELECT * FROM observations WHERE event_id=? ORDER BY "
                "CASE WHEN json_valid(observation_json) THEN "
                "COALESCE(json_extract(observation_json,'$.content_state')='REPLAYABLE_BODY',0) "
                "ELSE 0 END DESC, observation_sequence DESC LIMIT 1", (event_id,)).fetchone()
        result = dict(schema="ApplicationCaptureInspectionV1", event_id=event_id,
                      payload_hash=payload_hash, message_id=message_id,
                      status="UNCAPTURED", acknowledged=False, application_ack=None,
                      capture_receipt=None, observation_ref=None,
                      observation_sha256=None, observation_sequence=None,
                      permission_effect="NONE", content_disclosed=False)
        if chosen is None:
            manager = self.session.raw_mgr
            rel = (Path("objects") / self.session.namespace_hash /
                   _sha(self.session.chat_id.encode()) /
                   ("capture-" + _sha(_json([*self.session.namespace.key,
                                             self.session.chat_id, event_id]).encode())))
            exists = False
            try:
                exists = (manager.raw_root / rel).is_file()
            except OSError:
                exists = False
            if not exists:
                try:
                    exists = manager._locator_for_relpath(str(rel)) is not None
                except (OSError, ValueError):
                    exists = False
            result.update(status="RAW_ORPHAN_UNCOMMITTED" if exists else "UNCAPTURED",
                          orphan_manifest_ref=str(rel) if exists else None)
            return result
        result.update(observation_ref=chosen["observation_ref"],
                      observation_sha256=chosen["observation_sha"],
                      observation_sequence=chosen["observation_sequence"])
        if payload_hash is not None and payload_hash != chosen["auth_hash"]:
            result.update(status="CAPTURE_IDENTITY_CONFLICT")
            return result
        if message_id is not None and message_id != chosen["message_id"]:
            result.update(status="CAPTURE_IDENTITY_CONFLICT")
            return result
        try:
            chosen = self._observation(chosen["observation_ref"])
            receipt, ack = self._application_capture_ack(chosen, with_receipt=True)
        except (StorageHold, RawStorageError, OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            result.update(status="CAPTURE_CORRUPT_OR_MISMATCH",
                          error=f"{type(error).__name__}:{error}")
            return result
        if ack is None:
            result.update(status="METADATA_ONLY_NEEDS_RECAPTURE")
            return result
        result.update(status="DURABLE_CAPTURE_VERIFIED", acknowledged=True,
                      application_ack=ack, capture_receipt=receipt)
        return result

    @property
    def delivery_history_available(self):
        return self.automatic_intake

    def _delivery_dir(self):
        return Path("objects") / self.session.namespace_hash / _sha(self.session.chat_id.encode()) / "m4-report-v1"

    def delivery_evidence(self, kind, event_id=None, *, unreadable=None):
        records = self._delivery_records(kind, event_id, unreadable=unreadable)
        return {event: value for event, (_, value) in records.items() if value != "SETTLED"}

    def _delivery_records(self, kind, event_id=None, *, unreadable=None):
        """Read the most recent local report through the original Raw owner."""
        manager = self.session.raw_mgr
        root = self._delivery_dir()
        key = _sha(event_id.encode()) if event_id is not None else None
        if kind == "workspace" and key is not None:
            locators = []
            for state, rank in _DELIVERY_STATUS_RANK.items():
                digest = _sha(_json([event_id, state]).encode())
                rel = root / key / f"{kind}-{rank}-{digest}"
                # Recovery restores the original locator id, even under another absolute root.
                locator = manager._locator_for_relpath(str(rel))
                if locator:
                    locators.append(locator)
            if any(Path(row["relpath"]).name.startswith("workspace-1-") for row in locators):
                locators.extend(manager.list_visibility(chat_id=self.session.chat_id,
                                                        namespace_hash=self.session.namespace_hash))
        else:
            locators = manager.list_visibility()
        latest = {}
        for row in locators:
            path = Path(row["relpath"] or "")
            if (path.parent.parent != root or (key is not None and key != path.parent.name)
                    or not path.name.startswith(kind + "-")):
                continue
            parts = path.name.split("-")
            revision = int(parts[2]) if len(parts) == 4 else 0
            position = (revision, path.name)
            if position > latest.get(path.parent.name, (-1, "")):
                latest[path.parent.name] = position
        records = {}
        for event_hash, (revision, name) in latest.items():
            path = root / event_hash / name
            try:
                digest = name.rsplit("-", 1)[-1]
                event, value = json.loads(self._raw(str(path), digest))
                if _sha(event.encode()) != event_hash:
                    raise StorageHold("DELIVERY_OBSERVATION_IDENTITY_CONFLICT")
                records[event] = (revision, value)
            except (RawStorageError, StorageHold, OSError, ValueError, TypeError) as error:
                if unreadable is None:
                    raise
                unreadable.append(dict(local_ref=str(path.parent),
                    platform_ack_state="UNKNOWN", reason=type(error).__name__))
        return records

    def remember_delivery_evidence(self, event_id, kind, value, *, take_pending=False, expected=None, claim_written=None):
        """Serialize a local report or consume an opaque observer's prior Pending."""
        with self._db(self.journal, write=True):
            revision, old = self._delivery_records(kind, event_id).get(event_id, (0, None))
            if expected is not None and (revision, old) != expected:
                return None
            if kind == "platform":
                if old is not None:
                    if any(old.get(k) and value.get(k) and old[k] != value[k]
                           for k in ("message_id", "payload_hash")):
                        raise ValueError("PLATFORM_ACK_IDENTITY_CONFLICT")
                    best = old if old["reported_state"] == "PLATFORM_ACK_OBSERVED" else value
                    value = dict(best, **{k: value.get(k) or old.get(k) for k in ("message_id", "payload_hash")})
                rank = 4 * int(value["reported_state"] == "PLATFORM_ACK_OBSERVED") + sum(
                    bool(value.get(k)) for k in ("message_id", "payload_hash"))
            else:
                if take_pending:
                    if old not in ("ADMISSION_PENDING", "PROJECTION_PENDING"):
                        return None
                    value, rank = "PRIOR_OBSERVER_RESULT_UNAVAILABLE", 4
                else:
                    if old == "HANDLING_UNKNOWN":
                        return old
                    value = value or "SETTLED"
                    rank = _DELIVERY_STATUS_RANK[value]
            if value != old:
                data = _json([event_id, value]).encode()
                # Only opaque Pending reentry needs ordered local observations. Neither the
                # upstream delivery id nor the Runtime attempt changes when the report advances.
                if take_pending or revision:
                    revision += 1
                version = f"{revision}-" if revision else ""
                name = Path("m4-report-v1") / _sha(event_id.encode()) / f"{kind}-{rank}-{version}{_sha(data)}"
                try:
                    self._object(data, name=name, **(dict(chat_id=self.session.chat_id,
                        namespace_hash=self.session.namespace_hash) if revision else {}))
                except (OSError, RawStorageError, StorageHold, sqlite3.Error):
                    if take_pending and claim_written is not None:
                        # Raw may have published before reporting the I/O fault. The Recovery
                        # writer still owns this revision while it checks the original locator.
                        rel = self._delivery_dir().parent / name
                        try:
                            locator = self.session.raw_mgr._locator_for_relpath(str(rel))
                        except (OSError, RawStorageError, StorageHold, sqlite3.Error):
                            locator = None
                        if locator and locator["content_sha256"] == _sha(data):
                            claim_written((revision, value))
                    raise
                if take_pending and claim_written is not None:
                    claim_written((revision, value))
            position, saved = self._delivery_records(kind, event_id).get(event_id, (0, None))
            if take_pending:
                return (position, saved) if (position, saved) == (revision, value) else None
            return saved if saved != "SETTLED" else None

    def reconcile_platform_observations(self, observed_deliveries):
        """Reconcile independently observed platform ACKs against L1 readback.

        ``observed_deliveries`` is supplied by the transport owner, never
        inferred from a callback return. A platform ACK with no durable L1 body
        is a missing capture; a synthetic witness can never permit a zero-loss
        claim even when it labels itself ``LIVE_PLATFORM_CONFIRMED``.
        """
        self._require_automatic()
        if type(observed_deliveries) not in (list, tuple):
            raise ValueError("PLATFORM_OBSERVATIONS_MUST_BE_A_SEQUENCE")
        records, acknowledged, missing, unknown = [], [], [], []
        for delivery in observed_deliveries:
            if type(delivery) is not dict:
                raise ValueError("PLATFORM_OBSERVATION_MUST_BE_A_MAPPING")
            event_id = delivery.get("event_id")
            if type(event_id) is not str or not event_id:
                raise ValueError("PLATFORM_OBSERVATION_EVENT_ID_REQUIRED")
            if delivery.get("chat_id") not in (None, self.session.chat_id):
                raise ValueError("PLATFORM_ACK_SCOPE_CONFLICT")
            reported_state, qualification = _platform_report(delivery)
            inspection = self.inspect_application_capture(
                event_id=event_id, payload_hash=delivery.get("payload_hash"),
                message_id=delivery.get("message_id"))
            reported_ack = reported_state == "PLATFORM_ACK_OBSERVED"
            is_acknowledged = bool(inspection.get("acknowledged"))
            if is_acknowledged:
                acknowledged.append(event_id)
            gap_status = ("RESOLVED_CAPTURE_VERIFIED" if is_acknowledged else
                          "REPORTED_ACK_WITHOUT_CAPTURE" if reported_ack else
                          "CAPTURE_NOT_PROVEN")
            record = dict(schema="PlatformApplicationCaptureRecordV1", event_id=event_id,
                          transport=delivery.get("transport", "UNKNOWN"),
                          platform_ack_state="UNKNOWN", reported_state=reported_state,
                          platform_ack_qualification=qualification,
                          platform_ack_observed=False,
                          payload_hash=delivery.get("payload_hash"), message_id=delivery.get("message_id"),
                          l1_capture_status=inspection["status"],
                          application_acknowledged=is_acknowledged,
                          application_ack=inspection.get("application_ack"),
                          observation_ref=inspection.get("observation_ref"),
                          observation_sha256=inspection.get("observation_sha256"),
                          platform_acked_without_capture=False,
                          reported_ack_without_capture=reported_ack and not is_acknowledged,
                          gap_status=gap_status)
            records.append(record)
            if record["reported_ack_without_capture"]:
                missing.append(dict(record))
            unknown.append(dict(event_id=event_id, platform_ack_state="UNKNOWN", reported_state=reported_state,
                                platform_ack_qualification=qualification,
                                gap_status="PLATFORM_ACK_UNQUALIFIED"))
        return dict(schema="PlatformApplicationCaptureReconciliationV1",
                    records=records, application_acknowledged=acknowledged,
                    missing_captures=missing, unknown_platform_acks=unknown,
                    zero_loss_claim_permitted=False, permission_effect="NONE")

    def capture_receipt_for_ingress(self, ctx, intake):
        """Resolve even an older intake result against the original committed scope/event."""
        self._context(ctx, operation=self._write_operation(ctx))
        self._registry(ctx, operation="INGEST", resolved=False)
        return self._committed_capture(ctx.envelope, intake)

    def verify_capture_notification(self, envelope, intake):
        """Verify an already supplied Observation on the original metadata-only feed."""
        if not intake.get("observation_ref") or not intake.get("observation_sha256"):
            raise StorageHold("CAPTURE_OBSERVATION_MISSING_OR_MISMATCH")
        self._committed_capture(envelope, intake)

    def _committed_capture(self, event, intake):
        with self._db(self.journal) as db:
            row = db.execute("SELECT observation_ref FROM observations WHERE capture_ref=? "
                             "ORDER BY observation_sequence DESC LIMIT 1", (self._capture_ref(event),)).fetchone()
        if row is None or intake.get("observation_ref",row[0]) != row[0]:
            raise StorageHold("CAPTURE_OBSERVATION_MISSING_OR_MISMATCH")
        observation = self._observation(row[0])
        receipt = self._capture_receipt(observation)
        if (receipt is None or receipt["message_id"] != event.message.message_id
                or receipt["chat_id"] != event.chat_id or receipt["event_id"] != event.event_id
                or receipt["authenticated_payload_hash"] != event.payload_hash
                or intake.get("observation_sha256",receipt["observation_sha256"]) != receipt["observation_sha256"]
                or intake.get("capture_receipt",receipt) != receipt):
            raise StorageHold("CAPTURE_BODY_MISSING_OR_MISMATCH")
        if intake.get("state") in ("APPLIED","PARTIAL","DUPLICATE") and observation["state"] not in ("APPLIED","PARTIAL"):
            raise StorageHold("CAPTURE_ROUTING_INCOMPLETE")
        return receipt

    @staticmethod
    def _message_from_capture(capture):
        if capture["normalized"] is None:
            raise StorageHold("ORIGINAL_CONTENT_NEEDS_RECAPTURE")
        data = {k: v for k, v in capture["normalized"].items() if not k.startswith("_")}
        data["resources"] = tuple(FeishuResourceRef(**r) for r in data["resources"])
        return FeishuRawMessage(**data)

    def _mirror_observation(self, observation, *, fault_hook=None):
        capture = self._capture_manifest(observation)
        origin = capture["origin"]
        specs = [("A", -1, None)]
        for ref in origin["resources"]:
            original = ref["type"]
            kind = ("C" if self.media_routes and (original == "video" or
                    original == "file" and origin["message_type"] in {"media", "video"}) else
                    "D" if self.media_routes and (original == "audio" or
                    original == "file" and origin["message_type"] in {"audio", "voice"}) else RESOURCE_ROUTES[original])
            specs.append((kind, ref["ordinal"], ref["file_key"]))
        for kind, ordinal, key in specs:
            cid = "ic06:" + _sha(_json([observation["observation_ref"], kind, ordinal, key]).encode())
            acquired = None
            if observation["operation_id"] and key is not None:
                acquired = next((c for c in self._components(observation["operation_id"])
                                 if c["ordinal"] == ordinal), None)
            acquisition = (dict(state="VERIFIED_LOCAL", content_sha256=acquired["raw_sha"],
                                byte_size=acquired["byte_size"], raw_ref=acquired["raw_path"])
                           if acquired and acquired["raw_sha"] else
                           dict(state="PENDING_DOWNLOAD", content_sha256=None, byte_size=None, raw_ref=None)
                           if key is not None else None)
            payload = _json(dict(component_ref=cid, kind=kind, ordinal=ordinal, file_key=key,
                observation_ref=observation["observation_ref"], observation_sha256=observation["observation_sha"],
                source_observation=json.loads(observation["observation_json"]),
                state=observation["state"], acquisition=acquisition, permission_effect="NONE"))
            self._fault(fault_hook, "before_observation_type_" + kind)
            with self._db(self.paths[kind], write=True) as db:
                db.execute("INSERT INTO inbound_components VALUES(?,?,?,?,?,?,?) "
                    "ON CONFLICT(component_ref) DO UPDATE SET payload_json=excluded.payload_json,payload_sha=excluded.payload_sha",
                    (cid, observation["observation_ref"], origin["message_id"], ordinal, key,
                     payload, _sha(payload.encode())))
            self._fault(fault_hook, "after_observation_type_" + kind)

    def _intake_result(self, observation):
        result = dict(schema="L1_INTAKE_RESULT_V1", observation_ref=observation["observation_ref"],
                    observation_sha256=observation["observation_sha"],
                    observation_sequence=observation["observation_sequence"],
                    state=observation["state"], operation_id=observation["operation_id"],
                    content_state=json.loads(observation["observation_json"])["content_state"])

        if result["content_state"] == "REPLAYABLE_BODY":
            result["capture_receipt"], result["application_ack"] = self._application_capture_ack(
                observation, with_receipt=True)
        else:
            # A metadata-only Observation has no body to promise. Do not mint
            # an ACK with ``acknowledged=True`` for it.
            result["application_ack"] = None
        return result

    @staticmethod
    def _ingest_retention(ctx):
        history = ({"history_reply_enabled": ctx.envelope.message.history_reply_enabled}
                   if getattr(ctx.envelope.message, "payload_hash_domain", None) == "FEISHU_HISTORY_ROW_SHA256" else {})
        return dict(basis="ORIGINAL_CURRENT_M03_INGEST", permission_effect="NONE", **history,
            object_ref=ctx.envelope.message.message_id, policy_ref=ctx.policy_ref,
            policy_version=ctx.policy_version, policy_sha256=ctx.policy_hash,
            authenticated_at_ms=ctx.authenticated_at, expires_at_ms=ctx.expires_at)

    def _set_observation_state(self, ref, state, *, error=None):
        with self._db(self.journal, write=True) as db:
            db.execute("UPDATE observations SET state=?,error=? WHERE observation_ref=?", (state, error, ref))
        result = self._observation(ref)
        self._mirror_observation(result)
        return result

    def _seal_workspace(self, ctx):
        from xcsoa_runtime.workspace.runtime_assembly import RuntimeScope
        self._context(ctx, operation=self._write_operation(ctx))
        host = self._seal_host
        binding = host._bindings.get(RuntimeScope.from_context(ctx)) if host else None
        if binding is None or binding.storage is not self or binding.runtime._schema_host is not host:
            raise StorageHold("SEAL_WORKSPACE_BINDING_REQUIRED")
        return binding.runtime

    @staticmethod
    def _group_tail(db, group_key):
        row = db.execute("SELECT observation_sequence,batch_ref,latest_legal_interaction_ms,portal_release,seal_batch_ref,"
                         "segment_number,segment_sequence,media_kind "
                         "FROM deferred_captures WHERE group_key=? ORDER BY rowid DESC LIMIT 1",
                         (group_key,)).fetchone()
        return dict(row) if row else None

    def _uses_sealed_capture(self, capture_ref, *, connection=None):
        if not self._layout.get("seal_schema"):
            return False
        cut = self._layout.get("legacy_observation_cut", 0)
        if cut:
            # All revisions/repairs share the original capture ref and protocol.
            with self._db(self.journal) if connection is None else nullcontext(connection) as db:
                prior = db.execute("SELECT 1 FROM observations WHERE observation_ref=? AND observation_sequence<=?",
                                   (capture_ref,cut)).fetchone()
            return prior is None
        return True

    def _admit_member(self, db, ref, position):
        row = db.execute("SELECT capture_ref,observation_sequence,observation_json FROM observations "
                         "WHERE observation_ref=?", (ref,)).fetchone()
        if not self._uses_sealed_capture(row["capture_ref"], connection=db):
            return
        saved = json.loads(row["observation_json"])
        if saved["content_state"] != "REPLAYABLE_BODY" or saved["resolution_state"] != "RESOLVED":
            return
        old = db.execute("SELECT observation_ref FROM deferred_captures WHERE capture_ref=?",
                         (row["capture_ref"],)).fetchone()
        if old:
            return
        tail = self._group_tail(db, position["group_key"])
        if (tail["observation_sequence"] if tail else None) != position["previous_seq"] or (
                tail and tail["batch_ref"] == position["batch_ref"] and (tail["seal_batch_ref"] or tail["portal_release"])):
            raise StorageHold("GROUPING_CUT_CHANGED")
        db.execute("INSERT INTO deferred_captures(capture_ref,observation_ref,observation_sequence,group_key,batch_ref,"
                   "admitted_at_ms,latest_legal_interaction_ms,portal_release,continuity_ref,segment_ref,segment_number,"
                   "segment_sequence,media_kind,media_break) VALUES(:capture_ref,:observation_ref,:observation_sequence,"
                   ":group_key,:batch_ref,:admitted_at_ms,:latest_legal_interaction_ms,:portal_release,:continuity_ref,"
                   ":segment_ref,:segment_number,:segment_sequence,:media_kind,:media_break)",
                   dict(position, capture_ref=row["capture_ref"], observation_ref=ref,
                        observation_sequence=row["observation_sequence"]))
        position["new_observation_ref"] = ref

    @staticmethod
    def _batch_members(db, batch_ref):
        return [dict(r) for r in db.execute(
            "SELECT d.capture_ref,d.observation_ref,d.observation_sequence,d.admitted_at_ms,d.latest_legal_interaction_ms,d.portal_release,"
            "d.continuity_ref,d.segment_ref,d.segment_number,d.segment_sequence,d.media_kind,d.media_break,"
            "o.event_id,o.message_id,o.auth_hash,o.observation_sha,o.ingress_sha,o.manifest_path,o.manifest_sha,"
            "json_extract(o.observation_json,'$.origin.content_sha256') AS body_sha256,"
            "json_extract(o.observation_json,'$.origin.source_ref') AS source_ref,"
            "COALESCE(CAST(json_extract(o.observation_json,'$.origin.message_create_time_ms') AS INTEGER),d.admitted_at_ms) AS message_create_time_ms "
            "FROM deferred_captures d JOIN observations o ON o.observation_ref=d.observation_ref "
            "WHERE d.batch_ref=? "
            "ORDER BY COALESCE(CAST(json_extract(o.observation_json,'$.origin.message_create_time_ms') AS INTEGER),d.admitted_at_ms) ASC, "
            "d.observation_sequence ASC, d.rowid ASC", (batch_ref,))]

    def _batch_snapshot(self, ctx, batch_ref):
        self._context(ctx, operation=self._write_operation(ctx))
        with self._db(self.journal) as db:
            row = db.execute("SELECT group_key FROM deferred_captures WHERE batch_ref=? LIMIT 1",
                             (batch_ref,)).fetchone()
            if not row:
                raise StorageHold("BATCH_NOT_ADMITTED")
            group = json.loads(row[0])
            if (group["namespace"] != list(self.session.namespace.key) or group["member"] != ctx.member_id
                    or group["chat"] != ctx.conversation_ref or group["scope"] != ctx.audience_ref):
                raise PermissionError("BATCH_SCOPE_MISMATCH")
            members = self._batch_members(db, batch_ref)
            seal = db.execute("SELECT * FROM sealed_capture_batches WHERE batch_ref=?", (batch_ref,)).fetchone()
        return group, members, dict(seal) if seal else None

    def _commit_seal(self, ctx, proposal):
        # Called under the original Workspace lock. Publish immutable refs before L1 SQL.
        batch = proposal["batch_ref"]
        workspace = self._seal_workspace(ctx)
        if _json(proposal) != _json(workspace.propose_ingress_seal(ctx, batch)):
            raise StorageHold("SEAL_PROPOSAL_STALE")
        # A previously committed seal survives projection failures. Rebind its verified
        # manifest without republishing it or depending on unrelated members' Raw files.
        with self._db(self.journal) as db:
            selected = db.execute("SELECT * FROM sealed_capture_batches WHERE batch_ref=?", (batch,)).fetchone()
        if selected:
            if selected["manifest_sha256"] != _sha(_json(proposal).encode()):
                raise StorageHold("SEAL_IDENTITY_CONFLICT")
            return dict(batch_ref=batch, seal_revision=1, cut_sequence=selected["cut_sequence"],
                        manifest_ref=selected["manifest_ref"], manifest_sha256=selected["manifest_sha256"],
                        member_count=len(proposal["exact_members"]))
        sealed_at = workspace._schema_host.clock_ms()
        members = proposal["exact_members"]
        for member in members:
            ob = self._observation(member["observation_ref"])
            self._authorize_retained_ingest(ctx, ob)
            if self._capture_receipt(ob) is None:
                raise StorageHold("SEAL_BODY_MISSING")
        data = _json(proposal).encode()
        path, digest = self._object(data)
        group_key = _json(proposal["group"])
        committed = False
        try:
            with self.session.authority.ingest_fence(ctx):
                self.session.authority._require_authorized(ctx, "INGEST")
                with self._db(self.journal, write=True, timeout=0) as db:
                    old = db.execute("SELECT manifest_sha256 FROM sealed_capture_batches WHERE batch_ref=?",
                                     (batch,)).fetchone()
                    if old and old[0] != digest:
                        raise StorageHold("SEAL_IDENTITY_CONFLICT")
                    if self._batch_members(db, batch) != members:
                        raise StorageHold("SEAL_MEMBERS_CHANGED")
                    if not old:
                        db.execute("INSERT INTO sealed_capture_batches VALUES(?,?,?,?,?,?,?,?)",
                                   (batch, group_key, proposal["cut_sequence"], proposal["proposal_sha256"],
                                    path, digest, proposal["seal_reason"], sealed_at))
                        changed = db.execute("UPDATE deferred_captures SET seal_batch_ref=? WHERE batch_ref=? "
                                             "AND group_key=? AND seal_batch_ref IS NULL",
                                             (batch,batch,group_key)).rowcount
                        if changed != len(members):
                            raise StorageHold("SEAL_MEMBERS_CHANGED")
                committed = True
        except Exception as exc:
            if committed:
                raise StorageHold("SEAL_COMMITTED_ACK_UNCONFIRMED") from exc
            raise
        return dict(batch_ref=batch, seal_revision=1, cut_sequence=proposal["cut_sequence"],
                    manifest_ref=path, manifest_sha256=digest, member_count=len(members))

    def _member_seal(self, ctx, observation):
        with self._db(self.journal) as db:
            row = db.execute("SELECT s.* FROM deferred_captures d LEFT JOIN sealed_capture_batches s "
                             "ON s.batch_ref=d.seal_batch_ref WHERE d.capture_ref=?",
                             (observation["capture_ref"],)).fetchone()
        if not row or not row["batch_ref"]:
            return None
        proposal = json.loads(self._raw(row["manifest_ref"], row["manifest_sha256"]))
        for member in proposal["exact_members"]:
            if (member["observation_ref"] == observation["observation_ref"]
                    and member["manifest_sha"] == observation["manifest_sha"]
                    and member["observation_sha"] == observation["observation_sha"]):
                return dict(batch_ref=row["batch_ref"], seal_revision=1, cut_sequence=row["cut_sequence"],
                            manifest_ref=row["manifest_ref"], manifest_sha256=row["manifest_sha256"],
                            **{key: member[key] for key in _SEAL_POSITION_FIELDS})
        raise StorageHold("SEAL_MEMBER_BINDING_MISMATCH")

    def publish_captured_group_text(self, ctx, observation_ref):
        """Materialize current registered plaintext after its Raw ACK, without sealing or dispatch."""
        self._context(ctx, operation='INGEST')
        message = ctx.envelope.message
        if ctx.chat_type != 'group' or message.raw_content_type not in ('text', 'post') or message.resources:
            raise StorageHold('REGISTERED_GROUP_PLAINTEXT_REQUIRED')
        observation = self._observation(observation_ref)
        if (observation['event_id'] != ctx.envelope.event_id
                or observation['auth_hash'] != ctx.envelope.payload_hash):
            raise StorageHold('ORIGINAL_AUTHENTICATED_REPLAY_REQUIRED')
        self._authorize_retained_ingest(ctx, observation)
        captured = self._capture_manifest(observation)
        normalized = self._message_from_capture(captured)
        if self._message(ctx, normalized, allow_unknown_revision=True) != captured["normalized"]:
            raise StorageHold("RECAPTURE_CONTENT_MISMATCH")
        result = self._ingest_record(ctx, normalized, captured["normalized"], observation=observation)
        if result["state"] == "APPLIED":
            self._set_observation_state(observation_ref, "APPLIED")

    def _store_current_delivery(self, ctx, payload, source_time):
        origin = to_l1_origin_from_envelope(ctx, fallback_authenticated_at=source_time)
        return self.session.store.ingest_authenticated(
            ctx, (self.session.namespace.binding_id, ctx.envelope.event_id), payload, origin=origin)

    def _retain_packet_resources(self, ctx, intake, supplied):
        """Keep bounded handles to original contexts. Bytes already live under the Raw owner."""
        msg = ctx.envelope.message
        items = {item.file_key: item for item in msg.resources}
        if set(supplied) - items.keys():
            raise StorageHold('EXACT_RESOURCE_BYTES_REQUIRED')
        acquired = {}
        for key, data in supplied.items():
            self.gate.authorize(ctx, message_id=msg.message_id, file_key=key, resource_type=items[key].type)
            acquired[key] = (*self._object(data), len(data))
        handles = self.__dict__.setdefault('_packet_resource_handles', {})
        handles[self._capture_ref(ctx.envelope)] = (ctx, acquired)
        if len(handles) > 64:
            del handles[next(iter(handles))]

    def route_sealed_batch(self, ctx, batch_ref, *, resource_bytes=None):
        group, members, seal = self._batch_snapshot(ctx, batch_ref)
        if not seal:
            raise StorageHold("WAITING_SEAL")
        results = []
        first_error = None
        for member in members:
            ref = member["observation_ref"]
            supplied = (resource_bytes or {}).get(member["capture_ref"])
            try:
                handles = getattr(self, '_packet_resource_handles', {})
                handle = handles.get(member['capture_ref'])
                owner = ctx
                if handle is not None and supplied is None:
                    owner, objects = handle
                    self._context(ctx)
                    self._authorize_retained_ingest(owner, self._observation(ref))
                    for item in owner.envelope.message.resources:
                        if item.file_key in objects:
                            self.gate.authorize(owner, message_id=member['message_id'],
                                                file_key=item.file_key, resource_type=item.type)
                    supplied = {key: self._raw(*obj) for key, obj in objects.items()}
                results.append(self.bind_pending(owner, ref, resource_bytes=supplied))
                if handle is not None:
                    handles.pop(member['capture_ref'], None)
                getattr(self, '_pending_packet_contexts', {}).pop(member['capture_ref'], None)
            except PermissionError as exc:
                if supplied or ctx.envelope.message.message_id == member["message_id"]:
                    if first_error is None:
                        first_error = exc
                    continue
                # A different member can require its own current message context. Preserve its
                # original pending fact; neither fabricate a context nor strand later members.
                self._context(ctx, operation=self._write_operation(ctx))
                observation = self._observation(ref)
                results.append(dict(observation_ref=ref, state=observation["state"], reason=str(exc),
                                    seal=self._member_seal(ctx, observation)))
            except Exception as exc:
                if first_error is None:
                    first_error = exc
        if first_error is not None:
            raise first_error
        return results

    def capture_for_deferred_routing(self, ctx, *, fault_hook=None):
        """Publish the original body and provenance, commit Observation, then read them back."""
        if self._layout.get("seal_schema"):
            return self._seal_workspace(ctx).capture_ingress_member(ctx, fault_hook=fault_hook)
        return self._capture_for_routing(ctx, fault_hook=fault_hook)

    def _capture_for_routing(self, ctx, *, fault_hook=None, admission=None):
        self.session._require_writable()
        self._require_automatic()
        self._context(ctx, operation=self._write_operation(ctx))
        registry = self._registry(ctx, operation="INGEST", resolved=False)
        message = self.normalize_authenticated(ctx, source_revision=None)
        self._message(ctx, message, allow_unknown_revision=True, download_keys=set())
        capture = self._capture(ctx.envelope, retention=self._ingest_retention(ctx))
        observation = self._persist_observation(capture, registry, fault_hook=fault_hook, admission=admission)
        saved = json.loads(observation["observation_json"])
        resolve_for_batch = (admission is not None and saved["resolution_state"] != "RESOLVED"
                             and registry["facts"]["resolution_state"] == "RESOLVED")
        if saved["content_state"] == "NEEDS_RECAPTURE" or resolve_for_batch:
            # A hash-only observation remains historical. Bind the first actual body to it.
            with self._db(self.journal) as db:
                child = db.execute("SELECT observation_json FROM observations WHERE capture_ref=? "
                                   "AND json_extract(observation_json,'$.content_state')='REPLAYABLE_BODY' "
                                   "ORDER BY observation_sequence LIMIT 1", (observation["capture_ref"],)).fetchone()
            original_registry = json.loads(child[0])["registry_observation"] if child and not resolve_for_batch else registry
            observation = self._persist_observation(capture, original_registry,
                                                    prior_ref=observation["observation_ref"], fault_hook=fault_hook, admission=admission)
        if registry["facts"]["resolution_state"] != "RESOLVED":
            self._mirror_observation(observation, fault_hook=fault_hook)
            pending = self._intake_result(observation)
            pending["state"] = "PENDING_RESOLUTION"
            return pending
        intake = self._intake_result(observation)
        timing = admission[2] if admission is not None else None
        if timing and timing["earliest"] < timing["latest"]:
            # Raw and the member row are committed. A still-current Host reading bounds
            # that earlier reservation from above, even for a stepped application clock.
            after = self._seal_host.clock_ms()
            if timing["earliest"] <= after < timing["latest"]:
                with self.session.authority.ingest_fence(ctx):
                    self.session.authority._require_authorized(ctx, "INGEST")
                    with self._db(self.journal, write=True, timeout=0) as db:
                        db.execute("UPDATE deferred_captures SET admitted_at_ms=?,latest_legal_interaction_ms=? "
                                   "WHERE observation_ref=? AND seal_batch_ref IS NULL AND admitted_at_ms=?",
                                   (after, max(after, timing["prior_anchor"]), timing["ref"], timing["latest"]))
        return intake

    def ingest_authenticated(self, ctx, *, resource_bytes=None, fault_hook=None, resource_bytes_provider=None):
        intake = self.capture_for_deferred_routing(ctx, fault_hook=fault_hook)
        if intake["state"] == "PENDING_RESOLUTION":
            if resource_bytes:
                raise StorageHold("UNBOUND_RESOURCE_BYTES_NOT_ACCEPTED")
            return intake
        if self._layout.get("seal_schema") and intake.get("state") in ("WAITING_SEAL", "ADMISSION_PENDING"):
            if resource_bytes:
                self._retain_packet_resources(ctx, intake, resource_bytes)
            elif getattr(ctx.envelope.message, "resources", ()):
                ctxs = self.__dict__.setdefault("_pending_packet_contexts", {})
                ctxs[self._capture_ref(ctx.envelope)] = ctx
                if len(ctxs) > 64:
                    del ctxs[next(iter(ctxs))]
        if intake.get("work_card_control") or (self._layout.get("seal_schema")
                and intake.get("state") in ("WAITING_SEAL", "ADMISSION_PENDING")):
            return intake
        if resource_bytes is None and resource_bytes_provider is not None:
            resource_bytes = resource_bytes_provider(ctx)
        result = self.bind_pending(ctx, intake["observation_ref"], resource_bytes=resource_bytes, fault_hook=fault_hook)
        if resource_bytes_provider is not None:
            result["pending_resource_keys"] = tuple(r.file_key for r in ctx.envelope.message.resources
                                                    if r.file_key not in (resource_bytes or {}))
        return result

    def retain_unbound(self, envelope, *, adapter, fault_hook=None):
        self.session._require_writable()
        self._require_automatic()
        from xcsoa_runtime.auth import AuthenticatedEventEnvelope, FeishuCaptureAuthority, utc_ms
        from xcsoa_runtime.workspace_prototype.feishu_runtime_adapter import FeishuCaptureAdapter
        from xcsoa_runtime.workspace_prototype.feishu_sdk_capture import FeishuSDKCaptureAdapter
        owner = self.session.authority
        if (not isinstance(owner, FeishuCaptureAuthority)
                or type(adapter) not in (FeishuCaptureAdapter, FeishuSDKCaptureAdapter)
                or adapter is not owner.capture_adapter
                or type(envelope) is not AuthenticatedEventEnvelope or not adapter.owns(envelope)
                or envelope.binding != owner.binding):
            raise PermissionError("ORIGINAL_CAPTURE_ISSUER_REQUIRED")
        now = utc_ms(adapter.clock)
        adapter.admission.validate(now)
        if (not envelope.authenticated_at <= now < envelope.valid_until
                or envelope.chat_id != adapter.admission.chat_id
                or envelope.sender_id not in adapter.admission.approved_senders
                or envelope.binding.status != "ACTIVE"):
            raise PermissionError("CAPTURE_RETENTION_NOT_ADMITTED")
        capture = self._capture(envelope, retention=dict(
            basis="ORIGINAL_CAPTURE_ADMISSION_METADATA_ONLY", confirmation_ref=adapter.admission.confirmation_ref,
            expires_at_ms=adapter.admission.expires_at_ms, permission_effect="NONE"), include_body=False)
        observation = self._persist_observation(capture, None, fault_hook=fault_hook)
        self._mirror_observation(observation, fault_hook=fault_hook)
        return self._intake_result(observation)

    def _authorize_group_archive_backfill(self, ctx, observation, saved, origin, current, group_archive_grant):
        if (not callable(group_archive_grant)
                or ctx.chat_type != "group"
                or origin["chat_type"] != "group"
                or origin["sender_id_type"] != current["facts"]["provider"]["external_id_type"]
                or (origin["provider"], origin["provider_binding_id"], origin["tenant_id"], origin["app_id"])
                    != self.session.namespace.key
                or origin["chat_id"] != ctx.conversation_ref):
            raise PermissionError("RETAINED_ORIGIN_CURRENT_PRINCIPAL_MISMATCH")
        adapter = getattr(self.session.authority, "capture_adapter", None)
        admission = getattr(adapter, "admission", None)
        approved_senders = getattr(admission, "approved_senders", ())
        if approved_senders and origin["sender_id"] not in approved_senders:
            raise PermissionError("RETAINED_ORIGIN_CURRENT_PRINCIPAL_MISMATCH")
        capture = self._capture_manifest(observation)
        normalized = capture.get("normalized") or {}
        candidate_row = dict(
            message_ref=origin["message_id"],
            member_id=origin["sender_id"],
            chat_id=origin["chat_id"],
            tenant_id=origin["tenant_id"],
            app_id=origin["app_id"],
            binding_id=origin["provider_binding_id"],
            origin=dict(
                thread_id=origin.get("thread_id"),
                root_id=origin.get("root_id"),
                parent_id=origin.get("parent_id"),
                event_id=observation["event_id"],
                raw_content_type=origin.get("message_type"),
                resources=normalized.get("_transport_resources", ()),
            ),
        )
        if not group_archive_grant(ctx, candidate_row):
            raise PermissionError("RETAINED_ORIGIN_CURRENT_PRINCIPAL_MISMATCH")
        return current

    def _authorize_retained_ingest(self, ctx, observation, *, group_archive_grant=None):
        self._context(ctx, operation=self._write_operation(ctx))
        current = self._registry(ctx, operation="INGEST")
        saved = json.loads(observation["observation_json"])
        origin = saved["origin"]
        if origin["sender_id"] != ctx.member_id and group_archive_grant is not None:
            return self._authorize_group_archive_backfill(
                ctx, observation, saved, origin, current, group_archive_grant
            )
        if (origin["sender_id"] != ctx.member_id
                or origin["sender_id_type"] != current["facts"]["provider"]["external_id_type"]
                or (origin["provider"], origin["provider_binding_id"], origin["tenant_id"], origin["app_id"])
                    != self.session.namespace.key or origin["chat_id"] != ctx.conversation_ref
                or origin["chat_type"] != ctx.chat_type):
            raise PermissionError("RETAINED_ORIGIN_CURRENT_PRINCIPAL_MISMATCH")
        previous = saved["registry_observation"]
        if (previous and previous["facts"]["member"]["internal_member_id"] is not None
                and previous["facts"]["member"]["internal_member_id"]
                    != current["facts"]["member"]["internal_member_id"]):
            raise PermissionError("RETAINED_STABLE_MEMBER_BINDING_CHANGED")
        self._capture_manifest(observation)
        return current

    def bind_pending(self, ctx, observation_ref, *, resource_bytes=None, fault_hook=None):
        self.session._require_writable()
        self._require_automatic()
        # Denied callers cannot probe journal/reference existence.
        self._context(ctx, operation=self._write_operation(ctx))
        self._registry(ctx, operation="INGEST")
        observation = self._observation(observation_ref)
        registry = self._authorize_retained_ingest(ctx, observation)
        if self._uses_sealed_capture(observation["capture_ref"]):
            seal = self._member_seal(ctx, observation)
            if seal is None:
                return dict(self._intake_result(observation), state="WAITING_SEAL")
        capture = self._capture_manifest(observation)
        old = json.loads(observation["observation_json"])
        if capture["normalized"] is None:
            if (ctx.envelope.event_id != observation["event_id"]
                    or ctx.envelope.payload_hash != observation["auth_hash"]):
                pending = self._intake_result(observation)
                pending["content_state"] = "NEEDS_RECAPTURE"
                return pending
            recaptured = self._capture(ctx.envelope, retention=self._ingest_retention(ctx))
            if recaptured["ingress_sha"] != capture["ingress_sha"]:
                raise StorageHold("RECAPTURE_CONTENT_MISMATCH")
            capture = recaptured
        if old["resolution_state"] != "RESOLVED":
            with self._db(self.journal) as db:
                child = db.execute("SELECT observation_ref FROM observations WHERE capture_ref=? "
                    "AND json_extract(observation_json,'$.resolution_state')='RESOLVED' "
                    "ORDER BY observation_sequence LIMIT 1", (observation["capture_ref"],)).fetchone()
            if child:
                observation = self._observation(child[0])
                self._authorize_retained_ingest(ctx, observation)
            else:
                observation = self._persist_observation(capture, registry, prior_ref=observation_ref,
                                                        fault_hook=fault_hook)
        message = self._message_from_capture(capture)
        supplied = {} if resource_bytes is None else dict(resource_bytes)
        if ctx.envelope.message.message_id == message.message_id:
            if self._message(ctx, message, allow_unknown_revision=True, download_keys=set(supplied)) != capture["normalized"]:
                raise StorageHold("RECAPTURE_CONTENT_MISMATCH")
        else:
            for ref in message.resources:
                if ref.file_key in supplied:
                    original = capture["normalized"]["_transport_resources"][ref.ordinal]["type"]
                    self.gate.authorize(ctx, message_id=message.message_id,
                                        file_key=ref.file_key, resource_type=original)
        result = self._ingest_record(ctx, message, capture["normalized"],
            resource_bytes=supplied, fault_hook=fault_hook, observation=observation)
        state = result["state"]
        if state == "HOLD":
            state = ("SUPERSEDED" if result["reason"] == "SOURCE_STALE" else
                     "PENDING_DOWNLOAD" if result["reason"] == "RESOURCE_ACQUISITION_PENDING" else "PENDING_COMMIT")
        updated = self._set_observation_state(observation["observation_ref"], state,
                                              error=result.get("reason"))
        result = self._intake_result(updated)
        if self._uses_sealed_capture(observation["capture_ref"]):
            result["seal"] = seal
        return result

    def _backfill_single_historical_resource(
        self, ctx, *, op, observation, message, resource_ordinal, raw_bytes,
        delegated=False, fault_hook=None, group_archive_grant=None,
    ):
        from xcsoa_runtime.evidence.l1.l1_source_receipt import AttachmentClaim

        if delegated:
            raise PermissionError("ORIGINAL_AUTHOR_PUBLICATION_INTENT_REQUIRED")
        if _platform_revision_conflict(
                json.loads(op["source_facts"] or "{}").get("platform_revision"),
                getattr(message, "source_revision", None)):
            raise StorageHold("HISTORICAL_BACKFILL_PLATFORM_REVISION_CHANGED")
        if type(resource_ordinal) is not int or resource_ordinal != 0:
            raise StorageHold("HISTORICAL_BACKFILL_ORDINAL_INVALID")
        resource = message.resources[0]
        component = next(
            (row for row in self._components(op["operation_id"])
             if row["ordinal"] == 0 and row["kind"] != "A"),
            None,
        )
        if component is None or component["file_key"] != resource.file_key:
            raise StorageHold("HISTORICAL_BACKFILL_COMPONENT_MISSING")
        digest = hashlib.sha256(raw_bytes).hexdigest()
        if component["raw_sha"] is not None and component["raw_sha"] != digest:
            raise StorageHold("HISTORICAL_BACKFILL_BYTES_CONFLICT")

        source_time = (
            message.update_time_ms if message.update_time_ms is not None else message.create_time_ms
        )
        raw_mgr = self.session.raw_mgr
        storage_ref_id = raw_mgr.storage_ref_id(
            self.session.chat_id,
            message.message_id,
            resource.file_key,
            digest,
            resource_type=resource.resource_type,
            namespace_hash=self.session.namespace_hash,
        )
        existing = raw_mgr.visibility_locator(storage_ref_id)
        if existing is not None and existing.get("state") == "REVOKED_VISIBILITY":
            raise PermissionError("RESOURCE_VISIBILITY_WITHDRAWN")
        target_path = raw_mgr.resolve_attachment_path(
            scope_id=self.session.chat_id,
            event_time_ms=source_time,
            message_id=message.message_id,
            file_key=resource.file_key,
            file_name=resource.file_name,
            namespace_hash=self.session.namespace_hash,
        )
        raw_obj_rel, _ = self._object(raw_bytes)
        staged = raw_mgr.stage_bytes(raw_bytes, expected_sha256=digest)
        pub = None
        try:
            if existing is None:
                pub = raw_mgr.publish_staged(
                    staged,
                    target_path,
                    storage_ref_id=storage_ref_id,
                    chat_id=self.session.chat_id,
                    message_id=message.message_id,
                    file_key=resource.file_key,
                    namespace_hash=self.session.namespace_hash,
                    resource_type=resource.resource_type,
                    now_ms=source_time,
                )
        finally:
            raw_mgr.discard_staged(staged)

        row = self.session.store.read_message(ctx, self.session.source_ref, message.message_id)
        if row is None:
            payload = to_l1_ingest_payload(
                message,
                source_ref=self.session.source_ref,
                artifact_ref=storage_ref_id,
            )
            payload["event_time_ms"] = source_time
            ingest_res = self._store_retained_delivery(
                ctx, observation, payload, artifact_ref=storage_ref_id
            )
            if ingest_res["normalization_status"] not in ("APPLIED", "UNCHANGED"):
                raise StorageHold(
                    "SOURCE_STALE" if ingest_res["normalization_status"] == "STALE"
                    else "SOURCE_INGEST_NOT_APPLIED"
                )
        claim = AttachmentClaim(
            storage_ref_id=storage_ref_id,
            file_key=resource.file_key,
            content_sha256=digest,
            byte_size=len(raw_bytes),
            path=target_path,
            resource_type=resource.resource_type,
            publication=None,
        )
        self.session.receipt_auth.issue(
            ctx, self.session.source_ref, message.message_id, attachment=claim, ttl_ms=3600_000
        )
        if not raw_mgr.mark_evidence_committed(
            storage_ref_id,
            namespace_hash=self.session.namespace_hash,
            chat_id=self.session.chat_id,
            message_id=message.message_id,
            file_key=resource.file_key,
            content_sha256=digest,
            byte_size=len(raw_bytes),
            resource_type=resource.resource_type,
        ):
            raise StorageHold("EVIDENCE_COMMIT_STATE_REJECTED")
        if pub is not None:
            try:
                raw_mgr.promote_to_evidence(pub)
            except Exception:
                pass
        with self._db(self.journal, write=True) as db:
            db.execute(
                "UPDATE components SET raw_path=?,raw_sha=?,byte_size=?,error=NULL WHERE component_id=?",
                (raw_obj_rel, digest, len(raw_bytes), component["component_id"]),
            )
        applied = self._apply(
            ctx, op["operation_id"], fault_hook, group_archive_grant=group_archive_grant
        )
        obs_state = applied["state"]
        if obs_state == "HOLD":
            obs_state = (
                "SUPERSEDED" if applied.get("reason") == "SOURCE_STALE"
                else "PENDING_DOWNLOAD" if applied.get("reason") == "RESOURCE_ACQUISITION_PENDING"
                else "PENDING_COMMIT"
            )
        updated_obs = self._set_observation_state(
            observation["observation_ref"], obs_state, error=applied.get("reason")
        )
        result = self._intake_result(updated_obs)
        result.update(
            state=applied["state"],
            message_id=message.message_id,
            resource_ordinal=0,
            content_sha256=digest,
            byte_size=len(raw_bytes),
            operation_state=applied["state"],
            coverage=applied.get("coverage"),
            storage_ref_id=storage_ref_id,
        )
        return result

    def backfill_historical_resource(self, ctx, *, message_id, resource_ordinal,
                                     raw_bytes, fault_hook=None, decision=None,
                                     source_ctx=None, group_archive_grant=None):
        """Complete one occurrence of an existing PENDING/PARTIAL operation, no envelope."""
        from xcsoa_runtime.evidence.l1 import source_message_resources as registration

        requester = ctx
        delegated = decision is not None or source_ctx is not None
        if delegated:
            if decision is None or source_ctx is None:
                raise PermissionError('HISTORICAL_DELEGATION_INCOMPLETE')
            self._context(requester)
            ctx = source_ctx
        self.session._require_historical_publication()
        self.session._require_writable()
        self._require_automatic()
        self._context(ctx, operation=self._write_operation(ctx))
        self._registry(ctx, operation=self._write_operation(ctx))
        if type(raw_bytes) is not bytes or not raw_bytes or len(raw_bytes) > 100 * 1024 * 1024:
            raise StorageHold("EXACT_BOUNDED_RESOURCE_BYTES_REQUIRED")
        with self._db(self.journal) as db:
            found = db.execute("SELECT * FROM operations WHERE message_id=? "
                               "ORDER BY revision DESC LIMIT 1",
                               (message_id,)).fetchone()
        if found is None:
            raise StorageHold("HISTORICAL_BACKFILL_OPERATION_MISSING")
        op = dict(found)
        if op["state"] not in ("PENDING", "PARTIAL"):
            raise StorageHold("HISTORICAL_BACKFILL_OPERATION_SETTLED")
        observation = self._operation_observation(op["operation_id"])
        if observation is None:
            raise StorageHold("HISTORICAL_BACKFILL_OBSERVATION_MISSING")
        saved = json.loads(observation["observation_json"])
        if saved["content_state"] != "REPLAYABLE_BODY":
            raise StorageHold("HISTORICAL_BACKFILL_REQUIRES_PERSISTED_BODY")
        self._authorize_retained_ingest(ctx, observation, group_archive_grant=group_archive_grant)
        capture = self._capture_manifest(observation)
        message = self._message_from_capture(capture)
        if message.message_id != message_id:
            raise StorageHold("HISTORICAL_BACKFILL_MESSAGE_MISMATCH")
        if len(message.resources) == 1 and message.msg_type != "post":
            return self._backfill_single_historical_resource(
                ctx,
                op=op,
                observation=observation,
                message=message,
                resource_ordinal=resource_ordinal,
                raw_bytes=raw_bytes,
                delegated=delegated,
                fault_hook=fault_hook,
                group_archive_grant=group_archive_grant,
            )

        registered = registration.read(self.session.store, ctx, self.session.source_ref,
                                       message_id, issuer=self.session.receipt_auth)
        if (registered["metadata"]["original_event_id"] != op["event_id"]
                or registered["metadata"]["authenticated_payload_hash"] != op["auth_hash"]):
            raise StorageHold("HISTORICAL_BACKFILL_SOURCE_EVENT_CHANGED")
        if _platform_revision_conflict(
                json.loads(op["source_facts"] or "{}").get("platform_revision"),
                getattr(message, "source_revision", None)):
            raise StorageHold("HISTORICAL_BACKFILL_PLATFORM_REVISION_CHANGED")
        if (type(resource_ordinal) is not int
                or not 0 <= resource_ordinal < len(registered["resources"])):
            raise StorageHold("HISTORICAL_BACKFILL_ORDINAL_INVALID")
        entry = registered["resources"][resource_ordinal]
        if entry["ordinal"] != resource_ordinal:
            raise StorageHold("HISTORICAL_BACKFILL_ORDINAL_INVALID")

        binding = entry["binding"]
        if delegated and (not binding or binding.get("state") != "INTENT"):
            raise PermissionError('ORIGINAL_AUTHOR_PUBLICATION_INTENT_REQUIRED')
        if binding is not None and binding.get("state") == "VERIFIED":
            current = self._intake_result(observation)
            current.update(state="VERIFIED", idempotent=True, message_id=message_id,
                           resource_ordinal=resource_ordinal,
                           content_sha256=binding["content_sha256"],
                           byte_size=binding["byte_size"])
            return current
        digest = hashlib.sha256(raw_bytes).hexdigest()
        if binding is not None and (binding.get("content_sha256") != digest
                                    or binding.get("byte_size") != len(raw_bytes)):
            raise StorageHold("REGISTERED_RESOURCE_BYTES_CONFLICT")

        component = next((row for row in self._components(op["operation_id"])
                          if row["ordinal"] == resource_ordinal), None)
        if component is None:
            raise StorageHold("HISTORICAL_BACKFILL_COMPONENT_MISSING")
        if component["raw_sha"] is not None and component["raw_sha"] != digest:
            raise StorageHold("HISTORICAL_BACKFILL_BYTES_CONFLICT")

        if delegated:
            released = self.session.finish_delegated_occurrence(requester, decision=decision, source_ctx=ctx,
                message_id=message_id, resource_ordinal=resource_ordinal, raw_bytes=raw_bytes,
                expected_set_sha256=registered['resource_set_sha256'])
            landed = dict(released, raw_relpath=binding['raw_relpath'], resource_set_sha256=registered['resource_set_sha256'])
        else:
            landed = self.session.publish_historical_occurrence(ctx, registered=registered, entry=entry,
                                                               raw_bytes=raw_bytes, fault_hook=fault_hook)
        with self._db(self.journal, write=True) as db:
            db.execute("UPDATE components SET raw_path=?,raw_sha=?,byte_size=?,error=NULL "
                       "WHERE component_id=?",
                       (landed["raw_relpath"], digest, len(raw_bytes),
                        component["component_id"]))
        applied = self._apply(
            ctx, op["operation_id"], fault_hook, group_archive_grant=group_archive_grant
        )
        if applied["state"] == "APPLIED" and observation["state"] != "APPLIED":
            self._set_observation_state(observation["observation_ref"], "APPLIED", error=None)
        result = self._intake_result(self._observation(observation["observation_ref"]))
        result.update(state=applied["state"], message_id=message_id,
                      resource_ordinal=resource_ordinal,
                      content_sha256=landed["content_sha256"],
                      byte_size=landed["byte_size"],
                      operation_state=applied["state"],
                      coverage=applied.get("coverage"),
                      resource_set_sha256=landed["resource_set_sha256"])
        if delegated:
            result.update(requester_id=requester.member_id, author_id=ctx.member_id)
        return result

    def inspect_pending_backfill_target(self, ctx, message_id):
        """Inspect one PENDING/PARTIAL operation in this chat for on-demand backfill."""
        self._context(ctx)
        self._registry(ctx)
        if type(message_id) is not str or not message_id or len(message_id) > 256:
            return None
        with self._db(self.journal) as db:
            found = db.execute(
                "SELECT * FROM operations WHERE message_id=? ORDER BY revision DESC LIMIT 1",
                (message_id,),
            ).fetchone()
        if found is None or found["state"] not in ("PENDING", "PARTIAL"):
            return None
        op = dict(found)
        observation = self._operation_observation(op["operation_id"])
        if observation is None:
            return None
        saved = json.loads(observation["observation_json"])
        if saved.get("content_state") != "REPLAYABLE_BODY":
            return None
        origin = saved.get("origin") or {}
        if origin.get("chat_id") != ctx.conversation_ref:
            return None
        capture = self._capture_manifest(observation)
        message = self._message_from_capture(capture)
        transport_res = (capture.get("normalized") or {}).get("_transport_resources") or ()
        components = {c["ordinal"]: c for c in self._components(op["operation_id"]) if c["kind"] != "A"}
        candidate_row = dict(
            message_ref=message_id,
            member_id=origin["sender_id"],
            chat_id=origin["chat_id"],
            tenant_id=origin["tenant_id"],
            app_id=origin["app_id"],
            binding_id=origin["provider_binding_id"],
            origin=dict(
                thread_id=message.thread_id,
                root_id=message.root_id,
                parent_id=message.parent_id,
                event_id=op["event_id"],
                raw_content_type=message.msg_type,
                resources=transport_res,
            ),
        )
        items = []
        for res in message.resources:
            comp = components.get(res.ordinal)
            orig_type = (
                transport_res[res.ordinal]["type"]
                if res.ordinal < len(transport_res)
                else res.resource_type
            )
            items.append(dict(
                ordinal=res.ordinal,
                file_key=res.file_key,
                file_name=res.file_name,
                type=orig_type,
                has_bytes=bool(comp and comp.get("raw_sha")),
            ))
        return dict(
            operation_id=op["operation_id"],
            state=op["state"],
            candidate_row=candidate_row,
            resources=items,
        )

    def pending_attachment_candidates(self, ctx, *, root_id=None, thread_id=None, limit=16, allow=None):
        """Return metadata-only PENDING_DOWNLOAD/PARTIAL attachment candidates in this chat."""
        self._context(ctx)
        self._registry(ctx)
        if type(limit) is not int or not 1 <= limit <= 64:
            return ()
        with self._db(self.journal) as db:
            rows = [dict(r) for r in db.execute(
                "SELECT ob.* FROM observations ob JOIN "
                "(SELECT message_id, max(observation_sequence) seq FROM observations "
                " WHERE state!='SUPERSEDED' GROUP BY message_id) newest "
                "ON ob.observation_sequence=newest.seq "
                "WHERE ob.state IN ('PENDING_DOWNLOAD','PARTIAL','PENDING_COMMIT','RESOURCE_ACQUISITION_PENDING') "
                "AND json_extract(ob.observation_json,'$.content_state')='REPLAYABLE_BODY' "
                "AND json_extract(ob.observation_json,'$.origin.chat_id')=? "
                "AND json_type(ob.observation_json,'$.origin.resources')='array' "
                "AND json_array_length(ob.observation_json,'$.origin.resources')>0 "
                "ORDER BY ob.observation_sequence DESC LIMIT ?",
                (ctx.conversation_ref, max(limit * 16, 256)),
            )]
        out = []
        for row in rows:
            saved = json.loads(row["observation_json"])
            origin = saved.get("origin") or {}
            if origin.get("chat_id") != ctx.conversation_ref:
                continue
            r_thread = origin.get("thread_id")
            r_root = origin.get("root_id")
            mid = row["message_id"]
            if root_id is not None and r_root != root_id and mid != root_id:
                continue
            if thread_id is not None and r_thread != thread_id and r_root != thread_id and mid != thread_id:
                continue
            resources = origin.get("resources") or ()
            if not resources:
                continue
            record = dict(
                message_ref=mid,
                member_id=origin.get("sender_id"),
                origin=dict(origin, event_id=row["event_id"]),
                chat_id=ctx.conversation_ref,
                binding_id=origin.get("provider_binding_id"),
                app_id=origin.get("app_id"),
                tenant_id=origin.get("tenant_id"),
            )
            if callable(allow) and not allow(ctx, record):
                continue
            for res in resources:
                if not isinstance(res, dict):
                    continue
                ordinal = res.get("ordinal", 0)
                fname = res.get("file_name") or ""
                fk = res.get("file_key") or ""
                out.append(dict(
                    candidate_kind="ATTACHMENT_OCCURRENCE",
                    occurrence_ref=f"attachment:{mid}:{ordinal}",
                    resource_ordinal=ordinal,
                    filename=fname,
                    file_ext=Path(fname).suffix.lower().lstrip(".") if fname else "",
                    file_key=fk,
                    has_file_key=bool(fk),
                    resource_type=res.get("type") or "file",
                    message_ref=mid,
                    version=1,
                    chat_id=ctx.conversation_ref,
                    thread_id=r_thread,
                    root_id=r_root,
                    author=origin.get("sender_id"),
                    event_time_ms=origin.get("message_create_time_ms"),
                    acquisition_state=row["state"],
                ))
                if len(out) >= limit:
                    return tuple(out)
        return tuple(out)

    def _change_schema(self, event, opid):
        observation = self._operation_observation(opid)
        if observation is None:
            event["event_schema"] = "L1_CHANGE_V1_LEGACY"
        else:
            event.update(event_schema="L1_CHANGE_V2_REGISTRY",
                         observation_ref=observation["observation_ref"],
                         observation_sha256=observation["observation_sha"])
            facts = self._operation(opid)["source_facts"]
            if self.resource_set_proofs and facts and "resource_set_sha256" in json.loads(facts):
                event.update(event_schema="L1_CHANGE_V3_RESOURCES",
                    resource_set_sha256=json.loads(facts)["resource_set_sha256"],
                    resource_availability_sha256=self._resource_availability(opid),
                    resource_proof_version="L1_SOURCE_RESOURCE_RECEIPT_V1")
                event["event_key"] = _sha(_json([event["event_key"], event["resource_availability_sha256"]]).encode())
        return event

    def _resource_availability(self, opid):
        return _sha(_json([(c["ordinal"], c["file_key"], c["raw_sha"], c["state"])
                          for c in self._components(opid) if c["kind"] != "A"]).encode())

    def read_message_author(self, ctx, message_id):
        """Project attribution from the original authorized L1 capture, including legacy rows."""
        self._context(ctx)
        row = self.session.store.read_message(ctx, self.session.source_ref, message_id)
        if row is None or row.get("archival_status") != "STORED":
            raise StorageHold("CURRENT_AUTHOR_SOURCE_UNAVAILABLE")
        principal = row["member_id"]
        if ctx.chat_type == "p2p" and principal != ctx.principal_id:
            raise PermissionError("OBSERVATION_NOT_AUTHORIZED_FOR_DISCLOSURE")
        # Name changes (or later message edits) cannot relabel an earlier event.
        # Use the first original signed capture, without reading attachment bytes.
        with self._db(self.journal) as db:
            record = db.execute("SELECT observation_ref FROM observations WHERE message_id=? "
                                "ORDER BY observation_sequence LIMIT 1", (message_id,)).fetchone()
            saved = json.loads(self._observation(record[0], connection=db)["observation_json"]) if record else {}
        origin = saved.get("origin", {})
        member = (saved.get("registry_observation") or {}).get("facts", {}).get("member", {})
        if saved and (origin["sender_id"] != principal or origin["chat_id"] != ctx.conversation_ref):
            raise PermissionError("ORIGINAL_AUTHOR_SCOPE_MISMATCH")
        if principal == ctx.member_id and member.get("internal_member_id") is not None:
            if member["internal_member_id"] != self._registry(ctx)["facts"]["member"]["internal_member_id"]:
                raise PermissionError("RETAINED_STABLE_MEMBER_BINDING_CHANGED")
        return self._release_result(ctx, dict(message_ref=message_id, open_id=principal,
            created_at_ms=origin.get("message_create_time_ms"),
            display_name=member.get("display_name"), canonical_name=member.get("canonical_name")))

    def read_observation(self, ctx, observation_ref, *, expected_sha256=None):
        self._context(ctx)
        current = self._registry(ctx)
        observation = self._observation(observation_ref)
        if expected_sha256 is not None and expected_sha256 != observation["observation_sha"]:
            raise StorageHold("EXPECTED_OBSERVATION_DIGEST_MISMATCH")
        if observation["state"] not in ("APPLIED", "PARTIAL") or not observation["operation_id"]:
            saved = json.loads(observation["observation_json"])
            origin = saved["origin"]
            if (saved["resolution_state"] != "RESOLVED"
                    or observation["state"] not in ("PENDING_COMMIT", "PENDING_DOWNLOAD")
                    or (ctx.chat_type == "p2p" and origin["sender_id"] != ctx.principal_id)
                    or (origin["sender_id"] == ctx.member_id
                        and saved["registry_observation"]["facts"]["member"]["internal_member_id"]
                            != current["facts"]["member"]["internal_member_id"])):
                raise StorageHold("OBSERVATION_NOT_COMMITTED_FOR_DISCLOSURE")
            self._capture_manifest(observation)
            prepared = dict(message_id=observation["message_id"],
                source_observation=saved, current_registry_observation=current,
                source_receipt=None, coverage="REFERENCE_ONLY", state=observation["state"],
                observation_ref=observation_ref, observation_sha256=observation["observation_sha"],
                qualification="PENDING_CAPTURE_METADATA_ONLY / NO_SOURCE_RECEIPT")
            return self._release_result(ctx, prepared, annotate=True)
        result = self.read(ctx, observation["message_id"], observation["observation_sequence"])
        prepared = {k: result[k] for k in ("message_id", "source_observation",
                    "current_registry_observation", "source_receipt", "coverage")}
        prepared.update(observation_ref=observation_ref, observation_sha256=observation["observation_sha"])
        return self._release_result(ctx, prepared, annotate=True)

    def _thread_operations(self, ctx, *, scope_ref, thread_ref):
        self._context(ctx)
        self._registry(ctx)
        if scope_ref != self.session.chat_id or type(thread_ref) is not str or not thread_ref:
            raise PermissionError("THREAD_SCOPE_OR_GROUP_MISMATCH")
        self._pending_thread_guard(thread_ref)
        from .l1_chat_shards import current_source_read_meter
        publication = getattr(current_source_read_meter(), "published_retrieval", None)
        if publication is not None:
            store = self.session.store
            version = store.metadata(ctx,self.session.source_ref)["version"]
            publication.require_cut(store,self.session.source_ref,version)
            refs = publication.thread_messages(thread_ref)
            with self._db(self.journal) as db:
                rows = []
                for ref in refs:
                    op = db.execute("SELECT * FROM operations WHERE message_id=? AND state!='SUPERSEDED' "
                                    "ORDER BY revision DESC LIMIT 1", (ref,)).fetchone()
                    if op is None or op["state"] != "APPLIED":
                        raise StorageHold("CURRENT_THREAD_MEMBERS_CHANGED")
                    rows.append(dict(op))
            if any(self._thread_group(self._manifest(op))[0] != thread_ref for op in rows):
                raise StorageHold("CURRENT_THREAD_MEMBERS_CHANGED")
            return rows
        with self._db(self.journal) as db:
            rows = [dict(r) for r in db.execute("SELECT o.* FROM operations o JOIN "
                "(SELECT message_id,max(revision) revision FROM operations WHERE state!='SUPERSEDED' GROUP BY message_id) c "
                "USING(message_id,revision) ORDER BY o.message_id")]
        return [op for op in rows if self._thread_group(self._manifest(op))[0] == thread_ref]

    def load_thread_observations(self, ctx, *, scope_ref, thread_ref):
        prepared = []
        for op in self._thread_operations(ctx, scope_ref=scope_ref, thread_ref=thread_ref):
            observation = self._operation_observation(op["operation_id"])
            prepared.append(self.read_observation(ctx, observation["observation_ref"]))
        self._context(ctx)
        return self._release_result(ctx, tuple(prepared))

    def load_thread_resource_records(self, ctx, *, scope_ref, thread_ref, _owner_lock=None):
        """Explicit resource-version reader; no legacy EvidenceMessage fallback."""
        if not self.resource_set_proofs:
            raise StorageHold("RESOURCE_RECEIPT_CONSUMER_EXPLICIT_OPTIN_REQUIRED")
        records = []
        guard = _owner_lock if _owner_lock is not None else nullcontext()
        with guard:
            operations = self._thread_operations(ctx, scope_ref=scope_ref, thread_ref=thread_ref)
        for op in operations:
            # read() checks this operation's observation, registry, original
            # source and all components. Keep its full result for the caller.
            with guard:
                result = self.read(ctx, op["message_id"], op["revision"])
                observation = self._observation(result["observation_ref"])
                if (result["coverage"] != "COMPLETE" or observation["state"] != "APPLIED"
                        or observation["operation_id"] != op["operation_id"]):
                    raise StorageHold("THREAD_RESOURCE_COVERAGE_PARTIAL")
                result["authenticated_message"] = self._manifest(op).to_dict()
                records.append(result)
        used_plain_check = False
        for record in records:
            with guard:
                parts = record["components"]
                if (record["authenticated_message"]["msg_type"] == "text"
                        and not record["authenticated_message"]["resources"]
                        and len(parts) == 1 and parts[0]["kind"] == "A"):
                    self._require_current_plain_record(ctx, record)
                    used_plain_check = True
                else:
                    latest = self.read(ctx, record["message_id"])
                    if latest["observation_ref"] != record["observation_ref"]:
                        raise StorageHold("NEWER_CAPTURE_NOT_SOURCE_COMMITTED")
        with guard:
            if used_plain_check:
                # A capture can add a different sibling while the members are read.
                latest_ops = self._thread_operations(ctx, scope_ref=scope_ref, thread_ref=thread_ref)
                if [op["operation_id"] for op in latest_ops] != [op["operation_id"] for op in operations]:
                    raise StorageHold("CURRENT_THREAD_MEMBERS_CHANGED")
            self._context(ctx)
            return self._release_result(ctx, tuple(records))

    def _require_current_plain_record(self, ctx, record):
        """Recheck the plain member's original owners without reconstructing its outward result."""
        op, observation, message, _, _ = self._current_plain_source(
            ctx, record["message_id"], record["source_observation"])
        if (op["revision"] != record["revision"] or observation["observation_ref"] != record["observation_ref"]
                or observation["observation_sha"] != record["observation_sha256"]
                or message.to_dict() != record["authenticated_message"]):
            raise StorageHold("NEWER_CAPTURE_NOT_SOURCE_COMMITTED")

    def _current_plain_source(self, ctx, message_id, saved):
        self._context(ctx)
        registry = self._registry(ctx)
        op, observation, message, parts = self._verify_observed_manifests(
            ctx, message_id, saved, check_text_component=True)
        origin = saved["origin"]
        if (saved["resolution_state"] != "RESOLVED"
                or (ctx.chat_type == "p2p" and origin["sender_id"] != ctx.principal_id)):
            raise PermissionError("OBSERVATION_NOT_AUTHORIZED_FOR_DISCLOSURE")
        if (origin["sender_id"] == ctx.member_id
                and saved["registry_observation"]["facts"]["member"]["internal_member_id"]
                    != registry["facts"]["member"]["internal_member_id"]):
            raise PermissionError("RETAINED_STABLE_MEMBER_BINDING_CHANGED")
        facts, anchor = self._source(ctx, op, message, parts, allow_ingest=False)
        if facts != json.loads(op["source_facts"]):
            raise StorageHold("SOURCE_FACTS_NOT_COMMITTED")
        return self._release_result(ctx, (op, observation, message, anchor, registry))

    def _pending_thread_guard(self, thread_ref):
        from .l1_chat_shards import current_source_read_meter
        publication = getattr(current_source_read_meter(), "published_retrieval", None)
        if publication is not None:
            publication.thread_messages(thread_ref)
        if not self.automatic_intake:
            return
        with self._db(self.journal) as db:
            if publication is not None:
                # A pending capture has no committed L1 group/anchor. Hold on
                # its existence without opening any pending origin JSON.
                pending = db.execute("SELECT 1 FROM observations ob "
                    "WHERE ob.state IN ('PENDING_RESOLUTION','PENDING_DOWNLOAD','PENDING_COMMIT') "
                    "AND NOT EXISTS(SELECT 1 FROM observations newer WHERE newer.message_id=ob.message_id "
                    "AND newer.state!='SUPERSEDED' AND newer.observation_sequence>ob.observation_sequence) "
                    "LIMIT 1").fetchone()
                if pending:
                    raise StorageHold("THREAD_HAS_PENDING_CAPTURE")
                return
            # Select current non-superseded state before testing readability.
            # No Python list of all historical observation JSON is decoded.
            pending = db.execute("SELECT 1 FROM observations ob WHERE ob.state!='SUPERSEDED' "
                "AND NOT EXISTS(SELECT 1 FROM observations newer WHERE newer.message_id=ob.message_id "
                "AND newer.state!='SUPERSEDED' AND newer.observation_sequence>ob.observation_sequence) "
                "AND ob.state IN ('PENDING_RESOLUTION','PENDING_DOWNLOAD','PENDING_COMMIT') "
                "AND COALESCE(NULLIF(json_extract(ob.observation_json,'$.origin.thread_id'),''),"
                "NULLIF(json_extract(ob.observation_json,'$.origin.root_id'),''),ob.message_id)=? LIMIT 1",
                (thread_ref,)).fetchone()
        if pending:
            raise StorageHold("THREAD_HAS_PENDING_CAPTURE")

    def _thread_page_operations(self, ctx, *, scope_ref, thread_ref, window):
        self._context(ctx)
        if scope_ref != self.session.chat_id or type(thread_ref) is not str or not thread_ref:
            raise PermissionError('THREAD_SCOPE_OR_GROUP_MISMATCH')
        if self.automatic_intake:
            self._registry(ctx)
            self._pending_thread_guard(thread_ref)
        page = self.session.store.thread_read_metadata_page(ctx,self.session.source_ref,
            thread_ref,window=window)
        operations = []
        with self._db(self.journal) as db:
            for meta in page.pop('rows'):
                op=db.execute("SELECT * FROM operations WHERE message_id=? AND state!='SUPERSEDED' "
                    'ORDER BY revision DESC LIMIT 1',(meta['message_ref'],)).fetchone()
                if op is None or op['state']!='APPLIED' or not op['source_facts']:
                    raise StorageHold('LATEST_SOURCE_PAGE_OPERATION_NOT_APPLIED')
                if self.automatic_intake:
                    current=db.execute("SELECT operation_id,state FROM observations WHERE message_id=? "
                        "AND state!='SUPERSEDED' ORDER BY observation_sequence DESC LIMIT 1",
                        (meta['message_ref'],)).fetchone()
                    if current is None or current['operation_id']!=op['operation_id'] or current['state']!='APPLIED':
                        raise StorageHold('NEWER_CAPTURE_NOT_SOURCE_COMMITTED')
                operations.append(dict(op))
        return operations,page

    def _finish_thread_page(self, ctx, page):
        from .l1_chat_shards import SourceReadWindowError,current_source_read_meter
        if self.automatic_intake:
            self._pending_thread_guard(page['thread_id'])
        if self.session.store.metadata(ctx,self.session.source_ref)['version']!=page['source_version']:
            reads=current_source_read_meter()
            raise SourceReadWindowError('SOURCE_CHANGED',reads.snapshot() if reads else None)
        self._context(ctx)

    def load_thread_page(self, ctx, *, scope_ref, thread_ref, window):
        from .l1_chat_shards import source_read_window
        with source_read_window(window) as reads:
            operations,page=self._thread_page_operations(ctx,scope_ref=scope_ref,
                thread_ref=thread_ref,window=window)
            evidence=tuple(self._evidence(ctx,op) for op in operations)
            self._finish_thread_page(ctx,page)
            result=self._release_result(ctx,dict(page,messages=evidence,
                status='FOUND' if evidence else 'NO_MATCH'))
            result['actual_cost']=reads.snapshot()
            return result

    def load_thread_resource_page(self, ctx, *, scope_ref, thread_ref, window):
        from .l1_chat_shards import source_read_window
        if not self.resource_set_proofs:
            raise StorageHold('RESOURCE_RECEIPT_CONSUMER_EXPLICIT_OPTIN_REQUIRED')
        with source_read_window(window) as reads:
            operations,page=self._thread_page_operations(ctx,scope_ref=scope_ref,
                thread_ref=thread_ref,window=window)
            records=[]
            for op in operations:
                result=self.read(ctx,op['message_id'],op['revision'])
                if result['coverage']!='COMPLETE':
                    raise StorageHold('THREAD_RESOURCE_COVERAGE_PARTIAL')
                result['authenticated_message']=self._manifest(op).to_dict()
                records.append(result)
            self._finish_thread_page(ctx,page)
            self._release_result(ctx,tuple(records))
            return dict(page,records=tuple(records),status='FOUND' if records else 'NO_MATCH',
                        actual_cost=reads.snapshot())

    def find_observations(self, ctx, *, message_id=None, file_key=None,
                          internal_member_id=None, department_id=None, limit=100):
        self._context(ctx)
        self._registry(ctx)
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("OBSERVATION_QUERY_LIMIT_INVALID")
        if any(x is not None and (type(x) is not str or not x or len(x) > 256)
               for x in (message_id, file_key, internal_member_id, department_id)):
            raise ValueError("OBSERVATION_FILTER_INVALID")
        # Latest physical source observation for each message only. Predicates
        # describe historic evidence and never broaden the current chat scope.
        with self._db(self.journal) as db:
            rows = [dict(r) for r in db.execute("SELECT ob.* FROM observations ob JOIN "
                "(SELECT message_id,max(observation_sequence) seq FROM observations WHERE state!='SUPERSEDED' "
                "GROUP BY message_id) newest ON ob.observation_sequence=newest.seq "
                "WHERE ob.state IN ('APPLIED','PARTIAL','PENDING_DOWNLOAD','PENDING_COMMIT') "
                "AND (? IS NULL OR ob.message_id=?) "
                "AND (? IS NULL OR json_extract(ob.observation_json,'$.registry_observation.facts.member.internal_member_id')=?) "
                "AND (? IS NULL OR EXISTS(SELECT 1 FROM json_each(ob.observation_json,"
                "'$.registry_observation.facts.department_ids') WHERE value=?)) "
                "AND (? IS NULL OR EXISTS(SELECT 1 FROM json_each(ob.observation_json,'$.origin.resources') "
                "WHERE json_extract(value,'$.file_key')=?)) "
                "ORDER BY ob.observation_sequence LIMIT ?", (message_id, message_id,
                    internal_member_id, internal_member_id, department_id, department_id,
                    file_key, file_key, limit))]
        prepared = []
        for row in rows:
            saved = json.loads(row["observation_json"])
            facts = saved["registry_observation"]["facts"]
            if ((message_id is not None and row["message_id"] != message_id)
                    or (file_key is not None and not any(r["file_key"] == file_key for r in saved["origin"]["resources"]))
                    or (internal_member_id is not None and facts["member"]["internal_member_id"] != internal_member_id)
                    or (department_id is not None and department_id not in facts["department_ids"])):
                continue
            prepared.append(self.read_observation(ctx, row["observation_ref"]))
            if len(prepared) == limit:
                break
        self._context(ctx)
        return self._release_result(ctx, tuple(prepared))

    def _route(self, message, ref, transport):
        original = transport[ref.ordinal]["type"]
        if self.media_routes:
            if original == "video" or (original == "file" and message.msg_type in {"media", "video"}):
                return "C"
            if original == "audio" or (original == "file" and message.msg_type in {"audio", "voice"}):
                return "D"
        return RESOURCE_ROUTES[ref.resource_type]

    @staticmethod
    def _thread_group(message):
        if message.thread_id:
            return message.thread_id, "PLATFORM_THREAD"
        if message.root_id:
            return message.root_id, "ROOT_MESSAGE_GROUP"
        return message.message_id, "SINGLE_MESSAGE_GROUP"

    def _object(self, data, *, name=None, **locator):
        digest = _sha(data)
        rel = Path("objects") / self.session.namespace_hash / _sha(
            self.session.chat_id.encode()) / (name or digest)
        manager = self.session.raw_mgr
        staged = manager.stage_bytes(data, expected_sha256=digest)
        try:
            published = manager.publish_staged(staged, manager.raw_root / rel, **locator)
            if name is not None and published.preexisted:
                # A previous publication may have linked the bytes and failed its directory fsync.
                directory = manager._open_parent_dir(rel.parts, create=False)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
        finally:
            manager.discard_staged(staged)
        return str(rel), digest

    def _raw(self, rel, digest, size=None):
        data = self.session.raw_mgr.read_published_bytes(rel)
        if _sha(data) != digest or (size is not None and len(data) != size):
            raise StorageHold("RAW_REPLAY_DIGEST_MISMATCH")
        return data

    def _operation(self, operation_id):
        with self._db(self.journal) as db:
            row = db.execute("SELECT * FROM operations WHERE operation_id=?", (operation_id,)).fetchone()
        if row is None:
            raise StorageHold("OPERATION_MISSING")
        return dict(row)

    def _manifest(self, op, *, include_source_metadata=False):
        manifest = json.loads(self._raw(op["manifest_path"], op["manifest_sha"]))
        if (_sha(_json(manifest["message"]).encode()) != op["message_sha"]
                or manifest["namespace"] != list(self.session.namespace.key)
                or manifest["event_id"] != op["event_id"]
                or manifest["auth_hash"] != op["auth_hash"]):
            raise StorageHold("REPLAY_MANIFEST_BINDING_MISMATCH")
        data = dict(manifest["message"])
        data.pop("_transport_resources")
        revision_basis = data.pop("_source_revision_basis")
        platform_update = data.pop("_platform_update_time_ms", None)
        data["resources"] = tuple(FeishuResourceRef(**r) for r in data["resources"])
        message = FeishuRawMessage(**data)
        if not include_source_metadata:
            return message
        # Capture metadata is pinned to the original Raw manifest, not minted
        # by a renewed Receipt. A platform timestamp is not a logical revision.
        known_update = (type(platform_update) is int and platform_update >= 0
                        and platform_update == message.update_time_ms)
        metadata = {
            "message_create_time_ms": message.create_time_ms,
            "platform_update_time_ms": platform_update if known_update else None,
            "platform_update_time_state": "AUTHENTICATED_CAPTURE" if known_update else "UNKNOWN",
            "declared_source_revision": message.source_revision,
            "source_revision_basis": revision_basis,
            # The frozen platform adapter has no independently established
            # platform revision mapping. Keep this unknown even for an integer
            # supplied by a synthetic Host or another adapter's source field.
            "platform_source_revision": None,
            "platform_source_revision_state": "UNKNOWN",
        }
        return message, metadata

    def ingest(self, ctx, message, *, resource_bytes=None, fault_hook=None):
        self.session._require_writable()
        if self.automatic_intake:
            raise StorageHold("USE_AUTHENTICATED_AUTOMATIC_INTAKE")
        normalized = self._message(ctx, message)
        return self._ingest_record(ctx, message, normalized, resource_bytes=resource_bytes,
                                   fault_hook=fault_hook)

    def _ingest_record(self, ctx, message, normalized, *, resource_bytes=None,
                       fault_hook=None, observation=None):
        supplied = {} if resource_bytes is None else dict(resource_bytes)
        known = {r.file_key for r in message.resources}
        if set(supplied) - known or any(type(b) is not bytes for b in supplied.values()):
            raise StorageHold("EXACT_RESOURCE_BYTES_REQUIRED")
        digest = _sha(_json(normalized).encode())
        revision = observation["observation_sequence"] if observation else message.source_revision
        event_id = observation["event_id"] if observation else ctx.envelope.event_id
        auth_hash = observation["auth_hash"] if observation else ctx.envelope.payload_hash
        opid = _sha(_json([*self.session.namespace.key, self.session.chat_id,
                          message.message_id, revision]).encode())
        # Conflict checks precede Raw publication; a repeated event cannot mutate
        # its normalized message or its previously acquired expected digest.
        with self._db(self.journal) as db:
            delivery = db.execute("SELECT * FROM deliveries WHERE event_id=?",
                                  (event_id,)).fetchone()
            old = db.execute("SELECT * FROM operations WHERE operation_id=?", (opid,)).fetchone()
            if delivery and (delivery["operation_id"] != opid
                             or delivery["auth_hash"] != auth_hash):
                raise StorageHold("DELIVERY_CONFLICT")
            if old and old["message_sha"] != digest:
                raise StorageHold("REVISION_CONFLICT")
            pinned = {r["file_key"]: r["raw_sha"] for r in db.execute(
                "SELECT file_key,raw_sha FROM components WHERE operation_id=? AND raw_sha IS NOT NULL", (opid,))}
        if any(pinned.get(k) is not None and pinned[k] != _sha(b) for k, b in supplied.items()):
            raise StorageHold("ACQUIRED_BYTES_CONFLICT")
        captures = {key: (*self._object(b), len(b)) for key, b in supplied.items()}
        if old is None:
            manifest = {"format": 1, "namespace": list(self.session.namespace.key),
                        "event_id": event_id, "auth_hash": auth_hash,
                        "message": normalized}
            manifest_path, manifest_sha = self._object(_json(manifest).encode())
        self._fault(fault_hook, "after_raw_capture")
        with self._db(self.journal, write=True) as db:
            admitted = db.execute("SELECT message_sha FROM operations WHERE operation_id=?", (opid,)).fetchone()
            concurrent_delivery = db.execute("SELECT operation_id,auth_hash FROM deliveries WHERE event_id=?",
                                             (event_id,)).fetchone()
            if concurrent_delivery and tuple(concurrent_delivery) != (opid, auth_hash):
                raise StorageHold("DELIVERY_CONFLICT")
            if admitted and admitted[0] != digest:
                raise StorageHold("REVISION_CONFLICT")
            if admitted is None:
                db.execute("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?,?)",
                           (opid, event_id, auth_hash,
                            message.message_id, revision, digest,
                            manifest_path, manifest_sha, None, "PENDING"))
                specs = [("A", -1, None)] + [
                    (self._route(message, r, normalized["_transport_resources"]), r.ordinal, r.file_key)
                    for r in message.resources]
                for kind, ordinal, key in specs:
                    cid = _sha(_json([opid, kind, ordinal, key]).encode())
                    db.execute("INSERT INTO components VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                               (cid, opid, kind, ordinal, key, None, None, None,
                                "PENDING", None, None))
            db.execute("INSERT OR IGNORE INTO deliveries VALUES(?,?,?)",
                       (event_id, opid, auth_hash))
            if observation:
                db.execute("INSERT OR IGNORE INTO observation_operations VALUES(?,?)",
                           (opid, observation["observation_ref"]))
                db.execute("UPDATE observations SET operation_id=? WHERE observation_ref=?",
                           (opid, observation["observation_ref"]))
            for key, (rel, sha, size) in captures.items():
                if db.execute("SELECT 1 FROM components WHERE operation_id=? AND file_key=? AND raw_sha<>? LIMIT 1",
                              (opid, key, sha)).fetchone():
                    raise StorageHold("ACQUIRED_BYTES_CONFLICT")
                db.execute("UPDATE components SET raw_path=?,raw_sha=?,byte_size=? "
                           "WHERE operation_id=? AND file_key=?", (rel, sha, size, opid, key))
        self._fault(fault_hook, "after_journal")
        if observation:
            # All supplied bytes and their replay locators are durable before
            # the first independently committed type mirror can fail.
            self._mirror_observation(self._observation(observation["observation_ref"]),
                                     fault_hook=fault_hook)
        return self._apply(ctx, opid, fault_hook)

    def _components(self, opid, *, connection=None):
        with (self._db(self.journal) if connection is None else nullcontext(connection)) as db:
            return [dict(r) for r in db.execute(
                "SELECT * FROM components WHERE operation_id=? ORDER BY kind,ordinal", (opid,))]

    def _store_retained_delivery(self, ctx, observation, payload, *, artifact_ref=None):
        """Route the original captured bytes under current ingest authority."""
        receipt = self._capture_receipt(observation)
        if receipt is None:
            raise StorageHold("ORIGINAL_CONTENT_NEEDS_RECAPTURE")
        manifest = self._capture_manifest(observation)
        member = self._message_from_capture(manifest)
        facts = manifest["origin"]
        expected = to_l1_ingest_payload(
            member, source_ref=self.session.source_ref, artifact_ref=artifact_ref
        )
        expected["event_time_ms"] = member.update_time_ms if member.update_time_ms is not None else member.create_time_ms
        if (payload != expected or facts["binding_version"] != ctx.binding.version
                or facts["source_ref"] != self.session.source_ref):
            raise StorageHold("CAPTURE_MANIFEST_BINDING_MISMATCH")
        if self._uses_sealed_capture(observation["capture_ref"]) and self._member_seal(ctx, observation) is None:
            raise StorageHold("WAITING_SEAL")
        normalized = manifest["normalized"]
        if member.raw_content_json == "{}" and "original_raw_content" not in manifest:
            raise StorageHold("ORIGINAL_RAW_CONTENT_UNCONFIRMED")
        origin = dict(authenticated_payload_hash=receipt["authenticated_payload_hash"],
                      hash_domain=receipt["hash_domain"], authenticated_at=manifest["received_at_ms"],
                      thread_id=member.thread_id, root_id=member.root_id, parent_id=member.parent_id,
                      raw_content_type=member.msg_type, resources=normalized["_transport_resources"],
                      raw_content=manifest.get("original_raw_content", member.raw_content_json))
        store = self.session.store
        store.authorize(ctx, self.session.source_ref, "metadata")
        return store._store_authenticated_delivery(ctx, receipt["event_id"], store._payload(expected), origin)

    def _source(self, ctx, op, message, components, *, allow_ingest, group_archive_grant=None):
        self._context(ctx, operation=self._write_operation(ctx))
        observation = self._operation_observation(op["operation_id"])
        if observation:
            self._registry(ctx, operation="INGEST" if allow_ingest or
                           getattr(ctx, "ingest_only", False) else "READ")
        if self.resource_set_proofs and len(message.resources) > 1:
            return self._resource_source(
                ctx, op, message, components, allow_ingest=allow_ingest,
                group_archive_grant=group_archive_grant,
            )
        row = self.session.store.read_message(ctx, self.session.source_ref, message.message_id)
        # R01 scalar posts already bound to an artifact keep their V2 receipts.
        if (self.resource_set_proofs and message.msg_type == "post" and len(message.resources) == 1
                and (row is None or row["artifact_ref"] is None)):
            return self._resource_source(
                ctx, op, message, components, allow_ingest=allow_ingest,
                group_archive_grant=group_archive_grant,
            )
        source_time = (message.update_time_ms if observation and message.update_time_ms is not None
                       else message.create_time_ms)
        row_time = (int(round(datetime.fromisoformat(row["occurred_at"]).timestamp() * 1000))
                    if observation and row and row["occurred_at"] is not None else None)
        single = len(message.resources) == 1
        resource = message.resources[0] if single else None
        component = next((c for c in components if resource and c["file_key"] == resource.file_key), None)
        if single and not component["raw_sha"]:
            raise StorageHold("RESOURCE_ACQUISITION_PENDING")
        expected_artifact = None
        if single:
            expected_artifact = self.session.raw_mgr.storage_ref_id(
                self.session.chat_id, message.message_id, resource.file_key, component["raw_sha"],
                resource.resource_type, namespace_hash=self.session.namespace_hash)
        facts_match = row is not None and (
            row["content_sha256"] == _sha(message.content_text.encode())
            and row["member_id"] == message.sender_open_id
            and row["platform_revision"] == message.source_revision
            and row["artifact_ref"] == expected_artifact
            and (observation is None or row_time == source_time))
        if not facts_match:
            if observation is None and row is not None and (row["platform_revision"] is None
                                    or row["platform_revision"] >= message.source_revision):
                raise StorageHold("SOURCE_SUPERSEDED_OR_CONFLICTING")
            if not allow_ingest:
                raise StorageHold("SOURCE_NOT_CURRENT")
            if observation and row_time is not None and source_time < row_time:
                raise StorageHold("SOURCE_STALE")
            # Replaying source writes requires the original authenticated delivery;
            # a different/current READ context cannot impersonate its old origin.
            original_context = (ctx.envelope.event_id == op["event_id"]
                                and ctx.envelope.payload_hash == op["auth_hash"])
            if not original_context and observation is None:
                raise StorageHold("ORIGINAL_AUTHENTICATED_REPLAY_REQUIRED")
            if observation:
                self._authorize_retained_ingest(ctx, observation, group_archive_grant=group_archive_grant)
                if original_context:
                    self._message(ctx, message, allow_unknown_revision=True, download_keys=set())
                elif single:
                    # The original Raw writer binds attachment topology to its
                    # current authenticated source. A different request cannot
                    # impersonate that download/canonical event.
                    raise StorageHold("ATTACHMENT_SOURCE_RECAPTURE_REQUIRED")
            else:
                self._message(ctx, message)
            if single:
                self.session.write_file_evidence(
                    ctx, message_id=message.message_id, event_id=op["event_id"],
                    sender_id=message.sender_open_id, text_content=message.content_text,
                    file_name=resource.file_name, file_key=resource.file_key,
                    resource_type=resource.resource_type,
                    raw_bytes=self._raw(component["raw_path"], component["raw_sha"], component["byte_size"]),
                    event_time_ms=source_time, revision=message.source_revision)
            else:
                payload = to_l1_ingest_payload(message, source_ref=self.session.source_ref)
                if observation:
                    payload["event_time_ms"] = source_time
                if original_context:
                    result = self._store_current_delivery(ctx, payload, source_time)
                else:
                    result = self._store_retained_delivery(ctx, observation, payload)
                if result["normalization_status"] not in ("APPLIED", "UNCHANGED"):
                    raise StorageHold("SOURCE_STALE" if result["normalization_status"] == "STALE"
                                      else "SOURCE_INGEST_NOT_APPLIED")
            row = self.session.store.read_message(ctx, self.session.source_ref, message.message_id)
        if single:
            # Existing G11 recovery may promote a message-committed pending object.
            # It never invents a missing message commit or revives revoked bytes.
            if allow_ingest:
                self.session.recover_incomplete(ctx)
            if getattr(ctx, "ingest_only", False):
                # The public read API stays READ-gated. A capture writer only
                # proves the digest it just published.
                proof = self.session.verify_written_evidence(ctx, message.message_id)
                content_sha256, byte_size = proof["content_sha256"], proof["byte_size"]
                anchor = proof["receipt_anchor"]
            else:
                proof = self.session.read_file_evidence(ctx, message.message_id)
                content_sha256, byte_size = proof.content_sha256, proof.byte_size
                anchor = proof.receipt_anchor
            if content_sha256 != component["raw_sha"] or byte_size != component["byte_size"]:
                raise StorageHold("SOURCE_ATTACHMENT_DIGEST_MISMATCH")
        else:
            authority = self.session.receipt_auth
            # The original issuer implements issue() as read_message() followed
            # by issue_from_row(). Our row was read from that very Owner above.
            # Keep the fresh revalidation and the alternate issuer's own port.
            from xcsoa_runtime.evidence.l1.l1_source_receipt import L1ReceiptAuthority
            if (getattr(authority.issue, "__func__", None) is L1ReceiptAuthority.issue
                    and authority._store is self.session.store):
                receipt = authority.issue_from_row(row, ttl_ms=60_000)
            else:
                receipt = authority.issue(ctx, self.session.source_ref, message.message_id, ttl_ms=60_000)
            authority.revalidate(receipt, ctx)
            anchor = receipt.to_anchor()
        facts = {k: row[k] for k in ("message_revision", "platform_revision", "member_id",
                                      "content_sha256", "artifact_ref")}
        return facts, anchor

    def _resource_source(self, ctx, op, message, components, *, allow_ingest, group_archive_grant=None):
        from xcsoa_runtime.evidence.l1 import source_message_resources as registration
        original = (ctx.envelope.event_id == op["event_id"] and ctx.envelope.payload_hash == op["auth_hash"])
        if allow_ingest:
            self._authorize_retained_ingest(
                ctx, self._operation_observation(op["operation_id"]),
                group_archive_grant=group_archive_grant,
            )
            if original:
                self.session.register_resource_set(ctx)
        registered = registration.read(self.session.store, ctx, self.session.source_ref,
                                        message.message_id, issuer=self.session.receipt_auth)
        if (registered["metadata"]["original_event_id"] != op["event_id"]
                or registered["metadata"]["authenticated_payload_hash"] != op["auth_hash"]):
            raise StorageHold("REGISTERED_RESOURCE_SOURCE_EVENT_CHANGED")
        if allow_ingest:
            # Persist every available byte acquisition intent before publishing
            # the first resource; a new PID can finish the same sealed set.
            for component in components:
                if component["kind"] == "A" or component["raw_sha"] is None:
                    continue
                entry = registered["resources"][component["ordinal"]]
                if entry["binding"] is not None:
                    continue
                if not original:
                    raise StorageHold("ATTACHMENT_SOURCE_RECAPTURE_REQUIRED")
                self.session.prepare_resource_evidence(ctx, resource_ordinal=component["ordinal"],
                    raw_bytes=self._raw(component["raw_path"], component["raw_sha"], component["byte_size"]))
            self.session.recover_resource_evidence(ctx, message.message_id)
            # Rebuild B's routing progress from the actual registered Raw owner,
            # including a crash between that owner's commit and B's own ack.
            current = registration.read(self.session.store, ctx, self.session.source_ref,
                                          message.message_id, issuer=self.session.receipt_auth)
            for component in components:
                if component["kind"] == "A":
                    continue
                entry = current["resources"][component["ordinal"]]
                if entry["binding"] is None or entry["binding"]["state"] != "VERIFIED":
                    continue
                if getattr(ctx, "ingest_only", False):
                    # Writer-side proof: the original Raw owner already verified
                    # and bound these exact bytes. No read surface is entered.
                    proof_sha = entry["binding"]["content_sha256"]
                    proof_size = entry["binding"]["byte_size"]
                else:
                    proof = self.session.read_resource_evidence(ctx, message.message_id, resource_ordinal=component["ordinal"])
                    proof_sha, proof_size = proof["content_sha256"], proof["byte_size"]
                if component["raw_sha"] is not None and (component["raw_sha"] != proof_sha
                        or component["byte_size"] != proof_size):
                    raise StorageHold("SOURCE_ATTACHMENT_DIGEST_MISMATCH")
                if component["raw_sha"] is None:
                    with self._db(self.journal, write=True) as db:
                        db.execute("UPDATE components SET raw_path=?,raw_sha=?,byte_size=? WHERE component_id=?",
                            (entry["binding"]["raw_relpath"], proof["content_sha256"], proof["byte_size"], component["component_id"]))
        row = self.session.store.read_message(ctx, self.session.source_ref, message.message_id)
        if (row is None or row["member_id"] != message.sender_open_id
                or row["content_sha256"] != _sha(message.content_text.encode())
                or row["artifact_ref"] is not None):
            raise StorageHold("RESOURCE_SOURCE_NOT_CURRENT")
        self.session.receipt_auth._activate_resource_mode(ctx, self.session.source_ref)
        receipt = self.session.receipt_auth.issue(ctx, self.session.source_ref, message.message_id, ttl_ms=60_000)
        self.session.receipt_auth.revalidate(receipt, ctx)
        facts = {k: row[k] for k in ("message_revision", "platform_revision", "member_id", "content_sha256", "artifact_ref")}
        facts["resource_set_sha256"] = registered["resource_set_sha256"]
        return facts, receipt.to_anchor()

    def _row_payload(self, op, message, component, facts, ctx=None):
        payload = {"component_id": component["component_id"], "operation_id": op["operation_id"],
                   "message_id": message.message_id, "revision": op["revision"],
                   "runtime_revision": facts["message_revision"], "kind": component["kind"],
                   "ordinal": component["ordinal"], "file_key": component["file_key"],
                   "source_ref": self.session.source_ref, "source_facts": facts,
                   "manifest_sha": op["manifest_sha"]}
        observation = self._operation_observation(op["operation_id"])
        if observation:
            payload.update(observation_ref=observation["observation_ref"],
                           observation_sha256=observation["observation_sha"],
                           source_observation=json.loads(observation["observation_json"]))
            if self._uses_sealed_capture(observation["capture_ref"]):
                position = self._member_seal(ctx, observation)
                if position is None and message.msg_type in ("text", "post") and not message.resources:
                    # Admission already fixed these coordinates. This publishes the original
                    # L1 source/change only; Workspace requires a signed seal for dispatch.
                    with self._db(self.journal) as db:
                        position = db.execute(
                            "SELECT * FROM deferred_captures WHERE observation_ref=? AND capture_ref=? "
                            "AND json_extract(group_key,'$.policy') IN ('topic-5min','incremental-20s','private-incremental-5s')",
                            (observation["observation_ref"], observation["capture_ref"])).fetchone()
                if position is None:
                    raise StorageHold("WAITING_SEAL")
                payload.update({key: position[key] for key in ("batch_ref", *_SEAL_POSITION_FIELDS)})
        if component["kind"] == "A":
            payload.update(text=message.content_text, content_sha256=facts["content_sha256"])
        else:
            payload.update(raw_path=component["raw_path"], content_sha256=component["raw_sha"],
                           byte_size=component["byte_size"], storage_ref_id=facts["artifact_ref"])
            if "resource_set_sha256" in facts:
                proof = self.session.read_resource_evidence(ctx, message.message_id, resource_ordinal=component["ordinal"])
                if proof["content_sha256"] != component["raw_sha"] or proof["byte_size"] != component["byte_size"]:
                    raise StorageHold("SOURCE_ATTACHMENT_DIGEST_MISMATCH")
                payload.update(storage_ref_id=proof["storage_ref_id"], resource_set_sha256=proof["resource_set_sha256"],
                               resource_proof_version="L1_SOURCE_RESOURCE_RECEIPT_V1")
        return payload

    def _apply(self, ctx, opid, hook, *, group_archive_grant=None):
        op = self._operation(opid)
        message = self._manifest(op)
        observation = self._operation_observation(opid)
        if observation:
            self._authorize_retained_ingest(ctx, observation, group_archive_grant=group_archive_grant)
            normalized = self._capture_manifest(observation)["normalized"]
        else:
            normalized = self._message(ctx, message)
        if _sha(_json(normalized).encode()) != op["message_sha"]:
            raise PermissionError("REPLAY_TRANSPORT_BINDING_MISMATCH")
        components = self._components(opid)
        try:
            facts, _ = self._source(
                ctx, op, message, components, allow_ingest=True,
                group_archive_grant=group_archive_grant,
            )
        except StorageHold as exc:
            with self._db(self.journal, write=True) as db:
                db.execute("UPDATE components SET error=? WHERE operation_id=? AND state!='APPLIED'",
                           (str(exc), opid))
                if observation and str(exc) == "SOURCE_STALE":
                    db.execute("UPDATE operations SET state='SUPERSEDED' WHERE operation_id=?", (opid,))
            return {"operation_id": opid, "state": "HOLD", "reason": str(exc)}
        self._fault(hook, "after_source")
        components = self._components(opid)
        with self._db(self.journal, write=True) as db:
            if op["source_facts"] and json.loads(op["source_facts"]) != facts:
                raise StorageHold("SOURCE_REVISION_CHANGED")
            db.execute("UPDATE operations SET source_facts=? WHERE operation_id=?", (_json(facts), opid))
        for component in components:
            kind = component["kind"]
            if kind != "A" and len(message.resources) > 1 and not self.resource_set_proofs:
                with self._db(self.journal, write=True) as db:
                    db.execute("UPDATE components SET error=? WHERE component_id=?",
                               ("MULTI_ATTACHMENT_OWNER_SCHEMA_PENDING", component["component_id"]))
                continue
            if kind != "A" and "resource_set_sha256" in facts and component["raw_sha"] is None:
                with self._db(self.journal, write=True) as db:
                    db.execute("UPDATE components SET error='RESOURCE_DOWNLOAD_PENDING' WHERE component_id=?",
                               (component["component_id"],))
                continue
            self._context(ctx, operation=self._write_operation(ctx))
            self._fault(hook, "before_type_" + kind)
            data = _json(self._row_payload(op, message, component, facts, ctx))
            digest = _sha(data.encode())
            with self._db(self.paths[kind], write=True) as db:
                old = db.execute("SELECT payload_sha FROM components WHERE component_id=?",
                                 (component["component_id"],)).fetchone()
                if old and old[0] != digest:
                    raise StorageHold("TYPE_INDEX_CONFLICT")
                db.execute("INSERT OR IGNORE INTO components VALUES(?,?,?,?,?,?)",
                           (component["component_id"], opid, message.message_id,
                            op["revision"], data, digest))
            self._fault(hook, "after_type_" + kind)
            with self._db(self.journal, write=True) as db:
                db.execute("UPDATE components SET state='APPLIED',row_sha=?,error=NULL WHERE component_id=?",
                           (digest, component["component_id"]))
            self._fault(hook, "after_ack_" + kind)
        media_hold = message.msg_type in ("video", "media", "audio", "voice") and (not self.media_routes or not message.resources)
        missing = any(c["state"] != "APPLIED" for c in self._components(opid))
        state = "PARTIAL" if len(message.resources) > 1 and not self.resource_set_proofs or media_hold or missing else "APPLIED"
        # Durable post-commit feed: source, Raw/Receipt and type writes succeeded.
        # A crash before this transaction is repaired by the same replay path.
        # A cursor/replay record is metadata, never an authorization credential.
        final, _ = self._source(
            ctx, op, message, components, allow_ingest=False,
            group_archive_grant=group_archive_grant,
        )
        if final != facts:
            raise StorageHold("SOURCE_MOVED_BEFORE_CHANGE")
        self._context(ctx, operation=self._write_operation(ctx))
        with self._db(self.journal, write=True) as db:
            previous = db.execute("SELECT 1 FROM operations WHERE message_id=? AND revision<? "
                                  "AND source_facts IS NOT NULL", (message.message_id, op["revision"])).fetchone()
            event = {"event_key": _sha(_json([opid, facts]).encode()),
                     "kind": "EDIT" if previous else "UPSERT",
                     "scope_ref": self.session.chat_id, "thread_ref": self._thread_group(message)[0],
                     "thread_basis": self._thread_group(message)[1], "platform_thread_ref": message.thread_id,
                     "message_ref": message.message_id, "revision": facts["message_revision"],
                     "source_sha256": facts["content_sha256"], "receipt_ref": "s4:" + opid,
                     "coverage": "PARTIAL" if state == "PARTIAL" else "ATTACHMENT_VERIFIED" if message.resources else "TEXT_ONLY"}
            self._change_schema(event, opid)
            db.execute("INSERT OR IGNORE INTO changes(event_key,event_json) VALUES(?,?)",
                       (event["event_key"], _json(event)))
            db.execute("UPDATE operations SET state=? WHERE operation_id=?", (state, opid))
        self._fault(hook, "after_ack_all")
        return {"operation_id": opid, "state": state,
                "coverage": "PARTIAL" if state == "PARTIAL" else "SINGLE_ATTACHMENT" if message.resources else "TEXT_ONLY"}

    def _recovery_pending(self, ctx):
        """Whether another page or a retry remains for the authorized sender."""
        self._context(ctx, operation=self._write_operation(ctx))
        return ctx.member_id in self._recovery_cursors

    def recover(self, ctx, *, fault_hook=None):
        self.session._require_writable()
        self._context(ctx, operation=self._write_operation(ctx))
        if self.automatic_intake:
            self._registry(ctx, operation="INGEST")
            after, cut, retry = self._recovery_cursors.get(ctx.member_id, (0, None, False))
            with self._db(self.journal) as db:
                if cut is None:
                    cut = db.execute("SELECT coalesce(max(observation_sequence),0) FROM observations").fetchone()[0]
                # Page all positions up to this round's cut. Filtering the rows
                # out here would let one sparse page walk the entire journal.
                rows = db.execute("""
                    SELECT ob.observation_sequence, CASE WHEN
                        (ob.state IN ('PENDING_COMMIT','PENDING_DOWNLOAD','PENDING_RESOLUTION')
                         OR (? AND ob.state='PARTIAL'))
                        AND json_extract(ob.observation_json,'$.origin.sender_id')=?
                        AND NOT EXISTS (
                            SELECT 1 FROM observations newer WHERE newer.capture_ref=ob.capture_ref
                            AND newer.observation_sequence>ob.observation_sequence)
                        THEN ob.observation_ref END AS pending_ref
                    FROM observations ob WHERE ob.observation_sequence>? AND ob.observation_sequence<=?
                    ORDER BY ob.observation_sequence LIMIT ?
                """, (self.resource_set_proofs, ctx.member_id, after, cut, self._RECOVERY_PAGE_SIZE)).fetchall()
            results = []
            for _, ref in rows:
                if ref is None:
                    continue
                try:
                    results.append(self.bind_pending(ctx, ref, fault_hook=fault_hook))
                except (StorageHold, RawStorageError, OSError, ValueError) as exc:
                    # Source registration and receipt validation report bad
                    # stored values as ValueError. Keep the original reason.
                    results.append(dict(observation_ref=ref, state="PENDING_COMMIT", reason=str(exc)))
            terminal = ("APPLIED", "SUPERSEDED") if self.resource_set_proofs else ("APPLIED", "SUPERSEDED", "PARTIAL")
            retry = retry or any(item["state"] not in terminal for item in results)
            if len(rows) == self._RECOVERY_PAGE_SIZE and rows[-1][0] < cut:
                self._recovery_cursors[ctx.member_id] = (rows[-1][0], cut, retry)
            elif retry:
                self._recovery_cursors[ctx.member_id] = (0, None, False)
            else:
                self._recovery_cursors.pop(ctx.member_id, None)
            return results
        # Recovery is explicit and scoped to the supplied authenticated message.
        with self._db(self.journal) as db:
            ops = [r[0] for r in db.execute("SELECT operation_id FROM operations WHERE message_id=? ORDER BY revision",
                                          (ctx.envelope.message.message_id,))]
        results = []
        for opid in ops:
            try:
                results.append(self._apply(ctx, opid, fault_hook))
            except (StorageHold, PermissionError) as exc:
                results.append({"operation_id": opid, "state": "HOLD", "reason": str(exc)})
        return results

    def changes_since(self, cursor, *, limit=100):
        """Astra INTERFACE_FREEZE_01: stable, persisted, post-commit metadata.

        Intended for the explicitly injected local D worker. No body, Raw path,
        AuthContext, permission token or sealed receipt is put on this queue.
        Use resolve_current with a fresh Owner context before consuming content.
        """
        if type(cursor) is not int or cursor < 0 or type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("CURSOR_OR_LIMIT_INVALID")
        self._sync_owner_withdrawals()
        with self._db(self.journal) as db:
            high = db.execute("SELECT coalesce(max(sequence),0) FROM changes").fetchone()[0]
            if cursor > high:
                raise StorageHold("CURSOR_AHEAD_OF_SOURCE")
            rows = db.execute("SELECT sequence,event_json FROM changes WHERE sequence>? "
                              "ORDER BY sequence LIMIT ?", (cursor, limit)).fetchall()
        return (rows[-1][0] if rows else cursor, tuple(json.loads(r[1]) for r in rows))

    def _sync_owner_withdrawals(self):
        # Crash between the Raw owner's durable withdrawal and notification is
        # reconciled on the next cursor poll, with no serialized caller grant.
        # Only tightening metadata is derived from exact Owner locator facts.
        with self._db(self.journal) as db:
            ops = [dict(r) for r in db.execute(
                "SELECT o.* FROM operations o JOIN (SELECT message_id,max(revision) revision "
                "FROM operations WHERE state!='SUPERSEDED' GROUP BY message_id) c USING(message_id,revision) WHERE source_facts IS NOT NULL")]
        events = []
        for op in ops:
            facts = json.loads(op["source_facts"])
            message = self._manifest(op)
            withdrawn = []
            if self.resource_set_proofs and "resource_set_sha256" in facts:
                # Tightening-only queue metadata: derive candidate IDs with the
                # original Raw function, then require its exact revoked locator.
                # These component rows never grant a read or mint a Receipt.
                for component in self._components(op["operation_id"]):
                    if component["kind"] == "A" or component["raw_sha"] is None:
                        continue
                    resource = message.resources[component["ordinal"]]
                    sid = self.session.raw_mgr.storage_ref_id(self.session.chat_id, op["message_id"],
                        component["file_key"], component["raw_sha"], resource.resource_type,
                        namespace_hash=self.session.namespace_hash)
                    loc = self.session.raw_mgr.visibility_locator(sid)
                    if not loc or loc["state"] != "REVOKED_VISIBILITY":
                        continue
                    expected = dict(namespace_hash=self.session.namespace_hash, chat_id=self.session.chat_id,
                        message_id=op["message_id"], file_key=component["file_key"],
                        content_sha256=component["raw_sha"], byte_size=component["byte_size"],
                        resource_type=resource.resource_type)
                    if any(loc.get(k) != value for k, value in expected.items()):
                        raise StorageHold("WITHDRAWAL_OWNER_LOCATOR_MISMATCH")
                    withdrawn.append(sid)
            elif facts["artifact_ref"]:
                loc = self.session.raw_mgr.visibility_locator(facts["artifact_ref"])
                if loc and loc["state"] == "REVOKED_VISIBILITY":
                    if (loc.get("namespace_hash") != self.session.namespace_hash
                            or loc.get("chat_id") != self.session.chat_id or loc.get("message_id") != op["message_id"]):
                        raise StorageHold("WITHDRAWAL_OWNER_LOCATOR_MISMATCH")
                    withdrawn.append(facts["artifact_ref"])
            if not withdrawn:
                continue
            identity = sorted(withdrawn) if "resource_set_sha256" in facts else withdrawn[0]
            events.append(self._change_schema({"event_key": _sha(_json([op["operation_id"], "REVOKE", identity]).encode()),
                "kind": "REVOKE", "scope_ref": self.session.chat_id,
                "thread_ref": self._thread_group(message)[0], "thread_basis": self._thread_group(message)[1],
                "platform_thread_ref": message.thread_id, "message_ref": op["message_id"],
                "revision": facts["message_revision"], "source_sha256": facts["content_sha256"],
                "receipt_ref": "s4:" + op["operation_id"], "coverage": "WITHDRAWN"}, op["operation_id"]))
        if events:
            with self._db(self.journal, write=True) as db:
                db.executemany("INSERT OR IGNORE INTO changes(event_key,event_json) VALUES(?,?)",
                               [(e["event_key"], _json(e)) for e in events])

    def resolve_current(self, ctx, event):
        """Thin D factory bridge: fresh caller context + exact queued source facts.

        Returns this module's read result (including a freshly revalidated anchor),
        never authority derived from actor/queue metadata. Multi-resource V3
        requires the explicit keyed resource consumer; legacy multi stays PARTIAL.
        """
        self._context(ctx)
        if type(event) is not dict:
            raise StorageHold("CHANGE_EVENT_REQUIRED")
        with self._db(self.journal) as db:
            stored = db.execute("SELECT event_json FROM changes WHERE event_key=?",
                                (event.get("event_key"),)).fetchone()
        if stored is None or json.loads(stored[0]) != event or event["scope_ref"] != ctx.conversation_ref:
            raise StorageHold("CHANGE_EVENT_BINDING_MISMATCH")
        if event["kind"] == "REVOKE":
            raise PermissionError("SOURCE_REVOKED")
        op = self._operation(event["receipt_ref"].removeprefix("s4:"))
        if self.automatic_intake:
            observation = self._operation_observation(op["operation_id"])
            schema = "L1_CHANGE_V3_RESOURCES" if self.resource_set_proofs and "resource_set_sha256" in json.loads(op["source_facts"] or "{}") else "L1_CHANGE_V2_REGISTRY"
            if (event.get("event_schema") != schema
                    or event.get("observation_ref") != observation["observation_ref"]
                    or event.get("observation_sha256") != observation["observation_sha"]):
                raise StorageHold("AUTOMATIC_CHANGE_OBSERVATION_REQUIRED")
            if schema == "L1_CHANGE_V3_RESOURCES" and (
                    event.get("resource_availability_sha256") != self._resource_availability(op["operation_id"])
                    or event.get("resource_proof_version") != "L1_SOURCE_RESOURCE_RECEIPT_V1"
                    or event.get("resource_set_sha256") != json.loads(op["source_facts"])["resource_set_sha256"]):
                raise StorageHold("QUEUED_RESOURCE_STATE_IS_STALE")
        result = self.read(ctx, event["message_ref"], op["revision"])
        receipt = result["source_receipt"]
        if (receipt["message_revision"] != event["revision"]
                or receipt["content_sha256"] != event["source_sha256"]):
            raise StorageHold("QUEUED_SOURCE_IS_STALE")
        self._context(ctx)
        return self._release_result(ctx, result, annotate=True)

    def _evidence(self, ctx, op):
        message = self._manifest(op)
        result = self.read(ctx, message.message_id, op["revision"])
        if "resource_receipts" in result:
            raise StorageHold("RESOURCE_RECEIPT_CONSUMER_EXPLICIT_OPTIN_REQUIRED")
        if result["coverage"] != "COMPLETE" or len(message.resources) > 1:
            raise StorageHold("THREAD_PARTIAL_RESOURCE_COVERAGE")
        row = self.session.store.read_message(ctx, self.session.source_ref, message.message_id)
        claim, resources = None, ()
        if message.resources:
            ref = message.resources[0]
            loc = self.session.raw_mgr.visibility_locator(row["artifact_ref"])
            path = self.session.raw_mgr.absolute_path_for_relpath(loc["relpath"])
            claim = AttachmentClaim(storage_ref_id=row["artifact_ref"], file_key=ref.file_key,
                                    content_sha256=loc["content_sha256"], byte_size=loc["byte_size"],
                                    path=path, resource_type=ref.resource_type, publication=None)
            resources = (ref.with_download_result(
                state="DOWNLOADED_VERIFIED", local_path=path, byte_size=loc["byte_size"],
                sha256=loc["content_sha256"], storage_ref_id=row["artifact_ref"]),)
        receipt = self.session.receipt_auth.issue(
            ctx, self.session.source_ref, message.message_id, attachment=claim, ttl_ms=60_000)
        proven = replace(message, source_version=row["source_version"],
                         source_revision=row["message_revision"], resources=resources)
        evidence = to_f0_evidence_message(proven, receipt, source_ref=self.session.source_ref,
                                          authority=self.session.receipt_auth, ctx=ctx)
        self._context(ctx)
        return self._release_result(ctx, evidence)

    def load_thread(self, ctx, *, scope_ref, thread_ref):
        """Public persistent source reader for D/F0, never an in-memory evidence list.

        ``thread_ref`` is a group key with its explicit basis on change events.
        Actual platform thread IDs are preserved separately and never invented.
        """
        self._context(ctx)
        if scope_ref != self.session.chat_id or not isinstance(thread_ref, str) or not thread_ref:
            raise PermissionError("THREAD_SCOPE_OR_GROUP_MISMATCH")
        if self.automatic_intake:
            self._registry(ctx)
            self._pending_thread_guard(thread_ref)
        with self._db(self.journal) as db:
            ops = [dict(r) for r in db.execute(
                "SELECT o.* FROM operations o JOIN (SELECT message_id,max(revision) revision "
                "FROM operations WHERE state!='SUPERSEDED' GROUP BY message_id) c USING(message_id,revision) ORDER BY o.message_id")]
        selected = [op for op in ops if self._thread_group(self._manifest(op))[0] == thread_ref]
        evidence = tuple(self._evidence(ctx, op) for op in selected)
        # Recheck all selected sources after collection, then M03 before return.
        for op in selected:
            self.read(ctx, op["message_id"], op["revision"])
        self._context(ctx)
        return self._release_result(ctx, evidence)

    def sync_withdrawn(self, ctx, message_id):
        """Publish only an already committed withdrawal from the existing Raw Owner.

        This method cannot revoke anything or issue a permission. Member/scope
        revocation is still checked by the current M03 fence on every resolution.
        """
        self._context(ctx)
        row = self.session.store.read_message(ctx, self.session.source_ref, message_id)
        if row is None or not row["artifact_ref"] or self.session.raw_mgr.visibility_state(row["artifact_ref"]) != "REVOKED_VISIBILITY":
            raise StorageHold("OWNER_WITHDRAWAL_NOT_OBSERVED")
        with self._db(self.journal, write=True) as db:
            op = db.execute("SELECT * FROM operations WHERE message_id=? ORDER BY revision DESC LIMIT 1", (message_id,)).fetchone()
            if op is None or not op["source_facts"] or json.loads(op["source_facts"])["artifact_ref"] != row["artifact_ref"]:
                raise StorageHold("WITHDRAWAL_SOURCE_BINDING_MISMATCH")
            message = self._manifest(dict(op))
            event = {"event_key": _sha(_json([op["operation_id"], "REVOKE", row["artifact_ref"]]).encode()),
                     "kind": "REVOKE", "scope_ref": self.session.chat_id,
                     "thread_ref": self._thread_group(message)[0], "thread_basis": self._thread_group(message)[1],
                     "platform_thread_ref": message.thread_id, "message_ref": message_id,
                     "revision": row["message_revision"], "source_sha256": row["content_sha256"],
                     "receipt_ref": "s4:" + op["operation_id"], "coverage": "WITHDRAWN"}
            self._change_schema(event, op["operation_id"])
            db.execute("INSERT OR IGNORE INTO changes(event_key,event_json) VALUES(?,?)", (event["event_key"], _json(event)))
        return event

    def read(self, ctx, message_id, revision=None):
        self._context(ctx)
        from .l1_chat_shards import current_source_read_meter
        publication = getattr(current_source_read_meter(), "published_retrieval", None)
        if publication is not None and not publication.approved_digest(self.session.source_ref, message_id):
            raise PermissionError("RETRIEVAL_PURPOSE_SCOPE_UNAVAILABLE")
        with self._db(self.journal) as db:
            row = db.execute("SELECT * FROM operations WHERE message_id=? " +
                             ("AND source_facts IS NOT NULL AND state IN ('APPLIED','PARTIAL') "
                              if self.automatic_intake and revision is None else "") +
                             ("ORDER BY revision DESC LIMIT 1" if revision is None else "AND revision=?"),
                             (message_id,) if revision is None else (message_id, revision)).fetchone()
        if row is None:
            raise StorageHold("MESSAGE_INDEX_MISSING")
        op = dict(row)
        observation = self._operation_observation(op["operation_id"])
        current_registry = self._registry(ctx) if observation else None
        if observation:
            with self._db(self.journal) as db:
                newer = db.execute("SELECT state FROM observations WHERE message_id=? "
                    "AND state!='SUPERSEDED' AND observation_sequence>? ORDER BY observation_sequence DESC LIMIT 1",
                    (message_id, observation["observation_sequence"])).fetchone()
            if newer:
                raise StorageHold("NEWER_CAPTURE_NOT_SOURCE_COMMITTED")
        message, source_metadata = self._manifest(op, include_source_metadata=True)
        components = self._components(op["operation_id"])
        facts, anchor = self._source(ctx, op, message, components, allow_ingest=False)
        source_metadata["logical_message_revision"] = facts["message_revision"]
        if not op["source_facts"] or json.loads(op["source_facts"]) != facts:
            raise StorageHold("SOURCE_FACTS_NOT_COMMITTED")
        output = []
        for component in components:
            if component["state"] != "APPLIED":
                pending = {"component_id": component["component_id"], "kind": component["kind"],
                               "file_key": component["file_key"], "state": "REFERENCE_ONLY",
                               "reason": component["error"] or "TYPE_WRITE_PENDING"}
                if observation:
                    if component["raw_sha"]:
                        self._raw(component["raw_path"], component["raw_sha"], component["byte_size"])
                    if self._uses_sealed_capture(observation["capture_ref"]):
                        seal = self._member_seal(ctx, observation)
                        if seal is None:
                            raise StorageHold("WAITING_SEAL")
                        pending.update({key: seal[key] for key in ("batch_ref", *_SEAL_POSITION_FIELDS)})
                    pending.update(acquisition_state="VERIFIED_LOCAL" if component["raw_sha"] else "PENDING_DOWNLOAD",
                                   content_sha256=component["raw_sha"], byte_size=component["byte_size"],
                                   attachment_source_receipt="UNAVAILABLE")
                output.append(pending)
                continue
            with self._db(self.paths[component["kind"]]) as db:
                row = db.execute("SELECT * FROM components WHERE component_id=?",
                                 (component["component_id"],)).fetchone()
            if row is None:
                raise StorageHold("APPLIED_COMPONENT_MISSING")
            data = row["payload_json"]
            if _sha(data.encode()) != component["row_sha"] or row["payload_sha"] != component["row_sha"]:
                raise StorageHold("TYPE_INDEX_DIGEST_MISMATCH")
            item = json.loads(data)
            if item != self._row_payload(op, message, component, facts, ctx):
                raise StorageHold("TYPE_SOURCE_BINDING_MISMATCH")
            if item["kind"] != "A":
                item["bytes"] = self._raw(item.pop("raw_path"), item["content_sha256"], item["byte_size"])
            item["state"] = "APPLIED"
            output.append(item)
        # Fresh source/visibility and M03 check before release. This is not a
        # cross-owner atomic release lease; final S2/S5 release still owns that.
        final, anchor = self._source(ctx, op, message, components, allow_ingest=False)
        if final != facts:
            raise StorageHold("SOURCE_MOVED_DURING_READ")
        self._context(ctx)
        complete = all(c["state"] == "APPLIED" for c in output) and op["state"] == "APPLIED"
        prepared = {"message_id": message_id, "revision": op["revision"], "components": output,
                    "coverage": "COMPLETE" if complete else "PARTIAL", "source_receipt": anchor,
                    "source_metadata": source_metadata,
                    "qualification": "ISOLATED_SOURCE_READ / FINAL_RELEASE_NOT_ATOMIC"}
        if observation:
            saved = json.loads(observation["observation_json"])
            origin = saved["origin"]
            if (saved["resolution_state"] != "RESOLVED"
                    or (ctx.chat_type == "p2p" and origin["sender_id"] != ctx.principal_id)):
                raise PermissionError("OBSERVATION_NOT_AUTHORIZED_FOR_DISCLOSURE")
            if (origin["sender_id"] == ctx.member_id
                    and saved["registry_observation"]["facts"]["member"]["internal_member_id"]
                        != current_registry["facts"]["member"]["internal_member_id"]):
                raise PermissionError("RETAINED_STABLE_MEMBER_BINDING_CHANGED")
            self._capture_manifest(observation)
            prepared.update(source_observation=saved, current_registry_observation=current_registry,
                            observation_ref=observation["observation_ref"],
                            observation_sha256=observation["observation_sha"])
        if "resource_set_sha256" in facts:
            proofs = []
            applied_ordinals = {c["ordinal"] for c in components if c["kind"] != "A" and c["state"] == "APPLIED"}
            for ref in message.resources:
                if ref.ordinal in applied_ordinals:
                    proof = self.session.read_resource_evidence(ctx, message_id, resource_ordinal=ref.ordinal)
                    proofs.append(proof["receipt_anchor"])
            prepared.update(resource_receipts=tuple(proofs), resource_proof_version="L1_SOURCE_RESOURCE_RECEIPT_V1")
        return self._release_result(ctx, prepared, annotate=True)

    def locate_component(self, ctx, component_id):
        self._context(ctx)
        with self._db(self.journal) as db:
            row = db.execute("SELECT o.message_id,o.revision,c.kind FROM components c "
                             "JOIN operations o USING(operation_id) WHERE component_id=?", (component_id,)).fetchone()
        if row is None:
            raise StorageHold("COMPONENT_INDEX_MISSING")
        # Same live source/visibility validation as forward lookup.
        self.read(ctx, row["message_id"], row["revision"])
        result = dict(row)
        self._context(ctx)
        return self._release_result(ctx, result, annotate=True)

    def inventory(self, ctx):
        self._context(ctx)
        if self.automatic_intake:
            self._registry(ctx)
            if ctx.chat_type == "p2p":
                with self._db(self.journal) as db:
                    foreign = db.execute("SELECT 1 FROM observations WHERE "
                        "json_extract(observation_json,'$.origin.sender_id')!=? LIMIT 1", (ctx.principal_id,)).fetchone()
                if foreign:
                    raise PermissionError("PRIVATE_CHAT_PRINCIPAL_MISMATCH")
        result = {}
        for kind, path in self.paths.items():
            with self._db(path) as db:
                count = db.execute("SELECT count(*) FROM components").fetchone()[0]
                integrity = db.execute("PRAGMA integrity_check").fetchone()[0]
                catalog = [r[0] for r in db.execute("SELECT name FROM sqlite_master ORDER BY name")]
                inbound_count = db.execute("SELECT count(*) FROM inbound_components").fetchone()[0] if self.automatic_intake else None
            result[kind] = {"type": TYPES[kind], "path": str(path), "rows": count,
                            "integrity": integrity, "catalog": catalog,
                            "read_release_qualification": self.read_release_qualification,
                            "implementation": "ROUTING_IMPLEMENTED" if kind in ("A", "B", "E") or self.media_routes else "LAYOUT_ONLY_RESOURCE_CONTRACT_HOLD",
                            "verification": "HAS_ROWS" if count else "EMPTY_LAYOUT"}
            if self.automatic_intake:
                result[kind].update(inbound_rows=inbound_count, schema_version=self._schema_version)
        self._context(ctx)
        return self._release_result(ctx, result)
