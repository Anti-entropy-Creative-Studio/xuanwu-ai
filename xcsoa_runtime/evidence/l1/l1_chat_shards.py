"""Isolated synthetic L1 port. Authorization remains in the supplied P4 owner.

No runtime execution state, provider ACK, production migration, or network I/O.
Paths/topology and lifecycle counters are host diagnostics, never model results.
"""
from contextlib import contextmanager
from xcsoa_runtime.evaluation.component_meter import collecting, note_sql
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import hashlib
from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock, release_file_lock
import json
import math
import os
import sqlite3
import re
import time
import threading


from xcsoa_runtime.evidence.l1 import canonical_parts


class SourceReadWindowError(ValueError):
    """A withheld page retains its already incurred original-Owner read cost."""

    def __init__(self, outcome, actual_read_cost=None):
        self.outcome = outcome
        self.actual_read_cost = dict(actual_read_cost or {})
        active=globals().get('_SOURCE_READ_METER')
        meter=active.get() if active is not None else None
        if meter is not None and meter._last_refusal is None:
            meter._last_refusal=outcome
        super().__init__(outcome)


@dataclass(frozen=True)
class ReadWindow:
    """Host-approved limits for one Source page, not a grant or a new ledger.

    ``after`` is an internal exact ordering key. The model-facing port owns its
    opaque continuation. Byte limits cover body/proof/file rereads in the same
    window; SQLite VM work and the absolute deadline also cover metadata.
    """
    max_rows: int = 8
    max_bytes: int = 1048576
    max_vm_steps: int = 200000
    deadline_ms: int | None = None
    after: tuple | None = None
    expected_source_version: int | None = None

    def __post_init__(self):
        if self.deadline_ms is None:
            object.__setattr__(self, 'deadline_ms', int(time.time()*1000)+5000)
        if (type(self.max_rows) is not int or not 1 <= self.max_rows <= 4096
                or type(self.max_bytes) is not int or not 1 <= self.max_bytes <= 64*1024*1024
                or type(self.max_vm_steps) is not int or not 1 <= self.max_vm_steps <= 10000000
                or self.deadline_ms is not None and (type(self.deadline_ms) is not int or self.deadline_ms < 1)
                or self.expected_source_version is not None and
                    (type(self.expected_source_version) is not int or self.expected_source_version < 1)):
            raise ValueError('SOURCE_READ_WINDOW_INVALID')
        if self.after is not None:
            ChatShardStore._anchor_cursor(self.after)


class _SourceReadMeter:
    def __init__(self, window):
        self.window = window
        self.started = time.monotonic()
        self.body_refs = set()
        self.opened_body_refs = set()
        self._last_refusal=None
        self._sqlite_stop_reason = None
        self.cost = dict(metadata_rows=0, sql_rows=0, body_rows=0, body_objects=0, body_bytes=0,
                         file_reads=0, file_bytes=0, vm_steps=0, connections=0,
                         reserved_bytes=0)

    def check(self):
        if self.window.deadline_ms is not None and time.time()*1000 >= self.window.deadline_ms:
            raise SourceReadWindowError('SOURCE_READ_DEADLINE', self.snapshot())

    @property
    def last_refusal(self):
        """Retain the first typed refusal even if a legacy proof gate returns False."""
        return self._last_refusal

    @property
    def remaining_bytes(self):
        return self.window.max_bytes-self.cost['reserved_bytes']

    def reserve(self, size):
        self.check()
        if type(size) is not int or size < 0:
            raise SourceReadWindowError('SOURCE_READ_METADATA_UNAVAILABLE', self.snapshot())
        if size > self.remaining_bytes:
            raise SourceReadWindowError('SOURCE_READ_BUDGET_EXHAUSTED', self.snapshot())
        self.cost['reserved_bytes'] += size

    def admit_message(self, source_ref, message_ref):
        key=(source_ref,message_ref)
        if key not in self.body_refs and len(self.body_refs)>=self.window.max_rows:
            raise SourceReadWindowError('SOURCE_READ_ROW_LIMIT',self.snapshot())
        self.body_refs.add(key)

    def opened_message(self,source_ref,message_ref):
        self.opened_body_refs.add((source_ref,message_ref))
        self.cost['body_objects']=len(self.opened_body_refs)

    def progress(self):
        self.cost['vm_steps'] += 1
        if self.cost['vm_steps'] > self.window.max_vm_steps:
            self._sqlite_stop_reason = 'SOURCE_READ_WORK_LIMIT'
        elif self.window.deadline_ms is not None and time.time()*1000 >= self.window.deadline_ms:
            self._sqlite_stop_reason = 'SOURCE_READ_DEADLINE'
        return int(self._sqlite_stop_reason is not None)

    def raise_if_meter_interrupted(self, error):
        if (getattr(error, 'sqlite_errorcode', None) == sqlite3.SQLITE_INTERRUPT
                and self._sqlite_stop_reason is not None):
            raise SourceReadWindowError(self._sqlite_stop_reason, self.snapshot()) from error

    def snapshot(self):
        return dict(self.cost, elapsed_ms=max(0, int((time.monotonic()-self.started)*1000)))


_SOURCE_READ_METER = ContextVar('l1_source_read_window', default=None)


def current_source_read_meter():
    return _SOURCE_READ_METER.get()


class SourceReadCursor(sqlite3.Cursor):
    """Count actual rows fetched in the existing Owner connections."""
    def execute(self, *args, **kwargs):
        try:
            note_sql()
        except Exception:
            pass
        return super().execute(*args, **kwargs)

    @staticmethod
    def _observe(count):
        meter=current_source_read_meter()
        if meter is not None:
            meter.cost['sql_rows'] += count

    def fetchone(self):
        row=super().fetchone()
        self._observe(int(row is not None))
        return row

    def fetchmany(self,*args):
        rows=super().fetchmany(*args)
        self._observe(len(rows))
        return rows

    def fetchall(self):
        rows=super().fetchall()
        self._observe(len(rows))
        return rows

    def __next__(self):
        row=super().__next__()
        self._observe(1)
        return row


class SourceReadConnection(sqlite3.Connection):
    def cursor(self,*args,**kwargs):
        kwargs.setdefault('factory',SourceReadCursor)
        return super().cursor(*args,**kwargs)

    def execute(self,*args,**kwargs):
        return self.cursor().execute(*args,**kwargs)


class MeteredReadConnection(SourceReadConnection):
    """Shared derived connections install the active dispatch handler per SQLite operation."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._execute_lock = threading.RLock()

    @contextmanager
    def metered_operation(self):
        reads = current_source_read_meter()
        with self._execute_lock:
            if reads is None:
                yield
                return
            reads.check()
            self.set_progress_handler(reads.progress, 1)
            try:
                yield
            except sqlite3.OperationalError as exc:
                reads.raise_if_meter_interrupted(exc)
                raise
            finally:
                self.set_progress_handler(None, 0)

    def cursor(self, *args, **kwargs):
        kwargs.setdefault('factory', MeteredReadCursor)
        return super().cursor(*args, **kwargs)

    def executemany(self, *args):
        with self.metered_operation():
            return super().executemany(*args)


class MeteredReadCursor(SourceReadCursor):
    def execute(self, *args):
        with self.connection.metered_operation():
            return super().execute(*args)

    def fetchone(self):
        with self.connection.metered_operation():
            return super().fetchone()

    def fetchmany(self, *args):
        with self.connection.metered_operation():
            return super().fetchmany(*args)

    def fetchall(self):
        with self.connection.metered_operation():
            return super().fetchall()

    def __next__(self):
        with self.connection.metered_operation():
            return super().__next__()


@contextmanager
def source_read_window(window):
    if type(window) is not ReadWindow:
        raise ValueError('ORIGINAL_SOURCE_READ_WINDOW_REQUIRED')
    existing = current_source_read_meter()
    if existing is not None:
        parent=existing.window
        if (existing.window is not window and
                (window.max_rows>parent.max_rows or window.max_bytes!=parent.max_bytes
                 or window.max_vm_steps!=parent.max_vm_steps or window.deadline_ms!=parent.deadline_ms)):
            raise ValueError('SOURCE_READ_NESTED_WINDOW_REBIND_FORBIDDEN')
        # A host may select a smaller page or its next exact ordering key.
        # The original outer dispatch allowance remains the sole IO budget.
        existing.check()
        yield existing
        return
    meter = _SourceReadMeter(window)
    token = _SOURCE_READ_METER.set(meter)
    try:
        meter.check()
        yield meter
    except BaseException as exc:
        # Evidence is retained on all failure and interruption paths. No budget
        # credit, retry, Source grant or Journal effect is issued by this scope.
        try:
            exc.actual_read_cost = meter.snapshot()
        except (AttributeError, TypeError):
            pass
        raise
    finally:
        _SOURCE_READ_METER.reset(token)


READ_METADATA_SCHEMA = '''
CREATE TABLE IF NOT EXISTS message_read_state(ready INTEGER NOT NULL);
INSERT INTO message_read_state SELECT 0 WHERE NOT EXISTS(SELECT 1 FROM message_read_state);
CREATE TABLE IF NOT EXISTS message_read_metadata(
 message_id TEXT PRIMARY KEY, content_bytes INTEGER NOT NULL,
 content_sha256 TEXT NOT NULL, payload_hash TEXT NOT NULL,
 event_time_ms INTEGER NOT NULL, group_key TEXT NOT NULL,
 origin_metadata_json TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS message_read_order ON message_read_metadata(event_time_ms,message_id);
CREATE INDEX IF NOT EXISTS message_thread_read_order ON message_read_metadata(group_key,event_time_ms,message_id);
CREATE INDEX IF NOT EXISTS message_root_read_order ON message_read_metadata(json_extract(origin_metadata_json,'$.root_id'),event_time_ms,message_id);
'''
READ_METADATA_COLUMNS = (
    ('message_id','TEXT',0,1), ('content_bytes','INTEGER',1,0),
    ('content_sha256','TEXT',1,0), ('payload_hash','TEXT',1,0),
    ('event_time_ms','INTEGER',1,0), ('group_key','TEXT',1,0),
    ('origin_metadata_json','TEXT',1,0))


def _read_metadata_origin(origin):
    # Authenticated raw_content is body, not metadata. Never copy it into a
    # metadata query merely because it happened to live in origin_json.
    return {k: origin[k] for k in ('thread_id','root_id','parent_id','resources',
        'raw_content_type','hash_domain','authenticated_payload_hash') if k in origin}


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False)


def _hash(value):
    return hashlib.sha256(_json(value).encode()).hexdigest()


def _origin_identity(origin):
    # Authentication time belongs to the receive attempt, not event identity.
    # Preserve the first witness, and compare stable platform content/topology.
    return {k:v for k,v in origin.items() if k!='authenticated_at'}


def _same_origin(previous,current):
    previous,current=_origin_identity(previous),_origin_identity(current)
    business={'raw_content_type','raw_content','resources'}
    # Pre-C08 text receipts did not retain business content. An identical signed
    # payload hash/domain/topology still proves replay; do not rewrite history.
    if not business <= previous.keys():
        current={k:v for k,v in current.items() if k not in business}
    return previous==current


def _identifier(value):
    if (type(value) is not str or not 1 <= len(value) <= 256 or
            value in ('.', '..') or any(c in value for c in ('/', '\\')) or
            any(ord(c) < 32 for c in value)):
        raise ValueError('IDENTIFIER_INVALID')
    return value


# ---------------------------------------------------------------------------
# W19-REPORT-06: authorized report projection.
#
# ``REPORT_RECORD_FIELDS`` is the *literal* projection the original L1 read
# owner can produce from one exact verified row. It is closed on purpose: a
# granted name outside this map is a HOLD, never an invented value and never a
# silent drop, and no entry here is the private message body. There is no
# field-path argument anywhere on the read path, so no caller can ask for an
# arbitrary column.
# ---------------------------------------------------------------------------
REPORT_RECORD_FIELDS = frozenset((
    'source_ref', 'message_ref', 'chat_id', 'member_id', 'occurred_at',
    'message_revision', 'platform_revision', 'source_version', 'artifact_ref',
    'content_sha256'))


class ReportRecordRefused(PermissionError):
    """The exact read is not covered by the supplied grant. No body returned."""


class ReportRecordHold(PermissionError):
    """Original Owner evidence is missing, stale or changed. No body returned.

    This is a HOLD rather than a permission decision: no caller action can
    satisfy it except the original Owner supplying current issuer/anchor facts.
    """


@dataclass(frozen=True)
class AuthorizedReportRecord:
    """One exact authorized report slice of one archived L1 message.

    It carries no private body and no free-form mapping: ``fields`` is the
    granted projection as sorted ``(name, value)`` pairs, and ``source_anchor``
    is the exact original anchor object the grant was issued against. The
    actor and the data subject are separate fields and are never merged.
    """
    kind: str
    actor_id: str
    subject_member_id: str
    source_namespace: tuple
    source_ref: str
    message_ref: str
    fields: tuple
    source_anchor: object
    period_start: str
    period_end: str
    policy_ref: str
    policy_version: int
    grant_digest: str
    qualification: str


@dataclass(frozen=True)
class ShardNamespace:
    provider: str
    binding_id: str
    tenant_id: str
    app_id: str

    def __post_init__(self):
        for value in self.key:
            _identifier(value)

    @property
    def key(self):
        return (self.provider, self.binding_id, self.tenant_id, self.app_id)

    @classmethod
    def from_context(cls, ctx):
        b = ctx.binding
        return cls(b.provider, b.binding_id, b.tenant_id, b.app_id)


SCHEMA = """
CREATE TABLE shard_state(version INTEGER NOT NULL);
INSERT INTO shard_state VALUES(1);
CREATE TABLE messages(message_id TEXT PRIMARY KEY, chat_id TEXT NOT NULL,
 sender TEXT NOT NULL, content TEXT NOT NULL, artifact_ref TEXT,
 source_revision INTEGER, event_time_ms INTEGER, deleted INTEGER NOT NULL,
 representation TEXT NOT NULL, payload_hash TEXT NOT NULL);
CREATE TABLE raw_events(event_id TEXT PRIMARY KEY, payload_hash TEXT NOT NULL,
 payload_json TEXT NOT NULL, representation TEXT NOT NULL,
 normalization_status TEXT NOT NULL);
CREATE TABLE delivery_conflicts(event_id TEXT NOT NULL, payload_hash TEXT NOT NULL,
 payload_json TEXT NOT NULL, UNIQUE(event_id,payload_hash));
CREATE TABLE message_versions(event_id TEXT NOT NULL, message_id TEXT NOT NULL,
 payload_json TEXT NOT NULL, normalization_status TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS message_versions_by_message ON message_versions(message_id, normalization_status);
"""
SCHEMA += READ_METADATA_SCHEMA + 'UPDATE message_read_state SET ready=1;'

DELIVERY_INDEX_TABLES = {
    'event_routes': (
        ('event_id', 'TEXT', 0, 1),
        ('payload_hash', 'TEXT', 1, 0),
        ('shard_fingerprint', 'TEXT', 1, 0),
    ),
    'message_routes': (
        ('message_id', 'TEXT', 0, 1),
        ('shard_fingerprint', 'TEXT', 1, 0),
    ),
}

SHARD_TABLES = {
    'shard_state': (
        ('version', 'INTEGER', 1, 0),
    ),
    'messages': (
        ('message_id', 'TEXT', 0, 1),
        ('chat_id', 'TEXT', 1, 0),
        ('sender', 'TEXT', 1, 0),
        ('content', 'TEXT', 1, 0),
        ('artifact_ref', 'TEXT', 0, 0),
        ('source_revision', 'INTEGER', 0, 0),
        ('event_time_ms', 'INTEGER', 0, 0),
        ('deleted', 'INTEGER', 1, 0),
        ('representation', 'TEXT', 1, 0),
        ('payload_hash', 'TEXT', 1, 0),
    ),
    'raw_events': (
        ('event_id', 'TEXT', 0, 1),
        ('payload_hash', 'TEXT', 1, 0),
        ('payload_json', 'TEXT', 1, 0),
        ('representation', 'TEXT', 1, 0),
        ('normalization_status', 'TEXT', 1, 0),
    ),
    'delivery_conflicts': (
        ('event_id', 'TEXT', 1, 0),
        ('payload_hash', 'TEXT', 1, 0),
        ('payload_json', 'TEXT', 1, 0),
    ),
    'message_versions': (
        ('event_id', 'TEXT', 1, 0),
        ('message_id', 'TEXT', 1, 0),
        ('payload_json', 'TEXT', 1, 0),
        ('normalization_status', 'TEXT', 1, 0),
    ),
    'runtime_event_origins': (
        ('event_id', 'TEXT', 0, 1),
        ('message_id', 'TEXT', 1, 0),
        ('origin_hash', 'TEXT', 1, 0),
        ('origin_json', 'TEXT', 1, 0),
    ),
    'runtime_origin_conflicts': (
        ('event_id', 'TEXT', 1, 0),
        ('origin_hash', 'TEXT', 1, 0),
        ('origin_json', 'TEXT', 1, 0),
    ),
}


class ChatShardStore:
    """One approved root, namespace, and host source map. No permission database.

    authorize(ctx, source_ref, field) is the original fresh P4 read gate.
    authorize_ingest(ctx, source_ref) is the original INGEST gate, not a role name.
    The host must serialize close against active callers. SQLite transactions
    serialize same-shard writes; they do not span this store and a Controller.
    """
    PAYLOAD_FIELDS = frozenset(('source_ref', 'message_id', 'chat_id', 'sender',
        'content', 'artifact_ref', 'source_revision', 'event_time_ms', 'deleted',
        'representation'))

    # -- W19-TASK-04: one approved Task item -> one original L1 Task fact ----
    # The candidate item shape is closed on purpose. It has no slot for an
    # actor, requester, work, approval, issuer, hash or anchor chosen by a
    # caller: those are Host/Work facts, and a model-supplied value here would
    # be a second authority. ``item_sha256`` is the approved manifest hash, so
    # it is the only item field this writer compares against the grant.
    TASK_CANDIDATE_ITEM_FIELDS = frozenset((
        'item_id', 'task_ref', 'item_sha256', 'assignee_id', 'title',
        'temporal', 'acceptance_criteria', 'review_policy', 'recurrence_kind',
        'source_anchors'))
    TASK_TEMPORAL_FIELDS = frozenset(
        ('kind', 'raw', 'role', 'timezone', 'value'))
    TASK_TEMPORAL_KINDS = frozenset(
        ('UNSPECIFIED', 'WINDOW', 'DATE', 'INSTANT'))
    TASK_REVIEW_POLICIES = frozenset(('HUMAN', 'OBJECTIVE'))
    TASK_RECURRENCE_KINDS = frozenset((
        'NONE', 'FOLLOW_UP_EXISTING_TASK', 'INDEPENDENT_TASK_SERIES'))
    #: Provenance label of a host-created Task fact. It is never an SDK/Feishu
    #: message: no platform revision, no event time and no captured origin.
    TASK_CREATION_REPRESENTATION = 'HOST_TASK_CREATION'
    TASK_CREATION_SENDER = 'host:task-creation'
    CARD_FORM_INPUT_REPRESENTATION = 'HOST_CARD_FORM_INPUT'
    #: The Task snapshot version the original reader accepts. The creation edge
    #: used to write the *candidate* shape here, so every downstream transition
    #: answered ``TASK_V2_REQUIRED``; closing that gap (G15) is this constant and
    #: ``_task_v2_snapshot``/``_task_v2_temporal`` below - nothing else.
    TASK_V2_SCHEMA_VERSION = 2
    #: An approved item is confirmed by the approval that minted its grant.
    TASK_V2_CREATED_STATUS = 'CONFIRMED'
    #: The only candidate roles the v2 Task contract can express exactly.
    TASK_V2_ROLES = {'DUE': 'DEADLINE', 'DEADLINE': 'DEADLINE', 'START': 'START'}
    #: Precisions that must not carry an exact value.
    TASK_V2_BROAD = frozenset(('UNSPECIFIED', 'WINDOW'))

    def initialize_artifact_lifecycle(self, ctx, source_ref, *, guard):
        from xcsoa_runtime.evidence.l1.source_artifact_lifecycle import initialize
        return initialize(self, ctx, source_ref, guard=guard)

    def create_artifact_draft(self, ctx, source_ref, *, guard, max_bytes, **kwargs):
        from xcsoa_runtime.evidence.l1.source_artifact_lifecycle import create_draft
        return create_draft(self, ctx, source_ref, guard=guard, max_bytes=max_bytes, **kwargs)

    def transition_artifact(self, ctx, source_ref, *, guard, approve, **kwargs):
        from xcsoa_runtime.evidence.l1.source_artifact_lifecycle import transition
        return transition(self, ctx, source_ref, guard=guard, approve=approve, **kwargs)

    def artifact_versions(self, ctx, source_ref, *, artifact_id, version=None, current=False,
                          guard, include_bytes=False, expected_sha256=None):
        from xcsoa_runtime.evidence.l1.source_artifact_lifecycle import read_versions
        return read_versions(self, ctx, source_ref, artifact_id=artifact_id, version=version,
            current=current, guard=guard, include_bytes=include_bytes, expected_sha256=expected_sha256)

    def __init__(self, root, *, namespace, sources, authorize,
                 authorize_ingest=None, create=True, fault_hook=None):
        if type(namespace) is not ShardNamespace or not callable(authorize):
            raise ValueError('EXPLICIT_HOST_BINDING_REQUIRED')
        self.root = Path(root)
        if not self.root.is_absolute() or '..' in self.root.parts:
            raise ValueError('APPROVED_ABSOLUTE_ROOT_REQUIRED')
        self._no_symlinks(self.root)
        if create:
            try:
                self.root.mkdir(mode=0o700, exist_ok=False)
                self.root.chmod(0o700)
            except FileExistsError:
                self._no_symlinks(self.root)
                if not self.root.is_dir():
                    raise ValueError('SOURCE_UNAVAILABLE') from None
        if not self.root.is_dir():
            raise ValueError('SOURCE_UNAVAILABLE')
        stat = self.root.stat()
        if stat.st_uid != os.getuid():
            raise ValueError('SOURCE_UNAVAILABLE')
        self._root_identity = (stat.st_dev, stat.st_ino)
        self.namespace = namespace
        self._release_reads = ContextVar('l1_release_reads', default=None)
        self._sources = dict(sources)
        if not self._sources or len(set(self._sources.values())) != len(self._sources):
            raise ValueError('UNIQUE_CHAT_SOURCE_MAP_REQUIRED')
        for ref, chat in self._sources.items():
            # An alias is opaque and can contain path-looking text: it is never
            # interpolated into a filename. Only chat and namespace form the key.
            if type(ref) is not str or not ref or len(ref) > 256:
                raise ValueError('SOURCE_ALIAS_INVALID')
            _identifier(chat)
        self.authorize = authorize
        self.authorize_ingest = authorize_ingest
        self.fault_hook = fault_hook
        self.seed_opened = []
        self.opened = []
        self.connections_opened = self.connections_closed = 0
        self._active = set()
        self.closed = False

    @staticmethod
    def _no_symlinks(path):
        for part in (path, *path.parents):
            if part.is_symlink():
                raise ValueError('SYMLINK_REJECTED')

    def _path(self, ref):
        self._no_symlinks(self.root)
        stat = self.root.stat()
        if self._root_identity != (stat.st_dev, stat.st_ino):
            raise ValueError('ROOT_CHANGED')
        chat = self._sources[ref]
        path = self.root / (_hash([*self.namespace.key, chat]) + '.sqlite')
        self._no_symlinks(path)
        if path.parent != self.root:
            raise ValueError('PATH_SCOPE')
        return path

    @property
    def active_connections(self):
        return len(self._active)

    @contextmanager
    def _opened_connection(self, path, ref, mode, *, seed=False):
        if self.closed:
            raise ValueError('STORE_CLOSED')
        meter = current_source_read_meter()
        if meter is not None:
            meter.check()
        timeout = 30.0 if meter is None else max(0.001, min(0.05,
            (meter.window.deadline_ms/1000-time.time()) if meter.window.deadline_ms else 0.05))
        db = sqlite3.connect(path.as_uri() + '?mode=' + mode, uri=True, timeout=timeout,
                             factory=SourceReadConnection if meter or collecting() else sqlite3.Connection)
        if meter is not None:
            meter.cost['connections'] += 1
            db.set_progress_handler(meter.progress, 1)
        self._active.add(db)
        self.connections_opened += 1
        (self.seed_opened if seed else self.opened).append(ref)
        try:
            yield db
        except sqlite3.OperationalError as exc:
            if meter is not None:
                meter.raise_if_meter_interrupted(exc)
            raise
        finally:
            if db in self._active:
                try:
                    db.close()
                finally:
                    self._active.remove(db)
                    self.connections_closed += 1

    @contextmanager
    def _connection(self, ctx, ref, *, write=False, metadata_only=False):
        # The registered authorizer checks both field permissions against the same
        # live owner. Custom authorizers retain their individual field calls.
        batch = vars(type(self.authorize)).get('authorize_metadata_and_content')
        if not metadata_only and batch is not None:
            grant = batch(self.authorize, ctx, ref)
        else:
            grant = self.authorize(ctx, ref, 'metadata')
        if ShardNamespace.from_context(ctx) != self.namespace:
            raise ValueError('NAMESPACE_MISMATCH')
        path = self._path(ref)
        if not metadata_only and batch is None:
            grant = self.authorize(ctx, ref, 'content')
        if write:
            if self.authorize_ingest is None:
                raise ValueError('CAPABILITY_UNAVAILABLE')
            if self._sources[ref] != ctx.conversation_ref:
                raise ValueError('INGEST_SCOPE')
            self.authorize_ingest(ctx, ref)
        # ro/rw cannot create a missing shard. Hash filenames are not grants.
        with self._opened_connection(path, ref, 'rw' if write else 'ro') as db:
            yield db, grant

    def _fault(self, stage):
        if self.fault_hook is not None:
            self.fault_hook(stage)

    @staticmethod
    def _table_signature(db, table):
        return tuple(
            (r[1], r[2].upper(), r[3], r[5])
            for r in db.execute('PRAGMA table_info("' + table + '")').fetchall()
        )

    def _validate_delivery_index(self, index):
        self._no_symlinks(index)
        if not index.is_file():
            raise ValueError('HOLD_DELIVERY_INDEX_SCHEMA_MISMATCH')
        st = index.stat()
        if st.st_size == 0 or st.st_uid != os.getuid():
            raise ValueError('HOLD_DELIVERY_INDEX_SCHEMA_MISMATCH')
        try:
            with self._opened_connection(index, '__delivery_index__', 'ro', seed=True) as db:
                if db.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
                    raise ValueError('HOLD_DELIVERY_INDEX_SCHEMA_MISMATCH')
                names = {
                    r[0] for r in db.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                if names != set(DELIVERY_INDEX_TABLES):
                    raise ValueError('HOLD_DELIVERY_INDEX_SCHEMA_MISMATCH')
                for table, expected in DELIVERY_INDEX_TABLES.items():
                    if self._table_signature(db, table) != expected:
                        raise ValueError('HOLD_DELIVERY_INDEX_SCHEMA_MISMATCH')
        except sqlite3.DatabaseError as exc:
            raise ValueError('HOLD_DELIVERY_INDEX_SCHEMA_MISMATCH') from exc

    def _validate_shard(self, path, ref):
        self._no_symlinks(path)
        if not path.is_file():
            raise ValueError('HOLD_SHARD_SCHEMA_MISMATCH')
        st = path.stat()
        if st.st_size == 0 or st.st_uid != os.getuid():
            raise ValueError('HOLD_SHARD_SCHEMA_MISMATCH')
        artifact_tables = {
            'artifact_schema_state',
            'artifact_versions',
            'artifact_lifecycle_events',
        }
        from xcsoa_runtime.evidence.l1.source_message_resources import TABLES as resource_tables
        try:
            with self._opened_connection(path, ref, 'ro', seed=True) as db:
                if db.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
                    raise ValueError('HOLD_SHARD_SCHEMA_MISMATCH')
                names = {
                    r[0] for r in db.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                core = set(SHARD_TABLES)
                if not (core <= names and names <= (core | artifact_tables | resource_tables | canonical_parts.TABLES |
                        {'message_read_metadata','message_read_state'})):
                    raise ValueError('HOLD_SHARD_SCHEMA_MISMATCH')
                if names & canonical_parts.TABLES:
                    if not canonical_parts.TABLES <= names:
                        raise ValueError('HOLD_SHARD_SCHEMA_MISMATCH')
                    for name, statement in (('message_body_active', canonical_parts.ACTIVE_SCHEMA),
                                            ('message_body_parts', canonical_parts.PART_SCHEMA)):
                        actual = db.execute("SELECT sql FROM sqlite_master WHERE name=?", (name,)).fetchone()[0]
                        if actual != statement.replace(' IF NOT EXISTS', ''):
                            raise ValueError('HOLD_SHARD_SCHEMA_MISMATCH')
                if names & artifact_tables:
                    from xcsoa_runtime.evidence.l1.source_artifact_lifecycle import _require_schema
                    try:
                        _require_schema(db)
                    except ValueError as exc:
                        raise ValueError('HOLD_SHARD_SCHEMA_MISMATCH') from exc
                if names & resource_tables:
                    from xcsoa_runtime.evidence.l1.source_message_resources import require_schema
                    require_schema(db)
                for table, expected in SHARD_TABLES.items():
                    if self._table_signature(db, table) != expected:
                        raise ValueError('HOLD_SHARD_SCHEMA_MISMATCH')
                if ('message_read_metadata' in names and
                        self._table_signature(db,'message_read_metadata') != READ_METADATA_COLUMNS):
                    raise ValueError('HOLD_SHARD_SCHEMA_MISMATCH')
                if ('message_read_state' in names and
                        (self._table_signature(db,'message_read_state')!=(('ready','INTEGER',1,0),)
                         or db.execute('SELECT ready FROM message_read_state').fetchall() not in ([(0,)],[(1,)]))):
                    raise ValueError('HOLD_SHARD_SCHEMA_MISMATCH')
                rows = db.execute('SELECT version FROM shard_state').fetchall()
                if (len(rows) != 1 or type(rows[0][0]) is not int
                        or rows[0][0] < 1):
                    raise ValueError('HOLD_SHARD_SCHEMA_MISMATCH')
                bad_chat = db.execute(
                    'SELECT 1 FROM messages WHERE chat_id != ? LIMIT 1',
                    (self._sources[ref],),
                ).fetchone()
                if bad_chat is not None:
                    raise ValueError('HOLD_SHARD_SCHEMA_MISMATCH')
                return rows[0][0]
        except sqlite3.DatabaseError as exc:
            raise ValueError('HOLD_SHARD_SCHEMA_MISMATCH') from exc

    def provision_authenticated(self,ctx):
        """Create missing capture shards only after original P4 admission.

        This is not synthetic seeding, migration or a topology permission grant.
        Existing valid shards and delivery-index are preserved without clobber;
        schema mismatches or half-initialized files fail closed with HOLD.
        """
        if self.closed:
            raise ValueError('STORE_CLOSED')
        if ShardNamespace.from_context(ctx)!=self.namespace or self.authorize_ingest is None:
            raise ValueError('AUTHENTICATED_PROVISIONING_REQUIRED')
        for ref,chat in self._sources.items():
            if chat!=ctx.conversation_ref:raise ValueError('ONE_ADMITTED_CHAT_REQUIRED')
            if (self.authorize(ctx,ref,'metadata') is False
                    or self.authorize(ctx,ref,'content') is False
                    or self.authorize_ingest(ctx,ref) is False):
                raise PermissionError('AUTHENTICATED_PROVISIONING_DENIED')
        index=self.root/'delivery-index.sqlite';self._no_symlinks(index)
        paths={ref:self._path(ref) for ref in self._sources}
        dir_fd=os.open(str(self.root),os.O_RDONLY)
        try:
            fstat=os.fstat(dir_fd)
            if self._root_identity!=(fstat.st_dev,fstat.st_ino):
                raise ValueError('ROOT_CHANGED')
            acquire_file_lock(dir_fd)
            self._no_symlinks(index)
            index_exists=index.exists()
            if index_exists:
                self._validate_delivery_index(index)
            existing_versions={}
            for ref,path in paths.items():
                self._no_symlinks(path)
                if path.exists():
                    existing_versions[ref]=self._validate_shard(path,ref)
            if not index_exists:
                with self._opened_connection(index,'__delivery_index__','rwc',seed=True) as db:
                    index.chmod(0o600)
                    with db:
                        db.execute('BEGIN IMMEDIATE')
                        db.execute('CREATE TABLE event_routes(event_id TEXT PRIMARY KEY, payload_hash TEXT NOT NULL, shard_fingerprint TEXT NOT NULL)')
                        db.execute('CREATE TABLE message_routes(message_id TEXT PRIMARY KEY, shard_fingerprint TEXT NOT NULL)')
                        self._fault('provision_index_before_commit')
            self._fault('provision_after_index')
            topology={}
            for ref,path in paths.items():
                if ref in existing_versions:
                    version=existing_versions[ref]
                else:
                    with self._opened_connection(path,ref,'rwc',seed=True) as db:
                        path.chmod(0o600)
                        with db:
                            db.execute('BEGIN IMMEDIATE')
                            for stmt in SCHEMA.strip().split(';'):
                                stmt=stmt.strip()
                                if stmt:
                                    db.execute(stmt)
                            db.execute('CREATE TABLE runtime_event_origins(event_id TEXT PRIMARY KEY,message_id TEXT NOT NULL,origin_hash TEXT NOT NULL,origin_json TEXT NOT NULL)')
                            db.execute('CREATE TABLE runtime_origin_conflicts(event_id TEXT NOT NULL,origin_hash TEXT NOT NULL,origin_json TEXT NOT NULL,UNIQUE(event_id,origin_hash))')
                            self._fault('provision_shard_before_commit')
                    version=1
                topology[ref]=dict(path=path,namespace_fingerprint=_hash([*self.namespace.key,self._sources[ref]]),version=version)
            return topology
        finally:
            try:
                release_file_lock(dir_fd)
            finally:
                os.close(dir_fd)

    def seed_fixture(self, manifest, *, mode='REBUILD_ONLY'):
        """Explicit synthetic recipe; creates new shards, never touches old raw."""
        if (mode != 'REBUILD_ONLY' or type(manifest) is not dict or
                set(manifest) != {'synthetic_only', 'sources'} or
                manifest['synthetic_only'] is not True or
                self.namespace.provider != 'SYNTHETIC' or
                set(manifest['sources']) != set(self._sources)):
            raise ValueError('EXPLICIT_SYNTHETIC_MANIFEST_REQUIRED')
        prepared = {}
        for ref, rows in manifest['sources'].items():
            if type(rows) is not list:
                raise ValueError('FIXTURE_ROWS_INVALID')
            prepared[ref] = [self._payload(dict(row, source_ref=ref), seed=True)
                             for row in rows]
            if len({r['message_id'] for r in prepared[ref]}) != len(rows):
                raise ValueError('FIXTURE_DUPLICATE_MESSAGE')
            if self._path(ref).exists():
                raise ValueError('FIXTURE_OVERWRITE_REJECTED')
        message_ids = [row['message_id'] for rows in prepared.values() for row in rows]
        if len(set(message_ids)) != len(message_ids):
            raise ValueError('FIXTURE_CROSS_CHAT_MESSAGE_CONFLICT')
        topology = {}
        try:
            # Namespace-wide delivery identity index contains hashes only. It is
            # an ingestion index, never a Controller/runtime terminal table.
            index = self.root / 'delivery-index.sqlite'
            self._no_symlinks(index)
            if index.exists():
                raise ValueError('FIXTURE_OVERWRITE_REJECTED')
            with self._opened_connection(index, '__delivery_index__', 'rwc', seed=True) as db:
                index.chmod(0o600)
                db.execute('CREATE TABLE event_routes(event_id TEXT PRIMARY KEY, '
                           'payload_hash TEXT NOT NULL, shard_fingerprint TEXT NOT NULL)')
                db.execute('CREATE TABLE message_routes(message_id TEXT PRIMARY KEY, '
                           'shard_fingerprint TEXT NOT NULL)')
                with db:
                    for ref, rows in prepared.items():
                        fingerprint = _hash([*self.namespace.key, self._sources[ref]])
                        db.executemany('INSERT INTO message_routes VALUES(?,?)',
                            [(row['message_id'], fingerprint) for row in rows])
            for ref, rows in prepared.items():
                path = self._path(ref)
                with self._opened_connection(path, ref, 'rwc', seed=True) as db:
                    path.chmod(0o600)
                    db.executescript(SCHEMA)
                    with db:
                        for row in rows:
                            self._replace(db, row)
                        self._fault('seed_before_commit')
                topology[ref] = dict(path=path, namespace_fingerprint=
                    _hash([*self.namespace.key, self._sources[ref]]), version=1)
        except BaseException:
            self.close()  # partial new fixture remains for failure evidence
            raise
        return topology

    def _payload(self, payload, *, seed=False):
        if type(payload) is not dict or set(payload) != self.PAYLOAD_FIELDS:
            raise ValueError('PAYLOAD_SCHEMA')
        p = dict(payload)
        for field in ('message_id', 'chat_id', 'sender'):
            _identifier(p[field])
        if p['source_ref'] not in self._sources or self._sources[p['source_ref']] != p['chat_id']:
            raise ValueError('SOURCE_CHAT_MISMATCH')
        if type(p['content']) is not str or len(p['content']) > 1_000_000:
            raise ValueError('CONTENT_INVALID')
        if p['artifact_ref'] is not None:
            _identifier(p['artifact_ref'])
        for field in ('source_revision', 'event_time_ms'):
            if p[field] is not None and (type(p[field]) is not int or p[field] < 0):
                raise ValueError('SOURCE_ORDER_INVALID')
        if type(p['deleted']) is not bool or p['representation'] != (
                'LEGACY_NORMALIZED_ONLY' if seed else 'SDK_NORMALIZED'):
            raise ValueError('REPRESENTATION_INVALID')
        return p

    @staticmethod
    def _replace(db, p):
        payload_hash = _hash(p)
        db.execute('INSERT OR REPLACE INTO messages VALUES(?,?,?,?,?,?,?,?,?,?)',
            (p['message_id'], p['chat_id'], p['sender'], p['content'],
             p['artifact_ref'], p['source_revision'], p['event_time_ms'],
             int(p['deleted']), p['representation'], payload_hash))
        raw = canonical_parts.large_body_bytes(p['content']) if not p['deleted'] else None
        if raw is not None:
            canonical_parts.publish(db, p, raw, payload_hash)
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='message_read_metadata'").fetchone():
            old = db.execute('SELECT origin_metadata_json FROM message_read_metadata WHERE message_id=?',
                             (p['message_id'],)).fetchone()
            origin = json.loads(old[0]) if old else {}
            group = origin.get('thread_id') or origin.get('root_id') or p['message_id']
            db.execute('INSERT OR REPLACE INTO message_read_metadata VALUES(?,?,?,?,?,?,?)',
                (p['message_id'], len(p['content'].encode('utf-8')),
                 hashlib.sha256(p['content'].encode('utf-8')).hexdigest(), payload_hash,
                 p['event_time_ms'] if p['event_time_ms'] is not None else -1, group, _json(origin)))

    @staticmethod
    def _version(db):
        return db.execute('SELECT version FROM shard_state').fetchone()[0]

    def metadata(self, ctx, source_ref):
        with self._connection(ctx, source_ref, metadata_only=True) as (db, _):
            return self._metadata_at(db, source_ref)

    def _metadata_at(self, db, source_ref):
        return dict(source_ref=source_ref, version=self._version(db),
            namespace_fingerprint=_hash([*self.namespace.key, self._sources[source_ref]]))

    def search(self, ctx, source_ref, query):
        if type(query) is not str or not 1 <= len(query) <= 256:
            raise ValueError('QUERY_INVALID')
        from skill_registry import tokenize_l4_search_query
        terms = tokenize_l4_search_query(query) or [query.lower()]
        with self._connection(ctx, source_ref) as (db, grant):
            db.execute('BEGIN')  # version and body belong to one read snapshot
            version = self._version(db)
            rows = db.execute('SELECT message_id,content,artifact_ref FROM messages '
                "WHERE chat_id=? AND deleted=0 AND message_id NOT LIKE 'inbound-%'",
                (self._sources[source_ref],)).fetchall()
            self._fault('read_body')
        rows = [dict(message_ref=r[0], excerpt=r[1], artifact_ref=r[2])
                for r in rows if any(t.lower() in r[1].lower() for t in terms)]
        return dict(status='FOUND' if rows else 'NOT_FOUND', source_ref=source_ref,
            version=version, coverage='complete_for_this_query_in_this_shard_only',
            query=query, rows=rows, grant=grant)

    def input_text(self, ctx, source_ref, message_ref):
        with self._connection(ctx, source_ref) as (db, _):
            row = db.execute('SELECT content FROM messages WHERE message_id=? AND deleted=0',
                             (message_ref,)).fetchone()
        if row is None:
            raise ValueError('INPUT_MISSING')
        return row[0]

    def search_current_thread(self,ctx,source_ref,query):
        """Prefer the authenticated working Thread inside the original P4 shard.

        No arbitrary Thread argument, new ACL, parent-only inference or global
        index. Deictic misses stay local; an absent PDF in this Thread must not
        silently become a PDF from a different conversation in the same group.
        """
        if type(query) is not str or not 1 <= len(query) <= 256:
            raise ValueError('QUERY_INVALID')
        message=ctx.envelope.message
        thread=getattr(message,'thread_id',None);root=getattr(message,'root_id',None)
        if ctx.chat_type!='group' or not (thread or root):return None
        from skill_registry import tokenize_l4_search_query
        terms=tokenize_l4_search_query(query) or [query.lower()]
        from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern
        deictic=bool(get_compiled_pattern('l1_shard_grammar', 'deictic_regex').search(query))
        wants_pdf='pdf' in query.lower()
        wants_image=bool(get_compiled_pattern('l1_shard_grammar', 'image_media_regex').search(query))
        wants_file=bool(get_compiled_pattern('l1_shard_grammar', 'file_media_regex').search(query))
        with self._connection(ctx,source_ref) as (db,grant):
            db.execute('BEGIN')
            version=self._version(db)
            rows=db.execute('SELECT m.message_id,m.content,m.artifact_ref,m.event_time_ms,o.origin_json '
                'FROM messages m JOIN runtime_event_origins o ON o.rowid=('
                'SELECT o2.rowid FROM runtime_event_origins o2 JOIN raw_events r ON r.event_id=o2.event_id '
                "WHERE o2.message_id=m.message_id AND r.normalization_status='APPLIED' ORDER BY o2.rowid DESC LIMIT 1) "
                'WHERE m.chat_id=? AND m.deleted=0 ORDER BY m.event_time_ms DESC,m.message_id',
                (ctx.conversation_ref,)).fetchall()
            self._fault('read_body')
        selected=[]
        for mid,content,artifact,event_time,raw_origin in rows:
            origin=json.loads(raw_origin)
            same=(origin.get('thread_id')==thread if thread else False)
            if not same and root and (not thread or not origin.get('thread_id')):
                same=origin.get('root_id')==root or mid==root
            if not same or (deictic and mid==message.message_id):continue
            resources=origin.get('resources',[])
            if deictic and wants_pdf:
                match=any(r['type']=='file' and r['file_name'].lower().endswith('.pdf') for r in resources)
            elif deictic and wants_image:match=any(r['type']=='image' for r in resources)
            elif deictic and wants_file:match=bool(resources)
            else:match=deictic or any(t.lower() in content.lower() for t in terms)
            if match:selected.append(dict(message_ref=mid,excerpt=content,artifact_ref=artifact,
                resources=resources,event_time_ms=event_time))
        return dict(status='FOUND' if selected else 'NOT_FOUND',source_ref=source_ref,version=version,
            coverage='authorized_current_thread_only',selection='CURRENT_THREAD_FIRST',
            query=query,rows=selected,grant=grant,deictic=deictic)

    def message_refs(self, ctx, source_ref):
        """Authorized metadata snapshot for a host-selected source, never a global index."""
        with self._connection(ctx, source_ref, metadata_only=True) as (db, _):
            db.execute('BEGIN')
            version = self._version(db)
            rows = db.execute('SELECT message_id,sender,source_revision,event_time_ms '
                              'FROM messages WHERE deleted=0 ORDER BY message_id').fetchall()
            return dict(source_ref=source_ref, source_version=version,
                rows=[dict(message_ref=r[0],member_id=r[1],message_revision=r[2],event_time_ms=r[3]) for r in rows],
                coverage='complete_current_messages_in_this_authorized_shard_only')

    # Keyset pagination is on the exact ORDER BY key, so a caller can resume
    # without re-reading rows and without an OFFSET that can shift underneath.
    # NULL event_time_ms sorts as -1: deterministic, stable, and still ordered
    # before every real timestamp.
    _ANCHOR_ORDER = 'COALESCE(m.event_time_ms,-1) ASC, m.message_id ASC'

    @staticmethod
    def _anchor_cursor(after):
        if after is None:
            return None, None
        if type(after) not in (tuple, list) or len(after) != 2:
            raise ValueError('ANCHOR_CURSOR_INVALID')
        cursor_time, cursor_ref = after
        if type(cursor_time) is not int or cursor_time < -1:
            raise ValueError('ANCHOR_CURSOR_INVALID')
        if type(cursor_ref) is not str or not 1 <= len(cursor_ref) <= 256:
            raise ValueError('ANCHOR_CURSOR_INVALID')
        return cursor_time, cursor_ref

    def prepare_read_metadata(self, ctx, source_ref, *, window):
        """Explicit, bounded old-shard backfill under the original write owner.

        There is no read-path migration. Each committed row is rebuildable
        metadata. A crash rolls the batch back; missing or stale rows continue
        to withhold pages instead of reverting to a whole-thread body read.
        """
        with source_read_window(window) as meter:
            with self._connection(ctx, source_ref, write=True) as (db, _):
                with db:
                    db.execute('BEGIN IMMEDIATE')
                    for stmt in READ_METADATA_SCHEMA.split(';'):
                        if stmt.strip(): db.execute(stmt)
                    candidates = db.execute(
                        'SELECT m.message_id,length(CAST(m.content AS BLOB)) FROM messages m '
                        'LEFT JOIN message_read_metadata d ON d.message_id=m.message_id '
                        'WHERE d.message_id IS NULL OR d.payload_hash!=m.payload_hash '
                        'ORDER BY m.message_id LIMIT ?', (window.max_rows,)).fetchall()
                    meter.cost['metadata_rows'] += len(candidates)
                    for mid, size in candidates:
                        meter.admit_message(source_ref,mid)
                        meter.reserve(size)
                        self._fault('read_metadata_after_reserve_before_body')
                        row = db.execute('SELECT content,payload_hash,event_time_ms FROM messages '
                                         'WHERE message_id=?', (mid,)).fetchone()
                        raw = row[0].encode('utf-8')
                        meter.opened_message(source_ref,mid)
                        meter.cost['body_rows'] += 1
                        meter.cost['body_bytes'] += len(raw)
                        if len(raw) != size:
                            raise SourceReadWindowError('SOURCE_CHANGED', meter.snapshot())
                        origin = {}
                        if db.execute("SELECT 1 FROM sqlite_master WHERE name='runtime_event_origins'").fetchone():
                            o = db.execute('SELECT o.rowid,length(CAST(origin_json AS BLOB)) FROM runtime_event_origins o '
                                'JOIN raw_events r USING(event_id) WHERE o.message_id=? '
                                "AND r.normalization_status='APPLIED' ORDER BY o.rowid DESC LIMIT 1", (mid,)).fetchone()
                            if o:
                                # Legacy origin_json includes raw_content. It
                                # is a charged body read during explicit migration.
                                meter.reserve(o[1]+1)
                                origin_raw=db.execute('SELECT substr(CAST(origin_json AS BLOB),1,?) '
                                    'FROM runtime_event_origins WHERE rowid=?',(o[1]+1,o[0])).fetchone()[0]
                                meter.cost['body_rows'] += 1
                                meter.cost['body_bytes'] += len(origin_raw)
                                if len(origin_raw)!=o[1]:
                                    raise SourceReadWindowError('SOURCE_CHANGED',meter.snapshot())
                                origin = _read_metadata_origin(json.loads(origin_raw))
                        db.execute('INSERT OR REPLACE INTO message_read_metadata VALUES(?,?,?,?,?,?,?)',
                            (mid, size, hashlib.sha256(raw).hexdigest(), row[1],
                             row[2] if row[2] is not None else -1,
                             origin.get('thread_id') or origin.get('root_id') or mid, _json(origin)))
                        self._fault('read_metadata_backfill_row')
                    missing = db.execute('SELECT 1 FROM messages m LEFT JOIN message_read_metadata d '
                        'ON d.message_id=m.message_id WHERE d.message_id IS NULL OR '
                        'd.payload_hash!=m.payload_hash LIMIT 1').fetchone()
                    db.execute('UPDATE message_read_state SET ready=?',(int(missing is None),))
            return dict(schema='L1_READ_METADATA_V1', ready=missing is None,
                        rows_backfilled=len(candidates), actual_cost=meter.snapshot())

    @staticmethod
    def _require_read_metadata(db):
        tables = {
            r[0] for r in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name IN ('message_read_metadata','message_read_state')"
            ).fetchall()
        }
        if 'message_read_metadata' not in tables:
            raise SourceReadWindowError('SOURCE_READ_METADATA_UNAVAILABLE')
        if ChatShardStore._table_signature(db,'message_read_metadata')!=READ_METADATA_COLUMNS:
            raise SourceReadWindowError('SOURCE_READ_METADATA_UNAVAILABLE')
        if 'message_read_state' not in tables:
            raise SourceReadWindowError('SOURCE_READ_METADATA_INCOMPLETE')
        if db.execute('SELECT ready FROM message_read_state').fetchall()!=[(1,)]:
            raise SourceReadWindowError('SOURCE_READ_METADATA_INCOMPLETE')

    def current_group_position(self, ctx, source_ref):
        """Prove one signed group position from its exact retained root metadata."""
        msg = ctx.envelope.message
        if ctx.chat_type != 'group':
            return None
        if not (msg.thread_id or msg.root_id or msg.parent_id):
            return (ctx.conversation_ref, None, None)
        root = msg.root_id or (msg.message_id if msg.thread_id and not msg.parent_id else None)
        if not root or msg.parent_id and not msg.root_id:
            return None
        with self._connection(ctx, source_ref, metadata_only=True) as (db, _):
            db.execute('BEGIN')
            self._require_read_metadata(db)
            row = db.execute('SELECT d.origin_metadata_json FROM message_read_metadata d '
                'JOIN messages m USING(message_id) WHERE d.message_id=? AND m.chat_id=? '
                'AND m.deleted=0 AND d.payload_hash=m.payload_hash LIMIT 1',
                (root, ctx.conversation_ref)).fetchone()
            meter = current_source_read_meter()
            if meter is not None:
                meter.cost['metadata_rows'] += int(row is not None)
            if row is None:
                return None
            origin = json.loads(row[0])
            if (origin.get('parent_id') or origin.get('root_id') not in (None, root)
                    or msg.thread_id and origin.get('thread_id') and msg.thread_id != origin['thread_id']):
                return None
            return (ctx.conversation_ref, msg.thread_id or origin.get('thread_id'), root)

    def proven_topic_position(self, ctx, source_ref):
        """Resolve group position, falling back to shard-proven thread/root when ancient root post predates shard."""
        exact = self.current_group_position(ctx, source_ref)
        if exact is not None or ctx.chat_type != 'group':
            return exact
        msg = ctx.envelope.message
        root = msg.root_id or (msg.message_id if msg.thread_id and not msg.parent_id else None)
        if (not root or (msg.parent_id and not msg.root_id)
                or getattr(msg, 'payload_hash_domain', None) != 'PLATFORM_BODY_BYTES_SHA256'):
            return None
        _identifier(root)
        with self._connection(ctx, source_ref, metadata_only=True) as (db, _):
            db.execute('BEGIN')
            self._require_read_metadata(db)
            proving = db.execute(
                "SELECT d.origin_metadata_json FROM message_read_metadata d "
                "JOIN messages m USING(message_id) "
                "WHERE m.chat_id=? AND m.deleted=0 AND d.payload_hash=m.payload_hash "
                "AND (d.message_id=? OR json_extract(d.origin_metadata_json,'$.root_id')=?) "
                "ORDER BY m.rowid DESC LIMIT 1",
                (ctx.conversation_ref, root, root),
            ).fetchone()
            meter = current_source_read_meter()
            if meter is not None:
                meter.cost['metadata_rows'] += int(proving is not None)
            if proving is None:
                return None
            p_orig = json.loads(proving[0])
            p_thread = p_orig.get('thread_id')
            if msg.thread_id and p_thread and msg.thread_id != p_thread:
                return None
            return (ctx.conversation_ref, msg.thread_id or p_thread, root)

    _ARCHIVE_CONTENT_TYPES = frozenset(('text', 'post', 'file', 'image'))

    def archive_message_page(self, ctx, source_ref, *, before, limit, allow, include_attachments=True):
        """A bounded domain page for F0 candidate selection, without a plaintext SELECT."""
        if type(before) is not int or not 0 <= before < 2**63 or not 1 <= limit <= 32:
            raise ValueError('ARCHIVE_PAGE_BOUND')
        meter = current_source_read_meter()
        with self._connection(ctx, source_ref, metadata_only=True) as (db, _):
            db.execute('BEGIN')
            self._require_read_metadata(db)
            artifact_clause = '' if include_attachments else ' AND m.artifact_ref IS NULL'
            rows = db.execute('SELECT m.rowid,m.message_id,m.sender,d.content_sha256,d.origin_metadata_json '
                'FROM messages m JOIN message_read_metadata d USING(message_id) '
                'WHERE m.rowid<? AND m.chat_id=? AND m.deleted=0' + artifact_clause + ' '
                'AND m.payload_hash=d.payload_hash ORDER BY m.rowid DESC LIMIT ?',
                (before or 2**63-1, ctx.conversation_ref, limit+1)).fetchall()
            meter.cost['metadata_rows'] += len(rows)
            meter.candidate_rows = getattr(meter,'candidate_rows',0) + min(limit,len(rows))
            meter.reserve(sum(len(metadata.encode())+len(mid.encode())+len(author.encode())+len(sha)+8
                              for _,mid,author,sha,metadata in rows))
            allowed_types = self._ARCHIVE_CONTENT_TYPES if include_attachments else frozenset(('text',))
            eligible = {}
            for _, mid, author, checksum, metadata in rows[:limit]:
                origin = json.loads(metadata)
                if origin.get('raw_content_type') not in allowed_types or not origin.get('authenticated_payload_hash'):
                    continue
                record = dict(message_ref=mid, member_id=author, origin=origin, chat_id=ctx.conversation_ref,
                    binding_id=self.namespace.binding_id, app_id=self.namespace.app_id, tenant_id=self.namespace.tenant_id)
                if allow(ctx, record):
                    eligible[mid] = checksum
            return eligible, rows[limit-1][0] if len(rows) > limit else None

    def archive_plaintext(self, ctx, source_ref, message_ref, *, allow, include_attachments=True):
        """Check registered scope against retained origin metadata before opening historical text."""
        from xcsoa_runtime.auth import ArchiveReadDenied
        _identifier(message_ref)
        with self._connection(ctx, source_ref) as (db, _):
            db.execute('BEGIN')
            self._require_read_metadata(db)
            artifact_clause = '' if include_attachments else ' AND m.artifact_ref IS NULL'
            record = db.execute('SELECT m.sender,d.origin_metadata_json FROM messages m '
                'JOIN message_read_metadata d USING(message_id) WHERE m.message_id=? AND m.chat_id=? '
                'AND m.deleted=0' + artifact_clause + ' AND m.payload_hash=d.payload_hash',
                (message_ref, ctx.conversation_ref)).fetchone()
            meter = current_source_read_meter()
            if meter is not None:
                meter.cost['metadata_rows'] += int(record is not None)
            if not record:
                raise ArchiveReadDenied('ARCHIVE_SOURCE_UNAVAILABLE')
            origin = json.loads(record[1])
            candidate = dict(message_ref=message_ref, member_id=record[0], origin=origin,
                chat_id=ctx.conversation_ref, binding_id=self.namespace.binding_id,
                app_id=self.namespace.app_id, tenant_id=self.namespace.tenant_id)
            allowed_types = self._ARCHIVE_CONTENT_TYPES if include_attachments else frozenset(('text',))
            if (origin.get('raw_content_type') not in allowed_types or not origin.get('authenticated_payload_hash')
                    or not allow(ctx, candidate)):
                raise ArchiveReadDenied('ARCHIVE_SOURCE_UNAVAILABLE')
            row = self._message_at(db, source_ref, message_ref)
            if not row or row['archival_status'] != 'STORED':
                raise ArchiveReadDenied('ARCHIVE_SOURCE_UNAVAILABLE')
            return dict(row, origin=origin)

    def current_topic_text_metadata(self, ctx, source_ref, *, include_attachments=True):
        """Bounded metadata from the signed thread and its root, before any body read."""
        msg = ctx.envelope.message
        if ctx.chat_type != 'group' or not (msg.thread_id or msg.root_id):
            raise PermissionError('CURRENT_GROUP_TOPIC_REQUIRED')
        selected = {}
        allowed_types = self._ARCHIVE_CONTENT_TYPES if include_attachments else frozenset(('text', 'post'))
        artifact_clause = '' if include_attachments else ' AND m.artifact_ref IS NULL'
        min_bytes = 0 if include_attachments else 1
        with self._connection(ctx, source_ref, metadata_only=True) as (db, _):
            db.execute('BEGIN')
            self._require_read_metadata(db)
            for axis in dict.fromkeys((msg.thread_id, msg.root_id)):
                if not axis:
                    continue
                rows = db.execute('SELECT d.message_id,d.content_sha256,d.event_time_ms,d.origin_metadata_json '
                    'FROM message_read_metadata d JOIN messages m USING(message_id) WHERE d.group_key=? '
                    'AND m.chat_id=? AND m.deleted=0' + artifact_clause + ' AND d.payload_hash=m.payload_hash '
                    'AND d.content_bytes BETWEEN ? AND 16384 ORDER BY d.event_time_ms DESC,d.message_id DESC LIMIT 31',
                    (axis, ctx.conversation_ref, min_bytes)).fetchall()
                meter = current_source_read_meter()
                if meter is not None:
                    meter.cost['metadata_rows'] += len(rows)
                for mid, checksum, stamp, schema in rows:
                    origin = json.loads(schema)
                    thread, root = origin.get('thread_id'), origin.get('root_id')
                    if (origin.get('raw_content_type') not in allowed_types
                            or msg.thread_id and thread and thread != msg.thread_id
                            or msg.root_id and root and root != msg.root_id):
                        continue
                    if mid == msg.root_id and origin.get('parent_id'):
                        continue
                    if mid == msg.root_id or thread and thread == msg.thread_id or root and root == msg.root_id:
                        selected[mid] = (stamp, checksum)
            if msg.root_id:
                # The recent-page LIMIT must never evict the original root.
                # Probe its exact primary key under this same metadata READ,
                # chat and transaction; do not scan or select any plaintext.
                row = db.execute('SELECT d.message_id,d.content_sha256,d.event_time_ms,d.origin_metadata_json '
                    'FROM message_read_metadata d JOIN messages m USING(message_id) WHERE d.message_id=? '
                    'AND m.chat_id=? AND m.deleted=0' + artifact_clause + ' AND d.payload_hash=m.payload_hash '
                    'AND d.content_bytes BETWEEN ? AND 16384 LIMIT 1',
                    (msg.root_id, ctx.conversation_ref, min_bytes)).fetchone()
                if row is not None:
                    if meter is not None:
                        meter.cost['metadata_rows'] += 1
                    mid, checksum, stamp, schema = row
                    origin = json.loads(schema)
                    if (origin.get('raw_content_type') in allowed_types and not origin.get('parent_id')
                            and origin.get('root_id') in (None, mid)
                            and (not msg.thread_id or not origin.get('thread_id') or origin['thread_id'] == msg.thread_id)):
                        selected[mid] = (stamp, checksum)
        return [(mid, fact[1]) for mid, fact in sorted(selected.items(), key=lambda item: (item[1][0], item[0]))]

    def current_topic_multi_roots_metadata(self, ctx, thread_id, root_id=None, limit=64, *, source_ref='chat-current', include_attachments=True):
        """Read all roots and replies under the same thread_id (keyed by message_id, never overwriting roots)."""
        if ctx.chat_type != 'group' or not (thread_id or root_id):
            raise PermissionError('CURRENT_GROUP_TOPIC_REQUIRED')
        if type(limit) is not int or not 1 <= limit <= 128:
            raise ValueError('TOPIC_METADATA_LIMIT_INVALID')
        allowed_types = self._ARCHIVE_CONTENT_TYPES if include_attachments else frozenset(('text', 'post'))
        artifact_clause = '' if include_attachments else ' AND m.artifact_ref IS NULL'
        min_bytes = 0 if include_attachments else 1
        selected = {}
        with self._connection(ctx, source_ref, metadata_only=True) as (db, _):
            db.execute('BEGIN')
            self._require_read_metadata(db)
            meter = current_source_read_meter()

            def _ingest_rows(rows):
                if meter is not None:
                    meter.cost['metadata_rows'] += len(rows)
                for mid, sender, checksum, stamp, schema in rows:
                    origin = json.loads(schema)
                    r_thread = origin.get('thread_id')
                    r_root = origin.get('root_id')
                    r_parent = origin.get('parent_id')
                    if origin.get('raw_content_type') not in allowed_types:
                        continue
                    if thread_id and r_thread and r_thread != thread_id:
                        continue
                    if not thread_id and root_id and r_root and r_root != root_id and mid != root_id:
                        continue
                    orig_create = (
                        origin.get('origin_create_time_ms')
                        or origin.get('message_create_time_ms')
                        or origin.get('create_time_ms')
                        or stamp
                    )
                    if not isinstance(orig_create, int):
                        orig_create = int(stamp or 0)
                    is_root = bool(
                        (r_root is None and not r_parent)
                        or (r_root == mid)
                        or (root_id and mid == root_id and not r_parent)
                    )
                    effective_root = mid if is_root else (r_root or root_id or mid)
                    selected[mid] = dict(
                        message_id=mid,
                        sender=sender,
                        content_sha256=checksum,
                        event_time_ms=int(stamp or 0),
                        origin_create_time_ms=orig_create,
                        thread_id=r_thread,
                        root_id=r_root,
                        effective_root_id=effective_root,
                        parent_id=r_parent,
                        raw_content_type=origin.get('raw_content_type'),
                        is_root=is_root,
                        has_resources=bool(origin.get('resources')),
                    )

            if thread_id:
                rows = db.execute(
                    "SELECT d.message_id,m.sender,d.content_sha256,d.event_time_ms,d.origin_metadata_json "
                    "FROM message_read_metadata d JOIN messages m USING(message_id) "
                    "WHERE (d.group_key=? OR json_extract(d.origin_metadata_json,'$.thread_id')=?) "
                    "AND m.chat_id=? AND m.deleted=0" + artifact_clause + " AND d.payload_hash=m.payload_hash "
                    "AND d.content_bytes BETWEEN ? AND 16384 ORDER BY d.event_time_ms DESC,d.message_id DESC LIMIT ?",
                    (thread_id, thread_id, ctx.conversation_ref, min_bytes, limit),
                ).fetchall()
                _ingest_rows(rows)
            if root_id:
                r_rows = db.execute(
                    "SELECT d.message_id,m.sender,d.content_sha256,d.event_time_ms,d.origin_metadata_json "
                    "FROM message_read_metadata d JOIN messages m USING(message_id) "
                    "WHERE (d.message_id=? OR d.group_key=? OR json_extract(d.origin_metadata_json,'$.root_id')=?) "
                    "AND m.chat_id=? AND m.deleted=0" + artifact_clause + " AND d.payload_hash=m.payload_hash "
                    "AND d.content_bytes BETWEEN ? AND 16384 ORDER BY d.event_time_ms DESC,d.message_id DESC LIMIT ?",
                    (root_id, root_id, root_id, ctx.conversation_ref, min_bytes, limit),
                ).fetchall()
                _ingest_rows(r_rows)
            # Also resolve exact primary-key roots referenced by replies under this thread_id
            missing_roots = {
                item['root_id'] for item in selected.values()
                if item.get('root_id') and item['root_id'] not in selected
            }
            for mroot in sorted(missing_roots)[:16]:
                row = db.execute(
                    "SELECT d.message_id,m.sender,d.content_sha256,d.event_time_ms,d.origin_metadata_json "
                    "FROM message_read_metadata d JOIN messages m USING(message_id) "
                    "WHERE d.message_id=? AND m.chat_id=? AND m.deleted=0" + artifact_clause + " AND d.payload_hash=m.payload_hash "
                    "AND d.content_bytes BETWEEN ? AND 16384 LIMIT 1",
                    (mroot, ctx.conversation_ref, min_bytes),
                ).fetchone()
                if row is not None:
                    _ingest_rows([row])
        return sorted(
            selected.values(),
            key=lambda it: (it['origin_create_time_ms'], 0 if it['is_root'] else 1, it['message_id']),
        )

    def current_group_chat_metadata(self, ctx, *, since_ms, limit=40, include_topics=True, source_ref='chat-current'):
        """Bounded same-group read-only metadata index, ONLY for explicit cross-topic whole-group queries."""
        if ctx.chat_type != 'group':
            raise PermissionError('CURRENT_GROUP_CHAT_REQUIRED')
        if type(since_ms) is not int or since_ms < 0 or type(limit) is not int or not 1 <= limit <= 64:
            raise ValueError('GROUP_CHAT_METADATA_BOUND_INVALID')
        topic_clause = (
            "" if include_topics else
            " AND json_extract(d.origin_metadata_json,'$.thread_id') IS NULL"
            " AND json_extract(d.origin_metadata_json,'$.root_id') IS NULL"
        )
        out = []
        with self._connection(ctx, source_ref, metadata_only=True) as (db, _):
            db.execute('BEGIN')
            self._require_read_metadata(db)
            rows = db.execute(
                "SELECT d.message_id,m.sender,d.content_sha256,d.event_time_ms,d.origin_metadata_json "
                "FROM message_read_metadata d JOIN messages m USING(message_id) "
                "WHERE m.chat_id=? AND m.deleted=0 AND d.event_time_ms>=? AND d.payload_hash=m.payload_hash "
                "AND d.content_bytes BETWEEN 0 AND 16384" + topic_clause + " "
                "ORDER BY d.event_time_ms DESC,d.message_id DESC LIMIT ?",
                (ctx.conversation_ref, since_ms, limit),
            ).fetchall()
            meter = current_source_read_meter()
            if meter is not None:
                meter.cost['metadata_rows'] += len(rows)
            for mid, sender, checksum, stamp, schema in rows:
                origin = json.loads(schema)
                if origin.get('raw_content_type') not in self._ARCHIVE_CONTENT_TYPES:
                    continue
                orig_create = (
                    origin.get('origin_create_time_ms')
                    or origin.get('message_create_time_ms')
                    or origin.get('create_time_ms')
                    or stamp
                )
                if not isinstance(orig_create, int):
                    orig_create = int(stamp or 0)
                out.append(dict(
                    message_id=mid,
                    sender=sender,
                    content_sha256=checksum,
                    event_time_ms=int(stamp or 0),
                    origin_create_time_ms=orig_create,
                    thread_id=origin.get('thread_id'),
                    root_id=origin.get('root_id'),
                    parent_id=origin.get('parent_id'),
                    raw_content_type=origin.get('raw_content_type'),
                    has_resources=bool(origin.get('resources')),
                ))
        out.sort(key=lambda it: (it['origin_create_time_ms'], it['message_id']))
        return out

    @staticmethod
    def _query_shard_resource_rows(db, rev_col, *, chat_id, root_id, thread_id, before, limit, author_ids):
        has_res_sql = (
            "AND json_type(d.origin_metadata_json,'$.resources')='array' "
            "AND json_array_length(d.origin_metadata_json,'$.resources')>0 "
        )
        sender_sql = ""
        sender_params = ()
        if author_ids:
            placeholders = ",".join("?" for _ in author_ids)
            sender_sql = f"AND m.sender IN ({placeholders}) "
            sender_params = tuple(author_ids)
        if root_id is not None:
            return db.execute(
                f"SELECT m.rowid,m.message_id,m.sender,{rev_col},d.content_sha256,d.event_time_ms,"
                "d.origin_metadata_json,m.artifact_ref "
                "FROM message_read_metadata d JOIN messages m USING(message_id) "
                "WHERE (json_extract(d.origin_metadata_json,'$.root_id')=? OR d.message_id=?) "
                f"AND m.chat_id=? AND m.deleted=0 AND d.payload_hash=m.payload_hash {has_res_sql}{sender_sql}"
                "ORDER BY d.event_time_ms DESC, d.message_id DESC LIMIT ?",
                (root_id, root_id, chat_id, *sender_params, limit * 2 + 1),
            ).fetchall()
        if thread_id is not None:
            return db.execute(
                f"SELECT m.rowid,m.message_id,m.sender,{rev_col},d.content_sha256,d.event_time_ms,"
                "d.origin_metadata_json,m.artifact_ref "
                "FROM message_read_metadata d JOIN messages m USING(message_id) "
                "WHERE d.group_key=? AND m.chat_id=? AND m.deleted=0 AND d.payload_hash=m.payload_hash "
                f"{has_res_sql}{sender_sql}"
                "ORDER BY d.event_time_ms DESC, d.message_id DESC LIMIT ?",
                (thread_id, chat_id, *sender_params, limit * 2 + 1),
            ).fetchall()
        scan_cap = max(limit * 16, 256)
        return db.execute(
            f"SELECT m.rowid,m.message_id,m.sender,{rev_col},d.content_sha256,d.event_time_ms,"
            "d.origin_metadata_json,m.artifact_ref "
            "FROM messages m JOIN message_read_metadata d USING(message_id) "
            "WHERE m.rowid<? AND m.chat_id=? AND m.deleted=0 AND m.payload_hash=d.payload_hash "
            f"{has_res_sql}{sender_sql}"
            "ORDER BY m.rowid DESC LIMIT ?",
            (before or 2**63 - 1, chat_id, *sender_params, scan_cap + 1),
        ).fetchall()

    @staticmethod
    def _resolve_applied_runtime_revision(db, has_mv, mid, msg_rev):
        base = msg_rev if isinstance(msg_rev, int) and msg_rev >= 1 else 1
        if not has_mv:
            return base
        rev_row = db.execute(
            "SELECT count(*) FROM message_versions WHERE message_id=? AND normalization_status='APPLIED'",
            (mid,),
        ).fetchone()
        return rev_row[0] if rev_row and rev_row[0] >= 1 else base

    def archive_attachment_candidates(
        self,
        ctx,
        source_ref,
        *,
        terms=(),
        root_id=None,
        thread_id=None,
        before=0,
        limit=16,
        allow=None,
        storage=None,
        author_ids=None,
        file_exts=None,
        name_resolver=None,
    ):
        """Metadata-only historical attachment candidates using message_root_read_order & origin_metadata_json.resources."""
        if type(before) is not int or not 0 <= before < 2**63 or not 1 <= limit <= 64:
            raise ValueError('ARCHIVE_PAGE_BOUND')
        meter = current_source_read_meter()
        thread_resource_by_key = self._load_thread_resource_map(ctx, storage, thread_id)
        norm_authors = tuple(str(a).strip() for a in (author_ids or ()) if str(a).strip())
        norm_exts = {str(e).strip().lstrip('.').casefold() for e in (file_exts or ()) if str(e).strip()}
        candidates = []
        continuation = None
        with self._connection(ctx, source_ref, metadata_only=True) as (db, _):
            db.execute('BEGIN')
            self._require_read_metadata(db)
            version = self._version(db)
            msg_cols = {r[1] for r in db.execute("PRAGMA table_info(messages)").fetchall()}
            rev_col = "m.source_revision" if "source_revision" in msg_cols else "m.revision"
            has_mv = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='message_versions'").fetchone() is not None
            rows = self._query_shard_resource_rows(
                db, rev_col, chat_id=ctx.conversation_ref, root_id=root_id,
                thread_id=thread_id, before=before, limit=limit, author_ids=norm_authors,
            )
            if meter is not None:
                meter.cost['metadata_rows'] += len(rows)
            lowered_terms = [t.casefold() for t in terms if isinstance(t, str) and t.strip()]
            has_struct_anchor = bool(norm_authors or norm_exts)
            scan_cap = max(limit * 16, 256) if (root_id is None and thread_id is None) else limit * 2
            scanned = rows[:scan_cap]
            if len(rows) > len(scanned):
                continuation = scanned[-1][0]
            structural_fallbacks = []
            for _, mid, author, msg_rev, content_sha, event_time_ms, metadata_raw, artifact_ref in scanned:
                origin = json.loads(metadata_raw)
                resources = origin.get('resources') or ()
                if not resources or not origin.get('authenticated_payload_hash'):
                    continue
                record = dict(
                    message_ref=mid, member_id=author, origin=origin, chat_id=ctx.conversation_ref,
                    binding_id=self.namespace.binding_id, app_id=self.namespace.app_id,
                    tenant_id=self.namespace.tenant_id,
                )
                if callable(allow) and not allow(ctx, record):
                    continue
                author_name = str(name_resolver(author) or '') if callable(name_resolver) else ''
                runtime_rev = None
                for ordinal, res in enumerate(resources):
                    if not isinstance(res, dict):
                        continue
                    fname = res.get('file_name') or res.get('name') or ''
                    fk = res.get('file_key') or ''
                    rtype = res.get('type') or origin.get('raw_content_type') or 'file'
                    fext = Path(fname).suffix.lower().lstrip('.') if fname else ''
                    if norm_exts and fext not in norm_exts and str(rtype).casefold() not in norm_exts:
                        continue
                    term_matched = True
                    if lowered_terms:
                        haystack = (
                            f"{fname} {fext} {rtype} {fk} {mid} {author} {author_name} "
                            f"{origin.get('thread_id') or ''} {origin.get('root_id') or ''}"
                        ).casefold()
                        term_matched = any(term in haystack for term in lowered_terms)
                    if not term_matched and not has_struct_anchor:
                        continue
                    if runtime_rev is None:
                        runtime_rev = self._resolve_applied_runtime_revision(db, has_mv, mid, msg_rev)
                    extra = thread_resource_by_key.get((mid, fk), {})
                    cand = dict(
                        candidate_kind='ATTACHMENT_OCCURRENCE',
                        occurrence_ref=f'attachment:{mid}:{ordinal}',
                        resource_ordinal=ordinal,
                        filename=fname,
                        file_ext=fext,
                        file_key=fk,
                        has_file_key=bool(fk),
                        resource_type=rtype,
                        message_ref=mid,
                        message_revision=runtime_rev,
                        version=extra.get('revision') or runtime_rev,
                        content_sha256=content_sha,
                        sha256=extra.get('sha256') or res.get('sha256'),
                        storage_ref_id=extra.get('storage_ref_id') or (artifact_ref if len(resources) == 1 else None),
                        source_ref=source_ref,
                        source_version=version,
                        chat_id=ctx.conversation_ref,
                        thread_id=origin.get('thread_id'),
                        root_id=origin.get('root_id'),
                        author=author,
                        event_time_ms=event_time_ms,
                        body_injected=False,
                    )
                    if author_name:
                        cand['author_name'] = author_name
                    if term_matched:
                        candidates.append(cand)
                        if len(candidates) >= limit:
                            return candidates, continuation
                    if not term_matched and len(structural_fallbacks) < limit:
                        structural_fallbacks.append(cand)
        merged = candidates if candidates else structural_fallbacks
        return merged[:limit], continuation

    @staticmethod
    def _load_thread_resource_map(ctx, storage, thread_id):
        out = {}
        if storage is None or not thread_id or not getattr(storage, 'resource_set_proofs', False):
            return out
        try:
            for rec in storage.load_thread_resource_records(ctx, scope_ref=ctx.conversation_ref, thread_ref=thread_id):
                mid_key = rec.get('message_id')
                for comp in rec.get('components', ()):
                    fk = comp.get('file_key')
                    if mid_key and fk:
                        out[(mid_key, fk)] = dict(
                            sha256=comp.get('content_sha256') or comp.get('sha256'),
                            revision=rec.get('revision'),
                            storage_ref_id=comp.get('storage_ref_id'),
                        )
        except Exception:
            pass
        return out

    def thread_read_metadata_page(self, ctx, source_ref, thread_id, *, window,
                                  include_root_matches=False):
        """Body-free Source page selection; byte admission precedes body SELECT."""
        # Body-free SQL does not declassify origin anchors, member IDs or
        # content hashes. The original per-field grant still precedes open.
        _identifier(thread_id)
        if getattr(ctx, 'conversation_ref', None) != self._sources.get(source_ref):
            raise PermissionError('CROSS_CHAT_ACCESS_DENIED')
        with source_read_window(window) as meter:
            after_time, after_ref = self._anchor_cursor(window.after)
            with self._connection(ctx, source_ref) as (db, _):
                db.execute('BEGIN')
                self._require_read_metadata(db)
                version = self._version(db)
                if window.expected_source_version is not None and version != window.expected_source_version:
                    raise SourceReadWindowError('SOURCE_CHANGED', meter.snapshot())
                publication = getattr(meter, "published_retrieval", None)
                if publication is not None:
                    publication.require_cut(self, source_ref, version)
                    publication.thread_messages(thread_id)
                where = 'd.group_key=? AND m.deleted=0'
                args = [thread_id]
                if include_root_matches:
                    # Preserve the original S4 root-or-thread matcher. The
                    # five-type owner keeps its explicit canonical group key.
                    where = "(d.group_key=? OR d.message_id=? OR json_extract(d.origin_metadata_json,'$.root_id')=?) AND m.deleted=0"
                    args = [thread_id,thread_id,thread_id]
                if publication is not None:
                    refs = publication.thread_messages(thread_id)
                    where += " AND d.message_id IN (" + ",".join("?" for _ in refs) + ")"
                    args.extend(refs)
                if window.after is not None:
                    where += ' AND (d.event_time_ms,d.message_id)>(?,?)'
                    args += [after_time,after_ref]
                rows = db.execute('SELECT d.message_id,d.event_time_ms,d.content_bytes,d.content_sha256,'
                    'd.payload_hash,d.origin_metadata_json,m.payload_hash FROM message_read_metadata d '
                    'JOIN messages m ON m.message_id=d.message_id WHERE '+where+
                    ' ORDER BY d.event_time_ms,d.message_id LIMIT ?', (*args,window.max_rows+1)).fetchall()
                meter.cost['metadata_rows'] += len(rows)  # includes the body-free sentinel
                if any(r[4]!=r[6] for r in rows):
                    raise SourceReadWindowError('SOURCE_READ_METADATA_INCOMPLETE',meter.snapshot())
            has_more = len(rows)>window.max_rows
            chosen = rows[:window.max_rows]
            # Rereads use the same remaining-byte counter; selecting metadata
            # grants no body access. Exact body/proof IO reserves again at entry.
            if chosen and chosen[0][2] > meter.remaining_bytes:
                raise SourceReadWindowError('SOURCE_READ_BUDGET_EXHAUSTED', meter.snapshot())
            return dict(schema='L1_SOURCE_PAGE_V1', source_ref=source_ref, thread_id=thread_id,
                source_version=version, rows=[dict(message_ref=r[0],event_time_ms=r[1],
                    content_bytes=r[2],content_sha256=r[3],payload_hash=r[4],
                    origin_metadata_json=r[5]) for r in chosen],
                has_more=has_more, next_after=[chosen[-1][1],chosen[-1][0]] if has_more and chosen else None,
                coverage='INCOMPLETE' if has_more else 'COMPLETE', actual_cost=meter.snapshot())

    def read_thread_page(self, ctx, source_ref, thread_id, *, window, authority=None):
        with source_read_window(window) as meter:
            page = self.thread_read_metadata_page(ctx,source_ref,thread_id,window=window,
                                                 include_root_matches=True)
            messages = []
            for meta in page.pop('rows'):
                row = self.read_message(ctx,source_ref,meta['message_ref'])
                if row is None or row['source_version']!=page['source_version'] or row['content_sha256']!=meta['content_sha256']:
                    raise SourceReadWindowError('SOURCE_CHANGED',meter.snapshot())
                origin=json.loads(meta['origin_metadata_json'])
                resources=origin.get('resources',[])
                if len(resources)>=2:
                    from xcsoa_runtime.evidence.l1.l1_source_receipt import MultiAttachmentOwnerSchemaPending
                    raise MultiAttachmentOwnerSchemaPending('MULTI_ATTACHMENT_OWNER_SCHEMA_PENDING')
                receipt = authority.issue_from_row(row) if authority is not None else None
                messages.append(dict(row,author_id=row['member_id'],event_time_ms=meta['event_time_ms'],
                    thread_id=origin.get('thread_id'),root_id=origin.get('root_id'),
                    parent_id=origin.get('parent_id'),resources=resources,source_receipt=receipt))
            self._fault('source_page_after_body_before_fence')
            if self.metadata(ctx,source_ref)['version'] != page['source_version']:
                raise SourceReadWindowError('SOURCE_CHANGED',meter.snapshot())
            if self.authorize(ctx,source_ref,'content') is False:
                raise PermissionError('SOURCE_PAGE_RELEASE_DENIED')
            page.update(status='FOUND' if messages else 'NO_MATCH',messages=messages,actual_cost=meter.snapshot())
            return page

    def message_anchor_rows(self, ctx, source_ref, *, limit=512, after=None):
        """Authorized, keyset-paged snapshot of the fields an M5 anchor needs.

        One connection, one ``BEGIN``, one shard version per page. ``has_more``
        and ``next_cursor`` are authoritative: a caller that stops at a page
        without reading them is truncating, which is why the feed refuses to
        report COMPLETE in that case. This is a read primitive: it grants
        nothing and writes nothing.
        """
        # Body-free SQL does not declassify origin anchors, member IDs or
        # content hashes. The original per-field grant still precedes open.
        if type(limit) is not int or not 1 <= limit <= 4096:
            raise ValueError('ANCHOR_ROW_LIMIT_INVALID')
        cursor_time, cursor_ref = self._anchor_cursor(after)
        where = 'm.deleted=0'
        params = []
        meter = current_source_read_meter()
        publication = getattr(meter, "published_retrieval", None)
        if publication is not None:
            refs = publication.message_refs()
            where += " AND d.message_id IN (" + ",".join("?" for _ in refs) + ")"
            params.extend(refs)
        if after is not None:
            where += ' AND (d.event_time_ms,d.message_id)>(?,?)'
            params += [cursor_time, cursor_ref]
        with self._connection(ctx, source_ref) as (db, _):
            db.execute('BEGIN')
            self._require_read_metadata(db)
            version = self._version(db)
            if publication is not None:
                publication.require_cut(self, source_ref, version)
            rows = db.execute(
                'SELECT m.message_id,m.sender,m.source_revision,m.event_time_ms,d.content_sha256,'
                'm.representation,'
                '(SELECT count(*) FROM message_versions mv WHERE mv.message_id=m.message_id '
                " AND mv.normalization_status='APPLIED') AS runtime_rev,"
                'd.origin_metadata_json,d.payload_hash,m.payload_hash '
                'FROM message_read_metadata d JOIN messages m ON m.message_id=d.message_id '
                'WHERE ' + where + ' ORDER BY d.event_time_ms,d.message_id LIMIT ?',
                (*params, limit + 1)).fetchall()
            meter=current_source_read_meter()
            if meter is not None:
                meter.cost['metadata_rows'] += len(rows)
            if any(r[8]!=r[9] for r in rows):
                raise SourceReadWindowError('SOURCE_READ_METADATA_INCOMPLETE')
        has_more = len(rows) > limit
        page = rows[:limit]
        next_cursor = None
        if has_more and page:
            last = page[-1]
            next_cursor = [last[3] if last[3] is not None else -1, last[0]]
        return dict(
            source_ref=source_ref, source_version=version, limit=limit,
            after=[cursor_time, cursor_ref] if after is not None else None,
            has_more=has_more, next_cursor=next_cursor, scanned=len(page),
            coverage='authorized_current_messages_in_this_shard_snapshot',
            rows=[dict(
                message_ref=r[0], member_id=r[1], platform_revision=r[2],
                event_time_ms=r[3],
                content_sha256=r[4],
                representation=r[5],
                message_revision=(r[6] if r[6] and r[6] >= 1
                                  else (1 if r[5] == 'LEGACY_NORMALIZED_ONLY' else None)),
                origin_json=r[7]) for r in page])

    def qualified_published_threads(self, ctx, source_ref, approved):
        """Select complete, currently published plaintext threads from this shard.

        Probe only keys in the product's bounded publication set. A keyed
        sibling-count (one sentinel beyond the grant) detects mixed threads
        without returning an unapproved identifier, body or metadata record.
        """
        if not 1 <= len(approved) <= 64:
            raise PermissionError("RETRIEVAL_PURPOSE_SCOPE_UNAVAILABLE")
        values = ",".join("(?,?)" for _ in approved)
        params = [value for pair in approved.items() for value in pair]
        with self._connection(ctx, source_ref, metadata_only=True) as (db, _):
            db.execute("BEGIN")
            self._require_read_metadata(db)
            rows = db.execute("WITH approved(mid,sha) AS (VALUES " + values + ") "
                "SELECT m.message_id,d.group_key FROM approved a JOIN messages m "
                "ON m.message_id=a.mid AND m.deleted=0 JOIN message_read_metadata d "
                "ON d.message_id=a.mid AND d.content_sha256=a.sha AND d.payload_hash=m.payload_hash "
                "WHERE m.artifact_ref IS NULL", params).fetchall()
            grouped = {}
            for mid, thread in rows:
                grouped.setdefault(thread, []).append(mid)
            complete = {}
            for thread, mids in grouped.items():
                count = db.execute("SELECT COUNT(*) FROM (SELECT 1 FROM message_read_metadata d "
                    "JOIN messages m ON m.message_id=d.message_id WHERE d.group_key=? "
                    "AND m.deleted=0 LIMIT ?)", (thread, len(mids) + 1)).fetchone()[0]
                if count == len(mids):
                    complete[thread] = tuple(mids)
            meter = current_source_read_meter()
            if meter is not None:
                meter.cost["metadata_rows"] += len(rows) + len(grouped)
            if not complete:
                raise PermissionError("RETRIEVAL_PURPOSE_SCOPE_UNAVAILABLE")
            return self._version(db), complete

    def message_anchor_total(self, ctx, source_ref):
        """Exact count of authorized, non-deleted messages in this shard.

        A keyed COUNT, not a materialised scan: it is the denominator a caller
        needs to prove that a page walk actually reached the end.
        """
        with self._connection(ctx, source_ref, metadata_only=True) as (db, _):
            db.execute('BEGIN')
            version = self._version(db)
            publication = getattr(current_source_read_meter(), "published_retrieval", None)
            if publication is not None:
                publication.require_cut(self, source_ref, version)
                return dict(source_ref=source_ref, source_version=version, total=len(publication.message_refs()))
            total = db.execute('SELECT count(*) FROM messages WHERE deleted=0').fetchone()[0]
        return dict(source_ref=source_ref, source_version=version, total=total)

    def shard_path(self, ctx, source_ref):
        """The authorized shard file path (never a caller-supplied path)."""
        with self._connection(ctx, source_ref, metadata_only=True) as (db, _):
            row = db.execute('PRAGMA database_list').fetchone()
        return Path(row[2]) if row and row[2] else None

    READ_MESSAGE_FIELDS = frozenset((
        'archival_status','source_ref','message_ref','chat_id','member_id','content',
        'message_revision','platform_revision','occurred_at','source_version','provider',
        'binding_id','tenant_id','app_id','representation','content_sha256','artifact_ref'))

    def read_message(self, ctx, source_ref, message_ref):
        """Versioned archived evidence; content authorization precedes target open.

        R6.2 adds ``artifact_ref`` to the returned row: the artifact this message
        is *registered* against, or ``None`` when it carries none. It is read
        under the same authorisation and the same snapshot as the body, so a
        consumer does not need a second, separately-authorised lookup to learn
        whether an attachment belongs to this message. ``search`` already
        exposed the same column.
        """
        _identifier(message_ref)
        cut = self._release_reads.get()
        if (cut and cut[0] is ctx and cut[1] == source_ref and message_ref in cut[2]
                and cut[4] == threading.get_ident() and current_source_read_meter() is None):
            self.authorize(ctx, source_ref, 'metadata')
            if ShardNamespace.from_context(ctx) != self.namespace:
                raise ValueError('NAMESPACE_MISMATCH')
            self.authorize(ctx, source_ref, 'content')
            return self._message_at(cut[3], source_ref, message_ref)
        with self._connection(ctx, source_ref) as (db, _):
            db.execute('BEGIN')
            return self._message_at(db, source_ref, message_ref)

    @contextmanager
    def _read_release_anchors(self, ctx, source_ref, refs):
        # Only the original owner opens this read-only physical snapshot. It
        # closes and verifies the current physical cut before any set is returned.
        with self._exact_snapshot_connection(ctx, source_ref) as db:
            cut = [ctx, source_ref, frozenset(refs), db, threading.get_ident()]
            token = self._release_reads.set(cut)
            try:
                yield
            finally:
                cut.clear()
                self._release_reads.reset(token)

    @contextmanager
    def _exact_snapshot_connection(self, ctx, source_ref):
        self.authorize(ctx, source_ref, 'metadata')
        path = self._path(source_ref)
        def identity():
            st = path.stat(follow_symlinks=False)
            return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns
        physical = identity()
        with self._connection(ctx, source_ref) as (db, _):
            if identity() != physical:
                raise SourceReadWindowError('SOURCE_READ_SNAPSHOT_CHANGED')
            before = db.execute('PRAGMA data_version').fetchone()[0]
            db.execute('BEGIN')
            try:
                yield db
            finally:
                db.rollback()
            self.authorize(ctx, source_ref, 'content')
            if (self._path(source_ref) != path or identity() != physical
                    or db.execute('PRAGMA data_version').fetchone()[0] != before):
                raise SourceReadWindowError('SOURCE_READ_SNAPSHOT_CHANGED')

    @contextmanager
    def exact_readset_snapshot(self, ctx, source_ref, *, observed_refs=()):
        """Original authorized, read-only snapshot shared by exact checks in one release."""
        with self._exact_snapshot_connection(ctx, source_ref) as db:
            metadata_verified = False
            def metadata():
                return self._metadata_at(db, source_ref)
            def message(message_ref):
                nonlocal metadata_verified
                _identifier(message_ref)
                row = self._message_at(
                    db, source_ref, message_ref,
                    verify_metadata=not metadata_verified,
                )
                if current_source_read_meter() is not None:
                    metadata_verified = True
                return row
            batch_cursor = None
            if observed_refs:
                batch_cursor, message = self._ordered_exact_messages(db, source_ref, observed_refs)
            try:
                yield metadata, message
            finally:
                if batch_cursor is not None:
                    batch_cursor.close()

    def verified_work_input_anchors(self, ctx, source_ref, requests):
        """Confirm bounded Work text inside L1, returning only its current anchors."""
        if (not 1 <= len(requests) <= 64 or current_source_read_meter() is not None
                or sum(len(text) for _, text in requests) > ReadWindow.max_bytes
                or sum(len(text.encode()) for _, text in requests) > ReadWindow.max_bytes):
            raise SourceReadWindowError('SOURCE_READ_BATCH_FALLBACK')
        values = ','.join('(' + str(i) + ',?,?)' for i in range(len(requests)))
        params = []
        for message_ref, body in requests:
            _identifier(message_ref)
            params.extend((message_ref, body))
        sql = ('WITH wanted(pos,mid,body) AS (VALUES ' + values + '), '
               'versions AS (SELECT message_id,count(*) AS revision FROM message_versions '
               "WHERE normalization_status='APPLIED' AND message_id IN (SELECT mid FROM wanted) "
               'GROUP BY message_id) SELECT w.pos,m.message_id,m.representation,'
               'm.content=w.body COLLATE BINARY,v.revision '
               'FROM wanted w LEFT JOIN messages m ON m.message_id=w.mid AND m.deleted=0 '
               'LEFT JOIN versions v ON v.message_id=m.message_id ORDER BY w.pos')
        with self._exact_snapshot_connection(ctx, source_ref) as db:
            version = self._version(db)
            rows = db.execute(sql, params).fetchall()
        anchors = []
        for (_, message_ref, representation, matches, revisions), request in zip(rows, requests, strict=True):
            revision = revisions or (1 if representation == 'LEGACY_NORMALIZED_ONLY' else None)
            if message_ref != request[0] or not matches or not revision or type(version) is not int or version < 1:
                anchors.append(None)
            else:
                anchors.append(dict(source_ref=source_ref, message_ref=message_ref, source_version=version,
                    message_revision=revision, content_sha256=hashlib.sha256(request[1].encode()).hexdigest()))
        return anchors

    def _ordered_exact_messages(self, db, source_ref, refs):
        """Stream exactly these rows in request order, within one bounded audit receipt."""
        if not 2 <= len(refs) <= 64:
            raise SourceReadWindowError('SOURCE_READ_BATCH_FALLBACK')
        for ref in refs:
            _identifier(ref)
        # Values carry only placeholders; ordinal literals come from range().
        values = ','.join('(' + str(i) + ',?)' for i in range(len(refs)))
        joins = (' FROM wanted w LEFT JOIN messages m ON m.message_id=w.mid AND m.deleted=0 '
                 'LEFT JOIN runtime_event_origins o ON o.rowid=('
                 'SELECT p.rowid FROM runtime_event_origins p JOIN raw_events r ON r.event_id=p.event_id '
                 "WHERE p.message_id=m.message_id AND r.normalization_status='APPLIED' ORDER BY p.rowid DESC LIMIT 1)")
        with_ids = 'WITH wanted(pos,mid) AS (VALUES ' + values + ') '
        size = db.execute(with_ids + 'SELECT sum(coalesce(length(CAST(m.content AS BLOB)),0) '
                          '+coalesce(length(CAST(o.origin_json AS BLOB)),0))' + joins, refs).fetchone()[0]
        if size > ReadWindow.max_bytes:
            # Existing singleton operations can still serve a larger source.
            raise SourceReadWindowError('SOURCE_READ_BATCH_FALLBACK')
        version = self._version(db)
        sql = (with_ids + 'SELECT w.mid,m.message_id,m.chat_id,m.sender,m.content,m.source_revision,'
               'm.event_time_ms,m.representation,m.artifact_ref,o.origin_json,m.payload_hash,'
               "(SELECT count(*) FROM message_versions v WHERE v.message_id=m.message_id AND v.normalization_status='APPLIED')"
               + joins + ' ORDER BY w.pos')
        cursor = db.execute(sql, refs)
        def read(expected_ref):
            values = cursor.fetchone()
            if values is None or values[0] != expected_ref:
                raise ValueError('MESSAGE_PROVENANCE_INVALID')
            if values[1] is None:
                return None
            content = self._qualified_body(db, source_ref, values[1], values[3], values[4], values[10])
            row = self._message_result(source_ref, (*values[1:4], content, *values[5:9]), version, values[-1])
            row['origin'] = json.loads(values[9]) if values[9] is not None else None
            return row
        return cursor, read

    def _message_at(self, db, source_ref, message_ref, *, verify_metadata=True):
        meter = current_source_read_meter()
        body = 'content'
        params = [message_ref]
        expected = None
        if meter is not None:
            if verify_metadata:
                self._require_read_metadata(db)
            approved_digest = getattr(meter, "approved_message_digest", None)
            if approved_digest is not None and approved_digest(source_ref, message_ref) is None:
                raise PermissionError("RETRIEVAL_PURPOSE_SCOPE_UNAVAILABLE")
            expected = db.execute('SELECT d.content_bytes,d.content_sha256,m.rowid,d.payload_hash,m.payload_hash FROM message_read_metadata d '
                'JOIN messages m ON m.message_id=d.message_id WHERE d.message_id=? AND m.deleted=0',
                (message_ref,)).fetchone()
            meter.cost['metadata_rows'] += 1
            if expected is None: return None
            if approved_digest is not None and approved_digest(source_ref, message_ref) != expected[1]:
                raise PermissionError("RETRIEVAL_PURPOSE_SCOPE_UNAVAILABLE")
            if expected[3]!=expected[4]:
                raise SourceReadWindowError('SOURCE_READ_METADATA_INCOMPLETE',meter.snapshot())
            meter.admit_message(source_ref,message_ref)
            meter.reserve(expected[0])
            self._fault('source_read_after_reserve_before_body')
            # Incremental SQLite blob access also accepts the UTF-8 TEXT
            # column. No SQL expression materializes an oversized corrupt
            # body before checking its actual length against Owner metadata.
            body = 'NULL'
        row = db.execute('SELECT message_id,chat_id,sender,'+body+',source_revision,'
                         'event_time_ms,representation,artifact_ref,payload_hash FROM messages '
                         'WHERE message_id=? AND deleted=0', params).fetchone()
        if row is None:return None
        if meter is None:
            body = self._qualified_body(db, source_ref, row[0], row[2], row[3], row[8])
            row = (*row[:3], body, *row[4:])
        else:
            meter.check()
            raw = None
            if expected[0] > canonical_parts.PART_BYTES:
                raw = canonical_parts.read_active(
                    db, source_ref=source_ref, message_id=message_ref, author=row[2],
                    payload_hash=row[8], content_sha256=expected[1], byte_len=expected[0], meter=meter)
            if raw is None:
                with db.blobopen('messages','content',expected[2],readonly=True) as blob:
                    meter.opened_message(source_ref,message_ref)
                    meter.cost['body_rows'] += 1
                    if len(blob)!=expected[0]:
                        raise SourceReadWindowError('SOURCE_READ_INTEGRITY_FAILURE',meter.snapshot())
                    parts=[]
                    remaining=expected[0]
                    while remaining:
                        meter.check()
                        chunk=blob.read(min(65536,remaining))
                        meter.cost['body_bytes'] += len(chunk)
                        parts.append(chunk)
                        remaining -= len(chunk)
                    raw=b''.join(parts)
            if len(raw)!=expected[0] or hashlib.sha256(raw).hexdigest()!=expected[1]:
                raise SourceReadWindowError('SOURCE_READ_INTEGRITY_FAILURE',meter.snapshot())
            row = (*row[:3],raw.decode('utf-8'),*row[4:])
        version = self._version(db)
        rev_row = db.execute(
            "SELECT count(*) FROM message_versions WHERE message_id=? AND normalization_status='APPLIED'",
            (message_ref,)).fetchone()
        return self._message_result(source_ref, row, version, rev_row[0])

    @staticmethod
    def _qualified_body(db, source_ref, message_id, author, content, payload_hash):
        raw = canonical_parts.large_body_bytes(content)
        if raw is None:
            return content
        canonical = canonical_parts.read_active(
            db, source_ref=source_ref, message_id=message_id, author=author, payload_hash=payload_hash,
            byte_len=len(raw), content_sha256=hashlib.sha256(raw).hexdigest())
        return content if canonical is None else canonical.decode("utf-8")

    def _message_result(self, source_ref, row, version, applied_count):
        runtime_rev = applied_count if applied_count >= 1 else (1 if row[6] == 'LEGACY_NORMALIZED_ONLY' else None)
        from datetime import datetime, timezone
        occurred = datetime.fromtimestamp(row[5]/1000, timezone.utc).isoformat() if row[5] is not None else None
        return dict(archival_status='STORED',source_ref=source_ref,message_ref=row[0],
            chat_id=row[1],member_id=row[2],content=row[3],message_revision=runtime_rev,
            platform_revision=row[4],occurred_at=occurred,source_version=version,
            provider=self.namespace.provider,binding_id=self.namespace.binding_id,
            tenant_id=self.namespace.tenant_id,app_id=self.namespace.app_id,
            representation=row[6],
            content_sha256=hashlib.sha256(row[3].encode()).hexdigest(),artifact_ref=row[7])

    # -- W19-REPORT-06: authorized report projection ----------------------
    @staticmethod
    def _report_record_now_ms(authority):
        """The original authority's own trusted clock, never a caller "now"."""
        clock = getattr(authority, 'clock', None)
        reader = getattr(clock, 'now', None)
        if not callable(reader):
            raise ReportRecordHold('REPORT_RECORD_TRUSTED_CLOCK_REQUIRED')
        seconds = reader()
        if (type(seconds) not in (int, float) or not math.isfinite(seconds)
                or seconds < 0):
            raise ReportRecordHold('REPORT_RECORD_TRUSTED_CLOCK_INVALID')
        return int(seconds * 1000)

    @staticmethod
    def _report_record_grant(ctx, grant):
        """Structural grant checks that need no owner call at all."""
        from m03_registration import runtime_context as rc
        if type(grant) is not rc.ReportExportGrant:
            raise ReportRecordHold('REPORT_RECORD_GRANT_OBJECT_REQUIRED')
        if (getattr(ctx, 'principal_id', None) != grant.actor_id
                or getattr(ctx, 'member_id', None) != grant.actor_id):
            raise ReportRecordRefused('REPORT_RECORD_ACTOR_MISMATCH')
        return grant

    def _report_export_identity(self, authority, grant):
        """The store's own prebound original M03 owner must be the issuer.

        The store accepts no caller-selected verifier. It resolves the owner
        from the gate it was assembled with and requires that exact object to
        be the opaque issuer recorded on the grant, so a duck-typed
        ``validate -> True`` helper, a second authority instance or a copied
        issuer object never becomes authority.
        """
        from xcsoa_runtime.auth import InboundAuthority
        if type(authority) is not InboundAuthority:
            raise ReportRecordHold('REPORT_RECORD_ORIGINAL_M03_AUTHORITY_REQUIRED')
        issuer = getattr(authority, '_issuer', None)
        if issuer is None or getattr(grant, 'issuer', None) is not issuer:
            raise ReportRecordHold('REPORT_RECORD_GRANT_ISSUER_MISMATCH')
        gate = self.authorize
        prebound = getattr(gate, '_inbound', None)
        if prebound is None:
            prebound = getattr(getattr(gate, '__self__', None), '_inbound', None)
        if prebound is None:
            prebound = getattr(gate, '__self__', None)
        if prebound is not authority:
            raise ReportRecordHold(
                'REPORT_RECORD_PREBOUND_M03_AUTHORITY_REQUIRED')
        return authority

    def _report_export_release_check(self, ctx, grant, *, anchor_row, kind,
                                     fields, authority):
        """Re-read the original M03 facts and the grant's temporal currency."""
        from m03_registration import runtime_context as rc
        if getattr(authority, 'context_origin', lambda _c: None)(ctx) != \
                'OWNER_OPERATION':
            raise ReportRecordHold(
                'REPORT_RECORD_CURRENT_OWNER_CONTEXT_REQUIRED')
        if not authority.validate_owner_operation_context(
                ctx, operation='READ', object_ref=ctx.conversation_ref):
            raise ReportRecordHold(
                'REPORT_RECORD_CURRENT_OWNER_CONTEXT_REQUIRED')
        if not rc.validate_report_export_grant(
                ctx, grant, source_namespace=self.namespace,
                source_ref=anchor_row.source_ref,
                message_ref=anchor_row.message_ref, kind=kind, fields=fields):
            raise ReportRecordHold('REPORT_RECORD_GRANT_NOT_CURRENT')
        if not rc.report_export_grant_is_current(
                grant, now_ms=self._report_record_now_ms(authority)):
            raise ReportRecordHold('REPORT_RECORD_GRANT_NOT_CURRENT')

    def _report_record_projection(self, row, grant, anchor_row, granted,
                                  source_ref, message_ref):
        """Verify one exact row against the grant and project its fields."""
        if (row.get('source_ref') != source_ref
                or row.get('message_ref') != message_ref):
            raise ReportRecordHold('REPORT_RECORD_SOURCE_MISMATCH')
        if row.get('member_id') != grant.subject_member_id:
            raise ReportRecordRefused('REPORT_RECORD_SUBJECT_MISMATCH')
        observed = tuple(row.get(key) for key in
                         ('provider', 'binding_id', 'tenant_id', 'app_id'))
        if observed != tuple(grant.source_namespace):
            raise ReportRecordRefused('REPORT_RECORD_SOURCE_NAMESPACE_MISMATCH')
        if row.get('message_revision') != anchor_row.message_revision:
            raise ReportRecordHold('REPORT_RECORD_REVISION_MISMATCH')
        if row.get('source_version') != anchor_row.source_version:
            raise ReportRecordHold('REPORT_RECORD_VERSION_MISMATCH')
        if row.get('content_sha256') != anchor_row.content_sha256:
            raise ReportRecordHold('REPORT_RECORD_DIGEST_MISMATCH')
        occurred = row.get('occurred_at')
        try:
            moment = datetime.fromisoformat(occurred)
            start = datetime.fromisoformat(grant.period_start)
            end = datetime.fromisoformat(grant.period_end)
        except (TypeError, ValueError):
            raise ReportRecordHold('REPORT_RECORD_PERIOD_MISMATCH') from None
        if moment.tzinfo is None or start.tzinfo is None or end.tzinfo is None:
            raise ReportRecordHold('REPORT_RECORD_PERIOD_MISMATCH')
        moment = moment.astimezone(timezone.utc)
        if not (start.astimezone(timezone.utc) <= moment
                < end.astimezone(timezone.utc)):
            raise ReportRecordHold('REPORT_RECORD_PERIOD_MISMATCH')
        # Literal projection only: the granted names are already proven to be a
        # subset of REPORT_RECORD_FIELDS, so every value comes from this row.
        return tuple((name, row[name]) for name in sorted(granted))

    def read_authorized_report_record(self, ctx, source_ref, message_ref, *,
                                      expected_kind, export_grant,
                                      export_authority):
        """Original L1 releases only the exact authorized report slice.

        Order is the contract: the grant, its issuer, the actor/subject pair,
        the namespace, the purpose, the kind, the field projection and the
        anchor are all decided *before* the private shard path is resolved, so
        a foreign or forged request never reaches a file. Only then is the row
        read through the unchanged original ``read_message`` guard, matched
        against the anchor, and re-validated with a second read just before
        release. Every failure raises with no returned body.
        """
        from m03_registration import runtime_context as rc

        # -- names are opaque; no path is resolved yet --------------------
        _identifier(source_ref)
        _identifier(message_ref)
        _identifier(expected_kind)
        if source_ref not in self._sources:
            raise ValueError('SOURCE_REF_UNKNOWN')

        grant = self._report_record_grant(ctx, export_grant)
        self._report_export_identity(export_authority, grant)

        # -- the grant must be about *this* caller, namespace and purpose --
        try:
            caller_namespace = ShardNamespace.from_context(ctx)
        except Exception:
            raise ReportRecordRefused(
                'REPORT_RECORD_SOURCE_NAMESPACE_MISMATCH') from None
        if (caller_namespace != self.namespace
                or tuple(grant.source_namespace) != self.namespace.key):
            raise ReportRecordRefused(
                'REPORT_RECORD_SOURCE_NAMESPACE_MISMATCH')
        if getattr(ctx, 'purpose', None) != grant.purpose:
            raise ReportRecordRefused('REPORT_RECORD_PURPOSE_MISMATCH')
        if getattr(ctx, 'audience_ref', None) != grant.audience_ref:
            raise ReportRecordRefused('REPORT_RECORD_AUDIENCE_MISMATCH')
        if expected_kind not in grant.allowed_kinds:
            raise ReportRecordRefused('REPORT_RECORD_KIND_NOT_GRANTED')
        granted = grant.fields_for(expected_kind)
        if not granted:
            raise ReportRecordRefused('REPORT_RECORD_KIND_NOT_GRANTED')
        unprojectable = sorted(set(granted) - REPORT_RECORD_FIELDS)
        if unprojectable:
            # REPORT-05 may name any non-private field. If this owner cannot
            # produce it from the exact row, that is a HOLD - never an invented
            # value and never a silent drop that would understate the report.
            raise ReportRecordHold('REPORT_RECORD_FIELD_NOT_PROJECTABLE:'
                                   + ','.join(unprojectable))
        anchor_row = grant.covering_anchor(source_ref, message_ref)
        if anchor_row is None:
            raise ReportRecordRefused('REPORT_RECORD_ANCHOR_REQUIRED')
        if (getattr(ctx, 'conversation_ref', None)
                != self._sources[source_ref]):
            raise ReportRecordRefused('REPORT_RECORD_CROSS_CHAT_DENIED')

        # -- current original facts, before any file is touched -----------
        self._report_export_release_check(
            ctx, grant, anchor_row=anchor_row, kind=expected_kind,
            fields=granted, authority=export_authority)

        row = self.read_message(ctx, source_ref, message_ref)
        if row is None:
            raise ReportRecordRefused('REPORT_RECORD_NOT_FOUND')
        fields = self._report_record_projection(
            row, grant, anchor_row, granted, source_ref, message_ref)

        # -- revalidate the original grant and the current source ---------
        self._fault('report_record_before_release')
        self._report_export_release_check(
            ctx, grant, anchor_row=anchor_row, kind=expected_kind,
            fields=granted, authority=export_authority)
        try:
            released = self.read_message(ctx, source_ref, message_ref)
        except Exception as exc:
            raise ReportRecordHold(
                'REPORT_RECORD_PERMISSION_CHANGED_DURING_RELEASE') from exc
        if released is None:
            raise ReportRecordHold('REPORT_RECORD_CHANGED_DURING_RELEASE')
        for key in ('message_revision', 'source_version', 'content_sha256',
                    'member_id', 'occurred_at', 'artifact_ref', 'chat_id'):
            if released.get(key) != row.get(key):
                raise ReportRecordHold('REPORT_RECORD_CHANGED_DURING_RELEASE')

        return AuthorizedReportRecord(
            kind=expected_kind, actor_id=grant.actor_id,
            subject_member_id=grant.subject_member_id,
            source_namespace=tuple(grant.source_namespace),
            source_ref=source_ref, message_ref=message_ref, fields=fields,
            source_anchor=anchor_row, period_start=grant.period_start,
            period_end=grant.period_end, policy_ref=grant.policy_ref,
            policy_version=grant.policy_version, grant_digest=grant.digest(),
            qualification=grant.qualification)

    def read_thread_evidence(self, ctx, source_ref, thread_id, *, authority=None, policy_epoch=None):
        """L1 authorized batch reader for thread evidence.

        Executes a single snapshot query across messages, runtime_event_origins,
        and message_versions, eliminating connection storms (1 connection vs 21).
        Enforces cross-chat authorization, topology integrity, fail-closed
        multi-attachment policy, and mints sealed SourceReceipts via authority.
        """
        _identifier(thread_id)
        if source_ref not in self._sources:
            raise ValueError('SOURCE_REF_UNKNOWN')
        if getattr(ctx, 'conversation_ref', None) != self._sources[source_ref]:
            raise PermissionError('CROSS_CHAT_ACCESS_DENIED')

        with self._connection(ctx, source_ref) as (db, grant):
            db.execute('BEGIN')
            version = self._version(db)
            rows = db.execute(
                'SELECT m.message_id, m.chat_id, m.sender, m.content, m.artifact_ref, '
                'm.source_revision, m.event_time_ms, m.representation, o.origin_json, '
                '(SELECT count(*) FROM message_versions mv WHERE mv.message_id = m.message_id AND mv.normalization_status = "APPLIED") AS runtime_rev, m.payload_hash '
                'FROM messages m '
                'LEFT JOIN runtime_event_origins o ON o.rowid = ('
                '  SELECT o2.rowid FROM runtime_event_origins o2 '
                '  JOIN raw_events r ON r.event_id = o2.event_id '
                '  WHERE o2.message_id = m.message_id AND r.normalization_status = "APPLIED" '
                '  ORDER BY o2.rowid DESC LIMIT 1'
                ') '
                'WHERE m.chat_id = ? AND m.deleted = 0 '
                '  AND (m.message_id = ? OR json_extract(o.origin_json, "$.thread_id") = ? OR json_extract(o.origin_json, "$.root_id") = ?) '
                'ORDER BY m.event_time_ms ASC, m.message_id ASC',
                (self._sources[source_ref], thread_id, thread_id, thread_id)
            ).fetchall()

            matched_messages = []
            from datetime import datetime, timezone

            for row in rows:
                mid, chat_id, sender, content, artifact_ref, src_rev, event_time, rep, origin_json, runtime_rev_count, payload_hash = row
                content = self._qualified_body(db, source_ref, mid, sender, content, payload_hash)
                origin = json.loads(origin_json) if origin_json else {}
                msg_thread_id = origin.get('thread_id')
                msg_root_id = origin.get('root_id')
                msg_parent_id = origin.get('parent_id')
                resources = origin.get('resources', [])

                # Fail closed on multi-attachment (>= 2)
                if len(resources) >= 2:
                    try:
                        from xcsoa_runtime.evidence.l1.l1_source_receipt import MultiAttachmentOwnerSchemaPending
                        raise MultiAttachmentOwnerSchemaPending("MULTI_ATTACHMENT_OWNER_SCHEMA_PENDING")
                    except ImportError:
                        raise ValueError("MULTI_ATTACHMENT_OWNER_SCHEMA_PENDING")

                rev = runtime_rev_count if runtime_rev_count and runtime_rev_count >= 1 else (1 if rep == 'LEGACY_NORMALIZED_ONLY' else None)
                occurred = datetime.fromtimestamp(event_time/1000, timezone.utc).isoformat() if event_time is not None else None

                msg_evidence = {
                    "message_ref": mid,
                    "source_ref": source_ref,
                    "chat_id": chat_id,
                    "author_id": sender,
                    "member_id": sender,
                    "content": content,
                    "content_sha256": hashlib.sha256(content.encode()).hexdigest(),
                    "source_version": version,
                    "message_revision": rev,
                    "platform_revision": src_rev,
                    "occurred_at": occurred,
                    "artifact_ref": artifact_ref,
                    "event_time_ms": event_time,
                    "thread_id": msg_thread_id,
                    "root_id": msg_root_id,
                    "parent_id": msg_parent_id,
                    "resources": resources,
                    "representation": rep,
                    "source_receipt": None,
                }
                matched_messages.append(msg_evidence)

            # Mint sealed SourceReceipt under the same active snapshot connection
            if authority is not None and matched_messages:
                for msg_evidence in matched_messages:
                    row_dict = {
                        "archival_status": "STORED",
                        "source_ref": source_ref,
                        "message_ref": msg_evidence["message_ref"],
                        "chat_id": msg_evidence["chat_id"],
                        "member_id": msg_evidence["member_id"],
                        "content": msg_evidence["content"],
                        "message_revision": msg_evidence["message_revision"],
                        "platform_revision": msg_evidence["platform_revision"],
                        "occurred_at": msg_evidence["occurred_at"],
                        "source_version": version,
                        "provider": self.namespace.provider,
                        "binding_id": self.namespace.binding_id,
                        "tenant_id": self.namespace.tenant_id,
                        "app_id": self.namespace.app_id,
                        "representation": msg_evidence["representation"],
                        "content_sha256": msg_evidence["content_sha256"],
                        "artifact_ref": msg_evidence["artifact_ref"],
                    }
                    if hasattr(authority, "issue_from_row"):
                        msg_evidence["source_receipt"] = authority.issue_from_row(row_dict)
                    else:
                        msg_evidence["source_receipt"] = authority.issue(
                            ctx, source_ref, msg_evidence["message_ref"]
                        )

        if not matched_messages:
            return {
                "status": "NOT_FOUND",
                "source_ref": source_ref,
                "thread_id": thread_id,
                "source_version": version,
                "has_root": False,
                "coverage": "NONE",
                "messages": [],
            }

        known_ids = {m["message_ref"] for m in matched_messages}
        has_root = (thread_id in known_ids)
        missing_parent = False

        for m in matched_messages:
            mid = m["message_ref"]
            pid = m.get("parent_id")
            if mid != thread_id and pid:
                if pid != thread_id and pid not in known_ids:
                    missing_parent = True

        if not has_root:
            coverage = "PARTIAL_ROOT_MISSING"
        elif missing_parent:
            coverage = "PARTIAL_PARENT_MISSING"
        else:
            coverage = "COMPLETE"

        return {
            "status": "FOUND",
            "source_ref": source_ref,
            "thread_id": thread_id,
            "source_version": version,
            "has_root": has_root,
            "missing_parent": missing_parent,
            "coverage": coverage,
            "messages": matched_messages,
        }

    def ingest_authenticated(self, ctx, delivery_identity, normalized_payload, *, origin=None):
        if type(delivery_identity) is not tuple or len(delivery_identity) != 2:
            raise ValueError('DELIVERY_IDENTITY_REQUIRED')
        binding, event = map(_identifier, delivery_identity)
        if type(normalized_payload) is not dict:
            raise ValueError('PAYLOAD_SCHEMA')
        self.authorize(ctx, normalized_payload.get('source_ref'), 'metadata')
        p = self._payload(normalized_payload)
        if (binding != ctx.binding.binding_id or p['chat_id'] != ctx.conversation_ref
                or p['sender'] != ctx.member_id):
            raise ValueError('AUTHENTICATED_IDENTITY_MISMATCH')
        if origin is not None:
            fields={'authenticated_payload_hash','hash_domain','thread_id','root_id','parent_id','authenticated_at'}
            business={'raw_content_type','raw_content','resources'}
            if (type(origin) is not dict or set(origin) not in (fields,fields|business)
                    or origin['authenticated_payload_hash']!=ctx.envelope.payload_hash
                    or origin['hash_domain']!=getattr(ctx.envelope.message,'payload_hash_domain','SYNTHETIC_SIGNED_PAYLOAD_SHA256')
                    or type(origin['authenticated_at']) is not int):
                raise ValueError('AUTHENTICATED_ORIGIN_REQUIRED')
            for name in ('thread_id','root_id','parent_id'):
                if origin[name]!=getattr(ctx.envelope.message,name,None):raise ValueError('ORIGIN_THREAD_MISMATCH')
            if business <= set(origin):
                message=ctx.envelope.message
                resources=[dict(type=r.type,file_key=r.file_key,file_name=r.file_name) for r in message.resources]
                if (origin['raw_content']!=getattr(message,'raw_content',None)
                        or origin['raw_content_type']!=message.raw_content_type
                        or origin['resources']!=resources):raise ValueError('ORIGIN_BUSINESS_CONTENT_MISMATCH')
        return self._store_authenticated_delivery(ctx, event, p, origin)

    def _store_authenticated_delivery(self, ctx, event, p, origin):
        """Commit the authenticated delivery using the existing Source and route transaction."""
        ref = p['source_ref']
        payload_hash = _hash(p)
        raw_ref = _hash([*self.namespace.key, event])
        with self._connection(ctx, ref, write=True) as (db, _):
            index = self.root / 'delivery-index.sqlite'
            self._no_symlinks(index)
            db.execute('ATTACH DATABASE ? AS delivery_index', (index.as_uri()+'?mode=rw',))
            with db:
                db.execute('BEGIN IMMEDIATE')
                route = db.execute('SELECT payload_hash,shard_fingerprint FROM '
                    'delivery_index.event_routes WHERE event_id=?', (event,)).fetchone()
                old = db.execute('SELECT payload_hash,normalization_status FROM raw_events '
                    'WHERE event_id=?', (event,)).fetchone()
                fingerprint = _hash([*self.namespace.key, self._sources[ref]])
                origin_old = db.execute('SELECT origin_json FROM runtime_event_origins WHERE event_id=?',(event,)).fetchone() if origin is not None else None
                origin_conflict = origin_old is not None and not _same_origin(json.loads(origin_old[0]),origin)
                if origin_conflict or (route is not None and (route[0] != payload_hash or route[1] != fingerprint)):
                    if origin_conflict:
                        db.execute('INSERT OR IGNORE INTO runtime_origin_conflicts VALUES(?,?,?)',(event,_hash(origin),_json(origin)))
                    ingest = 'QUARANTINED_CONFLICT'
                    normalization = 'MESSAGE_CONFLICT'
                    db.execute('INSERT OR IGNORE INTO delivery_conflicts VALUES(?,?,?)',
                               (event, payload_hash, _json(p)))
                elif (route is None) != (old is None):
                    # Missing index/raw counterpart is evidence loss, not a
                    # license to recreate or redispatch an already seen event.
                    ingest = 'INGESTION_UNKNOWN'
                    normalization = 'ORDER_UNKNOWN'
                elif old is not None:
                    ingest = 'DUPLICATE' if old[0] == payload_hash else 'QUARANTINED_CONFLICT'
                    normalization = old[1] if old[0] == payload_hash else 'MESSAGE_CONFLICT'
                    if old[0] != payload_hash:
                        db.execute('INSERT OR IGNORE INTO delivery_conflicts VALUES(?,?,?)',
                                   (event, payload_hash, _json(p)))
                else:
                    ingest = 'STORED'
                    db.execute('INSERT INTO delivery_index.event_routes VALUES(?,?,?)',
                               (event, payload_hash, fingerprint))
                    previous = db.execute('SELECT payload_hash,source_revision,event_time_ms '
                        'FROM messages WHERE message_id=?', (p['message_id'],)).fetchone()
                    message_route = db.execute('SELECT shard_fingerprint FROM '
                        'delivery_index.message_routes WHERE message_id=?',
                        (p['message_id'],)).fetchone()
                    normalization = ('MESSAGE_CONFLICT' if message_route is not None
                        and message_route[0] != fingerprint else self._order(previous, p, payload_hash))
                    db.execute('INSERT INTO raw_events VALUES(?,?,?,?,?)',
                        (event, payload_hash, _json(p), p['representation'], normalization))
                    db.execute('INSERT INTO message_versions VALUES(?,?,?,?)',
                        (event, p['message_id'], _json(p), normalization))
                    if normalization == 'APPLIED':
                        db.execute('INSERT OR IGNORE INTO delivery_index.message_routes VALUES(?,?)',
                                   (p['message_id'], fingerprint))
                        self._replace(db, p)
                        db.execute('UPDATE shard_state SET version=version+1')
                if origin is not None and origin_old is None and ingest=='STORED':
                    db.execute('INSERT INTO runtime_event_origins VALUES(?,?,?,?)',(event,p['message_id'],_hash(origin),_json(origin)))
                if origin is not None and normalization=='APPLIED' and ingest=='STORED':
                    if db.execute("SELECT 1 FROM sqlite_master WHERE name='message_read_metadata'").fetchone():
                        safe = _read_metadata_origin(origin)
                        db.execute('UPDATE message_read_metadata SET group_key=?,origin_metadata_json=? WHERE message_id=?',
                            (origin.get('thread_id') or origin.get('root_id') or p['message_id'],
                             _json(safe),p['message_id']))
                self._fault('before_commit')
                version = self._version(db)
            self._fault('after_commit')
        duplicate = ingest in ('DUPLICATE', 'INGESTION_UNKNOWN')
        applied = ingest == 'STORED' and normalization == 'APPLIED'
        _res = dict(ingest_status=ingest, normalization_status=normalization,
            source_ref=ref, message_ref=p['message_id'], source_version=version,
            raw_ref=raw_ref, handling_status='HANDLING_UNKNOWN' if duplicate else
                'NOT_OBSERVED' if applied else 'HOLD',
            requires_controller_reconciliation=duplicate,
            new_logical_version=applied)
        try:
            from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
            _env = getattr(ctx, 'envelope', None)
            _ow_tap(
                tap_id=1, layer_enum=1,
                origin_db_family='L1_CHAT_SHARD_SQLITE',
                origin_db_relpath=f'l1_shards/{ref}.sqlite',
                origin_table_or_stream='messages',
                origin_primary_key=str(p['message_id']),
                origin_rowid_or_offset=int(version or 0),
                origin_revision_or_gen=int(version or 0),
                origin_row_sha256=str(payload_hash),
                primary_keys={'event_id': str(event), 'message_id': str(p['message_id']), 'source_ref': str(ref)},
                principal_scope={'sender_open_id': str(getattr(_env, 'sender_id', '') or ''), 'chat_id': str(getattr(_env, 'chat_id', '') or ''), 'chat_type': str(getattr(ctx, 'chat_type', '') or ''), 'member_id': str(getattr(ctx, 'member_id', '') or '')},
                payload={'text': str(p.get('content') or ''), 'ingest_status': ingest, 'normalization_status': normalization, 'representation': str(p.get('representation') or '')},
                fact_plane_bitmap=0b111 if applied else 0b001,
                status_code=0 if applied or duplicate else 100,
            )
        except Exception:
            pass
        return _res

    def task_source_guard(self,ctx,anchors):
        """Stable callable entry; the explicit generator owns the original guard."""
        return contextmanager(self._task_source_guard)(ctx,anchors)

    def _task_source_guard(self,ctx,anchors):
        """Original-source write lock + exact anchors; no Task/queue store.

        One existing source only. Readers see the prior committed snapshot while
        this transaction fences competing writers through the local effect/CAS.
        """
        fields={'source_ref','message_ref','source_version','message_revision','content_sha256'}
        if (type(anchors) not in (list,tuple) or not anchors
                or any(type(a) is not dict or set(a)!=fields for a in anchors)
                or len({a['source_ref'] for a in anchors})!=1):
            raise ValueError('ONE_EXACT_TASK_SOURCE_REQUIRED')
        ref=anchors[0]['source_ref']
        with self._connection(ctx,ref,write=True) as (db,_):
            index=self.root/'delivery-index.sqlite';self._no_symlinks(index)
            db.execute('ATTACH DATABASE ? AS delivery_index',(index.as_uri()+'?mode=rw',))
            with db:
                db.execute('BEGIN IMMEDIATE')
                for a in anchors:
                    row=db.execute('SELECT content,deleted FROM messages WHERE message_id=?',(a['message_ref'],)).fetchone()
                    revision=db.execute("SELECT count(*) FROM message_versions WHERE message_id=? AND normalization_status='APPLIED'",(a['message_ref'],)).fetchone()[0]
                    if (row is None or row[1] or self._version(db)!=a['source_version']
                            or revision!=a['message_revision']
                            or hashlib.sha256(row[0].encode()).hexdigest()!=a['content_sha256']):
                        raise ValueError('STALE_TASK_SOURCE_CAS')
                yield db

    def commit_task_snapshot(self,ctx,anchors,following,*,approval_binding,host):
        """Explicit accepted host revision in existing message history.

        It is labelled HOST_TASK_TRANSITION, never an invented incoming SDK
        message. The host supplies a consumed original-owner capability check.
        """
        from xcsoa_runtime.business.coordination.studio_task_host import ControlledTaskHost
        if type(host) is not ControlledTaskHost or host.runtime.sources.shard_store is not self:
            raise PermissionError('ORIGINAL_CONTROLLED_TASK_HOST_REQUIRED')
        return self._commit_task_snapshot(ctx,anchors,following,approval_binding,
            lambda:host.authorize_source_commit(ctx,anchors,following,approval_binding))

    def commit_production_task_snapshot(self,ctx,anchors,following,*,capability,host):
        """Explicit production branch beside the controlled synthetic gate.

        This is a SECOND exact type branch, not a widening of the first one: the
        synthetic gate still accepts only ``ControlledTaskHost``, and this gate
        accepts only a fully bound ``ProductionTaskHost`` that carries an
        owner-issued ``TaskCreationCapability``. Both write through the same
        original guard/transaction below, so the source CAS, the competing
        writer fence and the pre/post authorization checks are unchanged.

        The capability is re-verified by its host before and after the write;
        nothing here trusts a caller-supplied boolean, hash or issuer. D08 is a
        candidate, not an acceptance.
        """
        from xcsoa_runtime.business.coordination.production_task_host import ProductionTaskHost,TaskCreationCapability
        if type(host) is not ProductionTaskHost:
            raise PermissionError('ORIGINAL_PRODUCTION_TASK_HOST_REQUIRED')
        if type(capability) is not TaskCreationCapability:
            raise PermissionError('EXACT_TASK_CREATION_CAPABILITY_REQUIRED')
        if getattr(host,'_bound',None) is not True:
            raise PermissionError('PRODUCTION_TASK_HOST_NOT_BOUND')
        if getattr(getattr(host,'runtime',None),'sources',None) is None or host.runtime.sources.shard_store is not self:
            raise PermissionError('PRODUCTION_TASK_HOST_STORE_MISMATCH')
        try:binding=capability.batch_binding()
        except (TypeError,ValueError):raise PermissionError('CAPABILITY_BATCH_BINDING_INVALID') from None
        receipt=self._commit_task_snapshot(ctx,anchors,following,binding,
            lambda:host.authorize_source_commit(ctx,anchors,following,capability))
        return dict(receipt,qualification=capability.qualification,
                    item_id=capability.grant.item_id)

    def _commit_task_snapshot(self,ctx,anchors,following,approval_binding,authorize_commit):
        if getattr(self,'_ordinary_chat_only',False):
            raise PermissionError('ORDINARY_CHAT_TASK_WRITES_DISABLED')
        """One shared source transaction for both exact host branches."""
        with self.task_source_guard(ctx,anchors) as db:
            first=anchors[0];mid=first['message_ref'];ref=first['source_ref']
            previous=db.execute('SELECT content,sender,source_revision,artifact_ref,event_time_ms FROM messages WHERE message_id=?',(mid,)).fetchone()
            old=json.loads(previous[0]);kind=old.get('kind');key='task_ref' if kind=='task_snapshot' else 'decision_ref'
            if (kind not in ('task_snapshot','decision_snapshot') or following.get('kind')!=kind
                    or following.get(key)!=old.get(key) or following.get('audience_ref')!=ctx.audience_ref
                    or following.get('purpose')!=ctx.purpose):raise ValueError('EXACT_TASK_SNAPSHOT_IDENTITY_REQUIRED')
            if authorize_commit() is not True:raise PermissionError('CURRENT_CONSUMED_TASK_GRANT_REQUIRED')
            event='host-task-'+_hash(approval_binding)
            p=dict(source_ref=ref,message_id=mid,chat_id=ctx.conversation_ref,sender=previous[1],
                content=_json(following),artifact_ref=previous[3],
                source_revision=previous[2],event_time_ms=previous[4],deleted=False,
                representation='HOST_TASK_TRANSITION',approval_binding=approval_binding)
            payload_hash=_hash(p)
            db.execute('INSERT INTO delivery_index.event_routes VALUES(?,?,?)',
                (event,payload_hash,_hash([*self.namespace.key,self._sources[ref]])))
            db.execute('INSERT INTO raw_events VALUES(?,?,?,?,?)',(event,payload_hash,_json(p),'HOST_TASK_TRANSITION','APPLIED'))
            db.execute('INSERT INTO message_versions VALUES(?,?,?,?)',(event,mid,_json(p),'APPLIED'))
            self._replace(db,p);db.execute('UPDATE shard_state SET version=version+1')
            self._fault('task_before_commit')
            if authorize_commit() is not True:raise PermissionError('CURRENT_CONSUMED_TASK_GRANT_REQUIRED')
            version=self._version(db)
        return dict(status='APPLIED',source_ref=ref,message_ref=mid,source_version=version,
                    approval_binding_sha256=_hash(approval_binding),representation='HOST_TASK_TRANSITION')

    def task_creation_guard(self,ctx,anchors):
        """Stable callable entry; the explicit generator owns the creation guard."""
        return contextmanager(self._task_creation_guard)(ctx,anchors)

    def _task_creation_guard(self,ctx,anchors):
        """Original write lock with a *message-level* CAS for a new fact.

        Same connection, same ``BEGIN IMMEDIATE`` competing-writer fence and
        same anchor shape as the legacy guard. The one deliberate difference:
        it does not require the historical whole-shard ``source_version``.

        That equality is correct for rewriting an existing snapshot, but wrong
        for creating the next item of an approved batch: writing item A
        legitimately advances the shard version, while item B's evidence
        message keeps its exact revision and bytes. Proving the exact message
        is the stronger statement about the evidence itself; the shard epoch is
        bookkeeping. The legacy ``task_source_guard`` is untouched and still
        refuses that anchor, and both behaviours are asserted in the packet's
        oracle.
        """
        fields={'source_ref','message_ref','source_version','message_revision','content_sha256'}
        if (type(anchors) not in (list,tuple) or not anchors
                or any(type(a) is not dict or set(a)!=fields for a in anchors)
                or len({a['source_ref'] for a in anchors})!=1):
            raise ValueError('ONE_EXACT_TASK_SOURCE_REQUIRED')
        ref=anchors[0]['source_ref']
        with self._connection(ctx,ref,write=True) as (db,_):
            index=self.root/'delivery-index.sqlite';self._no_symlinks(index)
            db.execute('ATTACH DATABASE ? AS delivery_index',(index.as_uri()+'?mode=rw',))
            with db:
                db.execute('BEGIN IMMEDIATE')
                for a in anchors:
                    row=db.execute('SELECT content,deleted FROM messages WHERE message_id=?',(a['message_ref'],)).fetchone()
                    revision=db.execute("SELECT count(*) FROM message_versions WHERE message_id=? AND normalization_status='APPLIED'",(a['message_ref'],)).fetchone()[0]
                    if (row is None or row[1] or revision!=a['message_revision']
                            or hashlib.sha256(row[0].encode()).hexdigest()!=a['content_sha256']):
                        raise ValueError('STALE_TASK_SOURCE_CAS')
                yield db

    def _task_v2_temporal(self,candidate_temporal):
        """Translate the closed candidate time into the v2 Task time.

        The candidate shape carries ``kind`` plus a free-form ``role``; the v2
        Task contract carries ``precision`` plus ``role`` in ``START`` /
        ``DEADLINE``. Only exact mappings are accepted: a role the contract
        cannot express is a typed refusal (never a substituted default), and a
        broad precision never keeps an exact value.
        """
        role=self.TASK_V2_ROLES.get(candidate_temporal.get('role'))
        if role is None:
            raise ValueError('TASK_V2_TEMPORAL_ROLE_REQUIRED')
        precision=candidate_temporal['kind']
        value=dict(precision=precision,raw=candidate_temporal['raw'],role=role,
            timezone=candidate_temporal['timezone'])
        if precision not in self.TASK_V2_BROAD:
            value['value']=candidate_temporal.get('value')
        from xcsoa_runtime.business.coordination.task_coordination import temporal
        try:
            return temporal(value)
        except (KeyError,TypeError,ValueError):
            raise ValueError('TASK_V2_TEMPORAL_INVALID') from None

    def _task_v2_snapshot(self,ctx,item,*,item_temporal,approval_ref):
        """The one original v2 Task snapshot of an approved item.

        ``status`` is ``CONFIRMED``: the grant this write consumes *is* the
        approval of that exact item, and the confirming member is the current
        principal - writing ``PROPOSED`` here would demand a second human act
        that the approval already answered. ``creator_id``/``confirmer_id`` are
        the current member, never a caller-supplied identity, and
        ``confirmation_ref`` is the approval itself.

        The candidate time is translated by ``_task_v2_temporal`` and the
        original wording is preserved beside it, so no wording is lost while
        the fact stays readable by the original Task reader.
        """
        return dict(kind='task_snapshot',schema_version=self.TASK_V2_SCHEMA_VERSION,
            task_ref=item['task_ref'],title=item['title'],
            creator_id=ctx.principal_id,assignee_id=item['assignee_id'],
            confirmer_id=ctx.principal_id,confirmation_ref=approval_ref,
            audience_ref=ctx.audience_ref,purpose=ctx.purpose,coverage='COMPLETE',
            status=self.TASK_V2_CREATED_STATUS,attention='SILENT',
            reminder_opt_in=False,dependencies=[],
            acceptance_criteria=list(item['acceptance_criteria']),
            review_policy=item['review_policy'],
            recurrence_kind=item['recurrence_kind'],
            temporal=self._task_v2_temporal(item_temporal),
            candidate_temporal=dict(item_temporal))

    def _task_candidate_item(self,candidate_item,source_anchors):
        """Closed, order-free validation of one already-resolved item.

        Every refusal is a typed code. Nothing here is defaulted: an unresolved
        name, a missing criterion or an open temporal value cannot be guessed
        into a Task.
        """
        if (type(candidate_item) is not dict
                or set(candidate_item)!=self.TASK_CANDIDATE_ITEM_FIELDS):
            raise ValueError('TASK_CANDIDATE_ITEM_SHAPE_INVALID')
        item_id=candidate_item['item_id']
        if (type(item_id) is not str or not 1<=len(item_id)<=256):
            raise ValueError('TASK_CANDIDATE_ITEM_SHAPE_INVALID')
        # The Task identity of this fact is the approved item id: a candidate
        # cannot smuggle a second task_ref alongside an approved item.
        if candidate_item['task_ref']!=item_id:
            raise ValueError('TASK_CANDIDATE_ITEM_SHAPE_INVALID')
        title=candidate_item['title']
        if type(title) is not str or not 1<=len(title)<=4096:
            raise ValueError('TASK_CANDIDATE_TITLE_INVALID')
        try:
            _identifier(candidate_item['assignee_id'])
        except ValueError:
            raise ValueError('TASK_CANDIDATE_ASSIGNEE_INVALID') from None
        temporal=candidate_item['temporal']
        if (type(temporal) is not dict or set(temporal)!=self.TASK_TEMPORAL_FIELDS
                or temporal['kind'] not in self.TASK_TEMPORAL_KINDS
                or type(temporal['raw']) is not str or not temporal['raw']
                or type(temporal['role']) is not str or not temporal['role']
                or type(temporal['timezone']) is not str or not temporal['timezone']):
            raise ValueError('TASK_CANDIDATE_TEMPORAL_INVALID')
        criteria=candidate_item['acceptance_criteria']
        if (type(criteria) is not list or not 1<=len(criteria)<=32
                or any(type(c) is not str or not c.strip() or len(c)>4096 for c in criteria)):
            raise ValueError('TASK_CANDIDATE_CRITERIA_INVALID')
        if candidate_item['review_policy'] not in self.TASK_REVIEW_POLICIES:
            raise ValueError('TASK_CANDIDATE_REVIEW_POLICY_INVALID')
        if candidate_item['recurrence_kind'] not in self.TASK_RECURRENCE_KINDS:
            raise ValueError('TASK_CANDIDATE_RECURRENCE_INVALID')
        if list(candidate_item['source_anchors'])!=list(source_anchors):
            raise ValueError('TASK_CANDIDATE_ANCHORS_MISMATCH')
        value=dict(candidate_item)
        value['temporal']=dict(temporal)
        value['acceptance_criteria']=list(criteria)
        value['source_anchors']=[dict(a) for a in candidate_item['source_anchors']]
        return value

    def registered_task_message_id(self, ctx, task_ref):
        return 'host-task-' + _hash([list(self.namespace.key), ctx.conversation_ref, task_ref])[:32]

    def registered_task_refs(self, ctx, source_ref, assignee):
        with self._connection(ctx, source_ref) as (db, _):
            return [r[0] for r in db.execute(
                "SELECT json_extract(content,'$.task_ref') FROM messages WHERE message_id GLOB 'host-task-*' AND sender=? AND deleted=0 "
                "AND representation IN ('HOST_TASK_CREATION','HOST_TASK_TRANSITION') AND json_valid(content) "
                "AND json_extract(content,'$.assignee_id')=? ORDER BY rowid",
                (self.TASK_CREATION_SENDER, assignee))]

    def task_source_anchor(self,ctx,*,source_ref,message_ref):
        """The exact CAS anchor of one committed fact, read and not guessed.

        W19-TASK-07 bounded amendment A-4. ``task_creation_guard`` compares
        ``content_sha256`` and the APPLIED ``message_revision``; this returns
        exactly those two, so a caller never has to reconstruct them from a
        different field and never has to open the shard itself.
        """
        if (type(source_ref) is not str or not source_ref
                or type(message_ref) is not str or not message_ref):
            raise ValueError('ONE_EXACT_TASK_SOURCE_REQUIRED')
        with sqlite3.connect(self._path(source_ref)) as db:
            row=db.execute(
                'SELECT content,deleted FROM messages WHERE message_id=?',
                (message_ref,)).fetchone()
            if row is None or row[1]:
                raise ValueError('STALE_TASK_SOURCE_CAS')
            revision=db.execute(
                "SELECT count(*) FROM message_versions WHERE message_id=? "
                "AND normalization_status='APPLIED'",(message_ref,)).fetchone()[0]
            version=db.execute('SELECT version FROM shard_state').fetchone()[0]
        return dict(source_ref=source_ref,message_ref=message_ref,
                    source_version=version,message_revision=revision,
                    content_sha256=hashlib.sha256(row[0].encode()).hexdigest())

    def series_instance_readback(self,ctx,*,item_id,source_ref):
        """Read one series instance by its stable identity. It never writes.

        W19-TASK-07 bounded amendment A-4. The instance's message identity is the
        same derivation ``commit_task_creation`` uses, so this answers "does this
        exact slot already have a Task" and "which schedule was it created
        against" without a second index, a scan, or a store of its own.
        """
        if (type(item_id) is not str or not item_id
                or type(source_ref) is not str or not source_ref):
            raise ValueError('SERIES_INSTANCE_IDENTITY_REQUIRED')
        from xcsoa_runtime.business.coordination.production_task_host import (
            SERIES_BINDING_SCHEMA,
        )
        message_id='series-task-'+_hash([SERIES_BINDING_SCHEMA,item_id])[:32]
        with sqlite3.connect(self._path(source_ref)) as db:
            row=db.execute(
                'SELECT content FROM messages WHERE message_id=? AND deleted=0',
                (message_id,)).fetchone()
            if row is None:
                return None
            revision=db.execute(
                "SELECT count(*) FROM message_versions WHERE message_id=? "
                "AND normalization_status='APPLIED'",(message_id,)).fetchone()[0]
        try:
            body=json.loads(row[0])
        except (TypeError,ValueError):
            raise ValueError('SERIES_INSTANCE_READBACK_INVALID') from None
        if type(body) is not dict or body.get('kind')!='task_snapshot':
            raise ValueError('SERIES_INSTANCE_READBACK_INVALID')
        return dict(message_ref=message_id,message_revision=revision,
            instance_key=body.get('series_instance_key'),
            rule_id=body.get('series_rule_id'),
            rule_revision=body.get('series_rule_revision'),
            slot_local=body.get('series_slot_local'),
            schedule_revision=body.get('series_schedule_revision'),
            schedule_fingerprint=body.get('series_schedule_fingerprint'),
            provenance=body.get('provenance'),status=body.get('status'))

    def commit_task_creation(self,ctx,*,candidate_item,approval_capability,source_anchors,host):
        """One approved Task item becomes exactly one original L1 Task fact.

        ``commit_task_snapshot`` can only rewrite a message that *already* is a
        task/decision snapshot, so the first Task fact of an approved item had
        no writer at all: the meeting path needs a real SDK envelope, and an
        internal candidate must never impersonate one. This is that writer and
        only that: one item per call, one fact per item, one provenance label.

        The authority is not invented here. ``approval_capability`` is the exact
        ``TaskCreationCapability`` over a ``TaskItemGrant`` the original
        approval owner minted in ``consume_task_batch_item``; every validity
        question is answered by that same owner through ``validate_capability``
        - before the write and again before the transaction commits, so a
        revocation during the write rolls the fact back. The host contributes
        only its current context, its original owner and the current work
        revision. Both are exact types; a duck host or an unbound shell never
        reaches the writer.

        Nothing about a batch is claimed: this call creates one item, and a
        crash after a sibling item reports only the fact that exists. The
        approved suffix is never auto-resubmitted, and no Task database, second
        event, invented platform revision or "current time as past fact" is
        written.
        """
        if getattr(self,'_ordinary_chat_only',False):
            raise PermissionError('ORDINARY_CHAT_TASK_WRITES_DISABLED')
        from xcsoa_runtime.business.coordination.production_task_host import (
            ProductionTaskHost,SERIES_BINDING_SCHEMA,SeriesOccurrenceCapability,
            STANDING_POLICY_OCCURRENCE,TaskCreationCapability,validate_capability)
        from xcsoa_runtime.business.coordination.studio_task_host import ControlledTaskHost
        from xcsoa_runtime.workspace.storage import digest
        # W19-TASK-07 bounded amendment A-4: a standing-policy series capability
        # is a second, distinct authority for one series instance. It is never a
        # TaskCreationCapability, so nothing that requires an approved grant can
        # accept it by accident.
        series=type(approval_capability) is SeriesOccurrenceCapability
        if not series and type(approval_capability) is not TaskCreationCapability:
            raise PermissionError('EXACT_TASK_CREATION_CAPABILITY_REQUIRED')
        if type(host) not in (ControlledTaskHost,ProductionTaskHost):
            raise PermissionError('ORIGINAL_TASK_CREATION_HOST_REQUIRED')
        runtime=getattr(host,'runtime',None);approvals=getattr(host,'approvals',None)
        sources=getattr(runtime,'sources',None)
        if runtime is None or approvals is None or sources is None:
            raise PermissionError('ORIGINAL_TASK_CREATION_HOST_REQUIRED')
        if getattr(sources,'shard_store',None) is not self:
            raise PermissionError('TASK_CREATION_HOST_STORE_MISMATCH')
        grant=approval_capability.grant
        try:binding=approval_capability.batch_binding()
        except (TypeError,ValueError):
            raise PermissionError('CAPABILITY_BATCH_BINDING_INVALID') from None
        details=binding.get('details') if type(binding) is dict else None
        if type(details) is not dict or type(details.get('source_anchors')) is not list:
            raise PermissionError('CAPABILITY_BATCH_BINDING_INVALID')
        # The committed anchors must be the approved ones, not merely plausible.
        if (type(source_anchors) not in (list,tuple)
                or list(source_anchors)!=details['source_anchors']):
            raise PermissionError('TASK_CREATION_ANCHORS_MISMATCH')
        item=self._task_candidate_item(candidate_item,source_anchors)
        if item['item_id']!=grant.item_id:
            raise ValueError('CAPABILITY_ITEM_MISMATCH')
        ref=source_anchors[0]['source_ref']
        scope_sha256=digest(list(runtime.scope.key))
        def authorize():
            host.current(ctx)
            work=runtime.controller.works.get(runtime.controller.focus)
            if type(work) is not dict or work.get('id')!=grant.work_id:
                raise PermissionError('CURRENT_TASK_CREATION_WORK_REQUIRED')
            if work.get('revision')!=grant.work_revision:
                raise PermissionError('TASK_CREATION_WORK_REVISION_CHANGED')
            validate_capability(approval_capability,approvals=approvals,
                scope_sha256=scope_sha256,purpose=ctx.purpose,
                work_revision=work['revision'],work_id=grant.work_id,
                item_id=item['item_id'],item_sha256=item['item_sha256'],
                now_ms=int(runtime.authority.clock.now()*1000),ctx=ctx)
            return True
        if series:
            # A series instance is identified by its stable instance key only: the
            # binding carries the anchor's current CAS version, which moves after
            # every write in this shard and must not split one slot into two.
            event='series-instance-'+_hash([SERIES_BINDING_SCHEMA,item['item_id']])
            message_id='series-task-'+_hash(
                [SERIES_BINDING_SCHEMA,item['item_id']])[:32]
        else:
            event='host-task-creation-'+_hash(
                [grant.batch_binding_sha256,item['item_id'],item['item_sha256']])
            message_id='host-task-'+_hash(
                [grant.batch_binding_sha256,item['item_id']])[:32]
        from xcsoa_runtime.business.coordination.registered_tasks import _TaskLease
        registered_task = not series and type(host) is ProductionTaskHost and type(host.lease) is _TaskLease
        if registered_task:
            message_id = self.registered_task_message_id(ctx, item['task_ref'])
        snapshot=self._task_v2_snapshot(ctx,item,item_temporal=item['temporal'],
            approval_ref=grant.approval_ref)
        dispatch = getattr(host.lease, 'confirmed_dispatch', None) if registered_task else None
        if dispatch:
            unsigned = dict(item)
            unsigned.pop('item_sha256')
            if digest([unsigned, dispatch]) != item['item_sha256']:
                raise PermissionError('TASK_CONFIRMED_PAYLOAD_CHANGED')
            snapshot.update(dispatch=dispatch, reviewer_id=dispatch['reviewer_member_id'],
                            attention='TODAY' if dispatch['followup_schedule'] else 'SILENT',
                            reminder_opt_in=bool(dispatch['followup_schedule']))
        provenance=(STANDING_POLICY_OCCURRENCE if series
                    else self.TASK_CREATION_REPRESENTATION)
        snapshot.update(
            batch_id=details['batch_id'],manifest_sha256=details['manifest_sha256'],
            item_id=item['item_id'],item_sha256=item['item_sha256'],
            batch_binding_sha256=grant.batch_binding_sha256,
            source_anchors=item['source_anchors'],
            provenance=provenance)
        if series:
            # One slot, one instance: the identity and the approved schedule are
            # recorded on the fact so a later retry can be compared, not guessed.
            snapshot.update(
                series_instance_key=grant.instance_key,
                series_rule_id=grant.rule_id,
                series_rule_revision=grant.rule_revision,
                series_slot_local=grant.slot_local,
                series_schedule_revision=grant.approved_revision,
                series_schedule_fingerprint=grant.approved_fingerprint,
                series_schedule_status=grant.schedule_status,
                series_occurrence_receipt_sha256=grant.occurrence_receipt_sha256)
        p=dict(source_ref=ref,message_id=message_id,chat_id=ctx.conversation_ref,
            sender=self.TASK_CREATION_SENDER,content=_json(snapshot),
            artifact_ref=None,source_revision=None,event_time_ms=None,deleted=False,
            representation=provenance,
            approval_binding=binding,evidence_anchors=item['source_anchors'])
        payload_hash=_hash(p)
        fingerprint=_hash([*self.namespace.key,self._sources[ref]])
        receipt=dict(task_ref=item['task_ref'],item_id=item['item_id'],
            source_ref=ref,message_ref=message_id,batch_id=details['batch_id'],
            batch_binding_sha256=grant.batch_binding_sha256,
            representation=provenance,
            provenance=provenance)
        with self.task_creation_guard(ctx,source_anchors) as db:
            authorize()
            existing=db.execute('SELECT payload_hash FROM raw_events WHERE event_id=?',(event,)).fetchone()
            if not existing and registered_task:
                if db.execute('SELECT 1 FROM messages WHERE message_id=?', (message_id,)).fetchone():
                    raise ValueError('TASK_ALREADY_CONFIRMED')
            if existing is not None:
                if series:
                    # Same slot, same schedule: the fact is already there. A
                    # different schedule under the same key is not an overwrite,
                    # it is a refusal.
                    row=db.execute('SELECT content FROM messages WHERE message_id=?',
                        (message_id,)).fetchone()
                    revision=db.execute("SELECT count(*) FROM message_versions WHERE message_id=? AND normalization_status='APPLIED'",
                        (message_id,)).fetchone()[0]
                    try:stored=json.loads(row[0]) if row is not None else {}
                    except (TypeError,ValueError):stored={}
                    if (row is None or revision<1
                            or stored.get('series_instance_key')!=item['item_id']
                            or stored.get('series_schedule_fingerprint')
                            !=snapshot.get('series_schedule_fingerprint')):
                        return dict(receipt,status='HOLD',
                            reason='SERIES_INSTANCE_READBACK_MISMATCH',
                            source_version=None,message_revision=None)
                    return dict(receipt,status='ALREADY_COMMITTED',
                        source_version=self._version(db),message_revision=revision)
                # Exact readback, never a silent rewrite or a second Task.
                if existing[0]!=payload_hash:
                    return dict(receipt,status='HOLD',reason='TASK_CREATION_FACT_CONFLICT',
                        source_version=None,message_revision=None)
                row=db.execute('SELECT content FROM messages WHERE message_id=?',(message_id,)).fetchone()
                revision=db.execute("SELECT count(*) FROM message_versions WHERE message_id=? AND normalization_status='APPLIED'",(message_id,)).fetchone()[0]
                if row is None or row[0]!=p['content'] or revision<1:
                    return dict(receipt,status='HOLD',reason='TASK_CREATION_READBACK_MISMATCH',
                        source_version=None,message_revision=None)
                return dict(receipt,status='ALREADY_COMMITTED',
                    source_version=self._version(db),message_revision=revision)
            db.execute('INSERT INTO delivery_index.event_routes VALUES(?,?,?)',
                (event,payload_hash,fingerprint))
            db.execute('INSERT INTO raw_events VALUES(?,?,?,?,?)',
                (event,payload_hash,_json(p),provenance,'APPLIED'))
            db.execute('INSERT INTO message_versions VALUES(?,?,?,?)',
                (event,message_id,_json(p),'APPLIED'))
            self._replace(db,p);db.execute('UPDATE shard_state SET version=version+1')
            self._fault('task_creation_before_commit')
            authorize()
            version=self._version(db)
        return dict(receipt,status='CREATED',source_version=version,message_revision=1)

    def ingest_host_card_supplement(self, ctx, source_ref, *, event_id, message_id, content,
                                    event_time_ms, thread_id=None, root_id=None, parent_id=None,
                                    host_card_message_id=None):
        """Persist an authenticated card form text input into L1 shard with honest host provenance."""
        event = _identifier(event_id)
        mid = _identifier(message_id)
        if source_ref not in self._sources:
            raise ValueError('SOURCE_REF_UNKNOWN')
        self.authorize(ctx, source_ref, 'metadata')
        if callable(self.authorize_ingest):
            self.authorize_ingest(ctx, source_ref)
        if type(content) is not str or not (1 <= len(content.strip()) <= 100_000):
            raise ValueError('CARD_SUPPLEMENT_CONTENT_INVALID')
        if type(event_time_ms) is not int or event_time_ms < 0:
            raise ValueError('SOURCE_ORDER_INVALID')
        for opt_id in (thread_id, root_id, parent_id, host_card_message_id):
            if opt_id is not None:
                _identifier(opt_id)
        clean_text = content.strip()
        provenance = self.CARD_FORM_INPUT_REPRESENTATION
        p = dict(
            source_ref=source_ref,
            message_id=mid,
            chat_id=ctx.conversation_ref,
            sender=ctx.member_id,
            content=clean_text,
            artifact_ref=None,
            source_revision=None,
            event_time_ms=event_time_ms,
            deleted=False,
            representation=provenance,
        )
        origin = dict(
            thread_id=thread_id,
            root_id=root_id,
            parent_id=parent_id or host_card_message_id or root_id,
            authenticated_at=event_time_ms,
            raw_content_type='text',
            resources=[],
        )
        payload_hash = _hash(p)
        fingerprint = _hash([*self.namespace.key, self._sources[source_ref]])
        content_sha = hashlib.sha256(clean_text.encode('utf-8')).hexdigest()
        with self._connection(ctx, source_ref, write=True) as (db, _):
            index = self.root / 'delivery-index.sqlite'
            self._no_symlinks(index)
            db.execute('ATTACH DATABASE ? AS delivery_index', (index.as_uri() + '?mode=rw',))
            with db:
                db.execute('BEGIN IMMEDIATE')
                existing = db.execute('SELECT payload_hash FROM raw_events WHERE event_id=?', (event,)).fetchone()
                if existing is not None:
                    if existing[0] != payload_hash:
                        raise ValueError('CARD_SUPPLEMENT_FACT_CONFLICT')
                    rev = db.execute(
                        "SELECT count(*) FROM message_versions WHERE message_id=? AND normalization_status='APPLIED'",
                        (mid,),
                    ).fetchone()[0]
                    version = self._version(db)
                    return dict(
                        status='ALREADY_COMMITTED',
                        source_ref=source_ref,
                        message_ref=mid,
                        source_version=version,
                        message_revision=max(1, int(rev)),
                        representation=provenance,
                        content_sha256=content_sha,
                    )
                db.execute('INSERT INTO delivery_index.event_routes VALUES(?,?,?)', (event, payload_hash, fingerprint))
                db.execute('INSERT OR IGNORE INTO delivery_index.message_routes VALUES(?,?)', (mid, fingerprint))
                db.execute('INSERT INTO raw_events VALUES(?,?,?,?,?)', (event, payload_hash, _json(p), provenance, 'APPLIED'))
                db.execute('INSERT INTO message_versions VALUES(?,?,?,?)', (event, mid, _json(p), 'APPLIED'))
                self._replace(db, p)
                db.execute('INSERT INTO runtime_event_origins VALUES(?,?,?,?)', (event, mid, _hash(origin), _json(origin)))
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='message_read_metadata'").fetchone():
                    safe = _read_metadata_origin(origin)
                    db.execute(
                        'UPDATE message_read_metadata SET group_key=?,origin_metadata_json=? WHERE message_id=?',
                        (thread_id or root_id or mid, _json(safe), mid),
                    )
                db.execute('UPDATE shard_state SET version=version+1')
                version = self._version(db)
        return dict(
            status='STORED',
            source_ref=source_ref,
            message_ref=mid,
            source_version=version,
            message_revision=1,
            representation=provenance,
            content_sha256=content_sha,
        )

    def runtime_message_revision(self,ctx,source_ref,message_id):
        """Host logical message version, independent of platform timestamps."""
        _identifier(message_id)
        with self._connection(ctx,source_ref,metadata_only=True) as (db,_):
            value=db.execute("SELECT count(*) FROM message_versions WHERE message_id=? AND normalization_status='APPLIED'",(message_id,)).fetchone()[0]
            if value<1:
                m_row = db.execute("SELECT representation FROM messages WHERE message_id=? AND deleted=0", (message_id,)).fetchone()
                if m_row is not None and m_row[0] == 'LEGACY_NORMALIZED_ONLY':
                    return 1
                raise ValueError('MESSAGE_VERSION_HISTORY_LOST')
            return value

    def committed_delivery(self,ctx,source_ref,event_id):
        """Read an existing APPLIED event and its durable route, without ingest.

        This is an original-owner observation, not a new handling ledger. The
        caller still needs its current Source/M03 context and sealed receipt.
        """
        _identifier(event_id)
        with self._connection(ctx,source_ref) as (db,_):
            index=self.root/'delivery-index.sqlite'
            self._no_symlinks(index)
            db.execute('ATTACH DATABASE ? AS delivery_index',(index.as_uri()+'?mode=ro',))
            db.execute('BEGIN')
            try:
                event=db.execute('SELECT payload_hash,payload_json,normalization_status '
                    'FROM raw_events WHERE event_id=?',(event_id,)).fetchone()
                route=db.execute('SELECT payload_hash,shard_fingerprint '
                    'FROM delivery_index.event_routes WHERE event_id=?',(event_id,)).fetchone()
                origin=db.execute('SELECT message_id,origin_json FROM runtime_event_origins '
                    'WHERE event_id=?',(event_id,)).fetchone()
                if event is None or route is None or origin is None or event[2]!='APPLIED':
                    raise ValueError('ORIGINAL_COMMITTED_DELIVERY_UNAVAILABLE')
                payload=json.loads(event[1])
                fingerprint=_hash([*self.namespace.key,self._sources[source_ref]])
                if (event[0]!=route[0] or route[1]!=fingerprint or _hash(payload)!=event[0]
                        or payload['message_id']!=origin[0]):
                    raise ValueError('ORIGINAL_COMMITTED_DELIVERY_MISMATCH')
                version=self._version(db)
                db.execute('COMMIT')
            except BaseException:
                if db.in_transaction:db.execute('ROLLBACK')
                raise
        self.authorize(ctx,source_ref,'body')
        return dict(event_id=event_id,source_ref=source_ref,message_ref=origin[0],
            source_version=version,normalization_status='APPLIED',
            payload=payload,origin=json.loads(origin[1]),
            authority='ORIGINAL_L1_COMMITTED_EVENT_OBSERVATION')

    def message_origin(self,ctx,source_ref,message_id):
        """Authenticated origin metadata in the same original chat shard."""
        _identifier(message_id)
        with self._connection(ctx,source_ref) as (db,_):
            row=db.execute("SELECT o.origin_json FROM runtime_event_origins o JOIN raw_events r ON o.event_id=r.event_id WHERE o.message_id=? AND r.normalization_status='APPLIED' ORDER BY o.rowid DESC LIMIT 1",(message_id,)).fetchone()
            return json.loads(row[0]) if row else None

    @staticmethod
    def _order(previous, p, payload_hash):
        if previous is None:
            return 'APPLIED'
        if previous[0] == payload_hash:
            return 'UNCHANGED'
        old_revision, old_time = previous[1:]
        new_revision, new_time = p['source_revision'], p['event_time_ms']
        if old_revision is not None or new_revision is not None:
            old, new = old_revision, new_revision
        else:
            old, new = old_time, new_time
        if old is None or new is None:
            return 'ORDER_UNKNOWN'
        return 'APPLIED' if new > old else 'STALE' if new < old else 'MESSAGE_CONFLICT'

    def close(self):
        for db in list(self._active):
            try:
                db.close()
            finally:
                self._active.remove(db)
                self.connections_closed += 1
        self.closed = True
