"""Bounded CORE-EXEC intent/attempt owner, not a transport or workflow engine.

An explicit isolated initializer and borrowed connection keep migration separate
from construction. No socket, SDK sender, timer or service is assembled here.
ActionRun and Outbox use the existing C06 states; ACK is a separate fact.

Internal Wake occurrences live in this same database but are not Outbox send
states. Their outcome is decided from a proof the original Runtime already
acknowledged, never from a receipt this owner was merely told about.
"""
from xcsoa_runtime.auth import require_user_outbound
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
import hashlib
import json
import math
import os
import stat
from pathlib import Path
import sqlite3
import uuid

from xcsoa_runtime.auth import AuthContext, identifier
from xcsoa_runtime.execution.attachment_contract import AttachmentBinding
from xcsoa_runtime.execution.attachment_contract import UploadReceipt
from xcsoa_runtime.execution.attachment_contract import LookupReceipt

OUTBOX_NAME = "M11_OUTBOX.sqlite"


def _local_private_file(path):
    path = Path(path)
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError("EXACT_LOCAL_FILE_REQUIRED")
    st = path.stat(follow_symlinks=False)
    posix_bad = hasattr(os, "getuid") and (st.st_uid != os.getuid() or st.st_nlink != 1 or bool(st.st_mode & 0o077))
    if not stat.S_ISREG(st.st_mode) or posix_bad:
        raise PermissionError("ORIGINAL_FILE_CUSTODY_REQUIRED")
    return path


def open_current_outbox(path):
    path = _local_private_file(path)
    db = sqlite3.connect(path.as_uri()+"?mode=rw", uri=True, isolation_level=None,
                         timeout=1, check_same_thread=False, cached_statements=0)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA foreign_keys=ON")
        return db
    except BaseException:
        db.close()
        raise


OPERATIONS=frozenset({'REMIND','OWNER_REPORT','CAPTURE_REPLY','TUTOR_SUMMARY','ATTACHMENT','CALENDAR'})
SCHEMA='''
CREATE TABLE IF NOT EXISTS action_runs(
 action_run_id TEXT PRIMARY KEY, namespace TEXT NOT NULL, idempotency_key TEXT NOT NULL,
 input_hash TEXT NOT NULL, intent_json TEXT NOT NULL, subject_id TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('PROPOSED','AUTHORIZED','RUNNING','SUCCEEDED','FAILED','CANCELLED','NEEDS_RECONCILIATION')),
 fencing_token INTEGER NOT NULL CHECK(fencing_token>=0), created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
 UNIQUE(namespace,idempotency_key));
CREATE TABLE IF NOT EXISTS outbox_records(
 outbox_id TEXT PRIMARY KEY, action_run_id TEXT NOT NULL UNIQUE REFERENCES action_runs(action_run_id),
 namespace TEXT NOT NULL, idempotency_key TEXT NOT NULL, payload_hash TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('PENDING','LEASED','SENDING','SENT','RETRY_WAIT','UNKNOWN_DELIVERY','SUPPRESSED','FAILED')),
 attempt INTEGER NOT NULL CHECK(attempt>=0), fencing_token INTEGER NOT NULL CHECK(fencing_token>=0),
 lease_owner TEXT, lease_until INTEGER, next_attempt_at INTEGER NOT NULL,
 provider_message_id TEXT, last_error TEXT, version INTEGER NOT NULL CHECK(version>0),
 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, UNIQUE(namespace,idempotency_key));
CREATE TABLE IF NOT EXISTS execution_events(
 seq INTEGER PRIMARY KEY, outbox_id TEXT NOT NULL REFERENCES outbox_records(outbox_id),
 event TEXT NOT NULL, at_ms INTEGER NOT NULL, detail_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outbox_acknowledgements(
 ack_ref TEXT PRIMARY KEY, outbox_id TEXT NOT NULL REFERENCES outbox_records(outbox_id),
 namespace TEXT NOT NULL, observed_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS outbox_attachment_steps(
 outbox_id TEXT PRIMARY KEY REFERENCES outbox_records(outbox_id), binding_json TEXT NOT NULL,
 upload_request_key TEXT NOT NULL UNIQUE, send_request_key TEXT NOT NULL UNIQUE,
 phase TEXT NOT NULL CHECK(phase IN ('READY','UPLOADING','UPLOAD_UNKNOWN','UPLOAD_REJECTED','UPLOADED','SENDING','SEND_UNKNOWN','SENT')),
 file_key TEXT, http_status INTEGER, provider_code INTEGER, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS outbox_recipient_responses(
 response_ref TEXT PRIMARY KEY, outbox_id TEXT NOT NULL REFERENCES outbox_records(outbox_id),
 namespace TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('ACKNOWLEDGED','DECLINED','NO_RESPONSE','FAILED')),
 observed_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_exec_events_oid_ev_seq
 ON execution_events(outbox_id, event, seq);
CREATE INDEX IF NOT EXISTS ix_outbox_ns_state_due
 ON outbox_records(namespace, state, next_attempt_at);
'''

OUTBOX_INDEX_STATEMENTS = (
    "CREATE INDEX IF NOT EXISTS ix_exec_events_oid_ev_seq ON execution_events(outbox_id, event, seq)",
    "CREATE INDEX IF NOT EXISTS ix_outbox_ns_state_due ON outbox_records(namespace, state, next_attempt_at)",
)


def ensure_outbox_indexes(connection):
    """Idempotently ensure core Outbox query indexes exist on writable databases."""
    if type(connection) is not sqlite3.Connection or connection.in_transaction:
        return False
    try:
        tables = {
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('execution_events','outbox_records')"
            ).fetchall()
        }
        if not {'execution_events', 'outbox_records'} <= tables:
            return False
        for stmt in OUTBOX_INDEX_STATEMENTS:
            connection.execute(stmt)
        return True
    except sqlite3.OperationalError:
        # Read-only or locked connection: never fail constructor.
        return False

def canonical(value):
    def bounded(v,depth=0):
        if depth>32:raise ValueError('JSON_DEPTH')
        if type(v) is dict:
            if any(type(k) is not str for k in v):raise ValueError('JSON_KEY')
            for item in v.values():bounded(item,depth+1)
        elif type(v) in (list,tuple):
            for item in v:bounded(item,depth+1)
    bounded(value)
    text=json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False)
    if len(text.encode())>65536:raise ValueError('JSON_SIZE')
    return text

def digest(value):return hashlib.sha256(canonical(value).encode()).hexdigest()

@dataclass(frozen=True)
class Intent:
    operation: str
    object_id: str
    object_version: int
    recipient_binding_id: str
    audience_ref: str
    purpose: str
    payload_ref: str
    payload_hash: str
    source_bindings: tuple
    policy_version: int
    due_at_ms: int
    request_id: str

    def checked(self):
        if self.operation not in OPERATIONS:raise ValueError('OPERATION_UNSUPPORTED')
        if not all(identifier(v) for v in (self.object_id,self.recipient_binding_id,
                self.audience_ref,self.purpose,self.payload_ref,self.request_id)):
            raise ValueError('BOUND_REFERENCES_REQUIRED')
        if any('UNBOUND' in v.upper() for v in (self.recipient_binding_id,self.audience_ref)):
            raise ValueError('TARGET_UNBOUND')
        if any(type(v) is not int or v<1 for v in (self.object_version,self.policy_version)):
            raise ValueError('VERSION_REQUIRED')
        if type(self.due_at_ms) is not int or self.due_at_ms<0:raise ValueError('DUE_TIME_REQUIRED')
        if (type(self.payload_hash) is not str or len(self.payload_hash)!=64
                or any(c not in '0123456789abcdef' for c in self.payload_hash)):
            raise ValueError('PAYLOAD_HASH_REQUIRED')
        if type(self.source_bindings) is not tuple or not 1<=len(self.source_bindings)<=128:
            raise ValueError('SOURCE_BINDINGS_REQUIRED')
        for s in self.source_bindings:
            if type(s) is not dict or not s:raise ValueError('SOURCE_BINDING_INVALID')
            refs=[s[k] for k in ('source_ref','material_ref','ref','artifact_ref') if k in s]
            hashes=[s[k] for k in ('content_sha256','material_sha256','sha256') if k in s]
            if set(s) == {'dependency_kind','source_ref','field','catalog_sha256'} and s['dependency_kind'] == 'SOURCE_CATALOG_ENTRY_V1':
                hashes.append(s['catalog_sha256'])
            if (not refs or not hashes or any(type(r) is not str or not r for r in refs)
                    or any(type(h) is not str or len(h)!=64 or any(c not in '0123456789abcdef' for c in h) for h in hashes)
                    or any(type(s[k]) is not int or s[k]<1 for k in ('source_version','message_revision') if k in s)):
                raise ValueError('SOURCE_VERSION_HASH_REQUIRED')
        canonical(asdict(self))
        return self

    @property
    def key(self):
        self.checked()
        return digest([self.operation,self.object_id,self.object_version,
            self.recipient_binding_id,self.audience_ref,self.purpose,self.policy_version])

@dataclass(frozen=True)
class AttemptToken:
    outbox_id: str
    namespace: str
    fencing_token: int
    context: object=field(repr=False)
    issuer: object=field(repr=False,compare=False)

@dataclass(frozen=True)
class ProviderReceipt:
    outcome: str
    external_id: str | None=None
    provider_code: int | None=None
    http_status: int | None=None
    evidence_ref: str | None=None

    def checked(self):
        if self.outcome not in ('CONFIRMED_SENT','PROVEN_NOT_SENT','UNKNOWN'):
            raise ValueError('RECEIPT_OUTCOME')
        if self.outcome=='CONFIRMED_SENT':
            if not identifier(self.external_id) or type(self.provider_code) is not int or self.provider_code!=0:
                raise ValueError('EXPLICIT_PROVIDER_SUCCESS_REQUIRED')
        elif self.external_id is not None:raise ValueError('INCONSISTENT_RECEIPT')
        if self.provider_code is not None and type(self.provider_code) is not int:raise ValueError('PROVIDER_CODE_INVALID')
        if self.http_status is not None and (type(self.http_status) is not int or not 100<=self.http_status<=599):raise ValueError('HTTP_STATUS_INVALID')
        return self

@dataclass(frozen=True)
class ReservedIntentSnapshot:
    """Read-only copy of one already-reserved intent, never a write permit.

    ``row`` is a detached copy of the persisted Outbox row and
    ``frozen_intent`` is the exact intent stored with it. The first persisted
    ``due_at_ms``/payload is returned unchanged: holding this snapshot does not
    authorize a send, a retry or a payload rewrite, and it cannot be exchanged
    for a later action without that action's own Owner admission.
    """
    row: dict
    frozen_intent: Intent


# The attention decision reads the same bounded primary history the preview
# reads; 128 is the original ``history`` ceiling, and an incomplete read is a
# HOLD rather than "no recent effect". It is a constant here, not a tunable, so
# a caller cannot widen it until a truncated history looks complete.
ATTENTION_HISTORY_LIMIT=128

def initialize_isolated(connection, *, isolation_root):
    """Explicit test-only schema preparation, never called by bootstrap/owner."""
    if type(connection) is not sqlite3.Connection or connection.in_transaction:
        raise ValueError('ISOLATED_CONNECTION_REQUIRED')
    filename=connection.execute('PRAGMA database_list').fetchone()[2]
    root=Path(isolation_root)
    if (not filename or root.is_symlink() or not root.is_dir()
            or not Path(filename).resolve().is_relative_to(root.resolve())):
        raise ValueError('ISOLATED_DATABASE_ROOT_REQUIRED')
    connection.execute('PRAGMA foreign_keys=ON')
    connection.executescript(SCHEMA)


# Internal wake occurrences are not Outbox send states and never share the
# outbox_records lifecycle. They are kept in the same original M11 database so
# that one BEGIN IMMEDIATE covers reserve/claim without a second store.
WAKE_OCCURRENCE_STATES=frozenset({'PENDING','CLAIMED','DISPATCHED','UNKNOWN','INVALIDATED'})
WAKE_CLAIM_MODES=frozenset({'DISPATCH','RECONCILE'})
WAKE_RULE_DISPOSITIONS=frozenset({'CURRENT','CANCELLED','SUPERSEDED','REVOKED'})
# The only settlement port: the exact original Runtime that issued the proof.
# Both methods are required; there is deliberately no default, lenient verifier.
WAKE_OUTCOME_PORT_METHODS=('inspect_wake_outcome','verify_wake_outcome')
WAKE_SCHEMA='''
CREATE TABLE IF NOT EXISTS internal_wake_occurrences(
 namespace TEXT NOT NULL, occurrence_id TEXT NOT NULL, wake_id TEXT NOT NULL,
 runtime_scope_sha256 TEXT NOT NULL, owner_scope TEXT NOT NULL,
 task_ref TEXT NOT NULL, rule_id TEXT NOT NULL,
 task_schedule_revision INTEGER NOT NULL CHECK(task_schedule_revision>=1),
 rule_revision INTEGER NOT NULL CHECK(rule_revision>=1),
 immutable_receipt_json TEXT NOT NULL, receipt_sha256 TEXT NOT NULL,
 due_at_ms INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('PENDING','CLAIMED','DISPATCHED','UNKNOWN','INVALIDATED')),
 version INTEGER NOT NULL CHECK(version>0), fencing_token INTEGER NOT NULL CHECK(fencing_token>=0),
 lease_owner TEXT, lease_until_ms INTEGER,
 claim_mode TEXT CHECK(claim_mode IN ('DISPATCH','RECONCILE')),
 work_id TEXT, journal_event_id TEXT, journal_payload_hash TEXT,
 rule_disposition TEXT NOT NULL CHECK(rule_disposition IN ('CURRENT','CANCELLED','SUPERSEDED','REVOKED')),
 created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL,
 PRIMARY KEY(namespace,occurrence_id), UNIQUE(namespace,wake_id));
CREATE INDEX IF NOT EXISTS internal_wake_occurrences_due
 ON internal_wake_occurrences(namespace,state,due_at_ms);
'''


def initialize_wake_occurrences(connection, *, isolation_root):
    """Explicit isolated-only migration for the internal wake ledger.

    Deliberately separate from ``initialize_isolated`` and never invoked by the
    owner constructor or any bootstrap: production schema work remains an
    original Owner decision. A database outside the declared isolation root is
    refused, so this cannot be pointed at a live Outbox.
    """
    if type(connection) is not sqlite3.Connection or connection.in_transaction:
        raise ValueError('ISOLATED_CONNECTION_REQUIRED')
    filename=connection.execute('PRAGMA database_list').fetchone()[2]
    root=Path(isolation_root)
    if (not filename or root.is_symlink() or not root.is_dir()
            or not Path(filename).resolve().is_relative_to(root.resolve())):
        raise ValueError('ISOLATED_DATABASE_ROOT_REQUIRED')
    connection.executescript(WAKE_SCHEMA)

def _resolve_processing_card_rev(work: dict) -> int:
    burst_rev = work.get('_burst_status_card_rev')
    if type(burst_rev) is int and burst_rev >= 1:
        return burst_rev
    return int(work.get('revision', 1))


def _expected_processing_status_object_id(wid: str, work: dict, stage: str, is_create: bool) -> str:
    if is_create:
        card_rev = _resolve_processing_card_rev(work)
        return f'work_status_{wid}' if card_rev <= 1 else f'work_status_{wid}_r{card_rev}'
    from xcsoa_runtime.workspace.live_pipeline_host import LivePipelineHost
    return LivePipelineHost._status_update_object_id(wid, work['revision'], stage, work)


class OutboxOwner:
    def __init__(self,connection,*,authorize,clock,allow_commit=False,
                 wake_outcome_owner=None):
        if type(connection) is not sqlite3.Connection or not callable(authorize):
            raise ValueError('EXPLICIT_ORIGINAL_OWNER_PORTS_REQUIRED')
        if type(allow_commit) is not bool:raise ValueError('COMMIT_POLICY_REQUIRED')
        # Pre-existing external Outbox users may keep the default. A supplied
        # port must be the original Runtime itself, not a duck-typed stand-in
        # that could answer True without the Journal.
        if wake_outcome_owner is not None and not all(
                callable(getattr(wake_outcome_owner,name,None))
                for name in WAKE_OUTCOME_PORT_METHODS):
            raise ValueError('WAKE_OUTCOME_OWNER_PORT_REQUIRED')
        self.connection=connection;self.authorize=authorize;self.clock=clock
        self.allow_commit=allow_commit;self._issuer=object();self._last_now=None
        self.wake_outcome_owner=wake_outcome_owner
        self._reminder_attention=None
        ensure_outbox_indexes(self.connection)

    def _now(self):
        n=self.clock.now()
        if type(n) not in (int,float) or not math.isfinite(n) or n<0:raise ValueError('CLOCK_INVALID')
        value=int(n*1000)
        if self._last_now is not None and value<self._last_now:raise ValueError('CLOCK_MOVED_BACKWARD')
        self._last_now=value
        return value

    def _scope(self,ctx):
        if type(ctx) is not AuthContext:raise PermissionError('ORIGINAL_CONTEXT_REQUIRED')
        b=ctx.binding
        return digest([b.provider,b.tenant_id,b.app_id,b.binding_id,b.version,
            ctx.principal_id,ctx.member_id,ctx.audience_ref])

    @property
    def ordinary_chat_only(self):
        return getattr(self,'_ordinary_chat_only',False)

    def restrict_to_ordinary_chat(self):
        # Reduce this Owner's authority; never a grant or a reset.
        self._ordinary_chat_only=True

    def _require_wake_writes(self):
        if self.ordinary_chat_only:raise PermissionError('ORDINARY_CHAT_WAKE_WRITES_DISABLED')

    def _admit(self,ctx,operation,intent=None):
        scope=self._scope(ctx)
        if (self.ordinary_chat_only and operation!='READ' and intent is not None
                and (type(intent) is not Intent or intent.operation!='CAPTURE_REPLY')):
            raise PermissionError('ORDINARY_CHAT_REPLY_ONLY_OUTBOX')
        if operation=='COMMIT' and not self.allow_commit:raise PermissionError('CAPTURE_ONLY')
        if self.authorize(ctx,operation,intent) is not True:raise PermissionError('CURRENT_PERMISSION_REQUIRED')
        return scope

    @contextmanager
    def _transaction(self):
        if self.connection.in_transaction:raise ValueError('AMBIENT_TRANSACTION_NOT_SUPPORTED')
        marker='original_outbox_'+uuid.uuid4().hex
        self.connection.execute('BEGIN IMMEDIATE')
        try:
            self.connection.execute('SAVEPOINT '+marker)
            yield
            # A trusted time fence can abort an expired scope's business tx and
            # commit only its original time floor. Never commit subsequent
            # implicit writes if an authorizer caught that denial and continued.
            self.connection.execute('RELEASE SAVEPOINT '+marker)
            self.connection.commit()
        except BaseException:
            self.connection.rollback();raise

    def _row(self,outbox_id,scope):
        cursor=self.connection.execute('''SELECT o.*,a.intent_json,a.state AS action_state,
            a.subject_id,a.input_hash,a.created_at AS action_created_at,
            a.updated_at AS action_updated_at,a.fencing_token AS action_fencing_token
            FROM outbox_records o JOIN action_runs a USING(action_run_id)
            WHERE o.outbox_id=? AND o.namespace=?''',(outbox_id,scope))
        row=cursor.fetchone()
        return dict(zip([x[0] for x in cursor.description],row)) if row is not None else None

    def _intent(self,row):
        d=json.loads(row['intent_json']);d['source_bindings']=tuple(d['source_bindings'])
        return Intent(**d).checked()

    def _event(self,outbox_id,event,**detail):
        self.connection.execute('INSERT INTO execution_events(outbox_id,event,at_ms,detail_json) VALUES(?,?,?,?)',
            (outbox_id,event,self._now(),canonical(detail)))

    def reserve(self,ctx,intent):
        require_user_outbound()
        if intent.operation=='ATTACHMENT':raise ValueError('USE_RESERVE_ATTACHMENT')
        self._admit(ctx,'PROPOSE',intent.checked())
        with self._transaction():return self.reserve_in_transaction(ctx,intent)

    def reserve_in_transaction(self,ctx,intent):
        require_user_outbound()
        if not self.connection.in_transaction:raise ValueError('CALLER_TRANSACTION_REQUIRED')
        if type(intent) is not Intent:raise ValueError('INTENT_REQUIRED')
        intent.checked();scope=self._admit(ctx,'PROPOSE',intent)
        body=canonical(asdict(intent));semantic=asdict(intent);semantic.pop('request_id')
        input_hash=digest(semantic)
        old=self.connection.execute('SELECT outbox_id FROM outbox_records WHERE namespace=? AND idempotency_key=?',
            (scope,intent.key)).fetchone()
        if old:
            row=self._row(old[0],scope)
            if row['input_hash']!=input_hash:raise ValueError('IDEMPOTENCY_PAYLOAD_CONFLICT')
            return row
        now=self._now();aid='action-'+uuid.uuid4().hex;oid='outbox-'+uuid.uuid4().hex
        self.connection.execute('INSERT INTO action_runs VALUES(?,?,?,?,?,?,?,0,?,?)',
            (aid,scope,intent.key,input_hash,body,ctx.principal_id,'PROPOSED',now,now))
        self.connection.execute('''INSERT INTO outbox_records VALUES(?,?,?,?,?,?,0,0,NULL,NULL,?,NULL,NULL,1,?,?)''',
            (oid,aid,scope,intent.key,intent.payload_hash,'PENDING',intent.due_at_ms,now,now))
        self._event(oid,'INTENT_RESERVED',dispatch_allowed=False)
        return self._row(oid,scope)

    def inspect(self,ctx,outbox_id):
        scope=self._admit(ctx,'READ');row=self._row(outbox_id,scope)
        if row is not None:self._admit(ctx,'READ',self._intent(row))
        return row

    def lookup_reserved_intent(self,ctx,candidate):
        """Read back the intent already reserved for this key; never reserve.

        The candidate supplies the *existing* namespace/idempotency key and
        nothing else: it can never overwrite the persisted due time, payload or
        source bindings. Two current READ admissions bracket the read - the
        first before any row is located, the second against the original
        persisted intent - so a caller without current READ, or from another
        namespace, learns nothing. No reserve/commit, event or state write is
        performed here; the first persisted ``due_at_ms`` stays authoritative.
        """
        if type(candidate) is not Intent:raise ValueError('INTENT_REQUIRED')
        candidate.checked()
        scope=self._admit(ctx,'READ')
        found=self.connection.execute(
            'SELECT outbox_id FROM outbox_records WHERE namespace=? AND idempotency_key=?',
            (scope,candidate.key)).fetchone()
        if found is None:return None
        row=self._row(found[0],scope)
        if row is None:return None
        persisted=self._intent(row)
        self._admit(ctx,'READ',persisted)
        return ReservedIntentSnapshot(row=dict(row),frozen_intent=persisted)

    def suppress(self,ctx,outbox_id,*,expected_version,reason_ref):
        """Cancel an unstarted intent; never erase a possible provider effect.

        Submission/cancellation evidence is checked by the original host owner
        at CANCEL. A sending/unknown/sent row requires reconciliation instead.
        """
        if type(expected_version) is not int or expected_version<1 or not identifier(reason_ref):
            raise ValueError('CANCELLATION_REFERENCE_REQUIRED')
        scope=self._admit(ctx,'CANCEL')
        with self._transaction():
            row=self._row(outbox_id,scope)
            if row is None:raise ValueError('NOT_FOUND_OR_NOT_AUTHORIZED')
            self._admit(ctx,'CANCEL',self._intent(row))
            if row['state']=='SUPPRESSED':
                previous=self.connection.execute("SELECT detail_json FROM execution_events WHERE outbox_id=? AND event='INTENT_SUPPRESSED' ORDER BY seq DESC LIMIT 1",(outbox_id,)).fetchone()
                if previous is None or json.loads(previous[0]).get('reason_ref')!=reason_ref:
                    raise ValueError('CANCELLATION_REFERENCE_CONFLICT')
                return row
            if (row['last_error'] == 'RECONCILED_ATOMIC_SAME_EFFECT'
                    or row['state'] not in ('PENDING','LEASED','RETRY_WAIT')):
                raise ValueError('POSSIBLE_EFFECT_REQUIRES_RECONCILIATION')
            if row['version']!=expected_version:raise ValueError('STALE_VERSION')
            self._suppress_unstarted(row, reason_ref)
            return self._row(outbox_id,scope)

    def _suppress_unstarted(self, row, reason_ref):
        """The current business transaction has revoked this exact unsent effect."""
        if (not self.connection.in_transaction or row['state'] not in ('PENDING','LEASED','RETRY_WAIT')
                or row.get('last_error') == 'RECONCILED_ATOMIC_SAME_EFFECT'):
            raise ValueError('POSSIBLE_EFFECT_REQUIRES_RECONCILIATION')
        now=self._now();fence=row['fencing_token']+1
        outbox_id=row['outbox_id']
        self.connection.execute("UPDATE outbox_records SET state='SUPPRESSED',fencing_token=?,lease_owner=NULL,lease_until=NULL,version=version+1,updated_at=? WHERE outbox_id=?",(fence,now,outbox_id))
        self.connection.execute("UPDATE action_runs SET state='CANCELLED',fencing_token=?,updated_at=? WHERE action_run_id=?",(fence,now,row['action_run_id']))
        self._event(outbox_id,'INTENT_SUPPRESSED',reason_ref=reason_ref)

    def due(self,ctx,*,limit=32):
        scope=self._admit(ctx,'READ')
        if type(limit) is not int or not 1<=limit<=128:raise ValueError('LIMIT_INVALID')
        rows=self.connection.execute('''SELECT outbox_id FROM outbox_records WHERE namespace=?
            AND state IN ('PENDING','RETRY_WAIT') AND next_attempt_at<=? ORDER BY next_attempt_at,outbox_id LIMIT ?''',
            (scope,self._now(),limit)).fetchall()
        return [self.inspect(ctx,r[0]) for r in rows]

    def confirmed_work_reply(self, ctx, work_id, revision, request_id, *, include_clarification=False):
        """Read one registered M11 reply using its existing scoped idempotency index."""
        namespace = self._admit(ctx, 'READ')
        recipient = getattr(ctx, 'recipient_binding_id', ctx.binding.binding_id)
        prefixes = ('work_clarification_', 'work_reply_') if include_clarification else ('work_reply_',)
        found = None
        for prefix in prefixes:
            key = digest(['CAPTURE_REPLY', prefix + work_id, revision, recipient,
                          ctx.audience_ref, ctx.purpose, 1])
            found = self.connection.execute(
                'SELECT outbox_id FROM outbox_records WHERE namespace=? AND idempotency_key=?',
                (namespace, key)).fetchone()
            if found:
                break
        if not found:
            return None
        row = self.inspect(ctx, found[0])
        intent = self._intent(row)
        if (row['state'] == 'SENT' and row['action_state'] == 'SUCCEEDED' and row['attempt'] == 1
                and row['provider_message_id'] and row['subject_id'] == ctx.member_id
                and row['updated_at'] == row['action_updated_at'] and intent.request_id == request_id):
            return row['updated_at']
        return None

    def history(self,ctx,*,operation,limit=128):
        """Bounded read-only primary history for cooldown/reconciliation views.

        Truncation is explicit; consumers must HOLD instead of interpreting an
        omitted possible effect as permission to notify again. No new queue.
        """
        scope=self._admit(ctx,'READ')
        if operation not in OPERATIONS:raise ValueError('OPERATION_UNSUPPORTED')
        if type(limit) is not int or not 1<=limit<=128:raise ValueError('LIMIT_INVALID')
        ids=self.connection.execute('''SELECT o.outbox_id FROM outbox_records o
            JOIN action_runs a USING(action_run_id) WHERE o.namespace=?
            ORDER BY o.created_at,o.outbox_id LIMIT ?''',(scope,limit+1)).fetchall()
        # Bound the entire namespace before filtering. This remains portable to
        # SQLite builds without JSON1 and cannot hide an older UNKNOWN row.
        rows=[self.inspect(ctx,r[0]) for r in ids[:limit]]
        return dict(rows=[r for r in rows if self._intent(r).operation==operation],
                    complete=len(ids)<=limit,now_ms=self._now())

    def records(self,ctx,outbox_id):
        row=self.inspect(ctx,outbox_id)
        if row is None:return None
        i=self._intent(row)
        action=dict(action_run_id=row['action_run_id'],request_id=i.request_id,
            operation=i.operation,subject_id=row['subject_id'],object_id=i.object_id,
            object_version=i.object_version,payload_hash=row['input_hash'],
            idempotency_key=row['idempotency_key'],state=row['action_state'],step_index=0,
            fencing_token=row['action_fencing_token'],policy_version=i.policy_version,
            created_at=row['action_created_at'],updated_at=row['action_updated_at'])
        outbox=dict(outbox_id=row['outbox_id'],action_run_id=row['action_run_id'],step_id='step:1',
            recipient_binding_id=i.recipient_binding_id,payload_ref=i.payload_ref,
            payload_hash=i.payload_hash,idempotency_key=row['idempotency_key'],state=row['state'],
            attempt=row['attempt'],fencing_token=row['fencing_token'],
            created_at=row['created_at'],updated_at=row['updated_at'])
        for key in ('lease_owner','lease_until','provider_message_id','last_error','next_attempt_at'):
            if row[key] is not None:outbox[key]=row[key]
        for key in ('lease_owner','lease_until'):
            if row[key] is not None:action[key]=row[key]
        result=dict(ActionRun=action,OutboxRecord=outbox)
        result['RecipientStatus']=self.recipient_status(ctx,outbox_id)
        return result

    def claim(self,ctx,outbox_id,*,worker,expected_version,lease_ms=60000):
        require_user_outbound()
        if not identifier(worker) or type(lease_ms) is not int or not 1000<=lease_ms<=60000:
            raise ValueError('LEASE_FIELDS')
        if type(expected_version) is not int or expected_version<1:raise ValueError('VERSION_REQUIRED')
        scope=self._admit(ctx,'COMMIT')
        with self._transaction():
            row=self._row(outbox_id,scope)
            if row is None:raise ValueError('NOT_FOUND_OR_NOT_AUTHORIZED')
            self._admit(ctx,'COMMIT',self._intent(row));now=self._now()
            if self._intent(row).operation=='ATTACHMENT' and self._attachment(outbox_id) is None:
                raise ValueError('ATTACHMENT_CHECKPOINT_REQUIRED')
            if (row['version']!=expected_version or row['state'] not in ('PENDING','RETRY_WAIT')
                    or row['next_attempt_at']>now or row['attempt']>=3):raise ValueError('NOT_CLAIMABLE')
            self.connection.execute('''UPDATE outbox_records SET state='LEASED',lease_owner=?,lease_until=?,
                fencing_token=fencing_token+1,version=version+1,updated_at=? WHERE outbox_id=? AND version=?''',
                (worker,now+lease_ms,now,outbox_id,expected_version))
            self.connection.execute("UPDATE action_runs SET state='AUTHORIZED',fencing_token=?,updated_at=? WHERE action_run_id=?",
                (row['fencing_token']+1,now,row['action_run_id']))
            self._event(outbox_id,'LEASED',worker=worker,fencing_token=row['fencing_token']+1)
            return self._row(outbox_id,scope)

    # -- internal wake occurrences: bounded identity ledger, no external effect
    def _wake_row(self,occurrence_id,scope):
        cursor=self.connection.execute('''SELECT * FROM internal_wake_occurrences
            WHERE occurrence_id=? AND owner_scope=? ORDER BY namespace''',(occurrence_id,scope))
        rows=cursor.fetchall()
        if len(rows)>1:raise ValueError('WAKE_OCCURRENCE_AMBIGUOUS')
        if not rows:return None
        return dict(zip([x[0] for x in cursor.description],rows[0]))

    def _wake_row_in_namespace(self,namespace,occurrence_id):
        cursor=self.connection.execute('''SELECT * FROM internal_wake_occurrences
            WHERE namespace=? AND occurrence_id=?''',(namespace,occurrence_id))
        row=cursor.fetchone()
        return dict(zip([x[0] for x in cursor.description],row)) if row is not None else None

    def matches_settled_wake(self,ctx,receipt,*,work_id,checkpoint_scope):
        """Match a dispatched Work and its already scope-checked checkpoint to M11."""
        scope=self._admit(ctx,'READ')
        namespace,occurrence_id=receipt.get('namespace'),receipt.get('occurrence_id')
        if not isinstance(namespace,str) or not isinstance(occurrence_id,str):return False
        row=self._wake_row_in_namespace(namespace,occurrence_id)
        return (row is not None and row['state']=='DISPATCHED' and row['work_id']==work_id
                and row['owner_scope']==scope and row['runtime_scope_sha256']==checkpoint_scope
                and row['immutable_receipt_json']==canonical(receipt))

    def reserve_wake_occurrence(self,ctx,occurrence,*,immutable_owner_receipt):
        """Reserve one internal occurrence identity in this original M11 DB.

        Identity is ``(namespace, occurrence_id)`` bound to the immutable
        receipt hash and to this owner's original scope. Re-reserving the same
        schedule slot returns the stored row instead of adding a second one; the
        same identity with a different payload is a conflict. Nothing here
        writes an action_run, an outbox_records row, an execution event or a
        Work: the internal occurrence is not an Outbox send state and reserves
        no dispatch permission.
        """
        self._require_wake_writes()
        from xcsoa_runtime.business.coordination.task_coordination import WakeOccurrenceV1
        if type(occurrence) is not WakeOccurrenceV1:
            raise ValueError('WAKE_OCCURRENCE_REQUIRED')
        if type(immutable_owner_receipt) is not dict:
            raise ValueError('IMMUTABLE_OWNER_RECEIPT_REQUIRED')
        # The immutable receipt is the occurrence payload without its own hash.
        # A declared hash, when present, must be the occurrence's; the payload is
        # then re-hashed so a caller cannot attach a different schedule, goal or
        # scope to the same identity.
        receipt=dict(immutable_owner_receipt)
        declared=receipt.pop('immutable_receipt_sha256',None)
        if declared is not None and declared!=occurrence.immutable_receipt_sha256:
            raise ValueError('IMMUTABLE_OWNER_RECEIPT_MISMATCH')
        if digest(receipt)!=occurrence.immutable_receipt_sha256:
            raise ValueError('IMMUTABLE_OWNER_RECEIPT_MISMATCH')
        scope=self._admit(ctx,'PROPOSE')
        with self._transaction():
            return self._reserve_wake_occurrence_in_transaction(
                ctx,scope,occurrence,receipt)

    def _reserve_wake_occurrence_in_transaction(self,ctx,scope,occurrence,receipt):
        self._require_wake_writes()
        if not self.connection.in_transaction:raise ValueError('CALLER_TRANSACTION_REQUIRED')
        self._admit(ctx,'PROPOSE')
        now=self._now()
        old=self._wake_row_in_namespace(occurrence.namespace,occurrence.occurrence_id)
        if old is not None:
            if (old['receipt_sha256']!=occurrence.immutable_receipt_sha256
                    or old['owner_scope']!=scope):
                raise ValueError('WAKE_OCCURRENCE_IDENTITY_CONFLICT')
            return old
        clash=self.connection.execute('''SELECT occurrence_id FROM internal_wake_occurrences
            WHERE namespace=? AND wake_id=?''',(occurrence.namespace,occurrence.wake_id)).fetchone()
        if clash is not None:raise ValueError('WAKE_ID_CONFLICT')
        self.connection.execute('''INSERT INTO internal_wake_occurrences(
            namespace,occurrence_id,wake_id,runtime_scope_sha256,owner_scope,task_ref,rule_id,
            task_schedule_revision,rule_revision,immutable_receipt_json,receipt_sha256,due_at_ms,
            state,version,fencing_token,lease_owner,lease_until_ms,claim_mode,
            work_id,journal_event_id,journal_payload_hash,rule_disposition,
            created_at_ms,updated_at_ms)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
            (occurrence.namespace,occurrence.occurrence_id,occurrence.wake_id,
             occurrence.runtime_scope_sha256,scope,occurrence.task_ref,occurrence.rule_id,
             occurrence.approved_task_revision,occurrence.rule_revision,
             canonical(receipt),occurrence.immutable_receipt_sha256,occurrence.due_at_ms,
             'PENDING',1,0,None,None,None,None,None,None,'CURRENT',now,now))
        return self._wake_row_in_namespace(occurrence.namespace,occurrence.occurrence_id)

    def claim_wake_occurrence(self,ctx,occurrence_id,*,worker,expected_version,
                              lease_ms=60000,mode='DISPATCH'):
        """Claim one reserved occurrence as a durable ledger fence only.

        The claim frees the reservation for exactly one worker by row version and
        fencing token, and it does not authorize dispatch or create Work: fresh
        authorization for a Wake attempt is a separate original Owner operation,
        so the result reports ``dispatch_allowed=False``. An expired lease never
        proves that no Work happened; reclaiming it needs the original
        maintenance authority, which this packet does not hold, so it HOLDs
        instead of silently re-leasing.
        """
        self._require_wake_writes()
        if not identifier(worker) or type(lease_ms) is not int or not 1000<=lease_ms<=600000:
            raise ValueError('LEASE_FIELDS')
        if type(expected_version) is not int or expected_version<1:
            raise ValueError('VERSION_REQUIRED')
        if mode not in WAKE_CLAIM_MODES:raise ValueError('WAKE_CLAIM_MODE_REQUIRED')
        if mode=='RECONCILE':raise ValueError('RECONCILE_AUTHORITY_OWNER_HOLD')
        scope=self._admit(ctx,'COMMIT')
        with self._transaction():
            self._admit(ctx,'COMMIT')
            row=self._wake_row(occurrence_id,scope)
            if row is None:raise ValueError('WAKE_OCCURRENCE_NOT_FOUND')
            now=self._now()
            if row['rule_disposition']!='CURRENT':raise ValueError('WAKE_RULE_NOT_CURRENT')
            if row['version']!=expected_version:raise ValueError('STALE_WAKE_OCCURRENCE_VERSION')
            if row['state']!='PENDING':
                if (row['state']=='CLAIMED' and row['lease_until_ms'] is not None
                        and now>=row['lease_until_ms']):
                    raise ValueError('WAKE_CLAIM_LEASE_EXPIRED_OWNER_HOLD')
                raise ValueError('WAKE_OCCURRENCE_ALREADY_CLAIMED')
            fence=row['fencing_token']+1
            cursor=self.connection.execute('''UPDATE internal_wake_occurrences SET state='CLAIMED',
                lease_owner=?,lease_until_ms=?,claim_mode=?,fencing_token=?,version=version+1,
                updated_at_ms=? WHERE namespace=? AND occurrence_id=? AND version=? AND state='PENDING' ''',
                (worker,now+lease_ms,mode,fence,now,row['namespace'],occurrence_id,expected_version))
            if cursor.rowcount!=1:raise ValueError('WAKE_OCCURRENCE_CLAIM_RACE')
            return dict(occurrence_id=row['occurrence_id'],namespace=row['namespace'],
                state='CLAIMED',version=expected_version+1,fencing_token=fence,worker=worker,
                lease_until_ms=now+lease_ms,mode=mode,issuer=self._issuer,
                dispatch_allowed=False,external_send='NOT_ASSEMBLED',
                acknowledgement='NOT_IMPLIED')

    @staticmethod
    def _wake_result(status,row,**extra):
        result=dict(status=status,occurrence_id=row['occurrence_id'],
            namespace=row['namespace'],state=row['state'],version=row['version'],
            fencing_token=row['fencing_token'],work_id=row['work_id'],
            journal_event_id=row['journal_event_id'],
            journal_payload_hash=row['journal_payload_hash'],
            dispatch_allowed=False,external_send='NOT_ASSEMBLED',
            acknowledgement='NOT_IMPLIED')
        result.update(extra)
        return result

    @staticmethod
    def _wake_hold(reason,occurrence_id,*,row=None,detail=None):
        result=dict(status='HOLD',reason=reason,occurrence_id=occurrence_id,
            state=None if row is None else row['state'],
            version=None if row is None else row['version'],
            fencing_token=None if row is None else row['fencing_token'],
            work_id=None if row is None else row['work_id'],
            dispatch_allowed=False,external_send='NOT_ASSEMBLED',
            acknowledgement='NOT_IMPLIED')
        if detail is not None:result['detail']=detail
        return result

    @staticmethod
    def _wake_expected_payload_hash(row):
        """Re-derive the exact payload hash ``submit_wake`` persisted.

        The original Runtime computes
        ``digest({wake_id, goal, owner_receipt})``. The occurrence ledger keeps
        the same immutable receipt, so the expected value is reproducible here
        instead of being taken from the caller. A receipt body that no longer
        hashes to its own column is a damaged row and is refused.
        """
        try:
            receipt=json.loads(row['immutable_receipt_json'])
        except (ValueError,TypeError):
            raise ValueError('WAKE_IMMUTABLE_RECEIPT_INVALID') from None
        if type(receipt) is not dict or digest(receipt)!=row['receipt_sha256']:
            raise ValueError('WAKE_IMMUTABLE_RECEIPT_MISMATCH')
        goal=receipt.get('goal')
        if type(goal) is not str or not goal:
            raise ValueError('WAKE_IMMUTABLE_RECEIPT_MISMATCH')
        return digest(dict(wake_id=row['wake_id'],goal=goal,receipt=receipt))

    def _wake_claim_matches(self,claim,row):
        """Only this owner's exact current claim for this exact row qualifies.

        A copied dictionary, another process's token, another occurrence, an
        older version or a superseded fencing token all fail here. A holder of
        the token cannot move the row, and a forged one cannot settle it.
        """
        if claim.get('issuer') is not self._issuer:return False
        return (claim.get('occurrence_id')==row['occurrence_id']
            and claim.get('namespace')==row['namespace']
            and claim.get('state')=='CLAIMED'
            and type(claim.get('version')) is int
            and claim.get('version')==row['version']
            and type(claim.get('fencing_token')) is int
            and claim.get('fencing_token')==row['fencing_token']
            and claim.get('worker')==row['lease_owner']
            and claim.get('lease_until_ms')==row['lease_until_ms']
            and claim.get('mode')==row['claim_mode'])

    def record_wake_outcome(self,ctx,*,occurrence_id,claim_token,
                            immutable_receipt_hash,journal_evidence=None):
        """Settle one claimed internal occurrence from an original proof.

        The two truth sources stay separate. The bound original Runtime takes
        its own lock, re-verifies its Journal prefix and the immutable receipt
        artifact, and issues one immutable proof - that happens *before* this
        transaction opens. Only then does the original M11 transaction re-read
        the row and re-decide on the current version, fencing token, lease
        owner, claim mode, rule disposition and the current authority. No
        Workspace lock is taken inside the transaction, no Runtime method that
        reads the Journal is called there, and nothing here opens a socket.

        Only an exact ``WORK_CREATED`` proof settles ``DISPATCHED``, and only
        with the ``work_id`` that proof carries. A Wake that was acknowledged
        without a Work settles ``UNKNOWN`` and is never upgraded or re-sent. A
        Task that was cancelled may still record a Work that already happened:
        that records a fact and authorizes no new execution. An absent or
        untrustworthy proof HOLDs instead of guessing, and the same settled
        proof is idempotent.

        This writes no ``action_runs``/``outbox_records``/``execution_events``
        row: an internal occurrence state is not an Outbox send state, and this
        never reports ``SENT``, a provider result or a recipient ACK.
        """
        if self.wake_outcome_owner is None:
            return self._wake_hold('WAKE_OUTCOME_OWNER_NOT_BOUND',occurrence_id)
        if type(occurrence_id) is not str or not occurrence_id:
            raise ValueError('WAKE_OCCURRENCE_ID_REQUIRED')
        if (type(immutable_receipt_hash) is not str or len(immutable_receipt_hash)!=64
                or any(c not in '0123456789abcdef' for c in immutable_receipt_hash)):
            raise ValueError('IMMUTABLE_RECEIPT_HASH_REQUIRED')
        if type(claim_token) is not dict:raise ValueError('WAKE_CLAIM_TOKEN_REQUIRED')
        if journal_evidence is not None:
            from xcsoa_runtime.workspace.runtime_assembly import WakeJournalEvidence
            # A bridge dictionary is not a proof, however complete it looks.
            if type(journal_evidence) is not WakeJournalEvidence:
                raise ValueError('WAKE_OUTCOME_PROOF_REQUIRED')
        self._require_wake_writes()
        scope=self._admit(ctx,'READ')
        row=self._wake_row(occurrence_id,scope)
        if row is None:raise ValueError('WAKE_OCCURRENCE_NOT_FOUND')
        if row['receipt_sha256']!=immutable_receipt_hash:
            raise ValueError('WAKE_OCCURRENCE_RECEIPT_CONFLICT')
        expected_payload_hash=self._wake_expected_payload_hash(row)
        # Step outside the transaction: the original Runtime still owns the
        # Journal, and only it may decide what was acknowledged.
        try:
            proof=self.wake_outcome_owner.inspect_wake_outcome(
                ctx,wake_id=row['wake_id'],
                expected_payload_hash=expected_payload_hash)
        except Exception as held:                   # noqa: BLE001
            return self._wake_hold('WAKE_OUTCOME_PROOF_UNAVAILABLE',occurrence_id,
                                   row=row,detail=str(held))
        if journal_evidence is not None and not self._wake_same_proof(
                journal_evidence,proof):
            # The caller's receipt disagrees with the Runtime's own re-read.
            return self._wake_hold('WAKE_OUTCOME_PROOF_MISMATCH',occurrence_id,
                                   row=row)
        with self._transaction():
            self._admit(ctx,'RECONCILE')
            row=self._wake_row(occurrence_id,scope)
            if row is None:raise ValueError('WAKE_OCCURRENCE_NOT_FOUND')
            if row['receipt_sha256']!=immutable_receipt_hash:
                raise ValueError('WAKE_OCCURRENCE_RECEIPT_CONFLICT')
            if row['state']=='DISPATCHED':
                same=(proof.status=='WORK_CREATED'
                      and row['work_id']==proof.work_id
                      and row['journal_event_id']==proof.work_created_event_id
                      and row['journal_payload_hash']==expected_payload_hash)
                if not same:raise ValueError('WAKE_SETTLEMENT_CONFLICT')
                return self._wake_result('IDEMPOTENT',row)
            if row['state']=='UNKNOWN':
                # UNKNOWN is not a lesser DISPATCHED. A late Work cannot
                # retroactively prove this occurrence was dispatched, and this
                # owner will not re-send to find out.
                return self._wake_hold('WAKE_UNKNOWN_NOT_UPGRADABLE',
                                       occurrence_id,row=row)
            if row['state']!='CLAIMED':
                return self._wake_hold('WAKE_OCCURRENCE_NOT_CLAIMED',
                                       occurrence_id,row=row)
            if not self._wake_claim_matches(claim_token,row):
                return self._wake_hold('WAKE_CLAIM_STALE',occurrence_id,row=row)
            if proof.status=='ABSENT':
                # Nothing was ever acknowledged for this wake: no fact exists.
                return self._wake_hold('WAKE_OUTCOME_NOT_ACKNOWLEDGED',
                                       occurrence_id,row=row)
            if proof.status=='HOLD':
                return self._wake_hold('WAKE_OUTCOME_JOURNAL_HOLD',
                                       occurrence_id,row=row)
            if proof.status!='WORK_CREATED':
                return self._settle_wake_unknown(row,expected_payload_hash)
            if not self.wake_outcome_owner.verify_wake_outcome(
                    ctx,proof,wake_id=row['wake_id'],
                    expected_payload_hash=expected_payload_hash,
                    expected_scope_sha256=row['runtime_scope_sha256']):
                # Not this Runtime's registered proof, another scope, another
                # Wake or a rebuilt clone: uncertainty, never a success.
                return self._wake_hold('WAKE_OUTCOME_PROOF_UNVERIFIED',
                                       occurrence_id,row=row)
            work_id=proof.work_id;event_id=proof.work_created_event_id
            if (type(work_id) is not str or not work_id
                    or type(event_id) is not str or not event_id
                    or type(proof.work_created_seq) is not int):
                return self._wake_hold('WAKE_OUTCOME_ANCHOR_REQUIRED',
                                       occurrence_id,row=row)
            now=self._now()
            changed=self.connection.execute('''UPDATE internal_wake_occurrences
                SET state='DISPATCHED',work_id=?,journal_event_id=?,
                journal_payload_hash=?,lease_owner=NULL,lease_until_ms=NULL,
                fencing_token=fencing_token+1,version=version+1,updated_at_ms=?
                WHERE namespace=? AND occurrence_id=? AND version=?
                AND state='CLAIMED' AND fencing_token=? AND lease_owner=?
                AND claim_mode=?''',
                (work_id,event_id,expected_payload_hash,now,row['namespace'],
                 occurrence_id,row['version'],row['fencing_token'],
                 row['lease_owner'],row['claim_mode']))
            if changed.rowcount!=1:raise ValueError('WAKE_SETTLEMENT_RACE')
            return self._wake_result('DISPATCHED',self._wake_row(occurrence_id,scope))

    def _settle_wake_unknown(self,row,expected_payload_hash):
        """Acknowledged without a Work: record uncertainty, never re-dispatch."""
        now=self._now()
        changed=self.connection.execute('''UPDATE internal_wake_occurrences
            SET state='UNKNOWN',journal_payload_hash=?,lease_owner=NULL,
            lease_until_ms=NULL,fencing_token=fencing_token+1,version=version+1,
            updated_at_ms=? WHERE namespace=? AND occurrence_id=? AND version=?
            AND state='CLAIMED' AND fencing_token=? AND lease_owner=?
            AND claim_mode=?''',
            (expected_payload_hash,now,row['namespace'],row['occurrence_id'],
             row['version'],row['fencing_token'],row['lease_owner'],
             row['claim_mode']))
        if changed.rowcount!=1:raise ValueError('WAKE_SETTLEMENT_RACE')
        return self._wake_result('UNKNOWN',
            self._wake_row_in_namespace(row['namespace'],row['occurrence_id']))

    @staticmethod
    def _wake_same_proof(candidate,proof):
        """Field-for-field equality with the Runtime's own re-read.

        Identity is decided by ``verify_wake_outcome`` inside the transaction;
        this is only the caller-assertion cross-check performed outside it.
        """
        from xcsoa_runtime.workspace.runtime_assembly import WakeJournalEvidence
        if type(candidate) is not WakeJournalEvidence:return False
        return all(getattr(candidate,name)==getattr(proof,name)
                   for name in proof.__dataclass_fields__)

    def bind_reminder_attention(self,*,decision,attention_by_object,cooldown_ms=3_600_000):
        """Install the one current Attention decision used before REMIND SENDING.

        ``decision`` is the original Scheduler's read-only
        ``authorize_attempt_candidate``; this owner does not re-implement the
        silence rule, the recipient-wide cooldown or the unknown/possible-effect
        rule, and it mints no authority of its own. Once installed, every REMIND
        ``start_attempt`` needs an ``ALLOW`` from it inside the original
        ``BEGIN IMMEDIATE``; a policy answer that is missing, incomplete, stale
        or held refuses the attempt with no SENDING write and no provider call.

        Deliberately not a boolean: a bare flag could be flipped to "attention
        done". The port is a callable plus the exact host policy it must decide
        against, and ``None`` policy is refused rather than read as consent.
        """
        if self.ordinary_chat_only:raise PermissionError('ORDINARY_CHAT_REPLY_ONLY_OUTBOX')
        if not callable(decision):raise ValueError('ATTENTION_DECISION_REQUIRED')
        if (type(attention_by_object) is not dict
                or any(type(k) is not str or type(v) is not str
                       for k,v in attention_by_object.items())):
            raise ValueError('ATTENTION_POLICY_REQUIRED')
        if type(cooldown_ms) is not int or cooldown_ms<0:
            raise ValueError('ATTENTION_POLICY_REQUIRED')
        self._reminder_attention=(decision,dict(attention_by_object),cooldown_ms)
        return self

    @property
    def reminder_attention_installed(self):
        """Whether a REMIND attempt on this owner is gated in-transaction."""
        return self._reminder_attention is not None

    def _authorize_reminder_attempt(self,ctx,row):
        """The inline Attention decision, inside the caller's write transaction.

        The history is read from the same connection and the same
        ``BEGIN IMMEDIATE`` that the SENDING write extends, so two workers cannot
        both observe "no recent effect" and both send: the second one blocks on
        the write lock, then reads the first one's committed SENDING and holds.
        Non-REMIND operations keep the original path and are never judged by a
        reminder rule.
        """
        port=self._reminder_attention
        if port is None:return
        if self._intent(row).operation!='REMIND':return
        decision,attention_by_object,cooldown_ms=port
        history=self.history(ctx,operation='REMIND',limit=ATTENTION_HISTORY_LIMIT)
        verdict=decision(ctx,dict(row),history,
                         attention_by_object=attention_by_object,
                         cooldown_ms=cooldown_ms,now_ms=history['now_ms'])
        if type(verdict) is not dict or verdict.get('status')!='ALLOW':
            reason=verdict.get('reason') if type(verdict) is dict else None
            raise PermissionError('REMIND_ATTENTION_HOLD:'+str(reason or 'NOT_CLEAR'))
        # An ALLOW is this attempt's fact or it is not usable at all: it must
        # name the same row, the same fencing token and the same snapshot clock
        # the decision was computed from. A stub that answers a bare ALLOW, or a
        # decision taken for another attempt, cannot clear this one.
        if (verdict.get('outbox_id')!=row['outbox_id']
                or verdict.get('fencing_token')!=row['fencing_token']
                or verdict.get('now_ms')!=history['now_ms']):
            raise PermissionError('REMIND_ATTENTION_DECISION_MISMATCH')
        return verdict

    def start_attempt(self,ctx,outbox_id,*,worker,fencing_token):
        require_user_outbound()
        if not identifier(worker) or type(fencing_token) is not int or fencing_token<1:
            raise ValueError('LEASE_FIELDS')
        scope=self._admit(ctx,'COMMIT')
        with self._transaction():
            row=self._row(outbox_id,scope)
            if row is None:raise ValueError('NOT_FOUND_OR_NOT_AUTHORIZED')
            self._admit(ctx,'COMMIT',self._intent(row));now=self._now()
            if (row['state']!='LEASED' or row['lease_owner']!=worker or row['fencing_token']!=fencing_token
                    or now>=row['lease_until'] or row['attempt']>=3):raise ValueError('STALE_LEASE')
            self._authorize_reminder_attempt(ctx,row)
            self.connection.execute("UPDATE outbox_records SET state='SENDING',attempt=attempt+1,version=version+1,updated_at=? WHERE outbox_id=?",(now,outbox_id))
            self.connection.execute("UPDATE action_runs SET state='RUNNING',updated_at=? WHERE action_run_id=?",(now,row['action_run_id']))
            self._event(outbox_id,'ATTEMPT_RECORDED_BEFORE_PROVIDER',fencing_token=fencing_token)
            return AttemptToken(outbox_id,scope,fencing_token,ctx,self._issuer)

    def record_result(self,token,receipt):
        if type(token) is not AttemptToken or token.issuer is not self._issuer:raise ValueError('ATTEMPT_TOKEN_REQUIRED')
        if type(receipt) is not ProviderReceipt:raise ValueError('PROVIDER_RECEIPT_REQUIRED')
        receipt.checked()
        with self._transaction():
            row=self._row(token.outbox_id,token.namespace)
            if row is None:raise ValueError('ATTEMPT_UNKNOWN')
            if self._attachment(token.outbox_id) is not None:raise ValueError('USE_ATTACHMENT_RESULT_METHODS')
            if row['state']!='SENDING' or row['fencing_token']!=token.fencing_token:
                self._event(token.outbox_id,'LATE_PROVIDER_RECEIPT',outcome=receipt.outcome,
                    external_id=receipt.external_id,fencing_token=token.fencing_token)
                same_sent=(row['state']=='SENT' and receipt.outcome=='CONFIRMED_SENT'
                    and row['provider_message_id']==receipt.external_id)
                if receipt.outcome!='PROVEN_NOT_SENT' and not same_sent:
                    # A stale success/unknown contradicts an earlier no-effect
                    # result. Preserve both facts and fence every newer lease;
                    # do not let a queued retry create another external effect.
                    now=self._now();fence=row['fencing_token']+1
                    self.connection.execute('''UPDATE outbox_records SET state='UNKNOWN_DELIVERY',
                        provider_message_id=COALESCE(provider_message_id,?),
                        last_error='LATE_PROVIDER_FACT_REQUIRES_RECONCILIATION',
                        fencing_token=?,lease_owner=NULL,lease_until=NULL,version=version+1,
                        updated_at=? WHERE outbox_id=?''',(receipt.external_id,fence,now,token.outbox_id))
                    self.connection.execute("UPDATE action_runs SET state='NEEDS_RECONCILIATION',fencing_token=?,updated_at=? WHERE action_run_id=?",
                        (fence,now,row['action_run_id']))
                    self._event(token.outbox_id,'LATE_FACT_FENCED_RETRY',fencing_token=fence)
                return self._row(token.outbox_id,token.namespace)

            _rec_out = self._apply_result(row,token,receipt)
        try:
            from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
            _ow_tap(tap_id=10, layer_enum=5, origin_db_family="L5_OUTBOX_SQLITE", origin_db_relpath="execution/outbox.sqlite", origin_table_or_stream="outbox_records", origin_primary_key=str(token.outbox_id), origin_revision_or_gen=int(_rec_out.get("version", 0) or 0) if isinstance(_rec_out, dict) else 0, primary_keys={"outbox_id": str(token.outbox_id), "action_run_id": str(row.get("action_run_id") or "")}, payload={"outcome": str(receipt.outcome), "external_id": str(receipt.external_id or ""), "state": str(_rec_out.get("state") or "") if isinstance(_rec_out, dict) else ""}, fact_plane_bitmap=0b111 if receipt.outcome == "CONFIRMED_SENT" else 0b001, status_code=0 if receipt.outcome == "CONFIRMED_SENT" else 100)
        except Exception:
            pass
        return _rec_out

    def enter_visible_result_provider(self,token,*,runtime,work_id,answer,payload,owner_adapter=None):
        """Bind this original attempt to the currently readable accepted Output.

        The event records adapter entry, not physical send or platform ACK.
        Re-entry never sends twice, including after a lost/UNKNOWN receipt.
        Full Intent semantics (excluding request_id) stay in action_runs.
        """
        require_user_outbound()
        from xcsoa_runtime.workspace.runtime_assembly import RuntimeAssembly, _M11_VISIBLE_READER
        if type(token) is not AttemptToken or token.issuer is not self._issuer:
            raise ValueError('ATTEMPT_TOKEN_REQUIRED')
        if (type(runtime) is not RuntimeAssembly
                or getattr(runtime.read_m11_visible_result,'__func__',None) is not _M11_VISIBLE_READER):
            raise ValueError('M11_ORIGINAL_VISIBLE_RESULT_READER_REQUIRED')
        visible=runtime.read_m11_visible_result(token.context,work_id)
        if type(answer) is not str or answer!=visible['body']:
            raise ValueError('M11_EXACT_VISIBLE_BODY_REQUIRED')
        plain=dict(work_id=work_id,answer=answer,chat_id=visible['chat_id'])
        registered = getattr(runtime.authority, "has_registered_replies", False)
        if registered:
            origin = runtime.current_context(work_id)
            if origin.envelope is not token.context.envelope:
                raise PermissionError("M11_CURRENT_MESSAGE_TARGET_REQUIRED")
            target = runtime.authority.registered_reply_target(token.context)
            plain["reply_target"] = asdict(target)
            if "code_card" in visible:
                plain["code_card"] = visible["code_card"]
            if visible is not None and "display_card" in visible:
                plain["display_card"] = visible["display_card"]
            if visible is not None and "feishu_reaction" in visible:
                plain["feishu_reaction"] = visible["feishu_reaction"]
            if payload != plain:
                raise PermissionError("M11_CURRENT_MESSAGE_TARGET_REQUIRED")
        expected_object='work_reply_'+work_id;expected_recipient=visible['recipient_binding_id']
        expected_payload_ref='output:'+visible['output_ref']['output_id'] if payload==plain else None
        if owner_adapter is not None:
            from scripts.studio_owner_reply import OwnerReplyCapture
            if (type(owner_adapter) is not OwnerReplyCapture or owner_adapter.outbox is not self
                    or owner_adapter.runtime is not runtime
                    or payload!=owner_adapter._m11_final_payload(token.context,work_id,visible['work_revision'])):
                raise ValueError('M11_ORIGINAL_OWNER_REPLY_PAYLOAD_REQUIRED')
            expected_object=owner_adapter._object(work_id,'final')
            expected_recipient='owner-reactive-'+digest(payload['target'])[:48]
            expected_payload_ref='owner-reply-payload:'+digest(payload)
        elif payload!=plain:
            if (type(payload) is not dict or payload.get('schema')!='R3_WORK_CARD_FEEDBACK_V1'
                    or payload.get('text')!=answer or payload.get('work_id')!=work_id
                    or payload.get('work_revision')!=visible['work_revision']
                    or payload.get('recipient')!=visible['member_id']
                    or payload.get('audience_ref')!=visible['audience_ref']
                    or payload.get('recipient_binding_id')!=visible['recipient_binding_id']):
                raise ValueError('M11_EXACT_VISIBLE_PAYLOAD_REQUIRED')
        with self._transaction():
            row=self._row(token.outbox_id,token.namespace)
            if (row is None or row['state']!='SENDING' or row['attempt']!=1
                    or row['fencing_token']!=token.fencing_token or self._now()>=row['lease_until']):
                raise ValueError('M11_FIRST_ATTEMPT_REQUIRED')
            intent=self._intent(row);self._admit(token.context,'COMMIT',intent)
            if (intent.operation!='CAPTURE_REPLY' or intent.object_id!=expected_object
                    or intent.object_version!=visible['work_revision']
                    or intent.recipient_binding_id!=expected_recipient
                    or intent.audience_ref!=visible['audience_ref'] or intent.purpose!=visible['purpose']
                    or intent.payload_hash!=digest(payload)
                    or (expected_payload_ref is not None and intent.payload_ref!=expected_payload_ref)):
                raise PermissionError('M11_EXACT_PUBLISH_BINDING_REQUIRED')
            if any(binding not in intent.source_bindings for binding in visible['source_bindings']):
                raise PermissionError('M11_CURRENT_SOURCE_BINDING_REQUIRED')
            if self.connection.execute('SELECT 1 FROM execution_events WHERE outbox_id=? AND event=?',
                    (row['outbox_id'],'VISIBLE_RESULT_PROVIDER_ENTERED')).fetchone() is not None:
                raise PermissionError('M11_VISIBLE_RESULT_ALREADY_ENTERED')
            semantic=asdict(intent);semantic.pop('request_id')
            if digest(semantic)!=row['input_hash'] or intent.key!=row['idempotency_key']:
                raise ValueError('M11_FROZEN_INTENT_CHANGED')
            binding=dict(schema='M11_PUBLISH_BINDING_V1',work_id=work_id,work_revision=visible['work_revision'],
                task_ref=visible['task_ref'],accepted_refs=visible['accepted_refs'],output_ref=visible['output_ref'],
                capture_ref=visible['capture_ref'],body_sha256=visible['body_sha256'],
                intent_key=intent.key,intent_sha256=row['input_hash'],recipient_binding_id=intent.recipient_binding_id,
                audience_ref=intent.audience_ref,payload_hash=intent.payload_hash,source_bindings=intent.source_bindings)
            self._event(row['outbox_id'],'VISIBLE_RESULT_PROVIDER_ENTERED',fencing_token=token.fencing_token,
                publish_binding=binding,publish_binding_sha256=digest(binding),physical_send='NOT_ESTABLISHED',
                platform_ack='NOT_ESTABLISHED')
            return binding

    def enter_processing_provider(self, token, runtime, wid, payload):
        from xcsoa_runtime.workspace.adaptive_delivery import (
            is_initial_terminal_status_stage,
            registered_status_card,
        )
        require_user_outbound()
        if type(token) is not AttemptToken or token.issuer is not self._issuer:
            raise ValueError('ATTEMPT_TOKEN_REQUIRED')
        card = payload['processing_card']
        stage = card['stage']
        ctx = token.context
        allow_init_term = (
            card.get('operation') == 'CREATE_REPLY'
            and is_initial_terminal_status_stage(stage)
        )
        if registered_status_card(runtime, self, ctx, wid, stage, allow_initial_terminal=allow_init_term) != card:
            raise PermissionError('CURRENT_PROCESSING_CARD_REQUIRED')
        work = runtime.controller.works[wid]
        obj = _expected_processing_status_object_id(wid, work, stage, card.get('operation') == 'CREATE_REPLY')
        with self._transaction():
            row = self._row(token.outbox_id, token.namespace)
            if (not row or row['state'] != 'SENDING' or row['attempt'] != 1
                    or row['fencing_token'] != token.fencing_token or self._now() >= row['lease_until']):
                raise ValueError('M11_FIRST_ATTEMPT_REQUIRED')
            intent = self._intent(row)
            self._admit(ctx, 'COMMIT', intent)
            if (intent.object_id != obj or intent.payload_hash != digest(payload)
                    or intent.operation != 'CAPTURE_REPLY' or intent.payload_ref != 'processing:' + digest(payload)
                    or intent.object_version != (1 if stage == 'received' else work['revision'])):
                raise PermissionError('M11_EXACT_PUBLISH_BINDING_REQUIRED')
            kind = 'PROCESSING_STATUS_PROVIDER_ENTERED'
            if self.connection.execute('SELECT 1 FROM execution_events WHERE outbox_id=? AND event=?',
                    (token.outbox_id, kind)).fetchone():
                raise ValueError('M11_STATUS_ALREADY_ENTERED')
            self._event(token.outbox_id, kind, stage=stage, payload_ref=intent.payload_ref,
                        work_id=wid, revision=work['revision'], fencing_token=token.fencing_token)

    def enter_registered_feedback_provider(self, token, runtime, wid, payload):
        """Bind the existing M11 attempt to its immutable authorized offer."""
        from xcsoa_runtime.channels.feishu.registered_feedback import require_offer, offer_object
        require_user_outbound()
        if type(token) is not AttemptToken or token.issuer is not self._issuer:
            raise ValueError('ATTEMPT_TOKEN_REQUIRED')
        offer = payload['registered_offer']
        require_offer(runtime.controller, token.context, offer)
        with self._transaction():
            row = self._row(token.outbox_id, token.namespace)
            if (not row or row['state'] != 'SENDING' or row['attempt'] != 1
                    or row['fencing_token'] != token.fencing_token or self._now() >= row['lease_until']):
                raise ValueError('M11_FIRST_ATTEMPT_REQUIRED')
            intent = self._intent(row)
            self._admit(token.context, 'COMMIT', intent)
            if (offer['work_id'] != wid or intent.operation != 'CAPTURE_REPLY'
                    or intent.object_id != offer_object(offer) or intent.object_version != offer['revision']
                    or intent.payload_ref != 'feedback-offer:'+digest(offer) or intent.payload_hash != digest(payload)):
                raise PermissionError('M11_EXACT_PUBLISH_BINDING_REQUIRED')
            if self.connection.execute("SELECT 1 FROM execution_events WHERE outbox_id=? AND event=?",
                    (token.outbox_id, 'FEEDBACK_OFFER_PROVIDER_ENTERED')).fetchone():
                raise ValueError('M11_FEEDBACK_OFFER_ALREADY_ENTERED')
            self._event(token.outbox_id, 'FEEDBACK_OFFER_PROVIDER_ENTERED', payload_ref=intent.payload_ref,
                        fencing_token=token.fencing_token)

    def enter_registered_material_provider(self, token, runtime, wid, payload):
        """Bind the exact M03 reply attempt to the Work owner's unresolved, issued offer."""
        require_user_outbound()
        if type(token) is not AttemptToken or token.issuer is not self._issuer:
            raise ValueError('ATTEMPT_TOKEN_REQUIRED')
        c, ctx = runtime.controller, token.context
        card = payload['candidate']
        batch = c.journal._work_controls.batches.get((wid, card['batch']))
        stop_card, checkpoint = payload['stop'], payload['checkpoint']
        if (not batch or batch['confirmed'] or batch.get('rejected') or batch['claim']
                or c.issue_candidate_card(ctx, wid, card['batch']) != card
                or c._stop_cards.get(stop_card['nonce']) != stop_card or stop_card['scope'] != 'WORK'
                or c._callback_nonces.get(checkpoint['nonce']) != (wid, card['revision'], ctx.audience_ref, 'checkpoint', None)
                or (stop_card['work_id'],stop_card['work_revision']) != (wid, card['revision'])
                or (checkpoint['work_id'],checkpoint['work_revision']) != (wid, card['revision'])):
            raise PermissionError('M11_CURRENT_MATERIAL_OFFER_REQUIRED')
        with self._transaction():
            row = self._row(token.outbox_id, token.namespace)
            if (row is None or row['state'] != 'SENDING' or row['attempt'] != 1
                    or row['fencing_token'] != token.fencing_token or self._now() >= row['lease_until']):
                raise ValueError('M11_FIRST_ATTEMPT_REQUIRED')
            intent = self._intent(row)
            self._admit(ctx, 'COMMIT', intent)
            if (intent.operation != 'CAPTURE_REPLY' or intent.object_id != 'material-offer-'+digest(card['card_id'])
                    or intent.object_version != card['revision'] or intent.audience_ref != ctx.audience_ref
                    or intent.payload_ref != card['card_id'] or intent.payload_hash != digest(payload)):
                raise PermissionError('M11_EXACT_PUBLISH_BINDING_REQUIRED')
            if self.connection.execute('SELECT 1 FROM execution_events WHERE outbox_id=? AND event=?',
                    (token.outbox_id, 'MATERIAL_OFFER_PROVIDER_ENTERED')).fetchone():
                raise ValueError('M11_MATERIAL_OFFER_ALREADY_ENTERED')
            self._event(token.outbox_id, 'MATERIAL_OFFER_PROVIDER_ENTERED', card_id=card['card_id'],
                        payload_hash=intent.payload_hash, fencing_token=token.fencing_token)

    def enter_clarification_provider(self, token, *, runtime, work_id, payload):
        """Fence one attempt to deliver the current paused Work's original question."""
        require_user_outbound()
        from xcsoa_runtime.workspace.runtime_assembly import RuntimeAssembly, _M11_CLARIFICATION_READER

        if type(token) is not AttemptToken or token.issuer is not self._issuer:
            raise ValueError('ATTEMPT_TOKEN_REQUIRED')
        if (type(runtime) is not RuntimeAssembly or not runtime.authority.has_registered_replies
                or getattr(runtime.read_m11_clarification, '__func__', None) is not _M11_CLARIFICATION_READER):
            raise ValueError('M11_ORIGINAL_CLARIFICATION_READER_REQUIRED')
        ctx = token.context
        clarification = runtime.read_m11_clarification(ctx, work_id)
        if payload != clarification['payload']:
            raise PermissionError('M11_EXACT_CLARIFICATION_PAYLOAD_REQUIRED')
        with self._transaction():
            row = self._row(token.outbox_id, token.namespace)
            if (row is None or row['state'] != 'SENDING' or row['attempt'] != 1
                    or row['fencing_token'] != token.fencing_token or self._now() >= row['lease_until']):
                raise ValueError('M11_FIRST_ATTEMPT_REQUIRED')
            intent = self._intent(row)
            self._admit(ctx, 'COMMIT', intent)
            if (intent.operation != 'CAPTURE_REPLY' or intent.object_id != 'work_clarification_' + work_id
                    or intent.object_version != clarification['work_revision']
                    or intent.recipient_binding_id != ctx.binding.binding_id or intent.audience_ref != ctx.audience_ref
                    or intent.purpose != ctx.purpose or intent.policy_version != ctx.policy_version
                    or intent.payload_ref != clarification['payload_ref'] or intent.payload_hash != digest(payload)
                    or intent.source_bindings != clarification['source_bindings']):
                raise PermissionError('M11_EXACT_CLARIFICATION_BINDING_REQUIRED')
            if self.connection.execute('SELECT 1 FROM execution_events WHERE outbox_id=? AND event=?',
                    (row['outbox_id'], 'CLARIFICATION_PROVIDER_ENTERED')).fetchone() is not None:
                raise PermissionError('M11_CLARIFICATION_ALREADY_ENTERED')
            semantic = asdict(intent)
            semantic.pop('request_id')
            if digest(semantic) != row['input_hash'] or intent.key != row['idempotency_key']:
                raise ValueError('M11_FROZEN_INTENT_CHANGED')
            binding = dict(schema='M11_CLARIFICATION_BINDING_V1', work_id=work_id, work_revision=intent.object_version,
                           decision_ref=clarification['decision_ref'], card_ref=clarification['card_ref'],
                           proof_sha256=clarification['proof_sha256'],
                           intent_key=intent.key, intent_sha256=row['input_hash'], recipient_binding_id=intent.recipient_binding_id,
                           audience_ref=intent.audience_ref, payload_hash=intent.payload_hash, source_bindings=intent.source_bindings)
            self._event(row['outbox_id'], 'CLARIFICATION_PROVIDER_ENTERED', fencing_token=token.fencing_token,
                        publish_binding=binding, publish_binding_sha256=digest(binding), physical_send='NOT_ESTABLISHED',
                        platform_ack='NOT_ESTABLISHED')

    def current_clarification_attempt(self, token, *, payload_hash):
        """Read the original attempt fence and its provider entry at transport time."""
        if type(token) is not AttemptToken or token.issuer is not self._issuer:
            return False
        scope = self._admit(token.context, 'READ')
        rows = self.connection.execute('''SELECT r.lease_until, r.idempotency_key, r.payload_hash, e.detail_json
            FROM outbox_records r JOIN execution_events e ON e.outbox_id = r.outbox_id
            WHERE r.outbox_id=? AND r.namespace=? AND r.state='SENDING' AND r.attempt=1
                AND r.fencing_token=? AND e.event='CLARIFICATION_PROVIDER_ENTERED' LIMIT 2''',
            (token.outbox_id, scope, token.fencing_token)).fetchall()
        if token.namespace != scope or len(rows) != 1:
            return False
        lease_until, intent_key, persisted_hash, detail = rows[0]
        entry = json.loads(detail)
        binding = entry['publish_binding']
        return (entry['fencing_token'] == token.fencing_token and binding['schema'] == 'M11_CLARIFICATION_BINDING_V1'
                and entry['publish_binding_sha256'] == digest(binding) and binding['intent_key'] == intent_key
                and binding['payload_hash'] == persisted_hash == payload_hash and self._now() < lease_until)

    def enter_live01_reply_provider(self, token, *, payload_hash, book_run=None, book_phase=None, work_id=None):
        """Fence one provider entry for the original reply or a bound book stage."""
        require_user_outbound()
        if type(token) is not AttemptToken or token.issuer is not self._issuer:
            raise ValueError('ATTEMPT_TOKEN_REQUIRED')
        if token.context.chat_type != 'p2p':
            raise PermissionError('ORDINARY_P2P_REPLY_REQUIRED')
        if not self.ordinary_chat_only:
            from scripts.studio_service_control import _Live01Run

            if type(book_run) is not _Live01Run or book_phase not in ('PROCESSING', 'FEEDBACK') or type(work_id) is not str:
                raise PermissionError('ORDINARY_P2P_REPLY_REQUIRED')
        elif any(value is not None for value in (book_run, book_phase, work_id)):
            raise PermissionError('ORDINARY_P2P_REPLY_REQUIRED')
        with self._transaction():
            row=self._row(token.outbox_id,token.namespace)
            if (row is None or row['state']!='SENDING'
                or row['fencing_token']!=token.fencing_token or self._now()>=row['lease_until']):
                raise ValueError('STALE_LEASE')
            intent=self._intent(row)
            self._admit(token.context,'COMMIT',intent)
            if (intent.operation!='CAPTURE_REPLY' or intent.payload_hash!=payload_hash
                or intent.audience_ref!=token.context.audience_ref):
                raise PermissionError('EXACT_P2P_REPLY_PAYLOAD_REQUIRED')
            if book_run is not None:
                book_run.book_provider_admission(self, token.context, intent, work_id, book_phase)
            if self.connection.execute('SELECT 1 FROM execution_events WHERE outbox_id=? AND event=?',
                (row['outbox_id'],'LIVE01_REPLY_PROVIDER_ENTERED')).fetchone() is not None:
                raise PermissionError('LIVE01_REPLY_PROVIDER_ALREADY_ENTERED')
            self._event(row['outbox_id'],'LIVE01_REPLY_PROVIDER_ENTERED',fencing_token=token.fencing_token)

    def _apply_result(self,row,token,receipt):
        """Caller owns the transaction and current-attempt fence check."""
        try:fresh=self.authorize(token.context,'COMMIT',self._intent(row)) is True
        except Exception:fresh=False
        if receipt.outcome=='CONFIRMED_SENT':state='SENT';action='SUCCEEDED';error=None
        elif row['last_error'] == 'RECONCILED_ATOMIC_SAME_EFFECT':
            # Failure of this retry says nothing about the first possible effect.
            self._restore_atomic_unknown_phase(row)
            state='UNKNOWN_DELIVERY';action='NEEDS_RECONCILIATION';error='DELIVERY_UNKNOWN_NO_RETRY'
        elif receipt.outcome=='UNKNOWN':state='UNKNOWN_DELIVERY';action='NEEDS_RECONCILIATION';error='DELIVERY_UNKNOWN_NO_RETRY'
        elif not fresh:state='SUPPRESSED';action='CANCELLED';error='AUTHORIZATION_REVOKED'
        elif row['attempt']>=3:state='FAILED';action='FAILED';error='RETRY_LIMIT'
        else:state='RETRY_WAIT';action='PROPOSED';error='PROVEN_NOT_SENT'
        now=self._now()
        self.connection.execute('''UPDATE outbox_records SET state=?,provider_message_id=?,last_error=?,
            next_attempt_at=?,lease_owner=NULL,lease_until=NULL,version=version+1,updated_at=? WHERE outbox_id=?''',
            (state,receipt.external_id,error,now+1000,now,token.outbox_id))
        self.connection.execute('UPDATE action_runs SET state=?,updated_at=? WHERE action_run_id=?',
            (action,now,row['action_run_id']))
        self._event(token.outbox_id,'PROVIDER_RESULT',outcome=receipt.outcome,
            external_id=receipt.external_id,provider_code=receipt.provider_code,http_status=receipt.http_status,
            evidence_ref=receipt.evidence_ref,revoked_during_flight=not fresh)
        return self._row(token.outbox_id,token.namespace)
    def recover_expired(self,ctx,*,reply_request_id=None,only_outbox_id=None):
        scope=self._admit(ctx,'READ');now=self._now();changed=[]
        with self._transaction():
            query="SELECT outbox_id FROM outbox_records WHERE namespace=? AND state IN ('LEASED','SENDING') AND lease_until<=?"
            parameters=(scope,now)
            if only_outbox_id is not None:
                query+=" AND outbox_id=?"
                parameters+=(only_outbox_id,)
            ids=self.connection.execute(query,parameters).fetchall()
            for (oid,) in ids:
                row=self._row(oid,scope)
                if reply_request_id is not None:
                    intent = self._intent(row)
                    if (intent.operation != 'CAPTURE_REPLY' or intent.request_id != reply_request_id
                            or not self.ordinary_chat_only):
                        continue
                    self._admit(ctx,'READ',intent)
                if self.ordinary_chat_only and self._intent(row).operation!='CAPTURE_REPLY':
                    continue  # the prior Owner retains other operations' facts
                if row['last_error'] == 'RECONCILED_ATOMIC_SAME_EFFECT':
                    self._restore_atomic_unknown_phase(row)
                    state='UNKNOWN_DELIVERY';action='NEEDS_RECONCILIATION'
                elif row['state']=='SENDING':state='UNKNOWN_DELIVERY';action='NEEDS_RECONCILIATION'
                else:
                    try:fresh=self.authorize(ctx,'COMMIT',self._intent(row)) is True
                    except Exception:fresh=False
                    state='PENDING' if fresh else 'SUPPRESSED';action='PROPOSED' if fresh else 'CANCELLED'
                self.connection.execute('''UPDATE outbox_records SET state=?,fencing_token=fencing_token+1,
                    lease_owner=NULL,lease_until=NULL,version=version+1,updated_at=? WHERE outbox_id=?''',(state,now,oid))
                self.connection.execute('UPDATE action_runs SET state=?,fencing_token=?,updated_at=? WHERE action_run_id=?',(action,row['fencing_token']+1,now,row['action_run_id']))
                self._event(oid,'EXPIRED_LEASE_RECOVERY',state=state);changed.append(self._row(oid,scope))
        return changed

    def recover_expired_attachment(self,ctx,outbox_id,*,expected_version,expected_fencing_token):
        """Fence one expired original attachment, never recover a namespace.

        The existing authorizer must bind RECONCILE + RECOVER_ATTACHMENT to
        C01's new exact recovery approval/capability, not the consumed original
        disclosure grant. LEASED continuation additionally requires the distinct
        RECOVER_ATTACHMENT_COMMIT admission and original COMMIT/allow_commit.
        True is an admission result, never evidence that no provider call ran:
        the original persisted checkpoint/history must prove that separately.
        Denial/invalid proof raises (caller HOLD), with no suppression/reset.
        """
        if (not identifier(outbox_id) or type(expected_version) is not int or expected_version<1
                or type(expected_fencing_token) is not int or expected_fencing_token<1):
            raise ValueError('EXACT_RECOVERY_VERSION_AND_FENCE_REQUIRED')
        scope=self._admit(ctx,'READ')
        with self._transaction():
            row=self._row(outbox_id,scope)
            if row is None:raise ValueError('NOT_FOUND_OR_NOT_AUTHORIZED')
            intent=self._intent(row)
            self._admit(ctx,'READ',intent)
            self._admit(ctx,'RECONCILE',intent)
            self._admit(ctx,'RECOVER_ATTACHMENT',intent)
            if intent.operation!='ATTACHMENT':raise ValueError('ATTACHMENT_RECOVERY_ONLY')
            if row['version']!=expected_version or row['fencing_token']!=expected_fencing_token:
                raise ValueError('STALE_ATTACHMENT_RECOVERY')
            if row['state'] not in ('LEASED','SENDING'):
                raise ValueError('ATTACHMENT_RECOVERY_HOLD_NOT_EXPIRED_ACTIVE_ATTEMPT')
            if (not identifier(row['lease_owner']) or type(row['lease_until']) is not int
                    or row['lease_until']<0 or row['action_fencing_token']!=row['fencing_token']):
                raise ValueError('ATTACHMENT_RECOVERY_HOLD_LEASE_PROOF')
            now=self._now()
            if row['lease_until']>now:raise ValueError('ATTACHMENT_LEASE_NOT_EXPIRED')
            step=self._attachment(outbox_id)
            self._recovery_attachment_proof(row,intent,step)
            if row['last_error']=='RECONCILED_ATOMIC_SAME_EFFECT':
                self._restore_atomic_unknown_phase(row)
                step=self._attachment(outbox_id)
                state='UNKNOWN_DELIVERY';action='NEEDS_RECONCILIATION'
                error='EXPIRED_ATTACHMENT_ATTEMPT_UNKNOWN'
            elif row['state']=='LEASED':
                self._admit(ctx,'RECOVER_ATTACHMENT_COMMIT',intent)
                self._admit(ctx,'COMMIT',intent)
                self._recovery_unstarted_attachment_proof(row,step)
                state='PENDING';action='PROPOSED';error=row['last_error']
            else:
                # SENDING may already have a remote effect. Never infer absence
                # or enable a retry from expiry or a generic approval boolean.
                state='UNKNOWN_DELIVERY';action='NEEDS_RECONCILIATION'
                error='EXPIRED_ATTACHMENT_ATTEMPT_UNKNOWN'
            now=self._now()
            if self._row(outbox_id,scope)!=row or self._attachment(outbox_id)!=step:
                raise ValueError('ATTACHMENT_RECOVERY_HOLD_FACTS_CHANGED')
            changed=self.connection.execute('''UPDATE outbox_records SET state=?,
                fencing_token=fencing_token+1,version=version+1,lease_owner=NULL,
                lease_until=NULL,last_error=?,updated_at=? WHERE outbox_id=? AND namespace=?
                AND version=? AND fencing_token=? AND state=? AND lease_owner=? AND lease_until=?''',
                (state,error,now,outbox_id,scope,expected_version,expected_fencing_token,
                 row['state'],row['lease_owner'],row['lease_until']))
            if changed.rowcount!=1:raise ValueError('STALE_ATTACHMENT_RECOVERY')
            changed=self.connection.execute('''UPDATE action_runs SET state=?,fencing_token=?,
                updated_at=? WHERE action_run_id=? AND namespace=? AND fencing_token=?''',
                (action,expected_fencing_token+1,now,row['action_run_id'],scope,expected_fencing_token))
            if changed.rowcount!=1:raise ValueError('STALE_ATTACHMENT_ACTION_RECOVERY')
            self._event(outbox_id,'TARGETED_EXPIRED_ATTACHMENT_RECOVERY',
                previous_state=row['state'],state=state,previous_version=expected_version,
                previous_fencing_token=expected_fencing_token,fencing_token=expected_fencing_token+1,
                attachment_checkpoint_sha256=digest(step),original_request_id=intent.request_id,
                dispatch_performed=False)
            return self._row(outbox_id,scope)

    def _recovery_attachment_proof(self,row,intent,step):
        if step is None:raise ValueError('ATTACHMENT_RECOVERY_HOLD_MISSING_CHECKPOINT')
        try:binding=AttachmentBinding(**json.loads(step['binding_json'])).checked()
        except (ValueError,TypeError):raise ValueError('ATTACHMENT_RECOVERY_HOLD_INVALID_BINDING') from None
        body=canonical(binding.as_dict())
        if (body!=step['binding_json'] or binding.artifact_id!=intent.object_id
                or binding.artifact_version!=intent.object_version or binding.payload_ref!=intent.payload_ref
                or binding.sha256!=intent.payload_hash or binding.recipient_binding_id!=intent.recipient_binding_id
                or binding.audience_ref!=intent.audience_ref or row['payload_hash']!=intent.payload_hash
                or row['idempotency_key']!=intent.key
                or step['upload_request_key']!='upload-'+digest([row['namespace'],row['outbox_id'],body])
                or step['send_request_key']!=str(uuid.uuid5(uuid.NAMESPACE_URL,
                    digest([row['namespace'],row['outbox_id'],body])))):
            raise ValueError('ATTACHMENT_RECOVERY_HOLD_CHECKPOINT_BINDING')

    def _recovery_unstarted_attachment_proof(self,row,step):
        safe=(step['phase'] in ('READY','UPLOAD_REJECTED') and step['file_key'] is None
              or step['phase']=='UPLOADED' and identifier(step['file_key']))
        if (not safe or row['provider_message_id'] is not None or row['action_state']!='AUTHORIZED'
                or not 0<=row['attempt']<3):
            raise ValueError('ATTACHMENT_RECOVERY_HOLD_POSSIBLE_EFFECT')
        lease=self.connection.execute("SELECT seq,detail_json FROM execution_events WHERE outbox_id=? AND event='LEASED' ORDER BY seq DESC LIMIT 1",(row['outbox_id'],)).fetchone()
        try:detail=json.loads(lease[1]) if lease else None
        except (ValueError,TypeError):detail=None
        if (type(detail) is not dict or type(detail.get('fencing_token')) is not int
                or detail['fencing_token']!=row['fencing_token'] or detail.get('worker')!=row['lease_owner']):
            raise ValueError('ATTACHMENT_RECOVERY_HOLD_MISSING_LEASE_WITNESS')
        started=self.connection.execute('''SELECT 1 FROM execution_events WHERE outbox_id=? AND seq>?
            AND event IN ('ATTEMPT_RECORDED_BEFORE_PROVIDER','UPLOAD_RECORDED_BEFORE_PROVIDER',
                          'SEND_RECORDED_BEFORE_PROVIDER','UPLOAD_RESULT','PROVIDER_RESULT') LIMIT 1''',
            (row['outbox_id'],lease[0])).fetchone()
        if started:raise ValueError('ATTACHMENT_RECOVERY_HOLD_STARTED_AFTER_LEASE')

    def acknowledge(self,ctx,outbox_id,ack_ref):
        if not identifier(ack_ref):raise ValueError('ACK_REFERENCE_REQUIRED')
        scope=self._admit(ctx,'READ')
        with self._transaction():
            row=self._row(outbox_id,scope)
            if row is None or row['state']!='SENT' or not row['provider_message_id']:
                raise ValueError('SENT_RECEIPT_REQUIRED_BEFORE_ACK')
            self._admit(ctx,'ACK',self._intent(row))
            previous=self.connection.execute('SELECT outbox_id,namespace FROM outbox_acknowledgements WHERE ack_ref=?',(ack_ref,)).fetchone()
            if previous is not None and tuple(previous)!=(outbox_id,scope):raise ValueError('ACK_REFERENCE_CONFLICT')
            self.connection.execute('INSERT OR IGNORE INTO outbox_acknowledgements VALUES(?,?,?,?)',
                (ack_ref,outbox_id,scope,self._now()))
            self._recipient_response(row,scope,'ACKNOWLEDGED',ack_ref)
            self._event(outbox_id,'ACKNOWLEDGED',ack_ref=ack_ref)
            return self._row(outbox_id,scope)

    def _attachment(self,outbox_id):
        cursor=self.connection.execute('SELECT * FROM outbox_attachment_steps WHERE outbox_id=?',(outbox_id,))
        row=cursor.fetchone()
        return dict(zip([x[0] for x in cursor.description],row)) if row else None

    def reserve_attachment(self,ctx,intent,binding):
        """One recipient/version per existing Outbox record, atomic with intent."""
        require_user_outbound()
        if type(binding) is not AttachmentBinding:raise ValueError('ATTACHMENT_BINDING_REQUIRED')
        binding.checked();intent.checked()
        if (intent.operation!='ATTACHMENT' or intent.object_id!=binding.artifact_id
                or intent.object_version!=binding.artifact_version or intent.payload_ref!=binding.payload_ref
                or intent.payload_hash!=binding.sha256 or intent.recipient_binding_id!=binding.recipient_binding_id
                or intent.audience_ref!=binding.audience_ref):
            raise ValueError('ATTACHMENT_INTENT_BINDING_MISMATCH')
        with self._transaction():
            row=self.reserve_in_transaction(ctx,intent)
            old=self._attachment(row['outbox_id']);body=canonical(binding.as_dict())
            if old:
                if old['binding_json']!=body:raise ValueError('IDEMPOTENCY_DESTINATION_CONFLICT')
                return row
            self.connection.execute('INSERT INTO outbox_attachment_steps VALUES(?,?,?,?,?,NULL,NULL,NULL,?)',
                (row['outbox_id'],body,'upload-'+digest([row['namespace'],row['outbox_id'],body]),
                 str(uuid.uuid5(uuid.NAMESPACE_URL,digest([row['namespace'],row['outbox_id'],body]))),
                 'READY',self._now()))
            self._event(row['outbox_id'],'ATTACHMENT_BOUND',binding_sha256=digest(binding.as_dict()))
            return row

    def attachment(self,ctx,outbox_id):
        row=self.inspect(ctx,outbox_id)
        return self._attachment(outbox_id) if row else None

    def inspect_attachment_usage(self,ctx,outbox_id):
        """One read-only consistent snapshot for derived usage observation.

        Borrows the caller's connection: an existing caller transaction is
        refused, never committed or rolled back. Every private statement,
        parse and the own BEGIN stay inside one guard, so a revocation on any
        private-read or error path still wins over private storage details and
        an unresolved rollback can never return a successful snapshot.
        """
        scope=self._admit(ctx,'READ')
        if self.connection.in_transaction:
            raise ValueError('READ_SNAPSHOT_REQUIRES_IDLE_CONNECTION')
        intent=None
        failure=None
        try:
            self.connection.execute('BEGIN')
            row=self._row(outbox_id,scope)
            if row is None:
                self._admit(ctx,'READ')
                return None
            intent=self._intent(row)
            self._admit(ctx,'READ',intent)
            step=self._attachment(outbox_id)
            cursor=self.connection.execute(
                'SELECT response_ref,outbox_id,namespace,status,observed_at '
                'FROM outbox_recipient_responses WHERE outbox_id=? AND namespace=? '
                'ORDER BY observed_at,response_ref',(outbox_id,scope))
            responses=tuple(dict(zip([c[0] for c in cursor.description],values))
                for values in cursor.fetchall())
            # Disclosure needs the current original decision, not the one that
            # opened this private snapshot.
            self._admit(ctx,'READ',intent)
            snapshot=dict(outbox_record=dict(row),
                attachment_record=None if step is None else dict(step),
                recipient_responses=responses)
        except BaseException as exc:
            failure=exc
            raise
        finally:
            # Never suppress an unresolved rollback: report it instead of
            # returning rows whose owning transaction is still open.
            cleanup=None
            if self.connection.in_transaction:
                try:self.connection.execute('ROLLBACK')
                except BaseException as exc:cleanup=exc
            if failure is not None or cleanup is not None:
                denial=None
                try:self._admit(ctx,'READ',intent)
                except BaseException as exc:denial=exc
                if denial is not None:raise denial
            if cleanup is not None:
                raise ValueError('READ_SNAPSHOT_CLEANUP_FAILED') from cleanup
        return snapshot

    @contextmanager
    def attachment_cache_disposition_fence(self,ctx,*,artifact_id,version,sha256,
                                           scan_budget=256):
        """Hold this original DB's writers through a derived-cache disposition.

        All namespaces are scanned internally; no foreign row is disclosed.
        This is one participant, never proof that the Host supplied every DB.
        TTL and lease expiry never qualify an unresolved reference as terminal.
        No attachment state, checkpoint, request key or history is changed.
        """
        if (not identifier(artifact_id) or type(version) is not int or version < 1
                or type(sha256) is not str or len(sha256) != 64
                or any(c not in '0123456789abcdef' for c in sha256)
                or type(scan_budget) is not int or not 1 <= scan_budget <= 4096):
            raise ValueError('EXACT_CACHE_REFERENCE_QUERY_REQUIRED')
        self._admit(ctx,'READ')
        with self._transaction():
            self._admit(ctx,'READ')
            rows=self.connection.execute('''SELECT o.state,a.intent_json,a.state,
                s.binding_json,s.phase FROM outbox_records o
                JOIN action_runs a USING(action_run_id)
                LEFT JOIN outbox_attachment_steps s USING(outbox_id)
                ORDER BY o.outbox_id LIMIT ?''',(scan_budget+1,)).fetchall()
            reason=None;matches=0
            if len(rows)>scan_budget:reason='OUTBOX_REFERENCE_SCAN_INCOMPLETE'
            else:
                for state,intent_json,action_state,binding_json,phase in rows:
                    try:
                        values=json.loads(intent_json)
                        values['source_bindings']=tuple(values['source_bindings'])
                        intent=Intent(**values).checked()
                        if (intent.operation!='ATTACHMENT' or intent.object_id!=artifact_id
                                or intent.object_version!=version or intent.payload_hash!=sha256):
                            continue
                        matches+=1
                        binding=AttachmentBinding(**json.loads(binding_json)).checked()
                        if (binding.artifact_id!=artifact_id or binding.artifact_version!=version
                                or binding.sha256!=sha256 or binding.payload_ref!=intent.payload_ref):
                            reason='OUTBOX_REFERENCE_BINDING_UNKNOWN';break
                        terminal=((state=='SENT' and action_state=='SUCCEEDED' and phase=='SENT')
                            or (state=='SUPPRESSED' and action_state=='CANCELLED'
                                and phase in ('READY','UPLOAD_REJECTED')))
                        if not terminal:
                            reason='OUTBOX_REFERENCE_NOT_TERMINAL';break
                    except (ValueError,TypeError,KeyError,AttributeError):
                        reason='OUTBOX_REFERENCE_SET_UNKNOWN';break
            self._admit(ctx,'READ')
            yield dict(status='HOLD' if reason else 'CLEAR',reason=reason,
                       references=matches,complete=reason is None)
            self._admit(ctx,'READ')

    @contextmanager
    def physical_attachment_cache_disposition_fence(self,ctx,*,sha256,scan_budget=256):
        """Hold this original DB's writers for one physical attachment hash.

        Host-only maintenance query, not a model-callable tool. A derived cache
        names its file by physical content, so two logical resources with equal
        bytes share one file; the exact query above matches one logical identity
        and cannot see an in-flight alias while collecting the other. This query
        aggregates every ATTACHMENT reference with the same ``sha256`` inside
        *this* writer DB.

        Each matching row is validated against its own Intent and its own
        ``AttachmentBinding``; one resource's identity is never used to judge
        another. Only the exact terminal triples clear:

        * ``(SENT, SUCCEEDED, SENT)``
        * ``(SUPPRESSED, CANCELLED, READY)`` / ``(SUPPRESSED, CANCELLED, UPLOAD_REJECTED)``

        Truncation, orphan rows, malformed rows and any unknown field HOLD; a
        damaged row is never filtered away to obtain a false CLEAR. Orphan
        detection is bidirectional: an attachment step or attachment action
        whose ``outbox_records`` row is gone cannot prove its terminal state and
        therefore HOLDs this hash too. ``complete`` is true only when the whole
        writer DB was scanned forwards and backwards and every row classified
        (a merely non-terminal reference is still complete).

        The result is aggregate only: no row, path, resource name or recipient
        is disclosed and no Outbox state is changed. ``CLEAR`` covers this one
        writer DB, never the whole cache root.
        """
        if (type(sha256) is not str or len(sha256) != 64
                or any(c not in '0123456789abcdef' for c in sha256)
                or type(scan_budget) is not int or not 1 <= scan_budget <= 4096):
            raise ValueError('EXACT_PHYSICAL_HASH_QUERY_REQUIRED')
        self._admit(ctx,'READ')
        with self._transaction():
            self._admit(ctx,'READ')
            total=self.connection.execute(
                'SELECT COUNT(*) FROM outbox_records').fetchone()[0]
            reason=None;matches=0;complete=True
            rows=()
            if total>scan_budget:
                # The budget bounds the whole writer domain, not only matches.
                reason='OUTBOX_REFERENCE_SCAN_INCOMPLETE';complete=False
            else:
                # LEFT JOIN both relations so a missing action/step is visible
                # instead of silently dropped by an INNER JOIN.
                rows=self.connection.execute('''SELECT o.outbox_id,o.state,a.intent_json,
                    a.state,s.binding_json,s.phase FROM outbox_records o
                    LEFT JOIN action_runs a USING(action_run_id)
                    LEFT JOIN outbox_attachment_steps s USING(outbox_id)
                    ORDER BY o.outbox_id''').fetchall()
                if len(rows)!=total:
                    reason='OUTBOX_REFERENCE_SET_UNKNOWN';complete=False
            if reason is None:
                # Reverse integrity: the forward join starts at outbox_records,
                # so a surviving attachment step (or attachment action) whose
                # outbox row is gone would be invisible. Its terminal state can
                # no longer be proven, and a damaged domain must never produce
                # CLEAR. Both reverse scans obey the same scan_budget.
                orphans=self.connection.execute('''SELECT s.outbox_id
                    FROM outbox_attachment_steps s
                    LEFT JOIN outbox_records o USING(outbox_id)
                    WHERE o.outbox_id IS NULL
                    ORDER BY s.outbox_id LIMIT ?''',(scan_budget+1,)).fetchall()
                if len(orphans)>scan_budget:
                    reason='OUTBOX_REFERENCE_SCAN_INCOMPLETE';complete=False
                elif orphans:
                    reason='OUTBOX_REFERENCE_SET_UNKNOWN';complete=False
            if reason is None:
                detached=self.connection.execute('''SELECT a.intent_json
                    FROM action_runs a
                    LEFT JOIN outbox_records o USING(action_run_id)
                    WHERE o.outbox_id IS NULL
                    ORDER BY a.action_run_id LIMIT ?''',(scan_budget+1,)).fetchall()
                if len(detached)>scan_budget:
                    reason='OUTBOX_REFERENCE_SCAN_INCOMPLETE';complete=False
                else:
                    for (intent_json,) in detached:
                        try:
                            values=json.loads(intent_json)
                            values['source_bindings']=tuple(values['source_bindings'])
                            intent=Intent(**values).checked()
                        except (ValueError,TypeError,KeyError,AttributeError):
                            reason='OUTBOX_REFERENCE_SET_UNKNOWN';complete=False;break
                        if intent.operation=='ATTACHMENT':
                            # No outbox state can prove this reference terminal.
                            reason='OUTBOX_REFERENCE_SET_UNKNOWN';complete=False;break
            if reason is None:
                for _,state,intent_json,action_state,binding_json,phase in rows:
                    try:
                        if intent_json is None:raise ValueError()
                        values=json.loads(intent_json)
                        values['source_bindings']=tuple(values['source_bindings'])
                        intent=Intent(**values).checked()
                    except (ValueError,TypeError,KeyError,AttributeError):
                        # An unparseable row may or may not reference this hash.
                        reason='OUTBOX_REFERENCE_SET_UNKNOWN';complete=False;break
                    if intent.operation!='ATTACHMENT' or intent.payload_hash!=sha256:
                        continue
                    matches+=1
                    try:
                        if binding_json is None:raise ValueError()
                        binding=AttachmentBinding(**json.loads(binding_json)).checked()
                    except (ValueError,TypeError,KeyError,AttributeError):
                        reason='OUTBOX_REFERENCE_SET_UNKNOWN';complete=False;break
                    if (binding.artifact_id!=intent.object_id
                            or binding.artifact_version!=intent.object_version
                            or binding.sha256!=intent.payload_hash
                            or binding.payload_ref!=intent.payload_ref
                            or binding.recipient_binding_id!=intent.recipient_binding_id
                            or binding.audience_ref!=intent.audience_ref):
                        reason='OUTBOX_REFERENCE_BINDING_UNKNOWN';complete=False;break
                    terminal=((state=='SENT' and action_state=='SUCCEEDED' and phase=='SENT')
                        or (state=='SUPPRESSED' and action_state=='CANCELLED'
                            and phase in ('READY','UPLOAD_REJECTED')))
                    if not terminal and reason is None:
                        # Keep scanning: the aggregate count stays truthful.
                        reason='OUTBOX_REFERENCE_NOT_TERMINAL'
            self._admit(ctx,'READ')
            yield dict(status='HOLD' if reason else 'CLEAR',reason=reason,
                       references=matches,complete=complete,sha256=sha256)
            self._admit(ctx,'READ')

    def _current_attempt(self,token,*,require_permission=False):
        if type(token) is not AttemptToken or token.issuer is not self._issuer:
            raise ValueError('ATTEMPT_TOKEN_REQUIRED')
        row=self._row(token.outbox_id,token.namespace)
        if row is None or row['state']!='SENDING' or row['fencing_token']!=token.fencing_token:
            raise ValueError('STALE_ATTACHMENT_ATTEMPT')
        if require_permission:
            self._admit(token.context,'COMMIT',self._intent(row))
            if self._now()>=row['lease_until']:raise ValueError('STALE_LEASE')
        step=self._attachment(token.outbox_id)
        if step is None:raise ValueError('ATTACHMENT_CHECKPOINT_REQUIRED')
        return row,step

    def begin_attachment_upload(self,token,*,effect_endpoint=None):
        require_user_outbound()
        with self._transaction():
            row,step=self._current_attempt(token,require_permission=True)
            if step['phase'] not in ('READY','UPLOAD_REJECTED'):raise ValueError('UPLOAD_REQUIRES_RECONCILIATION')
            if row['last_error'] == 'RECONCILED_ATOMIC_SAME_EFFECT':
                self._require_recovery_endpoint(row, effect_endpoint, 'UPLOADING')
            self.connection.execute("UPDATE outbox_attachment_steps SET phase='UPLOADING',updated_at=? WHERE outbox_id=?",(self._now(),token.outbox_id))
            self._event(token.outbox_id,'UPLOAD_RECORDED_BEFORE_PROVIDER',request_key=step['upload_request_key'],
                        effect_endpoint=effect_endpoint)
            return self._attachment(token.outbox_id)

    def _late_attachment_fact(self,token,*,kind,outcome,external_id=None):
        # Keep late facts without attaching them to a newer attempt. Fence the
        # newer worker too: no contradictory success/UNKNOWN can enable retry.
        if type(token) is not AttemptToken or token.issuer is not self._issuer:
            raise ValueError('ATTEMPT_TOKEN_REQUIRED')
        row=self._row(token.outbox_id,token.namespace)
        if row is None:raise ValueError('ATTEMPT_UNKNOWN')
        self._event(token.outbox_id,'LATE_ATTACHMENT_FACT',kind=kind,outcome=outcome,
                    external_id=external_id,fencing_token=token.fencing_token)
        step=self._attachment(token.outbox_id)
        if kind=='SEND' and outcome=='CONFIRMED_SENT' and row['state']=='SENT' and row['provider_message_id']==external_id:
            return row
        if kind=='UPLOAD' and outcome=='CONFIRMED_UPLOADED' and step and step['file_key']==external_id and step['phase'] in ('UPLOADED','SENDING','SEND_UNKNOWN','SENT'):
            return row
        if outcome not in ('PROVEN_NOT_UPLOADED','PROVEN_NOT_SENT'):
            now=self._now();fence=row['fencing_token']+1
            self.connection.execute("UPDATE outbox_records SET state='UNKNOWN_DELIVERY',fencing_token=?,lease_owner=NULL,lease_until=NULL,version=version+1,last_error=CASE WHEN last_error='CONFLICTING_PROVIDER_OBJECTS' THEN last_error ELSE 'LATE_ATTACHMENT_FACT' END,updated_at=? WHERE outbox_id=?",(fence,now,token.outbox_id))
            self.connection.execute("UPDATE action_runs SET state='NEEDS_RECONCILIATION',fencing_token=?,updated_at=? WHERE action_run_id=?",(fence,now,row['action_run_id']))
            step=self._attachment(token.outbox_id)
            if kind=='SEND':
                if external_id is not None and row['provider_message_id'] not in (None,external_id):
                    self.connection.execute("UPDATE outbox_records SET last_error='CONFLICTING_PROVIDER_OBJECTS' WHERE outbox_id=?",(token.outbox_id,))
                self.connection.execute("UPDATE outbox_attachment_steps SET phase='SEND_UNKNOWN',updated_at=? WHERE outbox_id=?",(now,token.outbox_id))
                self.connection.execute('UPDATE outbox_records SET provider_message_id=COALESCE(provider_message_id,?) WHERE outbox_id=?',(external_id,token.outbox_id))
            elif step and step['phase'] not in ('SENDING','SEND_UNKNOWN','SENT'):
                if external_id is not None and step['file_key'] not in (None,external_id):
                    self.connection.execute("UPDATE outbox_records SET last_error='CONFLICTING_PROVIDER_OBJECTS' WHERE outbox_id=?",(token.outbox_id,))
                self.connection.execute("UPDATE outbox_attachment_steps SET phase='UPLOAD_UNKNOWN',updated_at=? WHERE outbox_id=?",(now,token.outbox_id))
                self.connection.execute('UPDATE outbox_attachment_steps SET file_key=COALESCE(file_key,?) WHERE outbox_id=?',(external_id,token.outbox_id))
        return self._row(token.outbox_id,token.namespace)

    def record_attachment_upload(self,token,receipt):
        if type(receipt) is not UploadReceipt:raise ValueError('UPLOAD_RECEIPT_REQUIRED')
        receipt.checked()
        with self._transaction():
            try:row,step=self._current_attempt(token)
            except ValueError:
                return self._late_attachment_fact(token,kind='UPLOAD',outcome=receipt.outcome,external_id=receipt.file_key)
            if step['phase']=='UPLOADED' and receipt.outcome=='CONFIRMED_UPLOADED' and step['file_key']==receipt.file_key:
                return row
            if step['phase']!='UPLOADING':raise ValueError('UPLOAD_NOT_STARTED')
            phase={'CONFIRMED_UPLOADED':'UPLOADED','PROVEN_NOT_UPLOADED':'UPLOAD_REJECTED','UNKNOWN':'UPLOAD_UNKNOWN'}[receipt.outcome]
            self.connection.execute('UPDATE outbox_attachment_steps SET phase=?,file_key=?,http_status=?,provider_code=?,updated_at=? WHERE outbox_id=?',
                (phase,receipt.file_key,receipt.http_status,receipt.provider_code,self._now(),token.outbox_id))
            self._event(token.outbox_id,'UPLOAD_RESULT',outcome=receipt.outcome,file_key=receipt.file_key,
                http_status=receipt.http_status,provider_code=receipt.provider_code,evidence_ref=receipt.evidence_ref)
            if receipt.outcome=='CONFIRMED_UPLOADED':
                if row['last_error'] == 'RECONCILED_ATOMIC_SAME_EFFECT':
                    self.connection.execute('UPDATE outbox_records SET last_error=NULL WHERE outbox_id=?',
                                            (token.outbox_id,))
                return self._row(token.outbox_id,token.namespace)
            return self._apply_result(row,token,ProviderReceipt('PROVEN_NOT_SENT' if receipt.outcome=='PROVEN_NOT_UPLOADED' else 'UNKNOWN',provider_code=receipt.provider_code))

    def begin_attachment_send(self,token,*,effect_endpoint=None):
        require_user_outbound()
        with self._transaction():
            row,step=self._current_attempt(token,require_permission=True)
            if step['phase']!='UPLOADED' or not identifier(step['file_key']):
                raise ValueError('VERIFIED_UPLOAD_REQUIRED')
            if row['last_error'] == 'RECONCILED_ATOMIC_SAME_EFFECT':
                self._require_recovery_endpoint(row, effect_endpoint, 'SENDING')
            self.connection.execute("UPDATE outbox_attachment_steps SET phase='SENDING',updated_at=? WHERE outbox_id=?",(self._now(),token.outbox_id))
            self._event(token.outbox_id,'SEND_RECORDED_BEFORE_PROVIDER',request_key=step['send_request_key'],
                        file_key=step['file_key'],effect_endpoint=effect_endpoint)
            return self._attachment(token.outbox_id)

    def record_attachment_send(self,token,receipt):
        if type(receipt) is not ProviderReceipt:raise ValueError('PROVIDER_RECEIPT_REQUIRED')
        receipt.checked()
        with self._transaction():
            try:row,step=self._current_attempt(token)
            except ValueError:
                return self._late_attachment_fact(token,kind='SEND',outcome=receipt.outcome,external_id=receipt.external_id)
            if step['phase']!='SENDING':raise ValueError('ATTACHMENT_SEND_NOT_STARTED')
            phase={'CONFIRMED_SENT':'SENT','PROVEN_NOT_SENT':'UPLOADED','UNKNOWN':'SEND_UNKNOWN'}[receipt.outcome]
            self.connection.execute('UPDATE outbox_attachment_steps SET phase=?,provider_code=?,updated_at=? WHERE outbox_id=?',
                (phase,receipt.provider_code,self._now(),token.outbox_id))
            _att_out = self._apply_result(row,token,receipt)
        try:
            from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
            _ow_tap(tap_id=10, layer_enum=5, origin_db_family="L5_OUTBOX_SQLITE", origin_db_relpath="execution/outbox.sqlite", origin_table_or_stream="outbox_records", origin_primary_key=str(token.outbox_id), origin_revision_or_gen=int(_att_out.get("version", 0) or 0) if isinstance(_att_out, dict) else 0, primary_keys={"outbox_id": str(token.outbox_id), "action_run_id": str(row.get("action_run_id") or "")}, payload={"kind": "attachment_send", "phase": phase, "outcome": str(receipt.outcome)}, fact_plane_bitmap=0b111 if receipt.outcome == "CONFIRMED_SENT" else 0b001)
        except Exception:
            pass
        return _att_out

    def stop_attachment_before_send(self,token,*,evidence_ref):
        """Local denial before issuing a message is a proven no-message effect."""
        if not identifier(evidence_ref):raise ValueError('NO_EFFECT_EVIDENCE_REQUIRED')
        with self._transaction():
            row,step=self._current_attempt(token)
            if step['phase'] not in ('READY','UPLOAD_REJECTED','UPLOADED'):
                raise ValueError('POSSIBLE_EFFECT_REQUIRES_RECONCILIATION')
            self._event(token.outbox_id,'LOCAL_SEND_NOT_ISSUED',evidence_ref=evidence_ref)
            return self._apply_result(row,token,ProviderReceipt('PROVEN_NOT_SENT'))

    def _atomic_recovery_proof(self, row):
        recovered = self.connection.execute(
            "SELECT detail_json FROM execution_events WHERE outbox_id=? AND event='EFFECT_RECOVERY_VERIFIED' "
            "ORDER BY seq DESC LIMIT 1", (row['outbox_id'],)).fetchone()
        return json.loads(recovered[0]) if recovered else {}

    def _restore_atomic_unknown_phase(self, row):
        proof = self._atomic_recovery_proof(row)
        phase = 'SEND_UNKNOWN' if proof['operation'] == 'SEND' else 'UPLOAD_UNKNOWN'
        self.connection.execute('UPDATE outbox_attachment_steps SET phase=? WHERE outbox_id=?',
                                (phase, row['outbox_id']))

    def _require_recovery_endpoint(self, row, endpoint, phase):
        proof = self._atomic_recovery_proof(row)
        if (proof.get('route') != 'ATOMIC_SAME_EFFECT' or endpoint is None
                or proof.get('effect_endpoint') != endpoint):
            raise ValueError('ORIGINAL_ATOMIC_EFFECT_ENDPOINT_REQUIRED')
        if phase == 'UPLOADING' and proof['operation'] != 'UPLOAD':
            raise ValueError('ORIGINAL_ATOMIC_EFFECT_PHASE_REQUIRED')

    def _attachment_recovery_route(self, ctx, outbox_id, receipt, expected_version, effect_owner):
        """Query the configured effect owner outside the write transaction; CAS consumes the answer."""
        from xcsoa_runtime.channels.feishu.feishu_attachment import AttachmentDelivery
        if (type(effect_owner) is not AttachmentDelivery or effect_owner.owner is not self
                or receipt.outcome == 'FOUND'):
            return None
        endpoint = effect_owner.adapter.effect_endpoint()
        if endpoint is None:
            return None
        row = self.inspect(ctx, outbox_id)
        if row is None or row['state'] != 'UNKNOWN_DELIVERY' or row['version'] != expected_version:
            return None
        intent = self._intent(row)
        self._admit(ctx, 'RECONCILE', intent)
        step = self.attachment(ctx, outbox_id)
        self._recovery_attachment_proof(row, intent, step)
        phase = step['phase']
        if phase not in ('UPLOADING', 'UPLOAD_UNKNOWN', 'SENDING', 'SEND_UNKNOWN'):
            return None
        sending = phase in ('SENDING', 'SEND_UNKNOWN')
        key = step['send_request_key' if sending else 'upload_request_key']
        if receipt.request_key != key:
            return None
        started = self.connection.execute(
            "SELECT detail_json FROM execution_events WHERE outbox_id=? "
            "AND event='ATTEMPT_RECORDED_BEFORE_PROVIDER' ORDER BY seq LIMIT 4", (outbox_id,))
        fences = [json.loads(item[0])['fencing_token'] for item in started]
        if len(fences) != row['attempt'] or not 1 <= len(fences) <= 3:
            return None
        entered = 'SEND_RECORDED_BEFORE_PROVIDER' if sending else 'UPLOAD_RECORDED_BEFORE_PROVIDER'
        entries = self.connection.execute(
            'SELECT detail_json FROM execution_events WHERE outbox_id=? AND event=? ORDER BY seq LIMIT 4',
            (outbox_id, entered)).fetchall()
        if not 1 <= len(entries) <= 3 or any(json.loads(e[0]).get('effect_endpoint') != endpoint for e in entries):
            return None
        facts = dict(namespace=row['namespace'], outbox_id=outbox_id, intent_key=intent.key,
                     effect_endpoint=endpoint,
                     input_hash=row['input_hash'], request_id=intent.request_id,
                     operation='SEND' if sending else 'UPLOAD', request_key=key,
                     payload_hash=intent.payload_hash, binding=json.loads(step['binding_json']),
                     file_key=step['file_key'], attempt_fences=fences,
                     fencing_token=row['fencing_token'], version=expected_version)
        # The reader must consult the original effect endpoint. Timeout and failure keep UNKNOWN.
        try:
            proof = effect_owner.adapter.read_effect_recovery(json.loads(canonical(facts)))
        except Exception:
            return None
        if (type(proof) is not dict or proof.get('binding') != facts
                or not identifier(proof.get('evidence_ref'))):
            return None
        if proof.get('guarantee') == 'ATOMIC_SAME_KEY_PAYLOAD_ALL_ATTEMPTS':
            return 'ATOMIC_SAME_EFFECT', proof['evidence_ref']
        if proof.get('guarantee') == 'ALL_OLD_ATTEMPTS_CLOSED_WITHOUT_EFFECT':
            return 'NO_MESSAGE_EFFECT', proof['evidence_ref']
        return None

    def reconcile_attachment(self,ctx,outbox_id,receipt,*,expected_version,effect_owner=None):
        """Apply only exact-key lookup facts, never a caller's generic NOT_FOUND.

        LOOKUP admission is read-only. A discovered fact must survive revoked
        send rights; any new attempt still requires current COMMIT admission.
        """
        if type(receipt) is not LookupReceipt:raise ValueError('LOOKUP_RECEIPT_REQUIRED')
        receipt.checked();scope=self._admit(ctx,'READ')
        route = self._attachment_recovery_route(ctx, outbox_id, receipt, expected_version, effect_owner)
        with self._transaction():
            row=self._row(outbox_id,scope)
            if row is None:raise ValueError('NOT_FOUND_OR_NOT_AUTHORIZED')
            self._admit(ctx,'RECONCILE',self._intent(row))
            if type(expected_version) is not int or row['version']!=expected_version or row['state']!='UNKNOWN_DELIVERY':
                raise ValueError('STALE_RECONCILIATION')
            step=self._attachment(outbox_id)
            if step is None:raise ValueError('ATTACHMENT_CHECKPOINT_REQUIRED')
            sending=step['phase'] in ('SENDING','SEND_UNKNOWN','SENT')
            key=step['send_request_key'] if sending else step['upload_request_key']
            if receipt.request_key!=key:raise ValueError('LOOKUP_REQUEST_KEY_MISMATCH')
            self._event(outbox_id,'ATTACHMENT_RECONCILIATION',phase=step['phase'],outcome=receipt.outcome,
                        evidence_ref=receipt.evidence_ref,external_id=receipt.external_id,terminal=receipt.terminal)
            local_pre_upload = (step['phase'] in ('READY', 'UPLOAD_REJECTED')
                                and receipt.outcome == 'PROVEN_ABSENT')
            if receipt.outcome != 'FOUND' and not (local_pre_upload or route):
                return row
            if row['last_error']=='CONFLICTING_PROVIDER_OBJECTS':return row
            if receipt.outcome != 'FOUND' and (row['provider_message_id'] is not None or (not sending and step['file_key'] is not None)):
                self._event(outbox_id,'RECONCILIATION_ABSENCE_CONTRADICTS_KNOWN_OBJECT')
                return row
            if receipt.outcome=='FOUND' and ((sending and row['provider_message_id'] not in (None,receipt.external_id))
                    or (not sending and step['file_key'] not in (None,receipt.external_id))):
                self._event(outbox_id,'RECONCILIATION_OBJECT_CONFLICT')
                return row
            # A pre-send checkpoint proves no message call was issued. Do not
            # reset UPLOADED to READY and needlessly duplicate the upload.
            if not sending and step['phase']=='UPLOADED':
                if receipt.outcome!='FOUND' or receipt.external_id!=step['file_key']:
                    raise ValueError('VERIFIED_UPLOAD_CHECKPOINT_REQUIRED')
            phase=('SENT' if sending else 'UPLOADED') if receipt.outcome=='FOUND' else ('UPLOADED' if sending else 'READY')
            state='SENT' if phase=='SENT' else ('FAILED' if row['attempt']>=3 else 'RETRY_WAIT')
            action='SUCCEEDED' if state=='SENT' else ('FAILED' if state=='FAILED' else 'PROPOSED')
            reason = 'RECONCILED_NO_MESSAGE_EFFECT'
            if route:
                if route[0] == 'ATOMIC_SAME_EFFECT':
                    if row['attempt'] >= 3:
                        return row
                    # A can never be represented as a no-effect approval.
                    try:
                        self._admit(ctx, 'COMMIT', self._intent(row))
                    except PermissionError:
                        return row
                reason = 'RECONCILED_' + route[0]
                self._event(outbox_id, 'EFFECT_RECOVERY_VERIFIED', route=route[0], evidence_ref=route[1],
                            request_key=key, previous_version=expected_version, prior_attempts=row['attempt'],
                            effect_endpoint=effect_owner.adapter.effect_endpoint(),
                            operation='SEND' if sending else 'UPLOAD')
            now=self._now();message=receipt.external_id if state=='SENT' else row['provider_message_id']
            file_key=step['file_key'] if sending else receipt.external_id
            self.connection.execute('UPDATE outbox_attachment_steps SET phase=?,file_key=?,updated_at=? WHERE outbox_id=?',(phase,file_key,now,outbox_id))
            self.connection.execute('UPDATE outbox_records SET state=?,provider_message_id=?,last_error=?,fencing_token=fencing_token+1,lease_owner=NULL,lease_until=NULL,next_attempt_at=?,version=version+1,updated_at=? WHERE outbox_id=?',
                (state,message,None if state=='SENT' else reason,now+1000,now,outbox_id))
            self.connection.execute('UPDATE action_runs SET state=?,fencing_token=?,updated_at=? WHERE action_run_id=?',(action,row['fencing_token']+1,now,row['action_run_id']))
            return self._row(outbox_id,scope)

    def _recipient_response(self,row,scope,status,response_ref):
        old=self.connection.execute('SELECT outbox_id,namespace,status FROM outbox_recipient_responses WHERE response_ref=?',(response_ref,)).fetchone()
        if old:
            if tuple(old)!=(row['outbox_id'],scope,status):raise ValueError('RESPONSE_REFERENCE_CONFLICT')
            return
        previous=self._response_row(row['outbox_id'])
        if status=='NO_RESPONSE' and previous and previous[0] in ('ACKNOWLEDGED','DECLINED'):
            raise ValueError('TERMINAL_RESPONSE_CANNOT_BECOME_NO_RESPONSE')
        self.connection.execute('INSERT INTO outbox_recipient_responses VALUES(?,?,?,?,?)',(response_ref,row['outbox_id'],scope,status,self._now()))

    def record_recipient_response(self,ctx,outbox_id,*,status,response_ref):
        if status=='ACKNOWLEDGED':return self.acknowledge(ctx,outbox_id,response_ref)
        if status not in ('DECLINED','NO_RESPONSE','FAILED') or not identifier(response_ref):
            raise ValueError('RECIPIENT_RESPONSE_REQUIRED')
        scope=self._admit(ctx,'READ')
        with self._transaction():
            row=self._row(outbox_id,scope)
            if row is None:raise ValueError('NOT_FOUND_OR_NOT_AUTHORIZED')
            self._admit(ctx,'ACK',self._intent(row))
            if (status=='FAILED' and row['state']!='FAILED') or (status!='FAILED' and row['state']!='SENT'):
                raise ValueError('DELIVERY_FACT_REQUIRED_BEFORE_RESPONSE')
            self._recipient_response(row,scope,status,response_ref)
            self._event(outbox_id,'RECIPIENT_RESPONSE',status=status,response_ref=response_ref)
            _resp_row = self._row(outbox_id,scope)
        try:
            from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
            _ow_tap(tap_id=10, layer_enum=5, origin_db_family="L5_OUTBOX_SQLITE", origin_db_relpath="execution/outbox.sqlite", origin_table_or_stream="outbox_records", origin_primary_key=str(outbox_id), primary_keys={"outbox_id": str(outbox_id), "response_ref": str(response_ref)}, payload={"kind": "recipient_response", "status": str(status), "response_ref": str(response_ref)}, fact_plane_bitmap=0b10000111 if status == "ACKNOWLEDGED" else 0b00000111)
        except Exception:
            pass
        return _resp_row

    def recipient_status(self,ctx,outbox_id):
        row=self.inspect(ctx,outbox_id)
        if row is None:return None
        response=self._response_row(outbox_id)
        intent=self._intent(row)
        return dict(recipient_binding_id=intent.recipient_binding_id,object_version=intent.object_version,
            delivery_state=row['state'],response=response[0] if response else ('FAILED' if row['state']=='FAILED' else 'NO_RESPONSE'),
            response_ref=response[1] if response else None,observed_at=response[2] if response else None)

    def _response_row(self,outbox_id):
        # Old ACK facts remain authoritative after an additive schema install;
        # missing new projections cannot silently turn them into NO_RESPONSE.
        return self.connection.execute('''SELECT status,response_ref,observed_at FROM (
            SELECT status,response_ref,observed_at,rowid AS ordering FROM outbox_recipient_responses WHERE outbox_id=?
            UNION ALL SELECT 'ACKNOWLEDGED',ack_ref,observed_at,0 FROM outbox_acknowledgements WHERE outbox_id=?)
            ORDER BY observed_at DESC,ordering DESC LIMIT 1''',(outbox_id,outbox_id)).fetchone()

    def request_delivery_action(self,ctx,outbox_id,*,action,reason_ref,expected_version,replacement_outbox_id=None):
        """Evidence-only host handoff for external compensation; never fake undo."""
        if action not in ('RETRACT','SUPERSEDE','ROLLBACK') or not identifier(reason_ref):
            raise ValueError('DELIVERY_ACTION_REQUIRED')
        scope=self._admit(ctx,'READ')
        with self._transaction():
            row=self._row(outbox_id,scope)
            if row is None:raise ValueError('NOT_FOUND_OR_NOT_AUTHORIZED')
            intent=self._intent(row);self._admit(ctx,action,intent)
            if type(expected_version) is not int or row['version']!=expected_version:raise ValueError('STALE_VERSION')
            if action=='SUPERSEDE':
                new=self._row(replacement_outbox_id,scope)
                if new is None:raise ValueError('REPLACEMENT_REQUIRED')
                other=self._intent(new)
                if other.object_id!=intent.object_id or other.object_version<=intent.object_version or other.recipient_binding_id!=intent.recipient_binding_id:
                    raise ValueError('REPLACEMENT_VERSION_OR_RECIPIENT_MISMATCH')
            elif replacement_outbox_id is not None:raise ValueError('REPLACEMENT_ONLY_FOR_SUPERSEDE')
            result=dict(action=action,reason_ref=reason_ref,replacement_outbox_id=replacement_outbox_id,
                        status='DEFERRED_WITH_OWNER',external_action_performed=False)
            result['request_ref']='delivery-action-'+digest([scope,outbox_id,action,reason_ref,replacement_outbox_id])
            for (body,) in self.connection.execute("SELECT detail_json FROM execution_events WHERE outbox_id=? AND event='DELIVERY_ACTION_REQUESTED'",(outbox_id,)):
                old=json.loads(body)
                if old['reason_ref']==reason_ref:
                    if old!=result:raise ValueError('DELIVERY_ACTION_REFERENCE_CONFLICT')
                    return old
            self._event(outbox_id,'DELIVERY_ACTION_REQUESTED',**result)
            return result

    def propose_delivery_followup(self,ctx,outbox_id,*,task_ref,policy_version,attention,
                                  due_at_ms,cooldown_ms,max_followups,authorize_followup):
        """Original Task/Attention proposal seam; no timer or send here."""
        if (not identifier(task_ref) or type(policy_version) is not int or policy_version<1
                or attention not in ('SILENT','DIGEST','TODAY','NOW')
                or any(type(v) is not int or v<1 for v in (cooldown_ms,max_followups))
                or type(due_at_ms) is not int or due_at_ms<0 or not callable(authorize_followup)):
            raise ValueError('EXPLICIT_FOLLOWUP_POLICY_REQUIRED')
        scope=self._admit(ctx,'READ')
        with self._transaction():
            row=self._row(outbox_id,scope)
            if row is None:raise ValueError('NOT_FOUND_OR_NOT_AUTHORIZED')
            intent=self._intent(row);self._admit(ctx,'FOLLOWUP',intent)
            response=self.recipient_status(ctx,outbox_id);now=self._now()
            policy=dict(task_ref=task_ref,policy_version=policy_version,attention=attention,
                        due_at_ms=due_at_ms,cooldown_ms=cooldown_ms,max_followups=max_followups)
            if authorize_followup(ctx,intent,response,policy) is not True:raise PermissionError('TASK_ATTENTION_POLICY_REQUIRED')
            if (attention=='SILENT' or now<due_at_ms or row['state'] not in ('SENT','FAILED')
                    or response['response'] in ('ACKNOWLEDGED','DECLINED')):return None
            events=self.connection.execute("SELECT at_ms FROM execution_events WHERE outbox_id=? AND event='DELIVERY_FOLLOWUP_PROPOSED' ORDER BY seq",(outbox_id,)).fetchall()
            if events and (now<events[-1][0]+cooldown_ms or len(events)>=max_followups):return None
            proposal=dict(outbox_id=outbox_id,recipient_binding_id=intent.recipient_binding_id,
                          delivery_version=row['version'],response=response,policy=policy,
                          followup_number=len(events)+1,
                          mode='PROPOSE',external_send='NOT_ASSEMBLED')
            proposal['proposal_ref']='followup-'+digest(proposal)
            self._event(outbox_id,'DELIVERY_FOLLOWUP_PROPOSED',proposal=proposal)
            return proposal

# Bind the installed methods themselves. A per-instance replacement or later
# class mutation cannot self-declare the M11 prohibition operational.
_BACKGROUND_M11_READERS = tuple((name, getattr(OutboxOwner, name)) for name in (
    'reserve', 'reserve_in_transaction', 'reserve_attachment', 'claim',
    'start_attempt', 'enter_visible_result_provider', 'enter_clarification_provider', 'enter_live01_reply_provider',
    'begin_attachment_upload', 'begin_attachment_send'))


def require_background_outbox_ready(owner):
    if type(owner) is not OutboxOwner:
        raise PermissionError('BACKGROUND_M11_CONSUMER_UNQUALIFIED')
    for name, original in _BACKGROUND_M11_READERS:
        reader = getattr(owner, name, None)
        if getattr(reader, '__self__', None) is not owner or getattr(reader, '__func__', None) is not original:
            raise PermissionError('BACKGROUND_M11_CONSUMER_UNQUALIFIED')
    return True
