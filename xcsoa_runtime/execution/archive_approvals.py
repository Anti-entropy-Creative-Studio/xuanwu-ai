"""D0 approval receipts in the existing CORE-EXEC SQLite store.

Identity and policy stay in P4. Construction never migrates or opens a database.
No live UI/SDK, model, filesystem archive or automatic recovery is assembled.
"""
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import sqlite3
import uuid

from xcsoa_runtime.auth import ArchiveCommitApproval, identifier, utc_ms
from xcsoa_runtime.workspace.storage import canonical
from xcsoa_runtime.workspace.storage import digest

#: One named batch operation in this original Owner. It is the only addition to
#: the exact operation whitelist and it grants no task write by itself.
TASK_BATCH_OPERATION = 'TASK_BATCH_CREATE'
TASK_BATCH_SCHEMA = 'ORIGINAL_TASK_HOST_OPERATION_V1'
TASK_BATCH_DETAIL_FIELDS = frozenset({'batch_id', 'manifest_sha256', 'item_ids',
                                       'item_sha256', 'source_anchors'})
TASK_BATCH_ITEM_BUNDLE_PREFIX = 'TASK_BATCH_ITEM:'
TASK_BATCH_ANCHOR_FIELDS = frozenset({'source_ref', 'message_ref', 'source_version',
                                       'message_revision', 'content_sha256'})


@dataclass(frozen=True)
class TaskItemGrant:
    """One named item of one approved batch; a process-local one-shot capability.

    It authorizes exactly one submission attempt for that item under that
    manifest. It is not a Task, not a writer capability and it cannot be
    exchanged for a read, a different item, another work or a later batch.
    """
    token: object = field(repr=False)
    approval_ref: str
    batch_binding_sha256: str
    item_id: str
    item_sha256: str
    scope_sha256: str
    purpose: str
    work_id: str
    work_revision: int
    expires_at_ms: int
    issuer: object = field(repr=False, compare=False)

SCHEMA = '''
CREATE TABLE archive_approval_meta(version INTEGER PRIMARY KEY CHECK(version=1), last_now_ms INTEGER NOT NULL);
INSERT INTO archive_approval_meta VALUES(1,0);
CREATE TABLE archive_approvals(
 approval_ref TEXT PRIMARY KEY, binding_sha256 TEXT NOT NULL UNIQUE,
 binding_json TEXT NOT NULL, principal_id TEXT NOT NULL,
 requested_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('PENDING','APPROVED','REVOKED')),
 version INTEGER NOT NULL, approved_at_ms INTEGER, approval_event_id TEXT UNIQUE,
 approval_evidence_json TEXT, CHECK(expires_at_ms>requested_at_ms));
CREATE TABLE archive_approval_consumptions(
 binding_sha256 TEXT NOT NULL, bundle_id TEXT NOT NULL,
 approval_ref TEXT NOT NULL REFERENCES archive_approvals(approval_ref),
 consumed_at_ms INTEGER NOT NULL, PRIMARY KEY(binding_sha256,bundle_id));
CREATE TABLE archive_approval_events(
 seq INTEGER PRIMARY KEY, approval_ref TEXT NOT NULL REFERENCES archive_approvals(approval_ref),
 kind TEXT NOT NULL, at_ms INTEGER NOT NULL, detail_json TEXT NOT NULL);
'''


def initialize_archive_approvals(connection):
    """Explicit schema migration on an existing execution store; never automatic."""
    if type(connection) is not sqlite3.Connection or connection.in_transaction:
        raise ValueError('EXPLICIT_EXECUTION_CONNECTION_REQUIRED')
    names={r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {'action_runs','outbox_records','execution_events'}<=names:
        raise ValueError('EXISTING_CORE_EXEC_STORE_REQUIRED')
    # The migration is atomic, including failure/duplicate installation.
    try:
        connection.executescript('BEGIN IMMEDIATE;'+SCHEMA+'COMMIT;')
    except BaseException:
        connection.rollback();raise


class SQLiteArchiveApprovalOwner:
    def __init__(self, connection, *, clock):
        if type(connection) is not sqlite3.Connection or connection.in_transaction:
            raise ValueError('EXPLICIT_EXECUTION_CONNECTION_REQUIRED')
        filename=connection.execute('PRAGMA database_list').fetchone()[2]
        path=Path(filename)
        if (not filename or not path.is_absolute() or any(p.is_symlink() for p in (path,*path.parents))
                or path.stat().st_uid!=os.getuid() or path.stat().st_mode & 0o077
                or path.parent.stat().st_uid!=os.getuid() or path.parent.stat().st_mode & 0o077):
            raise ValueError('PRIVATE_EXECUTION_DATABASE_REQUIRED')
        names={r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {'action_runs','outbox_records','execution_events','archive_approvals',
                'archive_approval_consumptions','archive_approval_events','archive_approval_meta'}<=names:
            raise ValueError('EXPLICIT_ARCHIVE_APPROVAL_MIGRATION_REQUIRED')
        if connection.execute('PRAGMA journal_mode').fetchone()[0].lower() not in ('delete','truncate','persist','wal'):
            raise ValueError('DURABLE_SQLITE_JOURNAL_REQUIRED')
        connection.execute('PRAGMA foreign_keys=ON')
        connection.execute('PRAGMA synchronous=FULL')
        self.connection=connection;self.clock=clock
        # Ephemeral operation capabilities; durable consumption remains in the
        # existing approval table. A restart cannot reissue a consumed grant.
        self._bound_operation_grants={}
        self._approved_bound_operations={}
        self._task_item_grants={}
        self._expired_bound_operations=set()
        if [tuple(r) for r in connection.execute('SELECT version FROM archive_approval_meta')]!=[(1,)]:
            raise ValueError('ARCHIVE_APPROVAL_SCHEMA_VERSION_REQUIRED')

    def _now(self):
        now=utc_ms(self.clock)
        floor=self.connection.execute('SELECT last_now_ms FROM archive_approval_meta WHERE version=1').fetchone()[0]
        if now<floor:raise ValueError('ARCHIVE_APPROVAL_CLOCK_MOVED_BACKWARD')
        return now

    def observe_host_time(self,*,expiring_scope_at_ms=None):
        """Original persistent time floor for the trusted current-config port.

        Uses this SAME CORE-EXEC meta row, never another clock ledger. A
        borrowed Outbox transaction owns its update; a source mutation must
        enter from outside such an execution transaction. Disclosure attempts
        are separately consumed durably before their original Outbox attempt.
        """
        if expiring_scope_at_ms is not None and (type(expiring_scope_at_ms) is not int or expiring_scope_at_ms<1):
            raise ValueError('EXACT_TRUSTED_CONTROL_SCOPE_DEADLINE_REQUIRED')
        observed=self._now()
        if (self.connection.in_transaction and expiring_scope_at_ms is not None
                and observed>=expiring_scope_at_ms):
            # An expired control scope must not lose its time witness to an
            # outer rollback. Abort business writes rather than committing them,
            # then persist ONLY the original meta floor in this owner's own tx.
            # Original Outbox's transaction savepoint rejects any continuation
            # after this abort, including code that catches an authz exception.
            self.connection.rollback()
            with self._transaction():
                # Retain the already authenticated observation even if the
                # clock rolls back during abort. SQL MAX also preserves a
                # higher floor committed before this new transaction began.
                self.connection.execute('UPDATE archive_approval_meta SET last_now_ms=MAX(last_now_ms,?) WHERE version=1',(observed,))
            raise PermissionError('EXPIRED_CONTROL_SCOPE_ABORTED_AMBIENT_EXECUTION_TRANSACTION')
        with (nullcontext() if self.connection.in_transaction else self._transaction()):
            now=self._now()
            self.connection.execute('UPDATE archive_approval_meta SET last_now_ms=? WHERE version=1',(now,))
            return now

    @contextmanager
    def _transaction(self):
        if self.connection.in_transaction:raise ValueError('AMBIENT_TRANSACTION_NOT_SUPPORTED')
        self.connection.execute('BEGIN IMMEDIATE')
        try:
            yield
            self.connection.commit()
        except BaseException:
            self.connection.rollback();raise

    def _row(self, ref):
        cursor=self.connection.execute('SELECT * FROM archive_approvals WHERE approval_ref=?',(ref,))
        row=cursor.fetchone()
        return None if row is None else dict(zip([c[0] for c in cursor.description],row))

    def _event(self, ref, kind, now, **detail):
        self.connection.execute('INSERT INTO archive_approval_events(approval_ref,kind,at_ms,detail_json) VALUES(?,?,?,?)',
            (ref,kind,now,canonical(detail)))
        self.connection.execute('UPDATE archive_approval_meta SET last_now_ms=? WHERE version=1',(now,))

    def _record_expiry(self, row, now):
        # Called under BEGIN IMMEDIATE. A normal denial must COMMIT this
        # observation, so restarting with an earlier wall clock cannot revive it.
        # This protects observed expiry, not unobserved or malicious time changes.
        if (row is not None and row['status'] in ('PENDING','APPROVED')
                and now>=row['expires_at_ms']):
            self._event(row['approval_ref'],'EXPIRED_DENIED',now,
                binding_sha256=row['binding_sha256'],expires_at_ms=row['expires_at_ms'])
            return True
        return False

    @staticmethod
    def _projection(row):
        if row is None or row['approved_at_ms'] is None:return None
        return ArchiveCommitApproval(row['approval_ref'],row['principal_id'],row['binding_sha256'],
            row['approved_at_ms'],row['expires_at_ms'],row['version'],row['status']=='APPROVED')

    def request(self, binding, *, expires_at_ms):
        """Trusted host proposal only. No approval is implied by this request."""
        fields={'operation','principal_id','member_id','request_id','work_id','revision','scope_sha256',
            'purpose','audience_ref','observation_ref','plan_sha256','bundle_ids','approved_root','parent_identity'}
        if (type(binding) is not dict or set(binding) not in (fields,fields|{'target_identity'},fields|{'target_identity','work_files'}) or binding['operation']!='ARCHIVE_COMMIT'
                or not identifier(binding['principal_id']) or binding['member_id']!=binding['principal_id']
                or type(binding['bundle_ids']) is not tuple or not binding['bundle_ids']
                or len(set(binding['bundle_ids']))!=len(binding['bundle_ids'])
                or type(expires_at_ms) is not int):
            raise ValueError('EXACT_ARCHIVE_BINDING_REQUIRED')
        # Legacy metadata requests remain readable; physical COMMIT always
        # recomputes the V2 binding with mandatory target_identity.
        if 'target_identity' in binding:
            target=binding['target_identity']
            if (type(target) is not dict or target.get('state') not in ('MUST_CREATE','EXISTING')
                    or set(target)!=({'state'} if target['state']=='MUST_CREATE' else {'state','device','inode','uid','mode'})):
                raise ValueError('EXACT_ARCHIVE_TARGET_IDENTITY_REQUIRED')
        return self._request_exact(binding, expires_at_ms=expires_at_ms)

    @staticmethod
    def _admitted_bound_operation(binding):
        """Exact families and common identity in this original Owner only.

        Shared by request, historical validation, post-commit capability mint
        and safe consume. This is not a registry or a new authorization owner.
        """
        fields={'schema','operation','principal_id','member_id','request_id','work_id',
                'revision','scope_sha256','purpose','audience_ref','details'}
        if (type(binding) is not dict or set(binding)!=fields
                or any(type(binding.get(k)) is not str for k in ('schema','operation'))
                or (binding.get('schema'),binding.get('operation')) not in {
                    ('ORIGINAL_ARTIFACT_HOST_OPERATION_V1','ARTIFACT_TRANSITION'),
                    ('ORIGINAL_ARTIFACT_HOST_OPERATION_V1','ATTACHMENT_DISCLOSURE'),
                ('ORIGINAL_TASK_HOST_OPERATION_V1','TASK_TRANSITION'),
                ('ORIGINAL_TASK_HOST_OPERATION_V1','TASK_REMINDER'),
                (TASK_BATCH_SCHEMA, TASK_BATCH_OPERATION),
                    ('ORIGINAL_MEETING_HOST_OPERATION_V1','MEETING_CONFIRMATION'),
                    ('ORIGINAL_MEETING_HOST_OPERATION_V1','MEETING_RETRACTION')}
                or not all(identifier(binding[k]) for k in ('principal_id','request_id','work_id','purpose','audience_ref'))
                or binding['member_id']!=binding['principal_id']
                or type(binding['revision']) is not int or binding['revision']<1
                or type(binding['scope_sha256']) is not str or len(binding['scope_sha256'])!=64
                or any(c not in '0123456789abcdef' for c in binding['scope_sha256'])
                or type(binding['details']) is not dict or not binding['details']):
            return False
        try:return len(canonical(binding).encode())<=65536
        except (ValueError,TypeError):return False

    def request_bound_operation(self, binding, *, expires_at_ms):
        """Additional exact artifact operations in this same approval owner/DB.

        A request is PENDING. Authentication of a later explicit approval command
        belongs to the original host, as for archive approvals. No callback or
        model-supplied boolean can create an APPROVED record.
        """
        if (not self._admitted_bound_operation(binding)
                or binding['schema']!='ORIGINAL_ARTIFACT_HOST_OPERATION_V1'
                or type(expires_at_ms) is not int):
            raise ValueError('EXACT_BOUND_ARTIFACT_OPERATION_REQUIRED')
        return self._request_exact(binding, expires_at_ms=expires_at_ms)

    def request_task_operation(self,binding,*,expires_at_ms):
        if (not self._admitted_bound_operation(binding)
                or binding['schema']!='ORIGINAL_TASK_HOST_OPERATION_V1'
                or type(expires_at_ms) is not int):
            raise ValueError('EXACT_BOUND_TASK_OPERATION_REQUIRED')
        if binding['operation']==TASK_BATCH_OPERATION:
            # A batch request must carry the exact manifest/item/anchor shape.
            self._task_batch_details(binding['details'])
        return self._request_exact(binding,expires_at_ms=expires_at_ms)

    def consume_task_operation(self,ref,binding):
        if (not self._admitted_bound_operation(binding)
                or binding['schema']!='ORIGINAL_TASK_HOST_OPERATION_V1'):
            raise PermissionError('EXACT_TASK_OPERATION_REQUIRED')
        if binding['operation']==TASK_BATCH_OPERATION:
            # The generic one-shot path must never consume a whole batch.
            raise PermissionError('USE_CONSUME_TASK_BATCH_ITEM')
        # SAME safe path: post-commit approval cap, same issuer, durable consume.
        return self.consume_bound_operation(ref,binding)

    @staticmethod
    def _task_batch_details(details):
        """Exact batch manifest shape: manifest, item ids/hashes and anchors."""
        if type(details) is not dict or set(details)!=TASK_BATCH_DETAIL_FIELDS:
            raise ValueError('EXACT_TASK_BATCH_DETAILS_REQUIRED')
        batch_id=details['batch_id'];manifest=details['manifest_sha256']
        item_ids=details['item_ids'];item_hash=details['item_sha256']
        anchors=details['source_anchors']
        if (not identifier(batch_id) or type(manifest) is not str or len(manifest)!=64
                or any(c not in '0123456789abcdef' for c in manifest)):
            raise ValueError('EXACT_TASK_BATCH_MANIFEST_REQUIRED')
        if (type(item_ids) is not list or not 1<=len(item_ids)<=32
                or not all(identifier(i) for i in item_ids)
                or len(set(item_ids))!=len(item_ids)):
            raise ValueError('EXACT_TASK_BATCH_ITEM_IDS_REQUIRED')
        if (type(item_hash) is not dict or set(item_hash)!=set(item_ids)
                or any(type(v) is not str or len(v)!=64
                       or any(c not in '0123456789abcdef' for c in v)
                       for v in item_hash.values())):
            raise ValueError('EXACT_TASK_BATCH_ITEM_HASHES_REQUIRED')
        if type(anchors) is not list or not 1<=len(anchors)<=64:
            raise ValueError('EXACT_TASK_BATCH_SOURCE_ANCHORS_REQUIRED')
        for anchor in anchors:
            if (type(anchor) is not dict or set(anchor)!=TASK_BATCH_ANCHOR_FIELDS
                    or not identifier(anchor['source_ref'])
                    or not identifier(anchor['message_ref'])
                    or type(anchor['source_version']) is not int or anchor['source_version']<1
                    or type(anchor['message_revision']) is not int or anchor['message_revision']<1
                    or type(anchor['content_sha256']) is not str
                    or len(anchor['content_sha256'])!=64
                    or any(c not in '0123456789abcdef' for c in anchor['content_sha256'])):
                raise ValueError('EXACT_TASK_BATCH_SOURCE_ANCHORS_REQUIRED')
        return details

    def consume_task_batch_item(self,ref,batch_binding,*,item_id,item_sha256):
        """Consume one named item of one approved batch; durable one-shot.

        The batch approval stays usable for its remaining items inside this
        issuer process, exactly as the original per-operation cap does. The
        consumed item itself can never be replayed: the durable consumption row
        is keyed by (binding_sha256, "TASK_BATCH_ITEM:"+item_id). After a
        restart no cap exists at all, so an unfinished suffix needs a fresh
        explicit confirmation.
        """
        if (not self._admitted_bound_operation(batch_binding)
                or batch_binding['schema']!=TASK_BATCH_SCHEMA
                or batch_binding['operation']!=TASK_BATCH_OPERATION):
            raise PermissionError('EXACT_TASK_BATCH_OPERATION_REQUIRED')
        details=self._task_batch_details(batch_binding['details'])
        if (not identifier(item_id) or item_id not in details['item_ids']
                or type(item_sha256) is not str
                or item_sha256!=details['item_sha256'][item_id]):
            raise PermissionError('EXACT_TASK_BATCH_ITEM_REQUIRED')
        if self._approved_bound_operations.get(ref)!=(canonical(batch_binding),self):
            # Only this issuer's authenticated approve minted the batch cap.
            return None
        bundle_id=TASK_BATCH_ITEM_BUNDLE_PREFIX+item_id
        with self._transaction():
            now=self._now();row=self._row(ref)
            if row is not None and now>=row['expires_at_ms']:
                self._expired_bound_operations.add(ref)
            if self._record_expiry(row,now):return None
            if not self.valid_bound_operation(ref,batch_binding):return None
            try:
                self.connection.execute('INSERT INTO archive_approval_consumptions VALUES(?,?,?,?)',
                    (digest(batch_binding),bundle_id,ref,now))
            except sqlite3.IntegrityError:
                # This exact item was already consumed for this manifest.
                return None
            self._event(ref,'CONSUMED',now,binding_sha256=digest(batch_binding),
                bundle_id=bundle_id,item_id=item_id,item_sha256=item_sha256,
                external_outcome='NOT_ATTESTED')
            expires_at_ms=row['expires_at_ms']
        token=object()
        self._task_item_grants[token]=(ref,canonical(batch_binding),item_id,item_sha256,self)
        return TaskItemGrant(token=token,approval_ref=ref,
            batch_binding_sha256=digest(batch_binding),item_id=item_id,item_sha256=item_sha256,
            scope_sha256=batch_binding['scope_sha256'],purpose=batch_binding['purpose'],
            work_id=batch_binding['work_id'],work_revision=batch_binding['revision'],
            expires_at_ms=expires_at_ms,issuer=self)

    def valid_task_item_grant(self,token,ref,batch_binding,*,item_id,item_sha256)->bool:
        """Current validity of one item grant; never grants a new capability."""
        if self._task_item_grants.get(token)!=(ref,canonical(batch_binding),item_id,item_sha256,self):
            return False
        try:
            details=self._task_batch_details(batch_binding['details'])
        except ValueError:
            return False
        if (item_id not in details['item_ids']
                or details['item_sha256'][item_id]!=item_sha256):
            return False
        return self.valid_bound_operation(ref,batch_binding)

    def request_meeting_operation(self,binding,*,expires_at_ms):
        if (not self._admitted_bound_operation(binding)
                or binding['schema']!='ORIGINAL_MEETING_HOST_OPERATION_V1'
                or type(expires_at_ms) is not int):
            raise ValueError('EXACT_BOUND_MEETING_OPERATION_REQUIRED')
        return self._request_exact(binding,expires_at_ms=expires_at_ms)

    def consume_meeting_operation(self,ref,binding):
        if (not self._admitted_bound_operation(binding)
                or binding['schema']!='ORIGINAL_MEETING_HOST_OPERATION_V1'):
            raise PermissionError('EXACT_MEETING_OPERATION_REQUIRED')
        return self.consume_bound_operation(ref,binding)

    def _request_exact(self, binding, *, expires_at_ms):
        raw=canonical(binding);binding_hash=digest(binding)
        with self._transaction():
            now=self._now()
            existing=self.connection.execute('SELECT approval_ref FROM archive_approvals WHERE binding_sha256=?',(binding_hash,)).fetchone()
            if existing:
                row=self._row(existing[0])
                if row['binding_json']!=raw:raise ValueError('ARCHIVE_APPROVAL_BINDING_COLLISION')
                self._record_expiry(row,now)
            if now<expires_at_ms<=now+300_000:
                if existing:return row['approval_ref']
                ref='archive-approval-'+uuid.uuid4().hex
                self.connection.execute('INSERT INTO archive_approvals VALUES(?,?,?,?,?,?,?,1,NULL,NULL,NULL)',
                    (ref,binding_hash,raw,binding['principal_id'],now,expires_at_ms,'PENDING'))
                self._event(ref,'REQUESTED',now,binding_sha256=binding_hash)
                return ref
        # Commit any matching record's expiry observation before the TTL error.
        raise ValueError('BOUNDED_ARCHIVE_APPROVAL_EXPIRY_REQUIRED')

    def valid_bound_operation(self, ref, binding):
        """Read current original approval; standalone expiry checks commit.

        Source CAS and original Outbox fencing own mutation/effect replay. This
        check grants no new operation. In a borrowed CORE-EXEC transaction its
        expiry observation follows that original transaction. External attempts
        additionally require consume_bound_operation's durable one-shot grant.
        """
        if ref in self._expired_bound_operations:return False
        with (nullcontext() if self.connection.in_transaction else self._transaction()):
            now=self._now();row=self._row(ref)
            if row is not None and now>=row['expires_at_ms']:
                # Sticky in this issuer even if the caller rolls back its SQL.
                # After restart, prior bound approvals have no execution cap.
                self._expired_bound_operations.add(ref)
            if self._record_expiry(row,now):return False
            return bool(row is not None and row['status']=='APPROVED'
                and row['approved_at_ms'] is not None
                and row['approved_at_ms']<=now<row['expires_at_ms']
                and row['principal_id']==binding.get('principal_id')
                and row['binding_sha256']==digest(binding)
                and row['binding_json']==canonical(binding)
                and self._admitted_bound_operation(binding))

    def consume_bound_operation(self, ref, binding):
        """One local attempt capability, consumed durably before any effect.

        No automatic renewal after error/crash. This avoids resurrecting a
        disclosure attempt after an outer Outbox transaction rolled back its
        denial/clock observation. Original delivery state still stays Outbox's.
        """
        if not self._admitted_bound_operation(binding):
            raise PermissionError('EXACT_BOUND_ARTIFACT_OPERATION_REQUIRED')
        operation=binding['operation']
        if operation==TASK_BATCH_OPERATION:
            # A batch approval is consumed per item, never as one whole.
            raise PermissionError('USE_CONSUME_TASK_BATCH_ITEM')
        # An APPROVED row is historical metadata, not a restartable execution
        # capability. Only this owner's successful authenticated-host approve
        # minted the process-local approval capability. Never reissue it from a
        # boolean validation, rehydrated row or rolled-back expiry observation.
        if self._approved_bound_operations.get(ref)!=(canonical(binding),self):return None
        with self._transaction():
            now=self._now();row=self._row(ref)
            if row is not None and now>=row['expires_at_ms']:
                self._expired_bound_operations.add(ref)
            if self._record_expiry(row,now):return None
            if not self.valid_bound_operation(ref,binding):return None
            consumption={
                'ARTIFACT_TRANSITION':'CONTROLLED_ARTIFACT_TRANSITION_ATTEMPT',
                'ATTACHMENT_DISCLOSURE':'CONTROLLED_DISCLOSURE_ATTEMPT',
                'TASK_TRANSITION':'CONTROLLED_TASK_TRANSITION_ATTEMPT',
                'TASK_REMINDER':'CONTROLLED_TASK_REMINDER_ATTEMPT',
                'MEETING_CONFIRMATION':'CONTROLLED_MEETING_CONFIRMATION_ATTEMPT',
                'MEETING_RETRACTION':'CONTROLLED_MEETING_RETRACTION_ATTEMPT'}[operation]
            try:
                self.connection.execute('INSERT INTO archive_approval_consumptions VALUES(?,?,?,?)',
                    (digest(binding),consumption,ref,now))
            except sqlite3.IntegrityError:return None
            self._event(ref,'CONSUMED',now,binding_sha256=digest(binding),
                bundle_id=consumption,external_outcome='NOT_ATTESTED')
        self._approved_bound_operations.pop(ref,None)
        token=object();self._bound_operation_grants[token]=(ref,canonical(binding),self)
        return token

    def valid_bound_grant(self,token,ref,binding):
        if self._bound_operation_grants.get(token)!=(ref,canonical(binding),self):return False
        return self.valid_bound_operation(ref,binding)

    def approve(self, ref, *, binding, approver_id, evidence):
        """Host-only: evidence must already be authenticated by ArchiveApprovalHost."""
        projection=None
        with self._transaction():
            now=self._now();row=self._row(ref)
            if not self._record_expiry(row,now):
                if (row is None or row['status']!='PENDING' or not row['requested_at_ms']<=now<row['expires_at_ms']
                        or row['principal_id']!=approver_id or row['binding_sha256']!=digest(binding)
                        or row['binding_json']!=canonical(binding)
                        or type(evidence) is not dict or not identifier(evidence.get('event_id'))):
                    raise PermissionError('CURRENT_EXPLICIT_ARCHIVE_APPROVAL_REQUIRED')
                self.connection.execute("UPDATE archive_approvals SET status='APPROVED',approved_at_ms=?,approval_event_id=?,approval_evidence_json=? WHERE approval_ref=?",
                    (now,evidence['event_id'],canonical(evidence),ref))
                self._event(ref,'APPROVED',now,approver_id=approver_id,evidence=evidence)
                projection=self._projection(self._row(ref))
        if projection is not None:
            if self._admitted_bound_operation(binding):
                self._approved_bound_operations[ref]=(canonical(binding),self)
            return projection
        # Raising inside the transaction would discard the expiry observation.
        raise PermissionError('CURRENT_EXPLICIT_ARCHIVE_APPROVAL_REQUIRED')

    def revoke(self, ref, *, approver_id, evidence):
        with self._transaction():
            now=self._now();row=self._row(ref)
            if (row is None or row['principal_id']!=approver_id or row['status']=='REVOKED'
                    or type(evidence) is not dict or not identifier(evidence.get('event_id'))):
                raise PermissionError('EXPLICIT_ARCHIVE_REVOCATION_REQUIRED')
            # Never remove consumption facts or recycle the approval reference.
            self.connection.execute("UPDATE archive_approvals SET status='REVOKED',version=version+1 WHERE approval_ref=?",(ref,))
            self._event(ref,'REVOKED',now,approver_id=approver_id,evidence=evidence)

    def inspect(self, ref):
        row=self._row(ref)
        if row is None:return None
        return dict(row,consumptions=[dict(bundle_id=b,consumed_at_ms=t) for b,t in
            self.connection.execute('SELECT bundle_id,consumed_at_ms FROM archive_approval_consumptions WHERE approval_ref=? ORDER BY bundle_id',(ref,))])

    def lookup(self, ref):
        with self._transaction():
            now=self._now();row=self._row(ref)
            if self._record_expiry(row,now):return None
            return self._projection(row)

    def consume(self, ref, binding_sha256, bundle_id):
        with self._transaction():
            now=self._now();row=self._row(ref)
            if self._record_expiry(row,now):return None
            if (row is None or row['status']!='APPROVED' or not row['approved_at_ms']<=now<row['expires_at_ms']
                    or row['binding_sha256']!=binding_sha256
                    or bundle_id not in json.loads(row['binding_json'])['bundle_ids']):return None
            try:
                self.connection.execute('INSERT INTO archive_approval_consumptions VALUES(?,?,?,?)',
                    (binding_sha256,bundle_id,ref,now))
            except sqlite3.IntegrityError:return None
            self._event(ref,'CONSUMED',now,binding_sha256=binding_sha256,bundle_id=bundle_id,
                archive_outcome='NOT_ATTESTED_RECONCILE_ORIGINAL_JOURNAL_NO_RETRY')
            return self._projection(row)
