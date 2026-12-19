"""Optional artifact-version tables in the existing ChatShardStore source DB.

All connections/transactions belong to the supplied original shard owner.
No Registry class, new DB, file truth, permission store or automatic migration.
"""
from contextlib import contextmanager
import hashlib
import json
import re

from xcsoa_runtime.auth import identifier
from xcsoa_runtime.workspace.storage import canonical
from xcsoa_runtime.workspace.storage import digest

SCHEMA = (
    'CREATE TABLE IF NOT EXISTS artifact_schema_state(version INTEGER PRIMARY KEY CHECK(version=1))',
    'INSERT OR IGNORE INTO artifact_schema_state VALUES(1)',
    '''CREATE TABLE IF NOT EXISTS artifact_versions(
      artifact_id TEXT NOT NULL, version INTEGER NOT NULL CHECK(version>0),
      raw BLOB NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL CHECK(size>0),
      state TEXT NOT NULL CHECK(state IN ('DRAFT','CONFIRMED','CURRENT','SUPERSEDED','ARCHIVED')),
      revision INTEGER NOT NULL CHECK(revision>0), binding_json TEXT NOT NULL, rights_json TEXT NOT NULL,
      approval_ref TEXT, confirmation_ref TEXT, PRIMARY KEY(artifact_id,version))''',
    "CREATE UNIQUE INDEX IF NOT EXISTS artifact_one_current ON artifact_versions(artifact_id) WHERE state='CURRENT'",
    '''CREATE TABLE IF NOT EXISTS artifact_lifecycle_events(
      artifact_id TEXT NOT NULL, version INTEGER NOT NULL, revision INTEGER NOT NULL,
      from_state TEXT, to_state TEXT NOT NULL, operation_json TEXT NOT NULL,
      operation_sha256 TEXT NOT NULL, PRIMARY KEY(artifact_id,version,revision))''',
    '''CREATE TRIGGER IF NOT EXISTS artifact_payload_immutable BEFORE UPDATE OF
      artifact_id,version,raw,sha256,size,binding_json ON artifact_versions
      BEGIN SELECT RAISE(ABORT,'ARTIFACT_PAYLOAD_IMMUTABLE'); END''',
    '''CREATE TRIGGER IF NOT EXISTS artifact_version_no_delete BEFORE DELETE ON artifact_versions
      BEGIN SELECT RAISE(ABORT,'ARTIFACT_HISTORY_IMMUTABLE'); END''',
    '''CREATE TRIGGER IF NOT EXISTS artifact_event_no_update BEFORE UPDATE ON artifact_lifecycle_events
      BEGIN SELECT RAISE(ABORT,'ARTIFACT_HISTORY_IMMUTABLE'); END''',
    '''CREATE TRIGGER IF NOT EXISTS artifact_event_no_delete BEFORE DELETE ON artifact_lifecycle_events
      BEGIN SELECT RAISE(ABORT,'ARTIFACT_HISTORY_IMMUTABLE'); END''',
)


class ArtifactCASConflict(ValueError):
    pass


class ArtifactMutationUnknown(RuntimeError):
    """The same source DB must be inspected before retrying an uncertain commit."""


def _guard(guard, ctx, binding, phase, operation=None):
    if not callable(guard) or guard(ctx, binding, phase, operation) is not True:
        raise PermissionError('ORIGINAL_ARTIFACT_POLICY_REQUIRED')


def _require_schema(db):
    names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {'artifact_versions','artifact_lifecycle_events','artifact_schema_state'} <= names:
        raise ValueError('ARTIFACT_SCHEMA_NOT_INITIALIZED')
    if db.execute('SELECT version FROM artifact_schema_state').fetchall()!=[(1,)]:
        raise ValueError('ARTIFACT_SCHEMA_VERSION_UNSUPPORTED')
    expected={'artifact_id','version','raw','sha256','size','state','revision','binding_json',
              'rights_json','approval_ref','confirmation_ref'}
    if {r[1] for r in db.execute('PRAGMA table_info(artifact_versions)')}!=expected:
        raise ValueError('ARTIFACT_SCHEMA_MIGRATION_REQUIRED')


@contextmanager
def _transaction(store, ctx, source_ref, guard, binding, phase, operation, *, approve=None):
    _guard(guard, ctx, binding, phase, operation)
    with store._connection(ctx, source_ref, write=True) as (db, _):
        db.execute('BEGIN IMMEDIATE')
        attempted = False
        try:
            yield db
            store._fault('artifact_before_commit')
            _guard(guard, ctx, binding, phase, operation)
            if approve is not None and approve(ctx, json.loads(canonical(operation))) is not True:
                raise PermissionError('EXACT_HOST_CONFIRMATION_REQUIRED')
            attempted = True
            db.commit()
            store._fault('artifact_after_commit')
        except BaseException as exc:
            if db.in_transaction:db.rollback()
            if attempted and isinstance(exc, Exception):
                raise ArtifactMutationUnknown('ARTIFACT_COMMIT_UNKNOWN_INSPECT_SAME_SOURCE_DB_NO_RETRY') from exc
            raise


def initialize(store, ctx, source_ref, *, guard):
    with _transaction(store, ctx, source_ref, guard, None, 'INITIALIZE', {'source_ref':source_ref}) as db:
        for statement in SCHEMA:db.execute(statement)
        _require_schema(db)
    return dict(status='ARTIFACT_TABLES_INITIALIZED', source_ref=source_ref,
                owner='EXISTING_CHAT_SHARD_STORE', new_database=False)


def _row(row, *, include_bytes=False):
    if row is None:return None
    aid, version, raw, sha, size, state, revision, binding_json, rights_json, approval, confirmation = row
    if include_bytes and (type(raw) is not bytes or len(raw) != size or hashlib.sha256(raw).hexdigest() != sha):
        raise ValueError('SOURCE_ARTIFACT_BYTES_CHANGED')
    binding = json.loads(binding_json)
    if canonical(binding) != binding_json:raise ValueError('SOURCE_ARTIFACT_BINDING_CHANGED')
    rights=json.loads(rights_json)
    if canonical(rights)!=rights_json:raise ValueError('SOURCE_ARTIFACT_RIGHTS_CHANGED')
    result = dict(binding, **rights, artifact_id=aid, version=version, sha256=sha, size=size,
                  state=state, revision=revision, approval_ref=approval, confirmation_ref=confirmation)
    if include_bytes:result['raw']=raw
    return result


def _select(db, artifact_id, version=None, *, current=False, include_bytes=False):
    # Specific-object authorization precedes loading protected byte payloads.
    payload='raw' if include_bytes else 'NULL'
    query = 'SELECT artifact_id,version,'+payload+',sha256,size,state,revision,binding_json,rights_json,approval_ref,confirmation_ref FROM artifact_versions WHERE artifact_id=?'
    params = [artifact_id]
    if version is not None:query += ' AND version=?';params.append(version)
    if current:query += " AND state='CURRENT'"
    return tuple(_row(row, include_bytes=include_bytes) for row in db.execute(query, params))


def create_draft(store, ctx, source_ref, *, artifact_id, version, raw, binding,
                 expected_latest_version, guard, max_bytes):
    if (not identifier(artifact_id) or type(version) is not int or version < 1
            or type(raw) is not bytes or not raw or type(max_bytes) is not int or max_bytes < 1
            or len(raw) > max_bytes or type(binding) is not dict
            or expected_latest_version is not None and
               (type(expected_latest_version) is not int or expected_latest_version < 1)):
        raise ValueError('EXACT_ARTIFACT_DRAFT_REQUIRED')
    raw_hash = hashlib.sha256(raw).hexdigest()
    operation = dict(artifact_id=artifact_id, version=version, sha256=raw_hash, size=len(raw),
        expected_latest_version=expected_latest_version, binding=binding, to_state='DRAFT')
    with _transaction(store, ctx, source_ref, guard, binding, 'CREATE_DRAFT', operation) as db:
        _require_schema(db)
        latest = db.execute('SELECT MAX(version) FROM artifact_versions WHERE artifact_id=?',(artifact_id,)).fetchone()[0]
        if latest != expected_latest_version or latest is not None and version <= latest:
            raise ArtifactCASConflict('ARTIFACT_VERSION_CAS_CONFLICT')
        rights={k:binding[k] for k in ('access_label','usage_label','license_ref','commercial_eligibility')}
        immutable={k:v for k,v in binding.items() if k not in rights}
        db.execute('INSERT INTO artifact_versions VALUES(?,?,?,?,?,\'DRAFT\',1,?,?,NULL,NULL)',
            (artifact_id,version,raw,raw_hash,len(raw),canonical(immutable),canonical(rights)))
        db.execute('INSERT INTO artifact_lifecycle_events VALUES(?,?,1,NULL,\'DRAFT\',?,?)',
            (artifact_id,version,canonical(operation),digest(operation)))
        result = _select(db,artifact_id,version)[0]
    return result


def read_versions(store, ctx, source_ref, *, artifact_id, version=None, current=False,
                   guard, include_bytes=False, expected_sha256=None):
    if (not identifier(artifact_id) or type(current) is not bool
            or type(include_bytes) is not bool
            or version is not None and (type(version) is not int or version < 1)
            or include_bytes and (version is None or type(expected_sha256) is not str
                or re.fullmatch('[0-9a-f]{64}',expected_sha256) is None)
            or not include_bytes and expected_sha256 is not None):
        raise ValueError('EXACT_ARTIFACT_VERSION_REQUIRED')
    _guard(guard,ctx,None,'LOOKUP',dict(artifact_id=artifact_id,version=version,current=current))
    with store._connection(ctx,source_ref) as (db,_):
        db.execute('BEGIN')
        _require_schema(db)
        rows = _select(db,artifact_id,version,current=current)
        for row in rows:
            metadata = {k:v for k,v in row.items() if k!='raw'}
            _guard(guard,ctx,metadata,'READ')
        if include_bytes:
            if expected_sha256 is not None and (len(rows)!=1 or rows[0]['sha256']!=expected_sha256):
                raise ValueError('EXACT_ARTIFACT_HASH_REQUIRED')
            for row in rows:
                operation={k:row[k] for k in ('artifact_id','version','sha256','size')}
                _guard(guard,ctx,row,'READ_BYTES',operation)
            # The registered read executor's ledger owns the byte window. Admit
            # the exact SQLite BLOB length before fetching the payload.
            from .l1_chat_shards import current_source_read_meter
            meter = current_source_read_meter()
            if meter is not None:
                for row in rows:
                    meter.reserve(row['size'])
            rows=_select(db,artifact_id,version,current=current,include_bytes=True)
        store._fault('artifact_read')
        for row in rows:
            metadata={k:v for k,v in row.items() if k!='raw'}
            _guard(guard,ctx,metadata,'READ')
            if include_bytes:
                operation={k:row[k] for k in ('artifact_id','version','sha256','size')}
                _guard(guard,ctx,metadata,'READ_BYTES',operation)
    return rows


def _current_token(db, artifact_id):
    rows = _select(db,artifact_id,current=True)
    if len(rows)>1:raise ArtifactCASConflict('MULTIPLE_CURRENT_ARTIFACTS')
    return None if not rows else {k:rows[0][k] for k in ('version','revision','sha256')}


def transition(store, ctx, source_ref, *, artifact_id, version, expected_revision,
               expected_current, to_state, approval_ref, guard, approve, rights=None):
    if (not identifier(artifact_id) or type(version) is not int or version < 1
            or type(expected_revision) is not int or expected_revision < 1
            or not identifier(approval_ref) or not callable(approve)
            or expected_current is not None and (type(expected_current) is not dict
                or set(expected_current)!={'version','revision','sha256'}
                or any(type(expected_current[k]) is not int or expected_current[k]<1
                       for k in ('version','revision'))
                or type(expected_current['sha256']) is not str
                or re.fullmatch('[0-9a-f]{64}',expected_current['sha256']) is None)):
        raise ValueError('EXACT_HOST_ARTIFACT_TRANSITION_REQUIRED')
    # Re-read the exact original row before asking the host, then verify inside
    # the source owner's IMMEDIATE transaction. No default confirmation grant.
    selected = read_versions(store,ctx,source_ref,artifact_id=artifact_id,version=version,guard=guard)
    if len(selected)!=1:raise ValueError('ARTIFACT_VERSION_UNAVAILABLE')
    binding = selected[0]
    operation = dict(artifact_id=artifact_id,version=version,sha256=binding['sha256'],
        scope_sha256=binding['scope_sha256'],purpose=binding['purpose'],audience_ref=binding['audience_ref'],
        expected_revision=expected_revision,expected_current=expected_current,
        from_state=binding['state'],to_state=to_state,approval_ref=approval_ref,
        binding_sha256=digest({k:v for k,v in binding.items() if k not in ('state','revision','approval_ref')}))
    operation['rights']=rights
    if approve(ctx,json.loads(canonical(operation))) is not True:
        raise PermissionError('EXACT_HOST_CONFIRMATION_REQUIRED')
    edges={'DRAFT':{'CONFIRMED','ARCHIVED'},'CONFIRMED':{'CURRENT','ARCHIVED'},
           'CURRENT':{'SUPERSEDED','ARCHIVED'},'SUPERSEDED':{'ARCHIVED'},'ARCHIVED':set()}
    superseded=[]
    def joint_guard(context,record,phase,op):
        _guard(guard,context,record,phase,op)
        for old in superseded:_guard(guard,context,old,'SUPERSEDED',op)
        return True
    with _transaction(store,ctx,source_ref,joint_guard,binding,to_state,operation,approve=approve) as db:
        actual = _select(db,artifact_id,version)
        if len(actual)!=1 or actual[0] != binding or binding['revision']!=expected_revision:
            raise ArtifactCASConflict('ARTIFACT_REVISION_CAS_CONFLICT')
        if _current_token(db,artifact_id) != expected_current:
            raise ArtifactCASConflict('ARTIFACT_CURRENT_CAS_CONFLICT')
        if to_state not in edges[binding['state']]:
            raise ValueError('ARTIFACT_TRANSITION_INVALID')
        if rights is not None:
            if to_state!='CONFIRMED' or type(rights) is not dict or set(rights)!={
                    'access_label','usage_label','license_ref','commercial_eligibility'}:
                raise ValueError('RIGHTS_CHANGE_REQUIRES_EXACT_CONFIRMATION')
            binding=dict(binding,**rights)
        if to_state in ('CONFIRMED','CURRENT') and (binding['usage_label']!='SANCTIONED_RETRIEVAL'
                or binding['access_label']=='UNKNOWN' or binding['license_ref']=='UNKNOWN'):
            raise PermissionError('ARTIFACT_RIGHTS_NOT_CONFIRMED')
        if to_state=='CURRENT' and expected_current is not None:
            if expected_current['version']>=version:
                raise ArtifactCASConflict('ARTIFACT_CURRENT_VERSION_ROLLBACK_REJECTED')
            prior = _select(db,artifact_id,expected_current['version'])[0]
            _guard(guard,ctx,prior,'SUPERSEDED',operation)
            superseded.append(prior)
            db.execute("UPDATE artifact_versions SET state='SUPERSEDED',revision=revision+1 WHERE artifact_id=? AND version=?",
                       (artifact_id,prior['version']))
            oldop=dict(operation,automatic_supersession=True,target_version=prior['version'])
            db.execute("INSERT INTO artifact_lifecycle_events VALUES(?,?,?,'CURRENT','SUPERSEDED',?,?)",
                (artifact_id,prior['version'],prior['revision']+1,canonical(oldop),digest(oldop)))
        right_values={k:binding[k] for k in ('access_label','usage_label','license_ref','commercial_eligibility')}
        db.execute("UPDATE artifact_versions SET state=?,revision=revision+1,approval_ref=?,rights_json=?,confirmation_ref=CASE WHEN ?='CONFIRMED' THEN ? ELSE confirmation_ref END WHERE artifact_id=? AND version=?",
                   (to_state,approval_ref,canonical(right_values),to_state,approval_ref,artifact_id,version))
        db.execute('INSERT INTO artifact_lifecycle_events VALUES(?,?,?,?,?,?,?)',
            (artifact_id,version,expected_revision+1,binding['state'],to_state,canonical(operation),digest(operation)))
        result=_select(db,artifact_id,version)[0]
    return result
