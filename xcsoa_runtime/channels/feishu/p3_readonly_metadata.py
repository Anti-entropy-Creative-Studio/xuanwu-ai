"""Bounded immutable metadata snapshots; never a current P4 authorization grant.

No ordinary production SQLite connection, whole-database copy, message/body
query, checkpoint or SHM/WAL restoration. Nonempty or changing WAL is HOLD.
Before/after file metadata is a cooperative-writer stability observation, not a
filesystem snapshot primitive or a lock against a malicious/privileged writer.
"""
from dataclasses import dataclass
import os
from pathlib import Path
import sqlite3
import stat

ALLOWED_COLUMNS = {
    'organization_chat_bindings': ('binding_id','chat_id','chat_type','scope_type','scope_id',
                                  'status','created_at_unix','ended_at_unix'),
    'studio_departments': ('department_id','name','status'),
}


@dataclass(frozen=True)
class MetadataSnapshot:
    status: str
    reason: str
    rows: dict | None = None
    family_before: dict | None = None
    family_after: dict | None = None
    complete_within_row_bound: bool = False
    evidence: str = 'STATIC_IMMUTABLE_METADATA_SNAPSHOT_NOT_CURRENT_GRANT'
    sqlite_mode: str = 'mode=ro&immutable=1'
    current_authorization: str = 'ORIGINAL_P4_EXECUTION_RECHECK_REQUIRED'


class MetadataHold(ValueError):
    pass


def _safe_path(path):
    p = Path(path)
    if not p.is_absolute() or '..' in p.parts:
        raise MetadataHold('ABSOLUTE_NONTRAVERSING_PATH_REQUIRED')
    for part in [*reversed(p.parents),p]:
        try:
            value = part.lstat()
        except FileNotFoundError:
            raise MetadataHold('METADATA_SOURCE_UNAVAILABLE') from None
        if stat.S_ISLNK(value.st_mode):
            raise MetadataHold('SYMLINK_SOURCE_REJECTED')
    if not stat.S_ISREG(p.lstat().st_mode):
        raise MetadataHold('REGULAR_DATABASE_REQUIRED')
    return p


def _fingerprint(path):
    try:
        s = path.lstat()
    except FileNotFoundError:
        return {'exists':False}
    if stat.S_ISLNK(s.st_mode) or not stat.S_ISREG(s.st_mode):
        raise MetadataHold('UNSAFE_DATABASE_FAMILY')
    return dict(exists=True,device=s.st_dev,inode=s.st_ino,size=s.st_size,
                mtime_ns=s.st_mtime_ns,ctime_ns=s.st_ctime_ns,mode=stat.S_IMODE(s.st_mode))


def _family(path):
    return {name:_fingerprint(Path(str(path)+suffix))
            for name,suffix in [('db',''),('wal','-wal'),('shm','-shm')]}


def _empty_wal(family):
    wal = family['wal']
    return not wal['exists'] or wal['size']==0


def _read_rows(path,tables,max_rows):
    # immutable forbids SQLite lock/sidecar maintenance. This is deliberately not
    # the mode=ro-only connection which changed SHM metadata in the P2 incident.
    db = sqlite3.connect(path.as_uri()+'?mode=ro&immutable=1',uri=True,timeout=0,
                         isolation_level=None)
    try:
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA temp_store=MEMORY')
        db.execute('PRAGMA trusted_schema=OFF')
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH,65536)
        def authorize(action,arg1,arg2,_database,_trigger):
            if action==sqlite3.SQLITE_SELECT:
                return sqlite3.SQLITE_OK
            if action==sqlite3.SQLITE_READ:
                if arg1=='sqlite_master' and arg2 in ('type','name'):
                    return sqlite3.SQLITE_OK
                if arg1 in tables and arg2 in ALLOWED_COLUMNS[arg1]:
                    return sqlite3.SQLITE_OK
            return sqlite3.SQLITE_DENY
        db.set_authorizer(authorize)
        result = {}
        for table in tables:
            # Reject a substituted view before it can follow a body-table edge.
            kind = db.execute('SELECT type FROM sqlite_master WHERE name=?',(table,)).fetchone()
            if kind != ('table',):
                raise MetadataHold('AUTHORIZED_METADATA_TABLE_UNAVAILABLE')
            columns = ALLOWED_COLUMNS[table]
            query = 'SELECT '+','.join('"'+name+'"' for name in columns)+' FROM "'+table+'" LIMIT ?'
            values = db.execute(query,(max_rows+1,)).fetchall()
            if len(values)>max_rows:
                raise MetadataHold('METADATA_ROW_BOUND_EXCEEDED')
            result[table] = [dict(zip(columns,row)) for row in values]
        return result
    finally:
        db.close()


def read_metadata_snapshot(path,*,tables=tuple(ALLOWED_COLUMNS),max_rows=128):
    """Only the fixed Owner-approved binding/department metadata columns.

    Stability is checked twice before opening and once after close. Instability
    discards all rows. Even SNAPSHOT_ONLY cannot authorize live ingress or send.
    """
    before = after = None
    try:
        if (type(tables) is not tuple or not tables or len(set(tables))!=len(tables)
                or any(type(t) is not str or t not in ALLOWED_COLUMNS for t in tables)
                or type(max_rows) is not int or not 1<=max_rows<=128):
            raise MetadataHold('AUTHORIZED_METADATA_QUERY_REQUIRED')
        p = _safe_path(path)
        before = _family(p)
        if not _empty_wal(before):
            raise MetadataHold('WAL_NONEMPTY_SNAPSHOT_UNSAFE')
        after = _family(p)
        if before!=after or not _empty_wal(after):
            raise MetadataHold('DATABASE_FAMILY_UNSTABLE')
        rows = _read_rows(p,tables,max_rows)
        after = _family(p)
        if before!=after or not _empty_wal(after):
            raise MetadataHold('DATABASE_FAMILY_UNSTABLE')
        return MetadataSnapshot('SNAPSHOT_ONLY','FIXED_METADATA_COLUMNS_STABLE',rows,before,after,True)
    except MetadataHold as exc:
        return MetadataSnapshot('HOLD',str(exc),family_before=before,family_after=after)
    except Exception:
        return MetadataSnapshot('HOLD','METADATA_READ_UNAVAILABLE',family_before=before,family_after=after)


def read_app_metadata(path):
    """Select BOT_NAME/app id and credential presence/ref only; no config dump."""
    try:
        p = _safe_path(path)
        before = _fingerprint(p)
        selected = {}
        seen = set()
        secret_present = False
        with p.open(encoding='utf-8') as f:
            for line in f:
                if len(line)>16384:
                    raise MetadataHold('CONFIG_LINE_BOUND_EXCEEDED')
                line = line.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                key,value = line.split('=',1)
                key = key.strip()
                if key not in ('BOT_NAME','LARK_APP_ID','LARK_APP_SECRET'):
                    continue
                if key in seen:
                    raise MetadataHold('CONFIG_SELECTED_KEY_DUPLICATE')
                seen.add(key)
                if key=='LARK_APP_SECRET':
                    secret_present = bool(value.strip().strip('\"\''))
                else:
                    selected[key] = value.strip().strip('\"\'')
        if before!=_fingerprint(p):
            raise MetadataHold('CONFIG_SOURCE_UNSTABLE')
        return dict(status='METADATA_ONLY',app_name=selected.get('BOT_NAME'),app_id=selected.get('LARK_APP_ID'),
            credential_present=secret_present,credential_ref=str(p)+'#LARK_APP_SECRET',
            permission='NOT_A_CURRENT_GRANT')
    except MetadataHold as exc:
        return dict(status='HOLD',reason=str(exc))
    except Exception:
        return dict(status='HOLD',reason='CONFIG_METADATA_UNAVAILABLE')
