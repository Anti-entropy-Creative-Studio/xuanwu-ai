"""Three physical SQLite *projections*, explicitly named isolated M1 candidate.

Journal is the only event append Owner. These consumers do not invoke external
Owners/actions. Transactions and offsets are per database, never globally atomic.
"""
from collections import deque
import errno
import json
import re
import os
import sqlite3
import stat
from contextlib import closing, ExitStack
from itertools import zip_longest
from pathlib import Path
from types import MappingProxyType
from .storage import (canonical, digest, reads_trace_v2, require_readers,
                      row_trace_schema, UnsupportedSchema, JournalHeldError, INGRESS_SCHEMA)
from . import work_trace
from xcsoa_runtime.auth import ArchiveReadDenied
from .work_trace import TRACE_SCHEMA, fold_work, aggregate

WORK_LABEL = "R3_CURRENT_WORKSPACE"
WORK_DIRECTORY = "WorkRecords"


def _work_directory(studio, layout=None):
    from .data_layout import workspace_path
    path = workspace_path(studio, layout)
    if path.resolve() != path or not path.is_dir() or path.stat().st_mode & 0o077:
        raise ValueError("R3_CURRENT_WORKSPACE_CUSTODY_REQUIRED")
    return path


def current_work_directory(workspace, *, root=None):
    root = workspace/WORK_DIRECTORY if root is None else Path(root)
    if (root.resolve() != root or not root.is_dir() or root.stat().st_uid != os.getuid()
            or root.stat().st_mode & 0o077):
        raise ValueError("REGISTERED_WORK_RECORDS_ROOT_REQUIRED")
    bases = ("work_gaps.sqlite", "work_records.sqlite", "work_relations.sqlite")
    required = [root/name for name in (*bases, "CANDIDATE_MANIFEST.json")]
    journal = root/"journal"
    if not journal.is_dir() or journal.is_symlink() or any(not p.is_file() or p.is_symlink() for p in required):
        raise ValueError("REGISTERED_WORK_STREAM_REQUIRED")
    # SQLite may legitimately leave recovery sidecars and the output store. Check only consumed names.
    used = (root/(name+suffix) for name in (*bases, "output.sqlite") for suffix in ("", "-journal", "-wal", "-shm"))
    if any(p.is_symlink() for p in used):
        raise PermissionError("WORK_RECORDS_LINK_SUBSTITUTION")
    return root


SCHEMA = 'work-storage.candidate.v1'
DATABASES = ('records', 'gaps', 'relations')
COMMON = '''
CREATE TABLE IF NOT EXISTS applied_events (
 seq INTEGER PRIMARY KEY, event_id TEXT UNIQUE, event_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS consumer_state (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), offset INTEGER NOT NULL);
INSERT OR IGNORE INTO consumer_state VALUES(1,0);
'''
TABLES = {
    'records': '''
CREATE TABLE IF NOT EXISTS works (
 work_id TEXT PRIMARY KEY, member_id TEXT NOT NULL, message_ref TEXT NOT NULL,
 identity_json TEXT NOT NULL, created_at TEXT NOT NULL, closed_at TEXT,
 state TEXT NOT NULL, outcome TEXT, close_reason_ref TEXT,
 external_unknown_json TEXT NOT NULL, summary_ref TEXT, summary_status TEXT NOT NULL,
 aggregates_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS trace_index (
 event_id TEXT PRIMARY KEY, seq INTEGER UNIQUE NOT NULL, work_id TEXT,
 kind TEXT NOT NULL, utc_at TEXT, event_hash TEXT NOT NULL);
''',
    'gaps': '''
CREATE TABLE IF NOT EXISTS gaps (
 gap_id TEXT PRIMARY KEY, work_id TEXT NOT NULL, reason_ref TEXT NOT NULL,
 source_refs_json TEXT NOT NULL, recorded_event_id TEXT NOT NULL,
 resolution_work_id TEXT, resolution_event_id TEXT);
''',
    'relations': '''
CREATE TABLE IF NOT EXISTS edges (
 edge_id TEXT PRIMARY KEY, work_id TEXT NOT NULL, old_work_id TEXT NOT NULL,
 gap_id TEXT NOT NULL, relation TEXT NOT NULL, event_id TEXT UNIQUE NOT NULL,
 authority_check_ref TEXT NOT NULL);
'''
}


class ProjectionHeldError(ValueError): pass


class ProjectionPending(ProjectionHeldError):
    def __init__(self, reason, seq=None):
        super().__init__('PROJECTION_PENDING:'+reason)
        self.seq = seq


class CandidateWorkRecords:
    """Opt-in fixture store. No default Data path and no production entry point.

    Readers MUST call replay after any interruption. read_work() additionally
    refuses inconsistent offsets or any new unapplied Journal event. A real
    integration still needs its original authority callback and consumer driver.
    """
    def __init__(self, root, journal, *, candidate_label):
        if type(candidate_label) is not str or not candidate_label.strip():
            raise ValueError('NAMED_ISOLATED_CANDIDATE_REQUIRED')
        with journal._mutex:
            rows = journal.rows
            self._require_readable_rows(rows)
            self._open_v1(root, journal, candidate_label, rows)
            journal._work_records = self

    def _open_v1(self, root, journal, candidate_label, rows):
        self.root = Path(root).absolute()
        if self.root.is_symlink(): raise ValueError('SYMLINK_ROOT_REJECTED')
        self.root.mkdir(parents=True, exist_ok=True)
        self.journal = journal
        self.paths = {name:self.root/('work_'+name+'.sqlite') for name in DATABASES}
        self.manifest_path = self.root/'CANDIDATE_MANIFEST.json'
        binding = dict(schema=SCHEMA, candidate_label=candidate_label,
            journal_root=str(journal.root.resolve()),
            journal_anchor=digest(rows[0]) if rows else None,
            databases={k:v.name for k,v in self.paths.items()},
            atomicity='PER_DATABASE_ONLY', event_owner='original Journal')
        if self.manifest_path.exists():
            if json.loads(self.manifest_path.read_text()) != binding:
                raise ProjectionHeldError('CANDIDATE_BINDING_MISMATCH')
        else:
            if any(p.exists() for p in self.paths.values()):
                raise ProjectionHeldError('UNBOUND_DATABASE_HOLD')
            if not rows: raise ValueError('JOURNAL_ANCHOR_REQUIRED')
            with self.manifest_path.open('x') as f: f.write(canonical(binding)+'\n')
        for name, path in self.paths.items():
            if path.is_symlink(): raise ProjectionHeldError('SYMLINK_DATABASE_REJECTED')
            with closing(self._connect(name)) as db:
                version = db.execute('PRAGMA user_version').fetchone()[0]
                if version not in (0, 1): raise ProjectionHeldError('SCHEMA_VERSION_HOLD')
                db.executescript(COMMON + TABLES[name] + '\nPRAGMA user_version=1;')

    @staticmethod
    def _require_readable_rows(rows):
        for row in rows:
            if row_trace_schema(row) == work_trace.V2_SCHEMA or row['kind'] == 'WORK_STORAGE_BOUND':
                raise ProjectionHeldError('SCHEMA_UNSUPPORTED:work-storage.candidate.v1')

    def _connect(self, name):
        db = sqlite3.connect(self.paths[name])
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA synchronous=FULL')
        return db

    def offsets(self):
        result = {}
        for name in DATABASES:
            with closing(self._connect(name)) as db:
                result[name] = db.execute('SELECT offset FROM consumer_state WHERE singleton=1').fetchone()[0]
        return result

    def _verify_prefixes(self, rows):
        self._require_readable_rows(rows)
        self._verify_applied_events(rows)

    def _verify_applied_events(self, rows):
        # Verify every consumer before mutating any: a substituted/truncated
        # Journal cannot silently advance some projections on a different branch.
        hashes = []
        for name in DATABASES:
            with closing(self._connect(name)) as db:
                applied = db.execute('SELECT * FROM applied_events ORDER BY seq').fetchall()
                offset = db.execute('SELECT offset FROM consumer_state WHERE singleton=1').fetchone()[0]
                if offset != len(applied) or offset > len(rows):
                    raise ProjectionHeldError('CONSUMER_OFFSET_OR_JOURNAL_TRUNCATION_HOLD')
                # All three tables attest the same physical bytes. Compute each
                # digest once in this verification pass, then compare each table.
                hashes.extend(digest(rows[index]) for index in range(len(hashes), offset))
                for seq, (saved, row) in enumerate(zip(applied, rows), 1):
                    if (saved['seq'] != seq or row['seq'] != seq or
                            saved['event_id'] != row.get('event_id') or saved['event_hash'] != hashes[seq - 1]):
                        raise ProjectionHeldError('JOURNAL_PREFIX_MISMATCH_HOLD')

    def replay(self, *, failure_hook=None):
        """failure_hook(name, phase, row) is only for isolated crash injection.

        A failed DB transaction rolls back only that consumer; committed siblings
        remain durable. A failure after commit can lose the acknowledgement but
        its saved offset makes the next replay idempotent.
        """
        with self.journal._mutex:
            rows = self.journal.rows
            self._verify_prefixes(rows)
            # Validate the entire candidate stream before projecting any delta.
            work_ids = {r['work_id'] for r in rows if r.get('trace_schema') == TRACE_SCHEMA}
            for wid in work_ids: fold_work(rows, wid)
            for i, row in enumerate(rows):
                if row.get('seq') != i+1: raise ProjectionHeldError('JOURNAL_SEQUENCE_HOLD')
                for name in DATABASES:
                    with closing(self._connect(name)) as db:
                        offset = db.execute('SELECT offset FROM consumer_state WHERE singleton=1').fetchone()[0]
                        if row['seq'] <= offset: continue
                        if row['seq'] != offset+1: raise ProjectionHeldError('CONSUMER_SEQUENCE_HOLD')
                        with db:
                            if failure_hook: failure_hook(name, 'before_apply', row)
                            self._apply(db, name, row, rows[:i+1])
                            db.execute('INSERT INTO applied_events VALUES(?,?,?)',
                                       (row['seq'], row.get('event_id'), digest(row)))
                            db.execute('UPDATE consumer_state SET offset=? WHERE singleton=1', (row['seq'],))
                            if failure_hook: failure_hook(name, 'before_commit', row)
                        if failure_hook: failure_hook(name, 'after_commit', row)
            return dict(status='CAUGHT_UP', offsets=self.offsets(), event_count=len(rows))

    def _apply(self, db, name, row, prefix):
        if name == 'records':
            db.execute('INSERT INTO trace_index VALUES(?,?,?,?,?,?)',
                (row.get('event_id') or 'legacy-seq-'+str(row['seq']), row['seq'], row.get('work_id'),
                 row['kind'], row.get('utc_at'), digest(row)))
        self._require_readable_rows((row,))
        if row.get('trace_schema') != TRACE_SCHEMA: return
        kind = row['kind']
        if name == 'records':
            state = fold_work(prefix, row['work_id'])
            closed = state['closed_event']
            db.execute('''INSERT INTO works VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(work_id) DO UPDATE SET closed_at=excluded.closed_at,
 state=excluded.state, outcome=excluded.outcome, close_reason_ref=excluded.close_reason_ref,
 external_unknown_json=excluded.external_unknown_json, summary_ref=excluded.summary_ref,
 summary_status=excluded.summary_status, aggregates_json=excluded.aggregates_json''',
                (state['work_id'], state['identity']['member_id'], state['identity']['message_ref'],
                 canonical(state['identity']), state['created_event']['utc_at'],
                 closed['utc_at'] if closed else None, state['state'], state['outcome'],
                 closed['reason_ref'] if closed else None, canonical(state['external_unknown_refs']),
                 state['summary_ref'], state['summary_status'], canonical(aggregate(state))))
        elif name == 'gaps' and kind == 'GAP_RECORDED':
            db.execute('INSERT INTO gaps VALUES(?,?,?,?,?,?,?)', (row['gap_id'], row['work_id'],
                row['reason_ref'], canonical(row['source_refs']), row['event_id'], None, None))
        elif name == 'gaps' and kind == 'LINEAGE_LINKED' and row['relation'] == 'RESOLVES':
            gap = db.execute('SELECT * FROM gaps WHERE gap_id=?', (row['gap_id'],)).fetchone()
            if (gap is None or gap['work_id'] != row['old_work_id'] or
                    gap['resolution_work_id'] is not None):
                raise ProjectionHeldError('GAP_RESOLUTION_CONFLICT')
            db.execute('UPDATE gaps SET resolution_work_id=?,resolution_event_id=? WHERE gap_id=?',
                       (row['work_id'], row['event_id'], row['gap_id']))
        elif name == 'relations' and kind == 'LINEAGE_LINKED':
            db.execute('INSERT INTO edges VALUES(?,?,?,?,?,?,?)', (row['edge_id'], row['work_id'],
                row['old_work_id'], row['gap_id'], row['relation'], row['event_id'], row['authority_check_ref']))

    def read_work(self, work_id, *, authorize):
        # Authorization before any protected projection content is read. This is
        # a callback to the original owner, not a locally duplicated ACL.
        if authorize(work_id) is not True: raise PermissionError('CURRENT_WORK_VISIBILITY_REQUIRED')
        with self.journal._mutex:
            rows = self.journal.rows
            self._verify_prefixes(rows)
            if any(v != len(rows) for v in self.offsets().values()):
                raise ProjectionHeldError('PARTIAL_PROJECTION_REPLAY_REQUIRED')
            return self._read_authorized_work(work_id, authorize)

    def _read_authorized_work(self, work_id, authorize):
        with closing(self._connect('relations')) as db:
            edges = [dict(r) for r in db.execute('SELECT * FROM edges WHERE work_id=?', (work_id,))]
        if any(authorize(e['old_work_id']) is not True for e in edges):
            raise PermissionError('CURRENT_LINEAGE_VISIBILITY_REQUIRED')
        with closing(self._connect('records')) as db:
            work = db.execute('SELECT * FROM works WHERE work_id=?', (work_id,)).fetchone()
        if work is None: return None
        with closing(self._connect('gaps')) as db:
            gaps = [dict(r) for r in db.execute('SELECT * FROM gaps WHERE work_id=?', (work_id,))]
        if any(g['resolution_work_id'] is not None and authorize(g['resolution_work_id']) is not True for g in gaps):
            raise PermissionError('CURRENT_GAP_RESOLUTION_VISIBILITY_REQUIRED')
        # Repeat immediately before returning; the callback owns freshness.
        if (authorize(work_id) is not True or any(authorize(e['old_work_id']) is not True for e in edges)
                or any(g['resolution_work_id'] is not None and authorize(g['resolution_work_id']) is not True for g in gaps)):
            raise PermissionError('CURRENT_WORK_VISIBILITY_REQUIRED')
        return dict(work=dict(work), gaps=gaps, edges=edges)

# The retained v1 class is the explicit historical migration reader. Active M1
# assembly opts into this version of the same Journal projection Owner.
import bisect
import copy
import hmac
import time
import fcntl
import hashlib
import os
import select
import weakref
import uuid
from .storage import durable_publish, sync_directory
from .work_trace import V2_SCHEMA

V2 = 'work-storage.v2'

# Leave room for transient SQLite and Journal opens even when many Work archives
# are open at once. Deque transfers are atomic and hold no lock across I/O.
_POSITION_WATCH_SLOTS = deque(range(64))
_POSITION_WATCH_PER_STORE = 16  # Includes the kqueue descriptor.


def _position_artifact_identity(info):
    if stat.S_ISDIR(info.st_mode):
        # Publishing a sibling legitimately changes a directory's timestamps.
        return (info.st_dev, info.st_ino, info.st_mode, getattr(info, 'st_birthtime', None))
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
            info.st_mode, info.st_nlink)
V2_TABLES = {
 'records': '''CREATE TABLE works (
 work_id TEXT PRIMARY KEY, member_id TEXT NOT NULL, message_ref TEXT,
 identity_json TEXT NOT NULL, created_at TEXT NOT NULL, closed_at TEXT,
 state TEXT NOT NULL CHECK(state IN ('OPEN','CLOSED')),
 outcome TEXT CHECK(outcome IS NULL OR outcome IN ('COMPLETED','PARTIAL','BLOCKED','UNKNOWN')),
 close_reason_ref TEXT, external_unknown_json TEXT NOT NULL, summary_ref TEXT,
 summary_status TEXT NOT NULL, aggregates_json TEXT NOT NULL,
 work_revision INTEGER NOT NULL CHECK(work_revision>0),
 last_event_seq INTEGER NOT NULL CHECK(last_event_seq>=0),
 accounting_revision INTEGER NOT NULL CHECK(accounting_revision>=0),
 closed_snapshot_json TEXT, latest_reconciliation_json TEXT NOT NULL,
 CHECK((state='OPEN' AND closed_at IS NULL AND outcome IS NULL AND closed_snapshot_json IS NULL)
 OR (state='CLOSED' AND closed_at IS NOT NULL AND outcome IS NOT NULL AND close_reason_ref IS NOT NULL AND closed_snapshot_json IS NOT NULL)));
 CREATE TABLE trace_index(event_id TEXT PRIMARY KEY,seq INTEGER UNIQUE NOT NULL,
 work_id TEXT,kind TEXT NOT NULL,utc_at TEXT,event_hash TEXT NOT NULL);
 CREATE INDEX trace_by_work_seq ON trace_index(work_id,seq);''',
 'gaps': '''CREATE TABLE gaps(gap_id TEXT PRIMARY KEY,work_id TEXT NOT NULL,
 reason_ref TEXT NOT NULL,source_refs_json TEXT NOT NULL,recorded_event_id TEXT NOT NULL,
 resolution_work_id TEXT,resolution_event_id TEXT,
 CHECK((resolution_work_id IS NULL AND resolution_event_id IS NULL)
 OR (resolution_work_id IS NOT NULL AND resolution_event_id IS NOT NULL)));
 CREATE INDEX gaps_by_work ON gaps(work_id);''',
 'relations': '''CREATE TABLE edges(edge_id TEXT PRIMARY KEY,work_id TEXT NOT NULL,
 old_work_id TEXT NOT NULL,gap_id TEXT,relation TEXT NOT NULL CHECK(relation IN ('DERIVED_FROM','REVIEW_OF','RESOLVES')),
 event_id TEXT UNIQUE NOT NULL,authority_check_ref TEXT NOT NULL,source_refs_json TEXT NOT NULL,
 CHECK(work_id<>old_work_id),CHECK(relation<>'RESOLVES' OR gap_id IS NOT NULL));
 CREATE INDEX edges_by_work ON edges(work_id,old_work_id);'''
}
V2_COMMON = '''CREATE TABLE applied_events(seq INTEGER PRIMARY KEY,event_id TEXT NOT NULL UNIQUE,event_hash TEXT NOT NULL);
CREATE TABLE consumer_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),offset INTEGER NOT NULL CHECK(offset>=0));
INSERT INTO consumer_state VALUES(1,0);'''


def _structure(db):
    return digest([tuple(r) for r in db.execute("SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name")])


def _schema_hash(name):
    with closing(sqlite3.connect(':memory:')) as db:
        db.executescript(V2_COMMON+V2_TABLES[name]);return _structure(db)


def require_work_record_readers(owner):
    if isinstance(owner, WorkRecordsV2):
        binding = owner.binding
        if (binding['projection_schema'] != V2 or binding['phase'] != 'READY'
                or binding['schema_versions'] != dict.fromkeys(DATABASES, 2)
                or set(owner.paths) != set(DATABASES)):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:work-storage.v2:records/gaps/relations')
    if owner is WorkRecordsV2:
        # The relocation append runs under the original exclusion lease,
        # before an instance can be bound to the new physical root.
        for name, original in _RELOCATION_READERS:
            method = getattr(owner, name, None)
            implementation = getattr(method, '__func__', method)
            if (implementation is not original or V2_SCHEMA not in getattr(implementation, 'trace_schema_versions', ())
                    or name not in getattr(implementation, 'trace_capabilities', ())):
                raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{V2_SCHEMA}:relocation.{name}')
    else:
        require_readers(V2_SCHEMA, owner, _TRACE_READER_NAMES)
    require_readers(V2_SCHEMA, work_trace, ('fold_work', 'apply_event', 'aggregate'))
    if fold_work is not work_trace.fold_work or aggregate is not work_trace.aggregate:
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:WorkRecords.fold_work')


class _PositionIndex:
    """In-memory index; the owner serializes all mutation and paging calls."""

    def __init__(self):
        self._by_position = {}
        self._published = {}

    def add(self, position, close_seq, work_id):
        """Add a key once; an identical (close_seq, work_id) is a no-op."""
        key = (close_seq, work_id)
        keys = self._published.get(position, ())
        if keys is not self._by_position.get(position, ()):
            raise ProjectionPending('POSITION_INDEX_INCOMPLETE')
        index = bisect.bisect_left(keys, key)
        if index < len(keys) and keys[index] == key:
            return
        keys = keys[:index] + (key,) + keys[index:]
        self._by_position[position] = self._published[position] = keys

    def page(self, position, after, *, limit, scan_limit, byte_limit, deadline_ns,
             evaluate, now_ns, item_byte_bound, additional_positions=(), descriptor_bytes=None):
        # One exact bucket and at most two scoped buckets of unlocated historical metadata.
        positions = (position, *additional_positions)
        buckets = [self._by_position.get(p, ()) for p in positions]
        if any(keys is not self._published.get(p, ()) for p, keys in zip(positions, buckets)):
            raise ProjectionPending('POSITION_INDEX_INCOMPLETE')
        offsets = [0 if after is None else bisect.bisect_right(keys, after) for keys in buckets]
        items, scanned, used, inspected, reason = [], 0, 0, 0, 'exhausted'
        while True:
            heads = [(keys[i], n) for n, (keys, i) in enumerate(zip(buckets, offsets)) if i < len(keys)]
            if not heads:
                break
            key, bucket = min(heads)
            if len(items) >= limit:
                reason = 'limit'
                break
            if scanned >= scan_limit:
                reason = 'scan_limit'
                break
            bound = item_byte_bound(key[1])
            if type(bound) is not int or bound < 0:
                reason = 'invalid_bound'
                break
            read_size = descriptor_bytes(key[1]) if descriptor_bytes else 0
            if bound > byte_limit - used or read_size > byte_limit - inspected:
                reason = 'byte_limit'
                break
            before = now_ns()
            if deadline_ns is not None and before >= deadline_ns:
                reason = 'deadline'
                break
            scanned += 1
            inspected += read_size
            dto = evaluate(key[1])
            size = len(canonical(dto).encode()) if dto is not None else 0
            end = now_ns()
            if end < before or deadline_ns is not None and end >= deadline_ns:
                reason = 'clock_regression' if end < before else 'deadline'
                break
            if size > bound:
                reason = 'bound_exceeded'
                break
            if dto is not None:
                items.append(dto)
            used += size
            after = key
            offsets[bucket] += 1
        return dict(items=items, last_key=after, exhausted=reason == 'exhausted', cost=scanned,
                    item_bytes=used, descriptor_bytes=inspected, stop_reason=reason)


def _memory_name(name):
    return (isinstance(name, str) and 0 < len(name) <= 80 and name.casefold() not in ('map', 'map.md')
            and re.fullmatch(r'[^\W_][\w-]*(?:\.[\w-]+)*', name) is not None)


def valid_memory_reference(ref):
    return (type(ref) is dict and set(ref) == {'work_id', 'name', 'version'}
            and type(ref['work_id']) is str and 0 < len(ref['work_id']) <= 256
            and _memory_name(ref['name']) and type(ref['version']) is int and ref['version'] > 0)


def read_proposal_memory(runtime, ctx, work, memory):
    """Read an exact current MAP and the latest authorized edition of its action parameters."""
    wid = work['id']
    if not valid_memory_reference(memory) or memory['work_id'] != wid or ctx.chat_type != 'p2p':
        raise PermissionError('PRIVATE_PROPOSAL_MEMORY_REQUIRED')
    plan = runtime.controller.current_plan(wid)
    if not plan or plan['proposal']['mode'] != 'MAP' or plan['reference']['work_revision'] != work['revision']:
        raise PermissionError('PROPOSAL_CURRENT_MAP_REQUIRED')
    versions = [row['version'] for row in runtime.work_store.memory_directory(ctx, wid)
                if row['work_id'] == wid and row['name'] == memory['name']]
    if not versions or max(versions) != memory['version']:
        raise PermissionError('PROPOSAL_MEMORY_SUPERSEDED')
    entry = runtime.work_store.read_memory(ctx, wid, memory)
    parameters = json.loads(entry['body'])
    if type(parameters) is not dict:
        raise ValueError('PROPOSAL_PARAMETER_OBJECT_REQUIRED')
    binding = dict(work_id=wid, work_revision=work['revision'], memory=memory,
                   proposal_id=plan['proposal']['proposal_id'], plan_revision=plan['reference']['plan_revision'],
                   parameters_sha256=digest(parameters))
    return parameters, binding, entry['dependencies']


def validate_memory_entries(entries):
    from .controller import ProtocolError
    if type(entries) is not list or not 1 <= len(entries) <= 16:
        raise ProtocolError('WORK_MEMORY_ENTRIES_REQUIRED')
    names = set()
    for entry in entries:
        if (type(entry) is not dict or set(entry) != {'name', 'base_version', 'body', 'requires'}
                or not _memory_name(entry['name']) or entry['name'] in names
                or type(entry['base_version']) is not int or entry['base_version'] < 0
                or type(entry['body']) is not str or not entry['body'].strip()
                or type(entry['requires']) is not list or len(entry['requires']) > 32
                or not all(valid_memory_reference(ref) for ref in entry['requires'])):
            raise ProtocolError('WORK_MEMORY_ENTRY_INVALID')
        names.add(entry['name'])
    return entries


class WorkRecordsV2(CandidateWorkRecords):
    """Three physical, verified projections at one acknowledged Journal cut."""
    @staticmethod
    def _require_readable_rows(rows):
        for row in rows:
            row_trace_schema(row)

    def __init__(self,root,journal,*,candidate_label,_restore_binding=None,_migration_ref=None):
        self.output_records = None
        self._artifact_changes = None
        self._artifact_handles = set()
        self._artifact_fallback = {}
        self._fallback_scan = None
        self._artifact_cleanup = ExitStack()
        weakref.finalize(self, self._artifact_cleanup.close)
        self._reset_positions()
        self._fold_cut = None
        self._projection_stamp = None
        self.journal=journal;self.root=Path(root).absolute()
        if not candidate_label or any(p.is_symlink() for p in (self.root,*self.root.parents)):raise ProjectionHeldError('NAMED_ROOT_REQUIRED')
        self.paths={n:self.root/('work_'+n+'.sqlite') for n in DATABASES};self.manifest_path=self.root/'CANDIDATE_MANIFEST.json'
        with journal._mutex:
            if (isinstance(journal._work_records, CandidateWorkRecords)
                    and not isinstance(journal._work_records, WorkRecordsV2) and not _migration_ref):
                raise ProjectionHeldError('EXPLICIT_V1_MIGRATION_REQUIRED')
            # Raw envelopes bind the stream and its applied_events ledger; only the Journal view feeds folds.
            journal._verify_disk_prefix()
            rows=journal._rows
            self._validate_physical(rows)
            self.root.mkdir(parents=True,exist_ok=True,mode=0o700)
            bindings=[r for r in rows if r['kind']=='WORK_STORAGE_BOUND']
            fresh=False
            if not bindings:
                if self.manifest_path.exists() or any(p.exists() for p in self.paths.values()):raise ProjectionHeldError('UNBOUND_DATABASE_HOLD')
                binding=journal.event('WORK_STORAGE_BOUND',event_id='work-storage-bound',stream_id=uuid.uuid4().hex,origin_root=str(self.root.resolve()),origin_journal_root=str(journal.root.resolve()),candidate_label=candidate_label,migration_ref=_migration_ref)
                rows=journal._rows;fresh=True
            else:
                if len(bindings)!=1:raise ProjectionHeldError('ONE_STREAM_BINDING_REQUIRED')
                binding=bindings[0]
            if binding['candidate_label']!=candidate_label:raise ProjectionHeldError('CANDIDATE_BINDING_MISMATCH')
            active_root=binding['origin_root'];active_journal=binding['origin_journal_root']
            for row in rows:
                if row['kind']=='WORK_STORAGE_RELOCATED':
                    if row['old_root']!=active_root or row['stream_id']!=binding['stream_id']:raise ProjectionHeldError('RELOCATION_CHAIN_HOLD')
                    if row['prefix_sha256']!=hashlib.sha256(self._prefix_bytes(rows[:row['seq']-1])).hexdigest():raise ProjectionHeldError('RELOCATION_PREFIX_HOLD')
                    active_root=row['new_root'];active_journal=row['new_journal_root']
            if str(self.root.resolve())!=active_root or str(journal.root.resolve())!=active_journal:raise ProjectionHeldError('ROOT_BINDING_RELOCATION_REQUIRED')
            self.binding=dict(schema=V2,candidate_label=candidate_label,stream_id=binding['stream_id'],origin_root=binding['origin_root'],origin_journal_root=binding['origin_journal_root'],active_root=active_root,journal_root=active_journal,journal_anchor=digest(rows[0]),databases={n:p.name for n,p in self.paths.items()},structure_hashes={n:_schema_hash(n) for n in DATABASES},schema_versions={n:2 for n in DATABASES},projection_schema=V2,phase='READY',atomicity='PER_DATABASE_ONLY',event_owner='original Journal')
            if binding.get('migration_ref'):
                self.binding['migration_ref']=binding['migration_ref']
                if _migration_ref is not None:
                    if _migration_ref!=binding['migration_ref']:raise ProjectionHeldError('MIGRATION_REFERENCE_MISMATCH')
                    self.binding['phase']='MIGRATING'
            if self.manifest_path.exists():
                if self.manifest_path.is_symlink() or json.loads(self.manifest_path.read_text())!=self.binding:raise ProjectionHeldError('MANIFEST_BINDING_OR_PHASE_HOLD')
            elif not fresh and _restore_binding is None:raise ProjectionHeldError('MISSING_MANIFEST_HOLD')
            if active_journal!=binding['origin_journal_root'] and journal._origin_writer is None:
                raise ProjectionHeldError('ORIGINAL_WRITER_EXCLUSION_REQUIRED')
            for name,path in self.paths.items():
                if path.is_symlink() or path.exists() and path.stat().st_nlink!=1:raise ProjectionHeldError('DATABASE_SUBSTITUTION_HOLD')
                if not path.exists():
                    if not fresh and _restore_binding is None:raise ProjectionHeldError('MISSING_DATABASE_HOLD')
                    with closing(self._connect(name)) as db:db.executescript(V2_COMMON+V2_TABLES[name]+'PRAGMA user_version=2;')
                with closing(self._connect(name)) as db:
                    if db.execute('PRAGMA user_version').fetchone()[0]!=2 or _structure(db)!=self.binding['structure_hashes'][name]:raise ProjectionHeldError('SCHEMA_VERSION_OR_STRUCTURE_HOLD')
            if not self.manifest_path.exists():durable_publish(self.manifest_path,(canonical(self.binding)+'\n').encode())
            try:
                self.verify_full_projection(publish=True)
            except ProjectionPending as exc:
                # Re-open the verified durable prefix even when a later commit
                # awaits its original artifact. Its children must remain hidden.
                if fresh: raise
                if exc.seq is not None and max(self.offsets().values()) < exc.seq:
                    self._verify_prefixes(rows, self._view(exc.seq - 1, full=True))
                    self._projection_stamp = self._projection_files()
            with self.manifest_path.open('rb') as manifest_file:os.fsync(manifest_file.fileno())
            sync_directory(self.root)
            journal._work_records = self
            if (self.root/'output.sqlite').exists():
                self.open_output_records(create=False)
            elif any(r['kind']=='output_link_committed' for r in rows):
                raise ProjectionHeldError('OUTPUT_LINKED_DATABASE_MISSING_HOLD')

    def open_output_records(self, *, create=False):
        """Bind the one original DR15 Output store, opt-in until first creation."""
        from .output_records import OutputRecords
        with self.journal._mutex:
            if self.output_records is None:
                self.output_records = OutputRecords(self, create=create)
            elif type(self.output_records) is not OutputRecords:
                raise ProjectionHeldError('ORIGINAL_OUTPUT_SCOPE_OWNER_REQUIRED')
            self.output_records.require_readers()
            self.output_records.verify()
            return self.output_records

    def archive_identity(self, ctx, wid):
        """Work ownership at this actor's registered scope, independent of an old live executor."""
        runtime = self.journal._schema_runtime
        runtime.require_context(ctx, 'READ')
        facts = self._states.get(wid)
        identity = facts and facts['identity']
        if (not identity or identity.get('scope_ref') != digest(runtime.scope.key)
                or identity.get('member_id') != ctx.member_id or identity.get('trigger_kind') == 'WAKE'):
            raise ArchiveReadDenied('ARCHIVE_WORK_UNAVAILABLE')
        row = runtime.controller.executor.source_view.archive_message(ctx, identity['message_ref'])
        return facts, row

    def archive_page(self, ctx, *, before, limit, meter):
        """Keyset page of the original member/Work projection. No Raw or output body scan."""
        if type(before) is not int or not 0 <= before < 2**63:
            raise ValueError('INVALID_ARCHIVE_PAGE')
        self.ensure_projected()
        with closing(self._connect('records')) as db:
            db.set_progress_handler(meter.progress, 1)
            try:
                rows = db.execute('SELECT rowid,work_id FROM works WHERE member_id=? AND rowid<? '
                                  'ORDER BY rowid DESC LIMIT ?', (ctx.member_id, before or 2**63-1, limit+1)).fetchall()
            except sqlite3.OperationalError as exc:
                meter.raise_if_meter_interrupted(exc)
                raise
        meter.cost['metadata_rows'] += len(rows)
        meter.reserve(sum(len(row[1].encode())+8 for row in rows))
        return rows[:limit], rows[limit-1][0] if len(rows) > limit else None

    def archive_proof_fits(self, wid):
        # With no extra kinds or publications the Journal lends its verified
        # per-Work vector without copying or traversing other Works.
        return len(self.journal._borrow_work_events(wid)) <= 512

    def _archive_proof_events(self, wid, meter):
        if not self.archive_proof_fits(wid):
            raise ProjectionPending('ARCHIVE_PROOF_WINDOW')
        events = self.journal._borrow_work_events(wid, include_publications=True)
        meter.cost['metadata_rows'] += len(events)
        meter.reserve(8 * len(events))
        return events

    def archive_outputs(self, ctx, wid, *, meter):
        """Only expose locators whose original disclosure readset remains authorized."""
        from .storage import OUTPUT_LINKED, metered_history_proofs
        runtime = self.journal._schema_runtime
        gate = runtime.controller.executor.source_view
        selected = []
        dependencies = []
        with self.journal._mutex, metered_history_proofs(meter):
            self.archive_identity(ctx, wid)
            events = self._archive_proof_events(wid, meter)
            for event in events:
                if event['kind'] != OUTPUT_LINKED or event['pending_link']['body_state'] != 'VISIBLE':
                    continue
                try:
                    receipt = self.output_records.read_linked_history(event, events,
                        authorize=lambda work_id: work_id == wid and runtime.require_context(ctx,'READ') is ctx,
                        authorize_sources=lambda req: runtime.sources.historical_output_readset(ctx,req,gate,archive=True),
                        meter=meter, metadata_only=True)
                except ArchiveReadDenied:
                    continue
                selected.append(event['pending_link']['output_id'])
                dependencies.extend(fact['readset'] for fact in receipt['readset']['readset'])
        return selected, dependencies

    def _memory_index(self, ctx, wid, *, archive=False):
        """Project accepted model edits from this Work's own NextCall and original output."""
        runtime = self.journal._schema_runtime
        runtime.require_context(ctx, 'READ')
        rows = self.journal._borrow_work_events(wid)
        created = next((r for r in rows if r['kind'] == 'WORK_CREATED'), None)
        grants = [r['request'] for r in rows if r['kind'] == 'next_call_accepted']
        current_input = ctx.envelope.message.message_id
        if archive:
            if not created or not grants:
                return {}
            self.archive_identity(ctx, wid)
        if (not created or created['member_id'] != ctx.member_id or created['scope_ref'] != digest(runtime.scope.key)
                or not any(g['authority_purpose'] == ctx.purpose and
                           (archive or any(a.get('message_ref') == current_input for a in g['source_bindings'])) for g in grants)):
            raise PermissionError('WORK_MEMORY_CURRENT_WORK_REQUIRED')
        by_seq = {r['seq']: r for r in rows}
        editions = {}
        for grant in grants:
            origin = grant['origin']
            if origin['kind'] != 'MODEL_PROPOSAL':
                continue
            decision = by_seq[origin['decision_seq']]
            if decision['value']['kind'] != 'work_memory':
                continue
            end = by_seq[origin['model_end_seq']]
            wire = end.get('provider_evidence', {}).get('final_wire')
            # Native uses the final actual disclosure cut. The legacy provider's
            # original logical projection remains the conservative fallback.
            dependencies = (wire['source_readset'] if wire is not None
                            else decision['decision_provenance']['dependencies'])
            for i, entry in enumerate(decision['value']['entries']):
                name = entry['name']
                version = entry['base_version'] + 1
                editions[name, version] = (dict(work_id=wid, name=name, version=version,
                    requires=entry['requires']), dependencies, end['output'], i, grant['source_bindings'])
        return editions

    def _authorize_memory_sources(self, ctx, edition, *, archive=False):
        runtime = self.journal._schema_runtime
        _, deps, _, _, inputs = edition
        anchors = [{k: v for k, v in dep.items() if k not in ('source_evidence', 'source_handles')}
                   for dep in deps]
        gate = runtime.controller._next_resource_gate(ctx)
        if archive:
            gate.authorize_archive_dependencies(ctx, anchors)
            runtime.sources.validate_dependencies(ctx, anchors)
            return anchors
        runtime.sources.validate_dependencies(ctx, anchors)
        # The original authenticated Work inputs retain the current Work grant.
        # Other plaintext must still belong to the current SourcePurposeGate.
        anchored_inputs = {(r.get('message_ref'), r.get('content_sha256')) for r in inputs}
        external = [r for r in anchors if r.get('dependency_kind') != 'SOURCE_CATALOG_ENTRY_V1'
                    and (gate._current_publication is not None or
                         (r.get('message_ref'), r.get('content_sha256')) not in anchored_inputs)]
        gate.authorize_origin_dependencies(ctx, external)
        return anchors

    def _memory_dependencies(self, ctx, editions, ref, *, archive=False):
        """All declared prior editions keep their own source grants at read time."""
        pending = [ref]
        seen, anchors = set(), {}
        while pending:
            item = pending.pop()
            key = item['name'], item['version']
            if key in seen:
                continue
            seen.add(key)
            edition = editions.get(key)
            if edition is None or edition[0]['work_id'] != item['work_id']:
                raise ProjectionHeldError('WORK_MEMORY_REFERENCE_UNAVAILABLE')
            for dep in self._authorize_memory_sources(ctx, edition, archive=archive):
                anchors[canonical(dep)] = dep
            pending.extend(edition[0]['requires'])
        return list(anchors.values())

    def memory_directory(self, ctx, wid):
        return self.memory_directory_view(ctx, wid)[0]

    def memory_directory_view(self, ctx, wid, *, archive=False, exclude_stale=False):
        """Current legal descriptors and the sources needed to release their model-authored names."""
        with self.journal._mutex:
            editions = self._memory_index(ctx, wid, archive=archive)
            directory, anchors = [], {}
            for ref, *_ in editions.values():
                try:
                    dependencies = self._memory_dependencies(ctx, editions, ref, archive=archive)
                except (PermissionError, ValueError) as exc:
                    stale = exclude_stale and str(exc) in ('MESSAGE_VERSION_CHANGED','SOURCE_VERSION_CHANGED',
                        'SOURCE_CATALOG_CHANGED','WORK_MEMORY_REFERENCE_UNAVAILABLE')
                    if archive and not isinstance(exc, ArchiveReadDenied) and not stale:
                        raise
                    continue
                directory.append(copy.deepcopy(ref))
                for dep in dependencies:
                    anchors[canonical(dep)] = dep
            return directory, list(anchors.values())

    def read_memory(self, ctx, wid, ref, *, archive=False):
        if not valid_memory_reference(ref) or ref['work_id'] != wid:
            raise PermissionError('WORK_MEMORY_REFERENCE_SCOPE')
        runtime = self.journal._schema_runtime
        with self.journal._mutex, runtime.authority.authorization_fence(ctx, 'READ'):
            editions = self._memory_index(ctx, wid, archive=archive)
            dependencies = self._memory_dependencies(ctx, editions, ref, archive=archive)
            descriptor, _, output, ordinal, _ = editions[ref['name'], ref['version']]
            raw = self.journal.read_artifact_json(output)
            entry = json.loads(raw)['entries'][ordinal]
            return dict(copy.deepcopy(descriptor), body=entry['body'], dependencies=dependencies,
                        model_output_ref=copy.deepcopy(output))

    def validate_memory_write(self, ctx, wid, entries):
        """Validate the batch under the original NextCall compare-and-swap lock."""
        with self.journal._mutex:
            editions = self._memory_index(ctx, wid)
            latest = {}
            for name, version in editions:
                latest[name] = max(latest.get(name, 0), version)
            pending = set()
            for entry in validate_memory_entries(entries):
                name, base = entry['name'], entry['base_version']
                if latest.get(name, 0) != base:
                    raise ProjectionHeldError('WORK_MEMORY_BASE_VERSION_CONFLICT')
                refs = list(entry['requires'])
                if base:
                    prior = self.read_memory(ctx, wid, dict(work_id=wid, name=name, version=base))
                    if prior['body'] == entry['body'] and prior['requires'] == entry['requires']:
                        raise ProjectionHeldError('WORK_MEMORY_REVISION_UNCHANGED')
                for ref in refs:
                    if ref['work_id'] != wid:
                        raise PermissionError('WORK_MEMORY_REFERENCE_SCOPE')
                    if (ref['name'], ref['version']) not in pending:
                        self._memory_dependencies(ctx, editions, ref)
                pending.add((name, base + 1))

    def read_historical_output(self, reference, *, authorize, authorize_sources, meter, authorize_origin=None, work_scoped=False):
        """Return immutable facts at the linked cut without restoring an execution object."""
        from .storage import fold_output_links, metered_history_proofs
        with self.journal._mutex, metered_history_proofs(meter):
            if not isinstance(reference, dict) or reference.get('schema') != 'OUTPUT_REF_V1':
                raise ProjectionHeldError('OUTPUT_REFERENCE_REQUIRED')
            wid = reference.get('identity', {}).get('work_id')
            if authorize(wid) is not True:
                raise PermissionError('CURRENT_OUTPUT_VISIBILITY_REQUIRED')
            cut = reference.get('link_cut')
            if cut is not None and (type(cut) is not int or not 0 < cut <= len(self.journal._rows)):
                raise ProjectionHeldError('OUTPUT_REFERENCE_MISMATCH')
            if work_scoped:
                from .storage import OUTPUT_LINKED
                proof = self._archive_proof_events(wid, meter)
                events = [event for event in proof if event['seq'] <= cut]
                row = next((event for event in events if event['kind'] == OUTPUT_LINKED
                    and event['seq'] == cut and event['event_id'] == reference.get('link_event_ref')), None)
            else:
                events = self.journal.committed_ingress_view(cut)['events']
                row = fold_output_links(events).get(reference.get('output_id'))
            if row is None:
                raise ProjectionHeldError('OUTPUT_LINK_PENDING')
            expected = self.journal.output_reference(row)
            if canonical(reference) != canonical(expected) or self.output_records is None:
                raise ProjectionHeldError('OUTPUT_REFERENCE_MISMATCH')
            created = next(e for e in events if e['kind'] == 'WORK_CREATED' and e.get('work_id') == wid)
            if authorize_origin is not None and authorize_origin(created) is not True:
                raise PermissionError('CURRENT_OUTPUT_VISIBILITY_REQUIRED')
            result = self.output_records.read_linked_history(row, events, authorize=authorize,
                authorize_sources=authorize_sources, meter=meter)
            return dict(result, origin=expected, journal_anchor=self.binding['journal_anchor'],
                        durability_qualification=expected['durability_qualification'],
                        business_completion='NOT_EVALUATED', actual_read_cost=meter.snapshot())

    def read_output(self, reference, *, authorize):
        """Current authorized body read from the original immutable OutputRef."""
        with self.journal._mutex:
            if type(reference) is not dict or reference.get('schema')!='OUTPUT_REF_V1':
                raise ProjectionHeldError('OUTPUT_REFERENCE_REQUIRED')
            current=self.journal.read_output_ref(reference.get('output_id'))
            if canonical(current)!=canonical(reference):
                raise ProjectionHeldError('OUTPUT_REFERENCE_MISMATCH')
            return self.output_records.read_body(reference['output_id'],authorize=authorize)

    @staticmethod
    def _prefix_bytes(rows):return b''.join((canonical(r)+'\n').encode() for r in rows)

    def _validate_physical(self,rows):
        if self.journal._closed or self.journal._writer is None:raise ProjectionHeldError('ACTIVE_JOURNAL_WRITER_REQUIRED')
        if any(not r.get('event_id') or not r.get('utc_at') for r in rows):raise ProjectionHeldError('LEGACY_PREFIX_EXPLICIT_IMPORT_REQUIRED')
        if rows and (self.journal.root/'events.jsonl').read_bytes()!=self._prefix_bytes(rows):raise ProjectionHeldError('JOURNAL_DISK_PREFIX_HOLD')

    @reads_trace_v2
    def _validate_journal(self,rows):
        logical={};context_owners={}
        by_work = {}
        for row in rows:
            if row_trace_schema(row) is None:continue
            by_work.setdefault(row['work_id'], []).append(row)
            field={'GAP_RECORDED':'gap_id','LINEAGE_LINKED':'edge_id','MODEL_ATTEMPTED':'model_call_id','TOOL_ATTEMPTED':'tool_call_id','RAW_READ':'raw_read_call_id','OWNER_RECEIPT_ATTACHED':'receipt_id'}.get(row['kind'])
            if field:
                key=(field,row[field])
                if key in logical:raise ProjectionHeldError('GLOBAL_LOGICAL_ID_CONFLICT')
                logical[key]=row['event_id']
            if row['kind']=='CONTEXT_COMPILED':
                old=context_owners.setdefault(row['context_id'],row['work_id'])
                if old!=row['work_id']:raise ProjectionHeldError('CONTEXT_HAS_ONE_WORK_OWNER')
        for wid, work_rows in by_work.items():
            fold_work(work_rows, wid)

    def _work_tuple(self,rows,wid):
        state=fold_work(rows,wid);closed=state['closed_event'];snapshot=state.get('closed_snapshot')
        if closed and snapshot is None:
            then=fold_work([row for row in rows if row['seq'] <= closed['seq']],wid)
            snapshot=dict(event_id=closed['event_id'],seq=closed['seq'],outcome=closed['outcome'],closed_at=closed['utc_at'],reason_ref=closed['reason_ref'],gap_ids=sorted(then['gaps']),external_unknown_refs=closed['external_unknown_refs'],aggregate=aggregate(then))
        last=max(r['seq'] for r in rows if r.get('work_id')==wid and r.get('trace_schema') in {TRACE_SCHEMA,V2_SCHEMA})
        return self._state_tuple(state, last, snapshot)

    @staticmethod
    def _state_tuple(state, last, snapshot):
        wid = state['work_id']
        closed = state['closed_event']
        identity=dict(state['identity'],schema='work-identity.v1')
        return (wid,identity['member_id'],identity['message_ref'],canonical(identity),state['created_event']['utc_at'],closed['utc_at'] if closed else None,state['state'],state['outcome'],closed['reason_ref'] if closed else None,canonical(state['external_unknown_refs']),state['summary_ref'],state['summary_status'],canonical(aggregate(state, recorded=True)),state['work_revision'],last,state.get('accounting_revision',0),canonical(snapshot) if snapshot else None,canonical(state.get('latest_reconciliation',{})))

    @reads_trace_v2
    def _expected(self,name,rows):
        if name=='records':
            by_work = {}
            created = set()
            for row in rows:
                if row_trace_schema(row) is None:
                    continue
                wid = row['work_id']
                by_work.setdefault(wid, []).append(row)
                if row['kind'] == 'WORK_CREATED':
                    created.add(wid)
            # The existing UNIQUE index orders effective events. Physical cuts live in applied_events
            # and last_event_seq; the event hash includes the original effective (commit) seq.
            index = [(r['event_id'], position, r.get('work_id'), r['kind'], r.get('utc_at'), digest(r))
                     for position, r in enumerate(rows, 1)]
            return {'works':[self._work_tuple(by_work[wid],wid) for wid in sorted(created)],'trace_index':index}
        gaps={};edges=[]
        for r in rows:
            if row_trace_schema(r) is None:continue
            if r['kind']=='GAP_RECORDED':
                if r['gap_id'] in gaps:raise ProjectionHeldError('GLOBAL_GAP_CONFLICT')
                gaps[r['gap_id']]=[r['gap_id'],r['work_id'],r['reason_ref'],canonical(r['source_refs']),r['event_id'],None,None]
            elif r['kind']=='LINEAGE_LINKED':
                gap=gaps.get(r['gap_id'])
                if r['gap_id'] is not None and (gap is None or gap[1]!=r['old_work_id']):raise ProjectionHeldError('LINEAGE_GAP_OWNER_HOLD')
                if r['relation']=='RESOLVES':
                    new=fold_work([row for row in rows if row['seq'] <= r['seq']],r['work_id'])
                    if not gap or gap[5] is not None or new['state']!='CLOSED' or new['outcome']!='COMPLETED' or not r.get('resolution_receipt_ref'):raise ProjectionHeldError('GAP_RESOLUTION_CONFLICT')
                    gap[5:]=[r['work_id'],r['event_id']]
                edges.append((r['edge_id'],r['work_id'],r['old_work_id'],r['gap_id'],r['relation'],r['event_id'],r['authority_check_ref'],canonical(r.get('source_refs',[]))))
        return {'gaps':list(map(tuple,gaps.values()))} if name=='gaps' else {'edges':edges}

    def _view(self, cut=None, *, after=None, full=False):
        try:
            return work_trace._projection_view(self.journal, cut, after=after, full=full)
        except JournalHeldError as exc:
            raise ProjectionHeldError(str(exc)) from exc

    def _verify_prefixes(self,rows,view=None,*,publish=False,armed=False):
        files = self._position_files() if publish else None
        self._validate_physical(rows)
        self._verify_applied_events(rows)
        if json.loads(self.manifest_path.read_text())!=self.binding:raise ProjectionHeldError('MANIFEST_DRIFT_HOLD')
        view = self._view(full=True) if view is None else view
        self._validate_journal(view['events'])
        offsets = []
        for name in DATABASES:
            with closing(self._connect(name)) as db:
                if db.execute('PRAGMA user_version').fetchone()[0]!=2 or _structure(db)!=self.binding['structure_hashes'][name]:raise ProjectionHeldError('SCHEMA_VERSION_OR_STRUCTURE_HOLD')
                offset=db.execute('SELECT offset FROM consumer_state').fetchone()[0]
                offsets.append(offset)
                events = (self._view(offset, full=True)['events'] if offset > view['cut'] else
                          [r for r in view['events'] if r['seq'] <= offset])
                for table,expected in self._expected(name,events).items():
                    if table == 'trace_index':
                        # Both sides have a unique effective ordinal. Compare
                        # each typed SQLite row in that order without sorting JSON.
                        actual = db.execute('SELECT * FROM trace_index ORDER BY seq')
                        for saved, wanted in zip_longest(actual, expected):
                            if (saved is None or wanted is None or tuple(saved) != wanted
                                    or type(saved['seq']) is not int):
                                raise ProjectionHeldError('PROJECTION_CONTENT_MISSING_OR_SUBSTITUTED_HOLD')
                    else:
                        actual = [tuple(row) for row in db.execute('SELECT * FROM '+table)]
                        if sorted(map(canonical,actual)) != sorted(map(canonical,expected)):
                            raise ProjectionHeldError('PROJECTION_CONTENT_MISSING_OR_SUBSTITUTED_HOLD')

        if publish and all(n == view['cut'] == len(rows) for n in offsets) and self.binding['phase'] == 'READY':
            if not armed:
                self._arm_position_generation(view, confirm_new=True)
            if self._position_files() == files:
                try:
                    self._publish_positions(view, files)
                except (KeyError, ProjectionPending):
                    self._position_dirty = True
                    self._position_receipt = None
            else:
                self._position_receipt = None

    def _reset_positions(self):
        self._release_position_handles()
        self._position_dirty = False
        self._position_index = _PositionIndex()
        self._metadata = {}
        self._wake_origins = set()
        self._position_cut = 0
        self._position_receipt = None
        self._cursor_key = os.urandom(32)
        self._boundaries = {}
        self._position_sizes = (0, 0, 0)
        self.position_build_cost = {}
        self._indexed_generation = self._position_index

    def _release_position_handles(self):
        self._artifact_cleanup.close()
        self._artifact_changes = None
        self._artifact_handles.clear()
        self._artifact_fallback = {}
        self._fallback_scan = None
        self._position_dirty = True

    def _artifacts_unchanged(self):
        # No file bodies are read by the metadata reader. A changed identity
        # invalidates the receipt; normal Journal replay verifies original bytes.
        if not self._position_dirty:
            try:
                self._position_dirty = (
                    self._artifact_changes is not None and bool(self._artifact_changes.control(None, 1, 0))
                    or not self._fallback_unchanged()
                )
            except OSError:
                self._position_dirty = True
        if self._position_sizes != (len(self._metadata), len(self._boundaries), len(self._wake_origins)):
            self._position_dirty = True
        return not self._position_dirty

    def _fallback_unchanged(self):
        original = self._artifact_fallback
        if len(original) < 12 or not hasattr(os, 'O_EVTONLY'):
            return all(_position_artifact_identity(os.lstat(p)) == value for p, value in original.items())
        from .darwin_artifact_stat import match_files

        # This generation only appends immutable original lstat identities. Rebuild
        # the grouping after any new dependency and discard it with the generation.
        if self._fallback_scan is None or self._fallback_scan[0] != len(original):
            files = {}
            singles = []
            for path, identity in original.items():
                if len(identity) == 7 and stat.S_ISREG(identity[5]):
                    files.setdefault(path.parent, {})[os.fsencode(path.name)] = identity
                else:
                    singles.append((path, identity))
            self._fallback_scan = len(original), files, singles
        _, files, singles = self._fallback_scan
        if any(_position_artifact_identity(os.lstat(p)) != value for p, value in singles):
            return False
        for parent, children in files.items():
            matched = match_files(parent, children)
            if matched is False:
                return False
            if matched is None:
                for name, identity in children.items():
                    if _position_artifact_identity(os.lstat(os.path.join(bytes(parent), name))) != identity:
                        return False
        return True

    def _open_position_watch(self, open_handle, close_handle):
        if len(self._artifact_handles) + (self._artifact_changes is not None) >= _POSITION_WATCH_PER_STORE:
            return None
        try:
            slot = _POSITION_WATCH_SLOTS.popleft()
        except IndexError:
            return None
        try:
            handle = open_handle()
        except BaseException:
            _POSITION_WATCH_SLOTS.append(slot)
            raise
        self._artifact_cleanup.callback(_POSITION_WATCH_SLOTS.append, slot)
        self._artifact_cleanup.callback(close_handle, handle)
        return handle

    def _register_position_vnode(self, node, identity, *, artifact):
        fd = os.open(node, os.O_EVTONLY | os.O_NOFOLLOW)
        try:
            mask = select.KQ_NOTE_RENAME | select.KQ_NOTE_DELETE | select.KQ_NOTE_REVOKE
            if artifact:
                mask |= select.KQ_NOTE_WRITE | select.KQ_NOTE_EXTEND | select.KQ_NOTE_ATTRIB | select.KQ_NOTE_LINK
            event = select.kevent(fd, filter=select.KQ_FILTER_VNODE,
                                  flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR, fflags=mask)
            self._artifact_changes.control([event], 0, 0)
            if (_position_artifact_identity(os.fstat(fd)) != identity
                    or _position_artifact_identity(node.lstat()) != identity):
                raise ProjectionPending('ARTIFACT_POSITION_CHANGED')
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _observe_position_artifacts(self, view, *, confirm_new, use_watches=True):
        """Bind each named dependency by a vnode watch or an original path proof."""
        if not hasattr(select, 'kqueue'):
            self._position_dirty = True
            return
        if not self._artifacts_unchanged() or self._position_index is not self._indexed_generation:
            self._reset_positions()
        root = self.journal.root
        def references(value):
            if isinstance(value, dict):
                if isinstance(value.get('ref'), str) and 'sha256' in value:
                    yield value
                for part in value.values():
                    yield from references(part)
            elif isinstance(value, list):
                for part in value:
                    yield from references(part)
        def arm(ref):
            path = root / ref['ref']
            if path in self._artifact_handles or path in self._artifact_fallback:
                return
            if not path.is_relative_to(root) or '..' in path.parts:
                raise ProjectionHeldError('ARTIFACT_SCOPE_HOLD')
            # Prioritize containing directories, which are shared by many
            # artifacts and can detach an open file from its proved name.
            for node in reversed((path, *path.parents[:len(path.relative_to(root).parts)])):
                if node in self._artifact_handles or node in self._artifact_fallback:
                    continue
                identity = _position_artifact_identity(node.lstat())
                if use_watches and self._artifact_changes is None:
                    self._artifact_changes = self._open_position_watch(select.kqueue, lambda queue: queue.close())
                if use_watches and self._artifact_changes is not None:
                    fd = self._open_position_watch(
                        lambda: self._register_position_vnode(node, identity, artifact=node == path),
                        os.close,
                    )
                    if fd is not None:
                        self._artifact_handles.add(node)
                        continue
                self._artifact_fallback[node] = identity
            if confirm_new:
                self.journal.verify_artifacts([ref])

        events = view['events']
        start = bisect.bisect_right(events, self._position_cut, key=lambda row: row['seq'])
        for i in range(start, len(events)):
            for ref in references(events[i]):
                arm(ref)
        selections = view['selections']
        start = bisect.bisect_right(selections, self._position_cut, key=lambda row: row['commit_seq'])
        for i in range(start, len(selections)):
            arm(selections[i]['prepared_ref'])

    def _arm_position_generation(self, view, *, confirm_new):
        try:
            try:
                self._observe_position_artifacts(view, confirm_new=confirm_new)
            except OSError as exc:
                if exc.errno not in (errno.EMFILE, errno.ENFILE, errno.ENOMEM, errno.ENOSPC):
                    raise
                self._reset_positions()
                self._observe_position_artifacts(self._view(view['cut'], full=True),
                                                 confirm_new=confirm_new, use_watches=False)
        except (OSError, ValueError):
            # Loss of the derived receipt never blocks the original projection or writer.
            self._release_position_handles()
            self._position_dirty = True

    def _position_files(self):
        # Reuse the published generation only while the original projection and stream files survive.
        paths = (self.manifest_path, self.journal.root / 'events.jsonl', *self.paths.values())
        def identity(path, optional=False):
            try:
                st = path.lstat()
            except FileNotFoundError:
                if optional:
                    return None
                raise
            return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns
        # Committed pages may still live in the original database's WAL.
        return (tuple(identity(p) for p in paths),
                tuple(identity(Path(str(p) + '-wal'), optional=True) for p in self.paths.values()))

    def _position_descriptor(self, wid):
        meta = self._metadata.get(wid)
        if meta is None:
            return None
        if (type(meta) is not MappingProxyType or meta['work_id'] != wid
                or meta['generation'] is not self._position_index):
            raise ProjectionPending('POSITION_DESCRIPTOR_MISMATCH')
        if 'boundary' in meta:
            key, published = self._boundaries[meta['boundary']]
            if (published is not meta or key != (meta['dto']['close_seq'], wid)
                    or meta['dto']['work_ref'] != wid):
                raise ProjectionPending('POSITION_DESCRIPTOR_MISMATCH')
        return meta

    def _publish_positions(self, view, files):
        start = time.monotonic_ns()
        if not self._artifacts_unchanged():
            return
        prior = self._position_cut
        events = view['events']
        first = bisect.bisect_right(events, prior, key=lambda r: r['seq'])
        selected = view['selections']
        si = bisect.bisect_right(selected, prior, key=lambda r: r['commit_seq'])
        indexed = 0
        for i in range(first, len(events)):
            r = events[i]
            wid, kind = r.get('work_id'), r['kind']
            if kind == 'runtime_wake_received':
                self._wake_origins.add((r.get('wake_id'), r.get('owner_operation_ref')))
            if row_trace_schema(r) not in (TRACE_SCHEMA, V2_SCHEMA):
                continue
            if kind == 'WORK_CREATED':
                while si < len(selected) and selected[si]['commit_seq'] < r['seq']:
                    si += 1
                envelope = selected[si]['envelope'] if si < len(selected) and selected[si]['commit_seq'] == r['seq'] else None
                fields = ('scope_ref','tenant_ref','binding_ref','chat_ref','member_id')
                base = tuple(r.get(k) for k in fields)
                thread, topic = r.get('thread_ref'), r.get('topic_ref')
                known = ('thread_ref' in r and 'topic_ref' in r and all(base)
                         and r.get('trigger_kind') != 'WAKE')
                if envelope and known:
                    scope = envelope['scope_key']
                    if len(scope) != 10 or digest(scope) != base[0]:
                        known = False
                    elif (scope[8] == 'p2p' and not thread and topic == r['message_ref']
                          and len(envelope['bindings']) == 1):
                        # P009 classifies a self-root without a thread as a plain private message.
                        topic = None
                    elif not topic:
                        if scope[8] == 'p2p' and not thread:
                            pass
                        elif len(envelope['bindings']) == 1 and r['message_ref'] == envelope['bindings'][0]['message_ref']:
                            # P009's selected single message is the only possible topic root here.
                            topic = r['message_ref']
                        else:
                            known = False
                    thread = thread or topic
                self._metadata[wid] = MappingProxyType(dict(work_id=wid, generation=self._position_index,
                    base=base, location=(thread,topic) if known else None,
                    selected=bool(envelope), partial_location=(thread,topic), revision=r['work_revision'], source_policy_ref=r['source_policy_ref'],
                    wake_id=r.get('wake_id'), member_id=r['member_id'], scope_ref=r.get('scope_ref')))
            elif kind in ('SUPPLEMENT_RECEIVED','WORK_REVISION_ADVANCED'):
                if wid not in self._metadata:
                    raise ProjectionPending('POSITION_DESCRIPTOR_MISSING')
                meta = dict(self._position_descriptor(wid), revision=r['work_revision'])
                self._metadata[wid] = MappingProxyType(meta)
                if 'boundary' in meta:
                    key, _ = self._boundaries[meta['boundary']]
                    self._boundaries[meta['boundary']] = (key, self._metadata[wid])
            elif kind == 'WORK_CLOSED':
                if wid not in self._metadata:
                    raise ProjectionPending('POSITION_DESCRIPTOR_MISSING')
                meta = self._position_descriptor(wid).copy()
                key = (r['seq'], wid)
                dto = dict(work_ref=wid, work_revision=meta['revision'], close_seq=r['seq'], outcome=r['outcome'])
                meta['dto'] = dto
                meta['bytes'] = len(canonical(dto).encode())
                meta['descriptor_bytes'] = len(canonical({k:v for k,v in meta.items() if k != 'generation'}).encode())
                opaque = hmac.digest(self._cursor_key, canonical(key).encode(), 'sha256').hex()
                meta['boundary'] = opaque
                meta['dto'] = MappingProxyType(dto)
                self._metadata[wid] = MappingProxyType(meta)
                self._boundaries[opaque] = (key, self._metadata[wid])
                position = meta['location']
                access_scope = (meta['scope_ref'], meta['member_id'])
                if position is None:
                    self._position_index.add(('unlocated', *access_scope), *key)
                else:
                    self._position_index.add(meta['base'] + position, *key)
                    if not meta['selected'] and None in position:
                        self._position_index.add(('unlocated-group', *access_scope), *key)
                indexed += 1
        self._position_sizes = len(self._metadata), len(self._boundaries), len(self._wake_origins)
        self._position_cut = view['cut']
        self._position_receipt = (view['cut'], files, view['prefix_sha256'], self._position_index)
        self.position_build_cost = dict(from_cut=prior, cut=view['cut'], events=len(events)-first,
                                        indexed=indexed, elapsed_ns=time.monotonic_ns()-start)

    def _current_metadata_cut(self):
        receipt = self._position_receipt
        if (receipt is None or self.journal._work_records is not self or self.journal._held
                or self.journal._closed or self.binding['phase'] != 'READY'
                or receipt[3] is not self._position_index or len(self.journal._rows) != receipt[0]):
            return None
        try:
            return receipt if self._artifacts_unchanged() and self._position_files() == receipt[1] else None
        except OSError:
            return None

    @staticmethod
    def _metadata_gap(reason, coverage='UNKNOWN'):
        return dict(items=[], count=None, coverage=coverage, continuation=None, source_cut=None,
                    typed_gap=reason, scan_cost=None)

    def bounded_metadata(self, work, ctx, *, continuation=None, limit=8, scan_limit=32,
                         byte_limit=8192, time_ms=100):
        """EST-I01, for the current request at a verified cut. No replay or artifact access."""
        start = time.monotonic_ns()
        runtime = self.journal._schema_runtime
        if runtime is None or runtime.work_store is not self:
            raise ValueError('ORIGINAL_WORK_OWNER_REQUIRED')
        owner = runtime.controller
        bridge = owner.work_trace_bridge
        if bridge.store is not self or owner.works.get(work['id']) is not work:
            raise ValueError('ORIGINAL_WORK_OWNER_REQUIRED')
        for value, maximum in ((limit,64),(scan_limit,256),(byte_limit,65536),(time_ms,1000)):
            if type(value) is not int or not 0 < value <= maximum:
                raise ValueError('METADATA_PAGE_BOUND')
        if ctx is None:
            return self._metadata_gap('CURRENT_REQUEST_CONTEXT_CHANGED')
        try:
            with self.journal._mutex, owner.sources.authority.bounded_metadata_read(ctx, byte_limit) as acl_bytes:
                page = self._metadata_page(work, ctx, owner, bridge, runtime, start, continuation,
                                           limit, scan_limit, byte_limit - acl_bytes, time_ms)
            if page['scan_cost'] is not None:
                cost = page['scan_cost']
                cost['m03_sql_bytes'] = acl_bytes
                cost['total_read_bytes'] = acl_bytes + cost['descriptor_bytes']
                cost['elapsed_ns'] = time.monotonic_ns() - start
                if page['coverage'] != 'DEGRADED' and cost['elapsed_ns'] >= time_ms * 1_000_000:
                    page.update(items=[], count=None, coverage='PARTIAL', typed_gap='TIME_LIMIT', continuation=continuation)
                    cost.update(item_bytes=0, stop_reason='deadline')
            return page
        except (PermissionError, ValueError) as exc:
            reason = getattr(exc, 'reason_code', '')
            if reason.startswith('METADATA_AUTHORITY_'):
                return self._metadata_gap(reason, 'PARTIAL' if reason.endswith('BYTE_LIMIT') else 'UNKNOWN')
            return self._metadata_gap(str(exc))

    def _metadata_page(self, work, ctx, owner, bridge, runtime, start, continuation,
                       limit, scan_limit, byte_limit, time_ms):
        def current():
            bound = owner._external_contexts.get(work['id'])
            if (bound is None or ctx.envelope is not bound.envelope
                    or work.get('authenticated_scope') != digest(runtime.scope.key)):
                raise PermissionError('CURRENT_REQUEST_CONTEXT_CHANGED')
            owner.sources.admit(ctx, 'chat-current', 'metadata')
            return owner.sources.authority._check_context_epoch(ctx)
        try:
            epoch = current()
            cut = self._current_metadata_cut()
            if cut is None:
                return self._metadata_gap('PROJECTION_PENDING','DEGRADED')
            wid = work['id']
            if not bridge.authorize_work(wid, metadata_cut=cut, context=ctx):
                return self._metadata_gap('CURRENT_WORK_VISIBILITY_REQUIRED')
            here = self._position_descriptor(wid)
            if (not here or here['revision'] != work['revision'] or here['location'] is None
                    or not here['selected'] and ctx.chat_type != 'p2p' and None in here['location']):
                return self._metadata_gap('CURRENT_POSITION_UNKNOWN')
            position = here['base'] + here['location']
            scope = dict(stream=self.binding['stream_id'],cut=self._position_cut,prefix_sha256=cut[2])
            basis = [scope, position, wid, work['revision'], ctx.policy_hash, ctx.principal_id, ctx.request_id, epoch,
                     getattr(ctx.envelope, 'event_id', None), runtime._wake_origin_ref(ctx),
                     ctx.audience_ref, 'INITIAL_METADATA']
            def signature(boundary, seen, gap):
                return hmac.digest(self._cursor_key, canonical([basis,boundary,seen,gap]).encode(),'sha256').hex()
            after, seen, unresolved = None, 0, False
            if continuation is not None:
                if not isinstance(continuation, dict):
                    return self._metadata_gap('STALE_CONTINUATION')
                boundary, seen = continuation.get('boundary'), continuation.get('seen')
                unresolved = continuation.get('gap')
                if (type(unresolved) is not bool or not isinstance(boundary,str) or type(seen) is not int
                        or continuation.get('signature') != signature(boundary,seen,unresolved)):
                    return self._metadata_gap('STALE_CONTINUATION')
                after, published = self._boundaries[boundary]
                if (published['boundary'] != boundary or self._position_descriptor(after[1]) is not published
                        or after != (published['dto']['close_seq'], published['work_id'])):
                    raise ProjectionPending('POSITION_CURSOR_BOUNDARY_MISMATCH')
            auth_checks = auth_ns = 0
            def visible(candidate):
                nonlocal auth_checks, auth_ns, unresolved
                if candidate == wid:
                    return None
                auth_start = time.monotonic_ns()
                permitted = bridge.authorize_work(candidate, metadata_cut=cut, context=ctx)
                auth_ns += time.monotonic_ns() - auth_start
                auth_checks += 1
                if permitted:
                    meta = self._position_descriptor(candidate)
                    if any(old is not None and old != here_value
                           for old, here_value in zip(meta['base'], here['base'])):
                        return None
                    if meta['base'] + (meta['location'] or ()) != position:
                        if any(axis is not None and axis != target for axis,target
                               in zip(meta['partial_location'], here['location'])):
                            return None
                        unresolved = True
                    else:
                        return meta['dto'].copy()
            access_scope = (here['scope_ref'], here['member_id'])
            uncertain = [('unlocated', *access_scope)]
            if ctx.chat_type != 'p2p':
                uncertain.append(('unlocated-group', *access_scope))
            def descriptor(key):
                meta = self._position_descriptor(key)
                if meta is None:
                    raise ProjectionPending('POSITION_DESCRIPTOR_MISSING')
                return meta
            page = self._position_index.page(position, after, additional_positions=uncertain, limit=limit, scan_limit=scan_limit,
                byte_limit=byte_limit, deadline_ns=start+time_ms*1_000_000, now_ns=time.monotonic_ns,
                item_byte_bound=lambda key:descriptor(key)['bytes'], evaluate=visible,
                descriptor_bytes=lambda key:descriptor(key)['descriptor_bytes'])
            if current() != epoch:
                return self._metadata_gap('METADATA_AUTHORITY_CHANGED')
            if self._current_metadata_cut() is not cut or here['revision'] != work['revision']:
                result = self._metadata_gap('METADATA_CUT_CHANGED','DEGRADED')
                result['scan_cost'] = dict(candidates=page['cost'], acl_checks=auth_checks, acl_ns=auth_ns,
                    descriptor_bytes=page['descriptor_bytes'], item_bytes=0,
                    elapsed_ns=time.monotonic_ns()-start, stop_reason='cut_changed')
                return result
            elapsed = time.monotonic_ns() - start
            if elapsed >= time_ms * 1_000_000:
                result = self._metadata_gap('TIME_LIMIT', 'PARTIAL')
                result.update(source_cut=scope, continuation=continuation,
                    scan_cost=dict(candidates=page['cost'], acl_checks=auth_checks, acl_ns=auth_ns,
                                   descriptor_bytes=page['descriptor_bytes'], item_bytes=0,
                                   elapsed_ns=elapsed, stop_reason='deadline'))
                return result
            seen += len(page['items'])
            complete = page['exhausted']
            cursor = None
            if not complete and page['last_key'] is not None:
                boundary = self._metadata[page['last_key'][1]]['boundary']
                cursor = dict(boundary=boundary,seen=seen,gap=unresolved,signature=signature(boundary,seen,unresolved))
            coverage = ('PARTIAL' if not complete else 'UNKNOWN' if unresolved
                        else 'COMPLETE' if seen else 'EMPTY')
            return dict(items=page['items'], count=seen if complete and not unresolved else None,
                coverage=coverage, continuation=cursor, source_cut=scope,
                typed_gap='HISTORICAL_POSITION_UNKNOWN' if unresolved else None,
                scan_cost=dict(candidates=page['cost'],acl_checks=auth_checks,acl_ns=auth_ns,descriptor_bytes=page['descriptor_bytes'],
                               item_bytes=page['item_bytes'],
                               elapsed_ns=time.monotonic_ns()-start,stop_reason=page['stop_reason']))
        except (ProjectionPending, KeyError):
            self._position_dirty = True
            return self._metadata_gap('POSITION_INDEX_INCOMPLETE','DEGRADED')
        except (PermissionError, ValueError) as exc:
            return self._metadata_gap(str(exc))

    def _projection_files(self):
        # The journal grows independently. The manifest and the three projection
        # DBs (including WAL) change only at an owner transaction or recovery.
        files, wals = self._position_files()
        return (files[0], *files[2:], *wals)

    def verify_full_projection(self, *, publish=False):
        """Compare every durable table, at its own offset, with the original fold."""
        with self.journal._mutex:
            before = self._projection_files()
            if any(p.is_symlink() or p.stat().st_nlink != 1 for p in (self.manifest_path, *self.paths.values())):
                raise ProjectionHeldError('DATABASE_SUBSTITUTION_HOLD')
            self.journal.verify_full_disk_prefix()
            self._verify_prefixes(self.journal._rows, publish=publish)
            if self._projection_files() != before:
                raise ProjectionHeldError('PROJECTION_CHANGED_DURING_VERIFICATION')
            self._projection_stamp = before
            return self.offsets()

    def _checked_offsets(self):
        # Changes outside our last completed transaction signal recovery, even
        # when consumer_state still names the same cut (e.g. an external DELETE).
        if self._projection_files() != self._projection_stamp:
            self.verify_full_projection()
        offsets = {}
        for name in DATABASES:
            with closing(self._connect(name)) as db:
                state = db.execute('SELECT offset FROM consumer_state WHERE singleton=1').fetchone()
                last = db.execute('SELECT seq,event_id,event_hash FROM applied_events ORDER BY seq DESC LIMIT 1').fetchone()
                if state is None:
                    raise ProjectionHeldError('CONSUMER_OFFSET_OR_JOURNAL_TRUNCATION_HOLD')
                offset = state[0]
                if not 0 <= offset <= len(self.journal._rows) or offset != (last[0] if last else 0):
                    raise ProjectionHeldError('CONSUMER_OFFSET_OR_JOURNAL_TRUNCATION_HOLD')
                if last:
                    row = self.journal._rows[offset - 1]
                    if last[1] != row['event_id'] or last[2] != digest(row):
                        raise ProjectionHeldError('JOURNAL_PREFIX_MISMATCH_HOLD')
                offsets[name] = offset
        return offsets

    def _start_fold(self, cut):
        if self._fold_cut == cut:
            return
        # Cold open or interrupted replay. These are disposable original Work
        # fold accumulators at the least durable cut, never a fourth database.
        self._states = {}
        self._logical_ids = set()
        self._context_owners = {}
        self._resolved_gaps = set()
        if cut:
            for event in self._view(cut)['events']:
                self._fold_event(event)
        self._fold_cut = cut

    def _fold_event(self, event):
        if row_trace_schema(event) is None:
            return None
        wid, kind = event['work_id'], event['kind']
        field = {'GAP_RECORDED':'gap_id', 'LINEAGE_LINKED':'edge_id', 'MODEL_ATTEMPTED':'model_call_id',
                 'TOOL_ATTEMPTED':'tool_call_id', 'RAW_READ':'raw_read_call_id',
                 'OWNER_RECEIPT_ATTACHED':'receipt_id'}.get(kind)
        if field:
            key = (field, event[field])
            if key in self._logical_ids:
                raise ProjectionHeldError('GLOBAL_LOGICAL_ID_CONFLICT')
            self._logical_ids.add(key)
        if kind == 'CONTEXT_COMPILED' and self._context_owners.setdefault(event['context_id'], wid) != wid:
            raise ProjectionHeldError('CONTEXT_HAS_ONE_WORK_OWNER')
        state = self._states[wid] = work_trace.apply_event(self._states.get(wid), event)
        if kind == 'LINEAGE_LINKED' and event['gap_id'] is not None:
            gap_id = event['gap_id']
            if gap_id not in self._states.get(event['old_work_id'], {}).get('gaps', {}):
                raise ProjectionHeldError('LINEAGE_GAP_OWNER_HOLD')
            if event['relation'] == 'RESOLVES':
                if (gap_id in self._resolved_gaps or state['state'] != 'CLOSED'
                        or state['outcome'] != 'COMPLETED' or not event.get('resolution_receipt_ref')):
                    raise ProjectionHeldError('GAP_RESOLUTION_CONFLICT')
                self._resolved_gaps.add(gap_id)
        if kind == 'WORK_CLOSED' and state.get('closed_snapshot') is None:
            # A retained v1 stream has no native snapshot. Freeze the same
            # fields as the migration oracle at the actual close, once.
            state['closed_snapshot'] = dict(event_id=event['event_id'], seq=event['seq'],
                outcome=event['outcome'], closed_at=event['utc_at'], reason_ref=event['reason_ref'],
                gap_ids=sorted(state['gaps']), external_unknown_refs=event['external_unknown_refs'],
                aggregate=aggregate(state))
        return state

    @reads_trace_v2
    def _apply(self, db, name, row, changes):
        events, works = changes
        if name == 'records':
            # trace_index.seq is an EFFECTIVE ordinal. A physical commit can
            # publish zero, one or several children, all with the same cut.
            if events:
                ordinal = db.execute('SELECT MAX(seq) FROM trace_index').fetchone()[0] or 0
                db.executemany('INSERT INTO trace_index VALUES(?,?,?,?,?,?)', (
                    (e['event_id'], ordinal + i, e.get('work_id'), e['kind'], e.get('utc_at'), digest(e))
                    for i, e in enumerate(events, 1)))
            for work in works:
                db.execute('''INSERT INTO works VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(work_id) DO UPDATE SET closed_at=excluded.closed_at,state=excluded.state,
                    outcome=excluded.outcome,close_reason_ref=excluded.close_reason_ref,
                    external_unknown_json=excluded.external_unknown_json,summary_ref=excluded.summary_ref,
                    summary_status=excluded.summary_status,aggregates_json=excluded.aggregates_json,
                    work_revision=excluded.work_revision,last_event_seq=excluded.last_event_seq,
                    accounting_revision=excluded.accounting_revision,closed_snapshot_json=excluded.closed_snapshot_json,
                    latest_reconciliation_json=excluded.latest_reconciliation_json''', work)
            return
        for e in events:
            if row_trace_schema(e) is None:
                continue
            if name == 'gaps' and e['kind'] == 'GAP_RECORDED':
                db.execute('INSERT INTO gaps VALUES(?,?,?,?,?,NULL,NULL)', (e['gap_id'], e['work_id'],
                    e['reason_ref'], canonical(e['source_refs']), e['event_id']))
            elif e['kind'] == 'LINEAGE_LINKED':
                if name == 'relations':
                    db.execute('INSERT INTO edges VALUES(?,?,?,?,?,?,?,?)', (e['edge_id'], e['work_id'],
                        e['old_work_id'], e['gap_id'], e['relation'], e['event_id'], e['authority_check_ref'],
                        canonical(e.get('source_refs', []))))
                elif e['relation'] == 'RESOLVES':
                    updated = db.execute('''UPDATE gaps SET resolution_work_id=?, resolution_event_id=?
                        WHERE gap_id=? AND work_id=? AND resolution_work_id IS NULL''',
                        (e['work_id'], e['event_id'], e['gap_id'], e['old_work_id']))
                    if updated.rowcount != 1:
                        raise ProjectionHeldError('GAP_RESOLUTION_CONFLICT')

    def _advance(self, offsets, view, failure_hook):
        start = min(offsets.values())
        if start >= view['cut']:
            return
        self._start_fold(start)
        events = view['events']
        cursor = 0
        # Invalidate before advancing the in-memory fold. On a rollback, a
        # post-commit lost acknowledgement or a process death, only offsets win.
        self._fold_cut = None
        changes = {}
        for seq in range(start + 1, view['cut'] + 1):
            row = self.journal._rows[seq - 1]
            if row['seq'] != seq or not row.get('event_id') or not row.get('utc_at'):
                raise ProjectionHeldError('JOURNAL_SEQUENCE_HOLD')
            first = cursor
            affected = {}
            while cursor < len(events) and events[cursor]['seq'] == seq:
                event = events[cursor]
                state = self._fold_event(event)
                if state is not None:
                    affected[event['work_id']] = state
                cursor += 1
            works = [self._state_tuple(state, seq, state.get('closed_snapshot')) for state in affected.values()]
            changes[seq] = events[first:cursor], works
        if cursor != len(events):
            raise ProjectionHeldError('JOURNAL_SEQUENCE_HOLD')
        with ExitStack() as connections:
            dbs = {name:connections.enter_context(closing(self._connect(name))) for name in DATABASES}
            # An independent SQLite writer cannot be mistaken for one of our
            # commits, even if a hook changed a sibling while we were replaying.
            versions = {name:db.execute('PRAGMA data_version').fetchone()[0] for name, db in dbs.items()}
            if self._projection_files() != self._projection_stamp:
                raise ProjectionHeldError('PROJECTION_CHANGED_DURING_REPLAY')
            for seq, change in changes.items():
                row = self.journal._rows[seq - 1]
                identity = seq, row['event_id'], digest(row)
                for name, db in dbs.items():
                    if seq <= offsets[name]:
                        continue
                    with db:
                        if failure_hook: failure_hook(name, 'before_apply', copy.deepcopy(row))
                        self._apply(db, name, row, change)
                        db.execute('INSERT INTO applied_events VALUES(?,?,?)', identity)
                        updated = db.execute('UPDATE consumer_state SET offset=? WHERE singleton=1 AND offset=?',
                                             (seq, seq - 1))
                        if updated.rowcount != 1:
                            raise ProjectionHeldError('CONSUMER_SEQUENCE_HOLD')
                        if failure_hook: failure_hook(name, 'before_commit', copy.deepcopy(row))
                    offsets[name] = seq
                    if failure_hook: failure_hook(name, 'after_commit', copy.deepcopy(row))
            files = self._projection_files()
            if (files[0] != self._projection_stamp[0]
                    or any(db.execute('PRAGMA data_version').fetchone()[0] != versions[name] for name, db in dbs.items())
                    or any(new[:2] != old[:2] for new, old in zip(files[1:4], self._projection_stamp[1:4]))):
                raise ProjectionHeldError('PROJECTION_CHANGED_DURING_REPLAY')
        self._fold_cut = view['cut']
        self._projection_stamp = files

    def _position_lag_cut(self, after, target):
        receipt = self._position_receipt
        if receipt is None or not 0 < self._position_cut < after <= target:
            return None
        cut, (previous, _), prefix, index = receipt
        if (cut != self._position_cut or index is not self._position_index
                or prefix != self.journal._prefix_hashes[cut]
                or self._projection_files() != self._projection_stamp):
            return None
        current, _ = self._position_files()
        if (previous[0] != current[0]
                or any(old[:2] != new[:2] for old, new in zip(previous[1:], current[1:]))):
            return None
        return cut

    def _publish_delta(self, view, after):
        if not hasattr(select, 'kqueue') or self.binding['phase'] != 'READY':
            return
        current_index = self._position_index is self._indexed_generation and self._artifacts_unchanged()
        position_lagging = 0 < self._position_cut < after <= view['cut']
        lag_cut = None
        if self._position_cut != after or not current_index:
            lag_cut = self._position_lag_cut(after, view['cut']) if current_index else None
            if lag_cut is None:
                # A changed capability retains the full recovery path.
                self._reset_positions()
                view = self._view()
            else:
                # A durable projection can legally get ahead of its position
                # receipt. Read the missing suffix from the certified cut.
                view = self._view(view['cut'], after=lag_cut)
        generation = self._position_index
        files = self._position_files()
        self._arm_position_generation(view, confirm_new=True)
        if self._position_index is not generation:
            # An artifact changed while the suffix was being read. A new
            # generation cannot publish from that suffix alone.
            view = self._view()
            files = self._position_files()
            self._arm_position_generation(view, confirm_new=True)
        if position_lagging:
            # The recovery reads may span a competing file change.
            # Use the original readers again before publishing this generation.
            self._view(view['cut'], after=view['cut'])
            if self._projection_files() != self._projection_stamp:
                self._reset_positions()
                return
        if files == self._position_files():
            try:
                self._publish_positions(view, files)
            except (KeyError, ProjectionPending):
                self._position_dirty = True
                self._position_receipt = None

    @reads_trace_v2
    def ensure_projected(self, *, cut=None):
        """Return the existing verified cut, catching up only lagging consumers."""
        with self.journal._mutex:
            target = len(self.journal._rows) if cut is None else cut
            if type(target) is not int or not 0 <= target <= len(self.journal._rows):
                raise ProjectionHeldError('JOURNAL_PREFIX_HOLD')
            if self._fold_cut is None or self._fold_cut < target:
                return self.replay(cut=cut)
            try:
                offsets = self._checked_offsets()
                if min(offsets.values()) >= target:
                    self._view(target, after=target)
                    return dict(status='CAUGHT_UP', offsets=offsets, event_count=target)
            except (ProjectionPending, sqlite3.OperationalError):
                pass  # replay owns the typed pending/operational-error result
            return self.replay(cut=cut)

    @reads_trace_v2
    def replay(self, *, cut=None, failure_hook=None):
        with self.journal._mutex:
            rows = self.journal._rows
            target = len(rows) if cut is None else cut
            if type(target) is not int or not 0 <= target <= len(rows):
                raise ProjectionHeldError('JOURNAL_PREFIX_HOLD')
            try:
                offsets = self._checked_offsets()
                start = min(target, min(offsets.values()))
                pending = None
                try:
                    view = self._view(target, after=start)
                except ProjectionPending as exc:
                    pending = exc
                    if exc.seq is None or max(offsets.values()) >= exc.seq:
                        return dict(status='PROJECTION_PENDING', required_cut=target, offsets=offsets, reason=str(exc))
                    view = self._view(exc.seq - 1, after=start)
                self._advance(offsets, view, failure_hook)
                if pending is not None:
                    return dict(status='PROJECTION_PENDING', required_cut=target, offsets=offsets, reason=str(pending))
                if target == len(rows) and (self._position_receipt is None or target != self._position_cut):
                    self._publish_delta(view, start)
                return dict(status='CAUGHT_UP', offsets=offsets, event_count=target)
            except ProjectionPending as exc:
                return dict(status='PROJECTION_PENDING', required_cut=target, offsets=self.offsets(), reason=str(exc))
            except sqlite3.OperationalError as exc:
                if (getattr(exc, 'sqlite_errorcode', 0) & 255) not in (
                        sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_IOERR,
                        sqlite3.SQLITE_FULL, sqlite3.SQLITE_READONLY, sqlite3.SQLITE_CANTOPEN):
                    raise
                try:
                    durable = self.offsets()
                except sqlite3.OperationalError:
                    durable = None
                return dict(status='PROJECTION_PENDING', required_cut=target, offsets=durable, reason=str(exc))

    def receipt_projection_ack(self, commit_ref, *, cut, prefix_sha256):
        """Advance only the original committed cut; an unknown commit never qualifies."""
        with self.journal._mutex:
            from .storage import RECEIPT_COMMIT
            if type(cut) is not int or not 0 < cut <= len(self.journal._rows):
                raise ProjectionHeldError('RECEIPT_COMMIT_UNKNOWN')
            commit = self.journal._rows[cut - 1]
            if commit['kind'] != RECEIPT_COMMIT or commit['event_id'] != commit_ref:
                raise ProjectionHeldError('RECEIPT_COMMIT_UNKNOWN')
            self.journal.committed_ingress_view(cut, prefix_sha256=prefix_sha256, after=cut - 1)
            result=self.replay(cut=cut)
            offsets=result.get('offsets')
            if result.get('status')=='CAUGHT_UP' and (type(offsets) is not dict
                    or set(offsets)!=set(DATABASES) or any(type(v) is not int or v<cut for v in offsets.values())):
                raise ProjectionHeldError('RECEIPT_PROJECTION_CUT_UNCONFIRMED')
            return result

    @reads_trace_v2
    def read_work(self,work_id,*,authorize,required_cut=None):
        """Read three projections at one verified cut. The default requires the current Journal tip."""
        if self.binding['phase']!='READY':raise ProjectionHeldError('MIGRATION_IN_PROGRESS_HOLD')
        with self.journal._mutex:
            before = len(self.journal._rows)
            if authorize(work_id) is not True:raise PermissionError('CURRENT_WORK_VISIBILITY_REQUIRED')
            if len(self.journal._rows) != before:raise ProjectionHeldError('READ_CUT_CHANGED_DURING_AUTHORIZATION')
            offsets = self._checked_offsets()
            at = before if required_cut is None else min(offsets.values())
            if required_cut is not None and (type(required_cut) is not int or not 0 <= required_cut <= before):
                raise ProjectionHeldError('JOURNAL_PREFIX_HOLD')
            if any(offset != at for offset in offsets.values()) or required_cut is not None and at < required_cut:
                raise ProjectionHeldError('PROJECTION_PENDING:PARTIAL_PROJECTION_REPLAY_REQUIRED')
            self._view(at, after=at)
            result = self._read_authorized_work(work_id, authorize)
            if len(self.journal._rows) != before or self._checked_offsets() != offsets:
                raise ProjectionHeldError('READ_CUT_CHANGED_DURING_AUTHORIZATION')
            self._view(at, after=at)
            if result is not None:
                if self._fold_cut == at:
                    state = self._states[work_id]
                else:
                    events = self.journal._semantic_state()['by_work'].get(work_id, ())
                    state = fold_work((r for r in events if r['seq'] <= at), work_id)
                if state['created_event'].get('trace_schema') == V2_SCHEMA:
                    result['current_uncertainty'] = [
                        dict(operation_type=kind, original_call_id=cid, owner_ref=call['owner_ref'],
                             owner_operation_id=call['owner_operation_id'], stage=call['stage'],
                             **({'ambiguous_event_ref': call['ambiguous_owner_event']}
                                if call.get('ambiguous_owner_event') else {}))
                        for kind, cid, call in work_trace.unresolved_operations(state)
                        if call.get('owner_unresolved') or call.get('ambiguous_owner_event')]
                    if state['receipts'].keys() & state['calls'].keys() & state['tools'].keys():
                        result['work']['latest_reconciliation_json'] = canonical(
                            work_trace.current_reconciliations(state))
            closing = self.journal._work_controls.close.get(work_id)
            if result is not None and closing and closing['seq'] <= at:
                result['close_state'] = ('CLOSED' if result['work']['state'] == 'CLOSED' else
                    'CLOSE_PENDING' if closing['kind'] == 'work_close_pending' else 'CLOSE_REQUESTED')
                result['close_generation'] = closing['control']['generation']
            if required_cut is not None and result is not None:
                result['projection_cut'] = at
            return result

    @reads_trace_v2
    def find_related_work(self,work_id,*,authorize):
        with self.journal._mutex:
            result=self.read_work(work_id,authorize=authorize)
            if result is None:return None
            at = len(self.journal._rows)
            with closing(self._connect('relations')) as db:
                edges=[dict(r) for r in db.execute('SELECT * FROM edges WHERE work_id=? OR old_work_id=?',(work_id,work_id))]
            if any(authorize(e['work_id']) is not True or authorize(e['old_work_id']) is not True for e in edges) or authorize(work_id) is not True:raise PermissionError('CURRENT_LINEAGE_VISIBILITY_REQUIRED')
            if len(self.journal._rows) != at or any(offset != at for offset in self._checked_offsets().values()):
                raise ProjectionHeldError('READ_CUT_CHANGED_DURING_AUTHORIZATION')
            self._view(at, after=at)
            return {'work_id':work_id,'gaps':result['gaps'],'edges':edges}

    def close(self):
        with self.journal._mutex:
            self._release_position_handles()
            if self.journal._work_records is self:
                self.journal._work_records = None

    @reads_trace_v2
    def capture_backup(self,destination,*,quiet_reference):
        if not quiet_reference:raise ValueError('QUIET_WRITER_REFERENCE_REQUIRED')
        with self.journal._mutex:
            view=self._view()
            rows=self.journal._rows
            self._verify_prefixes(rows, view)
            if any(v!=view['cut'] for v in self.offsets().values()):raise ProjectionPending('PARTIAL_PROJECTION_REPLAY_REQUIRED')
            self.journal.verify_artifacts(rows)
            for wid in {r['work_id'] for r in view['events'] if r.get('trace_schema')==V2_SCHEMA and r['kind']=='WORK_CREATED'}:
                st=fold_work(view['events'],wid)
                if any(c['stage'] not in {'SUCCESS','FAILED','UNKNOWN'} for c in st['calls'].values()) or any(t['stage']=='DISPATCHED' for t in st['tools'].values()):raise ProjectionHeldError('DRAIN_OR_RECORD_UNKNOWN_BEFORE_BACKUP')
            dest=Path(destination);dest.mkdir(mode=0o700,exist_ok=False)
            raw=(self.journal.root/'events.jsonl').read_bytes()
            if raw!=self._prefix_bytes(rows):raise ProjectionHeldError('JOURNAL_DISK_CUT_MISMATCH')
            durable_publish(dest/'journal/events.jsonl',raw)
            refs={}
            def visit(v):
                if isinstance(v,dict):
                    if {'ref','sha256'}<=v.keys():refs[v['ref']]=v['sha256']
                    for x in v.values():visit(x)
                elif isinstance(v,list):
                    for x in v:visit(x)
            for row in rows:visit(row)
            for ref,h in refs.items():
                data=(self.journal.root/ref).read_bytes()
                if hashlib.sha256(data).hexdigest()!=h:raise ProjectionHeldError('BACKUP_ARTIFACT_HASH_HOLD')
                durable_publish(dest/'journal'/ref,data)
            for name in DATABASES:
                with closing(self._connect(name)) as source,closing(sqlite3.connect(dest/self.paths[name].name)) as target:source.backup(target)
            if self.output_records is not None:
                self.output_records.require_readers();self.output_records.verify()
                with closing(self.output_records._connect()) as source,closing(sqlite3.connect(dest/'output.sqlite')) as target:source.backup(target)
                os.chmod(dest/'output.sqlite',0o600)
            receipt=dict(schema='work-backup.v2',cut=len(rows),prefix_sha256=hashlib.sha256(raw).hexdigest(),artifacts=refs,binding=self.binding,quiet_reference=quiet_reference,offsets=self.offsets())
            lock_stat = os.fstat(self.journal._writer.fileno())
            receipt['origin_writer'] = [lock_stat.st_dev, lock_stat.st_ino]
            receipt['files']={str(p.relative_to(dest)):hashlib.sha256(p.read_bytes()).hexdigest() for p in dest.rglob('*') if p.is_file()}
            durable_publish(dest/'BACKUP_MANIFEST.json',(canonical(receipt)+'\n').encode());return receipt

    @classmethod
    @reads_trace_v2
    def restore_backup(cls,backup,destination,*,restore_id,exclusion_verifier):
        backup=Path(backup);receipt=json.loads((backup/'BACKUP_MANIFEST.json').read_text());dest=Path(destination)
        if not restore_id:raise ProjectionHeldError('NEW_ISOLATED_RESTORE_ROOT_REQUIRED')
        if receipt.get('owners') or receipt['binding']['active_root'] != receipt['binding']['origin_root']:
            raise ProjectionHeldError('MULTI_OWNER_RELOCATION_REQUIRES_RESOURCE_EXCLUSION')
        if 'output.sqlite' in receipt['files']:
            # Body identity pins its original stream/root. A future qualified
            # relocation must move that Owner; never silently omit the body DB.
            raise ProjectionHeldError('OUTPUT_ORIGINAL_ROOT_RELOCATION_REQUIRED')
        for name,h in receipt['files'].items():
            if Path(name).is_absolute() or '..' in Path(name).parts or hashlib.sha256((backup/name).read_bytes()).hexdigest()!=h:raise ProjectionHeldError('BACKUP_FILE_HASH_HOLD')
        if exclusion_verifier(copy.deepcopy(receipt)) is not True:raise PermissionError('ORIGINAL_WRITER_EXCLUSION_REQUIRED')
        from xcsoa_runtime.evidence.l1.schema_recovery import relocate_work_backup
        from .storage import BUDGET_KINDS, CALL_CLAIM_KINDS
        raw = (backup/'journal/events.jsonl').read_bytes()
        if hashlib.sha256(raw).hexdigest() != receipt['prefix_sha256']:
            raise ProjectionHeldError('RESTORE_CUT_HASH_HOLD')
        rows = [json.loads(line) for line in raw.splitlines()]
        if any(row.get('required_schema') == INGRESS_SCHEMA for row in rows):
            raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{INGRESS_SCHEMA}:relocation writer')
        if any(row['kind'] in BUDGET_KINDS or row['kind'] in CALL_CLAIM_KINDS for row in rows):
            raise ProjectionHeldError('ORIGINAL_RESOURCE_GRANTS_REQUIRE_BOUND_OWNER')
        for wid in {r['work_id'] for r in rows if r['kind'] == 'WORK_CREATED' and r.get('trace_schema') == V2_SCHEMA}:
            if any(work_trace.unresolved_operations(fold_work(rows, wid))):
                raise ProjectionHeldError('ORIGINAL_RESOURCE_GRANTS_UNRESOLVED')
        require_work_record_readers(cls)
        return relocate_work_backup(cls, backup, dest, receipt, restore_id, raw)

    @classmethod
    def migrate_v1(cls,legacy,destination,*,candidate_label,migration_ref,failure_hook=None):
        if not migration_ref:raise ValueError('EXPLICIT_ISOLATED_MIGRATION_REQUIRED')
        with legacy.journal._mutex:
            rows=legacy.journal.rows;legacy._verify_prefixes(rows)
            if any(v!=len(rows) for v in legacy.offsets().values()):raise ProjectionHeldError('V1_CUT_NOT_CAUGHT_UP')
            manifest=json.loads(legacy.manifest_path.read_text())
            if manifest.get('schema')!=SCHEMA:raise ProjectionHeldError('EXACT_V1_MANIFEST_REQUIRED')
            # Verify every original table and derived row before the new version.
            for name in DATABASES:
                with closing(legacy._connect(name)) as db,closing(sqlite3.connect(':memory:')) as expected:
                    expected.row_factory=sqlite3.Row;expected.executescript(COMMON+TABLES[name])
                    if db.execute('PRAGMA user_version').fetchone()[0]!=1 or _structure(db)!=_structure(expected):raise ProjectionHeldError('EXACT_V1_SCHEMA_REQUIRED')
                    for i,row in enumerate(rows):legacy._apply(expected,name,row,rows[:i+1])
                    for table in {'records':['works','trace_index'],'gaps':['gaps'],'relations':['edges']}[name]:
                        if sorted(canonical(tuple(x)) for x in db.execute('SELECT * FROM '+table))!=sorted(canonical(tuple(x)) for x in expected.execute('SELECT * FROM '+table)):raise ProjectionHeldError('V1_CONTENT_HOLD')
            backup=Path(destination).parent/('v1-backup-'+uuid.uuid4().hex);backup.mkdir(mode=0o700)
            for name in DATABASES:
                with closing(legacy._connect(name)) as db,closing(sqlite3.connect(backup/legacy.paths[name].name)) as target:db.backup(target)
            durable_publish(backup/'MANIFEST.json',canonical(manifest).encode())
            legacy.journal.event('WORK_STORAGE_MIGRATION_STARTED',migration_ref=migration_ref,source_schema=SCHEMA,source_manifest_sha256=digest(manifest),cut=len(rows),prefix_sha256=hashlib.sha256(cls._prefix_bytes(rows)).hexdigest(),backup_ref=str(backup),backup_files={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in backup.iterdir() if p.is_file()})
            target=cls(destination,legacy.journal,candidate_label=candidate_label,_migration_ref=migration_ref);target.replay(failure_hook=failure_hook)
            target._finish_migration(migration_ref);return target


    def _finish_migration(self,migration_ref):
        with self.journal._mutex:
            self._verify_prefixes(self.journal.rows)
            if any(v!=len(self.journal.rows) for v in self.offsets().values()):raise ProjectionHeldError('MIGRATION_CUT_INCOMPLETE')
            ready=dict(self.binding,phase='READY')
            durable_publish(self.manifest_path,(canonical(ready)+'\n').encode(),replace=True);self.binding=ready
            self.journal.event('WORK_STORAGE_MIGRATION_COMPLETED',event_id='migration-complete:'+migration_ref,migration_ref=migration_ref,target_schema=V2);self.replay()

    @classmethod
    def resume_migration(cls,root,journal,*,candidate_label,migration_ref):
        with journal._mutex:
            started=[r for r in journal.rows if r['kind']=='WORK_STORAGE_MIGRATION_STARTED' and r['migration_ref']==migration_ref]
            if len(started)!=1:raise ProjectionHeldError('EXACT_MIGRATION_START_REQUIRED')
            entry=started[0]
            if hashlib.sha256(cls._prefix_bytes(journal.rows[:entry['cut']])).hexdigest()!=entry['prefix_sha256']:raise ProjectionHeldError('MIGRATION_SOURCE_PREFIX_HOLD')
            for name,h in entry['backup_files'].items():
                if Path(name).name!=name or hashlib.sha256((Path(entry['backup_ref'])/name).read_bytes()).hexdigest()!=h:raise ProjectionHeldError('MIGRATION_BACKUP_HASH_HOLD')
            target=cls(root,journal,candidate_label=candidate_label,_migration_ref=migration_ref)
            target.replay();target._finish_migration(migration_ref);return target


_RECEIPT_RECORD_READERS=tuple((WorkRecordsV2,m) for m in
    (WorkRecordsV2._validate_journal,WorkRecordsV2._expected,WorkRecordsV2._apply,
     WorkRecordsV2.replay,WorkRecordsV2.read_work,WorkRecordsV2.receipt_projection_ack))

_OUTPUT_RECORD_READERS=tuple((n,getattr(WorkRecordsV2,n)) for n in
    ('open_output_records','read_output','_validate_journal','replay'))

_TRACE_READER_NAMES = ('_validate_journal', '_expected', '_apply', 'replay', 'ensure_projected',
                       'read_work', 'find_related_work', 'capture_backup', 'restore_backup')
_RELOCATION_READERS = tuple(
    (name, getattr(method, '__func__', method))
    for name in _TRACE_READER_NAMES for method in (getattr(WorkRecordsV2, name),))
