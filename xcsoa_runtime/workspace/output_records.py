"""The original DR15 Output Owner: one independently bound SQLite body store.

Output bytes are facts, not business acceptance. The immutable pending link is
committed in the same SQLite transaction as its body. Journal convergence is a
separate operation; this module never invokes a model, transport or tool.
"""
import copy
import hashlib
import json
import os
import sqlite3
from contextlib import closing

from .storage import canonical, digest, sync_directory, UnsupportedSchema, _history_meter, _require_output_readers


OUTPUT_SCHEMA = 'OUTPUT_SQLITE_V1'
PENDING_SCHEMA = 'OUTPUT_PENDING_LINK_V1'
RETENTION_POLICY = 'SUCCESS_ONLY_OTHERWISE_HASH_AND_COUNTS'
IDENTITY_FIELDS = frozenset(('kind', 'scope_ref', 'origin_stream', 'work_id',
    'work_revision', 'call_ref', 'part', 'version', 'channel', 'goal_ref'))
DDL = '''
CREATE TABLE output_binding (singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 binding_json TEXT NOT NULL);
CREATE TABLE output_parts (output_id TEXT PRIMARY KEY, identity_json TEXT NOT NULL,
 body_state TEXT NOT NULL CHECK(body_state IN ('VISIBLE','METADATA_ONLY')),
 body_sha256 TEXT NOT NULL, body_bytes INTEGER CHECK(body_bytes IS NULL OR body_bytes>=0),
 body BLOB, pending_json TEXT NOT NULL, pending_sha256 TEXT NOT NULL,
 CHECK((body_state='VISIBLE' AND body IS NOT NULL) OR
       (body_state='METADATA_ONLY' AND body IS NULL)));
PRAGMA user_version=1;
'''


BACKGROUND_DDL = """CREATE TABLE background_derived (
    output_id TEXT PRIMARY KEY, job_json TEXT NOT NULL, trace_ref TEXT NOT NULL,
    body BLOB NOT NULL, body_sha256 TEXT NOT NULL)"""


class OutputHeldError(ValueError):
    """An original output fact cannot be replaced or inferred."""


def _sha(value):
    return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def validate_output_identity(identity):
    if (type(identity) is not dict or set(identity) != IDENTITY_FIELDS
            or identity['kind'] != 'FOREGROUND' or not _sha(identity['scope_ref'])
            or any(type(identity[k]) is not str or not 1 <= len(identity[k]) <= 1024
                   for k in ('origin_stream', 'work_id', 'call_ref', 'channel'))
            or any(type(identity[k]) is not int or identity[k] < 1
                   for k in ('work_revision', 'version'))
            or type(identity['part']) is not int or identity['part'] < 0):
        raise OutputHeldError('OUTPUT_IDENTITY_REQUIRED')
    goal = identity['goal_ref']
    if (type(goal) is not dict or set(goal) != {'artifact', 'pointer', 'value_sha256'}
            or goal['pointer'] != '/snapshot/goal' or not _sha(goal['value_sha256'])
            or type(goal['artifact']) is not dict or set(goal['artifact']) != {'ref','sha256'}
            or type(goal['artifact']['ref']) is not str or not goal['artifact']['ref']
            or not _sha(goal['artifact']['sha256'])):
        raise OutputHeldError('OUTPUT_GOAL_REFERENCE_REQUIRED')
    return digest([OUTPUT_SCHEMA, identity])


def validate_pending_link(link):
    required = {'schema','output_id','identity','body_state','body_sha256','body_bytes',
                'body_fact','attempt_attribution','retention_policy'}
    if (type(link) is not dict or set(link) != required or link['schema'] != PENDING_SCHEMA
            or link['output_id'] != validate_output_identity(link['identity'])
            or link['body_state'] not in ('VISIBLE','METADATA_ONLY')
            or not _sha(link['body_sha256'])
            or link['body_bytes'] is not None and
               (type(link['body_bytes']) is not int or link['body_bytes'] < 0)
            or link['body_state']=='VISIBLE' and link['body_bytes'] is None
            or link['retention_policy'] != RETENTION_POLICY):
        raise OutputHeldError('OUTPUT_PENDING_LINK_INVALID')
    fact = link['body_fact']; attribution = link['attempt_attribution']
    if (type(fact) is not dict or set(fact) != {'kind','event_ref','event_sha256'}
            or fact['kind'] not in ('CAPTURED_FINAL','OWNER_WITHHELD_METADATA')
            or type(fact['event_ref']) is not str or not fact['event_ref']
            or not _sha(fact['event_sha256'])
            or type(attribution) is not dict
            or set(attribution) != {'status','receipt_key','commit_ref','envelope_sha256'}
            or attribution['status'] not in ('QUALIFIED','UNKNOWN')):
        raise OutputHeldError('OUTPUT_FACT_FACETS_REQUIRED')
    if attribution['status'] == 'QUALIFIED':
        if (not _sha(attribution['receipt_key']) or not _sha(attribution['envelope_sha256'])
                or type(attribution['commit_ref']) is not str or not attribution['commit_ref']):
            raise OutputHeldError('OUTPUT_ATTEMPT_ATTRIBUTION_INVALID')
    elif any(attribution[k] is not None for k in ('receipt_key','commit_ref','envelope_sha256')):
        raise OutputHeldError('OUTPUT_UNKNOWN_ATTRIBUTION_NOT_EMPTY')
    if ((link['body_state'] == 'VISIBLE') != (fact['kind'] == 'CAPTURED_FINAL')):
        raise OutputHeldError('OUTPUT_BODY_FACT_STATE_CONFLICT')
    return link


def _structure(db):
    return tuple(tuple(row) for row in db.execute(
        "SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name"))


class OutputRecords:
    """A body authority bound to the existing WorkRecords stream and root.

The schema does not contain a success flag or a second task/receipt ledger.
Readers validate the immutable body, provenance and pending link before a new
writer is enabled. SQLite FULL acknowledgement is not a power-loss test claim.
"""
    def __init__(self, store, *, create=False):
        from .work_records import WorkRecordsV2
        if type(store) is not WorkRecordsV2 or store.journal._work_records is not store:
            raise OutputHeldError('ORIGINAL_OUTPUT_SCOPE_OWNER_REQUIRED')
        self.store = store; self.journal = store.journal
        self.path = store.root/'output.sqlite'
        self.binding = dict(schema=OUTPUT_SCHEMA, origin_stream=store.binding['stream_id'],
            origin_root=store.binding['origin_root'], active_root=store.binding['active_root'],
            journal_root=store.binding['journal_root'], retention_policy=RETENTION_POLICY,
            body_owner='DR15_ORIGINAL_OUTPUT', journal_owner='workspace.Journal')
        with self.journal._mutex:
            self._require_path(allow_missing=create)
            fresh = not self.path.exists()
            if fresh:
                if not create: raise OutputHeldError('OUTPUT_DATABASE_REQUIRED')
                fd = os.open(self.path, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600)
                os.close(fd)
                with closing(self._connect()) as db:
                    db.executescript('BEGIN IMMEDIATE;'+DDL)
                    db.execute('INSERT INTO output_binding VALUES(1,?)', (canonical(self.binding),))
                    db.commit()
                sync_directory(self.path.parent)
            self.verify()

    def _require_path(self, *, allow_missing=False):
        if (any(p.is_symlink() for p in (self.path,*self.path.parents))
                or self.path.exists() and (not self.path.is_file() or self.path.stat().st_nlink != 1)):
            raise OutputHeldError('OUTPUT_DATABASE_SUBSTITUTION_HOLD')
        if not allow_missing and not self.path.exists():
            raise OutputHeldError('OUTPUT_DATABASE_REQUIRED')

    def _connect(self):
        self._require_path()
        db = sqlite3.connect(str(self.path), timeout=5)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA synchronous=FULL')
        db.execute('PRAGMA foreign_keys=ON')
        return db

    def _verify_binding(self, db):
        with closing(sqlite3.connect(':memory:')) as expected:
            expected.executescript(DDL)
            structure = _structure(db)
            if any(kind == 'table' and name == 'background_derived' for kind, name, _ in structure):
                expected.execute(BACKGROUND_DDL)
            if db.execute('PRAGMA user_version').fetchone()[0] != 1 or structure != _structure(expected):
                raise OutputHeldError('OUTPUT_SCHEMA_HOLD')
        rows = db.execute('SELECT binding_json FROM output_binding').fetchall()
        if len(rows) != 1 or rows[0][0] != canonical(self.binding):
            raise OutputHeldError('OUTPUT_ORIGINAL_STREAM_ROOT_MISMATCH')

    def _origin_events(self, work_id):
        # Cold, metered history keeps the original full replay and IO charges.
        if _history_meter.get() is not None:
            return self.journal.committed_ingress_view()['events']
        return self.journal._borrow_work_events(work_id)

    def _verify_origin(self, link, body, events, original_input=None):
        identity = link['identity']
        if identity['origin_stream'] != self.binding['origin_stream']:
            raise OutputHeldError('OUTPUT_ORIGINAL_STREAM_ROOT_MISMATCH')
        by_id = {e['event_id']:e for e in events}
        fact = link['body_fact']; event = by_id.get(fact['event_ref'])
        if (event is None or digest(event) != fact['event_sha256']
                or event.get('work_id') != identity['work_id']):
            raise OutputHeldError('OUTPUT_ORIGIN_FACT_REQUIRED')
        created = [e for e in events if e['kind'] == 'WORK_CREATED'
                   and e.get('work_id') == identity['work_id']]
        if len(created) != 1 or created[0].get('scope_ref') != identity['scope_ref']:
            raise OutputHeldError('OUTPUT_SCOPE_BINDING_MISMATCH')
        goal = identity['goal_ref']
        if original_input is None:
            original_input = self.journal._ingress_artifact(goal['artifact'])
        snapshot = original_input.get('snapshot') if type(original_input) is dict else None
        if (type(snapshot) is not dict or snapshot.get('work_id') != identity['work_id']
                or snapshot.get('revision') != identity['work_revision']
                or digest(snapshot.get('goal')) != goal['value_sha256']):
            raise OutputHeldError('OUTPUT_GOAL_BINDING_MISMATCH')
        starts = [e for e in events if e['kind'] == 'model_start'
                  and e.get('work_id') == identity['work_id'] and e.get('revision') == identity['work_revision']
                  and e.get('input') == goal['artifact'] and e['seq'] < event['seq']]
        contexts = [e for e in events if e['kind'] == 'CONTEXT_COMPILED'
                    and e.get('work_id') == identity['work_id'] and e.get('projection_ref') == goal['artifact']['ref']]
        attempts = [e for e in events if e['kind'] == 'MODEL_ATTEMPTED'
                    and e.get('work_id') == identity['work_id'] and e.get('work_revision') == identity['work_revision']
                    and e.get('model_call_id') == identity['call_ref']]
        if (len(starts) != 1 or len(contexts) != 1 or len(attempts) != 1
                or (attempts[0]['context_id'], attempts[0]['context_revision']) !=
                   (contexts[0]['context_id'], contexts[0]['context_revision'])
                or not starts[0]['seq'] < attempts[0]['seq'] < event['seq']):
            raise OutputHeldError('OUTPUT_ORIGINAL_CALL_REQUIRED')
        if link['body_state'] == 'VISIBLE':
            if (event['kind'] != 'captured_result' or event.get('revision') != identity['work_revision']
                    or type(event.get('value')) is not dict or event['value'].get('kind') != 'final'
                    or type(event['value'].get('answer')) is not str
                    or event['value']['answer'].encode('utf-8') != body):
                raise OutputHeldError('OUTPUT_VISIBLE_BODY_MISMATCH')
            # A final body belongs to the call whose model_end precedes this
            # capture, not any earlier successful call in the same revision.
            # Use the capture's historical source cut so later attempts do not
            # invalidate already-saved facts during cold link recovery.
            ends=[e for e in events if e['kind']=='model_end'
                  and e.get('work_id')==identity['work_id']
                  and e.get('revision')==identity['work_revision'] and e['seq']<event['seq']]
            if (not ends or not attempts[0]['seq']<ends[-1]['seq']
                    or ends[-1].get('output',{}).get('ref')!='model_outputs/'+identity['work_id']+'-'+str(starts[0].get('call_number'))+'.json'
                    or ends[-1].get('provider_evidence',{}).get('attempt_evidence_ref')!=identity['call_ref']):
                raise OutputHeldError('OUTPUT_ORIGINAL_CALL_REQUIRED')
        else:
            if (event['kind'] != 'MODEL_TERMINAL' or event.get('status') == 'SUCCESS'
                    or event.get('model_call_id')!=identity['call_ref']):
                raise OutputHeldError('OUTPUT_WITHHELD_FACT_REQUIRED')
            references=[r for r in self.journal.receipt_view().values()
                        if r['commit'] is not None and r['plan_row']['plan']['artifact']['ref']==event.get('provider_receipt_ref')]
            if len(references)!=1:raise OutputHeldError('OUTPUT_WITHHELD_FACT_REQUIRED')
            stream=references[0]['plan_row']['plan']['envelope']['evidence'].get('receipt',{}).get('stream_evidence',{})
            chars=stream.get('accumulated_visible_chars')
            if (stream.get('visible_text_policy')!=RETENTION_POLICY
                    or stream.get('accumulated_visible_sha256')!=link['body_sha256']
                    or type(chars) is not int or chars<0
                    or link['body_bytes']!=(0 if chars==0 else None)):
                raise OutputHeldError('OUTPUT_WITHHELD_COUNTS_UNQUALIFIED')
        attribution = link['attempt_attribution']
        if attribution['status'] == 'QUALIFIED':
            receipt = self.journal.receipt_view(attribution['receipt_key'])
            if receipt is None or receipt['commit'] is None:
                raise OutputHeldError('OUTPUT_ORIGINAL_RECEIPT_REQUIRED')
            envelope = receipt['plan_row']['plan']['envelope']; corr = envelope['correlation']
            if (receipt['commit']['event_id'] != attribution['commit_ref']
                    or digest(envelope) != attribution['envelope_sha256'] or envelope['stage'] != 'TERMINAL'
                    or (corr['work_id'],corr['work_revision'],corr['model_call_id']) !=
                       (identity['work_id'],identity['work_revision'],identity['call_ref'])
                    or link['body_state'] == 'VISIBLE' and
                       (envelope['evidence'].get('returned') is not True
                        or envelope['evidence'].get('receipt',{}).get('status') != 'SUCCESS')):
                raise OutputHeldError('OUTPUT_ORIGINAL_RECEIPT_MISMATCH')

    def _decode(self, row, events=None, original_input=None, *, by_work=None):
        link = json.loads(row['pending_json']); validate_pending_link(link)
        body = bytes(row['body']) if row['body'] is not None else None
        if (row['output_id'] != link['output_id'] or row['identity_json'] != canonical(link['identity'])
                or row['pending_json'] != canonical(link) or row['pending_sha256'] != digest(link)
                or any(row[k] != link[k] for k in ('body_state','body_sha256','body_bytes'))
                or body is not None and (digest(body) != row['body_sha256'] or len(body) != row['body_bytes'])
                or (body is not None) != (link['body_state'] == 'VISIBLE')):
            raise OutputHeldError('OUTPUT_IMMUTABLE_BODY_LINK_MISMATCH')
        if by_work is not None:
            events = by_work.get(link['identity']['work_id'], ())
        elif events is None:
            events = self._origin_events(link['identity']['work_id'])
        self._verify_origin(link, body, events, original_input)
        return link, body

    def _verified_parts(self, db):
        _require_output_readers(self.journal)
        self._verify_binding(db)
        by_work = None
        if _history_meter.get() is None:
            events = self.journal._borrow_committed_view()['events']
            semantic = self.journal._semantic
            if semantic is not None and semantic['events'] is events:
                # Every origin criterion in _verify_origin is scoped to this
                # Work. Keep the same verified cut and borrow its existing index.
                by_work = semantic['by_work']
        else:
            events = self.journal.committed_ingress_view()['events']
        for row in db.execute('SELECT * FROM output_parts ORDER BY output_id'):
            yield self._decode(row, events, by_work=by_work)[0]

    def verify(self):
        with self.journal._mutex, closing(self._connect()) as db:
            for _ in self._verified_parts(db):
                pass
        return dict(schema=OUTPUT_SCHEMA, status='VERIFIED', binding=copy.deepcopy(self.binding))

    def save(self, *, identity, body, body_fact, attempt_attribution,
             body_sha256=None, body_bytes=None, failure_hook=None):
        """Save an original body fact; failure metadata never retains plaintext."""
        self.require_readers()
        identity = json.loads(canonical(identity)); output_id = validate_output_identity(identity)
        if body is not None:
            if type(body) is not str: raise OutputHeldError('OUTPUT_TEXT_REQUIRED')
            raw = body.encode('utf-8')
            if len(raw) > 8*1024*1024: raise OutputHeldError('OUTPUT_BODY_LIMIT')
            actual_sha, actual_bytes = digest(raw), len(raw)
            if ((body_sha256 is not None and body_sha256 != actual_sha)
                    or (body_bytes is not None and (type(body_bytes) is not int or body_bytes != actual_bytes))):
                raise OutputHeldError('OUTPUT_BODY_HASH_MISMATCH')
            state = 'VISIBLE'; body_sha256 = actual_sha; body_bytes = actual_bytes
        else:
            raw = None; state = 'METADATA_ONLY'
        link = dict(schema=PENDING_SCHEMA,output_id=output_id,identity=identity,body_state=state,
            body_sha256=body_sha256,body_bytes=body_bytes,body_fact=copy.deepcopy(body_fact),
            attempt_attribution=copy.deepcopy(attempt_attribution),retention_policy=RETENTION_POLICY)
        validate_pending_link(link)
        with self.journal._mutex, closing(self._connect()) as db:
            self._verify_binding(db)
            events = self._origin_events(identity['work_id'])
            self._verify_origin(link, raw, events)
            db.execute('BEGIN IMMEDIATE')
            try:
                previous = db.execute('SELECT * FROM output_parts WHERE output_id=?',(output_id,)).fetchone()
                if previous is not None:
                    old_link, old_body = self._decode(previous, events)
                    if canonical(old_link) != canonical(link) or old_body != raw:
                        raise OutputHeldError('OUTPUT_IDENTITY_CONTENT_CONFLICT')
                    db.rollback()
                    return self._ack(link, replayed=True)
                if failure_hook: failure_hook('before_body_save')
                db.execute('INSERT INTO output_parts VALUES(?,?,?,?,?,?,?,?)',
                    (output_id,canonical(identity),state,body_sha256,body_bytes,raw,canonical(link),digest(link)))
                if failure_hook: failure_hook('before_body_commit')
                db.commit()
            except BaseException:
                db.rollback(); raise
            if failure_hook: failure_hook('after_body_commit')
            sync_directory(self.path.parent)
            if failure_hook: failure_hook('after_body_ack')
            return self._ack(link, replayed=False)

    @staticmethod
    def _ack(link, *, replayed):
        return dict(schema=OUTPUT_SCHEMA,output_id=link['output_id'],pending_link=copy.deepcopy(link),
            pending_link_sha256=digest(link),status='IDENTICAL_REPLAY' if replayed else 'BODY_DURABLE',
            body_fact=link['body_state'],attempt_attribution=link['attempt_attribution']['status'],
            durability_qualification='SQLITE_FULL_COMMIT_ACK',power_loss_tested=False,
            business_completion='NOT_EVALUATED')

    def save_background(self, call, body, trace):
        """A non-public body is inaccessible to the foreground output readers."""
        call.check()
        observed = call.provider.budget.refresh()['observations'].get(trace.get('reservation_ref'))
        receipt = observed['observation']['receipt'] if observed else {}
        expected = self.journal._event_ids.get(trace.get('event_id'))
        if (self.store.output_records is not self or self.journal is not call.runtime.controller.journal
                or expected != trace or trace.get('kind') != 'background_inference_completed'
                or trace.get('identity') != call.identity.as_dict() or not isinstance(body, str)
                or trace.get('receipt_sha256') != digest(receipt) or receipt.get('partial_visible_output') != body
                or trace.get('body_sha256') != hashlib.sha256(body.encode()).hexdigest()):
            raise OutputHeldError('BACKGROUND_ORIGINAL_RESULT_REQUIRED')
        output_id = digest(['BACKGROUND_DERIVED_V1', call.identity.as_dict()])
        with closing(self._connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            self._verify_binding(db)
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='background_derived'").fetchone():
                db.execute(BACKGROUND_DDL)
            values = (output_id, canonical(call.identity.as_dict()), trace['event_id'], body.encode(), trace['body_sha256'])
            old = db.execute('SELECT * FROM background_derived WHERE output_id=?', (output_id,)).fetchone()
            if old is None:
                db.execute('INSERT INTO background_derived VALUES (?,?,?,?,?)', values)
            elif tuple(old) != values:
                raise OutputHeldError('BACKGROUND_RESULT_CONFLICT')
        return dict(schema='BACKGROUND_DERIVED_V1', output_id=output_id, body_sha256=values[-1])

    def read_background(self, runtime, identity):
        runtime.require_background_identity(identity)
        if runtime.controller.journal is not self.journal:
            raise OutputHeldError('BACKGROUND_OUTPUT_SCOPE')
        output_id = digest(['BACKGROUND_DERIVED_V1', identity.as_dict()])
        with closing(self._connect()) as db:
            self._verify_binding(db)
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='background_derived'").fetchone():
                raise OutputHeldError('BACKGROUND_OUTPUT_NOT_DURABLE')
            row = db.execute('SELECT * FROM background_derived WHERE output_id=?', (output_id,)).fetchone()
        trace = self.journal._event_ids.get(row['trace_ref']) if row is not None else None
        if (not trace or trace.get('kind') != 'background_inference_completed'
                or trace.get('body_sha256') != row['body_sha256'] or trace.get('identity') != identity.as_dict()
                or row is None or row['job_json'] != canonical(identity.as_dict())
                or hashlib.sha256(row['body']).hexdigest() != row['body_sha256']):
            raise OutputHeldError('BACKGROUND_OUTPUT_INTEGRITY')
        runtime.require_background_identity(identity)
        return row['body'].decode()

    def pending_links(self):
        self.require_readers()
        with self.journal._mutex, closing(self._connect()) as db:
            return tuple(self._verified_parts(db))

    def read_pending(self, output_id):
        self.require_readers()
        with self.journal._mutex, closing(self._connect()) as db:
            self._verify_binding(db)
            row = db.execute('SELECT * FROM output_parts WHERE output_id=?',(output_id,)).fetchone()
            if row is None: raise OutputHeldError('OUTPUT_NOT_DURABLE')
            link, _ = self._decode(row)
            return copy.deepcopy(link)

    def _history_disclosure_input(self, link, events, logical):
        """When the original P3 recorded a final Wire, authorize its actual selected sources."""
        ident = link['identity']
        ends = [r for r in events if r['kind'] == 'model_end' and r.get('work_id') == ident['work_id']
                and r.get('revision') == ident['work_revision']
                and r.get('provider_evidence', {}).get('attempt_evidence_ref') == ident['call_ref']]
        if len(ends) != 1:
            raise OutputHeldError('OUTPUT_ORIGINAL_CALL_REQUIRED')
        end = ends[0]
        wire = end['provider_evidence'].get('final_wire')
        if wire is None:
            return logical
        actual = wire['actual_ref']
        publications = [r['artifact'] for r in events if r['kind'] == 'artifact_published'
                        and r['seq'] < end['seq']
                        and r['artifact']['ref'] == 'final_contexts/' + actual.split(':')[1] + '.json']
        if len(publications) != 1:
            raise OutputHeldError('OUTPUT_FINAL_INPUT_REQUIRED')
        request = self.journal._ingress_artifact(publications[0])
        final = request['final_context']
        if (final['actual_ref'] != actual or final['work_id'] != ident['work_id']
                or final['work_revision'] != ident['work_revision']
                or wire['correlation']['model_call_id'] != ident['call_ref']
                or final['context_hash'] != wire['context_hash']
                or final['serialized_body_sha256'] != wire['serialized_body_sha256']
                or canonical(request['context_projection']['dependencies']) != canonical(wire['source_readset'])
                or canonical(final['source_readset']) != canonical(wire['source_readset'])
                or request['snapshot']['goal'] != logical['snapshot']['goal']):
            raise OutputHeldError('OUTPUT_FINAL_INPUT_MISMATCH')
        return request

    def read_linked_history(self, row, events, *, authorize, authorize_sources, meter, metadata_only=False):
        """Read a committed part and its input in one authorized, metered window."""
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        if meter is None or meter is not current_source_read_meter():
            raise OutputHeldError('CURRENT_HISTORY_READ_WINDOW_REQUIRED')
        self.require_readers()
        link = row['pending_link']
        identity = link['identity']
        wid = identity['work_id']
        goal_ref = identity['goal_ref']
        def check():
            meter.check()
            if authorize(wid) is not True:
                raise PermissionError('CURRENT_OUTPUT_VISIBILITY_REQUIRED')
        check()
        artifact = goal_ref['artifact']
        path = self.journal.root / artifact['ref']
        if path.parent != self.journal.root/'model_inputs' or path.parent.is_symlink():
            raise OutputHeldError('OUTPUT_GOAL_REFERENCE_REQUIRED')
        from .storage import _proof_bytes
        raw = _proof_bytes(path)
        if digest(raw) != artifact['sha256']:
            raise OutputHeldError('OUTPUT_GOAL_BINDING_MISMATCH')
        model_input = json.loads(raw)
        goal = model_input.get('snapshot', {}).get('goal')
        if not isinstance(goal, str) or not goal.strip() or digest(goal) != goal_ref['value_sha256']:
            raise OutputHeldError('OUTPUT_GOAL_BINDING_MISMATCH')
        check()
        readset = authorize_sources(self._history_disclosure_input(link, events, model_input))
        if not readset:
            raise PermissionError('HISTORICAL_INPUT_SOURCES_UNQUALIFIED')
        if metadata_only:
            check()
            return dict(readset=readset, body_read=False)
        try:
            with closing(self._connect()) as db:
                db.set_progress_handler(meter.progress, 1)
                db.execute('BEGIN')
                self._verify_binding(db)
                args = (link['output_id'],)
                size = db.execute('SELECT length(body) FROM output_parts WHERE output_id=?', args).fetchone()
                if size is None or size[0] != link['body_bytes']:
                    raise OutputHeldError('OUTPUT_IMMUTABLE_BODY_LINK_MISMATCH')
                meter.admit_message('workspace.Output',link['output_id'])
                meter.reserve(size[0])
                saved = db.execute('SELECT * FROM output_parts WHERE output_id=?', args).fetchone()
                meter.cost['sql_rows'] += 2
                meter.cost['body_rows'] += 1
                meter.cost['body_bytes'] += size[0]
                meter.opened_message('workspace.Output',link['output_id'])
                pending, body = self._decode(saved, events, model_input)
                if canonical(pending) != canonical(link) or body is None:
                    raise OutputHeldError('OUTPUT_LINK_BODY_MISMATCH')
        except sqlite3.OperationalError as exc:
            meter.raise_if_meter_interrupted(exc)
            raise
        check()
        return dict(goal=goal, body=body.decode('utf-8'), readset=readset,
                    body_fact=copy.deepcopy(link['body_fact']),
                    attempt_attribution=copy.deepcopy(link['attempt_attribution']))

    def read_body(self, output_id, *, authorize):
        self.require_readers()
        with self.journal._mutex, closing(self._connect()) as db:
            self._verify_binding(db)
            row = db.execute('SELECT * FROM output_parts WHERE output_id=?',(output_id,)).fetchone()
            if row is None: raise OutputHeldError('OUTPUT_NOT_DURABLE')
            identity = json.loads(row['identity_json'])
            if authorize(identity['work_id']) is not True: raise PermissionError('CURRENT_OUTPUT_VISIBILITY_REQUIRED')
            link, body = self._decode(row)
            if body is None: raise OutputHeldError('OUTPUT_METADATA_ONLY')
            if authorize(identity['work_id']) is not True: raise PermissionError('CURRENT_OUTPUT_VISIBILITY_REQUIRED')
            return dict(output_id=output_id,identity=link['identity'],body=body.decode('utf-8'),
                body_sha256=link['body_sha256'],body_fact='VISIBLE',business_completion='NOT_EVALUATED')

    def require_readers(self):
        for name, method in _OUTPUT_READERS:
            actual = getattr(self, name, None)
            if (getattr(actual,'__func__',None) is not method
                    or getattr(OutputRecords,name,None) is not method):
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:output reader:'+name)
        for name, function in _OUTPUT_PURE_READERS:
            if globals().get(name) is not function:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:output pure reader:'+name)
        if (self.journal._work_records is not self.store
                or getattr(self.store,'output_records',None) is not self):
            raise OutputHeldError('ORIGINAL_OUTPUT_SCOPE_OWNER_REQUIRED')


_OUTPUT_READERS = tuple((n,getattr(OutputRecords,n)) for n in
    ('_verify_binding','_verify_origin','_decode','_verified_parts','verify','save','pending_links','read_pending','read_body','require_readers'))
_OUTPUT_PURE_READERS = tuple((n,globals()[n]) for n in
    ('_sha','validate_output_identity','validate_pending_link','_structure'))

OutputRecords._background_readers = (OutputRecords.save_background, OutputRecords.read_background,)
