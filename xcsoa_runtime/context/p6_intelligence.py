"""Bounded, source-bound L2 candidates in the original Runtime/Journal.

No model, listener, ACL, database, Scheduler, formal Task/State or external write.
Rules preserve speaker claims; they do not establish world facts or comprehension.
"""
import copy
from datetime import date
import hashlib
import json
from pathlib import Path
import re

from xcsoa_runtime.workspace.runtime_assembly import RuntimeAssembly
from xcsoa_runtime.context.runtime_sources import RuntimeSources
from xcsoa_runtime.workspace.storage import Journal
from xcsoa_runtime.workspace.storage import canonical
from xcsoa_runtime.workspace.storage import digest

SCHEMA = 'P6_INTELLIGENCE_CHECKPOINT_V1'
RULESET = 'P6_C_EXPLICIT_LEXICAL_V1'
COVERAGE = 'complete_current_messages_in_this_authorized_shard_only'
AXES = {
    'importance': ('HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'),
    'urgency': ('HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'),
    'credibility': ('HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'),
    'sensitivity': ('PUBLIC', 'INTERNAL', 'PRIVATE', 'SENSITIVE', 'UNKNOWN'),
}
MAX_MESSAGES = 256
MAX_MESSAGE_CHARS = 65536
MAX_TOTAL_CHARS = 262144
MAX_CHECKPOINT_BYTES = 4 * MAX_TOTAL_CHARS


def _span(text, start, end):
    return dict(start=start, end=end, unit='unicode_codepoint', text=text[start:end])


def _labels(text, start, end):
    labels = {}
    for axis, allowed in AXES.items():
        matches = list(re.finditer(r'\[' + axis + r'=([^\]]+)\]', text[start:end], re.I))
        evidence = [_span(text, start + m.start(), start + m.end()) for m in matches]
        values = {m.group(1).upper() for m in matches}
        value = next(iter(values)) if len(values) == 1 and values <= set(allowed) else 'UNKNOWN'
        labels[axis] = dict(value=value, basis='DECLARED_NOT_INDEPENDENTLY_VERIFIED' if matches else 'NOT_PROVIDED',
                            conflict=len(values) > 1, evidence=evidence)
    return labels


def extract_candidates(text, anchor, scope_sha, origin=None):
    """Transparent lexical extraction; only an already verified source row calls this."""
    results = []
    topic = dict(status='UNKNOWN', label=None, evidence=None)
    offset = 0
    for raw in text.splitlines(keepends=True):
        line = raw.strip()
        start = offset + len(raw) - len(raw.lstrip())
        end = start + len(line)
        offset += len(raw)
        if not line:
            continue
        tag = re.fullmatch(r'(?:topic|主题)\s*[:：]\s*(.{1,128})', line, re.I)
        if tag:
            topic = dict(status='SPEAKER_DECLARED_LABEL_NOT_FORMAL_TOPIC', label=tag.group(1),
                         evidence=_span(text, start, end))
            continue
        explicit = re.match(r'(fact|inference|intent|quote)\s*:\s*', line, re.I)
        classification = explicit.group(1).lower() if explicit else 'UNCLASSIFIED'
        body_start = start + (explicit.end() if explicit else 0)
        body = text[body_start:end]
        if not body:
            continue
        labels = _labels(text, start, end)
        topic_ref = dict(topic, archived_origin={k: (origin or {}).get(k)
                                                for k in ('thread_id', 'root_id', 'parent_id')})
        kinds = [('STATEMENT', body_start, end, {})]
        # Quotes and unclassified text are inert evidence, not executable intent.
        if classification in ('fact', 'inference', 'intent'):
            for marker, kind in [('task', 'TASK'), ('learning_error', 'LEARNING_ERROR'),
                                 ('error', 'LEARNING_ERROR'), ('change', 'CHANGE')]:
                match = re.search(r'\b' + marker + r'\s*:\s*([^;\n]+)', body, re.I)
                if match:
                    a = body_start + match.start(1); b = body_start + match.end(1)
                    kinds.append((kind, a, b, {}))
            ddl = re.search(r'\bDDL\s*:\s*([^;\n]+)', body, re.I)
            if ddl:
                a = body_start + ddl.start(1); b = body_start + ddl.end(1)
                literal = text[a:b].strip(); normalized = None
                try:
                    if re.fullmatch(r'\d{4}-\d{2}-\d{2}', literal):
                        normalized = date.fromisoformat(literal).isoformat()
                except ValueError:
                    pass
                kinds.append(('DEADLINE', a, b, dict(deadline=dict(literal=literal, date=normalized,
                    timezone='UNKNOWN', resolution='EXPLICIT_DATE_ONLY' if normalized else 'UNRESOLVED'))))
        for kind, a, b, extra in kinds:
            key = digest([scope_sha, anchor['message_ref'], anchor['message_revision'],
                          anchor['content_sha256'], classification, kind, a, b])
            results.append(dict(candidate_id=key, kind=kind, classification=classification,
                text=text[a:b], source=dict(anchor), source_span=_span(text, a, b), topic=copy.deepcopy(topic_ref),
                labels=copy.deepcopy(labels), epistemic_status='SPEAKER_STATEMENT_NOT_WORLD_FACT' if classification == 'fact'
                    else 'QUOTED_EVIDENCE' if classification == 'quote' else 'CANDIDATE_NOT_ESTABLISHED',
                candidate_only=True, permission_effect='NONE', formal_task_state='NOT_APPLIED',
                method=RULESET, **extra))
    return results


class IntelligenceProjection:
    """Borrow original owners. All public reads recheck current scope and coverage."""
    def __init__(self, runtime):
        if (type(runtime) is not RuntimeAssembly or type(runtime.sources) is not RuntimeSources
                or type(runtime.controller.journal) is not Journal):
            raise ValueError('ORIGINAL_RUNTIME_SOURCE_JOURNAL_REQUIRED')
        self.runtime = runtime
        self.sources = runtime.sources
        self.journal = runtime.controller.journal
        self.rules_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        self.state = None
        self.checkpoint_ref = None
        self.blocked = 'NOT_CHECKED'

    def _scope(self, ctx):
        self.runtime.require_context(ctx, 'READ')
        self.sources.require(ctx, 'READ')
        return digest(list(self.sources.scope_key(ctx)))

    def _metadata(self, ctx):
        value = self.sources.message_refs(ctx, 'chat-current')
        if (value.get('coverage') != COVERAGE or value.get('source_ref') != 'chat-current'
                or type(value.get('source_version')) is not int or value['source_version'] < 1
                or type(value.get('rows')) is not list):
            raise ValueError('INCOMPLETE_SOURCE_COVERAGE')
        ids = [r.get('message_ref') for r in value['rows']]
        if (len(ids) != len(set(ids)) or any(type(x) is not str or not x for x in ids)
                or len(ids) > MAX_MESSAGES):
            raise ValueError('INVALID_OR_UNBOUNDED_SOURCE_COVERAGE')
        return value

    def _latest(self, scope):
        rows = [r for r in self.journal.rows if r['kind'] == 'p6_intelligence_checkpoint'
                and r.get('scope_sha256') == scope]
        return rows[-1] if rows else None

    def _hold(self, reason, *, status='HOLD', detail=None):
        self.blocked = reason
        return dict(status=status, reason=reason, detail=detail, candidates=[], summary=[],
                    content_status='NOT_CHECKED', coverage='NOT_ESTABLISHED', permission_effect='NONE',
                    model='NOT_RUN', real_groups='HOLD', registry='NOT_CONNECTED')

    def _read(self, ctx, mid, version):
        row = self.sources.read_message(ctx, 'chat-current', mid)
        if (row is None or row.get('archival_status') != 'STORED' or row.get('source_version') != version
                or type(row.get('message_revision')) is not int or row['message_revision'] < 1
                or type(row.get('content')) is not str or len(row['content']) > MAX_MESSAGE_CHARS
                or hashlib.sha256(row['content'].encode()).hexdigest() != row.get('content_sha256')):
            raise ValueError('SOURCE_ROW_HASH_VERSION_OR_COVERAGE_INVALID')
        anchor = self.sources.reference(ctx, mid)
        if any(anchor.get(k) != row.get(k) for k in
               ('source_ref', 'message_ref', 'source_version', 'message_revision', 'content_sha256')):
            raise ValueError('SOURCE_CHANGED_DURING_READ')
        return row, anchor

    def _response(self, status, *, delta=None, reads=0):
        records = self.state['records']
        candidates = [copy.deepcopy(c) for mid in sorted(records) for c in records[mid]['candidates']]
        # This is an attributed extractive summary, never a model-authored conclusion.
        summary = [dict(text=c['text'], classification=c['classification'], topic=c['topic'],
                        source=c['source'], source_span=c['source_span'], candidate_id=c['candidate_id'])
                   for c in candidates if c['kind'] == 'STATEMENT']
        return dict(status=status, content_status='FOUND' if candidates else 'NO_MATCHES', coverage=COVERAGE,
            scope_sha256=self.state['scope_sha256'], source_version=self.state['source_version'],
            candidates=candidates, summary=summary, delta=delta or dict(added=[], removed=[], changed_messages=[]),
            checkpoint=copy.deepcopy(self.checkpoint_ref), body_read_messages=reads,
            _dependencies=[dict(source_ref='chat-current', source_version=self.state['source_version'], field='metadata'),
                           *[copy.deepcopy(v['anchor']) for v in records.values()]],
            permission_effect='NONE', formal_task_state='NOT_APPLIED', model='NOT_RUN',
            real_groups='HOLD', registry='NOT_CONNECTED', summary_method='ATTRIBUTED_LEXICAL_EXTRACTS')

    def scan(self, ctx, *, budget_messages=128, paused=False):
        with self.runtime.controller.lock:
            try:
                scope = self._scope(ctx)
                if paused:
                    return self._hold('EXPLICIT_PAUSE', status='PAUSED')
                if type(budget_messages) is not int or not 1 <= budget_messages <= MAX_MESSAGES:
                    return self._hold('BUDGET_UNKNOWN_OR_INVALID')
                before = self._metadata(ctx)
                if len(before['rows']) > budget_messages:
                    return self._hold('BUDGET_EXHAUSTED_INCOMPLETE_COVERAGE')
                latest = self._latest(scope)
                if self.state is None and latest:
                    return self._hold('EXPLICIT_RESUME_REQUIRED')
                if self.state and latest and self.checkpoint_ref != {k: latest[k] for k in ('ref','sha256')}:
                    return self._hold('STALE_CHECKPOINT_EXPLICIT_RESUME_REQUIRED')
                if self.state and self.state['scope_sha256'] != scope:
                    return self._hold('CHECKPOINT_SCOPE_MISMATCH')
                if self.state and before['source_version'] < self.state['source_version']:
                    return self._hold('SOURCE_VERSION_ROLLBACK')
                # Source owner currently exposes no per-message content hash in metadata.
                # Stable shard version needs no body reads; changed shard versions safely
                # revalidate all active anchors. Parsing/candidate generation is incremental.
                if self.state and before == self.state['metadata'] and self.blocked is None:
                    self._scope(ctx)
                    return self._response('UNCHANGED')
                old = self.state['records'] if self.state else {}
                records = {}; changed = []; body_reads = 0; chars = 0
                for item in before['rows']:
                    mid = item['message_ref']; row, anchor = self._read(ctx, mid, before['source_version'])
                    body_reads += 1; chars += len(row['content'])
                    if chars > MAX_TOTAL_CHARS:
                        return self._hold('CHAR_BUDGET_INCOMPLETE_COVERAGE')
                    prior = old.get(mid)
                    identity = [scope, mid, anchor['message_revision'], anchor['content_sha256']]
                    if prior and prior['identity'] == identity:
                        records[mid] = copy.deepcopy(prior)
                    else:
                        changed.append(mid)
                        records[mid] = dict(identity=identity, anchor=anchor,
                            candidates=extract_candidates(row['content'], anchor, scope, row.get('origin')))
                self._scope(ctx)
                after = self._metadata(ctx)
                if after != before:
                    return self._hold('SOURCE_CHANGED_DURING_SCAN')
                if self.state and before == self.state['metadata'] and records == self.state['records']:
                    self.blocked = None
                    return self._response('UNCHANGED', reads=body_reads)
                old_ids = {c['candidate_id'] for v in old.values() for c in v['candidates']}
                new_ids = {c['candidate_id'] for v in records.values() for c in v['candidates']}
                removed_messages = sorted(set(old) - set(records))
                generation = (latest['generation'] if latest else 0) + 1
                state = dict(schema=SCHEMA, ruleset=RULESET, rules_sha256=self.rules_sha, scope_sha256=scope,
                    source_ref='chat-current', source_version=before['source_version'], metadata=before,
                    coverage=COVERAGE, generation=generation, records=records,
                    parent_checkpoint=copy.deepcopy(self.checkpoint_ref), permission_effect='NONE')
                checkpoint_raw = canonical(state).encode('utf-8')
                if len(checkpoint_raw) > MAX_CHECKPOINT_BYTES:
                    return self._hold('CHECKPOINT_BYTE_BUDGET_EXCEEDED')
                name='p6_intelligence/checkpoints/' + scope + '/' + str(generation) + '-' + digest(checkpoint_raw) + '.json'
                ref = self.journal.artifact(name, checkpoint_raw)
                self._scope(ctx)
                if self._metadata(ctx) != before:
                    return self._hold('SOURCE_CHANGED_BEFORE_CHECKPOINT')
                self.journal.event('p6_intelligence_checkpoint', scope_sha256=scope,
                    generation=generation, coverage=COVERAGE, **ref)
                self.state=state; self.checkpoint_ref=ref; self.blocked=None
                return self._response('UPDATED', delta=dict(added=sorted(new_ids-old_ids),
                    removed=sorted(old_ids-new_ids), changed_messages=sorted(changed),
                    removed_messages=removed_messages), reads=body_reads)
            except Exception as exc:
                return self._hold('SOURCE_OR_CHECKPOINT_REJECTED', detail=type(exc).__name__+':'+str(exc))

    def resume(self, ctx, checkpoint):
        with self.runtime.controller.lock:
            try:
                scope=self._scope(ctx)
                if type(checkpoint) is not dict or set(checkpoint) != {'ref','sha256'}:
                    raise ValueError('EXACT_CHECKPOINT_REFERENCE_REQUIRED')
                ref=Path(checkpoint['ref'])
                if (ref.is_absolute() or '..' in ref.parts or len(ref.parts)!=4
                        or ref.parts[:2] != ('p6_intelligence','checkpoints') or ref.parts[2] != scope):
                    raise ValueError('CHECKPOINT_SCOPE_OR_PATH')
                path=self.journal.root/ref
                if path.is_symlink() or path.resolve()!=path or not path.is_file():
                    raise ValueError('CHECKPOINT_PATH_INVALID')
                latest=self._latest(scope)
                if not latest or any(latest.get(k)!=checkpoint[k] for k in ('ref','sha256')):
                    raise ValueError('CHECKPOINT_NOT_CURRENT_OR_HASH_MISMATCH')
                raw=path.read_bytes()
                if len(raw)>MAX_CHECKPOINT_BYTES or hashlib.sha256(raw).hexdigest()!=checkpoint['sha256']:
                    raise ValueError('CHECKPOINT_HASH_OR_SIZE')
                value=json.loads(raw)
                if (value.get('schema')!=SCHEMA or value.get('rules_sha256')!=self.rules_sha
                        or value.get('scope_sha256')!=scope or value.get('coverage')!=COVERAGE
                        or value.get('source_ref')!='chat-current' or value.get('generation')!=latest['generation']
                        or value.get('metadata',{}).get('coverage')!=COVERAGE
                        or set(value.get('records',{}))!={r['message_ref'] for r in value['metadata']['rows']}):
                    raise ValueError('CHECKPOINT_IDENTITY_OR_INCOMPLETE_COVERAGE')
                current=self._metadata(ctx)
                if current['source_version']<value['source_version']:
                    raise ValueError('CHECKPOINT_SOURCE_ROLLBACK')
                active = {r['message_ref'] for r in current['rows']}
                for mid, saved in value['records'].items():
                    if mid not in active:
                        continue  # Deleted evidence is hidden until the explicit scan retracts it.
                    row,anchor=self._read(ctx,mid,current['source_version'])
                    identity=[scope,mid,anchor['message_revision'],anchor['content_sha256']]
                    if saved['identity']!=identity:
                        if current['source_version']==value['source_version']:
                            raise ValueError('CHECKPOINT_SOURCE_HASH_MISMATCH')
                        continue  # Legitimate newer source revision is rebuilt by scan.
                    historical=saved['anchor']
                    if (any(historical.get(k)!=anchor[k] for k in ('source_ref','message_ref','message_revision','content_sha256'))
                            or type(historical.get('source_version')) is not int
                            or not 1<=historical['source_version']<=current['source_version']):
                        raise ValueError('CHECKPOINT_SOURCE_ANCHOR_INVALID')
                    expected=extract_candidates(row['content'],historical,scope,row.get('origin'))
                    if saved['candidates']!=expected:
                        raise ValueError('CHECKPOINT_DERIVATION_MISMATCH')
                self._scope(ctx)
                if self._metadata(ctx)!=current:
                    raise ValueError('SOURCE_CHANGED_DURING_RESUME')
                self.state=value;self.checkpoint_ref=copy.deepcopy(checkpoint);self.blocked='RESTORED_NEEDS_SCAN'
                return dict(status='RESTORED_PENDING_EXPLICIT_SCAN', checkpoint=copy.deepcopy(checkpoint),
                            candidates=[], summary=[], content_status='NOT_CHECKED', permission_effect='NONE')
            except Exception as exc:
                return self._hold('CHECKPOINT_REJECTED',detail=type(exc).__name__+':'+str(exc))

    def view(self, ctx):
        with self.runtime.controller.lock:
            try:
                self._scope(ctx)
                if self.state is None or self.blocked is not None:
                    return self._hold(self.blocked or 'NOT_CHECKED')
                latest = self._latest(self.state['scope_sha256'])
                if latest is None or self.checkpoint_ref != {k: latest[k] for k in ('ref','sha256')}:
                    return self._hold('STALE_CHECKPOINT_EXPLICIT_RESUME_REQUIRED')
                if self._metadata(ctx)!=self.state['metadata']:
                    return self._hold('STALE_SOURCE_REQUIRES_EXPLICIT_SCAN')
                return self._response('CURRENT')
            except Exception as exc:
                return self._hold('CURRENT_PERMISSION_OR_SOURCE_REJECTED',detail=type(exc).__name__+':'+str(exc))

    def read_handler(self, ctx, arguments, work):
        """Opt-in adapter for Root registration; no tool/permission registration here."""
        if (type(arguments) is not dict or set(arguments)-{'budget_messages'}
                or self.runtime.controller.works.get(work.get('id')) is not work
                or self.runtime.current_context(work['id'])!=ctx):
            raise ValueError('CURRENT_ORIGINAL_WORK_AND_ARGUMENTS_REQUIRED')
        result = self.scan(ctx,budget_messages=arguments.get('budget_messages',128))
        if result['status'] not in ('UPDATED','UNCHANGED'):
            raise ValueError('INTELLIGENCE_READ_NOT_COMPLETE:'+result['reason'])
        return dict(status='FOUND' if result['candidates'] else 'NOT_FOUND', intelligence=result,
                    _dependencies=copy.deepcopy(result['_dependencies']), permission_effect='NONE')
