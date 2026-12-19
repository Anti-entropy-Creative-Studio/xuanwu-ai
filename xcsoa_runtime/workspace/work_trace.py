"""Inactive M1 candidate: typed references through the original Journal only.

No provider/tool calls, permission engine, execution loop, or production wiring.
Receipts are supplied by their original trusted host Owners, never model text.
"""
import copy
import threading
from . import sealed_model_archive
from .storage import canonical, TRACE_V1, TRACE_V2, reads_trace_v2, row_trace_schema, UnsupportedSchema, JournalRecoveryError

TRACE_SCHEMA = TRACE_V1
OUTCOMES = {'COMPLETED', 'PARTIAL', 'BLOCKED', 'UNKNOWN'}
MODEL_STAGES = ('ATTEMPTED', 'ADMITTED', 'REQUEST_SENT', 'SUCCESS', 'FAILED', 'UNKNOWN')
TERMINAL = {'SUCCESS', 'FAILED', 'UNKNOWN'}


def _ref(value):
    if type(value) is not str or not 1 <= len(value) <= 1024:
        raise ValueError('BOUNDED_REFERENCE_REQUIRED')
    return value


def _integer(value):
    if type(value) is not int or value < 0:
        raise ValueError('NONNEGATIVE_INTEGER_REQUIRED')
    return value


def _refs(values):
    if type(values) is not list or len(values) > 256:
        raise ValueError('BOUNDED_REFERENCES_REQUIRED')
    for value in values: _ref(value)


# No private input, raw content, prompts, or unbounded receipt body in this API.
FIELDS = {
    'WORK_CREATED': ({'member_id', 'message_ref', 'auth_policy_ref', 'source_policy_ref', 'work_revision'},
                     {'task_id', 'wake_id', 'chat_ref', 'topic_ref', 'thread_ref'}),
    'WORK_CLOSED': ({'outcome', 'reason_ref', 'external_unknown_refs'}, set()),
    'WORK_SUMMARY_READY': ({'summary_ref', 'derivation_receipt_ref'}, set()),
    'WORK_SUMMARY_UNAVAILABLE': ({'failure_ref'}, set()),
    'CONTEXT_COMPILED': ({'context_id', 'context_revision', 'projection_ref', 'work_revision'}, set()),
    'CONTEXT_HOLD': ({'context_id', 'context_revision', 'reason_ref'}, set()),
    'CONTEXT_ABORTED': ({'context_id', 'context_revision', 'reason_ref'}, set()),
    'CONTEXT_CONSUMED': ({'context_id', 'context_revision', 'model_call_id', 'provider_receipt_ref'}, set()),
    'MODEL_ATTEMPTED': ({'model_call_id', 'context_id', 'context_revision', 'provider_instance_ref'}, set()),
    'MODEL_ADMITTED': ({'model_call_id', 'admission_receipt_ref'}, set()),
    'MODEL_REQUEST_SENT': ({'model_call_id', 'provider_receipt_ref'}, set()),
    'MODEL_SUCCESS': ({'model_call_id', 'provider_receipt_ref', 'usage'}, set()),
    'MODEL_FAILED': ({'model_call_id', 'provider_receipt_ref', 'usage', 'failure_ref'}, set()),
    'MODEL_UNKNOWN': ({'model_call_id', 'provider_receipt_ref', 'usage', 'uncertainty_ref'}, set()),
    'MODEL_CANCEL_REQUESTED': ({'model_call_id', 'reason_ref'}, set()),
    'TOOL_ATTEMPTED': ({'tool_call_id', 'tool_ref'}, set()),
    'TOOL_DISPATCHED': ({'tool_call_id', 'dispatch_receipt_ref'}, set()),
    'TOOL_RESULT': ({'tool_call_id', 'status', 'observation_ref'}, set()),
    'RAW_READ': ({'raw_read_call_id', 'source_receipt_ref', 'row_count'}, set()),
    'SUMMARY_CANDIDATE': ({'summary_ref', 'summary_revision'}, set()),
    'SUMMARY_SELECTED': ({'summary_ref', 'summary_revision'}, set()),
    'SUMMARY_IN_CONTEXT': ({'summary_ref', 'summary_revision', 'context_id', 'context_revision'}, set()),
    'SUMMARY_CITED': ({'summary_ref', 'summary_revision', 'observation_ref'}, set()),
    'SUPPLEMENT_RECEIVED': ({'supplement_id', 'message_ref', 'work_revision'}, {'relation_decision_ref'}),
    'ROUTE_CHANGED': ({'old_route', 'new_route', 'reason_ref', 'router_version', 'supplement_id'}, set()),
    'RETRIEVAL': ({'retrieval_id', 'algorithm', 'algorithm_version', 'candidate_budget',
                   'candidate_count', 'coverage', 'truncated', 'retrieval_receipt_ref'}, set()),
    'TIMING_RECORDED': ({'measurement_id', 'metric', 'duration_ns', 'measurement_ref'}, set()),
    'GAP_RECORDED': ({'gap_id', 'reason_ref', 'source_refs'}, set()),
    'LINEAGE_LINKED': ({'edge_id', 'old_work_id', 'gap_id', 'relation', 'authority_check_ref', 'resolution_receipt_ref'}, set()),
}


def validate_payload(kind, fields):
    if kind not in FIELDS:
        raise ValueError('TRACE_KIND_UNKNOWN')
    required, optional = FIELDS[kind]
    if not required <= fields.keys() or not fields.keys() <= required | optional:
        raise ValueError('TRACE_FIELDS_INVALID')
    for key, value in fields.items():
        if key in {'context_revision', 'summary_revision', 'work_revision'}:
            if _integer(value) == 0: raise ValueError('POSITIVE_REVISION_REQUIRED')
        elif key in {'candidate_budget', 'candidate_count', 'duration_ns'}:
            _integer(value)
        elif key == 'row_count':
            if value is not None: _integer(value)
        elif key in {'external_unknown_refs', 'source_refs'}: _refs(value)
        elif key == 'truncated':
            if type(value) is not bool: raise ValueError('TRUNCATION_REQUIRED')
        elif key == 'usage':
            if type(value) is not dict or set(value) != {'input_tokens', 'output_tokens', 'reasoning_tokens'}:
                raise ValueError('EXPLICIT_USAGE_OR_UNKNOWN_REQUIRED')
            for count in value.values():
                if count is not None: _integer(count)
            if (value['reasoning_tokens'] is not None and value['output_tokens'] is not None
                    and value['reasoning_tokens'] > value['output_tokens']):
                raise ValueError('REASONING_IS_SUBSET_OF_OUTPUT')
        elif value is None and key in {'provider_instance_ref', 'provider_receipt_ref', 'supplement_id',
                                      'task_id', 'wake_id', 'chat_ref', 'topic_ref', 'thread_ref', 'resolution_receipt_ref'}:
            pass  # unknown is explicit, never synthesized from a filename/config
        else: _ref(value)
    if fields.get('candidate_count', 0) > fields.get('candidate_budget', 0):
        raise ValueError('CANDIDATE_BUDGET_EXCEEDED')
    if kind == 'WORK_CLOSED' and fields['outcome'] not in OUTCOMES:
        raise ValueError('GOAL_OUTCOME_REQUIRED')
    if kind == 'ROUTE_CHANGED' and fields['old_route'] == fields['new_route']:
        raise ValueError('REAL_ROUTE_CHANGE_REQUIRED')
    if kind == 'LINEAGE_LINKED' and fields['relation'] == 'RESOLVES':
        _ref(fields['resolution_receipt_ref'])
    if kind == 'TIMING_RECORDED' and fields['metric'] not in {'queue', 'provider', 'compile', 'admission'}:
        raise ValueError('TIMING_METRIC_REQUIRED')


def _new_work(row):
    return dict(work_id=row['work_id'], identity={k:row.get(k) for k in FIELDS['WORK_CREATED'][0] | FIELDS['WORK_CREATED'][1]},
                state='OPEN', outcome=None, work_revision=row['work_revision'], created_event=row, closed_event=None,
                contexts={}, calls={}, tools={}, raw_reads={}, summaries={}, supplements={},
                routes=[], retrievals={}, timings={}, gaps={}, edges={}, summary_placements=set(), summary_ref=None,
                summary_status='PENDING', external_unknown_refs=[])


def _apply_v1_event(state, row):
    """Pure fold; projections validate exactly the same lifecycle as append."""
    kind = row['kind']
    fields = {k:v for k,v in row.items() if k in FIELDS.get(kind, (set(), set()))[0] | FIELDS.get(kind, (set(), set()))[1]}
    validate_payload(kind, fields)
    if kind == 'WORK_CREATED':
        if state is not None: raise ValueError('WORK_ID_ALREADY_EXISTS')
        return _new_work(row)
    if state is None: raise ValueError('WORK_NOT_CREATED')
    if state['state'] == 'CLOSED' and kind not in {
            'WORK_SUMMARY_READY', 'WORK_SUMMARY_UNAVAILABLE', 'GAP_RECORDED', 'LINEAGE_LINKED'}:
        raise ValueError('WORK_CLOSED_NEW_WORK_REQUIRED')
    if kind == 'WORK_CLOSED':
        if any(c['stage'] not in TERMINAL for c in state['calls'].values()):
            raise ValueError('MODEL_TERMINAL_OR_ORIGINAL_UNKNOWN_REQUIRED')
        if any(t['stage'] == 'DISPATCHED' for t in state['tools'].values()):
            raise ValueError('TOOL_RESULT_OR_ORIGINAL_UNKNOWN_REQUIRED')
        state.update(state='CLOSED', outcome=row['outcome'], closed_event=row,
                     external_unknown_refs=row['external_unknown_refs'])
    elif kind.startswith('WORK_SUMMARY_'):
        if state['state'] != 'CLOSED': raise ValueError('CLOSE_BEFORE_DERIVED_SUMMARY')
        state['summary_status'] = 'READY' if kind.endswith('READY') else 'UNAVAILABLE'
        if kind.endswith('READY'): state['summary_ref'] = row['summary_ref']
    elif kind == 'CONTEXT_COMPILED':
        if row['work_revision'] != state['work_revision']: raise ValueError('CURRENT_WORK_REVISION_REQUIRED')
        key = (row['context_id'], row['context_revision'])
        if key in state['contexts']: raise ValueError('CONTEXT_REVISION_ALREADY_EXISTS')
        state['contexts'][key] = dict(status='COMPILED', projection_ref=row['projection_ref'], work_revision=row['work_revision'], consumed_calls=[])
    elif kind.startswith('CONTEXT_'):
        key = (row['context_id'], row['context_revision'])
        context = state['contexts'].get(key)
        if context is None or context['status'] != 'COMPILED': raise ValueError('CONTEXT_NOT_CONSUMABLE')
        if kind == 'CONTEXT_CONSUMED':
            call = state['calls'].get(row['model_call_id'])
            if (not call or call['context'] != key or call['stage'] not in {'REQUEST_SENT', *TERMINAL}
                    or not call['request_sent'] or row['model_call_id'] in context['consumed_calls']):
                raise ValueError('REAL_CONTEXT_CONSUMPTION_REQUIRED')
            context['consumed_calls'].append(row['model_call_id'])
        else:
            if context['consumed_calls']: raise ValueError('CONSUMED_CONTEXT_CANNOT_BE_UNCONSUMED')
            context['status'] = kind.removeprefix('CONTEXT_')
    elif kind == 'MODEL_ATTEMPTED':
        if row['model_call_id'] in state['calls']: raise ValueError('MODEL_CALL_ID_ALREADY_EXISTS')
        if any(c['stage'] == 'UNKNOWN' and not c.get('reconciliation', {}).get('owner_gate_released')
               for c in state['calls'].values()):
            raise ValueError('ORIGINAL_PROVIDER_RECONCILIATION_REQUIRED')
        key = (row['context_id'], row['context_revision'])
        if key not in state['contexts'] or state['contexts'][key]['status'] != 'COMPILED':
            raise ValueError('CONTEXT_NOT_CONSUMABLE')
        if state['contexts'][key]['work_revision'] != state['work_revision']:
            raise ValueError('STALE_CONTEXT_RECOMPILE_REQUIRED')
        state['calls'][row['model_call_id']] = dict(context=key, work_revision=state['work_revision'], stage='ATTEMPTED',
            provider_instance_ref=row['provider_instance_ref'], request_sent=False,
            usage=None, provider_receipt_ref=None, cancel_requested=False)
    elif kind.startswith('MODEL_'):
        call = state['calls'].get(row['model_call_id'])
        if not call or call['stage'] in TERMINAL: raise ValueError('MODEL_TRANSITION_INVALID')
        stage = kind.removeprefix('MODEL_')
        if stage == 'CANCEL_REQUESTED': call['cancel_requested'] = True
        else:
            if stage == 'ADMITTED' and call['stage'] != 'ATTEMPTED': raise ValueError('MODEL_TRANSITION_INVALID')
            if stage == 'REQUEST_SENT' and call['stage'] != 'ADMITTED': raise ValueError('MODEL_TRANSITION_INVALID')
            if stage == 'SUCCESS':
                if call['stage'] != 'REQUEST_SENT': raise ValueError('MODEL_TRANSITION_INVALID')
                _ref(row['provider_receipt_ref'])
            if stage == 'REQUEST_SENT':
                _ref(row['provider_receipt_ref']); call['request_sent'] = True
            if stage in TERMINAL:
                if any(v is not None for v in row['usage'].values()): _ref(row['provider_receipt_ref'])
                call.update(usage=row['usage'], provider_receipt_ref=row['provider_receipt_ref'])
            call['stage'] = stage
    elif kind == 'TOOL_ATTEMPTED':
        if row['tool_call_id'] in state['tools']: raise ValueError('TOOL_CALL_ID_ALREADY_EXISTS')
        state['tools'][row['tool_call_id']] = dict(tool_ref=row['tool_ref'], stage='ATTEMPTED')
    elif kind in {'TOOL_DISPATCHED', 'TOOL_RESULT'}:
        tool = state['tools'].get(row['tool_call_id'])
        expected = 'ATTEMPTED' if kind == 'TOOL_DISPATCHED' else 'DISPATCHED'
        if not tool or tool['stage'] != expected: raise ValueError('TOOL_TRANSITION_INVALID')
        if kind == 'TOOL_RESULT' and row['status'] not in TERMINAL: raise ValueError('TOOL_STATUS_INVALID')
        tool['stage'] = 'DISPATCHED' if kind == 'TOOL_DISPATCHED' else row['status']
    elif kind == 'RAW_READ':
        if row['raw_read_call_id'] in state['raw_reads']: raise ValueError('RAW_READ_ID_ALREADY_EXISTS')
        state['raw_reads'][row['raw_read_call_id']] = row['row_count']
    elif kind.startswith('SUMMARY_'):
        key = (row['summary_ref'], row['summary_revision'])
        stages = state['summaries'].setdefault(key, set())
        if kind == 'SUMMARY_SELECTED' and 'SUMMARY_CANDIDATE' not in stages:
            raise ValueError('SUMMARY_CANDIDATE_REQUIRED')
        if kind == 'SUMMARY_IN_CONTEXT':
            if 'SUMMARY_SELECTED' not in stages or (row['context_id'], row['context_revision']) not in state['contexts']:
                raise ValueError('SUMMARY_SELECTION_AND_CONTEXT_REQUIRED')
            placement = (*key, row['context_id'], row['context_revision'])
            if placement in state['summary_placements']: raise ValueError('SUMMARY_PLACEMENT_ALREADY_EXISTS')
            state['summary_placements'].add(placement)
        stages.add(kind)
    elif kind == 'SUPPLEMENT_RECEIVED':
        if row['supplement_id'] in state['supplements']: raise ValueError('SUPPLEMENT_ID_ALREADY_EXISTS')
        if row['work_revision'] != state['work_revision']+1: raise ValueError('NEXT_WORK_REVISION_REQUIRED')
        state['work_revision'] = row['work_revision']
        state['supplements'][row['supplement_id']] = row['message_ref']
    elif kind == 'ROUTE_CHANGED':
        if row['supplement_id'] is not None and row['supplement_id'] not in state['supplements']:
            raise ValueError('SUPPLEMENT_REFERENCE_REQUIRED')
        state['routes'].append(row)
    elif kind in {'RETRIEVAL', 'TIMING_RECORDED', 'GAP_RECORDED', 'LINEAGE_LINKED'}:
        bucket, key = {'RETRIEVAL':('retrievals','retrieval_id'), 'TIMING_RECORDED':('timings','measurement_id'),
                       'GAP_RECORDED':('gaps','gap_id'), 'LINEAGE_LINKED':('edges','edge_id')}[kind]
        if row[key] in state[bucket]: raise ValueError('LOGICAL_ID_ALREADY_EXISTS')
        if kind == 'LINEAGE_LINKED':
            if row['old_work_id'] == row['work_id'] or row['relation'] not in {'DERIVED_FROM', 'RESOLVES', 'REVIEW_OF'}:
                raise ValueError('LINEAGE_NEW_WORK_REQUIRED')
            if row['relation'] == 'RESOLVES' and (state['state'] != 'CLOSED' or state['outcome'] != 'COMPLETED'):
                raise ValueError('COMPLETED_NEW_WORK_AND_RESOLUTION_RECEIPT_REQUIRED')
        state[bucket][row[key]] = row
    return state


@reads_trace_v2
def fold_work(rows, work_id):
    state = None
    for row in rows:
        if row_trace_schema(row) is not None and row.get('work_id') == work_id:
            state = apply_event(state, row)
    return state


def _aggregate_v1(state):
    """Known subtotals stay separate from incomplete totals and unknown timing."""
    calls = state['calls']
    usage = {}
    for field in ('input_tokens', 'output_tokens', 'reasoning_tokens'):
        known = [c['usage'][field] for c in calls.values() if c['usage'] is not None and c['usage'][field] is not None]
        missing = [k for k,c in calls.items() if c['usage'] is None or c['usage'][field] is None]
        usage[field] = dict(known_subtotal=sum(known), total=None if missing else sum(known), unknown_call_ids=missing)
    created, closed = state['created_event'], state['closed_event']
    elapsed = None
    if closed and created.get('clock_epoch') == closed.get('clock_epoch'):
        delta = closed['monotonic_ns'] - created['monotonic_ns']
        if delta >= 0: elapsed = delta
    return dict(work_revision=state['work_revision'], context_id_count=len({k[0] for k in state['contexts']}),
        context_revision_count=len(state['contexts']),
        context_consumption_count=sum(len(c['consumed_calls']) for c in state['contexts'].values()),
        model_attempts=len(calls), model_requests_sent=sum(c['request_sent'] for c in calls.values()),
        model_successes=sum(c['stage'] == 'SUCCESS' for c in calls.values()), usage=usage,
        tool_attempts=len(state['tools']), tool_dispatched=sum(t['stage'] != 'ATTEMPTED' for t in state['tools'].values()),
        tool_successes=sum(t['stage'] == 'SUCCESS' for t in state['tools'].values()),
        raw_read_calls=len(state['raw_reads']), raw_known_rows=sum(v for v in state['raw_reads'].values() if v is not None),
        raw_unknown_calls=[k for k,v in state['raw_reads'].items() if v is None],
        summary_counts={k:sum(k in stages for stages in state['summaries'].values()) for k in
                        ('SUMMARY_CANDIDATE','SUMMARY_SELECTED','SUMMARY_IN_CONTEXT','SUMMARY_CITED')},
        summary_context_placements=len(state['summary_placements']),
        supplement_count=len(state['supplements']), route_change_count=len(state['routes']),
        work_elapsed_ns=elapsed,
        measured_ns={metric:sum(r['duration_ns'] for r in state['timings'].values() if r['metric'] == metric)
                     if any(r['metric'] == metric for r in state['timings'].values()) else None
                     for metric in ('queue','provider','compile','admission')}, gpu_compute_ns=None)


class WorkTraceCandidate:
    """Host-only reference API; independent of existing Controller construction."""
    def __init__(self, journal):
        self.journal = journal
        self._lock = threading.RLock()

    def record(self, kind, *, work_id, event_id, parent_event_id=None, before_commit=None, **fields):
        _ref(work_id); _ref(event_id)
        validate_payload(kind, fields)
        if kind == 'LINEAGE_LINKED': raise ValueError('USE_AUTHORIZED_LINK_GAP')
        with self._lock:
            return self._record(kind, work_id, event_id, parent_event_id, before_commit, fields)

    def _record(self, kind, work_id, event_id, parent, before, fields):
        # Journal lock covers validation AND append across candidate API instances.
        with self.journal._mutex:
            rows = self.journal.rows
            duplicate = next((r for r in rows if r.get('event_id') == event_id), None)
            if duplicate is None:
                unique = {'GAP_RECORDED':'gap_id', 'LINEAGE_LINKED':'edge_id',
                          'MODEL_ATTEMPTED':'model_call_id', 'TOOL_ATTEMPTED':'tool_call_id'}.get(kind)
                if unique and any(r.get('trace_schema') == TRACE_SCHEMA and r['kind'] == kind and r.get(unique) == fields[unique] for r in rows):
                    raise ValueError('GLOBAL_LOGICAL_ID_ALREADY_EXISTS')
                if kind == 'CONTEXT_COMPILED' and any(r.get('trace_schema') == TRACE_SCHEMA and r['kind'] == kind and r.get('context_id') == fields['context_id'] and r['work_id'] != work_id for r in rows):
                    raise ValueError('CONTEXT_HAS_ONE_WORK_OWNER')
                state = fold_work(rows, work_id)
                apply_event(copy.deepcopy(state), dict(fields, kind=kind, work_id=work_id))
            if parent is None:
                parent = duplicate.get('parent_event_id') if duplicate else next((r['event_id'] for r in reversed(rows) if r.get('work_id') == work_id and r.get('event_id')), None)
            return self.journal.event(kind, event_id=event_id, work_id=work_id,
                parent_event_id=parent, trace_schema=TRACE_SCHEMA, before_commit=before, **fields)

    def link_gap(self, *, work_id, old_work_id, gap_id, edge_id, relation,
                 authority_check_ref, authorize, event_id, resolution_receipt_ref=None):
        """Recheck current original M03/Source authority before inspecting either Work."""
        for value in (work_id, old_work_id, gap_id, edge_id, authority_check_ref, event_id): _ref(value)
        def allowed():
            return authorize(old_work_id) is True and authorize(work_id) is True
        with self._lock, self.journal._mutex:
            if not allowed(): raise PermissionError('CURRENT_WORK_VISIBILITY_REQUIRED')
            rows = self.journal.rows
            old = fold_work(rows, old_work_id)
            new = fold_work(rows, work_id)
            if not old or old['state'] != 'CLOSED' or gap_id not in old['gaps'] or not new:
                raise ValueError('OLD_CLOSED_GAP_AND_NEW_WORK_REQUIRED')
            if relation == 'RESOLVES' and any(r.get('trace_schema') == TRACE_SCHEMA and r['kind'] == 'LINEAGE_LINKED' and r.get('gap_id') == gap_id and r.get('relation') == 'RESOLVES' and r.get('event_id') != event_id for r in rows):
                raise ValueError('GAP_ALREADY_RESOLVED')
            fields = dict(old_work_id=old_work_id, gap_id=gap_id, edge_id=edge_id,
                          relation=relation, authority_check_ref=authority_check_ref,
                          resolution_receipt_ref=resolution_receipt_ref)
            validate_payload('LINEAGE_LINKED', fields)
            return self._record('LINEAGE_LINKED', work_id, event_id,
                                old['gaps'][gap_id]['event_id'], allowed, fields)


V2_SCHEMA = TRACE_V2
V2_FIELDS = {k:(set(a),set(b)) for k,(a,b) in FIELDS.items()}
V2_FIELDS['WORK_CREATED'][1].update({'trigger_kind','authority_subject_ref','tenant_ref','binding_ref','scope_ref','purpose_kind','summary_target_work_id'})
V2_FIELDS['WORK_SUMMARY_READY'][1].add('supersedes_summary_ref')
V2_FIELDS['CONTEXT_COMPILED'][1].update({'projection_sha256','compiler_ref','source_anchors','summary_anchors','exclusions_ref','projection_kind'})
V2_FIELDS['MODEL_ATTEMPTED'][1].update({'owner_ref','owner_operation_id','work_revision'})
for k in ('TOOL_ATTEMPTED','TOOL_DISPATCHED','TOOL_RESULT','RAW_READ','RETRIEVAL'):
    V2_FIELDS[k][1].update({'context_id','context_revision','model_call_id','direct_reason_ref','owner_ref','owner_receipt_ref'})
V2_FIELDS['RAW_READ'][1].update({'object_refs','coverage','body_read','source_version'})
V2_FIELDS['LINEAGE_LINKED'][1].add('source_refs')
V2_FIELDS['MODEL_TERMINAL']=({'model_call_id','provider_receipt_ref','usage','status','submission_state','backend_started','backend_completed','disclosure'},{'observed_instance_ref','observed_backend_ref','declared_model_ref','selected_model_ref'})
V2_FIELDS.update({
    'CONTEXT_COMPILE_ATTEMPTED':({'context_id','context_revision','work_revision','compiler_ref'},set()),
    'WORK_REVISION_ADVANCED':({'message_ref','work_revision','reason_ref'},set()),
    'MODEL_SUBMIT_INTENT':({'model_call_id','request_payload_hash','owner_ref','owner_operation_id'},set()),
    'MODEL_SUBMIT_ATTEMPTED':({'model_call_id','request_payload_hash'},set()),
    'MODEL_BACKEND_STARTED':({'model_call_id','request_payload_hash','provider_receipt_ref'},set()),
    'MODEL_BACKEND_COMPLETED':({'model_call_id','provider_receipt_ref'},set()),
    'MODEL_TERMINAL':({'model_call_id','provider_receipt_ref','usage','status','submission_state','backend_started','backend_completed','disclosure'},{'observed_instance_ref','observed_backend_ref','declared_model_ref','selected_model_ref'}),
    'MODEL_DISCLOSURE_WITHHELD':({'model_call_id','provider_receipt_ref','reason_ref'},set()),
    'SUMMARY_CONSUMED':({'summary_ref','summary_revision','context_id','context_revision','model_call_id','provider_receipt_ref'},set()),
    'OWNER_RECEIPT_ATTACHED':({'receipt_id','receipt_revision','owner_ref','owner_operation_id','original_call_id','context_id','context_revision','observed_at','receipt_ref','receipt_sha256','supersedes_receipt_id','verification_ref','usage','status'},{'operation_type'}),
    'UNCERTAINTY_RECONCILED':({'original_call_id','owner_ref','owner_operation_id','verification_ref','receipt_id'},{'operation_type'}),
    'RECOVERY_UNCERTAINTY_DETECTED':({'original_call_id','owner_ref','owner_operation_id','uncertainty_ref'},{'operation_type'}),
})


V2_FIELDS[sealed_model_archive.KIND] = (sealed_model_archive.FIELDS, set())


def validate_v2(kind, fields):
    if kind not in V2_FIELDS: raise ValueError('TRACE_KIND_UNKNOWN')
    required, optional=V2_FIELDS[kind]
    if not required<=fields.keys() or not fields.keys()<=required|optional:raise ValueError('TRACE_FIELDS_INVALID')
    for k,v in fields.items():
        if v is None:
            if k in {'message_ref','wake_id','task_id','chat_ref','topic_ref','thread_ref','tenant_ref','binding_ref','scope_ref','provider_instance_ref','provider_receipt_ref','context_id','context_revision','model_call_id','direct_reason_ref','supersedes_receipt_id','resolution_receipt_ref','gap_id','supplement_id','source_version','owner_receipt_ref','row_count','observed_instance_ref','observed_backend_ref','declared_model_ref','selected_model_ref'}:continue
            raise ValueError('EXPLICIT_REFERENCE_REQUIRED:'+k)
        if k=='operation_type' and v not in ('MODEL','TOOL'):
            raise ValueError('ORIGINAL_OPERATION_TYPE_REQUIRED')
        if k=='usage':
            _validate_usage(v)
        elif k in {'source_refs','object_refs','external_unknown_refs'}:_refs(v)
        elif k in {'source_anchors','summary_anchors'}:
            if not isinstance(v,list) or len(v)>256:raise ValueError('BOUNDED_ANCHORS_REQUIRED')
            canonical(v)
        elif k in {'backend_started','backend_completed','body_read','truncated'}:
            if type(v) is not bool:raise ValueError('BOOLEAN_REQUIRED')
        elif k.endswith('_revision') or k in {'candidate_budget','candidate_count','duration_ns','row_count','source_version'}:
            _integer(v)
            if k.endswith('_revision') and not v:raise ValueError('POSITIVE_REVISION_REQUIRED')
        else:_ref(v)
    if kind=='WORK_CREATED':
        trigger=fields.get('trigger_kind')
        if trigger not in {'INTERACTION','WAKE'} or not fields.get('authority_subject_ref'):raise ValueError('TRUSTED_TRIGGER_REQUIRED')
        if trigger=='INTERACTION' and not fields.get('message_ref'):raise ValueError('MESSAGE_REQUIRED')
        if trigger=='WAKE' and not fields.get('wake_id'):raise ValueError('WAKE_REQUIRED')
    if kind in {'MODEL_TERMINAL','OWNER_RECEIPT_ATTACHED'} and fields['status'] not in TERMINAL:raise ValueError('TERMINAL_REQUIRED')
    if kind=='WORK_CLOSED' and fields['outcome'] not in OUTCOMES:raise ValueError('GOAL_OUTCOME_REQUIRED')
    if kind=='MODEL_REQUEST_SENT':raise ValueError('LEGACY_REQUEST_SENT_READER_ONLY')
    if kind=='LINEAGE_LINKED':
        if fields['relation'] not in {'DERIVED_FROM','REVIEW_OF','RESOLVES'}:raise ValueError('LINEAGE_RELATION_REQUIRED')
        if fields['relation']=='RESOLVES':_ref(fields['gap_id']);_ref(fields['resolution_receipt_ref'])
        elif fields['gap_id'] is None and not fields.get('source_refs'):raise ValueError('LINEAGE_SOURCE_REFS_REQUIRED')
    if fields.get('candidate_count',0)>fields.get('candidate_budget',0):raise ValueError('CANDIDATE_BUDGET_EXCEEDED')


def _validate_usage(usage):
    if type(usage) is not dict or set(usage)!={'input_tokens','output_tokens','reasoning_tokens'}:raise ValueError('EXPLICIT_USAGE_OR_UNKNOWN_REQUIRED')
    for v in usage.values():
        if v is not None:_integer(v)
    if usage['reasoning_tokens'] is not None and usage['output_tokens'] is not None and usage['reasoning_tokens']>usage['output_tokens']:raise ValueError('REASONING_IS_SUBSET_OF_OUTPUT')


def matching_owner_operations(state, row):
    """Match an owner event to the original attempts, including older untyped rows."""
    operations = []
    for kind, bucket in (('MODEL', 'calls'), ('TOOL', 'tools')):
        call = state[bucket].get(row['original_call_id'])
        if (call is not None and row.get('operation_type', kind) == kind
                and call.get('owner_ref') == row['owner_ref']
                and call.get('owner_operation_id') == row['owner_operation_id']):
            operations.append((kind, call))
    return operations


def unresolved_operations(state):
    for kind, bucket in (('MODEL', 'calls'), ('TOOL', 'tools')):
        for cid, call in state[bucket].items():
            if call.get('owner_unresolved') or call.get('ambiguous_owner_event') or call['stage'] not in TERMINAL:
                yield kind, cid, call


def _project_owner_receipts(state, cid):
    collision = cid in state['calls'] and cid in state['tools']
    operations = [(kind, call) for kind, bucket in (('MODEL', 'calls'), ('TOOL', 'tools'))
                  if (call := state[bucket].get(cid)) is not None and 'owner_receipt' in call]
    for index, field in (('receipts', 'owner_receipt'), ('latest_reconciliation', 'reconciliation')):
        state[index][cid] = ({kind: call[field] for kind, call in operations} if collision
                             else operations[0][1][field])


def current_reconciliations(state):
    view = state['latest_reconciliation'].copy()
    # A single receipt may predate the other operation. Preserve its existing
    # keys and stored projection bytes, and identify its origin in the read view.
    for cid in view.keys() & state['calls'].keys() & state['tools'].keys():
        if 'receipt_id' in view[cid]:
            kind = 'MODEL' if 'owner_receipt' in state['calls'][cid] else 'TOOL'
            view[cid] = dict(view[cid], operation_type=kind)
    return view


@reads_trace_v2
def apply_event(state,row):
    if row_trace_schema(row)!=V2_SCHEMA:return _apply_v1_event(state,row)
    kind=row['kind'];required,optional=V2_FIELDS.get(kind,(set(),set()))
    fields={k:v for k,v in row.items() if k in required|optional};validate_v2(kind,fields)
    if state is not None and state['state']=='CLOSED' and kind not in {'OWNER_RECEIPT_ATTACHED','UNCERTAINTY_RECONCILED','RECOVERY_UNCERTAINTY_DETECTED','WORK_SUMMARY_READY','WORK_SUMMARY_UNAVAILABLE','GAP_RECORDED','LINEAGE_LINKED'}:
        raise ValueError('WORK_CLOSED_NEW_WORK_REQUIRED')
    if kind=='WORK_CREATED':
        if state is not None:raise ValueError('WORK_ID_ALREADY_EXISTS')
        base=dict(row)
        if base['message_ref'] is None:base['message_ref']='WAKE_REFERENCE_ONLY'
        state=_apply_v1_event(None,base);state['identity'].update(fields)
        state.update(receipts={},accounting_revision=0,latest_reconciliation={},closed_snapshot=None)
    elif state is None:raise ValueError('WORK_NOT_CREATED')
    elif kind == sealed_model_archive.KIND:
        cid = fields['original_call_id']
        call = state['calls'].get(cid)
        sealed_model_archive.require(sealed_model_archive.eligible(call)
            and fields.get('operation_type') == 'MODEL' and cid not in state['tools']
            and state.get('dispatch_archive') is None
            and call['owner_ref'] == fields['owner_ref']
            and call['owner_operation_id'] == fields['owner_operation_id'] == cid)
        state['dispatch_archive'] = dict(fields)
    elif kind=='WORK_SUMMARY_READY':
        if state['state']!='CLOSED':raise ValueError('CLOSE_BEFORE_DERIVED_SUMMARY')
        if state['summary_ref'] and row.get('supersedes_summary_ref')!=state['summary_ref']:raise ValueError('SUMMARY_SUPERSESSION_REQUIRED')
        state['summary_status']='READY';state['summary_ref']=row['summary_ref']
    elif kind=='WORK_REVISION_ADVANCED':
        if row['work_revision']!=state['work_revision']+1:raise ValueError('NEXT_WORK_REVISION_REQUIRED')
        state['work_revision']=row['work_revision']
    elif kind=='CONTEXT_COMPILE_ATTEMPTED':
        revisions=[rev for cid,rev in state['contexts'] if cid==row['context_id']]
        if row['context_revision']!=(max(revisions)+1 if revisions else 1):raise ValueError('NEXT_CONTEXT_REVISION_REQUIRED')
        key=(row['context_id'],row['context_revision'])
        if key in state['contexts'] or row['work_revision']!=state['work_revision']:raise ValueError('CURRENT_CONTEXT_COMPILE_REQUIRED')
        state['contexts'][key]=dict(status='COMPILING',projection_ref=None,work_revision=row['work_revision'],consumed_calls=[])
    elif kind in {'CONTEXT_HOLD','CONTEXT_ABORTED'}:
        key=(row['context_id'],row['context_revision']);context=state['contexts'].get(key)
        if not context or context['status'] not in {'COMPILING','COMPILED'} or context['consumed_calls']:raise ValueError('CONTEXT_NOT_CONSUMABLE')
        context['status']=kind.removeprefix('CONTEXT_')
    elif kind in {'MODEL_SUBMIT_INTENT','MODEL_SUBMIT_ATTEMPTED','MODEL_BACKEND_STARTED','MODEL_BACKEND_COMPLETED','MODEL_TERMINAL'}:
        call=state['calls'].get(row['model_call_id'])
        if not call or call['stage'] in TERMINAL:raise ValueError('MODEL_TRANSITION_INVALID')
        if kind=='MODEL_SUBMIT_INTENT':
            if call['stage']!='ADMITTED' or call.get('submit_intent'):raise ValueError('ADMISSION_BEFORE_INTENT_REQUIRED')
            if call['owner_ref']!=row['owner_ref'] or call['owner_operation_id']!=row['owner_operation_id']:raise ValueError('ORIGINAL_OWNER_REQUIRED')
            call.update(submit_intent=True,request_payload_hash=row['request_payload_hash'])
        elif kind=='MODEL_SUBMIT_ATTEMPTED':
            if not call.get('submit_intent') or call.get('submit_attempted'):raise ValueError('DURABLE_INTENT_REQUIRED')
            if call['request_payload_hash']!=row['request_payload_hash']:raise ValueError('WIRE_HASH_MISMATCH')
            call.update(submit_attempted=True,request_sent=True)
        elif kind=='MODEL_BACKEND_STARTED':
            if not call.get('submit_attempted') or call.get('backend_started'):raise ValueError('SUBMIT_BOUNDARY_REQUIRED')
            if call['request_payload_hash']!=row['request_payload_hash']:raise ValueError('WIRE_HASH_MISMATCH')
            call['backend_started']=True
        elif kind=='MODEL_BACKEND_COMPLETED':
            if not call.get('backend_started') or call.get('backend_completed'):raise ValueError('BACKEND_START_REQUIRED')
            call['backend_completed']=True
        else:
            if row['backend_started']!=bool(call.get('backend_started')) or row['backend_completed']!=bool(call.get('backend_completed')):raise ValueError('OWNER_STAGE_MISMATCH')
            if row['status']=='SUCCESS' and (not call.get('backend_completed') or row['disclosure']=='WITHHELD'):raise ValueError('DISCLOSURE_REQUIRED')
            call.pop('legacy_receipt_misrelease', None)
            call.pop('ambiguous_owner_event', None)
            call.update(identity={k:row.get(k) for k in ('observed_instance_ref','observed_backend_ref','declared_model_ref','selected_model_ref')},stage=row['status'],usage=row['usage'],provider_receipt_ref=row['provider_receipt_ref'],submission_state=row['submission_state'],disclosure=row['disclosure'],owner_unresolved=row['status']=='UNKNOWN')
    elif kind=='MODEL_DISCLOSURE_WITHHELD':
        call=state['calls'].get(row['model_call_id'])
        if not call or call['stage'] not in TERMINAL:raise ValueError('ORIGINAL_TERMINAL_REQUIRED')
        call.pop('legacy_receipt_misrelease', None)
        call.pop('ambiguous_owner_event', None)
        call.update(stage='UNKNOWN',disclosure='WITHHELD',owner_unresolved=True,wrapper_receipt_ref=row['provider_receipt_ref'])
    elif kind=='CONTEXT_CONSUMED':
        call=state['calls'].get(row['model_call_id']);key=(row['context_id'],row['context_revision']);context=state['contexts'].get(key)
        if not call or not context or call['context']!=key or not call.get('backend_started') or row['model_call_id'] in context['consumed_calls']:raise ValueError('BACKEND_OBSERVATION_REQUIRED')
        context['consumed_calls'].append(row['model_call_id'])
    elif kind=='SUMMARY_CONSUMED':
        key=(row['summary_ref'],row['summary_revision']);placement=(*key,row['context_id'],row['context_revision'])
        call=state['calls'].get(row['model_call_id'])
        if placement not in state['summary_placements'] or not call or not call.get('backend_started') or call['context']!=(row['context_id'],row['context_revision']):raise ValueError('REAL_SUMMARY_CONSUMPTION_REQUIRED')
        state['summaries'][key].add(kind)
        state.setdefault('summary_consumptions',set()).add((*placement,row['model_call_id']))
    elif kind in {'OWNER_RECEIPT_ATTACHED', 'UNCERTAINTY_RECONCILED', 'RECOVERY_UNCERTAINTY_DETECTED'}:
        cid = row['original_call_id']
        operations = matching_owner_operations(state, row)
        if kind == 'OWNER_RECEIPT_ATTACHED' and len(operations) > 1:
            operations = [(kind_, call) for kind_, call in operations
                          if call.get('context') == (row['context_id'], row['context_revision'])]
        if kind == 'UNCERTAINTY_RECONCILED':
            shared_owner = len(operations) == 2
            receipts = [(kind_, call) for kind_, call in operations
                        if call.get('owner_receipt', {}).get('receipt_id') == row['receipt_id']]
            if receipts or len(operations) != 2 or 'seq' not in row:
                operations = receipts
        if not operations:
            if kind == 'UNCERTAINTY_RECONCILED':
                raise ValueError('OWNER_RECONCILIATION_REQUIRED')
            if cid not in state['calls'] and cid not in state['tools'] and kind == 'OWNER_RECEIPT_ATTACHED':
                raise ValueError('ORIGINAL_CALL_REQUIRED')
            raise ValueError('ORIGINAL_OWNER_REQUIRED')
        if len(operations) > 1:
            if 'seq' not in row:
                raise ValueError('ORIGINAL_OPERATION_TYPE_REQUIRED')
            # Preserve the historical M6 stage and frozen aggregate for its
            # untyped recovery rows. The current view reports ambiguous ownership;
            # neither operation acquires a receipt or a release from this row.
            for _, call in operations:
                call['ambiguous_owner_event'] = row.get('event_id')
            if kind == 'RECOVERY_UNCERTAINTY_DETECTED':
                legacy = state['calls'][cid]
                legacy.pop('legacy_receipt_misrelease', None)
                if legacy['stage'] not in TERMINAL:
                    legacy['stage'] = 'UNKNOWN'
                legacy['owner_unresolved'] = True
        else:
            operation_type, call = operations[0]
            if kind == 'RECOVERY_UNCERTAINTY_DETECTED':
                if call['stage'] not in TERMINAL:
                    call['stage'] = 'UNKNOWN'
                call['owner_unresolved'] = True
                call.pop('legacy_receipt_misrelease', None)
            elif kind == 'UNCERTAINTY_RECONCILED':
                # M6 could release the MODEL projection using a receipt attached
                # earlier to the TOOL. Preserve its stored cut while keeping the
                # actual model gate held in the current reader and execution path.
                if shared_owner and operation_type == 'TOOL' and 'operation_type' not in row:
                    state['calls'][cid]['legacy_receipt_misrelease'] = True
                call['owner_unresolved'] = False
                if call.pop('ambiguous_owner_event', None) and call['stage'] not in TERMINAL:
                    call['stage'] = 'UNKNOWN'
                call['reconciliation']['owner_gate_released'] = True
            else:
                intent = 'submit_intent' if operation_type == 'MODEL' else 'dispatched'
                if not call.get(intent):
                    raise ValueError('ORIGINAL_DURABLE_INTENT_REQUIRED')
                if call.get('context', (None, None)) != (row['context_id'], row['context_revision']):
                    raise ValueError('RECEIPT_CONTEXT_MISMATCH')
                old = call.get('owner_receipt')
                if old and (row['receipt_revision'] <= old['receipt_revision']
                            or row['supersedes_receipt_id'] != old['receipt_id']):
                    raise ValueError('RECEIPT_SUPERSESSION_REQUIRED')
                known = call.get('usage') or {}
                if not old and any(known.get(k) is not None and v is not None and v != known[k]
                                   for k, v in row['usage'].items()):
                    raise ValueError('RECONCILIATION_HOLD')
                call['owner_receipt'] = dict(fields)
                call['usage'] = {k: known.get(k) if v is None else v for k, v in row['usage'].items()}
                call['reconciliation'] = dict(receipt_id=row['receipt_id'], receipt_revision=row['receipt_revision'],
                                              receipt_ref=row['receipt_ref'], owner_gate_released=False)
                state['accounting_revision'] += 1
                _project_owner_receipts(state, cid)
    elif kind=='TOOL_RESULT':
        tool=state['tools'].get(row['tool_call_id'])
        if not tool or tool['stage'] in TERMINAL or row['status'] not in TERMINAL:raise ValueError('TOOL_TRANSITION_INVALID')
        tool.update(stage=row['status'],observation_ref=row['observation_ref'],owner_unresolved=row['status']=='UNKNOWN')
        tool.pop('ambiguous_owner_event', None)
    elif kind=='LINEAGE_LINKED' and row['gap_id'] is None:
        if row['old_work_id']==row['work_id'] or row['edge_id'] in state['edges']:raise ValueError('LINEAGE_NEW_WORK_REQUIRED')
        state['edges'][row['edge_id']]=row
    else:
        original_closed=copy.deepcopy(state.get('closed_snapshot'))
        base={k:v for k,v in row.items() if k not in required|optional or k in FIELDS[kind][0]|FIELDS[kind][1]}
        if kind=='CONTEXT_COMPILED':
            key=(row['context_id'],row['context_revision'])
            if state['contexts'].get(key,{}).get('status')=='COMPILING':del state['contexts'][key]
            else:
                revisions=[rev for cid,rev in state['contexts'] if cid==row['context_id']]
                if row['context_revision']!=(max(revisions)+1 if revisions else 1):raise ValueError('NEXT_CONTEXT_REVISION_REQUIRED')
        state=_apply_v1_event(state,base)
        if kind=='CONTEXT_COMPILED':state['contexts'][(row['context_id'],row['context_revision'])].update(fields)
        if kind=='MODEL_ATTEMPTED':
            latest=max(rev for cid,rev in state['contexts'] if cid==row['context_id'])
            if row['context_revision']!=latest:raise ValueError('STALE_CONTEXT_REVISION_REQUIRED')
            state['calls'][row['model_call_id']].update(owner_ref=row['owner_ref'],owner_operation_id=row['owner_operation_id'],submit_intent=False,submit_attempted=False,backend_started=False,backend_completed=False,owner_unresolved=False,admitted=False)
        if kind=='MODEL_ADMITTED':state['calls'][row['model_call_id']]['admitted']=True
        if kind=='TOOL_DISPATCHED':state['tools'][row['tool_call_id']]['dispatched']=True
        if kind=='TOOL_ATTEMPTED':state['tools'][row['tool_call_id']].update(dispatched=False,owner_ref=row.get('owner_ref','Executor'),owner_operation_id=row['tool_call_id'],context=(row.get('context_id'),row.get('context_revision')))
        if kind=='WORK_CLOSED':
            state['closed_snapshot']=dict(event_id=row.get('event_id'),seq=row.get('seq'),outcome=row['outcome'],closed_at=row.get('utc_at'),reason_ref=row['reason_ref'],gap_ids=sorted(state['gaps']),external_unknown_refs=row['external_unknown_refs'],aggregate=aggregate(state, recorded=True))
        elif original_closed is not None:state['closed_snapshot']=original_closed
    state['last_event_seq']=row.get('seq',state.get('last_event_seq',0))
    return state


@reads_trace_v2
def aggregate(state, *, recorded=False):
    result=_aggregate_v1(state);calls=state['calls']
    result.update(provider_identities={cid:c.get('identity',{}) for cid,c in calls.items()},schema='work-accounting.v2',model_admissions=sum(bool(c.get('admitted') or c.get('stage')=='ADMITTED') for c in calls.values()),model_submit_intents=sum(bool(c.get('submit_intent')) for c in calls.values()),model_submit_attempts=sum(bool(c.get('submit_attempted')) for c in calls.values()),model_backend_started=sum(bool(c.get('backend_started')) for c in calls.values()),model_backend_completed=sum(bool(c.get('backend_completed')) for c in calls.values()),model_terminals=sum(c['stage'] in TERMINAL for c in calls.values()),model_cancel_requests=sum(c.get('cancel_requested',False) for c in calls.values()),contexts=[{'context_id':cid,'revision':rev} for cid,rev in state['contexts']],unresolved_owner_calls=[cid for cid,c in calls.items() if c.get('owner_unresolved') or c.get('submit_intent') and c['stage'] not in TERMINAL])
    if recorded:
        result['unresolved_owner_calls'] = [cid for cid in result['unresolved_owner_calls']
                                            if not calls[cid].get('legacy_receipt_misrelease')
                                            or calls[cid].get('submit_intent') and calls[cid]['stage'] not in TERMINAL]
    if state.get('created_event',{}).get('trace_schema')==V2_SCHEMA:result['tool_dispatched']=sum(t.get('dispatched',False) for t in state['tools'].values())
    result['summary_counts']['SUMMARY_CONSUMED']=sum('SUMMARY_CONSUMED' in stages for stages in state['summaries'].values())
    return result


def _projection_view(journal, cut=None, *, work_id=None, after=None, full=False, borrowed=False):
    """Only P003 decides which children are effective. An unreadable commit cannot certify a projection."""
    from .work_records import ProjectionPending
    if borrowed and (cut is not None or after is not None or full or not journal._mutex._is_owned()):
        raise ValueError('BORROWED_PROJECTION_REQUIRES_CURRENT_JOURNAL_LOCK')
    with journal._mutex:
        try:
            if borrowed:
                view = journal._borrow_committed_view()
            elif full:
                view = journal.committed_ingress_view(cut, full=True)
            elif after is not None:
                view = journal.committed_ingress_view(cut, after=after)
            else:
                view = journal.committed_ingress_view(cut)
        except (JournalRecoveryError, OSError) as exc:
            if str(exc) == 'ARTIFACT_MISSING_OR_HASH_HOLD' or isinstance(exc, (PermissionError, FileNotFoundError)):
                raise ProjectionPending(str(exc)) from exc
            raise
        prior = view.get('prior_artifact_rejection')
        issues = view['rejections'] if prior is None else (prior, *view['rejections'])
        for issue in issues:
            reason = issue['reason']
            if reason in ('ARTIFACT_MISSING_OR_HASH_HOLD', 'ARTIFACT_HASH_CONFLICT') or reason.startswith('[Errno '):
                # The physical row supplies the affected Work only. Its proposal never enters the fold.
                row = journal._rows[issue['seq'] - 1]
                if work_id is None or row.get('work_id') == work_id:
                    raise ProjectionPending(reason, issue['seq'])
        return view


def plan_receipt_children(rows, work_id, specifications, *, by_id=None):
    from .storage import digest
    state=copy.deepcopy(fold_work(rows,work_id))
    parent=next((r['event_id'] for r in reversed(rows) if r.get('work_id')==work_id),None)
    children=[]
    for spec in specifications:
        kind,eid,fields=spec
        validate_v2(kind,fields);_ref(eid)
        old = by_id.get(eid) if by_id is not None else next((r for r in rows if r.get('event_id') == eid), None)
        event=dict(fields,kind=kind,event_id=eid,work_id=work_id,
            parent_event_id=old.get('parent_event_id') if old else parent,trace_schema=V2_SCHEMA)
        if old is not None:
            stripped={k:v for k,v in old.items() if k not in
                ('seq','utc_at','clock_epoch','monotonic_ns','producer','schema_version')}
            if canonical(stripped)!=canonical(event):raise ValueError('RECEIPT_CHILD_BODY_CONFLICT')
            existing=dict(event_id=eid,event_sha256=digest(old))
        else:
            state=apply_event(state,event);existing=None
        children.append(dict(event=event,existing_event_ref=existing));parent=eid
    return copy.deepcopy(children)

class WorkTraceV2(WorkTraceCandidate):
    """Versioned original Work Owner; no execution, permissions or receipt synthesis."""
    def __init__(self,journal,*,on_ack=None):
        super().__init__(journal);self.on_ack=on_ack;self.owner_verifiers={}
    def register_owner(self,owner_ref,verifier):
        _ref(owner_ref)
        if owner_ref in self.owner_verifiers or not callable(verifier):raise ValueError('ONE_OWNER_VERIFIER_REQUIRED')
        self.owner_verifiers[owner_ref]=verifier
    @reads_trace_v2
    def state(self,work_id):
        with self.journal._mutex:
            state = fold_work(self.journal._borrow_work_events(work_id), work_id)
            if state is not None and 'receipts' in state:
                state['latest_reconciliation'] = current_reconciliations(state)
            return copy.deepcopy(state)
    @reads_trace_v2
    def _unresolved_operations(self):
        with self.journal._mutex:
            _projection_view(self.journal, after=len(self.journal._rows))
            history = self.journal._semantic_state()
            if getattr(self, '_unresolved_generation', None) is not history:
                self._unresolved_generation = history
                self._unresolved_position = 0
                self._unresolved_calls = {}
            events = history['events']
            changed = {r['work_id'] for r in events[self._unresolved_position:]
                       if r.get('trace_schema') in (TRACE_SCHEMA, V2_SCHEMA)}
            for wid in changed:
                rows = history['by_work'][wid]
                if not any(r['kind'] == 'WORK_CREATED' and r.get('trace_schema') == V2_SCHEMA for r in rows):
                    continue
                state = fold_work(rows, wid)
                unresolved = [(wid, kind, cid, call) for kind, cid, call in unresolved_operations(state)]
                if unresolved:
                    self._unresolved_calls[wid] = unresolved
                else:
                    self._unresolved_calls.pop(wid, None)
            self._unresolved_position = len(events)
            return copy.deepcopy([item for items in self._unresolved_calls.values() for item in items])
    @reads_trace_v2
    def unresolved(self):
        return [(wid, cid, call) for wid, _, cid, call in self._unresolved_operations()]
    def dispatch_held(self, work_id):
        permit = getattr(self, '_sealed_dispatch', None)
        for wid, kind, cid, call in self._unresolved_operations():
            if (permit is None or work_id == wid or kind != 'MODEL' or not permit.matches(wid, cid, call)):
                return True
        return False

    def record(self,kind,*,work_id,event_id,parent_event_id=None,before_commit=None,
               required_schema=None,**fields):
        if kind in {'LINEAGE_LINKED','OWNER_RECEIPT_ATTACHED','UNCERTAINTY_RECONCILED',sealed_model_archive.KIND}:raise ValueError('USE_OWNER_AUTHORIZED_PORT')
        validate_v2(kind,fields)
        with self.journal._mutex:
            return self._record_v2(kind,work_id,event_id,parent_event_id,before_commit,fields,
                                   required_schema=required_schema)
    def _record_v2(self,kind,wid,eid,parent,before,fields,artifact_reference=None,required_schema=None):
        if kind == sealed_model_archive.KIND and not sealed_model_archive.permits_write(
                self, wid, eid, fields, artifact_reference):
            raise PermissionError('PINNED_OPERATOR_ARCHIVE_REQUIRED')
        if required_schema is not None and required_schema != V2_SCHEMA:
            raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{required_schema}')
        _ref(wid);_ref(eid)
        if before is not None:
            view = _projection_view(self.journal, work_id=wid)
            rows = view['events']
        else:
            rows = self.journal._borrow_work_events(wid)
        index = self.journal._semantic_state()
        duplicate = index['by_id'].get(eid)
        if (kind == 'UNCERTAINTY_RECONCILED' and duplicate is not None
                and 'operation_type' in duplicate and 'operation_type' not in fields):
            fields = dict(fields, operation_type=duplicate['operation_type'])
        read_only_retry = duplicate is not None and (self.journal._has_ingress or
            'provider_receipt_plan' in self.journal._seen_kinds) and required_schema is None
        if not read_only_retry:
            self.journal.require_schema(V2_SCHEMA, hosted=required_schema is not None)
        if before is not None and (before() is not True or _projection_view(self.journal, work_id=wid) != view):
            raise PermissionError('CURRENT_AUTHORITY_STABLE_CUT_REQUIRED')
        before=None
        if kind == 'MODEL_ATTEMPTED' and duplicate is None and self.dispatch_held(wid):
            raise ValueError('PERSISTENT_OWNER_UNCERTAINTY_HOLD')
        if duplicate is None:
            unique={'WORK_CREATED':'work_id','GAP_RECORDED':'gap_id','LINEAGE_LINKED':'edge_id','MODEL_ATTEMPTED':'model_call_id','TOOL_ATTEMPTED':'tool_call_id','RAW_READ':'raw_read_call_id','OWNER_RECEIPT_ATTACHED':'receipt_id'}.get(kind)
            value=wid if unique=='work_id' else fields.get(unique)
            if unique and any(r['kind']==kind and r.get(unique)==value for r in index['by_kind'].get(kind, ())):raise ValueError('GLOBAL_LOGICAL_ID_ALREADY_EXISTS')
            if kind=='CONTEXT_COMPILED' and any(r['kind']==kind and r.get('context_id')==fields['context_id'] and r.get('work_id')!=wid for r in index['by_kind'].get(kind, ())):raise ValueError('CONTEXT_HAS_ONE_WORK_OWNER')
            state = fold_work(rows, wid)
            if kind == 'UNCERTAINTY_RECONCILED' and 'operation_type' not in fields and state is not None:
                matches = matching_owner_operations(state, fields)
                if len(matches) == 2:
                    origin = [op for op, call in matches
                              if call.get('owner_receipt', {}).get('receipt_id') == fields['receipt_id']]
                    if len(origin) == 1:
                        fields = dict(fields, operation_type=origin[0])
            apply_event(copy.deepcopy(state),dict(fields,trace_schema=V2_SCHEMA,kind=kind,work_id=wid))
        if artifact_reference is not None and not read_only_retry:self.journal.bind_artifact(artifact_reference)
        if parent is None:parent=duplicate.get('parent_event_id') if duplicate else next((r['event_id'] for r in reversed(rows) if r.get('work_id')==wid),None)
        if read_only_retry:
            envelope = {'seq', 'schema_version', 'producer', 'utc_at', 'monotonic_ns', 'clock_epoch', 'event_id'}
            payload = {k:v for k,v in duplicate.items() if k not in envelope}
            payload.setdefault('parent_event_id', None)
            if canonical(payload) != canonical(dict(fields, kind=kind, work_id=wid,
                                                     parent_event_id=parent, trace_schema=V2_SCHEMA)):
                raise ValueError('EVENT_ID_CONFLICT')
            row = copy.deepcopy(duplicate)
        else:
            row=self.journal.event(kind,event_id=eid,work_id=wid,parent_event_id=parent,trace_schema=V2_SCHEMA,before_commit=before,required_schema=required_schema,**fields)
        if self.on_ack:
            try:
                store = self.journal._work_records
                if duplicate is not None and self.on_ack in (getattr(store, 'replay', None),
                                                             getattr(store, 'ensure_projected', None)):
                    ack = self.on_ack(cut=row['seq'])
                else:
                    ack = self.on_ack()
            except Exception as exc:
                # Journal acknowledgement already succeeded. Keep its exact event and the projection failure.
                ack = dict(status='PROJECTION_PENDING', reason=f'{type(exc).__name__}: {exc}')
            if isinstance(ack, dict) and ack.get('status') == 'PROJECTION_PENDING':
                return dict(row, projection_status=ack['status'], required_cut=row['seq'],
                            projection_ack=ack, commit_status='IDENTICAL_REPLAY' if duplicate else 'COMMITTED')
        return row
    def plan_receipt_children(self, work_id, specifications):
        """Freeze exact original Trace children before any receipt artifact is written."""
        with self.journal._mutex:
            rows = self.journal._borrow_work_events(work_id)
            by_id = self.journal._semantic_state()['by_id']
            return plan_receipt_children(rows, work_id, specifications, by_id=by_id)

    def _borrowed_cut_sig(self):
        v = _projection_view(self.journal, borrowed=True)
        return (v['cut'], v['prefix_sha256']), v

    def link_work(self,*,work_id,old_work_id,edge_id,relation,source_refs,authority_check_ref,authorize,event_id,gap_id=None,resolution_receipt_ref=None):
        with self.journal._mutex:
            cut_sig, cut = self._borrowed_cut_sig()
            def allowed():return authorize(work_id) is True and authorize(old_work_id) is True
            if not allowed():raise PermissionError('CURRENT_WORK_VISIBILITY_REQUIRED')
            if self._borrowed_cut_sig()[0] != cut_sig:raise ValueError('AUTHORITY_CALLBACK_CHANGED_CUT')
            old=fold_work(cut['events'],old_work_id);new=fold_work(cut['events'],work_id)
            if not old or old['state']!='CLOSED' or not new:raise ValueError('OLD_CLOSED_AND_NEW_WORK_REQUIRED')
            if gap_id is not None and gap_id not in old['gaps']:raise ValueError('OLD_GAP_REQUIRED')
            if relation=='RESOLVES' and any(r['kind']=='LINEAGE_LINKED' and r.get('gap_id')==gap_id and r.get('relation')=='RESOLVES' and r.get('event_id')!=event_id for r in cut['events']):raise ValueError('GAP_ALREADY_RESOLVED')
            fields=dict(old_work_id=old_work_id,gap_id=gap_id,edge_id=edge_id,relation=relation,source_refs=source_refs,authority_check_ref=authority_check_ref,resolution_receipt_ref=resolution_receipt_ref);validate_v2('LINEAGE_LINKED',fields)
            if not allowed() or self._borrowed_cut_sig()[0] != cut_sig:raise PermissionError('CURRENT_WORK_VISIBILITY_REQUIRED')
            return self._record_v2('LINEAGE_LINKED',work_id,event_id,None,None,fields)
    def attach_owner_receipt(self,work_id,receipt):
        fields=copy.deepcopy(receipt);validate_v2('OWNER_RECEIPT_ATTACHED',fields)
        with self.journal._mutex:
            verifier=self.owner_verifiers.get(fields['owner_ref']);cut_sig, _ = self._borrowed_cut_sig()
            if verifier is None or verifier(copy.deepcopy(fields),'ATTACH') is not True or self._borrowed_cut_sig()[0] != cut_sig:raise PermissionError('ORIGINAL_OWNER_VERIFICATION_REQUIRED')
            self.journal.verify_artifacts([{'receipt':{'ref':fields['receipt_ref'],'sha256':fields['receipt_sha256']}}])
            return self._record_v2('OWNER_RECEIPT_ATTACHED',work_id,'owner-receipt:'+fields['receipt_id'],None,None,fields,artifact_reference={'ref':fields['receipt_ref'],'sha256':fields['receipt_sha256']})
    def reconcile_owner(self,work_id,*,original_call_id,owner_ref,owner_operation_id,verification_ref,receipt_id,operation_type=None):
        fields=dict(original_call_id=original_call_id,owner_ref=owner_ref,owner_operation_id=owner_operation_id,verification_ref=verification_ref,receipt_id=receipt_id)
        if operation_type is not None:
            fields['operation_type'] = operation_type
        with self.journal._mutex:
            verifier=self.owner_verifiers.get(owner_ref);cut_sig, _ = self._borrowed_cut_sig()
            if verifier is None or verifier(dict(fields),'RELEASE_GATE') is not True or self._borrowed_cut_sig()[0] != cut_sig:raise PermissionError('OWNER_GATE_RELEASE_REQUIRED')
            return self._record_v2('UNCERTAINTY_RECONCILED',work_id,'owner-reconcile:'+receipt_id,None,None,fields)
    def detect_recovery_uncertainty(self):
        with self.journal._mutex:
            for wid, kind, cid, call in self._unresolved_operations():
                if call['stage'] not in TERMINAL and not call.get('ambiguous_owner_event'):
                    self.record('RECOVERY_UNCERTAINTY_DETECTED', work_id=wid,
                                event_id='recovery-' + kind.lower() + ':' + cid,
                                original_call_id=cid, operation_type=kind, owner_ref=call['owner_ref'],
                                owner_operation_id=call['owner_operation_id'], uncertainty_ref='original-intent:' + cid)


_RECEIPT_TRACE_READERS=tuple((WorkTraceV2,m) for m in
    (WorkTraceV2.state,WorkTraceV2.record,WorkTraceV2._record_v2,WorkTraceV2.plan_receipt_children))

_RECEIPT_TRACE_PURE_READERS=tuple((n,globals()[n]) for n in
    ('plan_receipt_children','fold_work','apply_event','aggregate','validate_v2','_projection_view'))
