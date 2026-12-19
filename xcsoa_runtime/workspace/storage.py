"""P1 fixture shards + Controller-owned evidence spool. Never opens production DB."""
from pathlib import Path
from contextlib import closing, contextmanager, nullcontext
from contextvars import ContextVar
import bisect, copy, errno, hashlib, hmac, json, math, os, sqlite3, threading, time, uuid
from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock
from datetime import datetime, timezone
from fractions import Fraction
from types import ModuleType
from inspect import getattr_static
from xcsoa_runtime.auth import ProviderBinding, InboundPolicy, InboundAuthority
from xcsoa_runtime.channel_adapter import SyntheticEventAdapter
from xcsoa_runtime.legacy_schema import SCHEMA_SQL
try:
    from studio_archive import MessageArchive
except ImportError:
    class MessageArchive:
        """Minimal single-owner fallback when legacy archive module is absent."""
        def __init__(self, *args, **kwargs):
            self.args = args
            self.kwargs = kwargs

try:
    from studio_organization import StudioOrganizationStore
except ImportError:
    class StudioOrganizationStore:
        """Minimal single-owner fallback when multi-member organization store is absent."""
        def __init__(self, *args, **kwargs):
            self.args = args
            self.kwargs = kwargs

# Active only while a caller is reading cold Output proofs. Other journal IO
# retains its existing entry points and limits.
_history_meter = ContextVar('historical_output_proof_meter', default=None)


def _proof_bytes(path):
    meter = _history_meter.get()
    if meter is None:
        return path.read_bytes()
    import stat
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise JournalRecoveryError('ARTIFACT_SCOPE_HOLD')
        meter.reserve(info.st_size)
        raw = file.read(info.st_size)
        meter.cost['file_reads'] += 1
        meter.cost['file_bytes'] += len(raw)
        if len(raw) != info.st_size or os.fstat(file.fileno()).st_size != len(raw):
            raise JournalRecoveryError('ARTIFACT_HASH_CONFLICT')
        meter.check()
        return raw


@contextmanager
def metered_history_proofs(meter):
    from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
    if meter is None or meter is not current_source_read_meter():
        raise ValueError('CURRENT_HISTORY_READ_WINDOW_REQUIRED')
    token = _history_meter.set(meter)
    try:
        yield
    finally:
        _history_meter.reset(token)


def canonical(v):
    return json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)

def digest(v):
    return hashlib.sha256(v if isinstance(v, bytes) else canonical(v).encode()).hexdigest()

_PLANNING_SCALARS = frozenset((str, int, bool, float, bytes, type(None)))


def _copy_planning_value(value, memo):
    """Detach a verified planning snapshot while preserving aliases and extension types."""
    value_type = type(value)
    if value_type in _PLANNING_SCALARS:
        return value
    identity = id(value)
    if identity in memo:
        return memo[identity]
    if value_type is dict:
        result = {}
        memo[identity] = result
        for key, child in value.items():
            copied_key = key if type(key) in _PLANNING_SCALARS else _copy_planning_value(key, memo)
            result[copied_key] = child if type(child) in _PLANNING_SCALARS else _copy_planning_value(child, memo)
        return result
    if value_type is list:
        result = []
        memo[identity] = result
        result.extend([child if type(child) in _PLANNING_SCALARS else _copy_planning_value(child, memo)
                       for child in value])
        return result
    return copy.deepcopy(value, memo)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def durable_publish(path, raw, *, replace=False, failure_hook=None, private=False):
    """Publish complete bytes before a reference can be acknowledged."""
    path = Path(path)
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('ARTIFACT_SYMLINK_HOLD')
    missing = []
    parent = path.parent
    while not parent.exists(): missing.append(parent); parent = parent.parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700); sync_directory(directory.parent)
    if path.exists() and not replace: raise FileExistsError(path)
    temporary = path.with_name(path.name+'.pending-'+uuid.uuid4().hex)
    # Failed temporary files are deliberately retained for diagnosis.
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600 if private else 0o666), 'wb') as f:
        if f.write(raw) != len(raw): raise OSError('SHORT_ARTIFACT_WRITE')
        f.flush(); os.fsync(f.fileno())
    if failure_hook: failure_hook('before_publish')
    if replace: os.replace(temporary, path)
    else:
        # link is an atomic no-replace publication on this filesystem.
        os.link(temporary, path); temporary.unlink()
    if failure_hook: failure_hook('after_publish')
    sync_directory(path.parent)
    if failure_hook: failure_hook('after_directory_sync')


RELOCATION_SCHEMA = 'WORK_WRITER_RELOCATION_V1'
TRACE_V1 = 'work-trace.candidate.v1'
TRACE_V2 = 'work-trace.v2'
TASK_SCHEMA = 'B01_TASK_OBLIGATIONS_V1'
TASK_SCHEMA_V2 = 'B01_TASK_OBLIGATIONS_V2'
TASK_ACCEPTED = 'task_obligations_accepted'
ESTIMATE_SCHEMA = 'B01_INITIAL_ESTIMATE_V1'
ESTIMATE_ACCEPTED = 'initial_estimate_accepted'
CONTEXT_REQUEST_SCHEMA = 'CONTEXT_REQUEST_V2'
CONTEXT_REQUEST_ACCEPTED = 'context_request_accepted'
NEXT_CALL_SCHEMA = 'TESSERA_ACCEPTED_NEXT_CALL_V1'
LIGHT_NEXT_CALL_SCHEMA = 'TESSERA_LIGHT_NEXT_CALL_V1'
NEXT_CALL_SCHEMAS = (NEXT_CALL_SCHEMA, LIGHT_NEXT_CALL_SCHEMA)
NEXT_CALL_ACCEPTED = 'next_call_accepted'
NEXT_CALL_BOUND = 'next_call_bound'
COMPLETION_SCHEMA = 'TESSERA_COMPLETION_V1'
COMPLETION_KINDS = frozenset(('deliverable_accepted',))
TASK_OUTCOME_SCHEMA = 'TESSERA_TASK_OUTCOME_V1'
TASK_OUTCOME_KIND = 'task_outcome_committed'
FINALIZE_SCHEMA = 'TESSERA_FINALIZE_PHASE_V1'
FINALIZE_KIND = 'finalize_phase_accepted'
RESOURCE_PHASE_SCHEMA = 'B01_RESOURCE_PHASE_V1'
RESOURCE_PHASE_KIND = 'resource_estimate_refined'
PROBE_SCHEMA = 'TESSERA_INTENT_PROBE_V1'
SEMANTIC_PROBE_SCHEMA = 'TESSERA_MODEL_INTENT_PROBE_V2'
PROBE_SCHEMAS = (PROBE_SCHEMA, SEMANTIC_PROBE_SCHEMA)
PROBE_KIND = 'intent_probe_reserved'



def _require_finalize_readers(runtime):
    from .controller import Controller, _PROGRESS_CONTROLLER_READERS
    owner=getattr(runtime,'controller',None)
    if type(owner) is not Controller:
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:finalize original Controller')
    expected=next(x for x in _PROGRESS_CONTROLLER_READERS if x[0]=='require_progress_readers')
    bound=getattr(owner,'require_progress_readers',None)
    if getattr(bound,'__func__',None) is not expected[1]:
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:finalize reader gate')
    bound()


ADOPTION_KIND = 'prior_input_accepted'
ADOPTION_SCHEMA = 'TESSERA_ACCEPTANCE_RECEIPT_ADOPTED_V1'
OUTPUT_ADOPTION_SCHEMA = 'TESSERA_ACCEPTANCE_RECEIPT_OUTPUT_V1'
ADOPTION_SCHEMAS = (ADOPTION_SCHEMA, OUTPUT_ADOPTION_SCHEMA)
TOOL_RESULT_SCHEMA = 'TESSERA_TOOL_RESULT_V2'


def validate_tool_result_row(row):
    """Pure reader for the required final-payload assessment family."""
    keys = ('observation_ref','call_id','work_id','revision','output_type','result','assessment')
    assessment = row.get('assessment')
    if (row.get('kind') != 'tool_result' or row.get('required_schema') != TOOL_RESULT_SCHEMA
            or any(k not in row for k in keys) or type(row['revision']) is not int or row['revision'] < 1
            or any(type(row[k]) is not str or not row[k] for k in ('observation_ref','call_id','work_id','output_type'))
            or type(row['result']) is not dict or type(assessment) is not dict
            or assessment.get('schema') != 'RESULT_ASSESSMENT_V1'
            or assessment.get('technical_validity') != 'VALID'
            or assessment.get('business_acceptance') != 'NOT_EVALUATED'
            or assessment.get('payload_sha256') != digest(row['result'])
            or type(assessment.get('dependency_eligible')) is not bool
            or type(assessment.get('domain_outcome')) is not str
            or type(assessment.get('result_contract')) is not dict
            or assessment['result_contract'].get('output_type') != row['output_type']
            or type(assessment.get('validator')) is not dict
            or type(assessment['validator'].get('version')) is not int
            or assessment['validator']['version'] < 1
            or not _sha256_text(assessment['validator'].get('identity'))
            or not _sha256_text(assessment.get('descriptor_sha256'))
            or not _sha256_text(assessment.get('source_dependencies_sha256'))
            or type(assessment.get('descriptor_binding')) is not dict
            or row.get('artifact') != dict(ref='observations/'+row['observation_ref']+'.json',
                sha256=digest({k:row[k] for k in keys}))):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:tool result assessment')
    if 'source_read_cost' in row:
        cost=row['source_read_cost']
        fields={'metadata_rows','sql_rows','body_rows','body_objects','body_bytes',
                'file_reads','file_bytes','vm_steps','connections','reserved_bytes','elapsed_ms'}
        if (type(cost) is not dict or set(cost)!={'schema','cost_cut','additive','limits','actual_cost'}
                or cost['schema']!='SOURCE_READ_COST_V1'
                or cost['cost_cut']!='FINAL_SOURCE_PROOF_BEFORE_TOOL_RESULT_COMMIT'
                or cost['additive'] is not False or type(cost['limits']) is not dict
                or set(cost['limits'])!={'max_rows','max_bytes','max_vm_steps','deadline_ms'}
                or any(type(v) is not int or v<1 for v in cost['limits'].values())
                or type(cost['actual_cost']) is not dict or set(cost['actual_cost'])!=fields
                or any(type(v) is not int or v<0 for v in cost['actual_cost'].values())):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:tool source cost witness')
    return row


def fold_tool_results(events):
    """Rebuild durable results only; orphan artifacts are never handler retries."""
    dispatches = {}; results = {}
    for row in events:
        if row['kind'] == 'tool_dispatch': dispatches[row['call_id']] = row
        if row.get('required_schema') != TOOL_RESULT_SCHEMA: continue
        validate_tool_result_row(row)
        dispatch = dispatches.get(row['call_id']); assessment = row['assessment']
        if (dispatch is None or any(row[k] != dispatch[k] for k in ('work_id','revision'))
                or dispatch['tool_ref'] != assessment['tool_ref']
                or any(dispatch.get(k) != assessment['descriptor_binding'].get(k)
                    for k in ('definition_sha256','schema_sha256','handler_identity'))
                or row['observation_ref'] in results):
            raise ValueError('RESULT_DISPATCH_OR_DUPLICATE_CONFLICT')
        results[row['observation_ref']] = copy.deepcopy(row)
    return results


def _require_task_outcome_readers(runtime):
    from .runtime_assembly import _TASK_OUTCOME_RUNTIME_READER
    reader = getattr(runtime, 'require_task_outcome_readers', None)
    if (getattr(reader, '__self__', None) is not runtime
            or getattr(reader, '__func__', None) is not _TASK_OUTCOME_RUNTIME_READER):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task outcome reader gate')
    return reader()


def _require_completion_readers(runtime):
    from .runtime_assembly import _COMPLETION_RUNTIME_READER
    reader=getattr(runtime,'require_completion_readers',None)
    if (getattr(reader,'__self__',None) is not runtime or getattr(reader,'__func__',None) is not _COMPLETION_RUNTIME_READER):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:completion reader gate')
    return reader()


CURRENT_READ_SCHEMA = 'TESSERA_CURRENT_READ_V1'
CURRENT_READ_KINDS = frozenset(('current_read_required','current_read_satisfied'))


def _require_current_read_readers(runtime):
    from .runtime_assembly import _CURRENT_READ_RUNTIME_READER
    reader=getattr(runtime,'require_current_read_readers',None)
    if (getattr(reader,'__self__',None) is not runtime
            or getattr(reader,'__func__',None) is not _CURRENT_READ_RUNTIME_READER):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:current read gate')
    return reader()


PLAN_CONTROL_SCHEMA = 'TESSERA_PLAN_CONTROL_V1'
PLAN_CONTROL_SCHEMAS = (PLAN_CONTROL_SCHEMA, LIGHT_NEXT_CALL_SCHEMA)
PLAN_CONTROL_KINDS = frozenset(('plan_accepted', 'plan_call_bound', 'control_accepted', 'plan_calibration_accepted'))


def _require_plan_control_readers(runtime):
    from .runtime_assembly import _PLAN_CONTROL_RUNTIME_READER
    reader=getattr(runtime,'require_plan_control_readers',None)
    if (getattr(reader,'__self__',None) is not runtime
            or getattr(reader,'__func__',None) is not _PLAN_CONTROL_RUNTIME_READER):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:plan control reader gate')
    return reader()
CALL_CLAIM_SCHEMA = 'TESSERA_CALL_CLAIM_V1'
CALL_CLAIM_KINDS = frozenset(('call_claim_granted', 'call_claim_consumed',
                              'call_claim_bound', 'call_request_deferred'))


RECEIPT_SCHEMA = 'PROVIDER_RECEIPT_V1'
RECEIPT_PLAN = 'provider_receipt_plan'
RECEIPT_CHILD = 'provider_receipt_child'
RECEIPT_COMMIT = 'provider_receipt_committed'
RECEIPT_KINDS = frozenset((RECEIPT_PLAN, RECEIPT_CHILD, RECEIPT_COMMIT))
RECEIPT_STAGES = frozenset(('ADMITTED', 'SUBMIT_INTENT', 'SUBMIT_ATTEMPTED',
                           'BACKEND_STARTED', 'BACKEND_COMPLETED', 'TERMINAL'))
RECEIPT_CORRELATION_FIELDS = frozenset(('work_id','work_revision','context_id',
    'context_revision','model_call_id','provider_owner_ref','request_payload_hash'))

OUTPUT_LINK_SCHEMA = 'OUTPUT_LINK_V1'
OUTPUT_LINKED = 'output_link_committed'


def validate_output_link_row(row):
    from .output_records import validate_pending_link
    fields={'kind','required_schema','event_id','work_id','pending_link','pending_link_sha256'}
    envelope={'seq','schema_version','producer','utc_at','monotonic_ns','clock_epoch','parent_event_id'}
    if (row.get('kind')!=OUTPUT_LINKED or row.get('required_schema')!=OUTPUT_LINK_SCHEMA
            or not fields<=row.keys() or not row.keys()<=fields|envelope
            or row.get('parent_event_id') is not None
            or 'seq' in row and (row.get('schema_version')!=2 or row.get('producer')!='workspace.Journal')):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:output link family')
    link=validate_pending_link(row['pending_link'])
    if (link['body_state']!='VISIBLE' or row['pending_link_sha256']!=digest(link)
            or row['event_id']!='output-link:'+link['output_id']
            or row['work_id']!=link['identity']['work_id']):
        raise JournalRecoveryError('OUTPUT_LINK_IDENTITY_MISMATCH')
    return link


def fold_output_links(rows):
    """Pure Output link reader; never reads bodies, mutates state or dispatches."""
    output={};seen={};seen_by_work={};streams=[]
    for row in rows:
        if row.get('kind')=='WORK_STORAGE_BOUND':streams.append(row['stream_id'])
        if row.get('kind')==OUTPUT_LINKED or row.get('required_schema')==OUTPUT_LINK_SCHEMA:
            link=validate_output_link_row(row);identity=link['identity'];fact=link['body_fact']
            source=seen.get(fact['event_ref'])
            if (streams!=[identity['origin_stream']] or source is None
                    or source['kind']!='captured_result' or digest(source)!=fact['event_sha256']
                    or source.get('work_id')!=identity['work_id']
                    or type(source.get('revision')) is not int or source['revision']!=identity['work_revision']
                    or type(source.get('value')) is not dict or source['value'].get('kind')!='final'
                    or type(source['value'].get('answer')) is not str
                    or digest(source['value']['answer'].encode('utf-8'))!=link['body_sha256']
                    or len(source['value']['answer'].encode('utf-8'))!=link['body_bytes']):
                raise JournalRecoveryError('OUTPUT_LINK_ORIGINAL_CAPTURE_REQUIRED')
            prior=seen_by_work.get(identity['work_id'], ())
            created=[r for r in prior if r['kind']=='WORK_CREATED']
            starts=[r for r in prior if r['kind']=='model_start'
                    and r.get('revision')==identity['work_revision'] and r.get('input')==identity['goal_ref']['artifact']]
            contexts=[r for r in prior if r['kind']=='CONTEXT_COMPILED'
                      and r.get('projection_ref')==identity['goal_ref']['artifact']['ref']]
            attempts=[r for r in prior if r['kind']=='MODEL_ATTEMPTED'
                      and r.get('model_call_id')==identity['call_ref'] and r.get('work_revision')==identity['work_revision']]
            ends=[r for r in prior if r['kind']=='model_end'
                  and r.get('revision')==identity['work_revision'] and r['seq']<source['seq']]
            if (len(created)!=1 or created[0].get('scope_ref')!=identity['scope_ref']
                    or len(starts)!=1 or len(contexts)!=1 or len(attempts)!=1
                    or (contexts[0]['context_id'],contexts[0]['context_revision'])!=
                       (attempts[0]['context_id'],attempts[0]['context_revision'])
                    or not starts[0]['seq']<attempts[0]['seq']<source['seq']
                    or not ends or not attempts[0]['seq']<ends[-1]['seq']
                    or ends[-1].get('output',{}).get('ref')!='model_outputs/'+identity['work_id']+'-'+str(starts[0].get('call_number'))+'.json'
                    or ends[-1].get('provider_evidence',{}).get('attempt_evidence_ref')!=identity['call_ref']):
                raise JournalRecoveryError('OUTPUT_LINK_ORIGINAL_CALL_SCOPE_REQUIRED')
            if link['output_id'] in output:raise JournalRecoveryError('OUTPUT_LINK_DUPLICATE')
            output[link['output_id']]=row
        eid = row.get('event_id')
        if eid:
            seen[eid]=row
            rwid = row.get('work_id')
            if rwid is not None:
                seen_by_work.setdefault(rwid, []).append(row)
    return copy.deepcopy(output)


def _require_output_readers(journal, writer=None):
    actual=getattr(journal,'require_output_readers',None)
    if (getattr(actual,'__func__',None) is not _OUTPUT_GATE):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:output reader gate')
    return actual(writer)


def provider_receipt_key(envelope):
    if (type(envelope) is not dict or set(envelope) != {'schema','correlation','stage','evidence'}
            or envelope['schema'] != RECEIPT_SCHEMA or envelope['stage'] not in RECEIPT_STAGES
            or type(envelope['correlation']) is not dict
            or set(envelope['correlation']) != RECEIPT_CORRELATION_FIELDS
            or type(envelope['evidence']) is not dict
            or len(canonical(envelope).encode()) > 8 * 1024 * 1024):
        raise ValueError('PROVIDER_RECEIPT_ENVELOPE_REQUIRED')
    c = envelope['correlation']
    for key in ('work_id','context_id','model_call_id','provider_owner_ref'):
        if type(c[key]) is not str or not 1 <= len(c[key]) <= 1024:
            raise ValueError('PROVIDER_RECEIPT_CORRELATION_REQUIRED')
    if any(type(c[k]) is not int or c[k] < 1 for k in ('work_revision','context_revision')):
        raise ValueError('PROVIDER_RECEIPT_CORRELATION_REQUIRED')
    return digest([RECEIPT_SCHEMA,c['provider_owner_ref'],c['model_call_id'],envelope['stage']])


def _receipt_shape(row):
    common={'kind','required_schema','event_id','work_id','receipt_key'}
    physical={'seq','schema_version','producer','utc_at','monotonic_ns','clock_epoch','parent_event_id'}
    kind=row.get('kind')
    extra={RECEIPT_PLAN:{'plan','plan_hash'},RECEIPT_CHILD:{'ordinal','child','child_hash','plan_hash'},
           RECEIPT_COMMIT:{'plan_hash','child_refs','artifact'}}.get(kind)
    if (extra is None or row.get('required_schema')!=RECEIPT_SCHEMA
            or not common|extra <= row.keys() or not row.keys() <= common|extra|physical
            or row.get('parent_event_id') is not None or not _sha256_text(row.get('receipt_key'))
            or 'seq' in row and (row.get('schema_version') != 2 or row.get('producer') != 'workspace.Journal')):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:provider receipt family')
    key=row['receipt_key']; stem='provider-receipt:'+key+':'
    if not _sha256_text(row.get('plan_hash')):
        raise ValueError('RECEIPT_PLAN_HASH_REQUIRED')
    if kind==RECEIPT_PLAN:
        plan=row['plan']
        if (type(plan) is not dict or set(plan) - {'submission_rule'} != {'envelope','artifact','children','previous_logical_hash'}
                or 'submission_rule' in plan and plan['submission_rule'] != 'EXACT_ATTEMPT'
                or provider_receipt_key(plan['envelope']) != key or row['plan_hash'] != digest(plan)
                or row['event_id']!=stem+'plan' or row['work_id']!=plan['envelope']['correlation']['work_id']
                or not _sha256_text(plan['previous_logical_hash'])
                or type(plan['children']) is not list or not 1<=len(plan['children'])<=260
                or type(plan['artifact']) is not dict or set(plan['artifact'])!={'ref','sha256'}
                or plan['artifact']['sha256']!=digest(plan['envelope']['evidence'])):
            raise ValueError('RECEIPT_PLAN_INVALID')
        expected='owner_receipts/'+plan['envelope']['correlation']['model_call_id']+'-'+plan['envelope']['stage']+'.json'
        if plan['artifact']['ref']!=expected:raise ValueError('RECEIPT_ARTIFACT_IDENTITY_MISMATCH')
        ids=set()
        from .work_trace import validate_v2
        for child in plan['children']:
            if type(child) is not dict or set(child)!={'event','existing_event_ref'}:
                raise ValueError('RECEIPT_CHILD_INVALID')
            event=child['event'];body={k:v for k,v in event.items() if k not in
                ('kind','work_id','event_id','parent_event_id','trace_schema')}
            if (event.get('trace_schema')!=TRACE_V2 or event.get('work_id')!=row['work_id']
                    or type(event.get('event_id')) is not str or event['event_id'] in ids):
                raise ValueError('RECEIPT_CHILD_IDENTITY_MISMATCH')
            ids.add(event['event_id']);validate_v2(event['kind'],body)
            ref=child['existing_event_ref']
            if ref is not None and (type(ref) is not dict or set(ref)!={'event_id','event_sha256'}
                    or ref['event_id']!=event['event_id'] or not _sha256_text(ref['event_sha256'])):
                raise ValueError('RECEIPT_EXISTING_CHILD_REFERENCE_INVALID')
    elif kind==RECEIPT_CHILD:
        if (type(row['ordinal']) is not int or row['ordinal']<1
                or row['event_id']!=stem+'child:'+str(row['ordinal'])
                or row['child_hash']!=digest(row['child'])):
            raise ValueError('RECEIPT_CHILD_INVALID')
    elif (row['event_id']!=stem+'committed' or type(row['child_refs']) is not list):
        raise ValueError('RECEIPT_COMMIT_INVALID')


def fold_provider_receipts(rows, *, states=None):
    """Pure validation of the original Journal's frozen plans and selected commits."""
    if states is None:
        states = {}
    for row in rows:
        if row.get('kind') not in RECEIPT_KINDS and row.get('required_schema')!=RECEIPT_SCHEMA:continue
        _receipt_shape(row);key=row['receipt_key'];kind=row['kind']
        if kind==RECEIPT_PLAN:
            if key in states:raise JournalRecoveryError('RECEIPT_DUPLICATE_PLAN')
            states[key]={'plan_row':row,'children':{},'commit':None}
            continue
        state=states.get(key)
        if state is None or state['plan_row']['plan_hash']!=row['plan_hash'] or row['work_id']!=state['plan_row']['work_id']:
            raise JournalRecoveryError('RECEIPT_PLAN_REQUIRED')
        if state['commit'] is not None:raise JournalRecoveryError('RECEIPT_ALREADY_COMMITTED')
        plan=state['plan_row']['plan']
        if kind==RECEIPT_CHILD:
            n=row['ordinal']
            if n in state['children'] or n!=len(state['children'])+1 or n>len(plan['children']) or canonical(row['child'])!=canonical(plan['children'][n-1]):
                raise JournalRecoveryError('RECEIPT_CHILD_PLAN_MISMATCH')
            state['children'][n]=row
        else:
            refs=[dict(event_id=r['event_id'],event_sha256=digest(r)) for r in state['children'].values()]
            if (len(state['children'])!=len(plan['children']) or canonical(refs)!=canonical(row['child_refs'])
                    or canonical(row['artifact'])!=canonical(plan['artifact'])):
                raise JournalRecoveryError('RECEIPT_COMPLETE_CHILD_PLAN_REQUIRED')
            state['commit']=row
    return states


def _require_receipt_readers(journal, writer=None):
    method=getattr(journal,'require_receipt_readers',None)
    if (getattr(method,'__func__',None) is not _RECEIPT_GATE
            or getattr(method,'__self__',None) is not journal):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:provider receipt gate')
    return method(writer)


def validate_call_claim_row(row):
    """Strict required-family reader. A claim is not evidence of network sending."""
    fields = {'kind', 'required_schema', 'event_id', 'work_id', 'claim'}
    envelope = {'seq', 'schema_version', 'producer', 'utc_at', 'monotonic_ns',
                'clock_epoch', 'parent_event_id'}
    if (row.get('kind') not in CALL_CLAIM_KINDS or row.get('required_schema') != CALL_CLAIM_SCHEMA
            or not fields <= row.keys() or not row.keys() <= fields | envelope
            or row.get('parent_event_id') is not None or type(row.get('claim')) is not dict):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:call claim envelope')
    body = row['claim']
    common = {'claim_key', 'accepted_ref', 'work_revision', 'generation', 'controlseq',
              'phase', 'attempt_ref', 'input_hash', 'execution_identity', 'finite_deadline',
              'idle_anchor_ref', 'nonce', 'entry_mode'}
    extra = {'claim_ref'} if row['kind'] == 'call_claim_consumed' else (
        {'claim_ref', 'model_call_id', 'request_ref'} if row['kind'] == 'call_claim_bound' else set())
    if (set(body) != common | extra or type(row['work_id']) is not str or not row['work_id']
            or not _sha256_text(body['claim_key']) or not _sha256_text(body['input_hash'])
            or type(body['work_revision']) is not int or body['work_revision'] < 1
            or type(body['generation']) is not int or body['generation'] < 0
            or type(body['controlseq']) is not int or body['controlseq'] < 1
            or body['phase'] != 'PREPARE' or body['entry_mode'] not in ('AUTO', 'EXPLICIT')
            or type(body['nonce']) is not str or not body['nonce']
            or body['attempt_ref'] != 'call-attempt:' + body['claim_key']
            or type(body['finite_deadline']) not in (int, float)
            or not math.isfinite(body['finite_deadline']) or body['finite_deadline'] <= 0
            or type(body['execution_identity']) is not dict
            or body['execution_identity'].get('kind') != 'FOREGROUND'
            or body['execution_identity'].get('work_id') != row['work_id']
            or body['execution_identity'].get('work_revision') != body['work_revision']
            or type(body['idle_anchor_ref']) is not dict
            or set(body['idle_anchor_ref']) != {'event_ref', 'utc_at'}):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:call claim fields')
    accepted = body['accepted_ref']
    if accepted is None:
        if row['kind'] != 'call_request_deferred':
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:accepted claim reference')
    elif (type(accepted) is not dict or type(accepted.get('accepted_event_ref')) is not str
          or not accepted['accepted_event_ref']):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:accepted claim reference')
    prefix = {'call_claim_granted': 'call-claim:', 'call_claim_consumed': 'call-claim-consumed:',
              'call_claim_bound': 'call-claim-bound:', 'call_request_deferred': 'call-deferred:'}[row['kind']]
    if row['event_id'] != prefix + body['claim_key']:
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:call claim event identity')
    if 'claim_ref' in extra and (type(body['claim_ref']) is not dict
            or set(body['claim_ref']) != {'event_ref', 'sha256', 'attempt_ref'}
            or body['claim_ref']['event_ref'] != 'call-claim:' + body['claim_key']
            or body['claim_ref']['attempt_ref'] != body['attempt_ref']
            or not _sha256_text(body['claim_ref']['sha256'])):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:original claim reference')
    if row['kind'] == 'call_claim_bound' and (
            type(body['model_call_id']) is not str or not body['model_call_id']
            or type(body['request_ref']) is not dict or set(body['request_ref']) != {'ref', 'sha256'}
            or not _sha256_text(body['request_ref']['sha256'])):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:claim actual binding')
    return body


def call_claim_ref(row):
    return dict(event_ref=row['event_id'], sha256=digest(row), attempt_ref=row['claim']['attempt_ref'])


def fold_call_claims(rows, *, input_snapshots=None):
    """Pure fold of grants, consumption and pending requests in the original stream."""
    grants, consumed, bound, deferred, previous = {}, {}, {}, {}, {}
    current, anchors = {}, {}
    for row in rows:
        kind = row.get('kind')
        if kind not in CALL_CLAIM_KINDS:
            previous[row.get('event_id')] = row
            if kind == NEXT_CALL_ACCEPTED: current[row.get('work_id')] = row
            if kind in ('input', 'runtime_ingress_handled', 'SUPPLEMENT_RECEIVED',
                        'WORK_REVISION_ADVANCED', 'WORK_CREATED'):
                anchors[row.get('work_id')] = row
            continue
        body = validate_call_claim_row(row)
        key = body['claim_key']
        accepted = body['accepted_ref']
        if accepted is not None:
            from .controller import validate_next_call_reference, next_call_reference
            validate_next_call_reference(accepted)
            original = previous.get(accepted['accepted_event_ref'])
            if (original is None or original.get('kind') != 'next_call_accepted'
                    or current.get(row['work_id']) is not original
                    or canonical(next_call_reference(original)) != canonical(accepted)
                    or original.get('work_id') != row['work_id']
                    or canonical(original['request']['execution_identity']) != canonical(body['execution_identity'])
                    or canonical(original['request']['finite_deadline']) != canonical(body['finite_deadline'])
                    or original['request']['work_revision'] != body['work_revision']
                    or original['request']['selection']['generation'] != body['generation']
                    or key != digest(['Controller.CallClaim', accepted])):
                raise JournalRecoveryError('CALL_CLAIM_ACCEPTANCE_UNBOUND')
        elif key != digest(['Controller.PendingInput', row['work_id'], body['work_revision'], body['input_hash']]):
            raise JournalRecoveryError('CALL_DEFERRED_INPUT_UNBOUND')
        checkpoint = (input_snapshots or {}).get(row['event_id'])
        if (type(checkpoint) is not dict or checkpoint.get('id') != row['work_id']
                or type(checkpoint.get('revision')) is not int
                or checkpoint['revision'] != body['work_revision']
                or digest(checkpoint.get('inputs')) != body['input_hash']):
            raise JournalRecoveryError('CALL_CLAIM_INPUT_CHECKPOINT_UNBOUND')
        anchor = previous.get(body['idle_anchor_ref']['event_ref'])
        if (anchor is None or anchors.get(row['work_id']) is not anchor
                or anchor.get('work_id') != row['work_id']
                or anchor.get('seq') != body['controlseq']
                or canonical(anchor.get('utc_at')) != canonical(body['idle_anchor_ref']['utc_at'])
                or anchor['kind'] not in ('input', 'runtime_ingress_handled', 'SUPPLEMENT_RECEIVED',
                                          'WORK_REVISION_ADVANCED', 'WORK_CREATED')):
            raise JournalRecoveryError('CALL_CLAIM_IDLE_ANCHOR_UNBOUND')
        if kind == 'call_request_deferred':
            if key in deferred:
                raise JournalRecoveryError('CALL_DEFERRED_DUPLICATE')
            deferred[key] = row
        elif kind == 'call_claim_granted':
            if key in grants:
                raise JournalRecoveryError('CALL_CLAIM_DUPLICATE')
            grants[key] = row
        else:
            grant = grants.get(key)
            if grant is None or canonical(body['claim_ref']) != canonical(call_claim_ref(grant)):
                raise JournalRecoveryError('CALL_CLAIM_ORIGINAL_REQUIRED')
            for name, value in grant['claim'].items():
                if canonical(body.get(name)) != canonical(value):
                    raise JournalRecoveryError('CALL_CLAIM_BINDING_CHANGED')
            target = consumed if kind == 'call_claim_consumed' else bound
            if key in target or kind == 'call_claim_bound' and key not in consumed:
                raise JournalRecoveryError('CALL_CLAIM_CONSUMPTION_ORDER')
            if kind == 'call_claim_bound' and not any(
                    r.get('kind') == 'model_start' and r.get('work_id') == row['work_id']
                    and type(r.get('revision')) is int and r['revision'] == body['work_revision']
                    and r['seq'] > consumed[key]['seq']
                    and canonical(r.get('input')) == canonical(body['request_ref'])
                    for r in previous.values()):
                raise JournalRecoveryError('CALL_CLAIM_ACTUAL_INPUT_UNBOUND')
            if kind == 'call_claim_bound':
                starts = [r for r in previous.values() if r.get('kind') == 'MODEL_ATTEMPTED'
                          and r.get('work_id') == row['work_id']
                          and r.get('model_call_id') == body['model_call_id']]
                if starts:
                    if len(starts) != 1 or not any(
                            context.get('kind') == 'CONTEXT_COMPILED'
                            and context.get('work_id') == row['work_id']
                            and context.get('context_id') == starts[0].get('context_id')
                            and canonical(context.get('context_revision')) == canonical(starts[0].get('context_revision'))
                            and context.get('projection_ref') == body['request_ref']['ref']
                            and type(context.get('work_revision')) is int
                            and context['work_revision'] == body['work_revision']
                            for context in previous.values()):
                        raise JournalRecoveryError('CALL_CLAIM_ACTUAL_ATTEMPT_UNBOUND')
                elif body['model_call_id'] != body['request_ref']['ref']:
                    raise JournalRecoveryError('CALL_CLAIM_ACTUAL_ATTEMPT_UNBOUND')
            target[key] = row
        previous[row['event_id']] = row
    granted_claims = {(g['work_id'], g['claim']['work_revision'], g['claim']['input_hash']) for g in grants.values()}
    pending = {key: row for key, row in deferred.items()
               if key not in grants
               and (row['work_id'], row['claim']['work_revision'], row['claim']['input_hash']) not in granted_claims}
    return dict(grants=grants, consumed=consumed, bound=bound, pending=pending)



def _verify_context_artifact_publications(events, contexts):
    """Verify every context request references an already-published immutable artifact."""
    published = {}
    for event in events:
        if event['kind'] == 'artifact_published':
            published.setdefault(event['event_id'], []).append(event)
    for r in contexts:
        req_ref = r['request_ref']
        matches = published.get('artifact:' + req_ref['ref'], ())
        if not any(a['seq'] < r['seq'] and a.get('artifact') == req_ref for a in matches):
            raise JournalRecoveryError('CONTEXT_ARTIFACT_PUBLICATION_UNBOUND')


def _require_call_claim_readers(runtime):
    from .runtime_assembly import _CALL_CLAIM_RUNTIME_READER
    method = getattr(runtime, 'require_call_claim_readers', None)
    if (getattr(method, '__self__', None) is not runtime
            or getattr(method, '__func__', None) is not _CALL_CLAIM_RUNTIME_READER):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:call claim runtime reader')
    return method()


def _require_next_call_readers(runtime):
    from .runtime_assembly import _NEXT_CALL_RUNTIME_READER
    method=getattr(runtime,'require_next_call_readers',None)
    if (getattr(method,'__self__',None) is not runtime or getattr(method,'__func__',None) is not _NEXT_CALL_RUNTIME_READER):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:next call runtime reader')
    return method()

BUDGET_SCHEMA = 'B05_RUN_BUDGET_RESERVE_V1'
BUDGET_SCHEMA_V2 = 'B05_RUN_BUDGET_MULTIROOT_V2'
BUDGET_ADJUST_SCHEMA = 'B05_RUN_BUDGET_POST_ADJUST_V3'
BUDGET_SETTLE_SCHEMA = 'B05_RUN_BUDGET_SETTLEMENT_V4'
BUDGET_ACTUAL_SCHEMA = 'B05_RUN_BUDGET_ACTUAL_MIGRATION_V5'
F0_FAST_COST_SCHEMA = "W3_F0_FAST_COST_V1"
F0_FAST_COST = "run_budget_f0_fast"
EMBEDDING_COST_SCHEMA = "M5_EMBEDDING_COST_V1"
EMBEDDING_COST = "run_budget_embedding"
MODEL_LOAD_COST_SCHEMA = "M4_MODEL_LOAD_COST_V1"
MODEL_LOAD_COST = "run_budget_model_load"
BUDGET_IO_SCHEMA = "B05_RETRIEVAL_COST_V1"
BUDGET_IO = "run_budget_retrieval_cost"
SERVICE_BUDGET_SCHEMA = "B05_SERVICE_RUN_BUDGET_V6"
SHARED_SERVICE_BUDGET_SCHEMA = "B05_SCOPED_SERVICE_BUDGET_V7"
SERVICE_BUDGET_SCHEMAS = (SERVICE_BUDGET_SCHEMA, SHARED_SERVICE_BUDGET_SCHEMA)
MULTIROOT_BUDGET_SCHEMAS = (BUDGET_SCHEMA_V2, SHARED_SERVICE_BUDGET_SCHEMA)
BUDGET_SCHEMAS = (SHARED_SERVICE_BUDGET_SCHEMA, F0_FAST_COST_SCHEMA, EMBEDDING_COST_SCHEMA, MODEL_LOAD_COST_SCHEMA, BUDGET_IO_SCHEMA, SERVICE_BUDGET_SCHEMA, BUDGET_SCHEMA, BUDGET_SCHEMA_V2, BUDGET_ADJUST_SCHEMA, BUDGET_SETTLE_SCHEMA, BUDGET_ACTUAL_SCHEMA)
BUDGET_ACCOUNT = 'run_budget_account_bound'
BUDGET_CONTINUED = 'run_budget_account_continued'
BUDGET_RESERVED = 'run_budget_reserved'
BUDGET_OBSERVED = 'run_budget_observed'
BUDGET_ADJUSTED = 'run_budget_post_adjusted'
BUDGET_SETTLED = 'run_budget_settled'
BUDGET_KINDS = (F0_FAST_COST, EMBEDDING_COST, MODEL_LOAD_COST, BUDGET_IO, BUDGET_ACCOUNT, BUDGET_CONTINUED, BUDGET_RESERVED, BUDGET_OBSERVED, BUDGET_ADJUSTED, BUDGET_SETTLED)


def _budget_text(value):
    return type(value) is str and bool(value.strip())


def _budget_number(value, *, positive=False):
    return (type(value) in (int, float) and math.isfinite(value)
            and (value > 0 if positive else value >= 0))


def budget_root_ref(root):
    """The original Journal root, never the Provider's output directory."""
    return 'journal-root:' + digest(str(Path(root).resolve()))


def _budget_shape(row):
    """Strict required-family reader; a new meaning cannot hide in V1 diagnostics."""
    kind = row.get('kind')
    if kind == F0_FAST_COST or row.get('required_schema') == F0_FAST_COST_SCHEMA:
        return validate_f0_cost(row)
    if kind == EMBEDDING_COST or row.get('required_schema') == EMBEDDING_COST_SCHEMA:
        return validate_embedding_cost(row)
    if kind == MODEL_LOAD_COST or row.get('required_schema') == MODEL_LOAD_COST_SCHEMA:
        return validate_model_load_cost(row)
    if kind == BUDGET_IO or row.get('required_schema') == BUDGET_IO_SCHEMA:
        return validate_budget_retrieval(row)
    if kind == BUDGET_SETTLED or row.get('required_schema') == BUDGET_SETTLE_SCHEMA:
        return validate_budget_settlement(row)
    if kind == BUDGET_ADJUSTED or row.get('required_schema') in (BUDGET_ADJUST_SCHEMA,BUDGET_ACTUAL_SCHEMA):
        return validate_budget_adjustment(row)
    payload = {BUDGET_ACCOUNT: 'account', BUDGET_CONTINUED: 'account', BUDGET_RESERVED: 'reservation',
               BUDGET_OBSERVED: 'observation'}.get(kind)
    envelope = {'seq', 'schema_version', 'producer', 'utc_at', 'monotonic_ns', 'clock_epoch'}
    base = {'kind', 'required_schema', 'event_id', 'work_id', 'parent_event_id'}
    if kind == BUDGET_CONTINUED:
        base |= {'previous_account_sha256', 'accounting_revision'}
        if (row.get('required_schema') not in SERVICE_BUDGET_SCHEMAS or not _sha256_text(row.get('previous_account_sha256'))
                or type(row.get('accounting_revision')) is not int or row['accounting_revision'] < 0):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:service budget continuation')
    if (payload is None or row.get('required_schema') not in BUDGET_SCHEMAS
            or not base - {'work_id', 'parent_event_id'} <= row.keys()
            or not row.keys() <= base | envelope | {payload}
            or row.get('parent_event_id') is not None or type(row.get(payload)) is not dict):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget reserve family')
    body = row[payload]
    identity = {'account_ref', 'root_ref', 'responsibility_ref'}
    if not all(_budget_text(body.get(k)) for k in identity):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget account identity')
    if kind in (BUDGET_ACCOUNT, BUDGET_CONTINUED):
        prefix = 'budget-continued:' if kind == BUDGET_CONTINUED else 'budget-account:'
        service = row['required_schema'] in SERVICE_BUDGET_SCHEMAS
        if service:
            source = body.get('source_receipt')
            required = {'service_ref', 'policy_sha256'}
            if row['required_schema'] == SHARED_SERVICE_BUDGET_SCHEMA:
                validate_budget_controller_policy(source)
                required |= {'controller_policy', 'go_sha256', 'identity_sha256'}
            if (not isinstance(source, dict) or set(source) != required
                    or not _budget_text(source['service_ref'])
                    or not _sha256_text(source['policy_sha256'])
                    or source['policy_sha256'] != digest({k:v for k,v in body.items() if k != 'source_receipt'})):
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:service budget policy')
        expected_event_id = prefix + digest([body[k] for k in sorted(identity)])
        raw_eid = row.get('event_id')
        valid_event_id = raw_eid == expected_event_id
        if (not valid_event_id and kind == BUDGET_CONTINUED
                and row['required_schema'] == SHARED_SERVICE_BUDGET_SCHEMA
                and isinstance(raw_eid, str) and raw_eid.startswith(expected_event_id + ':v7')):
            suffix = raw_eid[len(expected_event_id):]
            if suffix == ':v7':
                valid_event_id = True
            else:
                parts = suffix.split(':')
                valid_event_id = (
                    len(parts) == 4 and parts[1] == 'v7'
                    and parts[2].startswith('rev') and parts[2][3:].isdigit()
                    and len(parts[3]) == 12 and all(ch in '0123456789abcdef' for ch in parts[3])
                )
        if (set(body) != identity | {'max_requests', 'max_seconds', 'max_tokens', 'deadline', 'source_receipt'}
                or type(body['max_requests']) is not int or body['max_requests'] < 1
                or not service and body['max_requests'] > 48
                or not _budget_number(body['max_seconds'], positive=True) or not service and body['max_seconds'] > 1200
                or body['max_tokens'] is not None and (type(body['max_tokens']) is not int or body['max_tokens'] < 1)
                or not (service and body['deadline'] is None) and not _budget_number(body['deadline'], positive=True)
                or type(body['source_receipt']) is not dict or not body['source_receipt']
                or not valid_event_id):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget account')
    elif kind == BUDGET_RESERVED:
        fields = identity | {'attempt', 'attempt_ref', 'request_hash', 'profile_identity', 'bound',
            'bound_basis', 'deadline', 'source_receipt', 'reservation_revision',
            'accounting_revision', 'previous_accounting_revision', 'slot_consumed', 'network_state'}
        attempt = body.get('attempt')
        bound = body.get('bound')
        is_background = type(attempt) is dict and attempt.get('kind') == 'BACKGROUND'
        if is_background:
            valid_attempt = (row['required_schema'] in SERVICE_BUDGET_SCHEMAS
                and set(attempt) == ({'kind','schema','job_id','identity_sha256','call_ref'} |
                    ({'origin_root_ref'} if row['required_schema'] == SHARED_SERVICE_BUDGET_SCHEMA else set()))
                and attempt['schema'] == 'BACKGROUND_ATTEMPT_V1' and _budget_text(attempt['job_id'])
                and _sha256_text(attempt['identity_sha256'])
                and attempt['call_ref'] == 'background-call:' + attempt['identity_sha256']
                and type(body.get('source_receipt')) is dict
                and set(body['source_receipt']) == {'identity_sha256','manifest_sha256'}
                and _sha256_text(body['source_receipt']['manifest_sha256'])
                and body['source_receipt']['identity_sha256'] == attempt['identity_sha256']
                and type(body.get('bound_basis')) is dict and set(body['bound_basis']) == {'input_admission','input_bound','output_bound'}
                and all(type(body['bound_basis'][k]) is int and body['bound_basis'][k] > 0 for k in ('input_bound','output_bound'))
                and isinstance(bound,dict) and bound.get('tokens') == body['bound_basis']['input_bound'] + body['bound_basis']['output_bound'])
        else:
            valid_attempt = (type(attempt) is dict and set(attempt) ==
                ({'kind', 'work_id', 'work_revision', 'generation', 'call_ref'} |
                 ({'origin_root_ref'} if row['required_schema'] in MULTIROOT_BUDGET_SCHEMAS else set()))
                and attempt['kind'] == 'FOREGROUND' and _budget_text(attempt['work_id'])
                and _budget_text(attempt['call_ref']) and type(attempt['work_revision']) is int and attempt['work_revision'] >= 1
                and type(attempt['generation']) is int and attempt['generation'] >= 0)
        if (set(body) != fields or not valid_attempt
                or body['attempt_ref'] != 'attempt:' + digest(attempt)
                or type(bound) is not dict or set(bound) != {'requests', 'seconds', 'tokens'}
                or type(bound['requests']) is not int or bound['requests'] != 1
                or not _budget_number(bound['seconds'], positive=True)
                or type(bound['tokens']) is not int or bound['tokens'] < 1
                or not _sha256_text(body['request_hash']) or not _sha256_text(body['profile_identity'])
                or not _budget_number(body['deadline'], positive=True)
                or type(body['bound_basis']) is not dict or not body['bound_basis']
                or type(body['source_receipt']) is not dict or not body['source_receipt']
                or type(body['reservation_revision']) is not int or body['reservation_revision'] != 1
                or any(type(body[k]) is not int or body[k] < 0 for k in ('accounting_revision', 'previous_accounting_revision'))
                or body['accounting_revision'] != body['previous_accounting_revision'] + 1
                or body['slot_consumed'] is not True or body['network_state'] != 'NOT_OBSERVED'
                or row.get('work_id') != attempt.get('work_id')
                or row['event_id'] != 'budget-reserve:' + digest([body[k] for k in sorted(identity)] + [body['attempt_ref']])):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget reservation')
    else:
        fields = identity | {'reservation_ref', 'reservation_sha256', 'accounting_revision',
                            'previous_accounting_revision', 'receipt', 'receipt_sha256', 'uncertain'}
        if (set(body) != fields or not _budget_text(body['reservation_ref'])
                or not _sha256_text(body['reservation_sha256'])
                or type(body['receipt']) is not dict or not body['receipt']
                or body['receipt_sha256'] != digest(body['receipt']) or type(body['uncertain']) is not bool
                or any(type(body[k]) is not int or body[k] < 0 for k in ('accounting_revision', 'previous_accounting_revision'))
                or body['accounting_revision'] != body['previous_accounting_revision'] + 1
                or row['event_id'] != 'budget-observed:' + body['reservation_ref']):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget observation')


def budget_reservation_receipt(row):
    b = row['reservation']
    return dict(schema=row['required_schema'], reservation_ref=row['event_id'], reservation_revision=b['reservation_revision'],
        accounting_revision=b['accounting_revision'], account_ref=b['account_ref'], root_ref=b['root_ref'],
        responsibility_ref=b['responsibility_ref'], attempt_ref=b['attempt_ref'], request_hash=b['request_hash'],
        reservation_sha256=digest(b), bound=copy.deepcopy(b['bound']))


_BUDGET_METRICS = {
    'input_tokens': ('tokens', 'ATTEMPT_INPUT', ('usage', 'prompt_tokens')),
    'output_tokens': ('tokens', 'ATTEMPT_OUTPUT', ('usage', 'completion_tokens')),
    'active_seconds': ('seconds', 'LOCAL_ACTIVE', ('elapsed',)),
}


def budget_metric_facts(receipt, correlation, *, envelope=None, observed_call_ref=None):
    """Read explicit metric semantics, never guess finality from legacy usage.

    Final token facts require the original P033 transport usage facet. A
    pre-transport failure can instead prove zero usage from its exact P3
    terminal receipt and the absence of submission evidence in its witness.
    """
    if 'verified_non_submission' in receipt:
        if envelope is None and observed_call_ref is None:
            # The passive Work usage view has no settlement witness.
            return None
        if envelope is not None:
            provider_receipt_key(envelope)
            evidence = envelope['evidence']
            if (envelope['stage'] != 'TERMINAL' or canonical(envelope['correlation']) != canonical(correlation)
                    or canonical(evidence.get('receipt')) != canonical(receipt)
                    or evidence.get('returned') is not False or not _budget_text(evidence.get('error_type'))
                    or type(evidence.get('cancel_requested')) is not bool):
                raise ValueError('BUDGET_NON_SUBMISSION_TERMINAL_REQUIRED')
        call_ref = observed_call_ref if envelope is None else correlation['model_call_id']
        reservation = receipt.get('reservation')
        generation = receipt.get('stream_generation')
        transport_fields = {'transport_origin', 'transport_observation', 'local_transport_write',
                            'stream_evidence', 'elapsed', 'usage', 'accounting_metrics'}
        if (receipt.get('attempt_evidence_schema') != 'P3_ATTEMPT_EVIDENCE_V1'
                or receipt.get('attempt_evidence_ref') != call_ref
                or not _budget_text(generation) or not generation.startswith('local-stream:')
                or receipt.get('status') != 'NOT_SUBMITTED' or receipt.get('submission_state') != 'NOT_SUBMITTED'
                or receipt.get('backend_started') is not False or receipt.get('backend_completed', False) is not False
                or type(reservation) is not dict or transport_fields & receipt.keys()
                or any(name.startswith('physical_start') for name in receipt)
                or _budget_image_call(receipt)):
            raise ValueError('BUDGET_NON_SUBMISSION_EVIDENCE_CONFLICT')
        proof = receipt['verified_non_submission']
        correlation_sha256 = proof.get('correlation_sha256') if type(proof) is dict else None
        if (not _sha256_text(correlation_sha256)
                or envelope is not None and correlation_sha256 != digest(correlation)
                or canonical(proof) != canonical(dict(schema='P3_VERIFIED_NON_SUBMISSION_V1',
                    status='VERIFIED_NOT_SUBMITTED', correlation_sha256=correlation_sha256,
                    reservation_sha256=digest(reservation)))):
            raise ValueError('BUDGET_NON_SUBMISSION_PROOF_BINDING')
        if envelope is None:
            # An observation can retain a candidate proof and its reservation.
            return None
        metrics = [dict(metric=name, unit=unit, coverage=coverage, finality='FINAL', value=0,
                        supersedes=[], source_path=['verified_non_submission'],
                        source_facet='verified_non_submission')
                   for name, (unit, coverage, _) in _BUDGET_METRICS.items()]
        return dict(stream_generation=generation, metrics=metrics)
    value = receipt.get('accounting_metrics')
    if value is None:
        return None
    fields = {'schema', 'attempt_ref', 'stream_generation', 'metrics'}
    if (type(value) is not dict or set(value) != fields
            or value['schema'] != 'B05_PROVIDER_METRICS_V1'
            or value['attempt_ref'] != correlation['model_call_id']
            or not _budget_text(value['stream_generation'])
            or value['stream_generation'] != receipt.get('stream_generation')
            or type(value['metrics']) is not list or not value['metrics']):
        raise ValueError('BUDGET_METRIC_SOURCE_BINDING_REQUIRED')
    seen=set(); normalized=[]; observation=None
    for metric in value['metrics']:
        fields={'metric','unit','coverage','finality','value','supersedes','source_path','source_facet'}
        if (type(metric) is not dict or set(metric) != fields or metric['metric'] not in _BUDGET_METRICS
                or metric['finality'] not in ('FINAL','PROVISIONAL','UNKNOWN')
                or type(metric['supersedes']) is not list
                or any(not _budget_text(ref) for ref in metric['supersedes'])
                or len(set(metric['supersedes'])) != len(metric['supersedes'])):
            raise ValueError('BUDGET_METRIC_TYPED_FIELDS_REQUIRED')
        name=metric['metric'];unit,coverage,path=_BUDGET_METRICS[name]
        if (name in seen or metric['unit'] != unit or metric['coverage'] != coverage
                or metric['source_path'] != list(path)
                or metric['source_facet'] != ('local_elapsed' if name=='active_seconds' else 'usage')):
            raise ValueError('BUDGET_METRIC_COVERAGE_OR_UNIT_MISMATCH')
        seen.add(name); amount=metric['value']
        if (metric['finality']=='UNKNOWN' and amount is not None
                or metric['finality']!='UNKNOWN' and
                    (not _budget_number(amount) or unit=='tokens' and type(amount) is not int)):
            raise ValueError('BUDGET_METRIC_UNKNOWN_NOT_ZERO')
        actual=receipt
        for part in path:
            actual=actual.get(part) if type(actual) is dict else None
        if canonical(actual) != canonical(amount):
            raise ValueError('BUDGET_METRIC_SOURCE_VALUE_MISMATCH')
        if metric['finality']=='FINAL':
            if observation is None:
                from xcsoa_runtime.tessera.tessera_wire import validate_transport_observation
                observation=validate_transport_observation(receipt.get('transport_observation'),
                    attempt_ref=correlation['model_call_id'],receipt=receipt)
            if observation['origin'] not in ('NATIVE_PROTOCOL','LOCAL_TRANSPORT'):
                raise ValueError('BUDGET_METRIC_SOURCE_UNQUALIFIED')
            if name=='active_seconds':
                terminal=observation['facets']['terminal']
                if (terminal['status']!='OBSERVED'
                        or terminal['qualification']!='PARSER_VALIDATED_CHAT_END'
                        or receipt.get('backend_completed') is not True
                        or receipt.get('submission_state')!='COMPLETED'):
                    raise ValueError('BUDGET_LOCAL_ACTIVE_FINAL_UNPROVEN')
            else:
                facet=observation['facets']['usage']; raw=facet.get('value')
                if (facet['status']!='OBSERVED' or facet['qualification']!='PARSER_VALIDATED_CHAT_END_STATS'
                        or type(raw) is not dict or raw.get('coverage')!='ATTEMPT_TOTAL'
                        or raw.get('finality')!='FINAL' or canonical(raw.get(name))!=canonical(amount)):
                    raise ValueError('BUDGET_METRIC_FINAL_COVERAGE_UNPROVEN')
        normalized.append(copy.deepcopy(metric))
    return dict(stream_generation=value['stream_generation'],metrics=normalized)


def validate_budget_settlement(row):
    physical={'seq','schema_version','producer','utc_at','monotonic_ns','clock_epoch','parent_event_id'}
    required={'kind','required_schema','event_id','work_id','settlement'}
    if (row.get('kind')!=BUDGET_SETTLED or row.get('required_schema')!=BUDGET_SETTLE_SCHEMA
            or not required <= row.keys() or not row.keys() <= required|physical
            or row.get('parent_event_id') is not None or type(row.get('settlement')) is not dict):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget settlement')
    b=row['settlement']; fields={'account_ref','root_ref','responsibility_ref','reservation_ref',
        'reservation_sha256','reservation_revision','attempt_ref','previous_accounting_revision',
        'accounting_revision','original_deadline','stream_generation','source_receipt','metrics','terminal'}
    if (set(b)!=fields or any(not _budget_text(b[k]) for k in
            ('account_ref','root_ref','responsibility_ref','reservation_ref','attempt_ref','stream_generation'))
            or not _sha256_text(b['reservation_sha256'])
            or type(b['reservation_revision']) is not int or b['reservation_revision']<1
            or type(b['accounting_revision']) is not int or b['accounting_revision']<1
            or type(b['previous_accounting_revision']) is not int or b['previous_accounting_revision']<0
            or b['accounting_revision']!=b['previous_accounting_revision']+1
            or not _budget_number(b['original_deadline'],positive=True) or type(b['terminal']) is not bool):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget settlement identity')
    source=b['source_receipt']
    if (type(source) is not dict or set(source)!={'origin_root_ref','receipt_key','commit_ref',
            'commit_seq','commit_sha256','envelope_sha256','witness'}
            or not _budget_text(source['origin_root_ref'])
            or type(source['commit_seq']) is not int or source['commit_seq']<1
            or any(not _sha256_text(source[k]) for k in ('receipt_key','commit_sha256','envelope_sha256'))
            or source['commit_ref']!='provider-receipt:'+source['receipt_key']+':committed'
            or type(source['witness']) is not dict or set(source['witness'])!={'ref','sha256'}
            or not _budget_text(source['witness']['ref']) or not _sha256_text(source['witness']['sha256'])
            or row['event_id']!='budget-settle:'+digest([b['reservation_ref'],source['origin_root_ref'],source['receipt_key']])
            or type(b['metrics']) is not list or not b['metrics']):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget settlement source')
    verified_non_submission = any(type(metric) is dict and metric.get('source_facet') == 'verified_non_submission'
                                  for metric in b['metrics'])
    if verified_non_submission and (not b['terminal'] or len(b['metrics']) != len(_BUDGET_METRICS)):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget non-submission metrics')
    seen=set()
    for metric in b['metrics']:
        fields={'metric','unit','coverage','finality','value','supersedes','source_path','source_facet'}
        if type(metric) is not dict or set(metric)!=fields or metric.get('metric') not in _BUDGET_METRICS:
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget metric')
        name=metric['metric']; unit,coverage,path=_BUDGET_METRICS[name]
        if verified_non_submission:
            if (name in seen or metric['unit'] != unit or metric['coverage'] != coverage
                    or metric['source_facet'] != 'verified_non_submission'
                    or metric['source_path'] != ['verified_non_submission'] or metric['finality'] != 'FINAL'
                    or type(metric['value']) is not int or metric['value'] != 0 or metric['supersedes'] != []):
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget non-submission metric semantics')
            seen.add(name)
            continue
        if (name in seen or metric['unit']!=unit or metric['coverage']!=coverage
                or metric['source_path']!=list(path)
                or metric['source_facet']!=('local_elapsed' if name=='active_seconds' else 'usage')
                or metric['finality'] not in ('FINAL','PROVISIONAL','UNKNOWN')
                or type(metric['supersedes']) is not list
                or any(not _budget_text(v) for v in metric['supersedes'])
                or len(set(metric['supersedes']))!=len(metric['supersedes'])
                or metric['finality']=='UNKNOWN' and metric['value'] is not None
                or metric['finality']!='UNKNOWN' and (not _budget_number(metric['value'])
                    or unit=='tokens' and type(metric['value']) is not int)):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget metric semantics')
        seen.add(name)


def budget_metric_ref(settlement, metric):
    source=settlement['source_receipt']
    return 'budget-metric:'+digest([settlement['reservation_ref'],source['origin_root_ref'],
        source['receipt_key'],metric['metric'],metric['unit'],metric['coverage']])


def budget_attempt_liability(reserved, adjusted, facts):
    """Exact charged coverage. Provisional is a floor inside its reserved bound."""
    body=adjusted['adjustment'] if adjusted else reserved['reservation']
    bounds={'active_seconds':body['bound']['seconds']}
    if adjusted:
        bounds.update(input_tokens=body['input_admission']['admitted_input_bound'],
                      output_tokens=body['output_tokens'])
    elif body.get('attempt', {}).get('kind') == 'BACKGROUND':
        bounds.update(input_tokens=body['bound_basis']['input_bound'], output_tokens=body['bound_basis']['output_bound'])
    elif {fact['metric'] for fact in facts.values() if fact.get('source_facet') == 'verified_non_submission'
          and fact['finality'] == 'FINAL' and fact['value'] == 0} == _BUDGET_METRICS.keys():
        # The original reservation has one combined token bound before adjustment.
        bounds.update(input_tokens=None, output_tokens=None)
    superseded={ref for fact in facts.values() for ref in fact['supersedes']}
    metrics={};overrun={};conflicts=[]
    for name,bound in bounds.items():
        active=[f for ref,f in facts.items() if ref not in superseded and f['metric']==name]
        finals=[f for f in active if f['finality']=='FINAL']
        values={canonical(f['value']) for f in finals}
        if len(values)>1:raise ValueError('BUDGET_METRIC_FINAL_CONFLICT')
        final=finals[0]['value'] if finals else None
        lower=max((f['value'] for f in active if f['finality']=='PROVISIONAL'),default=None)
        known=max((f['value'] for f in active if f['value'] is not None),default=None)
        conflict=final is not None and lower is not None and lower>final
        if conflict:conflicts.append(name)
        charge_bound = bound if bound is not None else 0
        liability=max(charge_bound,lower) if conflict else (final if final is not None else max(charge_bound,lower or 0))
        if bound is not None and known is not None and known>bound:overrun[name]=known-bound
        metrics[name]=dict(unit=_BUDGET_METRICS[name][0],coverage=_BUDGET_METRICS[name][1],
            reserved_upper_bound=bound,provisional_lower_bound=lower,final_value=final,
            liability=liability,finality='FINAL' if final is not None and not conflict else 'UNKNOWN',
            fact_refs=[ref for ref,f in facts.items() if ref not in superseded and f['metric']==name])
    tokens=(metrics['input_tokens']['liability']+metrics['output_tokens']['liability']
            if 'input_tokens' in metrics else body['bound']['tokens'])
    complete=('input_tokens' in metrics) and all(v['finality']=='FINAL' for v in metrics.values())
    status=('BOUND_EXCEEDED' if overrun else 'UNKNOWN' if conflicts else
            'FINAL' if complete else 'PARTIAL_FINAL' if any(v['finality']=='FINAL' for v in metrics.values()) else 'BOUNDED')
    return dict(status=status,requests=1,tokens=tokens,seconds=metrics['active_seconds']['liability'],
        metrics=metrics,overrun=overrun,conflicts=conflicts,fully_covered=complete and not overrun and not conflicts)


def _budget_image_call(receipt):
    compiled = receipt.get('final_context')
    return ('vision_processing' in receipt or receipt.get('wire_image_part') is not None
            or isinstance(compiled, dict) and compiled.get('compiled_image_part') is not None)


def budget_receipt_terminal(envelope, receipt):
    """Recognize original terminal usage or a proved pre-transport failure."""
    if 'verified_non_submission' in receipt:
        budget_metric_facts(receipt, envelope['correlation'], envelope=envelope)
        return True
    if (envelope['stage']!='TERMINAL' or envelope['evidence'].get('returned') is not True
            or receipt.get('status')!='SUCCESS' or receipt.get('backend_completed') is not True
            or receipt.get('submission_state')!='COMPLETED'):
        return False
    if _budget_image_call(receipt):
        vision = receipt.get('vision_processing')
        if type(vision) is not dict:
            return False
        finality = vision.get('cost_finality')
        if finality not in ('KNOWN_INPUT_TOTAL_MEDIA_BREAKDOWN_UNKNOWN', 'KNOWN_INPUT_TOTAL_AND_MEDIA'):
            return False
        total = vision.get('known_input_tokens')
        if type(total) is not int or total <= 0:
            return False
        if finality == 'KNOWN_INPUT_TOTAL_AND_MEDIA':
            media = vision.get('media_tokens')
            if type(vision.get('processor_witness')) is not dict or type(media) is not int or not 0 < media <= total:
                return False
        elif vision.get('media_tokens') != 'UNKNOWN' or vision.get('text_input_tokens') != 'UNKNOWN':
            return False
        facts = budget_metric_facts(receipt, envelope['correlation'])
        if facts is None or not any(
            m['metric'] == 'input_tokens' and m['finality'] == 'FINAL' and m['value'] == total
            for m in facts['metrics']
        ):
            return False
    from xcsoa_runtime.tessera.tessera_wire import validate_transport_observation
    observation=validate_transport_observation(receipt.get('transport_observation'),
        attempt_ref=envelope['correlation']['model_call_id'],receipt=receipt)
    return (observation['origin']=='LOCAL_TRANSPORT'
        and observation['facets']['terminal']['status']=='OBSERVED'
        and observation['facets']['terminal']['qualification']=='PARSER_VALIDATED_CHAT_END')


# Discarded after one Journal._load. A block hit requires identical canonical
# bytes at the very same sequence offset; a claimed digest is never a cache key.
_cold_witness_blocks = ContextVar('cold_budget_witness_blocks', default=None)
_live_cross_root_settlement = ContextVar('live_cross_root_settlement', default=None)


def _cold_witness_ids(witness, error):
    blocks = _cold_witness_blocks.get()
    rows = witness['physical_rows']
    seen = set()
    for seq, row in enumerate(rows, 1):
        if (type(row) is not dict or type(row.get('seq')) is not int or row['seq'] != seq
                or not _budget_text(row.get('event_id')) or row['event_id'] in seen):
            raise JournalRecoveryError(error)
        seen.add(row['event_id'])
        if not _ingress_row(row):
            row_trace_schema(row)

    # The warm reader validates all rows in sequence before serialization.
    # Cache only the newline encoding; every witness still undergoes that same validation.
    checksum = hashlib.sha256()
    for offset in range(0, len(rows), 4096):
        chunk = rows[offset:offset + 4096]
        if len(chunk) == 4096:
            encoded = canonical(chunk).encode()
            prior = blocks.get(offset)
            if prior is not None and prior[0] == encoded:
                lines = prior[1]
            else:
                lines = b''.join((canonical(row) + '\n').encode() for row in chunk)
                if offset < 64 * 4096 and len(encoded) <= 2 * 1024 * 1024:
                    blocks[offset] = (encoded, lines)
            checksum.update(lines)
        else:
            for sub in range(0, len(chunk), 128):
                sub_chunk = chunk[sub:sub + 128]
                if len(sub_chunk) == 128:
                    sub_key = ('sub128', offset + sub)
                    sub_enc = canonical(sub_chunk).encode()
                    sub_prior = blocks.get(sub_key)
                    if sub_prior is not None and sub_prior[0] == sub_enc:
                        sub_lines = sub_prior[1]
                    else:
                        sub_lines = b''.join((canonical(row) + '\n').encode() for row in sub_chunk)
                        if offset + sub < 64 * 4096 and len(sub_enc) <= 512 * 1024:
                            blocks[sub_key] = (sub_enc, sub_lines)
                    checksum.update(sub_lines)
                else:
                    checksum.update(b''.join((canonical(row) + '\n').encode() for row in sub_chunk))
    if checksum.hexdigest() != witness['prefix_sha256']:
        raise JournalRecoveryError(error)
    return seen


def validate_budget_settlement_witness(settlement, witness, original, adjusted, *, origin_journal=None):
    """Cold verification of the original source commit captured by its Owner."""
    fields={'schema','origin_root_ref','physical_rows','prefix_sha256','receipt_key','artifact','artifact_body'}
    source=settlement['source_receipt']
    if (type(witness) is not dict or set(witness)!=fields
            or witness['schema']!='B05_SETTLEMENT_SOURCE_WITNESS_V1'
            or witness['origin_root_ref']!=source['origin_root_ref']
            or witness['receipt_key']!=source['receipt_key']
            or type(witness['physical_rows']) is not list or not witness['physical_rows']):
        raise JournalRecoveryError('BUDGET_SETTLEMENT_WITNESS_BINDING')
    rows = witness['physical_rows']
    state = None
    # The original account can verify its own live prefix. Foreign roots and
    # cold recovery must be verifiable from the V1 witness alone.
    if type(origin_journal) is Journal and source['origin_root_ref'] == budget_root_ref(origin_journal.root):
        with origin_journal._mutex:
            state = origin_journal._live_settlement_source(witness)
    if state is None:
        if _cold_witness_blocks.get() is not None:
            _cold_witness_ids(witness, 'BUDGET_SETTLEMENT_WITNESS_PREFIX')
        else:
            ids=set()
            for seq,row in enumerate(rows,1):
                if (type(row) is not dict or type(row.get('seq')) is not int or row['seq']!=seq
                        or not _budget_text(row.get('event_id')) or row['event_id'] in ids):
                    raise JournalRecoveryError('BUDGET_SETTLEMENT_WITNESS_PREFIX')
                ids.add(row['event_id'])
                if not _ingress_row(row):row_trace_schema(row)
            raw=b''.join((canonical(row)+'\n').encode() for row in rows)
            if hashlib.sha256(raw).hexdigest()!=witness['prefix_sha256']:
                raise JournalRecoveryError('BUDGET_SETTLEMENT_WITNESS_PREFIX')
        state=fold_provider_receipts(rows).get(source['receipt_key'])
    if state is None or state['commit'] is None:
        raise JournalRecoveryError('BUDGET_SETTLEMENT_DURABLE_RECEIPT_REQUIRED')
    commit=state['commit'];plan=state['plan_row']['plan'];envelope=plan['envelope']
    if (rows[-1]!=commit or commit['event_id']!=source['commit_ref'] or commit['seq']!=source['commit_seq']
            or digest(commit)!=source['commit_sha256'] or digest(envelope)!=source['envelope_sha256']
            or canonical(plan['artifact'])!=canonical(witness['artifact'])
            or canonical(witness['artifact_body'])!=canonical(envelope['evidence'])
            or digest(witness['artifact_body'])!=plan['artifact']['sha256']
            or not any(r['kind']=='artifact_published' and r.get('artifact')==plan['artifact'] for r in reversed(rows))):
        raise JournalRecoveryError('BUDGET_SETTLEMENT_SOURCE_COMMIT_MISMATCH')
    reserved=original['reservation'];attempt=reserved['attempt'];corr=envelope['correlation']
    receipt=envelope['evidence'].get('receipt')
    expected=budget_post_adjust_receipt(original,adjusted) if adjusted else budget_reservation_receipt(original)
    if (type(receipt) is not dict or any(corr[k]!=attempt[a] for k,a in
            (('work_id','work_id'),('work_revision','work_revision'),('model_call_id','call_ref')))
            or receipt.get('attempt_evidence_ref')!=corr['model_call_id']
            or type(receipt.get('reservation')) is not dict
            or canonical({k:v for k,v in receipt['reservation'].items() if k!='status'})!=canonical(expected)):
        raise JournalRecoveryError('BUDGET_SETTLEMENT_OTHER_ATTEMPT_OR_RESERVATION')
    if 'verified_non_submission' in receipt:
        call = corr['model_call_id']
        attempts = [row for row in rows if row['kind'] == 'MODEL_ATTEMPTED' and row.get('model_call_id') == call]
        expected_attempt = dict(work_id=corr['work_id'], work_revision=corr['work_revision'],
                                context_id=corr['context_id'], context_revision=corr['context_revision'],
                                owner_ref=corr['provider_owner_ref'], owner_operation_id=call)
        if (attempt['kind'] != 'FOREGROUND' or len(attempts) != 1
                or any(canonical(attempts[0].get(name)) != canonical(value)
                       for name, value in expected_attempt.items())):
            raise JournalRecoveryError('BUDGET_NON_SUBMISSION_ORIGINAL_WORK_ATTEMPT_REQUIRED')
        conflicting_trace = {'MODEL_REQUEST_SENT', 'MODEL_SUBMIT_INTENT', 'MODEL_SUBMIT_ATTEMPTED',
                             'MODEL_BACKEND_STARTED', 'MODEL_BACKEND_COMPLETED', 'MODEL_TERMINAL',
                             'MODEL_UNKNOWN', 'MODEL_DISCLOSURE_WITHHELD'}
        for row in rows:
            if (row.get('model_call_id') == call and row['kind'] in conflicting_trace
                    or row.get('original_call_id') == call and row['kind'] == 'RECOVERY_UNCERTAINTY_DETECTED'):
                raise JournalRecoveryError('BUDGET_NON_SUBMISSION_DURABLE_STAGE_CONFLICT')
            if row['kind'] == RECEIPT_PLAN:
                staged = row['plan']['envelope']
                if staged['correlation']['model_call_id'] != call:
                    continue
                evidence = staged['evidence']
                staged_receipt = evidence.get('receipt')
                if (staged['stage'] not in ('ADMITTED', 'TERMINAL')
                        or canonical(staged['correlation']) != canonical(corr)
                        or any(name.startswith('physical_start') for name in evidence)
                        or type(staged_receipt) is dict and any(name.startswith('physical_start') for name in staged_receipt)):
                    raise JournalRecoveryError('BUDGET_NON_SUBMISSION_DURABLE_STAGE_CONFLICT')
    selected=budget_metric_facts(receipt,corr,envelope=envelope)
    if (selected is None or canonical(selected['metrics'])!=canonical(settlement['metrics'])
            or selected['stream_generation']!=settlement['stream_generation']
            or budget_receipt_terminal(envelope,receipt)!=settlement['terminal']):
        raise JournalRecoveryError('BUDGET_SETTLEMENT_METRICS_SOURCE_MISMATCH')
    return receipt


def validate_f0_cost(row):
    b = row.get('f0')
    fields = {'operation','request_sha256','profile_sha256','job_key','attempt','root_ref','account_ref',
              'responsibility_ref','bound_seconds','bound_tokens','elapsed','tokens','action'}
    if (row.get('kind') != F0_FAST_COST or row.get('required_schema') != F0_FAST_COST_SCHEMA
            or row.get('work_id') is not None or type(b) is not dict or set(b) != fields
            or any(not _budget_text(b[k]) for k in ('root_ref','account_ref','responsibility_ref'))
            or any(not _sha256_text(b[k]) for k in ('job_key','request_sha256','profile_sha256','operation'))
            or type(b['attempt']) is not int or b['attempt'] < 1
            or b['operation'] != digest([b['job_key'],b['attempt'],b['request_sha256'],b['profile_sha256']])
            or b['action'] not in ('RESERVE','OBSERVED')
            or row.get('event_id') != 'f0-fast:'+digest([b['operation'],b['action']])
            or not _budget_number(b['bound_seconds'], positive=True)
            or type(b['bound_tokens']) is not int or b['bound_tokens'] < 1
            or (b['elapsed'] is not None or b['tokens'] is not None if b['action']=='RESERVE'
                else not _budget_number(b['elapsed']) or type(b['tokens']) is not int
                or not 0 <= b['tokens'] <= b['bound_tokens'])):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:F0 FAST operation cost')


def _is_unlimited_local_service_account(state):
    account = state.get('account') if isinstance(state, dict) else None
    return (
        state.get('schema') == SHARED_SERVICE_BUDGET_SCHEMA
        and isinstance(account, dict)
        and int(account.get('max_requests') or 0) >= 100_000_000
        and float(account.get('max_seconds') or 0) >= 1_000_000_000
    )


def advance_f0_cost(state, row, reserved_seconds):
    b = row['f0']
    account = state['account']
    if (state['schema'] not in SERVICE_BUDGET_SCHEMAS or not account
            or any(b[k] != account[k] for k in ('root_ref','account_ref','responsibility_ref'))):
        raise ValueError('F0_FAST_ACCOUNT_UNBOUND')
    entries = state.setdefault('f0_operations', {})
    bound = Fraction(str(b['bound_seconds']))
    unlimited = _is_unlimited_local_service_account(state)
    if b['action'] == 'RESERVE':
        if (b['operation'] in entries
                or (not unlimited and (state['requests'] >= account['max_requests']
                    or reserved_seconds + bound > Fraction(str(account['max_seconds']))))
                or account['max_tokens'] is not None and state['reserved_tokens']+b['bound_tokens'] > account['max_tokens']):
            raise ValueError('F0_FAST_BUDGET_REJECTED')
        entries[b['operation']] = {'reservation':dict(b), 'receipt':None}
        state['requests'] += 1
        state['reserved_tokens'] += b['bound_tokens']
        reserved_seconds += bound
    else:
        prior = entries.get(b['operation'])
        if (not prior or prior['receipt'] is not None
                or any(b[k] != prior['reservation'][k] for k in b.keys()-{'action','elapsed','tokens'})):
            raise ValueError('F0_FAST_SETTLEMENT_CONFLICT')
        prior['receipt'] = dict(b)
        state['reserved_tokens'] += b['tokens'] - b['bound_tokens']
        state['actual_seconds'] += b['elapsed']
        reserved_seconds += Fraction(str(b['elapsed'])) - bound
    state['reserved_seconds'] = float(reserved_seconds)
    state['accounting_revision'] += 1
    return reserved_seconds


def validate_embedding_cost(row):
    b = row.get('embedding')
    fields = {'operation','profile_sha256','root_ref','account_ref','responsibility_ref','work_id','revision',
              'role','count','input_bytes','bound_seconds','elapsed','action'}
    if (row.get('kind') != EMBEDDING_COST or row.get('required_schema') != EMBEDDING_COST_SCHEMA
            or type(b) is not dict or set(b) != fields or b['work_id'] != row.get('work_id')
            or any(not _budget_text(b[k]) for k in ('operation','root_ref','account_ref','responsibility_ref'))
            or not _sha256_text(b['profile_sha256']) or b['role'] not in ('QUERY','DOCUMENT')
            or any(type(b[k]) is not int or b[k]<1 for k in ('count','input_bytes'))
            or not _budget_number(b['bound_seconds'],positive=True)
            or b['work_id'] is None and (b['revision'] is not None or b['role']!='DOCUMENT')
            or b['work_id'] is not None and (not _budget_text(b['work_id']) or type(b['revision']) is not int or b['revision']<1)
            or b['action'] not in ('RESERVE','OBSERVED') or row.get('event_id') != 'embedding:'+digest([b['operation'],b['action']])
            or (b['elapsed'] is not None if b['action']=='RESERVE' else not _budget_number(b['elapsed']))):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:embedding operation cost')


def advance_embedding_cost(state, row, reserved_seconds):
    b = row['embedding']
    account = state['account']
    if (not account or any(b[k]!=account[k] for k in ('root_ref','account_ref','responsibility_ref'))
            or b['work_id'] is None and state['schema'] not in SERVICE_BUDGET_SCHEMAS):
        raise ValueError('EMBEDDING_ACCOUNT_UNBOUND')
    entries=state.setdefault('embedding_operations', {})
    bound=Fraction(str(b['bound_seconds']))
    unlimited = _is_unlimited_local_service_account(state)
    if b['action']=='RESERVE':
        if (b['operation'] in entries
                or (not unlimited and (state['requests']>=account['max_requests']
                    or reserved_seconds+bound>Fraction(str(account['max_seconds']))))):
            raise ValueError('EMBEDDING_BUDGET_REJECTED')
        entries[b['operation']]={'reservation':dict(b),'receipt':None}
        state['requests']+=1
        reserved_seconds+=bound
    else:
        prior=entries.get(b['operation'])
        if (not prior or prior['receipt'] is not None or
                any(b[k]!=prior['reservation'][k] for k in b.keys()-{'action','elapsed'})):
            raise ValueError('EMBEDDING_OPERATION_SETTLEMENT_MISMATCH')
        prior['receipt']=dict(b)
        state['actual_seconds']+=b['elapsed']
        reserved_seconds+=Fraction(str(b['elapsed']))-bound
    state['reserved_seconds']=float(reserved_seconds)
    state['accounting_revision']+=1
    return reserved_seconds


def validate_model_load_cost(row):
    body = row.get('load')
    fields = {'operation', 'attempt', 'config', 'root_ref', 'account_ref', 'responsibility_ref',
              'work_id', 'revision', 'bound_seconds', 'elapsed', 'witness', 'action'}
    if (row.get('kind') != MODEL_LOAD_COST or row.get('required_schema') != MODEL_LOAD_COST_SCHEMA
            or type(body) is not dict or set(body) != fields or row.get('work_id') != body['work_id']
            or any(not _budget_text(body[k]) for k in ('operation','attempt','account_ref','root_ref','responsibility_ref'))
            or not _sha256_text(body['config']) or not _budget_number(body['bound_seconds'], positive=True)
            or body['work_id'] is None and body['revision'] is not None
            or body['work_id'] is not None and (not _budget_text(body['work_id'])
                or type(body['revision']) is not int or body['revision'] < 1)
            or body['action'] not in ('RESERVE','SETTLE')
            or row.get('event_id') != 'model-load:' + digest([body['operation'], body['action']])):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:model load cost')
    if body['action'] == 'RESERVE':
        valid = body['elapsed'] is None and body['witness'] is None
    else:
        witness = body['witness']
        valid = (_budget_number(body['elapsed']) and type(witness) is dict
                 and witness.get('operation') == body['operation'] and witness.get('attempt') == body['attempt']
                 and witness.get('config') == body['config']
                 and (witness.get('status') == 'READY' and _budget_text(witness.get('instance_ref'))
                      and _budget_text(witness.get('observation_ref')) and witness.get('exit_code') == 0
                      or witness.get('status') == 'NOT_DISPATCHED' and body['elapsed'] == 0
                      and witness.get('exit_code') is None and witness.get('instance_ref') is None
                      and witness.get('observation_ref') == 'PENDING_BEFORE_DISPATCH'))
    if not valid:
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:model load witness')


def advance_model_load_cost(state, row, reserved_seconds):
    body = row['load']
    account = state['account']
    if (not account or any(body[k] != account[k] for k in ('root_ref','account_ref','responsibility_ref'))
            or body['work_id'] is None and state['schema'] not in SERVICE_BUDGET_SCHEMAS):
        raise ValueError('MODEL_LOAD_ACCOUNT_UNBOUND')
    entries = state.setdefault('model_loads', {})
    prior = entries.get(body['operation'])
    bound = Fraction(str(body['bound_seconds']))
    unlimited = _is_unlimited_local_service_account(state)
    if body['action'] == 'RESERVE':
        if prior or (not unlimited and (reserved_seconds + bound > Fraction(str(account['max_seconds'])) or state['requests'] >= account['max_requests'])):
            raise ValueError('MODEL_LOAD_BUDGET_EXHAUSTED_OR_ALREADY_RESERVED')
        entries[body['operation']] = {'reservation':copy.deepcopy(body), 'receipt':None}
        state['requests'] += 1
        reserved_seconds += bound
    else:
        if not prior or prior['receipt'] or any(prior['reservation'][k] != body[k] for k in body.keys() - {'action','elapsed','witness'}):
            raise ValueError('MODEL_LOAD_SETTLEMENT_CONFLICT')
        prior['receipt'] = copy.deepcopy(body)
        if body['witness']['status'] == 'NOT_DISPATCHED':
            state['requests'] -= 1
            state['undispatched_load_count'] = state.get('undispatched_load_count', 0) + 1
        state['actual_seconds'] += body['elapsed']
        reserved_seconds += Fraction(str(body['elapsed'])) - bound
    state['reserved_seconds'] = float(reserved_seconds)
    state['accounting_revision'] += 1
    return reserved_seconds


def validate_budget_retrieval(row):
    """Pure reader for one reserve or receipt on the original account."""
    envelope = {'seq', 'schema_version', 'producer', 'utc_at', 'monotonic_ns', 'clock_epoch', 'parent_event_id'}
    required = {'kind', 'required_schema', 'event_id', 'work_id', 'io'}
    b = row.get('io')
    identity = {'root_ref', 'origin_root_ref', 'account_ref', 'responsibility_ref', 'step_id'}
    numeric = {'accounting_revision', 'previous_accounting_revision', 'revision'}
    if (row.get('kind') != BUDGET_IO or row.get('required_schema') != BUDGET_IO_SCHEMA
            or not required <= row.keys() <= required | envelope or row.get('parent_event_id') is not None
            or not _budget_text(row['work_id']) or type(b) is not dict
            or set(b) != identity | numeric | {'action', 'limits', 'bound', 'cost', 'physical_disk_bytes', 'deadline_ms'}
            or any(not _budget_text(b[k]) for k in identity)
            or any(type(b[k]) is not int or b[k] < 0 for k in numeric)
            or b['revision'] < 1 or b['accounting_revision'] != b['previous_accounting_revision'] + 1
            or b['action'] not in ('RESERVE', 'SETTLE') or type(b['deadline_ms']) is not int
            or b['deadline_ms'] < 1 or b['physical_disk_bytes'] is not None):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:retrieval cost identity')
    keys = {'candidate_rows', 'read_bytes', 'vm_steps'}
    for amounts in (b['limits'], b['bound']):
        if type(amounts) is not dict or set(amounts) != keys or any(type(v) is not int or v < 1 for v in amounts.values()):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:retrieval cost bound')
    if b['action'] == 'RESERVE':
        if b['cost'] is not None:
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:unknown read cost')
    else:
        fields = {'candidate_rows', 'metadata_rows', 'sql_rows', 'body_rows', 'body_objects', 'body_bytes',
            'file_reads', 'file_bytes', 'vm_steps', 'connections', 'reserved_bytes', 'elapsed_ms'}
        if (type(b['cost']) is not dict or set(b['cost']) != fields
                or any(type(v) is not int or v < 0 for v in b['cost'].values())):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:retrieval cost receipt')
    if row['event_id'] != 'retrieval-cost:' + digest([b['root_ref'], b['step_id'], b['action']]):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:retrieval cost ID')


def advance_budget_retrieval(state, row):
    b = row['io']
    account = state['account']
    if (account is None or any(account[k] != b[k] for k in ('account_ref','responsibility_ref','root_ref'))
            or b['previous_accounting_revision'] != state['accounting_revision']
            or account['deadline'] is not None and b['deadline_ms'] > int(account['deadline'] * 1000)):
        raise ValueError('RETRIEVAL_ACCOUNT_OR_CUT_MISMATCH')
    origins = (validate_budget_controller_policy(account['source_receipt'])
        if state['schema'] in MULTIROOT_BUDGET_SCHEMAS else (account['root_ref'],))
    if b['origin_root_ref'] not in origins:
        raise ValueError('RETRIEVAL_ORIGIN_UNBOUND')
    io = state.setdefault('retrieval', dict(limits=b['limits'], used=dict.fromkeys(b['limits'], 0), steps={}))
    if b['limits'] != io['limits']:
        raise ValueError('RETRIEVAL_ACCOUNT_LIMIT_REBIND')
    old = io['steps'].get(b['step_id'])
    unlimited = _is_unlimited_local_service_account(state)
    if b['action'] == 'RESERVE':
        if old is not None or (not unlimited and any(io['used'][k] + n > io['limits'][k] for k,n in b['bound'].items())):
            raise ValueError('RETRIEVAL_BUDGET_EXHAUSTED')
        io['steps'][b['step_id']] = dict(reservation=copy.deepcopy(row), receipt=None)
        for k,n in b['bound'].items():
            io['used'][k] += n
    else:
        if old is None or old['receipt'] is not None:
            raise ValueError('RETRIEVAL_COST_STEP_CONFLICT')
        previous = old['reservation']
        same = ('origin_root_ref', 'bound', 'revision', 'deadline_ms', 'limits')
        if previous['work_id'] != row['work_id'] or any(previous['io'][k] != b[k] for k in same):
            raise ValueError('RETRIEVAL_COST_BINDING_MISMATCH')
        cost = b['cost']
        amounts = dict(candidate_rows=cost['candidate_rows'],
            read_bytes=cost['file_bytes'] + cost['body_bytes'], vm_steps=cost['vm_steps'])
        for key,n in amounts.items():
            io['used'][key] += n - b['bound'][key]
        old['receipt'] = copy.deepcopy(row)
    state['accounting_revision'] = b['accounting_revision']


def _validate_service_continuation(state, row, reserved_seconds):
    old = state['account']
    new = row['account']
    unlimited_v7_renewal = (
        state['schema'] == SHARED_SERVICE_BUDGET_SCHEMA
        and row['required_schema'] == SHARED_SERVICE_BUDGET_SCHEMA
        and int(new.get('max_requests') or 0) >= 100_000_000
        and float(new.get('max_seconds') or 0) >= 1_000_000_000
    )
    if (not (state['schema'] in (BUDGET_SCHEMA, BUDGET_SCHEMA_V2)
            or state['schema'] == SERVICE_BUDGET_SCHEMA and row['required_schema'] == SHARED_SERVICE_BUDGET_SCHEMA
            or unlimited_v7_renewal)
            or any(new[k] != old[k] for k in ('account_ref', 'root_ref', 'responsibility_ref'))
            or row['previous_account_sha256'] != digest(old)
            or row['accounting_revision'] != state['accounting_revision']):
        raise ValueError('BUDGET_ACCOUNT_MISMATCH')
    if (not unlimited_v7_renewal and (state['requests'] > new['max_requests']
            or reserved_seconds > Fraction(str(new['max_seconds']))
            or state['actual_seconds'] > new['max_seconds'])
            or new['max_tokens'] is not None and state['reserved_tokens'] > new['max_tokens']):
        raise ValueError('SERVICE_BUDGET_LIMIT_BELOW_INCURRED_LIABILITY')
    # V6 accepts fresh work on the operator's own Journal. Existing external
    # calls or reads that still need the V2 controller must settle there first.
    allowed_roots = (
        set(validate_budget_controller_policy(new['source_receipt'])) | {new['root_ref']}
        if unlimited_v7_renewal and isinstance(new.get('source_receipt'), dict) and 'controller_policy' in new['source_receipt']
        else {old['root_ref']}
    )
    outstanding = (
        set(state['unresolved'])
        if unlimited_v7_renewal
        else (set(state['unresolved']) | set(state['uncertain']))
    )
    for reservation in state['reservations'].values():
        origin = reservation['reservation']['attempt'].get('origin_root_ref', old['root_ref'])
        if origin not in allowed_roots and reservation['event_id'] in outstanding:
            raise ValueError('SERVICE_BUDGET_EXTERNAL_LIABILITY_PENDING')
    for step in state.get('retrieval', {}).get('steps', {}).values():
        if step['receipt'] is None:
            if step['reservation']['io']['origin_root_ref'] not in allowed_roots:
                raise ValueError('SERVICE_BUDGET_EXTERNAL_LIABILITY_PENDING')
            if not unlimited_v7_renewal:
                # The old owner's live Source read meter is the only accepted cost witness.
                raise ValueError('SERVICE_BUDGET_RETRIEVAL_LIABILITY_PENDING')


def fold_budget_reservations(rows, *, state=None, exact=None, by_ref=None):
    """Pure original-account fold, including explicit qualified metric settlement."""
    if state is None:
        state = dict(account=None, schema=None, reservations={}, observations={}, adjustments={}, current_adjustments={}, accounting_revision=0, profile_identity=None,
                 requests=0, reserved_seconds=0.0, reserved_tokens=0, actual_seconds=0.0,
                 unresolved=[], uncertain=[],settlements={},metric_facts={},liabilities={},settled_refs=[])
    # JSON numbers define the durable bound. Binary float addition can round an
    # over-limit sum down to the limit (4 + 6.000000000000001 becomes 10.0).
    # Keep exact decimal arithmetic inside this fold; the returned numeric total
    # is only a JSON-friendly projection, never the next admission's authority.
    reserved_seconds = exact[0] if exact is not None else Fraction(0)
    if by_ref is None:
        by_ref = {}
    for row in rows:
        if row.get('kind') not in BUDGET_KINDS:
            continue
        _budget_shape(row)
        kind = row['kind']
        if kind == F0_FAST_COST:
            reserved_seconds = advance_f0_cost(state, row, reserved_seconds)
            continue
        if kind == EMBEDDING_COST:
            reserved_seconds = advance_embedding_cost(state, row, reserved_seconds)
            continue
        if kind == MODEL_LOAD_COST:
            reserved_seconds = advance_model_load_cost(state, row, reserved_seconds)
            continue
        if kind == BUDGET_IO:
            advance_budget_retrieval(state, row)
            continue
        if kind in (BUDGET_ACCOUNT, BUDGET_CONTINUED):
            if kind == BUDGET_CONTINUED:
                _validate_service_continuation(state, row, reserved_seconds)
            elif state['account'] is not None:
                raise ValueError('BUDGET_ACCOUNT_ALREADY_BOUND')
            state['account'] = copy.deepcopy(row['account'])
            state['schema'] = row['required_schema']
            if row['required_schema'] in MULTIROOT_BUDGET_SCHEMAS:
                if row['required_schema'] == BUDGET_SCHEMA_V2 and 'service_ref' in row['account']['source_receipt']:
                    raise ValueError('BUDGET_CONTROLLER_GO_BINDING_MISMATCH')
                validate_budget_controller_policy(state['account']['source_receipt'])
            continue
        account = state['account']
        body = row['settlement' if kind == BUDGET_SETTLED else 'adjustment' if kind == BUDGET_ADJUSTED else 'reservation' if kind == BUDGET_RESERVED else 'observation']
        if (account is None or any(body[k] != account[k] for k in ('account_ref','root_ref','responsibility_ref'))
                or body['previous_accounting_revision'] != state['accounting_revision']):
            raise ValueError('BUDGET_ACCOUNT_REVISION_CONFLICT')
        if kind not in (BUDGET_ADJUSTED,BUDGET_SETTLED) and row['required_schema'] != state['schema']:
            raise ValueError('BUDGET_FAMILY_VERSION_MISMATCH')
        if kind == BUDGET_SETTLED:
            original=by_ref.get(body['reservation_ref'])
            if original is None:raise ValueError('BUDGET_SETTLEMENT_RESERVATION_UNKNOWN')
            reserved=original['reservation'];ref=original['event_id']
            adjusted=state['current_adjustments'].get(ref)
            current=adjusted['adjustment'] if adjusted else reserved
            if (row['event_id'] in state['settlements'] or row['work_id']!=reserved['attempt']['work_id']
                    or body['attempt_ref']!=reserved['attempt_ref'] or body['reservation_sha256']!=digest(reserved)
                    or body['reservation_revision']!=current['reservation_revision']
                    or body['original_deadline']!=current['deadline']
                    or body['source_receipt']['origin_root_ref']!=reserved['attempt'].get('origin_root_ref',account['root_ref'])):
                raise ValueError('BUDGET_SETTLEMENT_IDENTITY_OR_REVISION_MISMATCH')
            facts = state['metric_facts'].get(ref, {})
            verified_non_submission = body['metrics'][0]['source_facet'] == 'verified_non_submission'
            if (verified_non_submission and (reserved['attempt']['kind'] != 'FOREGROUND' or facts)
                    or any(fact['source_facet'] == 'verified_non_submission' for fact in facts.values())):
                raise ValueError('BUDGET_NON_SUBMISSION_SETTLEMENT_CONFLICT')
            if verified_non_submission:
                observed = state['observations'].get(ref)
                if observed is None or observed['observation']['uncertain'] is not False:
                    raise ValueError('BUDGET_NON_SUBMISSION_CONFIRMED_OBSERVATION_REQUIRED')
                receipt = observed['observation']['receipt']
                if ('verified_non_submission' not in receipt
                        or receipt.get('stream_generation') != body['stream_generation']):
                    raise ValueError('BUDGET_NON_SUBMISSION_CONFIRMED_OBSERVATION_REQUIRED')
            state['metric_facts'][ref] = facts
            before=budget_attempt_liability(original,adjusted,facts)
            for metric in body['metrics']:
                metric_ref=budget_metric_ref(body,metric)
                if metric_ref in facts:raise ValueError('BUDGET_METRIC_DUPLICATE_CONFLICT')
                for old_ref in metric['supersedes']:
                    old=facts.get(old_ref)
                    if (old is None or any(canonical(old[k])!=canonical(metric[k]) for k in ('metric','unit','coverage'))
                            or old['stream_generation']!=body['stream_generation']
                            or old['source_receipt']['origin_root_ref']!=body['source_receipt']['origin_root_ref']
                            or old['source_receipt']['commit_seq']>=body['source_receipt']['commit_seq']
                            or metric['finality']!='FINAL'):
                        raise ValueError('BUDGET_METRIC_SUPERSEDES_MISMATCH')
                if any(f['stream_generation']!=body['stream_generation'] for f in facts.values()):
                    raise ValueError('BUDGET_METRIC_STREAM_GENERATION_MISMATCH')
                facts[metric_ref]=dict(copy.deepcopy(metric),stream_generation=body['stream_generation'],
                    source_receipt=copy.deepcopy(body['source_receipt']),settlement_ref=row['event_id'])
            liability=budget_attempt_liability(original,adjusted,facts)
            reserved_seconds+=Fraction(str(liability['seconds']))-Fraction(str(before['seconds']))
            state['reserved_seconds']=float(reserved_seconds)
            state['reserved_tokens']+=liability['tokens']-before['tokens']
            state['liabilities'][ref]=liability
            state['settlements'][row['event_id']]=copy.deepcopy(row)
            if body['terminal'] and liability['fully_covered']:
                if ref in state['uncertain']:state['uncertain'].remove(ref)
                if ref in state['unresolved']:state['unresolved'].remove(ref)
                if ref not in state['settled_refs']:state['settled_refs'].append(ref)
            elif liability['overrun'] or liability['conflicts']:
                if ref not in state['uncertain']:state['uncertain'].append(ref)
                if ref in state['settled_refs']:state['settled_refs'].remove(ref)
        elif kind == BUDGET_ADJUSTED:
            original = by_ref.get(body['reservation_ref'])
            if original is None: raise ValueError('BUDGET_ADJUST_RESERVATION_UNKNOWN')
            reserved = original['reservation']
            previous = state['current_adjustments'].get(body['reservation_ref'])
            old = previous['adjustment'] if previous else reserved
            if (body['reservation_ref'] in state['observations'] or body['reservation_ref'] in state['metric_facts']
                    or body['reservation_sha256'] != digest(reserved)
                    or body['attempt_ref'] != reserved['attempt_ref']
                    or body['previous_reservation_revision'] != old['reservation_revision']
                    or body['deadline'] > reserved['deadline']
                    or account['deadline'] is not None and body['deadline'] > account['deadline']
                    or row['work_id'] != reserved['attempt']['work_id']):
                raise ValueError('BUDGET_ADJUST_RESERVATION_STALE_OR_RELEASED')
            pre = body['final_context']['pre_adjust']
            if any(pre[k] != reserved[k] for k in ('account_ref','root_ref','responsibility_ref','attempt_ref')) or (
                    pre['reservation_ref'] != original['event_id'] or pre['reservation_sha256'] != digest(reserved)
                    or pre['reservation_revision'] > body['previous_reservation_revision']
                    or pre['reservation_revision'] < 1):
                raise ValueError('BUDGET_ADJUST_CONTEXT_RESERVATION_MISMATCH')
            validate_budget_logical_request_origin(row, original)
            # The V3 default still cannot replace an actual. V5 is an explicit
            # original-owner transition with its own cold-verifiable witness.
            if row['required_schema']==BUDGET_ACTUAL_SCHEMA:
                validate_budget_actual_migration(body,original,previous)
            elif previous and any(body['final_context'][k] != previous['adjustment']['final_context'][k]
                                for k in ('actual_ref','context_hash','payload_hash','profile_identity')):
                raise ValueError('BUDGET_ADJUST_OTHER_CONTEXT')
            next_seconds = reserved_seconds - Fraction(str(old['bound']['seconds'])) + Fraction(str(body['bound']['seconds']))
            next_tokens = state['reserved_tokens'] - old['bound']['tokens'] + body['bound']['tokens']
            unlimited = _is_unlimited_local_service_account(state)
            if ((not unlimited and next_seconds > Fraction(str(account['max_seconds'])))
                    or account['max_tokens'] is not None and next_tokens > account['max_tokens']):
                raise ValueError('BUDGET_ADJUST_EXHAUSTED')
            reserved_seconds = next_seconds; state['reserved_seconds'] = float(next_seconds)
            state['reserved_tokens'] = next_tokens
            state['adjustments'][row['event_id']] = copy.deepcopy(row)
            state['current_adjustments'][body['reservation_ref']] = copy.deepcopy(row)
            state['liabilities'][body['reservation_ref']]=budget_attempt_liability(original,row,{})
        elif kind == BUDGET_RESERVED:
            if state['schema'] in MULTIROOT_BUDGET_SCHEMAS:
                roots = validate_budget_controller_policy(account['source_receipt'])
                origin = body['source_receipt']
                if body['attempt'].get('origin_root_ref') not in roots:
                    raise ValueError('BUDGET_CONTROLLER_ORIGIN_REQUIRED')
                if body['attempt']['kind'] != 'BACKGROUND' and (set(origin) != {'event_ref', 'event_sha256', 'estimate_basis', 'origin_witness'}
                        or type(origin['origin_witness']) is not dict
                        or set(origin['origin_witness']) != {'ref', 'sha256'}
                        or not _sha256_text(origin['origin_witness']['sha256'])):
                    raise ValueError('BUDGET_CONTROLLER_ORIGIN_REQUIRED')
            if state['schema'] not in SERVICE_BUDGET_SCHEMAS and state['profile_identity'] not in (None, body['profile_identity']):
                raise ValueError('TUPLE_BUDGET_OWNER_MISMATCH')
            if state['schema'] in SERVICE_BUDGET_SCHEMAS:
                legacy_attempt = dict(body['attempt'], origin_root_ref=account['root_ref'])
                if 'attempt:' + digest(legacy_attempt) in state['reservations']:
                    raise ValueError('BUDGET_ATTEMPT_ALREADY_RESERVED_NO_REDISPATCH')
            next_seconds = reserved_seconds + Fraction(str(body['bound']['seconds']))
            unlimited = _is_unlimited_local_service_account(state)
            if (body['attempt_ref'] in state['reservations'] or account['deadline'] is not None and body['deadline'] > account['deadline']
                    or (not unlimited and (state['requests'] + 1 > account['max_requests']
                        or next_seconds > Fraction(str(account['max_seconds']))))
                    or account['max_tokens'] is not None and
                        state['reserved_tokens'] + body['bound']['tokens'] > account['max_tokens']):
                raise ValueError('BUDGET_RESERVATION_CONFLICT_OR_EXHAUSTED')
            state['reservations'][body['attempt_ref']] = copy.deepcopy(row)
            by_ref[row['event_id']] = row
            state['profile_identity'] = body['profile_identity']
            state['requests'] += 1
            reserved_seconds = next_seconds
            state['reserved_seconds'] = float(reserved_seconds)
            state['reserved_tokens'] += body['bound']['tokens']
            state['unresolved'].append(row['event_id'])
            state['liabilities'][row['event_id']]=budget_attempt_liability(row,None,{})
        else:
            original = by_ref.get(body['reservation_ref'])
            if (original is None or body['reservation_ref'] in state['observations']
                    or digest(original['reservation']) != body['reservation_sha256']
                    or row.get('work_id') != original['work_id']):
                raise ValueError('BUDGET_OBSERVATION_BINDING_CONFLICT')
            ref = body['reservation_ref']
            receipt = body['receipt']
            verified_non_submission = 'verified_non_submission' in receipt
            if verified_non_submission and not body['uncertain']:
                attempt = original['reservation']['attempt']
                adjusted = state['current_adjustments'].get(ref)
                expected = budget_post_adjust_receipt(original, adjusted) if adjusted else budget_reservation_receipt(original)
                ticket = receipt.get('reservation')
                if (attempt['kind'] != 'FOREGROUND' or type(ticket) is not dict
                        or canonical({key: value for key, value in ticket.items() if key != 'status'})
                           != canonical(expected)):
                    raise ValueError('BUDGET_NON_SUBMISSION_OBSERVATION_BINDING')
                budget_metric_facts(receipt, None, observed_call_ref=attempt['call_ref'])
            state['observations'][ref] = copy.deepcopy(row)
            # Image and pre-transport observations retain the reservation until
            # terminal settlement validates the durable source.
            if ref in state['unresolved'] and not _budget_image_call(receipt) and not verified_non_submission:
                state['unresolved'].remove(ref)
            elapsed = body['receipt'].get('elapsed')
            if elapsed is not None:
                if not _budget_number(elapsed):
                    raise ValueError('BUDGET_OBSERVED_SECONDS_INVALID')
                state['actual_seconds'] += elapsed
            if body['uncertain'] and body['reservation_ref'] not in state['settled_refs']:
                state['uncertain'].append(body['reservation_ref'])
            elif not body['uncertain'] and not verified_non_submission and (receipt.get('status') != 'SUCCESS'
                    or body['receipt'].get('backend_completed') is not True
                    or body['receipt'].get('submission_state') != 'COMPLETED'):
                raise ValueError('BUDGET_SUCCESS_OBSERVATION_UNPROVEN')
            if original['reservation']['attempt']['kind'] == 'BACKGROUND' and not body['uncertain']:
                from xcsoa_runtime.model_provider.p3_model_admission import provider_accounting_metrics
                receipt = body['receipt']
                actual = provider_accounting_metrics(receipt)
                if (actual is None or actual != receipt.get('accounting_metrics') or
                        actual.get('attempt_ref') != original['reservation']['attempt']['call_ref'] or
                        receipt.get('background_identity_sha256') != original['reservation']['attempt']['identity_sha256'] or
                        receipt.get('serialized_body_sha256') != original['reservation']['request_hash']):
                    raise ValueError('BACKGROUND_NATIVE_METRICS_REQUIRED')
                metrics = {m['metric']:m for m in actual['metrics']}
                if set(metrics) != {'input_tokens','output_tokens','active_seconds'}:
                    raise ValueError('BACKGROUND_NATIVE_METRICS_INCOMPLETE')
                ref = body['reservation_ref']
                before = state['liabilities'][ref]
                facts = {digest([row['event_id'], m]):dict(m, supersedes=[]) for m in metrics.values()}
                after = budget_attempt_liability(original, None, facts)
                state['liabilities'][ref] = after
                state['metric_facts'][ref] = facts
                reserved_seconds += Fraction(str(after['seconds'])) - Fraction(str(before['seconds']))
                state['reserved_seconds'] = float(reserved_seconds)
                state['reserved_tokens'] += after['tokens'] - before['tokens']
                if after['fully_covered']:
                    state['settled_refs'].append(ref)
                else:
                    state['uncertain'].append(ref)
        state['accounting_revision'] = body['accounting_revision']
    if exact is not None:
        exact[0] = reserved_seconds
    return state


def validate_budget_logical_request_origin(row, original):
    """Bind an origin-qualified context locator to its original reservation.

    A shared budget ledger cannot resolve another Journal's relative artifact
    path. Local V1 receipts retain their original ``ref`` shape; cross-root V1
    receipts use ``origin_ref`` and are verified by the origin Work Journal.
    """
    logical = row['adjustment']['final_context']['logical_request_ref']
    if type(logical) is not dict:
        return True
    context = logical.get('context_request_ref')
    if context is None:
        if 'origin_root_ref' in logical:
            raise ValueError('BUDGET_LOGICAL_REQUEST_ORIGIN_MISMATCH')
        return True
    reserved = original['reservation']
    origin = reserved['attempt'].get('origin_root_ref', reserved['root_ref'])
    qualified = 'origin_root_ref' in logical
    reference = context.get('request_ref') if type(context) is dict else None
    expected_keys = {'origin_ref', 'sha256'} if qualified else {'ref', 'sha256'}
    if (type(reference) is not dict or set(reference) != expected_keys
            or type(context.get('accepted_event_ref')) is not str
            or not context['accepted_event_ref'].startswith('context-request:')
            or context.get('request_hash') != reference.get('sha256')
            or not _sha256_text(reference.get('sha256'))):
        raise ValueError('BUDGET_LOGICAL_REQUEST_ORIGIN_MISMATCH')
    path_key = 'origin_ref' if qualified else 'ref'
    expected_path = 'context_requests/' + context['accepted_event_ref'][len('context-request:'):] + '.json'
    identity = context.get('execution_identity')
    if (reference.get(path_key) != expected_path
            or type(identity) is not dict
            or identity.get('work_id') != row['work_id']
            or identity.get('work_revision') != reserved['attempt']['work_revision']):
        raise ValueError('BUDGET_LOGICAL_REQUEST_ORIGIN_MISMATCH')
    if qualified:
        if logical['origin_root_ref'] != origin or origin == reserved['root_ref']:
            raise ValueError('BUDGET_LOGICAL_REQUEST_ORIGIN_MISMATCH')
    elif origin != reserved['root_ref']:
        # A foreign raw ref would otherwise be mistaken for a ledger-local file.
        raise ValueError('BUDGET_LOGICAL_REQUEST_ORIGIN_MISMATCH')
    return True


def validate_budget_adjustment(row):
    envelope = {'seq','schema_version','producer','utc_at','monotonic_ns','clock_epoch'}
    base = {'kind','required_schema','event_id','work_id','parent_event_id','adjustment'}
    if (row.get('kind') != BUDGET_ADJUSTED or row.get('required_schema') not in (BUDGET_ADJUST_SCHEMA,BUDGET_ACTUAL_SCHEMA)
            or not base-{'parent_event_id'} <= row.keys() or not row.keys() <= base|envelope
            or row.get('parent_event_id') is not None or type(row.get('adjustment')) is not dict):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget POST_ADJUST')
    b = row['adjustment']
    fields = {'account_ref','root_ref','responsibility_ref','reservation_ref','reservation_sha256',
        'attempt_ref','previous_reservation_revision','reservation_revision','previous_accounting_revision',
        'accounting_revision','final_context','input_admission','input_admission_hash','bound','output_tokens','deadline'}
    if row['required_schema']==BUDGET_ACTUAL_SCHEMA:fields.add('actual_migration')
    if (set(b) != fields or any(not _budget_text(b[k]) for k in
            ('account_ref','root_ref','responsibility_ref','reservation_ref','attempt_ref'))
            or not _sha256_text(b['reservation_sha256']) or not _sha256_text(b['input_admission_hash'])
            or any(type(b[k]) is not int or b[k] < 1 for k in
                ('previous_reservation_revision','reservation_revision','accounting_revision'))
            or type(b['previous_accounting_revision']) is not int or b['previous_accounting_revision'] < 0
            or b['reservation_revision'] != b['previous_reservation_revision']+1
            or b['accounting_revision'] != b['previous_accounting_revision']+1
            or row['event_id'] != 'budget-adjust:'+b['reservation_ref']+':'+str(b['reservation_revision'])
            or not _budget_number(b['deadline'],positive=True)):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget POST_ADJUST identity')
    f=b['final_context'];i=b['input_admission'];bound=b['bound']
    if (type(f) is not dict or f.get('schema') != 'FINAL_CONTEXT_V1'
            or type(i) is not dict or i.get('schema') != 'INPUT_ADMISSION_RECEIPT_V1'
            or digest(i) != b['input_admission_hash']
            or not _budget_text(f.get('actual_ref')) or type(f.get('actual_revision')) is not int
            or f['actual_revision'] != 1 or type(f.get('work_revision')) is not int or f['work_revision'] < 1
            or any(not _sha256_text(f.get(k)) for k in ('context_hash','payload_hash','profile_identity',
                'system_sha256','snapshot_sha256','projection_sha256','serialized_body_sha256',
                'model_identity_sha256','tokenizer_identity_sha256','template_identity_sha256','processor_identity_sha256'))
            or not _budget_text(f.get('ready_profile_ref')) or not f.get('logical_request_ref')
            or f.get('context_hash') != digest({k:v for k,v in f.items() if k not in ('actual_ref','context_hash')})
            or f.get('attempt_ref') != b['attempt_ref'] or f.get('work_id') != row['work_id']
            or type(f.get('pre_adjust')) is not dict
            or not {'account_ref','root_ref','responsibility_ref','reservation_ref','reservation_sha256',
                    'reservation_revision','attempt_ref'} == f['pre_adjust'].keys()
            or type(f['pre_adjust'].get('reservation_revision')) is not int
            or any(i.get(k) != f.get(k) for k in ('actual_ref','context_hash','payload_hash','attempt_ref',
                'profile_identity','ready_profile_ref','model_identity_sha256','tokenizer_identity_sha256',
                'template_identity_sha256','processor_identity_sha256','processor_kind','serialized_body_sha256'))
            or i.get('qualified_full_payload') is not True
            or type(i.get('qualification_ref')) is not dict
            or set(i['qualification_ref']) != {'sha256','script_sha256'}
            or any(not _sha256_text(v) for v in i['qualification_ref'].values())
            or i.get('receipt_ref') != 'input-admission:'+digest({k:v for k,v in i.items() if k!='receipt_ref'})
            or i.get('basis') not in ('EXACT_TOKENIZER','OWNER_APPROVED_CONSERVATIVE')
            or type(i.get('admitted_input_bound')) is not int or i['admitted_input_bound'] < 1
            or type(b['output_tokens']) is not int or b['output_tokens'] < 1
            or b['output_tokens'] != i.get('output_tokens')
            or type(f.get('output_capacity')) is not int or b['output_tokens'] > f['output_capacity']
            or type(f.get('context_capacity')) is not int
            or f['context_capacity'] != i.get('context_capacity')
            or i['admitted_input_bound']+b['output_tokens'] > f['context_capacity']
            or type(bound) is not dict or set(bound) != {'requests','seconds','tokens'}
            or type(bound['requests']) is not int or bound['requests'] != 1
            or type(bound['tokens']) is not int or bound['tokens'] != i['admitted_input_bound']+b['output_tokens']
            or not _budget_number(bound['seconds'],positive=True)):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget final input binding')
    measured=i.get('measured_input_tokens')
    if (measured is not None and (type(measured) is not int or measured < 0 or measured > i['admitted_input_bound'])
            or i['basis'] == 'EXACT_TOKENIZER' and measured != i['admitted_input_bound']):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget input measurement unknown')


def validate_budget_actual_migration(body, original, previous, witness=None):
    """Read one explicit replacement; never infer a fresh call from a new UUID."""
    proof=body.get('actual_migration');reserved=original['reservation']
    if previous is None:raise JournalRecoveryError('BUDGET_ACTUAL_MIGRATION_PRIOR_CUT_REQUIRED')
    old=previous['adjustment'];final=body['final_context'];prior=old['final_context']
    fields={'schema','previous_adjustment_ref','previous_adjustment_sha256','previous_actual_ref',
        'previous_context_hash','origin_root_ref','origin_cut','origin_prefix_sha256',
        'final_artifact','lease_record_sha256','witness'}
    if (type(proof) is not dict or set(proof)!=fields or proof['schema']!='B05_ACTUAL_MIGRATION_PROOF_V1'
            or proof['previous_adjustment_ref']!=previous['event_id']
            or proof['previous_adjustment_sha256']!=digest(old)
            or proof['previous_actual_ref']!=prior['actual_ref']
            or proof['previous_context_hash']!=prior['context_hash']
            or final['actual_ref']==prior['actual_ref']
            or any(canonical(final.get(k))!=canonical(prior.get(k)) for k in
                   ('work_id','work_revision','attempt_ref','logical_request_ref'))
            or final['pre_adjust']['reservation_revision']!=old['reservation_revision']
            or canonical(body['deadline'])!=canonical(old['deadline'])
            or proof['origin_root_ref']!=reserved['attempt'].get('origin_root_ref',body['root_ref'])
            or type(proof['origin_cut']) is not int or proof['origin_cut']<1
            or not _sha256_text(proof['origin_prefix_sha256']) or not _sha256_text(proof['lease_record_sha256'])
            or type(proof['final_artifact']) is not dict
            or set(proof['final_artifact'])!={'origin_ref','sha256'}
            or not _budget_text(proof['final_artifact']['origin_ref'])
            or not _sha256_text(proof['final_artifact']['sha256'])
            or type(proof['witness']) is not dict or set(proof['witness'])!={'ref','sha256'}
            or not _budget_text(proof['witness']['ref']) or not _sha256_text(proof['witness']['sha256'])
            or proof['witness']['ref']!='budget_actual_migrations/'+digest([body['reservation_ref'],body['reservation_revision']])+'.json'):
        raise JournalRecoveryError('BUDGET_ACTUAL_MIGRATION_BINDING')
    if witness is None:return True
    expected={'schema','origin_root_ref','physical_rows','prefix_sha256','final_artifact','final_body','lease_record'}
    if (type(witness) is not dict or set(witness)!=expected
            or witness['schema']!='B05_ACTUAL_MIGRATION_WITNESS_V1'
            or digest(witness)!=proof['witness']['sha256']
            or witness['origin_root_ref']!=proof['origin_root_ref']
            or witness['prefix_sha256']!=proof['origin_prefix_sha256']
            or canonical(witness['final_artifact'])!=canonical(proof['final_artifact'])
            or type(witness['physical_rows']) is not list or len(witness['physical_rows'])!=proof['origin_cut']):
        raise JournalRecoveryError('BUDGET_ACTUAL_MIGRATION_WITNESS')
    rows=witness['physical_rows'];ids=set();call=reserved['attempt']['call_ref']
    forbidden={'MODEL_SUBMIT_INTENT','MODEL_SUBMIT_ATTEMPTED','MODEL_BACKEND_STARTED',
               'MODEL_BACKEND_COMPLETED','MODEL_TERMINAL','MODEL_CANCEL_REQUESTED','MODEL_DISCLOSURE_WITHHELD'}
    for seq,row in enumerate(rows,1):
        if (type(row) is not dict or type(row.get('seq')) is not int or row['seq']!=seq
                or not _budget_text(row.get('event_id')) or row['event_id'] in ids):
            raise JournalRecoveryError('BUDGET_ACTUAL_MIGRATION_PREFIX')
        ids.add(row['event_id'])
        if not _ingress_row(row):row_trace_schema(row)
        envelope=(row.get('plan') or {}).get('envelope',{}) if row['kind']==RECEIPT_PLAN else {}
        if ((row['kind'] in forbidden and row.get('model_call_id')==call)
                or (envelope.get('correlation',{}).get('model_call_id')==call
                    and envelope.get('stage')!='ADMITTED')
                or (row['kind']=='control_accepted' and row.get('work_id')==final['work_id']
                    and row.get('command',{}).get('work_revision')==final['work_revision'])
                or (row['kind']=='WORK_CLOSED' and row.get('work_id')==final['work_id'])):
            raise JournalRecoveryError('BUDGET_ACTUAL_MIGRATION_ALREADY_ARMED_OR_STOPPED')
    if digest(b''.join((canonical(row)+'\n').encode() for row in rows))!=proof['origin_prefix_sha256']:
        raise JournalRecoveryError('BUDGET_ACTUAL_MIGRATION_PREFIX')
    origins=[r for r in rows if r['event_id']==reserved['source_receipt']['event_ref']]
    if len(origins)!=1 or digest(origins[0])!=reserved['source_receipt']['event_sha256']:
        raise JournalRecoveryError('BUDGET_ACTUAL_MIGRATION_ORIGINAL_ATTEMPT')
    actual=witness['final_body'];artifact=proof['final_artifact']
    if (type(actual) is not dict or digest(actual)!=artifact['sha256']
            or canonical(actual.get('final_context'))!=canonical(final)
            or digest(actual.get('system'))!=final['system_sha256']
            or digest(actual.get('snapshot'))!=final['snapshot_sha256']
            or digest(actual.get('model_projection'))!=final['projection_sha256']
            or digest(actual.get('payload'))!=final['payload_hash']
            or not any(r['kind']=='artifact_published' and canonical(r.get('artifact'))==canonical(
                dict(ref=artifact['origin_ref'],sha256=artifact['sha256'])) for r in rows)):
        raise JournalRecoveryError('BUDGET_ACTUAL_MIGRATION_FINAL_ARTIFACT')
    # Artifact JSON is canonical/sorted. Rebuild the original exact9 wrapper
    # order (including its text part), rather than mistake artifact order for
    # actual P3 serialization or weaken the complete body hash check.
    from xcsoa_runtime.model_provider.wire_adapter import payload_wire
    from xcsoa_runtime.tessera.tessera_wire import ContextHold, validate_exact9_payload
    payload = actual.get('payload')
    adapter = payload_wire(payload)
    try:
        native = adapter.native_view(payload)
        image = native['input'][1] if final.get('compiled_image_part') else None
        validate_exact9_payload(native, image_part=image, stream=native['stream'])
        # Replay the contents of the published artifact, including its original field order.
        ordered = adapter.restore_request(payload, native['system_prompt'], native['input'][0]['content'], image)
    except (KeyError, IndexError, TypeError, ValueError, ContextHold) as exc:
        raise JournalRecoveryError('BUDGET_ACTUAL_MIGRATION_FINAL_ARTIFACT') from exc
    if digest(json.dumps(ordered,ensure_ascii=False).encode())!=final['serialized_body_sha256']:
        raise JournalRecoveryError('BUDGET_ACTUAL_MIGRATION_FINAL_ARTIFACT')
    lease=witness['lease_record']
    if (type(lease) is not dict or digest(lease)!=proof['lease_record_sha256']
            or lease.get('schema')!='NATIVE_RETAINED_LEASE_V1' or lease.get('phase')!='READY'
            or lease.get('attempt_ref')!=call or type(lease.get('waiters')) is not list
            or type(lease.get('cancelled_waiters')) is not list):
        raise JournalRecoveryError('BUDGET_ACTUAL_MIGRATION_UNUSED_LEASE_REQUIRED')
    return True


def validate_budget_origin_extension(witness, earlier):
    """Two frozen cuts from one original root cannot describe forked history."""
    if (type(witness) is not dict or type(earlier) is not dict
            or witness.get('origin_root_ref')!=earlier.get('origin_root_ref')
            or type(witness.get('physical_rows')) is not list
            or type(earlier.get('physical_rows')) is not list
            or len(witness['physical_rows'])<len(earlier['physical_rows'])
            or canonical(witness['physical_rows'][:len(earlier['physical_rows'])])!=canonical(earlier['physical_rows'])):
        raise JournalRecoveryError('BUDGET_ACTUAL_MIGRATION_ORIGIN_PREFIX_CONFLICT')
    return True


def budget_post_adjust_receipt(original, adjusted):
    b=adjusted['adjustment']
    return dict(budget_reservation_receipt(original), schema=adjusted['required_schema'],
        reservation_revision=b['reservation_revision'], accounting_revision=b['accounting_revision'],
        bound=copy.deepcopy(b['bound']), adjustment_ref=adjusted['event_id'], adjustment_sha256=digest(b),
        actual_ref=b['final_context']['actual_ref'], context_hash=b['final_context']['context_hash'],
        payload_hash=b['final_context']['payload_hash'], profile_identity=b['final_context']['profile_identity'],
        ready_profile_ref=b['final_context']['ready_profile_ref'], input_admission_ref=b['input_admission']['receipt_ref'],
        input_admission_hash=b['input_admission_hash'], output_tokens=b['output_tokens'], deadline=b['deadline'])


def validate_budget_controller_policy(source):
    fields = {'owner', 'scope_id', 'go_sha256', 'identity_sha256', 'controller_policy'}
    service_fields = {'service_ref','policy_sha256','go_sha256','identity_sha256','controller_policy'}
    service = (type(source) is dict and set(source) == service_fields
               and _budget_text(source['service_ref']) and _sha256_text(source['policy_sha256'])
               and source['go_sha256'] == digest(source['controller_policy'])
               and source['identity_sha256'] == digest([source['service_ref'], source['policy_sha256']]))
    if not service and (type(source) is not dict or set(source) != fields or source['owner'] != 'ROOT_GO_A1'
            or not _budget_text(source['scope_id']) or not _sha256_text(source['go_sha256'])
            or not _sha256_text(source['identity_sha256'])):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:original GO controller policy')
    policy = source['controller_policy']
    if (type(policy) is not dict or set(policy) != {'schema', 'controller_root_refs'}
            or policy['schema'] != 'B05_BUDGET_CONTROLLER_ALLOWLIST_V1'
            or type(policy['controller_root_refs']) is not list or not policy['controller_root_refs']
            or any(type(root) is not str or not root.startswith('journal-root:')
                   or not _sha256_text(root[13:]) for root in policy['controller_root_refs'])
            or len(set(policy['controller_root_refs'])) != len(policy['controller_root_refs'])):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:explicit Controller roots required')
    return tuple(policy['controller_root_refs'])


_WARM_WITNESS_BLOCK_LOCK = threading.Lock()
_WARM_WITNESS_BLOCKS = {}


def _clone_json_tree(obj):
    t = type(obj)
    if t is str or t is int or t is bool or obj is None or t is float:
        return obj
    if t is dict:
        return {k: _clone_json_tree(v) for k, v in obj.items()}
    if t is list:
        return [_clone_json_tree(x) for x in obj]
    if t is tuple:
        return tuple(_clone_json_tree(x) for x in obj)
    if t is set:
        return {_clone_json_tree(x) for x in obj}
    return copy.deepcopy(obj)


def _prewarm_journal_witness_blocks(journal, rows, canonical_lines, raw_prefix):
    if not rows or len(rows) != len(canonical_lines):
        return
    if b''.join(canonical_lines) == raw_prefix:
        journal._settlement_prefix = (len(rows), len(raw_prefix))
    origin_key = budget_root_ref(journal.root)
    with _WARM_WITNESS_BLOCK_LOCK:
        for offset in range(0, len(rows) - (len(rows) % 256), 256):
            if (origin_key, offset) in _WARM_WITNESS_BLOCKS:
                continue
            chunk = rows[offset:offset + 256]
            eids = [r.get('event_id') for r in chunk]
            if not all(_budget_text(e) for e in eids):
                continue
            raw_block = b''.join(canonical_lines[offset:offset + 256])
            if len(raw_block) > 1024 * 1024:
                continue
            if len(_WARM_WITNESS_BLOCKS) >= 4096:
                _WARM_WITNESS_BLOCKS.clear()
            _WARM_WITNESS_BLOCKS[(origin_key, offset)] = (_clone_json_tree(chunk), frozenset(eids), raw_block)


def _warm_verified_witness_ids(witness, rows, *, _checkpoint=None):
    """Verify witness rows in 256-row blocks using exact structural equality (never trusting claimed digests)."""
    origin_key = str(witness.get('origin_root_ref') or '')
    seen = set()
    hasher = hashlib.sha256()
    for offset in range(0, len(rows), 256):
        if _checkpoint is not None:
            _checkpoint()
        chunk = rows[offset:offset + 256]
        hit = None
        if len(chunk) == 256 and origin_key:
            with _WARM_WITNESS_BLOCK_LOCK:
                cand = _WARM_WITNESS_BLOCKS.get((origin_key, offset))
            if cand is not None and cand[0] == chunk and cand[1].isdisjoint(seen):
                hit = cand
        if hit is not None:
            seen.update(hit[1])
            hasher.update(hit[2])
            continue
        block_ids = []
        block_lines = []
        for idx_in_block, row in enumerate(chunk):
            seq = offset + idx_in_block + 1
            if (type(row) is not dict or type(row.get('seq')) is not int or row.get('seq') != seq
                    or not _budget_text(row.get('event_id')) or row['event_id'] in seen):
                raise JournalRecoveryError('BUDGET_CONTROLLER_WITNESS_PREFIX')
            eid = row['event_id']
            seen.add(eid)
            block_ids.append(eid)
            if not _ingress_row(row):
                row_trace_schema(row)
            block_lines.append((canonical(row) + '\n').encode())
        raw_block = b''.join(block_lines)
        hasher.update(raw_block)
        if len(chunk) == 256 and origin_key and len(raw_block) <= 1024 * 1024:
            with _WARM_WITNESS_BLOCK_LOCK:
                if len(_WARM_WITNESS_BLOCKS) >= 4096 and (origin_key, offset) not in _WARM_WITNESS_BLOCKS:
                    _WARM_WITNESS_BLOCKS.clear()
                _WARM_WITNESS_BLOCKS[(origin_key, offset)] = (_clone_json_tree(chunk), frozenset(block_ids), raw_block)
    if hasher.hexdigest() != witness['prefix_sha256']:
        raise JournalRecoveryError('BUDGET_CONTROLLER_WITNESS_PREFIX')
    return seen


def _has_prior_compiled_context(rows, event, attempt, reference, selected_ids, _checkpoint):
    upper = min(len(rows), int(event.get('seq') or 0) - 1)
    wid = attempt['work_id']
    cid = event.get('context_id')
    crev = event.get('context_revision')
    pref = reference['ref']
    steps = 0
    for idx in range(upper - 1, -1, -1):
        if _checkpoint is not None and steps % 256 == 0:
            _checkpoint()
        steps += 1
        row = rows[idx]
        if (row['kind'] == 'CONTEXT_COMPILED' and row['seq'] < event['seq']
                and row.get('work_id') == wid and row.get('context_id') == cid
                and row.get('context_revision') == crev and row.get('projection_ref') == pref
                and row['event_id'] in selected_ids):
            return True
    return False


def validate_budget_origin_witness(account, reservation, witness, *, _canonical=canonical, _checkpoint=None):
    """Cold-verify the original Owner's immutable capture; it grants no new call."""
    fields = {'schema', 'origin_root_ref', 'go_sha256', 'identity_sha256', 'physical_rows',
              'prefix_sha256', 'selected_event_ids', 'event', 'input_artifact', 'input_body'}
    source = account['source_receipt']; roots = validate_budget_controller_policy(source)
    if (type(witness) is not dict or set(witness) != fields
            or witness['schema'] != 'B05_CONTROLLER_ATTEMPT_WITNESS_V1'
            or witness['origin_root_ref'] not in roots
            or witness['origin_root_ref'] != reservation['attempt']['origin_root_ref']
            or any(witness[k] != source[k] for k in ('go_sha256', 'identity_sha256'))):
        raise JournalRecoveryError('BUDGET_CONTROLLER_WITNESS_BINDING')
    rows = witness['physical_rows']; selected = witness['selected_event_ids']; event = witness['event']
    if type(rows) is not list or not rows or type(selected) is not list or type(event) is not dict:
        raise JournalRecoveryError('BUDGET_CONTROLLER_WITNESS_SHAPE')

    def stepped(items):
        if _checkpoint is None:
            return items
        def iterate():
            for offset, item in enumerate(items):
                if offset % 256 == 0:
                    _checkpoint()
                yield item
        return iterate()

    # A scoped witness can select almost the entire physical stream.
    selected_ids = set(stepped(selected))
    if len(selected) != len(selected_ids):
        raise JournalRecoveryError('BUDGET_CONTROLLER_WITNESS_SHAPE')
    if _cold_witness_blocks.get() is not None and _checkpoint is None and _canonical is canonical:
        seen = _cold_witness_ids(witness, 'BUDGET_CONTROLLER_WITNESS_PREFIX')
    elif _canonical is canonical:
        seen = _warm_verified_witness_ids(witness, rows, _checkpoint=_checkpoint)
    else:
        seen = set()
        for seq, row in enumerate(stepped(rows), 1):
            if (type(row) is not dict or row.get('seq') != seq or type(row.get('seq')) is not int
                    or not _budget_text(row.get('event_id')) or row['event_id'] in seen):
                raise JournalRecoveryError('BUDGET_CONTROLLER_WITNESS_PREFIX')
            seen.add(row['event_id'])
            if not _ingress_row(row): row_trace_schema(row)
        raw = b''.join((_canonical(row)+'\n').encode() for row in stepped(rows))
        if hashlib.sha256(raw).hexdigest() != witness['prefix_sha256']:
            raise JournalRecoveryError('BUDGET_CONTROLLER_WITNESS_PREFIX')
    ev_seq = event.get('seq')
    matched_row = rows[ev_seq - 1] if (type(ev_seq) is int and 1 <= ev_seq <= len(rows)) else None
    if (event.get('event_id') not in selected_ids or not selected_ids <= seen
            or matched_row != event
            or reservation['source_receipt']['event_ref'] != event['event_id']
            or reservation['source_receipt']['event_sha256'] != digest(_canonical(event).encode())):
        raise JournalRecoveryError('BUDGET_CONTROLLER_ATTEMPT_UNBOUND')
    attempt = reservation['attempt']; body = witness['input_body']; reference = witness['input_artifact']
    if (type(reference) is not dict or set(reference) != {'ref', 'sha256'}
            or type(body) is not dict or reference['sha256'] != digest(_canonical(body).encode())
            or type(body.get('snapshot')) is not dict
            or body['snapshot'].get('work_id') != attempt['work_id']
            or body['snapshot'].get('revision') != attempt['work_revision']
            or event.get('work_id') != attempt['work_id']):
        raise JournalRecoveryError('BUDGET_CONTROLLER_INPUT_UNBOUND')
    if event['kind'] == 'model_start':
        valid = (event.get('revision') == attempt['work_revision'] and event.get('input') == reference
                 and reference['ref'] == attempt['call_ref'])
    else:
        valid = (event['kind'] == 'MODEL_ATTEMPTED' and event.get('model_call_id') == attempt['call_ref']
            and event.get('work_revision') == attempt['work_revision']
            and _has_prior_compiled_context(rows, event, attempt, reference, selected_ids, _checkpoint))
    request = dict(system=body.get('system'), snapshot=body['snapshot'],
                   projected_text=_canonical(body.get('model_projection', body['snapshot'])))
    if not valid or digest(_canonical(request).encode()) != reservation['request_hash']:
        raise JournalRecoveryError('BUDGET_CONTROLLER_INPUT_UNBOUND')
    return True


def estimate_family(row):
    return row.get('kind') == ESTIMATE_ACCEPTED or 'initial_estimate_ref' in row



class UnsupportedSchema(ValueError):
    pass


def reads_trace_v2(reader):
    """Declare the version and operation implemented by this trace reader."""
    reader.trace_capabilities = frozenset((reader.__name__,))
    reader.trace_schema_versions = (TRACE_V1, TRACE_V2)
    return reader


def require_readers(schema, owner, names):
    for name in names:
        reader = getattr(owner, name, None)
        # Global reducers are addressed on their actual module. Instance and
        # class readers must belong to the exact object or its bound class.
        bound = getattr(reader, '__self__', None)
        correct_owner = (isinstance(owner, ModuleType) and getattr(reader, '__module__', None) == owner.__name__
                         or bound is owner or bound is type(owner))
        if not correct_owner:
            descriptor = getattr_static(type(owner), name, None)
            correct_owner = isinstance(descriptor, staticmethod) and descriptor.__func__ is reader
        if (not callable(reader) or not correct_owner
                or schema not in getattr(reader, 'trace_schema_versions', ())
                or name not in getattr(reader, 'trace_capabilities', ())):
            raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{schema}:{type(owner).__name__}.{name}')


_ROW_TRACE_VALIDATORS_CACHE = None


def _get_row_trace_validators():
    global _ROW_TRACE_VALIDATORS_CACHE
    if _ROW_TRACE_VALIDATORS_CACHE is None:
        from .controller import (
            validate_adoption_row,
            validate_completion_row,
            validate_finalize_row,
            validate_next_call_event,
            validate_plan_control_row,
            validate_probe_reservation,
            validate_resource_phase,
            validate_task_outcome_row,
        )
        from .work_controls import validate as validate_work_control
        from xcsoa_runtime.channels.feishu.p6_feishu_read import validate_current_read_row
        _ROW_TRACE_VALIDATORS_CACHE = (
            validate_probe_reservation,
            validate_resource_phase,
            validate_adoption_row,
            validate_finalize_row,
            validate_work_control,
            validate_task_outcome_row,
            validate_completion_row,
            validate_current_read_row,
            validate_plan_control_row,
            validate_next_call_event,
        )
    return _ROW_TRACE_VALIDATORS_CACHE


_FAST_PLAIN_TRACE_KINDS = frozenset((
    'WORK_CREATED', 'WORK_CLOSED', 'WORK_REVISION_ADVANCED', 'SUPPLEMENT_RECEIVED',
    'CONTEXT_COMPILED', 'MODEL_ATTEMPTED', 'MODEL_REQUEST_SENT', 'MODEL_SUBMIT_INTENT',
    'MODEL_SUBMIT_ATTEMPTED', 'MODEL_BACKEND_STARTED', 'MODEL_BACKEND_COMPLETED',
    'MODEL_TERMINAL', 'MODEL_UNKNOWN', 'MODEL_DISCLOSURE_WITHHELD',
    'TOOL_ATTEMPTED', 'TOOL_TERMINAL', 'RAW_READ', 'GAP_RECORDED', 'LINEAGE_LINKED',
    'OWNER_RECEIPT_ATTACHED', 'RECOVERY_UNCERTAINTY_DETECTED', 'OWNER_SEALED_MODEL_DISPATCH',
    'input', 'decision', 'captured_result', 'checkpoint', 'artifact_published',
    'runtime_ingress_received', 'runtime_ingress_handled', 'registered_processing_status',
    'WORK_STORAGE_BOUND',
))


def row_trace_schema(row):
    version = row.get('schema_version', 1)
    if type(version) is not int or version not in (1, 2):
        raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:journal:{version}')
    kind = row.get('kind')
    req = row.get('required_schema')
    if kind in _FAST_PLAIN_TRACE_KINDS and (req is None or req in (TRACE_V1, TRACE_V2)) and not (kind == 'model_start' and req == ESTIMATE_SCHEMA):
        schema = row.get('trace_schema')
        if 'trace_schema' in row and schema not in (TRACE_V1, TRACE_V2):
            raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{schema}')
        if req is not None and (schema is None or req != schema):
            raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{req}')
        return schema
    (
        _v_probe, _v_res_phase, _v_adopt, _v_fin, _v_wctrl,
        _v_tout, _v_comp, _v_cread, _v_pctrl, _v_ncall,
    ) = _get_row_trace_validators()
    if req == RELOCATION_SCHEMA:
        if (row.get('kind') != 'WORK_STORAGE_RELOCATED' or not row.get('restore_id')
                or not row.get('new_journal_root') or not row.get('origin_writer')):
            raise UnsupportedSchema('RELOCATION_BINDING_REQUIRED')
        return None
    if kind == PROBE_KIND or req in PROBE_SCHEMAS:
        _v_probe(row)
        return None
    if kind == RESOURCE_PHASE_KIND or req == RESOURCE_PHASE_SCHEMA:
        _v_res_phase(row)
        return None

    if kind == ADOPTION_KIND or req in ADOPTION_SCHEMAS:
        _v_adopt(row)
        return None
    if kind == FINALIZE_KIND or req == FINALIZE_SCHEMA:
        _v_fin(row)
        return None
    if req == TOOL_RESULT_SCHEMA or kind == 'tool_result' and 'assessment' in row:
        validate_tool_result_row(row)
        return None
    if req == 'WORK_INPUT_AND_CLOSE_V1' or kind in WORK_CONTROL_KINDS:
        _v_wctrl(row)
        return None
    if kind == TASK_OUTCOME_KIND or req == TASK_OUTCOME_SCHEMA:
        _v_tout(row)
        return None
    if kind in COMPLETION_KINDS or req == COMPLETION_SCHEMA:
        _v_comp(row)
        return None
    if kind in CURRENT_READ_KINDS or req == CURRENT_READ_SCHEMA:
        _v_cread(row)
        return None
    if kind in PLAN_CONTROL_KINDS or req == PLAN_CONTROL_SCHEMA:
        _v_pctrl(row)
        return None
    if kind == OUTPUT_LINKED or req == OUTPUT_LINK_SCHEMA:
        validate_output_link_row(row)
        return None
    if kind in RECEIPT_KINDS or req == RECEIPT_SCHEMA:
        _receipt_shape(row)
        return None
    if kind in (NEXT_CALL_ACCEPTED, NEXT_CALL_BOUND) or req == NEXT_CALL_SCHEMA:
        _v_ncall(row)
        return None
    if row.get('kind') in CALL_CLAIM_KINDS or row.get('required_schema') == CALL_CLAIM_SCHEMA:
        validate_call_claim_row(row)
        return None
    if row.get('kind') in BUDGET_KINDS or row.get('required_schema') in BUDGET_SCHEMAS:
        _budget_shape(row)
        if 'seq' in row and (version != 2 or row.get('producer') != 'workspace.Journal'):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget envelope')
        return None
    if row.get('kind') == CONTEXT_REQUEST_ACCEPTED:
        # Required cognitive family, never a Trace/accounting row. All persisted
        # fields are versioned; old readers reject this required_schema.
        required = {'kind', 'required_schema', 'event_id', 'work_id', 'request_key',
                    'request_ref', 'request_hash', 'execution_identity', 'logical_context_id',
                    'previous_context_ref', 'expected_work_revision', 'expected_logical_revision',
                    'next_logical_revision', 'task_obligation_ref', 'cause_ref'}
        envelope = {'seq', 'schema_version', 'producer', 'utc_at', 'monotonic_ns',
                    'clock_epoch', 'parent_event_id'}
        if (row.get('required_schema') != CONTEXT_REQUEST_SCHEMA or 'trace_schema' in row
                or not required <= row.keys() or not row.keys() <= required | envelope
                or row.get('parent_event_id') is not None
                or 'seq' in row and (not envelope <= row.keys() or type(row['seq']) is not int
                    or row['seq'] < 1 or version != 2 or row['producer'] != 'workspace.Journal'
                    or type(row['utc_at']) is not str or not row['utc_at']
                    or type(row['clock_epoch']) is not str or not row['clock_epoch']
                    or type(row['monotonic_ns']) is not int or row['monotonic_ns'] < 0)
                or type(row['request_ref']) is not dict or set(row['request_ref']) != {'ref', 'sha256'}
                or any(not _sha256_text(row[k]) for k in ('request_key', 'request_hash'))
                or row['request_ref'] != {'ref': 'context_requests/' + row['request_key'] + '.json',
                                          'sha256': row['request_hash']}
                or row['event_id'] != 'context-request:' + row['request_key']
                or type(row['expected_work_revision']) is not int or row['expected_work_revision'] < 1
                or type(row['next_logical_revision']) is not int or row['next_logical_revision'] < 1
                or row['expected_logical_revision'] is not None and
                   (type(row['expected_logical_revision']) is not int or row['expected_logical_revision'] < 1)):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:context request family')
        return None
    if row.get('required_schema') == CONTEXT_REQUEST_SCHEMA:
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:context request kind')
    if estimate_family(row):
        if (row.get('kind') not in (ESTIMATE_ACCEPTED, 'model_start')
                or row.get('required_schema') != ESTIMATE_SCHEMA or 'trace_schema' in row):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:initial estimate')
        return None
    if row.get('kind') == TASK_ACCEPTED:
        family = row.get('required_schema')
        if family not in (TASK_SCHEMA, TASK_SCHEMA_V2) or 'trace_schema' in row:
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task obligations')
        if family == TASK_SCHEMA_V2:
            contract = row.get('contract')
            if (type(contract) is not dict or contract.get('object_schema_version') != family
                    or type(contract.get('owner_ref')) is not str or not contract['owner_ref'].strip()
                    or type(contract.get('predicates')) is not list or not contract['predicates']):
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task V2 contract')
            for predicate in contract['predicates']:
                if (type(predicate) is not dict or predicate.get('owner_ref') != contract['owner_ref']
                        or any(type(predicate.get(key)) is not str or not predicate[key].strip()
                               for key in ('predicate_id', 'predicate_version',
                                           'implementation_version', 'verification_scope'))):
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task V2 predicate')
        return None  # Cognitive fact; no WorkTrace row or accounting transition.
    schema = row.get('trace_schema')
    if 'trace_schema' in row and schema not in (TRACE_V1, TRACE_V2):
        raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{schema}')
    if 'required_schema' in row and (schema is None or row['required_schema'] != schema):
        raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{row["required_schema"]}')
    return schema


class JournalRecoveryError(ValueError):
    """The event stream needs explicit operator recovery; never skip a row."""


class JournalHeldError(OSError):
    """An append outcome is uncertain. Close and verify/reopen before writing."""


def _is_transient_readonly_prefix_resource_error(exc):
    from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
    if isinstance(exc, SourceReadWindowError):
        return True
    return (
        isinstance(exc, OSError)
        and not isinstance(exc, JournalHeldError)
        and getattr(exc, 'errno', None) in (errno.EMFILE, errno.ENFILE)
    )



class AdmissionNotCommitted(RuntimeError):
    """The final authority fence refused entry before any Journal write."""
    def __init__(self, work_id):
        super().__init__('ADMISSION_AUTHORITY_UNCONFIRMED')
        self.work_id = work_id


class AdmissionConfirmationPending(RuntimeError):
    def __init__(self, row):
        super().__init__('ADMISSION_COMMIT_CONFIRMATION_PENDING')
        self.seq = row['seq']
        self.event_id = row['event_id']


def _clear_admission_park(work):
    """Remove in-memory admission/supplement transient objects before JSON checkpointing."""
    work.pop('_queued_sealed_supplements', None)
    park = work.pop('_admission_park', None)
    if park is None or work.get('error') != 'ADMISSION_AUTHORITY_UNCONFIRMED':
        return
    if work['state'] == 'HOLD':
        work['state'] = park['state']
    work.pop('error')
    if 'error' in park:
        work['error'] = park['error']


INGRESS_SCHEMA = 'IngressAdmissionV2'
COMMITTED_VIEW = 'committed-ingress-view.v1'
_INGRESS_KINDS = frozenset({
    'runtime_ingress_claimed', 'runtime_ingress_prepare_generation',
    'runtime_ingress_prepared', 'runtime_ingress_stage_v2', 'runtime_ingress_committed',
})
_STAGE_KINDS = frozenset({
    'WORK_CREATED', 'input', 'SUPPLEMENT_RECEIVED', 'WORK_REVISION_ADVANCED',
    'focus_selected', 'feedback', 'status_card', 'checkpoint',
})


def _ingress_kind(kind, row):
    if kind in _INGRESS_KINDS:
        return True
    if (kind in _STAGE_KINDS or kind == 'runtime_ingress_handled') and 'admission_key' in row:
        if 'prepare_generation' in row or 'selected_generation' in row:
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:ingress member in legacy envelope')
    return False


def _ingress_row(row):
    if not _ingress_kind(row.get('kind'), row):
        return False
    if (row.get('required_schema') != INGRESS_SCHEMA or type(row.get('schema_version')) is not int
            or row['schema_version'] != 2
            or 'trace_schema' in row):
        raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{row.get("kind")}')
    return True


def _match(condition, reason):
    if not condition:
        raise ValueError(reason)


_HEX64_STORAGE_RE = __import__('re').compile(r'^[0-9a-f]{64}\Z')


def _sha256_text(value):
    return isinstance(value, str) and len(value) == 64 and _HEX64_STORAGE_RE.match(value) is not None


def _member(kind, ordinal, ref, checksum):
    return dict(kind=kind, ordinal=ordinal, ref=ref, hash=checksum)


def _check_claim(row):
    envelope = row['envelope']
    key = row['admission_key']
    _match(isinstance(envelope, dict) and type(row['expected_previous_revision']) is int
           and row['expected_previous_revision'] >= 0, 'CLAIM_BINDING_CONFLICT')
    _match(isinstance(key, str) and key and row['event_id'] == 'ingress:' + key, 'CLAIM_ID_CONFLICT')
    _match(digest(envelope) == row['envelope_hash'] and _sha256_text(envelope['payload_hash'])
           and envelope['hash_domain'] in ('sha256:bytes', 'sha256:canonical-json'),
           'PAYLOAD_CONFLICT')
    scope = envelope['scope_key']
    _match(isinstance(scope, list) and len(scope) == 10 and envelope['scope_hash'] == digest(scope), 'SCOPE_CONFLICT')
    _match(('original_event_id' in envelope) != ('sealed_batch_id' in envelope), 'ADMISSION_KEY_CONFLICT')
    if 'original_event_id' in envelope:
        source_id = envelope['original_event_id']
        _match(isinstance(source_id, str) and source_id and key == digest([scope, source_id]),
               'ADMISSION_KEY_CONFLICT')
    else:
        _match(key == envelope['sealed_batch_id'], 'ADMISSION_KEY_CONFLICT')
    _match(envelope['action'] in ('message', 'supplement', 'pause', 'resume', 'select_work',
                                  'confirm_switch', 'feedback', 'archive_only'), 'ACTION_UNSUPPORTED')
    wid = row['work_id']
    _match(wid == envelope['work_id'] and (wid is None if envelope['action'] == 'archive_only'
           else isinstance(wid, str) and bool(wid)), 'WORK_BINDING_CONFLICT')
    bindings = envelope['bindings']
    _match(isinstance(bindings, list) and bindings, 'SOURCE_BINDINGS_INCOMPLETE')
    for source in bindings:
        _match(all(isinstance(source[k], str) and source[k] for k in
                   ('message_ref', 'source_ref', 'source_capture_ref', 'source_receipt_ref'))
               and _sha256_text(source['source_receipt_hash']) and _sha256_text(source['input_sha256'])
               and all(type(source[k]) is int and source[k] >= 1
                       for k in ('source_version', 'message_revision')), 'SOURCE_BINDINGS_INCOMPLETE')
    _match(len({s['message_ref'] for s in bindings}) == len(bindings), 'SOURCE_BINDING_CONFLICT')


def _qualified_ingress(journal, claim, begin, prepared, stages, commit, head, used_ids):
    """Expand exactly the frozen plan, after validating all members at the commit cut."""
    generation = begin['prepare_generation']
    previous = begin['expected_previous_revision']
    revision = begin['prepared_revision']
    envelope = claim['envelope']
    wid = claim['work_id']
    _match((previous, begin['previous_logical_hash']) == head, 'PREVIOUS_LOGICAL_STATE_CONFLICT')
    _match(type(commit['expected_previous_revision']) is int and type(commit['prepared_revision']) is int
           and commit['expected_previous_revision'] == previous and commit['prepared_revision'] == revision
           and commit['previous_logical_hash'] == head[1], 'REVISION_CONFLICT')
    _match(prepared is not None, 'ADMISSION_INCOMPLETE')
    prepared_ref = prepared['artifact']
    plan = journal._ingress_artifact(prepared_ref)
    for name in ('admission_key', 'work_id', 'prepare_generation', 'envelope_hash',
                 'expected_previous_revision', 'prepared_revision', 'previous_logical_hash'):
        _match(canonical(plan[name]) == canonical(begin[name]), 'PREPARED_BINDING_CONFLICT')
    _match(canonical(plan['bindings']) == canonical(envelope['bindings']), 'SOURCE_BINDING_CONFLICT')
    children = plan['child_plan']
    _match(isinstance(children, list) and sorted(stages) == list(range(1, len(children) + 1)),
           'ADMISSION_INCOMPLETE')
    members = [_member('prepared', 0, prepared_ref['ref'], prepared_ref['sha256'])]
    events = []
    ids = set()
    types = []
    refs = {s['message_ref'] for s in envelope['bindings']}
    checkpoint_ref = None
    for ordinal, child in enumerate(children, 1):
        stage = stages[ordinal]
        event = stage['proposal']
        kind = event['kind']
        eid = event['event_id']
        _match(kind in _STAGE_KINDS and stage['stage_kind'] == kind
               and canonical(child) == canonical(_member(kind, ordinal, stage['event_id'], digest(event))),
               'CHILD_PLAN_CONFLICT')
        _match(isinstance(eid, str) and eid and eid not in ids and eid not in used_ids, 'EVENT_ID_CONFLICT')
        _match(event['work_id'] == wid and not {'seq', 'utc_at', 'schema_version', 'producer',
               'clock_epoch', 'monotonic_ns'}.intersection(event), 'STAGE_ENVELOPE_CONFLICT')
        trace = row_trace_schema(event)
        if kind in ('WORK_CREATED', 'SUPPLEMENT_RECEIVED', 'WORK_REVISION_ADVANCED'):
            _match(trace == TRACE_V2, 'TRACE_SCHEMA_REQUIRED')
        if trace is not None:
            journal._validate_trace_row(event, trace)
        if kind == 'input':
            _match('message_ref' in event and 'revision' in event, 'INPUT_BINDING_INCOMPLETE')
        if kind == 'checkpoint':
            _match('revision' in event, 'CHECKPOINT_BINDING_CONFLICT')
        if 'message_ref' in event:
            _match(event['message_ref'] in refs, 'SOURCE_BINDING_CONFLICT')
        if kind == 'WORK_CREATED':
            scope = envelope['scope_key']
            _match(event.get('scope_ref') == envelope['scope_hash'] and event['member_id'] == scope[6]
                   and event['authority_subject_ref'] == scope[5] and event['trigger_kind'] == 'INTERACTION',
                   'SCOPE_CONFLICT')
            for field, expected in (('tenant_ref', scope[2]), ('binding_ref', scope[1]), ('chat_ref', scope[7])):
                if field in event:
                    _match(event[field] == expected, 'SCOPE_CONFLICT')
        if kind != 'WORK_CREATED' and 'scope_ref' in event:
            _match(event['scope_ref'] == envelope['scope_hash'], 'SCOPE_CONFLICT')
        for name in ('revision', 'work_revision'):
            if name in event:
                _match(type(event[name]) is int and event[name] == revision, 'REVISION_CONFLICT')
        ids.add(eid)
        types.append(kind)
        members.append(child)
        if kind == 'checkpoint':
            checkpoint_ref = {k:event[k] for k in ('ref', 'sha256')}
            cp = journal._ingress_artifact(checkpoint_ref)
            _match(cp['id'] == wid and type(cp['revision']) is int and cp['revision'] == revision
                   and cp['authenticated_scope'] == envelope['scope_hash']
                   and cp['admission_key'] == claim['admission_key']
                   and type(cp['prepare_generation']) is int and cp['prepare_generation'] == generation, 'CHECKPOINT_BINDING_CONFLICT')
            inputs = cp['inputs']
            _match(isinstance(inputs, list) and all(isinstance(i, dict) for i in inputs),
                   'CHECKPOINT_INPUT_INCOMPLETE')
            for source in envelope['bindings']:
                matches = [i for i in inputs if i['message_ref'] == source['message_ref']]
                _match(len(matches) == 1 and matches[0]['input_sha256'] == source['input_sha256']
                       and type(matches[0]['message_revision']) is int
                       and matches[0]['message_revision'] == source['message_revision']
                       and type(matches[0]['source_version_at_ingest']) is int
                       and matches[0]['source_version_at_ingest'] == source['source_version'],
                       'CHECKPOINT_INPUT_INCOMPLETE')
        journal.verify_artifacts([event])
        # Preserve the logical event ID. seq is the effective position, not the proposal position.
        events.append(dict(event, seq=commit['seq'], utc_at=commit['utc_at'], schema_version=2,
                           producer=stage['producer'], clock_epoch=commit['clock_epoch'],
                           monotonic_ns=commit['monotonic_ns']))
    if wid is None:
        _match(not events and revision == previous == 0 and commit['disposition'] == 'ARCHIVED_ONLY',
               'ADMISSION_INCOMPLETE')
    else:
        _match(types and types[-1] == 'checkpoint' and types.count('checkpoint') == 1
               and commit['disposition'] == 'HANDLED', 'ADMISSION_INCOMPLETE')
        creating = previous == 0
        _match(types.count('WORK_CREATED') == int(creating), 'WORK_CREATION_CONFLICT')
        if creating:
            _match(envelope['action'] == 'message' and revision == 1 and types[0] == 'WORK_CREATED'
                   and 'input' in types, 'ADMISSION_INCOMPLETE')
        elif envelope['action'] in ('message', 'supplement'):
            revision_events = types.count('SUPPLEMENT_RECEIVED')
            if envelope['action'] == 'message':
                revision_events += types.count('WORK_REVISION_ADVANCED')
            _match(revision_events == 1 and revision == previous + 1, 'ADMISSION_INCOMPLETE')
        elif envelope['action'] in ('pause', 'resume'):
            _match('WORK_REVISION_ADVANCED' in types and revision == previous + 1, 'ADMISSION_INCOMPLETE')
        elif envelope['action'] in ('feedback', 'select_work'):
            required_kind = 'feedback' if envelope['action'] == 'feedback' else 'focus_selected'
            _match(required_kind in types, 'ADMISSION_INCOMPLETE')
        members.append(_member('checkpoint_artifact', len(children), checkpoint_ref['ref'], checkpoint_ref['sha256']))
    _match(commit['checkpoint_ref'] == checkpoint_ref and canonical(commit['members']) == canonical(members)
           and commit['hash_domain'] == 'sha256:canonical-json'
           and commit['members_manifest_hash'] == digest(members), 'MEMBERS_MANIFEST_CONFLICT')
    return events


_HOT_VALIDATED_KINDS = frozenset((
    NEXT_CALL_ACCEPTED, NEXT_CALL_BOUND, CONTEXT_REQUEST_ACCEPTED, ADOPTION_KIND,
    TASK_OUTCOME_KIND, OUTPUT_LINKED, PROBE_KIND, RESOURCE_PHASE_KIND, FINALIZE_KIND,
    *CALL_CLAIM_KINDS, *COMPLETION_KINDS, *CURRENT_READ_KINDS, *PLAN_CONTROL_KINDS,
    *RECEIPT_KINDS, *BUDGET_KINDS,
))


from .work_controls import KINDS as WORK_CONTROL_KINDS, WorkControlIndex


def sealed_stop_archive(selection):
    """Project the existing committed one-member archive into the Stop fold."""
    envelope = selection['envelope']
    bindings = envelope['bindings']
    if (selection['disposition'] != 'ARCHIVED_ONLY' or selection['work_id'] is not None
            or envelope['action'] != 'archive_only' or len(bindings) != 1):
        return None
    return dict(kind='runtime_ingress_committed', event_id=selection['commit_id'],
                seq=selection['commit_seq'], payload_hash=envelope['payload_hash'],
                message_ref=bindings[0]['message_ref'])


_PASSIVE_PREPROCESSING_ERROR_FIELDS = frozenset({
    'kind', 'seq', 'event_id', 'schema_version', 'producer', 'clock_epoch', 'utc_at',
    'monotonic_ns', 'parent_event_id', 'work_id', 'error_type',
    'error_code', 'error_stage', 'cause_type', 'cause_code', 'error_subcode',
})


def _advance_receipt_commit_estimate(prior_estimate, row, wid, possible):
    if not prior_estimate or row.get('kind') != RECEIPT_COMMIT or not wid or not isinstance(possible, dict):
        return prior_estimate
    commit_seq = row.get('seq')
    work_evs = (possible.get('by_work') or {}).get(wid) or ()
    matched = []
    for ev in reversed(work_evs):
        if ev.get('seq') != commit_seq:
            break
        matched.append(ev)
    if not matched:
        return prior_estimate
    from .controller import _advance_estimate
    cur = prior_estimate
    for ev in reversed(matched):
        cur = _advance_estimate(cur, ev)
    return cur


def _prepare_sealed_checkpoint_document(work, key, generation):
    from .attachment_recall_state_machine import TRANSIENT_RUNTIME_WORK_KEYS, sanitize_persisted_work_snapshot
    saved = dict(
        work,
        admission_key=key,
        prepare_generation=generation,
        inputs=[{k: v for k, v in i.items() if k != 'text'} for i in work['inputs']],
        observations=[{k: v for k, v in o.items() if k != 'result'} for o in work['observations']],
    )
    for t_key in TRANSIENT_RUNTIME_WORK_KEYS:
        saved.pop(t_key, None)
    try:
        canonical(saved)
        return saved
    except TypeError:
        return sanitize_persisted_work_snapshot(saved)


class Journal:
    """Single-writer event spool with fail-closed append acknowledgement.

    Existing callers still create a fresh root. Recovery is explicit, and only an
    incomplete final line may be quarantined by ``repair_tail=True``. fsync is a
    syscall-level guarantee, not a claim of tested power-loss durability.
    """
    def __init__(self, root, *, resume=False, repair_tail=False,
                 utc_now=None, monotonic_ns=None, _restore_origin=None):
        self._initialize_memory(root, resume=resume, utc_now=utc_now, monotonic_ns=monotonic_ns,
                                _restore_origin=_restore_origin)
        if repair_tail and not resume:
            raise ValueError('EXPLICIT_RESUME_REQUIRED')
        if any(p.is_symlink() for p in (self.root, *self.root.parents)): raise ValueError('JOURNAL_SYMLINK_HOLD')
        self.root.mkdir(parents=True, exist_ok=resume)
        if not resume: sync_directory(self.root.parent)
        try:
            lock_path=self.root/'writer.lock'
            if lock_path.is_symlink() or lock_path.exists() and lock_path.stat().st_nlink!=1:raise JournalRecoveryError('WRITER_LOCK_SUBSTITUTION_HOLD')
            lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            self._writer = os.fdopen(lock_fd, 'a+b')
            if os.fstat(lock_fd).st_nlink != 1:
                raise JournalRecoveryError('WRITER_LOCK_SUBSTITUTION_HOLD')
            acquire_file_lock(self._writer.fileno(), non_blocking=True)
            if resume:
                self._load(repair_tail)
        except BaseException:
            self.close()
            raise

    def _initialize_memory(self, root, *, resume, utc_now, monotonic_ns, _restore_origin):
        self.root = Path(root)
        self._mutex = threading.RLock()
        self._rows = []
        self._acknowledged_bytes = bytearray()
        self._disk_identity = None
        self._tail_start = 0
        self._prefix_hasher = hashlib.sha256()
        self._prefix_hashes = [self._prefix_hasher.hexdigest()]
        self._kind_start = {}
        self._schema_start = {}
        self._seen_kinds = self._kind_start.keys()
        self._seen_schemas = self._schema_start.keys()
        self._event_ids = {}
        self._work_controls = WorkControlIndex()
        self._closed_work_ids = set()
        self._semantic = None
        self._cold_semantic_checks = resume
        self._artifact_marks = {}
        self._artifact_mark_count = 0
        self._artifact_unwatched = ()
        self._artifact_unwatched_set = set()
        self._artifact_scan_cache = None
        self._proof_watch = None
        self._watched_paths = set()
        self._artifact_bodies = {}
        self._held = False
        self._closed = False
        self._work_records = None
        self._schema_runtime = None
        self._has_v2_trace = False
        self._has_ingress = False
        self._task_obligation_cuts = {}
        self._budget_index = self._new_budget_index()
        self._budget_state = fold_budget_reservations(())
        self._accepting_budget = None
        self._accepting_receipt = None
        self._receipt_bridge = None
        self._accepting_output = None
        self._budget_live = set()
        self._settlement_prefix = (0, 0)
        # Ephemeral verification receipts. WorkRecords owns the original kernel watches.
        self._artifact_receipts = {}
        self._artifact_watch_generation = None
        self._estimate_states = {}
        self._selected_estimate_inputs = {}
        self._writer = None
        self._relocation_prepared = False
        self._origin_writer = _restore_origin
        self._utc_now = utc_now or (lambda: datetime.now(timezone.utc))
        self._monotonic_ns = monotonic_ns or time.monotonic_ns
        # A process-local elapsed clock must never be subtracted across reopen.
        self._clock_epoch = uuid.uuid4().hex

    @classmethod
    def read_analysis_cut(cls, root):
        """Fold a closed byte prefix with the normal ingress/receipt reducer, without a writer lease."""
        root = Path(root)
        path = root / 'events.jsonl'
        if any(p.is_symlink() for p in (path, *path.parents)):
            raise JournalRecoveryError('JOURNAL_SUBSTITUTION_HOLD')
        with path.open('rb') as stream:
            identity = os.fstat(stream.fileno())
            raw = stream.read(identity.st_size)
            if (len(raw) != identity.st_size or identity.st_nlink != 1
                    or not os.path.samestat(identity, path.stat())):
                raise JournalRecoveryError('JOURNAL_PREFIX_HOLD')
        # A concurrent append may have reached disk only in part. Keep the complete prefix.
        incomplete = bool(raw and not raw.endswith(b'\n'))
        if incomplete:
            raw = raw[:raw.rfind(b'\n') + 1]
        rows = [json.loads(line) for line in raw.splitlines()]
        if any(row.get('seq') != seq for seq, row in enumerate(rows, 1)):
            raise JournalRecoveryError('JOURNAL_PREFIX_HOLD')
        reader = cls.__new__(cls)
        reader._initialize_memory(root, resume=False, utc_now=None, monotonic_ns=None, _restore_origin=None)
        reader._proof_watch = False
        result = reader._fold_ingress(rows, len(rows), hashlib.sha256(raw).hexdigest())
        result['incomplete_tail'] = incomplete
        return result

    @property
    def rows(self):
        with self._mutex:
            if self._held:
                raise JournalHeldError('JOURNAL_HOLD_REOPEN_REQUIRED')
            if self._has_ingress:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:use committed_ingress_view')
            return copy.deepcopy(self._rows)

    @reads_trace_v2
    def _load(self, repair_tail):
        path = self.root/'events.jsonl'
        if not path.exists():
            raise JournalRecoveryError('MISSING_JOURNAL_HOLD')
        if path.is_symlink() or path.stat().st_nlink!=1:raise JournalRecoveryError('JOURNAL_SUBSTITUTION_HOLD')
        raw = path.read_bytes()
        end = len(raw)
        if raw and not raw.endswith(b'\n'):
            if not repair_tail:
                raise JournalRecoveryError('INCOMPLETE_TAIL_HOLD')
            end = raw.rfind(b'\n') + 1
        rows = []
        canonical_lines = []
        seen = set()
        for line in raw[:end].splitlines():
            try:
                def pairs(values):
                    result = {}
                    for key, value in values:
                        if key in result: raise ValueError('DUPLICATE_KEY')
                        result[key] = value
                    return result
                row = json.loads(line, object_pairs_hook=pairs,
                    parse_constant=lambda _: (_ for _ in ()).throw(ValueError('NONFINITE')))
                if type(row) is not dict or type(row.get('seq')) is not int or row['seq'] != len(rows)+1:
                    raise ValueError('SEQUENCE')
                if not isinstance(row.get('kind'), str) or not row['kind']:
                    raise ValueError('KIND')
                eid = row.get('event_id')
                if eid is not None:
                    if not isinstance(eid, str) or not eid or eid in seen: raise ValueError('EVENT_ID')
                    seen.add(eid)
                can_line = (canonical(row) + '\n').encode()
            except (ValueError, TypeError, UnicodeError) as error:
                raise JournalRecoveryError('CORRUPT_EVENT_HOLD') from error
            if row.get('kind') in RECEIPT_KINDS or row.get('required_schema') == RECEIPT_SCHEMA:
                _require_receipt_readers(self)
            if row.get('kind')==OUTPUT_LINKED or row.get('required_schema')==OUTPUT_LINK_SCHEMA:
                _require_output_readers(self)
            if row.get('kind') in BUDGET_KINDS or row.get('required_schema') in BUDGET_SCHEMAS:
                _require_budget_readers(self)
            ingress = _ingress_row(row)
            self._has_ingress |= ingress
            if ingress and row['kind'] == 'runtime_ingress_stage_v2' and isinstance(row.get('proposal'), dict):
                # Check required versions even at a cut where the proposal has no effect.
                row_trace_schema(row['proposal'])
            schema = None if ingress else row_trace_schema(row)
            if schema is not None:
                self._validate_trace_row(row, schema)
            rows.append(row)
            canonical_lines.append(can_line)
        _prewarm_journal_witness_blocks(self, rows, canonical_lines, raw[:end])
        relocation = next((r for r in rows if r['kind'] == 'WORK_STORAGE_RELOCATED'), None)
        if relocation is not None:
            from xcsoa_runtime.evidence.l1.schema_recovery import exclude_original_writer
            binding = next(r for r in rows if r['kind'] == 'WORK_STORAGE_BOUND')
            if relocation['new_journal_root'] != str(self.root.resolve()):
                raise JournalRecoveryError('RELOCATION_ROOT_MISMATCH')
            if relocation.get('required_schema') != RELOCATION_SCHEMA:
                raise JournalRecoveryError('DURABLE_SOURCE_RETIREMENT_REQUIRED')
            terminal = b''.join(raw[:end].splitlines(keepends=True)[:relocation['seq']])
            if self._origin_writer is None:
                self._origin_writer = exclude_original_writer(binding['origin_journal_root'],
                    relocation.get('origin_writer'), hashlib.sha256(terminal).hexdigest())
            else:
                from xcsoa_runtime.evidence.l1.schema_recovery import verify_original_writer
                terminal_hash = hashlib.sha256(terminal).hexdigest()
                current = verify_original_writer(self._origin_writer, binding['origin_journal_root'],
                    relocation['origin_writer'], (relocation['prefix_sha256'], terminal_hash))
                self._relocation_prepared = current != terminal_hash
        # All consumers below validate the same acknowledged, writer-locked byte cut.
        _cold_state = self._new_semantic_state()
        self._fold_ingress(rows, len(rows), None, state=_cold_state)
        view = dict(
            schema=COMMITTED_VIEW,
            cut=len(rows),
            prefix_sha256=None,
            events=_cold_state['events'],
            selections=_cold_state['selections'],
            rejections=_cold_state['rejections'],
            work_heads=_cold_state['work_heads'],
        )
        cold_blocks = _cold_witness_blocks.set({})
        try:
            self._budget_state = self._validate_budget_origin_history(view['events'],physical_rows=rows, index=self._budget_index)
        finally:
            _cold_witness_blocks.reset(cold_blocks)
        if (self._budget_state['account'] is not None
                and self._budget_state['account']['root_ref'] != budget_root_ref(self.root)):
            raise JournalRecoveryError('BUDGET_ORIGINAL_ROOT_MISMATCH')
        task_cut = next((row['seq'] for row in reversed(rows) if row['kind'] == TASK_ACCEPTED), None)
        if any(row['kind'] in CALL_CLAIM_KINDS for row in rows):
            self._validate_call_claim_history(rows, view=view)
        if task_cut is not None:
            from .controller import fold_task_obligations
            selected = fold_task_obligations([ev for ev in view['events'] if ev['seq'] <= task_cut])
            self._task_obligation_cuts = {wid: row['seq'] for wid, row in selected.items()}
        if any(estimate_family(row) for row in rows):
            # Reuse the original selected semantic stream on cold reopen.
            self._selected_estimate_inputs = {v['work_id']: v for v in view['selections'] if v['work_id']}
            from .controller import fold_initial_estimates
            self._estimate_states = fold_initial_estimates(view['events'])
        if any(row['kind'] == CONTEXT_REQUEST_ACCEPTED for row in rows):
            # No runtime, Owner callback or projection writes on cold load. The
            # complete original committed stream and immutable bytes are the oracle.
            from .controller import fold_context_requests
            contexts = [r for r in view['events'] if r['kind'] == CONTEXT_REQUEST_ACCEPTED]
            _verify_context_artifact_publications(view['events'], contexts)
            bodies = {r['request_ref']['ref']: self._ingress_artifact(r['request_ref']) for r in contexts}
            fold_context_requests(view, bodies)
        if any(row['kind'] in (NEXT_CALL_ACCEPTED, NEXT_CALL_BOUND) for row in rows):
            self._validate_next_call_history(rows, raw[:end], view=view)
        if any(row['kind'] == ADOPTION_KIND for row in rows):
            from .controller import fold_adopted_results
            fold_adopted_results(view['events'],journal_root=self.root)
        _cold_comp_state = self._validate_completion_history(rows, view=view) if any(row['kind'] in COMPLETION_KINDS for row in rows) else None
        if any(row['kind'] == TASK_OUTCOME_KIND for row in rows):self._validate_task_outcome_history(rows, view=view, completion_state=_cold_comp_state)
        if any(row['kind'] in CURRENT_READ_KINDS for row in rows):
            self._validate_current_read_history(rows, view=view)
        if any(row['kind'] in PLAN_CONTROL_KINDS for row in rows):
            self._validate_plan_control_history(rows, view=view)
        if end != len(raw):
            if self._has_ingress:
                self.require_schema(INGRESS_SCHEMA)
            # Preserve original bytes before the explicitly authorized truncation.
            with (self.root/('events.tail-'+uuid.uuid4().hex+'.bin')).open('xb') as f:
                f.write(raw[end:]); f.flush(); os.fsync(f.fileno())
            with path.open('r+b') as f:
                f.truncate(end); f.flush(); os.fsync(f.fileno())
        # Re-establish syscall-level sync even after a prior full-byte append
        # whose fsync/close acknowledgement was lost. Never merely trust cache.
        with path.open('rb') as f:
            os.fsync(f.fileno())
        self._has_v2_trace = any(row.get('trace_schema') == TRACE_V2 for row in rows)
        self._rows = rows
        self._acknowledged_bytes.extend(raw[:end])
        for row, line in zip(rows, raw[:end].splitlines(keepends=True)):
            self._remember_row(row, line)
        self._disk_identity = self._file_identity(path.stat())
        self._tail_start = end - (len(line) if rows else 0)
        # Proposal artifacts are needed only for the selected generation at its commit.
        self.verify_artifacts([row for row in rows if row['kind'] not in _INGRESS_KINDS | {RECEIPT_PLAN, RECEIPT_CHILD}])
        if not _cold_state['unreadable'] and _cold_state['cut'] == len(self._rows):
            self._semantic = _cold_state

    def _arm_artifact(self, path):
        # Linux has no kqueue. A single nonblocking inotify fd observes changes
        # to proved files and moves of their parent directories. Other hosts reuse
        # WorkRecords' vnode receipts, or compare metadata until it arms them.
        import sys
        if not sys.platform.startswith('linux') or self._proof_watch is False:
            return
        import ctypes, errno
        if self._proof_watch is None:
            libc = ctypes.CDLL(None, use_errno=True)
            fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
            self._proof_watch = (fd, libc) if fd >= 0 else False
        if self._proof_watch is False:
            return
        fd, libc = self._proof_watch
        for node in (path, *path.parents):
            if node in self._watched_paths:
                break
            # IN_MOVE_SELF, IN_DELETE_SELF, IN_DONT_FOLLOW. A directory's
            # children are allowed to be created during normal publication.
            mask = 0x800 | 0x400 | 0x02000000
            if node == path:
                mask |= 0x2 | 0x4  # IN_MODIFY | IN_ATTRIB
            if libc.inotify_add_watch(fd, os.fsencode(node), mask) < 0:
                if ctypes.get_errno() in (errno.ENOENT, errno.ENOTDIR):
                    raise JournalRecoveryError('ARTIFACT_MISSING_OR_HASH_HOLD')
                os.close(fd)
                self._proof_watch = False
                self._watched_paths.clear()
                break
            self._watched_paths.add(node)
            if node == self.root:
                break

    def _paths_changed_on_disk(self, paths):
        if not paths:
            return False
        import sys
        marks = self._artifact_marks
        if sys.platform == 'darwin' and len(paths) >= 16:
            from .darwin_artifact_stat import match_journal_files
            is_tup = isinstance(paths, tuple)
            cache = self._artifact_scan_cache if is_tup else None
            if cache is not None and cache[0] is paths:
                grouped = cache[1]
            else:
                by_dir = {}
                for p in paths:
                    by_dir.setdefault(p.parent, {})[os.fsencode(p.name)] = (p, marks[p])
                grouped = [(parent, {nm: pair[1] for nm, pair in entries.items()}, tuple(pair[0] for pair in entries.values()))
                           for parent, entries in by_dir.items()]
                if is_tup:
                    self._artifact_scan_cache = (paths, grouped)
            try:
                for parent, expected_map, raw_paths in grouped:
                    matched = match_journal_files(parent, expected_map)
                    if matched is False:
                        return True
                    if matched is None:
                        if any(self._file_identity(p.stat(follow_symlinks=False)) != marks[p] for p in raw_paths):
                            return True
                return False
            except OSError:
                return True
        try:
            return any(self._file_identity(path.stat(follow_symlinks=False)) != marks[path] for path in paths)
        except OSError:
            return True

    def _artifacts_changed(self):
        if not self._artifact_marks:
            return False
        if self._proof_watch:
            try:
                os.read(self._proof_watch[0], 65536)
            except BlockingIOError:
                return False
            # Includes queue overflow. Re-arm all dependencies from original bytes.
            os.close(self._proof_watch[0])
            self._proof_watch = None
            self._watched_paths.clear()
            return True
        store = self._work_records
        generation = getattr(store, '_artifact_fallback', None)
        same_gen = (generation is not None and self._artifact_watch_generation is generation)
        if same_gen and self._artifact_mark_count < len(self._artifact_marks):
            # Incrementally fold only newly added marks into _artifact_unwatched
            watched_handles = store._artifact_handles
            added = [p for p in list(self._artifact_marks.keys())[self._artifact_mark_count:]
                     if p not in watched_handles and p not in generation and p not in self._artifact_unwatched_set]
            if added:
                self._artifact_unwatched_set.update(added)
                self._artifact_unwatched = (*self._artifact_unwatched, *added)
                self._artifact_scan_cache = None
            self._artifact_mark_count = len(self._artifact_marks)
        same_watch = (same_gen and self._artifact_mark_count == len(self._artifact_marks))
        paths = self._artifact_unwatched if same_watch else self._artifact_marks
        if self._paths_changed_on_disk(paths):
            return True
        if same_watch:
            return not store._artifacts_unchanged()
        if generation is not None and store._artifacts_unchanged():
            unwatched_set = self._artifact_marks.keys() - store._artifact_handles - generation.keys()
            self._artifact_unwatched_set = set(unwatched_set)
            self._artifact_unwatched = tuple(unwatched_set)
            self._artifact_scan_cache = None
            self._artifact_mark_count = len(self._artifact_marks)
            self._artifact_watch_generation = generation
        return False

    def _artifact_file(self, reference, *, body=False, strict=False):
        ref = reference['ref']
        path = self.root / ref
        if Path(ref).is_absolute() or '..' in Path(ref).parts or any(p.is_symlink() for p in (path,*path.parents)):
            raise JournalRecoveryError('ARTIFACT_SCOPE_HOLD')
        try:
            st = path.stat(follow_symlinks=False)
        except FileNotFoundError as exc:
            raise JournalRecoveryError('ARTIFACT_MISSING_OR_HASH_HOLD') from exc
        import stat
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise JournalRecoveryError('ARTIFACT_SCOPE_HOLD')
        self._arm_artifact(path)
        stamp = self._file_identity(st)
        receipt = (reference['sha256'], stamp)
        if self._artifact_receipts.get(path) == receipt and _history_meter.get() is None:
            cached = self._artifact_bodies.get(path)
            if not body or cached is not None and (not strict or cached[1]):
                return cached[0] if cached is not None else None
        raw = _proof_bytes(path)
        if hashlib.sha256(raw).hexdigest() != reference['sha256'] or self._file_identity(path.lstat()) != stamp:
            raise JournalRecoveryError('ARTIFACT_MISSING_OR_HASH_HOLD')
        if self._artifact_receipts.get(path) != receipt:
            self._artifact_bodies.pop(path, None)
        if self._artifact_marks.get(path) != stamp:
            self._artifact_scan_cache = None
        self._artifact_marks[path] = stamp
        self._artifact_receipts[path] = receipt
        if body:
            value = json.loads(raw)
            if strict and (not isinstance(value, dict) or raw != canonical(value).encode()):
                raise JournalRecoveryError('ARTIFACT_ENVELOPE_CONFLICT')
            # The cold budget fold consumes a witness immediately. Keep its file
            # receipt but release the decoded copy of its entire scoped history.
            if (_cold_witness_blocks.get() is None or not isinstance(value, dict)
                    or value.get('schema') not in ('B05_CONTROLLER_ATTEMPT_WITNESS_V1', 'B05_SETTLEMENT_SOURCE_WITNESS_V1')):
                self._artifact_bodies[path] = (value, strict)
            return value

    def verify_artifacts(self, rows=None):
        def verify(value):
            if isinstance(value, dict):
                if {'ref','sha256'} <= value.keys() and isinstance(value['ref'], str):
                    self._artifact_file(value)
                for item in value.values():
                    verify(item)
            elif isinstance(value, list):
                for item in value:
                    verify(item)
        with self._mutex:
            for row in self.rows if rows is None else rows:
                verify(row)

    @staticmethod
    def _file_identity(info):
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def _remember_row(self, row, line):
        if row['kind'] in WORK_CONTROL_KINDS:
            self._work_controls.accept(row, publish=True)
        if row['kind'] == 'WORK_CLOSED' and isinstance(row.get('work_id'), str) and row['work_id']:
            self._closed_work_ids.add(row['work_id'])
        if row.get('event_id'):
            self._event_ids[row['event_id']] = row
        self._kind_start.setdefault(row['kind'], row['seq'])
        if row.get('required_schema') is not None:
            self._schema_start.setdefault(row['required_schema'], row['seq'])
        self._prefix_hasher.update(line)
        self._prefix_hashes.append(self._prefix_hasher.hexdigest())

    def _verify_disk_prefix(self, *, full=False):
        # The existing flock excludes cooperative writers. Bind the protected
        # pathname and acknowledged tail before every use. A privileged writer
        # bypassing the lock is outside this trust boundary.
        path = self.root / 'events.jsonl'
        fd = None
        try:
            if self._closed or self._held:
                raise JournalHeldError('JOURNAL_HOLD_REOPEN_REQUIRED')
            lock_stat = os.fstat(self._writer.fileno())
            if lock_stat.st_nlink != 1 or not os.path.samestat(lock_stat, (self.root / 'writer.lock').lstat()):
                raise JournalHeldError('WRITER_LOCK_SUBSTITUTION_HOLD')
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except FileNotFoundError:
                if self._disk_identity is not None:
                    raise JournalHeldError('JOURNAL_DISK_PREFIX_HOLD')
                return
            st = os.fstat(fd)
            if st.st_nlink != 1:
                raise JournalHeldError('JOURNAL_SUBSTITUTION_HOLD')
            if self._file_identity(st) != self._disk_identity or st.st_size != len(self._acknowledged_bytes):
                raise JournalHeldError('JOURNAL_DISK_PREFIX_HOLD')
            start = 0 if full else self._tail_start
            length = st.st_size - start
            meter = _history_meter.get()
            if meter is not None:
                meter.reserve(length)
            data = os.pread(fd, length, start)
            if meter is not None:
                meter.cost['file_reads'] += 1
                meter.cost['file_bytes'] += len(data)
                meter.check()
            matches = (data == self._acknowledged_bytes if full else data == memoryview(self._acknowledged_bytes)[start:])
            if len(data) != length or not matches:
                raise JournalHeldError('JOURNAL_DISK_PREFIX_HOLD')
        except BaseException as exc:
            if not _is_transient_readonly_prefix_resource_error(exc):
                self._held = True
            raise
        finally:
            if fd is not None:
                os.close(fd)

    def verify_full_disk_prefix(self):
        """Explicit integrity audit of every acknowledged byte, under the original writer lock."""
        with self._mutex:
            if self._closed or self._held:
                raise JournalHeldError('JOURNAL_HOLD_REOPEN_REQUIRED')
            self._verify_disk_prefix(full=True)

    @staticmethod
    def _validate_trace_row(row, schema):
        from .work_trace import validate_payload, validate_v2
        envelope = {'kind', 'work_id', 'event_id', 'parent_event_id', 'trace_schema',
                    'required_schema', 'seq', 'schema_version', 'producer', 'utc_at',
                    'monotonic_ns', 'clock_epoch'}
        fields = {key: value for key, value in row.items() if key not in envelope}
        (validate_v2 if schema == TRACE_V2 else validate_payload)(row['kind'], fields)

    def require_schema(self, schema, *, hosted=False):
        with self._mutex:
            if schema == 'WORK_INPUT_AND_CLOSE_V1':
                owner = getattr(self._schema_runtime, 'controller', None)
                if owner is None or not callable(getattr(owner, 'confirm_candidate_batch', None)):
                    raise UnsupportedSchema('WORK_INPUT_AND_CLOSE_READER_REQUIRED')
                schema = None
            if schema in PROBE_SCHEMAS or PROBE_KIND in self._seen_kinds:
                from .controller import require_probe_readers
                require_probe_readers(self._schema_runtime)
                if schema in PROBE_SCHEMAS:
                    schema = None
            if schema == RESOURCE_PHASE_SCHEMA or RESOURCE_PHASE_SCHEMA in self._seen_schemas:
                from .controller import require_resource_phase_readers
                require_resource_phase_readers(self._schema_runtime)
                if schema == RESOURCE_PHASE_SCHEMA:
                    schema = None

            if schema in ADOPTION_SCHEMAS or ADOPTION_KIND in self._seen_kinds:
                owner=getattr(self._schema_runtime,'controller',None)
                if owner is None:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:adoption Controller required')
                from .controller import _ADOPTION_OWNER_READERS
                reader = _ADOPTION_OWNER_READERS[0][1]
                if getattr(getattr(owner,'require_adoption_readers',None),'__func__',None) is not reader:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:adoption reader gate')
                owner.require_adoption_readers()
                if schema in ADOPTION_SCHEMAS: schema=None
            if schema==FINALIZE_SCHEMA or FINALIZE_KIND in self._seen_kinds:
                _require_finalize_readers(self._schema_runtime)
                if schema==FINALIZE_SCHEMA:schema=None
            if schema == TOOL_RESULT_SCHEMA or TOOL_RESULT_SCHEMA in self._seen_schemas:
                self.require_tool_result_readers()
                if schema == TOOL_RESULT_SCHEMA: schema = None
            if schema == TASK_OUTCOME_SCHEMA or TASK_OUTCOME_KIND in self._seen_kinds:
                if self._schema_runtime is None:raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task outcome assembly')
                _require_task_outcome_readers(self._schema_runtime)
                if schema == TASK_OUTCOME_SCHEMA:schema = None
            if schema==LIGHT_NEXT_CALL_SCHEMA or LIGHT_NEXT_CALL_SCHEMA in self._seen_schemas:
                runtime=self._schema_runtime
                if runtime is None or getattr(runtime.controller.protocol,'light_next_call_requests',False) is not True:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:LIGHT successor readers not bound')
                _require_plan_control_readers(runtime)
                _require_next_call_readers(runtime)
                if schema==LIGHT_NEXT_CALL_SCHEMA:schema=None
            if schema == COMPLETION_SCHEMA or not self._seen_kinds.isdisjoint(COMPLETION_KINDS):
                if self._schema_runtime is None:raise UnsupportedSchema('SCHEMA_UNSUPPORTED:completion assembly')
                _require_completion_readers(self._schema_runtime)
                if schema == COMPLETION_SCHEMA:schema = None
            if schema == CURRENT_READ_SCHEMA or not self._seen_kinds.isdisjoint(CURRENT_READ_KINDS):
                if self._schema_runtime is None:raise UnsupportedSchema('SCHEMA_UNSUPPORTED:current read assembly')
                _require_current_read_readers(self._schema_runtime)
                if schema == CURRENT_READ_SCHEMA:schema = None
            if schema == PLAN_CONTROL_SCHEMA or not self._seen_kinds.isdisjoint(PLAN_CONTROL_KINDS):
                if self._schema_runtime is None:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:plan control readers not bound')
                _require_plan_control_readers(self._schema_runtime)
                if schema == PLAN_CONTROL_SCHEMA:schema = None
            if schema==OUTPUT_LINK_SCHEMA or OUTPUT_LINKED in self._seen_kinds:
                _require_output_readers(self)
                if schema==OUTPUT_LINK_SCHEMA:schema=None
            if schema == RECEIPT_SCHEMA or not self._seen_kinds.isdisjoint(RECEIPT_KINDS):
                _require_receipt_readers(self)
                if schema == RECEIPT_SCHEMA:schema = None
            if schema == NEXT_CALL_SCHEMA or not self._seen_kinds.isdisjoint((NEXT_CALL_ACCEPTED, NEXT_CALL_BOUND)):
                if self._schema_runtime is None:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:next call readers not bound')
                _require_next_call_readers(self._schema_runtime)
                if schema == NEXT_CALL_SCHEMA:
                    schema = None
            if schema == CALL_CLAIM_SCHEMA or not self._seen_kinds.isdisjoint(CALL_CLAIM_KINDS):
                if self._schema_runtime is None:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:call claim readers not bound')
                _require_call_claim_readers(self._schema_runtime)
                if schema == CALL_CLAIM_SCHEMA:
                    schema = None
            if schema in BUDGET_SCHEMAS or self._budget_state['account'] is not None:
                _require_budget_readers(self)
                if schema in BUDGET_SCHEMAS:
                    schema = None
            if schema == CONTEXT_REQUEST_SCHEMA or CONTEXT_REQUEST_ACCEPTED in self._seen_kinds:
                if self._schema_runtime is None:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:CONTEXT_REQUEST_V2:readers not bound')
                self._schema_runtime.require_context_request_readers()
                if schema == CONTEXT_REQUEST_SCHEMA:
                    schema = None
            if schema == ESTIMATE_SCHEMA or self._estimate_states:
                if self._schema_runtime is None or self._schema_runtime._schema_host is None:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:initial estimate readers not bound')
                self._schema_runtime.require_estimate_readers()
                if schema == ESTIMATE_SCHEMA:
                    schema = None
            if schema in (TASK_SCHEMA, TASK_SCHEMA_V2):
                if self._schema_runtime is None:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task readers not bound')
                self._schema_runtime.require_task_readers()
                schema = None
            if self._has_ingress or schema == INGRESS_SCHEMA:
                runtime = self._schema_runtime
                if runtime is None or runtime._schema_host is None:
                    raise UnsupportedSchema(f"SCHEMA_UNSUPPORTED:{INGRESS_SCHEMA}:reader migration pending")
                runtime.require_ingress_readers()
                if schema == INGRESS_SCHEMA:
                    schema = TRACE_V2
            if schema not in (None, TRACE_V1, TRACE_V2):
                raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{schema}')
            if schema != TRACE_V2 and not self._has_v2_trace:
                return
            if hosted and (self._schema_runtime is None or self._schema_runtime._schema_host is None):
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:work-trace.v2:Host admission')
            records = self._work_records
            if records is None:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:work-trace.v2:WorkRecords')
            require_readers(TRACE_V2, self, ('_load',))
            from .work_records import require_work_record_readers
            require_work_record_readers(records)
            if schema == TRACE_V2 and self._schema_runtime is not None:
                self._schema_runtime.require_trace_readers()

    def require_tool_result_readers(self):
        for name, method in _TOOL_RESULT_JOURNAL_READERS:
            if getattr(getattr(self,name,None),'__func__',None) is not method:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:tool result reader')
        for name, method in _TOOL_RESULT_PURE_READERS:
            if globals().get(name) is not method:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:tool result fold')
        return True

    def require_output_readers(self, writer=None):
        from . import output_records,work_records,work_trace_bridge
        for name,method in _OUTPUT_JOURNAL_READERS:
            actual=getattr(self,name,None)
            if (getattr(actual,'__func__',None) is not method
                    or getattr(Journal,name,None) is not method):
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:output journal reader:'+name)
        if self.output_reference is not _OUTPUT_REFERENCE_READER or Journal.output_reference is not _OUTPUT_REFERENCE_READER:
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:output reference reader')
        for name,function in _OUTPUT_LINK_PURE_READERS:
            if globals().get(name) is not function:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:output link pure reader:'+name)
        records=self._work_records;output=getattr(records,'output_records',None)
        if output is not None:
            if type(output) is not output_records.OutputRecords or output.journal is not self:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:original output owner')
            output.require_readers()
            for name,method in work_records._OUTPUT_RECORD_READERS:
                actual=getattr(records,name,None)
                if getattr(actual,'__func__',None) is not method:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:output records reader:'+name)
        bridge=self._receipt_bridge
        if bridge is not None:
            for name,method in work_trace_bridge._OUTPUT_BRIDGE_READERS:
                actual=getattr(bridge,name,None)
                if getattr(actual,'__func__',None) is not method:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:output bridge reader:'+name)
        if writer is not None and (writer is not output or output is None):
            raise ValueError('ORIGINAL_OUTPUT_LINK_WRITER_REQUIRED')

    def output_link_view(self, output_id=None):
        with self._mutex:
            _require_output_readers(self)
            self._verify_disk_prefix()
            result = self._semantic_state()['links']
            return copy.deepcopy(result if output_id is None else result.get(output_id))

    @staticmethod
    def output_reference(row):
        pending = row['pending_link']
        return dict(schema='OUTPUT_REF_V1', output_id=pending['output_id'], identity=copy.deepcopy(pending['identity']),
            body_sha256=pending['body_sha256'], body_bytes=pending['body_bytes'],
            pending_link_sha256=row['pending_link_sha256'], link_event_ref=row['event_id'],
            link_event_sha256=digest(row), link_cut=row['seq'],
            durability_qualification='BODY_AND_JOURNAL_DURABLE', business_completion='NOT_EVALUATED')

    def read_output_ref(self, output_id):
        """Read a linked reference only after validating its actual durable body."""
        with self._mutex:
            _require_output_readers(self)
            row=self.output_link_view(output_id)
            if row is None:raise ValueError('OUTPUT_LINK_PENDING')
            output=getattr(self._work_records,'output_records',None)
            if output is None:raise ValueError('OUTPUT_BODY_OWNER_UNAVAILABLE')
            pending=output.read_pending(output_id)
            if canonical(pending)!=canonical(row['pending_link']):
                raise ValueError('OUTPUT_LINK_BODY_MISMATCH')
            return self.output_reference(row)

    def link_output(self, output_id, *, writer, failure_hook=None):
        """Converge one immutable Output pending link, never regenerate its body."""
        with self._mutex:
            _require_output_readers(self,writer)
            pending=writer.read_pending(output_id)
            if pending['body_state']!='VISIBLE':raise ValueError('OUTPUT_METADATA_ONLY')
            old=self.output_link_view(output_id)
            if old is not None:
                if canonical(old['pending_link'])!=canonical(pending):raise ValueError('OUTPUT_LINK_BODY_MISMATCH')
                return dict(status='IDENTICAL_REPLAY',output_ref=self.read_output_ref(output_id))
            self.require_schema(OUTPUT_LINK_SCHEMA)
            proposed=dict(kind=OUTPUT_LINKED,required_schema=OUTPUT_LINK_SCHEMA,event_id='output-link:'+output_id,
                work_id=pending['identity']['work_id'],pending_link=pending,pending_link_sha256=digest(pending))
            if failure_hook:failure_hook('before_output_link')
            self._accepting_output=(writer,proposed)
            try:
                fields={k:v for k,v in proposed.items() if k!='kind'}
                self.event(OUTPUT_LINKED,**fields)
            finally:self._accepting_output=None
            if failure_hook:failure_hook('after_output_link')
            reference=self.read_output_ref(output_id)
            if failure_hook:failure_hook('before_output_ref_ack')
            return dict(status='LINKED',output_ref=reference)

    def require_receipt_readers(self, writer=None):
        from . import work_trace, work_records, work_trace_bridge
        families=(_RECEIPT_JOURNAL_READERS,work_trace._RECEIPT_TRACE_READERS,
                  work_records._RECEIPT_RECORD_READERS,work_trace_bridge._RECEIPT_BRIDGE_READERS)
        for entries in families:
            for owner,method in entries:
                if getattr(owner,method.__name__,None) is not method:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:provider receipt reader:'+method.__qualname__)
        for name,method in _RECEIPT_PURE_READERS:
            if globals().get(name) is not method:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:provider receipt pure reader:'+name)
        for module,entries in ((work_trace,work_trace._RECEIPT_TRACE_PURE_READERS),
                               (work_trace_bridge,work_trace_bridge._RECEIPT_BRIDGE_PURE_READERS)):
            for name,method in entries:
                if getattr(module,name,None) is not method:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:provider receipt pure reader:'+name)
        # Class metadata alone cannot qualify replaced methods on the actual bound readers.
        actual=[(self,_RECEIPT_JOURNAL_READERS)]
        records=self._work_records
        bridge=writer if writer is not None else self._receipt_bridge
        if records is not None:
            if type(records) is not work_records.WorkRecordsV2:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:actual receipt record reader')
            actual.append((records,work_records._RECEIPT_RECORD_READERS))
        if bridge is not None:
            if type(bridge) is not work_trace_bridge.WorkTraceBridge or type(bridge.trace) is not work_trace.WorkTraceV2:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:actual receipt bridge reader')
            actual.extend(((bridge,work_trace_bridge._RECEIPT_BRIDGE_READERS),
                           (bridge.trace,work_trace._RECEIPT_TRACE_READERS)))
        for instance,entries in actual:
            for owner,method in entries:
                bound=getattr(instance,method.__name__,None)
                if getattr(bound,'__func__',None) is not method or getattr(bound,'__self__',None) is not instance:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:actual receipt reader:'+method.__qualname__)
        if writer is not None:
            if (type(writer) is not work_trace_bridge.WorkTraceBridge or self._receipt_bridge is not writer
                    or writer.journal is not self or writer.controller.journal is not self
                    or type(writer.trace) is not work_trace.WorkTraceV2 or writer.trace.journal is not self
                    or type(writer.store) is not work_records.WorkRecordsV2 or writer.store is not self._work_records
                    or writer.store.journal is not self):
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:original receipt writer')
            for owner,method in work_trace_bridge._RECEIPT_BRIDGE_READERS:
                if owner is not work_trace_bridge.WorkTraceBridge:continue
                bound=getattr(writer,method.__name__,None)
                if getattr(bound,'__func__',None) is not method or getattr(bound,'__self__',None) is not writer:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:actual receipt writer:'+method.__name__)

    def _borrow_receipt(self, receipt_key=None):
        """Read under the Journal mutex. The physical fallback precedes any semantic effect."""
        _require_receipt_readers(self)
        self._verify_disk_prefix()
        try:
            states = self._semantic_state()['receipts']
        except (JournalRecoveryError, FileNotFoundError, PermissionError):
            # A pending plan owns reconstruction of its original artifact.
            states = fold_provider_receipts(self._rows)
        return states if receipt_key is None else states.get(receipt_key)

    def receipt_view(self, receipt_key=None):
        with self._mutex:
            return copy.deepcopy(self._borrow_receipt(receipt_key))

    def _receipt_append(self, writer, kind, key, **fields):
        _require_receipt_readers(self,writer)
        if self._accepting_receipt is not None:raise ValueError('RECEIPT_WRITER_REENTRANT')
        suffix='plan' if kind==RECEIPT_PLAN else 'committed' if kind==RECEIPT_COMMIT else 'child:'+str(fields['ordinal'])
        event=dict(kind=kind,required_schema=RECEIPT_SCHEMA,event_id='provider-receipt:'+key+':'+suffix,
                   receipt_key=key,**fields)
        self._accepting_receipt=(writer,event)
        try:return self.event(**event)
        finally:self._accepting_receipt=None

    def receipt_plan(self, envelope, children, artifact, *, writer):
        with self._mutex:
            _require_receipt_readers(self,writer);key=provider_receipt_key(envelope)
            old=self.receipt_view(key)
            if old is not None:
                if canonical(old['plan_row']['plan']['envelope'])!=canonical(envelope):raise ValueError('RECEIPT_ENVELOPE_CONFLICT')
                return old['plan_row']
            wid=envelope['correlation']['work_id']
            local = self._semantic_state()['by_work'].get(wid, ())
            logical=[{k:v for k,v in r.items() if k not in ('seq','utc_at','clock_epoch','monotonic_ns','producer','schema_version')}
                     for r in local]
            plan=json.loads(canonical(dict(envelope=envelope,children=children,artifact=artifact,
                                         previous_logical_hash=digest(logical))))
            if envelope['stage'] == 'TERMINAL' and not envelope['evidence']['returned']:
                plan['submission_rule'] = 'EXACT_ATTEMPT'
                evidence = envelope['evidence']
                if 'pre_submit_closed' in evidence['receipt']:
                    from xcsoa_runtime.model_provider.p3_model_admission import P3NativeProvider
                    provider = writer.controller.provider
                    if (type(provider) is not P3NativeProvider or
                            not provider.verify_pre_submit_terminal(envelope['correlation'], evidence)):
                        raise ValueError('ORIGINAL_PRE_SUBMIT_CLOSURE_REQUIRED')
            return self._receipt_append(writer,RECEIPT_PLAN,key,work_id=wid,plan=plan,plan_hash=digest(plan))

    def receipt_child(self, receipt_key, ordinal, *, writer):
        with self._mutex:
            _require_receipt_readers(self,writer);state=self.receipt_view(receipt_key)
            if state is None:raise ValueError('RECEIPT_PLAN_REQUIRED')
            if ordinal in state['children']:return copy.deepcopy(state['children'][ordinal])
            plan=state['plan_row'];child=plan['plan']['children'][ordinal-1]
            return self._receipt_append(writer,RECEIPT_CHILD,receipt_key,work_id=plan['work_id'],
                ordinal=ordinal,child=child,child_hash=digest(child),plan_hash=plan['plan_hash'])

    def receipt_commit(self, receipt_key, *, writer):
        with self._mutex:
            _require_receipt_readers(self,writer);state=self.receipt_view(receipt_key)
            if state is None:raise ValueError('RECEIPT_PLAN_REQUIRED')
            if state['commit'] is not None:return copy.deepcopy(state['commit'])
            plan=state['plan_row'];artifact=plan['plan']['artifact']
            self.verify_artifacts([artifact])
            if self._semantic_state()['published'].get(artifact['ref'], {}).get('artifact') != artifact:
                raise ValueError('RECEIPT_ARTIFACT_PUBLICATION_REQUIRED')
            return self._receipt_append(writer,RECEIPT_COMMIT,receipt_key,work_id=plan['work_id'],
                plan_hash=plan['plan_hash'],artifact=artifact,
                child_refs=[dict(event_id=r['event_id'],event_sha256=digest(r)) for r in state['children'].values()])

    def require_budget_readers(self, writer=None):
        """Original budget and Journal implementations negotiate before first write."""
        from xcsoa_runtime.model_provider.p3_model_admission import RunBudget, _BUDGET_READERS, _BUDGET_UNCERTAIN_PROPERTY, _BUDGET_PURE_PROVIDER_READERS, _BUDGET_TRANSPORT_READER
        from xcsoa_runtime.model_provider import p3_model_admission
        from xcsoa_runtime.tessera import tessera_wire
        reader=_BUDGET_TRANSPORT_READER
        if tessera_wire.validate_transport_observation is not reader:
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget transport facet reader')
        if RunBudget.uncertain is not _BUDGET_UNCERTAIN_PROPERTY:
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget uncertainty reader')
        for reader in _BUDGET_PURE_PROVIDER_READERS:
            if getattr(p3_model_admission,reader.__name__,None) is not reader:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget source metric reader')
        for owner, method in _BUDGET_READERS:
            if (getattr(owner, method.__name__, None) is not method):
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget reader:' + method.__qualname__)
        for method in _BUDGET_JOURNAL_READERS:
            bound = getattr(self, method.__name__, None)
            if (getattr(bound, '__self__', None) is not self or getattr(bound, '__func__', None) is not method):
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget journal reader:' + method.__qualname__)
        for name, reader in _BUDGET_PURE_READERS:
            if globals().get(name) is not reader:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget pure reader:' + name)
        if writer is not None:
            if type(writer) is not RunBudget or writer._journal is not self:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:original RunBudget writer')
            for owner, method in _BUDGET_READERS:
                if owner is RunBudget:
                    bound = getattr(writer, method.__name__, None)
                    if getattr(bound, '__self__', None) is not writer or getattr(bound, '__func__', None) is not method:
                        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget writer:' + method.__qualname__)

    def budget_view(self):
        """A detached pure accounting projection; no new account or reservation."""
        with self._mutex:
            return copy.deepcopy(self._borrow_budget_view())

    def _borrow_budget_view(self):
        """Synchronous account Owner view. Caller holds the Journal mutex."""
        _require_budget_readers(self)
        if self._held or self._closed:
            raise JournalHeldError('JOURNAL_HOLD_REOPEN_REQUIRED')
        self._verify_disk_prefix()
        self._semantic_state()
        return self._budget_state

    def _model_attempt_origins(self, call_id):
        # Match across Works: a duplicate call on another Work is a conflict.
        with self._mutex:
            if _history_meter.get() is not None:
                rows = self.committed_ingress_view()['events']
            else:
                self._borrow_committed_view()
                rows = self._semantic['by_kind'].get('MODEL_ATTEMPTED', ())
            return [copy.deepcopy(row) for row in rows if row['kind'] == 'MODEL_ATTEMPTED'
                    and row.get('model_call_id') == call_id]

    def preview_budget_event(self, event):
        """Run the original arithmetic transition for one affected reservation before publishing its witness."""
        kind = event['kind']
        if kind not in (BUDGET_ADJUSTED, BUDGET_SETTLED):
            raise ValueError('BUDGET_PREVIEW_REQUIRES_ADJUSTMENT_OR_SETTLEMENT')
        body = event['adjustment' if kind == BUDGET_ADJUSTED else 'settlement']
        ref = body['reservation_ref']
        with self._mutex:
            self._verify_disk_prefix()
            self._semantic_state()
            base = self._budget_state
            state = base.copy()
            for name, key in (('observations', ref), ('settlements', event['event_id']),
                              ('current_adjustments', ref), ('metric_facts', ref)):
                state[name] = {key: copy.deepcopy(base[name][key])} if key in base[name] else {}
            state['adjustments'] = {}
            state['liabilities'] = {}
            for name in ('unresolved', 'uncertain', 'settled_refs'):
                state[name] = [ref] if ref in base[name] else []
            fold_budget_reservations([event], state=state, exact=list(self._budget_index['exact']),
                                     by_ref=self._budget_index['by_ref'])

    @staticmethod
    def _new_budget_index():
        return dict(exact=[Fraction(0)], by_ref={}, migration_origins={}, original_v2_account=None, terminal={})

    def _validate_budget_origin_history(self, rows, *, physical_rows=None, index=None):
        state = fold_budget_reservations(())
        if index is None:
            index = self._new_budget_index()
        published = {}
        for row in rows:
            if row['kind'] == 'artifact_published' and isinstance(row.get('artifact'), dict):
                published[row['artifact'].get('ref')] = row
            elif row['kind'] in BUDGET_KINDS:
                self._advance_budget(row, dict(published=published), budget=state, physical_rows=physical_rows, index=index)
        # An observation may follow its terminal settlement. The original full
        # oracle compares the final observed receipt in either ordering.
        return state

    def _advance_budget(self, row, stream, *, budget=None, physical_rows=None, index=None):
        if index is None:
            index = self._budget_index
        state = self._budget_state if budget is None else budget
        fold_budget_reservations([row], state=state, exact=index['exact'], by_ref=index['by_ref'])
        kind = row['kind']
        def published(ref):
            record = stream['published'].get(ref['ref'])
            return record and record['seq'] < row['seq'] and record['artifact'] == ref
        if kind in (BUDGET_ACCOUNT, BUDGET_CONTINUED) and row['required_schema'] in MULTIROOT_BUDGET_SCHEMAS:
            index['original_v2_account'] = row['account']
        if kind == BUDGET_ADJUSTED and row['required_schema'] == BUDGET_ACTUAL_SCHEMA:
            body=row['adjustment'];proof=body['actual_migration'];ref=proof['witness']
            if not published(ref):
                raise JournalRecoveryError('BUDGET_ACTUAL_MIGRATION_WITNESS_UNPUBLISHED')
            witness=self._ingress_artifact(ref)
            original=index['by_ref'][body['reservation_ref']]
            previous=state['adjustments'].get(proof['previous_adjustment_ref'])
            validate_budget_actual_migration(body,original,previous,witness)
            origin=original['reservation']['source_receipt'].get('origin_witness')
            if origin is not None:
                validate_budget_origin_extension(witness,self._ingress_artifact(origin))
            earlier=index['migration_origins'].get(body['reservation_ref'])
            if earlier is not None:validate_budget_origin_extension(witness,earlier)
            index['migration_origins'][body['reservation_ref']]=witness
            if proof['origin_root_ref']==budget_root_ref(self.root):
                physical=self._rows if physical_rows is None else physical_rows
                if canonical(physical[:proof['origin_cut']])!=canonical(witness['physical_rows']):
                    raise JournalRecoveryError('BUDGET_ACTUAL_MIGRATION_ORIGIN_PREFIX_MISMATCH')
        if kind == BUDGET_SETTLED or kind == BUDGET_OBSERVED and row['observation']['reservation_ref'] in index['terminal']:
            if kind == BUDGET_SETTLED and row['settlement']['terminal']:
                index['terminal'].setdefault(row['settlement']['reservation_ref'], []).append(row)
            terminal_rows = [row] if kind == BUDGET_SETTLED else index['terminal'][row['observation']['reservation_ref']]
            for settlement_row in terminal_rows:
                self._verify_budget_settlement_origin(settlement_row, state, stream, index)
        if (kind == BUDGET_RESERVED and row['required_schema'] in MULTIROOT_BUDGET_SCHEMAS
                and row['reservation']['attempt']['kind'] != 'BACKGROUND'):
            body = row['reservation']; ref = body['source_receipt']['origin_witness']
            if not published(ref):
                raise JournalRecoveryError('BUDGET_CONTROLLER_WITNESS_UNPUBLISHED')
            # Only the original live writer can carry a detached content proof
            # through the exact pending append. Recovery still checks the file.
            prepared = self._accepting_budget[2] if budget is None and self._accepting_budget is not None else None
            if prepared is None:
                witness = self._borrow_ingress_artifact(ref)
                validate_budget_origin_witness(index['original_v2_account'], body, witness)
            else:
                from xcsoa_runtime.model_provider.p3_model_admission import _PreparedBudgetOrigin
                source = dict(body['source_receipt'])
                del source['origin_witness']
                binding = dict(attempt=body['attempt'], request_hash=body['request_hash'], source_receipt=source)
                if (type(prepared) is not _PreparedBudgetOrigin or prepared.artifact_sha256 != ref['sha256']
                        or prepared.account_sha256 != digest(index['original_v2_account'])
                        or prepared.binding_sha256 != digest(binding)):
                    raise JournalRecoveryError('BUDGET_PREPARED_ORIGIN_STALE')
                self._artifact_file(ref)
        return state

    def _live_settlement_source(self, witness):
        # Both the source and settlement are locked by the original budget
        # owner. Every V1 prefix row remains in the independently usable file.
        rows = witness['physical_rows']
        cut = len(rows)
        if _history_meter.get() is not None:
            return None
        self._verify_disk_prefix()
        if cut > len(self._rows) or self._prefix_hashes[cut] != witness['prefix_sha256']:
            raise JournalRecoveryError('BUDGET_SETTLEMENT_WITNESS_PREFIX')
        checked, offset = self._settlement_prefix
        for i in range(checked, cut):
            row = self._rows[i]
            if (type(row.get('seq')) is not int or row['seq'] != i + 1
                    or not _budget_text(row.get('event_id')) or self._event_ids.get(row['event_id']) is not row):
                raise JournalRecoveryError('BUDGET_SETTLEMENT_WITNESS_PREFIX')
            if not _ingress_row(row):
                row_trace_schema(row)
            line = (canonical(row) + '\n').encode()
            if not self._acknowledged_bytes.startswith(line, offset):
                raise JournalRecoveryError('BUDGET_SETTLEMENT_WITNESS_PREFIX')
            offset += len(line)
        if cut > checked:
            self._settlement_prefix = (cut, offset)
        if not all(row is original for row, original in zip(rows, self._rows)):
            # A decoded artifact must prove the same bytes, independently of
            # Python equality (which, for example, equates True and 1).
            checksum = hashlib.sha256()
            for row in rows:
                checksum.update((canonical(row) + '\n').encode())
            if checksum.hexdigest() != witness['prefix_sha256']:
                raise JournalRecoveryError('BUDGET_SETTLEMENT_WITNESS_PREFIX')
        # The original receipt reducer validates all plans and children before
        # a commit can enter this index. A committed receipt cannot be extended.
        state = self._semantic['receipts'].get(witness['receipt_key']) if self._semantic else None
        if state is None or state['commit'] is None or state['commit']['seq'] != cut:
            return None
        return state

    def _settlement_witness_bytes(self, witness):
        # V1's sorted JSON array contains the exact canonical JSONL records.
        # Every literal LF inside a source string was escaped by canonical().
        rows = witness['physical_rows']
        if self._live_settlement_source(witness) is None or len(rows) != self._settlement_prefix[0]:
            return canonical(witness).encode()
        stop = self._settlement_prefix[1]
        parts = []
        for name in sorted(witness):
            value = (b'[' + self._acknowledged_bytes[:stop-1].replace(b'\n', b',') + b']'
                     if name == 'physical_rows' else canonical(witness[name]).encode())
            parts.append(canonical(name).encode() + b':' + value)
        return b'{' + b','.join(parts) + b'}'

    def _capture_settlement_witness(self, key, source):
        plan = source['plan_row']['plan']
        cut = source['commit']['seq']
        return dict(schema='B05_SETTLEMENT_SOURCE_WITNESS_V1', origin_root_ref=budget_root_ref(self.root),
            physical_rows=self._rows[:cut],
            prefix_sha256=self.committed_ingress_view(cut, after=cut)['prefix_sha256'],
            receipt_key=key, artifact=copy.deepcopy(plan['artifact']),
            artifact_body=self._ingress_artifact(plan['artifact']))

    def _published_live_settlement_witness(self, source):
        if (self._accepting_budget is None or _history_meter.get() is not None
                or source['origin_root_ref'] != budget_root_ref(self.root) or self._semantic is None):
            return None
        pending_event = self._accepting_budget[1]
        if (pending_event['kind'] != BUDGET_SETTLED
                or pending_event['settlement']['source_receipt'] != source):
            return None
        key = source['receipt_key']
        receipt = self._semantic['receipts'].get(key)
        if receipt is None or receipt['commit'] is None or receipt['commit']['seq'] != source['commit_seq']:
            return None
        candidate = self._capture_settlement_witness(key, receipt)
        ref = source['witness']
        if digest(self._settlement_witness_bytes(candidate)) != ref['sha256']:
            return None
        # A physically missing, replaced or altered V1 file still blocks the
        # transition. The exact file has the hash of the independently derived V1.
        self._artifact_file(ref)
        return candidate

    def _verify_budget_settlement_origin(self, row, state, stream, index):
        body = row['settlement']
        ref = body['source_receipt']['witness']
        publication = stream['published'].get(ref['ref'])
        if not publication or publication['seq'] >= row['seq'] or publication.get('artifact') != ref:
            raise JournalRecoveryError('BUDGET_SETTLEMENT_WITNESS_UNPUBLISHED')
        live_origin = self if self._accepting_budget is not None else None
        witness = self._published_live_settlement_witness(body['source_receipt'])
        if witness is None and _history_meter.get() is None:
            cross = _live_cross_root_settlement.get()
            if isinstance(cross, tuple) and len(cross) == 4 and cross[0] is self and cross[1] == ref:
                self._artifact_file(ref)
                live_origin, witness = cross[2], cross[3]
        if witness is None:
            witness = self._borrow_ingress_artifact(ref)
        original = index['by_ref'][body['reservation_ref']]
        receipt = validate_budget_settlement_witness(body, witness, original,
            state['current_adjustments'].get(body['reservation_ref']),
            origin_journal=live_origin)
        observed = state['observations'].get(body['reservation_ref'])
        if (body['terminal'] and observed is not None
                and canonical(observed['observation']['receipt']) != canonical(receipt)):
            raise JournalRecoveryError('BUDGET_SETTLEMENT_FROZEN_OBSERVATION_CONFLICT')

    def admission_claim(self, key):
        with self._mutex:
            self._verify_disk_prefix()
            return copy.deepcopy(self._event_ids.get('ingress:' + key))

    def commit_sealed_input(self, ctx, envelope, previous, work, proposals):
        """The original writer publishes one generation and selects its complete child plan."""
        with self._mutex:
            self.require_schema(INGRESS_SCHEMA, hosted=True)
            key = envelope['sealed_batch_id']
            wid = envelope['work_id']
            stem = 'ingress:' + key
            common = dict(work_id=wid, admission_key=key, envelope_hash=digest(envelope))
            old_claim = self.admission_claim(key)
            self.event('runtime_ingress_claimed', event_id=stem, envelope=envelope,
                       expected_previous_revision=old_claim['expected_previous_revision'] if old_claim else previous, _batch_ctx=ctx, **common)
            state = self._semantic_state()
            if key in state['selected']:
                raise ValueError('ALREADY_COMMITTED')
            head = state['work_heads'].get(wid, dict(revision=0, logical_hash=None))
            if head['revision'] != previous:
                raise ValueError('PREVIOUS_LOGICAL_STATE_CONFLICT')
            last = state['current'].get(key, {}).get('begin')
            revision = work['revision'] if work is not None else 0
            reuse = last and (last['expected_previous_revision'], last['previous_logical_hash'],
                              last['prepared_revision']) == (previous, head['logical_hash'], revision)
            generation = last['prepare_generation'] if reuse else (last['prepare_generation'] + 1 if last else 1)
            base = stem + ':' + str(generation) + ':'
            phase = dict(common, prepare_generation=generation, expected_previous_revision=previous,
                         previous_logical_hash=head['logical_hash'], prepared_revision=revision)
            if not reuse:
                self.event('runtime_ingress_prepare_generation', event_id=base+'begin', _batch_ctx=ctx,
                           supersedes_generation=last['prepare_generation'] if last else None, **phase)
            directory = 'ingress/' + digest(key) + '/' + str(generation) + '/'
            def publish(name, document):
                path = directory + name + '.json'
                reference = dict(ref=path, sha256=digest(document))
                if (self.root/path).exists():
                    self._ingress_artifact(reference)
                    return reference
                return self.artifact(path, document, required_schema=INGRESS_SCHEMA)
            checkpoint = None
            children = list(proposals)
            if work is not None:
                saved = _prepare_sealed_checkpoint_document(work, key, generation)
                checkpoint = publish('checkpoint',saved)
                children.append(dict(kind='checkpoint', event_id=base+'logical:checkpoint', work_id=wid,
                                     revision=revision, **checkpoint))
            plan = [_member(e['kind'], i, base+e['kind']+':'+str(i), digest(e))
                    for i,e in enumerate(children,1)]
            prepared = publish('prepared',dict(phase, bindings=envelope['bindings'], child_plan=plan))
            self.event('runtime_ingress_prepared', event_id=base+'prepared:0', artifact=prepared, _batch_ctx=ctx, **phase)
            for item, event in zip(plan, children):
                self.event('runtime_ingress_stage_v2', event_id=item['ref'], stage_kind=event['kind'],
                           ordinal=item['ordinal'], proposal=event, _batch_ctx=ctx, **phase)
            members = [_member('prepared', 0, prepared['ref'], prepared['sha256']), *plan]
            if checkpoint:
                members.append(_member('checkpoint_artifact', len(children), checkpoint['ref'], checkpoint['sha256']))
            cut = {}
            row = self.event('runtime_ingress_committed', event_id=stem+':committed', _admission=(ctx,cut),
                             _batch_ctx=ctx, selected_generation=generation, expected_previous_revision=previous,
                             previous_logical_hash=head['logical_hash'], prepared_revision=revision,
                             checkpoint_ref=checkpoint, disposition='HANDLED' if work is not None else 'ARCHIVED_ONLY',
                             members=members, members_manifest_hash=digest(members), hash_domain='sha256:canonical-json',
                             **common)
            _commit_res = (dict(seq=row['seq'], commit_id=row['event_id'], selected_generation=generation), checkpoint)
        try:
            from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
            _ow_tap(tap_id=5, layer_enum=7, origin_db_family="WORKSPACE_JOURNAL_JSONL", origin_db_relpath="workspace/journal/events.jsonl", origin_table_or_stream="events.jsonl", origin_primary_key=str(row['event_id']), origin_rowid_or_offset=int(row['seq']), origin_revision_or_gen=int(revision), primary_keys={"event_id": str(row['event_id']), "work_id": str(wid), "work_revision": int(revision)}, payload={"selected_generation": int(generation), "disposition": "HANDLED" if work is not None else "ARCHIVED_ONLY"}, fact_plane_bitmap=0b111)
            if work is not None:
                _ow_tap(tap_id=6, layer_enum=8, origin_db_family="WORKSPACE_WORK_RECORDS_SQLITE", origin_db_relpath="workspace/work_records.sqlite", origin_table_or_stream="work_records", origin_primary_key=str(wid), origin_rowid_or_offset=int(row['seq']), origin_revision_or_gen=int(revision), primary_keys={"work_id": str(wid), "work_revision": int(revision), "event_id": str(row['event_id'])}, payload={"selected_generation": int(generation)}, fact_plane_bitmap=0b111)
        except Exception:
            pass
        return _commit_res

    def commit_ingress_handled(self, ctx, **fields):
        cut = {}
        row = self.event('runtime_ingress_handled', _admission=(ctx, cut), **fields)
        cut.update(event_key=row['event_key'], payload_hash=row['payload_hash'],
                   source_ref='chat-current', request_id=ctx.request_id)
        _handled_res = dict(seq=row['seq'], admission_auth_cut=cut)
        try:
            from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
            _ow_tap(tap_id=5, layer_enum=7, origin_db_family="WORKSPACE_JOURNAL_JSONL", origin_db_relpath="workspace/journal/events.jsonl", origin_table_or_stream="events.jsonl", origin_primary_key=str(row.get('event_id') or row.get('event_key') or row['seq']), origin_rowid_or_offset=int(row['seq']), origin_row_sha256=str(row.get('payload_hash') or ''), primary_keys={"event_id": str(row.get('event_id') or ''), "work_id": str(fields.get('work_id') or '')}, payload={"event_key": str(row.get('event_key') or ''), "request_id": str(getattr(ctx, 'request_id', '') or '')}, fact_plane_bitmap=0b111)
        except Exception:
            pass
        return _handled_res

    def event(self, kind, *, before_commit=None, event_id=None, required_schema=None, _admission=None, _batch_ctx=None, _budget_publication=None, **value):
        with self._mutex:
            if self._relocation_prepared:
                raise JournalRecoveryError('DURABLE_SOURCE_RETIREMENT_REQUIRED')
            if self._closed or self._held:
                raise JournalHeldError('JOURNAL_HOLD_REOPEN_REQUIRED')
            bound_admission = kind in ('runtime_ingress_handled','runtime_ingress_committed')
            if kind in _INGRESS_KINDS:
                self.require_schema(INGRESS_SCHEMA, hosted=True)
            if bound_admission and _admission is None:
                raise ValueError('ADMISSION_CONTEXT_REQUIRED')
            if _admission is not None and (not bound_admission or self._schema_runtime is None):
                raise ValueError('ADMISSION_RUNTIME_BINDING_REQUIRED')
            ingress = isinstance(kind, str) and _ingress_kind(kind, value)
            if ingress:
                if _batch_ctx is None or kind == 'runtime_ingress_committed' and _admission[0] is not _batch_ctx:
                    raise ValueError('ADMISSION_CONTEXT_REQUIRED')
                self._schema_runtime.require_context(_batch_ctx, 'INGEST')
                schema = None
                if required_schema not in (None, INGRESS_SCHEMA) or ('required_schema' in value and value['required_schema'] != INGRESS_SCHEMA):
                    raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{required_schema}')
                if kind == 'runtime_ingress_stage_v2':
                    row_trace_schema(value['proposal'])
                value['required_schema'] = INGRESS_SCHEMA
            elif kind == 'WORK_STORAGE_RELOCATED':
                if self._origin_writer is None or required_schema != RELOCATION_SCHEMA:
                    raise JournalRecoveryError('DURABLE_SOURCE_RETIREMENT_REQUIRED')
                value['required_schema'] = required_schema
                schema = row_trace_schema(dict(value,kind=kind))
            elif kind == PROBE_KIND:
                if required_schema not in PROBE_SCHEMAS:
                    raise UnsupportedSchema('PROBE_SCHEMA_REQUIRED')
                self.require_schema(required_schema)
                proposed = dict(value, kind=kind, event_id=event_id, required_schema=required_schema)
                if proposed != getattr(self._schema_runtime.controller, '_writing_probe', None):
                    raise ValueError('ORIGINAL_PROBE_OWNER_REQUIRED')
                value['required_schema'] = required_schema
                schema = row_trace_schema(proposed)
            elif kind == RESOURCE_PHASE_KIND:
                if required_schema != RESOURCE_PHASE_SCHEMA:
                    raise UnsupportedSchema('RESOURCE_PHASE_SCHEMA_REQUIRED')
                self.require_schema(required_schema)
                proposed = dict(value, kind=kind, event_id=event_id, required_schema=required_schema)
                if proposed != getattr(self._schema_runtime.controller, '_writing_resource_phase', None):
                    raise ValueError('ORIGINAL_RESOURCE_PHASE_OWNER_REQUIRED')
                value['required_schema'] = required_schema
                schema = row_trace_schema(proposed)

            elif kind == 'p6_adopted_final_candidate':
                self.require_schema(ADOPTION_SCHEMA)
                witness=getattr(self._schema_runtime.controller,'_publishing_adopted_candidate',None)
                proof=value.get('proof')
                if (witness is None or proof is not witness or set(value)!={'proof'}
                        or event_id!='p6-adoption:'+digest(proof) or required_schema is not None):
                    raise ValueError('ORIGINAL_P6_ADOPTION_CANDIDATE_REQUIRED')
                schema=None
            elif kind == ADOPTION_KIND:
                if required_schema not in ADOPTION_SCHEMAS:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:adoption family')
                self.require_schema(required_schema)
                proposed=dict(value,kind=kind,event_id=event_id,required_schema=required_schema)
                witness=getattr(self._schema_runtime.controller,'_accepting_adoption',None)
                if witness is None or canonical(witness)!=canonical(proposed):
                    raise ValueError('ORIGINAL_ADOPTION_OWNER_REQUIRED')
                value['required_schema']=required_schema
                schema=row_trace_schema(proposed)
            elif kind == FINALIZE_KIND:
                if required_schema!=FINALIZE_SCHEMA:raise UnsupportedSchema('SCHEMA_UNSUPPORTED:finalize family')
                self.require_schema(FINALIZE_SCHEMA)
                proposed=dict(value,kind=kind,event_id=event_id,required_schema=required_schema)
                witness=getattr(self._schema_runtime.controller,'_accepting_finalize',None)
                if witness is None or canonical(witness)!=canonical(proposed):
                    raise ValueError('ORIGINAL_FINALIZE_OWNER_REQUIRED')
                value['required_schema']=FINALIZE_SCHEMA;schema=row_trace_schema(proposed)
            elif kind == 'tool_result' and (required_schema == TOOL_RESULT_SCHEMA or 'assessment' in value):
                if required_schema != TOOL_RESULT_SCHEMA:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:tool result assessment version')
                self.require_schema(TOOL_RESULT_SCHEMA)
                witness = getattr(self, '_accepting_tool_result', None)
                if witness is None or canonical(witness) != canonical(value):
                    raise ValueError('ORIGINAL_TOOL_RESULT_WRITER_REQUIRED')
                value['required_schema'] = TOOL_RESULT_SCHEMA
                schema = row_trace_schema(dict(value, kind=kind))
            elif kind in WORK_CONTROL_KINDS:
                self.require_schema(required_schema)
                proposed = dict(value, kind=kind, required_schema=required_schema, event_id=event_id)
                owner = getattr(self._schema_runtime, 'controller', None)
                if owner is None or proposed != getattr(owner, '_writing_work_control', None):
                    raise ValueError('WORK_CONTROL_OWNER_REQUIRED')
                self._work_controls.accept(proposed, publish=False)
                value['required_schema'] = required_schema
                schema = row_trace_schema(proposed)
            elif kind == TASK_OUTCOME_KIND:
                if required_schema != TASK_OUTCOME_SCHEMA:raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task outcome family')
                self.require_schema(TASK_OUTCOME_SCHEMA)
                proposed = dict(value, kind=kind, event_id=event_id, required_schema=required_schema)
                witness = getattr(self._schema_runtime.controller, '_accepting_task_outcome', None)
                if witness is None or canonical(witness) != canonical(proposed):
                    raise ValueError('ORIGINAL_TASK_LIFECYCLE_OWNER_REQUIRED')
                value['required_schema'] = TASK_OUTCOME_SCHEMA; schema = row_trace_schema(proposed)
            elif kind in COMPLETION_KINDS:
                if required_schema!=COMPLETION_SCHEMA:raise UnsupportedSchema('SCHEMA_UNSUPPORTED:completion family')
                self.require_schema(COMPLETION_SCHEMA)
                proposed=dict(value,kind=kind,event_id=event_id,required_schema=required_schema)
                witness=getattr(self._schema_runtime.controller,'_accepting_completion',None)
                if witness is None or canonical(witness)!=canonical(proposed):raise ValueError('ORIGINAL_BUSINESS_VERIFIER_REQUIRED')
                value['required_schema']=COMPLETION_SCHEMA;schema=row_trace_schema(proposed)
            elif kind in CURRENT_READ_KINDS:
                if required_schema != CURRENT_READ_SCHEMA:raise UnsupportedSchema('SCHEMA_UNSUPPORTED:current read family')
                self.require_schema(CURRENT_READ_SCHEMA)
                proposed=dict(value,kind=kind,event_id=event_id,required_schema=required_schema)
                witness=getattr(self._schema_runtime.controller,'_accepting_current_read',None)
                if witness is None or canonical(witness)!=canonical(proposed):raise ValueError('ORIGINAL_PREFINAL_READER_REQUIRED')
                value['required_schema']=CURRENT_READ_SCHEMA
                schema=row_trace_schema(proposed)
            elif kind in PLAN_CONTROL_KINDS:
                if required_schema not in PLAN_CONTROL_SCHEMAS:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:plan control required family')
                self.require_schema(required_schema)
                proposed = dict(value, kind=kind, event_id=event_id, required_schema=required_schema)
                candidate = getattr(self._schema_runtime.controller, '_accepting_plan_control', None)
                if candidate is None or canonical(candidate) != canonical(proposed):
                    raise ValueError('CONTROLLER_PLAN_CONTROL_WRITER_REQUIRED')
                value['required_schema'] = required_schema
                schema = row_trace_schema(proposed)
            elif kind==OUTPUT_LINKED:
                if required_schema!=OUTPUT_LINK_SCHEMA:raise UnsupportedSchema('SCHEMA_UNSUPPORTED:output link family')
                witness=self._accepting_output
                if witness is None:raise ValueError('ORIGINAL_OUTPUT_LINK_WRITER_REQUIRED')
                self.require_schema(OUTPUT_LINK_SCHEMA)
                _require_output_readers(self,witness[0])
                proposed=dict(value,kind=kind,event_id=event_id,required_schema=required_schema)
                if canonical(proposed)!=canonical(witness[1]):raise ValueError('ORIGINAL_OUTPUT_LINK_WRITER_REQUIRED')
                value['required_schema']=OUTPUT_LINK_SCHEMA
                schema=row_trace_schema(proposed)
            elif kind in RECEIPT_KINDS:
                if required_schema != RECEIPT_SCHEMA:raise UnsupportedSchema('SCHEMA_UNSUPPORTED:provider receipt')
                witness=self._accepting_receipt
                if witness is None:raise ValueError('ORIGINAL_RECEIPT_WRITER_REQUIRED')
                _require_receipt_readers(self,witness[0])
                proposed=dict(value,kind=kind,event_id=event_id,required_schema=required_schema)
                if canonical(proposed)!=canonical(witness[1]):raise ValueError('ORIGINAL_RECEIPT_WRITER_REQUIRED')
                value['required_schema']=RECEIPT_SCHEMA
                schema=row_trace_schema(proposed)
            elif kind in (NEXT_CALL_ACCEPTED, NEXT_CALL_BOUND):
                if required_schema not in NEXT_CALL_SCHEMAS:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:next call required family')
                self.require_schema(required_schema)
                proposed = dict(value, kind=kind, event_id=event_id, required_schema=required_schema)
                candidate = self._schema_runtime.controller._accepting_next_call
                if candidate is None or canonical(candidate) != canonical(proposed):
                    raise ValueError('CONTROLLER_NEXT_CALL_ACCEPTANCE_REQUIRED')
                value['required_schema'] = required_schema
                schema = row_trace_schema(proposed)
            elif kind in CALL_CLAIM_KINDS:
                if required_schema != CALL_CLAIM_SCHEMA:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:call claim')
                self.require_schema(CALL_CLAIM_SCHEMA)
                proposed = dict(value, kind=kind, event_id=event_id, required_schema=required_schema)
                if (getattr(self._schema_runtime.controller, '_accepting_call_claim', None) is None
                        or canonical(proposed) != canonical(self._schema_runtime.controller._accepting_call_claim)):
                    raise ValueError('CONTROLLER_CALL_CLAIM_REQUIRED')
                validate_call_claim_row(proposed)
                value['required_schema'] = CALL_CLAIM_SCHEMA
                schema = None
            elif kind in BUDGET_KINDS:
                if required_schema not in BUDGET_SCHEMAS:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget reserve family')
                # An operator's startup account and model cost can precede the
                # first inbound context. These rows change only the original
                # budget fold. Recovery has checked every historical row;
                # the original budget reader/writer and exact cost witness
                # remain mandatory below, including on this pre-Host path.
                startup_budget = (self._schema_runtime is None and (
                    kind in (BUDGET_ACCOUNT, BUDGET_CONTINUED) and required_schema in SERVICE_BUDGET_SCHEMAS
                    or kind == MODEL_LOAD_COST and required_schema == MODEL_LOAD_COST_SCHEMA
                    and self._budget_state['schema'] in SERVICE_BUDGET_SCHEMAS))
                scoped_account = (self._accepting_budget is not None and self._schema_runtime is None
                                  and self._budget_state['schema'] == SHARED_SERVICE_BUDGET_SCHEMA)
                if not (startup_budget or scoped_account):
                    self.require_schema(required_schema)
                pending = self._accepting_budget
                if pending is None:
                    raise ValueError('RUN_BUDGET_ACCEPTANCE_REQUIRED')
                writer, candidate, _ = pending
                _require_budget_readers(self, writer)
                proposed = dict(value, kind=kind, event_id=event_id, required_schema=required_schema)
                if canonical(proposed) != canonical(candidate):
                    raise ValueError('RUN_BUDGET_ACCEPTANCE_REQUIRED')
                value['required_schema'] = required_schema
                row_trace_schema(proposed)
                schema = None
            elif kind == ESTIMATE_ACCEPTED or 'initial_estimate_ref' in value:
                if required_schema != ESTIMATE_SCHEMA:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:initial estimate')
                self.require_schema(ESTIMATE_SCHEMA, hosted=True)
                candidate = value.get('estimate') if kind == ESTIMATE_ACCEPTED else value.get('initial_estimate_ref')
                if candidate is None or candidate is not self._schema_runtime.controller._accepting_estimate:
                    raise ValueError('CONTROLLER_ESTIMATE_ACCEPTANCE_REQUIRED')
                value['required_schema'] = ESTIMATE_SCHEMA
                schema = row_trace_schema(dict(value, kind=kind))
            elif kind == CONTEXT_REQUEST_ACCEPTED:
                if required_schema != CONTEXT_REQUEST_SCHEMA:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:context request')
                self.require_schema(CONTEXT_REQUEST_SCHEMA)
                candidate = getattr(self._schema_runtime.controller, '_accepting_context_request', None)
                proposed = dict(value, kind=kind, event_id=event_id, required_schema=required_schema)
                if (candidate is None or value.get('request_ref') is not candidate['request_ref']
                        or canonical(proposed) != canonical(candidate)):
                    raise ValueError('CONTROLLER_CONTEXT_ACCEPTANCE_REQUIRED')
                value['required_schema'] = CONTEXT_REQUEST_SCHEMA
                schema = row_trace_schema(proposed)
            elif kind == TASK_ACCEPTED:
                if required_schema not in (TASK_SCHEMA, TASK_SCHEMA_V2):
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task obligations')
                self.require_schema(required_schema)
                if (event_id is None or value.get('contract') is None or
                        value['contract'] is not self._schema_runtime.controller._accepting_task_contract):
                    raise ValueError('CONTROLLER_TASK_ACCEPTANCE_REQUIRED')
                if value['contract'].get('object_schema_version') != required_schema:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task contract version')
                value['required_schema'] = required_schema
                schema = row_trace_schema(dict(value, kind=kind))
            elif _budget_publication is not None:
                writer, reference = _budget_publication
                _require_budget_readers(self, writer)
                if (self._budget_state['schema'] != SHARED_SERVICE_BUDGET_SCHEMA or self._schema_runtime is not None
                        or kind != 'artifact_published' or required_schema is not None
                        or value != {'artifact':reference} or event_id != 'artifact:'+reference['ref']
                        or reference['ref'].split('/')[0] not in ('budget_origins','budget_settlements','budget_actual_migrations')):
                    raise ValueError('SCOPED_BUDGET_WITNESS_REQUIRED')
                self.verify_artifacts([reference])
                schema = None
            else:
                schema = row_trace_schema(value)
                if required_schema is not None and schema != required_schema:
                    raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{required_schema}')
                self.require_schema(schema, hosted=required_schema == TRACE_V2)
            if before_commit is not None and before_commit() is not True:
                raise ValueError('CURRENT_AUTHORITY_REQUIRED')
            self._verify_disk_prefix()
            if not isinstance(kind, str) or not kind:
                raise ValueError('EVENT_KIND_REQUIRED')
            reserved = {'seq', 'schema_version', 'producer', 'utc_at',
                        'monotonic_ns', 'clock_epoch'}
            if reserved.intersection(value):
                raise ValueError('EVENT_ENVELOPE_RESERVED')
            if event_id is not None and (not isinstance(event_id, str) or not event_id):
                raise ValueError('EVENT_ID_REQUIRED')
            payload = dict(kind=kind, work_id=None, parent_event_id=None)
            payload.update(value)
            # Freeze caller-owned containers before both comparison and append.
            payload = json.loads(canonical(payload))
            if schema is not None:
                self._validate_trace_row(payload, schema)
            if before_commit is not None:
                self.require_schema(schema, hosted=required_schema == TRACE_V2)
            boundary = nullcontext()
            if bound_admission:
                ctx, cut_receipt = _admission
                if ingress:
                    key = payload['admission_key']
                    boundary = self._schema_runtime._sealed_commit_fence(ctx, key, self.admission_claim(key))
                else:
                    boundary = self._schema_runtime.sources.current_admission_fence(ctx, payload['event_key'], payload['payload_hash'])
            if event_id is not None:
                old = self._event_ids.get(event_id)
                if old is not None:
                    old_payload = {k:v for k,v in old.items()
                        if k not in reserved | {'event_id'}}
                    if canonical(old_payload) != canonical(payload):
                        raise ValueError('EVENT_ID_CONFLICT')
                    if bound_admission:
                        with boundary as cut:
                            cut_receipt.update(cut)
                    return copy.deepcopy(old)
            now = self._utc_now()
            if not isinstance(now, datetime) or now.utcoffset() is None:
                raise ValueError('AWARE_UTC_CLOCK_REQUIRED')
            mono = self._monotonic_ns()
            if type(mono) is not int or mono < 0:
                raise ValueError('MONOTONIC_CLOCK_REQUIRED')
            row = dict(payload, seq=len(self._rows)+1,
                event_id=event_id or uuid.uuid4().hex, schema_version=2,
                producer='workspace.Journal', utc_at=now.astimezone(timezone.utc).isoformat(),
                monotonic_ns=mono, clock_epoch=self._clock_epoch)
            if kind == TASK_OUTCOME_KIND:
                # Task terminal is first durable lifecycle acceptance, not an
                # earlier Call/end/result timestamp. Replays retain this value.
                row['terminal_at'] = row['utc_at']
            next_budget = self._budget_state
            wid = row.get('work_id')
            prior_estimate = self._estimate_states.get(wid)
            next_estimate = prior_estimate
            if estimate_family(row) or prior_estimate and kind in ('MODEL_ATTEMPTED', 'model_end', 'UNCERTAINTY_RECONCILED', 'MODEL_TERMINAL', 'MODEL_DISCLOSURE_WITHHELD', 'failure', 'boundary_restored'):
                from .controller import _advance_estimate
                next_estimate = _advance_estimate(prior_estimate, row)
            raw = (canonical(row)+'\n').encode('utf-8')
            entered = False
            try:
                with boundary as cut:
                    entered = True
                    if (ingress or kind in _HOT_VALIDATED_KINDS or row.get('required_schema') == TOOL_RESULT_SCHEMA):
                        possible = self._semantic_state()
                        _saved_budget_snap = (
                            (copy.deepcopy(self._budget_state), copy.deepcopy(self._budget_index))
                            if kind in BUDGET_KINDS else None
                        )
                        try:
                            self._fold_ingress([row], row['seq'], None, state=possible)
                            if ingress and possible['rejections'] and possible['rejections'][-1]['seq'] == row['seq']:
                                raise ValueError(possible['rejections'][-1]['reason'])
                            next_budget = self._validate_transition(row, possible)
                        except BaseException:
                            # A rejected preview has no disk effect. Restore the
                            # exact pre-preview budget fold without re-reading GiBs of witness JSONs.
                            self._semantic = None
                            if _saved_budget_snap is not None:
                                self._budget_state, self._budget_index = _saved_budget_snap
                            raise
                    try:
                        _ev_path = self.root/'events.jsonl'
                        _ev_existed = _ev_path.is_file()
                        with _ev_path.open('ab') as f:
                            if f.write(raw) != len(raw): raise OSError('SHORT_EVENT_WRITE')
                            f.flush()
                            os.fsync(f.fileno())
                            disk_stat = os.fstat(f.fileno())
                        if not _ev_existed:
                            sync_directory(self.root)
                    except BaseException:
                        # Bytes may exist even when flush/fsync/close failed. Do not
                        # acknowledge a seq or let a later append conceal uncertainty.
                        self._held = True
                        raise
                    self._rows.append(row)
                    self._budget_state = next_budget
                    next_estimate = _advance_receipt_commit_estimate(next_estimate, row, wid, locals().get('possible'))
                    if next_estimate is not prior_estimate:
                        self._estimate_states[wid] = next_estimate
                    if kind == 'runtime_ingress_committed' and wid:
                        selected = possible['selections'][-1]
                        self._selected_estimate_inputs[wid] = selected
                    if kind == TASK_ACCEPTED:
                        self._task_obligation_cuts[row['work_id']] = row['seq']
                    if ingress:
                        self._has_ingress = True
                    if schema == TRACE_V2:
                        self._has_v2_trace = True
                    self._tail_start = len(self._acknowledged_bytes)
                    self._acknowledged_bytes.extend(raw)
                    self._remember_row(row, raw)
                    self._disk_identity = self._file_identity(disk_stat)
                if bound_admission:
                    cut_receipt.update(cut)
            except Exception as exc:
                if bound_admission and not entered:
                    raise AdmissionNotCommitted(row.get('work_id')) from exc
                if self._rows and self._rows[-1] is row:
                    # The JSONL commit survived a later M03 confirmation failure.
                    raise AdmissionConfirmationPending(row) from exc
                raise
            return copy.deepcopy(row)

    def _validate_transition(self, row, state):
        kind, wid = row['kind'], row.get('work_id')
        if kind in BUDGET_KINDS:
            row_trace_schema(row)
            budget = self._advance_budget(row, state)
            if budget['account']['root_ref'] != budget_root_ref(self.root):
                raise ValueError('BUDGET_ORIGINAL_ROOT_MISMATCH')
            return budget
        if kind in RECEIPT_KINDS or kind == OUTPUT_LINKED or _ingress_row(row):
            return self._budget_state
        if kind == 'plan_calibration_accepted':
            from .controller import plan_reference, forward_dependency_closure
            current = state['plan_control']
            ref = row['base_plan_ref']
            prior = self._event_ids.get(ref['event_ref'])
            reason = self._event_ids.get(row['reason_ref'])
            if (not prior or prior['kind'] != 'plan_accepted' or ref != plan_reference(prior)
                    or not reason or reason.get('work_id') != wid or reason['seq'] < prior['seq']
                    or current is None or current['plans'].get(wid) != prior
                    or row['affected_nodes'] != forward_dependency_closure(prior['plan']['proposal'], row['invalidated_roots'])):
                raise ValueError('PLAN_CALIBRATION_STALE')
            current['calibrated'].setdefault(prior['event_id'], set()).update(row['affected_nodes'])
            return self._budget_state
        # State machines are scoped to the target Work. Include the exact
        # cross-owner publications and legacy intake causes used by their folds.
        events = self._work_events(state, wid,
            include_publications=kind in COMPLETION_KINDS or kind in CURRENT_READ_KINDS or kind == TASK_OUTCOME_KIND,
            include_intake=kind in (NEXT_CALL_ACCEPTED, NEXT_CALL_BOUND, CONTEXT_REQUEST_ACCEPTED) or kind in PLAN_CONTROL_KINDS)
        view = dict(schema=COMMITTED_VIEW, events=events, selections=state['selected_by_work'].get(wid, []))
        physical = state['physical_by_work'][wid]
        if kind in (NEXT_CALL_ACCEPTED, NEXT_CALL_BOUND):
            row_trace_schema(row)
            self._validate_next_call_history(physical, None, view=view, prefixes=self._prefix_hashes,
                                             published=state['published'])
        if kind == CONTEXT_REQUEST_ACCEPTED:
            from .controller import fold_context_requests
            row_trace_schema(row)
            publication = state['published'].get(row['request_ref']['ref'])
            if (not publication or publication['seq'] >= row['seq']
                    or publication.get('event_id') != 'artifact:' + row['request_ref']['ref']
                    or publication.get('artifact') != row['request_ref']):
                raise JournalRecoveryError('CONTEXT_ARTIFACT_PUBLICATION_UNBOUND')
            bodies = {r['request_ref']['ref']: self._ingress_artifact(r['request_ref'])
                      for r in events if r['kind'] == CONTEXT_REQUEST_ACCEPTED}
            fold_context_requests(view, bodies)
        elif kind in CALL_CLAIM_KINDS:
            self._validate_call_claim_history(physical, view=view)
        elif kind == ADOPTION_KIND:
            from .controller import fold_adopted_results
            origin = row['origin']
            source = (state['links'].get(origin['output_id']) if row['required_schema'] == OUTPUT_ADOPTION_SCHEMA
                      else state['tool_results'].get(origin.get('call_id')))
            # Only the destination's current obligations and the exact original
            # result authorize this acceptance. Previous acceptances have distinct IDs.
            facts = [state['events'][0], *state['by_kind'].get('WORK_STORAGE_BOUND', ())]
            if source is not None:
                facts.append(source)
            facts.extend(e for e in events if e['kind'] in
                         (TASK_ACCEPTED, CONTEXT_REQUEST_ACCEPTED, NEXT_CALL_ACCEPTED, NEXT_CALL_BOUND))
            facts.append(row)
            unique = {id(e):e for e in facts}
            fold_adopted_results(sorted(unique.values(), key=lambda e:e['seq']), journal_root=self.root)
        elif kind in COMPLETION_KINDS:
            self._validate_completion_history(physical, view=view)
        elif kind == TASK_OUTCOME_KIND:
            self._validate_task_outcome_history(physical, view=view)
        elif kind in CURRENT_READ_KINDS:
            self._validate_current_read_history(physical, view=view)
        elif kind in PLAN_CONTROL_KINDS:
            local = self._validate_plan_control_history(physical, view=view)
            # Each changed entry belongs to this Work. Call IDs are global
            # and have already been checked by the committed-event reducer.
            if state['plan_control'] is not None:
                for field, entries in local.items():
                    state['plan_control'][field].update(entries)
        elif kind == FINALIZE_KIND:
            from .controller import fold_finalize_phases
            fold_finalize_phases(events)
        elif kind == RESOURCE_PHASE_KIND:
            from .controller import fold_resource_phases
            fold_resource_phases(events)
        elif row.get('required_schema') == TOOL_RESULT_SCHEMA:
            dispatch = state['tool_dispatches'].get(row['call_id'])
            if state['assessed_refs'][row['observation_ref']] is not row:
                raise ValueError('RESULT_DISPATCH_OR_DUPLICATE_CONFLICT')
            fold_tool_results([dispatch, row] if dispatch is not None else [row])
        if kind == PROBE_KIND or kind == NEXT_CALL_ACCEPTED and PROBE_KIND in state['by_kind']:
            from .controller import fold_probe_reservations
            fold_probe_reservations(events)
        return self._budget_state

    def read_artifact_json(self, reference):
        """Read detached verified JSON, including scalar model outputs."""
        with self._mutex:
            return copy.deepcopy(self._artifact_file(reference, body=True))

    def _ingress_artifact(self, reference):
        return copy.deepcopy(self._borrow_ingress_artifact(reference))

    def _borrow_ingress_artifact(self, reference):
        """Verified artifact for synchronous, read-only use under the Journal mutex."""
        _match(isinstance(reference, dict) and set(reference) == {'ref', 'sha256'}
               and isinstance(reference['ref'], str) and _sha256_text(reference['sha256']),
               'ARTIFACT_REFERENCE_INVALID')
        return self._artifact_file(reference, body=True, strict=True)

    def _borrow_committed_view(self):
        """Internal synchronous reader under the Journal mutex. Never retain or mutate."""
        return self._committed_window(None, None, None, detach=False)

    def committed_ingress_view(self, cut=None, *, prefix_sha256=None, after=None, full=False):
        with self._mutex:
            # A historical reader pays for every actual file/SQLite proof read. An
            # active meter uses the same verified incremental cut as foreground
            # callers; only the explicit audit requests a full physical replay.
            if full:
                self.verify_full_disk_prefix()
                self._artifact_receipts.clear()
                self._artifact_bodies.clear()
                view = self._full_ingress_view(cut, prefix_sha256=prefix_sha256)
                if after is None:
                    return view
                for name, field in (('events','seq'), ('selections','commit_seq'), ('rejections','seq')):
                    view[name] = [r for r in view[name] if r[field] > after]
                return view
            return self._committed_window(cut, prefix_sha256, after, detach=True)

    def _planning_view(self, wid=None):
        """Return a detached control projection at the same verified physical cut."""
        with self._mutex:
            view = self._committed_window(None, None, None, detach=False, control_only=True)
            if wid is not None and _history_meter.get() is None and self._semantic is not None and not self._semantic['unreadable']:
                state = self._semantic
                scoped = dict(
                    schema=view['schema'],
                    cut=view['cut'],
                    prefix_sha256=view['prefix_sha256'],
                    events=self._work_events(state, wid, include_publications=True, include_intake=True),
                    selections=state['selected_by_work'].get(wid, []),
                    rejections=[r for r in state['rejections'] if self._rows[r['seq'] - 1].get('work_id') == wid],
                    work_heads={wid: state['work_heads'][wid]} if wid in state['work_heads'] else {},
                )
                return _copy_planning_value(scoped, {})
            return _copy_planning_value(view, {})

    def _check_committed_readers(self, count):
        kinds = self._seen_kinds
        if not kinds.isdisjoint(RECEIPT_KINDS):
            _require_receipt_readers(self)
        if OUTPUT_LINKED in kinds:
            _require_output_readers(self)
        if self._schema_start.get(TOOL_RESULT_SCHEMA, count + 1) <= count:
            self.require_tool_result_readers()
        if self._budget_state['account'] is not None:
            _require_budget_readers(self)
        runtime = self._schema_runtime
        if runtime is not None:
            if count < len(self._rows):
                kinds = {k for k in (FINALIZE_KIND, CONTEXT_REQUEST_ACCEPTED, NEXT_CALL_ACCEPTED, NEXT_CALL_BOUND,
                                     *COMPLETION_KINDS, TASK_OUTCOME_KIND, *CURRENT_READ_KINDS, *PLAN_CONTROL_KINDS)
                         if self._kind_start.get(k, count + 1) <= count}
            if FINALIZE_KIND in kinds:
                _require_finalize_readers(runtime)
            if CONTEXT_REQUEST_ACCEPTED in kinds:
                runtime.require_context_request_readers()
            if not kinds.isdisjoint((NEXT_CALL_ACCEPTED, NEXT_CALL_BOUND)):
                _require_next_call_readers(runtime)
            if not kinds.isdisjoint(COMPLETION_KINDS):
                _require_completion_readers(runtime)
            if TASK_OUTCOME_KIND in kinds:
                _require_task_outcome_readers(runtime)
            if not kinds.isdisjoint(CURRENT_READ_KINDS):
                _require_current_read_readers(runtime)
            if not kinds.isdisjoint(PLAN_CONTROL_KINDS):
                _require_plan_control_readers(runtime)

    def _context_request_absent(self, wid):
        # Called under the Controller's authorization fence and Journal mutex.
        if _history_meter.get() is not None:
            return False
        self._borrow_committed_view()
        state = self._semantic
        if state is None:
            return False
        if CONTEXT_REQUEST_ACCEPTED not in state['by_kind']:
            return True
        if not state.get('context_history_checked'):
            return False
        self.require_schema(CONTEXT_REQUEST_SCHEMA)
        return not any(r['kind'] == CONTEXT_REQUEST_ACCEPTED for r in state['by_work'].get(wid, ()))

    def _borrow_work_events(self, wid, *, extra_kinds=(), include_publications=False):
        from .work_records import ProjectionPending
        try:
            self._borrow_committed_view()
            state = self._semantic_state()
        except (JournalRecoveryError, OSError) as exc:
            if str(exc) == 'ARTIFACT_MISSING_OR_HASH_HOLD' or isinstance(exc, (PermissionError, FileNotFoundError)):
                raise ProjectionPending(str(exc)) from exc
            raise
        for issue in state['unreadable']:
            if self._rows[issue['seq'] - 1].get('work_id') == wid:
                raise ProjectionPending(issue['reason'], issue['seq'])
        return self._work_events(state, wid, extra=extra_kinds, include_publications=include_publications)

    def committed_work_events(self, wid, *, extra_kinds=(), include_publications=False):
        with self._mutex:
            return copy.deepcopy(self._borrow_work_events(wid, extra_kinds=extra_kinds,
                                                         include_publications=include_publications))

    def _committed_window(self, cut, prefix_sha256, after, *, detach, control_only=False):
        if self._closed or self._held:
            raise JournalHeldError('JOURNAL_HOLD_REOPEN_REQUIRED')
        self._verify_disk_prefix()
        count = len(self._rows) if cut is None else cut
        start = 0 if after is None else after
        if (type(count) is not int or type(start) is not int or
                not 0 <= start <= count <= len(self._rows)):
            raise JournalRecoveryError('JOURNAL_PREFIX_HOLD')
        self._check_committed_readers(count)
        checksum = self._prefix_hashes[count]
        if prefix_sha256 is not None and prefix_sha256 != checksum:
            raise JournalRecoveryError('JOURNAL_PREFIX_HOLD')
        try:
            state = self._semantic_state()
        except (ValueError, OSError):
            if count == len(self._rows):
                raise
            # An unreadable later event cannot invalidate an earlier cut.
            return self.committed_ingress_view(count, prefix_sha256=checksum, after=after, full=True)
        view = dict(schema=COMMITTED_VIEW, cut=count, prefix_sha256=checksum)
        for name, field in (('events','seq'), ('selections','commit_seq'), ('rejections','seq')):
            stream = state['control_events'] if control_only and name == 'events' else state[name]
            if after is None and count == len(self._rows):
                view[name] = stream
            else:
                lo = bisect.bisect_right(stream, start, key=lambda r:r[field])
                hi = len(stream) if count == len(self._rows) else bisect.bisect_right(stream, count, key=lambda r:r[field])
                view[name] = stream[lo:hi]
        if after is None and count == len(self._rows):
            view['work_heads'] = state['work_heads']
        else:
            wids = state['head_history'] if after is None else {r.get('work_id') for r in view['events']}
            heads = {}
            for wid in wids:
                history = state['head_history'].get(wid, ())
                i = bisect.bisect_right(history, count, key=lambda entry: entry[0])
                if i:
                    heads[wid] = history[i-1][1]
            view['work_heads'] = heads
        if state['unreadable']:
            issue = state['unreadable'][0]
            if after is not None and issue['seq'] <= start:
                view['prior_artifact_rejection'] = issue
            # A selected member can become available after a partial restore.
            self._semantic = None
        return _clone_json_tree(view) if detach else view

    def _full_ingress_view(self, cut=None, *, prefix_sha256=None):
        """Read one acknowledged raw sequence cut. Effective stage order is (commit seq, ordinal).

        events contains original facts and selected children. selections binds them to raw
        proposals. rejections is scoped to the offending protocol row. No replay dispatches.
        """
        with self._mutex:
            if self._closed or self._held:
                raise JournalHeldError('JOURNAL_HOLD_REOPEN_REQUIRED')
            self._verify_disk_prefix()
            if any(r['kind'] in RECEIPT_KINDS for r in self._rows):_require_receipt_readers(self)
            if any(r['kind']==OUTPUT_LINKED for r in self._rows):_require_output_readers(self)
            count = len(self._rows) if cut is None else cut
            if type(count) is not int or not 0 <= count <= len(self._rows):
                raise JournalRecoveryError('JOURNAL_PREFIX_HOLD')
            raw = self._acknowledged_bytes
            if count != len(self._rows):
                raw = b''.join(raw.splitlines(keepends=True)[:count])
            checksum = hashlib.sha256(raw).hexdigest()
            if prefix_sha256 is not None and prefix_sha256 != checksum:
                raise JournalRecoveryError('JOURNAL_PREFIX_HOLD')
            view = self._fold_ingress(self._rows[:count], count, checksum)
            if any(r['kind'] == PROBE_KIND for r in view['events']):
                from .controller import fold_probe_reservations
                fold_probe_reservations(view['events'])
            if any(r['kind'] == RESOURCE_PHASE_KIND for r in view['events']):
                from .controller import fold_resource_phases
                fold_resource_phases(view['events'])

            if any(r['kind']==ADOPTION_KIND for r in view['events']):
                from .controller import fold_adopted_results
                fold_adopted_results(view['events'],journal_root=self.root)
            if any(r['kind']==FINALIZE_KIND for r in view['events']):
                if self._schema_runtime is not None:_require_finalize_readers(self._schema_runtime)
                from .controller import fold_finalize_phases
                fold_finalize_phases(view['events'])
            if any(r.get('required_schema') == TOOL_RESULT_SCHEMA for r in view['events']):
                self.require_tool_result_readers()
                fold_tool_results(view['events'])
            if self._budget_state['account'] is not None:
                _require_budget_readers(self)
                fold_budget_reservations(view['events'])
            rows = [r for r in view['events'] if r['kind'] == CONTEXT_REQUEST_ACCEPTED]
            if rows:
                if self._schema_runtime is not None:
                    self._schema_runtime.require_context_request_readers()
                from .controller import fold_context_requests
                for r in rows:
                    row_trace_schema(r)
                _verify_context_artifact_publications(view['events'], rows)
                bodies = {r['request_ref']['ref']: self._ingress_artifact(r['request_ref']) for r in rows}
                fold_context_requests(view, bodies)
            if any(r['kind'] in (NEXT_CALL_ACCEPTED, NEXT_CALL_BOUND) for r in view['events']):
                if self._schema_runtime is not None:
                    _require_next_call_readers(self._schema_runtime)
                self._validate_next_call_history(self._rows[:count], raw, view=view)
            _full_comp_state = None
            if any(r['kind'] in COMPLETION_KINDS for r in view['events']):
                if self._schema_runtime is not None:_require_completion_readers(self._schema_runtime)
                _full_comp_state = self._validate_completion_history(self._rows[:count],view=view)
            if any(r['kind'] == TASK_OUTCOME_KIND for r in view['events']):
                if self._schema_runtime is not None:_require_task_outcome_readers(self._schema_runtime)
                self._validate_task_outcome_history(self._rows[:count],view=view,completion_state=_full_comp_state)
            if any(r['kind'] in CURRENT_READ_KINDS for r in view['events']):
                if self._schema_runtime is not None:_require_current_read_readers(self._schema_runtime)
                self._validate_current_read_history(self._rows[:count],view=view)
            if any(r['kind'] in PLAN_CONTROL_KINDS for r in view['events']):
                if self._schema_runtime is not None:
                    _require_plan_control_readers(self._schema_runtime)
                self._validate_plan_control_history(self._rows[:count], view=view)
            return view

    def _validate_task_outcome_history(self, rows, *, view=None, completion_state=None):
        from .controller import fold_task_outcomes
        view = self._fold_ingress(rows, len(rows), None) if view is None else view
        comp = self._validate_completion_history(rows, view=view) if completion_state is None else completion_state
        return fold_task_outcomes(view['events'], comp)

    def _validate_completion_history(self,rows,*,view=None):
        from .controller import fold_completions
        from xcsoa_runtime.channels.feishu.p6_feishu_read import current_read_artifacts
        view=self._fold_ingress(rows,len(rows),None) if view is None else view
        artifacts=current_read_artifacts(self, view['events'])
        for row in view['events']:
            if row['kind'] not in COMPLETION_KINDS:continue
            for key in ('business_capture_ref','business_capture_parent_ref'):
                ref=row['verification'].get(key)
                if ref is not None:
                    artifacts[ref['ref']] = self._artifact_file(ref, body=True)
        return fold_completions(view['events'],artifacts)

    def _validate_current_read_history(self,rows,*,view=None):
        from xcsoa_runtime.channels.feishu.p6_feishu_read import fold_current_reads, current_read_artifacts
        view=self._fold_ingress(rows,len(rows),None) if view is None else view
        artifacts=current_read_artifacts(self, view['events'])
        return fold_current_reads(view['events'],artifacts,rows)

    def _validate_plan_control_history(self, rows, *, view=None):
        from .controller import fold_plan_controls
        view = self._fold_ingress(rows, len(rows), None) if view is None else view
        # Only the original synchronous reader borrows the exact full live
        # events list. Cold, historical and requested full audits always fold.
        live = self._semantic
        borrowed = live is not None and view['events'] is live['events']
        if borrowed and live['plan_control'] is not None:
            return live['plan_control']
        artifacts = {}
        for row in view['events']:
            if row['kind'] == 'plan_accepted':
                origin = row['plan']['origin']
                refs = (origin['model_input_ref'], origin['model_output_ref'])
            elif row['kind'] == 'plan_call_bound':
                refs = (row['model_input_ref'],)
            elif row['kind'] == 'control_accepted':
                refs = (row['origin']['command_artifact'],)
            else:
                continue
            for ref in refs:
                if (type(ref) is not dict or set(ref) != {'ref','sha256'}
                        or type(ref['ref']) is not str or not _sha256_text(ref['sha256'])):
                    raise ValueError('PLAN_CONTROL_ARTIFACT_REQUIRED')
                artifacts[ref['ref']] = self._artifact_file(ref, body=True)
        events = view['events']
        origins = {row['origin']['event_ref']: row['origin'] for row in events
                   if row['kind']=='control_accepted' and row['origin']['event_ref'].startswith('ingress:batch:')}
        if origins:
            selections = view['selections']
            if 'cut' not in view and live is not None:
                # Work-scoped reads exclude archive-only selections (work_id=None).
                selections = live['selected_by_work'].get(None, ())
            archived = []
            for selection in selections:
                origin = origins.get(selection['commit_id'])
                proof = sealed_stop_archive(selection) if origin is not None else None
                if (proof is not None and proof['message_ref'] == origin['message_ref']
                        and proof['payload_hash'] == origin['payload_hash']):
                    archived.append(proof)
            if archived:
                events = sorted([*events,*archived],key=lambda row:row['seq'])
        result = fold_plan_controls(events, artifacts)
        if borrowed:
            live['plan_control'] = result
        return result

    def _validate_call_claim_history(self, rows, *, view=None):
        # Reuse immutable original checkpoints. The pure fold receives verified
        # values; it never opens files, invokes owners, or mutates current state.
        if view is None:
            view = self._fold_ingress(rows, rows[-1]['seq'] if rows else 0, None)
        latest, snapshots = {}, {}
        for row in view['events']:
            if row['kind'] == 'checkpoint':
                latest[row.get('work_id')] = {'ref': row['ref'], 'sha256': row['sha256']}
            if row['kind'] in CALL_CLAIM_KINDS:
                ref = latest.get(row['work_id'])
                if ref is None:
                    raise JournalRecoveryError('CALL_CLAIM_INPUT_CHECKPOINT_REQUIRED')
                snapshots[row['event_id']] = self._ingress_artifact(ref)
        return fold_call_claims(view['events'], input_snapshots=snapshots)

    def _validate_next_call_history(self, rows, raw, *, view=None, prefixes=None, published=None):
        # Pure original-stream validation. The cut hashes the physical acknowledged
        # prefix, while the fold uses only selected semantic events. No replay dispatch.
        from .controller import (fold_next_calls, validate_next_repair_artifacts,
                                 validate_next_model_proposal_artifacts)
        if prefixes is None:
            prefixes = [digest(b'')]
            hasher = hashlib.sha256()
            for line in raw.splitlines(keepends=True):
                hasher.update(line); prefixes.append(hasher.hexdigest())
        for row in rows:
            if row['kind'] == NEXT_CALL_ACCEPTED:
                cut = row['request']['semantic_cut']
                if cut['cut'] >= row['seq'] or cut['cut'] >= len(prefixes) or prefixes[cut['cut']] != cut['prefix_sha256']:
                    raise JournalRecoveryError('NEXT_CALL_SEMANTIC_PREFIX_HOLD')
            elif row['kind'] == NEXT_CALL_BOUND:
                # The immutable original model artifact is independently inspected
                # on append/reopen. Metadata equality alone cannot claim compilation.
                self.verify_artifacts([row['model_input_ref']])
                value=self._artifact_file(row['model_input_ref'], body=True)
                snapshot=value.get('snapshot',{})
                ref=row['accepted_ref']
                request=snapshot.get('next_call_request')
                if (snapshot.get('accepted_next_call_ref')!=ref or type(request) is not dict
                        or digest(request)!=ref['request_hash']
                        or snapshot.get('work_id')!=ref['work_id'] or snapshot.get('revision')!=ref['work_revision']):
                    raise JournalRecoveryError('NEXT_CALL_ACTUAL_COMPILE_UNBOUND')
        if view is None:
            view = self._fold_ingress(rows, len(rows), digest(raw))
        result=fold_next_calls(view)
        by_seq={row['seq']:row for row in view['events']}
        repair_rows = [row for row in view['events']
                       if row['kind'] == NEXT_CALL_ACCEPTED
                       and row['request']['origin']['kind'] in ('HOST_PROTOCOL_REPAIR', 'MODEL_PROPOSAL')]
        if not repair_rows:
            return result
        by_id = {}
        checkpoints_by_work = {}
        decisions_by_work_rev = {}
        for event in view['events']:
            by_id.setdefault(event['event_id'], event)
            kind = event['kind']
            if kind == 'checkpoint':
                checkpoints_by_work.setdefault(event.get('work_id'), []).append(event)
            elif kind == 'decision' and type(event.get('revision')) is int:
                decisions_by_work_rev.setdefault((event.get('work_id'), event['revision']), []).append(event)
        for row in repair_rows:
            if row['request']['origin']['kind']=='HOST_PROTOCOL_REPAIR':
                request=row['request'];origin=request['origin']
                failure=by_id[origin['failure_ref']['event_ref']]
                self.verify_artifacts([origin['model_input_ref'],origin['model_output_ref']])
                model_input=self._artifact_file(origin['model_input_ref'], body=True)
                output=self._artifact_file(origin['model_output_ref'], body=True)
                binding=result['bound'][request['previous_ref']['accepted_event_ref']]
                checkpoints=[e for e in checkpoints_by_work.get(request['work_id'], ()) if e['seq']<binding['seq']]
                if not checkpoints:raise JournalRecoveryError('NEXT_CALL_REPAIR_WORK_CAUSE')
                checkpoint=checkpoints[-1]
                original_work=self._ingress_artifact(dict(ref=checkpoint['ref'],sha256=checkpoint['sha256']))
                decisions=[e for e in decisions_by_work_rev.get((request['work_id'], request['work_revision']), ())
                           if origin['model_end_ref']['seq']<e['seq']<failure['seq']]
                from xcsoa_runtime.tessera.tessera_wire import original_document_input
                end = by_seq[origin['model_end_ref']['seq']]
                validate_next_repair_artifacts(request,failure,model_input,output,
                    original_work=original_work,decisions=decisions,model_end=end,read_observation=self._ingress_artifact,
                    actual_input=lambda: original_document_input(self, view['events'], end, model_input, published=published))
            else:
                # The fold establishes the unique prior actual binding and causal
                # rows. Re-read their original artifacts: rehashed journal rows
                # cannot substitute for the model's actual output or input contract.
                request=row['request'];origin=request['origin']
                binding=result['bound'][request['previous_ref']['accepted_event_ref']]
                decision=by_seq[origin['decision_seq']]
                output_ref=by_seq[origin['model_end_seq']]['output']
                input_ref=binding['model_input_ref']
                self.verify_artifacts([input_ref,output_ref])
                model_input=self._artifact_file(input_ref, body=True)
                output=self._artifact_file(output_ref, body=True)
                if validate_next_model_proposal_artifacts(request,decision,model_input,output) is not True:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:next call proposal binding')
        return result

    @staticmethod
    def _new_semantic_state():
        return dict(events=[], control_events=[], selections=[], rejections=[], heads={}, claims={}, current={},
                    selected=set(), used_ids=set(), receipts={}, terminal_keys_by_call={}, by_work={}, by_kind={},
                    selected_by_work={}, physical_by_work={}, work_heads={}, head_history={}, published={},
                    plan_bound_calls=set(), plan_control=None,
                    by_id={}, by_ingress_key={}, tool_results={}, tool_dispatches={}, assessed_refs={}, legacy_observation_refs=set(), links={}, unreadable=[], cut=0)

    def _fold_ingress(self, rows, count, checksum, *, state=None):
        """The same committed-stream reducer serves cold replay and a live suffix."""
        incremental = state is not None
        if state is None:
            state = self._new_semantic_state()
        events, selections, rejected = state['events'], state['selections'], state['rejections']
        claims, current, heads = state['claims'], state['current'], state['heads']
        selected, used_ids = state['selected'], state['used_ids']
        receipts = state['receipts']
        for row in rows:
            kind = row['kind']
            wid = row.get('work_id')
            state['physical_by_work'].setdefault(wid, []).append(row)
            if kind in RECEIPT_KINDS or row.get('required_schema') == RECEIPT_SCHEMA:
                fold_provider_receipts([row], states=receipts)
            if row.get('event_id'):
                if row['event_id'] in used_ids:
                    raise JournalRecoveryError('EVENT_ID_CONFLICT')
                used_ids.add(row['event_id'])
            if kind in RECEIPT_KINDS:
                if kind==RECEIPT_PLAN:
                    from .work_trace import fold_work,plan_receipt_children
                    from .work_trace_bridge import receipt_child_specifications
                    plan=row['plan'];envelope=plan['envelope'];wid=row['work_id']
                    if envelope['stage'] == 'TERMINAL':
                        call_id = envelope['correlation']['model_call_id']
                        state['terminal_keys_by_call'].setdefault(call_id, []).append(row['receipt_key'])
                    local_events = state['by_work'].get(wid, ())
                    logical=[{k:v for k,v in r.items() if k not in ('seq','utc_at','clock_epoch','monotonic_ns','producer','schema_version')}
                             for r in local_events]
                    if digest(logical)!=plan['previous_logical_hash']:
                        raise JournalRecoveryError('RECEIPT_PREVIOUS_LOGICAL_HASH_MISMATCH')
                    specs=receipt_child_specifications(envelope['stage'],envelope['correlation'],envelope['evidence'],
                                                       plan['artifact'],fold_work(local_events,wid),
                                                       legacy_pre_submit='submission_rule' not in plan)
                    expected = plan_receipt_children(local_events, wid, specs, by_id=state['by_id'])
                    if canonical(expected)!=canonical(plan['children']):
                        raise JournalRecoveryError('RECEIPT_CHILD_EVIDENCE_MISMATCH')
                    continue
                if kind!=RECEIPT_COMMIT:continue
                plan=receipts[row['receipt_key']]['plan_row']['plan']
                self.verify_artifacts([plan['artifact']])
                if state['published'].get(plan['artifact']['ref'], {}).get('artifact') != plan['artifact']:
                    raise JournalRecoveryError('RECEIPT_ARTIFACT_PUBLICATION_REQUIRED')
                from .work_trace import apply_event,fold_work
                work_state=fold_work(state['by_work'].get(wid, ()),wid);c=plan['envelope']['correlation']
                call=(work_state or {}).get('calls',{}).get(c['model_call_id'])
                if (call is None or call.get('owner_ref')!=c['provider_owner_ref']
                        or call.get('context')!=(c['context_id'],c['context_revision'])
                        or call.get('work_revision')!=c['work_revision']):
                    raise JournalRecoveryError('RECEIPT_ORIGINAL_CALL_MISMATCH')
                emitted=[]
                for child in plan['children']:
                    event=child['event'];old=state['by_id'].get(event['event_id'])
                    if child['existing_event_ref'] is not None:
                        ref=child['existing_event_ref']
                        if old is None or digest(old)!=ref['event_sha256']:
                            raise JournalRecoveryError('RECEIPT_EXISTING_CHILD_MISMATCH')
                        continue
                    if old is not None:raise JournalRecoveryError('RECEIPT_CHILD_ID_CONFLICT')
                    effect=dict(event,**{k:row[k] for k in ('seq','utc_at','clock_epoch','monotonic_ns','producer','schema_version')})
                    work_state=apply_event(work_state,effect);emitted.append(effect)
            elif not _ingress_row(row):
                self.verify_artifacts([row])
                emitted = [row]
            else:
                key = row.get('admission_key')
                try:
                    _match(isinstance(key, str) and key, 'ADMISSION_KEY_CONFLICT')
                    if kind == 'runtime_ingress_claimed':
                        _check_claim(row)
                        _match(key not in claims, 'CLAIM_ID_CONFLICT')
                        claims[key] = row
                        continue
                    _match(key in claims, 'CLAIM_MISSING')
                    claim = claims[key]
                    wid = claim['work_id']
                    _match(row['work_id'] == wid and row['envelope_hash'] == claim['envelope_hash'],
                           'PAYLOAD_CONFLICT')
                    _match(key not in selected, 'ALREADY_COMMITTED')
                    generation = row['selected_generation' if kind == 'runtime_ingress_committed' else 'prepare_generation']
                    _match(type(generation) is int and generation > 0, 'GENERATION_STALE')
                    stem = f'ingress:{key}:{generation}:'
                    generation_state = current.get(key)
                    prior = generation_state['begin']['prepare_generation'] if generation_state else 0
                    head = heads.get(wid, (0, None))
                    if kind == 'runtime_ingress_prepare_generation':
                        _match(generation > prior and canonical(row['supersedes_generation']) == canonical(prior or None)
                               and row['event_id'] == stem + 'begin', 'GENERATION_STALE')
                        _match(type(row['expected_previous_revision']) is int
                               and type(row['prepared_revision']) is int
                               and (prior or row['expected_previous_revision'] == claim['expected_previous_revision'])
                               and row['prepared_revision'] >= row['expected_previous_revision']
                               and (row['expected_previous_revision'], row['previous_logical_hash']) == head,
                               'PREVIOUS_LOGICAL_STATE_CONFLICT')
                        current[key] = dict(begin=row, prepared=None, stages={}, conflicted=False)
                        continue
                    _match(generation == prior and generation_state is not None, 'GENERATION_STALE')
                    if kind == 'runtime_ingress_prepared':
                        _match(row['event_id'] == stem + 'prepared:0' and generation_state['prepared'] is None,
                               'PREPARED_ID_CONFLICT')
                        generation_state['prepared'] = row
                        continue
                    if kind == 'runtime_ingress_stage_v2':
                        i = row['ordinal']
                        _match(generation_state['prepared'] is not None and type(i) is int and i > 0
                               and row['event_id'] == stem + f'{row["stage_kind"]}:{i}'
                               and i not in generation_state['stages'], 'STAGE_ID_CONFLICT')
                        _match(type(row['expected_previous_revision']) is int and
                               row['expected_previous_revision'] == generation_state['begin']['expected_previous_revision'],
                               'REVISION_CONFLICT')
                        generation_state['stages'][i] = row
                        continue
                    _match(row['event_id'] == f'ingress:{key}:committed', 'COMMIT_ID_CONFLICT')
                    _match(not generation_state['conflicted'], 'GENERATION_MEMBER_CONFLICT')
                    emitted = _qualified_ingress(self, claim, generation_state['begin'], generation_state['prepared'],
                                                 generation_state['stages'], row, head, used_ids)
                    selected.add(key)
                    selections.append(dict(admission_key=key, work_id=wid, selected_generation=generation,
                                           commit_id=row['event_id'], commit_seq=row['seq'],
                                           envelope=claim['envelope'], envelope_hash=claim['envelope_hash'],
                                           previous_logical_hash=head[1], expected_previous_revision=head[0],
                                           prepared_revision=row['prepared_revision'],
                                           prepared_ref=generation_state['prepared']['artifact'],
                                           checkpoint_ref=row['checkpoint_ref'], disposition=row['disposition'],
                                           members=row['members'], members_manifest_hash=row['members_manifest_hash'],
                                           stage_seqs=[generation_state['stages'][i]['seq'] for i in sorted(generation_state['stages'])],
                                           event_ids=[e['event_id'] for e in emitted]))
                    state['selected_by_work'].setdefault(wid, []).append(selections[-1])
                except UnsupportedSchema:
                    raise
                except (ValueError, KeyError, TypeError, OSError) as exc:
                    if _history_meter.get() is not None:
                        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
                        if isinstance(exc, SourceReadWindowError):
                            raise
                    if (kind in ('runtime_ingress_prepared', 'runtime_ingress_stage_v2')
                            and isinstance(key, str) and key in current and key not in selected
                            and current[key]['begin']['prepare_generation'] == row.get('prepare_generation')):
                        current[key]['conflicted'] = True
                    rejected.append(dict(seq=row['seq'], event_id=row.get('event_id'),
                                         admission_key=key, reason=str(exc)))
                    if str(exc) in ('ARTIFACT_HASH_CONFLICT','ARTIFACT_MISSING_OR_HASH_HOLD') or isinstance(exc, OSError):
                        state['unreadable'].append(rejected[-1])
                    continue
            for event in emitted:
                events.append(event)
                event_kind = event['kind']
                # Keep unscoped F0 error telemetry in the complete physical and semantic
                # histories. A plain error record has no selection, Work or call authority.
                if (event_kind != 'workspace_preprocessing_error' or event.get('work_id') is not None
                        or event.keys() - _PASSIVE_PREPROCESSING_ERROR_FIELDS):
                    state['control_events'].append(event)
                state['by_work'].setdefault(event.get('work_id'), []).append(event)
                state['by_kind'].setdefault(event_kind, []).append(event)
                if event_kind == 'plan_call_bound':
                    call_id = event['model_call_id']
                    if call_id in state['plan_bound_calls']:
                        raise ValueError('PLAN_CONSUMER_STALE')
                    state['plan_bound_calls'].add(call_id)
                if event_kind == 'tool_dispatch':
                    state['tool_dispatches'][event.get('call_id')] = event
                if event_kind == 'tool_result':
                    state['tool_results'][event.get('call_id')] = event
                    if event.get('required_schema') == TOOL_RESULT_SCHEMA:
                        state['assessed_refs'].setdefault(event['observation_ref'], event)
                    elif event.get('observation_ref'):
                        state['legacy_observation_refs'].add(event['observation_ref'])
                if event_kind == 'runtime_ingress_received':
                    state['by_ingress_key'].setdefault(event.get('event_key'), []).append(event)
                if event_kind == 'artifact_published' and isinstance(event.get('artifact'), dict):
                    state['published'][event['artifact'].get('ref')] = event
                if event.get('event_id'):
                    state['by_id'][event['event_id']] = event
                if event.get('event_id'):
                    used_ids.add(event['event_id'])
                wid = event.get('work_id')
                if wid and event['kind'] in _STAGE_KINDS:
                    revision, prev_hash = heads.get(wid, (0, None))
                    logical = {k:v for k,v in event.items() if k not in
                               ('seq', 'utc_at', 'clock_epoch', 'monotonic_ns', 'producer', 'schema_version')}
                    rev = event.get('work_revision', event.get('revision', revision))
                    heads[wid] = (rev, digest([prev_hash, logical]))
                    state['work_heads'][wid] = dict(revision=rev, logical_hash=heads[wid][1])
                    state['head_history'].setdefault(wid, []).append((event['seq'], state['work_heads'][wid]))
                if event_kind == OUTPUT_LINKED or event.get('required_schema') == OUTPUT_LINK_SCHEMA:
                    link_id = event['pending_link']['output_id']
                    if link_id in state['links']:
                        raise JournalRecoveryError('OUTPUT_LINK_DUPLICATE')
                    local = self._work_events(state, wid, extra=('WORK_STORAGE_BOUND',))
                    state['links'][link_id] = fold_output_links(local)[link_id]
        state['cut'] = count
        if incremental:
            return
        return _clone_json_tree(dict(schema=COMMITTED_VIEW, cut=count, prefix_sha256=checksum,
                                     events=events, selections=selections, rejections=rejected,
                                     work_heads=state['work_heads']))

    @staticmethod
    def _work_events(state, wid, *, extra=(), include_publications=False, include_intake=False):
        local = state['by_work'].get(wid, [])
        extras = {}
        def include(row):
            if row is not None and row.get('work_id') != wid:
                extras[row['event_id']] = row
        for kind in extra:
            for row in state['by_kind'].get(kind, ()):
                include(row)
        if include_intake:
            for row in local:
                if row['kind'] == 'runtime_ingress_handled':
                    for received in state['by_ingress_key'].get(row.get('event_key'), ()):
                        include(received)
                elif row['kind'] == 'SUPPLEMENT_RECEIVED' and 'relation_decision_ref' in row:
                    decision = state['by_id'].get(row['relation_decision_ref'])
                    include(decision)
                    if decision is not None:
                        # The parent's supplement cause is replayed from a Work-scoped
                        # projection. Include only the exact child ingress committed
                        # before that same-work decision, plus its received frame;
                        # context_host_cause still enforces uniqueness and ordering.
                        child = decision.get('work_id')
                        revision = decision.get('revision')
                        for handled in state['by_work'].get(child, ()):
                            if (handled['kind'] == 'runtime_ingress_handled'
                                    and handled.get('revision') == revision):
                                include(handled)
                                for received in state['by_ingress_key'].get(
                                        handled.get('event_key'), ()):
                                    include(received)
                elif row['kind'] == 'registered_task_wake':
                    include(state['by_id'].get(row['parent_event_id']))
                elif row['kind'] == 'control_accepted':
                    include(state['by_id'].get(row['origin']['event_ref']))
                elif row['kind'] == 'correction_admitted':
                    for ref in (row['trigger_feedback_ref'],row['decision_ref']):
                        include(state['by_id'].get(ref))
                        include(state['by_id'].get('feedback-consumed:'+digest(ref)))
        if include_publications:
            def publications(value):
                if isinstance(value, dict):
                    if isinstance(value.get('ref'), str) and 'sha256' in value:
                        include(state['published'].get(value['ref']))
                    for part in value.values():
                        publications(part)
                elif isinstance(value, list):
                    for part in value:
                        publications(part)
            for row in local:
                if row['kind'] in (*COMPLETION_KINDS, *CURRENT_READ_KINDS, 'model_end', 'captured_result'):
                    publications(row)
                if row['kind'] == 'model_end':
                    wire = row.get('provider_evidence', {}).get('final_wire')
                    if isinstance(wire, dict):
                        actual = wire.get('actual_ref')
                        if isinstance(actual, str) and ':' in actual:
                            include(state['published'].get('final_contexts/' + actual.split(':')[1] + '.json'))
        return sorted([*local, *extras.values()], key=lambda r:r['seq']) if extras else local

    def _semantic_state(self):
        if self._artifacts_changed():
            self._cold_semantic_checks = True
            self._semantic = None
            self._artifact_receipts.clear()
            self._artifact_marks.clear()
            self._artifact_unwatched = ()
            self._artifact_unwatched_set.clear()
            self._artifact_scan_cache = None
            self._artifact_mark_count = 0
            self._artifact_bodies.clear()
            self._artifact_watch_generation = None
        if self._semantic is None:
            self._semantic = self._new_semantic_state()
        state = self._semantic
        start = state['cut']
        if start < len(self._rows):
            try:
                self._fold_ingress(self._rows[start:],len(self._rows),None,state=state)
            except BaseException:
                self._semantic = None
                raise
        if self._cold_semantic_checks:
            from .controller import fold_finalize_phases, fold_probe_reservations, fold_resource_phases
            if PROBE_KIND in state['by_kind']:
                fold_probe_reservations(state['events'])
            if RESOURCE_PHASE_KIND in state['by_kind']:
                fold_resource_phases(state['events'])
            if FINALIZE_KIND in state['by_kind']:
                fold_finalize_phases(state['events'])
            if TOOL_RESULT_SCHEMA in self._seen_schemas:
                fold_tool_results(state['events'])
            self._cold_semantic_checks = False
        return state

    def close(self):
        with self._mutex:
            self._closed = True
            if self._proof_watch:
                os.close(self._proof_watch[0])
                self._proof_watch = None
            if self._writer is not None:
                self._writer.close()
                self._writer = None
            if self._origin_writer is not None:
                self._origin_writer.close()
                self._origin_writer = None

    def __enter__(self): return self
    def __exit__(self, *args): self.close()
    def __del__(self):
        if getattr(self, '_writer', None) is not None: self.close()

    def warm_result_origin(self, observation_ref):
        """Issue the identity of one acknowledged P045 result in this live stream."""
        with self._mutex:
            store = self._work_records
            if self._held or self._closed or not self._rows:
                raise ValueError('WARM_JOURNAL_REQUIRED')
            matches = [e for e in self._rows if e['kind'] == 'tool_result'
                       and e.get('required_schema') == TOOL_RESULT_SCHEMA
                       and e['observation_ref'] == observation_ref]
            if len(matches) != 1:
                raise ValueError('ORIGIN_RESULT_NOT_AVAILABLE')
            event, = matches
            if getattr(store,'binding',{}).get('stream_id'):
                stream = store.binding['stream_id']
                anchor = store.binding['journal_anchor']
            else:
                # Plain Journal owns an immutable first event and a private root.
                # WorkRecords, when bound, retains its original stream identity.
                genesis = self._rows[0]
                stream = genesis.get('clock_epoch')
                if not stream:
                    raise ValueError('ORIGIN_STREAM_IDENTITY_UNAVAILABLE')
                anchor = digest(['workspace.Journal', str(self.root.resolve()), stream])
            return dict(owner='workspace.ReadExecutor', namespace='observations',
                        journal=anchor, stream=stream,
                        origin_work=event['work_id'], origin_revision=event['revision'],
                        observation_ref=observation_ref, call_id=event['call_id'],
                        artifact=copy.deepcopy(event['artifact']),
                        result_contract=copy.deepcopy(event['assessment']['result_contract']))

    def read_warm_result(self, origin, meter, authorize):
        """Open only an Owner-issued regular file, after sizing and reserving its bytes."""
        import stat
        with self._mutex:
            authorize()
            if self.warm_result_origin(origin['observation_ref']) != origin:
                raise ValueError('ORIGIN_IDENTITY_MISMATCH')
            name = origin['observation_ref'] + '.json'
            if '/' in name or origin['artifact']['ref'] != 'observations/' + name:
                raise ValueError('ORIGIN_ARTIFACT_SCOPE')
            directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            root = os.open(self.root, directory_flags)
            try:
                folder = os.open('observations', directory_flags, dir_fd=root)
                try:
                    before = os.stat(name, dir_fd=folder, follow_symlinks=False)
                    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                        raise ValueError('ORIGIN_ARTIFACT_SUBSTITUTION')
                    meter.reserve(before.st_size)
                    authorize()
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
                    with os.fdopen(fd, 'rb') as stream:
                        after = os.fstat(fd)
                        if (not os.path.samestat(before, after) or after.st_nlink != 1
                                or after.st_size != before.st_size):
                            raise ValueError('ORIGIN_ARTIFACT_SUBSTITUTION')
                        meter.cost['file_reads'] += 1
                        raw = stream.read(after.st_size)
                        meter.cost['file_bytes'] += len(raw)
                        if os.fstat(fd).st_size != len(raw):
                            raise ValueError('ORIGIN_ARTIFACT_CHANGED')
                finally:
                    os.close(folder)
            finally:
                os.close(root)
            if digest(raw) != origin['artifact']['sha256']:
                raise ValueError('ORIGIN_ARTIFACT_CHANGED')
            authorize()
            return json.loads(raw)

    def publish_scoped_budget_witness(self, writer, name, value, existing):
        """A scoped service can append only immutable budget evidence on its old Work stream."""
        with self._mutex:
            _require_budget_readers(self, writer)
            family, _, filename = name.partition('/')
            if (self._closed or self._held or self._schema_runtime is not None
                    or self._budget_state['schema'] != SHARED_SERVICE_BUDGET_SCHEMA
                    or writer._schema != SHARED_SERVICE_BUDGET_SCHEMA
                    or family not in ('budget_origins','budget_actual_migrations','budget_settlements')
                    or not filename.endswith('.json') or not _sha256_text(filename[:-5])):
                raise ValueError('SCOPED_BUDGET_WITNESS_REQUIRED')
            raw = value if isinstance(value, bytes) else canonical(value).encode()
            reference = dict(ref=name, sha256=hashlib.sha256(raw).hexdigest())
            if existing is not None:
                if existing != reference:
                    raise ValueError('SCOPED_BUDGET_WITNESS_CONFLICT')
            else:
                try:
                    durable_publish(self.root/name, raw)
                except BaseException:
                    self._held = True
                    raise
            self.verify_artifacts([reference])
            self.event('artifact_published', event_id='artifact:'+name, artifact=reference,
                       _budget_publication=(writer, reference))
            return reference

    def bind_artifact(self, reference):
        """Acknowledge an immutable local artifact for replay and backup reachability."""
        with self._mutex:
            self.verify_artifacts([reference])
            self.event('artifact_published',event_id='artifact:'+reference['ref'],artifact=reference)
            return copy.deepcopy(reference)

    def artifact(self, name, value, *, bind=False, required_schema=None):
        with self._mutex:
            self.require_schema(required_schema, hosted=required_schema == TRACE_V2)
            if self._closed or self._held: raise JournalHeldError('JOURNAL_HOLD_REOPEN_REQUIRED')
            if not isinstance(name,str) or Path(name).is_absolute() or '..' in Path(name).parts:
                raise ValueError('ARTIFACT_SCOPE_HOLD')
            path = self.root/name
            raw = value if isinstance(value, bytes) else canonical(value).encode()
            try: durable_publish(path, raw)
            except BaseException:
                self._held = True
                raise
            reference=dict(ref=name, sha256=hashlib.sha256(raw).hexdigest())
            return self.bind_artifact(reference) if bind else reference
    def checkpoint(self, work, *, event_id=None, payload_hash=None):
        from .attachment_recall_state_machine import TRANSIENT_RUNTIME_WORK_KEYS, sanitize_persisted_work_snapshot
        saved=dict(work,inputs=[{k:v for k,v in x.items() if k!='text'} for x in work['inputs']],
            observations=[{k:v for k,v in x.items() if k!='result'} for x in work['observations']])
        _clear_admission_park(saved)
        for t_key in TRANSIENT_RUNTIME_WORK_KEYS:
            saved.pop(t_key, None)
        try:
            raw_bytes = canonical(saved).encode()
        except TypeError:
            saved = sanitize_persisted_work_snapshot(saved)
            raw_bytes = canonical(saved).encode()
        saved_sha = hashlib.sha256(raw_bytes).hexdigest()
        last_by_work = self.__dict__.setdefault('_last_checkpoint_by_work', {})
        wid = work['id']
        wrev = work['revision']
        if event_id is None:
            prior_entry = last_by_work.get(wid)
            if (isinstance(prior_entry, tuple) and len(prior_entry) == 2
                    and prior_entry[0] == wrev and prior_entry[1].get('sha256') == saved_sha
                    and (self.root / prior_entry[1]['ref']).is_file()):
                return copy.deepcopy(prior_entry[1])
            ckpt_name = 'checkpoints/' + saved_sha + '.json'
            if (self.root / ckpt_name).is_file() and hashlib.sha256((self.root / ckpt_name).read_bytes()).hexdigest() == saved_sha:
                ref = dict(ref=ckpt_name, sha256=saved_sha)
            else:
                ref = self.artifact(ckpt_name, raw_bytes)
        else:
            ref = self.artifact('checkpoints/'+uuid.uuid4().hex+'.json', raw_bytes)
        self.event('checkpoint', event_id=event_id, work_id=wid, revision=wrev, **ref,
                   **({'payload_hash': payload_hash} if event_id is not None else {}))
        last_by_work[wid] = (wrev, copy.deepcopy(ref))
        return ref

    def gc_unreferenced_checkpoints(self) -> int:
        """Remove crash-orphaned checkpoints/*.json files never committed to events.jsonl (preserving 100% replay reachability)."""
        with self._mutex:
            ckpt_dir = self.root / 'checkpoints'
            if not ckpt_dir.is_dir():
                return 0
            protected: set[str] = set()
            for r in self._rows:
                if isinstance(r.get('ref'), str):
                    protected.add(r['ref'])
                if isinstance(r.get('artifact'), dict) and isinstance(r['artifact'].get('ref'), str):
                    protected.add(r['artifact']['ref'])
            removed = 0
            for fp in ckpt_dir.glob('*.json'):
                rel = 'checkpoints/' + fp.name
                if rel not in protected:
                    try:
                        fp.unlink()
                        removed += 1
                    except OSError:
                        pass
            return removed

_BUDGET_JOURNAL_READERS = (Journal._load, Journal.event, Journal.committed_ingress_view,
                         Journal.budget_view, Journal.require_budget_readers, Journal.publish_scoped_budget_witness,
                         Journal._validate_budget_origin_history, Journal._borrow_ingress_artifact,
                         Journal._advance_budget, Journal._artifact_file)
_BUDGET_PURE_READERS = tuple((name, globals()[name])
    for name in ('validate_f0_cost','advance_f0_cost','validate_embedding_cost','advance_embedding_cost','validate_model_load_cost', 'advance_model_load_cost', 'validate_budget_retrieval', 'advance_budget_retrieval', '_budget_number', '_budget_shape' , 'fold_budget_reservations', 'budget_root_ref',
                 'validate_budget_controller_policy', 'validate_budget_origin_witness', 'canonical',
                 'validate_budget_adjustment', 'validate_budget_actual_migration',
                 'validate_budget_origin_extension', 'budget_post_adjust_receipt',
                 'budget_metric_facts','validate_budget_settlement','budget_metric_ref',
                 'budget_attempt_liability','budget_receipt_terminal','validate_budget_settlement_witness',
                 '_cold_witness_ids'))
_BUDGET_GATE = Journal.require_budget_readers


def _require_budget_readers(journal, writer=None):
    # Validate the actual gate before invoking it; a replaced gate cannot qualify
    # itself. The original method then validates every required family reader.
    reader = getattr(journal, 'require_budget_readers', None)
    if (getattr(reader, '__self__', None) is not journal
            or getattr(reader, '__func__', None) is not _BUDGET_GATE):
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget reader gate')
    return reader(writer)


class Clock:
    synthetic_only = True
    def __init__(self): self.value = time.time()
    def now(self): return self.value

class FixtureSources:
    KEY = b'SYNTHETIC-TEST-KEY:WP1'
    def __init__(self, journal, shard_store_factory=None):
        self.journal = journal
        self.shard_store = None
        self.seed_opened = []
        self.root = journal.root/'fixtures'
        self.root.mkdir()
        self.db = sqlite3.connect(self.root/'governance.sqlite',check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.executescript(SCHEMA_SQL)
            for member in ('synthetic-a','synthetic-b'):
                self.db.execute("INSERT INTO members(open_id,canonical_name,display_name,account_type,studio_role,authority_role,active,created_at_unix,updated_at_unix) VALUES(?,?,?,?,?,?,1,0,0)",
                    (member,member,member,'TEST','TEST','MEMBER'))
            self.db.commit()
        except BaseException:
            self.db.close()
            raise
        self.clock = Clock()
        self.binding = ProviderBinding('wp1-binding','SYNTHETIC','wp1-tenant','wp1-app','APP','ACTIVE','wp1-policy',1)
        self.adapter = SyntheticEventAdapter(self.binding,self.clock,synthetic_key=self.KEY,request_budget_seconds=300)
        specs = [
            ('chat-current','synthetic-p2p-a','synthetic-a','当前私聊 current chat，当前范围先查'),
            ('chat-project','synthetic-project','project-members','获授权项目历史 shared project，包含 Python 文件与问题讨论'),
            ('chat-private-b','synthetic-p2p-b','synthetic-b','不得对A披露')]
        self.sources = {}
        self.opened = []
        self.reads = []
        fixture_rows = {}
        for ref,chat,subject,desc in specs:
            if ref == 'chat-project':
                row = ('m-python',chat,'synthetic-a','Python 文件 total_even 求偶数和，讨论函数与循环结构。','artifact-python')
            elif ref == 'chat-current':
                row = ('m-english',chat,'synthetic-a','英语学习进度在获授权课程记录中。',None)
            else:
                row = ('m-private',chat,'synthetic-b','PRIVATE_B_CANARY_MUST_NEVER_BE_EXPOSED',None)
            fixture_rows[ref] = [dict(zip(('message_id','chat_id','sender','content','artifact_ref'),row),
                source_revision=None,event_time_ms=None,deleted=False,representation='LEGACY_NORMALIZED_ONLY')]
            path = None
            if shard_store_factory is None:
                path = self.root/(ref+'.sqlite')
                try:
                    with closing(sqlite3.connect(path)) as c, c:
                        self.seed_opened.append(ref)
                        c.execute('CREATE TABLE messages(message_id TEXT PRIMARY KEY,chat_id TEXT NOT NULL,sender TEXT NOT NULL,content TEXT NOT NULL,artifact_ref TEXT)')
                        c.execute('INSERT INTO messages VALUES(?,?,?,?,?)',row)
                except BaseException:
                    self.db.close()
                    raise
            self.sources[ref] = dict(chat_id=chat,subject=subject,description=desc,path=path,version=1)
        self.python_text = "def total_even(values):\n    total = 0\n    for value in values:\n        if value % 2 == 0:\n            total += value\n    return total\n\nprint(total_even([1, 2, 3, 4]))\n"
        self.artifacts = {'artifact-python':dict(source='chat-project',subject='project-members',version=1,
            text=self.python_text)}
        self.progress = {'subject':'synthetic-a','English':'Unit 2 completed; next Unit 3','CS':'loops; next functions'}
        self.course = {'English':{'duration_minutes':60,'next':'Unit 3','frequency':'one session in fixture'},
                       'CS':{'duration_minutes':60,'next':'functions','frequency':'one session in fixture'}}
        self.grants = []
        for source,subject in [('chat-current','synthetic-a'),('chat-project','project-members'),
                               ('progress-a','synthetic-a'),('course-a','synthetic-a')]:
            self.grants.append(dict(grant_id='grant-'+source,version=1,principal='synthetic-a',
                source=source,subject=subject,fields=['metadata','content'],purpose='prototype_read',
                audience='synthetic-p2p-a',active=True))
        self.authority = InboundAuthority(MessageArchive(self.db),StudioOrganizationStore(self.db),
            self.clock,self.binding,InboundPolicy('wp1-policy',1,frozenset({'READ','INGEST','REPLY'})),
            experiment_grants=self.grants)
        self.counter = 0
        if shard_store_factory is not None:
            from xcsoa_runtime.evidence.l1.l1_chat_shards import ShardNamespace
            try:
                self.shard_store = shard_store_factory(self.root/'chat-shards',
                    namespace=ShardNamespace(self.binding.provider,self.binding.binding_id,
                        self.binding.tenant_id,self.binding.app_id),
                    sources={ref:v['chat_id'] for ref,v in self.sources.items()},
                    authorize=self.admit,authorize_ingest=self._admit_ingest)
                topology = self.shard_store.seed_fixture(dict(synthetic_only=True,sources=fixture_rows))
                self.seed_opened.extend(self.shard_store.seed_opened)
                for ref,info in topology.items():self.sources[ref].update(info)
            except BaseException:
                self.close()
                raise
    def context(self, text='fixture request'):
        self.counter += 1
        now = int(self.clock.now()*1000)
        p = dict(protocol=self.adapter.PROTOCOL,binding_id=self.binding.binding_id,binding_version=1,
            provider='SYNTHETIC',tenant_id=self.binding.tenant_id,app_id=self.binding.app_id,
            event_id='event-'+str(self.counter),message_id='message-'+str(self.counter),
            sender_id='synthetic-a',chat_id='synthetic-p2p-a',chat_type='p2p',peer_id='synthetic-a',
            text=text,body_text=text,raw_content_type='text',create_time=now,mentioned_bot=True,
            resources=[],authenticated_at=now,valid_until=now+300000)
        data=json.dumps(p,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
        signed=dict(payload=p,signature=hmac.new(self.KEY,data,hashlib.sha256).hexdigest())
        return self.authority.begin(self.adapter.accept(signed),self.adapter)
    def admit(self, ctx, ref, field='content'):
        if ref in self.sources: subject=self.sources[ref]['subject']
        elif ref in ('progress-a','course-a'): subject='synthetic-a'
        else: raise ValueError('SOURCE_UNAVAILABLE')
        return self.authority.authorize_experiment_read(ctx,ref,subject,field,'prototype_read',ctx.audience_ref)
    def scope_view(self,ctx):
        result=[]
        for ref,value in self.sources.items():
            try:self.admit(ctx,ref,'metadata')
            except Exception:continue
            result.append(dict(source_ref=ref,description=value['description'],version=value['version']))
        return result
    def search(self,ctx,ref,query):
        if self.shard_store is not None:
            result=self.shard_store.search(ctx,ref,query)
            self.sources[ref]['version']=result['version']
            self.opened.append(ref);self.reads.append(ref)
            return result
        grant=self.admit(ctx,ref)  # before opening any target shard
        value=self.sources[ref]
        if not isinstance(query,str) or not 1<=len(query)<=256:raise ValueError('QUERY_INVALID')
        from skill_registry import tokenize_l4_search_query
        terms=tokenize_l4_search_query(query) or [query.lower()]
        self.opened.append(ref)
        with closing(sqlite3.connect(value['path'].as_uri()+'?mode=ro',uri=True)) as c:
            rows=c.execute("SELECT message_id,content,artifact_ref FROM messages WHERE chat_id=? AND message_id NOT LIKE 'inbound-%'",(value['chat_id'],)).fetchall()
        rows=[dict(message_ref=r[0],excerpt=r[1],artifact_ref=r[2]) for r in rows if any(t.lower() in r[1].lower() for t in terms)]
        result=dict(status='FOUND' if rows else 'NOT_FOUND',source_ref=ref,version=value['version'],
            coverage='complete_for_this_query_in_this_shard_only',query=query,rows=rows,grant=grant)
        self.reads.append(ref);return result
    def read_artifact(self,ctx,ref):
        if ref not in self.artifacts:raise ValueError('ARTIFACT_UNAVAILABLE')
        a=self.artifacts[ref];self.admit(ctx,a['source'])
        return dict(status='FOUND',artifact_ref=ref,source_ref=a['source'],version=a['version'],
            source_version=self.sources[a['source']]['version'],
            sha256=hashlib.sha256(a['text'].encode()).hexdigest(),text=a['text'],coverage='full_fixture_artifact')
    def result_dependencies(self,result):
        """Host-produced, flattened source anchors; never model-supplied citations."""
        if result == dict(status='PERMISSION_DENIED',reason='source or subject not authorized',coverage='withheld'):
            return []  # fixed host denial contains no source identity or protected body
        if isinstance(result, dict) and result.get('taint') == 'PUBLIC_WEB' and result.get('dependency_eligible') is False:
            return []  # untrusted public web evidence never enters internal M03 dependency anchors
        dependencies=result.get('_dependencies',[])
        if type(dependencies) is not list:raise ValueError('PROVENANCE_INVALID')
        dependencies=[dict(x) for x in dependencies]
        if result.get('source_ref'):
            dependencies.append({k:result[k] for k in ('source_ref','source_version','version',
                'artifact_ref','sha256','value_sha256') if k in result})
        if not dependencies:raise ValueError('PROVENANCE_MISSING')
        return list({digest(x):x for x in dependencies}.values())
    def validate_dependencies(self,ctx,dependencies):
        if type(dependencies) is not list:raise ValueError('PROVENANCE_INVALID')
        for anchor in dependencies:
            sr=anchor.get('source_ref')
            if not sr:raise ValueError('PROVENANCE_MISSING')
            self.admit(ctx,sr,anchor.get('field','content'))
            if sr in self.sources:
                expected=anchor.get('source_version',anchor.get('version'))
                if expected is None:raise ValueError('SOURCE_VERSION_MISSING')
                if expected!=self.sources[sr]['version']:raise ValueError('SOURCE_VERSION_CHANGED')
            elif sr in ('progress-a','course-a'):
                current=self.progress if sr=='progress-a' else self.course
                if anchor.get('value_sha256')!=digest(current):raise ValueError('STATE_VALUE_CHANGED')
            ar=anchor.get('artifact_ref')
            if ar:
                if ar not in self.artifacts:raise ValueError('ARTIFACT_UNAVAILABLE')
                a=self.artifacts[ar]
                if (a['source']!=sr or anchor.get('version')!=a['version'] or
                    anchor.get('sha256')!=hashlib.sha256(a['text'].encode()).hexdigest()):
                    raise ValueError('ARTIFACT_VERSION_CHANGED')
        return True
    def validate_result(self,ctx,result):
        return self.validate_dependencies(ctx,self.result_dependencies(result))
    def _admit_ingest(self,ctx,ref):
        if self.sources[ref]['chat_id']!=ctx.conversation_ref:raise ValueError('INGEST_SCOPE')
        decision=self.authority.authorize(ctx,'INGEST',ctx.conversation_ref)
        if decision.effective_decision!='ALLOW':raise ValueError('INGEST_DENIED')
        return decision
    def ingest_authenticated(self,ctx,delivery_identity,normalized_payload):
        if self.shard_store is None:raise ValueError('CAPABILITY_UNAVAILABLE')
        receipt=self.shard_store.ingest_authenticated(ctx,delivery_identity,normalized_payload)
        self.sources[receipt['source_ref']]['version']=receipt['source_version']
        return receipt
    def ingest(self,text,artifact_ref=None):
        if self.shard_store is not None:
            ctx=self.context(text)
            ref='inbound-'+uuid.uuid4().hex
            payload=dict(source_ref='chat-current',message_id=ref,chat_id=ctx.conversation_ref,
                sender=ctx.member_id,content=text,artifact_ref=artifact_ref,source_revision=1,
                event_time_ms=ctx.authenticated_at,deleted=False,representation='SDK_NORMALIZED')
            receipt=self.ingest_authenticated(ctx,(ctx.binding.binding_id,ctx.envelope.event_id),payload)
            if not receipt['new_logical_version']:raise ValueError('HANDLING_UNKNOWN')
            return receipt['message_ref']
        ctx=self.context(text)
        decision=self.authority.authorize(ctx,'INGEST',ctx.conversation_ref)
        if decision.effective_decision!='ALLOW':raise ValueError('INGEST_DENIED')
        ref='inbound-'+uuid.uuid4().hex
        with closing(sqlite3.connect(self.sources['chat-current']['path'])) as c, c:
            c.execute('INSERT INTO messages VALUES(?,?,?,?,?)',(ref,ctx.conversation_ref,ctx.member_id,text,artifact_ref))
        return ref
    def input_text(self,ref):
        if self.shard_store is not None:
            return self.shard_store.input_text(self.context(),'chat-current',ref)
        self.admit(self.context(),'chat-current')
        with closing(sqlite3.connect(self.sources['chat-current']['path'].as_uri()+'?mode=ro',uri=True)) as c:
            row=c.execute('SELECT content FROM messages WHERE message_id=?',(ref,)).fetchone()
        if row is None:raise ValueError('INPUT_MISSING')
        return row[0]
    def close(self):
        try:
            if self.shard_store is not None:self.shard_store.close()
        finally:
            self.db.close()


_RECEIPT_JOURNAL_READERS=tuple((Journal,m) for m in (Journal._load,Journal.event,
    Journal._fold_ingress,Journal.committed_ingress_view,Journal.require_receipt_readers,
    Journal.receipt_view,Journal.receipt_plan,Journal.receipt_child,Journal.receipt_commit,Journal._receipt_append))
_RECEIPT_PURE_READERS=tuple((n,globals()[n]) for n in
    ('provider_receipt_key','_receipt_shape','fold_provider_receipts','row_trace_schema'))
_RECEIPT_GATE=Journal.require_receipt_readers

_OUTPUT_JOURNAL_READERS=tuple((n,getattr(Journal,n)) for n in
    ('_load','event','_fold_ingress','committed_ingress_view','require_output_readers',
     '_borrow_committed_view','_committed_window','_semantic_state',
     'output_link_view','read_output_ref','link_output'))
_OUTPUT_REFERENCE_READER=Journal.output_reference
_OUTPUT_LINK_PURE_READERS=tuple((n,globals()[n]) for n in
    ('validate_output_link_row','fold_output_links','row_trace_schema'))
_OUTPUT_GATE=Journal.require_output_readers

_FINALIZE_JOURNAL_READERS=tuple((n,getattr(Journal,n)) for n in
    ('_load','event','_fold_ingress','committed_ingress_view','require_schema'))
_FINALIZE_PURE_READERS=tuple((n,globals()[n]) for n in
    ('row_trace_schema','_require_finalize_readers'))

_TOOL_RESULT_JOURNAL_READERS = tuple((name, getattr(Journal,name))
    for name in ('_load','event','committed_ingress_view','require_tool_result_readers'))
_TOOL_RESULT_PURE_READERS = tuple((name, globals()[name])
    for name in ('validate_tool_result_row','fold_tool_results','row_trace_schema'))
