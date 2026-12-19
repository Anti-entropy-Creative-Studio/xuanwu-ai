"""F0 and R03 semantic read adapters for RuntimeToolRegistry."""
from contextlib import contextmanager
from dataclasses import asdict, is_dataclass, replace
from collections import OrderedDict
from copy import deepcopy
import threading
import time
import uuid

from xcsoa_runtime.context.derived.fence import open_publication_fence
from xcsoa_runtime.context.derived.retrieval_hybrid import (
    RANKING_LEXICAL_THEN_DENSE, RANKING_THREAD_DIVERSIFIED)
from xcsoa_runtime.context.derived.service import (RawExpansionRequest,
    failed_search_result, retrieval_outcome, validate_retrieval_outcome,
    retrieval_failure, retrieval_handle_binding, validate_raw_origin)

R03_FORBIDDEN_MODEL_ARGUMENTS = frozenset({
    'member_id', 'subject', 'scope', 'scope_ref', 'conversation_ref',
    'authorization', 'path', 'abs_path', 'absolute_path', 'raw_path',
    'file_path', 'relpath', 'sqlite_path', 'db_path', 'storage_ref_id',
    'allow_rebuild', 'owner_override',
})
R03_RETRIEVE_MODES = ('CANDIDATE_SCAN', 'SUMMARY_FIRST', 'HYBRID')
# Mode -> F0 ranking. A mode that is not in this table is accepted by the tool
# contract but explicitly downgraded and reported, never silently treated as if
# it had taken effect.
R03_MODE_RANKING = {
    'CANDIDATE_SCAN': RANKING_LEXICAL_THEN_DENSE,
    'HYBRID': RANKING_THREAD_DIVERSIFIED,
    'SUMMARY_FIRST': RANKING_LEXICAL_THEN_DENSE,
}
R03_UNIMPLEMENTED_MODES = {}
R03_EXPAND_MODES = ('SUMMARY', 'RAW', 'RAW_RANKED')


def _exact_executor_denial(payload):
    return type(payload) is dict and {k:v for k,v in payload.items() if k!='_tessera_view'} == {
        'status':'PERMISSION_DENIED','reason':'source or subject not authorized','coverage':'withheld'}


def _result_common(payload):
    if (type(payload) is not dict or payload.get('permission_effect') != 'NONE'
            or payload.get('formal_state') != 'NOT_APPLIED'
            or type(payload.get('_dependencies')) is not list):
        raise ValueError('R03_RESULT_ENVELOPE_INVALID')


def _exact_message_identity(message):
    from xcsoa_runtime.context.derived.service import RAW_SOURCE_IDENTITY_KEYS
    from xcsoa_runtime.context.derived.util import digest_bytes, hex64
    if (type(message) is not dict or type(message.get('content')) is not str
            or any(type(message.get(k)) is not str or not message[k]
                for k in ('source_ref', 'message_ref', 'thread_id'))
            or any(type(message.get(k)) is not int or message[k] < 1
                for k in ('source_version', 'message_revision'))
            or not hex64(message.get('content_sha256'))
            or digest_bytes(message['content'].encode()) != message['content_sha256']):
        raise ValueError('R03_EXACT_SOURCE_MESSAGE_INVALID')
    return {key:message[key] for key in RAW_SOURCE_IDENTITY_KEYS}


def _validate_f0_summary_identity(row):
    """Read the original CONTENT_SHA256_IDENTITY, never mint an F0 handle."""
    from xcsoa_runtime.context.derived.util import hex64
    bundle=row.get('bundle_id');md=row.get('md_sha256')
    if (not hex64(bundle) or not hex64(md) or row.get('summary_ref')!='F0:'+bundle+':'+md
            or type(row.get('summary_revision')) is not int or row['summary_revision']!=1
            or row.get('summary_version_kind')!='CONTENT_SHA256_IDENTITY'):
        raise ValueError('F0_SUMMARY_HANDLE_IDENTITY_INVALID')
    refs=row.get('source_refs')
    if type(refs) is not list or not refs:
        raise ValueError('F0_SUMMARY_SOURCE_ANCHORS_REQUIRED')
    for ref in refs:
        if (type(ref) is not dict or any(type(ref.get(k)) is not str or not ref[k]
                for k in ('source_ref','message_ref')) or not hex64(ref.get('content_sha256'))
                or any(type(ref.get(k)) is not int or ref[k]<1 for k in ('message_revision','source_version'))):
            raise ValueError('F0_SUMMARY_SOURCE_ANCHOR_INVALID')
    pre=row.get('prescore_ref')
    if pre is not None and (type(pre) is not dict or pre.get('schema')!='F0_PRESCORE_JOIN_REF_V1'
            or pre.get('bundle_id')!=bundle or pre.get('md_sha256')!=md
            or not hex64(pre.get('prescore_id')) or not hex64(pre.get('source_fingerprint'))
            or pre.get('authority')!='DERIVED_CANDIDATE_NOT_SOURCE_OF_TRUTH'
            or type(pre.get('assessments')) is not dict
            or set(pre['assessments'])!={'fast','embedding','quality','postscore'}
            or pre['assessments']['quality']!='NOT_RUN' or pre['assessments']['postscore']!='NOT_RUN'):
        raise ValueError('F0_PRESCORE_JOIN_INVALID')
    return pre is not None


def validate_f0_candidate_manifest(ctx,arguments,work,payload,output_type):
    if output_type!='F0CandidateManifest':
        raise ValueError('F0_CANDIDATE_TYPE_INVALID')
    if _exact_executor_denial(payload):
        return dict(domain_outcome='PERMISSION_DENIED',dependency_eligible=False)
    body={k:v for k,v in payload.items() if k!='_tessera_view'}
    receipt=body.get('retrieval_receipt');rows=body.get('summary_candidates');manifest=body.get('candidate_manifest')
    if (set(body)!={'status','summary_candidates','retrieval_receipt','candidate_manifest','_dependencies'}
            or type(rows) is not list or type(receipt) is not dict
            or set(receipt)!={'algorithm','algorithm_version','candidate_budget','candidate_count','coverage','truncated','index'}
            or receipt['coverage'] not in ('MATCH','NO_MATCH','TRUNCATED','UNAVAILABLE')
            or type(manifest) is not dict or manifest!=dict(schema='F0_AUTHORIZED_CANDIDATE_MANIFEST_V1',
                candidates=rows,query=arguments.get('query'),retrieval=receipt)
            or receipt.get('algorithm')!='ORIGINAL_F0_CACHE_AND_AUTHORIZED_RETRIEVAL_FTS'
            or receipt.get('algorithm_version')!='V1'
            or type(receipt.get('candidate_budget')) is not int or not 1<=receipt['candidate_budget']<=250
            or type(receipt.get('candidate_count')) is not int or receipt['candidate_count']!=len(rows)
            or type(receipt.get('truncated')) is not bool or type(body['_dependencies']) is not list):
        raise ValueError('F0_CANDIDATE_MANIFEST_INVALID')
    expected='FOUND' if rows else 'UNAVAILABLE' if receipt['coverage']=='UNAVAILABLE' else 'PARTIAL' if receipt['truncated'] else 'NOT_FOUND'
    if expected!=body['status'] or expected=='NOT_FOUND' and receipt['coverage']!='NO_MATCH':
        raise ValueError('F0_CANDIDATE_COVERAGE_INVALID')
    anchors=[];qualified=[]
    for row in rows:
        if type(row) is not dict or set(row)!={'bundle_id','md_sha256','summary_ref','summary_revision',
                'summary_version_kind','prescore_ref','source_refs'}:
            raise ValueError('F0_CANDIDATE_ENTRY_INVALID')
        qualified.append(_validate_f0_summary_identity(row))
        anchors.extend(_strip_anchor_internals(anchor) for anchor in row['source_refs'])
    if anchors!=body['_dependencies']:
        raise ValueError('F0_CANDIDATE_ANCHOR_SET_INVALID')
    return dict(domain_outcome=expected,dependency_eligible=bool(rows) and all(qualified))


def validate_f0_summary_ref(ctx,arguments,work,payload,output_type):
    if output_type!='F0SummaryRef':
        raise ValueError('F0_SUMMARY_HANDLE_TYPE_INVALID')
    if _exact_executor_denial(payload):
        return dict(domain_outcome='PERMISSION_DENIED',dependency_eligible=False)
    _result_common(payload)
    if payload.get('bundle_id')!=arguments.get('bundle_id'):
        raise ValueError('F0_SUMMARY_REQUEST_OBJECT_MISMATCH')
    if payload.get('status')=='FOUND':
        if (payload.get('output_type')!='F0SummaryRef' or payload.get('reason') is not None
                or payload.get('coverage')!='DERIVED_CONSUMPTION_METADATA_NOT_SOURCE_AUTHORITY'
                or payload.get('source_refs')!=payload['_dependencies'] or
                set(payload)-{'_tessera_view'}!={'status','reason','output_type','bundle_id','md_sha256',
                    'summary_ref','summary_revision','summary_version_kind','prescore_ref','source_refs',
                    'coverage','valid_until_ms','permission_effect','formal_state','_dependencies'}):
            raise ValueError('F0_SUMMARY_HANDLE_INVALID')
        return dict(domain_outcome='FOUND',dependency_eligible=_validate_f0_summary_identity(payload))
    if (payload.get('output_type')!='F0SummaryRefUnavailable'
            or set(payload)-{'_tessera_view'}!={'status','reason','output_type','bundle_id','summary_ref',
                'summary_revision','prescore_ref','source_refs','permission_effect','formal_state','_dependencies'}
            or any(payload[k] is not None for k in ('summary_ref','summary_revision','prescore_ref'))
            or payload['source_refs']!=[]):
        raise ValueError('F0_SUMMARY_HANDLE_WITHHELD_INVALID')
    return validate_r03_raw_result(ctx,arguments,work,dict(payload,mode='SUMMARY',
        output_type='F0ExpandedEvidenceResult'),'F0ExpandedEvidenceResult')


def validate_r03_candidate_result(ctx, arguments, work, payload, output_type):
    """Bound pure reader for the final R03 candidate payload, never a grant."""
    from xcsoa_runtime.context.derived.util import hex64
    if output_type == 'R03CandidateManifest' and _exact_executor_denial(payload):
        return dict(domain_outcome='PERMISSION_DENIED',dependency_eligible=False)
    _result_common(payload)
    outcome = validate_retrieval_outcome(payload.get('retrieval_outcome'))
    rows = payload.get('summary_candidates')
    manifest = payload.get('candidate_manifest')
    receipt = payload.get('retrieval_receipt')
    if (output_type != 'R03CandidateManifest' or payload.get('status') != outcome['status']
            or payload.get('reason') != outcome['safe_reason']
            or type(payload.get('incomplete')) is not bool or type(rows) is not list
            or type(manifest) is not dict or manifest.get('schema') != 'R03_AUTHORIZED_CANDIDATE_MANIFEST_V1'
            or manifest.get('candidates') != rows or type(receipt) is not dict
            or manifest.get('retrieval') != receipt or receipt.get('outcome') != outcome
            or receipt.get('candidate_count') != len(rows)
            or payload.get('mode') not in R03_RETRIEVE_MODES
            or ('page_ref' in arguments and (type(payload.get('candidate_page')) is not dict
                or payload['candidate_page'].get('input_page_ref') != arguments['page_ref'])
                or 'page_ref' not in arguments and manifest.get('query') != arguments.get('query'))
            or receipt.get('algorithm') != 'R03_SEMANTIC_CANDIDATE_DISCOVERY'):
        raise ValueError('R03_CANDIDATE_RESULT_INVALID')
    page = payload.get('candidate_page')
    if page is not None:
        if type(page) is not dict or page.get('input_page_ref') != arguments.get('page_ref'):
            raise ValueError('R03_PAGE_BINDING_INVALID')
        if 'state' in page:
            if (set(page) != {'state','input_page_ref','next_ref'} or page['next_ref'] is not None
                    or page['state'] not in ('EXPIRED','INVALIDATED','STEP_UNCERTAIN','WITHHELD')
                    or page['state'] == 'WITHHELD' and outcome['status'] not in ('REJECTED','INVALIDATED','UNAVAILABLE')
                    or page['state'] != 'WITHHELD' and outcome['safe_reason'] != page['state'] or rows or not payload['incomplete']):
                raise ValueError('R03_PAGE_REFUSAL_INVALID')
        elif (set(page) != {'number','source_version','next_ref','observed','complete','binding','input_page_ref'}
                or not hex64(page['binding']) or type(page['number']) is not int or page['number'] < 1
                or type(page['source_version']) is not int or page['source_version'] < 1
                or type(page['observed']) is not int or page['observed'] < 0 or type(page['complete']) is not bool
                or page['complete'] and page['next_ref'] is not None
                or page['next_ref'] is not None and
                   (type(page['next_ref']) is not str or not page['next_ref'].startswith('r03-candidate-page:'))):
            raise ValueError('R03_PAGE_FACT_INVALID')
    if (outcome['status'] in ('NO_MATCH','REJECTED','INVALIDATED') and rows
            or outcome['status'] == 'FOUND' and not rows
            or outcome['status'] == 'NO_MATCH' and payload['incomplete']):
        raise ValueError('R03_CANDIDATE_OUTCOME_INVALID')
    for row in rows:
        if (type(row) is not dict or not hex64(row.get('bundle_id'))
                or not hex64(row.get('md_sha256')) or not hex64(row.get('source_fingerprint'))
                or type(row.get('thread_id')) is not str or not row['thread_id']
                or type(row.get('candidate_ref')) is not str or not row['candidate_ref'].startswith('r03-candidate:')
                or row.get('summary_ref') != 'F0:'+row['bundle_id']+':'+row['md_sha256']
                or row.get('summary_revision') != 1
                or type(row.get('source_refs')) is not list or not row['source_refs']
                or type(row.get('prescore_ref')) is not dict):
            raise ValueError('R03_CANDIDATE_ENTRY_INVALID')
    return dict(domain_outcome=outcome['status'], dependency_eligible=bool(rows))


def validate_r03_raw_result(ctx, arguments, work, payload, output_type):
    """Finite R03 expansion reader including its unchanged SUMMARY branch.

    Current Source proof and durable result equality remain original Owner
    gates. This reader checks exact shapes/identities without mutating payload.
    """
    from xcsoa_runtime.context.derived.util import digest_bytes, hex64
    if output_type == 'F0ExpandedEvidenceResult' and _exact_executor_denial(payload):
        return dict(domain_outcome='PERMISSION_DENIED',dependency_eligible=False)
    _result_common(payload)
    if output_type != 'F0ExpandedEvidenceResult' or payload.get('mode') not in R03_EXPAND_MODES:
        raise ValueError('R03_EXPANDED_RESULT_INVALID')
    status = payload.get('status')
    if payload['mode'] == 'SUMMARY':
        if status == 'FOUND':
            derived=payload.get('derived')
            if (payload.get('schema') != 'F0_DERIVED_EVIDENCE_BUNDLE_V1'
                    or payload.get('output_type') != 'F0DerivedEvidenceBundleProjection'
                    or type(derived) is not dict or not hex64(derived.get('bundle_id'))
                    or not hex64(derived.get('source_fingerprint'))
                    or derived.get('derivation') != 'DERIVED_SUMMARY_NOT_SOURCE_OF_TRUTH'
                    or type(derived.get('markdown_body')) is not str
                    or digest_bytes(derived['markdown_body'].encode()) != derived.get('md_sha256')
                    or type(derived.get('source_refs')) is not list
                    or type(payload.get('messages')) is not list):
                raise ValueError('R03_SUMMARY_RESULT_INVALID')
            identity=('source_ref','message_ref','message_revision','content_sha256','source_version')
            anchors={tuple(a.get(k) for k in identity) for a in derived['source_refs']}
            dependencies={tuple(a.get(k) for k in identity) for a in payload['_dependencies']}
            if not anchors or not anchors <= dependencies:
                raise ValueError('R03_SUMMARY_SOURCE_INVALID')
            for message in payload['messages']:
                anchor=_exact_message_identity(message)
                if tuple(anchor[k] for k in identity) not in anchors:
                    raise ValueError('R03_SUMMARY_SOURCE_INVALID')
            return dict(domain_outcome=status,dependency_eligible=True)
        negative={'MISSING','UNAVAILABLE','CHALLENGED','INVALID','EXPIRED',
            'BROKEN_FILE_MISSING','BROKEN_HASH_MISMATCH','POLICY_CHANGED','SOURCE_CHANGED',
            'SOURCE_PROOF_INCOMPLETE','SOURCE_PROOF_INVALID','SOURCE_PROOF_REQUIRED','INCOMPLETE',
            'REJECTED','INVALIDATED'}
        reasons={'CACHE_OR_SOURCE_NOT_AUTHORIZED','CACHE_NOT_CURRENT','SUMMARY_UNDER_ACTIVE_CHALLENGE',
            'REBUILD_DID_NOT_PRODUCE_CURRENT_CACHE','PUBLICATION_FENCE_VALIDATION_FAILED',
            'PRESCORE_PUBLICATION_REQUIRED','EXPAND_MESSAGE_BUDGET_EXCEEDED',
            'L1_REBUILD_UNAVAILABLE:L1EvidenceUnavailable','L1_REBUILD_UNAVAILABLE:PermissionError',
            'PENDING_CROSS_OWNER_INTERFACE:SOURCE_EPOCH_FENCE_REQUIRED',
            'CANDIDATE_HANDLE_UNAVAILABLE','CANDIDATE_HANDLE_BINDING_MISMATCH'}
        if (status not in negative or payload.get('reason') not in reasons
                or payload.get('messages') or payload.get('derived')
                or payload.get('output_type') != 'F0ExpandedEvidenceResult'):
            raise ValueError('R03_SUMMARY_NEGATIVE_INVALID')
        return dict(domain_outcome=status,dependency_eligible=False)
    outcome=validate_retrieval_outcome(payload.get('retrieval_outcome'))
    if (status not in {'SUCCESS','NO_MATCH','INCOMPLETE','UNAVAILABLE','AMBIGUOUS','REJECTED','INVALIDATED'}
            or outcome['status'] != ('FOUND' if status=='SUCCESS' else status)
            or payload.get('reason') != outcome['safe_reason']
            or payload.get('output_type') != 'F0ExpandedEvidenceResult'
            or type(payload.get('messages')) is not list
            or type(payload.get('source_receipts')) is not list):
        raise ValueError('R03_RAW_RESULT_INVALID')
    origin=payload.get('raw_origin');messages=payload['messages'];page=payload.get('raw_page')
    if origin is None:
        if (status in ('SUCCESS','NO_MATCH') or messages or payload.get('bundle_id') is not None
                or page is not None or payload.get('raw_read_receipt') is not None):
            raise ValueError('R03_RAW_WITHHELD_INVALID')
        return dict(domain_outcome=status,dependency_eligible=False)
    validate_raw_origin(origin)
    if (status not in ('SUCCESS','NO_MATCH','INCOMPLETE')
            or origin['binding_ref'] != retrieval_handle_binding(ctx,work)
            or payload.get('bundle_id') != origin['bundle_id']
            or payload.get('thread_id') != origin['thread_id']
            or type(page) is not dict or type(page.get('has_more')) is not bool
            or type(page.get('source_version')) is not int
            or page.get('scope') not in ('THREAD_START','THREAD_SUFFIX')
            or status=='SUCCESS' and (not messages or page['has_more'])
            or status=='NO_MATCH' and (messages or page['has_more'])
            or status=='INCOMPLETE' and (not messages or not page['has_more'])
            or page['has_more'] and (type(page.get('next_page_ref')) is not str
                or not page['next_page_ref'].startswith('r03-raw-page:'))
            or not page['has_more'] and page.get('next_page_ref') is not None):
        raise ValueError('R03_RAW_PAGE_INVALID')
    anchors=[_exact_message_identity(m) for m in messages]
    if (anchors != origin['source_refs'] or any(m['thread_id']!=origin['thread_id']
            or m['source_version']!=page['source_version'] for m in messages)):
        raise ValueError('R03_RAW_SOURCE_INVALID')
    receipt=payload.get('raw_read_receipt')
    if (type(receipt) is not dict or receipt.get('row_count') != len(messages)
            or receipt.get('body_read') is not bool(messages)
            or receipt.get('source_version') != page['source_version']
            or receipt.get('cost_cut') != 'PRE_SOURCE_SEAL'
            or receipt.get('actual_cost') != outcome['actual_cost']
            or receipt.get('owner_ref') != 'L1ReceiptAuthority'):
        raise ValueError('R03_RAW_READ_RECEIPT_INVALID')
    return dict(domain_outcome=status,dependency_eligible=bool(messages))

_SAFE_RETRIEVAL_REASONS = frozenset({
    'SOURCE_REVISION_CHANGED_DURING_ENUMERATION', 'SOURCE_INDEX_INCOMPLETE',
    'SOURCE_ENUMERATION_INCOMPLETE', 'CANDIDATE_ENUMERATION_TIMEOUT',
    'CANDIDATE_ENUMERATION_BUDGET_EXHAUSTED', 'INDEX_LAG',
    'SCAN_BUDGET_EXCEEDED', 'SOURCE_METADATA_SCAN_BUDGET',
    'ORIGINAL_SOURCE_REFRESH_UNAVAILABLE', 'SHARED_SCAN_BUDGET_EXHAUSTED',
    'ACTIVE_GENERATION_CHANGED', 'AUTHORIZED_SOURCE_SCAN_BUDGET',
    'DENSE_CHANNEL_UNAVAILABLE', 'DENSE_RESPONSE_UNQUALIFIED',
    'DENSE_PROFILE_UNQUALIFIED', 'DENSE_UNAVAILABLE',
    'F0_QUERY_SUBMISSION_BOUNDARY_REQUIRED', 'INDEX_UNAVAILABLE',
    'EMBEDDING_NOT_ACTIVE', 'EMBEDDING_NOT_READY',
})


def _public_index_receipt(index):
    """Preserve original channel/cost facts, never a free-form exception."""
    if index is None:
        return None
    allowed = {'status', 'reason', 'safe_reason', 'retry', 'enumeration_state',
        'channels', 'ranking', 'coverage', 'embedding_status', 'degradation',
        'chunk_generation_id', 'vector_generation_id', 'embedding_profile_id'}
    def scrub(value):
        if isinstance(value, dict):
            return {key: (item if type(item) is str and item in _SAFE_RETRIEVAL_REASONS else
                    'CHANNEL_DETAIL_UNAVAILABLE') if key in ('reason', 'safe_reason', 'dense_fallback_reason') and item is not None
                else scrub(item) for key, item in value.items()
                if key not in ('error', 'exception', 'diagnostic', 'diagnostic_text')}
        if isinstance(value, (list, tuple)):
            return [scrub(item) for item in value]
        return value
    return scrub({key: value for key, value in index.items() if key in allowed})


def _strip_anchor_internals(anchor):
    return {k: v for k, v in anchor.items() if k not in ('author_id', 'source_receipt_id')}


def _serialize_receipt(receipt):
    from .resource_evidence import OriginalParentReceiptTransport
    if type(receipt) is OriginalParentReceiptTransport:
        # The original L1 handle is a property on this transport. Its private
        # serialized anchor is not an additional model-visible receipt field.
        return dict(receipt_id=receipt.receipt_id)
    if is_dataclass(receipt):
        raw = asdict(receipt)
    elif isinstance(receipt, dict):
        raw = dict(receipt)
    else:
        return dict(receipt_id=str(getattr(receipt, 'receipt_id', '') or receipt))
    return {
        k: v
        for k, v in raw.items()
        if k != 'issuer' and (v is None or isinstance(v, (str, int, float, bool)))
    }


def _reject_forbidden_model_arguments(arguments):
    if type(arguments) is not dict:
        raise ValueError('R03_ARGUMENTS_DICT_REQUIRED')
    for key in arguments:
        if key in R03_FORBIDDEN_MODEL_ARGUMENTS:
            raise ValueError('R03_FORBIDDEN_MODEL_ARGUMENT:' + str(key))


def _parse_bounded_budget(raw_budget, *, default_value, host_max):
    if raw_budget is None:
        requested = default_value
    elif type(raw_budget) is int:
        requested = raw_budget
    elif type(raw_budget) is str and 1 <= len(raw_budget) <= 12 and raw_budget.isascii() and raw_budget.isdecimal():
        requested = int(raw_budget)
    else:
        raise ValueError('R03_BUDGET_INVALID')
    if requested < 1:
        raise ValueError('R03_BUDGET_INVALID')
    effective = min(requested, host_max)
    return requested, effective, requested > host_max


class _BaseF0HostPort:
    def __init__(self, service, *, authorization_for, require_context, clock_ms,
                 seal_result=None, scope_dependency_for=None):
        if (not callable(authorization_for) or not callable(require_context)
                or not callable(clock_ms)
                or (seal_result is not None and not callable(seal_result))
                or (scope_dependency_for is not None and not callable(scope_dependency_for))):
            raise ValueError('ORIGINAL_F0_HOST_PORTS_AND_BUDGET_REQUIRED')
        self.service = service
        self.authorization_for = authorization_for
        self.require_context = require_context
        self.clock_ms = clock_ms
        self.seal_result = seal_result
        self.scope_dependency_for = scope_dependency_for

    def _seal(self, ctx, payload):
        self.require_context(ctx)
        return self.seal_result(ctx, payload) if self.seal_result is not None else payload

    def _fallback_scope_dependencies(self, ctx):
        if self.scope_dependency_for is None:
            return []
        deps = self.scope_dependency_for(ctx)
        return [_strip_anchor_internals(dict(x)) for x in deps]

    @staticmethod
    def _collect_candidates(result, *, include_thread_id=False):
        candidates = []
        anchors = []
        for projection in result:
            bundle = projection.bundle
            cached = projection.cache_result
            live_anchors = getattr(projection, 'live_source_anchors', None)
            source_anchors = ([dict(a) for a in live_anchors]
                              if live_anchors
                              else [dict(item.anchor()) for item in bundle.items])
            anchors.extend(source_anchors)
            # The content-addressed immutable Summary reference has one version.
            # CURRENT and trusted PreScore still belong to original F0.
            entry = dict(
                summary_ref='F0:' + bundle.bundle_id + ':' + cached.md_sha256,
                summary_revision=1,
                summary_version_kind='CONTENT_SHA256_IDENTITY',
                bundle_id=bundle.bundle_id,
                md_sha256=cached.md_sha256,
                prescore_ref=projection.prescore_reference(),
                source_refs=source_anchors,
            )
            if include_thread_id:
                entry['thread_id'] = bundle.thread_id
            candidates.append(entry)
        return candidates, anchors

    def _reverify_anchors(self, authorization, ctx, anchors):
        if not anchors:
            self.require_context(ctx)
            return
        msg_refs = tuple(anchor['message_ref'] for anchor in anchors)
        anchor_tuple = tuple(anchors)
        with open_publication_fence(authorization, ctx.member_id, ctx.conversation_ref,
                msg_refs, anchor_tuple):
            if (authorization.authorize_scope(ctx.member_id, ctx.conversation_ref) is not True
                    or authorization.authorize_sources(
                        ctx.member_id,
                        ctx.conversation_ref,
                        msg_refs,
                        anchors=anchor_tuple,
                    ) is not True):
                raise PermissionError('F0_SEARCH_SOURCE_AUTHORIZATION_REVOKED')
        self.require_context(ctx)


class OriginalF0SearchPort(_BaseF0HostPort):
    def __init__(self, service, *, authorization_for, require_context, clock_ms, limit=5, scan_budget=32):
        super().__init__(service, authorization_for=authorization_for,
            require_context=require_context, clock_ms=clock_ms)
        if type(limit) is not int or not 1 <= limit <= 250 or type(scan_budget) is not int or not 1 <= scan_budget <= 250:
            raise ValueError('ORIGINAL_F0_HOST_PORTS_AND_BUDGET_REQUIRED')
        self.limit = limit
        self.scan_budget = scan_budget

    def __call__(self, ctx, arguments, work):
        if type(arguments) is not dict or set(arguments) != {'query'}:
            raise ValueError('F0_SEARCH_ARGUMENTS_REQUIRED')
        self.require_context(ctx)
        authorization = self.authorization_for(ctx)
        result = self.service.search(authorization, subject=ctx.member_id,
            scope_ref=ctx.conversation_ref, query=arguments['query'], now_ms=self.clock_ms(),
            limit=self.limit, scan_budget=self.scan_budget)
        index = getattr(result, 'retrieval_receipt', None)
        candidates, anchors = self._collect_candidates(result, include_thread_id=False)
        receipt = dict(algorithm='ORIGINAL_F0_CACHE_AND_AUTHORIZED_RETRIEVAL_FTS',
            algorithm_version='V1', candidate_budget=self.scan_budget, candidate_count=len(candidates),
            coverage=result.status, truncated=result.truncated, index=index)
        payload = dict(
            status=('FOUND' if candidates else 'UNAVAILABLE'
                if result.status == 'UNAVAILABLE' else 'PARTIAL' if result.truncated else 'NOT_FOUND'),
            summary_candidates=candidates, retrieval_receipt=receipt,
            candidate_manifest=dict(schema='F0_AUTHORIZED_CANDIDATE_MANIFEST_V1',
                candidates=candidates, query=arguments['query'], retrieval=receipt),
            _dependencies=[_strip_anchor_internals(anchor) for anchor in anchors])
        self._reverify_anchors(authorization, ctx, anchors)
        return payload


class OriginalF0RetrievePort(_BaseF0HostPort):
    """Zero-closure host adapter wiring `tool-retrieve` to DerivedEvidenceService.retrieve."""

    def __init__(self, service, *, authorization_for, require_context, clock_ms,
                 seal_result=None, allow_rebuild=False):
        if type(allow_rebuild) is not bool:
            raise ValueError('ALLOW_REBUILD_BOOL_REQUIRED')
        super().__init__(service, authorization_for=authorization_for,
            require_context=require_context, clock_ms=clock_ms, seal_result=seal_result)
        self.allow_rebuild = allow_rebuild

    def call(self, ctx, arguments, work):
        if (type(arguments) is not dict or not arguments
                or not set(arguments) <= {'bundle_id', 'thread_ref'}
                or type(arguments.get('bundle_id')) is not str or not arguments['bundle_id']):
            raise ValueError('F0_RETRIEVE_ARGUMENTS_REQUIRED')
        thread_ref = arguments.get('thread_ref')
        if thread_ref is not None and (type(thread_ref) is not str or not thread_ref):
            raise ValueError('F0_RETRIEVE_THREAD_REF_INVALID')
        self.require_context(ctx)
        authorization = self.authorization_for(ctx)
        retrieval = self.service.retrieve(
            authorization, subject=ctx.member_id, scope_ref=ctx.conversation_ref,
            bundle_id=arguments['bundle_id'], now_ms=self.clock_ms(),
            allow_rebuild=self.allow_rebuild, thread_ref=thread_ref)
        if retrieval.projection is None:
            payload = dict(
                status=retrieval.status, reason=retrieval.reason,
                output_type='F0DerivedEvidenceBundleUnavailable',
                bundle_id=arguments['bundle_id'],
                permission_effect='NONE', formal_state='NOT_APPLIED',
                _dependencies=[])
            return self._seal(ctx, payload)
        payload = retrieval.projection.tool_result()
        payload['_dependencies'] = [_strip_anchor_internals(a) for a in payload.get('_dependencies', ())]
        return self._seal(ctx, payload)


class OriginalF0RawExpansionPort(_BaseF0HostPort):
    """Zero-closure host adapter wiring `tool-raw` to DerivedEvidenceService.expand_raw."""

    def call(self, ctx, arguments, work):
        if (type(arguments) is not dict or not arguments
                or not set(arguments) <= {'bundle_id', 'thread_id', 'challenge_id'}
                or type(arguments.get('bundle_id')) is not str or not arguments['bundle_id']
                or type(arguments.get('thread_id')) is not str or not arguments['thread_id']):
            raise ValueError('F0_RAW_EXPANSION_ARGUMENTS_REQUIRED')
        challenge_id = arguments.get('challenge_id')
        if challenge_id is not None and (type(challenge_id) is not str or not challenge_id):
            raise ValueError('F0_RAW_CHALLENGE_ID_INVALID')
        self.require_context(ctx)
        authorization = self.authorization_for(ctx)
        req = RawExpansionRequest(
            scope_ref=ctx.conversation_ref, bundle_id=arguments['bundle_id'],
            thread_id=arguments['thread_id'], subject=ctx.member_id,
            challenge_id=challenge_id)
        expanded = self.service.expand_raw(authorization, req, self.clock_ms())
        deps = [_strip_anchor_internals(msg.anchor()) for msg in expanded.messages]
        messages = [dict(anchor, content=msg.text, thread_id=msg.thread_id, occurred_at_ms=msg.created_at_ms)
            for msg, anchor in zip(expanded.messages, deps)]
        payload = dict(
            status=expanded.status,
            reason=expanded.safe_reason,
            retrieval_outcome=expanded.outcome,
            output_type='F0RawExpansionResult',
            bundle_id=expanded.bundle_id,
            thread_id=expanded.thread_id,
            challenge_state=expanded.challenge_state,
            messages=messages,
            source_receipts=[_serialize_receipt(r) for r in expanded.source_receipts],
            _dependencies=deps,
            permission_effect='NONE',
            formal_state='NOT_APPLIED',
        )
        return self._seal(ctx, payload)


class R03RetrieveCandidatesPort(_BaseF0HostPort):
    """R03 semantic candidate discovery adapter over Original F0 search.

    Model supplies only query/hints/mode/budget; Host injects subject,
    conversation scope, authorization, and clamps budget to server caps.
    """

    def __init__(self, service, *, authorization_for, require_context, clock_ms,
                 limit=5, scan_budget=32, max_limit=20, max_scan_budget=64,
                 seal_result=None, scope_dependency_for=None):
        super().__init__(service, authorization_for=authorization_for,
            require_context=require_context, clock_ms=clock_ms,
            seal_result=seal_result, scope_dependency_for=scope_dependency_for)
        if (any(type(v) is not int or v < 1 for v in (limit, scan_budget, max_limit, max_scan_budget))
                or limit > max_limit or max_limit > 250
                or scan_budget > max_scan_budget or max_scan_budget > 250):
            raise ValueError('R03_RETRIEVE_HOST_BUDGET_INVALID')
        self.limit = limit
        self.scan_budget = scan_budget
        self.max_limit = max_limit
        self.max_scan_budget = max_scan_budget
        self._pages = OrderedDict()
        self._pages_lock = threading.RLock()

    def _page_source(self):
        index = getattr(self.service, 'retrieval_index', None)
        port = getattr(index, 'authorized_candidate_port', None)
        enumerator = getattr(port, '_record_enumerator', None)
        return index, getattr(enumerator, 'current_cut', None)

    def _cursor_binding(self, ctx, work, args, reads, cut):
        from xcsoa_runtime.context.derived.util import digest_value
        index,_ = self._page_source()
        with index.store.measured_search(self.scan_budget):
            active = dict(index.store._active())
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        publication = getattr(current_source_read_meter(), "published_retrieval", None)
        extra = {}
        if publication is not None:
            extra["published"] = sorted((ref, publication.digests[ref]) for ref in publication.message_refs())
        return digest_value(dict(work_scope=retrieval_handle_binding(ctx,work), **extra,
            args=args, ranking=R03_MODE_RANKING[args.get('mode','CANDIDATE_SCAN')],
            profile=index.embedding_profile_id, generation=active,
            budget=list(reads.retrieval_account), source_cut=cut))

    def _require_committed_page(self, ctx, work, reads, expected_hash):
        from xcsoa_runtime.workspace.storage import digest
        for observation in reversed(work.get('observations', ())):
            if (observation.get('work_id') == work['id'] and observation.get('revision') == work['revision']
                    and observation.get('output_type') == 'R03CandidateManifest'
                    and observation.get('assessment') is not None
                    and digest({k:v for k,v in observation['result'].items() if k != '_tessera_view'}) == expected_hash):
                anchors = [anchor for candidate in observation['result']['summary_candidates']
                           for anchor in candidate['source_refs']]
                def authorize_material():
                    auth = self.authorization_for(ctx)
                    self.service._require_scope(auth,ctx.member_id,ctx.conversation_ref)
                    self._reverify_anchors(auth,ctx,anchors)
                if reads.retrieval_executor.validate_observation(ctx,work,observation,
                        authorize_material=authorize_material) is True:
                    return
        raise ValueError('STEP_UNCERTAIN')

    def next_page(self, ctx, arguments, work):
        if (set(arguments) != {'page_ref','budget'} or type(arguments['page_ref']) is not str
                or not arguments['page_ref'].startswith('r03-candidate-page:')):
            raise ValueError('R03_CANDIDATE_PAGE_ARGUMENTS_REQUIRED')
        try:
            return self._page_call(ctx, arguments, work, token=arguments['page_ref'])
        except ValueError as exc:
            reason = str(exc)
            if reason not in ('INVALIDATED','EXPIRED','STEP_UNCERTAIN'):
                raise
            status = 'INCOMPLETE' if reason == 'STEP_UNCERTAIN' else 'INVALIDATED'
            outcome = retrieval_outcome(status,reason,channel='SOURCE_PAGE')
            receipt = dict(algorithm='R03_SEMANTIC_CANDIDATE_DISCOVERY',
                candidate_count=0,outcome=outcome)
            return self._seal(ctx,dict(status=status,reason=reason,incomplete=True,
                mode='CANDIDATE_SCAN', retrieval_outcome=outcome, summary_candidates=[],
                candidate_page=dict(state=reason,input_page_ref=arguments['page_ref'],next_ref=None),
                candidate_manifest=dict(schema='R03_AUTHORIZED_CANDIDATE_MANIFEST_V1',
                    candidates=[],retrieval=receipt), retrieval_receipt=receipt,
                _dependencies=self._fallback_scope_dependencies(ctx),permission_effect='NONE',
                formal_state='NOT_APPLIED'))

    def _page_call(self, ctx, arguments, work, *, token=None):
        from xcsoa_runtime.context.derived.retrieval_f0 import CANDIDATE_PAGE
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        self.require_context(ctx)
        reads = current_source_read_meter()
        index,version = self._page_source()
        auth = self.authorization_for(ctx)
        self.service._require_scope(auth,ctx.member_id,ctx.conversation_ref)
        if not callable(version) or not getattr(reads, 'retrieval_account', None):
            if token is None:
                return self._call(ctx, arguments, work)
            raise ValueError('EXPIRED')
        # authorization_for(ctx) has just been admitted by the live host. It
        # may wrap ctx in its own current M03 fence; the locator never supplies it.
        source_ctx = getattr(auth, 'context', None) or ctx
        now = time.monotonic()
        with self._pages_lock:
            page = self._pages.get(token) if token is not None else None
            if token is not None and (page is None or now >= page['expiry']):
                raise ValueError('EXPIRED')
            args = dict(page['arguments']) if page else dict(arguments)
            if page and arguments['budget'] != args.get('budget'):
                raise ValueError('INVALIDATED')
            cut = version(source_ctx)
            binding = self._cursor_binding(ctx,work,args,reads,cut)
            if page and binding != page['binding']:
                raise ValueError('INVALIDATED')
            if page:
                self._require_committed_page(ctx,work,reads,page['issuer_hash'])
                # The original descriptor consumer may renew its M03 fence
                # while revalidating the committed result.
                source_ctx = getattr(auth, 'context', None) or ctx
            if page and page['state'] == 'RUNNING':
                raise ValueError('STEP_UNCERTAIN')
            if page and page['state'] == 'DONE':
                # Current auth independently revalidates each material
                # dependency before the same immutable page fact can be replayed.
                self._require_committed_page(ctx,work,reads,page['result_hash'])
                source_ctx = getattr(auth, 'context', None) or ctx
                result = deepcopy(page['result'])
                anchors = [a for candidate in result['summary_candidates'] for a in candidate['source_refs']]
                self._reverify_anchors(auth,ctx,anchors)
                if version(source_ctx) != cut:
                    raise ValueError('INVALIDATED')
                result.pop('_tessera_view', None)
                return self._seal(ctx, result)
            if page:
                page['state'] = 'RUNNING'
            walk = dict(continuation=page['continuation'] if page else None, cut=cut)
        active = CANDIDATE_PAGE.set(walk)
        try:
            with index.authorized_candidate_port._record_enumerator.use_current(source_ctx):
                payload = self._call(ctx, args, work)
            if version(source_ctx) != cut or self._cursor_binding(ctx,work,args,reads,cut) != binding:
                raise ValueError('INVALIDATED')
            if 'result_cut' not in walk:
                if payload['status'] in ('REJECTED','INVALIDATED','UNAVAILABLE'):
                    payload.pop('_tessera_view',None)
                    payload['candidate_page'] = dict(state='WITHHELD', input_page_ref=token,next_ref=None)
                    payload['incomplete'] = True
                    return self._seal(ctx,payload)
                raise ValueError('STEP_UNCERTAIN')
            with self._pages_lock:
                next_ref = None
                page_no = page['number'] if page else 1
                if walk.get('next_token') is not None:
                    next_ref = 'r03-candidate-page:' + uuid.uuid4().hex
                    self._pages[next_ref] = dict(arguments=args, binding=binding,
                        continuation=walk['next_token'], number=page_no+1,
                        expiry=page['expiry'] if page else now+60, state='NEW')
                    while len(self._pages) > 256:
                        self._pages.popitem(last=False)
                payload.pop('_tessera_view',None)
                payload['candidate_page'] = dict(number=page_no, source_version=cut,
                    next_ref=next_ref, observed=walk['observed'], complete=walk['complete'],
                    binding=binding, input_page_ref=token)
                payload = self._seal(ctx,payload)
                from xcsoa_runtime.workspace.storage import digest
                fact_hash = digest({k:v for k,v in payload.items() if k != '_tessera_view'})
                if next_ref is not None:
                    self._pages[next_ref]['issuer_hash'] = fact_hash
                if page:
                    page.update(state='DONE',result=deepcopy(payload),result_hash=fact_hash)
                return payload
        finally:
            CANDIDATE_PAGE.reset(active)

    def call(self, ctx, arguments, work):
        if work and arguments.get('mode','CANDIDATE_SCAN') != 'SUMMARY_FIRST':
            return self._page_call(ctx,arguments,work)
        return self._call(ctx,arguments,work)

    def _call(self, ctx, arguments, work):
        _reject_forbidden_model_arguments(arguments)
        allowed_keys = {'query', 'mode', 'budget', 'hints'}
        if not set(arguments) <= allowed_keys or type(arguments.get('query')) is not str or not 1 <= len(arguments['query']) <= 256:
            raise ValueError('R03_RETRIEVE_CANDIDATES_ARGUMENTS_REQUIRED')
        mode = arguments.get('mode', 'CANDIDATE_SCAN')
        if mode not in R03_RETRIEVE_MODES:
            raise ValueError('R03_RETRIEVE_MODE_INVALID')
        hints = arguments.get('hints')
        if hints is not None and (type(hints) is not str or not 1 <= len(hints) <= 256):
            raise ValueError('R03_HINTS_INVALID')
        req_limit, eff_limit, clamped = _parse_bounded_budget(
            arguments.get('budget'), default_value=self.limit, host_max=self.max_limit)
        eff_scan = max(self.scan_budget, eff_limit) if not clamped else self.max_scan_budget
        eff_scan = min(eff_scan, self.max_scan_budget)

        ranking = R03_MODE_RANKING.get(mode)
        mode_downgraded = False
        mode_downgrade_reason = None
        mode_effective = mode
        if ranking is None:
            # Honest narrowing: the mode is accepted by the tool contract but
            # has no implementation, so the call runs the baseline strategy and
            # says so instead of pretending the mode changed anything.
            mode_downgraded = True
            mode_downgrade_reason = R03_UNIMPLEMENTED_MODES.get(mode, 'MODE_NOT_IMPLEMENTED')
            mode_effective = 'CANDIDATE_SCAN'
            ranking = RANKING_LEXICAL_THEN_DENSE
        # Hints are a SEPARATE lexical channel: the primary query keeps its own
        # Top-K and the hint query may only add rows. Appending them to one AND
        # query is forbidden because LEX_V1 ANDs every bigram and the hint would
        # silently remove legitimate matches.
        effective_query = arguments['query']
        self.require_context(ctx)
        # The original standalone metadata caller has no Work and cannot issue
        # an expansion capability. A sealed/registered consumer, or any
        # non-empty Work, must satisfy the full handle binding before search.
        standalone=(type(work) is dict and not work and self.seal_result is None)
        if not standalone:retrieval_handle_binding(ctx,work)
        authorization = self.authorization_for(ctx)
        material_scope = {key: tuple(work[key])
            for key in ('required_message_refs', 'required_resource_keys') if work.get(key)}
        try:
            result = self.service.search(authorization, subject=ctx.member_id,
                scope_ref=ctx.conversation_ref, query=effective_query,
                now_ms=self.clock_ms(), limit=eff_limit, scan_budget=eff_scan,
                ranking=ranking, secondary_query=hints,
                summary_first=(mode == 'SUMMARY_FIRST'), **material_scope)
        except Exception as exc:
            # Terminal error projection: there is no retry, fallback read,
            # zeroed budget, or exception text at this boundary.
            result = failed_search_result(exc)
        index = _public_index_receipt(getattr(result, 'retrieval_receipt', None))
        index_status = index.get('status') if isinstance(index, dict) else None
        index_reason = index.get('reason') if isinstance(index, dict) else None
        candidates, anchors = self._collect_candidates(result, include_thread_id=True)
        incomplete = bool(result.truncated or index_status == 'INCOMPLETE')
        outcome = getattr(result, 'retrieval_outcome', None)
        if outcome is not None:
            validate_retrieval_outcome(outcome)
            status, reason = outcome['status'], outcome['safe_reason']
            if status in ('REJECTED', 'INVALIDATED'):
                # A forbidden or invalidated channel must never publish rows
                # left over from an earlier phase of the same operation.
                candidates, anchors = [], []
        elif result.status == 'UNAVAILABLE':
            status = 'UNAVAILABLE'
            reason = index_reason or 'RETRIEVAL_UNAVAILABLE'
        elif incomplete:
            status = 'INCOMPLETE'
            reason = index_reason or 'RETRIEVAL_INCOMPLETE'
        elif candidates:
            status = 'FOUND'
            reason = None
        else:
            status = 'NO_MATCH'
            reason = 'NO_AUTHORIZED_CANDIDATES'
        if outcome is None:
            outcome = retrieval_outcome(status, reason or 'MATCHED_CURRENT_SOURCES')

        for candidate, projection in zip(candidates, result):
            if not standalone:
                candidate['candidate_ref'] = self.service.issue_candidate_handle(ctx, work, projection)
            candidate['source_fingerprint'] = projection.bundle.source_fingerprint

        hints_consumed = bool(hints and isinstance(index, dict) and
            'LEXICAL_SECONDARY' in index.get('channels', ()))
        receipt = dict(
            algorithm='R03_SEMANTIC_CANDIDATE_DISCOVERY',
            algorithm_version='W9_V2',
            mode=mode,
            mode_effective=mode_effective,
            mode_downgraded=mode_downgraded,
            mode_downgrade_reason=mode_downgrade_reason,
            hints_consumed=hints_consumed,
            hints_usage=('SECONDARY_LEXICAL_UNION' if hints_consumed else 'NONE'),
            summary_first_used=bool(getattr(result, 'summary_first_used', False)),
            summary_first_reason=getattr(result, 'summary_first_reason', None),
            ranking=('SUMMARY_CACHE' if getattr(result, 'summary_first_used', False)
                     else index.get('ranking') if isinstance(index, dict) else None),
            coverage_index=(index.get('coverage') if isinstance(index, dict) else None),
            candidate_budget=eff_scan,
            candidate_count=len(candidates),
            coverage=('SUMMARY_CACHE' if getattr(result, 'summary_first_used', False)
                      else 'INCOMPLETE' if incomplete else result.status),
            truncated=bool(result.truncated),
            index=index,
            outcome=outcome,
            server_budget=dict(
                requested_limit=req_limit,
                effective_limit=eff_limit,
                effective_scan_budget=eff_scan,
                budget_clamped=clamped,
            ),
        )
        deps = ([_strip_anchor_internals(anchor) for anchor in anchors]
                if anchors else self._fallback_scope_dependencies(ctx))
        payload = dict(
            status=status,
            reason=reason,
            retrieval_outcome=outcome,
            incomplete=incomplete,
            mode=mode,
            mode_effective=mode_effective,
            mode_downgraded=mode_downgraded,
            hints=hints,
            hints_consumed=hints_consumed,
            summary_candidates=candidates,
            retrieval_receipt=receipt,
            candidate_manifest=dict(
                schema=('R03_STANDALONE_LOCATOR_REPORT_V1' if standalone else 'R03_AUTHORIZED_CANDIDATE_MANIFEST_V1'),
                candidates=candidates,
                query=effective_query,
                hints=hints,
                mode=mode,
                mode_effective=mode_effective,
                retrieval=receipt,
            ),
            _dependencies=deps,
            permission_effect='NONE',
            formal_state='NOT_APPLIED',
        )
        self._reverify_anchors(authorization, ctx, anchors)
        return self._seal(ctx, payload)


class R03ExpandEvidencePort(_BaseF0HostPort):
    """R03 semantic evidence expansion adapter (SUMMARY or RAW bounded window).

    Model supplies only legal handles (`bundle_id`, `thread_ref`), desired `mode`
    (`SUMMARY` | `RAW`), optional bounded `budget`, and optional `challenge_id`/`hints`.
    Host strictly injects member/scope/authorization, enforces thread/bundle
    binding, clamps budget, and re-verifies ACL/source freshness.
    """

    def __init__(self, service, *, authorization_for, require_context, clock_ms,
                 seal_result=None, allow_rebuild=False, max_messages=8,
                 scope_dependency_for=None):
        if type(allow_rebuild) is not bool or type(max_messages) is not int or not 1 <= max_messages <= 64:
            raise ValueError('R03_EXPAND_HOST_CONFIG_INVALID')
        super().__init__(service, authorization_for=authorization_for,
            require_context=require_context, clock_ms=clock_ms,
            seal_result=seal_result, scope_dependency_for=scope_dependency_for)
        self.allow_rebuild = allow_rebuild
        self.max_messages = max_messages
        self._raw_pages = OrderedDict()
        self._raw_pages_lock = threading.RLock()

    def call(self, ctx, arguments, work):
        _reject_forbidden_model_arguments(arguments)
        allowed_keys = {'bundle_id', 'candidate_ref', 'thread_ref', 'thread_id', 'mode', 'budget', 'challenge_id', 'hints'}
        locator = arguments.get('bundle_id', arguments.get('candidate_ref'))
        if (not set(arguments) <= allowed_keys or type(locator) is not str or not locator
                or ('bundle_id' in arguments) == ('candidate_ref' in arguments)):
            raise ValueError('R03_EXPAND_ARGUMENTS_REQUIRED')
        bundle_id = arguments.get('bundle_id')
        thread_ref = arguments.get('thread_ref')
        thread_id_alias = arguments.get('thread_id')
        if thread_ref is not None and (type(thread_ref) is not str or not thread_ref):
            raise ValueError('R03_EXPAND_THREAD_REF_INVALID')
        if thread_id_alias is not None and (type(thread_id_alias) is not str or not thread_id_alias):
            raise ValueError('R03_EXPAND_THREAD_REF_INVALID')
        if thread_ref is not None and thread_id_alias is not None and thread_ref != thread_id_alias:
            raise ValueError('R03_HANDLE_THREAD_MISMATCH')
        resolved_thread = thread_ref if thread_ref is not None else thread_id_alias
        mode = arguments.get('mode', 'SUMMARY')
        if mode not in R03_EXPAND_MODES:
            raise ValueError('R03_EXPAND_MODE_INVALID')
        challenge_id = arguments.get('challenge_id')
        if challenge_id is not None and (type(challenge_id) is not str or not challenge_id):
            raise ValueError('R03_CHALLENGE_ID_INVALID')
        hints = arguments.get('hints')
        if hints is not None and (type(hints) is not str or not 1 <= len(hints) <= 256):
            raise ValueError('R03_HINTS_INVALID')
        req_budget, eff_budget, clamped = _parse_bounded_budget(
            arguments.get('budget'), default_value=self.max_messages, host_max=self.max_messages)
        budget_info = dict(requested=req_budget, effective=eff_budget, clamped=clamped)

        self.require_context(ctx)
        authorization = self.authorization_for(ctx)
        issued = None
        if 'candidate_ref' in arguments:
            try:
                issued = self.service.resolve_candidate_handle(ctx, work,
                    arguments['candidate_ref'], resolved_thread)
                bundle_id = issued['bundle_id']
            except Exception as exc:
                return self._failure(ctx, exc, mode=mode, thread_id=resolved_thread,
                    budget_info=budget_info)

        if mode == 'SUMMARY':
            retrieval = self.service.retrieve(
                authorization, subject=ctx.member_id, scope_ref=ctx.conversation_ref,
                bundle_id=bundle_id, now_ms=self.clock_ms(),
                allow_rebuild=self.allow_rebuild, thread_ref=resolved_thread)
            if retrieval.projection is None:
                payload = dict(
                    status=retrieval.status, reason=retrieval.reason, mode='SUMMARY',
                    output_type='F0ExpandedEvidenceResult', bundle_id=bundle_id,
                    thread_id=resolved_thread, server_budget=budget_info,
                    permission_effect='NONE', formal_state='NOT_APPLIED',
                    _dependencies=self._fallback_scope_dependencies(ctx),
                )
                return self._seal(ctx, payload)
            if resolved_thread is not None and retrieval.bundle.thread_id != resolved_thread:
                raise ValueError('R03_HANDLE_THREAD_MISMATCH')
            payload = retrieval.projection.tool_result()
            if len(payload.get('messages', ())) > eff_budget:
                return self._seal(ctx, dict(
                    status='INCOMPLETE', reason='EXPAND_MESSAGE_BUDGET_EXCEEDED', mode='SUMMARY',
                    output_type='F0ExpandedEvidenceResult', bundle_id=bundle_id,
                    thread_id=retrieval.bundle.thread_id, server_budget=budget_info,
                    permission_effect='NONE', formal_state='NOT_APPLIED',
                    _dependencies=[_strip_anchor_internals(a) for a in payload.get('_dependencies', ())]
                    or self._fallback_scope_dependencies(ctx),
                ))
            # R03 handles bind the original bundle's canonical group key. A
            # top-level message has no Feishu thread_id; preserve that fact
            # while providing the original grouped locator to its consumer.
            for message in payload["messages"]:
                if message["thread_id"] is None:
                    message["platform_thread_id"] = None
                    message["thread_id"] = message["root_id"] or message["message_ref"]
            payload['mode'] = 'SUMMARY'
            payload['thread_id'] = retrieval.bundle.thread_id
            payload['server_budget'] = budget_info
            payload['reverified_at_ms'] = self.clock_ms()
            payload['_dependencies'] = [_strip_anchor_internals(a) for a in payload.get('_dependencies', ())]
            return self._seal(ctx, payload)

        # A bundle locator is checked against the current original relation.
        # An opaque candidate handle additionally pins its original work/cut.
        if not resolved_thread:
            raise ValueError('R03_RAW_THREAD_REF_REQUIRED')
        return self._raw(ctx, work, bundle_id=bundle_id, thread_id=resolved_thread,
            budget_info=budget_info, challenge_id=challenge_id, issued=issued, ranked=(mode=='RAW_RANKED'))

    def direct_raw(self, ctx, arguments, work):
        """Explicit independent Source choice; no summary/cache requirement."""
        _reject_forbidden_model_arguments(arguments)
        if (set(arguments) != {'thread_ref', 'budget'}
                or type(arguments['thread_ref']) is not str or not arguments['thread_ref']):
            raise ValueError('R03_DIRECT_RAW_ARGUMENTS_REQUIRED')
        requested, effective, clamped = _parse_bounded_budget(arguments['budget'],
            default_value=self.max_messages, host_max=self.max_messages)
        return self._raw(ctx, work, bundle_id=None, thread_id=arguments['thread_ref'],
            budget_info=dict(requested=requested, effective=effective, clamped=clamped))

    def next_raw_page(self, ctx, arguments, work):
        """One-use in-process continuation, bound to the same owner cut."""
        _reject_forbidden_model_arguments(arguments)
        if (set(arguments) != {'page_ref', 'budget'}
                or type(arguments['page_ref']) is not str or not arguments['page_ref']):
            raise ValueError('R03_RAW_PAGE_ARGUMENTS_REQUIRED')
        requested, effective, clamped = _parse_bounded_budget(arguments['budget'],
            default_value=self.max_messages, host_max=self.max_messages)
        budget = dict(requested=requested, effective=effective, clamped=clamped)
        self.require_context(ctx)
        with self._raw_pages_lock:
            page = self._raw_pages.get(arguments['page_ref'])
            if page is None:
                return self._failure(ctx, ValueError('RAW_PAGE_HANDLE_UNAVAILABLE'),
                    mode='RAW', thread_id=None, budget_info=budget)
            if page['binding_ref'] != retrieval_handle_binding(ctx, work):
                return self._failure(ctx, ValueError('RAW_PAGE_BINDING_MISMATCH'),
                    mode='RAW', thread_id=None, budget_info=budget)
            page = self._raw_pages.pop(arguments['page_ref'])
        return self._raw(ctx, work, bundle_id=page['bundle_id'], thread_id=page['thread_id'],
            budget_info=budget, issued=page['issued'], after=page['after'],
            expected_source_version=page['source_version'])

    def _failure(self, ctx, error, *, mode, thread_id, budget_info, actual_cost=None):
        outcome = retrieval_failure(error, channel='RAW_SOURCE', actual_cost=actual_cost)
        return self._seal(ctx, dict(status=outcome['status'], reason=outcome['safe_reason'],
            retrieval_outcome=outcome, mode=mode, output_type='F0ExpandedEvidenceResult',
            bundle_id=None, raw_origin=None, thread_id=thread_id,
            messages=[], source_receipts=[], raw_page=None, raw_read_receipt=None,
            server_budget=budget_info, truncated=False,
            permission_effect='NONE', formal_state='NOT_APPLIED',
            _dependencies=self._fallback_scope_dependencies(ctx)))

    @staticmethod
    def _deadline_ms(ctx, work, *, window_ms=5000):
        now_ms = int(time.time() * 1000)
        bounded_read_ms = min(now_ms + int(window_ms), ctx.expires_at)
        deadline = bounded_read_ms
        from xcsoa_runtime.tessera.execution_loop import _current_attempt
        active = _current_attempt.get()
        if active is not None:
            controller = active[0].workspace
            if controller._next_call_enabled():
                accepted = controller.current_next_call(work['id'])
                if accepted is not None:
                    from xcsoa_runtime.workspace.foreground_slot_scheduler import effective_work_deadline
                    nc_ms = int(effective_work_deadline(controller, work['id'], accepted['request']['finite_deadline'], work_revision=work.get('revision')) * 1000)
                    # Do not starve a bounded local SQLite read to ~0ms after a long local model step;
                    # still strictly honor ctx.expires_at and the 5s local read cap.
                    if nc_ms >= now_ms + 1500:
                        deadline = min(deadline, nc_ms)
        return deadline

    def _rank_raw(self, ctx, work, authorization, messages, page, window, reads, validate_page):
        from .embedding_port import EphemeralTaskVectorIndex, EmbeddingUnavailable
        from .retrieval_f0 import _dense_capability_reason, _require_current_attempt
        from xcsoa_runtime.tessera.execution_loop import _current_attempt
        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
        backend = getattr(getattr(self.service, "retrieval_index", None), "backend", None)
        if backend is None:
            return messages
        phase = _current_attempt.get()
        if phase is None or phase[0].workspace.works.get(phase[1].work_id) is not work:
            raise ValueError("RAW_TASK_ORIGINAL_OWNER_REQUIRED")
        anchors = tuple(m.anchor() for m in messages)
        refs = tuple(m.message_ref for m in messages)

        @contextmanager
        def current():
            _require_current_attempt(phase)
            if (work["state"] in ("DONE","STOPPED","FAILED","PAUSED","CLOSE_PENDING","CLOSED","HOLD")
                    or phase[0].workspace.tokens[work["id"]].is_set()):
                raise ValueError("PHASE_STALE")
            reads.check()
            self.require_context(ctx)
            with open_publication_fence(authorization,ctx.member_id,ctx.conversation_ref,refs,anchors):
                if (not authorization.authorize_scope(ctx.member_id, ctx.conversation_ref)
                        or not authorization.authorize_sources(ctx.member_id, ctx.conversation_ref,
                                                              refs, anchors=anchors)):
                    raise PermissionError("SOURCE_REVOKED")
                if not validate_page(authorization.context,page):
                    raise SourceReadWindowError("SOURCE_CHANGED",reads.snapshot())
                yield

        query = work["inputs"][-1]["text"][:256]
        index = EphemeralTaskVectorIndex(self, work, messages, current)
        try:
            order = index.rank(query)
        except EmbeddingUnavailable as exc:
            if _dense_capability_reason(exc) is None:
                raise
            with current():
                return messages
        with current():
            by_ref = {msg.message_ref:msg for msg in messages}
            return tuple(by_ref[ref] for ref in order)

    def _raw(self, ctx, work, *, bundle_id, thread_id, budget_info,
             challenge_id=None, issued=None, after=None, expected_source_version=None, ranked=False):
        from xcsoa_runtime.evidence.l1.l1_chat_shards import (
            ReadWindow, source_read_window, current_source_read_meter)
        self.require_context(ctx)
        authorization = self.authorization_for(ctx)
        parent = current_source_read_meter()
        if parent is None:
            window = ReadWindow(max_rows=budget_info['effective'], max_bytes=1048576,
                max_vm_steps=200000, deadline_ms=self._deadline_ms(ctx, work),
                after=after, expected_source_version=expected_source_version)
        else:
            effective = min(budget_info['effective'], parent.window.max_rows)
            budget_info = dict(budget_info,effective=effective,
                clamped=budget_info['requested'] > effective)
            window = replace(parent.window,max_rows=effective,
                after=after,expected_source_version=expected_source_version)
        with source_read_window(window) as reads:
            try:
                relation = None
                if bundle_id is not None:
                    relation = self.service.current_candidate_relation(authorization,
                        subject=ctx.member_id, scope_ref=ctx.conversation_ref,
                        bundle_id=bundle_id, thread_id=thread_id, now_ms=self.clock_ms(), issued=issued)
                req = RawExpansionRequest(scope_ref=ctx.conversation_ref, bundle_id=bundle_id,
                    thread_id=thread_id, subject=ctx.member_id, challenge_id=challenge_id,
                    read_window=window)
                expanded = self.service.expand_raw(authorization, req, self.clock_ms())
                if (expanded.status not in ('SUCCESS', 'INCOMPLETE', 'NO_MATCH')
                        or type(expanded.page) is not dict or 'has_more' not in expanded.page):
                    outcome = expanded.outcome or retrieval_outcome(expanded.status,
                        expanded.safe_reason or 'SOURCE_UNAVAILABLE', channel='RAW_SOURCE')
                    payload = dict(status=outcome['status'], reason=outcome['safe_reason'],
                        retrieval_outcome=outcome, mode='RAW', output_type='F0ExpandedEvidenceResult',
                        bundle_id=None, raw_origin=None, thread_id=thread_id,
                        messages=[], source_receipts=[], raw_page=None, raw_read_receipt=None,
                        server_budget=budget_info, truncated=False,
                        permission_effect='NONE', formal_state='NOT_APPLIED',
                        _dependencies=self._fallback_scope_dependencies(ctx))
                else:
                    # P046 already bounded the actual source reads. No whole-
                    # thread slice or replacement reader exists at this layer.
                    messages = expanded.messages
                    if (len(messages) > window.max_rows or type(expanded.page['has_more']) is not bool
                            or type(expanded.page.get('source_version')) is not int
                            or expanded.page['source_version'] < 1
                            or expanded.page['has_more'] and (not messages or not expanded.page.get('next_after'))):
                        raise ValueError('RAW_PAGE_OWNER_CONTRACT_INVALID')
                    if relation is not None:
                        self.service.validate_candidate_page(relation, messages)
                    validate_page = getattr(self.service.reader, 'validate_page', None)
                    if (not callable(validate_page)
                            or validate_page(getattr(authorization, 'context', None), expanded.page) is not True):
                        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
                        raise SourceReadWindowError('SOURCE_CHANGED', reads.snapshot())
                    anchors = [msg.anchor() for msg in messages]
                    self._reverify_anchors(authorization, ctx, anchors)
                    if relation is not None:
                        self.service.current_candidate_relation(authorization,
                            subject=ctx.member_id, scope_ref=ctx.conversation_ref,
                            bundle_id=bundle_id, thread_id=thread_id,
                            now_ms=self.clock_ms(), issued=relation)
                    if validate_page(getattr(authorization, 'context', None), expanded.page) is not True:
                        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
                        raise SourceReadWindowError('SOURCE_CHANGED', reads.snapshot())
                    if ranked and messages:
                        messages = self._rank_raw(ctx, work, authorization, messages, expanded.page,
                            window, reads, validate_page)
                        anchors = [m.anchor() for m in messages]
                    deps = [_strip_anchor_internals(a) for a in anchors]
                    origin = validate_raw_origin(dict(schema='R03_RAW_ORIGIN_V1',
                        kind='CANDIDATE' if relation is not None else 'DIRECT_SOURCE',
                        bundle_id=bundle_id, thread_id=thread_id,
                        source_fingerprint=relation['source_fingerprint'] if relation else None,
                        source_refs=deepcopy(deps), binding_ref=retrieval_handle_binding(ctx, work)))
                    receipts = [_serialize_receipt(r) for r in expanded.source_receipts]
                    more = expanded.page['has_more']
                    page_ref = None
                    if more:
                        page_ref = 'r03-raw-page:' + uuid.uuid4().hex
                        record = dict(binding_ref=origin['binding_ref'], bundle_id=bundle_id,
                            thread_id=thread_id, issued=relation,
                            source_version=expanded.page['source_version'],
                            after=expanded.page['next_after'])
                        with self._raw_pages_lock:
                            self._raw_pages[page_ref] = record
                            while len(self._raw_pages) > 256:
                                self._raw_pages.popitem(last=False)
                    status = 'INCOMPLETE' if more else 'SUCCESS' if messages else 'NO_MATCH'
                    reason = ('RAW_PAGE_HAS_MORE' if more else 'CURRENT_SOURCE_PAGE_READ' if messages
                        else 'CURRENT_SOURCE_PAGE_EMPTY' if after is not None else 'COMPLETE_AUTHORIZED_THREAD_EMPTY')
                    payload = dict(status=status, reason=reason,
                        retrieval_outcome=retrieval_outcome('FOUND' if status == 'SUCCESS' else status,
                            reason, channel='RAW_SOURCE'), mode='RAW',
                        output_type='F0ExpandedEvidenceResult', bundle_id=bundle_id,
                        raw_origin=origin, thread_id=thread_id, challenge_state=expanded.challenge_state,
                        messages=[dict(a,content=m.text,thread_id=m.thread_id or m.root_id or m.message_ref,
                            **({"platform_thread_id": None} if m.thread_id is None else {}),occurred_at_ms=m.created_at_ms)
                            for m,a in zip(messages,deps)], source_receipts=receipts,
                        raw_page=dict(has_more=more,next_page_ref=page_ref,
                            source_version=expanded.page['source_version'],
                            scope='THREAD_SUFFIX' if after is not None else 'THREAD_START'),
                        raw_read_receipt=dict(source_receipt_ref=receipts[0]['receipt_id'] if receipts else None,
                            row_count=len(messages),object_refs=[],
                            coverage='BOUNDED_BY_SERVER_BUDGET' if more else
                                'THREAD_REMAINDER_COMPLETE' if after is not None else 'THREAD_COMPLETE',
                            body_read=bool(messages),owner_ref='L1ReceiptAuthority',
                            source_version=expanded.page['source_version']),
                        server_budget=budget_info,truncated=more,reverified_at_ms=self.clock_ms(),
                        _dependencies=deps or self._fallback_scope_dependencies(ctx),
                        permission_effect='NONE',formal_state='NOT_APPLIED')
            except Exception as exc:
                return self._failure(ctx, exc, mode='RAW', thread_id=thread_id,
                    budget_info=budget_info, actual_cost=reads.snapshot())
            cost = reads.snapshot()
            payload['retrieval_outcome']['actual_cost'] = cost
            payload['retrieval_outcome']['cost_cut'] = 'PRE_SOURCE_SEAL'
            if payload.get('raw_read_receipt') is not None:
                payload['raw_read_receipt'].update(actual_cost=deepcopy(cost),cost_cut='PRE_SOURCE_SEAL')
            # Any later seal reads are still constrained by the same window;
            # the frozen payload makes no claim to include their final cost.
            return self._seal(ctx, payload)


def register_r03_semantic_tools(
    registry,
    *,
    authorize,
    dependencies,
    retrieve_candidates_port=None,
    expand_evidence_port=None,
    include_hinted_retrieve=False,
):
    """Register R03 semantic read tools (`retrieve_candidates`, `expand_evidence`)."""
    registered = []
    candidate_contract=dict(result_contract=dict(contract_id='r03.candidate',version=1,
        output_type='R03CandidateManifest'),result_validator=validate_r03_candidate_result,validator_version=1)
    raw_contract=dict(result_contract=dict(contract_id='r03.expanded',version=1,
        output_type='F0ExpandedEvidenceResult'),result_validator=validate_r03_raw_result,validator_version=1)
    if retrieve_candidates_port is not None:
        registered.append(registry.register_read(
            tool_key='f0-retrieve-candidates',
            tool_ref='tool-retrieve-candidates',
            description=('Search authorized historical messages by keyword and return candidate handles. '
                         '按关键词用 SUMMARY_FIRST 检索已发布的历史消息。INCOMPLETE 仍可能有 summary_candidates；候选是线索，展开后查看来源消息。'),
            argument_contract={
                'query': 'Natural-language or entity search query',
                'mode': 'Retrieval strategy mode',
                'budget': 'Maximum candidate count as a positive decimal string, bounded by host',
            },
            argument_enums={'mode': R03_RETRIEVE_MODES},
            input_type='Query',
            output_type='R03CandidateManifest',
            **candidate_contract,
            handler=retrieve_candidates_port.call,
            authorize=authorize,
            dependencies=dependencies,
        ))
        registered.append(registry.register_read(
            tool_key='f0-next-candidate-page', tool_ref='tool-next-candidate-page',
            description='Read the next authorized candidate window at the existing query and account.',
            argument_contract={'page_ref':'Opaque next_ref from the previous candidate page',
                'budget':'Same bounded result limit as the original query'},
            input_type='CandidatePageRef', output_type='R03CandidateManifest',
            **candidate_contract, handler=retrieve_candidates_port.next_page,
            authorize=authorize, dependencies=dependencies))
        if include_hinted_retrieve:
            registered.append(registry.register_read(
                tool_key='f0-retrieve-candidates-hinted',
                tool_ref='tool-retrieve-candidates-hinted',
                description='R03 host-bounded candidate retrieval with secondary lexical hint union.',
                argument_contract={
                    'query': 'Natural-language or entity search query',
                    'hints': 'Secondary lexical recall hint union (never narrows primary query)',
                    'mode': 'Retrieval strategy mode',
                    'budget': 'Requested max candidates (clamped by host)',
                },
                argument_enums={'mode': R03_RETRIEVE_MODES},
                input_type='Query',
                output_type='R03CandidateManifest',
                **candidate_contract,
                handler=retrieve_candidates_port.call,
                authorize=authorize,
                dependencies=dependencies,
            ))
    if expand_evidence_port is not None:
        registered.append(registry.register_read(
            tool_key='f0-expand-evidence',
            tool_ref='tool-expand-evidence',
            description='R03 host-bounded candidate evidence expansion (SUMMARY or RAW).',
            argument_contract={
                'bundle_id': 'Authorized candidate bundle identifier',
                'thread_ref': 'Thread identifier bound to candidate bundle',
                'mode': 'Expansion mode (SUMMARY, RAW or RAW_RANKED)',
                'budget': 'Requested max messages budget (clamped by host)',
            },
            argument_enums={'mode': R03_EXPAND_MODES},
            input_type='BundleRef',
            output_type='F0ExpandedEvidenceResult',
            **raw_contract,
            handler=expand_evidence_port.call,
            authorize=authorize,
            dependencies=dependencies,
        ))
        registered.append(registry.register_read(
            tool_key='f0-expand-candidate', tool_ref='tool-expand-candidate',
            description=('Read evidence from a candidate returned in this work and scope. '
                         'SUMMARY 查看已发布摘要的证据项；核对原话或引用原消息时，用 RAW 读取当前获准的原文页。使用同一个 summary_candidates 条目的 candidate_ref 和 thread_id，后者填入 thread_ref。'),
            argument_contract={'candidate_ref':'Opaque candidate_ref from current retrieval',
                'thread_ref':'Exact candidate thread identifier',
                'mode':'Expansion mode (SUMMARY, RAW or RAW_RANKED)',
                'budget':'Maximum message count as a positive decimal string, bounded by host'},
            argument_enums={'mode':R03_EXPAND_MODES}, input_type='CandidateRef',
            output_type='F0ExpandedEvidenceResult',handler=expand_evidence_port.call,
            authorize=authorize,dependencies=dependencies,**raw_contract))
        registered.append(registry.register_read(
            tool_key='f0-direct-raw', tool_ref='tool-read-direct-raw',
            description='Read a current authorized Source thread independently of derived summaries.',
            argument_contract={'thread_ref':'Current Source thread locator',
                'budget':'Requested max messages, bounded by host'},input_type='SourceThreadRef',
            output_type='F0ExpandedEvidenceResult',handler=expand_evidence_port.direct_raw,
            authorize=authorize,dependencies=dependencies,**raw_contract))
        registered.append(registry.register_read(
            tool_key='f0-next-raw-page', tool_ref='tool-read-next-raw-page',
            description='Read the next current Source page using a one-use handle from this work.',
            argument_contract={'page_ref':'Opaque next_page_ref from the previous Raw page',
                'budget':'Requested max messages, bounded by host'},input_type='RawPageRef',
            output_type='F0ExpandedEvidenceResult',handler=expand_evidence_port.next_raw_page,
            authorize=authorize,dependencies=dependencies,**raw_contract))
    return tuple(registered)


def register_f0_tools(
    registry,
    *,
    authorize,
    dependencies,
    search_port=None,
    retrieve_port=None,
    raw_port=None,
    retrieve_candidates_port=None,
    expand_evidence_port=None,
    summary_ref_port=None,
    include_hinted_retrieve=False,
):
    """Register zero-closure F0 and optional R03 read ports on an existing RuntimeToolRegistry."""
    registered = []
    if search_port is not None:
        registered.append(registry.register_read(
            tool_key='f0-search', tool_ref='tool-search',
            description='Authorized F0 derived summary search (non-authoritative candidates).',
            argument_contract={'query': 'string'},
            input_type='Query', output_type='F0CandidateManifest',
            handler=search_port.__call__, authorize=authorize, dependencies=dependencies,
            result_contract=dict(contract_id='f0.candidate.manifest',version=1,output_type='F0CandidateManifest'),
            result_validator=validate_f0_candidate_manifest))
    if retrieve_port is not None:
        registered.append(registry.register_read(
            tool_key='f0-retrieve', tool_ref='tool-retrieve',
            description='Retrieve authorized F0 derived projection and exact message spans.',
            argument_contract={'bundle_id': 'string'},
            input_type='BundleRef', output_type='F0DerivedEvidenceBundleProjection',
            handler=retrieve_port.call, authorize=authorize, dependencies=dependencies))
    if raw_port is not None:
        registered.append(registry.register_read(
            tool_key='f0-expand-raw', tool_ref='tool-raw',
            description='Expand exact authorized raw source messages through M03/L1 fence.',
            argument_contract={'bundle_id': 'string', 'thread_id': 'string'},
            input_type='RawExpansionRequest', output_type='F0RawExpansionResult',
            handler=raw_port.call, authorize=authorize, dependencies=dependencies))
    if summary_ref_port is not None:
        registered.append(registry.register_read(
            tool_key='f0-summary-ref',
            tool_ref='tool-summary-ref',
            description='Read-only F0 CURRENT SummaryRef, revision, PreScoreRef and source_refs handle.',
            argument_contract={'bundle_id': 'Authorized candidate bundle identifier'},
            input_type='BundleRef',
            output_type='F0SummaryRef',
            handler=summary_ref_port.call,
            result_contract=dict(contract_id='f0.summary.ref',version=1,output_type='F0SummaryRef'),
            result_validator=validate_f0_summary_ref,
            authorize=authorize,
            dependencies=dependencies,
        ))
    if retrieve_candidates_port is not None or expand_evidence_port is not None:
        registered.extend(register_r03_semantic_tools(
            registry,
            authorize=authorize,
            dependencies=dependencies,
            retrieve_candidates_port=retrieve_candidates_port,
            expand_evidence_port=expand_evidence_port,
            include_hinted_retrieve=include_hinted_retrieve,
        ))
    return tuple(registered)


class OriginalF0SummaryRefPort(_BaseF0HostPort):
    """Read-only SummaryRef/Revision/PreScoreRef/SourceDeps handle for L2.

    The caller supplies only a bundle handle; subject, scope and authorization
    are host-injected. This port never rebuilds: `allow_rebuild` is fixed False,
    so a missing, expired, challenged or source-changed summary returns its
    status instead of writing a new CURRENT row. L2/Workspace therefore never
    runs arbitrary SQL against a per-scope Summary SQLite.
    """

    def __init__(self, service, *, authorization_for, require_context, clock_ms,
                 seal_result=None, scope_dependency_for=None):
        super().__init__(service, authorization_for=authorization_for,
            require_context=require_context, clock_ms=clock_ms,
            seal_result=seal_result, scope_dependency_for=scope_dependency_for)

    def call(self, ctx, arguments, work):
        _reject_forbidden_model_arguments(arguments)
        if (type(arguments) is not dict or set(arguments) != {'bundle_id'}
                or type(arguments.get('bundle_id')) is not str
                or not arguments['bundle_id']):
            raise ValueError('F0_SUMMARY_REF_ARGUMENTS_REQUIRED')
        self.require_context(ctx)
        authorization = self.authorization_for(ctx)
        retrieval = self.service.retrieve(
            authorization, subject=ctx.member_id, scope_ref=ctx.conversation_ref,
            bundle_id=arguments['bundle_id'], now_ms=self.clock_ms(),
            allow_rebuild=False)
        if retrieval.projection is None:
            payload = dict(
                status=retrieval.status, reason=retrieval.reason,
                output_type='F0SummaryRefUnavailable',
                bundle_id=arguments['bundle_id'], summary_ref=None,
                summary_revision=None, prescore_ref=None, source_refs=[],
                permission_effect='NONE', formal_state='NOT_APPLIED',
                _dependencies=self._fallback_scope_dependencies(ctx),
            )
            return self._seal(ctx, payload)
        derived = retrieval.projection.derived()
        anchors = [dict(item.anchor()) for item in retrieval.bundle.items]
        payload = dict(
            status='FOUND',
            reason=None,
            output_type='F0SummaryRef',
            summary_ref='F0:' + derived['bundle_id'] + ':' + derived['md_sha256'],
            summary_revision=1,
            summary_version_kind='CONTENT_SHA256_IDENTITY',
            bundle_id=derived['bundle_id'],
            md_sha256=derived['md_sha256'],
            prescore_ref=retrieval.projection.prescore_reference(),
            source_refs=[_strip_anchor_internals(a) for a in anchors],
            coverage='DERIVED_CONSUMPTION_METADATA_NOT_SOURCE_AUTHORITY',
            valid_until_ms=getattr(retrieval.cache_result, 'valid_until_ms', None),
            permission_effect='NONE',
            formal_state='NOT_APPLIED',
            _dependencies=[_strip_anchor_internals(a) for a in anchors],
        )
        return self._seal(ctx, payload)
