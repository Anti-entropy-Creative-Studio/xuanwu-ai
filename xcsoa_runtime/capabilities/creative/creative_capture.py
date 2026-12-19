"""Explicit V2 derivation from an already admitted, immutable signed L1 input.

No issuing, ingestion, grant, L1 rewrite or persistence occurs here. These
locators/hashes are recomputed facts, not a signed proof or a permission token.
V1 WorkflowObservation bodies keep their existing exact-time rejection rule.
"""
from dataclasses import dataclass
import re

from xcsoa_m00.contracts import parse_json
from xcsoa_runtime.capabilities.creative import creative_ports as cp
from xcsoa_runtime.workspace.storage import digest


CAPTURE_SCHEMA = 'CREATIVE_WORKFLOW_CAPTURE_REQUEST_V2'
DERIVATION_SCHEMA = 'CREATIVE_WORKFLOW_CAPTURE_DERIVATION_V2'
NORMALIZER_VERSION = 'c18-original-l1-issuer-time-v2'


def _require(condition, code):
    if not condition:
        raise ValueError(code)


@dataclass(frozen=True)
class WorkflowCaptureProvenance:
    schema: str
    normalizer_version: str
    source_ref: str
    message_ref: str
    message_revision: int
    message_sha256: str
    request_payload_sha256: str
    signed_event_payload_sha256: str
    signed_event_hash_domain: str
    source_version_at_ingest: int
    issuer_authenticated_at: int
    origin_sha256: str
    event_key: str
    work_id: str
    input_revision: int
    scope_sha256: str
    member_ref: str
    purpose: str
    audience_ref: str
    derived_payload_sha256: str

    def __post_init__(self):
        _require(self.schema == DERIVATION_SCHEMA and self.normalizer_version == NORMALIZER_VERSION
                 and self.source_ref == 'chat-current', 'EXACT_CAPTURE_DERIVATION_VERSION_REQUIRED')
        for name in ('message_revision', 'source_version_at_ingest', 'input_revision'):
            value = getattr(self, name)
            _require(type(value) is int and value > 0, 'EXACT_CAPTURE_INTEGER_REQUIRED')
        _require(type(self.issuer_authenticated_at) is int and self.issuer_authenticated_at >= 0,
                 'EXACT_CAPTURE_ISSUER_TIME_REQUIRED')
        for name in ('message_sha256', 'request_payload_sha256', 'signed_event_payload_sha256',
                     'origin_sha256', 'event_key', 'scope_sha256', 'derived_payload_sha256'):
            value = getattr(self, name)
            _require(type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None,
                     'EXACT_CAPTURE_HASH_REQUIRED')
        for name in ('message_ref', 'signed_event_hash_domain', 'work_id', 'member_ref', 'purpose', 'audience_ref'):
            _require(type(getattr(self, name)) is str and bool(getattr(self, name)),
                     'EXACT_CAPTURE_IDENTITY_REQUIRED')


def derive_workflow_capture(runtime, ctx, message_ref, work_id):
    """Read original owners and deterministically rebuild V2 native body+lineage.

    V2 raw request has exactly {schema, observation}. The observation has all
    native fields EXCEPT observed_at: its signed contents never predict the
    later M03 issuance. observed_at denotes original host capture/issuance time,
    not a verified work outcome or the sender's reported occurrence time.
    """
    sources = runtime.sources
    sources.require(ctx, 'READ')
    with runtime.controller.lock:
        _require(cp._token(message_ref) and cp._token(work_id), 'EXACT_CAPTURE_LOCATOR_REQUIRED')
        work = runtime.controller.works.get(work_id)
        _require(work is not None and work['state'] != 'MERGED'
                 and work.get('authenticated_scope') == digest(runtime.scope.key),
                 'CAPTURE_ORIGINAL_WORK_REQUIRED')
        message = sources.read_message(ctx, 'chat-current', message_ref)
        _require(message is not None and message['archival_status'] == 'STORED'
                 and message['member_id'] == ctx.member_id, 'CAPTURE_SOURCE_UNAVAILABLE')
        raw = message['content']
        request = parse_json(raw)
        _require(type(request) is dict and set(request) == {'schema', 'observation'}
                 and request['schema'] == CAPTURE_SCHEMA, 'EXPLICIT_CAPTURE_REQUEST_V2_REQUIRED')
        observation = request['observation']
        _require(type(observation) is dict and set(observation) == cp._WORKFLOW_FIELDS - {'observed_at'},
                 'CAPTURE_V2_FORBIDS_CALLER_OBSERVED_AT')
        inputs = [item for item in work['inputs'] if item['message_ref'] == message_ref
                  and item.get('message_revision') == message['message_revision']
                  and item.get('input_sha256') == digest(raw) and item['text'] == raw]
        _require(len(inputs) == 1, 'CAPTURE_ORIGINAL_WORK_INPUT_REQUIRED')
        original_input = inputs[0]
        source_version = original_input.get('source_version_at_ingest')
        _require(type(source_version) is int and 1 <= source_version <= message['source_version'],
                 'CAPTURE_ORIGINAL_SOURCE_VERSION_REQUIRED')
        origin = message['origin']
        issued = origin.get('authenticated_at')
        _require(type(issued) is int and issued >= 0, 'CAPTURE_REAL_ISSUER_TIME_REQUIRED')
        signed_hash = origin.get('authenticated_payload_hash')
        received = [row for row in runtime.controller.journal.rows
                    if row['kind'] == 'runtime_ingress_received'
                    and row.get('message_ref') == message_ref and row.get('payload_hash') == signed_hash]
        pairs = [(before, after) for before in received for after in runtime.controller.journal.rows
                 if after['kind'] == 'runtime_ingress_handled'
                 and after.get('event_key') == before['event_key']
                 and after.get('payload_hash') == signed_hash and after.get('work_id') == work_id
                 and type(after.get('revision')) is int and 1 <= after['revision'] <= work['revision']
                 and before['seq'] < after['seq']]
        _require(len(pairs) == 1, 'CAPTURE_ORIGINAL_HANDLED_EVENT_REQUIRED')
        before, after = pairs[0]
        # Runtime.submit archived the actual signed text and accepted that exact
        # text as a Work input. No lower-level shadow payload is normalized.
        first_input = work['inputs'][0]
        first = sources.read_message(ctx, 'chat-current', first_input['message_ref'])
        _require(first is not None and first['archival_status'] == 'STORED'
                 and first['message_revision'] == first_input.get('message_revision')
                 and first['content'] == first_input['text']
                 and digest(first['content']) == first_input.get('input_sha256'),
                 'CAPTURE_FIRST_WORK_INPUT_CHANGED')
        expected = dict(object_type='MESSAGE', object_id=first['message_ref'],
            revision_kind='RECORD_INTEGER', revision=first['message_revision'], content_hash=first['content_sha256'])
        _require(observation['work_instance_id'] == work_id and observation['scope_ref'] == ctx.conversation_ref
                 and observation['derived_from'] == [expected] and observation['source_refs'] == [first['message_ref']],
                 'CAPTURE_ORIGINAL_WORK_PROVENANCE_REQUIRED')
        body = dict(observation, observed_at=issued)
        cp.workflow_fingerprint(body)
        provenance = WorkflowCaptureProvenance(DERIVATION_SCHEMA, NORMALIZER_VERSION, 'chat-current',
            message_ref, message['message_revision'], message['content_sha256'], digest(request),
            signed_hash, origin['hash_domain'], source_version, issued, digest(origin), before['event_key'],
            work_id, after['revision'], digest(runtime.scope.key), ctx.member_id, ctx.purpose,
            ctx.audience_ref, digest(body))
        # Fresh source/P4 fence; this result is still not a publication grant.
        current = sources.read_message(ctx, 'chat-current', message_ref)
        _require(current is not None and current['message_revision'] == message['message_revision']
                 and current['content_sha256'] == message['content_sha256']
                 and current['origin'] == origin, 'CAPTURE_SOURCE_CHANGED_DURING_DERIVATION')
        sources.require(ctx, 'READ')
        return body, provenance


def capture_workflow_binding(runtime, *, message_ref, work_id):
    """Explicit post-submit host binding; no stored body or clock is changed."""
    from xcsoa_runtime.capabilities.creative.creative_runtime import CreativeMessageBinding
    ctx = runtime.current_context(work_id)
    body, facts = derive_workflow_capture(runtime, ctx, message_ref, work_id)
    return CreativeMessageBinding('WORKFLOW_OBSERVATION', body['observation_id'], message_ref,
        facts.message_revision, facts.message_sha256, facts.derived_payload_sha256, work_id,
        capture_provenance=facts)
