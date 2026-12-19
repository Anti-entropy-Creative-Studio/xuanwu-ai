"""Request-local byte/lineage proof at the existing Provider boundary.

No authority or storage owner: the caller supplies an original-owner revalidator.
Decoded JSON pointer/codepoint coordinates are not serialized byte or token offsets.
"""
import copy
import hashlib
import json
import math
from xcsoa_runtime.workspace.storage import canonical
from xcsoa_runtime.workspace.storage import digest


class ContextHold(RuntimeError):
    def __init__(self, reason):
        super().__init__('HOLD_CONTEXT:' + reason)


def validate_exact9_payload(payload, *, image_part=None, stream=True):
    """The original text-only Native wrapper, with JSON types kept exact.

    This is a byte contract, not a Native identity or exposure qualification.
    In particular True must never satisfy a token-count or sampling number.
    """
    keys = {'model', 'system_prompt', 'input', 'reasoning', 'max_output_tokens',
            'temperature', 'stream', 'store', 'integrations'}
    if type(payload) is not dict or set(payload) != keys:
        raise ContextHold('WIRE_WRAPPER_FIELDS')
    if (type(payload['model']) is not str or not payload['model']
            or type(payload['system_prompt']) is not str
            or type(payload['input']) is not list or len(payload['input']) != (2 if image_part is not None else 1)
            or type(payload['input'][0]) is not dict
            or set(payload['input'][0]) != {'type', 'content'}
            or payload['input'][0]['type'] != 'text'
            or type(payload['input'][0]['content']) is not str
            or type(payload['reasoning']) is not str or payload['reasoning'] not in ('off', 'on')
            or type(payload['max_output_tokens']) is not int or payload['max_output_tokens'] < 1
            or type(payload['temperature']) not in (int, float)
            or not math.isfinite(payload['temperature']) or not 0 <= payload['temperature'] <= 2
            or payload['stream'] is not stream or payload['store'] is not False
            or type(payload['integrations']) is not list or payload['integrations']):
        raise ContextHold('WIRE_WRAPPER_TYPES')
    if image_part is not None and (type(image_part) is not dict or
            set(image_part) != {'type','data_url'} or image_part.get('type') != 'image' or
            payload['input'][1] != image_part):
        raise ContextHold('WIRE_IMAGE_PART_MISMATCH')
    return payload


def validate_qwen_dual_track_payload(payload, *, backend='omlx', image_part=None):
    """Validate Qwen native dual-track 1D messages[] + tools OpenAI chat payload."""
    if type(payload) is not dict:
        raise ContextHold('DUAL_TRACK_PAYLOAD_OBJECT_REQUIRED')
    allowed_keys = {
        'model', 'messages', 'tools', 'tool_choice', 'temperature', 'max_tokens',
        'chat_template_kwargs', 'stream', 'stream_options', 'thinking_budget',
        'reasoning_effort', 'top_p', 'top_k', 'min_p', 'presence_penalty',
        'frequency_penalty', 'repetition_penalty', 'seed',
    }
    required_keys = {'model', 'messages', 'temperature', 'max_tokens', 'stream'}
    if not required_keys <= set(payload) or set(payload) - allowed_keys:
        raise ContextHold('DUAL_TRACK_WIRE_FIELDS')
    msgs = payload['messages']
    if (type(payload['model']) is not str or not payload['model']
            or type(msgs) is not list or len(msgs) < 2
            or not isinstance(msgs[0], dict) or msgs[0].get('role') != 'system'
            or type(msgs[0].get('content')) is not str or not msgs[0]['content'].strip()
            or type(payload['max_tokens']) is not int or payload['max_tokens'] < 1
            or type(payload['temperature']) not in (int, float)
            or not math.isfinite(payload['temperature']) or not 0 <= payload['temperature'] <= 2
            or type(payload['stream']) is not bool):
        raise ContextHold('DUAL_TRACK_WIRE_TYPES')
    for idx, msg in enumerate(msgs):
        if not isinstance(msg, dict) or msg.get('role') not in ('system', 'user', 'assistant', 'tool'):
            raise ContextHold(f'DUAL_TRACK_MESSAGE_ROLE_{idx}')
    if 'tools' in payload and payload['tools'] is not None:
        if type(payload['tools']) is not list:
            raise ContextHold('DUAL_TRACK_TOOLS_TYPE')
    if 'tool_choice' in payload and payload['tool_choice'] not in ('auto', 'none'):
        raise ContextHold('DUAL_TRACK_TOOL_CHOICE_INVALID')
    if 'chat_template_kwargs' in payload:
        ctk = payload['chat_template_kwargs']
        if type(ctk) is not dict or set(ctk) - {'enable_thinking', 'preserve_thinking', 'reasoning_effort'}:
            raise ContextHold('DUAL_TRACK_TEMPLATE_KWARGS')
    if image_part is not None:
        last_user = next((m for m in reversed(msgs) if isinstance(m, dict) and m.get('role') == 'user'), msgs[-1])
        last_content = last_user.get('content')
        if not (isinstance(last_content, list) and any(
                isinstance(p, dict) and p.get('type') == 'image_url'
                and (p.get('image_url') or {}).get('url') == image_part.get('data_url')
                for p in last_content)):
            raise ContextHold('WIRE_IMAGE_PART_MISMATCH')
    return payload


def validate_transport_observation(observation, *, attempt_ref, receipt):
    """Pure facet reader over one original terminal receipt, with no inference.

    Decoded event hashes remain decoded event hashes. A local stream generation
    is not a backend generation, and a chat.start is not processor exposure.
    """
    fields = {'schema', 'attempt_ref', 'stream_generation', 'origin', 'facets'}
    names = {'actual_start', 'terminal', 'usage', 'backend_identity', 'input_exposure'}
    if (type(observation) is not dict or set(observation) != fields
            or type(receipt) is not dict
            or observation['schema'] != 'TRANSPORT_OBSERVATION_V1'
            or type(attempt_ref) is not str or not attempt_ref
            or observation['attempt_ref'] != attempt_ref
            or receipt.get('attempt_evidence_ref') != attempt_ref
            or type(observation['stream_generation']) is not str
            or not observation['stream_generation'].startswith('local-stream:')
            or observation['stream_generation'] != receipt.get('stream_generation')
            or observation['origin'] not in ('LOCAL_TRANSPORT', 'NATIVE_PROTOCOL', 'ADAPTER_SYNTHETIC', 'LEGACY_PROXY')
            or observation['origin'] != receipt.get('transport_origin')
            or type(observation['facets']) is not dict or set(observation['facets']) != names):
        raise ContextHold('TRANSPORT_OBSERVATION_BINDING')
    if observation['origin'] == 'NATIVE_PROTOCOL':
        # No original live Native producer has yet earned this qualification.
        # Adding a string or a source hash is not sufficient to enroll one.
        raise ContextHold('NATIVE_PROTOCOL_PRODUCER_UNQUALIFIED')
    stream=receipt.get('stream_evidence')
    if (type(stream) is not dict or stream.get('schema')!='TCF_SANITIZED_STREAM_V1'
            or type(stream.get('events')) is not list):
        raise ContextHold('TRANSPORT_EVENT_LEDGER_REQUIRED')
    events=stream['events']
    def sha(value):
        return type(value) is str and len(value)==64 and all(c in '0123456789abcdef' for c in value)
    for sequence,event in enumerate(events,1):
        if (type(event) is not dict
                or set(event)!={'sequence','event','canonical_received_event_sha256','persisted_event_sha256','validation'}
                or type(event['sequence']) is not int or event['sequence']!=sequence
                or type(event['event']) is not str
                or event['validation'] not in ('PARSER_ACCEPTED','REJECTED')
                or not sha(event['canonical_received_event_sha256'])
                or event['persisted_event_sha256'] is not None and not sha(event['persisted_event_sha256'])):
            raise ContextHold('TRANSPORT_EVENT_LEDGER_INVALID')
    for name, facet in observation['facets'].items():
        if (type(facet) is not dict or set(facet) != {'status', 'qualification', 'evidence_refs', 'value'}
                or facet['status'] not in ('OBSERVED', 'UNKNOWN')
                or type(facet['evidence_refs']) is not list):
            raise ContextHold('TRANSPORT_FACET_SHAPE')
        if facet['status'] == 'UNKNOWN':
            if facet['value'] is not None or facet['qualification'] != 'UNKNOWN' or facet['evidence_refs']:
                raise ContextHold('UNKNOWN_TRANSPORT_FACET')
            continue
        if type(facet['value']) is not dict or not facet['evidence_refs']:
            raise ContextHold('TRANSPORT_FACET_EVIDENCE_REQUIRED')
        if name == 'input_exposure':
            raise ContextHold('PROCESSOR_EXPOSURE_UNQUALIFIED')
        if name == 'actual_start':
            witness=receipt.get('physical_start')
            arm=receipt.get('physical_start_arm')
            witness_fields={'schema','status','attempt_ref','stream_generation','work_id',
                'work_revision','control_epoch','actual_ref','serialized_body_sha256','arm_ref',
                'arm_envelope_sha256','first_write_bytes','first_write_sha256',
                'physical_start_monotonic_ns','release','backend_acceptance',
                'body_write_completed','input_exposure'}
            arm_fields={'schema','work_id','work_revision','prepare_generation','attempt_ref',
                'stream_generation','control_epoch','actual_ref','context_hash',
                'serialized_body_sha256','serialized_body_bytes','final_binding_sha256',
                'deadline','qualification','backend_acceptance'}
            if (observation['origin']!='LOCAL_TRANSPORT'
                    or facet['qualification'] != 'LOCAL_FIRST_WRITE' or type(witness) is not dict
                    or set(witness)!=witness_fields or type(arm) is not dict or set(arm)!=arm_fields
                    or witness['schema']!='LOCAL_FIRST_WRITE_V1' or arm['schema']!='CONTROLLER_TRANSPORT_ARM_V1'
                    or witness.get('status') != 'FIRST_WRITE_OBSERVED'
                    or witness.get('attempt_ref') != attempt_ref
                    or witness['stream_generation']!=observation['stream_generation']
                    or any(type(witness[k]) is not str or not witness[k]
                           for k in ('work_id','actual_ref','arm_ref'))
                    or any(type(witness[k]) is not int or witness[k]<1
                           for k in ('work_revision','first_write_bytes','physical_start_monotonic_ns'))
                    or type(witness['control_epoch']) is not int or witness['control_epoch']<0
                    or any(not sha(witness[k]) for k in
                           ('serialized_body_sha256','arm_envelope_sha256','first_write_sha256'))
                    or witness['release']!='SAME_CONTROLLER_GATE'
                    or any(witness[k]!='UNKNOWN' for k in
                           ('backend_acceptance','body_write_completed','input_exposure'))
                    or any(canonical(arm[k])!=canonical(witness[k]) for k in
                           ('work_id','work_revision','attempt_ref','stream_generation','control_epoch',
                            'actual_ref','serialized_body_sha256','backend_acceptance'))
                    or type(arm['prepare_generation']) is not int or arm['prepare_generation']<0
                    or type(arm['serialized_body_bytes']) is not int or arm['serialized_body_bytes']<1
                    or any(not sha(arm[k]) for k in ('context_hash','final_binding_sha256'))
                    or type(arm['deadline']) not in (int,float) or not math.isfinite(arm['deadline'])
                    or arm['deadline']<=0 or arm['qualification']!='LOCAL_FIRST_WRITE_CANDIDATE'
                    or receipt.get('serialized_body_sha256')!=witness['serialized_body_sha256']
                    or type(receipt.get('actual_serialized_request')) is not str
                    or hashlib.sha256(receipt['actual_serialized_request'].encode()).hexdigest()!=witness['serialized_body_sha256']
                    or len(receipt['actual_serialized_request'].encode())!=arm['serialized_body_bytes']
                    or type(receipt.get('final_wire')) is not dict
                    or digest(receipt['final_wire'])!=arm['final_binding_sha256']
                    or digest(facet['value']) != digest(witness)
                    or canonical(facet['evidence_refs']) != canonical([dict(physical_start_sha256=digest(witness))])):
                raise ContextHold('PHYSICAL_START_EVIDENCE_REQUIRED')
            continue
        kind = 'chat.start' if name == 'backend_identity' else 'chat.end'
        matches=[e for e in events if e.get('event') == kind and e.get('validation') == 'PARSER_ACCEPTED']
        if len(matches) != 1:
            raise ContextHold('PARSER_EVENT_FACET_REQUIRED')
        event=matches[0]
        expected_ref=dict(stream_event_seq=event['sequence'],
                          canonical_event_sha256=event['canonical_received_event_sha256'])
        if canonical(facet['evidence_refs']) != canonical([expected_ref]):
            raise ContextHold('TRANSPORT_EVENT_REFERENCE')
        if name == 'backend_identity':
            from xcsoa_runtime.model_provider.wire_adapter import configured_wire
            try:
                declared = configured_wire(receipt.get('declared_backend')).declared_instance(receipt)
            except ValueError as exc:
                raise ContextHold(str(exc)) from exc
            if (facet['qualification'] != 'PROTOCOL_DECLARED_INSTANCE_ONLY'
                    or canonical(facet['value']) != canonical(dict(declared_instance_id=declared,
                                              backend_generation=None))):
                raise ContextHold('BACKEND_IDENTITY_OVERCLAIM')
        elif name == 'terminal':
            if (facet['qualification'] != 'PARSER_VALIDATED_CHAT_END'
                    or canonical(facet['value']) != canonical(dict(protocol_terminal='chat.end', backend_operation_terminal='UNKNOWN'))):
                raise ContextHold('TERMINAL_FACET_OVERCLAIM')
        elif name == 'usage':
            usage=receipt.get('usage', {})
            values=[usage.get(k) for k in ('prompt_tokens', 'completion_tokens', 'reasoning_tokens')]
            from xcsoa_runtime.model_provider.wire_adapter import configured_wire
            optional_reason = configured_wire(receipt.get('declared_backend')).reasoning_usage_optional and values[2] is None
            if (any(type(v) is not int or v < 0 for v in (values[:2] if optional_reason else values))
                    or not optional_reason and values[2] > values[1]
                    or facet['qualification'] != 'PARSER_VALIDATED_CHAT_END_STATS'
                    or canonical(facet['value']) != canonical(dict(input_tokens=values[0],output_tokens=values[1],
                        reasoning_tokens=values[2],coverage='ATTEMPT_TOTAL',finality='FINAL'))):
                raise ContextHold('USAGE_FACET_UNQUALIFIED')
    return json.loads(canonical(observation))


def pointer(value, path):
    if not isinstance(path, str) or not path.startswith('/'):
        raise ContextHold('INVALID_SPAN_PATH')
    try:
        for part in path[1:].split('/'):
            part = part.replace('~1', '/').replace('~0', '~')
            if isinstance(value, list):
                if not part.isdecimal() or str(int(part)) != part:
                    raise ContextHold('INVALID_SPAN_PATH')
                value = value[int(part)]
            else:
                value = value[part]
        return value
    except (KeyError, IndexError, ValueError, TypeError):
        raise ContextHold('INVALID_SPAN_PATH') from None


def span_receipts(projection, snapshot, provenance):
    if type(provenance) is not list:
        raise ContextHold('PROVENANCE_REQUIRED')
    rows = []
    for row in provenance:
        if type(row) is not dict:
            raise ContextHold('INVALID_PROVENANCE')
        text = pointer(projection, row.get('path'))
        start, end = row.get('start'), row.get('end')
        if (type(text) is not str or type(start) is not int or type(end) is not int
                or not 0 <= start < end <= len(text)):
            raise ContextHold('INVALID_SPAN')
        if hashlib.sha256(text[start:end].encode()).hexdigest() != row.get('text_sha256'):
            raise ContextHold('SPAN_CONTENT_MISMATCH')
        if not row.get('source_ref') or row.get('source_version') is None:
            raise ContextHold('SOURCE_IDENTITY_REQUIRED')
        actor = row.get('actor')
        if actor not in ('HOST_PREFETCH', 'MODEL_TOOL_READ'):
            raise ContextHold('ACTOR_REQUIRED')
        call_id, observation_id = row.get('tool_call_id'), row.get('observation_id')
        if not call_id or not observation_id:
            raise ContextHold('ORIGINAL_CALL_OBSERVATION_REQUIRED')
        matches = [o for o in snapshot.get('observations', [])
                   if o.get('call_id') == call_id and o.get('observation_ref') == observation_id]
        if len(matches) != 1:
            raise ContextHold('ORIGINAL_CALL_OBSERVATION_REQUIRED')
        ob = matches[0]
        # Existing Controller observations are model READs. New host prefetch must
        # carry an explicit original-owner actor, never relabel an old model call.
        if ob.get('actor', 'MODEL_TOOL_READ') != actor:
            raise ContextHold('ACTOR_MISMATCH')
        if row.get('original_result_sha256') != digest(ob.get('result')):
            raise ContextHold('ORIGINAL_RESULT_MISMATCH')
        host_text = pointer(ob['result'], row.get('source_path'))
        source_start, source_end = row.get('source_start'), row.get('source_end')
        if (type(host_text) is not str or type(source_start) is not int or type(source_end) is not int
                or not 0 <= source_start < source_end <= len(host_text)
                or host_text[source_start:source_end] != text[start:end]):
            raise ContextHold('SOURCE_SPAN_MISMATCH')
        anchors = list(ob['result'].get('_dependencies', [])) + [ob['result']]
        if not any(a.get('source_ref') == row['source_ref'] and
                   a.get('source_version', a.get('version')) == row['source_version'] for a in anchors):
            raise ContextHold('SOURCE_VERSION_MISMATCH')
        rows.append(copy.deepcopy(dict(row, coordinate_unit='decoded_unicode_codepoints',
                                      coverage='EXACT_SELECTED_SPAN_ONLY')))
    return rows


class WireBinding:
    """Pins the caller-approved object once; revalidation cannot replace it."""
    def __init__(self, system, snapshot, projection, guard, *, static_image=None, stream=True):
        if type(projection) is not dict or not callable(getattr(guard, 'validate', None)):
            raise ContextHold('PROJECTION_AND_GUARD_REQUIRED')
        self.static_image = static_image
        self.stream = stream
        self.system = system
        self.snapshot_sha = digest(snapshot)
        self.projection = json.loads(canonical(projection))
        self.projection_sha = digest(self.projection)
        self.guard = guard
        self.provenance = copy.deepcopy(getattr(guard, 'provenance', None))
        self.spans = span_receipts(self.projection, snapshot, self.provenance)
        self.wire_sha = None

    def validate(self, phase, system, snapshot, projection, stop_event):
        if stop_event.is_set():
            raise ContextHold('CANCELLED')
        if (system != self.system or digest(snapshot) != self.snapshot_sha or
                digest(projection) != self.projection_sha):
            raise ContextHold('REQUEST_MUTATED')
        try:
            allowed = self.guard.validate(phase, system, snapshot, projection)
        except Exception:
            raise ContextHold('OWNER_REVALIDATION_FAILED') from None
        if allowed is not True:
            raise ContextHold('OWNER_REVALIDATION_FAILED')
        if (stop_event.is_set() or system != self.system or digest(snapshot) != self.snapshot_sha
                or digest(projection) != self.projection_sha
                or digest(getattr(self.guard, 'provenance', None)) != digest(self.provenance)):
            raise ContextHold('REQUEST_MUTATED')

    def verify(self, wire, expected_payload):
        # Exact complete payload equality rejects both omissions and extra old
        # observations/wrappers; no substring search can grant whole-read status.
        part = self.static_image.native_part() if self.static_image is not None else None
        from xcsoa_runtime.model_provider import omlx as _omlx
        if _omlx.is_dual_track_payload(expected_payload):
            validate_qwen_dual_track_payload(expected_payload, image_part=part)
            if type(wire) is not bytes:
                raise ContextHold('EXACT_SERIALIZED_BYTES_REQUIRED')
            if wire != json.dumps(expected_payload, ensure_ascii=False).encode():
                raise ContextHold('WIRE_BIDIRECTIONAL_MISMATCH')
            sha = hashlib.sha256(wire).hexdigest()
            if self.wire_sha is not None and sha != self.wire_sha:
                raise ContextHold('WIRE_MUTATED')
            self.wire_sha = sha
            dual_track_receipt = dict(
                projection_sha256=self.projection_sha,
                canonical_projection=canonical(self.projection),
                messages_sha256=digest(expected_payload.get('messages') or []),
                tools_sha256=digest(expected_payload.get('tools') or []),
            )
            return dict(status='WIRE_BOUND', wire_mode='QWEN_NATIVE_DUAL_TRACK_V1',
                        dual_track_receipt=dual_track_receipt,
                        projection_sha256=self.projection_sha,
                        full_host_snapshot_sha256=self.snapshot_sha, serialized_body_sha256=sha,
                        system_sha256=hashlib.sha256(self.system.encode()).hexdigest(),
                        bidirectional=True, spans=self.spans, token_ids=None, tokenizer=None,
                        template=None, cache_hit=None, backend_cache_identity=None,
                        observation_qualification='EXACT_SELECTED_SPANS_ONLY')
        from xcsoa_runtime.model_provider.wire_adapter import payload_wire
        adapter = payload_wire(expected_payload)
        validate_exact9_payload(adapter.native_view(expected_payload), image_part=part,
                                stream=adapter.expected_stream(self.stream))
        if type(wire) is not bytes:
            raise ContextHold('EXACT_SERIALIZED_BYTES_REQUIRED')
        expected = adapter.with_context(expected_payload, self.system, canonical(self.projection), part)
        if wire != json.dumps(expected, ensure_ascii=False).encode():
            raise ContextHold('WIRE_BIDIRECTIONAL_MISMATCH')
        sha = hashlib.sha256(wire).hexdigest()
        if self.wire_sha is not None and sha != self.wire_sha:
            raise ContextHold('WIRE_MUTATED')
        self.wire_sha = sha
        return dict(status='WIRE_BOUND', projection_sha256=self.projection_sha,
                    full_host_snapshot_sha256=self.snapshot_sha, serialized_body_sha256=sha,
                    system_sha256=hashlib.sha256(self.system.encode()).hexdigest(),
                    bidirectional=True, spans=self.spans, token_ids=None, tokenizer=None,
                    template=None, cache_hit=None, backend_cache_identity=None,
                    observation_qualification='EXACT_SELECTED_SPANS_ONLY')


def recorded_image_part(receipt, payload):
    """Read the independently serialized part and compare it to both owner witnesses."""
    import base64
    compiled = receipt.get('final_context', {}).get('compiled_image_part')
    actual = receipt.get('wire_image_part')
    if not compiled and not actual:
        return None
    if (type(compiled) is not dict or type(actual) is not dict
            or actual != dict(compiled, serialized_body_sha256=receipt.get('serialized_body_sha256'))):
        raise ContextHold('VISION_COMPILED_WIRE_WITNESS_MISMATCH')
    if 'messages' in payload and 'input' not in payload:
        msgs = payload.get('messages')
        last_user = (
            next((m for m in reversed(msgs) if isinstance(m, dict) and m.get('role') == 'user'), msgs[-1])
            if isinstance(msgs, list) and msgs else None
        )
        last_content = last_user.get('content') if isinstance(last_user, dict) else None
        img_parts = (
            [p for p in last_content if isinstance(p, dict) and p.get('type') == 'image_url']
            if isinstance(last_content, list) else []
        )
        if len(img_parts) != 1 or not isinstance((img_parts[0].get('image_url') or {}).get('url'), str):
            raise ContextHold('VISION_WIRE_IMAGE_MISSING')
        part = {'type': 'image', 'data_url': img_parts[0]['image_url']['url']}
    else:
        if len(payload.get('input', ())) != 2:
            raise ContextHold('VISION_COMPILED_WIRE_WITNESS_MISMATCH')
        part = payload['input'][1]
        if type(part) is not dict or part.get('type') != 'image' or type(part.get('data_url')) is not str:
            raise ContextHold('VISION_WIRE_IMAGE_MISSING')
    prefix, sep, encoded = part['data_url'].partition(',')
    length = compiled.get('byte_len')
    if (not sep or type(length) is not int or not 0 < length <= 4194304
            or len(encoded) != 4*((length+2)//3) or prefix != 'data:'+compiled['mime_type']+';base64'):
        raise ContextHold('VISION_WIRE_FORMAT_MISMATCH')
    try:
        decoded = base64.b64decode(encoded, validate=True)
    except ValueError:
        raise ContextHold('VISION_WIRE_ENCODING_INVALID') from None
    if len(decoded) != length or hashlib.sha256(decoded).hexdigest()!=compiled['image_sha256']:
        raise ContextHold('VISION_WIRE_BYTES_MISMATCH')
    return part


def recorded_projection(evidence, system, snapshot):
    """Validate the original serialized request independently of a tool result."""
    raw = evidence.get('actual_serialized_request')
    if type(raw) is not str or not evidence.get('serialized_body_sha256'):
        raise ContextHold('RECORDED_WIRE_UNAVAILABLE')
    if hashlib.sha256(raw.encode()).hexdigest() != evidence['serialized_body_sha256']:
        raise ContextHold('RECORDED_WIRE_HASH_MISMATCH')
    receipt = evidence.get('tessera_wire')
    try:
        raw_payload = json.loads(raw)
    except (TypeError, ValueError):
        raise ContextHold('RECORDED_WIRE_INVALID') from None
    from xcsoa_runtime.model_provider import omlx as _omlx
    is_dual = (
        (isinstance(receipt, dict) and receipt.get('wire_mode') == 'QWEN_NATIVE_DUAL_TRACK_V1')
        or _omlx.is_dual_track_payload(raw_payload)
    )
    if is_dual:
        if not isinstance(receipt, dict) or receipt.get('wire_mode') != 'QWEN_NATIVE_DUAL_TRACK_V1':
            raise ContextHold('RECORDED_RECEIPT_MISMATCH')
        dt = receipt.get('dual_track_receipt')
        if not isinstance(dt, dict):
            raise ContextHold('RECORDED_RECEIPT_MISMATCH')
        try:
            view = _omlx.dual_track_view(raw_payload)
            image_part = recorded_image_part(evidence, raw_payload)
            validate_qwen_dual_track_payload(
                raw_payload,
                backend=evidence.get('declared_backend') or 'omlx',
                image_part=image_part,
            )
        except (KeyError, TypeError, ValueError):
            raise ContextHold('RECORDED_WIRE_INVALID') from None
        if dt.get('messages_sha256') != view['messages_sha256']:
            raise ContextHold('DUAL_TRACK_MESSAGES_SHA_MISMATCH')
        if dt.get('tools_sha256') != view['tools_sha256']:
            raise ContextHold('DUAL_TRACK_TOOLS_SHA_MISMATCH')
        canon = dt.get('canonical_projection')
        if type(canon) is not str:
            raise ContextHold('RECORDED_RECEIPT_MISMATCH')
        try:
            projection = json.loads(canon)
        except (TypeError, ValueError):
            raise ContextHold('RECORDED_PROJECTION_ENCODING_MISMATCH') from None
        if type(projection) is not dict or canon != canonical(projection):
            raise ContextHold('RECORDED_PROJECTION_ENCODING_MISMATCH')
        if (dt.get('projection_sha256') != digest(projection)
                or receipt.get('serialized_body_sha256') != evidence['serialized_body_sha256']
                or receipt.get('projection_sha256') != digest(projection)
                or receipt.get('full_host_snapshot_sha256') != digest(snapshot)
                or receipt.get('system_sha256') != hashlib.sha256(system.encode()).hexdigest()
                or receipt.get('bidirectional') is not True
                or receipt.get('status') != 'WIRE_BOUND'
                or receipt.get('disclosure') != 'OWNER_REVALIDATED'):
            raise ContextHold('RECORDED_RECEIPT_MISMATCH')
        spans = span_receipts(projection, snapshot, receipt.get('spans'))
        return projection, spans
    try:
        from xcsoa_runtime.model_provider.wire_adapter import configured_wire
        adapter = configured_wire(evidence.get('declared_backend'))
        payload = adapter.native_view(raw_payload)
        image_part = recorded_image_part(evidence, payload)
        validate_exact9_payload(payload, image_part=image_part, stream=adapter.receipt_stream(evidence))
        if (set(payload) != {'model', 'system_prompt', 'input', 'reasoning', 'max_output_tokens',
                             'temperature', 'stream', 'store', 'integrations'} or
                payload['system_prompt'] != system or payload['integrations'] != [] or
                type(payload['input']) is not list or len(payload['input']) != (2 if image_part else 1) or
                set(payload['input'][0]) != {'type', 'content'} or payload['input'][0]['type'] != 'text'):
            raise ContextHold('RECORDED_WIRE_WRAPPER_MISMATCH')
        projection = json.loads(payload['input'][0]['content'])
        if payload['input'][0]['content'] != canonical(projection):
            raise ContextHold('RECORDED_PROJECTION_ENCODING_MISMATCH')
    except (KeyError, TypeError, ValueError):
        raise ContextHold('RECORDED_WIRE_INVALID') from None
    if receipt is None:
        if digest(projection) != digest(snapshot):
            raise ContextHold('LEGACY_WIRE_SNAPSHOT_MISMATCH')
        spans = []
    else:
        if (receipt.get('serialized_body_sha256') != evidence['serialized_body_sha256'] or
                receipt.get('projection_sha256') != digest(projection) or
                receipt.get('full_host_snapshot_sha256') != digest(snapshot) or
                receipt.get('system_sha256') != hashlib.sha256(system.encode()).hexdigest() or
                receipt.get('bidirectional') is not True or receipt.get('status') != 'WIRE_BOUND' or
                receipt.get('disclosure') != 'OWNER_REVALIDATED'):
            raise ContextHold('RECORDED_RECEIPT_MISMATCH')
        spans = span_receipts(projection, snapshot, receipt.get('spans'))
    return projection,spans


def qualify_observation(evidence, system, snapshot, observation):
    """Recheck recorded transport bytes, not model_start's host-only snapshot."""
    if type(evidence.get('actual_serialized_request')) is not str or not evidence.get('serialized_body_sha256'):
        return dict(status='WIRE_UNKNOWN', observation_ref=observation['observation_ref'])
    projection,spans=recorded_projection(evidence,system,snapshot)
    matches = [o for o in projection.get('observations', [])
               if o.get('observation_ref') == observation['observation_ref'] and
               o.get('call_id') == observation['call_id'] and digest(o.get('result')) == digest(observation['result'])]
    selected = [s for s in spans if s['observation_id'] == observation['observation_ref']]
    return dict(status='FULL_OBSERVATION' if len(matches) == 1 else
                'SELECTED_SPANS_ONLY' if selected else 'NOT_SENT',
                observation_ref=observation['observation_ref'], spans=selected,
                serialized_body_sha256=evidence['serialized_body_sha256'])


def document_reference_error(observations, refs, evidence, model_input, *, actual_input=None, read_observation=None):
    """Check a native citation against the exact body written on this final call."""
    cited = [o for o in observations if o['observation_ref'] in refs and
             o.get('output_type') in ('DocumentEvidence', 'DocumentMount', 'ReadingMethod', 'FileCandidateManifest')]
    if not cited:
        return None
    if any(o['output_type'] == 'FileCandidateManifest' for o in cited):
        return 'DOCUMENT_REFERENCE_LOCATOR_ONLY'
    if actual_input:
        model_input = actual_input()
    projection, _ = recorded_projection(evidence, model_input['system'], model_input['snapshot'])
    write = evidence.get('local_transport_write') or {}
    if (write.get('schema') != 'LOCAL_HTTP_BODY_WRITE_V1' or write.get('status') != 'REQUEST_METHOD_RETURNED'
            or write.get('serialized_body_sha256') != evidence['serialized_body_sha256']):
        raise ContextHold('DOCUMENT_FINAL_WIRE_WRITE_UNVERIFIED')
    selected = {o['observation_ref']: o for o in projection.get('observations', ())}
    for observation in cited:
        sent = selected.get(observation['observation_ref'])
        kind = observation['output_type']
        if (not sent or sent.get('call_id') != observation['call_id']
                or sent.get('output_type') != kind):
            return 'DOCUMENT_REFERENCE_NOT_IN_CURRENT_WIRE'
        if 'result' not in observation:
            original = read_observation(observation['artifact'])
            if (original['observation_ref'], original['call_id']) != (observation['observation_ref'], observation['call_id']):
                raise ContextHold('DOCUMENT_ORIGINAL_OBSERVATION_CHANGED')
            observation = original
        result = observation['result']
        if kind == 'DocumentEvidence' and (result['status'] != 'FOUND'
                or not observation['assessment']['dependency_eligible'] or result['evidence'].get('original_reread') is False):
            return 'DOCUMENT_REFERENCE_INSUFFICIENT'
        field = {'DocumentEvidence': 'evidence', 'DocumentMount': 'documents', 'ReadingMethod': 'method'}[kind]
        if sent['result'].get(field) != result[field]:
            return 'DOCUMENT_REFERENCE_NOT_IN_CURRENT_WIRE'
    return None


def original_document_input(journal, events, model_end, logical_input, *, published=None):
    """Resolve the existing final Context artifact when replaying a document citation."""
    wire = model_end.get('provider_evidence', {}).get('final_wire') or {}
    if not wire.get('actual_ref'):
        return logical_input
    parts = wire['actual_ref'].split(':')
    if len(parts) != 3 or parts[0] != 'actual-context':
        raise ContextHold('DOCUMENT_FINAL_CONTEXT_REQUIRED')
    path = 'final_contexts/' + parts[1] + '.json'
    if published is not None:
        row = published.get(path)
        events = (row,) if row else ()
    matches = [row['artifact'] for row in events if row['kind'] == 'artifact_published'
               and row['seq'] < model_end['seq'] and row['artifact']['ref'] == path]
    if len(matches) != 1:
        raise ContextHold('DOCUMENT_FINAL_CONTEXT_REQUIRED')
    value = journal._ingress_artifact(matches[0])
    actual = value.get('final_context', {})
    if actual.get('actual_ref') != wire['actual_ref'] or actual.get('context_hash') != wire['context_hash']:
        raise ContextHold('DOCUMENT_FINAL_CONTEXT_CHANGED')
    return value
