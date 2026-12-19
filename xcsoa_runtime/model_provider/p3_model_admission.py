"""P3 instance-scoped native model adapter; no service or model-load side effects.

Keeps the existing Controller and its experimental read bridge. A new model
identity is verified directly; it is never relabeled as a historical instance.
"""
import hashlib
import copy
import http.client
import json
import logging
import math
import re
import select
import socket
import subprocess
import threading
import time
import uuid
from collections import deque
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path

from xcsoa_runtime.model_provider import omlx
from xcsoa_runtime.model_provider.native_transport import NativeVisionStream
from xcsoa_runtime.model_provider.native_transport import read_native_sse, read_native_json
from xcsoa_runtime.model_provider.native_transport import VisionAbort
from xcsoa_runtime.model_provider.native_transport import available_text_output_tokens
from xcsoa_runtime.model_provider.provider import NativeProvider
from xcsoa_runtime.workspace.storage import canonical
from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.model_provider.model_provider_config import historical_profiles, select_config
from xcsoa_runtime.model_provider.model_provider_config import identity_pins
from xcsoa_runtime.model_provider.model_provider_config import verify_disk_identity
from xcsoa_runtime.tessera.tessera_wire import WireBinding, validate_exact9_payload, validate_transport_observation
from xcsoa_runtime.tessera.tessera_wire import ContextHold


MODEL_KEY = historical_profiles()['p3']['model_key']
INSTANCE = historical_profiles()['p3']['instance_id']
CONTEXT = 16384
_ORIGINAL_HTTP_CONNECTION = http.client.HTTPConnection
_ORIGINAL_NATIVE_SSE_READER = read_native_sse
_ORIGINAL_NATIVE_JSON_READER = read_native_json
_ORIGINAL_OMLX_READER = omlx.read_chat
_ORIGINAL_HTTP_RESPONSE = http.client.HTTPResponse
_ORIGINAL_SOCKET_CREATE = socket.create_connection
_ORIGINAL_SOCKET_TYPE = socket.socket
_ORIGINAL_HTTP_METHODS = tuple((name,method)
    for name,method in _ORIGINAL_HTTP_CONNECTION.__dict__.items()
    if callable(method) and isinstance(method, type(read_native_sse)))
_ORIGINAL_RESPONSE_METHODS = tuple((name,method)
    for name,method in _ORIGINAL_HTTP_RESPONSE.__dict__.items()
    if callable(method) and isinstance(method, type(read_native_sse)))


def _qualified_local_http(connection, response=None, *, config=None):
    """Class identity alone cannot qualify replaceable Python transport methods.

    This establishes only the original local HTTP/parser path. The remote
    endpoint, Native backend, processor exposure and actual-start facet retain
    their independent qualifications. Any replacement stays synthetic.
    """
    original_reader = read_native_sse is _ORIGINAL_NATIVE_SSE_READER
    if config and config.backend == 'omlx':
        original_reader = omlx.read_chat is _ORIGINAL_OMLX_READER
    elif config and not config.lmstudio_stream:
        original_reader = read_native_json is _ORIGINAL_NATIVE_JSON_READER
    if (type(connection) is not _ORIGINAL_HTTP_CONNECTION
            or http.client.HTTPConnection is not _ORIGINAL_HTTP_CONNECTION
            or getattr(connection,'response_class',None) is not _ORIGINAL_HTTP_RESPONSE
            or getattr(connection,'_create_connection',None) is not _ORIGINAL_SOCKET_CREATE
            or socket.create_connection is not _ORIGINAL_SOCKET_CREATE
            or socket.socket is not _ORIGINAL_SOCKET_TYPE
            or not original_reader):
        return False
    owners=[(connection,_ORIGINAL_HTTP_METHODS)]
    if response is not None:
        if type(response) is not _ORIGINAL_HTTP_RESPONSE:return False
        owners.append((response,_ORIGINAL_RESPONSE_METHODS))
    for owner,methods in owners:
        for name,method in methods:
            bound=getattr(owner,name,None)
            if (getattr(bound,'__self__',None) is not owner
                    or getattr(bound,'__func__',None) is not method):
                return False
    return True


class _FirstWriteSocket:
    """Original HTTPConnection socket shim: only first OS send enters the gate."""
    def __init__(self,raw,controller,ticket,facts,stop_event):
        self.raw=raw;self.controller=controller;self.ticket=ticket
        self.facts=facts;self.stop_event=stop_event
    def __getattr__(self,name):return getattr(self.raw,name)
    def sendall(self,data,flags=0):
        if flags:raise ValueError('PHYSICAL_START_SOCKET_FLAGS_UNQUALIFIED')
        raw=bytes(data)
        if not raw:return
        if self.stop_event.is_set():raise ContextHold('CANCELLED')
        if not self.ticket.started:
            while True:
                try:
                    sent,witness=self.controller.transport_first_write(self.ticket,raw)
                    self.facts['physical_start']=witness
                    break
                except (BlockingIOError,InterruptedError):
                    remaining=self.ticket.arm['deadline']-time.time()
                    if self.stop_event.is_set():raise ContextHold('CANCELLED')
                    if remaining<=0:raise ContextHold('PHYSICAL_START_DEADLINE_EXPIRED')
                    # This wait is deliberately outside Controller and Host locks.
                    select.select([], [self.raw], [], min(.05,remaining))
            raw=raw[sent:]
        if raw:
            if self.stop_event.is_set():raise ContextHold('CANCELLED')
            self.raw.sendall(raw)


def get_json(path, config=None):
    cfg=select_config(config)
    connection = http.client.HTTPConnection(cfg.api_host, cfg.api_port, timeout=5)
    try:
        connection.request('GET', path)
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError('MODEL_METADATA_HTTP')
        return json.loads(response.read(1048576))
    finally:
        connection.close()


_ADMISSION_LOGGER = logging.getLogger(__name__)
_LAST_ADMISSION_DIAGNOSTIC = None


def last_admission_diagnostic():
    """Return the most recent redacted model admission mismatch diagnostic, if any."""
    return dict(_LAST_ADMISSION_DIAGNOSTIC) if isinstance(_LAST_ADMISSION_DIAGNOSTIC, dict) else None


def _record_admission_mismatch(code, cfg, fields):
    global _LAST_ADMISSION_DIAGNOSTIC
    redacted_fields = tuple(sorted({str(f) for f in fields if f}))
    _LAST_ADMISSION_DIAGNOSTIC = {
        'code': code,
        'role': cfg.configured_role or 'DEFAULT',
        'backend': cfg.backend,
        'instance_id': cfg.instance_id,
        'mismatched_fields': list(redacted_fields),
    }
    _ADMISSION_LOGGER.warning(
        'model_admission_mismatch code=%s role=%s backend=%s instance_id=%s mismatched_fields=%s',
        code, cfg.configured_role or 'DEFAULT', cfg.backend, cfg.instance_id, list(redacted_fields),
    )


def loaded_models(config=None, *, _sleep=time.sleep):
    from xcsoa_runtime.execution.isolated_subprocess import run_isolated_subprocess
    cfg=select_config(config)
    last_error = None
    for attempt in range(2):
        try:
            result = run_isolated_subprocess([cfg.cli_path, 'ps', '--json'], subprocess_mod=subprocess,
                                             capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                parsed = json.loads(result.stdout)
                if isinstance(parsed, list):
                    return parsed
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            last_error = exc
        if attempt == 0:
            _ADMISSION_LOGGER.warning('lms_ps_transient_retry role=%s instance_id=%s',
                                      cfg.configured_role or 'DEFAULT', cfg.instance_id)
            _sleep(0.5)
    raise RuntimeError('MODEL_STATUS_UNAVAILABLE') from last_error


def profile_pins(config=None):
    return identity_pins(select_config(config))


def selected_backend(config):
    from xcsoa_runtime.execution.isolated_subprocess import run_isolated_subprocess
    cfg=select_config(config)
    if not cfg.backend_manifests:return True
    result=run_isolated_subprocess([cfg.cli_path,'runtime','ls'],subprocess_mod=subprocess,
                                   capture_output=True,text=True,timeout=10)
    pattern=re.escape(cfg.backend_name+'@'+cfg.backend_version)+r'\s+✓'
    return result.returncode==0 and re.search(pattern,result.stdout) is not None


def supports_reasoning(target, config):
    options = target.get('capabilities', {}).get('reasoning', {}).get('allowed_options', [])
    return config.reasoning in options or (config.configured_role and not options and config.reasoning == 'off')


def _collect_exclusive_mismatches(loaded, cfg):
    if len(loaded) != 1:
        return ['loaded_count']
    row = loaded[0]
    checks = (
        ('identifier', row.get('identifier') != cfg.instance_id),
        ('modelKey', row.get('modelKey') != cfg.model_key),
        ('status', row.get('status') != 'idle'),
        ('queued', row.get('queued') != 0),
        ('contextLength', row.get('contextLength') != cfg.context_length),
        ('parallel', row.get('parallel') != cfg.parallel),
        ('quantization.bits', (row.get('quantization') or {}).get('bits') != cfg.bits),
        ('architecture', row.get('architecture') != cfg.model_type),
        ('indexedModelIdentifier', cfg.indexed_identifier is not None and row.get('indexedModelIdentifier') != cfg.indexed_identifier),
    )
    return [name for name, failed in checks if failed]


def _collect_role_tuple_mismatches(row, target, actual, cfg):
    capacity = actual.get('context_length')
    parallel = actual.get('parallel', row.get('parallel'))
    api_bits = (target.get('quantization') or {}).get('bits_per_weight')
    cli_bits = (row.get('quantization') or {}).get('bits')
    checks = (
        ('modelKey', row.get('modelKey') != cfg.model_key),
        ('status', row.get('status') != 'idle'),
        ('queued', row.get('queued') != 0),
        ('architecture', row.get('architecture', target.get('architecture')) != cfg.model_type),
        ('indexedModelIdentifier', cfg.indexed_identifier is not None and row.get('indexedModelIdentifier') != cfg.indexed_identifier),
        ('selected_variant', cfg.selected_variant is not None and target.get('selected_variant') != cfg.selected_variant),
        ('context_length', type(capacity) is not int or capacity <= cfg.max_output_tokens),
        ('contextLength', row.get('contextLength', capacity) != capacity),
        ('parallel', type(parallel) is not int or parallel < cfg.parallel or row.get('parallel', parallel) != parallel),
        ('quantization.bits', not any(bits is not None for bits in (api_bits, cli_bits))
         or any(bits != cfg.bits for bits in (api_bits, cli_bits) if bits is not None)),
        ('reasoning', not supports_reasoning(target, cfg)),
    )
    return [name for name, failed in checks if failed]


def _collect_default_tuple_mismatches(target, actual, cfg):
    checks = (
        ('format', target.get('format') != 'mlx'),
        ('quantization.bits_per_weight', (target.get('quantization') or {}).get('bits_per_weight') != cfg.bits),
        ('selected_variant', target.get('selected_variant') != cfg.selected_variant),
        ('context_length', actual.get('context_length') != cfg.context_length),
        ('parallel', actual.get('parallel') != cfg.parallel),
        ('reasoning', not supports_reasoning(target, cfg)),
    )
    return [name for name, failed in checks if failed]


_BUSY_RETRYABLE_FIELDS = frozenset({'status', 'queued'})
_BUSY_POLL_INTERVAL_S = 0.5


def _observe_role_instance(cfg, loaded, models, *, _sleep=time.sleep):
    """Corroborate a single configured-role CLI row and REST instance."""
    targets = [x for x in models if x.get('key') == cfg.model_key]
    if len(targets) != 1:
        _record_admission_mismatch('MODEL_DEFINITION_UNVERIFIED', cfg, ['models.key'])
        raise RuntimeError('MODEL_DEFINITION_UNVERIFIED')
    target = targets[0]
    instances = [x for x in target.get('loaded_instances', []) if x.get('id') == cfg.instance_id]
    matched_loaded = [row for row in loaded if row.get('identifier') == cfg.instance_id]
    if (len(matched_loaded) != len(instances)) or (len(matched_loaded) > 1 or len(instances) > 1):
        # One 500ms retry heals transient CLI/REST residency jitter during model transitions.
        _sleep(0.5)
        loaded = loaded_models(cfg)
        models = get_json('/api/v1/models', cfg)['models']
        targets = [x for x in models if x.get('key') == cfg.model_key]
        if len(targets) != 1:
            _record_admission_mismatch('MODEL_DEFINITION_UNVERIFIED', cfg, ['models.key'])
            raise RuntimeError('MODEL_DEFINITION_UNVERIFIED')
        target = targets[0]
        instances = [x for x in target.get('loaded_instances', []) if x.get('id') == cfg.instance_id]
        matched_loaded = [row for row in loaded if row.get('identifier') == cfg.instance_id]
    if not matched_loaded and not instances:
        raise RuntimeError('MODEL_NOT_LOADED')
    if len(matched_loaded) != 1 or len(instances) != 1:
        mismatch_fields = []
        if len(matched_loaded) != 1:
            mismatch_fields.append('cli_loaded_instances')
        if len(instances) != 1:
            mismatch_fields.append('rest_loaded_instances')
        _record_admission_mismatch('MODEL_INSTANCE_OBSERVATIONS_DISAGREE', cfg, mismatch_fields)
        raise RuntimeError('MODEL_INSTANCE_OBSERVATIONS_DISAGREE')
    return matched_loaded, target, matched_loaded[0], instances[0].get('config', {})


def admit(expected_pins, config=None, *, require_compute_resources=True, _timing=None, _sleep=time.sleep, busy_wait_s=30.0):
    t0 = time.monotonic_ns() if _timing is not None else 0
    cfg=select_config(config)
    if profile_pins(cfg) != expected_pins:
        raise RuntimeError('MODEL_PROFILE_FILE_DRIFT')
    if _timing is not None:
        t_pins = time.monotonic_ns()
        _timing['pins_ms'] = round((t_pins - t0) / 1e6, 3)
    disk=verify_disk_identity(cfg)
    if _timing is not None:
        t_disk = time.monotonic_ns()
        _timing['disk_ms'] = round((t_disk - t_pins) / 1e6, 3)
    if cfg.backend == 'omlx':
        state, observation, target, effective = omlx.resident(cfg)
        if _timing is not None:
            t_res = time.monotonic_ns()
            _timing['resident_ms'] = round((t_res - t_disk) / 1e6, 3)
        if require_compute_resources and not NativeProvider.resource_ok(cfg.min_free_percent):
            raise RuntimeError('RESOURCE_HOLD')
        if _timing is not None:
            _timing['resource_ms'] = round((time.monotonic_ns() - t_res) / 1e6, 3)
        return dict(loaded=[effective], native_definition=target, disk=disk, profile=cfg.as_dict(),
                    profile_fingerprint=cfg.fingerprint, backend_per_instance_version=None,
                    native_state=state, native_observation=observation)
    if not selected_backend(cfg):raise RuntimeError('MODEL_BACKEND_SELECTION_DRIFT')
    loaded = loaded_models(cfg)
    if not cfg.configured_role:
        mismatches = _collect_exclusive_mismatches(loaded, cfg)
        if mismatches:
            _record_admission_mismatch('EXCLUSIVE_EXACT_MODEL_NOT_IDLE', cfg, mismatches)
            raise RuntimeError('EXCLUSIVE_EXACT_MODEL_NOT_IDLE')
    models = get_json('/api/v1/models',cfg)['models']
    if cfg.configured_role:
        loaded, target, row, actual = _observe_role_instance(cfg, loaded, models, _sleep=_sleep)
        # Optional REST metadata is corroborated by the loaded CLI row and
        # verified disk definition. A supplied, contradictory value is a hold;
        # transient busy/queued state from concurrent F0 work gets a bounded wait.
        mismatches = _collect_role_tuple_mismatches(row, target, actual, cfg)
        waited = 0.0
        limit = max(0.0, float(busy_wait_s))
        deadline = time.monotonic() + limit
        while mismatches and set(mismatches) <= _BUSY_RETRYABLE_FIELDS and waited < limit and time.monotonic() < deadline:
            step = min(_BUSY_POLL_INTERVAL_S, limit - waited)
            _sleep(step)
            waited += step
            loaded = loaded_models(cfg)
            models = get_json('/api/v1/models', cfg)['models']
            loaded, target, row, actual = _observe_role_instance(cfg, loaded, models, _sleep=_sleep)
            mismatches = _collect_role_tuple_mismatches(row, target, actual, cfg)
        if mismatches:
            _record_admission_mismatch('MODEL_TUPLE_UNVERIFIED', cfg, mismatches)
            raise RuntimeError('MODEL_TUPLE_UNVERIFIED')
    else:
        targets = [x for x in models if x.get('key') == cfg.model_key]
        if len(targets) != 1:
            _record_admission_mismatch('MODEL_DEFINITION_UNVERIFIED', cfg, ['models.key'])
            raise RuntimeError('MODEL_DEFINITION_UNVERIFIED')
        target = targets[0]
        instances = [x for x in target.get('loaded_instances', []) if x.get('id') == cfg.instance_id]
        if len(instances) != 1:
            _record_admission_mismatch('MODEL_TUPLE_UNVERIFIED', cfg, ['loaded_instances'])
            raise RuntimeError('MODEL_TUPLE_UNVERIFIED')
        mismatches = _collect_default_tuple_mismatches(target, instances[0].get('config', {}), cfg)
        if mismatches:
            _record_admission_mismatch('MODEL_TUPLE_UNVERIFIED', cfg, mismatches)
            raise RuntimeError('MODEL_TUPLE_UNVERIFIED')
    if _timing is not None:
        t_res = time.monotonic_ns()
        _timing['resident_ms'] = round((t_res - t_disk) / 1e6, 3)
    if require_compute_resources and not NativeProvider.resource_ok(cfg.min_free_percent):
        raise RuntimeError('RESOURCE_HOLD')
    if _timing is not None:
        _timing['resource_ms'] = round((time.monotonic_ns() - t_res) / 1e6, 3)
    return dict(loaded=loaded,native_definition=target,disk=disk,profile=cfg.as_dict(),
        profile_fingerprint=cfg.fingerprint,backend_per_instance_version='NOT_OBSERVABLE_FROM_THIS_API')


class ProfileStream(NativeVisionStream):
    def __init__(self,reasoning,max_output_tokens=1536,max_final_chars=6000,*,config=None):
        self.config=select_config(config)
        if reasoning!=self.config.reasoning or max_output_tokens!=self.config.max_output_tokens:
            raise ValueError('STREAM_CONFIG_MISMATCH')
        from xcsoa_runtime.model_provider.native_transport import RuntimeLimits
        limits = 'BASELINE'
        if self.config.configured_role:
            limits = RuntimeLimits(output_tokens=max_output_tokens,
                final_chars=max(max_final_chars, max_output_tokens * 8),
                visible_bytes=max(16384, max_output_tokens * 32), events=max(8192, max_output_tokens * 4))
            max_final_chars = limits.final_chars
        super().__init__(reasoning,max_output_tokens,max_final_chars,limits_profile=limits)
        self.reasoning_end_hash_verified = False
        self.declared_model = None
    def feed(self, kind, data):
        if kind in ('chat.start', 'chat.end') and (self.events >= self.limits.events or self.ended):
            raise VisionAbort('PROTOCOL')
        if kind == 'chat.start':
            if (self.started or type(data) is not dict or data.get('type') != kind or
                    data.get('model_instance_id') not in ((self.config.instance_id, self.config.model_key)
                        if self.config.backend == 'omlx' else (self.config.instance_id,))):
                raise VisionAbort('IDENTITY')
            self.events += 1
            self.started = True
            self.declared_model = data['model_instance_id']
            return None
        if kind == 'chat.end':
            if self.ended or not self.started or type(data) is not dict or data.get('type') != kind:
                raise VisionAbort('PROTOCOL')
            self.events += 1
            result = data.get('result')
            if type(result) is not dict or result.get('model_instance_id') != self.declared_model:
                raise VisionAbort('IDENTITY')
            if result.get('response_id') is not None:
                raise VisionAbort('CONTROL_UNVERIFIED')
            if self.config.backend == 'omlx' or getattr(self.config, 'wire_mode', 'LEGACY_EXACT') == 'QWEN_NATIVE_DUAL_TRACK_V1':
                # read_chat validated model, completion boundary, counts and visible deltas.
                self.ended = True
                self.finish_reason = result['finish_reason']
                if self.finish_reason == 'length' or len(self.message) > self.max_final_chars:
                    return 'BUDGET'
                if not self.message.strip():
                    return 'EMPTY'
                if not self.message_ended or any(x in self.message for x in ('<think>', '</think>', '<tool_call>', '<|im_')):
                    raise VisionAbort('PROTOCOL')
                return 'SUCCESS'
            output = result.get('output'); stats = result.get('stats')
            if type(output) is not list or type(stats) is not dict:
                raise VisionAbort('PROTOCOL')
            values = [stats.get(k) for k in ('input_tokens', 'total_output_tokens', 'reasoning_output_tokens')]
            if any(type(v) is not int for v in values):
                raise VisionAbort('PROTOCOL')
            inputs, total, reason = values
            if not (0 < inputs < self.config.context_length and 0 <= reason <= total <= self.max_output_tokens and inputs+total <= self.config.context_length):
                raise VisionAbort('PROTOCOL')
            if self.reasoning == 'off' and reason != 0:
                raise VisionAbort('CONTROL_UNVERIFIED')
            messages = []; reasoning = []
            for item in output:
                if type(item) is not dict or item.get('type') not in ('message', 'reasoning') or type(item.get('content')) is not str:
                    raise VisionAbort('PROTOCOL')
                (messages if item['type'] == 'message' else reasoning).append(item['content'])
            if len(messages)>1 or len(reasoning)>1 or ''.join(messages)!=self.message or hashlib.sha256(''.join(reasoning).encode()).digest()!=self.reason_hash.digest():
                raise VisionAbort('PROTOCOL')
            if ((self.reason_started and not self.reason_ended) or
                    (reason > 0 and not self.reason_started) or
                    (self.reason_bytes > 0 and reason == 0)):
                raise VisionAbort('PROTOCOL')
            if self.config.configured_role:
                ttft = stats.get('time_to_first_token_seconds')
                def prompt_count(name):
                    value = stats.get(name)
                    return value if type(value) is int and 0 <= value <= inputs else None
                hit = stats.get('cache_hit')
                self.cache_observation = dict(cache_hit=hit if type(hit) is bool else None,
                    cached_tokens=prompt_count('cached_tokens'), prefill_tokens=prompt_count('prefill_tokens'),
                    ttft_seconds=ttft if type(ttft) in (int,float) and math.isfinite(ttft) and ttft >= 0 else None,
                    prefill_seconds=None, physical_cache_id=None)
            self.vision_processing_report = result.get('vision_processing_report')
            self.reasoning_end_hash_verified = True
            self.ended = True
            self.stats = dict(prompt_tokens=inputs, completion_tokens=total, reasoning_tokens=reason,
                reasoning_chars=self.reason_chars, reasoning_bytes=self.reason_bytes, events=self.events)
            finish = result.get('finish_reason', stats.get('finish_reason', result.get('stop_reason')))
            if finish in ('length', 'max_tokens', 'maxPredictedTokensReached') or total>=self.max_output_tokens-1:
                return 'BUDGET'
            if finish is not None and finish not in ('stop', 'eos', 'eosFound', 'stopStringFound'):
                raise VisionAbort('PROTOCOL')
            if not self.message.strip(): return 'EMPTY'
            if len(self.message.strip())>self.max_final_chars: return 'BUDGET'
            if not self.message_ended or total==0 or any(x in self.message for x in ('<think>','</think>','<tool_call>','<|im_')):
                raise VisionAbort('PROTOCOL')
            return 'SUCCESS'
        return super().feed(kind, data)


class _StreamEvidence:
    """Sanitized receipt, not a raw SSE archive or full offline replay.

    Received hashes cover decoded {event, data} canonical JSON. Raw event
    values go to the original parser first. Visible text is persisted only
    after SUCCESS; partial/rejected text has no trustworthy final boundary.
    """
    KINDS = frozenset(('chat.start', 'chat.end', 'reasoning.start',
        'reasoning.delta', 'reasoning.end', 'message.start', 'message.delta',
        'message.end', 'prompt_processing.start', 'prompt_processing.progress',
        'prompt_processing.end'))

    def __init__(self, parser):
        self.parser = parser
        self.rows = []
        self.frames = []
        self.http_error_body = None

    def consume(self, kind, data):
        row = dict(sequence=len(self.rows)+1,
            event=kind if kind in self.KINDS else 'UNSUPPORTED_EVENT',
            canonical_received_event_sha256=digest(dict(event=kind, data=data)),
            persisted_event_sha256=None, validation='REJECTED')
        self.rows.append(row)
        outcome = self.parser.feed(kind, data)
        row['validation'] = 'PARSER_ACCEPTED'
        frame = None
        if not kind.startswith('reasoning.'):
            safe = dict(type=kind)
            if kind == 'chat.start':
                safe['model_instance_id'] = self.parser.declared_model
            elif kind == 'message.delta':
                # In memory only until seal confirms the final visible boundary.
                safe['content'] = data['content']
            elif kind == 'chat.end':
                result = data['result']; stats = result['stats']
                safe['result'] = dict(model_instance_id=self.parser.declared_model,
                    output=[dict(type='message', content=self.parser.message)],
                    stats={k:stats[k] for k in ('input_tokens', 'total_output_tokens',
                                              'reasoning_output_tokens')})
                finish = result.get('finish_reason', stats.get('finish_reason', result.get('stop_reason')))
                if finish in ('stop', 'eos', 'eosFound', 'stopStringFound', 'length',
                              'max_tokens', 'maxPredictedTokensReached'):
                    safe['result']['finish_reason'] = finish
            frame = dict(event=kind, data=safe)
        self.frames.append((row, frame))
        return outcome

    def seal(self, outcome):
        visible = self.parser.message if outcome == 'SUCCESS' else ''
        persisted = []
        for row, frame in self.frames:
            if frame is None:
                continue
            if outcome != 'SUCCESS':
                frame['data'].pop('content', None)
                if 'result' in frame['data']:
                    frame['data']['result'].pop('output', None)
            row['persisted_event_sha256'] = digest(frame)
            persisted.append(frame)
        p = self.parser
        mode = 'REQUESTED_OFF'
        if p.reasoning == 'on':
            mode = ('REASONING_STREAM_OBSERVED' if p.reason_started and p.reason_ended
                and p.reason_bytes > 0 and p.reasoning_end_hash_verified
                and p.stats.get('reasoning_tokens', 0) > 0 else 'REQUESTED_ON_EFFECT_UNOBSERVED')
        receipt = dict(schema='TCF_SANITIZED_STREAM_V1', reasoning_mode_evidence=mode,
            raw_sse_bytes_preserved=False, full_reasoning_offline_replay_available=False,
            received_hash_domain='CANONICAL_DECODED_EVENT_WRAPPER',
            reasoning_text_sha256=p.reason_hash.hexdigest(),
            reasoning_chars=p.reason_chars, reasoning_bytes=p.reason_bytes,
            reasoning_hash_scope='PARSER_ACCUMULATED_INCLUDING_LIMIT_TRIGGERING_DELTA',
            reasoning_started=p.reason_started, reasoning_ended=p.reason_ended,
            chat_end_reasoning_hash_verified=p.reasoning_end_hash_verified,
            visible_text_policy='SUCCESS_ONLY_OTHERWISE_HASH_AND_COUNTS',
            accumulated_visible_sha256=hashlib.sha256(p.message.encode(errors='surrogatepass')).hexdigest(),
            accumulated_visible_hash_encoding='UTF8_SURROGATEPASS_FOR_INVALID_UNICODE',
            accumulated_visible_chars=len(p.message), events=self.rows)
        if p.config.backend != 'omlx' and not p.config.lmstudio_stream:
            receipt['received_hash_domain'] = 'NORMALIZED_NATIVE_JSON_EVENTS'
        if p.config.backend == 'omlx':
            receipt.update(received_hash_domain='NORMALIZED_OPENAI_CHAT_EVENTS',
                           reasoning_text_sha256=None, reasoning_chars=None, reasoning_bytes=None,
                           reasoning_started=None, reasoning_ended=None, reasoning_hash_scope=None,
                           chat_end_reasoning_hash_verified=None)
        if self.http_error_body is not None:
            receipt['http_error_body'] = self.http_error_body
        return visible, persisted, receipt

    def observation(self, facts):
        """Emit independent facets from this parser's original observed frames."""
        def unknown():return dict(status='UNKNOWN',qualification='UNKNOWN',evidence_refs=[],value=None)
        facets={name:unknown() for name in
                ('actual_start','terminal','usage','backend_identity','input_exposure')}
        def event_ref(row):return dict(stream_event_seq=row['sequence'],
            canonical_event_sha256=row['canonical_received_event_sha256'])
        def observed(name,qualification,value,row):
            facets[name]=dict(status='OBSERVED',qualification=qualification,
                              evidence_refs=[event_ref(row)],value=value)
        for row in self.rows:
            if row['validation']!='PARSER_ACCEPTED':continue
            if row['event']=='chat.start':
                observed('backend_identity','PROTOCOL_DECLARED_INSTANCE_ONLY',
                    dict(declared_instance_id=self.parser.declared_model,backend_generation=None),row)
            if row['event']=='chat.end':
                observed('terminal','PARSER_VALIDATED_CHAT_END',
                    dict(protocol_terminal='chat.end',backend_operation_terminal='UNKNOWN'),row)
                stats=self.parser.stats
                if stats.get('prompt_tokens') is None or stats.get('completion_tokens') is None:
                    continue
                observed('usage','PARSER_VALIDATED_CHAT_END_STATS',
                    dict(input_tokens=stats['prompt_tokens'],output_tokens=stats['completion_tokens'],
                         reasoning_tokens=stats['reasoning_tokens'],coverage='ATTEMPT_TOTAL',finality='FINAL'),row)
        witness=facts.get('physical_start')
        # A later sender/parser qualification downgrade must not erase the raw
        # first-write witness or turn facet projection into a new terminal
        # exception. Its current qualification is independently UNKNOWN.
        if (facts.get('transport_origin')=='LOCAL_TRANSPORT'
                and type(witness) is dict and witness.get('status')=='FIRST_WRITE_OBSERVED'):
            facets['actual_start']=dict(status='OBSERVED',qualification='LOCAL_FIRST_WRITE',
                evidence_refs=[dict(physical_start_sha256=digest(witness))],value=copy.deepcopy(witness))
        value=dict(schema='TRANSPORT_OBSERVATION_V1',attempt_ref=facts['attempt_evidence_ref'],
            stream_generation=facts['stream_generation'],origin=facts['transport_origin'],facets=facets)
        return validate_transport_observation(value,attempt_ref=facts['attempt_evidence_ref'],receipt=facts)


def _stream_error(exc, *, legacy_pre_response=False):
    # Never persist arbitrary exception values after receiving model data.
    # Preserve the historical off-mode pre-response transport diagnostics.
    if legacy_pre_response and isinstance(exc, OSError):
        return type(exc).__name__+':'+str(exc)
    code = str(exc)
    if isinstance(exc, VisionAbort) and (code in ('PROTOCOL', 'IDENTITY',
            'CONTROL_UNVERIFIED', 'BUDGET', 'REPETITION', 'NETWORK_UNKNOWN',
            'RESPONSE_PROTOCOL') or re.fullmatch(r'HTTP_[1-5][0-9]{2}', code)):
        return 'VisionAbort:'+code
    if isinstance(exc, ContextHold) and code in (
            'HOLD_CONTEXT:CANCELLED', 'HOLD_CONTEXT:WALL_DEADLINE_EXPIRED',
            'HOLD_CONTEXT:REQUEST_MUTATED', 'HOLD_CONTEXT:OWNER_REVALIDATION_FAILED',
            'HOLD_CONTEXT:WIRE_WRAPPER_FIELDS', 'HOLD_CONTEXT:WIRE_BIDIRECTIONAL_MISMATCH',
            'HOLD_CONTEXT:WIRE_MUTATED'):
        return 'ContextHold:'+code
    return 'STREAM_EXCEPTION:'+type(exc).__name__


def provider_accounting_metrics(receipt):
    """Explicit semantics from the actual P033 observation, never legacy usage.

    Local active duration is its own metric; it does not assert backend compute
    time or backend termination. Synthetic/proxy facts cannot earn refunds.
    """
    observation=receipt.get('transport_observation')
    if observation is None:return None
    from xcsoa_runtime.tessera.tessera_wire import validate_transport_observation
    observation=validate_transport_observation(observation,
        attempt_ref=receipt.get('attempt_evidence_ref'),receipt=receipt)
    if observation['origin']!='LOCAL_TRANSPORT':return None
    metrics=[];usage=observation['facets']['usage']
    if usage['status']=='OBSERVED' and usage['qualification']=='PARSER_VALIDATED_CHAT_END_STATS':
        for name,path,coverage in (('input_tokens','prompt_tokens','ATTEMPT_INPUT'),
                                   ('output_tokens','completion_tokens','ATTEMPT_OUTPUT')):
            metrics.append(dict(metric=name,unit='tokens',coverage=coverage,finality='FINAL',
                value=receipt['usage'][path],supersedes=[],source_path=['usage',path],source_facet='usage'))
    terminal=observation['facets']['terminal']
    elapsed=receipt.get('elapsed')
    if (terminal['status']=='OBSERVED' and terminal['qualification']=='PARSER_VALIDATED_CHAT_END'
            and type(elapsed) in (int,float) and math.isfinite(elapsed) and elapsed>=0
            and receipt.get('backend_completed') is True and receipt.get('submission_state')=='COMPLETED'):
        metrics.append(dict(metric='active_seconds',unit='seconds',coverage='LOCAL_ACTIVE',finality='FINAL',
            value=elapsed,supersedes=[],source_path=['elapsed'],source_facet='local_elapsed'))
    if not metrics:return None
    return dict(schema='B05_PROVIDER_METRICS_V1',attempt_ref=receipt['attempt_evidence_ref'],
        stream_generation=receipt['stream_generation'],metrics=metrics)


@dataclass(frozen=True, slots=True)
class _PreparedBudgetOrigin:
    raw: bytes
    artifact_sha256: str
    account_sha256: str
    binding_sha256: str


def _scoped_budget_origin_readers():
    from xcsoa_runtime.workspace import storage
    validator, encoder = storage.validate_budget_origin_witness, storage.canonical
    if (validator is not _ORIGINAL_BUDGET_ORIGIN_VALIDATOR
            or encoder is not _ORIGINAL_BUDGET_CANONICAL):
        raise storage.UnsupportedSchema('SCHEMA_UNSUPPORTED:budget origin preflight readers')
    return validator, encoder


_WARM_WITNESS_PREFIX_LOCK = threading.Lock()
_WARM_WITNESS_PREFIX_CACHE = {}


def _prepare_scoped_budget_origin(account, binding, witness, physical_bytes, memory_rows, readers, resume):
    """Build the original witness from frozen JSONL and run its cold content oracle (with exact-byte prefix reuse)."""
    from xcsoa_runtime.workspace.storage import JournalRecoveryError, UnsupportedSchema
    validator, encoder = readers
    current_validator, current_encoder = _scoped_budget_origin_readers()
    if validator is not current_validator or encoder is not current_encoder:
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget origin preflight readers')

    def checkpoint():
        if not resume.is_set():
            resume.wait()

    checkpoint()
    lines = physical_bytes.split(b'\n')[:-1]
    if (len(lines) != len(memory_rows) or not physical_bytes.endswith(b'\n')
            or digest(physical_bytes) != witness['prefix_sha256']):
        raise JournalRecoveryError('BUDGET_CONTROLLER_WITNESS_PREFIX')
    body = {}
    body['physical_rows'] = []
    start_row = 0
    origin_key = str(witness.get('origin_root_ref') or '')
    if origin_key and encoder is _ORIGINAL_BUDGET_CANONICAL:
        with _WARM_WITNESS_PREFIX_LOCK:
            cached_prefix = _WARM_WITNESS_PREFIX_CACHE.get(origin_key)
        if cached_prefix is not None:
            prev_bytes, prev_decoded = cached_prefix
            prev_n = len(prev_decoded)
            if (0 < prev_n <= len(lines)
                    and len(physical_bytes) >= len(prev_bytes)
                    and physical_bytes[:len(prev_bytes)] == prev_bytes):
                # Exact physical byte prefix match + C-speed RAM dict equality check (zero claimed-hash trust).
                ram_ok = True
                for idx_chk in range(0, prev_n, 512):
                    checkpoint()
                    end_chk = min(prev_n, idx_chk + 512)
                    if list(memory_rows[idx_chk:end_chk]) != prev_decoded[idx_chk:end_chk]:
                        ram_ok = False
                        break
                if ram_ok:
                    body['physical_rows'] = list(prev_decoded)
                    start_row = prev_n
    # Verify any unverified suffix lines against canonical RAM encoding and decode from physical bytes.
    for start in range(start_row, len(lines), 256):
        checkpoint()
        block = lines[start:start + 256]
        for index, line in enumerate(block, start):
            if encoder(memory_rows[index]).encode() != line:
                raise JournalRecoveryError('BUDGET_CONTROLLER_WITNESS_PREFIX')
        body['physical_rows'].extend(json.loads(b'[' + b','.join(block) + b']'))
    if origin_key and encoder is _ORIGINAL_BUDGET_CANONICAL and len(physical_bytes) <= 128 * 1024 * 1024:
        with _WARM_WITNESS_PREFIX_LOCK:
            if len(_WARM_WITNESS_PREFIX_CACHE) >= 16 and origin_key not in _WARM_WITNESS_PREFIX_CACHE:
                _WARM_WITNESS_PREFIX_CACHE.clear()
            _WARM_WITNESS_PREFIX_CACHE[origin_key] = (physical_bytes, list(body['physical_rows']))
    checkpoint()
    fields = [b'"physical_rows":[' + b','.join(lines) + b']']
    for name, field in witness.items():
        if name == 'selected_event_ids':
            # The same canonical JSON array can be encoded in bounded slices.
            # Keep the pause checkpoint between slices, including for long histories.
            if type(field) is not list:
                raise JournalRecoveryError('BUDGET_CONTROLLER_WITNESS_SHAPE')
            parts = []
            for start in range(0, len(field), 256):
                checkpoint()
                chunk = encoder(field[start:start + 256]).encode()
                if not (chunk.startswith(b'[') and chunk.endswith(b']')):
                    raise JournalRecoveryError('BUDGET_CONTROLLER_WITNESS_SHAPE')
                parts.append(chunk[1:-1])
            value = b'[' + b','.join(parts) + b']'
            body[name] = field
        else:
            value = encoder(field).encode()
            decoded = json.loads(value)
            if encoder(decoded).encode() != value:
                raise ValueError('BUDGET_PREPARED_ORIGIN_STALE')
            body[name] = decoded
        fields.append(encoder(name).encode() + b':' + value)
    checkpoint()
    raw = b'{' + b','.join(sorted(fields)) + b'}'
    validator(account, binding, body, _canonical=encoder, _checkpoint=checkpoint)
    return _PreparedBudgetOrigin(raw, digest(raw), digest(encoder(account).encode()), digest(encoder(binding).encode()))


def _check_work_load_eligible(controller, work_id, revision, *, check_loop_busy=False, allow_active_owner=False):
    """Pre-check work state, loop busy, closed trace, and dispatch_held before cold load."""
    work = controller.works.get(work_id)
    token = controller.tokens.get(work_id)
    if (not work or work['revision'] != revision or token is None or token.is_set()
            or work.get('input_pending')
            or work.get('state') not in ('NEW', 'READY')):
        raise ValueError('MODEL_LOAD_SPONSOR_WORK_CHANGED')
    loop = getattr(controller, 'execution_loop', None)
    same_owner_attempt = False
    if loop is not None:
        active_attempt = getattr(loop, '_attempt', None)
        same_owner_attempt = (
            allow_active_owner
            and active_attempt is not None
            and getattr(active_attempt, 'work_id', None) == work_id
            and getattr(active_attempt, 'revision', None) == revision
            and getattr(loop, '_owner', None) in (None, threading.get_ident())
        )
        if active_attempt is not None and not same_owner_attempt:
            raise ValueError('EXECUTION_LOOP_BUSY')
        if check_loop_busy and loop.is_running and getattr(loop, '_owner', None) != threading.get_ident():
            raise ValueError('EXECUTION_LOOP_BUSY')
    bridge = getattr(controller, 'work_trace_bridge', None)
    if bridge is not None:
        if bridge.is_closed(work_id):
            raise ValueError('MODEL_LOAD_WORK_CLOSED')
        if bridge.trace.dispatch_held(work_id):
            if not (
                same_owner_attempt
                and all(
                    wid == work_id and kind == 'TOOL'
                    for wid, kind, _, _ in bridge.trace._unresolved_operations()
                )
            ):
                raise ValueError('MODEL_LOAD_DISPATCH_HELD')
    return work, token


class RunBudget:
    def __init__(self):
        self.requests = 0
        self.active_seconds = 0.0
        self._opaque_uncertain = False
        self._account_uncertain = False
        self.lock = threading.RLock()
        self.compute_slot = threading.Lock()
        self.profile_identity = None
        self._journal = None
        self._account = None
        self._controller_bindings = {}
        self._retrieval_live = set()
        self._schema = None
        self._prepared_origin = None
        self.unlimited_chat_budget = False

    def _get_uncertain(self):
        return self._opaque_uncertain or self._account_uncertain

    def _set_uncertain(self, value):
        if type(value) is not bool:raise ValueError('BUDGET_UNKNOWN_TYPED_FLAG_REQUIRED')
        if value:self._opaque_uncertain=True
        elif self._opaque_uncertain or self._account_uncertain:
            raise ValueError('BUDGET_UNKNOWN_OWNER_SETTLEMENT_REQUIRED')

    uncertain=property(_get_uncertain,_set_uncertain)

    @property
    def service_account(self):
        from xcsoa_runtime.workspace.storage import SERVICE_BUDGET_SCHEMAS
        return self._schema in SERVICE_BUDGET_SCHEMAS

    def effective_deadline(self, call_deadline):
        account_deadline = self._account['deadline']
        if account_deadline is None:
            return call_deadline
        return account_deadline if call_deadline is None else min(call_deadline, account_deadline)

    def bind_account(self, journal, *, account_ref, root_ref, responsibility_ref,
                     deadline, max_requests=48, max_seconds=1200, max_tokens=None,
                     source_receipt):
        """Bind the original authorized account, never infer one from a Provider root."""
        if 'service_ref' in source_receipt:
            raise ValueError('SERVICE_ACCOUNT_REQUIRES_OPERATOR_CONFIGURATION')
        return self._bind_account(journal, account_ref=account_ref, root_ref=root_ref,
            responsibility_ref=responsibility_ref, deadline=deadline, max_requests=max_requests,
            max_seconds=max_seconds, max_tokens=max_tokens, source_receipt=source_receipt)

    def _bind_account(self, journal, *, account_ref, root_ref, responsibility_ref,
                      deadline, max_requests, max_seconds, max_tokens, source_receipt):
        from xcsoa_runtime.workspace.storage import (Journal, BUDGET_ACCOUNT, BUDGET_CONTINUED,
            BUDGET_SCHEMA, BUDGET_SCHEMA_V2, SERVICE_BUDGET_SCHEMA, SHARED_SERVICE_BUDGET_SCHEMA, budget_root_ref, _budget_shape, _require_budget_readers)
        if type(journal) is not Journal:
            raise ValueError('BUDGET_ORIGINAL_ROOT_MISMATCH')
        _require_budget_readers(journal)
        if root_ref != budget_root_ref(journal.root):
            raise ValueError('BUDGET_ORIGINAL_ROOT_MISMATCH')
        account = json.loads(canonical(dict(account_ref=account_ref, root_ref=root_ref,
            responsibility_ref=responsibility_ref, deadline=deadline, max_requests=max_requests,
            max_seconds=max_seconds, max_tokens=max_tokens, source_receipt=source_receipt)))
        schema = BUDGET_SCHEMA_V2 if 'controller_policy' in source_receipt else BUDGET_SCHEMA
        if 'service_ref' in source_receipt:
            schema = SHARED_SERVICE_BUDGET_SCHEMA if "controller_policy" in source_receipt else SERVICE_BUDGET_SCHEMA
        account_identity = digest([account[k] for k in ('account_ref', 'responsibility_ref', 'root_ref')])
        event = dict(kind=BUDGET_ACCOUNT, required_schema=schema, event_id='budget-account:' + account_identity,
            account=account)
        _budget_shape(event)
        with self.lock, journal._mutex:
            state = journal._borrow_budget_view()
            old = state['account']
            unlimited_v7_renewal = (
                bool(getattr(self, 'unlimited_chat_budget', False))
                and schema == SHARED_SERVICE_BUDGET_SCHEMA
                and old is not None
                and state['schema'] == SHARED_SERVICE_BUDGET_SCHEMA
                and canonical(old) != canonical(account)
                and old['root_ref'] == account['root_ref']
            )
            if unlimited_v7_renewal:
                # Preserve durable ledger account_ref/responsibility_ref if manifest changed them,
                # recomputing policy_sha256 / identity_sha256 so _budget_shape stays cryptographically valid.
                if (account['account_ref'] != old['account_ref']
                        or account['responsibility_ref'] != old['responsibility_ref']):
                    account['account_ref'] = old['account_ref']
                    account['responsibility_ref'] = old['responsibility_ref']
                    sr = dict(account['source_receipt'])
                    sr['policy_sha256'] = digest({k: v for k, v in account.items() if k != 'source_receipt'})
                    if 'identity_sha256' in sr:
                        sr['identity_sha256'] = digest([sr['service_ref'], sr['policy_sha256']])
                    account['source_receipt'] = sr
                    account_identity = digest([account[k] for k in ('account_ref', 'responsibility_ref', 'root_ref')])
                    event['account'] = account
                    event['event_id'] = 'budget-account:' + account_identity
                if canonical(old) == canonical(account):
                    unlimited_v7_renewal = False
            continuing = (schema in (SERVICE_BUDGET_SCHEMA, SHARED_SERVICE_BUDGET_SCHEMA)
                          and state['schema'] in (BUDGET_SCHEMA, BUDGET_SCHEMA_V2)
                          or schema == SHARED_SERVICE_BUDGET_SCHEMA and state['schema'] == SERVICE_BUDGET_SCHEMA
                          or unlimited_v7_renewal)
            if (self._journal is not None and (self._journal is not journal
                    or canonical(self._account) != canonical(old if continuing else account))):
                raise ValueError('BUDGET_ACCOUNT_REBIND_FORBIDDEN')
            if old is not None and not continuing and canonical(old) != canonical(account):
                raise ValueError('BUDGET_ACCOUNT_MISMATCH')
            if self._journal is None and (self.requests or self.active_seconds or self.uncertain):
                raise ValueError('LEGACY_BUDGET_MIGRATION_REQUIRED')
            if (old is None or continuing) and account['deadline'] is not None and time.time() >= account['deadline']:
                raise ValueError('BUDGET_DEADLINE')
            if continuing:
                if any(old[k] != account[k] for k in ('account_ref', 'root_ref', 'responsibility_ref')):
                    raise ValueError('BUDGET_ACCOUNT_MISMATCH')
                if self._opaque_uncertain:
                    raise ValueError('LEGACY_BUDGET_MIGRATION_REQUIRED')
                if set(state['unresolved']) & journal._budget_live:
                    raise ValueError('SERVICE_BUDGET_LEGACY_CALL_IN_FLIGHT')
                continuation_id = 'budget-continued:' + account_identity
                if schema == SHARED_SERVICE_BUDGET_SCHEMA:
                    continuation_id += ':v7'
                    if unlimited_v7_renewal:
                        continuation_id += f":rev{state['accounting_revision']}:{digest(account)[:12]}"
                event.update(kind=BUDGET_CONTINUED, event_id=continuation_id,
                             previous_account_sha256=digest(old), accounting_revision=state['accounting_revision'])
            if old is None or continuing:
                previous_journal, self._journal = self._journal, journal
                try:
                    self._append(event)
                except BaseException:
                    self._journal = previous_journal
                    raise
            self._journal, self._account, self._schema = journal, account, schema
            if continuing:
                self._controller_bindings.clear()
            return self.refresh()

    def _require_controller_readers(self, controller):
        from xcsoa_runtime.workspace.storage import UnsupportedSchema
        for owner_key, readers in _BUDGET_ORIGIN_READERS:
            instance = controller if owner_key == 'controller' else controller.journal
            for function in readers:
                bound = getattr(instance, function.__name__, None)
                if (getattr(bound, '__self__', None) is not instance
                        or getattr(bound, '__func__', None) is not function):
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget origin reader:' + function.__qualname__)

    def bind_controller(self, controller, *, go_sha256, identity_sha256):
        """Qualify an actual original Controller against the frozen GO allowlist."""
        from xcsoa_runtime.workspace.controller import Controller
        from xcsoa_runtime.workspace.storage import (Journal, MULTIROOT_BUDGET_SCHEMAS, budget_root_ref,
            validate_budget_controller_policy, _require_budget_readers)
        if type(controller) is not Controller or type(controller.journal) is not Journal:
            raise ValueError('BUDGET_ORIGINAL_CONTROLLER_REQUIRED')
        if self._journal is None or self._schema not in MULTIROOT_BUDGET_SCHEMAS:
            raise ValueError('BUDGET_CONTROLLER_DECLARATION_REQUIRED')
        _require_budget_readers(self._journal, self)
        self._require_controller_readers(controller)
        root = budget_root_ref(controller.journal.root)
        source = self._account['source_receipt']
        if (root not in validate_budget_controller_policy(source)
                or go_sha256 != source['go_sha256'] or identity_sha256 != source['identity_sha256']):
            raise ValueError('BUDGET_CONTROLLER_GO_BINDING_MISMATCH')
        with controller.lock, self.lock, controller.journal._mutex, self._journal._mutex:
            controller.journal._borrow_committed_view()
            self._refresh_locked()
            if self._account['deadline'] is not None and time.time() >= self._account['deadline']:
                raise ValueError('BUDGET_DEADLINE')
            self._controller_bindings[controller] = (controller.journal, root, go_sha256, identity_sha256)
        return dict(schema='B05_CONTROLLER_ACCOUNT_BINDING_V1', origin_root_ref=root,
            account_ref=self._account['account_ref'], root_ref=self._account['root_ref'],
            responsibility_ref=self._account['responsibility_ref'], go_sha256=go_sha256)

    def release_service_controller(self, controller):
        with self.lock:
            self._controller_bindings.pop(controller, None)

    def owns_service_controller(self, controller):
        from xcsoa_runtime.workspace.storage import SHARED_SERVICE_BUDGET_SCHEMA, budget_root_ref
        if self._journal is None or not self.service_account:
            return False
        if self._schema != SHARED_SERVICE_BUDGET_SCHEMA:
            return self._journal is controller.journal
        bound = self._controller_bindings.get(controller)
        return (bound is not None and bound[0] is controller.journal
                and bound[1] == budget_root_ref(controller.journal.root)
                and bound[2:] == (self._account['source_receipt']['go_sha256'],
                                   self._account['source_receipt']['identity_sha256']))

    def _publish_witness(self, name, value, schema, existing=None):
        from xcsoa_runtime.workspace.storage import SHARED_SERVICE_BUDGET_SCHEMA
        if self._schema == SHARED_SERVICE_BUDGET_SCHEMA:
            return self._journal.publish_scoped_budget_witness(self, name, value, existing)
        if existing is not None:
            return self._journal.bind_artifact(existing)
        return self._journal.artifact(name, value, bind=True, required_schema=schema)

    def _controller_witness_source(self, controller, origin, snapshot, system, projected_text):
        """Resolve the original attempt and input on the borrowed committed cut."""
        from xcsoa_runtime.workspace.storage import budget_root_ref
        self._require_controller_readers(controller)
        bound = self._controller_bindings.get(controller)
        journal = controller.journal
        if (bound is None or bound[0] is not journal or bound[1] != budget_root_ref(journal.root)
                or bound[2] != self._account['source_receipt']['go_sha256']
                or bound[3] != self._account['source_receipt']['identity_sha256']):
            raise ValueError('BUDGET_CONTROLLER_GO_BINDING_MISMATCH')
        # This proof is consumed synchronously while both Journal mutexes are
        # held. The acknowledged row bodies already belong to the source Journal.
        view = journal._borrow_committed_view()
        if origin['kind'] == 'model_start':
            reference = origin['input']
        else:
            contexts = [r for r in view['events'] if r['kind'] == 'CONTEXT_COMPILED'
                and r.get('work_id') == snapshot['work_id'] and r.get('context_id') == origin['context_id']
                and r.get('context_revision') == origin['context_revision']]
            if len(contexts) != 1: raise ValueError('BUDGET_CONTROLLER_INPUT_UNBOUND')
            starts = [r for r in view['events'] if r['kind'] == 'model_start'
                and r.get('input', {}).get('ref') == contexts[0]['projection_ref']]
            if len(starts) != 1: raise ValueError('BUDGET_CONTROLLER_INPUT_UNBOUND')
            reference = starts[0]['input']
        raw = journal._ingress_artifact(reference)
        body = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
        if (canonical(body.get('snapshot')) != canonical(snapshot) or body.get('system') != system
                or canonical(body.get('model_projection', body['snapshot'])) != projected_text):
            raise ValueError('BUDGET_CONTROLLER_INPUT_UNBOUND')
        return bound, view, reference, body

    def _controller_witness(self, controller, origin, snapshot, system, projected_text):
        """Borrow the exact original acknowledged view while both Journals are locked."""
        bound, view, reference, body = self._controller_witness_source(
            controller, origin, snapshot, system, projected_text)
        journal = controller.journal
        witness = dict(schema='B05_CONTROLLER_ATTEMPT_WITNESS_V1', origin_root_ref=bound[1],
            go_sha256=bound[2], identity_sha256=bound[3], physical_rows=journal._rows[:],
            prefix_sha256=view['prefix_sha256'],
            selected_event_ids=[r['event_id'] for r in view['events']
                if r['event_id'] in journal._event_ids], event=copy.deepcopy(origin),
            input_artifact=copy.deepcopy(reference), input_body=body)
        name = 'budget_origins/'+digest([bound[1], origin['event_id']])+'.json'
        return name, witness

    def _controller_origin(self, controller, origin, snapshot, system, projected_text):
        """Capture verified original rows/input as evidence in the one account Journal."""
        name, witness = self._controller_witness(controller, origin, snapshot, system, projected_text)
        path = self._journal.root/name
        if path.exists():
            raw = path.read_bytes(); reference = dict(ref=name, sha256=hashlib.sha256(raw).hexdigest())
            old = self._journal._borrow_ingress_artifact(reference)
            for key in ('schema', 'origin_root_ref', 'go_sha256', 'identity_sha256',
                        'event', 'input_artifact', 'input_body'):
                if canonical(old.get(key)) != canonical(witness[key]):
                    raise ValueError('BUDGET_CONTROLLER_WITNESS_CONFLICT')
            # The already captured immutable prefix belongs to this same
            # original event; later unrelated facts do not change its identity.
            return self._publish_witness(name, old, self._schema, reference)
        return self._publish_witness(name, witness, self._schema)

    def _append(self, event):
        journal = self._journal
        if journal._accepting_budget is not None:
            raise RuntimeError('BUDGET_ACCEPTANCE_REENTRANT')
        journal._accepting_budget = (self, event, self._prepared_origin)
        try:
            return journal.event(**event)
        finally:
            journal._accepting_budget = None

    def refresh(self, *, include_snapshot=True):
        """Update the live counters; detach the public accounting snapshot on demand."""
        if self._journal is None:
            raise ValueError('DURABLE_BUDGET_BINDING_REQUIRED')
        with self.lock, self._journal._mutex:
            state = self._refresh_locked()
            if include_snapshot:
                return copy.deepcopy(state)

    def _refresh_locked(self):
        """Borrow the account fold only while its mutex and the budget lock are held."""
        from xcsoa_runtime.workspace.storage import _require_budget_readers
        _require_budget_readers(self._journal, self)
        state = self._journal._borrow_budget_view()
        if canonical(state['account']) != canonical(self._account):
            if (getattr(self, 'unlimited_chat_budget', False)
                    and state.get('account') is not None
                    and self._account is not None
                    and state['account'].get('root_ref') == self._account.get('root_ref')):
                self._account = copy.deepcopy(state['account'])
            else:
                raise ValueError('BUDGET_ACCOUNT_MISMATCH')
        if not self.service_account and state['profile_identity'] is not None:
            if self.profile_identity not in (None, state['profile_identity']):
                raise ValueError('TUPLE_BUDGET_OWNER_MISMATCH')
            self.profile_identity = state['profile_identity']
        refunded = state.get('undispatched_load_count', 0)
        previous_refunds = getattr(self, '_undispatched_load_count', 0)
        self.requests = max(self.requests - (refunded - previous_refunds), state['requests'])
        self._undispatched_load_count = refunded
        self.active_seconds = max(self.active_seconds, state['actual_seconds'])
        # Only the original Journal fold can resolve its specific reservation
        # causes. Unattributed/provider/global UNKNOWN is a separate latch.
        pending_reads = {step for step,row in state.get('retrieval', {}).get('steps', {}).items()
                         if row['receipt'] is None and step not in self._retrieval_live}
        if getattr(self, 'unlimited_chat_budget', False) and self.service_account:
            self._account_uncertain = False
        else:
            self._account_uncertain = bool(pending_reads or state['uncertain'] or set(state['unresolved']) - self._journal._budget_live)
        return state


    def require_load_origin(self, work_id, revision, *, runtime, studio_control, allow_active_owner=False):
        if not self._journal:
            raise ValueError('DURABLE_BUDGET_BINDING_REQUIRED')
        if work_id is None:
            from scripts.studio_service_control import ServiceControl
            if type(studio_control) is not ServiceControl or not self.service_account or revision is not None:
                raise ValueError('MODEL_LOAD_STUDIO_CONFIGURATION_REQUIRED')
            allowance, source, _, _ = studio_control.studio_budget_policy(self._journal)
            candidate_account = dict(allowance, source_receipt=source)
            if candidate_account != self._account:
                if not (getattr(self, 'unlimited_chat_budget', False)
                        and self._account is not None
                        and candidate_account.get('root_ref') == self._account.get('root_ref')):
                    raise ValueError('MODEL_LOAD_STUDIO_ACCOUNT_MISMATCH')
            return
        from xcsoa_runtime.workspace.runtime_assembly import RuntimeAssembly
        if type(runtime) is not RuntimeAssembly or runtime.controller._runtime is not runtime:
            raise ValueError('MODEL_LOAD_ORIGINAL_WORK_REQUIRED')
        controller = runtime.controller
        if (controller.journal is not self._journal and controller not in self._controller_bindings
                or controller.provider.budget is not self):
            raise ValueError('MODEL_LOAD_SPONSOR_ACCOUNT_MISMATCH')
        _check_work_load_eligible(
            controller, work_id, revision, check_loop_busy=True, allow_active_owner=allow_active_owner
        )
        work = controller.works[work_id]
        controller.check_execution_authority()
        runtime.sources.require(controller._context_for(work), 'READ')

    @contextmanager
    def f0_operation(self, config, studio_control, request_sha256, anchors):
        """Sponsor a leased F0 job on the original Studio account before its HTTP write."""
        from scripts.studio_service_control import _od02_read
        from xcsoa_runtime.model_provider.model_provider_config import ModelProviderConfig
        from xcsoa_runtime.model_provider.provider_health import NativeLifecycle
        from xcsoa_runtime.context.derived.preprocessing import _active_f0_job
        from xcsoa_runtime.workspace.storage import F0_FAST_COST, F0_FAST_COST_SCHEMA
        marker = _active_f0_job.get()
        if marker is None:
            raise ValueError('F0_ORIGINAL_JOB_REQUIRED')
        worker, job, lease, attempt, current, lock = marker
        runtime = getattr(worker, 'runtime', None)
        self.require_load_origin(None, None, runtime=runtime, studio_control=studio_control)
        options = studio_control.manifest['production_runtime']
        if not options.get('fast_profile'):
            raise ValueError('F0_CONFIGURED_FAST_REQUIRED')
        document = _od02_read(options['fast_profile'])
        pinned = ModelProviderConfig.from_role_profile(document, 'FAST')
        if (pinned != config or runtime is None or not self.owns_service_controller(runtime.controller)
                or self is not runtime.controller.provider.budget):
            raise ValueError('F0_REGISTERED_SERVICE_ACCOUNT_REQUIRED')
        host = runtime._schema_host
        if host._bindings[runtime.scope].preprocessing.worker is not worker:
            raise ValueError('F0_REGISTERED_SOURCE_OWNER_REQUIRED')
        def check_wait():
            if time.monotonic() >= wait_deadline:
                raise ValueError('F0_FAST_RESOURCE_BUSY')

        def check_sources():
            with lock if lock is not None else nullcontext():
                row = worker.queue.conn.execute("SELECT 1 FROM jobs WHERE job_key=? AND state='RUNNING' "
                    "AND attempts=? AND lease_token=? AND lease_until_ms>?", (job.key,attempt,lease,
                    int(time.time()*1000))).fetchone()
                if not row:
                    raise ValueError('F0_JOB_LEASE_REQUIRED')
                issued = worker.resolve_current(job.event())
                refs = tuple(anchor['message_ref'] for anchor in anchors)
                if not issued.authorization.authorize_sources(current.subject, job.scope_ref, refs, anchors=anchors):
                    raise PermissionError('ASSESSMENT_SOURCE_NOT_AUTHORIZED')

        operation = digest([job.key,attempt,request_sha256,config.fingerprint])
        def record(body):
            self._append(dict(kind=F0_FAST_COST,required_schema=F0_FAST_COST_SCHEMA,
                event_id='f0-fast:'+digest([operation,body['action']]),work_id=None,f0=body))

        wait_deadline = time.monotonic()+2
        if getattr(host._member_calls, '_holder', None) is not None or self.compute_slot.locked():
            raise ValueError('F0_FAST_RESOURCE_BUSY')
        with host._member_calls.turn(current.subject, runtime.controller.provider, check_wait):
            pins = identity_pins(pinned, registered=document.get('pins'))
            lifecycle = NativeLifecycle(lease_path=Path(options['model_lease_path']), expected_model_pins=pins)
            lifecycle.configured_readiness(pinned)
            check_sources()
            if getattr(host._member_calls, '_members', None) or not self.compute_slot.acquire(blocking=False):
                raise ValueError('F0_FAST_RESOURCE_BUSY')
            try:
                with self.lock, self._journal._mutex:
                    self._refresh_locked()
                    account = self._account
                    if self.uncertain or account['deadline'] is not None and time.time()+25 > account['deadline']:
                        raise ValueError('F0_FAST_BUDGET_REJECTED')
                    reservation = dict(operation=operation,request_sha256=request_sha256,job_key=job.key,
                        attempt=attempt,profile_sha256=config.fingerprint,bound_seconds=25,bound_tokens=config.context_length,
                        action='RESERVE',elapsed=None,tokens=None,
                        **{k:account[k] for k in ('root_ref','account_ref','responsibility_ref')})
                    record(reservation)
                started = time.monotonic()
                observed = {}
                yield observed
                total = observed.get('tokens')
                if type(total) is int and 0 <= total <= config.context_length:
                    with self.lock, self._journal._mutex:
                        record(dict(reservation,action='OBSERVED',elapsed=time.monotonic()-started,tokens=total))
                # A crash or missing usage retains the conservative reservation.
            finally:
                self.compute_slot.release()

    def embedding_owner(self, runtime, *, profile_sha256, studio_control):
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        from xcsoa_runtime.tessera.execution_loop import _current_attempt
        from xcsoa_runtime.workspace.storage import EMBEDDING_COST, EMBEDDING_COST_SCHEMA
        account = self
        class Owner:
            def __call__(self, op, role, count, size):
                return self.embedding_operation(op, role, count, size, raw=False)

            @contextmanager
            def embedding_operation(self, op, role, count, size, *, raw):
                c = runtime.controller
                meter = current_source_read_meter()
                origin = getattr(meter, 'retrieval_origin', None)
                attempt = _current_attempt.get()
                if origin is not None and origin[:2] == (account,c.executor):
                    work_id, rev = origin[2:]
                elif attempt is not None and attempt[0].workspace is c:
                    work_id, rev = attempt[1].work_id, attempt[1].revision
                elif not raw and role == 'DOCUMENT' and meter is None and attempt is None:
                    work_id, rev = None, None
                else:
                    raise ValueError('EMBEDDING_ORIGINAL_SPONSOR_REQUIRED')
                account.require_load_origin(
                    work_id, rev, runtime=runtime, studio_control=studio_control, allow_active_owner=True
                )
                slot_acquired = account.compute_slot.acquire(blocking=False)
                if not slot_acquired and work_id is not None:
                    # Foreground retrieval waits boundedly instead of failing fast
                    # while background DOCUMENT indexing yields politely immediately.
                    emb_deadline = time.monotonic() + 15.0
                    host_turn = getattr(attempt[0], '_host_turn', None) if attempt is not None else None
                    released_turn = bool(host_turn is not None and host_turn.active)
                    if released_turn:
                        host_turn.release()
                    while not slot_acquired:
                        if attempt is not None and attempt[1].cancel.is_set():
                            raise RuntimeError('MODEL_CANCELLED')
                        if attempt is not None and threading.current_thread() is getattr(runtime, '_resource_thread', None):
                            attempt[0]._drain_arrivals()
                        rem = emb_deadline - time.monotonic()
                        if rem <= 0:
                            break
                        if account.compute_slot.acquire(blocking=True, timeout=min(0.05, rem)):
                            if released_turn:
                                account.compute_slot.release()
                                host_turn.acquire()
                                released_turn = False
                                slot_acquired = account.compute_slot.acquire(blocking=False)
                                if not slot_acquired:
                                    host_turn.release()
                                    released_turn = True
                            else:
                                slot_acquired = True
                if not slot_acquired:
                    raise ValueError('EMBEDDING_RESOURCE_BUSY')
                def record(body):
                    account._append(dict(kind=EMBEDDING_COST,required_schema=EMBEDDING_COST_SCHEMA,
                        event_id='embedding:'+digest([op,body['action']]),work_id=work_id,embedding=body))
                try:
                    with account.lock, account._journal._mutex:
                        state=account._refresh_locked()
                        policy=state['account']
                        bound=45.0
                        if (account.uncertain or policy['deadline'] is not None and time.time()+bound>policy['deadline']):
                            raise ValueError('EMBEDDING_BUDGET_REJECTED')
                        body=dict(operation=op,profile_sha256=profile_sha256,role=role,count=count,input_bytes=size,
                            bound_seconds=bound,elapsed=None,action='RESERVE',work_id=work_id,revision=rev,
                            **{k:policy[k] for k in ('root_ref','account_ref','responsibility_ref')})
                        record(body)
                    started=time.monotonic()
                    yield
                    # A transport exception leaves the durable charge outstanding on the original account.
                    with account.lock, account._journal._mutex:
                        record(dict(body,action='OBSERVED',elapsed=time.monotonic()-started))
                finally:
                    account.compute_slot.release()
        return Owner()

    def reserve_model_load(self, operation, attempt, config, *, work_id, revision, deadline, runtime, studio_control):
        self.require_load_origin(work_id, revision, runtime=runtime, studio_control=studio_control)
        from xcsoa_runtime.workspace.storage import MODEL_LOAD_COST, MODEL_LOAD_COST_SCHEMA
        with self.lock, self._journal._mutex:
            state = self._refresh_locked()
            account = state['account']
            if self.uncertain or work_id is None and not self.service_account:
                raise ValueError('MODEL_LOAD_SPONSOR_UNQUALIFIED')
            bound = 120.0 if getattr(self, 'unlimited_chat_budget', False) else min(120.0, account['max_seconds'] - state['reserved_seconds'])
            deadline = self.effective_deadline(deadline)
            if deadline is not None:
                bound = min(bound, deadline - time.time())
            if bound <= 0:
                raise ValueError('MODEL_LOAD_BUDGET_EXHAUSTED')
            body = dict(operation=operation, attempt=attempt, config=config.fingerprint,
                        work_id=work_id, revision=revision, bound_seconds=bound,
                        root_ref=account['root_ref'], account_ref=account['account_ref'],
                        responsibility_ref=account['responsibility_ref'], action='RESERVE', elapsed=None, witness=None)
            self._append(dict(kind=MODEL_LOAD_COST, required_schema=MODEL_LOAD_COST_SCHEMA, work_id=work_id,
                              event_id='model-load:' + digest([operation, 'RESERVE']), load=body))
            return body

    def settle_model_load(self, reservation, elapsed, witness, *, lifecycle):
        from xcsoa_runtime.model_provider.provider_health import NativeLifecycle
        if type(lifecycle) is not NativeLifecycle:
            raise ValueError('MODEL_COST_OPERATION_WITNESS_REQUIRED')
        NativeLifecycle.verify_cost_witness(lifecycle, reservation, elapsed, witness)
        from xcsoa_runtime.workspace.storage import MODEL_LOAD_COST, MODEL_LOAD_COST_SCHEMA
        with self.lock, self._journal._mutex:
            state = self._refresh_locked()
            prior = state.get('model_loads', {}).get(reservation['operation'])
            if not prior or prior['reservation'] != reservation:
                raise ValueError('MODEL_LOAD_SPONSOR_MISMATCH')
            body = dict(reservation, action='SETTLE', elapsed=elapsed, witness=witness)
            if prior['receipt']:
                if prior['receipt'] != body:
                    raise ValueError('MODEL_LOAD_SETTLEMENT_CONFLICT')
                return
            self._append(dict(kind=MODEL_LOAD_COST, required_schema=MODEL_LOAD_COST_SCHEMA, work_id=body['work_id'],
                              event_id='model-load:' + digest([body['operation'], 'SETTLE']), load=body))

    def _retrieval_record(self, work_id, body, state):
        from xcsoa_runtime.workspace.storage import BUDGET_IO, BUDGET_IO_SCHEMA
        event = dict(kind=BUDGET_IO, required_schema=BUDGET_IO_SCHEMA, work_id=work_id,
            event_id='retrieval-cost:' + digest([body['root_ref'], body['step_id'], body['action']]),
            io=dict(body, previous_accounting_revision=state['accounting_revision'],
                accounting_revision=state['accounting_revision'] + 1))
        return self._append(event)

    def reserve_retrieval(self, controller, executor, work, step_id, limits, deadline_ms):
        from xcsoa_runtime.workspace.storage import budget_root_ref
        if (controller.executor is not executor or controller.works.get(work['id']) is not work
                or controller.provider.budget is not self or self._journal is None
                or controller.journal is not self._journal and controller not in self._controller_bindings):
            raise ValueError('RETRIEVAL_BUDGET_ORIGINAL_EXECUTOR_REQUIRED')
        with self.lock, self._journal._mutex:
            state = self._refresh_locked()
            io = state.get('retrieval', {})
            account = state['account']
            if account['deadline'] is not None:
                deadline_ms = min(deadline_ms, int(account['deadline'] * 1000))
            if time.time() * 1000 >= deadline_ms or self.uncertain:
                raise ValueError('BUDGET_REJECTED')
            # First approved Host window binds the account cap. A later page,
            # Controller or query can spend only the original residual.
            # For a long-lived multi-request service account, scale the account-wide
            # ceiling by max_requests while keeping each single call bounded by `limits`.
            original = io.get('limits', limits)
            if 'limits' not in io and self.service_account and int(account.get('max_requests') or 1) > 1:
                scale = max(1, int(account['max_requests']))
                original = {k: int(v) * scale for k, v in limits.items()}
            if getattr(self, 'unlimited_chat_budget', False):
                remaining = dict(limits)
            else:
                remaining = {k:min(n, original[k] - io.get('used', {}).get(k, 0)) for k,n in limits.items()}
                if min(remaining.values()) < 1:
                    raise ValueError('BUDGET_EXHAUSTED')
            # The Source owner shares an already-open meter and forbids
            # rebinding its byte/VM/deadline window. Check the residual under
            # this account lock, before recording a reservation with no reader.
            from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
            active = current_source_read_meter()
            if active is not None and (remaining['read_bytes'] != active.window.max_bytes
                    or remaining['vm_steps'] != active.window.max_vm_steps
                    or deadline_ms != active.window.deadline_ms):
                raise ValueError('SOURCE_READ_NESTED_WINDOW_REBIND_FORBIDDEN')
            body = dict({k:account[k] for k in ('root_ref','account_ref','responsibility_ref')},
                origin_root_ref=budget_root_ref(controller.journal.root),
                step_id=step_id, revision=work['revision'], deadline_ms=deadline_ms,
                limits=original, bound=remaining, action='RESERVE', cost=None, physical_disk_bytes=None)
            record = self._retrieval_record(work['id'], body, state)
            self._retrieval_live.add(step_id)
            return record

    def settle_retrieval(self, reservation, meter):
        # Only the original live dispatch supplies the Source meter. Loss of
        # this witness leaves the whole reservation outstanding in the fold.
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        if current_source_read_meter() is not meter or getattr(meter, 'retrieval_reservation', None) != reservation['event_id']:
            raise ValueError('RETRIEVAL_ORIGINAL_COST_WITNESS_REQUIRED')
        with self.lock, self._journal._mutex:
            state = self._refresh_locked()
            old = state['retrieval']['steps'][reservation['io']['step_id']]
            if canonical(old['reservation']) != canonical(reservation):
                raise ValueError('RETRIEVAL_COST_RESERVATION_MISMATCH')
            if old['receipt'] is not None:
                return copy.deepcopy(old['receipt'])
            cost = dict(meter.snapshot(), candidate_rows=meter.candidate_rows)
            body = dict(reservation['io'], action='SETTLE', cost=cost)
            record = self._retrieval_record(reservation['work_id'], body, state)
            self._retrieval_live.discard(body['step_id'])
            return record

    def reserve(self, *, attempt, request_hash, profile_identity, bound, bound_basis,
                source_receipt, deadline, expected_accounting_revision=None, _timing=None):
        """One lock/one Journal ACK: exact replay precedes current admission/CAS."""
        from xcsoa_runtime.workspace.storage import (BUDGET_RESERVED, BUDGET_SCHEMA,
            _budget_shape, budget_reservation_receipt)
        if self._journal is None:
            raise ValueError('DURABLE_BUDGET_BINDING_REQUIRED')
        if isinstance(attempt, dict) and attempt.get('kind') == 'BACKGROUND':
            from xcsoa_runtime.tessera.execution_loop import _background_call
            call = _background_call.get()
            if call is None or call.provider.budget is not self or attempt != call.attempt():
                raise ValueError('BACKGROUND_ORIGINAL_CALL_REQUIRED')
            call.check()
        body = json.loads(canonical(dict(
            **{k:self._account[k] for k in ('account_ref','root_ref','responsibility_ref')},
            attempt=attempt, attempt_ref='attempt:' + digest(attempt), request_hash=request_hash,
            profile_identity=profile_identity, bound=bound, bound_basis=bound_basis,
            source_receipt=source_receipt, deadline=deadline, reservation_revision=1,
            accounting_revision=1, previous_accounting_revision=0, slot_consumed=True,
            network_state='NOT_OBSERVED')))
        event = dict(kind=BUDGET_RESERVED, required_schema=self._schema,
            event_id='budget-reserve:' + digest([body[k] for k in ('account_ref','responsibility_ref','root_ref')] + [body['attempt_ref']]),
            work_id=attempt.get('work_id'), reservation=body)
        _budget_shape(event)
        with self.lock, self._journal._mutex:
            state = self._refresh_locked()
            previous = state['reservations'].get(body['attempt_ref'])
            if previous is not None:
                compare = {k:v for k,v in body.items() if k not in ('accounting_revision','previous_accounting_revision')}
                old = {k:v for k,v in previous['reservation'].items() if k not in ('accounting_revision','previous_accounting_revision')}
                if canonical(compare) != canonical(old):
                    raise ValueError('BUDGET_DUPLICATE_CONFLICT')
                return dict(status='ALREADY_RESERVED', **budget_reservation_receipt(previous))
            if (expected_accounting_revision is not None and
                    (type(expected_accounting_revision) is not int or expected_accounting_revision != state['accounting_revision'])):
                raise ValueError('BUDGET_ACCOUNTING_REVISION_STALE')
            if self.uncertain:
                raise ValueError('BUDGET_USAGE_UNKNOWN')
            if time.time() >= self.effective_deadline(deadline):
                raise ValueError('BUDGET_DEADLINE')
            body['previous_accounting_revision'] = state['accounting_revision']
            body['accounting_revision'] = state['accounting_revision'] + 1
            if _timing is not None:
                _timing['ledger_append_started'] = time.monotonic_ns()
            row = self._append(event)
            if _timing is not None:
                _timing['ledger_append_acknowledged'] = time.monotonic_ns()
            self._journal._budget_live.add(row['event_id'])
            self._refresh_locked()
            return dict(status='RESERVED', **budget_reservation_receipt(row))

    def reserve_for_call(self, provider, active, snapshot, system, projected_text, *,
                         seconds, deadline, estimate_basis, _timing=None, on_reserved=None):
        """Consume the actual original Loop attempt; model/caller strings confer nothing."""
        from xcsoa_runtime.workspace.controller import Controller
        from xcsoa_runtime.tessera.execution_loop import owner_read_cut
        from xcsoa_runtime.workspace.storage import (SHARED_SERVICE_BUDGET_SCHEMA, _history_meter,
            _require_budget_readers)
        if active is None or self._journal is None:
            raise ValueError('DURABLE_BUDGET_BINDING_REQUIRED')
        loop, _, worker = active
        c, ledger = loop.workspace, self._journal
        if type(c) is not Controller or c.execution_loop is not loop:
            raise ValueError('BUDGET_ATTEMPT_OWNER_MISMATCH')
        wait = loop.wait_native
        # An original model turn can accept ingress while pure work runs.
        # Existing callers that already own a transaction keep their original cut.
        can_prepare = (self._schema == SHARED_SERVICE_BUDGET_SCHEMA and worker is not None
            and getattr(wait, '__func__', None) is _BUDGET_ORIGIN_WAIT
            and loop._owner == threading.get_ident() and _history_meter.get() is None
            and not any(getattr(lock, '_is_owned', lambda: False)() for lock in
                (owner_read_cut(c), c.lock, self.lock, c.journal._mutex, ledger._mutex))
            and not c.sources.authority.archive.connection.in_transaction)
        with self._foreground_reservation_cut(provider, active, snapshot, system, projected_text,
                                              estimate_basis, _timing) as (ctx, origin, binding):
            if can_prepare and origin['kind'] == 'MODEL_ATTEMPTED':
                readers = _scoped_budget_origin_readers()
                if _timing is not None:
                    _timing['origin_capture_started'] = time.monotonic_ns()
                name, borrowed = self._controller_witness(c, origin, snapshot, system, projected_text)
                if not (ledger.root / name).exists():
                    if _timing is not None:
                        _timing['origin_copy_started'] = time.monotonic_ns()
                    memory_rows = tuple(borrowed.pop('physical_rows'))
                    physical_bytes = bytes(c.journal._acknowledged_bytes)
                    witness = borrowed
                    if _timing is not None:
                        _timing['origin_copy_completed'] = time.monotonic_ns()
                    account = copy.deepcopy(self._account)
                    original_grant = self._controller_bindings[c]
                    origin_index = len(memory_rows)
                    prepare = _prepare_scoped_budget_origin
                else:
                    can_prepare = False
            else:
                can_prepare = False
            if not can_prepare:
                return self._reserve_foreground(provider, c, origin, snapshot, system, projected_text,
                                                binding, seconds, deadline, _timing, on_reserved=on_reserved)

        if _timing is not None:
            _timing.pop('fence_exited', None)
            _timing.pop('fence_exit_started', None)
            _timing['origin_preflight_started'] = time.monotonic_ns()
        resume = threading.Event()
        resume.set()
        prepared = wait(lambda: prepare(account, binding, witness, physical_bytes, memory_rows, readers, resume),
                        worker=worker, foreground_resume=resume)
        if type(prepared) is not _PreparedBudgetOrigin:
            raise ValueError('BUDGET_PREPARED_ORIGIN_STALE')
        if _timing is not None:
            _timing['origin_preflight_completed'] = time.monotonic_ns()
        with self._foreground_reservation_cut(provider, active, snapshot, system, projected_text,
                                              estimate_basis, _timing) as (current_ctx, current_origin, current_binding):
            _require_budget_readers(ledger, self)
            journal = c.journal
            if (self._journal is not ledger or self._schema != SHARED_SERVICE_BUDGET_SCHEMA
                    or self._controller_bindings.get(c) is not original_grant
                    or current_ctx is not ctx or digest(self._account) != prepared.account_sha256
                    or digest(current_binding) != prepared.binding_sha256):
                raise ValueError('BUDGET_PREPARED_ORIGIN_STALE')
            journal._verify_disk_prefix(full=True)
            if (origin_index > len(journal._rows)
                    or journal._prefix_hashes[origin_index] != witness['prefix_sha256']):
                raise ValueError('BUDGET_PREPARED_ORIGIN_STALE')
            _, _, reference, _ = self._controller_witness_source(c, current_origin, snapshot, system, projected_text)
            if reference != witness['input_artifact']:
                raise ValueError('BUDGET_PREPARED_ORIGIN_STALE')
            if time.time() >= self.effective_deadline(deadline):
                raise ValueError('BUDGET_DEADLINE')
            if (ledger.root / name).exists():
                return self._reserve_foreground(provider, c, current_origin, snapshot, system, projected_text,
                                                current_binding, seconds, deadline, _timing, on_reserved=on_reserved)
            return self._reserve_foreground(provider, c, current_origin, snapshot, system, projected_text,
                                            current_binding, seconds, deadline, _timing, (name, prepared),
                                            on_reserved=on_reserved)

    @contextmanager
    def _foreground_reservation_cut(self, provider, active, snapshot, system, projected_text,
                                    estimate_basis, timing):
        from xcsoa_runtime.workspace.controller import Controller
        from xcsoa_runtime.workspace.storage import MULTIROOT_BUDGET_SCHEMAS, budget_root_ref, _require_budget_readers
        if active is None or self._journal is None:
            raise ValueError('DURABLE_BUDGET_BINDING_REQUIRED')
        loop, attempt, _ = active
        c = loop.workspace
        if (type(c) is not Controller or c.execution_loop is not loop or loop._attempt is not attempt
                or (c.journal is not self._journal and c not in self._controller_bindings) or provider.budget is not self):
            raise ValueError('BUDGET_ATTEMPT_OWNER_MISMATCH')
        from xcsoa_runtime.tessera.execution_loop import owner_read_cut
        with owner_read_cut(c), c.lock, self.lock, c.journal._mutex, self._journal._mutex:
            if timing is not None:
                timing['locks_acquired'] = time.monotonic_ns()
            _require_budget_readers(self._journal, self)
            w = c.works[attempt.work_id]
            if (snapshot['work_id'] != w['id'] or snapshot['revision'] != w['revision']
                    or attempt.revision != w['revision'] or attempt.generation != w.get('prepare_generation', 0)
                    or attempt.cancel is not c.tokens[w['id']] or attempt.cancel.is_set()
                    or w.get('input_pending') or w['state'] not in ('NEW','READY')):
                raise ValueError('BUDGET_ATTEMPT_STALE')
            c.check_execution_authority()
            ctx = c._context_for(w)
            if timing is not None:
                timing['fence_entry_started'] = time.monotonic_ns()
            with c.sources.authority.authorization_fence(ctx, 'READ'):
                if timing is not None:
                    timing['fence_entered'] = time.monotonic_ns()
                # Original current authority is checked at the debit commit,
                # after token measurement and before any native admission.
                c.sources.require(ctx, 'READ')
                # This call includes the original current-input dependency check.
                dependencies = c._projection_dependencies(w, snapshot)
                c.sources.validate_dependencies(ctx, [d for d in dependencies if 'message_ref' in d])
                if digest(dict(config=provider.config.as_dict(), pins=provider.expected_pins)) != provider.profile_identity:
                    raise ValueError('PROVIDER_CONFIG_OR_PIN_SET_DRIFT')
                rows = c.journal.committed_work_events(w['id'])
                origins = [r for r in rows if r.get('work_id') == w['id'] and
                    ((r['kind'] == 'model_start' and r.get('revision') == w['revision']
                      and r.get('input', {}).get('ref') == attempt.call)
                     or (r['kind'] == 'MODEL_ATTEMPTED' and r.get('model_call_id') == attempt.call))]
                if len(origins) != 1:
                    raise ValueError('BUDGET_ORIGINAL_ATTEMPT_RECEIPT_REQUIRED')
                source = dict(event_ref=origins[0]['event_id'], event_sha256=digest(origins[0]),
                              estimate_basis=estimate_basis)
                identity = dict(kind='FOREGROUND', work_id=w['id'], work_revision=w['revision'],
                                generation=attempt.generation, call_ref=attempt.call)
                if self._schema in MULTIROOT_BUDGET_SCHEMAS:
                    identity['origin_root_ref'] = budget_root_ref(c.journal.root)
                request_hash = digest(dict(system=system, snapshot=snapshot, projected_text=projected_text))
                yield ctx, origins[0], dict(attempt=identity, source_receipt=source, request_hash=request_hash)
                if timing is not None:
                    timing['fence_exit_started'] = time.monotonic_ns()
            if timing is not None:
                timing['fence_exited'] = time.monotonic_ns()

    def _reserve_foreground(self, provider, controller, origin, snapshot, system, projected_text,
                            binding, seconds, deadline, timing, publication=None, *, on_reserved=None):
        from xcsoa_runtime.workspace.storage import MULTIROOT_BUDGET_SCHEMAS
        proof = None
        if self._schema in MULTIROOT_BUDGET_SCHEMAS:
            if timing is not None:
                timing['origin_witness_started'] = time.monotonic_ns()
            if publication is None:
                reference = self._controller_origin(controller, origin, snapshot, system, projected_text)
            else:
                name, proof = publication
                reference = self._publish_witness(name, proof.raw, self._schema)
            binding['source_receipt']['origin_witness'] = reference
            if timing is not None:
                timing['origin_witness_published'] = time.monotonic_ns()
        self._prepared_origin = proof
        try:
            receipt = self.reserve(**binding, profile_identity=provider.profile_identity,
                bound=dict(requests=1, seconds=seconds, tokens=provider.config.context_length),
                bound_basis=dict(kind='CONSERVATIVE_CONFIG_CAPACITY', profile_identity=provider.profile_identity,
                    context_capacity=provider.config.context_length, output_bound=provider.config.max_output_tokens),
                deadline=self.effective_deadline(deadline), _timing=timing)
        finally:
            self._prepared_origin = None
        if on_reserved is not None and receipt['status'] == 'RESERVED':
            # Hand custody to the original invocation while its M03 fence still holds.
            on_reserved(copy.deepcopy(receipt))
        return receipt

    def _require_final_context_readers(self, final_context):
        from xcsoa_runtime.tessera.tessera_context import FinalContext, ContextCompiler
        from xcsoa_runtime.workspace.storage import UnsupportedSchema
        if (type(final_context) is not FinalContext or type(final_context.compiler) is not ContextCompiler
                or final_context.compiler is not final_context.controller.context_compiler):
            raise ValueError('BUDGET_ORIGINAL_FINAL_CONTEXT_REQUIRED')
        for owner_key, readers in _BUDGET_FINAL_READERS:
            instance = {'final':final_context,'compiler':final_context.compiler,'guard':final_context.wire_guard}[owner_key]
            for function in readers:
                bound = getattr(instance, function.__name__, None)
                if (getattr(bound, '__self__', None) is not instance
                        or getattr(bound, '__func__', None) is not function):
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:budget final reader:' + function.__qualname__)
        self._require_controller_readers(final_context.controller)

    def _require_final_origin(self, final_context, original):
        from xcsoa_runtime.workspace.storage import MULTIROOT_BUDGET_SCHEMAS, budget_root_ref
        c = final_context.controller
        if self._schema in MULTIROOT_BUDGET_SCHEMAS:
            bound = self._controller_bindings.get(c)
            source = self._account['source_receipt']
            if (bound is None or bound[0] is not c.journal
                    or bound[1] != budget_root_ref(c.journal.root)
                    or bound[1] != original['reservation']['attempt'].get('origin_root_ref')
                    or bound[2] != source['go_sha256'] or bound[3] != source['identity_sha256']):
                raise ValueError('BUDGET_CONTROLLER_GO_BINDING_MISMATCH')
        elif c.journal is not self._journal:
            raise ValueError('BUDGET_ATTEMPT_OWNER_MISMATCH')

    def _actual_migration_evidence(self, provider, final_context, body, original, previous, budget_state):
        """Capture existing Owners, never accept a caller-authored absence proof."""
        from xcsoa_runtime.workspace.storage import (budget_root_ref,validate_budget_actual_migration,
            validate_budget_origin_extension)
        c=final_context.controller;call=original['reservation']['attempt']['call_ref']
        _require_final_provider_readers(provider,budget=True)
        c.require_transport_start_readers()
        work=final_context.work
        if (previous is None or c.execution_loop._actual_contexts.get(call) is not final_context
                or c.execution_loop._owner!=threading.get_ident() or c.works.get(work['id']) is not work
                or work['state'] not in ('NEW','READY') or work.get('input_pending') or c.focus!=work['id']
                or provider.uncertain
                or getattr(c,'_transport_tickets',{}).get(call) is not None
                or call in provider._receipt_terminals):
            raise ValueError('BUDGET_ACTUAL_MIGRATION_NOT_PREPARED_OR_ALREADY_ARMED')
        controls=c._plan_control_state()
        if any(row['work_id']==final_context.work['id']
               and row['command']['work_revision']==final_context.work['revision']
               for row in controls['controls'].values()):
            raise ValueError('BUDGET_ACTUAL_MIGRATION_ALREADY_ARMED_OR_STOPPED')
        bound=getattr(provider,'_bound_ready_lease',None)
        if (bound is None or bound['lifecycle'] is not final_context.lifecycle
                or bound['expectation'] is not final_context.expectation or bound['attempt_ref']!=call):
            raise ValueError('BUDGET_ACTUAL_MIGRATION_UNUSED_LEASE_REQUIRED')
        profile=provider.require_ready_lease(attempt_ref=call)
        final_context.validate(profile=profile)
        lifecycle=bound['lifecycle'];state=lifecycle._lease_state(bound['lease'])
        if state['phase']!='READY' or state['provider'] is not provider:
            raise ValueError('BUDGET_ACTUAL_MIGRATION_UNUSED_LEASE_REQUIRED')
        reference=getattr(final_context,'artifact_ref',None)
        if type(reference) is not dict:raise ValueError('BUDGET_ACTUAL_MIGRATION_FINAL_ARTIFACT_REQUIRED')
        c.journal.verify_artifacts([reference]);view=c.journal.committed_ingress_view()
        witness=dict(schema='B05_ACTUAL_MIGRATION_WITNESS_V1',origin_root_ref=budget_root_ref(c.journal.root),
            physical_rows=copy.deepcopy(c.journal._rows),prefix_sha256=view['prefix_sha256'],
            # This immutable body belongs to the origin root. It must not be
            # mistaken for a local artifact in a shared account's Journal.
            final_artifact=dict(origin_ref=reference['ref'],sha256=reference['sha256']),
            final_body=c.journal._ingress_artifact(reference),
            lease_record=copy.deepcopy(state['record']))
        name='budget_actual_migrations/'+digest([body['reservation_ref'],body['reservation_revision']])+'.json'
        def proof_for(source):
            return dict(schema='B05_ACTUAL_MIGRATION_PROOF_V1',previous_adjustment_ref=previous['event_id'],
                previous_adjustment_sha256=digest(previous['adjustment']),
                previous_actual_ref=previous['adjustment']['final_context']['actual_ref'],
                previous_context_hash=previous['adjustment']['final_context']['context_hash'],
                origin_root_ref=source['origin_root_ref'],origin_cut=len(source['physical_rows']),
                origin_prefix_sha256=source['prefix_sha256'],final_artifact=copy.deepcopy(source['final_artifact']),
                lease_record_sha256=digest(source['lease_record']),witness=dict(ref=name,sha256=digest(source)))
        # Check the complete *current* source prefix before considering an
        # orphan witness from an earlier failed append. New arm/Stop facts hold.
        validate_budget_actual_migration(dict(body,actual_migration=proof_for(witness)),original,previous,witness)
        path=self._journal.root/name
        if path.exists():
            old=self._journal._ingress_artifact(dict(ref=name,sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
            if (type(old) is not dict or any(canonical(old.get(k))!=canonical(witness[k])
                    for k in ('schema','origin_root_ref','final_artifact','final_body','lease_record'))
                    or canonical(old.get('physical_rows'))!=canonical(c.journal._rows[:len(old.get('physical_rows',[]))])):
                raise ValueError('BUDGET_ACTUAL_MIGRATION_WITNESS_CONFLICT')
            witness=old
        proof=proof_for(witness)
        validate_budget_actual_migration(dict(body,actual_migration=proof),original,previous,witness)
        # The same cold-history intersection is read before publishing either
        # this witness or the adjustment; an internally rehashed fork is not an
        # extension of the previously retained original account evidence.
        origin=original['reservation']['source_receipt'].get('origin_witness')
        if origin is not None:
            validate_budget_origin_extension(witness,self._journal._ingress_artifact(origin))
        migrations=[r for r in budget_state['adjustments'].values()
                    if r['adjustment']['reservation_ref']==body['reservation_ref']
                    and 'actual_migration' in r['adjustment']]
        if migrations:
            earlier=migrations[-1]['adjustment']['actual_migration']['witness']
            validate_budget_origin_extension(witness,self._journal._ingress_artifact(earlier))
        return proof,witness

    def post_adjust(self, provider, reservation, *, final_context, input_admission,
                    output_tokens, seconds, deadline, replace_actual=False):
        """Atomically adjust the same original reservation after qualified full input."""
        from xcsoa_runtime.tessera.tessera_context import FinalContext, ContextCompiler
        from xcsoa_runtime.tessera.execution_loop import _current_attempt
        from xcsoa_runtime.workspace.storage import (BUDGET_ADJUSTED, BUDGET_ADJUST_SCHEMA,
            BUDGET_ACTUAL_SCHEMA,validate_budget_adjustment,budget_post_adjust_receipt)
        if (not isinstance(provider, P3NativeProvider) or provider.budget is not self
                or type(final_context) is not FinalContext or type(final_context.compiler) is not ContextCompiler
                or final_context.compiler is not final_context.controller.context_compiler or self._journal is None
                or type(reservation) is not dict or type(input_admission) is not dict
                or type(replace_actual) is not bool):
            raise ValueError('BUDGET_ORIGINAL_FINAL_CONTEXT_REQUIRED')
        self._require_final_context_readers(final_context)
        final = json.loads(canonical(final_context.receipt)); admission=json.loads(canonical(input_admission))
        if (digest(final) != final_context._receipt_hash
                or canonical(final_context.input_admission) != canonical(admission)
                or digest(admission) != final_context._input_admission_hash):
            raise ValueError('BUDGET_INPUT_ADMISSION_ISSUER_MISMATCH')
        body=dict(**{k:self._account[k] for k in ('account_ref','root_ref','responsibility_ref')},
            reservation_ref=reservation['reservation_ref'],reservation_sha256=reservation['reservation_sha256'],
            attempt_ref=reservation['attempt_ref'],previous_reservation_revision=reservation['reservation_revision'],
            reservation_revision=reservation['reservation_revision']+1,previous_accounting_revision=0,accounting_revision=1,
            final_context=final,input_admission=admission,input_admission_hash=digest(admission),
            bound=dict(requests=1,seconds=seconds,tokens=admission['admitted_input_bound']+output_tokens),
            output_tokens=output_tokens,deadline=deadline)
        event=dict(kind=BUDGET_ADJUSTED,required_schema=BUDGET_ACTUAL_SCHEMA if replace_actual else BUDGET_ADJUST_SCHEMA,
            event_id='budget-adjust:'+body['reservation_ref']+':'+str(body['reservation_revision']),
            work_id=final['work_id'],adjustment=body)
        if not replace_actual:validate_budget_adjustment(event)
        from xcsoa_runtime.tessera.execution_loop import owner_read_cut
        with owner_read_cut(final_context.controller), final_context.controller.lock,self.lock,final_context.controller.journal._mutex,self._journal._mutex, \
             (final_context.lifecycle._lease_lock if replace_actual else nullcontext()):
            state=self._refresh_locked()
            original = self._journal._budget_index['by_ref'].get(body['reservation_ref'])
            if original is None:
                raise ValueError('BUDGET_ADJUST_RESERVATION_UNKNOWN')
            self._require_final_origin(final_context, original)
            previous=state['adjustments'].get(event['event_id'])
            if previous is not None:
                if previous['required_schema']!=event['required_schema']:
                    raise ValueError('BUDGET_ADJUST_DUPLICATE_CONFLICT')
                if replace_actual:body['actual_migration']=copy.deepcopy(previous['adjustment']['actual_migration'])
                validate_budget_adjustment(event)
                strip=lambda b:{k:v for k,v in b.items() if k not in ('accounting_revision','previous_accounting_revision')}
                if canonical(strip(previous['adjustment']))!=canonical(strip(body)):
                    raise ValueError('BUDGET_ADJUST_DUPLICATE_CONFLICT')
                return dict(status='IDENTICAL_REPLAY',**budget_post_adjust_receipt(original,previous))
            current=state['current_adjustments'].get(body['reservation_ref'])
            revision=current['adjustment']['reservation_revision'] if current else original['reservation']['reservation_revision']
            if replace_actual and (current is None or canonical({k:v for k,v in reservation.items() if k!='status'})
                    !=canonical(budget_post_adjust_receipt(original,current))):
                raise ValueError('BUDGET_ACTUAL_MIGRATION_CURRENT_CUT_REQUIRED')
            if (body['previous_reservation_revision']!=revision
                    or body['reservation_ref'] in state['observations']):
                raise ValueError('BUDGET_ADJUST_RESERVATION_STALE_OR_RELEASED')
            if self.uncertain:raise ValueError('BUDGET_USAGE_UNKNOWN')
            if time.time()>=self.effective_deadline(deadline):raise ValueError('BUDGET_DEADLINE')
            active=_current_attempt.get();c=final_context.controller
            reserved=original['reservation']['attempt']
            if (active is None or active[0] is not c.execution_loop or active[0]._attempt is not active[1]
                    or active[1].work_id!=reserved['work_id'] or active[1].revision!=reserved['work_revision']
                    or active[1].generation!=reserved['generation'] or active[1].call!=reserved['call_ref']
                    or active[1].cancel is not c.tokens[reserved['work_id']] or active[1].cancel.is_set()):
                raise ValueError('BUDGET_ADJUST_ATTEMPT_STALE')
            if final_context.work['id']!=reserved['work_id'] or final_context.work['revision']!=reserved['work_revision']:
                raise ValueError('BUDGET_ADJUST_OTHER_CONTEXT')
            ctx=c._context_for(final_context.work)
            with c.sources.authority.authorization_fence(ctx,'READ'):
                c.sources.require(ctx,'READ')
                final_context.validate()
                if (provider.config!=final_context.expectation.config
                        or digest(dict(config=provider.config.as_dict(),pins=provider.expected_pins))!=provider.profile_identity):
                    raise ValueError('PROVIDER_CONFIG_OR_PIN_SET_DRIFT')
                body['previous_accounting_revision']=state['accounting_revision']
                body['accounting_revision']=state['accounting_revision']+1
                if replace_actual:
                    proof,witness=self._actual_migration_evidence(provider,final_context,body,original,current,state)
                    body['actual_migration']=proof
                    validate_budget_adjustment(event)
                    # Arithmetic and cold source readers precede either writer.
                    self._journal.preview_budget_event(event)
                    ref=proof['witness'];path=self._journal.root/ref['ref']
                    self._publish_witness(ref['ref'], witness, BUDGET_ACTUAL_SCHEMA, ref if path.exists() else None)
                row=self._append(event)
            receipt=dict(status='POST_ADJUSTED',**budget_post_adjust_receipt(original,row))
            provider._reservation_receipt=copy.deepcopy(receipt)
            self._refresh_locked()
            return receipt

    def require_post_adjust(self, receipt, *, final_context, input_admission):
        """Current last-boundary read. Historical ACK alone never grants dispatch."""
        from xcsoa_runtime.workspace.storage import budget_post_adjust_receipt
        self._require_final_context_readers(final_context)
        if self._journal is None or type(receipt) is not dict or type(input_admission) is not dict:
            raise ValueError('BUDGET_POST_ADJUST_CURRENT_REQUIRED')
        # Source revalidation may journal an original Tutor READ observation.
        # Keep origin -> account ordering shared with migration and settlement.
        from xcsoa_runtime.tessera.execution_loop import owner_read_cut
        with owner_read_cut(final_context.controller), final_context.controller.lock,self.lock,final_context.controller.journal._mutex,self._journal._mutex:
            state=self._refresh_locked(); ref=receipt.get('reservation_ref')
            current=state['current_adjustments'].get(ref)
            original = self._journal._budget_index['by_ref'].get(ref)
            if current is None or original is None or ref in state['observations'] or self.uncertain:
                raise ValueError('BUDGET_POST_ADJUST_CURRENT_REQUIRED')
            self._require_final_origin(final_context, original)
            expected=budget_post_adjust_receipt(original,current)
            supplied={k:v for k,v in receipt.items() if k!='status'}
            if canonical(supplied)!=canonical(expected):raise ValueError('BUDGET_POST_ADJUST_STALE')
            final_context.validate()
            if (canonical(current['adjustment']['final_context'])!=canonical(final_context.receipt)
                    or canonical(current['adjustment']['input_admission'])!=canonical(input_admission)
                    or canonical(final_context.input_admission)!=canonical(input_admission)
                    or digest(input_admission)!=final_context._input_admission_hash):
                raise ValueError('BUDGET_POST_ADJUST_CONTEXT_MISMATCH')
            if time.time()>=self.effective_deadline(expected['deadline']):raise ValueError('BUDGET_DEADLINE')
            return copy.deepcopy(expected)

    def observe(self, provider, reservation, *, uncertain, receipt=None):
        """Preserve the immutable original P3 receipt before separate settlement."""
        from xcsoa_runtime.workspace.storage import BUDGET_OBSERVED, BUDGET_SCHEMA
        if (not isinstance(provider, P3NativeProvider) or provider.budget is not self
                or canonical(provider._reservation_receipt) != canonical(reservation) or type(uncertain) is not bool):
            raise ValueError('BUDGET_ORIGINAL_PROVIDER_OBSERVATION_REQUIRED')
        receipt = json.loads(canonical(provider.last_evidence if receipt is None else receipt))
        with self.lock, self._journal._mutex:
            state = self._refresh_locked()
            ref = reservation['reservation_ref']
            previous = state['observations'].get(ref)
            original = state['reservations'][reservation['attempt_ref']]['reservation']['attempt']
            if original.get('kind') == 'BACKGROUND' and previous is None:
                from xcsoa_runtime.tessera.execution_loop import _background_call
                call = _background_call.get()
                if (call is None or call.provider is not provider or original != call.attempt()
                        or receipt != provider.last_evidence or receipt.get('attempt_evidence_ref') != call.call_ref):
                    raise ValueError('BACKGROUND_ORIGINAL_NATIVE_OBSERVATION_REQUIRED')
            if previous is not None:
                body = previous['observation']
                if canonical(body['receipt']) != canonical(receipt) or body['uncertain'] != uncertain:
                    raise ValueError('BUDGET_OBSERVATION_DUPLICATE_CONFLICT')
                return copy.deepcopy(body)
            body = dict(**{k:self._account[k] for k in ('account_ref','root_ref','responsibility_ref')},
                reservation_ref=ref, reservation_sha256=reservation['reservation_sha256'],
                accounting_revision=state['accounting_revision'] + 1,
                previous_accounting_revision=state['accounting_revision'], receipt=receipt,
                receipt_sha256=digest(receipt), uncertain=uncertain)
            row = self._append(dict(kind=BUDGET_OBSERVED, required_schema=self._schema,
                event_id='budget-observed:' + ref, work_id=self._journal._budget_index['by_ref'][ref]['work_id'],
                observation=body))
            self._journal._budget_live.discard(ref)
            self._refresh_locked()
            return copy.deepcopy(row['observation'])

    def settle_from_receipt(self, provider, reservation, *, origin_journal, correlation, stage='TERMINAL'):
        """Original-account reconciliation of a durable original receipt only.

        The caller supplies identity, never amounts, source qualification or an
        instruction to clear UNKNOWN. Late facts retain the original deadline;
        this path cannot dispatch, create an account, or refund a request slot.
        """
        from xcsoa_runtime.workspace.storage import (Journal,BUDGET_SETTLED,BUDGET_SETTLE_SCHEMA,
            MULTIROOT_BUDGET_SCHEMAS,budget_root_ref,provider_receipt_key,budget_reservation_receipt,
            budget_post_adjust_receipt,budget_metric_facts,budget_receipt_terminal,
            validate_budget_settlement_witness,_require_receipt_readers)
        if (not isinstance(provider, P3NativeProvider) or provider.budget is not self
                or self._journal is None or type(origin_journal) is not Journal
                or type(reservation) is not dict or type(correlation) is not dict):
            raise ValueError('BUDGET_ORIGINAL_SETTLEMENT_OWNER_REQUIRED')
        key=provider_receipt_key(dict(schema='PROVIDER_RECEIPT_V1',stage=stage,
            correlation=correlation,evidence={}))
        with self.lock,origin_journal._mutex,self._journal._mutex:
            state=self._refresh_locked();ref=reservation.get('reservation_ref')
            original = self._journal._budget_index['by_ref'].get(ref) if type(ref) is str else None
            if original is None:
                raise ValueError('BUDGET_SETTLEMENT_RESERVATION_UNKNOWN')
            reserved=original['reservation'];adjusted=state['current_adjustments'].get(ref)
            expected=budget_post_adjust_receipt(original,adjusted) if adjusted else budget_reservation_receipt(original)
            if canonical({k:v for k,v in reservation.items() if k!='status'})!=canonical(expected):
                raise ValueError('BUDGET_SETTLEMENT_IDENTITY_OR_REVISION_MISMATCH')
            origin=budget_root_ref(origin_journal.root)
            if (origin!=reserved['attempt'].get('origin_root_ref',self._account['root_ref'])
                    or original['required_schema'] not in MULTIROOT_BUDGET_SCHEMAS and origin_journal is not self._journal):
                raise ValueError('BUDGET_SETTLEMENT_ORIGINAL_ROOT_REQUIRED')
            _require_receipt_readers(origin_journal)
            source=origin_journal.receipt_view(key)
            if source is None or source['commit'] is None:
                raise ValueError('BUDGET_SETTLEMENT_DURABLE_RECEIPT_REQUIRED')
            plan=source['plan_row']['plan'];envelope=plan['envelope'];commit=source['commit']
            if canonical(envelope['correlation'])!=canonical(correlation):
                raise ValueError('BUDGET_SETTLEMENT_CORRELATION_MISMATCH')
            receipt=envelope['evidence'].get('receipt')
            if type(receipt) is not dict:
                return dict(status='METRICS_UNKNOWN',reservation_ref=ref,liability=copy.deepcopy(state['liabilities'][ref]))
            if 'verified_non_submission' in receipt:
                # The settlement witness ends at the terminal commit. Check any
                # subsequent submit or backend evidence while both writers are locked.
                from xcsoa_runtime.workspace.storage import RECEIPT_PLAN
                call = correlation['model_call_id']
                for row in origin_journal._rows[commit['seq']:]:
                    if (row.get('model_call_id') == call and row['kind'] in
                            ('MODEL_REQUEST_SENT', 'MODEL_SUBMIT_INTENT', 'MODEL_SUBMIT_ATTEMPTED',
                             'MODEL_BACKEND_STARTED', 'MODEL_BACKEND_COMPLETED')):
                        raise ValueError('BUDGET_NON_SUBMISSION_DURABLE_STAGE_CONFLICT')
                    if row['kind'] == RECEIPT_PLAN:
                        planned = row['plan']['envelope']
                        if planned['correlation']['model_call_id'] == call:
                            raise ValueError('BUDGET_NON_SUBMISSION_DURABLE_STAGE_CONFLICT')
            metrics=budget_metric_facts(receipt,correlation,envelope=envelope)
            if metrics is None:
                return dict(status='METRICS_UNKNOWN',reservation_ref=ref,liability=copy.deepcopy(state['liabilities'][ref]))
            origin_journal.verify_artifacts([plan['artifact']])
            # These append-only records are serialized under both journal mutexes.
            # The witness on disk retains the complete original physical prefix.
            witness=origin_journal._capture_settlement_witness(key, source)
            witness_name='budget_settlements/'+digest([origin,key])+'.json'
            witness_bytes = origin_journal._settlement_witness_bytes(witness)
            witness_ref=dict(ref=witness_name,sha256=digest(witness_bytes))
            source_ref=dict(origin_root_ref=origin,receipt_key=key,commit_ref=commit['event_id'],
                commit_seq=commit['seq'],commit_sha256=digest(commit),envelope_sha256=digest(envelope),witness=witness_ref)
            body=dict(**{k:self._account[k] for k in ('account_ref','root_ref','responsibility_ref')},
                reservation_ref=ref,reservation_sha256=expected['reservation_sha256'],
                reservation_revision=expected['reservation_revision'],attempt_ref=expected['attempt_ref'],
                previous_accounting_revision=state['accounting_revision'],accounting_revision=state['accounting_revision']+1,
                original_deadline=(adjusted['adjustment'] if adjusted else reserved)['deadline'],
                stream_generation=metrics['stream_generation'],source_receipt=source_ref,
                metrics=metrics['metrics'],terminal=budget_receipt_terminal(envelope,receipt))
            event=dict(kind=BUDGET_SETTLED,required_schema=BUDGET_SETTLE_SCHEMA,
                event_id='budget-settle:'+digest([ref,origin,key]),work_id=reserved['attempt']['work_id'],settlement=body)
            old=state['settlements'].get(event['event_id'])
            if old is not None:
                stable=lambda b:{k:v for k,v in b.items() if k not in ('accounting_revision','previous_accounting_revision')}
                if canonical(stable(old['settlement']))!=canonical(stable(body)):
                    raise ValueError('BUDGET_SETTLEMENT_DUPLICATE_CONFLICT')
                return dict(status='IDENTICAL_REPLAY',settlement_ref=old['event_id'],
                    accounting_revision=old['settlement']['accounting_revision'],
                    liability=copy.deepcopy(state['liabilities'][ref]))
            # Validate source and arithmetic before either the witness or event
            # is published. The Journal repeats both checks on write/cold read.
            from xcsoa_runtime.workspace.storage import _live_cross_root_settlement
            validate_budget_settlement_witness(body,witness,original,adjusted,
                origin_journal=origin_journal)
            observed=state['observations'].get(ref)
            if body['terminal'] and observed is not None and canonical(observed['observation']['receipt'])!=canonical(receipt):
                raise ValueError('BUDGET_SETTLEMENT_FROZEN_OBSERVATION_CONFLICT')
            path=self._journal.root/witness_name
            if path.exists():
                if path.read_bytes()!=witness_bytes:raise ValueError('BUDGET_SETTLEMENT_WITNESS_CONFLICT')
            self._publish_witness(witness_name, witness_bytes, BUDGET_SETTLE_SCHEMA, witness_ref if path.exists() else None)
            cross_tok = _live_cross_root_settlement.set((self._journal, witness_ref, origin_journal, witness))
            try:
                self._journal.preview_budget_event(event)
                row=self._append(event)
            finally:
                _live_cross_root_settlement.reset(cross_tok)
            state=self._refresh_locked()
            return dict(status='SETTLED',settlement_ref=row['event_id'],accounting_revision=body['accounting_revision'],
                liability=copy.deepcopy(state['liabilities'][ref]))


class ReceiptCommitUnknown(RuntimeError):
    """The physical terminal is frozen; only receipt publication needs recovery."""


class ReceiptReplayOnly(ReceiptCommitUnknown):
    """An existing call can replay facts, never a second physical request."""


def consume_receipt_ack(ack, stage, correlation, evidence):
    from xcsoa_runtime.workspace.storage import RECEIPT_SCHEMA, provider_receipt_key
    envelope=dict(schema=RECEIPT_SCHEMA,stage=stage,correlation=correlation,evidence=evidence)
    key=provider_receipt_key(envelope)
    required={'schema','receipt_key','envelope_sha256','commit_ref','status',
              'projection_status','cut','prefix_sha256','projection'}
    if (type(ack) is not dict or set(ack)!=required or ack['schema']!='PROVIDER_RECEIPT_ACK_V1'
            or ack['receipt_key']!=key or ack['envelope_sha256']!=digest(envelope)
            or ack['commit_ref']!='provider-receipt:'+key+':committed'
            or ack['status'] not in ('COMMITTED','IDENTICAL_REPLAY')
            or ack['projection_status'] not in ('CAUGHT_UP','PENDING')
            or type(ack['cut']) is not int or ack['cut']<1
            or type(ack['prefix_sha256']) is not str or not re.fullmatch('[0-9a-f]{64}',ack['prefix_sha256'])
            or type(ack['projection']) is not dict):
        raise ReceiptCommitUnknown('RECEIPT_COMMIT_UNKNOWN_OR_ACK_MISMATCH')
    return json.loads(canonical(ack))


class AttemptEvidence:
    """One invocation's facts; the shared last_evidence is only a debug copy."""
    def __init__(self, correlation):
        self.correlation = copy.deepcopy(correlation)
        self.facts = dict(status='NOT_SUBMITTED', backend_started=False,
            submission_state='NOT_SUBMITTED', attempt_evidence_schema='P3_ATTEMPT_EVIDENCE_V1',
            stream_generation='local-stream:' + uuid.uuid4().hex,
            attempt_evidence_ref=(correlation['model_call_id'] if correlation else
                                  'diagnostic-attempt:' + uuid.uuid4().hex))

    def snapshot(self):
        return json.loads(canonical(self.facts))


def _refresh_provider_ready_lease_guarded(provider, *, attempt_ref=None):
    """Refresh ready lease; on single-slot oMLX mid-turn eviction, perform at most 1 bounded re-warm."""
    if getattr(getattr(provider, 'config', None), 'backend', None) != 'omlx':
        return provider.require_ready_lease(attempt_ref=attempt_ref, refresh=True)
    bound = getattr(provider, '_bound_ready_lease', None)
    if bound is None:
        return provider.require_ready_lease(attempt_ref=attempt_ref, refresh=True)
    from xcsoa_runtime.model_provider import omlx
    from xcsoa_runtime.model_provider.omlx_slot_guard import (
        GLOBAL_OMLX_8000_SLOT_LOCK,
        refresh_ready_lease_with_bounded_rewarm,
    )

    # If this provider's parent _generate_owner thread already holds
    # GLOBAL_OMLX_8000_SLOT_LOCK while delegating send_request() to the
    # synchronous tessera-io helper thread via wait_external(), do NOT
    # re-acquire the thread-bound RLock across threads (which self-deadlocks!).
    slot_already_held = bool(getattr(provider, '_omlx_slot_held', False))

    def _rewarm():
        try:
            omlx.change_residency(
                provider.config, 'load', 120,
                _slot_already_held=slot_already_held,
            )
            omlx.invalidate_status_cache(provider.config)
            life = bound.get('lifecycle')
            if life is not None and getattr(life, 'load_uncertain', False):
                life.load_uncertain = False
        except (OSError, RuntimeError, ValueError):
            omlx.invalidate_status_cache(provider.config)

    res = refresh_ready_lease_with_bounded_rewarm(
        require_ready_fn=lambda: provider.require_ready_lease(attempt_ref=attempt_ref, refresh=True),
        rewarm_slot_fn=_rewarm,
        slot_lock=GLOBAL_OMLX_8000_SLOT_LOCK,
        max_rewarm_attempts=1,
        use_slot_lock=not slot_already_held,
    )
    return res['lease']


def _extract_current_turn_inputs(proj, live_work, wrev):
    """Return only the current turn's input rows using work_revision or latest source_version_at_ingest."""
    for src in (live_work, proj):
        if not isinstance(src, dict):
            continue
        inputs = [inp for inp in (src.get('inputs') or ()) if isinstance(inp, dict)]
        if not inputs:
            continue
        if any(inp.get('work_revision') is not None or inp.get('revision') is not None for inp in inputs):
            matched = [
                inp for inp in inputs
                if int(inp.get('work_revision') or inp.get('revision') or 1) == int(wrev)
            ]
            if matched:
                return matched
        elif any(inp.get('source_version_at_ingest') is not None for inp in inputs):
            latest_sv = max(int(inp.get('source_version_at_ingest') or 0) for inp in inputs)
            matched = [
                inp for inp in inputs
                if int(inp.get('source_version_at_ingest') or 0) == latest_sv
            ]
            if matched:
                return matched
        return [inputs[-1]]
    return []


def _extract_current_turn_user_text(proj, live_work, wrev):
    """Extract the current turn's raw user utterance text for structural short-clarify gating."""
    cur_inputs = _extract_current_turn_inputs(proj, live_work, wrev)
    return ' '.join(str(inp.get('text') or '') for inp in cur_inputs if inp.get('text')).strip()


def _current_turn_has_attachment(proj, live_work, wrev):
    """Check whether the current turn itself introduced any file/image attachment."""
    cur_inputs = _extract_current_turn_inputs(proj, live_work, wrev)
    if not cur_inputs:
        return bool(proj.get('attachment_occurrences'))
    cur_mrefs = {str(inp.get('message_ref') or '') for inp in cur_inputs if inp.get('message_ref')}
    for occ in (proj.get('attachment_occurrences') or ()):
        if isinstance(occ, dict):
            oref = str(occ.get('message_ref') or occ.get('source_message_ref') or '')
            if oref and oref in cur_mrefs:
                return True
    for inp in cur_inputs:
        txt = str(inp.get('text') or '')
        if inp.get('resources') or inp.get('attachments') or '"file_key"' in txt or '"image_key"' in txt:
            return True
    return False


def _apply_underspecified_short_clarify_if_needed(
    dec,
    *,
    proj,
    live_work,
    wrev,
    mounted_docs,
    obs_refs,
    raw_tcs,
    allow_rejected_tc=False,
):
    """Enforce structural clarification options on underspecified ultra-short turns without current-turn evidence/cards."""
    if not isinstance(dec, dict) or dec.get('kind') != 'final' or not isinstance(dec.get('answer'), str):
        return
    if (raw_tcs and not allow_rejected_tc) or _current_turn_has_attachment(proj, live_work, wrev):
        return
    if (dec.get('display_card') or dec.get('menu_proposal') or dec.get('task_interaction')
            or dec.get('feishu_reaction') or proj.get('_quoted_message_context')):
        return
    from xcsoa_runtime.workspace.triage_desk_protocol import (
        ensure_underspecified_short_clarify,
        is_ambiguous_short_deictic_request,
        is_underspecified_ultra_short_request,
    )
    cur_text = _extract_current_turn_user_text(proj, live_work, wrev)
    is_deictic = bool(proj.get('_ambiguous_clarify_hint') or is_ambiguous_short_deictic_request(cur_text))
    is_ultra = is_underspecified_ultra_short_request(cur_text)
    if not allow_rejected_tc and not is_deictic and (mounted_docs or obs_refs):
        return
    if is_deictic or is_ultra:
        dec['answer'] = ensure_underspecified_short_clarify(dec['answer'])


def _compute_adaptive_lease_thresholds(cfg_role, live_work, wrev, now_mono=None):
    """Compute monotonic lease warn/hard thresholds adapted to observed per-step wall latency."""
    now_m = time.monotonic() if now_mono is None else float(now_mono)
    base_hard = 125.0 if cfg_role == 'DEEP' else 40.0
    base_warn = 185.0 if cfg_role == 'DEEP' else 65.0
    last_step_s = 0.0
    if isinstance(live_work, dict):
        prev_rec = live_work.get('_dual_track_step_mono_ts')
        if isinstance(prev_rec, (tuple, list)) and len(prev_rec) == 2 and prev_rec[0] == wrev:
            last_step_s = max(0.0, now_m - float(prev_rec[1]))
        live_work['_dual_track_step_mono_ts'] = (wrev, now_m)
    hard_s = max(base_hard, last_step_s * 1.25)
    warn_s = max(base_warn, hard_s + 50.0)
    return warn_s, hard_s


def _require_final_provider_readers(provider, *, budget=False):
    """The final cut consumes original instance readers, not caller replacements."""
    if not isinstance(provider, P3NativeProvider):
        raise ContextHold('ORIGINAL_FINAL_PROVIDER_REQUIRED')
    for reader in _FINAL_PROVIDER_READERS:
        bound=getattr(provider,reader.__name__,None)
        if (getattr(bound,'__self__',None) is not provider
                or getattr(bound,'__func__',None) is not reader):
            raise ContextHold('FINAL_PROVIDER_READER_UNQUALIFIED')
    if budget:
        from xcsoa_runtime.workspace.storage import _require_budget_readers
        if type(provider.budget) is not RunBudget or provider.budget._journal is None:
            raise ContextHold('DURABLE_BUDGET_BINDING_REQUIRED')
        _require_budget_readers(provider.budget._journal,provider.budget)


class P3NativeProvider:
    model_tested = True
    synthetic_only = False

    def __init__(self, root, budget, expected_pins, *, config=None, execution_guard=None,
                 measure_prompt_tokens=None, budget_timing=False):
        if execution_guard is not None and not callable(execution_guard):
            raise ValueError('EXECUTION_GUARD_CALLABLE_REQUIRED')
        if measure_prompt_tokens is not None and not callable(measure_prompt_tokens):
            raise ValueError('PROMPT_TOKEN_COUNTER_REQUIRED')
        self.measure_prompt_tokens = measure_prompt_tokens
        self.execution_guard=execution_guard
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=config is not None and bool(config.configured_role))
        self.budget = budget
        self.expected_pins = dict(expected_pins)
        self.config=select_config(config)
        self.profile_identity=digest(dict(config=self.config.as_dict(),pins=self.expected_pins))
        self.last_evidence = {}
        self.usage = None
        self.uncertain = False
        self.last_progress = None
        self.no_progress = 0
        self._reservation_receipt = None
        self._receipt_lock = threading.RLock()
        self._active_receipt_calls = set()
        self._receipt_terminals = {}
        self.last_receipt_ack = None
        self._budget_timings = deque(maxlen=16) if budget_timing else None

    def take_budget_timing(self):
        """Take one optional foreground reservation timing for host diagnostics."""
        if self._budget_timings is None:
            return None
        try:
            return self._budget_timings.popleft()
        except IndexError:
            return None

    def select_warm_for_work(self, runtime, work_id, *, role, lease_path, allow_load=False,
                             owner_cut=nullcontext, native_wait=None, initial_probe_wait=None):
        """Run SQLite/account transitions on their owner and native I/O outside that cut."""
        from xcsoa_runtime.model_provider.provider_health import NativeLifecycle, StableSelection
        selected = StableSelection.select_for_call(role, (self.config.configured_role,))
        wait = native_wait or (lambda fn: fn())
        if type(allow_load) is not bool:
            raise ValueError('CONFIGURED_RESIDENCY_POLICY_REQUIRED')
        with owner_cut():
            controller = runtime.controller
            work = controller.works[work_id]
            revision = work['revision']
            work, token = _check_work_load_eligible(controller, work_id, revision, check_loop_busy=True)
            ctx = controller._context_for(work)
            controller.check_execution_authority()
            runtime.sources.require(ctx, 'READ')
            self.budget.refresh(include_snapshot=False)
            deadline = self.budget.effective_deadline(ctx.expires_at / 1000)
            sponsor = self.budget._account['responsibility_ref']
        def member_authority():
            controller.check_execution_authority()
            runtime.sources.require(ctx, 'READ')
            current_work, current_token = _check_work_load_eligible(controller, work_id, revision, check_loop_busy=True)
            if (current_work is not work or current_token is not token
                    or controller._context_for(current_work) is not ctx):
                raise ValueError('MODEL_LOAD_SPONSOR_WORK_CHANGED')
        def observe():
            # A cold probe can bind its own failed expectation. The post-load
            # native observation must be issued afresh for the resulting instance.
            lifecycle = NativeLifecycle(lease_path=lease_path, expected_model_pins=self.expected_pins)
            lease_wait = (
                max(0.0, min(120.0, float(deadline) - time.time()))
                if deadline is not None else 30.0
            )
            expectation, binding = lifecycle.observe_warm_profile(self.config, role,
                wait_seconds=lease_wait, stop_event=token,
                owner_epoch=ctx.policy_version, lease_ref='warm-lease:' + uuid.uuid4().hex,
                sponsor_ref=sponsor, queue_grant_ref=None, waiter_ref=work_id, absolute_deadline=deadline)
            return lifecycle, expectation, binding
        def try_observe():
            try:
                return observe()
            except (RuntimeError, ValueError) as failure:
                return failure

        observed = (initial_probe_wait or wait)(try_observe)
        if isinstance(observed, Exception):
            if not allow_load or role != self.config.configured_role:
                raise observed
            loader = NativeLifecycle(lease_path=lease_path, expected_model_pins=self.expected_pins)
            loader.ensure_configured_resident(self.config, allow_load=True, budget=self.budget,
                work_id=work_id, revision=revision, authorize=member_authority, runtime=runtime,
                deadline=deadline, owner_cut=owner_cut, native_wait=wait)
            with owner_cut():
                member_authority()
            observed = wait(observe)
        lifecycle, expectation, binding = observed
        kwargs = {} if native_wait is None and owner_cut is nullcontext else dict(owner_cut=owner_cut,native_wait=native_wait)
        return runtime.select_provider(work_id, expected_revision=revision, provider=self,
            selection=selected, reason_ref=ctx.request_id,
            lifecycle=lifecycle, profile_binding=binding, profile_expectation=expectation, **kwargs)

    def _pre_submit_call_owned(self, correlation, sink):
        from xcsoa_runtime.tessera.execution_loop import _current_attempt
        from xcsoa_runtime.workspace.work_trace_bridge import WorkTraceBridge
        from xcsoa_runtime.workspace.controller import Controller
        owner = getattr(sink, '__self__', None)
        active = _current_attempt.get()
        if (active is None or type(owner) is not WorkTraceBridge
                or getattr(sink, '__func__', None) is not WorkTraceBridge.provider_sink):
            return False
        controller = owner.controller
        loop, attempt, _ = active
        call = correlation['model_call_id']
        return (type(controller) is Controller and loop.workspace is controller and controller.execution_loop is loop
                and loop._attempt is attempt and controller.provider is self
                and controller.tokens.get(attempt.work_id) is attempt.cancel
                and (attempt.call, attempt.work_id, attempt.revision) ==
                    (call, correlation['work_id'], correlation['work_revision'])
                and correlation['provider_owner_ref'] == 'P3:' + self.config.instance_id
                and getattr(controller, '_transport_tickets', {}).get(call) is None)

    def verify_pre_submit_terminal(self, correlation, evidence):
        """First publication must come from this invocation before its transport boundary."""
        with self._receipt_lock:
            call = correlation['model_call_id']
            pending = self._receipt_terminals.get(call)
            return bool(pending and call in self._active_receipt_calls
                        and pending['correlation'] == correlation and pending['evidence'] == evidence
                        and correlation['provider_owner_ref'] == 'P3:' + self.config.instance_id
                        and evidence['receipt'].get('pre_submit_closed') == self.profile_identity)

    def reconcile_attempt(self, correlation, *, receipt_sink, expected_envelope_sha256=None,
                          expected_control_epoch=None):
        """Consume the original durable terminal and account ACK, without entering generate."""
        from xcsoa_runtime.workspace.work_trace_bridge import WorkTraceBridge
        from xcsoa_runtime.workspace.storage import _require_receipt_readers, budget_receipt_terminal

        result = dict(status='UNKNOWN', provider_ack=None, budget_ack=None)
        owner = getattr(receipt_sink, '__self__', None)
        if (type(owner) is not WorkTraceBridge or owner.journal._receipt_bridge is not owner
                or getattr(receipt_sink, '__func__', None) is not WorkTraceBridge.provider_sink
                or correlation['provider_owner_ref'] != 'P3:' + self.config.instance_id):
            return result
        _require_receipt_readers(owner.journal, owner)
        call = correlation['model_call_id']
        with self._receipt_lock:
            if call in self._active_receipt_calls:
                return result
        observed = owner.read_provider_receipt(correlation)
        if observed is None or observed['ack'] is None:
            return result
        envelope = observed['envelope']
        if expected_envelope_sha256 is not None and digest(envelope) != expected_envelope_sha256:
            raise ValueError('RECONCILIATION_ENVELOPE_MISMATCH')
        source = envelope['evidence']
        receipt = source['receipt']
        if receipt.get('attempt_evidence_ref') != call:
            return result
        if expected_control_epoch is not None:
            arm = receipt.get('physical_start_arm') or {}
            if arm.get('control_epoch') != expected_control_epoch:
                raise ValueError('RECONCILIATION_CONTROL_EPOCH_MISMATCH')
        reservation = receipt.get('reservation')
        if reservation is not None:
            if self.budget._journal is None:
                return result
            with self.budget.lock, self.budget._journal._mutex:
                original = self.budget._refresh_locked()['reservations'].get(reservation['attempt_ref'])
                if not original or original['reservation']['profile_identity'] != self.profile_identity:
                    return result
                identity = original['reservation']['attempt']
            if (identity.get('call_ref') != call or identity.get('work_id') != correlation['work_id']
                    or identity.get('work_revision') != correlation['work_revision']):
                return result
        if (source['returned'] is False and receipt.get('pre_submit_closed') == self.profile_identity
                and receipt.get('submission_state') == 'NOT_SUBMITTED'
                and not receipt.get('backend_started') and not receipt.get('physical_start')):
            status = 'NOT_SUBMITTED'
        elif (receipt.get('model') == self.config.instance_id
              and receipt.get('transport_observation', {}).get('origin') == 'LOCAL_TRANSPORT'
              and budget_receipt_terminal(envelope, receipt)):
            wire_hash = receipt.get('serialized_body_sha256')
            if not isinstance(wire_hash, str) or not re.fullmatch('[0-9a-f]{64}', wire_hash):
                return result
            for stage in ('SUBMIT_INTENT', 'SUBMIT_ATTEMPTED'):
                submission = owner.read_provider_receipt(correlation, stage)
                if (not submission or not submission['ack']
                        or submission['envelope']['evidence']['request_payload_hash'] != wire_hash):
                    return result
            status = 'TERMINAL'
        else:
            return result
        ack = owner.replay_provider_receipt(observed['ack']['receipt_key'])
        result.update(status=status, provider_ack=consume_receipt_ack(ack,'TERMINAL',correlation,source))
        if reservation is not None and receipt.get('accounting_metrics') is not None:
            result['budget_ack'] = self.budget.settle_from_receipt(
                self, reservation, origin_journal=owner.journal, correlation=correlation)
        return result

    def replay_receipt(self, model_call_id, *, receipt_sink=None):
        """Republish one immutable terminal envelope; this never calls a model."""
        with self._receipt_lock:
            pending=self._receipt_terminals.get(model_call_id)
            if pending is None:raise ReceiptCommitUnknown('RECEIPT_COMMIT_UNKNOWN')
            correlation=copy.deepcopy(pending['correlation']);evidence=copy.deepcopy(pending['evidence'])
            sink=receipt_sink or pending['sink']
            stages=copy.deepcopy(pending.get('stages',[dict(stage='TERMINAL',evidence=evidence)]))
        for item in stages:
            ack=consume_receipt_ack(sink(item['stage'],copy.deepcopy(correlation),copy.deepcopy(item['evidence'])),
                                    item['stage'],correlation,item['evidence'])
        self.last_receipt_ack=copy.deepcopy(ack)
        if self.budget._journal is not None:
            self.last_budget_settlement=self.reconcile_budget_receipt(model_call_id,receipt_sink=sink)
        return ack

    def reconcile_budget_receipt(self, model_call_id, *, receipt_sink=None):
        """Consume the same frozen call after durable ACK recovery, never resend."""
        from xcsoa_runtime.workspace.work_trace_bridge import WorkTraceBridge
        with self._receipt_lock:
            pending=self._receipt_terminals.get(model_call_id)
            if pending is None:raise ReceiptCommitUnknown('RECEIPT_COMMIT_UNKNOWN')
            sink=receipt_sink or pending['sink'];correlation=copy.deepcopy(pending['correlation'])
            original=copy.deepcopy(pending['evidence'].get('receipt',{}))
        owner=getattr(sink,'__self__',None)
        if (type(owner) is not WorkTraceBridge or getattr(sink,'__func__',None) is not WorkTraceBridge.provider_sink
                or owner.journal._receipt_bridge is not owner):
            return dict(status='SOURCE_OWNER_UNQUALIFIED')
        reservation=original.get('reservation')
        if reservation is None:
            return dict(status='METRICS_UNKNOWN')
        if 'verified_non_submission' in original:
            durable = owner.read_provider_receipt(correlation)
            if durable is None or canonical(durable['envelope']['evidence']) != canonical(pending['evidence']):
                raise ReceiptCommitUnknown('RECEIPT_COMMIT_UNKNOWN_OR_ACK_MISMATCH')
        elif original.get('accounting_metrics') is None:
            return dict(status='METRICS_UNKNOWN')
        return self.budget.settle_from_receipt(self,reservation,
            origin_journal=owner.journal,correlation=correlation)

    def bind_ready_lease(self, lifecycle, lease, *, attempt_ref, profile_expectation):
        """Bind an original resource capability, never create Owner authority."""
        from xcsoa_runtime.model_provider.provider_health import NativeLifecycle
        if type(lifecycle) is not NativeLifecycle:raise ValueError('ORIGINAL_NATIVE_LIFECYCLE_REQUIRED')
        lifecycle.verify_ready_lease(lease,attempt_ref=attempt_ref,profile_expectation=profile_expectation)
        if profile_expectation.config.fingerprint!=self.config.fingerprint:
            raise ValueError('MODEL_LEASE_PROVIDER_MISMATCH')
        previous=getattr(self,'_bound_ready_lease',None)
        if previous is not None and (previous['lease'] is not lease or previous['attempt_ref']!=attempt_ref):
            raise ValueError('MODEL_LEASE_ALREADY_BOUND')
        lifecycle.bind_lease_provider(lease,self,attempt_ref=attempt_ref)
        self._bound_ready_lease=dict(lifecycle=lifecycle,lease=lease,attempt_ref=attempt_ref,
            expectation=profile_expectation)
        self._ready_lease_required=True
        return lease.profile_binding

    def require_ready_lease(self, *, attempt_ref=None, refresh=False):
        bound=getattr(self,'_bound_ready_lease',None)
        if bound is None:
            if getattr(self,'_ready_lease_required',False):raise ValueError('MODEL_LEASE_REQUIRED')
            return None
        from xcsoa_runtime.tessera.execution_loop import _current_attempt
        active=_current_attempt.get()
        current=active[1].call if active is not None else attempt_ref
        if current is not None and current!=bound['attempt_ref']:
            raise ValueError('MODEL_LEASE_ATTEMPT_OR_EPOCH_MISMATCH')
        reader=bound['lifecycle'].refresh_ready_lease if refresh else bound['lifecycle'].verify_ready_lease
        if refresh and active is None:
            from xcsoa_runtime.tessera.execution_loop import _background_call, wait_external
            if _background_call.get() is not None:
                return wait_external('WAIT_RESOURCE', lambda: reader(bound['lease'],
                    attempt_ref=bound['attempt_ref'], profile_expectation=bound['expectation']))
        return reader(bound['lease'],attempt_ref=bound['attempt_ref'],profile_expectation=bound['expectation'])

    def _submit_ready_lease(self):
        bound=getattr(self,'_bound_ready_lease',None)
        if bound is not None:
            _refresh_provider_ready_lease_guarded(self)
            bound['lifecycle'].mark_lease_submitted(bound['lease'],provider=self,attempt_ref=bound['attempt_ref'])

    def _finish_ready_lease(self, *, receipt=None):
        bound=getattr(self,'_bound_ready_lease',None)
        if bound is None:return None
        from xcsoa_runtime.tessera.execution_loop import _current_attempt
        active=_current_attempt.get()
        if active is not None and active[1].call!=bound['attempt_ref']:
            # Rejection of a different original attempt cannot terminate this
            # still-owned lease, even if entry diagnostics copied its label.
            return None
        result=bound['lifecycle'].finish_ready_lease(bound['lease'],provider=self,attempt_ref=bound['attempt_ref'],receipt=receipt)
        self.last_lease_result=result
        if result['status']=='RELEASED':self._bound_ready_lease=None
        return result

    def _prepare_final_input(self, active, system, reservation, *, seconds, deadline, replace_actual=False):
        """Consume the one original Loop/Compiler after original PRE_ADJUST."""
        from xcsoa_runtime.tessera.execution_loop import ExecutionLoop
        _require_final_provider_readers(self,budget=True)
        loop,attempt,_=active
        if (type(loop) is not ExecutionLoop or loop.workspace.execution_loop is not loop
                or loop._attempt is not attempt):
            raise ContextHold('ORIGINAL_FINAL_LOOP_REQUIRED')
        reader=getattr(loop,'prepare_final_context',None)
        if (getattr(reader,'__func__',None) is not _FINAL_LOOP_READER):
            raise ContextHold('FINAL_LOOP_READER_UNQUALIFIED')
        final=loop.prepare_final_context(self,attempt,system,reservation)
        self.budget._require_final_context_readers(final)
        admission=final.compiler.admit_final(final)
        bound=getattr(self,'_bound_ready_lease',None)
        last_refresh=getattr(final.lifecycle,'_last_refresh_cut',None)
        just_refreshed=(
            bound is not None
            and bound['lifecycle'] is final.lifecycle
            and last_refresh is not None
            and last_refresh[0] == attempt.call
            and last_refresh[1] == bound['lease'].lease_ref
            and last_refresh[2] is final.profile
            and (time.monotonic() - last_refresh[3]) < 2.0
        )
        profile=(
            self.require_ready_lease(attempt_ref=attempt.call,refresh=False)
            if just_refreshed
            else _refresh_provider_ready_lease_guarded(self,attempt_ref=attempt.call)
        )
        if profile is None:raise ContextHold('FINAL_READY_LEASE_REQUIRED')
        final.validate(profile=profile)
        adjusted=self.budget.post_adjust(self,reservation,final_context=final,
            input_admission=admission,output_tokens=self.config.max_output_tokens,
            seconds=seconds,deadline=deadline,replace_actual=replace_actual)
        if adjusted['status']!='POST_ADJUSTED':
            raise ContextHold('POST_ADJUST_REPLAY_NO_REDISPATCH')
        return final

    def inspect_final_wire(self, final, *, system, snapshot, model_projection,
                           payload, wire, correlation, post_adjust, metadata=None):
        """No-effect final cut; independently compare metadata, projection and body.

        This receipt is preparation evidence only. It confers no P012 physical
        start or H07 qualification, and it never adds fields to exact7/exact9.
        """
        from xcsoa_runtime.tessera.execution_loop import _current_attempt
        from xcsoa_runtime.tessera.tessera_context import ready_profile_identity
        _require_final_provider_readers(self,budget=True)
        self.budget._require_final_context_readers(final)
        active=_current_attempt.get()
        if (active is None or active[0] is not final.controller.execution_loop
                or active[0]._attempt is not active[1] or active[1].work_id!=final.work['id']
                or active[1].revision!=final.work['revision']
                or active[1].generation!=final.work.get('prepare_generation',0)
                or active[1].cancel is not final.controller.tokens.get(final.work['id'])
                or active[1].cancel.is_set()):
            raise ContextHold('FINAL_WIRE_ATTEMPT_MISMATCH')
        exact7={'work_id','work_revision','context_id','context_revision',
                'model_call_id','provider_owner_ref','request_payload_hash'}
        if (type(correlation) is not dict or set(correlation)!=exact7
                or correlation['model_call_id']!=active[1].call
                or correlation['work_id']!=final.work['id']
                or type(correlation['work_revision']) is not int
                or correlation['work_revision']!=final.work['revision']):
            raise ContextHold('FINAL_WIRE_CORRELATION_MISMATCH')
        c=final.controller
        origins = c.journal._model_attempt_origins(active[1].call)
        if (len(origins)!=1 or any(canonical(origins[0].get(key))!=canonical(correlation[key]) for key in
                ('work_id','work_revision','context_id','context_revision'))
                or origins[0].get('owner_ref')!=correlation['provider_owner_ref']
                or origins[0].get('provider_instance_ref')!=self.config.instance_id
                or origins[0].get('owner_ref')!='P3:'+self.config.instance_id
                or origins[0].get('owner_operation_id')!=active[1].call
                or correlation['request_payload_hash'] is not None):
            raise ContextHold('FINAL_WIRE_ORIGINAL_CORRELATION_REQUIRED')
        bound=getattr(self,'_bound_ready_lease',None)
        if (bound is None or bound['lifecycle'] is not final.lifecycle
                or bound['expectation'] is not final.expectation):
            raise ContextHold('FINAL_READY_LEASE_REQUIRED')
        profile=self.require_ready_lease(attempt_ref=active[1].call)
        final.validate(profile=profile)
        if (self.config!=final.expectation.config or ready_profile_identity(profile)!=final.receipt['profile_identity']
                or digest(dict(config=self.config.as_dict(),pins=self.expected_pins))!=self.profile_identity):
            raise ContextHold('FINAL_WIRE_PROFILE_MISMATCH')
        if (system!=final.system or digest(snapshot)!=final.receipt['snapshot_sha256']
                or digest(model_projection)!=final.receipt['projection_sha256']):
            raise ContextHold('FINAL_WIRE_PROJECTION_MISMATCH')
        # P3 independently built these exact bytes. A metadata hash alone is
        # insufficient even when it names the correct actual/context identifier.
        if (type(payload) is not dict or set(payload)!=set(final.payload)
                or digest(payload)!=final.receipt['payload_hash']
                or type(wire) is not bytes or wire!=json.dumps(payload,ensure_ascii=False).encode()
                or hashlib.sha256(wire).hexdigest()!=final.receipt['serialized_body_sha256']):
            raise ContextHold('FINAL_WIRE_BODY_MISMATCH')
        cut=self.budget.require_post_adjust(post_adjust,final_context=final,
            input_admission=final.input_admission)
        if canonical(self._reservation_receipt)!=canonical(post_adjust):
            raise ContextHold('FINAL_WIRE_RESERVATION_MISMATCH')
        lease=bound['lease']
        result=dict(schema='FINAL_WIRE_BINDING_V1',status='PREPARED_NOT_SUBMITTED',
            correlation=copy.deepcopy(correlation),actual_ref=final.receipt['actual_ref'],
            context_hash=final.receipt['context_hash'],payload_hash=digest(payload),
            serialized_body_sha256=hashlib.sha256(wire).hexdigest(),
            projection_sha256=digest(model_projection),profile_identity=ready_profile_identity(profile),
            ready_profile_ref=final.receipt['ready_profile_ref'],
            input_admission_ref=final.input_admission['receipt_ref'],
            input_admission_sha256=digest(final.input_admission),post_adjust=copy.deepcopy(cut),
            lease=dict(lease_ref=lease.lease_ref,attempt_ref=lease.attempt_ref,
                instance_ref=lease.instance_ref,backend_generation=lease.backend_generation,
                owner_epoch=lease.owner_epoch,expectation_sha256=lease.expectation_sha256),
            source_readset=copy.deepcopy(final.receipt['source_readset']),
            physical_start_qualification=('AWAITING_CONTROLLER_FIRST_WRITE' if self.config.configured_role else 'P012_HOLD'),
            h07_qualification=('EXPERIMENT_ONLY' if self.config.configured_role else 'INDEPENDENT_REVIEW_REQUIRED'))
        if metadata is not None and canonical(metadata)!=canonical(result):
            raise ContextHold('FINAL_WIRE_METADATA_MISMATCH')
        return result

    def require_final_wire_dispatch(self, final, **kwargs):
        """Retain independent qualification holds at the actual request entry."""
        self.inspect_final_wire(final,**kwargs)
        from xcsoa_runtime.model_provider.provider_health import require_provider_port
        require_provider_port(self,context_projection=True,trace=True)
        # H07 remains above. The candidate release is issued only later, after
        # a same-call durable arm; validation alone cannot start a request.
        final.controller.require_transport_start_readers()

    def generate(self, system, snapshot, stop_event, limit_seconds=110, *,
                 model_projection=None, wire_guard=None, wall_deadline=None,
                 correlation=None, receipt_sink=None):
        """Validate association, then create invocation-local evidence before guards."""
        self.last_evidence = dict(status='NOT_SUBMITTED', backend_started=False,
                                  submission_state='NOT_SUBMITTED')
        self.last_receipt_ack = None
        if (correlation is None) != (receipt_sink is None):raise ValueError('CORRELATION_AND_SINK_REQUIRED')
        if correlation is not None:
            required={'work_id','work_revision','context_id','context_revision','model_call_id','provider_owner_ref','request_payload_hash'}
            if type(correlation) is not dict or set(correlation)!=required or not callable(receipt_sink):raise ValueError('EXACT_CALL_CORRELATION_REQUIRED')
            correlation=json.loads(canonical(correlation))
            if (correlation['work_id']!=snapshot['work_id'] or correlation['work_revision']!=snapshot['revision']):raise ValueError('CALL_WORK_CORRELATION_MISMATCH')
        attempt = AttemptEvidence(correlation)
        if type(snapshot) is dict and snapshot.get('schema') == 'BACKGROUND_CONTEXT_V1':
            from xcsoa_runtime.tessera.execution_loop import _background_call
            background = _background_call.get()
            if background is None or background.provider is not self or correlation is not None:
                raise ValueError('BACKGROUND_ORIGINAL_CALL_REQUIRED')
            attempt.facts['attempt_evidence_ref'] = background.call_ref
            attempt.facts['background_identity_sha256'] = digest(background.identity.as_dict())
        self.last_evidence=attempt.snapshot()
        call = correlation['model_call_id'] if correlation else None
        registered=False
        def claim_receipt_call():
            nonlocal registered
            if call is None:return
            from xcsoa_runtime.workspace.work_trace_bridge import WorkTraceBridge
            sink_owner=getattr(receipt_sink,'__self__',None)
            if type(sink_owner) is WorkTraceBridge and getattr(receipt_sink,'__func__',None) is WorkTraceBridge.provider_sink:
                prior=sink_owner.read_provider_receipt(correlation)
                if prior is not None:
                    with self._receipt_lock:
                        self._receipt_terminals[call]=dict(correlation=copy.deepcopy(correlation),
                            evidence=copy.deepcopy(prior['envelope']['evidence']),sink=receipt_sink)
                    raise ReceiptReplayOnly('CALL_COMPLETED_RECEIPT_REPLAY_ONLY_NO_REDISPATCH')
                if sink_owner.read_provider_receipt(correlation,'SUBMIT_INTENT') is not None:
                    raise ReceiptReplayOnly('CALL_ORIGINAL_INTENT_UNRESOLVED_NO_REDISPATCH')
            with self._receipt_lock:
                old=self._receipt_terminals.get(call)
                if old is not None:
                    if canonical(old['correlation'])!=canonical(correlation):raise ValueError('CALL_CORRELATION_REPLAY_CONFLICT')
                    raise ReceiptReplayOnly('CALL_COMPLETED_RECEIPT_REPLAY_ONLY_NO_REDISPATCH')
                if call in self._active_receipt_calls:raise ReceiptReplayOnly('CALL_ALREADY_RUNNING_NO_REDISPATCH')
                self._active_receipt_calls.add(call);registered=True
        stage_events=[]
        def deliver(stage,frozen,*,allow_replay=False):
            try:
                ack=receipt_sink(stage,copy.deepcopy(attempt.correlation),copy.deepcopy(frozen))
                ack=consume_receipt_ack(ack,stage,attempt.correlation,frozen)
            except ReceiptReplayOnly:
                raise
            except BaseException as failure:
                # A lost return is not permission to invent a different terminal.
                # Read back only the original bound Bridge, and only the exact envelope.
                from xcsoa_runtime.workspace.work_trace_bridge import WorkTraceBridge
                owner=getattr(receipt_sink,'__self__',None)
                if type(owner) is WorkTraceBridge and getattr(receipt_sink,'__func__',None) is WorkTraceBridge.provider_sink:
                    try:
                        observed=owner.read_provider_receipt(attempt.correlation,stage)
                        if observed is None or canonical(observed['envelope'])!=canonical(dict(
                                schema='PROVIDER_RECEIPT_V1',stage=stage,correlation=attempt.correlation,evidence=frozen)):
                            raise ReceiptCommitUnknown('RECEIPT_COMMIT_UNKNOWN')
                        ack=consume_receipt_ack(observed['ack'],stage,attempt.correlation,frozen)
                    except BaseException:
                        raise ReceiptCommitUnknown('RECEIPT_COMMIT_UNKNOWN') from failure
                else:
                    raise ReceiptCommitUnknown('RECEIPT_COMMIT_UNKNOWN') from failure
            if stage=='ADMITTED' and ack['status']=='IDENTICAL_REPLAY' and not allow_replay:
                raise ReceiptReplayOnly('CALL_EXISTING_ADMISSION_NO_REDISPATCH')
            self.last_receipt_ack=copy.deepcopy(ack)
            return ack
        def emit(stage,_record_only=False,**evidence):
            if receipt_sink is None:return None
            frozen=json.loads(canonical(evidence))
            with self._receipt_lock:
                old=next((item for item in stage_events if item['stage']==stage),None)
                if old is not None and canonical(old['evidence'])!=canonical(frozen):
                    raise ValueError('RECEIPT_STAGE_PAYLOAD_IMMUTABLE')
                if old is None:
                    old=dict(stage=stage,evidence=frozen,acked=False);stage_events.append(old)
                if stage=='TERMINAL':
                    prior=self._receipt_terminals.get(call)
                    if prior is not None and canonical(prior['evidence'])!=canonical(frozen):
                        raise ValueError('TERMINAL_PAYLOAD_IMMUTABLE')
                    self._receipt_terminals[call]=dict(correlation=copy.deepcopy(attempt.correlation),
                        evidence=frozen,sink=receipt_sink,stages=[dict(stage=i['stage'],evidence=copy.deepcopy(i['evidence'])) for i in stage_events])
            if _record_only:return None
            if stage=='TERMINAL':
                # Replay missing facts in original order only after the physical outcome froze.
                # Backend callback failures cannot turn a completed parser result into UNKNOWN.
                for item in stage_events:
                    if item['stage']==stage:break
                    if not item['acked']:
                        deliver(item['stage'],item['evidence'],allow_replay=True);item['acked']=True
            ack=deliver(stage,frozen);old['acked']=True
            return ack
        acquired = False
        failed = True
        terminal_committed = False
        verified_non_submission = False
        current_active = None
        reservation = None
        try:
            try:
                claim_receipt_call()
                from xcsoa_runtime.tessera.execution_loop import _background_call, _current_attempt
                background = _background_call.get()
                current_active = _current_attempt.get()
                acquired = self.budget.compute_slot.acquire(blocking=False)
                if not acquired and background is None and (
                        self.budget.service_account or current_active is not None
                        or wall_deadline is not None or getattr(self.budget, 'queued_slot_wait', False)):
                    slot_deadline = (
                        float(wall_deadline) if wall_deadline is not None
                        else time.time() + max(1.0, float(limit_seconds))
                    )
                    slot_deadline = min(slot_deadline, time.time() + 180.0)
                    host_turn = getattr(current_active[0], '_host_turn', None) if current_active is not None else None
                    released_turn = bool(host_turn is not None and host_turn.active)
                    if released_turn:
                        host_turn.release()
                    if current_active is not None:
                        _st_fn = getattr(current_active[0].workspace, 'processing_status', None)
                        if callable(_st_fn):
                            try:
                                _st_fn(current_active[1].work_id, 'queued')
                            except Exception:
                                pass
                    while not acquired:
                        if stop_event.is_set():
                            raise RuntimeError('MODEL_CANCELLED')
                        if current_active is not None:
                            current_active[0]._drain_arrivals()
                        rem = slot_deadline - time.time()
                        if rem <= 0:
                            break
                        if self.budget.compute_slot.acquire(blocking=True, timeout=min(0.05, rem)):
                            if released_turn:
                                # Strict outer-to-inner lock order: MemberCallQueue -> compute_slot.
                                self.budget.compute_slot.release()
                                host_turn.acquire()
                                released_turn = False
                                acquired = self.budget.compute_slot.acquire(blocking=False)
                                if not acquired:
                                    host_turn.release()
                                    released_turn = True
                            else:
                                acquired = True
                if background is not None:
                    background.raw_slot_held = acquired
                if not acquired:
                    raise RuntimeError('LOCAL_CALL_STILL_RUNNING')
                self._reservation_receipt = None
                retained=getattr(self,'_bound_ready_lease',None)
                if retained is not None and (current_active is None or retained['attempt_ref']==current_active[1].call):
                    attempt.facts['retained_lease_attempt']=retained['attempt_ref']
                if current_active is not None:_require_final_provider_readers(self)
                answer=self._generate_owner(system,snapshot,stop_event,limit_seconds,
                    model_projection=model_projection,wire_guard=wire_guard,wall_deadline=wall_deadline,
                    _trace_emit=emit,_attempt_evidence=attempt)
            except BaseException as error:
                if isinstance(error,ReceiptReplayOnly):raise
                if (registered and acquired and correlation is not None
                        and attempt.facts['submission_state'] == 'NOT_SUBMITTED'
                        and attempt.facts.get('physical_start_release') is None
                        and self._pre_submit_call_owned(correlation, receipt_sink)):
                    attempt.facts['pre_submit_closed'] = self.profile_identity
                # Certify only this original foreground invocation, before transport or submit intent.
                # The proof becomes usable only after the original bridge commits this terminal.
                from xcsoa_runtime.workspace.work_trace_bridge import WorkTraceBridge
                from xcsoa_runtime.workspace.storage import _budget_image_call
                bridge = getattr(receipt_sink, '__self__', None)
                facts = attempt.facts
                workspace = getattr(current_active[0], 'workspace', None) if current_active is not None else None
                origin = (getattr(workspace, '_external_contexts', {}).get(current_active[1].work_id)
                          if current_active is not None else None)
                message = getattr(getattr(origin, 'envelope', None), 'message', None)
                image_input = (getattr(message, 'raw_content_type', None) == 'image'
                               or any(item.type == 'image' for item in getattr(message, 'resources', ())))
                if (acquired and registered and current_active is not None and not image_input
                        and type(bridge) is WorkTraceBridge
                        and getattr(receipt_sink, '__func__', None) is WorkTraceBridge.provider_sink
                        and bridge.journal._receipt_bridge is bridge
                        and self._reservation_receipt is not None
                        and canonical(facts.get('reservation')) == canonical(self._reservation_receipt)
                        and not self.uncertain and not self.budget.uncertain
                        and facts.get('status') == facts.get('submission_state') == 'NOT_SUBMITTED'
                        and facts.get('backend_started') is False and not _budget_image_call(facts)
                        and 'transport_origin' not in facts
                        and all(item['stage'] == 'ADMITTED' and item['acked'] for item in stage_events)):
                    facts['verified_non_submission'] = dict(
                        schema='P3_VERIFIED_NON_SUBMISSION_V1', status='VERIFIED_NOT_SUBMITTED',
                        correlation_sha256=digest(attempt.correlation),
                        reservation_sha256=digest(facts['reservation']))
                try:
                    terminal_ack=emit('TERMINAL',receipt=attempt.snapshot(),error_type=type(error).__name__,returned=False,cancel_requested=stop_event.is_set())
                    terminal_committed=terminal_ack is not None
                    if terminal_committed and 'verified_non_submission' in facts:
                        durable = bridge.read_provider_receipt(attempt.correlation)
                        verified_non_submission = bool(durable and
                            canonical(durable['envelope']['evidence']) == canonical(self._receipt_terminals[call]['evidence']))
                except BaseException as sink_error:
                    error.add_note('Receipt sink failed: '+type(sink_error).__name__)
                raise
            failed = False  # The physical outcome is fixed before receipt/projection delivery.
            terminal_ack=emit('TERMINAL',receipt=attempt.snapshot(),error_type=None,returned=True,cancel_requested=stop_event.is_set())
            terminal_committed=terminal_ack is not None
            return answer
        finally:
            self.last_evidence = attempt.snapshot()
            if registered:
                with self._receipt_lock:self._active_receipt_calls.discard(call)
            if acquired:
                try:
                    # The mutable adapter stays exclusively assigned to this turn,
                    # but accounting and projection consume no compute capacity.
                    if background is not None and background.turn.active:
                        if background.raw_slot_held:
                            self.budget.compute_slot.release()
                            background.raw_slot_held = False
                        background.turn.release()
                    reservation = self._reservation_receipt
                    if reservation is not None:
                        _transient_busy = bool(
                            attempt.facts.get('transient_http_busy')
                            and not attempt.facts.get('backend_started')
                        )
                        _pre_release_unstarted = bool(
                            attempt.facts.get('pre_release_unstarted')
                            and not attempt.facts.get('backend_started')
                            and getattr(self.budget, 'unlimited_chat_budget', False)
                        )
                        _studio_unlimited = bool(getattr(self.budget, 'unlimited_chat_budget', False) and self.budget.service_account)
                        _must_mark_uncertain = bool(failed and not verified_non_submission)
                        _obs_uncertain = True if _must_mark_uncertain else (
                            False if _studio_unlimited else bool(
                                (failed and not verified_non_submission and not _transient_busy and not _pre_release_unstarted)
                                or self.uncertain or self.budget.uncertain
                                or receipt_sink is not None and not terminal_committed
                            )
                        )
                        try:
                            self.budget.observe(self, reservation, uncertain=_obs_uncertain, receipt=attempt.snapshot())
                        except BaseException as _obs_exc:
                            if not failed:
                                raise
                            if sys.exc_info()[1] is not None:
                                sys.exc_info()[1].add_note('Budget observe failed: ' + type(_obs_exc).__name__)
                        if (terminal_committed and call is not None and self.budget._journal is not None
                                and ('verified_non_submission' not in attempt.facts or verified_non_submission)):
                            self.last_budget_settlement=self.reconcile_budget_receipt(call)
                finally:
                    try:self._finish_ready_lease(receipt=attempt.snapshot())
                    finally:
                        if background is None or background.raw_slot_held:
                            self.budget.compute_slot.release()
                            if background is not None:
                                background.raw_slot_held = False

    def _semantic_progress(self, active, snapshot):
        """Only the original Controller can supply V1 progress to this P3 owner."""
        if active is None:
            if 'progress_witness' in snapshot:raise ValueError('PROGRESS_ORIGINAL_CONTROLLER_REQUIRED')
            return None
        controller=active[0].workspace
        from xcsoa_runtime.workspace.controller import Controller
        if type(controller) is not Controller:raise ValueError('PROGRESS_ORIGINAL_CONTROLLER_REQUIRED')
        if not controller._progress_enabled(active[1].work_id,active[1].revision):
            if 'progress_witness' in snapshot:raise ValueError('PROGRESS_NOT_NEGOTIATED')
            return None
        return controller.progress_admission(active[1],snapshot)

    def _generate_owner(self, system, snapshot, stop_event, limit_seconds=110, *,
                 model_projection=None, wire_guard=None, wall_deadline=None, _trace_emit=None, _attempt_evidence=None):
        from xcsoa_runtime.tessera.execution_loop import _background_call, _current_attempt, wait_external
        active = _current_attempt.get()
        background = _background_call.get()
        if background is not None:
            if active is not None or background.provider is not self or background.final.compiled.wire_guard is not wire_guard:
                raise ContextHold('BACKGROUND_PROVIDER_BINDING_CHANGED')
            background.check()
        final_required=active is not None
        if final_required:
            from xcsoa_runtime.tessera.tessera_context import ContextCompiler
            if type(active[0].workspace.context_compiler) is not ContextCompiler:
                raise ContextHold('FINAL_CONTEXT_COMPILER_REQUIRED')
            _require_final_provider_readers(self)
        final=None
        attempt = _attempt_evidence or AttemptEvidence(None)
        facts = attempt.facts
        retained=getattr(self,'_bound_ready_lease',None)
        if retained is not None and (active is None or retained['attempt_ref']==active[1].call):
            facts['retained_lease_attempt']=retained['attempt_ref']
        if self.execution_guard is not None and self.execution_guard() is not True:
            raise RuntimeError('NATIVE_QUEUE_EXECUTION_PHASE_REQUIRED')
        if retained is not None or not final_required:_refresh_provider_ready_lease_guarded(self)
        # UTC deadline is scope-owned. Anchor it once to monotonic time too,
        # so neither slow admission nor a backward wall-clock change extends it.
        estimate_basis = active[0].workspace.estimate_budget_basis(active[1]) if active else None
        if estimate_basis is not None:
            wall_deadline = (estimate_basis['finite_deadline'] if wall_deadline is None
                             else min(wall_deadline, estimate_basis['finite_deadline']))
        if self.budget.service_account and active is not None:
            controller = active[0].workspace
            from xcsoa_runtime.tessera.execution_loop import owner_read_cut
            with owner_read_cut(controller):
                context = controller._context_for(controller.works[active[1].work_id])
            authority_deadline = context.expires_at / 1000
            wall_deadline = authority_deadline if wall_deadline is None else min(wall_deadline, authority_deadline)
        if self.budget._journal is not None:
            self.budget.refresh(include_snapshot=False)
            wall_deadline = self.budget.effective_deadline(wall_deadline)
        absolute_monotonic = None
        if wall_deadline is not None:
            if type(wall_deadline) not in (int, float) or not math.isfinite(wall_deadline):
                raise ContextHold('INVALID_WALL_DEADLINE')
            absolute_monotonic = time.monotonic() + wall_deadline - time.time()
        def wall_remaining():
            if absolute_monotonic is None:
                return float('inf')
            return min(wall_deadline-time.time(), absolute_monotonic-time.monotonic())
        def require_wall_time():
            remaining = wall_remaining()
            if remaining <= 0:
                raise ContextHold('WALL_DEADLINE_EXPIRED')
            return remaining
        require_wall_time()
        binding = None
        if model_projection is not None or wire_guard is not None:
            binding = WireBinding(system, snapshot, model_projection, wire_guard, stream=self.config.lmstudio_stream)
            binding.validate('before_send', system, snapshot, model_projection, stop_event)
        require_wall_time()
        if self.budget.service_account and active is not None:
            controller = active[0].workspace
            usage = controller.current_usage(controller.works[active[1].work_id])
        else:
            usage = self.usage() if self.usage and background is None else None
        # Controller/Source locks are deliberately outside the original budget
        # mutex. The same admission still passes every hard budget gate below.
        semantic_progress=self._semantic_progress(active,snapshot)
        with self.budget.lock:
            if digest(dict(config=self.config.as_dict(),pins=self.expected_pins))!=self.profile_identity:
                raise RuntimeError('PROVIDER_CONFIG_OR_PIN_SET_DRIFT')
            if estimate_basis is not None and (estimate_basis['original_budget_binding']['work_id'] != snapshot['work_id']
                    or not estimate_basis['input_basis_hash'] or estimate_basis['original_budget_binding']['owner'] != 'Controller.usage'):
                raise RuntimeError('ESTIMATE_BUDGET_BINDING_MISMATCH')
            if self.budget.uncertain or self.uncertain:
                raise RuntimeError('PREVIOUS_RESULT_UNCONFIRMED')
            if background is None and usage is not None:
                eff_models = usage.get('rev_models', usage['models'])
                eff_tools = usage.get('rev_tools', usage['tools'])
                eff_repairs = usage.get('rev_repairs', usage['repairs'])
                max_repairs = 2 if getattr(self.config, 'wire_mode', 'LEGACY_EXACT') == 'QWEN_NATIVE_DUAL_TRACK_V1' else 1
                _unlimited = bool(getattr(self.budget, 'unlimited_chat_budget', False))
                if (_unlimited and eff_models > 12) or (not self.budget.service_account and eff_models > 8) or eff_tools > 12 or eff_repairs > max_repairs:
                    raise RuntimeError('EPISODE_BUDGET')
            elif background is None and usage is None:
                raise RuntimeError('EPISODE_BUDGET')
            account = self.budget._account
            max_requests = account['max_requests'] if account is not None else 48
            max_seconds = account['max_seconds'] if account is not None else 1200
            if not getattr(self.budget, 'unlimited_chat_budget', False):
                if self.budget.requests >= max_requests or self.budget.active_seconds >= max_seconds:
                    raise RuntimeError('P3_TOTAL_BUDGET')
            if not self.budget.service_account:
                if self.budget.profile_identity is None:
                    self.budget.profile_identity = self.profile_identity
                elif self.budget.profile_identity != self.profile_identity:
                    raise RuntimeError('TUPLE_BUDGET_OWNER_MISMATCH')
            if background is None:
                if semantic_progress is not None:
                    progress=semantic_progress['semantic_fingerprint']
                    self.no_progress=semantic_progress['no_progress']
                    facts['progress_witness']=copy.deepcopy(semantic_progress)
                else:
                    # Frozen legacy diagnostic contract. New Host negotiation cannot
                    # manufacture semantic progress using this old snapshot hash.
                    basis = [snapshot['work_id'], snapshot['revision'], snapshot['inputs'],
                             snapshot['observations'], snapshot['known_or_expanded_tools'], snapshot['capability_candidates']]
                    origin = (snapshot.get('next_call_request') or {}).get('origin', {})
                    if origin.get('kind') == 'MEMBER_HISTORY_CHOICE':
                        basis.append(origin['feedback_sha256'])
                    if snapshot.get('work_memory_directory'):
                        basis.append(snapshot['work_memory_directory'])
                    progress = digest(basis)
                    self.no_progress = self.no_progress+1 if progress == self.last_progress else 0
                self.last_progress = progress
                if self.no_progress >= 2:
                    raise RuntimeError('NO_PROGRESS_TWICE')
        require_wall_time()
        if estimate_basis is not None and 'resource_estimate' in estimate_basis:
            refined = estimate_basis['resource_estimate']
            if (binding is None or snapshot.get('resource_estimate') != refined
                    or binding.projection.get('resource_estimate') != refined):
                raise RuntimeError('RESOURCE_PHASE_MISSING_FROM_ADMITTED_INPUT')
        projected_text = canonical(binding.projection if binding else snapshot)
        if self.measure_prompt_tokens is not None:
            # Preserve the original conservative pre-reservation guard. This
            # optional estimate never certifies the final complete input or
            # replaces the later same-READY InputAdmissionReceipt.
            measured = self.measure_prompt_tokens(system, projected_text)
            available_text_output_tokens(self.config.context_length, measured,
                                         self.config.max_output_tokens, self.config.max_output_tokens)
        def available_call_seconds():
            _unlimited = bool(getattr(self.budget, 'unlimited_chat_budget', False))
            if background is not None:
                if _unlimited:
                    return min(require_wall_time(), limit_seconds, background.runtime.controller.model_deadline_seconds,
                               background.runtime.controller.active_limit_seconds)
                return min(require_wall_time(), limit_seconds, background.runtime.controller.model_deadline_seconds,
                           background.runtime.controller.active_limit_seconds, max_seconds - self.budget.active_seconds)
            if self.budget.service_account:
                if active is None:
                    raise ValueError('BUDGET_ATTEMPT_OWNER_MISMATCH')
                controller = active[0].workspace
                _rev_active = usage.get('rev_active_seconds', usage['active_seconds'])
                if _unlimited:
                    return min(require_wall_time(), limit_seconds, controller.model_deadline_seconds,
                               controller.active_limit_seconds - _rev_active)
                return min(require_wall_time(), limit_seconds, controller.model_deadline_seconds,
                           controller.active_limit_seconds - _rev_active,
                           max_seconds - self.budget.active_seconds)
            _rev_active = usage.get('rev_active_seconds', usage['active_seconds'])
            return min(require_wall_time(), limit_seconds, 110, 720 - _rev_active,
                       max_seconds - self.budget.active_seconds)

        if active is not None or self.budget._journal is not None:
            # The old standalone diagnostic path has no Journal/Host authority.
            # A real Loop attempt must use the explicitly bound original account.
            seconds_bound = available_call_seconds()
            if seconds_bound <= 0:
                raise RuntimeError('P3_ACTIVE_BUDGET')
            if wall_deadline is None:
                raise ValueError('BUDGET_ABSOLUTE_DEADLINE_REQUIRED')
            if background is not None:
                reservation = self.budget.reserve(attempt=background.attempt(),
                    request_hash=background.final.receipt['serialized_body_sha256'], profile_identity=self.profile_identity,
                    bound=dict(requests=1, seconds=seconds_bound, tokens=background.input_bound + self.config.max_output_tokens),
                    bound_basis=dict(input_admission=background.admission['receipt_ref'], input_bound=background.input_bound,
                                     output_bound=self.config.max_output_tokens),
                    source_receipt=dict(identity_sha256=digest(background.identity.as_dict()),
                                        manifest_sha256=background.identity.manifest_sha256), deadline=wall_deadline)
            else:
                def remember_reservation(receipt):
                    self._reservation_receipt = receipt
                    facts['reservation'] = copy.deepcopy(receipt)

                timings = {} if self._budget_timings is not None else None
                started = time.monotonic_ns() if timings is not None else None
                completed = False
                try:
                    reservation = self.budget.reserve_for_call(self, active, snapshot, system, projected_text,
                        seconds=seconds_bound, deadline=wall_deadline, estimate_basis=estimate_basis,
                        _timing=timings, on_reserved=remember_reservation)
                    completed = True
                finally:
                    # The budget locks and M03 fence have already unwound.
                    # The outer Loop may still hold locks, so only buffer measurements.
                    if timings is not None:
                        self._budget_timings.append(dict(
                            outcome='RETURNED' if completed else 'FAILED',
                            elapsed_ms=round((time.monotonic_ns() - started) / 1e6, 3),
                            phase_ms={key: round((tick - started) / 1e6, 3) for key, tick in timings.items()},
                        ))
            if reservation['status'] != 'RESERVED':
                # Receipt replay is a read. It is never another physical call.
                raise ValueError('BUDGET_ATTEMPT_ALREADY_RESERVED_NO_REDISPATCH')
            if background is not None:
                self._reservation_receipt = reservation
                facts['reservation'] = copy.deepcopy(reservation)
            if final_required:
                try:
                    final=self._prepare_final_input(active,system,reservation,
                        seconds=min(seconds_bound,require_wall_time()),deadline=wall_deadline)
                finally:
                    bound=getattr(self,'_bound_ready_lease',None)
                    if bound is not None and bound['attempt_ref']==active[1].call:
                        facts['retained_lease_attempt']=bound['attempt_ref']
                snapshot=copy.deepcopy(final.snapshot);model_projection=final.model_projection
                wire_guard=final.wire_guard
                binding=WireBinding(system,snapshot,model_projection,wire_guard,static_image=getattr(final,'static_image',None),
                                    stream=self.config.lmstudio_stream)
                binding.validate('before_send',system,snapshot,model_projection,stop_event)
                projected_text=canonical(model_projection)
                retained=self._bound_ready_lease
                facts['retained_lease_attempt']=retained['attempt_ref']
                facts['final_context']=final.sidecar()
                facts['input_admission']=copy.deepcopy(final.input_admission)
                facts['reservation']=copy.deepcopy(self._reservation_receipt)
        admission=wait_external('WAIT_RESOURCE', admit, dict(self.expected_pins), self.config)
        if _trace_emit:
            control = dict(estimate_budget_basis=estimate_basis) if estimate_basis is not None else {}
            _trace_emit('ADMITTED', admission=admission, **control)
        if stop_event.is_set():raise ContextHold('CANCELLED')
        seconds = available_call_seconds()
        if seconds <= 0:
            raise RuntimeError('P3_ACTIVE_BUDGET')
        dual_track = getattr(self.config, 'wire_mode', 'LEGACY_EXACT') == 'QWEN_NATIVE_DUAL_TRACK_V1'
        static_image = getattr(final, 'static_image', None)
        image_part = static_image.native_part() if static_image is not None else None
        if dual_track:
            from xcsoa_runtime.tessera.tessera_context import expected_text_payload
            from xcsoa_runtime.tessera.tessera_wire import validate_qwen_dual_track_payload
            payload = expected_text_payload(self.config, system, model_projection if model_projection is not None else snapshot)
            if image_part is not None:
                omlx.append_image(payload, image_part)
            stream = True if self.config.backend == 'omlx' else self.config.lmstudio_stream
            validate_qwen_dual_track_payload(payload, backend=self.config.backend, image_part=image_part)
        else:
            payload = dict(model=self.config.instance_id, system_prompt=system,
                input=[dict(type='text', content=projected_text)], reasoning=self.config.reasoning,
                max_output_tokens=self.config.max_output_tokens, temperature=self.config.temperature,
                stream=self.config.lmstudio_stream, store=self.config.store, integrations=[])
            if image_part is not None:
                payload['input'].append(image_part)
            if self.config.backend == 'omlx':
                payload = omlx.chat_payload(self.config, system, projected_text)
                if image_part is not None:
                    omlx.append_image(payload, image_part)
            native_payload = omlx.native_view(payload) if self.config.backend == 'omlx' else payload
            stream = True if self.config.backend == 'omlx' else self.config.lmstudio_stream
            validate_exact9_payload(native_payload, image_part=image_part, stream=stream)
        wire = json.dumps(payload, ensure_ascii=False).encode()
        wire_receipt = binding.verify(wire, payload) if binding else None
        if final is not None:
            final_args=dict(system=system,snapshot=snapshot,model_projection=model_projection,
                payload=payload,wire=wire,correlation=attempt.correlation,post_adjust=self._reservation_receipt)
            final_wire=self.inspect_final_wire(final,**final_args)
            facts['final_wire']=copy.deepcopy(final_wire)
            facts['actual_serialized_request']=wire.decode()
            facts['serialized_body_sha256']=hashlib.sha256(wire).hexdigest()
            # This is the only dispatch entry for the final Context candidate.
            # It is deliberately before creating any transport connection.
            self.require_final_wire_dispatch(final,metadata=final_wire,**final_args)
        number = (self._reservation_receipt['accounting_revision'] if self._reservation_receipt
                  else self.budget.requests+1)
        artifact_id = (str(number) + '-' + digest(attempt.correlation) if self.config.configured_role
                       and attempt.correlation is not None else str(number))
        request_path = self.root/('request-'+artifact_id+'.json')
        with request_path.open('xb') as request_file:
            request_file.write(wire)
        if self._reservation_receipt is None:
            with self.budget.lock:
                self.budget.requests += 1
        parser = ProfileStream(self.config.reasoning,self.config.max_output_tokens,6000,config=self.config)
        evidence = _StreamEvidence(parser)
        def make_connection():
            return http.client.HTTPConnection(self.config.api_host,self.config.api_port,timeout=min(5, seconds))
        connection = wait_external('WAIT_CONNECT', make_connection)
        facts['transport_origin']=('LOCAL_TRANSPORT' if _qualified_local_http(connection,config=self.config)
                                   else 'ADAPTER_SYNTHETIC')
        def observe_transport_origin(response=None):
            # Qualification can only be lost during this invocation. In
            # particular a late replacement after connect cannot inherit it.
            if not _qualified_local_http(connection,response,config=self.config):
                facts['transport_origin']='ADAPTER_SYNTHETIC'
        done = threading.Event(); aborted = []; owned_socket = None;start_ticket=None
        def close_own(code):
            if done.is_set(): return
            if not aborted: aborted.append(code)
            if owned_socket is not None:
                try: owned_socket.shutdown(socket.SHUT_RDWR)
                except OSError: pass
        def watch():
            while not done.wait(0.1):
                if stop_event.is_set(): close_own('USER_STOP'); return
                if wall_remaining() <= 0: close_own('WALL_DEADLINE_EXPIRED'); return
                if time.monotonic() >= deadline: close_own('PHASE_TIMEOUT'); return
        started = time.monotonic(); deadline = started+seconds
        watcher = threading.Thread(target=watch, daemon=True)
        outcome = 'NETWORK_UNKNOWN'
        submitted = False
        response_received = False
        response = None
        omlx_request_id = None
        transient_http_busy = False
        omlx_slot_lock = None
        if self.config.backend == 'omlx':
            from xcsoa_runtime.model_provider.omlx_slot_guard import GLOBAL_OMLX_8000_SLOT_LOCK
            omlx_slot_lock = GLOBAL_OMLX_8000_SLOT_LOCK
        omlx_slot_cm = None
        try:
            require_wall_time()
            if omlx_slot_lock is not None:
                _cm = omlx_slot_lock.acquire(
                    timeout_s=max(1.0, min(seconds, require_wall_time())),
                    stop_event=stop_event,
                )
                _cm.__enter__()
                omlx_slot_cm = _cm
                self._omlx_slot_held = True
            require_wall_time()
            wait_external('WAIT_CONNECT', connection.connect); owned_socket = connection.sock
            owned_socket.settimeout(min(seconds, require_wall_time()))
            watcher.start()
            if binding:
                binding.validate('before_send', system, snapshot, model_projection, stop_event)
                wire_receipt = binding.verify(wire, payload)
            elif stop_event.is_set():
                raise ContextHold('CANCELLED')
            # Owner guard and connect may consume the remaining scope time.
            remaining = require_wall_time()
            owned_socket.settimeout(min(seconds, remaining))
            deadline = min(deadline, time.monotonic()+remaining)
            arm_fields={}
            if final is not None:
                arm=final.controller.prepare_transport_arm(final,attempt.correlation,wire,facts['stream_generation'])
                facts['physical_start_arm']=copy.deepcopy(arm);arm_fields['physical_start_arm']=arm
            if estimate_basis is not None and active[0].workspace.estimate_budget_basis(active[1]) != estimate_basis:
                raise ContextHold('ESTIMATE_BUDGET_BASIS_CHANGED')
            if _trace_emit:_trace_emit('SUBMIT_INTENT',request_payload_hash=hashlib.sha256(wire).hexdigest(),**arm_fields)
            require_wall_time()
            if stop_event.is_set():raise ContextHold('CANCELLED')
            if binding and attempt.correlation is not None:
                # A durable intent observer may change the authorized Work. A
                # standalone call has no observer between these two checks.
                binding.validate('before_send',system,snapshot,model_projection,stop_event)
                wire_receipt=binding.verify(wire,payload)
            submitted = True
            # Preserve this even if a BaseException interrupts the final parser projection.
            facts['submission_state'] = 'SUBMIT_ATTEMPTED'
            if _trace_emit:_trace_emit('SUBMIT_ATTEMPTED',request_payload_hash=hashlib.sha256(wire).hexdigest())
            # Durable observers may consume scope time; never extend the
            # original absolute deadline or submit after a concurrent stop.
            remaining=require_wall_time()
            if stop_event.is_set():raise ContextHold('CANCELLED')
            owned_socket.settimeout(min(seconds,remaining))
            deadline=min(deadline,time.monotonic()+remaining)
            if estimate_basis is not None and active[0].workspace.estimate_budget_basis(active[1]) != estimate_basis:
                raise ContextHold('ESTIMATE_BUDGET_BASIS_CHANGED')
            if final is not None:
                # Observers/ACK writers may have changed the current reservation
                # or Source cut. Re-read all original Owners after those callbacks.
                self.inspect_final_wire(final, metadata=final_wire, **final_args)
                observe_transport_origin()
                if facts['transport_origin']!='LOCAL_TRANSPORT':raise ContextHold('PHYSICAL_START_SENDER_UNQUALIFIED')
                start_ticket=final.controller.release_transport_start(final,attempt.correlation,wire,
                    facts['stream_generation'],owned_socket)
                facts['physical_start_release']=dict(status='RELEASED_NOT_STARTED',
                    attempt_ref=start_ticket.arm['attempt_ref'],control_epoch=start_ticket.arm['control_epoch'],
                    arm_ref=start_ticket.arm_ack['commit_ref'])
                connection.sock=_FirstWriteSocket(owned_socket,final.controller,start_ticket,facts,stop_event)
            def send_request():
                require_wall_time()
                if stop_event.is_set():raise ContextHold('CANCELLED')
                if background is None:
                    self._submit_ready_lease()
                else:
                    background.check()
                    if background.final.wire != wire or not _qualified_local_http(connection,config=self.config):
                        raise ContextHold('BACKGROUND_NATIVE_WIRE_REQUIRED')
                # Verify the exact immutable bytes at the actual transport call,
                # after lease revalidation. This does not assert backend exposure.
                if dual_track:
                    from xcsoa_runtime.tessera.tessera_wire import validate_qwen_dual_track_payload
                    validate_qwen_dual_track_payload(payload, backend=self.config.backend, image_part=image_part)
                else:
                    validate_exact9_payload(omlx.native_view(payload) if self.config.backend == 'omlx' else payload,
                                            image_part=image_part, stream=stream)
                if binding:binding.verify(wire,payload)
                observe_transport_origin()
                if start_ticket is not None and facts['transport_origin']!='LOCAL_TRANSPORT':
                    raise ContextHold('PHYSICAL_START_SENDER_UNQUALIFIED')
                if self.config.backend == 'omlx':
                    accept = 'text/event-stream' if self.config.omlx_stream else 'application/json'
                    connection.request('POST', self.config.chat_path, wire,
                                       omlx.headers(accept=accept, host=self.config.api_host))
                elif dual_track:
                    accept = 'text/event-stream' if stream else 'application/json'
                    connection.request('POST', '/v1/chat/completions', wire, {'Content-Type':'application/json', 'Accept': accept})
                elif static_image is None:
                    connection.request('POST', '/api/v1/chat', wire, {'Content-Type':'application/json',
                        'Accept':'text/event-stream' if stream else 'application/json'})
                else:
                    from xcsoa_runtime.model_provider.native_transport import send_native_chat
                    send_native_chat(connection, wire, image_challenge=facts['stream_generation'])
                if static_image is not None:
                    facts['wire_image_part'] = dict(**static_image.witness(), serialized_body_sha256=hashlib.sha256(wire).hexdigest())
                facts['local_transport_write'] = dict(schema='LOCAL_HTTP_BODY_WRITE_V1',
                    serialized_body_sha256=hashlib.sha256(wire).hexdigest(),
                    byte_length=len(wire), status='REQUEST_METHOD_RETURNED',
                    backend_acceptance='UNKNOWN', model_input_exposure='UNKNOWN')
            if background is not None:
                # Refresh and mark the existing lease on its owner; WAIT_RESOURCE
                # can yield both slots here, before the physical write is eligible.
                self._submit_ready_lease()
            wait_external('WAIT_TRANSPORT', send_request)
            response = wait_external('WAIT_TRANSPORT', connection.getresponse)
            observe_transport_origin(response)
            response_received = True
            if self.config.backend == 'omlx':
                omlx_request_id = response.getheader('X-oMLX-Request-ID')
            omlx_retry_delays = (0.5, 1.0, 2.0)
            retry_idx = 0
            while (response.status in (429, 503) and self.config.backend == 'omlx'
                   and not parser.started and retry_idx < len(omlx_retry_delays)):
                wait_external('WAIT_TRANSPORT', response.read, 2048)
                delay = omlx_retry_delays[retry_idx]
                retry_idx += 1
                if (stop_event.is_set() or wall_remaining() <= delay + 2.0
                        or time.monotonic() + delay + 1.0 >= deadline):
                    break
                wait_external('WAIT_TRANSPORT', connection.close)
                owned_socket = None
                if stop_event.wait(delay):
                    raise ContextHold('CANCELLED')
                require_wall_time()
                connection = wait_external('WAIT_CONNECT', make_connection)
                wait_external('WAIT_CONNECT', connection.connect)
                owned_socket = connection.sock
                owned_socket.settimeout(min(seconds, require_wall_time()))
                def retry_send():
                    require_wall_time()
                    if stop_event.is_set():raise ContextHold('CANCELLED')
                    accept = 'text/event-stream' if self.config.omlx_stream else 'application/json'
                    connection.request('POST', self.config.chat_path, wire,
                                       omlx.headers(accept=accept, host=self.config.api_host))
                wait_external('WAIT_TRANSPORT', retry_send)
                response = wait_external('WAIT_TRANSPORT', connection.getresponse)
                observe_transport_origin(response)
                omlx_request_id = response.getheader('X-oMLX-Request-ID')
            if response.status != 200:
                prefix = wait_external('WAIT_TRANSPORT', response.read, 2048)
                evidence.http_error_body = dict(received_prefix_bytes=len(prefix),
                    received_prefix_sha256=hashlib.sha256(prefix).hexdigest(),
                    prefix_limit_bytes=2048, body_preserved=False, full_body_hash=False)
                if self.config.backend == 'omlx' and response.status in (429, 503) and not parser.started:
                    transient_http_busy = True
                raise VisionAbort('HTTP_'+str(response.status))
            expected_type = ('application/json' if not stream or self.config.backend == 'omlx' and not self.config.omlx_stream
                             else 'text/event-stream')
            if response.getheader('Content-Type', '').split(';')[0].strip() != expected_type:
                raise VisionAbort('RESPONSE_PROTOCOL')
            def report(stage, **facts):
                _trace_emit(stage,_record_only=True,**facts)
                try:
                    if active:
                        receipt = active[0].offer_to_owner(lambda: _trace_emit(stage, **facts), attempt=active[1])
                        if receipt is not None:return receipt.result()
                    return _trace_emit(stage, **facts)
                except Exception:
                    # Original immutable stage bytes remain queued for terminal/replay.
                    # The receipt callback is not the transport or parser outcome.
                    return None

            def observed_consume(kind,data):
                was_started,was_ended=parser.started,parser.ended
                result=evidence.consume(kind,data)
                if _trace_emit and not was_started and parser.started:
                    report('BACKEND_STARTED',request_payload_hash=hashlib.sha256(wire).hexdigest(),owner_event=evidence.rows[-1])
                if _trace_emit and not was_ended and parser.ended:
                    report('BACKEND_COMPLETED',owner_event=evidence.rows[-1],usage=parser.stats)
                return result
            if self.config.backend == 'omlx' or dual_track:
                outcome = wait_external('WAIT_TRANSPORT', omlx.read_chat, response, observed_consume, parser)
            elif not stream:
                outcome = wait_external('WAIT_TRANSPORT', read_native_json, response, observed_consume, parser)
            else:
                outcome = wait_external('WAIT_TRANSPORT', read_native_sse, response, observed_consume)
            observe_transport_origin(response)
        except Exception as exc:
            if not response_received and not parser.started:
                _exc_msg = str(exc)
                if re.fullmatch(r'[A-Z0-9_:-]{1,96}', _exc_msg):
                    facts['pre_send_error_code'] = _exc_msg
            outcome = aborted[0] if aborted else _stream_error(exc,
                legacy_pre_response=self.config.reasoning=='off' and not response_received)
        finally:
            if start_ticket is not None:
                witness=final.controller.retire_transport_start(start_ticket)
                if witness is not None:facts['physical_start']=witness
                else:facts['physical_start_status']='NOT_STARTED'
            observe_transport_origin(response)
            done.set(); wait_external('WAIT_TRANSPORT', connection.close)
            if omlx_slot_cm is not None:
                self._omlx_slot_held = False
                omlx_slot_cm.__exit__(None, None, None)
            if watcher.is_alive(): watcher.join(1)
            if self.config.backend == 'omlx' and aborted:
                facts['cancel_request_ack'] = wait_external('WAIT_TRANSPORT', omlx.abort_request,
                                                             self.config, omlx_request_id)
            elapsed = time.monotonic()-started
            with self.budget.lock:
                self.budget.active_seconds += elapsed
        if static_image is not None:
            from xcsoa_runtime.tessera.static_image import processing_evidence
            facts['vision_processing'] = processing_evidence(
                getattr(parser, 'vision_processing_report', None), config=self.config, profile=final.profile,
                image=static_image, wire_sha=hashlib.sha256(wire).hexdigest(), total=parser.stats.get('prompt_tokens'),
                origin=facts.get('transport_origin'), wrote='wire_image_part' in facts,
                challenge=facts['stream_generation'], completed=parser.ended and outcome == 'SUCCESS')
        visible, frames, stream_receipt = evidence.seal(outcome)
        (self.root/('response-'+artifact_id+'.json')).write_text(canonical(dict(
            outcome=outcome, visible_output=visible, visible_frames=frames, stream_evidence=stream_receipt,
            backend_started=parser.started, backend_completed=parser.ended,
            stats=parser.stats, elapsed_seconds=elapsed)))
        facts.update(model=self.config.instance_id,definition=self.config.model_key,
            endpoint=self.config.endpoint,profile_id=self.config.profile_id,profile_fingerprint=self.config.fingerprint,
            identity_pins_sha256=digest(self.expected_pins),disk_model_type=self.config.model_type,
            declared_backend=self.config.backend,installed_backend_version=self.config.backend_version,
            actual_serialized_request=wire.decode(), serialized_body_sha256=hashlib.sha256(wire).hexdigest(),
            status=outcome, backend_started=parser.started, backend_completed=parser.ended,
            partial_visible_output=visible, reasoning_content_stored=False, stream_evidence=stream_receipt,
            usage=parser.stats, elapsed=elapsed, request_number=number,
            submission_state=('COMPLETED' if parser.ended else 'BACKEND_STARTED' if parser.started else
                              'SUBMIT_ATTEMPTED' if submitted else 'NOT_SUBMITTED'))
        if self.config.backend == 'omlx':
            facts['declared_response_model'] = parser.declared_model
        if self.config.configured_role:
            facts['cache_observation'] = getattr(parser, 'cache_observation', None)
            if self.config.backend != 'omlx' and not stream:
                facts['lmstudio_stream'] = False
        facts['transport_observation']=evidence.observation(facts)
        metrics=provider_accounting_metrics(facts)
        if metrics is not None:facts['accounting_metrics']=metrics
        if retained is not None:facts['retained_lease_attempt']=retained['attempt_ref']
        if self._reservation_receipt is not None:
            facts['reservation'] = copy.deepcopy(self._reservation_receipt)
        if wall_deadline is not None:
            facts['wall_deadline'] = wall_deadline
        if binding:
            facts['tessera_wire'] = dict(wire_receipt,
                status='WIRE_BOUND' if submitted else 'WIRE_PREPARED_NOT_SUBMITTED',
                submission_state=facts['submission_state'], disclosure='WITHHELD')
        if transient_http_busy and not parser.started:
            facts['transient_http_busy'] = True
        pre_release_unstarted = (
            outcome != 'SUCCESS'
            and start_ticket is None
            and not parser.started
            and 'local_transport_write' not in facts
            and 'physical_start' not in facts
            and 'physical_start_release' not in facts
        )
        if pre_release_unstarted and getattr(self.budget, 'unlimited_chat_budget', False):
            facts['pre_release_unstarted'] = True
        if outcome != 'SUCCESS':
            if (submitted
                    and not (getattr(self.budget, 'unlimited_chat_budget', False) and self.budget.service_account)
                    and not (transient_http_busy and not parser.started)
                    and not (pre_release_unstarted and getattr(self.budget, 'unlimited_chat_budget', False))):
                with self.budget.lock:
                    self.uncertain = True; self.budget.uncertain = True
            raise RuntimeError('MODEL_'+outcome)
        # A validated terminal SSE receipt belongs to this instance and call.
        # Other clients may be active. The next call reobserves before use.
        if not self.config.configured_role:
            after=wait_external('WAIT_RESOURCE', loaded_models, self.config)
            if (len(after)!=1 or after[0].get('identifier')!=self.config.instance_id or
                    after[0].get('modelKey')!=self.config.model_key or
                    any(x.get('status') != 'idle' or x.get('queued') != 0 for x in after)):
                with self.budget.lock:
                    self.uncertain = True; self.budget.uncertain = True
                raise RuntimeError('BACKEND_IDLE_UNCONFIRMED')
        require_wall_time()
        if binding:
            binding.validate('before_disclosure', system, snapshot, model_projection, stop_event)
            binding.verify(wire, payload)
            require_wall_time()
            facts['tessera_wire']['disclosure'] = 'OWNER_REVALIDATED'
        if dual_track:
            facts['wire_messages'] = payload.get('messages')
            facts['dual_track_raw'] = dict(content=parser.message, tool_calls=list(getattr(parser, 'tool_calls', ()) or ()))
            return self._normalize_dual_track_output(parser, snapshot, model_projection, active, wire_messages=payload.get('messages'))
        return parser.message

    def _normalize_dual_track_output(self, parser, snapshot, model_projection, active, *, wire_messages=None):
        """Normalize Qwen native (content_markdown + tool_calls) 1:1 into internal V3 JSON."""
        from xcsoa_runtime.model_provider.dual_track_output_pipeline import run_dual_track_output_pipeline
        return run_dual_track_output_pipeline(
            self,
            parser,
            snapshot,
            model_projection,
            active,
            wire_messages=wire_messages,
            extract_user_txt_fn=_extract_current_turn_user_text,
            clarify_fn=_apply_underspecified_short_clarify_if_needed,
            lease_thresh_fn=_compute_adaptive_lease_thresholds,
        )


# One implementation/transport/budget owner; old default constructor remains.
ConfiguredNativeProvider = P3NativeProvider

# Required-family readers are captured at module load, not supplied by a caller.
_BUDGET_READERS = tuple((RunBudget, method) for method in
    (RunBudget._get_uncertain,RunBudget._set_uncertain,RunBudget.bind_account, RunBudget._require_controller_readers, RunBudget.bind_controller, RunBudget.owns_service_controller, RunBudget._publish_witness, RunBudget._controller_origin,
     RunBudget._controller_witness_source, RunBudget._controller_witness,
     RunBudget._foreground_reservation_cut, RunBudget._reserve_foreground,
     RunBudget._append, RunBudget.refresh, RunBudget.reserve, RunBudget.f0_operation, RunBudget._retrieval_record,
     RunBudget.reserve_retrieval, RunBudget.settle_retrieval, RunBudget.require_load_origin, RunBudget.reserve_model_load, RunBudget.settle_model_load,
     RunBudget.reserve_for_call, RunBudget._require_final_context_readers, RunBudget._require_final_origin,
     RunBudget._actual_migration_evidence,RunBudget.post_adjust, RunBudget.require_post_adjust, RunBudget.observe,RunBudget.settle_from_receipt)) + (
    (P3NativeProvider, P3NativeProvider.generate),
    (P3NativeProvider, P3NativeProvider.reconcile_budget_receipt),
    (P3NativeProvider, P3NativeProvider._prepare_final_input),
    (P3NativeProvider, P3NativeProvider.inspect_final_wire),
    (P3NativeProvider, P3NativeProvider.require_final_wire_dispatch),
    (P3NativeProvider, P3NativeProvider._generate_owner))

_BUDGET_UNCERTAIN_PROPERTY=RunBudget.uncertain
_BUDGET_PURE_PROVIDER_READERS=(provider_accounting_metrics, _scoped_budget_origin_readers, _prepare_scoped_budget_origin)
from xcsoa_runtime.tessera import tessera_wire as _BudgetWire
_BUDGET_TRANSPORT_READER=_BudgetWire.validate_transport_observation

# Exact origin readers are a separate cross-Owner intersection. The declared GO
# grants scope, while these actual implementations supply the attempt witness.
from xcsoa_runtime.workspace.controller import Controller as _BudgetController
from xcsoa_runtime.workspace.storage import Journal as _BudgetJournal
from xcsoa_runtime.workspace.storage import canonical as _ORIGINAL_BUDGET_CANONICAL
from xcsoa_runtime.workspace.storage import validate_budget_origin_witness as _ORIGINAL_BUDGET_ORIGIN_VALIDATOR
_BUDGET_ORIGIN_READERS = (
    ('controller', (_BudgetController.check_execution_authority,
        _BudgetController._context_for, _BudgetController._projected_input_dependencies,
        _BudgetController._projection_dependencies,_BudgetController.require_transport_start_readers,
        _BudgetController._plan_control_state)),
    ('journal', (_BudgetJournal.committed_ingress_view, _BudgetJournal._borrow_committed_view,
        _BudgetJournal._verify_disk_prefix, _BudgetJournal._ingress_artifact, _BudgetJournal.verify_artifacts)))

from xcsoa_runtime.tessera.tessera_context import (FinalContext as _BudgetFinalContext,
    ContextCompiler as _BudgetContextCompiler, _RequestGuard as _BudgetRequestGuard)
_BUDGET_FINAL_READERS = (
    ('final', (_BudgetFinalContext.validate, _BudgetFinalContext.sidecar)),
    ('compiler', (_BudgetContextCompiler._compile,
        _BudgetContextCompiler.compile_final, _BudgetContextCompiler.admit_final)),
    ('guard', (_BudgetRequestGuard.validate,)))

from xcsoa_runtime.tessera.execution_loop import ExecutionLoop as _FinalLoop
_FINAL_LOOP_READER=_FinalLoop.prepare_final_context
_BUDGET_ORIGIN_WAIT=_FinalLoop.wait_native

_FINAL_PROVIDER_READERS=(
    P3NativeProvider.generate,P3NativeProvider._generate_owner,P3NativeProvider._semantic_progress,
    P3NativeProvider.bind_ready_lease,P3NativeProvider.require_ready_lease,
    P3NativeProvider._submit_ready_lease,P3NativeProvider._finish_ready_lease,
    P3NativeProvider._prepare_final_input,P3NativeProvider.inspect_final_wire,
    P3NativeProvider.require_final_wire_dispatch)

P3NativeProvider._background_readers = (P3NativeProvider.generate, P3NativeProvider._generate_owner, P3NativeProvider.require_ready_lease, P3NativeProvider.bind_ready_lease,)

RunBudget._background_readers = (RunBudget.reserve, RunBudget.observe, RunBudget._refresh_locked, RunBudget.owns_service_controller,)
