"""Extracted existing Xuanwu transport; no teacher policy or automatic repair."""
import hashlib
import http.client
import json
import re
import subprocess
import sys
from functools import lru_cache
import os
import threading
import time
import socket
from dataclasses import dataclass, field
from pathlib import Path
from xcsoa_runtime.model_provider.model_provider_config import historical_profiles

_P14 = historical_profiles()['p14']
MODEL = _P14['model']
MODEL_DEFINITION = _P14['model_key']
MODEL_METADATA = Path(_P14['definition_root']).expanduser()
MODEL_METADATA_PINS = _P14['definition_pins'].copy()
MODEL_FILES = Path(_P14['model_root']).expanduser()
MODEL_FILE_PINS = _P14['model_file_pins'].copy()
CONTEXT_TOKENS = _P14['context_length']
RESPONSE_BYTE_LIMIT = 4 * 1024 * 1024
TEMPLATE = MODEL_FILES/'chat_template.jinja'
TEMPLATE_SHA = _P14['template_sha256']
VISION_MAX_OUTPUT = 1024

@dataclass(frozen=True)
class RuntimeLimits:
    output_tokens: int = 3072
    final_chars: int = 6000
    events: int = 8192
    reasoning_bytes: int = 65536
    repetition_windows: int = 8192
    visible_bytes: int = 16384
    response_bytes: int = RESPONSE_BYTE_LIMIT
    frame_bytes: int = 524288
    line_bytes: int = 262144
    provider_seconds: int = 110

def runtime_limits(profile='BASELINE'):
    if isinstance(profile, RuntimeLimits):
        return profile
    if profile == 'BASELINE':
        return RuntimeLimits()
    if profile == 'P14_SMOKE_LARGE_V1':
        return RuntimeLimits(32768, 24000, 65536, 1048576, 1048576,
            24000, 16777216, 2097152, 2097152, 600)
    raise ValueError('NATIVE_LIMITS_PROFILE_INVALID')

class VisionAbort(Exception):
    pass

class NativeVisionStream:
    """Validate native SSE; retain final text, never retain whole reasoning."""

    def __init__(self, reasoning, max_output_tokens=VISION_MAX_OUTPUT, max_final_chars=3200, *, limits_profile='BASELINE'):
        self.limits = runtime_limits(limits_profile)
        if type(max_output_tokens) is not int or not 1 <= max_output_tokens <= self.limits.output_tokens:
            raise ValueError('NATIVE_OUTPUT_BOUND_INVALID')
        if type(max_final_chars) is not int or not 1 <= max_final_chars <= self.limits.final_chars:
            raise ValueError('NATIVE_TEXT_BOUND_INVALID')
        self.max_output_tokens = max_output_tokens
        self.max_final_chars = max_final_chars
        self.reasoning = reasoning
        self.started = False
        self.ended = False
        self.reason_started = False
        self.reason_ended = False
        self.message_started = False
        self.message_ended = False
        self.message = ''
        self.reason_chars = 0
        self.reason_bytes = 0
        self.reason_hash = hashlib.sha256()
        self.tail = ''
        self.windows = {}
        self.events = 0
        self.stats = {}
        self.budget_source = None
        self.finish_reason = None

    def feed(self, kind, data):
        self.events += 1
        if self.events > self.limits.events or self.ended or (not isinstance(data, dict)) or (data.get('type') != kind):
            raise VisionAbort('PROTOCOL')
        if kind == 'chat.start':
            if self.started or data.get('model_instance_id') != MODEL:
                raise VisionAbort('IDENTITY')
            self.started = True
            return None
        if not self.started:
            raise VisionAbort('PROTOCOL')
        if kind.startswith('tool_call.') or kind.startswith('model_load.') or kind == 'error':
            raise VisionAbort('CONTROL_UNVERIFIED')
        if kind in ('prompt_processing.start', 'prompt_processing.progress', 'prompt_processing.end'):
            if self.reason_started or self.message_started:
                raise VisionAbort('PROTOCOL')
            return None
        if kind == 'reasoning.start':
            if self.reasoning != 'on' or self.reason_started or self.message_started:
                raise VisionAbort('CONTROL_UNVERIFIED')
            self.reason_started = True
            return None
        if kind == 'reasoning.delta':
            if not self.reason_started or self.reason_ended or self.message_started:
                raise VisionAbort('PROTOCOL')
            text = data.get('content')
            if not isinstance(text, str):
                raise VisionAbort('PROTOCOL')
            encoded = text.encode()
            self.reason_chars += len(text)
            self.reason_bytes += len(encoded)
            self.reason_hash.update(encoded)
            if self.reason_bytes > self.limits.reasoning_bytes:
                self.budget_source = 'REASONING_BYTES'
                raise VisionAbort('BUDGET')
            combined = self.tail + text
            for i in range(max(0, len(combined) - 63)):
                key = hashlib.sha256(combined[i:i + 64].encode()).digest()
                count = self.windows.get(key, 0) + 1
                self.windows[key] = count
                if count >= 4:
                    raise VisionAbort('REPETITION')
                if len(self.windows) > self.limits.repetition_windows:
                    self.budget_source = 'REASONING_WINDOW_STORAGE'
                    raise VisionAbort('BUDGET')
            self.tail = combined[-63:]
            return None
        if kind == 'reasoning.end':
            if not self.reason_started or self.reason_ended:
                raise VisionAbort('PROTOCOL')
            self.reason_ended = True
            self.tail = ''
            self.windows.clear()
            return None
        if kind == 'message.start':
            if self.message_started or (self.reason_started and (not self.reason_ended)):
                raise VisionAbort('PROTOCOL')
            self.message_started = True
            return None
        if kind == 'message.delta':
            if not self.message_started or self.message_ended or (not isinstance(data.get('content'), str)):
                raise VisionAbort('PROTOCOL')
            self.message += data['content']
            if len(self.message.encode()) > self.limits.visible_bytes:
                self.budget_source = 'VISIBLE_BYTES'
                raise VisionAbort('BUDGET')
            return None
        if kind == 'message.end':
            if not self.message_started or self.message_ended:
                raise VisionAbort('PROTOCOL')
            self.message_ended = True
            return None
        if kind != 'chat.end':
            raise VisionAbort('PROTOCOL')
        self.ended = True
        result = data.get('result')
        if not isinstance(result, dict) or result.get('model_instance_id') != MODEL:
            raise VisionAbort('IDENTITY')
        if result.get('response_id') is not None:
            raise VisionAbort('CONTROL_UNVERIFIED')
        output = result.get('output')
        stats = result.get('stats')
        if not isinstance(output, list) or not isinstance(stats, dict):
            raise VisionAbort('PROTOCOL')
        values = [stats.get(k) for k in ['input_tokens', 'total_output_tokens', 'reasoning_output_tokens']]
        if any((type(v) is not int for v in values)):
            raise VisionAbort('PROTOCOL')
        (inputs, total, reason) = values
        if not 0 < inputs < CONTEXT_TOKENS or not 0 <= reason <= total <= self.max_output_tokens or inputs + total > CONTEXT_TOKENS:
            raise VisionAbort('PROTOCOL')
        if self.reasoning == 'off' and reason != 0:
            raise VisionAbort('CONTROL_UNVERIFIED')
        self.stats = {'prompt_tokens': inputs, 'completion_tokens': total, 'reasoning_tokens': reason, 'reasoning_chars': self.reason_chars, 'reasoning_bytes': self.reason_bytes, 'events': self.events}
        messages = []
        reasoning = []
        for item in output:
            if not isinstance(item, dict) or item.get('type') not in ('message', 'reasoning') or (not isinstance(item.get('content'), str)):
                raise VisionAbort('PROTOCOL')
            (messages if item['type'] == 'message' else reasoning).append(item['content'])
        if len(messages) > 1 or len(reasoning) > 1:
            raise VisionAbort('PROTOCOL')
        if ''.join(messages) != self.message or hashlib.sha256(''.join(reasoning).encode()).digest() != self.reason_hash.digest():
            raise VisionAbort('PROTOCOL')
        finish = result.get('finish_reason', stats.get('finish_reason', result.get('stop_reason')))
        if finish in ('length', 'max_tokens', 'maxPredictedTokensReached', 'stop', 'eos', 'eosFound', 'stopStringFound'):
            self.finish_reason = finish
        if finish in ('length', 'max_tokens', 'maxPredictedTokensReached') or total >= self.max_output_tokens - 1:
            self.budget_source = 'OUTPUT_LENGTH_OR_CAP'
            return 'BUDGET'
        if finish is not None and finish not in ('stop', 'eos', 'eosFound', 'stopStringFound'):
            raise VisionAbort('PROTOCOL')
        if not self.message.strip():
            return 'EMPTY'
        if len(self.message.strip()) > self.max_final_chars:
            self.budget_source = 'VISIBLE_CHARS'
            return 'BUDGET'
        if not self.message_ended or (self.reason_started and (not self.reason_ended)) or total == 0 or any((x in self.message for x in ['<think>', '</think>', '<tool_call>', '<|im_'])):
            raise VisionAbort('PROTOCOL')
        return 'SUCCESS'

def read_native_sse(response, consume, *, limits_profile='BASELINE'):
    """Bounded bytes/lines/events; http.client handles transport chunking."""
    limits = runtime_limits(limits_profile)
    kind = None
    data = []
    frame_bytes = 0
    total = 0
    while True:
        line = response.readline(limits.line_bytes + 1)
        total += len(line)
        frame_bytes += len(line)
        if len(line) > limits.line_bytes or frame_bytes > limits.frame_bytes or total > limits.response_bytes:
            raise VisionAbort('PROTOCOL')
        if not line:
            raise VisionAbort('NETWORK_UNKNOWN')
        try:
            line = line.decode('utf-8').rstrip('\r\n')
        except UnicodeError:
            raise VisionAbort('PROTOCOL') from None
        if not line:
            if kind is not None or data:
                if not kind or not data:
                    raise VisionAbort('PROTOCOL')
                try:
                    value = json.loads('\n'.join(data))
                except (ValueError, TypeError):
                    raise VisionAbort('PROTOCOL') from None
                outcome = consume(kind, value)
                if outcome is not None:
                    return outcome
            kind = None
            data = []
            frame_bytes = 0
            continue
        if line.startswith(':'):
            continue
        (key, sep, value) = line.partition(':')
        if not sep:
            raise VisionAbort('PROTOCOL')
        value = value[1:] if value.startswith(' ') else value
        if key == 'event':
            if kind is not None:
                raise VisionAbort('PROTOCOL')
            kind = value
        elif key == 'data':
            data.append(value)
        else:
            raise VisionAbort('PROTOCOL')

def read_native_json(response, consume, parser):
    """Feed a complete native chat response through the same profile validation."""
    raw = response.read(parser.limits.response_bytes + 1)
    if len(raw) > parser.limits.response_bytes:
        raise VisionAbort('BUDGET')
    result = json.loads(raw)
    if type(result) is not dict or type(result.get('output')) is not list:
        raise VisionAbort('PROTOCOL')
    consume('chat.start', dict(type='chat.start', model_instance_id=result.get('model_instance_id')))
    for part in result['output']:
        kind = part.get('type')
        if kind not in ('reasoning', 'message') or type(part.get('content')) is not str:
            raise VisionAbort('CONTROL_UNVERIFIED')
        for suffix in ('start','delta','end'):
            event = kind + '.' + suffix
            fields = dict(content=part['content']) if suffix == 'delta' else {}
            consume(event, dict(type=event, **fields))
    return consume('chat.end', dict(type='chat.end', result=result))


class ModelError(RuntimeError):
    pass


def available_text_output_tokens(context_length, measured_prompt_tokens,
                                 requested_output_tokens, minimum_output_tokens):
    """Size a text generation after counting the exact model input including framing."""
    counts = (context_length, measured_prompt_tokens, requested_output_tokens, minimum_output_tokens)
    if any(type(n) is not int or n < 1 for n in counts) or minimum_output_tokens > requested_output_tokens:
        raise ModelError('INVALID_MODEL_TOKEN_BUDGET')
    available = min(requested_output_tokens, context_length - measured_prompt_tokens)
    if available < minimum_output_tokens:
        raise ModelError('INSUFFICIENT_MODEL_CONTEXT')
    return available

def verify_definition_files():
    for (name, expected) in MODEL_METADATA_PINS.items():
        source = MODEL_METADATA / name
        if source.is_symlink() or hashlib.sha256(source.read_bytes()).hexdigest() != expected:
            raise ModelError('MODEL_METADATA_DRIFT')
    for (name, expected) in MODEL_FILE_PINS.items():
        source = MODEL_FILES / name
        if source.is_symlink() or hashlib.sha256(source.read_bytes()).hexdigest() != expected:
            raise ModelError('MODEL_FILE_DRIFT')

def definition_target(models):
    verify_definition_files()
    matches = [x for x in models if x.get('key') == MODEL_DEFINITION]
    if len(matches) != 1:
        raise ModelError('MODEL_DEFINITION_MISSING')
    target = matches[0]
    cap = target.get('capabilities', {})
    reason = cap.get('reasoning', {})
    if target.get('format') != 'mlx' or target.get('quantization', {}).get('bits_per_weight') != _P14['bits'] or cap.get('vision') is not True or (set(reason.get('allowed_options', [])) != {'off', 'on'}) or (target.get('selected_variant') != _P14['selected_variant']):
        raise ModelError('MODEL_NATIVE_CONTROL_MISSING')
    return target


def connection_failure(exc):
    """Safe transport diagnosis, independent of whether a model accepted work."""
    if isinstance(exc,PermissionError):return 'PERMISSION_DENIED'
    if isinstance(exc,ConnectionRefusedError):return 'CONNECTION_REFUSED'
    return 'NETWORK_UNKNOWN'

def validate_native_instance_observation(state):
    """Read the source-qualified V2 metadata envelope without minting READY.

    Only the original RPC facts are consumed. In this backend contract there is
    no qualified generation interface; timestamp/ref hashes are observations,
    not generation identities. The original helper source pin stays unchanged.
    """
    if type(state) is not dict or state.get('schema')!='P14_EXISTING_INSTANCE_STATE_V2':
        raise ModelError('MODEL_OBSERVATION_SCHEMA_UNSUPPORTED')
    observation=state.get('native_observation')
    fields={'schema','instance_ref','model','observed_at','model_metadata',
        'backend_generation','generation_scope','status','missing_profile_facts',
        'source','observation_ref'}
    if (type(observation) is not dict or set(observation)!=fields
            or observation['schema']!='NATIVE_INSTANCE_OBSERVATION_V1'
            or observation['source']!='LMSTUDIO_READ_ONLY_RPC'
            or observation['instance_ref']!=state.get('instance_reference')
            or observation['model']!=state.get('model')
            or observation['backend_generation'] is not None
            or observation['generation_scope']!='UNAVAILABLE'
            or observation['status']!='INSTANCE_GENERATION_UNKNOWN'):
        raise ModelError('MODEL_OBSERVATION_UNVERIFIED')
    expected_missing=['backend_generation','tokenizer_identity','template_identity',
        'processor_identity','effective_prediction_config','qualified_roles','owner_binding']
    metadata=observation['model_metadata']
    if (observation['missing_profile_facts']!=expected_missing
            or type(metadata) is not dict
            or set(metadata)-{'identifier','instanceReference','contextLength','modelKey',
                'path','architecture','format','maxContextLength','sizeBytes','vision'}
            or metadata.get('identifier')!=state['model']
            or metadata.get('instanceReference')!=state['instance_reference']
            or metadata.get('contextLength')!=state['context_length']):
        raise ModelError('MODEL_OBSERVATION_UNVERIFIED')
    stamp=observation['observed_at']
    if type(stamp) not in (int,float) or not 0<stamp<=time.time():
        raise ModelError('MODEL_OBSERVATION_UNVERIFIED')
    body={k:v for k,v in observation.items() if k!='observation_ref'}
    try:raw=json.dumps(body,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    except (ValueError,TypeError):raise ModelError('MODEL_OBSERVATION_UNVERIFIED') from None
    if observation['observation_ref']!='native-observation:'+hashlib.sha256(raw).hexdigest():
        raise ModelError('MODEL_OBSERVATION_UNVERIFIED')
    return observation


@lru_cache(maxsize=4)
def deployed_python(module, explicit):
    """Find the existing service/vendor interpreter containing the named local dependency."""
    if module not in ('websockets.sync.client', 'transformers'):
        raise ValueError('UNKNOWN_BACKEND_DEPENDENCY')
    if explicit:
        return str(Path(explicit).expanduser())
    vendor = Path.home()/'.lmstudio/extensions/backends/vendor'
    candidates = [Path(sys.executable), *sorted(vendor.glob('*/*/bin/python3*'), reverse=True)]
    seen = set()
    for candidate in candidates:
        if not candidate.is_file() or not os.access(candidate, os.X_OK) or candidate in seen:
            continue
        seen.add(candidate)
        try:
            from xcsoa_runtime.execution.isolated_subprocess import run_isolated_subprocess
            found = run_isolated_subprocess([str(candidate), '-I', '-c',
                'import importlib.util,sys; sys.exit(importlib.util.find_spec(sys.argv[1]) is None)', module],
                subprocess_mod=subprocess,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if found.returncode == 0:
            return str(candidate)
    raise ModelError('LOCAL_BACKEND_DEPENDENCY_UNAVAILABLE:' + module)


def read_existing_instance_state(*, config=None):
    """Use the installed SDK client, never lms or a server-start command."""
    model, context, arguments = MODEL, CONTEXT_TOKENS, []
    if config is not None:
        model, context = config.instance_id, config.context_length
        host = '[' + config.api_host + ']' if ':' in config.api_host else config.api_host
        arguments = [model, f'ws://{host}:{config.api_port}/llm']
    helper = Path(__file__).with_name('existing_instance_read.py')
    if config is None or config.configured_role is None:
        # Frozen legacy P14 smoke contract. Product profiles use the installed reader.
        if hashlib.sha256(helper.read_bytes()).hexdigest() != '1daf0da9712578eba831934ffbc84c00b9f2b160067ea8c7305b10fe73ef5336':
            raise ModelError('MODEL_STATE_HELPER_CHANGED')
    executable = deployed_python('websockets.sync.client', os.environ.get('XCSOA_MODEL_READER_PYTHON'))
    try:
        from xcsoa_runtime.execution.isolated_subprocess import run_isolated_subprocess
        result=run_isolated_subprocess([executable,'-I','-B',str(helper),*arguments],
            subprocess_mod=subprocess, capture_output=True,text=True,timeout=35,check=True)
        if len(result.stdout.encode())>32768:raise ValueError('STATE_RESPONSE_BOUND')
        def unique_pairs(items):
            result={}
            for key,value in items:
                if key in result:raise ValueError('STATE_DUPLICATE_KEY')
                result[key]=value
            return result
        state=json.loads(result.stdout,object_pairs_hook=unique_pairs)
        if (state.get('schema') not in ('P14_EXISTING_INSTANCE_STATE_V1','P14_EXISTING_INSTANCE_STATE_V2') or state.get('model')!=model
                or type(state.get('instance_reference')) is not str or not 1<=len(state['instance_reference'])<=256
                or type(state.get('context_length')) is not int or state['context_length']!=context
                or type(state.get('status')) is not str or not 1<=len(state['status'])<=32
                or type(state.get('queued')) is not int or state['queued']<0
                or state.get('rpc_receipts')!=[
                    dict(method='getModelInfo',call_id=1,status='RESULT_RECEIVED'),
                    dict(method='getInstanceProcessingState',call_id=2,status='RESULT_RECEIVED')]+(
                    [dict(method='getModelInfo',call_id=3,status='RESULT_RECEIVED')]
                    if state.get('schema')=='P14_EXISTING_INSTANCE_STATE_V2' else [])):
            raise ValueError('STATE_UNVERIFIED')
        if state['schema']=='P14_EXISTING_INSTANCE_STATE_V2':
            validate_native_instance_observation(state)
        return state
    except subprocess.CalledProcessError as exc:
        try:kind=json.loads(exc.stdout).get('error_class')
        except (ValueError,TypeError):kind=None
        if kind=='PermissionError':raise ModelError('MODEL_PERMISSION_DENIED') from None
        if kind=='ConnectionRefusedError':raise ModelError('MODEL_CONNECTION_REFUSED') from None
        raise ModelError('MODEL_STATE_UNVERIFIED') from None
    except PermissionError:
        raise ModelError('MODEL_PERMISSION_DENIED') from None
    except Exception:
        raise ModelError('MODEL_STATE_UNVERIFIED') from None

class LocalTextModel:

    def __init__(self, config=None):
        self.config = config
        self.last_usage = None
        self.inflight = False
        self.uncertain = False
        self.last_tool_audit = None
        self._cancelled = threading.Event()
        self._io_lock = threading.Lock()
        self._socket = None
        self._cancelled_socket = None
        self._vision_unknown = False
        self.last_transport = dict(phase='NOT_PREPARED',transport_entered=False,actual_backend_calls=0)

    def cancel(self):
        with self._io_lock:
            self._cancelled.set()
            sock = self._socket
            self._cancelled_socket = sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def request(self, method, path, body=None, timeout=5):
        conn = http.client.HTTPConnection(self.config.api_host if self.config else '127.0.0.1',
                                          self.config.api_port if self.config else 1234, timeout=timeout)
        try:
            if self._cancelled.is_set():
                raise ModelError('MODEL_CANCELLED')
            conn.connect()
            with self._io_lock:
                self._socket = conn.sock
                if self._cancelled.is_set():
                    raise ModelError('MODEL_CANCELLED')
            conn.request(method, path, body, {'Content-Type': 'application/json'})
            response = conn.getresponse()
            raw = response.read(RESPONSE_BYTE_LIMIT + 1)
            if self._cancelled.is_set():
                raise ModelError('MODEL_CANCELLED')
            if response.status != 200 or len(raw) > RESPONSE_BYTE_LIMIT:
                raise ModelError('MODEL_HTTP_FAILED')
            return json.loads(raw)
        except ModelError:
            raise
        except Exception as exc:
            code=connection_failure(exc)
            raise ModelError('MODEL_'+code if code!='NETWORK_UNKNOWN' else 'MODEL_REQUEST_FAILED') from None
        finally:
            with self._io_lock:
                self._socket = None
            conn.close()

    def ready(self, *, limits_profile='BASELINE'):
        runtime_limits(limits_profile)
        if limits_profile == 'BASELINE' and (TEMPLATE.is_symlink() or hashlib.sha256(TEMPLATE.read_bytes()).hexdigest() != TEMPLATE_SHA):
            raise ModelError('MODEL_TEMPLATE_DRIFT')
        models = self.request('GET', '/api/v1/models')['models']
        self.last_health_response=dict(models=models)
        target = definition_target(models)
        loaded = target.get('loaded_instances', [])
        loaded_models=[m for m in models if m.get('loaded_instances')]
        if (len(loaded_models)!=1 or len(loaded)!=1 or loaded[0].get('id')!=MODEL
                or loaded[0].get('config',{}).get('parallel')!=1
                or loaded[0].get('config',{}).get('context_length')!=CONTEXT_TOKENS):
            raise ModelError('MODEL_NOT_LOADED')
        return True

    def _vision_stop(self, stop_event):
        return self._cancelled.is_set() or (stop_event is not None and stop_event.is_set())

    def _vision_attempt(self, payload, deadline, stop_event, resource_ok, *, limits_profile='BASELINE'):
        """Close our socket on any bound; backend-idle proof is a separate step."""
        limits = runtime_limits(limits_profile)
        parser = NativeVisionStream(payload['reasoning'], payload.get('max_output_tokens', VISION_MAX_OUTPUT), limits.final_chars if limits_profile != 'BASELINE' else (6000 if payload.get('max_output_tokens', VISION_MAX_OUTPUT) > VISION_MAX_OUTPUT else 3200), limits_profile=limits_profile)
        conn = http.client.HTTPConnection('127.0.0.1', 1234, timeout=min(2, max(0.01, deadline - time.monotonic())))
        done = threading.Event()
        abort = []
        watcher = None
        timer = None
        owned = None
        outcome = 'NETWORK_UNKNOWN'
        self.last_transport=dict(phase='PREPARED',transport_entered=False,actual_backend_calls=0,
                                 backend_effects='NOT_ENTERED')

        def halt(code):
            if not abort:
                abort.append(code)
            if owned is not None:
                try:
                    owned.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        def watch():
            next_resource = 0
            while not done.wait(0.05):
                now = time.monotonic()
                if self._vision_stop(stop_event):
                    halt('USER_STOP')
                    return
                if now >= deadline:
                    halt('PHASE_TIMEOUT')
                    return
                if now >= next_resource:
                    next_resource = now + 2
                    try:
                        healthy = resource_ok()
                    except Exception:
                        healthy = False
                    if not healthy:
                        halt('RESOURCE_HOLD')
                        return
        try:
            if self._vision_stop(stop_event):
                return ('USER_STOP', parser)
            if time.monotonic()>=deadline:
                return ('PHASE_TIMEOUT',parser)
            if not resource_ok():
                return ('RESOURCE_HOLD', parser)
            conn.connect()
            owned = conn.sock
            with self._io_lock:
                if self._vision_stop(stop_event):
                    return ('USER_STOP', parser)
                self._socket = owned
            owned.settimeout(max(0.01, deadline - time.monotonic()))
            timer = threading.Timer(max(0, deadline - time.monotonic()), halt, args=('PHASE_TIMEOUT',))
            timer.name = 'legacy-vision-deadline'
            timer.daemon = True
            timer.start()
            watcher = threading.Thread(target=watch, name='legacy-vision-watch', daemon=True)
            watcher.start()
            if self._vision_stop(stop_event) or abort:
                raise VisionAbort('USER_STOP' if self._vision_stop(stop_event) else abort[0])
            if time.monotonic()>=deadline:raise VisionAbort('PHASE_TIMEOUT')
            # Count a physical submission attempt conservatively before write.
            self.last_transport.update(phase='TRANSPORT_ENTERED',transport_entered=True,
                actual_backend_calls=1,backend_effects='UNKNOWN_UNTIL_VALIDATED_RESPONSE')
            conn.request('POST', '/api/v1/chat', json.dumps(payload, ensure_ascii=False).encode(), {'Content-Type': 'application/json', 'Accept': 'text/event-stream'})
            response = conn.getresponse()
            if response.status in (502,503,504):raise VisionAbort('BACKEND_UNAVAILABLE')
            if response.status != 200:
                raise VisionAbort('CONTROL_UNVERIFIED')
            if response.getheader('Content-Type', '').split(';')[0].strip() != 'text/event-stream':
                raise VisionAbort('PROTOCOL')
            outcome = read_native_sse(response, parser.feed, limits_profile=limits_profile)
        except VisionAbort as exc:
            outcome = str(exc)
        except TimeoutError:
            outcome = 'PHASE_TIMEOUT' if time.monotonic() >= deadline else 'NETWORK_UNKNOWN'
        except (OSError, ValueError, http.client.HTTPException) as exc:
            outcome = connection_failure(exc)
        except Exception:
            outcome = 'NETWORK_UNKNOWN'
        finally:
            done.set()
            if timer is not None:
                timer.cancel()
                timer.join(timeout=0.1)
            if owned is not None:
                try:
                    owned.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            conn.close()
            with self._io_lock:
                if self._socket is owned:
                    self._socket = None
            if watcher is not None:
                watcher.join(timeout=3.2)
        if watcher is not None and watcher.is_alive():
            return ('WATCHER_UNKNOWN', parser)
        if not abort and outcome == 'NETWORK_UNKNOWN' and (owned is not None) and (self._cancelled_socket is owned):
            return ('USER_STOP', parser)
        if outcome=='SUCCESS':self.last_transport.update(phase='RESPONSE_SUCCESS',backend_effects='RESPONSE_OBSERVED')
        self.last_transport['outcome']=abort[0] if abort else outcome
        return (abort[0] if abort else outcome, parser)


def send_native_chat(connection, body, *, image_challenge=None):
    """Submit the prepared bytes through the configured caller-owned connection."""
    headers = {'Content-Type':'application/json', 'Accept':'text/event-stream'}
    if image_challenge is not None:
        headers['X-Xuanwu-Processing-Challenge'] = image_challenge
    connection.request('POST', '/api/v1/chat', body, headers)
