"""oMLX's OpenAI chat wire, read-only residency and explicit server startup."""
import argparse
import copy
import hashlib
import http.client
import json
import math
import os
import shutil
import stat
import threading
import time
from pathlib import Path
from urllib.parse import quote

from xcsoa_runtime.model_provider.native_transport import VisionAbort


# Transport fields qualified by the candidate. Other vendor extensions stay absent.
_SAMPLERS = ('top_p', 'top_k', 'min_p', 'presence_penalty', 'frequency_penalty',
             'repetition_penalty', 'seed')
_STAGES = {'unplanned', 'map_step', 'map_terminal'}

def _validate_options(options):
    for key, value in options.items():
        if key in ('top_k', 'seed'):
            if type(value) is not int or not 0 <= value <= 2147483647:
                raise ValueError('SAMPLER_INTEGER_RANGE')
        elif key in ('temperature', 'top_p', 'min_p', 'presence_penalty', 'frequency_penalty', 'repetition_penalty'):
            if type(value) not in (int, float) or not math.isfinite(value):
                raise ValueError('SAMPLER_FINITE_NUMBER')
            if ((key == 'temperature' and not 0 <= value <= 2)
                    or (key in ('min_p', 'top_p') and not 0 <= value <= 1)
                    or (key in ('presence_penalty', 'frequency_penalty') and not -2 <= value <= 2)
                    or (key == 'repetition_penalty' and value <= 0)):
                raise ValueError('SAMPLER_RANGE')
        elif key == 'preserve_thinking':
            if type(value) is not bool:
                raise ValueError('TEMPLATE_FIELD_TYPE')
        elif key == 'reasoning_effort':
            if not isinstance(value, str) or not value or len(value) > 32 or not value.isascii() or not value.isalnum():
                raise ValueError('TEMPLATE_EFFORT_VALUE')
        else:
            raise ValueError('UNQUALIFIED_SAMPLER_FIELD')

def freeze_stage_options(stages, reasoning):
    if isinstance(stages, tuple):  # dataclasses.replace on an already hydrated role
        stages = {stage: dict(options) for stage, options in stages}
    if type(stages) is not dict or set(stages) - _STAGES:
        raise ValueError('UNKNOWN_SAMPLING_STAGE')
    frozen = []
    for stage, options in sorted(stages.items()):
        if type(options) is not dict:
            raise ValueError('STAGE_OPTIONS_REQUIRED')
        _validate_options(options)
        if 'reasoning_effort' in options and reasoning != 'on':
            raise ValueError('EFFORT_REQUIRES_THINKING')
        frozen.append((stage, tuple(sorted(options.items()))))
    return tuple(frozen)

def _request_stage(projection):
    # An unplanned foreground call can still produce a Plan. The role never changes here.
    if 'work_id' not in projection or projection.get('intent_probe_contract'):
        return None
    plan = projection.get('active_plan') or {}
    if not plan:
        return 'unplanned'
    if plan.get('mode') != 'MAP':
        return None
    node = (projection.get('next_call_request') or {}).get('node_id')
    nodes = {row['node_id'] for row in plan['nodes']}
    terminal = node in nodes and not any(start == node for start, end in plan['dependencies'])
    return 'map_terminal' if terminal else 'map_step'

def chat_payload(config, system, text, *, tools=None, extra_messages=None, reasoning_effort=None, tool_choice=None):
    payload = dict(model=config.instance_id, messages=[
        dict(role='system', content=system), dict(role='user', content=text)],
        temperature=config.temperature, max_tokens=config.max_output_tokens,
        chat_template_kwargs=dict(enable_thinking=config.reasoning == 'on'), stream=config.omlx_stream)
    if config.omlx_stream:
        payload['stream_options'] = dict(include_usage=True)
    if config.thinking_budget is not None:
        payload['thinking_budget'] = config.thinking_budget
    if getattr(config, 'wire_mode', 'LEGACY_EXACT') == 'QWEN_NATIVE_DUAL_TRACK_V1':
        if extra_messages:
            payload['messages'] = [dict(role='system', content=system), *list(extra_messages)]
        if tools is not None:
            payload['tools'] = list(tools)
        if tool_choice in ('auto', 'none'):
            payload['tool_choice'] = tool_choice
        if reasoning_effort in ('low', 'medium', 'high', 'xhigh') and payload['chat_template_kwargs'].get('enable_thinking'):
            payload['reasoning_effort'] = reasoning_effort
    if config.sampler_by_stage:
        try:
            projection = json.loads(text) if isinstance(text, str) and text.lstrip().startswith('{') else {}
        except ValueError:
            projection = {}
        options = dict(dict(config.sampler_by_stage).get(_request_stage(projection), ()))
        if 'preserve_thinking' in options:
            payload['chat_template_kwargs']['preserve_thinking'] = options.pop('preserve_thinking')
        for key in ('temperature', *_SAMPLERS, 'reasoning_effort'):
            if key in options:
                payload[key] = options[key]
    return payload


def is_dual_track_payload(payload):
    """Detect Qwen native dual-track multi-turn / tool-call OpenAI chat payloads."""
    if not isinstance(payload, dict) or 'messages' not in payload:
        return False
    msgs = payload.get('messages')
    if not isinstance(msgs, list) or len(msgs) < 2:
        return False
    if 'tools' in payload or len(msgs) > 2:
        return True
    user = msgs[-1]
    if isinstance(user, dict) and user.get('role') == 'user':
        content = user.get('content')
        if isinstance(content, str) and not content.lstrip().startswith('{'):
            return True
        if isinstance(content, list) and content and isinstance(content[0], dict):
            t0 = content[0].get('text')
            if isinstance(t0, str) and not t0.lstrip().startswith('{'):
                return True
    return False


def _last_user_message(messages):
    for msg in reversed(messages):
        if isinstance(msg, dict) and msg.get('role') == 'user':
            return msg
    return messages[-1]


def append_image(payload, native_part):
    target = _last_user_message(payload['messages']) if is_dual_track_payload(payload) else payload['messages'][-1]
    if isinstance(target.get('content'), list):
        target['content'].append(dict(type='image_url', image_url=dict(url=native_part['data_url'])))
    else:
        target['content'] = [dict(type='text', text=target['content']),
                             dict(type='image_url', image_url=dict(url=native_part['data_url']))]


def with_context(payload, system, text, image=None):
    # Canonical artifacts sort object keys. Rebuild the exact transport order.
    ordered = {k:payload[k] for k in ('model', 'messages', 'tools', 'tool_choice', 'temperature', 'max_tokens',
               'chat_template_kwargs', 'stream', 'stream_options', 'thinking_budget', *_SAMPLERS,
               'reasoning_effort') if k in payload}
    if is_dual_track_payload(payload):
        msgs = [dict(m) if isinstance(m, dict) else m for m in payload['messages']]
        if msgs and isinstance(msgs[0], dict) and msgs[0].get('role') == 'system':
            msgs[0] = dict(role='system', content=system)
        ordered['messages'] = msgs
        if image is not None:
            last_u = _last_user_message(ordered['messages'])
            has_img = isinstance(last_u.get('content'), list) and any(
                isinstance(p, dict) and p.get('type') == 'image_url' for p in last_u['content'])
            if not has_img:
                append_image(ordered, image)
        return ordered
    ordered['messages'] = [dict(role='system', content=system), dict(role='user', content=text)]
    if image is not None:
        append_image(ordered, image)
    return ordered


def native_view(payload):
    """Validate the complete OpenAI wrapper before returning its native text/image view."""
    keys = {'model','messages','temperature','max_tokens','chat_template_kwargs','stream'}
    options = {k:payload[k] for k in (*_SAMPLERS, 'reasoning_effort') if k in payload}
    _validate_options(options)
    keys.update(options)
    if 'thinking_budget' in payload:
        keys.add('thinking_budget')
        if type(payload['thinking_budget']) is not int or not 0 <= payload['thinking_budget'] <= payload['max_tokens']:
            raise ValueError('OMLX_THINKING_BUDGET')
    if payload.get('stream') is True:
        keys.add('stream_options')
        if payload.get('stream_options') != {'include_usage': True} or payload['stream_options']['include_usage'] is not True:
            raise ValueError('OMLX_STREAM_OPTIONS')
    if (set(payload) != keys or type(payload['stream']) is not bool
            or type(payload['messages']) is not list or len(payload['messages']) != 2
            or type(payload['chat_template_kwargs']) is not dict
            or 'enable_thinking' not in payload['chat_template_kwargs']
            or set(payload['chat_template_kwargs']) - {'enable_thinking', 'preserve_thinking', 'reasoning_effort'}
            or any(k != 'reasoning_effort' and type(value) is not bool for k, value in payload['chat_template_kwargs'].items())
            or ('reasoning_effort' in payload['chat_template_kwargs']
                and payload['chat_template_kwargs']['reasoning_effort'] not in ('low', 'medium', 'high', 'xhigh'))
            or 'reasoning_effort' in options and not payload['chat_template_kwargs']['enable_thinking']):
        raise ValueError('OMLX_CHAT_WRAPPER')
    system, user = payload['messages']
    if any(type(row) is not dict or set(row) != {'role','content'} or row['role'] != role
           for row, role in ((system,'system'),(user,'user'))):
        raise ValueError('OMLX_CHAT_MESSAGES')
    content = user['content']
    if type(content) is list:
        if (len(content) != 2 or set(content[0]) != {'type','text'} or content[0]['type'] != 'text'
                or set(content[1]) != {'type','image_url'} or content[1]['type'] != 'image_url'
                or set(content[1]['image_url']) != {'url'}):
            raise ValueError('OMLX_IMAGE_PART')
        inputs = [dict(type='text', content=content[0]['text']),
                  dict(type='image', data_url=content[1]['image_url']['url'])]
    else:
        inputs = [dict(type='text', content=content)]
    return dict(model=payload['model'], system_prompt=system['content'], input=inputs,
                reasoning='on' if payload['chat_template_kwargs']['enable_thinking'] else 'off',
                max_output_tokens=payload['max_tokens'], temperature=payload['temperature'],
                stream=True, store=False, integrations=[])


def dual_track_view(payload):
    """Validate a QWEN_NATIVE_DUAL_TRACK_V1 OpenAI chat wrapper without altering legacy native_view."""
    if not isinstance(payload, dict) or not is_dual_track_payload(payload):
        raise ValueError('OMLX_DUAL_TRACK_WRAPPER')
    keys = {'model', 'messages', 'temperature', 'max_tokens', 'chat_template_kwargs', 'stream'}
    options = {k: payload[k] for k in (*_SAMPLERS, 'reasoning_effort') if k in payload}
    _validate_options(options)
    keys.update(options)
    if 'tools' in payload:
        keys.add('tools')
        if type(payload['tools']) is not list:
            raise ValueError('OMLX_DUAL_TRACK_TOOLS')
    if 'tool_choice' in payload:
        keys.add('tool_choice')
        if payload['tool_choice'] not in ('auto', 'none'):
            raise ValueError('OMLX_DUAL_TRACK_TOOL_CHOICE')
    if 'thinking_budget' in payload:
        keys.add('thinking_budget')
        if type(payload['thinking_budget']) is not int or not 0 <= payload['thinking_budget'] <= payload['max_tokens']:
            raise ValueError('OMLX_THINKING_BUDGET')
    if payload.get('stream') is True:
        keys.add('stream_options')
        if payload.get('stream_options') != {'include_usage': True} or payload['stream_options']['include_usage'] is not True:
            raise ValueError('OMLX_STREAM_OPTIONS')
    if (set(payload) != keys or type(payload['stream']) is not bool
            or type(payload['messages']) is not list or len(payload['messages']) < 2
            or type(payload['chat_template_kwargs']) is not dict
            or 'enable_thinking' not in payload['chat_template_kwargs']
            or set(payload['chat_template_kwargs']) - {'enable_thinking', 'preserve_thinking', 'reasoning_effort'}
            or any(k != 'reasoning_effort' and type(value) is not bool for k, value in payload['chat_template_kwargs'].items())
            or ('reasoning_effort' in payload['chat_template_kwargs']
                and payload['chat_template_kwargs']['reasoning_effort'] not in ('low', 'medium', 'high', 'xhigh'))
            or 'reasoning_effort' in options and not payload['chat_template_kwargs']['enable_thinking']):
        raise ValueError('OMLX_DUAL_TRACK_WRAPPER')
    msgs = payload['messages']
    if not isinstance(msgs[0], dict) or msgs[0].get('role') != 'system' or type(msgs[0].get('content')) is not str:
        raise ValueError('OMLX_DUAL_TRACK_MESSAGES')
    if not isinstance(msgs[-1], dict) or msgs[-1].get('role') not in ('user', 'tool'):
        raise ValueError('OMLX_DUAL_TRACK_MESSAGES')
    if not any(isinstance(m, dict) and m.get('role') == 'user' for m in msgs[1:]):
        raise ValueError('OMLX_DUAL_TRACK_MESSAGES')
    image_part = None
    last_content = _last_user_message(msgs).get('content')
    if isinstance(last_content, list):
        img_items = [p for p in last_content if isinstance(p, dict) and p.get('type') == 'image_url']
        if len(img_items) > 1:
            raise ValueError('OMLX_IMAGE_PART')
        if len(img_items) == 1:
            url = (img_items[0].get('image_url') or {}).get('url')
            if type(url) is not str:
                raise ValueError('OMLX_IMAGE_PART')
            image_part = dict(type='image', data_url=url)
    from xcsoa_runtime.workspace.storage import digest as _digest
    return dict(
        model=payload['model'],
        messages=msgs,
        tools=list(payload.get('tools') or ()),
        tool_choice=payload.get('tool_choice'),
        messages_sha256=_digest(msgs),
        tools_sha256=_digest(payload.get('tools') or []),
        image_part=image_part,
        reasoning='on' if payload['chat_template_kwargs']['enable_thinking'] else 'off',
        max_output_tokens=payload['max_tokens'],
        temperature=payload['temperature'],
        stream=payload['stream'],
    )


_LOOPBACK_HOSTS = frozenset({'127.0.0.1', 'localhost', '::1'})


def is_loopback_host(host):
    return isinstance(host, str) and host.strip().lower() in _LOOPBACK_HOSTS


def default_api_key_file(*, env=None):
    mapping = os.environ if env is None else env
    configured = mapping.get('XUANWU_OMLX_API_KEY_FILE')
    if configured:
        return Path(configured)
    home = mapping.get('HOME')
    if home:
        return Path(home) / '.omlx' / 'api_key'
    return Path.home() / '.omlx' / 'api_key'


_API_KEY_CACHE_LOCK = threading.Lock()
_API_KEY_CACHE = {}


def resolve_api_key(*, env=None, key_file=None, with_source=False):
    """Resolve local oMLX API key from OMLX_API_KEY env or a 0o600 private key file (stat-cached)."""
    mapping = os.environ if env is None else env
    env_key = mapping.get('OMLX_API_KEY')
    if isinstance(env_key, str) and env_key.strip():
        val = env_key.strip()
        return (val, 'env:OMLX_API_KEY') if with_source else val
    path = Path(key_file) if key_file is not None else default_api_key_file(env=mapping)
    if not path.exists() and not path.is_symlink():
        return (None, None) if with_source else None
    if path.is_symlink():
        raise PermissionError('OMLX_KEY_FILE_SYMLINK_REJECTED')
    st = path.stat()
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError('OMLX_KEY_FILE_NOT_REGULAR')
    if st.st_uid != os.getuid():
        raise PermissionError('OMLX_KEY_FILE_OWNER_MISMATCH')
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise PermissionError('OMLX_KEY_FILE_MODE_NOT_PRIVATE')
    cache_key = str(path)
    stat_sig = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)
    with _API_KEY_CACHE_LOCK:
        hit = _API_KEY_CACHE.get(cache_key)
        if hit is not None and hit[0] == stat_sig:
            return (hit[1], hit[2]) if with_source else hit[1]
    key = path.read_text(encoding='utf-8').strip()
    if not key or '\n' in key or '\r' in key:
        raise ValueError('OMLX_KEY_FILE_INVALID')
    src = f'file:{path.name}'
    with _API_KEY_CACHE_LOCK:
        _API_KEY_CACHE[cache_key] = (stat_sig, key, src)
    return (key, src) if with_source else key


def redact_auth_state(*, key=None, source=None, host='127.0.0.1', port=8000):
    """Return non-secret auth status summary safe for logs and diagnostic output."""
    if key:
        fp = hashlib.sha256(key.encode('utf-8')).hexdigest()[:12]
    else:
        fp = None
    return {
        'configured': bool(key),
        'source': source,
        'fingerprint_sha256_prefix': fp,
        'endpoint': f'http://{host}:{port}',
        'loopback_only': is_loopback_host(host),
    }


def headers(content_type='application/json', *, accept=None, host=None, key_file=None):
    if host is not None and not is_loopback_host(host):
        raise PermissionError('OMLX_LOOPBACK_ONLY_REQUIRED')
    result = {'Content-Type': content_type}
    if accept:
        result['Accept'] = accept
    key = resolve_api_key(key_file=key_file)
    if key:
        result['Authorization'] = 'Bearer ' + key
    return result


_ORIGINAL_HTTP_CONNECTION = http.client.HTTPConnection
_omlx_single_slot_lock = threading.RLock()
_STATUS_CACHE_TTL_SECONDS = 1.5
_STATUS_CACHE = {}


def invalidate_status_cache(config=None):
    with _omlx_single_slot_lock:
        if config is None:
            _STATUS_CACHE.clear()
        else:
            _STATUS_CACHE.pop((config.api_host, config.api_port), None)


def request(config, method, path, timeout=10):
    if not is_loopback_host(config.api_host):
        raise PermissionError('OMLX_LOOPBACK_ONLY_REQUIRED')
    conn = http.client.HTTPConnection(config.api_host, config.api_port, timeout=timeout)
    try:
        conn.request(method, path, headers=headers(host=config.api_host))
        response = conn.getresponse()
        if response.status == 401:
            raise PermissionError('OMLX_HTTP_401')
        body = response.read(1048577)
        if not 200 <= response.status < 300:
            err = RuntimeError('OMLX_HTTP_' + str(response.status))
            err.http_status = response.status
            err.http_body = body.decode('utf-8', errors='replace')[:512]
            raise err
        if len(body) > 1048576:
            raise RuntimeError('OMLX_METADATA_BOUND')
        return json.loads(body)
    finally:
        conn.close()


_ORIGINAL_REQUEST = request


def _get_models_status(config, *, timeout=None, force_refresh=False):
    cacheable = (not force_refresh and request is _ORIGINAL_REQUEST
                 and http.client.HTTPConnection is _ORIGINAL_HTTP_CONNECTION)
    key = (config.api_host, config.api_port)
    with _omlx_single_slot_lock:
        if cacheable:
            entry = _STATUS_CACHE.get(key)
            if entry is not None and (time.monotonic() - entry[0]) < _STATUS_CACHE_TTL_SECONDS:
                return copy.deepcopy(entry[1])
        report = (request(config, 'GET', '/v1/models/status')
                  if timeout is None
                  else request(config, 'GET', '/v1/models/status', timeout=timeout))
        if cacheable and isinstance(report, dict):
            _STATUS_CACHE[key] = (time.monotonic(), copy.deepcopy(report))
        return report


def list_loaded_models(config, *, timeout=10, force_refresh=False):
    report = _get_models_status(config, timeout=timeout, force_refresh=force_refresh)
    return [row.get('id') for row in (report.get('models') or ()) if isinstance(row, dict) and row.get('loaded') is True]


def idempotent_unload(config, *, timeout=60, _slot_already_held=False):
    """Idempotently unload one oMLX model and poll until loaded==False (handles HTTP 202 async & 400 not loaded)."""
    from contextlib import nullcontext
    from xcsoa_runtime.model_provider.omlx_slot_guard import GLOBAL_OMLX_8000_SLOT_LOCK
    slot_cm = nullcontext() if _slot_already_held else GLOBAL_OMLX_8000_SLOT_LOCK.acquire()
    with _omlx_single_slot_lock, slot_cm:
        invalidate_status_cache(config)
        try:
            report = request(config, 'GET', '/v1/models/status', timeout=min(10, timeout))
        except Exception:
            return dict(unloaded=False, reason='OMLX_UNREACHABLE', instance_id=config.instance_id)
        matches = [
            row for row in (report.get('models') or ())
            if isinstance(row, dict)
            and row.get('id') == config.model_key
            and config.instance_id in (row.get('model_alias'), row.get('id'))
        ]
        if not matches or matches[0].get('loaded') is not True:
            return dict(unloaded=False, reason='ALREADY_UNLOADED', instance_id=config.instance_id)
        try:
            request(config, 'POST', '/v1/models/' + quote(config.model_key, safe='') + '/unload', timeout=timeout)
        except RuntimeError as exc:
            status = getattr(exc, 'http_status', None)
            body_txt = str(getattr(exc, 'http_body', '')).lower()
            if status == 400 and 'not loaded' in body_txt:
                invalidate_status_cache(config)
                return dict(unloaded=False, reason='ALREADY_UNLOADED', instance_id=config.instance_id)
            raise
        deadline = time.monotonic() + max(5.0, float(timeout))
        while time.monotonic() < deadline:
            st = request(config, 'GET', '/v1/models/status', timeout=10)
            cur = [
                row for row in (st.get('models') or ())
                if isinstance(row, dict) and row.get('id') == config.model_key
            ]
            if not cur or cur[0].get('loaded') is not True:
                invalidate_status_cache(config)
                return dict(unloaded=True, backend='omlx', instance_id=config.instance_id)
            time.sleep(0.25)
        raise RuntimeError('OMLX_UNLOAD_TIMEOUT:' + config.model_key)


def resident(config):
    report = _get_models_status(config)
    matches = [row for row in report['models'] if row.get('id') == config.model_key
               and config.instance_id in (row.get('model_alias'), row.get('id'))]
    if len(matches) != 1:
        raise RuntimeError('MODEL_DEFINITION_UNVERIFIED')
    row = matches[0]
    if row.get('loaded') is False:
        raise RuntimeError('MODEL_NOT_LOADED')
    capacity = row.get('max_context_window')
    if row.get('loaded') is not True or type(capacity) is not int or capacity <= config.max_output_tokens:
        raise RuntimeError('MODEL_TUPLE_UNVERIFIED')
    stamp = time.time()
    observation = dict(source='OMLX_MODELS_STATUS', instance_ref=row['id'], observed_at=stamp,
                       backend_generation=None, model_metadata=dict(identifier=config.instance_id,
                       modelKey=row['id'], vision=row.get('model_type') == 'vlm'))
    observation['observation_ref'] = 'omlx-status:' + hashlib.sha256(
        json.dumps([row, stamp], sort_keys=True).encode()).hexdigest()
    state = dict(model=config.instance_id, context_length=capacity,
                 rpc_receipts=[dict(method='GET /v1/models/status', status='RESULT_RECEIVED')])
    definition = dict(key=row['id'], capabilities=dict(vision=observation['model_metadata']['vision']),
                      loaded_instances=[dict(id=config.instance_id, config=dict(context_length=capacity))])
    effective = dict(identifier=config.instance_id, modelKey=row['id'], contextLength=capacity)
    return state, observation, definition, effective


def change_residency(config, operation, timeout, *, _slot_already_held=False):
    from contextlib import nullcontext
    from xcsoa_runtime.model_provider.omlx_slot_guard import GLOBAL_OMLX_8000_SLOT_LOCK
    slot_cm = nullcontext() if _slot_already_held else GLOBAL_OMLX_8000_SLOT_LOCK.acquire()
    with _omlx_single_slot_lock, slot_cm:
        invalidate_status_cache(config)
        if operation == 'unload':
            return idempotent_unload(config, timeout=timeout, _slot_already_held=True)
        path = '/v1/models/' + quote(config.model_key, safe='') + '/' + operation
        for attempt in range(3):
            try:
                res = request(config, 'POST', path, timeout)
                invalidate_status_cache(config)
                return res
            except RuntimeError as exc:
                if operation != 'load' or getattr(exc, 'http_status', None) != 507 or attempt >= 2:
                    invalidate_status_cache(config)
                    raise
                # Single-slot oMLX memory guard (507): evict any competing loaded LLM and wait for memory release.
                try:
                    status = request(config, 'GET', '/v1/models/status', timeout=min(10, timeout))
                    others = [
                        row.get('id') for row in (status.get('models') or ())
                        if isinstance(row, dict) and row.get('id') and row.get('id') != config.model_key
                        and row.get('loaded') is True
                    ]
                    for other_id in others:
                        try:
                            request(config, 'POST', '/v1/models/' + quote(other_id, safe='') + '/unload', timeout=min(30, timeout))
                        except RuntimeError:
                            pass
                    wait_until = time.monotonic() + min(45.0, max(10.0, float(timeout) / 2.0))
                    while time.monotonic() < wait_until:
                        st = request(config, 'GET', '/v1/models/status', timeout=min(10, timeout))
                        still_loaded = [
                            row.get('id') for row in (st.get('models') or ())
                            if isinstance(row, dict) and row.get('id') and row.get('id') != config.model_key
                            and row.get('loaded') is True
                        ]
                        if not still_loaded:
                            break
                        time.sleep(0.5)
                except Exception:
                    pass
                time.sleep(1.0)
        res = request(config, 'POST', path, timeout)
        invalidate_status_cache(config)
        return res


def abort_request(config, request_id):
    # Receipt describes only acknowledgement of the interrupt, never model usage.
    if not isinstance(request_id, str) or not 0 < len(request_id) <= 256:
        return 'NO_REQUEST_ID'
    path = '/admin/api/models/' + quote(config.model_key, safe='') + '/requests/' + quote(request_id, safe='') + '/abort'
    try:
        reply = request(config, 'POST', path, timeout=10)
    except (OSError, ValueError, RuntimeError, http.client.HTTPException):
        return 'UNKNOWN'
    if not isinstance(reply, dict) or reply.get('success') is False or reply.get('error'):
        return 'UNKNOWN'
    return 'HTTP_ACKNOWLEDGED'


def _usage(usage, config):
    usage = usage or {}
    stats = dict(prompt_tokens=usage.get('prompt_tokens'), completion_tokens=usage.get('completion_tokens'),
                 reasoning_tokens=(usage.get('completion_tokens_details') or {}).get('reasoning_tokens'))
    cached = (usage.get('prompt_tokens_details') or {}).get('cached_tokens')
    if cached is None:
        cached = usage.get('cached_tokens')
    counts = (*stats.values(), cached, usage.get('prefill_tokens'))
    if any(n is not None and (type(n) is not int or n < 0) for n in counts):
        raise VisionAbort('PROTOCOL')
    prompt, completion, reasoning = stats.values()
    if (completion is not None and completion > config.max_output_tokens
            or prompt is not None and prompt > config.context_length
            or None not in (prompt, completion) and prompt + completion > config.context_length
            or None not in (completion, reasoning) and reasoning > completion
            or None not in (cached, prompt) and cached > prompt):
        raise VisionAbort('PROTOCOL')
    ttft = usage.get('time_to_first_token')
    prefill = usage.get('prompt_eval_duration')
    if any(n is not None and (type(n) not in (int,float) or not math.isfinite(n) or n < 0)
           for n in (ttft, prefill)):
        raise VisionAbort('PROTOCOL')
    hit = usage.get('cache_hit')
    if hit is not None and type(hit) is not bool:
        raise VisionAbort('PROTOCOL')
    return stats, dict(cache_hit=hit, cached_tokens=cached, prefill_tokens=usage.get('prefill_tokens'),
                       ttft_seconds=ttft, prefill_seconds=prefill, physical_cache_id=None)


def _frames(response, streaming, limits):
    if not streaming:
        data = response.read(limits.response_bytes+1)
        if len(data) > limits.response_bytes:
            raise VisionAbort('BUDGET')
        yield json.loads(data)
        return
    total = 0
    lines = []
    frame_size = 0
    while True:
        line = response.readline(limits.line_bytes+1)
        total += len(line)
        frame_size += len(line)
        if total > limits.response_bytes or len(line) > limits.line_bytes or frame_size > limits.frame_bytes:
            raise VisionAbort('BUDGET')
        if not line:
            raise VisionAbort('NETWORK_UNKNOWN')
        line = line.rstrip(b'\r\n')
        if line.startswith(b'data:'):
            lines.append(line[5:].lstrip(b' '))
        elif not line:
            frame_size = 0
            if not lines:
                continue
            data = b'\n'.join(lines)
            lines.clear()
            if data == b'[DONE]':
                return
            yield json.loads(data)
        elif not line.startswith(b':'):
            raise VisionAbort('PROTOCOL')


def _is_omlx_keepalive_chunk(packet, config, response_id):
    """Identify an empty oMLX sse_keepalive_mode='chunk' heartbeat without weakening identity checks."""
    if (not config.omlx_stream or not isinstance(packet, dict)
            or packet.get('error') or packet.get('usage') is not None
            or packet.get('model') != 'keepalive' or packet.get('created') != 0
            or packet.get('serving_model_id') is not None
            or type(packet.get('id')) is not str or not packet['id']
            or (response_id is not None and packet['id'] != response_id)):
        return False
    choices = packet.get('choices')
    if choices == []:
        return True
    if type(choices) is not list or len(choices) != 1 or not isinstance(choices[0], dict):
        return False
    choice = choices[0]
    if choice.get('index') != 0 or choice.get('finish_reason') is not None:
        return False
    delta = choice.get('delta')
    if (not isinstance(delta, dict) or delta.get('role') not in (None, 'assistant')
            or delta.get('tool_calls') or delta.get('function_call')
            or delta.get('content') not in (None, '')
            or delta.get('reasoning_content') not in (None, '')
            or delta.get('reasoning') not in (None, '')):
        return False
    return set(delta) <= {'role', 'content', 'reasoning_content', 'reasoning'}


def read_chat(response, consume, parser):
    """Normalize only validated response semantics. Never persist hidden thought text."""
    config = parser.config
    dual_track = getattr(config, 'wire_mode', 'LEGACY_EXACT') == 'QWEN_NATIVE_DUAL_TRACK_V1'
    tool_calls_by_idx = {}
    reasoning_chunks = []
    finish = None
    usage = None
    response_id = None
    declared = None
    for packet in _frames(response, config.omlx_stream, parser.limits):
        if _is_omlx_keepalive_chunk(packet, config, response_id):
            continue
        if (not isinstance(packet, dict) or packet.get('error') or packet.get('model') not in (config.instance_id, config.model_key)
                or declared is not None and packet['model'] != declared
                or packet.get('serving_model_id') not in (None, config.model_key, config.instance_id)
                or type(packet.get('id')) is not str or not packet['id']
                or response_id is not None and packet['id'] != response_id):
            raise VisionAbort('IDENTITY')
        if response_id is None:
            response_id = packet['id']
            declared = packet['model']
            consume('chat.start', dict(type='chat.start', model_instance_id=packet['model']))
        if packet.get('usage') is not None:
            if usage is not None or type(packet['usage']) is not dict:
                raise VisionAbort('PROTOCOL')
            usage = packet['usage']
        choices = packet.get('choices')
        if type(choices) is not list or len(choices) > 1:
            raise VisionAbort('PROTOCOL')
        if not choices:
            continue
        choice = choices[0]
        if choice.get('index') != 0 or finish is not None:
            raise VisionAbort('PROTOCOL')
        part = choice.get('delta' if config.omlx_stream else 'message')
        if (not isinstance(part, dict) or part.get('role') not in (None, 'assistant')
                or part.get('function_call') or (part.get('tool_calls') and not dual_track)):
            raise VisionAbort('CONTROL_UNVERIFIED')
        if dual_track:
            rc = part.get('reasoning_content')
            if rc is None:
                rc = part.get('reasoning')
            if isinstance(rc, str) and rc:
                reasoning_chunks.append(rc)
        if dual_track and isinstance(part.get('tool_calls'), list):
            for tc in part['tool_calls']:
                if not isinstance(tc, dict):
                    raise VisionAbort('PROTOCOL')
                idx = tc.get('index', 0)
                slot = tool_calls_by_idx.setdefault(idx, {'id': tc.get('id') or f'call_{idx}', 'type': 'function', 'function': {'name': '', 'arguments': ''}})
                if tc.get('id'):
                    slot['id'] = tc['id']
                fn_part = tc.get('function') or {}
                if fn_part.get('name'):
                    slot['function']['name'] += fn_part['name']
                if fn_part.get('arguments'):
                    slot['function']['arguments'] += fn_part['arguments']
        content = part.get('content')
        if content is not None and type(content) is not str:
            raise VisionAbort('PROTOCOL')
        if content:
            if not parser.message_started:
                consume('message.start', dict(type='message.start'))
            consume('message.delta', dict(type='message.delta', content=content))
        finish = choice.get('finish_reason')
    allowed_finish = ('stop', 'length', 'tool_calls') if dual_track else ('stop', 'length')
    if response_id is None or finish not in allowed_finish:
        raise VisionAbort('NETWORK_UNKNOWN' if finish is None else 'CONTROL_UNVERIFIED')
    if dual_track:
        parser.transient_reasoning = ''.join(reasoning_chunks)
        normalized_calls = []
        for i in sorted(tool_calls_by_idx):
            tc = tool_calls_by_idx[i]
            fn = tc.get('function') or {}
            if fn.get('arguments') == '' or fn.get('arguments') is None:
                fn['arguments'] = '{}'
            normalized_calls.append(tc)
        parser.tool_calls = normalized_calls
        parser.content_markdown = parser.message or ''
        if parser.tool_calls:
            parser.dual_track_payload = {
                'content_markdown': parser.content_markdown,
                'tool_calls': list(parser.tool_calls),
            }
            if not parser.message_started:
                consume('message.start', dict(type='message.start'))
                consume('message.delta', dict(type='message.delta', content=json.dumps({'dual_track_tool_calls': parser.tool_calls}, ensure_ascii=False)))
            elif not (parser.message or '').strip():
                consume('message.delta', dict(type='message.delta', content=json.dumps({'dual_track_tool_calls': parser.tool_calls}, ensure_ascii=False)))
    if parser.message_started:
        consume('message.end', dict(type='message.end'))
    stats, parser.cache_observation = _usage(usage, config)
    parser.stats = stats
    parser.response_id = response_id
    _emit_immediate_omlx_usage(stats, parser.cache_observation, declared, response_id)
    return consume('chat.end', dict(type='chat.end', result=dict(model_instance_id=declared,
        output=[dict(type='message', content=parser.message)], finish_reason=finish,
        stats=dict(input_tokens=stats['prompt_tokens'], total_output_tokens=stats['completion_tokens'],
                   reasoning_output_tokens=stats['reasoning_tokens']))))


def _emit_immediate_omlx_usage(stats, cache_obs, declared, response_id):
    """Book innermost oMLX token usage immediately upon response parsing so mid-turn kills lose zero tokens."""
    try:
        from xcsoa_runtime.workspace.fault_receipt_and_lineage import record_omlx_usage_immediate
        record_omlx_usage_immediate(stats, cache_obs, model_instance_id=str(declared or ''), response_id=str(response_id or ''))
    except Exception:
        pass


def serve(config):
    """Apply native cache settings only to the explicitly launched server process."""
    if config.backend != 'omlx':
        raise ValueError('OMLX_PROFILE_REQUIRED')
    if not is_loopback_host(config.api_host):
        raise PermissionError('OMLX_LOOPBACK_ONLY_REQUIRED')
    env = os.environ.copy()
    if config.ssd_cache_dir is not None:
        env.update(OMLX_SSD_CACHE_DIR=config.ssd_cache_dir, OMLX_CACHE_ENABLED='true',
                   OMLX_HOT_CACHE_ONLY='false', OMLX_SSD_CACHE_MAX_SIZE=config.ssd_cache_max_size)
        if config.hot_cache_write_through is not None:
            env['OMLX_HOT_CACHE_WRITE_THROUGH'] = str(config.hot_cache_write_through).lower()
    # An existing server needs no CLI. Launch only the registered oMLX executable.
    executable = config.cli_path if config.cli_path else shutil.which('omlx')
    if not executable:
        raise ValueError('OMLX_EXECUTABLE_REQUIRED_FOR_SERVER_START')
    argv = [executable, 'serve', '--model-dir', str(Path(config.model_root).parent),
            '--host', config.api_host, '--port', str(config.api_port)]
    api_key = resolve_api_key(env=env)
    if api_key:
        argv.extend(['--api-key', api_key])
    os.execve(executable, argv, env)


if __name__ == '__main__':
    from xcsoa_runtime.model_provider.model_provider_config import ModelProviderConfig
    args = argparse.ArgumentParser(description='Launch the registered oMLX server with its native cache settings.')
    args.add_argument('profile', type=Path)
    document = json.loads(args.parse_args().profile.read_text())
    serve(ModelProviderConfig.from_role_profile(document, document['role']))
