"""R2 retained-byte loader. Import has no native/process/file side effects."""
import base64
import hashlib
import json
import os
import stat
import sys
import types

MAX_BUNDLE_BYTES = 4194304
MAX_SOURCE_BYTES = 1048576
SOURCE_MODULE = 'ci02_source_binding'
ROLE_ORDER = {
    'W': ('ci02_native_identity', 'ci02_process_control', 'ci02_runtime_gate',
          'ci02_watchdog', 'ci02_launcher'),
    'C': ('ci02_native_identity', 'ci02_process_control', 'ci02_runtime_gate', 'ci02_probe'),
    'S': ('ci02_native_identity', 'ci02_process_control', 'ci02_runtime_gate', 'ci02_probe'),
}


class SourceBindingError(RuntimeError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def strict_json(wire):
    def pairs(values):
        result = {}
        for key, value in values:
            if key in result:
                raise SourceBindingError('DUPLICATE_JSON_KEY')
            result[key] = value
        return result
    value = json.loads(wire, object_pairs_hook=pairs,
                       parse_constant=lambda unused: (_ for _ in ()).throw(SourceBindingError('JSON_CONSTANT')))
    if canonical(value) != wire:
        raise SourceBindingError('NONCANONICAL_JSON')
    return value


def sha256(wire):
    return hashlib.sha256(wire).hexdigest()


def require_digest(value):
    if not isinstance(value, str) or len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
        raise SourceBindingError('UNBOUND_DIGEST')
    return value


def open_verified_source(path, expected_sha256, maximum=MAX_SOURCE_BYTES):
    """The returned retained buffer, never a later path open, is consumed."""
    require_digest(expected_sha256)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > maximum:
            raise SourceBindingError('SOURCE_TYPE_SIZE')
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, min(65536, maximum + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > maximum:
                raise SourceBindingError('SOURCE_SIZE')
        wire = b''.join(chunks)
        after = os.fstat(fd)
        if sha256(wire) != expected_sha256:
            raise SourceBindingError('SOURCE_HASH')
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise SourceBindingError('SOURCE_CHANGED')
        return wire
    finally:
        os.close(fd)


def make_bundle(sources, context, data):
    """Pure assembly recipe; never import a candidate to package it."""
    role = context['role']
    if role not in ROLE_ORDER or set(sources) != {SOURCE_MODULE} | set(ROLE_ORDER[role]):
        raise SourceBindingError('MODULE_ALLOWLIST')
    def record(wire):
        if not isinstance(wire, bytes) or len(wire) > MAX_SOURCE_BYTES:
            raise SourceBindingError('BUFFER_REQUIRED')
        return {'sha256': sha256(wire), 'length': len(wire),
                'bytes_b64': base64.b64encode(wire).decode('ascii')}
    wire = canonical({'schema': 'CI02_R2_EXACT_BUNDLE_V1',
                      'modules': {name: record(value) for name, value in sources.items()},
                      'data': {name: record(value) for name, value in data.items()},
                      'context': context})
    if len(wire) > MAX_BUNDLE_BYTES:
        raise SourceBindingError('BUNDLE_SIZE')
    return wire, sha256(wire)


def decode_bundle(wire, expected_sha256, role):
    if not isinstance(wire, bytes) or len(wire) > MAX_BUNDLE_BYTES or sha256(wire) != require_digest(expected_sha256):
        raise SourceBindingError('BUNDLE_HASH_SIZE')
    obj = strict_json(wire)
    if set(obj) != {'schema', 'modules', 'data', 'context'} or obj['schema'] != 'CI02_R2_EXACT_BUNDLE_V1':
        raise SourceBindingError('BUNDLE_SCHEMA')
    if role not in ROLE_ORDER or obj['context']['role'] != role or set(obj['modules']) != {SOURCE_MODULE} | set(ROLE_ORDER[role]):
        raise SourceBindingError('BUNDLE_ROLE_MODULES')
    def decode(records):
        buffers = {}
        for name, rec in records.items():
            if set(rec) != {'sha256', 'length', 'bytes_b64'}:
                raise SourceBindingError('BUFFER_SCHEMA')
            raw = base64.b64decode(rec['bytes_b64'], validate=True)
            if type(rec['length']) is not int or len(raw) != rec['length'] or len(raw) > MAX_SOURCE_BYTES or sha256(raw) != require_digest(rec['sha256']):
                raise SourceBindingError('BUFFER_HASH_SIZE')
            buffers[name] = raw
        return buffers
    return obj, decode(obj['modules']), decode(obj['data'])


def bootstrap_literal(bundle_sha256, role):
    """Pure frozen literal. Runtime invocation is never performed by packaging."""
    require_digest(bundle_sha256)
    if role not in ROLE_ORDER:
        raise SourceBindingError('ROLE')
    # The accepted trusted runtime includes this finite pre-gate machinery.
    # No late alarm(3): S consumes an already complete receipt, reads the shared
    # continuous clock and arms only the remaining absolute lifetime before FD3.
    prelude = """import os, stat, json
_role = %r
_rstat = os.fstat(4)
if not stat.S_ISFIFO(_rstat.st_mode):
    raise SystemExit('BOOTSTRAP_RECEIPT_TYPE')
os.set_blocking(4, False)
_receipt_wire = os.read(4, 1025)
if not _receipt_wire or len(_receipt_wire) > 1024 or os.read(4, 1) != b'':
    raise SystemExit('BOOTSTRAP_RECEIPT_SIZE_EOF')
os.close(4)
os.dup2(3, 4, inheritable=False)
os.set_inheritable(3, False)
_receipt = None
_timer_receipt = None
""" % role
    if role == 'C':
        prelude += """if len(_receipt_wire) != 160 or _receipt_wire[:8] != b'CI02DB01' or int.from_bytes(_receipt_wire[8:10], 'big') != 1 or _receipt_wire[10:12] != b'\\x01\\x00' or int.from_bytes(_receipt_wire[12:16], 'big') != 160:
    raise SystemExit('BOOTSTRAP_B01_SCHEMA')
_u = _receipt_wire[16:32].hex()
_campaign = _u[:8]+'-'+_u[8:12]+'-'+_u[12:16]+'-'+_u[16:20]+'-'+_u[20:]
_wtoken = [int.from_bytes(_receipt_wire[i:i+4], 'big') for i in range(32,64,4)]
_ptoken = [int.from_bytes(_receipt_wire[i:i+4], 'big') for i in range(64,96,4)]
if _wtoken != _ptoken:
    raise SystemExit('BOOTSTRAP_B01_PARENT')
_receipt = {'campaign_id':_campaign,'role':'parent','generation':0,'watchdog_token_words':_wtoken,'parent_token_words':_ptoken,'envelope_sha256':_receipt_wire[96:128].hex(),'authority_digest':_receipt_wire[128:160].hex()}
"""
    elif role == 'W':
        prelude += """def _unique_pairs(_pairs):
    _out = {}
    for _k, _v in _pairs:
        if _k in _out:
            raise SystemExit('BOOTSTRAP_RECEIPT_DUPLICATE')
        _out[_k] = _v
    return _out
_receipt = json.loads(_receipt_wire, object_pairs_hook=_unique_pairs)
if json.dumps(_receipt, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii') + b'\\n' != _receipt_wire:
    raise SystemExit('BOOTSTRAP_RECEIPT_CANONICAL')
"""
    if role == 'W':
        prelude += """if set(_receipt) != {'schema','envelope_sha256','review_sha256','grant_sha256'} or _receipt['schema'] != 'CI02_R2_TRUSTED_INVOCATION_V1':
    raise SystemExit('BOOTSTRAP_INVOCATION_SCHEMA')
for _key in ('envelope_sha256','review_sha256','grant_sha256'):
    _v = _receipt[_key]
    if not isinstance(_v,str) or len(_v)!=64 or any(_c not in '0123456789abcdef' for _c in _v):
        raise SystemExit('BOOTSTRAP_INVOCATION_DIGEST')
"""
    if role == 'S':
        prelude += """if len(_receipt_wire) != 152 or _receipt_wire[:8] != b'CI02R2S1' or int.from_bytes(_receipt_wire[8:10], 'big') != 1 or _receipt_wire[10] != 2 or int.from_bytes(_receipt_wire[12:16], 'big') != 152:
    raise SystemExit('BOOTSTRAP_CHILD_BINARY_SCHEMA')
_u = _receipt_wire[16:32].hex()
_campaign = _u[:8]+'-'+_u[8:12]+'-'+_u[12:16]+'-'+_u[16:20]+'-'+_u[20:]
_receipt = {'schema':'CI02_R2_CHILD_RECEIPT_V1','campaign_id':_campaign,'role':'child','generation':_receipt_wire[11],'parent_token_words':[int.from_bytes(_receipt_wire[i:i+4], 'big') for i in range(32,64,4)],'envelope_sha256':_receipt_wire[64:96].hex(),'authority_digest':_receipt_wire[96:128].hex(),'t0_ns':int.from_bytes(_receipt_wire[128:136], 'big'),'birth_attempt_ns':int.from_bytes(_receipt_wire[136:144], 'big'),'child_deadline_ns':int.from_bytes(_receipt_wire[144:152], 'big')}
if set(_receipt) != {'schema','campaign_id','envelope_sha256','authority_digest','parent_token_words','role','generation','t0_ns','birth_attempt_ns','child_deadline_ns'} or _receipt['schema'] != 'CI02_R2_CHILD_RECEIPT_V1' or _receipt['role'] != 'child':
    raise SystemExit('BOOTSTRAP_CHILD_RECEIPT_SCHEMA')
for _key in ('t0_ns','birth_attempt_ns','child_deadline_ns','generation'):
    if type(_receipt[_key]) is not int or _receipt[_key] <= 0:
        raise SystemExit('BOOTSTRAP_CHILD_TIME_TYPE')
if not 1 <= _receipt['generation'] <= 16 or _receipt['child_deadline_ns'] != min(_receipt['birth_attempt_ns']+3000000000,_receipt['t0_ns']+20000000000) or _receipt['birth_attempt_ns'] < _receipt['t0_ns']:
    raise SystemExit('BOOTSTRAP_CHILD_DEADLINE')
import ctypes, signal
_lib = ctypes.CDLL(None, use_errno=True)
class _Timebase(ctypes.Structure):
    _fields_ = [('numer',ctypes.c_uint32),('denom',ctypes.c_uint32)]
_tb = _Timebase()
_timebase = _lib.mach_timebase_info
_timebase.argtypes = [ctypes.POINTER(_Timebase)]
_timebase.restype = ctypes.c_int
_continuous = _lib.mach_continuous_time
_continuous.argtypes = []
_continuous.restype = ctypes.c_uint64
if _timebase(ctypes.byref(_tb)) != 0 or not _tb.numer or not _tb.denom:
    raise SystemExit('BOOTSTRAP_CHILD_CLOCK')
signal.signal(signal.SIGALRM, signal.SIG_DFL)
signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM})
_now = _continuous() * _tb.numer // _tb.denom
_remaining_us = (_receipt['child_deadline_ns'] - _now) // 1000
if _remaining_us <= 1:
    raise SystemExit('BOOTSTRAP_CHILD_EXPIRED')
# Reserve one microsecond so binary conversion cannot round beyond the sampled
# remaining interval. Clock-to-arm scheduling/delivery latency is not a kernel
# physical-exit guarantee; all later admission/release checks use absolute dS.
signal.setitimer(signal.ITIMER_REAL, (_remaining_us-1) / 1000000.0, 0.0)
_timer_receipt = {'clock_ns':_now,'deadline_ns':_receipt['child_deadline_ns'],'armed_microseconds':_remaining_us-1,'renewed':False}
"""
    return prelude + """import sys, hashlib, base64
_parts = []
_total = 0
_bundle_stat = os.fstat(3)
if not stat.S_ISREG(_bundle_stat.st_mode) or _bundle_stat.st_size > 4194304:
    raise SystemExit('BOOTSTRAP_BUNDLE_TYPE_SIZE')
while True:
    _part = os.read(3, min(65536, 4194305-_total))
    if not _part:
        break
    _parts.append(_part)
    _total += len(_part)
    if _total > 4194304:
        raise SystemExit('BOOTSTRAP_BUNDLE_SIZE')
_wire = b''.join(_parts)
_expected = %r
if hashlib.sha256(_wire).hexdigest() != _expected:
    raise SystemExit('BOOTSTRAP_BUNDLE_HASH')
_value = json.loads(_wire)
_record = _value['modules']['ci02_source_binding']
_source = base64.b64decode(_record['bytes_b64'], validate=True)
if len(_source) > 1048576 or len(_source) != _record['length'] or hashlib.sha256(_source).hexdigest() != _record['sha256']:
    raise SystemExit('BOOTSTRAP_LOADER_HASH')
_receipt['receipt_sha256'] = hashlib.sha256(_receipt_wire).hexdigest()
_scope = {'__name__':'ci02_source_binding','__file__':'<CI02:R2:verified-loader>'}
exec(compile(_source,'<CI02:R2:verified-loader>','exec',dont_inherit=True),_scope)
_scope['load_verified_program'](_wire,_expected,_role,_receipt,_timer_receipt)
""" % bundle_sha256


def load_verified_program(wire, expected_sha256, role, receipt, timer_receipt):
    """Runtime entry only; preparation must never invoke this function."""
    obj, buffers, data = decode_bundle(wire, expected_sha256, role)
    context = dict(obj['context'])
    literal = bootstrap_literal(expected_sha256, role)
    source_module = types.ModuleType(SOURCE_MODULE)
    source_module.__dict__.update(globals())
    sys.modules[SOURCE_MODULE] = source_module
    records = {SOURCE_MODULE: {'sha256': obj['modules'][SOURCE_MODULE]['sha256'],
                              'length': len(buffers[SOURCE_MODULE]), 'module': source_module}}
    context.update(source_buffers=buffers, source_records=records,
                   verified_data=data, bundle_wire=wire, bundle_sha256=expected_sha256,
                   bootstrap_sha256=sha256(literal.encode('utf-8')),
                   launch_argv=[context['python'], '-I', '-S', '-B', '-c', literal],
                   bootstrap_receipt=receipt, timer_receipt=timer_receipt,
                   runtime_profile=strict_json(data['runtime_profile']),
                   policy_bytes=data['policy'], phase='pre_policy' if role == 'W' else 'post_policy')
    context['bindings'] = dict(context.get('bindings', {}),
                               source_bundle_sha256=expected_sha256,
                               bootstrap_sha256=context['bootstrap_sha256'])
    if role == 'S':
        if not isinstance(timer_receipt, dict) or timer_receipt.get('renewed') is not False:
            raise SourceBindingError('CHILD_TIMER_RECEIPT')
        context.update(timer_armed=True, timer_deadline_ns=timer_receipt['deadline_ns'],
                       timer_armed_ns=timer_receipt['clock_ns'])
    if role != 'W' and receipt.get('campaign_id') != context['campaign_id']:
        raise SourceBindingError('RECEIPT_CAMPAIGN')
    for name in ROLE_ORDER[role]:
        module = types.ModuleType(name)
        module.__file__ = '<CI02:R2:%s:%s>' % (name, obj['modules'][name]['sha256'])
        sys.modules[name] = module
        records[name] = {'sha256': obj['modules'][name]['sha256'],
                         'length': len(buffers[name]), 'module': module}
        exec(compile(buffers[name], module.__file__, 'exec', dont_inherit=True), module.__dict__)
    if role == 'W':
        sys.modules['ci02_launcher'].run(context)
    else:
        sys.modules['ci02_probe'].run(context)


def open_child_bundle_fixed_fd(context):
    """Replace only reserved FD3; the child independently rehashes its buffer."""
    path = context['child_bundle_path']
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BUNDLE_BYTES:
            raise SourceBindingError('CHILD_BUNDLE_TYPE_SIZE')
        os.dup2(fd, 3, inheritable=False)
    finally:
        if fd != 3:
            os.close(fd)
    os.lseek(3, 0, os.SEEK_SET)
    return 3


if __name__ == '__main__':
    raise SystemExit('USE_REVIEWED_RETAINED_BUNDLE_BOOTSTRAP_ONLY')
