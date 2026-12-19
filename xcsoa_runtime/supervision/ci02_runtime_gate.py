"""Prospective R2 admission under accepted H01; this file is never self-running.

Current-file hashes and native observations are conditional runtime evidence,
not proof of previously executed startup bytes. No RSS discriminator is called.
"""
import ctypes
import hashlib
import json
import os
import stat
import sys


class AdmissionFailure(RuntimeError):
    pass


_POLICY_RECEIPTS = {}
_W_PRE_POLICY = {}
_ALIASES = {'parent': 'C', 'child': 'S', 'watchdog': 'W', 'W': 'W', 'C': 'C', 'S': 'S'}
_REQUIRED_BINDINGS = ('contract_sha256', 'human_decision_sha256',
                      'envelope_sha256', 'review_sha256', 'grant_sha256',
                      'source_bundle_sha256', 'bootstrap_sha256', 'policy_sha256')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True).encode('ascii')


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _sha(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def _role(context):
    try:
        return _ALIASES[context['role']]
    except (KeyError, TypeError):
        raise AdmissionFailure('ROLE')


def _profile(context, require_grant=True):
    profile = context.get('runtime_profile', context.get('profile'))
    if not isinstance(profile, dict) or profile.get('schema') != 'CI02_R2_RUNTIME_PROFILES_V1':
        raise AdmissionFailure('RUNTIME_PROFILE')
    profile_wire = context.get('verified_data', {}).get('runtime_profile')
    profile_hash = context.get('runtime_profile_sha256')
    if not isinstance(profile_wire, bytes) or not _sha(profile_hash):
        raise AdmissionFailure('RETAINED_PROFILE_RECEIPT')
    if hashlib.sha256(profile_wire).hexdigest() != profile_hash or canonical(profile) != profile_wire:
        raise AdmissionFailure('RETAINED_PROFILE_IDENTITY')
    if require_grant and context.get('execution_grant_validated') is not True:
        raise AdmissionFailure('NO_FRESH_EXECUTION_GRANT')
    return profile, profile['roles'][_role(context)]


def _read_hash(path, expected, maximum=67108864):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 <= before.st_size <= maximum:
            raise AdmissionFailure('FILE_BOUND:' + path)
        hasher = hashlib.sha256()
        total = 0
        while True:
            data = os.read(fd, min(65536, maximum + 1 - total))
            if not data:
                break
            total += len(data)
            if total > maximum:
                raise AdmissionFailure('FILE_SIZE:' + path)
            hasher.update(data)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    before_identity = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
    after_identity = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    actual = hasher.hexdigest()
    if before_identity != after_identity or actual != expected:
        raise AdmissionFailure('CURRENT_FILE_IDENTITY:' + path)
    return {'sha256': actual, 'length': total,
            'meaning': 'CURRENT_FILE_SNAPSHOT_UNDER_H01_NOT_HISTORICAL_EXECUTED_BYTES'}


def _origin(module):
    spec = getattr(module, '__spec__', None)
    return getattr(spec, 'origin', None)


def snapshot_pre_policy_modules(context):
    """W-only finite origin/cache snapshot before its own sandbox installation.

    Object identities stay local; a later JSON boolean cannot manufacture this
    exception. __cached__ is possible-cache metadata, never executed-byte proof.
    """
    profile, role_profile = _profile(context)
    if _role(context) != 'W' or _POLICY_RECEIPTS or _W_PRE_POLICY:
        raise AdmissionFailure('PRE_POLICY_SNAPSHOT_ORDER')
    records = {}
    for name, module in sorted(tuple(sys.modules.items())):
        entry = role_profile['modules'].get(name)
        if entry is None or module is None:
            continue
        origin = _origin(module)
        cached = getattr(module, '__cached__', None)
        allowed_cache = entry.get('pre_policy_cache_candidates', [])
        if origin != entry['path'] and origin not in allowed_cache:
            raise AdmissionFailure('PRE_POLICY_ORIGIN:' + name)
        if cached is not None and cached not in allowed_cache:
            raise AdmissionFailure('PRE_POLICY_CACHE_METADATA:' + name)
        _W_PRE_POLICY[name] = (id(module), origin, cached)
        records[name] = {'origin': origin, 'cache_candidate_metadata': cached,
                         'historical_executed_bytes_proven': False}
    return {'schema': 'CI02_R2_W_PRE_POLICY_SNAPSHOT_V1',
            'role': 'W', 'records': records,
            'basis': 'H01_INITIAL_INTEGRITY_ASSUMPTION'}


def _source_records(context):
    records = context.get('source_records')
    buffers = context.get('source_buffers')
    if not isinstance(records, dict) or not records or not isinstance(buffers, dict) or set(records) != set(buffers):
        raise AdmissionFailure('RETAINED_SOURCE_SET')
    observed = {}
    for name, receipt in sorted(records.items()):
        wire = buffers[name]
        module = receipt.get('module')
        if not isinstance(wire, bytes) or not _sha(receipt.get('sha256')):
            raise AdmissionFailure('RETAINED_SOURCE_RECEIPT:' + name)
        if len(wire) != receipt.get('length') or hashlib.sha256(wire).hexdigest() != receipt['sha256']:
            raise AdmissionFailure('RETAINED_SOURCE_HASH:' + name)
        if module is None or sys.modules.get(name) is not module:
            raise AdmissionFailure('RETAINED_MODULE_OBJECT:' + name)
        observed[name] = {'kind': 'VERIFIED_RETAINED_CANDIDATE_BUFFER',
                          'sha256': receipt['sha256'], 'length': len(wire),
                          'module_object_matches_loader_receipt': True}
    return observed


def imported_runtime_records(context):
    profile, role_profile = _profile(context)
    source_records = _source_records(context)
    allowed = role_profile['modules']
    records = {}
    for name, module in sorted(tuple(sys.modules.items())):
        if module is None:
            raise AdmissionFailure('NULL_MODULE:' + name)
        if name in source_records:
            records[name] = source_records[name]
            continue
        if name == '__main__':
            records[name] = {'kind': 'EXACT_INVOCATION_BOOTSTRAP',
                             'sha256': context['bootstrap_sha256']}
            continue
        origin = _origin(module)
        if origin in ('built-in', 'frozen'):
            names = role_profile['builtin_names'] if origin == 'built-in' else role_profile['frozen_names']
            if name not in names:
                raise AdmissionFailure('UNPROFILED_BUILTIN_OR_FROZEN:' + name)
            records[name] = {'kind': origin, 'basis': 'PINNED_INTERPRETER_FRAMEWORK_H01'}
            continue
        entry = allowed.get(name)
        if entry is None:
            raise AdmissionFailure('UNPROFILED_MODULE:' + name)
        cached = getattr(module, '__cached__', None)
        pre = _W_PRE_POLICY.get(name)
        pre_exception = (_role(context) == 'W' and pre == (id(module), origin, cached))
        if origin != entry['path']:
            if not pre_exception or origin not in entry.get('pre_policy_cache_candidates', []):
                raise AdmissionFailure('RUNTIME_ORIGIN:' + name)
        if cached is not None and cached not in entry.get('pre_policy_cache_candidates', []):
            raise AdmissionFailure('RUNTIME_CACHE_METADATA:' + name)
        snapshot = _read_hash(entry['path'], entry['sha256'])
        records[name] = {'kind': entry['kind'], 'origin': origin,
                         'current_source_snapshot': snapshot,
                         'cache_candidate_metadata': cached,
                         'pre_policy_loaded_object_exception': pre_exception,
                         'historical_cache_execution_proven': False}
    for name in role_profile['required_loaded_modules']:
        if name not in records:
            raise AdmissionFailure('MISSING_REQUIRED_MODULE:' + name)
    return records


def _bootstrap_fd_observations(context):
    """Observe fixed reservations; owned control FDs are checked by Session.

    This is intentionally not a fabricated complete open-descriptor inventory.
    The verified parent's close_fds/pass_fds contract establishes inheritance.
    """
    wire = context.get('bundle_wire')
    if not isinstance(wire, bytes) or hashlib.sha256(wire).hexdigest() != context['bundle_sha256']:
        raise AdmissionFailure('RETAINED_BUNDLE_WIRE')
    bundle, reservation = os.fstat(3), os.fstat(4)
    if not stat.S_ISREG(bundle.st_mode) or not stat.S_ISREG(reservation.st_mode):
        raise AdmissionFailure('RESERVED_SOURCE_FD_TYPE')
    if (bundle.st_dev, bundle.st_ino) != (reservation.st_dev, reservation.st_ino):
        raise AdmissionFailure('RESERVED_SOURCE_FD_IDENTITY')
    if bundle.st_size != len(wire) or os.get_inheritable(4):
        raise AdmissionFailure('RESERVED_SOURCE_FD_STATE')
    standard = {}
    for fd in (0, 1, 2):
        value = os.fstat(fd)
        standard[str(fd)] = {'file_type': stat.S_IFMT(value.st_mode),
                             'inheritable': os.get_inheritable(fd)}
    return {'scope': 'FIXED_BOOTSTRAP_RESERVATIONS_AND_STANDARD_FDS_ONLY',
            'fd3': {'type': 'regular', 'length': bundle.st_size,
                    'inheritable': os.get_inheritable(3)},
            'fd4': {'type': 'regular_source_reservation', 'inheritable': False,
                    'same_inode_as_fd3': True},
            'standard': standard,
            'inheritance_basis': 'VERIFIED_PARENT_CLOSE_FDS_PASS_FDS_SOURCE_CONTRACT',
            'complete_open_fd_census_claimed': False}


class _DlInfo(ctypes.Structure):
    _fields_ = [('fname', ctypes.c_char_p), ('fbase', ctypes.c_void_p),
                ('sname', ctypes.c_char_p), ('saddr', ctypes.c_void_p)]


def _image_uuid(address):
    head = ctypes.string_at(address, 32)
    if int.from_bytes(head[:4], 'little') != 0xfeedfacf:
        raise AdmissionFailure('NATIVE_HEADER_ARCH')
    count = int.from_bytes(head[16:20], 'little')
    size = int.from_bytes(head[20:24], 'little')
    if not 1 <= count <= 4096 or not 8 <= size <= 4194304:
        raise AdmissionFailure('NATIVE_COMMAND_BOUND')
    blob = ctypes.string_at(address + 32, size)
    offset, result = 0, None
    for unused in range(count):
        if offset + 8 > size:
            raise AdmissionFailure('NATIVE_COMMAND_TRUNCATED')
        command = int.from_bytes(blob[offset:offset + 4], 'little')
        length = int.from_bytes(blob[offset + 4:offset + 8], 'little')
        if length < 8 or offset + length > size:
            raise AdmissionFailure('NATIVE_COMMAND_SIZE')
        if command == 0x1b:
            if length != 24 or result is not None:
                raise AdmissionFailure('NATIVE_UUID_DUPLICATE_OR_SIZE')
            result = blob[offset + 8:offset + 24].hex()
        offset += length
    if result is None or offset != size:
        raise AdmissionFailure('NATIVE_UUID_OR_COMMAND_END')
    return result


def loaded_native_records(context, native, symbols=None, require_grant=True, symbol_handles=None):
    profile, role_profile = _profile(context, require_grant)
    expected_images = role_profile['native_images']
    count_images = native._dyld_image_count
    count_images.argtypes, count_images.restype = [], ctypes.c_uint32
    image_header = native._dyld_get_image_header
    image_header.argtypes, image_header.restype = [ctypes.c_uint32], ctypes.c_void_p
    image_name = native._dyld_get_image_name
    image_name.argtypes, image_name.restype = [ctypes.c_uint32], ctypes.c_char_p
    dladdr = native.dladdr
    dladdr.argtypes, dladdr.restype = [ctypes.c_void_p, ctypes.POINTER(_DlInfo)], ctypes.c_int
    count = count_images()
    if not 1 <= count <= 4096:
        raise AdmissionFailure('NATIVE_IMAGE_COUNT')
    images, bases = {}, {}
    for index in range(count):
        address, name_bytes = image_header(index), image_name(index)
        if not address or not name_bytes:
            raise AdmissionFailure('NATIVE_IMAGE_METADATA')
        path = name_bytes.decode('utf-8', 'strict')
        expected = expected_images.get(path)
        if expected is None or path in images:
            raise AdmissionFailure('UNPROFILED_OR_DUPLICATE_NATIVE_IMAGE:' + path)
        uuid = _image_uuid(address)
        if uuid != expected['uuid']:
            raise AdmissionFailure('NATIVE_IMAGE_UUID:' + path)
        images[path] = {'uuid': uuid, 'identity_class': expected['identity_class']}
        if expected.get('sha256'):
            images[path]['current_file_snapshot'] = _read_hash(path, expected['sha256'])
        bases[address] = path
    for required_path in (profile['interpreter']['path'], profile['framework']['path']):
        if required_path not in images:
            raise AdmissionFailure('REQUIRED_RUNTIME_IMAGE_ABSENT:' + required_path)
    providers = {}
    for name in symbols if symbols is not None else role_profile['required_symbols']:
        expected = profile['symbol_providers'][name]
        if name == 'mach_task_self_':
            symbol_address = ctypes.addressof(ctypes.c_uint32.in_dll(native, name))
        else:
            provider_handle = (symbol_handles or {}).get(name, native)
            symbol_address = ctypes.cast(getattr(provider_handle, name), ctypes.c_void_p)
        info = _DlInfo()
        if dladdr(symbol_address, ctypes.byref(info)) != 1 or not info.fname:
            raise AdmissionFailure('SYMBOL_PROVIDER_UNAVAILABLE:' + name)
        path = info.fname.decode('utf-8', 'strict')
        if bases.get(info.fbase) != path or path != expected['path']:
            raise AdmissionFailure('SYMBOL_PROVIDER_PATH:' + name)
        if images[path]['uuid'] != expected['uuid']:
            raise AdmissionFailure('SYMBOL_PROVIDER_UUID:' + name)
        providers[name] = {'path': path, 'uuid': images[path]['uuid'],
                           'symbol_kind': expected['symbol_kind']}
    if count_images() != count:
        raise AdmissionFailure('NATIVE_IMAGE_SET_CHANGED')
    return providers, images


def apply_policy(context, policy_bytes):
    """Actually install exact role policy when a future authorized caller invokes.

    No parser/enforcement result exists merely because this source is present.
    Successful sandbox_init is an application receipt, not a behavioral test.
    """
    profile, role_profile = _profile(context, require_grant=False)
    role = _role(context)
    if role in _POLICY_RECEIPTS or not isinstance(policy_bytes, bytes) or b'\0' in policy_bytes:
        raise AdmissionFailure('POLICY_ORDER_OR_BYTES')
    actual_hash = hashlib.sha256(policy_bytes).hexdigest()
    expected_hash = context.get('bindings', {}).get('policy_sha256')
    if not _sha(expected_hash) or actual_hash != expected_hash:
        raise AdmissionFailure('POLICY_HASH')
    if role == 'W' and not _W_PRE_POLICY:
        raise AdmissionFailure('W_PRE_POLICY_SNAPSHOT_REQUIRED')
    native = ctypes.CDLL(None, use_errno=True)
    sandbox_handle = ctypes.CDLL('/usr/lib/libsandbox.dylib', use_errno=True)
    # Tightening the exact retained policy precedes authenticated admission.
    # It creates no runtime-grant assertion, registration or causal authority.
    providers, unused_images = loaded_native_records(context, native, ['sandbox_init'], require_grant=False,
                                                     symbol_handles={'sandbox_init': sandbox_handle})
    initialize = sandbox_handle.sandbox_init
    initialize.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_char_p)]
    initialize.restype = ctypes.c_int
    error = ctypes.c_char_p()
    result = initialize(policy_bytes, 0, ctypes.byref(error))
    if result != 0:
        # No error-pointer traversal, fallback policy, or second attempt.
        raise AdmissionFailure('SANDBOX_APPLICATION_FAILED')
    receipt = {'schema': 'CI02_R2_POLICY_APPLICATION_V1', 'role': role,
               'policy_sha256': actual_hash, 'sandbox_init_result': result,
               'provider': providers['sandbox_init'],
               'source_only_for_new_loads': True,
               'enforcement_test_performed': False}
    _POLICY_RECEIPTS[role] = receipt
    return receipt


def observe_identity(context, native_handle):
    """Current admission observations; no child creation, signal, wait or RSS."""
    profile, role_profile = _profile(context)
    role = _role(context)
    bindings = context.get('bindings')
    if not isinstance(bindings, dict) or any(not _sha(bindings.get(k)) for k in _REQUIRED_BINDINGS):
        raise AdmissionFailure('REQUIRED_BINDINGS')
    for key, actual in [('source_bundle_sha256', context.get('bundle_sha256')),
                        ('bootstrap_sha256', context.get('bootstrap_sha256'))]:
        if bindings[key] != actual:
            raise AdmissionFailure('BINDING_CONTEXT:' + key)
    receipt = context.get('policy_receipt')
    if receipt is not _POLICY_RECEIPTS.get(role) or receipt is None:
        raise AdmissionFailure('LOCAL_POLICY_APPLICATION_RECEIPT')
    if receipt['policy_sha256'] != bindings['policy_sha256']:
        raise AdmissionFailure('POLICY_BINDING')
    argv = context.get('launch_argv')
    if not isinstance(argv, list) or len(argv) < 6 or argv[:5] != [profile['interpreter']['path'], '-I', '-S', '-B', '-c']:
        raise AdmissionFailure('LAUNCH_ARGV')
    if not isinstance(argv[5], str) or hashlib.sha256(argv[5].encode('utf-8')).hexdigest() != context['bootstrap_sha256']:
        raise AdmissionFailure('BOOTSTRAP_LITERAL')
    if list(sys.argv) != ['-c'] + argv[6:]:
        raise AdmissionFailure('ACTUAL_SYS_ARGV')
    flags = {key: getattr(sys.flags, key) for key in ('isolated', 'ignore_environment', 'no_user_site', 'no_site', 'dont_write_bytecode', 'optimize')}
    if flags != profile['flags'] or not sys.dont_write_bytecode:
        raise AdmissionFailure('ISOLATED_FLAGS')
    if sys.executable != profile['interpreter']['path'] or sys.implementation.cache_tag != 'cpython-39':
        raise AdmissionFailure('INTERPRETER_OR_VERSION')
    if os.getcwd() != profile['cwd'] or dict(os.environ) != profile['environment']:
        raise AdmissionFailure('CWD_OR_ENVIRONMENT')
    if list(sys.path) != profile['sys_path']:
        raise AdmissionFailure('IMPORT_SEARCH_PATH')
    uname = os.uname()
    actual_platform = {'sysname': uname.sysname, 'release': uname.release,
                       'version': uname.version, 'machine': uname.machine}
    if actual_platform != profile['platform']:
        raise AdmissionFailure('PLATFORM_BUILD')
    interpreter = _read_hash(profile['interpreter']['path'], profile['interpreter']['sha256'])
    framework = _read_hash(profile['framework']['path'], profile['framework']['sha256'])
    modules = imported_runtime_records(context)
    providers, images = loaded_native_records(context, native_handle)
    descriptors = _bootstrap_fd_observations(context)
    observed = {'schema': 'CI02_R2_OBSERVED_IDENTITY_V1', 'role': role,
                'bindings': dict(bindings), 'interpreter': interpreter,
                'framework': framework, 'flags': flags, 'sys_argv': list(sys.argv),
                'declared_verified_parent_launch_argv': argv,
                'actual_kernel_full_argv_observed': False,
                'cwd': os.getcwd(), 'environment': dict(os.environ),
                'sys_path': list(sys.path), 'platform': actual_platform,
                'runtime_modules': modules, 'native_symbols': providers,
                'loaded_images': images, 'policy_application': dict(receipt),
                'bootstrap_descriptor_observations': descriptors,
                'declared_verified_bootstrap_evidence': {
                    'receipt': context.get('bootstrap_receipt'),
                    'timer_receipt': context.get('timer_receipt') if role == 'S' else None,
                    'timer_armed': context.get('timer_armed') if role == 'S' else None,
                    'timer_deadline_ns': context.get('timer_deadline_ns') if role == 'S' else None,
                    'timer_armed_ns': context.get('timer_armed_ns') if role == 'S' else None,
                    'meaning': 'VERIFIED_BOOTSTRAP_AND_SESSION_RECEIPTS_NOT_TIMER_DELIVERY_PROOF'},
                'W_pre_policy_snapshot': context.get('pre_policy_modules') if role == 'W' else None,
                'initial_runtime_basis': 'H01_ACCEPTED_TRUST_PREMISE',
                'complete_historical_startup_trace_claimed': False}
    return {'schema': 'CI02_R2_LOCAL_GATE_ACCEPTANCE_V1', 'accepted': True,
            'role': role, 'identity_digest': digest(observed),
            'bindings_digest': digest(bindings), 'observed': observed}


admit_identity = observe_identity
