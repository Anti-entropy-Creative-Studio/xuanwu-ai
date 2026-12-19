"""Opt-in management for the existing provider port; no Controller or action owner.

Health uses GET + the pinned read-only instance RPC, never `lms ps` (which can
start a daemon). Only ensure_ready(allow_load=True) can invoke installed lms.
"""
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
import json
from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock, release_file_lock
import os
import stat
import math
import inspect
import sys
import types
from pathlib import Path
import re
import subprocess
import threading
import time
import weakref
import uuid
from typing import Protocol

from xcsoa_runtime.model_provider import native_transport as native
from xcsoa_runtime.model_provider.model_provider_config import (
    ProfileBinding, ProfileExpectation, READY_PROFILE_SCHEMA, READY_OBSERVATION_SCHEMA, _hash,
    identity_pins, verify_disk_identity)

from xcsoa_runtime.model_provider.omlx_slot_guard import GLOBAL_OMLX_8000_SLOT_LOCK

# Process-wide single-slot lock serializing :8000 oMLX exclusive model swaps (TRAP-06).
_omlx_single_slot_lock = threading.RLock()


class ModelProvider(Protocol):
    """The existing Controller-facing port. Adapters retain their own receipts."""
    last_evidence: dict

    def generate(self, system, snapshot, stop_event, limit_seconds=110, *,
                 model_projection=None, wire_guard=None, wall_deadline=None,
                 correlation=None, receipt_sink=None): ...


def require_provider_port(provider, *, context_projection=False, trace=False):
    """Fail before invoking an incompatible adapter, including its preflight.

    Signature acceptance is a structural gate, not qualification evidence.
    Forwarding/receipts still require the named offline matrix. No invocation,
    fallback, load, health query or argument dropping occurs here.
    """
    if trace:require_trace_provider_chain(provider)
    required={}
    if context_projection:required.update(model_projection=None,wire_guard=None)
    if trace:required.update(correlation=None,receipt_sink=None)
    if trace:required['wall_deadline']=None
    try:inspect.signature(provider.generate).bind(None,None,None,limit_seconds=1,**required)
    except (AttributeError,TypeError,ValueError) as exc:
        raise ValueError('HOLD_PROVIDER_PORT_UNQUALIFIED:'+type(provider).__name__) from exc
    return tuple(required)


def require_trace_provider_chain(provider):
    """Validate the adapter selected by the host without running a provider callback."""
    from xcsoa_runtime.model_provider.p3_model_admission import P3NativeProvider

    def original_methods(instance, cls):
        fields = object.__getattribute__(instance, '__dict__')
        if any(name in fields for base in cls.__mro__ for name, member in vars(base).items()
               if isinstance(member, (types.FunctionType, property))):
            raise ValueError('HOLD_PROVIDER_PORT_UNQUALIFIED:INSTANCE_OVERRIDE')
        return fields

    def native(instance):
        if not isinstance(instance, P3NativeProvider):
            raise ValueError('HOLD_PROVIDER_PORT_UNQUALIFIED:SCOPE_BACKEND')
        original_methods(instance, P3NativeProvider)
        bound = getattr(instance, 'generate', None)
        if getattr(bound, '__self__', None) is not instance or getattr(bound, '__func__', None) is not P3NativeProvider.generate:
            raise ValueError('HOLD_PROVIDER_PORT_UNQUALIFIED:INSTANCE_OVERRIDE')
        return ('P3',)

    if isinstance(provider, P3NativeProvider):
        return native(provider)
    # An optional wrapper is recognized on the already loaded host module.
    # A configured product adapter never loads an experiment for admission.
    scope = getattr(sys.modules.get('scripts.tessera_eval_native'), 'ScopeBudgetProvider', None)
    launcher = sys.modules.get('scripts.studio_sprint_online_launch')
    if launcher is None and getattr(sys.modules.get('__main__'), '__spec__', None) is not None:
        candidate = sys.modules['__main__']
        if candidate.__spec__.name == 'scripts.studio_sprint_online_launch':
            launcher = candidate
    guarded = getattr(launcher, 'Guarded', None)
    if type(provider) is scope:
        fields = original_methods(provider, scope)
        return ('ScopeBudget',) + native(fields.get('provider'))
    if type(provider) is guarded:
        fields = original_methods(provider, guarded)
        raw, wrappers = fields.get('raw'), fields.get('wrappers')
        chain = native(raw)
        if type(wrappers) is not dict:
            raise ValueError('HOLD_PROVIDER_PORT_UNQUALIFIED:GUARDED_BINDING')
        for wrapper in wrappers.values():
            if type(wrapper) is not scope or original_methods(wrapper, scope).get('provider') is not raw:
                raise ValueError('HOLD_PROVIDER_PORT_UNQUALIFIED:GUARDED_BACKEND')
        return ('Guarded', 'ScopeBudget') + chain
    raise ValueError('HOLD_PROVIDER_PORT_UNQUALIFIED:TRACE_CHAIN')


def require_text_role(role, *, config=None):
    """Only explicitly selected text roles; PRO is not silently made DEEP."""
    if role == 'VISION' and getattr(config, 'configured_role', None) == role and config.vision_enabled:
        return role
    if role not in ('FAST','DEEP'):raise ValueError('HOLD_PROVIDER_ROLE_UNQUALIFIED')
    return role


def capability_matrix():
    """Adapter support is distinct from model advertisement and live evidence."""
    return {
        'native_qwen': dict(chat='SUPPORTED', json='TEXT_VALIDATED_BY_HOST',
            tool='HOST_PROTOCOL_ONLY_NATIVE_TOOL_EVENTS_REFUSED',
            vision='MODEL_ADVERTISED_NOT_THIS_TEXT_ADAPTER', embedding='UNSUPPORTED',
            usage='VALIDATED_END_EVENT', cancel='SOCKET_CLOSE_BACKEND_IDLE_UNCONFIRMED',
            load='EXPLICIT_INSTALLED_CLI_ONLY', locality='LOCAL'),
        'configured_local_mlx': dict(chat='SUPPORTED', json='TEXT_VALIDATED_BY_HOST',
            tool='HOST_PROTOCOL_ONLY_NATIVE_TOOL_EVENTS_REFUSED', vision='OPTIONAL_CONFIGURED_STATIC_IMAGE_WITH_LIVE_PROFILE',
            embedding='UNSUPPORTED', usage='VALIDATED_END_EVENT',
            cancel='SOCKET_CLOSE_BACKEND_IDLE_UNCONFIRMED', load='UNSUPPORTED', locality='LOCAL'),
        'script': dict(chat='SYNTHETIC_ONLY', json='SYNTHETIC_ONLY',
            tool='SYNTHETIC_ONLY', vision='UNSUPPORTED', embedding='UNSUPPORTED',
            usage='UNSUPPORTED', cancel='NO_BACKEND', load='UNSUPPORTED', locality='SYNTHETIC'),
    }


def resource_snapshot():
    """No process enumeration, signals, installation, or KV extrapolation."""
    result = dict(memory_free_percent=None, pressure_level=None,
                  kv_cache_bytes='UNKNOWN', peak_model_bytes='UNKNOWN', thermal='UNKNOWN')
    for args, key, pattern in [
        (['/usr/bin/memory_pressure', '-Q'], 'memory_free_percent',
         r'System-wide memory free percentage:\s*(\d+)%'),
        (['/usr/sbin/sysctl', '-n', 'kern.memorystatus_vm_pressure_level'],
         'pressure_level', r'^\s*(1|2|4)\s*$'),
    ]:
        try:
            from xcsoa_runtime.execution.isolated_subprocess import run_isolated_subprocess
            p = run_isolated_subprocess(args, subprocess_mod=subprocess, capture_output=True, text=True, timeout=3)
            m = re.search(pattern, p.stdout) if p.returncode == 0 else None
            if m and (key != 'memory_free_percent' or 0 <= int(m[1]) <= 100):
                result[key] = int(m[1])
        except (OSError, subprocess.SubprocessError):
            pass
    return result


def resource_admission(observation, min_free_percent=None):
    """Yield on OS pressure. A host may add a floor from measured workload needs."""
    if min_free_percent is not None and (type(min_free_percent) is not int
            or not 0 <= min_free_percent <= 100):
        raise ValueError('RESOURCE_POLICY_INVALID')
    level = observation.get('pressure_level')
    if type(level) is not int or level not in (1, 2, 4):
        return 'RESOURCE_UNKNOWN'
    if level != 1:
        return 'RESOURCE_HOLD'
    if min_free_percent is not None:
        percent = observation.get('memory_free_percent')
        if type(percent) is not int or not 0 <= percent <= 100:
            return 'RESOURCE_UNKNOWN'
        if percent < min_free_percent:
            return 'RESOURCE_HOLD'
    return 'READY'


LEASE_SCHEMA = 'NATIVE_RETAINED_LEASE_V1'


def _read_lease_record(handle):
    handle.seek(0)
    raw=handle.read(65537)
    if len(raw)>65536:raise RuntimeError('MODEL_LEASE_RECORD_UNVERIFIED')
    if not raw:return None
    try:
        def unique(items):
            value={}
            for key,item in items:
                if key in value:raise ValueError('duplicate')
                value[key]=item
            return value
        value=json.loads(raw,object_pairs_hook=unique)
    except (ValueError,TypeError):raise RuntimeError('MODEL_LEASE_RECORD_UNVERIFIED') from None
    fields={'schema','lease_ref','attempt_ref','instance_ref','backend_generation',
        'owner_epoch','expectation_sha256','phase','waiters','cancelled_waiters',
        'load_operation_ref','load_attempt_ref','sponsor_ref','absolute_deadline'}
    if (type(value) is not dict or set(value)!=fields or value.get('schema') not in (LEASE_SCHEMA, 'WARM_INSTANCE_LEASE_V1')
            or value.get('phase') not in ('PREPARING','READY','IN_USE','UNKNOWN','RELEASED')
            or any(type(value[k]) is not str or not value[k].strip() or len(value[k])>512
                   for k in ('lease_ref','attempt_ref','instance_ref','sponsor_ref'))
            or (value['schema'] == LEASE_SCHEMA and (not isinstance(value['backend_generation'], str)
                or not value['backend_generation'].strip() or len(value['backend_generation']) > 512))
            or (value['schema'] == 'WARM_INSTANCE_LEASE_V1' and value['backend_generation'] is not None)
            or value['backend_generation'] in ('UNKNOWN','UNOBSERVED','NOT_PROVEN')
            or type(value['owner_epoch']) is not int or value['owner_epoch']<1
            or type(value['expectation_sha256']) is not str
            or not re.fullmatch('[0-9a-f]{64}',value['expectation_sha256'])
            or type(value['absolute_deadline']) not in (int,float)
            or not math.isfinite(value['absolute_deadline']) or value['absolute_deadline']<=0
            or any(type(value[k]) is not list or any(type(x) is not str or not x.strip() for x in value[k])
                   or len(value[k])!=len(set(value[k])) for k in ('waiters','cancelled_waiters'))
            or not set(value['cancelled_waiters'])<=set(value['waiters'])
            or (value['load_operation_ref'] is None)!=(value['load_attempt_ref'] is None)
            or any(value[k] is not None and (type(value[k]) is not str or not value[k].strip())
                   for k in ('load_operation_ref','load_attempt_ref'))):

        raise RuntimeError('MODEL_LEASE_RECORD_UNVERIFIED')
    return value


_RESIDENCY_TERMINAL = frozenset(('READY', 'FAILED', 'UNLOADED'))


def _residency_path(path):
    return Path(str(path) + '.residency.json')


def _load_residency(path):
    path = _residency_path(path)
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as file:
            raw = file.read(262145)
    except FileNotFoundError:
        return None
    if len(raw) > 262144:
        raise RuntimeError('MODEL_OPERATION_RECORD_UNVERIFIED')
    state = json.loads(raw)
    if (state.get('schema') != 'M4_MODEL_RESIDENCY_V1' or state.get('checksum') !=
            _hash({k:v for k,v in state.items() if k != 'checksum'})):
        raise RuntimeError('MODEL_OPERATION_RECORD_UNVERIFIED')
    return state


def _resident_identity(config):
    # Role, prompt policy and sampling vary by call. Loading depends only on the
    # deployed model, runtime, endpoint and its resident capacity settings.
    identity = {key: getattr(config, key) for key in (
        'model_key', 'instance_id', 'model_root', 'definition_root', 'selected_variant',
        'indexed_identifier', 'api_host', 'api_port', 'backend', 'backend_name',
        'backend_version', 'context_length', 'parallel', 'quant_mode', 'bits',
        'group_size', 'quant_overrides_sha256', 'architectures', 'layers', 'hidden_size')}
    if config.backend == 'omlx' and config.ssd_cache_dir is not None:
        identity.update({key: getattr(config, key) for key in
                         ('ssd_cache_root', 'ssd_cache_dir', 'ssd_cache_max_size', 'hot_cache_write_through')})
    return _hash(identity)


def _same_residency(state, config):
    if 'resident_identity' in state:
        return state['resident_identity'] == _resident_identity(config)
    return state['config'] == config.fingerprint


def _new_residency(config, kind):
    return dict(schema='M4_MODEL_RESIDENCY_V1', kind=kind, config=config.fingerprint, resident_identity=_resident_identity(config), phase='PENDING',
                operation='model-operation:' + uuid.uuid4().hex, attempt={'id':'model-attempt:' + uuid.uuid4().hex},
                waiters={})


def _save_residency(path, state):
    from xcsoa_runtime.workspace.storage import durable_publish
    state['checksum'] = _hash({k:v for k,v in state.items() if k != 'checksum'})
    raw = json.dumps(state, sort_keys=True, allow_nan=False).encode()
    if len(raw) > 262144:
        raise ValueError('MODEL_OPERATION_RECORD_LIMIT')
    if state['phase'] in _RESIDENCY_TERMINAL:
        history = Path(str(path) + '.operations') / (_hash(state['operation']) + '.json')
        durable_publish(history, raw, replace=True, private=True)
    durable_publish(_residency_path(path), raw, replace=True, private=True)


@contextmanager
def _residency_cut(path, *, wait_seconds=0.25, stop_event=None, on_wait=None):
    # Only short resource state transitions take the original call lease.
    # Waiters can attach/cancel while the backend is executing.
    handle = _open_lease(
        path,
        manage_residency=True,
        wait_seconds=max(0.25, float(wait_seconds)),
        stop_event=stop_event,
        on_wait=on_wait,
    )
    try:
        yield
    finally:
        handle.close()


def _residency_dispatch_lock(path):
    handle = os.fdopen(os.open(str(path) + '.dispatch', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'rb+')
    try:
        acquire_file_lock(handle.fileno(), non_blocking=True)
    except BaseException:
        handle.close()
        raise
    return handle


def _residency_running(path):
    try:
        handle = _residency_dispatch_lock(path)
    except BlockingIOError:
        return True
    handle.close()
    return False


def _open_lease(path, *, manage_residency=False, wait_seconds=0.0, stop_event=None, on_wait=None):
    """The existing private cooperative lease file is also its crash fence."""
    path=Path(path)
    fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    handle=os.fdopen(fd,'r+',encoding='utf-8')
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):raise RuntimeError('MODEL_LEASE_PATH_UNVERIFIED')
        wait_limit = max(0.0, float(wait_seconds or 0.0))
        deadline = time.monotonic() + wait_limit if wait_limit > 0.0 else None
        while True:
            try:
                acquire_file_lock(fd, non_blocking=True)
                break
            except BlockingIOError:
                if stop_event is not None and stop_event.is_set():
                    raise RuntimeError('MODEL_CANCELLED') from None
                if deadline is None or time.monotonic() >= deadline:
                    raise RuntimeError('MODEL_LEASE_BUSY') from None
                if callable(on_wait):
                    on_wait()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError('MODEL_LEASE_BUSY') from None
                time.sleep(min(0.05, max(0.005, remaining)))
        prior=_read_lease_record(handle)
        if prior is not None and prior['phase']!='RELEASED':
            # Process death releases flock, not the unresolved resource fact.
            # P069/74 own late-operation recovery; opening/idle cannot clear it.
            raise RuntimeError('MODEL_LEASE_UNRESOLVED')
        if not manage_residency:
            operation = _load_residency(path)
            if operation is not None and operation['phase'] not in _RESIDENCY_TERMINAL:
                raise RuntimeError('MODEL_LOAD_RECONCILIATION_REQUIRED')
        return handle
    except BaseException:
        handle.close()
        raise


@dataclass(frozen=True,eq=False)
class RetainedInstanceLease:
    """Capability issued by the original lifecycle, never reconstructed JSON."""
    lease_ref: str
    attempt_ref: str
    instance_ref: str
    backend_generation: str | None
    owner_epoch: int
    expectation_sha256: str
    _owner: object

    @property
    def profile_binding(self):
        return self._owner._lease_profile(self)

    @property
    def reference(self):
        return self.lease_ref


@contextmanager
def instance_lease(path, *, borrow=None, wait_seconds=0.0, stop_event=None, on_wait=None):
    """One original cooperative lock; legitimate same-call borrowing is free.

    Unrelated clients are not fenced by this file. Strong resource-domain
    qualification still requires target evidence. No legacy caller can acquire
    a lease file containing an unresolved retained operation.
    """
    if borrow is not None:
        if (type(borrow) is not RetainedInstanceLease or type(borrow._owner) is not NativeLifecycle
                or Path(path)!=borrow._owner.lease_path):
            raise RuntimeError('MODEL_LEASE_BORROW_MISMATCH')
        borrow._owner.verify_ready_lease(borrow,attempt_ref=borrow.attempt_ref)
        yield borrow
        return
    handle=_open_lease(path,wait_seconds=wait_seconds,stop_event=stop_event,on_wait=on_wait)
    try:yield
    finally:
        release_file_lock(handle)
        handle.close()


class NativeLifecycle:
    """Existing Qwen adapter lifecycle, not an alternate inference backend."""
    def __init__(self, *, lease_path, limits_profile='BASELINE', min_free_percent=None,
                 profile_expectation=None, expected_model_pins=None):
        native.runtime_limits(limits_profile)
        resource_admission({'pressure_level': 1, 'memory_free_percent': 100}, min_free_percent)
        self.lease_path = Path(lease_path)
        self.limits_profile = limits_profile
        self.min_free_percent = min_free_percent
        self.load_uncertain = False
        if profile_expectation is not None and type(profile_expectation) is not ProfileExpectation:
            raise ValueError('PROFILE_EXPECTATION_REQUIRED')
        self.profile_expectation = profile_expectation
        self._expected_model_pins = None if expected_model_pins is None else dict(expected_model_pins)
        self._profile_lock = threading.RLock()
        self._issued_profiles = weakref.WeakKeyDictionary()
        self._profile_deadlines = {}
        self._lease_lock = threading.RLock()
        self._retained_lease = None
        self._retained_state = None

    def _require_lease_readers(self):
        for method in LEASE_READERS:
            actual=getattr(self,method.__name__,None)
            if (getattr(actual,'__self__',None) is not self
                    or getattr(actual,'__func__',None) is not method):
                raise ValueError('MODEL_LEASE_READER_UNQUALIFIED')
        for name,reader in LEASE_FILE_READERS.items():
            if globals().get(name) is not reader:
                raise ValueError('MODEL_LEASE_READER_UNQUALIFIED')

    def _lease_state(self,lease):
        if (type(lease) is not RetainedInstanceLease or lease._owner is not self
                or lease is not self._retained_lease or self._retained_state is None):
            raise ValueError('MODEL_LEASE_ISSUER_MISMATCH')
        return self._retained_state

    def _lease_profile(self,lease):
        with self._lease_lock:
            state=self._lease_state(lease)
            if state['phase'] not in ('READY','IN_USE') or state['profile'] is None:
                raise ValueError('MODEL_LEASE_NOT_READY')
            return state['profile']

    def _persist_lease(self,lease):
        self._require_lease_readers()
        state=self._lease_state(lease);handle=state['handle']
        if handle is None:raise ValueError('MODEL_LEASE_RELEASED')
        record=dict(schema=('WARM_INSTANCE_LEASE_V1' if lease.backend_generation is None else LEASE_SCHEMA),lease_ref=lease.lease_ref,attempt_ref=lease.attempt_ref,
            instance_ref=lease.instance_ref,backend_generation=lease.backend_generation,
            owner_epoch=lease.owner_epoch,expectation_sha256=lease.expectation_sha256,
            phase=state['phase'],waiters=sorted(state['waiters']),
            cancelled_waiters=sorted(state['cancelled']),
            load_operation_ref=state['expectation'].load_operation_ref,
            load_attempt_ref=state['expectation'].load_attempt_ref,
            sponsor_ref=state['expectation'].sponsor_ref,
            absolute_deadline=state['expectation'].absolute_deadline)
        raw=json.dumps(record,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n'
        handle.seek(0);handle.write(raw);handle.truncate();handle.flush();os.fsync(handle.fileno())
        directory=os.open(self.lease_path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(directory)
        finally:os.close(directory)
        state['record']=record

    def acquire_ready_lease(self, *, attempt_ref, profile_expectation=None,
                            wait_seconds=0.0, stop_event=None, on_wait=None):
        """Acquire once and hold the original lease through this actual call.

        This warm-only primitive cannot initiate or adopt a cold load. Original
        Native observation, upstream Owner qualification and H07 remain gates.
        A crash leaves the same lease file unresolved; it never creates a new
        budget/resource ledger or declares an unknown operation complete.
        """
        self._require_lease_readers()
        if type(attempt_ref) is not str or not attempt_ref.strip() or len(attempt_ref)>512:
            raise ValueError('MODEL_LEASE_ATTEMPT_REQUIRED')
        expectation=self._profile_request(profile_expectation)
        if expectation is None:raise ValueError('PROFILE_EXPECTATION_REQUIRED')
        with self._lease_lock:
            prior=self._retained_lease
            if prior is not None:
                state=self._lease_state(prior)
                if state['phase']!='RELEASED':
                    self.verify_ready_lease(prior,attempt_ref=attempt_ref,profile_expectation=expectation)
                    return prior
        handle=_open_lease(self.lease_path,wait_seconds=wait_seconds,stop_event=stop_event,on_wait=on_wait)
        try:
            with self._lease_lock:
                prior=self._retained_lease
                if prior is not None:
                    state=self._lease_state(prior)
                    if state['phase']!='RELEASED':
                        handle.close()
                        self.verify_ready_lease(prior,attempt_ref=attempt_ref,profile_expectation=expectation)
                        return prior
                lease=RetainedInstanceLease(expectation.lease_ref,attempt_ref,
                    expectation.instance_ref,expectation.backend_generation,expectation.owner_epoch,
                    expectation.fingerprint,self)
                self._retained_lease=lease
                st=os.fstat(handle.fileno())
                self._retained_state=dict(handle=handle,stamp=(st.st_dev,st.st_ino),phase='PREPARING',
                    expectation=expectation,profile=None,provider=None,record=None,
                    waiters={expectation.waiter_ref},cancelled=set())
                self._persist_lease(lease)
        except BaseException:
            if not handle.closed:
                handle.close()
            raise
        try:
            # health() observes under our already-held descriptor; no nested
            # flock and no ensure_ready() return that could release it early.
            health=self.health(profile_expectation=expectation)
            if health['status']!='READY':raise ValueError(health['status'])
            profile=health['profile_binding']
            self.verify_ready_profile(profile,expectation=expectation,role=expectation.role)
            with self._lease_lock:
                state=self._lease_state(lease)
                state.update(profile=profile,phase='READY')
                self._persist_lease(lease)
                self.verify_ready_lease(lease,attempt_ref=attempt_ref,profile_expectation=expectation)
            return lease
        except BaseException:
            with self._lease_lock:
                state=self._lease_state(lease)
                state['phase']='UNKNOWN' if self.load_uncertain else 'RELEASED'
                self._persist_lease(lease)
                if state['phase']=='RELEASED':
                    state['handle'].close();state['handle']=None
            raise

    def _verify_ready_lease_owner(self, lease, *, attempt_ref, profile_expectation=None):
        """Validate retained ownership without renewing the observation TTL.

        A stale observation may be replaced by a fresh same-instance read while
        this original capability still owns the resource. Owner deadlines,
        inode, generation, epoch, waiter and original issuer never expire into
        permission to refresh another or unresolved operation.
        """
        self._require_lease_readers()
        with self._lease_lock:
            state=self._lease_state(lease)
            expectation=state['expectation'] if profile_expectation is None else profile_expectation
            expectation=self._profile_request(expectation)
            if (attempt_ref!=lease.attempt_ref or expectation.fingerprint!=lease.expectation_sha256
                    or expectation.owner_epoch!=lease.owner_epoch
                    or expectation.instance_ref!=lease.instance_ref
                    or expectation.backend_generation!=lease.backend_generation):
                raise ValueError('MODEL_LEASE_ATTEMPT_OR_EPOCH_MISMATCH')
            if state['phase'] not in ('READY','IN_USE') or state['handle'] is None:
                raise ValueError('MODEL_LEASE_UNRESOLVED' if state['phase']=='UNKNOWN' else 'MODEL_LEASE_NOT_READY')
            try:st=os.stat(self.lease_path,follow_symlinks=False)
            except OSError:raise ValueError('MODEL_LEASE_PATH_CHANGED') from None
            if (not stat.S_ISREG(st.st_mode) or (st.st_dev,st.st_ino)!=state['stamp']
                    or _read_lease_record(state['handle'])!=state['record']):
                raise ValueError('MODEL_LEASE_PATH_CHANGED')
            profile=state['profile']
            if type(profile) is not ProfileBinding:
                raise ValueError('PROFILE_BINDING_REQUIRED')
            with self._profile_lock:issued=self._issued_profiles.get(profile)
            if issued is None or issued[0]!=profile.reference:
                raise ValueError('PROFILE_ISSUER_MISMATCH')
            if (profile.schema!=READY_PROFILE_SCHEMA or profile.expectation_sha256!=expectation.fingerprint
                    or profile.role!=expectation.role):
                raise ValueError('PROFILE_BINDING_MISMATCH')
            if self.load_uncertain:raise ValueError('PROFILE_LOAD_UNKNOWN')
            if expectation.waiter_ref in state['cancelled']:
                raise ValueError('MODEL_LEASE_WAITER_CANCELLED')
            return state,expectation

    def verify_ready_lease(self, lease, *, attempt_ref, profile_expectation=None):
        """Pure current capability/inode/epoch/deadline/TTL check; no effect."""
        self._require_lease_readers()
        with self._lease_lock:
            state,expectation=self._verify_ready_lease_owner(lease,attempt_ref=attempt_ref,
                                                           profile_expectation=profile_expectation)
            self.verify_ready_profile(state['profile'],expectation=expectation,role=expectation.role)
            return state['profile']

    def refresh_ready_lease(self, lease, *, attempt_ref, profile_expectation=None):
        """Same-instance read while holding the original lock, with no reacquire."""
        self._require_lease_readers()
        with self._lease_lock:
            _,expectation=self._verify_ready_lease_owner(lease,attempt_ref=attempt_ref,
                                                        profile_expectation=profile_expectation)
        result=self.health(profile_expectation=expectation)
        if result['status']!='READY':raise ValueError(result['status'])
        with self._lease_lock:
            # Cancellation/deadline can change while read-only metadata waits.
            state,_=self._verify_ready_lease_owner(lease,attempt_ref=attempt_ref,profile_expectation=expectation)
            self.verify_ready_profile(result['profile_binding'],expectation=expectation,role=expectation.role)
            state['profile']=result['profile_binding']
            self._last_refresh_cut=(attempt_ref, lease.lease_ref, state['profile'], time.monotonic())
            return self.verify_ready_lease(lease,attempt_ref=attempt_ref,profile_expectation=expectation)

    def bind_lease_provider(self, lease, provider, *, attempt_ref):
        from xcsoa_runtime.model_provider.p3_model_admission import P3NativeProvider
        self.verify_ready_lease(lease,attempt_ref=attempt_ref)
        with self._lease_lock:
            state=self._lease_state(lease)
            if (not isinstance(provider, P3NativeProvider)
                    or provider.config.fingerprint!=state['expectation'].config.fingerprint
                    or state['provider'] is not None and state['provider'] is not provider):
                raise ValueError('MODEL_LEASE_PROVIDER_MISMATCH')
            state['provider']=provider

    def retain_lease_waiter(self, lease, *, waiter_ref):
        """Owner bookkeeping only: an observer gains no dispatch capability."""
        if type(waiter_ref) is not str or not waiter_ref.strip() or len(waiter_ref)>512:
            raise ValueError('MODEL_LEASE_WAITER_REQUIRED')
        with self._lease_lock:
            state=self._lease_state(lease)
            if state['phase'] not in ('READY','IN_USE','UNKNOWN'):raise ValueError('MODEL_LEASE_NOT_READY')
            if waiter_ref in state['cancelled']:raise ValueError('MODEL_LEASE_WAITER_CANCELLED')
            state['waiters'].add(waiter_ref);self._persist_lease(lease)

    def cancel_lease_waiter(self, lease, *, waiter_ref):
        """Cancel only this waiter's interest, never unload/cancel shared work."""
        with self._lease_lock:
            state=self._lease_state(lease)
            if waiter_ref not in state['waiters']:raise ValueError('MODEL_LEASE_WAITER_UNKNOWN')
            if state['phase']=='RELEASED':raise ValueError('MODEL_LEASE_RELEASED')
            state['cancelled'].add(waiter_ref);self._persist_lease(lease)
            return dict(status='WAITER_CANCELLED',operation_retained=True,
                remaining_waiters=len(state['waiters']-state['cancelled']),
                lease_ref=lease.lease_ref,attempt_ref=lease.attempt_ref)

    def mark_lease_submitted(self, lease, *, provider, attempt_ref):
        with self._lease_lock:
            self.verify_ready_lease(lease,attempt_ref=attempt_ref)
            state=self._lease_state(lease)
            if state['provider'] is not provider:raise ValueError('MODEL_LEASE_PROVIDER_MISMATCH')
            if state['phase']!='READY':raise ValueError('MODEL_LEASE_ALREADY_USED')
            state['phase']='IN_USE';self._persist_lease(lease)

    def cancel_unused_ready_lease(self, lease, *, attempt_ref, provider):
        """Return an unsubmitted lease on preparation failure. Never resolve a started lease."""
        with self._lease_lock:
            state = self._lease_state(lease)
            if lease.attempt_ref != attempt_ref:
                raise ValueError('MODEL_LEASE_ATTEMPT_OR_EPOCH_MISMATCH')
            if state['phase'] != 'READY' or state['provider'] not in (None, provider):
                return
            if state['waiters'] - state['cancelled'] - {state['expectation'].waiter_ref}:
                return
            bound = getattr(provider, '_bound_ready_lease', None)
            if state['provider'] is provider:
                if not bound or bound['lease'] is not lease or bound['attempt_ref'] != attempt_ref:
                    raise ValueError('MODEL_LEASE_PROVIDER_MISMATCH')
                provider._bound_ready_lease = None
            state['phase'] = 'RELEASED'
            self._persist_lease(lease)
            state['handle'].close()
            state['handle'] = None

    def finish_ready_lease(self, lease, *, provider, attempt_ref, receipt=None):
        """Consume original P3 evidence; ACK/cancel/idle never erase UNKNOWN."""
        with self._lease_lock:
            state=self._lease_state(lease)
            if state['provider'] is not provider or attempt_ref!=lease.attempt_ref:
                raise ValueError('MODEL_LEASE_PROVIDER_MISMATCH')
            if state['phase']=='RELEASED':return dict(status='RELEASED',lease_ref=lease.lease_ref)
            evidence=provider.last_evidence if receipt is None else receipt
            terminal=(type(evidence) is dict and evidence.get('backend_completed') is True
                and evidence.get('submission_state')=='COMPLETED' and evidence.get('status')=='SUCCESS'
                and not provider.uncertain)
            # An unused lease may be released only when no external attempt was
            # entered. A submitted or already UNKNOWN lease requires its exact
            # P3 terminal evidence; a stale previous success is never consumed.
            current=(type(evidence) is dict and evidence.get('retained_lease_attempt')==attempt_ref)
            unused=(state['phase']=='READY' and current
                and evidence.get('submission_state')=='NOT_SUBMITTED')
            transient_rejected=(state['phase']=='IN_USE' and current
                and evidence.get('transient_http_busy') is True
                and evidence.get('backend_started') is False
                and not provider.uncertain)
            rel=evidence.get('physical_start_release') if type(evidence) is dict else None
            proven_unstarted=(state['phase'] in ('READY','IN_USE') and current
                and not provider.uncertain
                and evidence.get('backend_started') is False
                and evidence.get('backend_completed') is False
                and 'local_transport_write' not in evidence
                and 'physical_start' not in evidence
                and (evidence.get('pre_release_unstarted') is True
                     or (type(rel) is dict and rel.get('status')=='RELEASED_NOT_STARTED'
                         and evidence.get('physical_start_status')=='NOT_STARTED')))
            releasable_unused=unused or transient_rejected or proven_unstarted
            other_waiters=state['waiters']-state['cancelled']-{state['expectation'].waiter_ref}
            if (state['phase']=='UNKNOWN' or not current
                    or not (terminal or releasable_unused)
                    or (releasable_unused and other_waiters)):
                state['phase']='UNKNOWN';self._persist_lease(lease)
                return dict(status='UNKNOWN',lease_ref=lease.lease_ref,attempt_ref=attempt_ref)
            state['phase']='RELEASED';self._persist_lease(lease)
            state['handle'].close();state['handle']=None
            return dict(status='RELEASED',lease_ref=lease.lease_ref,attempt_ref=attempt_ref)

    def _profile_request(self, expectation):
        expectation = self.profile_expectation if expectation is None else expectation
        if expectation is None:
            return None
        if type(expectation) is not ProfileExpectation:
            raise ValueError('PROFILE_EXPECTATION_REQUIRED')
        if (self.profile_expectation is not None
                and expectation.fingerprint != self.profile_expectation.fingerprint):
            raise ValueError('PROFILE_EXPECTATION_CHANGED')
        # This adapter remains the already pinned native model. A config/role
        # label cannot turn it into a different FAST or DEEP backend.
        cfg = expectation.config
        if cfg.configured_role is not None:
            if expectation.role != cfg.configured_role or expectation.qualified_roles != (cfg.configured_role,):
                raise ValueError('PROFILE_ROLE_UNQUALIFIED')
        elif (cfg.model_key != native.MODEL_DEFINITION or cfg.instance_id != native.MODEL
                or cfg.context_length != native.CONTEXT_TOKENS
                or cfg.parallel != 1 or cfg.backend != 'lmstudio-native-mlx'
                or cfg.api_host != '127.0.0.1' or cfg.api_port != 1234
                or cfg.model_root != str(native.MODEL_FILES)
                or cfg.definition_root != str(native.MODEL_METADATA)):
            raise ValueError('PROFILE_ADAPTER_CONFIG_MISMATCH')
        now = time.time()
        if expectation.absolute_deadline <= now:
            raise ValueError('PROFILE_DEADLINE_EXPIRED')
        key = expectation.fingerprint
        with self._profile_lock:
            # A concurrent first request may have bound this owner while the
            # clock/config checks above ran. Never admit both expectations.
            if (self.profile_expectation is not None
                    and self.profile_expectation.fingerprint != key):
                raise ValueError('PROFILE_EXPECTATION_CHANGED')
            if self.profile_expectation is None:
                # Strong-mode activation is explicit and sticky for this owner;
                # omitting the argument later cannot return to boolean readiness.
                self.profile_expectation = expectation
            if key not in self._profile_deadlines:
                # Anchor the original absolute deadline once; wall-clock rollback
                # cannot extend a previously admitted expectation.
                self._profile_deadlines[key] = time.monotonic() + expectation.absolute_deadline - now
            if time.monotonic() >= self._profile_deadlines[key]:
                raise ValueError('PROFILE_DEADLINE_EXPIRED')
        return expectation

    def _issue_ready_profile(self, state, expectation):
        """Consume one versioned observation; never infer missing backend facts.

        The current pinned P14 reader supplies no qualified generation/profile
        envelope, so it fails INSTANCE_GENERATION_UNKNOWN here. Synthetic tests
        may provide metadata vectors, but this method does not authorize a new
        helper, re-pin a Provider, or issue any upstream lease/queue/load fact.
        """
        if self.load_uncertain:
            raise ValueError('PROFILE_LOAD_UNKNOWN')
        obs = state.get('ready_profile_observation')
        if type(obs) is not dict or not obs.get('backend_generation'):
            raise ValueError('INSTANCE_GENERATION_UNKNOWN')
        fields = {'schema', 'observation_ref', 'observed_at', 'instance_ref',
                  'backend_generation', 'generation_scope', 'effective_config',
                  'model_identity_sha256', 'tokenizer_identity_sha256',
                  'template_identity_sha256', 'processor_identity_sha256', 'processor_kind',
                  'context_capacity', 'output_capacity', 'qualified_roles',
                  'owner_binding', 'operation_state', 'lease_state', 'queue_state'}
        if set(obs) != fields or obs['schema'] != READY_OBSERVATION_SCHEMA:
            raise ValueError('PROFILE_OBSERVATION_SCHEMA_UNSUPPORTED')
        if (type(obs['backend_generation']) is not str
                or obs['backend_generation'] in ('UNKNOWN', 'UNOBSERVED', 'NOT_PROVEN')
                or obs['generation_scope'] != 'BACKEND_INSTANCE_GENERATION'):
            raise ValueError('INSTANCE_GENERATION_UNKNOWN')
        if (state.get('model') != expectation.config.instance_id
                or state.get('instance_reference') != obs['instance_ref']
                or obs['instance_ref'] != expectation.instance_ref
                or obs['backend_generation'] != expectation.backend_generation):
            raise ValueError('PROFILE_INSTANCE_CHANGED')
        expected = expectation.effective_config()
        if (type(obs['effective_config']) is not dict
                or _hash(obs['effective_config']) != _hash(expected)):
            raise ValueError('PROFILE_EFFECTIVE_CONFIG_MISMATCH')
        if (type(obs['qualified_roles']) is not list
                or tuple(obs['qualified_roles']) != expectation.qualified_roles
                or expectation.role not in obs['qualified_roles']):
            raise ValueError('PROFILE_ROLE_UNQUALIFIED')
        for key in ('model_identity_sha256', 'tokenizer_identity_sha256',
                    'template_identity_sha256', 'processor_identity_sha256', 'processor_kind'):
            if obs[key] != getattr(expectation, key):
                raise ValueError('PROFILE_COMPONENT_MISMATCH')
        if (type(obs['context_capacity']) is not int
                or obs['context_capacity'] != expectation.config.context_length
                or state.get('context_length') != obs['context_capacity']
                or type(obs['output_capacity']) is not int
                or obs['output_capacity'] != expectation.config.max_output_tokens):
            raise ValueError('PROFILE_CAPACITY_MISMATCH')
        if (type(obs['owner_binding']) is not dict
                or _hash(obs['owner_binding']) != _hash(expectation.owner_binding())
                or obs['lease_state'] != 'ACTIVE' or obs['queue_state'] != 'ELIGIBLE'):
            raise ValueError('PROFILE_OWNER_ELIGIBILITY_STALE')
        expected_operation = 'SUCCEEDED' if expectation.load_operation_ref is not None else 'PREEXISTING_READY'
        if obs['operation_state'] != expected_operation:
            # A read may reveal an outstanding operation even when this owner
            # did not start it. Later idle/ACK cannot clear that uncertainty.
            self.load_uncertain = True
            raise ValueError('PROFILE_LOAD_UNKNOWN')
        now = time.time()
        observation_monotonic = time.monotonic()
        stamp = obs['observed_at']
        if (type(stamp) not in (int, float) or not math.isfinite(stamp)
                or stamp > now or now - stamp > expectation.max_age_seconds
                or type(obs['observation_ref']) is not str or not obs['observation_ref'].strip()
                or len(obs['observation_ref']) > 512):
            raise ValueError('PROFILE_OBSERVATION_EXPIRED')
        expires = min(stamp + expectation.max_age_seconds, expectation.absolute_deadline)
        if expires <= now:
            raise ValueError('PROFILE_DEADLINE_EXPIRED')
        binding = ProfileBinding(
            schema=READY_PROFILE_SCHEMA, expectation_sha256=expectation.fingerprint,
            config_identity_sha256=expectation.config.fingerprint,
            expected_config_sha256=_hash(expected), effective_config_sha256=_hash(obs['effective_config']),
            role=expectation.role, model_key=expectation.config.model_key,
            alias=expectation.config.instance_id, instance_ref=obs['instance_ref'],
            backend_generation=obs['backend_generation'],
            model_identity_sha256=obs['model_identity_sha256'],
            tokenizer_identity_sha256=obs['tokenizer_identity_sha256'],
            template_identity_sha256=obs['template_identity_sha256'],
            processor_identity_sha256=obs['processor_identity_sha256'], processor_kind=obs['processor_kind'],
            context_capacity=obs['context_capacity'], output_capacity=obs['output_capacity'],
            owner_binding_sha256=_hash(obs['owner_binding']), observation_ref=obs['observation_ref'],
            observation_sha256=_hash(obs), observed_at=stamp, expires_at=expires)
        with self._profile_lock:
            # Read-only metadata observation may outlive the original deadline.
            # Recheck the anchored clock before issuing READY; wall rollback
            # must not mint a receipt that is already invalid on verification.
            deadline = self._profile_deadlines[expectation.fingerprint]
            monotonic_expiry = min(observation_monotonic + expires - now, deadline)
            current_monotonic = time.monotonic()
            if current_monotonic >= deadline:
                raise ValueError('PROFILE_DEADLINE_EXPIRED')
            if time.time() >= expires or current_monotonic >= monotonic_expiry:
                raise ValueError('PROFILE_OBSERVATION_EXPIRED')
            self._issued_profiles[binding] = (binding.reference, monotonic_expiry)
        return binding

    def verify_ready_profile(self, binding, *, expectation, role):
        """Pure issuer/freshness check; no metadata call and no effect permission."""
        expectation = self._profile_request(expectation)
        if expectation is None or type(binding) is not ProfileBinding:
            raise ValueError('PROFILE_BINDING_REQUIRED')
        require_text_role(role, config=expectation.config)
        with self._profile_lock:
            issued = self._issued_profiles.get(binding)
        if issued is None or issued[0] != binding.reference:
            raise ValueError('PROFILE_ISSUER_MISMATCH')
        if (binding.schema != READY_PROFILE_SCHEMA or binding.expectation_sha256 != expectation.fingerprint
                or binding.role != role or role != expectation.role):
            raise ValueError('PROFILE_BINDING_MISMATCH')
        if time.time() >= binding.expires_at or time.monotonic() >= issued[1]:
            raise ValueError('PROFILE_OBSERVATION_EXPIRED')
        if self.load_uncertain:
            raise ValueError('PROFILE_LOAD_UNKNOWN')
        return binding

    def require_ready_profile(self, binding, *, expectation, role):
        """Reobserve the exact instance for an original runtime reader.

        The cooperative lock covers this observation only. P023 owns a lease
        retained through actual use; P024/P3 own final dispatch revalidation.
        """
        self.verify_ready_profile(binding, expectation=expectation, role=role)
        receipt = self.ensure_ready(profile_expectation=expectation, allow_load=False)
        if receipt['status'] != 'READY':
            raise ValueError(receipt['status'])
        fresh = receipt['profile_binding']
        self.verify_ready_profile(fresh, expectation=expectation, role=role)
        return fresh

    def _residency_receipt(self, state, config, *, resumed=False):
        """A correlated command acknowledgement and an independent native observation."""
        from xcsoa_runtime.model_provider.p3_model_admission import admit
        attempt = state['attempt']
        if attempt.get('exit_code') != 0 or not _same_residency(state, config):
            raise RuntimeError('MODEL_LOAD_UNCERTAIN')
        if state['kind'] == 'UNLOAD':
            try:
                admit(self._expected_model_pins, config)
            except RuntimeError as exc:
                if str(exc) != 'MODEL_NOT_LOADED':
                    raise
            else:
                raise RuntimeError('MODEL_UNLOAD_UNCERTAIN')
            return dict(status='UNLOADED', instance_ref=state['source_instance'], observation_ref='ABSENCE_AFTER_ACK')
        admission = admit(self._expected_model_pins, config)
        observed = (admission['native_observation'] if config.backend == 'omlx' else
                    native.validate_native_instance_observation(native.read_existing_instance_state(config=config)))
        if observed['model_metadata']['identifier'] != config.instance_id:
            raise RuntimeError('MODEL_LOAD_OBSERVATION_CHANGED')
        if resumed and (config.backend == 'omlx' or observed['instance_ref'] != attempt.get('instance_ref')):
            # oMLX status identifies a resident model, not its process incarnation.
            raise RuntimeError('MODEL_LOAD_UNCERTAIN')
        return dict(status='READY', instance_ref=observed['instance_ref'], observation_ref=observed['observation_ref'])

    def _recover_unsubmitted(self, state, budget):
        # PENDING is durably replaced with LOADING before the one and only
        # external dispatch. A crash at this cut positively proves no CLI entry.
        if state['phase'] != 'PENDING' or _residency_running(self.lease_path):
            raise RuntimeError('MODEL_OPERATION_STILL_OWNED')
        view = budget.refresh()
        if state['account'] != {key:view['account'][key] for key in ('root_ref','account_ref','responsibility_ref')}:
            raise RuntimeError('MODEL_LOAD_SPONSOR_MISMATCH')
        prior = view.get('model_loads',{}).get(state['operation'])
        if prior:
            witness = dict(operation=state['operation'], attempt=state['attempt']['id'], config=state['config'],
                           status='NOT_DISPATCHED', exit_code=None, instance_ref=None,
                           observation_ref='PENDING_BEFORE_DISPATCH')
            state['reservation'] = prior['reservation']
            state['attempt'].update(witness=witness,elapsed=0)
            _save_residency(self.lease_path,state)
            budget.settle_model_load(prior['reservation'],0,witness,lifecycle=self)
        state['phase'] = 'FAILED'
        _save_residency(self.lease_path,state)

    def verify_cost_witness(self, reservation, elapsed, witness):
        state = _load_residency(self.lease_path)
        if (not state or state.get('reservation') != reservation or state['attempt'].get('witness') != witness
                or state['attempt'].get('elapsed') != elapsed or state['attempt']['id'] != reservation['attempt']
                or state['config'] != reservation['config'] or state['operation'] != reservation['operation']):
            raise ValueError('MODEL_COST_OPERATION_WITNESS_REQUIRED')

    def _finish_residency(self, state, config, budget):
        # A crash after the correlated backend observation can replay the exact
        # cost receipt. An interrupted CLI without such evidence remains owed.
        witness = state['attempt'].get('witness')
        if witness is None:
            raise RuntimeError('MODEL_LOAD_UNCERTAIN')
        if state['kind'] == 'LOAD':
            if budget is None:
                raise RuntimeError('MODEL_LOAD_RECONCILIATION_REQUIRED')
            budget.settle_model_load(state['reservation'], state['attempt']['elapsed'], witness,lifecycle=self)
        state['phase'] = witness['status']
        _save_residency(self.lease_path, state)
        self.load_uncertain = False

    def _run_residency(self, config, state, argv, budget_source, *, owner_cut=nullcontext, native_wait=None):
        phase = 'LOADING' if state['kind'] == 'LOAD' else 'UNLOADING'
        def execute():
            started = time.monotonic()
            timeout = state['reservation']['bound_seconds'] if state['kind']=='LOAD' else 120
            if config.backend == 'omlx':
                from xcsoa_runtime.model_provider.omlx import change_residency
                with _omlx_single_slot_lock, GLOBAL_OMLX_8000_SLOT_LOCK.acquire():
                    change_residency(config, state['kind'].lower(), timeout)
                state['attempt']['exit_code'] = 0
            else:
                from xcsoa_runtime.execution.isolated_subprocess import run_isolated_subprocess
                process = run_isolated_subprocess(argv, subprocess_mod=subprocess, stdin=subprocess.DEVNULL,
                                                  capture_output=True, timeout=timeout, check=True)
                state['attempt']['exit_code'] = process.returncode
            observation = self._residency_receipt(state, config)
            witness = dict(observation, operation=state['operation'], attempt=state['attempt']['id'],
                           config=state['config'], exit_code=0)
            with _residency_cut(self.lease_path):
                current = _load_residency(self.lease_path)
                if current['operation'] != state['operation'] or current['phase'] != phase:
                    raise RuntimeError('MODEL_OPERATION_CHANGED')
                current['attempt'].update(witness=witness, instance_ref=observation['instance_ref'],
                    elapsed=time.monotonic() - started, exit_code=0)
                _save_residency(self.lease_path, current)
        try:
            if native_wait:
                native_wait(execute)
            else:
                execute()
            with _residency_cut(self.lease_path):
                current = _load_residency(self.lease_path)
                if current['operation'] != state['operation']:
                    raise RuntimeError('MODEL_OPERATION_CHANGED')
                with owner_cut(), budget_source() as account:
                    self._finish_residency(current, config, account)
                return self._residency_result(current, True)
        except BaseException:
            self.load_uncertain = True
            with _residency_cut(self.lease_path):
                current = _load_residency(self.lease_path)
                if current['operation'] == state['operation'] and current['phase'] == phase:
                    current['phase'] = 'LOAD_UNCERTAIN'
                    _save_residency(self.lease_path, current)
            raise

    @staticmethod
    def _residency_result(state, attempted):
        return dict(status='RESIDENT' if state['phase'] == 'READY' else state['phase'],
                    load_attempted=attempted and state['kind'] == 'LOAD', operation=state['operation'],
                    attempt=state['attempt']['id'])

    def cancel_configured_waiter(self, operation, waiter):
        with _residency_cut(self.lease_path):
            state = _load_residency(self.lease_path)
            if not state or operation != state['operation'] or waiter not in state['waiters']:
                raise ValueError('MODEL_WAITER_UNKNOWN')
            state['waiters'][waiter]['cancelled'] = True
            _save_residency(self.lease_path, state)

    def ensure_configured_resident(self, config, *, allow_load=False, budget=None, work_id=None,
                                   revision=None, authorize=None, deadline=None, runtime=None, studio_control=None,
                                   owner_cut=nullcontext, native_wait=None, budget_source=None):
        from xcsoa_runtime.model_provider.p3_model_admission import RunBudget, admit
        if config.configured_role is None or type(allow_load) is not bool:
            raise ValueError('CONFIGURED_RESIDENCY_POLICY_REQUIRED')
        wait = native_wait or (lambda fn: fn())
        if budget is not None and budget_source is not None:
            raise ValueError('MODEL_LOAD_SPONSOR_AMBIGUOUS')
        account = budget_source or (lambda: nullcontext(budget))
        waiter = work_id or 'STUDIO_PRELOAD'
        joined = None
        until = time.monotonic() + max(0, min(120, deadline-time.time() if deadline is not None else 120))
        while True:
            if authorize is not None:
                try:
                    with owner_cut():
                        authorize()
                except BaseException:
                    if joined:
                        self.cancel_configured_waiter(joined, waiter)
                    raise
            # Probe without holding the shared call resource or the Host I/O
            # lock. Re-read the exact operation cut before acting on the probe.
            snapshot = _load_residency(self.lease_path)
            if self.load_uncertain and (not snapshot or snapshot['phase'] in _RESIDENCY_TERMINAL):
                # A strong/legacy Owner can already carry an unattributed
                # UNKNOWN. No current CLI receipt can discharge that debt.
                raise RuntimeError('MODEL_LOAD_UNCERTAIN')
            snapshot_key = (snapshot['operation'],snapshot['phase']) if snapshot else None
            resident = False
            has_witness = snapshot and snapshot['attempt'].get('witness')
            if not snapshot or snapshot['phase'] in _RESIDENCY_TERMINAL:
                try:
                    wait(lambda: admit(self._expected_model_pins, config))
                    resident = True
                except RuntimeError as exc:
                    if str(exc) == 'RESOURCE_HOLD' and allow_load and callable(authorize):
                        with owner_cut():
                            authorize()
                        wait(lambda: self.unload_configured_resident(config, reason='RESOURCE_PRESSURE'))
                        raise
                    if str(exc) != 'MODEL_NOT_LOADED' or not allow_load:
                        raise
                if not resident and config.selected_variant and config.backend != 'omlx':
                    # The CLI selects the active variant by its indexed model key.
                    # Reject a changed selection before reserving or issuing a load.
                    def selected_load_key():
                        from xcsoa_runtime.execution.isolated_subprocess import run_isolated_subprocess
                        proc = run_isolated_subprocess([config.cli_path, 'ls', '--json'], subprocess_mod=subprocess,
                                                       capture_output=True, text=True, check=True, timeout=10)
                        models = [row for row in json.loads(proc.stdout)
                                  if row.get('modelKey') == config.model_key]
                        if (len(models) != 1 or models[0].get('selectedVariant') != config.selected_variant
                                or config.selected_variant not in (models[0].get('variants') or [])):
                            raise RuntimeError('MODEL_VARIANT_SELECTION_UNVERIFIED')
                        return config.model_key
                    load_key = wait(selected_load_key)
                else:
                    load_key = config.indexed_identifier or config.model_key
                effective_min_free = max(config.min_free_percent, 15) if config.configured_role == 'DEEP' else config.min_free_percent
                if not resident and wait(lambda: resource_admission(resource_snapshot(), effective_min_free)) != 'READY':
                    raise ValueError('RESOURCE_HOLD')
            elif has_witness and snapshot['phase'] != 'PENDING':
                wait(lambda: self._residency_receipt(snapshot, config, resumed=True))
            cut_wait = max(0.25, min(30.0, until - time.monotonic())) if until > time.monotonic() else 0.25
            with _residency_cut(self.lease_path, wait_seconds=cut_wait):
                state = _load_residency(self.lease_path)
                current_key = (state['operation'],state['phase']) if state else None
                if current_key != snapshot_key or bool(state and state['attempt'].get('witness')) != bool(has_witness):
                    continue
                if state and state['phase'] not in _RESIDENCY_TERMINAL:
                    if not _same_residency(state, config) or state['kind'] != 'LOAD':
                        raise RuntimeError('MODEL_RESOURCE_PENDING')
                    if not allow_load:
                        raise RuntimeError('MODEL_LOAD_RECONCILIATION_REQUIRED')
                    if not callable(authorize):
                        raise ValueError('MODEL_LOAD_SPONSOR_REQUIRED')
                    with owner_cut(), account() as sponsor:
                        if type(sponsor) is not RunBudget:
                            raise ValueError('MODEL_LOAD_SPONSOR_REQUIRED')
                        sponsor.require_load_origin(work_id, revision, runtime=runtime, studio_control=studio_control)
                    if state['phase'] == 'PENDING' and not _residency_running(self.lease_path):
                        with owner_cut(), account() as sponsor:
                            self._recover_unsubmitted(state, sponsor)
                        continue
                    existing = state['waiters'].get(waiter)
                    if existing and (existing['cancelled'] or existing['revision'] != revision):
                        raise RuntimeError('MODEL_WAITER_CANCELLED_OR_STALE')
                    if state['attempt'].get('witness'):
                        with owner_cut(), account() as sponsor:
                            self._finish_residency(state, config, sponsor)
                        return self._residency_result(state, False)
                    if state['phase'] == 'LOAD_UNCERTAIN' or not _residency_running(self.lease_path):
                        state['phase'] = 'LOAD_UNCERTAIN'
                        _save_residency(self.lease_path, state)
                        raise RuntimeError('MODEL_LOAD_UNCERTAIN')
                    joined = state['operation']
                    existing = state['waiters'].get(waiter)
                    if existing is None:
                        if len(state['waiters']) >= 256:
                            raise RuntimeError('MODEL_WAITER_LIMIT')
                        state['waiters'][waiter] = dict(revision=revision, deadline=deadline, cancelled=False)
                        _save_residency(self.lease_path, state)
                else:
                    if joined:
                        if (not state or state['operation'] != joined or state['phase'] != 'READY'
                                or state['waiters'][waiter]['cancelled']):
                            raise RuntimeError('MODEL_WAITER_CANCELLED_OR_STALE')
                        if not resident:
                            raise RuntimeError('MODEL_RESIDENCY_CHANGED')
                        return self._residency_result(state, False)
                    if resident:
                        return dict(status='RESIDENT', load_attempted=False)
                    if not callable(authorize):
                        raise ValueError('MODEL_LOAD_SPONSOR_REQUIRED')
                    with owner_cut():
                        authorize()
                    instance = _new_residency(config, 'LOAD')
                    operation, attempt = instance['operation'], instance['attempt']['id']
                    owner = _residency_dispatch_lock(self.lease_path)
                    try:
                        # Reserve and fsync the operation before the CLI can start.
                        # A cut after reserve preserves the account debt.
                        with owner_cut(), account() as sponsor:
                            if type(sponsor) is not RunBudget:
                                raise ValueError('MODEL_LOAD_SPONSOR_REQUIRED')
                            sponsor.require_load_origin(work_id,revision,runtime=runtime,studio_control=studio_control)
                            instance['account'] = {k:sponsor._account[k] for k in ('root_ref','account_ref','responsibility_ref')}
                            instance['waiters'][waiter] = dict(revision=revision, deadline=deadline, cancelled=False)
                            _save_residency(self.lease_path, instance)
                            instance['reservation'] = sponsor.reserve_model_load(operation, attempt, config,
                                work_id=work_id, revision=revision, deadline=deadline, runtime=runtime, studio_control=studio_control)
                        instance['phase'] = 'LOADING'
                        _save_residency(self.lease_path, instance)
                    except BaseException:
                        owner.close()
                        current = _load_residency(self.lease_path)
                        if current and current['operation'] == operation and current['phase'] == 'PENDING':
                            with owner_cut(), account() as sponsor:
                                self._recover_unsubmitted(current, sponsor)
                        raise
                    break
            if time.monotonic() >= until:
                self.cancel_configured_waiter(joined, waiter)
                raise RuntimeError('MODEL_WAITER_DEADLINE')
            wait(lambda: time.sleep(min(.05, max(0, until - time.monotonic()))))
        argv = [config.cli_path, 'load', load_key,
                '--identifier', config.instance_id, '--context-length', str(config.context_length)]
        if config.parallel != 1:
            argv.extend(['--parallel', str(config.parallel)])
        try:
            result = self._run_residency(config, instance, argv, account, owner_cut=owner_cut, native_wait=native_wait)
            current = _load_residency(self.lease_path)
            if (current['operation'] != operation or current['waiters'][waiter]['cancelled']
                    or time.monotonic() >= until):
                raise RuntimeError('MODEL_WAITER_CANCELLED_OR_STALE')
            with owner_cut():
                authorize()
            return result
        finally:
            owner.close()

    def unload_configured_resident(self, config, *, reason):
        if config.configured_role is None or reason not in ('RESOURCE_PRESSURE','POLICY_SWITCH'):
            raise ValueError('MODEL_UNLOAD_POLICY_REQUIRED')
        with _residency_cut(self.lease_path):
            state = _load_residency(self.lease_path)
            if state and state['phase'] not in _RESIDENCY_TERMINAL:
                if (state['kind'] == 'UNLOAD' and _same_residency(state, config)
                        and state['attempt'].get('witness')):
                    self._residency_receipt(state, config, resumed=True)
                    self._finish_residency(state, config, None)
                    return self._residency_result(state, False)
                raise RuntimeError('MODEL_RESOURCE_PENDING')
            if reason == 'RESOURCE_PRESSURE' and resource_admission(resource_snapshot(), config.min_free_percent) != 'RESOURCE_HOLD':
                raise ValueError('MODEL_UNLOAD_PRESSURE_UNPROVEN')
            _, _, observation, _ = self._observe_configured(config, unloading=True)
            instance = _new_residency(config, 'UNLOAD')
            instance.update(phase='UNLOADING', reason=reason, source_instance=observation['instance_ref'])
            owner = _residency_dispatch_lock(self.lease_path)
            try:
                _save_residency(self.lease_path, instance)
            except BaseException:
                owner.close()
                raise
        try:
            return self._run_residency(config, instance, [config.cli_path,'unload',config.instance_id], nullcontext)
        finally:
            owner.close()

    def recover_omlx_load_uncertain(self, config):
        """Safely clear LOAD_UNCERTAIN when loopback oMLX confirms model is NOT loaded."""
        if config.backend != 'omlx' or config.api_host not in ('127.0.0.1', '::1'):
            return False
        from xcsoa_runtime.model_provider import omlx
        with _residency_cut(self.lease_path):
            state = _load_residency(self.lease_path)
            if not state or state.get('phase') != 'LOAD_UNCERTAIN' or not _same_residency(state, config):
                return False
            if _residency_running(self.lease_path):
                return False
            try:
                report = omlx.request(config, 'GET', '/v1/models/status', timeout=5)
            except Exception:
                return False
            models = report.get('models') if isinstance(report, dict) else None
            if not isinstance(models, list):
                return False
            matches = [
                row for row in models
                if isinstance(row, dict)
                and row.get('id') == config.model_key
                and config.instance_id in (row.get('model_alias'), row.get('id'))
            ]
            if len(matches) != 1 or matches[0].get('loaded') is not False:
                return False
            state['phase'] = 'FAILED'
            state['attempt']['reconciled_absent'] = True
            _save_residency(self.lease_path, state)
            self.load_uncertain = False
            return True

    @staticmethod
    def unload_competing_llm(competing_config, *, embedding_instance_id=None, timeout=60, active_lease_check=None):
        """Unload ONLY the named competing conversation LLM; NEVER unload --all or Embedding."""
        if competing_config is None or not competing_config.instance_id:
            return dict(unloaded=False, reason='NO_COMPETING_CONFIG')
        if embedding_instance_id and competing_config.instance_id == embedding_instance_id:
            raise ValueError('EMBEDDING_INSTANCE_PROTECTED_FROM_EVICTION')
        if callable(active_lease_check) and active_lease_check(competing_config):
            return dict(unloaded=False, reason='ACTIVE_LEASE_IN_FLIGHT', instance_id=competing_config.instance_id)
        if competing_config.backend == 'omlx':
            from xcsoa_runtime.model_provider import omlx
            with _omlx_single_slot_lock, GLOBAL_OMLX_8000_SLOT_LOCK.acquire():
                return omlx.idempotent_unload(competing_config, timeout=timeout)
        if not competing_config.cli_path:
            return dict(unloaded=False, reason='CLI_UNAVAILABLE')
        from xcsoa_runtime.execution.isolated_subprocess import run_isolated_subprocess
        try:
            ps = run_isolated_subprocess(
                [competing_config.cli_path, 'ps', '--json'], subprocess_mod=subprocess,
                capture_output=True, text=True, timeout=10,
            )
            if ps.returncode != 0:
                return dict(unloaded=False, reason='LMS_PS_UNAVAILABLE')
            rows = json.loads(ps.stdout)
        except Exception:
            return dict(unloaded=False, reason='LMS_PS_FAILED')
        target_rows = [
            row for row in rows
            if isinstance(row, dict) and row.get('identifier') == competing_config.instance_id
        ]
        if not target_rows:
            return dict(unloaded=False, reason='ALREADY_UNLOADED')
        if any(row.get('status') != 'idle' or row.get('queued', 0) != 0 for row in target_rows):
            return dict(unloaded=False, reason='COMPETING_LLM_BUSY')
        # Exact instance_id unload only — strictly never bulk-unload all loaded models.
        proc = run_isolated_subprocess(
            [competing_config.cli_path, 'unload', competing_config.instance_id],
            subprocess_mod=subprocess, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=timeout,
        )
        return dict(
            unloaded=proc.returncode == 0,
            backend=competing_config.backend,
            instance_id=competing_config.instance_id,
            returncode=proc.returncode,
        )

    def _warm_identity(self, config, observation=None, definition=None):
        root = Path(config.model_root)
        pins = self._expected_model_pins or {}
        try:
            if str(root/'tokenizer.json') in pins:
                tokenizer = {name: pins[str(root/name)] for name in ('tokenizer.json','tokenizer_config.json')}
            elif str(root/'tiktoken.model') in pins:
                tokenizer = {name: pins[str(root/name)] for name in ('tiktoken.model','tokenizer_config.json')}
                if str(root/'tokenization_qwen4.py') in pins:
                    tokenizer['tokenization_qwen4.py'] = pins[str(root/'tokenization_qwen4.py')]
            else:
                raise KeyError(str(root/'tokenizer.json'))
            template = pins.get(str(root/'chat_template.jinja'))
            if template is None:
                embedded = json.loads((root/'tokenizer_config.json').read_text()).get('chat_template')
                if embedded:
                    template = _hash(embedded)
                elif str(root/'encoding_qwen4.py') in pins:
                    template = pins[str(root/'encoding_qwen4.py')]
                elif str(root/'tokenization_qwen4.py') in pins:
                    template = pins[str(root/'tokenization_qwen4.py')]
                else:
                    raise ValueError('PROFILE_TEMPLATE_UNOBSERVED')
            processor = {'input': 'text', 'tokenizer': tokenizer, 'template': template}
            kind = 'TEXT_ONLY'
            if config.vision_enabled and observation and definition is None:
                from xcsoa_runtime.model_provider.p3_model_admission import admit
                definition = admit(pins, config)['native_definition']
            supports_image = (config.vision_enabled and observation and definition
                and observation['model_metadata'].get('vision') is not False
                and definition.get('capabilities', {}).get('vision') is True
                and any(row.get('id') == config.instance_id for row in definition.get('loaded_instances', ())))
            if supports_image:
                image_pins = {name: pins[str(root/name)] for name in
                              ('processor_config.json','preprocessor_config.json') if str(root/name) in pins}
                if not image_pins:
                    raise ValueError('VISION_PROCESSOR_IDENTITY_UNOBSERVED')
                kind = 'STATIC_IMAGE_VISION'
                processor = dict(kind=kind, files=image_pins, tokenizer=tokenizer, template=template)
            if config.configured_role == 'VISION' and not supports_image:
                raise ValueError('VISION_PROCESSOR_IDENTITY_UNOBSERVED')
            return dict(model_identity_sha256=pins[str(root/'config.json')],
                        tokenizer_identity_sha256=_hash(tokenizer), template_identity_sha256=template,
                        processor_identity_sha256=_hash(processor), processor_kind=kind)
        except KeyError:
            raise ValueError('PROFILE_MODEL_IDENTITY_UNOBSERVED') from None

    def observe_warm_profile(self, config, role, *, wait_seconds=0.0, stop_event=None, on_wait=None, **owners):
        """Observe a running instance. The backend generation stays unknown."""
        if config.configured_role != role:
            raise ValueError('PROFILE_ROLE_UNQUALIFIED')
        if config.backend == 'omlx':
            _, _, obs, identity = self._observe_configured(config)
        else:
            state = native.read_existing_instance_state(config=config)
            obs = native.validate_native_instance_observation(state)
            identity = self._warm_identity(config, obs)
        expectation = ProfileExpectation(config=config, role=role, qualified_roles=(role,),
            instance_ref=obs['instance_ref'], backend_generation=None,
            **identity, **owners)
        result = self.ensure_ready(
            profile_expectation=expectation,
            wait_seconds=wait_seconds,
            stop_event=stop_event,
            on_wait=on_wait,
        )
        if result['status'] != 'READY':
            raise ValueError(result['status'])
        return expectation, result['profile_binding']

    def _observe_configured(self, config, *, unloading=False):
        # This is the original CLI/REST + read-only RPC check used by warm
        # Work leases. Status may observe it but cannot mint a Work grant.
        from xcsoa_runtime.model_provider.p3_model_admission import admit
        admission = (admit(self._expected_model_pins, config, require_compute_resources=False) if unloading
                     else admit(self._expected_model_pins, config))
        if config.backend == 'omlx':
            state, obs = admission['native_state'], admission['native_observation']
            return admission, state, obs, self._warm_identity(config, obs, admission['native_definition'])
        state = native.read_existing_instance_state(config=config)
        obs = native.validate_native_instance_observation(state)
        metadata = obs['model_metadata']
        actual = next(row for row in admission['native_definition']['loaded_instances']
                      if row['id'] == config.instance_id)['config']
        if (metadata.get('modelKey', config.model_key) != config.model_key or
                metadata.get('architecture', config.model_type) != config.model_type or
                state['model'] != config.instance_id or
                state['context_length'] != actual['context_length'] or state['status'] != 'idle' or state['queued'] != 0):
            raise ValueError('PROFILE_INSTANCE_CHANGED')
        return admission, state, obs, self._warm_identity(config, obs, admission['native_definition'])

    def configured_readiness(self, config):
        current = _load_residency(self.lease_path)
        if current and current['phase'] not in _RESIDENCY_TERMINAL:
            raise RuntimeError('MODEL_LOAD_RECONCILIATION_REQUIRED')
        if config.configured_role is None or self.load_uncertain:
            raise ValueError('CONFIGURED_RESIDENCY_POLICY_REQUIRED')
        _, state, obs, _ = self._observe_configured(config)
        # A real observation at this point only, never a lease or generation ID.
        return dict(status='READY', role=config.configured_role, model_key=config.model_key,
                    model_alias=config.instance_id, instance_ref=obs['instance_ref'],
                    endpoint=dict(host=config.api_host, port=config.api_port),
                    context_capacity=min(config.context_length, state['context_length']),
                    output_capacity=config.max_output_tokens, observed_at=obs['observed_at'],
                    observation_ref=obs['observation_ref'], rpc_receipts=state['rpc_receipts'],
                    backend_generation=None, scope='POINT_IN_TIME_BACKEND_OBSERVATION')

    def _warm_health(self, expectation):
        config = expectation.config
        try:
            admission, state, obs, identity = self._observe_configured(config)
            if obs['instance_ref'] != expectation.instance_ref:
                raise ValueError('PROFILE_INSTANCE_CHANGED')
            if any(getattr(expectation,key) != value for key,value in identity.items()):
                raise ValueError('PROFILE_COMPONENT_MISMATCH')
            effective = admission['loaded'][0]
            stamp = obs['observed_at']
            # This Work selects one observed instance for its authorized lifetime.
            # Acquire and first HTTP write both re-observe it. Journal/CPU work
            # between these boundaries need not finish inside a smoke-test TTL.
            expires = expectation.absolute_deadline
            now = time.time()
            if expires <= now or self.load_uncertain:
                raise ValueError('PROFILE_OBSERVATION_EXPIRED')
            binding = ProfileBinding(schema=READY_PROFILE_SCHEMA, expectation_sha256=expectation.fingerprint,
                config_identity_sha256=config.fingerprint, expected_config_sha256=_hash(expectation.effective_config()),
                effective_config_sha256=_hash({k:effective.get(k) for k in (
                    'identifier','modelKey','indexedModelIdentifier','parallel','contextLength','architecture','quantization')}),
                role=expectation.role, model_key=config.model_key, alias=config.instance_id,
                instance_ref=obs['instance_ref'], backend_generation=None, **identity,
                context_capacity=min(config.context_length, state['context_length']), output_capacity=config.max_output_tokens,
                owner_binding_sha256=_hash(expectation.owner_binding()), observation_ref=obs['observation_ref'],
                observation_sha256=_hash(obs), observed_at=stamp, expires_at=expires)
            with self._profile_lock:
                until = min(time.monotonic() + expires-now, self._profile_deadlines[expectation.fingerprint])
                self._issued_profiles[binding] = (binding.reference, until)
            return dict(status='READY', profile_binding=binding, profile_ref=binding.reference,
                        readiness_scope='WARM_INSTANCE_REFERENCE', backend_generation=None)
        except (RuntimeError, ValueError, OSError) as exc:
            return dict(status=str(exc) if isinstance(exc, (RuntimeError,ValueError)) else 'MODEL_STATUS_UNAVAILABLE')

    def health(self, *, profile_expectation=None):
        expectation = self._profile_request(profile_expectation)
        if expectation is not None and expectation.config.configured_role:
            return self._warm_health(expectation)
        # Only the historical CLI health path reaches this point.
        model_key, instance, context_length = native.MODEL_DEFINITION, native.MODEL, native.CONTEXT_TOKENS
        result = dict(schema='C05_PROVIDER_HEALTH_V1', status='UNKNOWN',
            model=instance, model_key=model_key,
            endpoint='http://127.0.0.1:1234', observed_at=time.time(),
            resources=resource_snapshot(), instance=None, external_action_succeeded=False)
        try:
            model = native.LocalTextModel()
            # Reuse pinned metadata checks and existing admission, not CLI discovery.
            rows = model.request('GET', '/api/v1/models')['models']
            target = native.definition_target(rows)
            if expectation is not None:
                cfg = expectation.config
                # Actual fixed native metadata and the pinned config bytes must
                # agree with the declared model, independently of the supplied
                # expected/effective observation pair. Hashing a declaration is
                # not evidence that its dimensions describe the loaded model.
                if (_hash(target.get('quantization', {}).get('bits_per_weight')) != _hash(cfg.bits)
                        or target.get('selected_variant') != cfg.selected_variant):
                    raise RuntimeError('PROFILE_MODEL_IDENTITY_MISMATCH')
                pin = native.MODEL_FILE_PINS.get('config.json')
                if type(pin) is not str:
                    raise RuntimeError('PROFILE_MODEL_IDENTITY_UNOBSERVED')
                result['profile_disk_identity'] = verify_disk_identity(
                    cfg, strict=True, expected_config_sha256=pin)
            result.update(quantization_bits=target.get('quantization', {}).get('bits_per_weight'), resident_model_bytes='UNKNOWN')
            size = target.get('size_bytes')
            result['weight_file_bytes'] = size if type(size) is int and size > 0 else 'UNKNOWN'
            loaded = target.get('loaded_instances', [])
            other = [r for r in rows if r.get('key') != model_key
                     and r.get('loaded_instances')]
            if other:
                result['status'] = 'MODEL_LOAD_CONFLICT'
            elif not loaded:
                result['status'] = 'MODEL_NOT_LOADED'
            elif len(loaded) != 1 or loaded[0].get('id') != instance:
                result['status'] = 'MODEL_INSTANCE_MISMATCH'
            elif loaded[0].get('config', {}).get('context_length') != context_length or loaded[0].get('config', {}).get('parallel') != 1:
                result['status'] = 'MODEL_CONFIGURATION_MISMATCH'
            else:
                # Original ready() also checks context/parallel/template policy.
                model.ready(limits_profile=self.limits_profile)
                state = native.read_existing_instance_state()
                result['instance'] = state
                result['configured_context_length'] = state['context_length']
                result['full_context_capacity'] = 'NOT_PROVEN'
                result['status'] = ('READY' if state['status'] == 'idle' and state['queued'] == 0
                                    else 'MODEL_BUSY')
                if result['status'] == 'READY':
                    result['status'] = resource_admission(result['resources'], self.min_free_percent)
                if expectation is not None and result['status'] == 'READY':
                    try:
                        profile = self._issue_ready_profile(state, expectation)
                    except ValueError as exc:
                        allowed_profile = {'PROFILE_LOAD_UNKNOWN', 'INSTANCE_GENERATION_UNKNOWN',
                            'PROFILE_OBSERVATION_SCHEMA_UNSUPPORTED', 'PROFILE_INSTANCE_CHANGED',
                            'PROFILE_EFFECTIVE_CONFIG_MISMATCH', 'PROFILE_ROLE_UNQUALIFIED',
                            'PROFILE_COMPONENT_MISMATCH', 'PROFILE_CAPACITY_MISMATCH',
                            'PROFILE_OWNER_ELIGIBILITY_STALE', 'PROFILE_OBSERVATION_EXPIRED',
                            'PROFILE_DEADLINE_EXPIRED'}
                        result['status'] = str(exc) if str(exc) in allowed_profile else 'MODEL_HEALTH_UNVERIFIED'
                    else:
                        result.update(profile_binding=profile, profile_ref=profile.reference,
                                      readiness_scope='CURRENT_OBSERVATION_NOT_DISPATCH_OR_RETAINED_LEASE')
        except (native.ModelError, RuntimeError) as exc:
            # Only fixed internal codes; arbitrary backend/exception text is never returned.
            code = str(exc)
            allowed = {'MODEL_METADATA_DRIFT', 'MODEL_FILE_DRIFT', 'MODEL_TEMPLATE_DRIFT',
                'PROFILE_MODEL_IDENTITY_MISMATCH', 'PROFILE_MODEL_IDENTITY_UNOBSERVED',
                'MODEL_DISK_FAMILY_OR_ARCHITECTURE', 'MODEL_DISK_STRUCTURE',
                'MODEL_DISK_QUANTIZATION', 'MODEL_DISK_QUANT_OVERRIDES',
                'MODEL_DISK_EXACT_IDENTITY_MISMATCH', 'MODEL_BACKEND_MANIFEST_DRIFT',
                'MODEL_DEFINITION_MISSING', 'MODEL_NATIVE_CONTROL_MISSING', 'MODEL_NOT_LOADED',
                'MODEL_STATE_HELPER_CHANGED', 'MODEL_STATE_UNVERIFIED', 'MODEL_PERMISSION_DENIED',
                'MODEL_CONNECTION_REFUSED', 'MODEL_REQUEST_FAILED', 'MODEL_HTTP_FAILED'}
            result['status'] = ('MODEL_CONFIGURATION_CHANGED' if code == 'MODEL_NOT_LOADED'
                                else code if code in allowed else 'MODEL_HEALTH_UNVERIFIED')
        except Exception:
            result['status'] = 'MODEL_HEALTH_UNVERIFIED'
        return result

    def ensure_ready(self, *, allow_load=False, profile_expectation=None,
                     wait_seconds=0.0, stop_event=None, on_wait=None):
        if type(allow_load) is not bool:
            raise ValueError('EXPLICIT_LOAD_POLICY_REQUIRED')
        expectation = self._profile_request(profile_expectation)
        with self._lease_lock:
            borrow=self._retained_lease
            if borrow is not None and self._retained_state['phase']=='RELEASED':borrow=None
        with instance_lease(self.lease_path,borrow=borrow,wait_seconds=wait_seconds,
                            stop_event=stop_event,on_wait=on_wait):
            before = self.health(profile_expectation=expectation) if expectation is not None else self.health()
            receipt = dict(before=before, after=None, load_attempted=False,
                           load_outcome='NOT_ATTEMPTED', external_action_succeeded=False)
            if expectation is not None:
                # P022 has no durable load-admission writer. Strong mode keeps
                # existing warm reuse, but cannot promote an ACK/idle signal to
                # a terminal LoadOperation or silently retry unresolved work.
                receipt['status'] = ('PROFILE_LOAD_UNKNOWN' if self.load_uncertain else
                    'PROFILE_COLD_LOAD_QUALIFICATION_REQUIRED' if before['status'] == 'MODEL_NOT_LOADED'
                    else before['status'])
                if receipt['status'] == 'READY':
                    receipt['profile_binding'] = before['profile_binding']
                    receipt['profile_ref'] = before['profile_ref']
                return receipt
            if before['status'] != 'MODEL_NOT_LOADED' or not allow_load:
                if before['status'] == 'READY':
                    self.load_uncertain = False
                receipt['status'] = before['status']
                return receipt
            if self.load_uncertain:
                receipt['status'] = 'MODEL_LOAD_UNCONFIRMED'
                return receipt
            admission = resource_admission(before['resources'], self.min_free_percent)
            if admission != 'READY':
                receipt['status'] = admission
                return receipt
            # Health proved this exact installed/pinned definition and no other loaded
            # model. Never unload, download, install, restart, or use fuzzy selection.
            argv = [str(Path.home()/'.lmstudio/bin/lms'), 'load',
                native.MODEL_DEFINITION+'@5bit', '--identifier', native.MODEL,
                '--context-length', str(native.CONTEXT_TOKENS), '--parallel', '1']
            receipt.update(load_attempted=True, load_command=argv)
            try:
                from xcsoa_runtime.execution.isolated_subprocess import run_isolated_subprocess
                p = run_isolated_subprocess(argv, subprocess_mod=subprocess, stdin=subprocess.DEVNULL,
                                            capture_output=True, text=True, timeout=120)
                receipt['load_outcome'] = 'CLI_RETURNED' if p.returncode == 0 else 'CLI_FAILED'
                receipt['load_exit_code'] = p.returncode
            except (OSError, subprocess.SubprocessError):
                receipt['load_outcome'] = 'UNKNOWN'
            # A CLI success string is not readiness. Even a timeout may have loaded.
            self.load_uncertain = True
            after = self.health()
            receipt['after'] = after
            if after['status'] == 'READY':
                self.load_uncertain = False
                receipt['status'] = 'READY'
            else:
                receipt['status'] = 'MODEL_LOAD_UNCONFIRMED'
            return receipt


# The original resource writer checks its complete pure-reader implementation
# before first mutation. This is candidate source qualification, not H07 release
# or permission for an older binary to read the new crash-fence format.
LEASE_READERS=(
    NativeLifecycle._require_lease_readers,NativeLifecycle._lease_state,
    NativeLifecycle._lease_profile,NativeLifecycle._persist_lease,
    NativeLifecycle.acquire_ready_lease,NativeLifecycle._verify_ready_lease_owner,NativeLifecycle.verify_ready_lease,
    NativeLifecycle.refresh_ready_lease,NativeLifecycle.bind_lease_provider,
    NativeLifecycle.retain_lease_waiter,NativeLifecycle.cancel_lease_waiter,
    NativeLifecycle.mark_lease_submitted,NativeLifecycle.finish_ready_lease)
LEASE_FILE_READERS={fn.__name__:fn for fn in (_read_lease_record,_open_lease,_load_residency)}


# The assembly checks these original bound readers, including the issuer and
# pure receipt checker, before invoking any read-only metadata operation.
READY_PROFILE_READERS = (NativeLifecycle.acquire_ready_lease, NativeLifecycle._verify_ready_lease_owner,
    NativeLifecycle.verify_ready_lease,
    NativeLifecycle.refresh_ready_lease, NativeLifecycle.bind_lease_provider,
    NativeLifecycle.mark_lease_submitted, NativeLifecycle.finish_ready_lease,
    NativeLifecycle._profile_request, NativeLifecycle._issue_ready_profile,
    NativeLifecycle.verify_ready_profile, NativeLifecycle.require_ready_profile,
    NativeLifecycle.health, NativeLifecycle.ensure_ready)


@dataclass(frozen=True)
class Selection:
    route: str
    degraded: bool
    reason: str
    external_action_succeeded: bool = False


class StableSelection:
    """One host-owned task/topic session. Monotonic TTL; no global routing owner."""
    MODES = ('AUTO', 'FAST_LOCKED', 'PRO_LOCKED')

    def __init__(self, *, ttl_seconds=300, clock=time.monotonic):
        if type(ttl_seconds) not in (int, float) or not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise ValueError('SELECTION_TTL_INVALID')
        self.ttl = ttl_seconds
        self.clock = clock
        self.mode = 'AUTO'
        self.topic = None
        self.until = 0
        self.preferred = None

    @staticmethod
    def select_for_call(role, available_roles):
        """Apply the Work's requested role to the operator's configured profiles."""
        if role not in ('FAST', 'DEEP', 'VISION') or role not in available_roles:
            raise ValueError('REQUESTED_MODEL_ROLE_UNAVAILABLE')
        return Selection(role, False, 'CONFIGURED_WARM_MODEL')

    def lock(self, mode, topic):
        if mode not in self.MODES or type(topic) is not str or not topic:
            raise ValueError('SELECTION_POLICY_INVALID')
        self.mode, self.topic, self.until = mode, topic, self.clock()+self.ttl
        self.preferred = None

    def select(self, topic, *, deep_ready, fast_ready=False, fast_safe=False):
        if type(topic) is not str or not topic or any(type(v) is not bool for v in (deep_ready, fast_ready, fast_safe)):
            raise ValueError('SELECTION_INPUT_INVALID')
        now = self.clock()
        if topic != self.topic or now >= self.until:
            self.mode, self.topic, self.until, self.preferred = 'AUTO', topic, now+self.ttl, None
        if self.mode == 'PRO_LOCKED':
            return Selection('DEEP' if deep_ready else 'QUEUE', not deep_ready,
                             'PRO_LOCKED' if deep_ready else 'DEEP_UNAVAILABLE')
        if self.mode == 'FAST_LOCKED':
            ok = fast_ready and fast_safe
            return Selection('FAST' if ok else 'QUEUE', not ok,
                             'FAST_LOCKED' if ok else 'FAST_UNAVAILABLE_OR_UNSAFE')
        if self.preferred is None:
            self.preferred = 'DEEP' if deep_ready else 'FAST' if fast_ready and fast_safe else None
        if self.preferred == 'DEEP' and deep_ready:
            return Selection('DEEP', False, 'AUTO_STICKY')
        if fast_ready and fast_safe:
            self.preferred = 'FAST'
            return Selection('FAST', True, 'SAFE_FAST_FALLBACK')
        # AUTO stickiness applies while its preferred route remains usable.
        # Losing FAST must not hide an available DEEP route or imply no provider.
        if deep_ready:
            self.preferred = 'DEEP'
            return Selection('DEEP', False, 'AUTO_DEEP_RECOVERY')
        return Selection('QUEUE', True, 'NO_SAFE_LOCAL_PROVIDER')


class ManagedNativeProvider:
    """Opt-in same-port wrapper. Failed/unknown generation is never rerouted.

    A FAST/direct host path must explicitly consume StableSelection; this wrapper
    raises to the existing Controller HOLD handling when DEEP cannot be admitted.
    """
    def __init__(self, provider, lifecycle):
        if not callable(getattr(provider, 'generate', None)):
            raise ValueError('MODEL_PROVIDER_REQUIRED')
        self.provider, self.lifecycle = provider, lifecycle
        self.model_tested = getattr(provider, 'model_tested', False)
        self.synthetic_only = getattr(provider, 'synthetic_only', False)
        self.last_evidence = {}

    def generate(self, system, snapshot, stop_event, limit_seconds=110):
        self.last_evidence = dict(status='NOT_SUBMITTED', backend_started=False,
            actual_backend_calls=0, degraded=True, route='QUEUE', external_action_succeeded=False)
        if (type(limit_seconds) not in (int, float) or not math.isfinite(limit_seconds)
                or limit_seconds <= 0):
            raise RuntimeError('MODEL_PREFLIGHT_FAILED')
        started = time.monotonic()
        with instance_lease(self.lifecycle.lease_path):
            if stop_event.is_set():
                raise RuntimeError('MODEL_USER_STOP')
            health = self.lifecycle.health()
            self.last_evidence['health'] = health
            if health['status'] != 'READY':
                raise RuntimeError(health['status'])
            remaining = limit_seconds - (time.monotonic() - started)
            if stop_event.is_set():
                raise RuntimeError('MODEL_USER_STOP')
            if remaining <= 0:
                raise RuntimeError('MODEL_PHASE_TIMEOUT')
            try:
                return self.provider.generate(system, snapshot, stop_event, limit_seconds=remaining)
            finally:
                evidence = dict(getattr(self.provider, 'last_evidence', {}))
                self.last_evidence = dict(evidence, health=health, route='DEEP',
                    degraded=evidence.get('status') != 'SUCCESS', external_action_succeeded=False)
