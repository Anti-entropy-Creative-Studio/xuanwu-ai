"""Single W invocation; implementation artifacts convey no execution authority."""
import hashlib
import json
import os
import socket
import stat
import subprocess
from ci02_native_identity import NativeIdentity
from ci02_process_control import AUTHORITY_KEYS, canonical, prepare_receipt_fd
from ci02_runtime_gate import apply_policy, observe_identity, snapshot_pre_policy_modules
from ci02_source_binding import open_verified_source, require_digest, strict_json
from ci02_watchdog import Watchdog

PYTHON = '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9'
PYTHON_SHA256 = '271143990bc83af0fb2404a255038f5faafb96df1584ed7f085e5018c0f33ffb'
CWD = '/private/tmp/CAUSAL-PROBE-CI01-20261004-P01'
ENVIRONMENT = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'TZ': 'UTC', '__CF_USER_TEXT_ENCODING': '0x1F5:0x0:0x0'}
CONTROL_ROOT = CWD + '/control'
SIGNAL_PERMISSIONS = {'TERM_COORDINATOR', 'SIGKILL_COORDINATOR', 'TERM_DIRECT_CHILD', 'SIGKILL_DIRECT_CHILD'}


class LaunchBlocked(RuntimeError):
    pass


def _exact_keys(value, keys, label):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise LaunchBlocked(label + '_FIELDS')


def validate_authority(context):
    """Read authentic future authority bytes pinned by trusted-invoker FD4.

    A digest inside an untrusted authority file never authenticates that file.
    FD4 provenance is H01's trusted invocation, not a claim made by this code.
    """
    anchor = dict(context['bootstrap_receipt'])
    _exact_keys(anchor, {'schema', 'envelope_sha256', 'review_sha256', 'grant_sha256', 'receipt_sha256'}, 'INVOCATION')
    if anchor['schema'] != 'CI02_R2_TRUSTED_INVOCATION_V1':
        raise LaunchBlocked('INVOCATION_SCHEMA')
    for key in ('envelope_sha256', 'review_sha256', 'grant_sha256'):
        require_digest(anchor[key])
    envelope_wire = open_verified_source(context['envelope_path'], anchor['envelope_sha256'], 4194304)
    review_wire = open_verified_source(context['review_path'], anchor['review_sha256'])
    grant_wire = open_verified_source(context['grant_path'], anchor['grant_sha256'])
    envelope, review, grant = [strict_json(x) for x in (envelope_wire, review_wire, grant_wire)]
    _exact_keys(review, {'schema', 'campaign_id', 'envelope_sha256', 'contract_sha256',
                        'independent', 'approved_for_human_execution_decision', 'reviewer_id'}, 'REVIEW')
    if review['schema'] != 'CI02_R2_INDEPENDENT_REVIEW_V1' or review['independent'] is not True or review['approved_for_human_execution_decision'] is not True or not isinstance(review['reviewer_id'], str) or not review['reviewer_id']:
        raise LaunchBlocked('NEW_INDEPENDENT_REVIEW_REQUIRED')
    _exact_keys(grant, {'schema', 'campaign_id', 'envelope_sha256', 'review_sha256',
                       'contract_sha256', 'human_decision_sha256', 'human_grant_id',
                       'execution_authorized', 'campaign_count', 'retry_authorized', 'signal_permissions'}, 'GRANT')
    if grant['schema'] != 'CI02_R2_EXACT_EXECUTION_GRANT_V1' or grant['execution_authorized'] is not True or type(grant['campaign_count']) is not int or grant['campaign_count'] != 1 or grant['retry_authorized'] is not False or not isinstance(grant['human_grant_id'], str) or not grant['human_grant_id']:
        raise LaunchBlocked('FRESH_ONE_CAMPAIGN_GRANT_REQUIRED')
    if not isinstance(grant['signal_permissions'], list) or len(grant['signal_permissions']) != 4 or set(grant['signal_permissions']) != SIGNAL_PERMISSIONS:
        raise LaunchBlocked('EXACT_PARENT_TARGET_SIGNAL_SCOPE')
    for obj in (review, grant):
        for key in ('campaign_id', 'contract_sha256'):
            if obj[key] != context[key]:
                raise LaunchBlocked('AUTHORITY_CONTEXT:' + key)
        if obj['envelope_sha256'] != anchor['envelope_sha256']:
            raise LaunchBlocked('AUTHORITY_ENVELOPE')
    if grant['review_sha256'] != anchor['review_sha256'] or grant['human_decision_sha256'] != context['human_decision_sha256']:
        raise LaunchBlocked('GRANT_REVIEW_DECISION')
    static = envelope['authority_static']
    _exact_keys(static, set(AUTHORITY_KEYS) - {'envelope_sha256', 'review_sha256', 'grant_sha256'}, 'AUTHORITY_STATIC')
    for key, value in static.items():
        if value != context[key]:
            raise LaunchBlocked('ENVELOPE_STATIC_CONTEXT:' + key)
    own = envelope['roles']['W']
    if own['bundle_sha256'] != context['bundle_sha256'] or own['bootstrap_sha256'] != context['bootstrap_sha256'] or own['launch_argv'] != context['launch_argv']:
        raise LaunchBlocked('OWN_EXACT_PAYLOAD')
    for role, prefix in (('C', 'parent'), ('S', 'child')):
        record = envelope['roles'][role]
        if record['bundle_sha256'] != static[prefix + '_source_bundle_sha256'] or hashlib.sha256(canonical(record['launch_argv'])).hexdigest() != static[prefix + '_bootstrap_argv_sha256']:
            raise LaunchBlocked('DESCENDANT_EXACT_PAYLOAD')
    if context['python'] != PYTHON or context['interpreter_sha256'] != PYTHON_SHA256 or context['cwd'] != CWD or context['environment'] != ENVIRONMENT or context['control_root'] != CONTROL_ROOT:
        raise LaunchBlocked('FROZEN_INVOCATION')
    if os.getcwd() != CWD or dict(os.environ) != ENVIRONMENT:
        raise LaunchBlocked('ACTUAL_CWD_ENVIRONMENT')
    authority = dict(static, envelope_sha256=anchor['envelope_sha256'],
                     review_sha256=anchor['review_sha256'], grant_sha256=anchor['grant_sha256'])
    return envelope, authority, {'grant_id': grant['human_grant_id'],
                                'receipt_sha256': anchor['receipt_sha256']}


def make_parent_receipt(context, authority_digest, envelope_sha256, token):
    """Exact CI02D B01 160-byte receipt; no child authority in W."""
    uuid_bytes = bytes.fromhex(context['campaign_id'].replace('-', ''))
    if len(uuid_bytes) != 16 or len(token.words) != 8:
        raise LaunchBlocked('B01_IDENTITY_SHAPE')
    words = b''.join(int(x).to_bytes(4, 'big') for x in token.words)
    wire = (b'CI02DB01' + (1).to_bytes(2, 'big') + b'\x01\x00' +
            (160).to_bytes(4, 'big') + uuid_bytes + words + words +
            bytes.fromhex(require_digest(envelope_sha256)) + bytes.fromhex(require_digest(authority_digest)))
    if len(wire) != 160:
        raise LaunchBlocked('B01_LENGTH')
    return wire


class OwnedCoordinatorPopen(subprocess.Popen):
    """Only Watchdog._wait_once uses waitpid; no destructor/implicit polling."""
    def __del__(self):
        pass

    def _internal_poll(self, *args, **kwargs):
        raise LaunchBlocked('WATCHDOG_SOLE_REAPER')

    def _try_wait(self, *args, **kwargs):
        raise LaunchBlocked('WATCHDOG_SOLE_REAPER')


def reserve_once(context, authority, invocation):
    """Policy has already applied. Any collision/error retires this namespace."""
    os.mkdir(CONTROL_ROOT, 0o700)
    path = CONTROL_ROOT + '/ADMISSION.json'
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        wire = canonical({'campaign_id': context['campaign_id'], 'authority': authority,
                          'trusted_invocation': invocation, 'creation_state': 'RESERVED_NOT_STARTED',
                          'retry_allowed': False}) + b'\n'
        if os.write(fd, wire) != len(wire):
            raise LaunchBlocked('DURABLE_INTENT_SHORT_WRITE')
        os.fsync(fd)
    finally:
        os.close(fd)
    directory = os.open(CONTROL_ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _reserve_bundle(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4194304:
            raise LaunchBlocked('COORDINATOR_BUNDLE_TYPE_SIZE')
        os.dup2(fd, 3, inheritable=False)
    finally:
        if fd != 3:
            os.close(fd)
    os.lseek(3, 0, os.SEEK_SET)


def sanitize_descriptors():
    """Retain only reviewed source/context reservations and exact stdio sink."""
    maximum = os.sysconf('SC_OPEN_MAX')
    if type(maximum) is not int or not 5 <= maximum <= 1048576:
        raise LaunchBlocked('FD_BOUND_UNAVAILABLE')
    os.closerange(5, maximum)
    sink = os.open('/dev/null', os.O_RDWR | os.O_CLOEXEC)
    try:
        if not stat.S_ISCHR(os.fstat(sink).st_mode):
            raise LaunchBlocked('STDIO_SINK_TYPE')
        for target in (0, 1, 2):
            os.dup2(sink, target, inheritable=False)
        for target in (3, 4):
            os.set_inheritable(target, False)
    finally:
        if sink > 4:
            os.close(sink)
    return {'declared_retained_fds': [0, 1, 2, 3, 4], 'stdio_sink': '/dev/null',
            'closed_range': [5, maximum], 'inheritable_by_default': False,
            'initial_fd_set_basis': 'H01_TRUSTED_INVOKER_SUPPLIES_ONLY_DECLARED_FDS',
            'full_open_fd_census_performed': False,
            'soft_open_limit_claimed_as_hard_preexisting_fd_bound': False}


def seal_result(result):
    """Post-controller evidence only. No new control action or cleanup retry."""
    wire = canonical(result) + b'\n'
    if len(wire) > 1048576:
        raise LaunchBlocked('FINAL_CONTROL_EVIDENCE_BOUND')
    fd = os.open(CONTROL_ROOT + '/PROCESS_CLEANUP.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        if os.write(fd, wire) != len(wire):
            raise LaunchBlocked('FINAL_EVIDENCE_SHORT_WRITE')
    finally:
        os.close(fd)


def run(context):
    """Complete future entry. Missing authentic exact grant rejects before birth."""
    envelope, authority, invocation = validate_authority(context)
    context = dict(context, execution_grant_validated=True, authority_record=authority,
                   authority_digest=hashlib.sha256(canonical(authority)).hexdigest(),
                   envelope_sha256=authority['envelope_sha256'])
    context['bindings'] = dict(context.get('bindings', {}), **{k: authority[k] for k in ('envelope_sha256', 'review_sha256', 'grant_sha256')})
    context['descriptor_receipt'] = sanitize_descriptors()
    context['pre_policy_modules'] = snapshot_pre_policy_modules(context)
    native = NativeIdentity(execution_granted=True)
    context['policy_receipt'] = apply_policy(context, context['policy_bytes'])
    context['phase'] = 'post_policy'
    identity = observe_identity(context, native.lib)
    reserve_once(context, authority, invocation)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.setblocking(False)
    listener.bind(context['control_endpoint'])
    listener.listen(1)
    _reserve_bundle(context['parent_bundle_path'])
    token = native.self_token()
    receipt = make_parent_receipt(context, context['authority_digest'], authority['envelope_sha256'], token)
    context['coordinator_receipt_sha256'] = hashlib.sha256(receipt).hexdigest()
    prepare_receipt_fd(receipt, target=4)
    t0_ns = native.continuous_ns()
    result = {'campaign_launches': 'UNKNOWN', 'authorization_consumed': 'UNKNOWN',
              'retry_allowed': False, 't0_ns': t0_ns, 'W_identity': identity,
              'W_descriptors': context['descriptor_receipt'],
              'authority_digest': context['authority_digest']}
    try:
        coordinator = OwnedCoordinatorPopen(envelope['roles']['C']['launch_argv'], cwd=CWD,
                      env=dict(ENVIRONMENT), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL, close_fds=True, pass_fds=(3, 4))
    except BaseException as exc:
        result.update(terminal_state='START_AMBIGUOUS', error=type(exc).__name__)
        # No guessed PID, no second Popen, no inferred zero launch count.
    else:
        result.update(campaign_launches=1, authorization_consumed=True)
        owner = None
        try:
            # Retain the direct owner before any fallible descriptor restoration.
            owner = Watchdog(context, native, coordinator, listener, t0_ns, token)
            try:
                os.close(4)
                os.dup2(3, 4, inheritable=False)
            except BaseException as exc:
                owner.stop('RECEIPT_FD_RESTORE:' + type(exc).__name__)
            result.update(owner.run())
        except BaseException as exc:
            result.update(terminal_state='CONTROLLER_FAILURE_UNCONFIRMED',
                          error=type(exc).__name__, coordinator_PID=coordinator.pid,
                          coordinator_status='REAP_UNCONFIRMED',
                          evidence_incomplete=True,
                          controller_events=list(owner.events) if owner is not None else [],
                          coordinator_reap=owner.reap if owner is not None else None)
            if owner is not None and owner.reap is not None:
                result['coordinator_status'] = 'REAP_CONFIRMED'
            # Do not reconstruct authority, guess a signal target, or relaunch.
    finally:
        listener.close()
    seal_result(result)
    raise SystemExit(0 if result.get('terminal_state') == 'COMPLETED_REAP_CONFIRMED' else 2)


if __name__ == '__main__':
    raise SystemExit('USE_REVIEWED_RETAINED_BUNDLE_BOOTSTRAP_ONLY')
