"""R2 parent-only lifecycle. Import executes no process or native operation.

W owns C; C owns S. No signal lease transfer, nonchild reap, PID fallback,
reconnect or refunded attempt exists. Trusted bootstrap authenticates parents;
runtime observations and exact-buffer source admission precede causal work.
"""
import hashlib
import json
import os
import select
import signal
import socket
import stat

from ci02_native_identity import NativeIdentity, Token

NS = 1000000000
NORMAL_NS = 20 * NS
CLEANUP_NS = NS
TERM_NS = 250000000
KILL_OBSERVE_NS = 500000000
MAX_CONTROL_MESSAGE = 8192
MAX_CONTROL_EVENTS = 512
MAX_CHILD_RECEIPT = 1024
MAX_IDENTITY_BYTES = 131072
IDENTITY_CHUNK_BYTES = 2048
AUTHORITY_KEYS = frozenset((
    'campaign_id', 'envelope_sha256', 'contract_sha256', 'human_decision_sha256',
    'review_sha256', 'grant_sha256', 'launcher_sha256', 'watchdog_sha256',
    'watchdog_policy_sha256', 'coordinator_policy_sha256', 'child_policy_sha256',
    'runtime_profile_sha256', 'parent_source_bundle_sha256',
    'child_source_bundle_sha256', 'parent_bootstrap_argv_sha256',
    'child_bootstrap_argv_sha256', 'cwd', 'environment', 'control_root',
    'control_endpoint', 'child_endpoint'))
COMMON_KEYS = frozenset(('version', 'campaign_id', 'authority_digest',
                         'sender_role', 'seq', 'kind', 'generation'))
MESSAGE_FIELDS = {
    'AUTHORITY_RECORD': frozenset(('authority_record',)),
    'HELLO': frozenset(('pid', 'token_words', 'receipt_sha256')),
    'ADMISSION_ACK': frozenset(('pid', 'token_words', 'envelope_sha256')),
    'RUNTIME_READY': frozenset(('identity_digest', 'bindings_digest')),
    'READY_ACK': frozenset(('pid', 'token_words', 'identity_digest', 't0_ns', 'normal_deadline_ns')),
    'STOP': frozenset(('reason', 't_stop_ns', 'deadline_ns')),
    'COMPLETE': frozenset(),
    'CHILD_BIRTH_NOTICE': frozenset(('child_generation', 'pid', 'birth_attempt_ns', 'child_deadline_ns')),
    'CHILD_REAP_NOTICE': frozenset(('child_generation', 'pid', 'token_words', 'proof')),
    'CHILD_UNKNOWN_NOTICE': frozenset(('child_generation', 'pid', 'reason')),
    'IDENTITY_BEGIN': frozenset(('byte_count', 'chunk_count', 'identity_digest')),
    'IDENTITY_BEGIN_ACK': frozenset(('identity_digest',)),
    'IDENTITY_CHUNK': frozenset(('chunk_index', 'chunk_hex')),
    'IDENTITY_CHUNK_ACK': frozenset(('chunk_index',)),
    'IDENTITY_END': frozenset(('identity_digest',)),
    'IDENTITY_END_ACK': frozenset(('identity_digest',)),
}
CHILD_RECEIPT_KEYS = frozenset(('schema', 'campaign_id', 'envelope_sha256',
    'authority_digest', 'parent_token_words', 'role', 'generation', 't0_ns',
    'birth_attempt_ns', 'child_deadline_ns'))


class ControlError(RuntimeError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _hash(value):
    return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def _uint(value, maximum=0xffffffffffffffff):
    return type(value) is int and 0 <= value <= maximum


def _pid(value):
    return type(value) is int and 0 < value <= 0x7fffffff


def _uuid(value):
    if type(value) is not str or len(value) != 36:
        return False
    return all(c == '-' if i in (8, 13, 18, 23) else c in '0123456789abcdef'
               for i, c in enumerate(value))


def _pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ControlError('DUPLICATE_JSON_KEY')
        value[key] = item
    return value


def strict_json(wire):
    try:
        value = json.loads(wire.decode('ascii'), object_pairs_hook=_pairs,
                           parse_constant=lambda ignored: (_ for _ in ()).throw(ControlError('NONFINITE_JSON')))
        if canonical(value) != wire:
            raise ControlError('NONCANONICAL_JSON')
        return value
    except (UnicodeError, ValueError, TypeError) as exc:
        raise ControlError('INVALID_JSON') from exc


def control_deadline(t0_ns, t_stop_ns):
    if not _uint(t0_ns) or not _uint(t_stop_ns) or t_stop_ns < t0_ns:
        raise ControlError('CLOCK_OR_STOP_INVALID')
    result = min(t_stop_ns + CLEANUP_NS, t0_ns + NORMAL_NS + CLEANUP_NS)
    if not _uint(result):
        raise ControlError('CLOCK_OVERFLOW')
    return result


def terminal_wait_status(status):
    return _uint(status, 0xffffffff) and (os.WIFEXITED(status) or os.WIFSIGNALED(status))


def raw_reap_proof(pid, traces):
    """Existing sole wait trace only. Never derive reap from cached returncode."""
    for trace in traces:
        result = trace.get('result')
        if (trace.get('pid') == pid and trace.get('errno') is None
                and not trace.get('error') and not trace.get('synthetic', False)
                and isinstance(result, (list, tuple)) and len(result) == 2
                and result[0] == pid and terminal_wait_status(result[1])
                and _uint(trace.get('start')) and _uint(trace.get('finish'))
                and trace['finish'] >= trace['start']):
            return {'kernel_return_pid': pid, 'raw_wait_status': result[1],
                    'errno': None, 'success_origin': 'ACTUAL_KERNEL_WAIT_RETURN',
                    'wait_call_kind': 'EXISTING_POPEN_WAITER',
                    'source_owner_time_unmerged': {'start': trace['start'], 'finish': trace['finish']}}
    return None


def _proof(value, pid):
    if (type(value) is not dict or set(value) != {
            'kernel_return_pid', 'raw_wait_status', 'errno', 'success_origin',
            'wait_call_kind', 'source_owner_time_unmerged'}
            or value['kernel_return_pid'] != pid or value['errno'] is not None
            or value['success_origin'] != 'ACTUAL_KERNEL_WAIT_RETURN'
            or value['wait_call_kind'] != 'EXISTING_POPEN_WAITER'
            or not terminal_wait_status(value['raw_wait_status'])):
        raise ControlError('RAW_REAP_PROOF_INVALID')
    times = value['source_owner_time_unmerged']
    if (type(times) is not dict or set(times) != {'start', 'finish'}
            or not _uint(times['start']) or not _uint(times['finish'])
            or times['finish'] < times['start']):
        raise ControlError('RAW_REAP_TIME_INVALID')


class Instance:
    __slots__ = ('_values',)

    def __init__(self, campaign_id, role, pid, token_words, generation, parent_token_words):
        token, parent = Token(tuple(token_words)), Token(tuple(parent_token_words))
        if (not _uuid(campaign_id) or role not in ('C', 'S') or not _pid(pid) or pid != token.pid
                or type(generation) is not int
                or (role == 'C' and generation != 0)
                or (role == 'S' and (type(generation) is not int or not 1 <= generation <= 16))):
            raise ControlError('INSTANCE_INVALID')
        object.__setattr__(self, '_values', (campaign_id, role, pid, token.words, generation, parent.words))

    def __setattr__(self, name, value):
        raise AttributeError('Instance is immutable')

    def __delattr__(self, name):
        raise AttributeError('Instance is immutable')

    campaign_id = property(lambda self: self._values[0])
    role = property(lambda self: self._values[1])
    pid = property(lambda self: self._values[2])
    token_words = property(lambda self: self._values[3])
    generation = property(lambda self: self._values[4])
    parent_token_words = property(lambda self: self._values[5])

    def __eq__(self, other):
        return type(other) is Instance and self._values == other._values

    def __hash__(self):
        return hash(self._values)

    def wire(self):
        return {'campaign_id': self.campaign_id, 'role': self.role, 'pid': self.pid,
                'token_words': list(self.token_words), 'generation': self.generation,
                'parent_token_words': list(self.parent_token_words)}


class SignalSlot:
    def __init__(self):
        self.term_claimed_ns = self.term_result = self.term_completed_ns = None
        self.kill_claimed_ns = self.kill_result = self.kill_observation_until_ns = None
        self.reap_proven = False
        self.ownership_ambiguous = False

    def record(self):
        return {'term_claimed_ns': self.term_claimed_ns, 'term_result': self.term_result,
                'term_completed_ns': self.term_completed_ns, 'kill_claimed_ns': self.kill_claimed_ns,
                'kill_result': self.kill_result, 'kill_observation_until_ns': self.kill_observation_until_ns,
                'reap_proven': self.reap_proven, 'signal_identity_ambiguous': self.ownership_ambiguous}


def request_exact_signal(native, instance, owner_token, peer_fd, slot, name,
                         deadline_ns, execution_granted=False):
    """One parent's failure-only slot. Caller preserves direct unreaped pin."""
    if (execution_granted is not True or type(instance) is not Instance
            or type(owner_token) is not Token or instance.parent_token_words != owner_token.words
            or name not in ('SIGTERM', 'SIGKILL') or not _uint(deadline_ns)
            or slot.reap_proven or slot.ownership_ambiguous):
        raise ControlError('SIGNAL_AUTHORITY_UNAVAILABLE')
    now = native.continuous_ns()
    if now >= deadline_ns:
        raise ControlError('CONTROL_DEADLINE_EXCEEDED')
    token = Token(instance.token_words)
    if not native.same_live_instance(token, peer_fd):
        slot.ownership_ambiguous = True
        raise ControlError('SAME_LIVE_INSTANCE_UNCONFIRMED')
    now = native.continuous_ns()
    if now >= deadline_ns:
        raise ControlError('CONTROL_DEADLINE_EXCEEDED')
    if name == 'SIGTERM':
        if slot.term_claimed_ns is not None:
            raise ControlError('TERM_SLOT_ALREADY_CONSUMED')
        slot.term_claimed_ns = now
        native_signal = signal.SIGTERM
    else:
        if (slot.kill_claimed_ns is not None or slot.term_result != 0
                or slot.term_completed_ns is None or now < slot.term_completed_ns + TERM_NS):
            raise ControlError('KILL_ORDER_OR_SLOT_FORBIDDEN')
        slot.kill_claimed_ns = now
        slot.kill_observation_until_ns = min(now + KILL_OBSERVE_NS, deadline_ns)
        native_signal = signal.SIGKILL
    try:
        result = native.exact_signal(token, native_signal, peer_fd, deadline_ns=deadline_ns)
        completed = native.continuous_ns()
    except BaseException:
        slot.ownership_ambiguous = True
        raise
    if type(result) is not int:
        slot.ownership_ambiguous = True
        raise ControlError('SIGNAL_RESULT_AMBIGUOUS')
    if name == 'SIGTERM':
        slot.term_result, slot.term_completed_ns = result, completed
    else:
        slot.kill_result = result
    if result != 0:
        slot.ownership_ambiguous = True
    return {'signal': name, 'signal_sent': result == 0, 'native_result': result,
            'request_claimed_ns': now, 'request_completed_ns': completed,
            'meaning': 'REQUEST_ACCEPTANCE_ONLY_NOT_EXIT_OR_REAP'}


def _message_valid(message):
    if type(message) is not dict or message.get('kind') not in MESSAGE_FIELDS:
        raise ControlError('CONTROL_KIND_INVALID')
    if set(message) != COMMON_KEYS | MESSAGE_FIELDS[message['kind']]:
        raise ControlError('CONTROL_SCHEMA_MISMATCH')
    if (type(message['version']) is not int or message['version'] != 1
            or not _uuid(message['campaign_id']) or not _hash(message['authority_digest'])
            or message['sender_role'] not in ('W', 'C', 'S')
            or type(message['seq']) is not int or not 1 <= message['seq'] <= MAX_CONTROL_EVENTS
            or type(message['generation']) is not int or not 0 <= message['generation'] <= 16):
        raise ControlError('CONTROL_COMMON_FIELDS_INVALID')
    for key in MESSAGE_FIELDS[message['kind']]:
        value = message[key]
        if key.endswith('_sha256') or key.endswith('_digest'):
            if not _hash(value):
                raise ControlError('CONTROL_DIGEST_INVALID')
        elif key == 'pid' and not _pid(value):
            raise ControlError('CONTROL_PID_INVALID')
        elif key == 'token_words':
            if type(value) is not list:
                raise ControlError('CONTROL_TOKEN_INVALID')
            Token(tuple(value))
            if message.get('pid') != value[5]:
                raise ControlError('CONTROL_TOKEN_PID_MISMATCH')
        elif key.endswith('_ns') and not _uint(value):
            raise ControlError('CONTROL_TIME_INVALID')
        elif key == 'child_generation' and (type(value) is not int or not 1 <= value <= 16):
            raise ControlError('CONTROL_CHILD_GENERATION_INVALID')
        elif key == 'byte_count' and (type(value) is not int or not 1 <= value <= MAX_IDENTITY_BYTES):
            raise ControlError('IDENTITY_BYTE_BOUND')
        elif key == 'chunk_count' and (type(value) is not int or not 1 <= value <= 64):
            raise ControlError('IDENTITY_CHUNK_COUNT_BOUND')
        elif key == 'chunk_index' and (type(value) is not int or not 0 <= value < 64):
            raise ControlError('IDENTITY_CHUNK_INDEX_BOUND')
        elif key == 'chunk_hex' and (type(value) is not str or not 2 <= len(value) <= 4096
                                     or len(value) % 2 or any(c not in '0123456789abcdef' for c in value)):
            raise ControlError('IDENTITY_CHUNK_ENCODING_INVALID')
        elif key == 'reason' and (type(value) is not str or not 1 <= len(value) <= 200):
            raise ControlError('CONTROL_REASON_INVALID')
        elif key == 'proof':
            _proof(value, message['pid'])
        elif key == 'authority_record' and (type(value) is not dict or set(value) != AUTHORITY_KEYS):
            raise ControlError('AUTHORITY_SCHEMA_INVALID')


class ControlChannel:
    """Canonical bounded framing; a failed/partial send permanently poisons it."""
    def __init__(self, sock, campaign_id, authority_digest, local_role, peer_role, generation=0):
        if (not _uuid(campaign_id) or not _hash(authority_digest)
                or local_role not in ('W', 'C', 'S') or peer_role not in ('W', 'C', 'S')
                or (local_role, peer_role) not in (('W', 'C'), ('C', 'W'), ('C', 'S'), ('S', 'C'))
                or type(generation) is not int or not 0 <= generation <= 16
                or ('W' in (local_role, peer_role) and generation != 0)
                or ('S' in (local_role, peer_role) and generation == 0)):
            raise ControlError('CHANNEL_CONTEXT_INVALID')
        self.sock = sock
        sock.setblocking(False)
        self.campaign_id, self.authority_digest = campaign_id, authority_digest
        self.local_role, self.peer_role, self.generation = local_role, peer_role, generation
        self.buffer = b''
        self.poisoned = False
        self.send_count = self.recv_count = 0

    def send(self, kind, **fields):
        if self.poisoned or self.send_count >= MAX_CONTROL_EVENTS:
            raise ControlError('CONTROL_UNAVAILABLE')
        message = dict(version=1, campaign_id=self.campaign_id,
                       authority_digest=self.authority_digest, sender_role=self.local_role,
                       seq=self.send_count + 1, kind=kind, generation=self.generation, **fields)
        _message_valid(message)
        wire = canonical(message) + b'\n'
        if len(wire) > MAX_CONTROL_MESSAGE:
            self.poisoned = True
            raise ControlError('CONTROL_MESSAGE_BOUND')
        self.send_count += 1
        try:
            sent = self.sock.send(wire)
        except (BlockingIOError, OSError) as exc:
            self.poisoned = True
            raise ControlError('CONTROL_SEND_FAILED') from exc
        if sent != len(wire):
            self.poisoned = True
            raise ControlError('CONTROL_PARTIAL_WRITE')

    def drain(self):
        if self.poisoned:
            raise ControlError('CONTROL_POISONED')
        try:
            data = self.sock.recv(MAX_CONTROL_MESSAGE + 1)
        except BlockingIOError:
            data = None
        except OSError as exc:
            self.poisoned = True
            raise ControlError('CONTROL_READ_FAILED') from exc
        if data == b'':
            self.poisoned = True
            raise ControlError('CONTROL_PEER_EOF')
        if data:
            self.buffer += data
        messages = []
        try:
            while b'\n' in self.buffer:
                row, self.buffer = self.buffer.split(b'\n', 1)
                if len(row) + 1 > MAX_CONTROL_MESSAGE or self.recv_count >= MAX_CONTROL_EVENTS:
                    raise ControlError('CONTROL_RECEIVE_BOUND')
                message = strict_json(row)
                _message_valid(message)
                if (message['campaign_id'] != self.campaign_id
                        or message['authority_digest'] != self.authority_digest
                        or message['sender_role'] != self.peer_role
                        or message['generation'] != self.generation
                        or message['seq'] != self.recv_count + 1):
                    raise ControlError('CONTROL_PEER_SEQUENCE_CONTEXT_MISMATCH')
                self.recv_count += 1
                messages.append(message)
            if len(self.buffer) >= MAX_CONTROL_MESSAGE:
                raise ControlError('CONTROL_PARTIAL_FRAME_BOUND')
        except BaseException:
            self.poisoned = True
            raise
        return messages


def prepare_receipt_fd(wire, target=4):
    """Prefill one fresh anonymous pipe and replace a reserved FD collision-safely.

    The caller's bootstrap has kept FD4 reserved with a harmless FD3 duplicate.
    The returned read end is noninheritable except the one explicit pass_fds.
    """
    if type(wire) is not bytes or not 0 < len(wire) <= MAX_CHILD_RECEIPT or target != 4:
        raise ControlError('RECEIPT_WIRE_INVALID')
    if not stat.S_ISREG(os.fstat(target).st_mode):
        raise ControlError('RECEIPT_FD_NOT_RESERVED_REGULAR_SOURCE')
    read_fd, write_fd = os.pipe()
    try:
        os.set_inheritable(read_fd, False)
        os.set_inheritable(write_fd, False)
        os.set_blocking(write_fd, False)
        os.set_blocking(read_fd, False)
        if os.fpathconf(write_fd, 'PC_PIPE_BUF') < len(wire):
            raise ControlError('RECEIPT_PIPE_ATOMIC_BOUND')
        if os.write(write_fd, wire) != len(wire):
            raise ControlError('RECEIPT_PREFILL_FAILED')
        os.close(write_fd)
        write_fd = None
        os.dup2(read_fd, target, inheritable=False)
    finally:
        if write_fd is not None:
            os.close(write_fd)
        if read_fd != target:
            os.close(read_fd)
    return target


def encode_child_receipt(receipt):
    """Fixed 152-byte C-to-S frame, below the inherited PIPE_BUF lower bound."""
    if type(receipt) is not dict or set(receipt) != CHILD_RECEIPT_KEYS:
        raise ControlError('CHILD_RECEIPT_SCHEMA_INVALID')
    if (receipt['schema'] != 'CI02_R2_CHILD_RECEIPT_V1' or receipt['role'] != 'child'
            or not _uuid(receipt['campaign_id']) or not _hash(receipt['envelope_sha256'])
            or not _hash(receipt['authority_digest']) or type(receipt['generation']) is not int
            or not 1 <= receipt['generation'] <= 16
            or any(not _uint(receipt[k]) for k in ('t0_ns', 'birth_attempt_ns', 'child_deadline_ns'))
            or receipt['birth_attempt_ns'] < receipt['t0_ns']
            or receipt['child_deadline_ns'] != min(receipt['birth_attempt_ns'] + 3 * NS,
                                                  receipt['t0_ns'] + NORMAL_NS)):
        raise ControlError('CHILD_RECEIPT_FIELDS_INVALID')
    token = Token(tuple(receipt['parent_token_words']))
    return (b'CI02R2S1' + (1).to_bytes(2, 'big') + bytes((2, receipt['generation']))
            + (152).to_bytes(4, 'big') + bytes.fromhex(receipt['campaign_id'].replace('-', ''))
            + b''.join(word.to_bytes(4, 'big') for word in token.words)
            + bytes.fromhex(receipt['envelope_sha256']) + bytes.fromhex(receipt['authority_digest'])
            + b''.join(receipt[key].to_bytes(8, 'big') for key in ('t0_ns', 'birth_attempt_ns', 'child_deadline_ns')))


def _identity_frame(channel, native, deadline_ns, expected, on_stop=None):
    while native.continuous_ns() < deadline_ns:
        messages = channel.drain()
        if messages:
            for message in messages:
                if message['kind'] == 'STOP':
                    # drain already authenticated role/context/sequence. Preserve
                    # the owner's earlier valid STOP before aborting transfer.
                    if on_stop is not None:
                        on_stop(message)
                    raise ControlError('IDENTITY_TRANSFER_PEER_STOP')
            if len(messages) != 1 or messages[0]['kind'] != expected:
                raise ControlError('IDENTITY_TRANSFER_STATE_MISMATCH')
            if native.continuous_ns() >= deadline_ns:
                raise ControlError('IDENTITY_TRANSFER_DEADLINE')
            return messages[0]
        remaining = (deadline_ns - native.continuous_ns()) / NS
        if remaining > 0:
            select.select([channel.sock], [], [], min(remaining, 0.005))
    raise ControlError('IDENTITY_TRANSFER_DEADLINE')


def receive_identity_observation(channel, native, deadline_ns, first_message=None, on_stop=None):
    """Bounded in-memory admission evidence. No disk work or timeout reset."""
    begin = first_message if first_message is not None else _identity_frame(channel, native, deadline_ns, 'IDENTITY_BEGIN', on_stop)
    if begin.get('kind') == 'STOP':
        if on_stop is not None:
            on_stop(begin)
        raise ControlError('IDENTITY_TRANSFER_PEER_STOP')
    if begin.get('kind') != 'IDENTITY_BEGIN' or native.continuous_ns() >= deadline_ns:
        raise ControlError('IDENTITY_BEGIN_STATE_OR_DEADLINE')
    _message_valid(begin)
    size, count, expected = begin['byte_count'], begin['chunk_count'], begin['identity_digest']
    if count != (size + IDENTITY_CHUNK_BYTES - 1) // IDENTITY_CHUNK_BYTES:
        raise ControlError('IDENTITY_CHUNK_COUNT_MISMATCH')
    channel.send('IDENTITY_BEGIN_ACK', identity_digest=expected)
    pieces = []
    for index in range(count):
        message = _identity_frame(channel, native, deadline_ns, 'IDENTITY_CHUNK', on_stop)
        piece = bytes.fromhex(message['chunk_hex'])
        needed = min(IDENTITY_CHUNK_BYTES, size - index * IDENTITY_CHUNK_BYTES)
        if message['chunk_index'] != index or len(piece) != needed:
            raise ControlError('IDENTITY_CHUNK_SEQUENCE_OR_SIZE')
        pieces.append(piece)
        channel.send('IDENTITY_CHUNK_ACK', chunk_index=index)
    end = _identity_frame(channel, native, deadline_ns, 'IDENTITY_END', on_stop)
    wire = b''.join(pieces)
    if (len(wire) != size or hashlib.sha256(wire).hexdigest() != expected
            or end['identity_digest'] != expected):
        raise ControlError('IDENTITY_BODY_DIGEST_MISMATCH')
    observed = strict_json(wire)
    if type(observed) is not dict:
        raise ControlError('IDENTITY_BODY_OBJECT_REQUIRED')
    channel.send('IDENTITY_END_ACK', identity_digest=expected)
    return {'identity_digest': expected, 'observed': observed, 'bytes': size}


def validate_authority(record, receipt, context):
    if type(record) is not dict or set(record) != AUTHORITY_KEYS:
        raise ControlError('AUTHORITY_SCHEMA_INVALID')
    for key in AUTHORITY_KEYS:
        if key.endswith('_sha256') and not _hash(record[key]):
            raise ControlError('AUTHORITY_DIGEST_INVALID')
    if (not _uuid(record['campaign_id'])
            or record['campaign_id'] != receipt['campaign_id']
            or record['envelope_sha256'] != receipt['envelope_sha256']
            or digest(record) != receipt['authority_digest']):
        raise ControlError('AUTHORITY_RECEIPT_MISMATCH')
    for key in ('campaign_id', 'cwd', 'environment', 'control_root', 'control_endpoint', 'child_endpoint'):
        if key not in context or record[key] != context[key]:
            raise ControlError('AUTHORITY_STATIC_CONTEXT_MISMATCH')
    for key in ('contract_sha256', 'human_decision_sha256', 'runtime_profile_sha256'):
        if context.get('bindings', {}).get(key) != record[key]:
            raise ControlError('AUTHORITY_STATIC_BINDING_MISMATCH')
    role = {'parent': 'C', 'child': 'S'}.get(context['role'], context['role'])
    prefix = 'parent' if role == 'C' else 'child'
    if (context.get('bundle_sha256') != record[prefix + '_source_bundle_sha256']
            or digest(context.get('launch_argv')) != record[prefix + '_bootstrap_argv_sha256']):
        raise ControlError('AUTHORITY_EXECUTED_PAYLOAD_MISMATCH')
    return record


def expected_gate_bindings(base_bindings, authority, role, launch_argv):
    """Resolve loader-added values after bundle construction; no hash cycle."""
    if role not in ('C', 'S') or type(base_bindings) is not dict or not launch_argv:
        raise ControlError('PEER_GATE_BINDINGS_UNAVAILABLE')
    prefix = 'parent' if role == 'C' else 'child'
    resolved = dict(base_bindings)
    resolved['source_bundle_sha256'] = authority[prefix + '_source_bundle_sha256']
    resolved['bootstrap_sha256'] = hashlib.sha256(launch_argv[-1].encode('utf-8')).hexdigest()
    for key in ('envelope_sha256', 'review_sha256', 'grant_sha256'):
        resolved[key] = authority[key]
    return resolved


class Session:
    """C or S endpoint. C's cleanup never depends on sending a W receipt."""
    @classmethod
    def from_bootstrap(cls, context):
        role = {'parent': 'C', 'child': 'S'}.get(context.get('role'), context.get('role'))
        receipt = context.get('bootstrap_receipt')
        if (role not in ('C', 'S') or type(receipt) is not dict
                or not _uuid(receipt.get('campaign_id'))
                or receipt['campaign_id'] != context.get('campaign_id')
                or not _hash(receipt.get('receipt_sha256'))
                or not _hash(receipt.get('envelope_sha256'))
                or not _hash(receipt.get('authority_digest'))
                or {'parent': 'C', 'child': 'S'}.get(receipt.get('role'), receipt.get('role')) != role):
            raise ControlError('TRUSTED_BOOTSTRAP_RECEIPT_REQUIRED')
        parent_token = Token(tuple(receipt.get('parent_token_words', ())))
        if os.getppid() != parent_token.pid:
            raise ControlError('BOOTSTRAP_DIRECT_PARENT_MISMATCH')
        generation = receipt.get('generation')
        if (type(generation) is not int or (role == 'C' and generation != 0)
                or (role == 'S' and not 1 <= generation <= 16)):
            raise ControlError('BOOTSTRAP_GENERATION_INVALID')
        if role == 'C' and Token(tuple(receipt.get('watchdog_token_words', ()))) != parent_token:
            raise ControlError('BOOTSTRAP_W_IDENTITY_MISMATCH')
        if role == 'S':
            if (context.get('timer_armed') is not True
                    or context.get('timer_deadline_ns') != receipt.get('child_deadline_ns')
                    or not _uint(receipt.get('t0_ns')) or not _uint(receipt.get('birth_attempt_ns'))
                    or receipt['birth_attempt_ns'] < receipt['t0_ns']
                    or receipt.get('child_deadline_ns') != min(receipt['birth_attempt_ns'] + 3 * NS,
                                                             receipt['t0_ns'] + NORMAL_NS)):
                raise ControlError('CHILD_NONRENEWABLE_TIMER_UNBOUND')
        # Only self/peer/clock acquisition is allowed before authentic authority.
        # Its origin is the trusted direct-spawn inherited receipt, not a boolean
        # supplied by an unauthenticated named socket.
        native = NativeIdentity(execution_granted=True)
        session = cls(context, role, receipt, native, parent_token)
        try:
            if native.peer_token(session.channel.sock.fileno()) != parent_token:
                raise ControlError('EXACT_PARENT_PEER_MISMATCH')
            authority_message = session._await(session.channel, 'AUTHORITY_RECORD', session._admission_limit)
            authority = validate_authority(authority_message['authority_record'], receipt, context)
            session.authority = authority
            context['authority_record'] = authority
            context['bindings'] = dict(context['bindings'])
            for key in ('envelope_sha256', 'review_sha256', 'grant_sha256'):
                context['bindings'][key] = authority[key]
            session.envelope_sha256 = authority['envelope_sha256']
            session.channel.send('HELLO', pid=session.token.pid, token_words=list(session.token.words),
                                 receipt_sha256=receipt['receipt_sha256'])
            ack = session._await(session.channel, 'ADMISSION_ACK', session._admission_limit)
            if (ack['pid'] != session.token.pid or tuple(ack['token_words']) != session.token.words
                    or ack['envelope_sha256'] != session.envelope_sha256):
                raise ControlError('EXACT_ADMISSION_ACK_MISMATCH')
            session.runtime_execution_grant_validated = True
            context['execution_grant_validated'] = True
            return session
        except BaseException:
            session.channel.sock.close()
            raise

    def __init__(self, context, role, receipt, native, parent_token):
        self.context, self.role, self.receipt = context, role, receipt
        self.native, self.parent_token = native, parent_token
        self.token = native.self_token()
        self.campaign = receipt['campaign_id']
        self.envelope_sha256 = receipt['envelope_sha256']
        self.authority = None
        self.runtime_execution_grant_validated = False
        self.accepted = self.stopped = self.completed = False
        self.active = self.child_instance = self.child_channel = self.child_listener = None
        self.child_slot = None
        self.generation = receipt['generation'] if role == 'S' else None
        self.birth_count = 0
        self.pending = None
        self.retired = {}
        self.reap_proofs = {}
        self.events = []
        self.flags = set()
        self.t_stop_ns = None
        self.t0_ns = receipt['t0_ns'] if role == 'S' else None
        self.normal_deadline_ns = self.t0_ns + NORMAL_NS if role == 'S' else None
        self.control_deadline_ns = self.normal_deadline_ns
        now = native.continuous_ns()
        self._admission_limit = now + 500000000
        if role == 'S':
            self._admission_limit = min(self._admission_limit, receipt['child_deadline_ns'])
        if now >= self._admission_limit:
            raise ControlError('BOOTSTRAP_DEADLINE_EXPIRED')
        endpoint = context['control_endpoint'] if role == 'C' else context['child_endpoint']
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.set_inheritable(False)
        sock.setblocking(False)
        try:
            try:
                sock.connect(endpoint)
            except BlockingIOError:
                remaining = (self._admission_limit - native.continuous_ns()) / NS
                if remaining <= 0 or not select.select([], [sock], [], remaining)[1]:
                    raise ControlError('PARENT_CONNECT_DEADLINE')
                if sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) != 0:
                    raise ControlError('PARENT_CONNECT_FAILED')
            self.channel = ControlChannel(sock, self.campaign, receipt['authority_digest'],
                                          role, 'W' if role == 'C' else 'C', receipt['generation'])
        except BaseException:
            sock.close()
            raise

    def _record(self, kind, **fields):
        if len(self.events) >= MAX_CONTROL_EVENTS:
            self.flags.add('EVIDENCE_INTEGRITY_UNCONFIRMED')
            self._latch_stop('CONTROL_EVENT_BOUND')
            return
        self.events.append(dict(kind=kind, owner_continuous_ns=self.native.continuous_ns(), **fields))

    def _latch_stop(self, reason, peer_stop_ns=None, peer_deadline_ns=None):
        now = self.native.continuous_ns()
        self.stopped = True
        if self.t0_ns is None:
            self.flags.add('ADMISSION_INCOMPLETE')
            return
        if self.t_stop_ns is None:
            self.t_stop_ns = max(self.t0_ns, now)
            self.control_deadline_ns = control_deadline(self.t0_ns, self.t_stop_ns)
        if peer_stop_ns is not None:
            if (not _uint(peer_stop_ns) or not self.t0_ns <= peer_stop_ns <= now
                    or not _uint(peer_deadline_ns)
                    or peer_deadline_ns < self.t0_ns
                    or peer_deadline_ns > control_deadline(self.t0_ns, peer_stop_ns)):
                self.flags.add('INVALID_PEER_STOP')
                raise ControlError('PEER_STOP_TIME_INVALID')
            self.control_deadline_ns = min(self.control_deadline_ns, peer_deadline_ns)

    def _await(self, channel, expected, limit):
        while self.native.continuous_ns() < self._limit(limit):
            messages = channel.drain()
            if messages:
                if len(messages) != 1:
                    raise ControlError('UNEXPECTED_COALESCED_CONTROL_STATE')
                message = messages[0]
                if message['kind'] == 'STOP':
                    self._latch_stop(message['reason'], message['t_stop_ns'], message['deadline_ns'])
                    raise ControlError('PARENT_SAFETY_STOP')
                if message['kind'] != expected:
                    raise ControlError('CONTROL_STATE_TRANSITION_FORBIDDEN')
                return message
            remaining = (self._limit(limit) - self.native.continuous_ns()) / NS
            if remaining > 0:
                select.select([channel.sock], [], [], min(remaining, 0.005))
        self._latch_stop('CONTROL_ACK_TIMEOUT')
        raise ControlError('CONTROL_ACK_TIMEOUT')

    def _limit(self, requested):
        if self.control_deadline_ns is not None:
            requested = min(requested, self.control_deadline_ns)
        if self.role == 'S':
            requested = min(requested, self.receipt['child_deadline_ns'])
        return requested

    def _local_identity(self, identity):
        if (type(identity) is not dict or identity.get('accepted') is not True
                or {'parent': 'C', 'child': 'S'}.get(identity.get('role'), identity.get('role')) != self.role
                or not _hash(identity.get('identity_digest'))
                or identity.get('bindings_digest') != digest(self.context['bindings'])):
            raise ControlError('LOCAL_RUNTIME_SOURCE_GATE_NOT_ACCEPTED')
        return {'identity_digest': identity['identity_digest'], 'bindings_digest': identity['bindings_digest']}

    def _runtime_ready(self, identity):
        compact = self._local_identity(identity)
        limit = self._limit(self.native.continuous_ns() + 500000000)
        observed = identity.get('observed')
        if type(observed) is not dict:
            raise ControlError('FULL_IDENTITY_EVIDENCE_REQUIRED')
        wire = canonical(observed)
        if not 1 <= len(wire) <= MAX_IDENTITY_BYTES or hashlib.sha256(wire).hexdigest() != compact['identity_digest']:
            raise ControlError('IDENTITY_EVIDENCE_BOUND_OR_DIGEST')
        count = (len(wire) + IDENTITY_CHUNK_BYTES - 1) // IDENTITY_CHUNK_BYTES
        self.channel.send('IDENTITY_BEGIN', byte_count=len(wire), chunk_count=count,
                          identity_digest=compact['identity_digest'])
        ack = self._await(self.channel, 'IDENTITY_BEGIN_ACK', limit)
        if ack['identity_digest'] != compact['identity_digest']:
            raise ControlError('IDENTITY_BEGIN_ACK_MISMATCH')
        for index in range(count):
            if self.native.continuous_ns() >= limit:
                raise ControlError('IDENTITY_TRANSFER_DEADLINE')
            piece = wire[index * IDENTITY_CHUNK_BYTES:(index + 1) * IDENTITY_CHUNK_BYTES]
            self.channel.send('IDENTITY_CHUNK', chunk_index=index, chunk_hex=piece.hex())
            ack = self._await(self.channel, 'IDENTITY_CHUNK_ACK', limit)
            if ack['chunk_index'] != index:
                raise ControlError('IDENTITY_CHUNK_ACK_MISMATCH')
        self.channel.send('IDENTITY_END', identity_digest=compact['identity_digest'])
        ack = self._await(self.channel, 'IDENTITY_END_ACK', limit)
        if ack['identity_digest'] != compact['identity_digest']:
            raise ControlError('IDENTITY_END_ACK_MISMATCH')
        self.channel.send('RUNTIME_READY', **compact)
        ack = self._await(self.channel, 'READY_ACK', limit)
        now = self.native.continuous_ns()
        if (ack['pid'] != self.token.pid or tuple(ack['token_words']) != self.token.words
                or ack['identity_digest'] != compact['identity_digest']
                or ack['t0_ns'] > now or ack['normal_deadline_ns'] != ack['t0_ns'] + NORMAL_NS
                or now >= self._limit(ack['normal_deadline_ns'])):
            raise ControlError('READY_ACK_IDENTITY_OR_TIME_MISMATCH')
        if self.role == 'S' and ack['t0_ns'] != self.receipt['t0_ns']:
            raise ControlError('CHILD_CAMPAIGN_TIME_MISMATCH')
        self.t0_ns, self.normal_deadline_ns = ack['t0_ns'], ack['normal_deadline_ns']
        self.control_deadline_ns = self.normal_deadline_ns
        self.accepted = True
        return ack

    def await_parent_gate(self, identity):
        if self.role != 'C' or self.accepted:
            raise ControlError('COORDINATOR_GATE_STATE_INVALID')
        ack = self._runtime_ready(identity)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.set_inheritable(False)
        listener.setblocking(False)
        try:
            listener.bind(self.context['child_endpoint'])
            listener.listen(1)
        except BaseException:
            listener.close()
            self._latch_stop('CHILD_LISTENER_UNAVAILABLE')
            raise
        self.child_listener = listener
        return ack

    def await_pre_release(self, identity):
        if self.role != 'S' or self.accepted:
            raise ControlError('CHILD_GATE_STATE_INVALID')
        if self.native.continuous_ns() >= self.receipt['child_deadline_ns']:
            raise ControlError('CHILD_TIMEOUT_BEFORE_RELEASE')
        return self._runtime_ready(identity)

    def _observe_parent_control(self):
        try:
            messages = self.channel.drain()
            for message in messages:
                if message['kind'] != 'STOP':
                    raise ControlError('POST_ADMISSION_PARENT_MESSAGE_FORBIDDEN')
                self._latch_stop(message['reason'], message['t_stop_ns'], message['deadline_ns'])
            if messages:
                raise ControlError('PARENT_SAFETY_STOP')
            if not self.native.same_live_instance(self.parent_token, self.channel.sock.fileno()):
                raise ControlError('PARENT_LIFETIME_UNCONFIRMED')
        except BaseException:
            self._latch_stop('PARENT_CONTROL_UNAVAILABLE')
            raise

    def _notice(self, kind, **fields):
        """No independent cleanup operation depends on this best-effort receipt."""
        try:
            self.channel.send(kind, **fields)
            return True
        except BaseException:
            self.flags.add('EVIDENCE_INTEGRITY_UNCONFIRMED')
            self._latch_stop('PARENT_NOTICE_FAILED')
            return False

    def create_child(self, argv, cwd, env, pass_fds=(), popen_class=None):
        if (self.role != 'C' or not self.accepted or self.stopped or self.completed
                or self.active is not None or self.pending is not None or self.birth_count >= 16
                or self.child_listener is None or popen_class is None):
            raise ControlError('CHILD_BIRTH_NOT_ADMITTED')
        if (list(argv) != self.context['child_argv'] or cwd != self.context['cwd']
                or env != self.context['environment'] or tuple(pass_fds) != (3,)):
            raise ControlError('FIXED_CHILD_EXEC_MISMATCH')
        self._observe_parent_control()
        birth = self.native.continuous_ns()
        if birth >= self.normal_deadline_ns:
            self._latch_stop('NORMAL_DEADLINE_EXCEEDED')
            raise ControlError('NORMAL_DEADLINE_EXCEEDED')
        self.birth_count += 1  # Consumed before pipe/birth; never refunded.
        self.generation = self.birth_count
        receipt = dict(schema='CI02_R2_CHILD_RECEIPT_V1', campaign_id=self.campaign,
                       envelope_sha256=self.envelope_sha256,
                       authority_digest=self.receipt['authority_digest'],
                       parent_token_words=list(self.token.words), role='child',
                       generation=self.generation, t0_ns=self.t0_ns, birth_attempt_ns=birth,
                       child_deadline_ns=min(birth + 3 * NS, self.normal_deadline_ns))
        wire = encode_child_receipt(receipt)
        self.pending = {'receipt': receipt, 'receipt_sha256': hashlib.sha256(wire).hexdigest(),
                        'pid': None, 'state': 'BIRTH_PENDING'}
        try:
            prepare_receipt_fd(wire, 4)
            if self.native.continuous_ns() >= receipt['child_deadline_ns']:
                raise ControlError('CHILD_DEADLINE_BEFORE_BIRTH')
            p = popen_class(argv, cwd=cwd, env=env, stdin=-1, stdout=-1, stderr=-3,
                            close_fds=True, pass_fds=(3, 4), bufsize=0)
            self.active = p
            self.pending['pid'] = p.pid
            self._record('CHILD_BIRTH', generation=self.generation, pid=p.pid,
                         birth_attempt_ns=birth, child_deadline_ns=receipt['child_deadline_ns'])
        except BaseException:
            self.flags.add('START_AMBIGUOUS')
            self._latch_stop('CHILD_BIRTH_INCOMPLETE')
            raise
        finally:
            os.dup2(3, 4, inheritable=False)  # Close creator's receipt read reference; restore reservation.
        # A failed notice latches STOP, but return the already-created Popen so
        # the caller retains the sole normal wait/cleanup handle.
        self._notice('CHILD_BIRTH_NOTICE', child_generation=self.generation, pid=p.pid,
                     birth_attempt_ns=birth, child_deadline_ns=receipt['child_deadline_ns'])
        return p

    def register_child(self, p, identity_receipt=None):
        if (p is not self.active or self.pending is None or self.pending['pid'] != p.pid
                or self.stopped or self.child_instance is not None):
            raise ControlError('CHILD_REGISTRATION_STATE_INVALID')
        limit = min(self.native.continuous_ns() + 500000000,
                    self.pending['receipt']['child_deadline_ns'], self.normal_deadline_ns)
        child = None
        try:
            while self.native.continuous_ns() < limit:
                self._observe_parent_control()
                try:
                    sock, unused = self.child_listener.accept()
                    break
                except BlockingIOError:
                    remaining = (limit - self.native.continuous_ns()) / NS
                    if remaining > 0:
                        select.select([self.child_listener], [], [], min(remaining, 0.005))
            else:
                raise ControlError('CHILD_CONNECT_TIMEOUT')
            sock.set_inheritable(False)
            child = ControlChannel(sock, self.campaign, self.receipt['authority_digest'], 'C', 'S', self.generation)
            peer = self.native.peer_token(sock.fileno())
            if peer.pid != p.pid or p.returncode is not None:
                raise ControlError('CHILD_NOT_EXACT_UNREAPED_BIRTH')
            child.send('AUTHORITY_RECORD', authority_record=self.authority)
            hello = self._await(child, 'HELLO', limit)
            if (hello['pid'] != p.pid or tuple(hello['token_words']) != peer.words
                    or hello['receipt_sha256'] != self.pending['receipt_sha256']):
                raise ControlError('CHILD_HELLO_ORIGIN_MISMATCH')
            child.send('ADMISSION_ACK', pid=p.pid, token_words=list(peer.words), envelope_sha256=self.envelope_sha256)
            observed_receipt = receive_identity_observation(child, self.native, limit)
            ready = self._await(child, 'RUNTIME_READY', limit)
            expected_bindings = expected_gate_bindings(self.context['child_bindings'], self.authority,
                                                       'S', self.context['child_argv'])
            if (ready['bindings_digest'] != digest(expected_bindings)
                    or ready['identity_digest'] != observed_receipt['identity_digest']):
                raise ControlError('CHILD_GATE_BINDINGS_MISMATCH')
            if (self.native.peer_token(sock.fileno()) != peer or not self.native.same_live_instance(peer, sock.fileno())
                    or self.native.continuous_ns() >= limit):
                raise ControlError('CHILD_LIVE_ACCEPTANCE_UNCONFIRMED')
            self.child_instance = Instance(self.campaign, 'S', p.pid, peer.words,
                                           self.generation, self.token.words)
            self.child_slot = SignalSlot()
            self.child_channel = child
            self.pending['state'] = 'REGISTERED_HELD'
            child.send('READY_ACK', pid=p.pid, token_words=list(peer.words),
                       identity_digest=ready['identity_digest'], t0_ns=self.t0_ns,
                       normal_deadline_ns=self.normal_deadline_ns)
            p._ci02_registration = {'generation': self.generation, 'pid': p.pid,
                                    'token_words': list(peer.words), 'identity_digest': ready['identity_digest'],
                                    'observed': observed_receipt['observed']}
            self._record('CHILD_LOCAL_ADMISSION', generation=self.generation, pid=p.pid,
                         token_words=list(peer.words), identity_digest=ready['identity_digest'],
                         observed_bytes=observed_receipt['bytes'])
            return p._ci02_registration
        except BaseException:
            self._latch_stop('CHILD_ADMISSION_FAILED')
            if child is not None and self.child_channel is not child:
                child.sock.close()
            raise

    def ensure_causal_authority(self, p, phase):
        if (self.role != 'C' or p is not self.active or not self.accepted or self.stopped
                or self.completed or self.child_instance is None
                or not getattr(p, '_ci02_registration', None)
                or phase not in ('HELD_CONTROL', 'EXIT_SAMPLE', 'GO', 'NORMAL_EXIT_RELEASE')):
            raise ControlError('NO_CAUSAL_AUTHORITY')
        if self.native.continuous_ns() >= min(self.normal_deadline_ns, self.pending['receipt']['child_deadline_ns']):
            self._latch_stop('NORMAL_OR_CHILD_DEADLINE')
            raise ControlError('NORMAL_OR_CHILD_DEADLINE')
        self._observe_parent_control()
        return True

    def assert_wait_allowed(self, p):
        """Time/owner guard only; no process query in native-to-poll bracket."""
        deadline = self.control_deadline_ns
        if deadline is not None and self.child_slot is not None and self.child_slot.kill_observation_until_ns is not None:
            deadline = min(deadline, self.child_slot.kill_observation_until_ns)
        if (self.role != 'C' or p is not self.active or deadline is None
                or self.native.continuous_ns() >= deadline):
            raise ControlError('OWNED_WAIT_DEADLINE_OR_OWNER')

    def bounded_wait_seconds(self, requested):
        if type(requested) not in (int, float) or not 0 <= requested <= 1 or self.control_deadline_ns is None:
            raise ControlError('WAIT_BOUND_UNAVAILABLE')
        deadline = self.control_deadline_ns
        if self.child_slot is not None and self.child_slot.kill_observation_until_ns is not None:
            deadline = min(deadline, self.child_slot.kill_observation_until_ns)
        return min(float(requested), max(0, deadline - self.native.continuous_ns()) / NS)

    def request_signal(self, p, name):
        if self.role != 'C' or p is not self.active or name not in ('SIGTERM', 'SIGKILL'):
            raise ControlError('FORBIDDEN_SIGNAL_TARGET_OR_KIND')
        self._latch_stop('CHILD_CLEANUP')
        if self.child_instance is None or self.child_channel is None or self.child_slot is None:
            self.flags.add('OWNERSHIP_AMBIGUOUS')
            raise ControlError('UNREGISTERED_CHILD_SIGNAL_FORBIDDEN')
        if p.returncode is not None:
            raise ControlError('TERMINAL_OR_SYNTHETIC_RETURN_SIGNAL_FORBIDDEN')
        # The W channel is intentionally not touched here: independent C cleanup.
        self._record('OWNED_CHILD_SIGNAL_INTENT', generation=self.generation, pid=p.pid, signal=name)
        try:
            result = request_exact_signal(self.native, self.child_instance, self.token,
                                          self.child_channel.sock.fileno(), self.child_slot,
                                          name, self.control_deadline_ns,
                                          execution_granted=self.runtime_execution_grant_validated)
        except BaseException as exc:
            self.flags.add('SIGNAL_RESULT_OR_IDENTITY_UNCONFIRMED')
            self._record('OWNED_CHILD_SIGNAL_UNCONFIRMED', generation=self.generation, pid=p.pid,
                         error=type(exc).__name__, slot=self.child_slot.record())
            raise
        self._record('OWNED_CHILD_SIGNAL', generation=self.generation, pid=p.pid,
                     slot=self.child_slot.record(), **result)
        return result

    def commit_reap(self, p, raw_wait_trace, returncode):
        if self.role != 'C' or p is not self.active:
            raise ControlError('CURRENT_OWNED_CHILD_REQUIRED')
        proof = raw_reap_proof(p.pid, raw_wait_trace) or self.reap_proofs.get(self.generation)
        if proof is None:
            self.flags.add('REAP_UNCONFIRMED')
            self._latch_stop('REAP_UNCONFIRMED')
            self._notice('CHILD_UNKNOWN_NOTICE', child_generation=self.generation, pid=p.pid, reason='REAP_UNCONFIRMED')
            raise ControlError('REAP_UNCONFIRMED')
        self.reap_proofs[self.generation] = proof
        instance = self.child_instance
        record = {'generation': self.generation, 'pid': p.pid, 'proof': proof,
                  'instance': instance.wire() if instance is not None else None,
                  'retirement': 'PROVEN_REAP'}
        self.retired[self.generation] = record
        if self.child_slot is not None:
            self.child_slot.reap_proven = True
        self._record('SOLE_PARENT_RAW_REAP', generation=self.generation, pid=p.pid, proof=proof)
        if instance is not None:
            self._notice('CHILD_REAP_NOTICE', child_generation=self.generation, pid=p.pid,
                         token_words=list(instance.token_words), proof=proof)
        else:
            self._notice('CHILD_UNKNOWN_NOTICE', child_generation=self.generation, pid=p.pid,
                         reason='PROVEN_RAW_REAP_BEFORE_IDENTITY_ADMISSION')
        if self.child_channel is not None:
            self.child_channel.sock.close()
        self.active = self.child_instance = self.child_channel = self.child_slot = self.pending = None
        self.generation = None
        return proof

    def stop(self, reason):
        self._latch_stop(str(reason)[:200] or 'PROBE_STOP')
        if self.t_stop_ns is not None and not self.channel.poisoned:
            self._notice('STOP', reason=str(reason)[:200] or 'PROBE_STOP',
                         t_stop_ns=self.t_stop_ns, deadline_ns=self.control_deadline_ns)
        return {'stopped': True, 'deadline_ns': self.control_deadline_ns, 'flags': sorted(self.flags)}

    def complete(self):
        if (self.role != 'C' or self.active is not None or self.pending is not None
                or self.stopped or self.completed or not self.accepted
                or self.native.continuous_ns() >= self.normal_deadline_ns):
            raise ControlError('COMPLETION_UNRESOLVED')
        self._observe_parent_control()
        self.channel.send('COMPLETE')
        self.completed = True
        if self.child_listener is not None:
            self.child_listener.close()
