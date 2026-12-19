"""W controls/reaps its sole coordinator only; no synthetic-child authority."""
import os
import select
from ci02_process_control import (ControlChannel, ControlError, Instance, SignalSlot,
                                  digest, request_exact_signal, raw_reap_proof,
                                  receive_identity_observation)


class Watchdog:
    def __init__(self, context, native, coordinator, listener, t0_ns, own_token):
        self.context = context
        self.native = native
        self.coordinator = coordinator
        self.listener = listener
        self.t0_ns = t0_ns
        self.normal_deadline_ns = t0_ns + 20000000000
        self.hard_deadline_ns = t0_ns + 21000000000
        self.own_token = own_token
        self.socket = None
        self.channel = None
        self.peer_token = None
        self.instance = None
        self.signal_slot = SignalSlot()
        self.state = 'AWAIT_CONNECTION'
        self.stop_ns = None
        self.deadline_ns = self.hard_deadline_ns
        self.reason = None
        self.completed_message = False
        self.reap = None
        self.exitcode = None
        self.events = []
        self.wait_trace = []
        self.channel_revoked = False
        self.evidence_incomplete = False
        self.wait_ownership_ambiguous = False
        self.coordinator_observation = None
        self.identity_receive_deadline_ns = None

    def record(self, kind, **fields):
        # Never disk I/O in controller path. Overflow is terminal evidence loss.
        if len(self.events) >= 512:
            self.evidence_incomplete = True
            if self.stop_ns is None:
                self.stop_ns = self.native.continuous_ns()
                self.deadline_ns = min(self.stop_ns + 1000000000, self.hard_deadline_ns)
                self.reason = 'CONTROL_EVENT_CAP'
            return
        self.events.append(dict(kind=kind, owner_continuous_ns=self.native.continuous_ns(), **fields))

    def stop(self, reason, supplied_stop_ns=None, supplied_deadline_ns=None):
        if self.stop_ns is not None:
            previous = (self.stop_ns, self.deadline_ns)
            if supplied_stop_ns is not None and supplied_stop_ns < self.stop_ns:
                self.stop_ns = supplied_stop_ns
                self.deadline_ns = min(self.deadline_ns, supplied_stop_ns + 1000000000)
            if supplied_deadline_ns is not None:
                self.deadline_ns = min(self.deadline_ns, supplied_deadline_ns)
            if previous != (self.stop_ns, self.deadline_ns):
                self.record('STOP_DEADLINE_TIGHTENED', t_stop_ns=self.stop_ns, deadline_ns=self.deadline_ns)
            return
        now = self.native.continuous_ns()
        self.stop_ns = now if supplied_stop_ns is None else min(now, supplied_stop_ns)
        self.deadline_ns = min(self.stop_ns + 1000000000, self.hard_deadline_ns)
        if supplied_deadline_ns is not None:
            self.deadline_ns = min(self.deadline_ns, supplied_deadline_ns)
        self.reason = reason
        self.record('STOP', reason=reason, t_stop_ns=self.stop_ns, deadline_ns=self.deadline_ns)
        if self.channel is not None and not self.channel_revoked and self.native.continuous_ns() < self.deadline_ns:
            try:
                self.channel.send('STOP', reason=reason, t_stop_ns=self.stop_ns, deadline_ns=self.deadline_ns)
            except BaseException as exc:
                self.channel_revoked = True
                self.record('STOP_SEND_UNCONFIRMED', error=type(exc).__name__)

    def _accept_once(self):
        if self.stop_ns is not None or self.native.continuous_ns() >= self.normal_deadline_ns:
            raise ControlError('NO_NEW_ADMISSION_AFTER_STOP')
        connection, unused = self.listener.accept()
        connection.setblocking(False)
        self.socket = connection
        token = self.native.peer_token(connection.fileno())
        if token.pid != self.coordinator.pid or self.reap is not None or not self.native.same_live_instance(token, connection.fileno()):
            raise ControlError('W_DIRECT_COORDINATOR_PEER')
        self.peer_token = token
        self.channel = ControlChannel(connection, self.context['campaign_id'],
                                      self.context['authority_digest'], 'W', 'C', generation=0)
        self.listener.close()  # No reconnect or second accepted peer.
        self.channel.send('AUTHORITY_RECORD', authority_record=self.context['authority_record'])
        self.state = 'AWAIT_HELLO'
        self.record('C_CHANNEL_KERNEL_IDENTITY', pid=token.pid, token_words=list(token.words))

    def _message(self, message):
        kind = message['kind']
        if self.stop_ns is None and self.native.continuous_ns() >= self.normal_deadline_ns:
            self.stop('NORMAL_DEADLINE')
        if kind == 'STOP':
            supplied = message['t_stop_ns']
            deadline = message['deadline_ns']
            if type(supplied) is not int or not self.t0_ns <= supplied <= self.native.continuous_ns() or type(deadline) is not int or not self.t0_ns <= deadline <= min(supplied + 1000000000, self.hard_deadline_ns):
                raise ControlError('C_STOP_DEADLINE')
            self.stop(message['reason'], supplied, deadline)
            return
        if self.stop_ns is not None:
            if kind in ('CHILD_REAP_NOTICE', 'CHILD_UNKNOWN_NOTICE'):
                self.record('C_CHILD_EVIDENCE_ONLY', notice=message)
                return
            raise ControlError('C_MESSAGE_AFTER_STOP')
        if self.state == 'AWAIT_HELLO' and kind == 'HELLO':
            if message['pid'] != self.coordinator.pid or message['token_words'] != list(self.peer_token.words) or message['receipt_sha256'] != self.context['coordinator_receipt_sha256']:
                raise ControlError('C_HELLO_IDENTITY')
            if self.reap is not None or not self.native.same_live_instance(self.peer_token, self.socket.fileno()):
                raise ControlError('C_HELLO_INSTANCE_NOT_LIVE')
            # Direct birth + post-exec kernel peer + exact inherited receipt
            # establish a containment target, never causal/runtime admission.
            # W is already admitted; a later C gate stall must not erase W's
            # authority over its own authenticated, unreaped direct process.
            self.instance = Instance(self.context['campaign_id'], 'C', self.coordinator.pid,
                                     tuple(self.peer_token.words), 0, tuple(self.own_token.words))
            self.channel.send('ADMISSION_ACK', pid=self.coordinator.pid,
                              token_words=list(self.peer_token.words),
                              envelope_sha256=self.context['envelope_sha256'])
            self.state = 'AWAIT_RUNTIME'
            self.record('C_BOOTSTRAP_ACCEPTED', receipt_sha256=message['receipt_sha256'])
            return
        if self.state == 'AWAIT_RUNTIME' and kind == 'IDENTITY_BEGIN':
            if self.coordinator_observation is not None or self.identity_receive_deadline_ns is not None:
                raise ControlError('C_DUPLICATE_IDENTITY_BODY')
            self.identity_receive_deadline_ns = min(self.native.continuous_ns() + 500000000,
                                                    self.normal_deadline_ns)
            self.record('C_IDENTITY_TRANSFER_BEGIN', bytes=message['byte_count'],
                        chunk_count=message['chunk_count'], identity_digest=message['identity_digest'],
                        deadline_ns=self.identity_receive_deadline_ns)
            try:
                self.coordinator_observation = receive_identity_observation(
                    self.channel, self.native, self.identity_receive_deadline_ns,
                    first_message=message, on_stop=self._message)
            except BaseException:
                self.evidence_incomplete = True
                self.record('C_IDENTITY_BODY_INCOMPLETE')
                raise
            self.record('C_IDENTITY_BODY_RETAINED', bytes=self.coordinator_observation['bytes'],
                        identity_digest=self.coordinator_observation['identity_digest'])
            return
        if self.state == 'AWAIT_RUNTIME' and kind == 'RUNTIME_READY':
            authority = self.context['authority_record']
            expected = dict(self.context['coordinator_bindings'], **{k: authority[k] for k in ('envelope_sha256', 'review_sha256', 'grant_sha256')})
            if message['bindings_digest'] != digest(expected):
                raise ControlError('C_RUNTIME_BINDINGS')
            observed_digest = message['identity_digest']
            if not isinstance(observed_digest, str) or len(observed_digest) != 64 or any(c not in '0123456789abcdef' for c in observed_digest):
                raise ControlError('C_RUNTIME_DIGEST')
            if self.coordinator_observation is None or self.coordinator_observation['identity_digest'] != observed_digest:
                raise ControlError('C_OBSERVED_BODY_REQUIRED')
            observed = self.coordinator_observation['observed']
            if observed.get('role') != 'C' or observed.get('bindings') != expected:
                raise ControlError('C_OBSERVED_BODY_CONTEXT')
            if not self.native.same_live_instance(self.peer_token, self.socket.fileno()):
                raise ControlError('C_RUNTIME_PEER_CHANGED')
            if self.instance is None:
                raise ControlError('C_RUNTIME_WITHOUT_AUTHENTICATED_INSTANCE')
            self.channel.send('READY_ACK', pid=self.coordinator.pid,
                              token_words=list(self.peer_token.words), identity_digest=observed_digest,
                              t0_ns=self.t0_ns, normal_deadline_ns=self.normal_deadline_ns)
            self.state = 'RUNNING'
            self.record('C_RUNTIME_ACCEPTED', identity_digest=observed_digest)
            return
        if self.state == 'RUNNING' and kind in ('CHILD_BIRTH_NOTICE', 'CHILD_REAP_NOTICE', 'CHILD_UNKNOWN_NOTICE'):
            # Reporting creates no W registry, child signal slot, or child wait.
            self.record('C_CHILD_EVIDENCE_ONLY', notice=message)
            return
        if self.state == 'RUNNING' and kind == 'COMPLETE':
            self.completed_message = True
            self.state = 'AWAIT_C_REAP'
            self.record('C_COMPLETE_MESSAGE')
            return
        raise ControlError('C_UNEXPECTED_MESSAGE:' + kind)

    def _wait_once(self):
        if self.reap is not None or self.wait_ownership_ambiguous:
            return
        start = self.native.continuous_ns()
        limit = self.deadline_ns if self.stop_ns is not None else self.hard_deadline_ns
        if self.signal_slot.kill_observation_until_ns is not None:
            limit = min(limit, self.signal_slot.kill_observation_until_ns)
        if start >= limit:
            return
        try:
            pid, status = os.waitpid(self.coordinator.pid, os.WNOHANG)
        except OSError as exc:
            self.record('C_WAIT_ERROR', errno=exc.errno, error=type(exc).__name__)
            self.signal_slot.ownership_ambiguous = True
            self.wait_ownership_ambiguous = True
            self.stop('C_WAIT_OWNERSHIP_UNKNOWN')
            return
        if pid == 0:
            return
        trace = {'start': start, 'finish': self.native.continuous_ns(),
                 'pid': self.coordinator.pid, 'options': os.WNOHANG,
                 'result': [pid, status]}
        self.wait_trace.append(trace)
        proof = raw_reap_proof(self.coordinator.pid, self.wait_trace)
        if proof is None:
            self.signal_slot.ownership_ambiguous = True
            self.wait_ownership_ambiguous = True
            self.stop('C_RAW_WAIT_NOT_TERMINAL')
            return
        self.reap = proof
        self.reap['wait_call_kind'] = 'WATCHDOG_DIRECT_WAITPID'
        self.signal_slot.reap_proven = True
        self.exitcode = os.waitstatus_to_exitcode(status)
        self.coordinator.returncode = self.exitcode
        self.record('C_REAP_CONFIRMED', proof=proof, returncode=self.exitcode)
        # COMPLETE may already be queued when raw wait becomes terminal. Drain
        # only this accepted channel before interpreting message absence.
        self._drain_available()
        if not self.completed_message or self.exitcode != 0:
            self.stop('C_EXIT_WITHOUT_NORMAL_COMPLETION')

    def _drain_available(self):
        if self.channel is None or self.channel_revoked:
            return
        for unused in range(8):
            if self.native.continuous_ns() >= (self.deadline_ns if self.stop_ns is not None else self.hard_deadline_ns):
                return
            ready, unused_w, unused_e = select.select([self.socket], [], [], 0)
            if not ready:
                return
            try:
                for message in self.channel.drain():
                    self._message(message)
            except BaseException as exc:
                self.channel_revoked = True
                if not self.completed_message:
                    self.stop('CONTROL:' + type(exc).__name__)
                self.record('CONTROL_CLOSED_OR_INVALID', error=type(exc).__name__)
                return

    def _cleanup_step(self):
        if self.instance is None or self.reap is not None or self.channel_revoked or self.socket is None:
            return
        now = self.native.continuous_ns()
        if now >= self.deadline_ns or self.signal_slot.ownership_ambiguous:
            return
        name = None
        if self.signal_slot.term_claimed_ns is None:
            name = 'SIGTERM'
        elif self.signal_slot.term_result == 0 and self.signal_slot.term_completed_ns is not None and self.signal_slot.kill_claimed_ns is None and now >= self.signal_slot.term_completed_ns + 250000000:
            name = 'SIGKILL'
        if name is not None:
            try:
                receipt = request_exact_signal(self.native, self.instance, self.own_token,
                          self.socket.fileno(), self.signal_slot, name, self.deadline_ns,
                          execution_granted=True)
                self.record('C_SIGNAL_REQUEST', receipt=receipt)
            except BaseException as exc:
                self.signal_slot.ownership_ambiguous = True
                self.record('C_SIGNAL_UNCONFIRMED', signal=name, error=type(exc).__name__,
                            slot=self.signal_slot.record())

    def run(self):
        try:
            while True:
                now = self.native.continuous_ns()
                if self.stop_ns is None and now >= self.normal_deadline_ns:
                    self.stop('NORMAL_DEADLINE')
                if now >= (self.deadline_ns if self.stop_ns is not None else self.hard_deadline_ns):
                    break
                if self.signal_slot.kill_observation_until_ns is not None and now >= self.signal_slot.kill_observation_until_ns:
                    break
                self._drain_available()
                self._wait_once()
                if self.reap is not None:
                    break
                if self.stop_ns is not None:
                    self._cleanup_step()
                target = self.socket if self.socket is not None else (self.listener if self.stop_ns is None else None)
                if self.channel_revoked:
                    target = None
                deadline = self.deadline_ns if self.stop_ns is not None else self.normal_deadline_ns
                timeout = max(0.0, min(0.01, (deadline - self.native.continuous_ns()) / 1000000000.0))
                ready, unused_w, unused_e = select.select([] if target is None else [target], [], [], timeout)
                if not ready:
                    continue
                try:
                    if self.socket is None:
                        self._accept_once()
                    else:
                        for message in self.channel.drain():
                            self._message(message)
                except BaseException as exc:
                    self.channel_revoked = True
                    if not self.completed_message:
                        self.stop('CONTROL:' + type(exc).__name__)
                    self.record('CONTROL_CLOSED_OR_INVALID', error=type(exc).__name__)
        except BaseException as exc:
            # No unbounded recovery loop and no ownership reconstruction.
            self.stop('WATCHDOG_INTERNAL:' + type(exc).__name__)
            self.evidence_incomplete = True
        finally:
            if self.socket is not None:
                self.socket.close()
        success = self.completed_message and self.reap is not None and self.exitcode == 0 and self.stop_ns is None and not self.evidence_incomplete
        return {'terminal_state': 'COMPLETED_REAP_CONFIRMED' if success else 'STOPPED',
                'STOP_time_ns': self.stop_ns, 'deadline_ns': self.deadline_ns,
                'stop_reason': self.reason, 'coordinator_reap': self.reap,
                'coordinator_status': 'REAP_CONFIRMED' if self.reap is not None else 'REAP_UNCONFIRMED',
                'child_status_source': 'COORDINATOR_REPORT_ONLY_NO_EXTERNAL_AUTHORITY',
                'unreported_child_status': 'ORPHAN_STATUS_UNKNOWN',
                'evidence_incomplete': self.evidence_incomplete,
                'coordinator_observed_identity': self.coordinator_observation,
                'coordinator_signal_slots': self.signal_slot.record(),
                'events': self.events, 'native_wait_trace': self.wait_trace,
                'actual_control_finish_ns': self.native.continuous_ns()}


if __name__ == '__main__':
    raise SystemExit('USE_REVIEWED_RETAINED_BUNDLE_BOOTSTRAP_ONLY')
