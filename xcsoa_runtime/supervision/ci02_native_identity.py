"""R2 exact-instance primitives. Definition-only import; no native calls.

The trusted OS semantics and exact provider are separately admitted. This
module provides no PID signal fallback and no nonchild wait capability.
"""
import ctypes
import errno
import signal


class IdentityError(RuntimeError):
    pass


class Token:
    """Immutable eight-word audit identity, including PID and PIDVERSION."""
    __slots__ = ('_words',)

    def __init__(self, words):
        if (type(words) is not tuple or len(words) != 8
                or any(type(w) is not int or not 0 <= w <= 0xffffffff for w in words)
                or not 0 < words[5] <= 0x7fffffff or words[7] == 0):
            raise IdentityError('AUDIT_TOKEN_INVALID')
        object.__setattr__(self, '_words', words)

    def __setattr__(self, name, value):
        raise AttributeError('Token is immutable')

    def __delattr__(self, name):
        raise AttributeError('Token is immutable')

    @property
    def words(self):
        return self._words

    @property
    def pid(self):
        return self._words[5]

    @property
    def pidversion(self):
        return self._words[7]

    def __eq__(self, other):
        return type(other) is Token and self._words == other._words

    def __hash__(self):
        return hash(self._words)

    def record(self):
        return {'audit_token_words': list(self.words), 'pid': self.pid,
                'pidversion': self.pidversion}


class _AuditToken(ctypes.Structure):
    _fields_ = [('val', ctypes.c_uint32 * 8)]


class _Timebase(ctypes.Structure):
    _fields_ = [('numer', ctypes.c_uint32), ('denom', ctypes.c_uint32)]


class NativeIdentity:
    """Runtime-only adapter; exact source/provider/grant gates are obligations.

    The constructor guard is never itself a Human permission receipt. Only the
    accepted trusted bootstrap and subsequent authenticated admission use it.
    """
    def __init__(self, *, execution_granted=False):
        if execution_granted is not True:
            raise IdentityError('FRESH_EXACT_EXECUTION_GRANT_REQUIRED')
        if ctypes.sizeof(_AuditToken) != 32 or ctypes.sizeof(ctypes.c_uint32) != 4:
            raise IdentityError('AUDIT_TOKEN_ABI_MISMATCH')
        self.lib = ctypes.CDLL(None, use_errno=True)
        self.lib.proc_signal_with_audittoken.argtypes = [ctypes.POINTER(_AuditToken), ctypes.c_int]
        self.lib.proc_signal_with_audittoken.restype = ctypes.c_int
        self.lib.getsockopt.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                       ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        self.lib.getsockopt.restype = ctypes.c_int
        self.lib.recv.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        self.lib.recv.restype = ctypes.c_ssize_t
        self.lib.task_info.argtypes = [ctypes.c_uint32, ctypes.c_int,
                                      ctypes.POINTER(ctypes.c_int32), ctypes.POINTER(ctypes.c_uint32)]
        self.lib.task_info.restype = ctypes.c_int
        self.lib.mach_continuous_time.argtypes = []
        self.lib.mach_continuous_time.restype = ctypes.c_uint64
        self.lib.mach_timebase_info.argtypes = [ctypes.POINTER(_Timebase)]
        self.lib.mach_timebase_info.restype = ctypes.c_int
        self._timebase = _Timebase()
        if self.lib.mach_timebase_info(ctypes.byref(self._timebase)) != 0:
            raise IdentityError('MACH_TIMEBASE_FAILED')
        if self._timebase.numer == 0 or self._timebase.denom == 0:
            raise IdentityError('MACH_TIMEBASE_INVALID')

    @staticmethod
    def _fd(fd):
        if type(fd) is not int or not 0 <= fd <= 0x7fffffff:
            raise IdentityError('CAMPAIGN_PEER_FD_INVALID')

    def self_token(self):
        token = _AuditToken()
        count = ctypes.c_uint32(8)
        task_self = ctypes.c_uint32.in_dll(self.lib, 'mach_task_self_').value
        status = self.lib.task_info(task_self, 15,
                                   ctypes.cast(ctypes.byref(token), ctypes.POINTER(ctypes.c_int32)),
                                   ctypes.byref(count))
        if status != 0 or count.value != 8:
            raise IdentityError('SELF_TASK_AUDIT_TOKEN_FAILED')
        return Token(tuple(token.val))

    def peer_token(self, fd):
        self._fd(fd)
        peer_pid = ctypes.c_int32()
        pid_len = ctypes.c_uint32(4)
        ctypes.set_errno(0)
        if self.lib.getsockopt(fd, 0, 2, ctypes.byref(peer_pid), ctypes.byref(pid_len)) != 0:
            raise IdentityError('LOCAL_PEERPID_FAILED')
        token = _AuditToken()
        token_len = ctypes.c_uint32(32)
        ctypes.set_errno(0)
        if self.lib.getsockopt(fd, 0, 6, ctypes.byref(token), ctypes.byref(token_len)) != 0:
            raise IdentityError('LOCAL_PEERTOKEN_FAILED')
        if token_len.value != 32 or pid_len.value != 4:
            raise IdentityError('PEER_CREDENTIAL_ABI_MISMATCH')
        result = Token(tuple(token.val))
        if result.pid != peer_pid.value:
            raise IdentityError('PEER_PID_TOKEN_MISMATCH')
        return result

    def _open_idle_peer(self, fd):
        """Point-in-time lifetime evidence for an exclusive post-exec endpoint.

        No duplicate/pass/inherit/follow-exec endpoint is permitted. Pending
        bytes are not a positive live observation; the caller drains frames.
        """
        self._fd(fd)
        byte = ctypes.c_ubyte()
        ctypes.set_errno(0)
        result = self.lib.recv(fd, ctypes.byref(byte), 1, 0x2 | 0x80)
        return result == -1 and ctypes.get_errno() in (errno.EAGAIN, errno.EWOULDBLOCK)

    def same_live_instance(self, token, peer_fd):
        if type(token) is not Token:
            return False
        try:
            return (self._open_idle_peer(peer_fd) and self.peer_token(peer_fd) == token
                    and self._open_idle_peer(peer_fd))
        except (IdentityError, OSError):
            return False

    def exact_signal(self, token, sig, peer_fd, *, deadline_ns):
        """Only explicit TERM/KILL. Return libproc's error-code result itself.

        The signal owner must establish unused slots, deadlines, direct-parent
        ownership and grant scope. Zero means request acceptance, never reap.
        Kernel identity validation protects retargeting, not perpetual liveness.
        """
        if type(token) is not Token or sig not in (signal.SIGTERM, signal.SIGKILL):
            raise IdentityError('EXACT_TOKEN_TERM_KILL_ONLY')
        if not self.same_live_instance(token, peer_fd):
            return errno.ESRCH
        native_token = _AuditToken((ctypes.c_uint32 * 8)(*token.words))
        if type(deadline_ns) is not int or self.continuous_ns() >= deadline_ns:
            raise IdentityError('SIGNAL_DEADLINE_EXPIRED')
        return int(self.lib.proc_signal_with_audittoken(ctypes.byref(native_token), int(sig)))

    def continuous_ns(self):
        ticks = int(self.lib.mach_continuous_time())
        return ticks * int(self._timebase.numer) // int(self._timebase.denom)
