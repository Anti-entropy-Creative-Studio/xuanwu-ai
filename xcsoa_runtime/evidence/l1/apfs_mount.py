"""Read Darwin mount and boot identity from the kernel for an open directory."""
import ctypes
import os
from pathlib import Path
import struct
import sys
import uuid


def current_apfs_mount(directory_fd):
    """Unavailable evidence cannot authorize a device-number change."""
    if sys.platform != 'darwin':
        return None
    libc = ctypes.CDLL(None)
    libc.fgetattrlist.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.c_ulong)
    libc.fgetattrlist.restype = ctypes.c_int
    libc.sysctlbyname.argtypes = (ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                                 ctypes.c_void_p, ctypes.c_size_t)
    libc.sysctlbyname.restype = ctypes.c_int
    # Darwin sys/attr.h: attrlist, ATTR_VOL_INFO | UUID | FSTYPENAME. The
    # kernel returns a uint32 length, uuid_t, then an attrreference_t.
    attrs = struct.pack('=HH5I', 5, 0, 0, 0x80000000 | 0x40000 | 0x100000, 0, 0, 0)
    result = ctypes.create_string_buffer(128)
    if libc.fgetattrlist(directory_fd, attrs, result, len(result), 0) != 0:
        return None
    size, volume, offset, length = struct.unpack_from('=I16siI', result.raw)
    name_at = 20 + offset
    if (not 28 <= name_at <= size <= len(result) or length != len(b'apfs\0')
            or name_at + length > size or result.raw[name_at:name_at + length] != b'apfs\0'):
        return None
    boot = ctypes.create_string_buffer(37)
    count = ctypes.c_size_t(len(boot))
    if (libc.sysctlbyname(b'kern.bootsessionuuid', boot, ctypes.byref(count), None, 0) != 0
            or count.value != len(boot) or boot.raw[-1:] != b'\0'):
        return None
    try:
        volume_uuid = uuid.UUID(bytes=volume)
        boot_uuid = uuid.UUID(boot.value.decode('ascii'))
    except (UnicodeError, ValueError):
        return None
    if not volume_uuid.int or not boot_uuid.int:
        return None
    return {'volume_uuid': str(volume_uuid), 'boot_session_uuid': str(boot_uuid)}


def apfs_identity_matches(path, expected_identity, actual_identity=None) -> bool:
    """Verify persisted (st_dev, st_ino) against live path, permitting Darwin APFS st_dev rebinding.

    Security invariants:
    - Exact (st_dev, st_ino) match always returns True.
    - Any st_ino mismatch always returns False.
    - Cross-startup st_dev change is allowed ONLY on Darwin APFS when expected/actual
      device IDs share the same APFS major number and kernel fgetattrlist confirms an
      APFS volume with valid non-zero volume_uuid and boot_session_uuid.
    """
    if not isinstance(expected_identity, (list, tuple)) or len(expected_identity) != 2:
        return False
    exp_dev, exp_ino = expected_identity
    if type(exp_dev) is not int or type(exp_ino) is not int or exp_dev < 0 or exp_ino < 0:
        return False
    if actual_identity is None:
        try:
            st = os.stat(path, follow_symlinks=False)
        except OSError:
            return False
        actual_identity = (st.st_dev, st.st_ino)
    elif not isinstance(actual_identity, (list, tuple)) or len(actual_identity) != 2:
        return False
    act_dev, act_ino = actual_identity
    if type(act_dev) is not int or type(act_ino) is not int or act_dev < 0 or act_ino < 0:
        return False
    if (act_dev, act_ino) == (exp_dev, exp_ino):
        return True
    if act_ino != exp_ino or sys.platform != 'darwin':
        return False
    if os.major(exp_dev) != os.major(act_dev):
        return False
    p = Path(path)
    target_dir = p if p.is_dir() else p.parent
    try:
        fd = os.open(target_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            mount = current_apfs_mount(fd)
        finally:
            os.close(fd)
        return bool(mount and mount.get('volume_uuid') and mount.get('boot_session_uuid'))
    except OSError:
        return False
