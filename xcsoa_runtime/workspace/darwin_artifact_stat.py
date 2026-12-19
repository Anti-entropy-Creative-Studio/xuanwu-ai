"""Compare Darwin regular-file lstat fields in directory batches (sys/attr.h)."""
import ctypes
import os
import stat
import struct
import sys

_bulk = None
if sys.platform == "darwin":
    _bulk = getattr(ctypes.CDLL(None, use_errno=True), "getattrlistbulk", None)
    if _bulk is not None:
        _bulk.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64)
        _bulk.restype = ctypes.c_int

# ATTR_CMN_RETURNED_ATTRS, NAME, DEVID, OBJTYPE, MODTIME, CHGTIME, ACCESSMASK, FILEID.
_COMMON = 0x80000000 | 0x1 | 0x2 | 0x8 | 0x400 | 0x800 | 0x20000 | 0x02000000
_FILE = 0x1 | 0x200  # ATTR_FILE_LINKCOUNT, ATTR_FILE_DATALENGTH
_REQUEST = struct.pack("=HH5I", 5, 0, _COMMON, 0, 0, _FILE, 0)
_RECORD = struct.Struct("=I5IiIiIqqqqIQIq")
_NAME_REFERENCE_OFFSET = 24  # record size and five returned attribute masks
_PACK_INVALID = 8  # FSOPT_PACK_INVAL_ATTRS gives a fixed layout even for non-files.


def match_files(directory, expected):
    """Return None to use individual lstat on an unavailable or overly broad batch."""
    if _bulk is None or len(expected) < 12:
        return None
    try:
        fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        buffer = ctypes.create_string_buffer(32768)
        checked = set()
        visited = 0
        while len(checked) < len(expected):
            count = _bulk(fd, _REQUEST, buffer, len(buffer), _PACK_INVALID)
            if count < 0:
                return None
            if count == 0:
                return False
            visited += count
            if visited > max(128, 2 * len(expected)):
                return None
            data = buffer.raw
            offset = 0
            for _ in range(count):
                if offset + _RECORD.size > len(data):
                    return None
                (size, common, _, _, file_attrs, _, displacement, name_size, dev, kind,
                 msec, mnsec, csec, cnsec, mode, inode, links, byte_size) = _RECORD.unpack_from(data, offset)
                name_at = offset + _NAME_REFERENCE_OFFSET + displacement
                end = offset + size
                if (size < _RECORD.size or end > len(data) or name_size < 2
                        or name_at < offset + _RECORD.size or name_at + name_size > end
                        or data[name_at + name_size - 1] != 0):
                    return None
                name = data[name_at:name_at + name_size - 1]
                offset = end
                if name not in expected:
                    continue
                if name in checked or common & _COMMON != _COMMON or kind != 1 or file_attrs & _FILE != _FILE:
                    return None
                observed = (dev, inode, byte_size, msec * 10**9 + mnsec, csec * 10**9 + cnsec,
                            stat.S_IFREG | (mode & 0o7777), links)
                if expected[name] != observed:
                    return False
                checked.add(name)
        # Enumeration was against an open directory. It must still name that directory.
        try:
            return os.path.samestat(os.fstat(fd), os.stat(directory, follow_symlinks=False))
        except OSError:
            return False
    finally:
        os.close(fd)


def match_journal_files(directory, expected):
    """Batch-verify Journal 5-tuple identities (dev, ino, size, mtime_ns, ctime_ns) + VREG & nlink==1."""
    if _bulk is None or len(expected) < 12:
        return None
    try:
        fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        buffer = ctypes.create_string_buffer(65536)
        checked = set()
        visited = 0
        max_visit = max(256, 8 * len(expected)) if len(expected) >= 128 else max(128, 3 * len(expected))
        while len(checked) < len(expected):
            count = _bulk(fd, _REQUEST, buffer, len(buffer), _PACK_INVALID)
            if count < 0:
                return None
            if count == 0:
                return False
            visited += count
            if visited > max_visit:
                return None
            data = buffer.raw
            offset = 0
            for _ in range(count):
                if offset + _RECORD.size > len(data):
                    return None
                (size, common, _, _, file_attrs, _, displacement, name_size, dev, kind,
                 msec, mnsec, csec, cnsec, _mode, inode, links, byte_size) = _RECORD.unpack_from(data, offset)
                name_at = offset + _NAME_REFERENCE_OFFSET + displacement
                end = offset + size
                if (size < _RECORD.size or end > len(data) or name_size < 2
                        or name_at < offset + _RECORD.size or name_at + name_size > end
                        or data[name_at + name_size - 1] != 0):
                    return None
                name = data[name_at:name_at + name_size - 1]
                offset = end
                if name not in expected:
                    continue
                if name in checked or common & _COMMON != _COMMON or file_attrs & _FILE != _FILE:
                    return None
                if kind != 1 or links != 1:
                    return False
                observed = (dev, inode, byte_size, msec * 10**9 + mnsec, csec * 10**9 + cnsec)
                if expected[name] != observed:
                    return False
                checked.add(name)
        try:
            return os.path.samestat(os.fstat(fd), os.stat(directory, follow_symlinks=False))
        except OSError:
            return False
    finally:
        os.close(fd)
