"""L1 bootstrap identity validation. No business state, ACL, or key creation.

Only RawPhysicalStorageInitializer may establish identity. Readers use this
module before opening mutable owners. Recovery relocation is explicit and must
be supplied an independently retained manifest digest and original key identity.
"""
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat

MANIFEST_NAME = "l1-storage-identity.json"
FORMAT = "L1_STORAGE_IDENTITY_V1"
LAYOUTS = {"LEGACY_V1": "Raw", "SOURCE_GROUP_V1": "."}
IDENTITY_TABLE = "l1_storage_identity"


class StorageIdentityError(ValueError):
    pass


def safe_path(path):
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise StorageIdentityError("APPROVED_ABSOLUTE_DATA_ROOT_REQUIRED")
    aliases = {Path('/tmp'): Path('/private/tmp'), Path('/var'): Path('/private/var'),
               Path('/etc'): Path('/private/etc')}
    for item in (path, *path.parents):
        if item.is_symlink() and not (item in aliases and item.resolve() == aliases[item]):
            raise StorageIdentityError("SYMLINK_REJECTED")
    return path.resolve()


def protected_read(path, *, limit=1024 * 1024):
    """Read an owned protected file using dirfd + no-follow for every component."""
    path = safe_path(path)
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path.anchor, flags | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            nxt = os.open(part, flags | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = nxt
        file_fd = os.open(path.name, flags, dir_fd=fd)
        try:
            st = os.fstat(file_fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600:
                raise StorageIdentityError("PROTECTED_IDENTITY_FILE_PERMISSION_MISMATCH")
            chunks, total = [], 0
            while True:
                chunk = os.read(file_fd, min(65536, limit + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > limit:
                    raise StorageIdentityError("IDENTITY_FILE_TOO_LARGE")
            return b''.join(chunks)
        finally:
            os.close(file_fd)
    finally:
        os.close(fd)


def key_bytes(path):
    try:
        key = protected_read(path, limit=32)
    except FileNotFoundError:
        raise StorageIdentityError("RECEIPT_KEY_MISSING_RECOVERY_REQUIRED") from None
    if len(key) != 32:
        raise StorageIdentityError("RECEIPT_KEY_INVALID_RECOVERY_REQUIRED")
    return key


def key_id(key):
    return hashlib.sha256(key).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def sign(document, key):
    unsigned = dict(document)
    unsigned.pop('seal', None)
    return {**unsigned, 'seal': hmac.new(key, b'L1_STORAGE_IDENTITY_V1\x00' + canonical(unsigned), hashlib.sha256).hexdigest()}


def root_binding(root):
    root = safe_path(root)
    st = root.stat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise StorageIdentityError("DATA_ROOT_OWNER_OR_PERMISSION_MISMATCH")
    return {'path': str(root), 'device': st.st_dev, 'inode': st.st_ino, 'uid': st.st_uid}


def paths(root, layout_mode):
    if layout_mode not in LAYOUTS:
        raise StorageIdentityError("STORAGE_LAYOUT_UNSUPPORTED")
    root = safe_path(root)
    raw = root / LAYOUTS[layout_mode]
    return raw, root / 'shards' / 'delivery-index.sqlite', raw / '.l1' / 'publication-visibility.sqlite'


@contextmanager
def readonly_db(path):
    path = safe_path(path)
    if not path.is_file():
        raise StorageIdentityError("STORAGE_SCHEMA_MISSING_RECOVERY_REQUIRED")
    db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=5)
    try:
        yield db
    finally:
        db.close()


def schema_record(path):
    with readonly_db(path) as db:
        version = db.execute('PRAGMA user_version').fetchone()[0]
        rows = db.execute("SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name").fetchall()
        if db.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
            raise StorageIdentityError("STORAGE_INTEGRITY_FAILED")
    return {'user_version': version, 'schema_sha256': hashlib.sha256(canonical(rows)).hexdigest()}


def identity_row(path):
    with readonly_db(path) as db:
        try:
            rows = db.execute('SELECT storage_uuid,key_id,schema_family FROM l1_storage_identity').fetchall()
        except sqlite3.DatabaseError:
            raise StorageIdentityError("DATABASE_IDENTITY_MISSING") from None
    if len(rows) != 1:
        raise StorageIdentityError("DATABASE_IDENTITY_INVALID")
    return rows[0]


def validate_storage(root, *, layout_mode=None, check_root=True):
    """Load-only: no mkdir/chmod/key/DDL/seed; unknown identity always HOLD."""
    root = safe_path(root)
    current_binding = root_binding(root)
    try:
        encoded = protected_read(root / MANIFEST_NAME)
    except FileNotFoundError:
        raise StorageIdentityError("STORAGE_IDENTITY_MISSING_EXPLICIT_ADOPTION_REQUIRED") from None
    try:
        doc = json.loads(encoded)
    except (ValueError, UnicodeError):
        raise StorageIdentityError("STORAGE_IDENTITY_INVALID") from None
    if doc.get('format') != FORMAT or doc.get('phase') != 'READY':
        raise StorageIdentityError("STORAGE_INCOMPLETE_OR_FORMAT_UNSUPPORTED")
    if doc.get('schema_family') != 'RAW_PHYSICAL_V1':
        raise StorageIdentityError("STORAGE_SCHEMA_FAMILY_UNSUPPORTED")
    layout = doc.get('layout_mode')
    if layout_mode is not None and layout != layout_mode:
        raise StorageIdentityError("STORAGE_LAYOUT_MISMATCH")
    raw, delivery, visibility = paths(root, layout)
    key = key_bytes(root / 'keys' / 'receipt.key')
    if not hmac.compare_digest(str(doc.get('key_id', '')), key_id(key)):
        raise StorageIdentityError("RECEIPT_KEY_IDENTITY_MISMATCH")
    if not hmac.compare_digest(str(doc.get('seal', '')), sign(doc, key)['seal']):
        raise StorageIdentityError("STORAGE_IDENTITY_SEAL_INVALID")
    if check_root and doc.get('root_binding') != current_binding:
        raise StorageIdentityError("STORAGE_ROOT_IDENTITY_MISMATCH_EXPLICIT_RECOVERY_REQUIRED")
    expected_row = (doc.get('storage_uuid'), doc.get('key_id'), doc.get('schema_family'))
    expected = doc.get('schemas')
    if not isinstance(expected, dict) or set(expected) != {'delivery', 'visibility'}:
        raise StorageIdentityError("STORAGE_SCHEMA_MANIFEST_INVALID")
    for name, target, version in [('delivery', delivery, 0), ('visibility', visibility, 3)]:
        record = schema_record(target)
        if record['user_version'] != version or record != expected[name]:
            raise StorageIdentityError("STORAGE_SCHEMA_IDENTITY_MISMATCH")
        if identity_row(target) != expected_row:
            raise StorageIdentityError("STORAGE_DATABASE_IDENTITY_MISMATCH")
    return doc, key


def validate_runtime_schema(root, identity, *, namespace=None, chat_id=None, source_ref=None):
    """SOURCE_GROUP writers require the full signed layout, not core READY.

    The core-only validator remains available exclusively to the explicit
    schema bootstrap/recovery composition, which does not create a runtime.
    """
    if identity['layout_mode'] != 'SOURCE_GROUP_V1':
        return
    from .schema_bootstrap import SchemaPlan, READY_FILE, validate_schema
    from .l1_chat_shards import ShardNamespace
    try:
        value = json.loads(protected_read(Path(root) / READY_FILE))
        binding = value['plan']
        plan = SchemaPlan(Path(binding['studio_root']), ShardNamespace(*binding['namespace']),
                          binding['chat_id'], binding['source_ref'], binding['binding_reference'],
                          binding['binding_status'])
        if plan.group_root != Path(root):
            raise StorageIdentityError('SOURCE_GROUP_ROOT_MISMATCH')
        if namespace is not None and (namespace != plan.namespace or chat_id != plan.chat_id
                                      or source_ref != plan.source_ref):
            raise StorageIdentityError('SOURCE_GROUP_RUNTIME_BINDING_MISMATCH')
        validate_schema(plan)
    except Exception as exc:
        raise StorageIdentityError('SOURCE_GROUP_SCHEMA_ADMISSION_HOLD: ' + str(exc)) from None


def locate_raw_identity(raw_root):
    raw_root = safe_path(raw_root)
    # The two explicit historical/current layouts are the entire search space.
    candidates = [(raw_root, 'SOURCE_GROUP_V1'), (raw_root.parent, 'LEGACY_V1')]
    for root, layout in candidates:
        if (root / MANIFEST_NAME).is_file():
            doc, key = validate_storage(root, layout_mode=layout)
            validate_runtime_schema(root, doc)
            if paths(root, layout)[0] != raw_root:
                raise StorageIdentityError("RAW_STORAGE_ROOT_MISMATCH")
            return root, doc
    raise StorageIdentityError("STORAGE_IDENTITY_MISSING_EXPLICIT_BOOTSTRAP_REQUIRED")


def load_receipt_key(path):
    path = safe_path(path)
    if path.name != 'receipt.key' or path.parent.name != 'keys':
        raise StorageIdentityError("RECEIPT_KEY_BOUND_STORAGE_REQUIRED")
    doc, key = validate_storage(path.parent.parent)
    validate_runtime_schema(path.parent.parent, doc)
    return key


def fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | getattr(os, 'O_NOFOLLOW', 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_new(path, content):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        view = memoryview(content)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise OSError('SHORT_IDENTITY_WRITE')
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_directory(Path(path).parent)


def publish_manifest(root, doc):
    target = Path(root) / MANIFEST_NAME
    tmp = target.with_name(target.name + '.pending')
    write_new(tmp, canonical(doc))
    os.replace(tmp, target)
    fsync_directory(root)
