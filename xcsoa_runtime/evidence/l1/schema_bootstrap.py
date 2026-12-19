"""Explicit source-group Schema maintenance; no business grants or SDK calls.

One original namespace/chat binding owns one existing L1 session and five-type
layout. A plan is an operator input, never a permissions registry. No default
production path is inferred, and unbound templates cannot execute.
"""
from contextlib import contextmanager, closing
from dataclasses import dataclass
import hashlib
from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
import uuid

from .five_type_storage import FiveTypeStorage, TYPES, INGRESS_SEAL_SCHEMA, _json
from xcsoa_runtime.workspace_prototype.l1_chat_shards import ShardNamespace
from .raw_physical_landing import RawPhysicalStorageInitializer
from xcsoa_m01.files import Directory, canonical, digest, BackupError

READY_FILE = 'l1-schema-ready.json'
FORMAT = 'L1_SOURCE_GROUP_SCHEMA_V1'
LAYOUT_MODE = 'SOURCE_GROUP_V1'


def safe_path(path):
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts:
        raise BackupError('ABSOLUTE_NO_TRAVERSAL_PATH_REQUIRED')
    for node in (path, *path.parents):
        if node.is_symlink():
            raise BackupError('SYMLINK_PATH_REJECTED')
    return path


def source_group_id(namespace, chat_id, source_ref):
    if not isinstance(namespace, ShardNamespace):
        raise BackupError('ORIGINAL_NAMESPACE_REQUIRED')
    fields = [*namespace.key, chat_id, source_ref]
    if any(type(x) is not str or not x or len(x) > 512 for x in fields):
        raise BackupError('EXACT_SOURCE_BINDING_REQUIRED')
    return digest({'format': FORMAT, 'namespace': list(namespace.key),
                   'chat_id': chat_id, 'source_ref': source_ref})


@dataclass(frozen=True)
class SchemaPlan:
    studio_root: Path
    namespace: ShardNamespace
    chat_id: str
    source_ref: str
    binding_reference: str
    binding_status: str = 'SOURCE_BINDING_PENDING'

    @property
    def raw_root(self):
        return safe_path(self.studio_root) / 'Raw'

    @property
    def group_id(self):
        return source_group_id(self.namespace, self.chat_id, self.source_ref)

    @property
    def group_root(self):
        return self.raw_root / 'scopes' / self.group_id

    @property
    def sqlite_root(self):
        return self.group_root / 'sqlite'

    def payload(self):
        return {'format': FORMAT, 'studio_root': str(safe_path(self.studio_root)),
                'namespace': list(self.namespace.key), 'chat_id': self.chat_id,
                'source_ref': self.source_ref, 'binding_reference': self.binding_reference,
                'binding_status': self.binding_status, 'group_id': self.group_id,
                'group_root': str(self.group_root), 'layout_mode': LAYOUT_MODE,
                'schema_version': 3,
                'files': {**{k: str(self.sqlite_root / f'{k}_{v}.sqlite') for k,v in TYPES.items()},
                          'recovery': str(self.sqlite_root / 'recovery.sqlite'),
                          'layout': str(self.sqlite_root / 'layout.json'),
                          'receipt_key': str(self.group_root / 'keys/receipt.key'),
                          'identity': str(self.group_root / 'l1-storage-identity.json'),
                          'ready': str(self.group_root / READY_FILE)}}

    @property
    def plan_hash(self):
        return digest(self.payload())

    def require_bound(self):
        if (self.binding_status != 'BOUND_BY_ORIGINAL_OWNER'
                or type(self.binding_reference) is not str or not self.binding_reference.strip()):
            raise BackupError('SOURCE_BINDING_PENDING')
        self.payload()


def maintenance_write_footprint(plan):
    """Render the empty-schema footprint without opening or creating storage.

    This additive view is outside the signed plan payload/hash. Directories
    and SQLite sidecars are possible initialization writes, not evidence of
    approval, writer exclusion, or a closed future business backup file set.
    """
    group = plan.group_root
    scopes = group.parent
    main_sqlite = {
        **{k: str(plan.sqlite_root / f'{k}_{v}.sqlite') for k, v in TYPES.items()},
        'recovery': str(plan.sqlite_root / 'recovery.sqlite'),
        'delivery_index': str(group / 'shards/delivery-index.sqlite'),
        'publication_visibility': str(group / '.l1/publication-visibility.sqlite'),
    }
    return {
        'format': 'L1_MAINTENANCE_WRITE_FOOTPRINT_V1',
        'plan_sha256': plan.plan_hash,
        'required_existing_directories': [str(plan.raw_root)],
        'directories': [str(p) for p in (
            scopes, group, group / 'shards', group / 'keys',
            group / '.staging', group / '.l1', plan.sqlite_root)],
        'main_sqlite': main_sqlite,
        'files': sorted(set(plan.payload()['files'].values()) | set(main_sqlite.values()) | {
            str(plan.raw_root / ('.schema-maintenance-' + plan.group_id + '.lock')),
            str(scopes / ('.l1-bootstrap-' +
                hashlib.sha256(str(group).encode()).hexdigest() + '.lock'))}),
        'sqlite_family': ['-wal', '-shm', '-journal'],
        'future_business_paths': 'NOT_A_CLOSED_BACKUP_ALLOWLIST',
        'approval': 'NOT_GRANTED_BY_THIS_FUNCTION',
    }


def _private_directory(path):
    path = safe_path(path)
    if not path.is_dir():
        raise BackupError('APPROVED_PARENT_DIRECTORY_REQUIRED')
    s = path.stat()
    if s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) & 0o077:
        raise BackupError('PRIVATE_OWNER_DIRECTORY_REQUIRED')
    return path


@contextmanager
def maintenance_lock(plan, *, existing=False):
    """Scope-local advisory maintenance exclusion, not a business writer lock.

    All actual writers must separately be stopped/drained before M1 capture.
    This lock only serializes the new maintenance entrypoints.
    """
    raw = _private_directory(plan.raw_root)
    path = raw / ('.schema-maintenance-' + plan.group_id + '.lock')
    fd = os.open(path, os.O_NOFOLLOW | (os.O_RDONLY if existing else os.O_RDWR | os.O_CREAT), 0o600)
    try:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_uid != os.getuid():
            raise BackupError('MAINTENANCE_LOCK_IDENTITY_INVALID')
        try:
            acquire_file_lock(fd, non_blocking=True)
        except BlockingIOError:
            raise BackupError('MAINTENANCE_ALREADY_ACTIVE') from None
        yield
    finally:
        os.close(fd)


def _key(root):
    with Directory(root) as d:
        s = d.stat('keys/receipt.key')
        if s is None or s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) != 0o600:
            raise BackupError('RECEIPT_KEY_PROTECTION_REQUIRED')
        key = d.read('keys/receipt.key')
    if len(key) != 32:
        raise BackupError('RECEIPT_KEY_INVALID')
    return key


def _schema_snapshot(root, expected_group_id=None):
    storage_uuid = json.loads((root.parent / "l1-storage-identity.json").read_text())["storage_uuid"]
    output = {}
    for name in [*(f'{k}_{v}.sqlite' for k,v in TYPES.items()), 'recovery.sqlite']:
        path = safe_path(root / name)
        if not path.is_file():
            raise BackupError('FIVE_TYPE_SCHEMA_MISSING')
        with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as db:
            db.execute('PRAGMA query_only=ON')
            if db.execute('PRAGMA user_version').fetchone()[0] != 3:
                raise BackupError('UNSUPPORTED_LAYOUT_SCHEMA')
            if db.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                raise BackupError('SCHEMA_INTEGRITY_FAILED')
            if db.execute('PRAGMA foreign_key_check').fetchall():
                raise BackupError('SCHEMA_FOREIGN_KEY_FAILED')
            if expected_group_id is not None:
                try:
                    bindings = db.execute('SELECT group_id,kind,storage_uuid FROM source_group_identity').fetchall()
                except sqlite3.DatabaseError:
                    raise BackupError('SOURCE_GROUP_DATABASE_IDENTITY_MISSING') from None
                if bindings != [(expected_group_id, name, storage_uuid)]:
                    raise BackupError('SOURCE_GROUP_DATABASE_IDENTITY_MISMATCH')
            rows = db.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name").fetchall()
            output[name] = {'user_version': 3, 'schema_sha256': digest(rows)}
    return output


def _sign_ready(root, value):
    signed = dict(value)
    signed['signature'] = hmac.new(_key(root), canonical(value), hashlib.sha256).hexdigest()
    return signed


def _write_ready(plan, *, recovery_reference=None):
    payload = {'format': FORMAT, 'phase': 'READY', 'plan': plan.payload(),
               'plan_sha256': plan.plan_hash, 'schemas': _schema_snapshot(plan.sqlite_root, plan.group_id),
               'layout_sha256': hashlib.sha256((plan.sqlite_root / 'layout.json').read_bytes()).hexdigest(),
               'key_id': hashlib.sha256(_key(plan.group_root)).hexdigest(),
               'recovery_reference': recovery_reference}
    value = _sign_ready(plan.group_root, payload)
    with Directory(plan.group_root) as root:
        root.write_new(READY_FILE, canonical(value))
        root.sync()
    return value


def initialize_schema(plan, *, expected_plan_sha256, maintenance_reference, fault_hook=None, seal_routing=False):
    """Initialize one NEW source group; partial groups remain held, never reset.

    Caller must possess the separate local Owner's Schema approval for this
    exact plan. Supplying a reference does not manufacture that authority.
    This function never configures or enables any business admission/permissions.
    """
    plan.require_bound()
    if expected_plan_sha256 != plan.plan_hash or not maintenance_reference:
        raise BackupError('EXACT_MAINTENANCE_PLAN_REQUIRED')
    safe_path(plan.group_root)
    with maintenance_lock(plan):
        scopes = plan.raw_root / 'scopes'
        if scopes.exists():
            _private_directory(scopes)
        else:
            scopes.mkdir(mode=0o700)
        if plan.group_root.exists():
            raise BackupError('GROUP_EXISTS_REOPEN_OR_EXPLICIT_RECOVERY_REQUIRED')
        init = RawPhysicalStorageInitializer(plan.group_root, layout_mode=LAYOUT_MODE)
        init.initialize_new_storage()
        if fault_hook:
            fault_hook('after_core_ready')
        FiveTypeStorage.bootstrap_empty_schema(plan.sqlite_root, storage_root=plan.group_root,
            namespace=plan.namespace, chat_id=plan.chat_id, source_ref=plan.source_ref, seal_routing=seal_routing)
        storage_uuid = json.loads((plan.group_root / 'l1-storage-identity.json').read_text())['storage_uuid']
        for name in [*(f'{k}_{v}.sqlite' for k,v in TYPES.items()), 'recovery.sqlite']:
            with closing(sqlite3.connect(plan.sqlite_root / name)) as db:
                db.execute('CREATE TABLE source_group_identity(group_id TEXT NOT NULL,kind TEXT NOT NULL,storage_uuid TEXT NOT NULL)')
                db.execute('INSERT INTO source_group_identity VALUES (?,?,?)', (plan.group_id, name, storage_uuid))
                db.commit()
        if fault_hook:
            fault_hook('after_five_type_schema')
        result = _write_ready(plan)
        return {'status': 'SCHEMA_INITIALIZED', 'plan_sha256': plan.plan_hash,
                'ready_sha256': digest(result), 'group_root': str(plan.group_root),
                'business_admission': 'NOT_ENABLED', 'maintenance_reference': maintenance_reference}


def validate_schema(plan):
    """Read/check existing layout. Never create schema, key, Source or permission."""
    plan.require_bound()
    RawPhysicalStorageInitializer(plan.group_root, layout_mode=LAYOUT_MODE).reopen_existing_storage()
    return _validate_ready(plan)


def _signed_ready(plan):
    with Directory(plan.group_root) as root:
        try:
            value = json.loads(root.read(READY_FILE))
        except FileNotFoundError:
            raise BackupError('SCHEMA_INITIALIZATION_INCOMPLETE') from None
    signature = value.pop('signature', None)
    expected = hmac.new(_key(plan.group_root), canonical(value), hashlib.sha256).hexdigest()
    if not isinstance(signature, str) or not hmac.compare_digest(signature, expected):
        raise BackupError('SCHEMA_READY_SIGNATURE_MISMATCH')
    if (value.get('phase') != 'READY' or value.get('format') != FORMAT
            or value.get('plan_sha256') != plan.plan_hash or value.get('plan') != plan.payload()):
        raise BackupError('SCHEMA_PLAN_IDENTITY_MISMATCH')
    return {**value, 'signature': signature}


def _validate_ready(plan):
    value = _signed_ready(plan)
    if value['schemas'] != _schema_snapshot(plan.sqlite_root, plan.group_id):
        raise BackupError('SCHEMA_FINGERPRINT_MISMATCH')
    if value['layout_sha256'] != hashlib.sha256((plan.sqlite_root / 'layout.json').read_bytes()).hexdigest():
        raise BackupError('LAYOUT_FINGERPRINT_MISMATCH')
    return value


def _replace_document(directory, name, data):
    tmp = '.seal-upgrade-' + uuid.uuid4().hex
    try:
        directory.write_new(tmp, data)
        os.replace(tmp, name, src_dir_fd=directory.fd, dst_dir_fd=directory.fd)
        directory.sync()
    finally:
        if directory.stat(tmp) is not None:
            os.unlink(tmp, dir_fd=directory.fd)


def enable_registered_ingress_seals(plan, *, expected_key_id, expected_plan_sha256, fault_hook=None):
    """Cold upgrade while the caller owns the registered product and channel leases.

    The old signed READY authenticates every intermediate state. Only the exact
    four DDL statements from the original seal owner may differ on restart.
    READY is replaced last, after SQLite and the layout are individually durable.
    """
    plan.require_bound()
    if plan.plan_hash != expected_plan_sha256:
        raise BackupError('REGISTERED_SCHEMA_PLAN_MISMATCH')
    initializer = RawPhysicalStorageInitializer(plan.group_root, layout_mode=LAYOUT_MODE)
    initializer.reopen_existing_storage()
    with (maintenance_lock(plan, existing=True), initializer._maintenance_lock(existing=True),
          Directory(plan.group_root) as root, Directory(plan.sqlite_root) as files):
        old = _signed_ready(plan)
        if old['key_id'] != expected_key_id or hashlib.sha256(_key(plan.group_root)).hexdigest() != expected_key_id:
            raise BackupError('REGISTERED_SCHEMA_KEY_MISMATCH')
        schemas = _schema_snapshot(plan.sqlite_root, plan.group_id)
        raw_layout = files.read('layout.json')
        layout = json.loads(raw_layout)
        original = {k:v for k,v in layout.items() if k not in
                    ('seal_schema', 'seal_layout_revision', 'legacy_observation_cut')}
        if (old['schemas'] == schemas and hashlib.sha256(raw_layout).hexdigest() == old['layout_sha256']
                and layout.get('seal_schema') == 'SealProposalV1' and layout.get('seal_layout_revision') == 1):
            return dict(status='ALREADY_ENABLED', group_id=plan.group_id)
        if (hashlib.sha256(_json(original).encode()).hexdigest() != old['layout_sha256']
                or original != dict(format=3, namespace=list(plan.namespace.key), chat_id=plan.chat_id,
                                    source_ref=plan.source_ref, media_routes=True)):
            raise BackupError('SIGNED_ORIGINAL_LAYOUT_REQUIRED')

        query = 'SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name'
        with closing(sqlite3.connect(':memory:')) as reference:
            reference.executescript(INGRESS_SEAL_SCHEMA)
            additions = reference.execute(query).fetchall()
        added_names = {row[1] for row in additions}
        with closing(sqlite3.connect((plan.sqlite_root/'recovery.sqlite').as_uri()+'?mode=rw',
                                     uri=True, isolation_level=None, timeout=0)) as db:
            db.execute('BEGIN IMMEDIATE')
            current = db.execute(query).fetchall()
            registered = dict(schemas)
            registered['recovery.sqlite'] = dict(user_version=3, schema_sha256=digest(
                [row for row in current if row[1] not in added_names]))
            if registered != old['schemas']:
                raise BackupError('SIGNED_ORIGINAL_SCHEMA_REQUIRED')
            existing = [row for row in current if row[1] in added_names]
            if existing and (existing != additions or
                    db.execute('SELECT 1 FROM deferred_captures LIMIT 1').fetchone() or
                    db.execute('SELECT 1 FROM sealed_capture_batches LIMIT 1').fetchone()):
                raise BackupError('INGRESS_SEAL_MIGRATION_SCHEMA_CONFLICT')
            cut = db.execute('SELECT COALESCE(MAX(observation_sequence),0) FROM observations').fetchone()[0]
            target = _json(dict(original, seal_schema='SealProposalV1', seal_layout_revision=1,
                                legacy_observation_cut=cut)).encode()
            if raw_layout not in (_json(original).encode(), target):
                raise BackupError('INGRESS_SEAL_MIGRATION_LAYOUT_CONFLICT')
            if not existing:
                for statement in INGRESS_SEAL_SCHEMA.split(';'):
                    if statement.strip():
                        db.execute(statement)
            db.commit()
        if fault_hook:
            fault_hook('after_seal_ddl')
        if raw_layout != target:
            _replace_document(files, 'layout.json', target)
        if fault_hook:
            fault_hook('after_seal_layout')
        updated = dict(old, schemas=_schema_snapshot(plan.sqlite_root, plan.group_id),
                       layout_sha256=hashlib.sha256(target).hexdigest(),
                       seal_upgrade_from_ready_sha256=digest(old))
        updated.pop('signature')
        _replace_document(root, READY_FILE, canonical(_sign_ready(plan.group_root, updated)))
        _validate_ready(plan)
        return dict(status='SEALS_ENABLED', group_id=plan.group_id, legacy_observation_cut=cut)


def rebind_restored_schema(plan, *, expected_ready_sha256, recovery_reference):
    """Explicit post-M1 relocation; same key and source, no ordinary reopen adoption."""
    plan.require_bound()
    with Directory(plan.group_root) as root:
        raw = root.read(READY_FILE)
        if hashlib.sha256(raw).hexdigest() != expected_ready_sha256 or not recovery_reference:
            raise BackupError('EXACT_RESTORED_SCHEMA_PROOF_REQUIRED')
        old = json.loads(raw)
        sig = old.pop('signature', None)
        expected = hmac.new(_key(plan.group_root), canonical(old), hashlib.sha256).hexdigest()
        if not isinstance(sig, str) or not hmac.compare_digest(sig, expected):
            raise BackupError('RESTORED_SCHEMA_SIGNATURE_MISMATCH')
        old_plan = old['plan']
        for field in ('namespace', 'chat_id', 'source_ref', 'group_id', 'schema_version', 'layout_mode'):
            if old_plan[field] != plan.payload()[field]:
                raise BackupError('RESTORED_SOURCE_BINDING_MISMATCH')
        if old['schemas'] != _schema_snapshot(plan.sqlite_root, plan.group_id):
            raise BackupError('RESTORED_SCHEMA_FINGERPRINT_MISMATCH')
        if old['layout_sha256'] != hashlib.sha256((plan.sqlite_root / 'layout.json').read_bytes()).hexdigest():
            raise BackupError('RESTORED_LAYOUT_FINGERPRINT_MISMATCH')
        # Original signed bytes remain in BUNDLE; WORK stores an explicit recovery receipt.
        root.write_new('l1-schema-origin-' + expected_ready_sha256 + '.json', raw)
        os.unlink(READY_FILE, dir_fd=root.fd)
        root.sync()
    _write_ready(plan, recovery_reference=recovery_reference)
    return validate_schema(plan)


def reopen_registered_schema(plan, *, expected_key_id, check_current):
    """Admit an externally pinned product source before opening any Raw writer.

    Enrol a previous release only while its entire original binding verifies.
    The signed APFS volume and previous boot then qualify a later device-only
    change. Ordinary REOPEN and explicit restoration keep their own policies.
    """
    from . import storage_identity as identity
    from .apfs_mount import current_apfs_mount

    plan.require_bound()
    check_current()
    initializer = RawPhysicalStorageInitializer(plan.group_root, layout_mode=LAYOUT_MODE)
    initializer._prepare_root_path()
    with (maintenance_lock(plan, existing=True), initializer._maintenance_lock(existing=True),
          Directory(plan.group_root) as root):
        encoded = identity.protected_read(plan.group_root / identity.MANIFEST_NAME)
        doc, key = identity.validate_storage(plan.group_root, layout_mode=LAYOUT_MODE, check_root=False)
        if doc != json.loads(encoded) or not hmac.compare_digest(doc['key_id'], expected_key_id):
            raise BackupError('REGISTERED_STORAGE_IDENTITY_MISMATCH')
        binding = identity.root_binding(plan.group_root)
        previous = doc['root_binding']
        if (not isinstance(previous, dict) or previous.keys() != binding.keys()
                or type(previous['device']) is not int
                or any(previous[k] != binding[k] for k in binding if k != 'device')):
            raise BackupError('STORAGE_ROOT_IDENTITY_MISMATCH_EXPLICIT_RECOVERY_REQUIRED')
        mount = current_apfs_mount(root.fd)
        prior = doc.get('apfs_mount')
        if 'apfs_mount' in doc and (not mount or not isinstance(prior, dict)
                or prior.keys() != mount.keys() or prior['volume_uuid'] != mount['volume_uuid']
                or not _is_boot_uuid(prior['boot_session_uuid'])):
            raise BackupError('APFS_VOLUME_IDENTITY_UNVERIFIED')
        drift = binding != previous
        if drift and (not prior or not mount or prior['boot_session_uuid'] == mount['boot_session_uuid']):
            raise BackupError('APFS_DEVICE_DRIFT_WITHOUT_VERIFIED_REBOOT')
        # Preserve the normal inventory's link checks, then verify the signed
        # ready plan, its layout and all six source-group database identities.
        initializer.inventory()
        if _validate_ready(plan)['key_id'] != expected_key_id:
            raise BackupError('REGISTERED_SCHEMA_KEY_MISMATCH')
        check_current()
        root.check()
        if prior == mount and not drift:
            return 'APFS_BINDING_VERIFIED' if mount else 'ORIGINAL_ROOT_BINDING_VERIFIED'
        updated = dict(doc, root_binding=binding, apfs_mount=mount)
        if drift:
            updated['apfs_recovery'] = {
                'previous_manifest_sha256': hashlib.sha256(encoded).hexdigest(),
                'previous_device': previous['device'], 'previous_boot_session_uuid': prior['boot_session_uuid']}
        _publish_registered_identity(root, encoded, identity.sign(updated, key), key, check_current)
        return 'APFS_DEVICE_REBOUND' if drift else 'APFS_BINDING_RECORDED'


def _is_boot_uuid(value):
    import uuid
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0
    except ValueError:
        return False


def _publish_registered_identity(root, original, signed, key, check_current):
    from . import storage_identity as identity

    # Only this transaction uses the reserved staging name. A killed process
    # may leave a partial file. Never use staging bytes as identity evidence.
    pending = '.' + identity.MANIFEST_NAME + '.apfs-pending'
    scratch = root.stat(pending)
    if scratch is not None:
        if (not stat.S_ISREG(scratch.st_mode) or stat.S_IMODE(scratch.st_mode) != 0o600
                or scratch.st_uid != os.getuid() or scratch.st_nlink != 1):
            raise BackupError('APFS_STAGING_IDENTITY_INVALID')
        os.unlink(pending, dir_fd=root.fd)
    content = identity.canonical(signed)
    root.write_new(pending, content)
    check_current()
    root.check()
    if (root.read(identity.MANIFEST_NAME) != original or root.read(pending) != content
            or identity.key_bytes(root.path / 'keys/receipt.key') != key
            or identity.root_binding(root.path) != signed['root_binding']):
        raise BackupError('REGISTERED_STORAGE_CHANGED_DURING_REOPEN')
    os.replace(pending, identity.MANIFEST_NAME, src_dir_fd=root.fd, dst_dir_fd=root.fd)
    os.fsync(root.fd)
