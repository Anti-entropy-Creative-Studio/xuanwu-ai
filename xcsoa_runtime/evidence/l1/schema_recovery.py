"""Original L1 schema drills and coordinated, read-only product recovery snapshots."""
from contextlib import ExitStack, closing, contextmanager
import errno
import hashlib
from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import time
from xcsoa_m01.files import Directory, BackupError, canonical, digest, stamp, regular
from .schema_bootstrap import (_private_directory, _key, safe_path, validate_schema,
                              rebind_restored_schema, READY_FILE, maintenance_lock)
from .raw_physical_landing import RawPhysicalStorageInitializer


class RestoreTargetExists(FileExistsError, BackupError):
    """Stable target-exists classification; still caught as FileExistsError."""
    reason = 'RESTORE_TARGET_EXISTS'


class RestoreBundleMissing(FileNotFoundError, BackupError):
    """Stable bundle-missing classification; still caught as FileNotFoundError."""
    reason = 'RESTORE_BUNDLE_MISSING'


class RestoreManifestMissing(FileNotFoundError, BackupError):
    """Stable manifest-missing classification; still caught as FileNotFoundError."""
    reason = 'RESTORE_MANIFEST_MISSING'


class RestoreBundleNotDirectory(NotADirectoryError, BackupError):
    """Stable bundle-shape classification; still caught as NotADirectoryError."""
    reason = 'RESTORE_BUNDLE_NOT_DIRECTORY'


class RestoreManifestNotRegular(BackupError):
    """Stat-proved nonregular manifest input; hardlink denial stays original."""
    reason = 'RESTORE_MANIFEST_NOT_REGULAR'


def _reject_existing_restore_target(plan):
    try:
        os.lstat(plan.group_root)
    except FileNotFoundError:
        return
    raise RestoreTargetExists(errno.EEXIST, 'RESTORE_TARGET_EXISTS',
                              str(plan.group_root))


def _open_bundle(bundle):
    try:
        return Directory(bundle)
    except FileNotFoundError as error:
        raise RestoreBundleMissing(error.errno or errno.ENOENT,
                                   'RESTORE_BUNDLE_MISSING',
                                   error.filename) from error
    except NotADirectoryError as error:
        raise RestoreBundleNotDirectory(error.errno or errno.ENOTDIR,
                                        'RESTORE_BUNDLE_NOT_DIRECTORY',
                                        error.filename) from error


def _read_manifest(src):
    current = src.stat('manifest.json')
    if current is not None and not stat.S_ISREG(current.st_mode):
        try:
            # Reject the stat-proved nonregular input before read. A later
            # real read-time alias/identity rejection must never be relabelled
            # from this earlier observation. Use the original M01 predicate.
            regular(current)
        except BackupError as error:
            raise RestoreManifestNotRegular(
                'RESTORE_MANIFEST_NOT_REGULAR') from error
        raise RestoreManifestNotRegular('RESTORE_MANIFEST_NOT_REGULAR')
    try:
        return src.read('manifest.json')
    except FileNotFoundError as error:
        raise RestoreManifestMissing(error.errno or errno.ENOENT,
                                     'RESTORE_MANIFEST_MISSING',
                                     error.filename) from error


def inventory(root):
    result = {}
    with Directory(root) as d:
        for base, dirs, files in os.walk(root, followlinks=False):
            for name in dirs:
                p = Path(base) / name
                if p.is_symlink():
                    raise BackupError('SYMLINK_FAMILY_REJECTED')
            for name in files:
                p = Path(base) / name
                rel = p.relative_to(root).as_posix()
                s = p.lstat()
                if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
                    raise BackupError('NONREGULAR_FAMILY_REJECTED')
                if name.endswith('-journal'):
                    raise BackupError('JOURNAL_REQUIRES_OWNER_ADJUDICATION')
                if rel == 'keys/receipt.key' or name.endswith('-shm'):
                    continue
                result[rel] = {'stamp': list(stamp(s)), 'sha256': hashlib.sha256(d.read(rel)).hexdigest()}
    return result


def _synthetic(profile):
    if profile != 'ISOLATED_SYNTHETIC_ONLY':
        raise BackupError('PRODUCTION_OPERATIONS_APPROVAL_NOT_IMPLEMENTED')


def _validate_existing_runtime_capture(plan):
    """Qualify only the plan-bound existing runtime using its original RO owner.

    Bootstrap-only groups need no runtime provisioning. This does not change
    runtime reopen/provision or choose a formal schema/Source authority.
    """
    from .l1_chat_shards import ChatShardStore
    from .raw_storage_contract import namespace_hash_for_identity

    def deny_source(*args, **kwargs):
        raise PermissionError('STRUCTURAL_CAPTURE_HAS_NO_SOURCE_READ_GRANT')

    shards = safe_path(plan.group_root / 'shards')
    if not shards.exists():
        return
    namespace = namespace_hash_for_identity(*plan.namespace.key)
    if not namespace:
        raise BackupError('BOUND_RUNTIME_NAMESPACE_REQUIRED')
    store = None
    try:
        # The bootstrap initializer owns this separate, already-validated
        # global delivery index. It is not a ChatShardStore namespace.
        bootstrap = {'delivery-index.sqlite' + suffix for suffix in ('', '-wal', '-shm')}
        if any(child.name not in bootstrap | {namespace} for child in shards.iterdir()):
            raise BackupError('UNBOUND_RUNTIME_CAPTURE_FAMILY')
        root = safe_path(shards / namespace)
        if not root.exists():
            return
        store = ChatShardStore(root, namespace=plan.namespace,
            sources={plan.source_ref: plan.chat_id}, authorize=deny_source, create=False)
        index, shard = root / 'delivery-index.sqlite', store._path(plan.source_ref)
        names = {child.name for child in root.iterdir()}
        if not names:
            return
        expected = {index.name, shard.name}
        supported = expected | {name + suffix for name in expected for suffix in ('-wal', '-shm')}
        # Original message/resource Owner stores this bound chat's attachment
        # tree beside the SQLite shard. Original inventory/copy guards protect
        # those bytes; they are not an additional Source namespace or shard.
        if plan.chat_id in names and (root / plan.chat_id).is_dir():
            supported.add(plan.chat_id)
        if not names <= supported:
            raise BackupError('UNBOUND_RUNTIME_CAPTURE_FAMILY')
        if not expected <= names:
            raise BackupError('PARTIAL_RUNTIME_CAPTURE_FAMILY')
        store._validate_delivery_index(index)
        store._validate_shard(shard, plan.source_ref)
    except BackupError:
        raise
    except (ValueError, OSError) as error:
        raise BackupError('EXISTING_RUNTIME_CAPTURE_SCHEMA_UNQUALIFIED') from error
    finally:
        if store is not None:
            store.close()


def capture_bundle(plan, bundle, *, profile, quiet_reference):
    _synthetic(profile)
    plan.require_bound()
    if not quiet_reference:
        raise BackupError('CONTROLLED_SYNTHETIC_QUIET_WINDOW_REQUIRED')
    bundle = safe_path(bundle)
    _private_directory(bundle.parent)
    if bundle == plan.group_root or bundle.is_relative_to(plan.group_root):
        raise BackupError('OVERLAPPING_CAPTURE_ROOTS')
    with maintenance_lock(plan):
        # Original inventory rejects rollback journals before SQLite can open
        # a static hot-journal family. This is not an all-writer barrier.
        before = inventory(plan.group_root)
        validate_schema(plan)
        _validate_existing_runtime_capture(plan)
        bundle.mkdir(mode=0o700)
        with Directory(plan.group_root) as src, Directory(bundle) as dst:
            rows = [src.copy(rel, dst, 'data/' + rel) for rel in sorted(before)]
            after = inventory(plan.group_root)
            if before != after:
                raise BackupError('SOURCE_FAMILY_CHANGED_CAPTURE_INCOMPLETE')
            body = {'format': 'L1_M1_SYNTHETIC_BUNDLE_V1', 'state': 'CAPTURE_COMPLETE',
                    'plan': plan.payload(), 'files': rows, 'key_id': hashlib.sha256(_key(plan.group_root)).hexdigest(),
                    'quiet_reference': quiet_reference, 'profile': profile,
                    'secret_ref': 'EXTERNAL_ORIGINAL_KEY_REQUIRED',
                    'independent_physical_failure_domain': 'NOT_ESTABLISHED'}
            body['seal'] = hmac.new(_key(plan.group_root), canonical(body), hashlib.sha256).hexdigest()
            dst.write_new('manifest.json', canonical(body))
            dst.sync()
        return {'manifest_sha256': digest(body), 'file_count': len(rows), 'bundle': str(bundle)}


def _preflight_original_key(bundle, keypath):
    """Reject a missing/aliased external original key before bundle or target IO.

    This is preflight only: the descriptor-relative read below still enforces
    the original protection, identity and key-length checks at use time.
    """
    if keypath.is_relative_to(bundle):
        raise BackupError('SECRET_MUST_BE_EXTERNAL')
    try:
        s = keypath.stat(follow_symlinks=False)
    except FileNotFoundError:
        raise BackupError('EXTERNAL_ORIGINAL_KEY_MISSING') from None
    if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
        raise BackupError('EXTERNAL_ORIGINAL_KEY_NOT_REGULAR')
    if s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) != 0o600:
        raise BackupError('EXTERNAL_KEY_PROTECTION_REQUIRED')
    if s.st_size != 32:
        raise BackupError('EXTERNAL_ORIGINAL_KEY_INVALID')


def restore_bundle(bundle, plan, *, original_key_path, expected_manifest_sha256,
                   profile, role):
    _synthetic(profile)
    plan.require_bound()
    if role not in ('VERIFY', 'WORK'):
        raise BackupError('ISOLATED_RESTORE_ROLE_REQUIRED')
    bundle, keypath = safe_path(bundle), safe_path(original_key_path)
    _preflight_original_key(bundle, keypath)
    if plan.group_root.is_relative_to(bundle) or bundle.is_relative_to(plan.group_root):
        raise BackupError('OVERLAPPING_RESTORE_ROOTS')
    with Directory(keypath.parent) as kd:
        s = kd.stat(keypath.name)
        if s is None or s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) != 0o600:
            raise BackupError('EXTERNAL_KEY_PROTECTION_REQUIRED')
        key = kd.read(keypath.name)
    if len(key) != 32:
        raise BackupError('EXTERNAL_ORIGINAL_KEY_INVALID')
    with _open_bundle(bundle) as src:
        raw = _read_manifest(src)
        if hashlib.sha256(raw).hexdigest() != expected_manifest_sha256:
            raise BackupError('BUNDLE_MANIFEST_HASH_MISMATCH')
        doc = json.loads(raw)
        sig = doc.pop('seal', '')
        if not hmac.compare_digest(sig, hmac.new(key, canonical(doc), hashlib.sha256).hexdigest()):
            raise BackupError('BUNDLE_OR_ORIGINAL_KEY_MISMATCH')
        if doc.get('state') != 'CAPTURE_COMPLETE' or doc.get('format') != 'L1_M1_SYNTHETIC_BUNDLE_V1':
            raise BackupError('BUNDLE_INCOMPLETE')
        for field in ('namespace', 'chat_id', 'source_ref', 'group_id', 'schema_version', 'layout_mode'):
            if doc['plan'][field] != plan.payload()[field]:
                raise BackupError('BUNDLE_SOURCE_BINDING_MISMATCH')
        listed = {r['path'] for r in doc['files']}
        if len(listed) != len(doc['files']) or 'data/keys/receipt.key' in listed:
            raise BackupError('BUNDLE_FILESET_INVALID')
        if (bundle / 'data/keys/receipt.key').exists():
            raise BackupError('BUNDLE_PLAINTEXT_SECRET_REJECTED')
        actual = {'data/' + p for p in inventory(bundle / 'data')}
        if listed != actual:
            raise BackupError('BUNDLE_FILESET_INCOMPLETE')
        for row in doc['files']:
            content = src.read(row['path'])
            if len(content) != row['bytes'] or hashlib.sha256(content).hexdigest() != row['sha256']:
                raise BackupError('BUNDLE_FILE_CHECKSUM_FAILED')
        # Every byte is verified before creating WORK or opening any SQLite.
        _reject_existing_restore_target(plan)
        _private_directory(plan.raw_root)
        with maintenance_lock(plan):
            scopes = plan.raw_root / 'scopes'
            if not scopes.exists(): scopes.mkdir(mode=0o700)
            _private_directory(scopes)
            try:
                plan.group_root.mkdir(mode=0o700)
            except FileExistsError as error:
                raise RestoreTargetExists(error.errno or errno.EEXIST,
                                          'RESTORE_TARGET_EXISTS',
                                          str(plan.group_root)) from error
            with Directory(plan.group_root) as dest:
                for row in doc['files']:
                    src.copy(row['path'], dest, row['path'].removeprefix('data/'))
                dest.write_new('keys/receipt.key', key)
                dest.sync()
            hashes = {r['path']: r['sha256'] for r in doc['files']}
            RawPhysicalStorageInitializer(plan.group_root, layout_mode='SOURCE_GROUP_V1').rebind_restored_storage(
                expected_manifest_sha256=hashes['data/l1-storage-identity.json'],
                expected_key_id=doc['key_id'], recovery_reference=expected_manifest_sha256)
            result = rebind_restored_schema(plan,
                expected_ready_sha256=hashes['data/' + READY_FILE], recovery_reference=expected_manifest_sha256)
    return {'role': role, 'status': 'ISOLATED_RESTORE_PASS', 'plan_sha256': result['plan_sha256'],
            'external_reconciliation': 'NOT_RUN', 'production_restore': 'NOT_AUTHORIZED'}


def verify_original_writer(lease, origin, expected_writer, accepted_hashes):
    """Verify the held, original inode and one explicitly acknowledged Journal cut."""
    origin = safe_path(origin)
    fd = lease.fileno()
    acquire_file_lock(fd, non_blocking=True)
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or expected_writer != [info.st_dev, info.st_ino]
            or not os.path.samestat(info, (origin/'writer.lock').lstat())):
        raise BackupError('ORIGINAL_WRITER_IDENTITY_UNPROVEN')
    with Directory(origin) as src:
        current = hashlib.sha256(src.read('events.jsonl')).hexdigest()
    if current not in accepted_hashes:
        raise BackupError('ORIGINAL_JOURNAL_ADVANCED')
    return current


def exclude_original_writer(origin, expected_writer, prefix_sha256, terminal_sha256=None):
    origin = safe_path(origin)
    fd = os.open(origin/'writer.lock', os.O_RDWR | os.O_NOFOLLOW)
    lease = os.fdopen(fd, 'r+b')
    try:
        verify_original_writer(lease, origin, expected_writer, (prefix_sha256, terminal_sha256))
        return lease
    except BaseException:
        lease.close()
        raise


def relocate_work_backup(store_class, backup, dest, receipt, restore_id, raw):
    """Prepare the verified copy first. Retire the original writer at one durable rename."""
    from xcsoa_runtime.workspace.storage import Journal, RELOCATION_SCHEMA, durable_publish, sync_directory
    from xcsoa_runtime.workspace.work_records import ProjectionHeldError

    dest = safe_path(dest.absolute())
    binding = receipt['binding']
    origin = safe_path(binding['origin_journal_root'])
    prefix = receipt['prefix_sha256']
    cut = receipt['cut']
    expected = dict(restore_id=restore_id, stream_id=binding['stream_id'], old_root=binding['active_root'],
        new_root=str(dest/'Workspace'), new_journal_root=str(dest/'journal'), prefix_sha256=prefix,
        exclusion_proof_ref=receipt['quiet_reference'], origin_writer=receipt.get('origin_writer'))
    if len(raw.splitlines()) != cut or not raw.endswith(b'\n'):
        raise ProjectionHeldError('RESTORE_CUT_HASH_HOLD')

    def prepared_cut():
        # Trust only the original backup prefix followed immediately by the one
        # qualified relocation for this destination. Later destination facts survive retries.
        with Directory(dest/'journal') as image:
            image_raw = image.read('events.jsonl')
        if not image_raw.startswith(raw):
            raise ProjectionHeldError('RESTORE_CUT_HASH_HOLD')
        line, sep, suffix = image_raw[len(raw):].partition(b'\n')
        row = json.loads(line) if line and sep else {}
        if (row.get('kind') != 'WORK_STORAGE_RELOCATED' or row.get('required_schema') != RELOCATION_SCHEMA
                or row.get('seq') != cut+1 or row.get('event_id') != 'restore:'+restore_id
                or any(row.get(k) != v for k, v in expected.items())):
            raise ProjectionHeldError('NEW_ISOLATED_RESTORE_ROOT_REQUIRED')
        return raw+line+sep, bool(suffix)

    terminal, suffix = (prepared_cut() if dest.exists() else (None, False))
    terminal_hash = hashlib.sha256(terminal).hexdigest() if terminal is not None else None
    lease = exclude_original_writer(origin, expected['origin_writer'], prefix, terminal_hash)
    journal = store = None
    try:
        if terminal is None:
            # A published destination always contains the fence. Even a pre-W1
            # reader sees an unknown required schema and cannot start from it.
            with tempfile.TemporaryDirectory(dir=dest.parent) as temporary:
                stage = Path(temporary)/'restore'
                stage.mkdir(mode=0o700)
                for name, file_hash in receipt['files'].items():
                    data = (backup/name).read_bytes()
                    if hashlib.sha256(data).hexdigest() != file_hash:
                        raise BackupError('BACKUP_FILE_HASH_HOLD')
                    target = stage/name if name.startswith('journal/') else stage/'Workspace'/name
                    durable_publish(target,data,private=True)
                with Journal(stage/'journal',resume=True) as preparing:
                    preparing._work_records = store_class
                    preparing._origin_writer = lease
                    try:
                        preparing.event('WORK_STORAGE_RELOCATED',event_id='restore:'+restore_id,
                                        required_schema=RELOCATION_SCHEMA,**expected)
                    finally:
                        # Keep the source lock across the destination rename.
                        preparing._origin_writer = None
                if dest.exists():
                    raise ProjectionHeldError('NEW_ISOLATED_RESTORE_ROOT_REQUIRED')
                os.rename(stage, dest)
                sync_directory(dest.parent)
            terminal, suffix = prepared_cut()
            terminal_hash = hashlib.sha256(terminal).hexdigest()
        current = verify_original_writer(lease,origin,expected['origin_writer'],(prefix,terminal_hash))
        if current == prefix and suffix:
            raise ProjectionHeldError('UNCOMMITTED_RELOCATION_SUFFIX_HOLD')
        journal = Journal(dest/'journal',resume=True,_restore_origin=lease)
        store = store_class(dest/'Workspace',journal,candidate_label=binding['candidate_label'],_restore_binding=binding)
        store.replay()
        if current == prefix:
            journal._verify_disk_prefix(full=True)
            verify_original_writer(lease,origin,expected['origin_writer'],(prefix,))
            durable_publish(origin/'events.jsonl',terminal,replace=True,private=True)
        verify_original_writer(lease,origin,expected['origin_writer'],(terminal_hash,))
        journal._relocation_prepared = False
        return journal, store
    except BaseException:
        if store is not None:
            store.close()
        if journal is not None:
            journal.close()
        lease.close()
        raise


def _sqlite_file(path):
    path = safe_path(path)
    for entry in (path, Path(str(path)+'-wal'), Path(str(path)+'-shm'), Path(str(path)+'-journal')):
        try:
            st = entry.lstat()
        except FileNotFoundError:
            if entry == path:
                raise
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise BackupError('BACKUP_OWNER_PATH_UNQUALIFIED')
    return path


@contextmanager
def _outbox_cut(outbox):
    # PRAGMA database_list keeps its pathname even when the open DB is renamed.
    # Prove this exact file reacts to the registered Owner's SQLite writer lock.
    path = _sqlite_file(Path(outbox.connection.execute('PRAGMA database_list').fetchone()[2]))
    with closing(sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,timeout=0)) as witness:
        witness.execute('BEGIN IMMEDIATE')
        witness.rollback()
        with outbox._transaction():
            try:
                witness.execute('BEGIN IMMEDIATE')
            except sqlite3.OperationalError as exc:
                if getattr(exc,'sqlite_errorcode',None) != sqlite3.SQLITE_BUSY:
                    raise
            else:
                witness.rollback()
                raise BackupError('OUTBOX_OPEN_OWNER_PATH_CHANGED')
            yield


def _effect_grants(db):
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    wake = (dict(db.execute('SELECT state,count(*) FROM internal_wake_occurrences GROUP BY state'))
            if 'internal_wake_occurrences' in tables else {})
    attachments = dict(db.execute('SELECT phase,count(*) FROM outbox_attachment_steps GROUP BY phase'))
    approvals = 0
    approval_tables = {'archive_approvals','archive_approval_meta','archive_approval_consumptions',
                       'archive_approval_events'}
    if approval_tables & tables:
        if not approval_tables <= tables:
            raise BackupError('APPROVAL_OWNER_SCHEMA_INCOMPLETE')
        # A consumed approval can still back an old in-memory task-item grant.
        # Only the original issuer's durable revocation/clock floor proves expiry.
        approvals, = db.execute("SELECT count(*) FROM archive_approvals,archive_approval_meta "
                                "WHERE status='APPROVED' AND expires_at_ms>last_now_ms").fetchone()
    return wake, attachments, approvals


def _owner_files(root, *, raw=False):
    """Owner-local inventory, omitting the external key and SQLite intermediates."""
    files = {}
    for path in root.rglob('*'):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        rel = path.relative_to(root).as_posix()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise BackupError('BACKUP_OWNER_PATH_UNQUALIFIED')
        if raw and rel == 'keys/receipt.key':
            continue
        if raw and path.name.endswith(('.sqlite-wal','.sqlite-shm','.sqlite-journal')):
            base = path.with_name(path.name.rsplit('-',1)[0])
            _sqlite_file(base)
            if path.name.endswith('-journal'):
                raise BackupError('JOURNAL_REQUIRES_OWNER_ADJUDICATION')
            continue
        if raw and rel.startswith('keys/'):
            raise BackupError('BACKUP_UNSUPPORTED_SECRET')
        files[rel] = stamp(info)
    return files


def capture_owner_backup(runtime, storage, outbox, destination, *, timeout_seconds=15, service=None):
    """Capture one registered scope using its original Journal, DBs and bounded writer barriers."""
    from xcsoa_runtime.execution.outbox import OutboxOwner
    from xcsoa_runtime.model_provider.p3_model_admission import P3NativeProvider
    from xcsoa_runtime.workspace.storage import durable_publish, sync_directory
    from xcsoa_runtime.workspace.runtime_assembly import RuntimeAssembly
    from .five_type_storage import FiveTypeStorage
    if type(runtime) is not RuntimeAssembly or type(storage) is not FiveTypeStorage or type(outbox) is not OutboxOwner:
        raise BackupError('REGISTERED_BACKUP_OWNERS_REQUIRED')
    c = runtime.controller
    provider = c.provider
    if not isinstance(provider, P3NativeProvider) or provider.budget._journal is None:
        raise BackupError('ORIGINAL_DURABLE_ACCOUNT_REQUIRED')
    if (runtime.authority is not storage.session.authority or storage.session.chat_id != runtime.sources.context().conversation_ref
            or runtime.work_store is None or runtime.work_store.journal is not c.journal
            or runtime.work_store.output_records is None):
        raise BackupError('RUNTIME_BACKUP_OWNER_CLOSURE_REQUIRED')
    host = getattr(runtime, '_schema_host', None)
    if service is None and host is None:
        raise BackupError('REGISTERED_BACKUP_OWNERS_REQUIRED')
    if host is not None and (host.outbox is not outbox or host._bindings[runtime.scope].storage is not storage):
        raise BackupError('REGISTERED_BACKUP_OWNERS_REQUIRED')
    budget = provider.budget
    account_journal = budget._journal
    raw = storage.session.data_root
    dest = safe_path(destination)
    outbox_path = outbox.connection.execute('PRAGMA database_list').fetchone()[2]
    if not outbox_path or not 0 < timeout_seconds <= 120:
        raise BackupError('BOUNDED_FILE_BACKUP_REQUIRED')
    if any(dest.is_relative_to(p) or p.is_relative_to(dest) for p in
           (raw, provider.root, account_journal.root, runtime.work_store.root, c.journal.root, Path(outbox_path))):
        raise BackupError('OVERLAPPING_CAPTURE_ROOTS')
    deadline = time.monotonic() + timeout_seconds
    def check(*args):
        if time.monotonic() >= deadline:
            raise BackupError('OWNER_BACKUP_BARRIER_TIMEOUT')
        if service is not None:
            router = getattr(getattr(service, '_chat', None), 'router', None)
            if router is not None and callable(getattr(router, 'realtime_yield_requested', None)):
                if router.realtime_yield_requested():
                    raise BackupError('OWNER_BACKUP_YIELDED_TO_REALTIME')
    with ExitStack() as holds, tempfile.TemporaryDirectory(dir=dest.parent) as staging:
        locks = ([host._bindings[runtime.scope].io_lock] if host is not None else []) + [
            c.lock, budget.lock, c.journal._mutex, account_journal._mutex]
        for lock in locks:
            if not lock.acquire(timeout=max(0, deadline-time.monotonic())):
                raise BackupError('OWNER_BACKUP_BARRIER_TIMEOUT')
            holds.callback(lock.release)
        if not budget.compute_slot.acquire(blocking=False):
            raise BackupError('PROVIDER_CALL_IN_FLIGHT')
        holds.callback(budget.compute_slot.release)
        storage._assert_paths()
        raw_files = _owner_files(raw, raw=True)
        provider_files = _owner_files(provider.root)
        from .storage_identity import MANIFEST_NAME, validate_storage
        validate_storage(raw,layout_mode=storage.session.initializer.layout_mode)
        visibility = storage.session.raw_mgr.raw_root/'.l1/publication-visibility.sqlite'
        required = [raw/MANIFEST_NAME,visibility,storage.marker, storage.journal, *storage.paths.values(),
                    storage.session.store.root/'delivery-index.sqlite', storage.session.store._path(storage.session.source_ref)]
        if storage.session.initializer.layout_mode == 'SOURCE_GROUP_V1':
            required.append(raw/READY_FILE)
        if any(p.relative_to(raw).as_posix() not in raw_files for p in required):
            raise BackupError('RAW_OWNER_FILESET_INCOMPLETE')
        databases = {'outbox.sqlite':Path(outbox_path)}
        databases.update({'raw/'+rel:raw/rel for rel in raw_files if rel.endswith('.sqlite')})
        # Opening a separate source connection for backup avoids running backup on a writing handle.
        # Take every existing SQLite writer reservation before copying the first owner.
        if account_journal is not c.journal and not budget.owns_service_controller(c):
            raise BackupError('ORIGINAL_CONTROLLER_ACCOUNT_BINDING_REQUIRED')
        runtime.work_store.ensure_projected()
        holds.enter_context(_outbox_cut(outbox))
        protected_dbs = (set(databases.values()) - {Path(outbox_path)}) | set(runtime.work_store.paths.values()) | {
            runtime.work_store.output_records.path}
        for path in sorted(protected_dbs):
            check()
            lock_db = holds.enter_context(closing(sqlite3.connect(_sqlite_file(path).as_uri()+'?mode=rw',
                                                                  uri=True, timeout=0)))
            lock_db.execute('BEGIN IMMEDIATE')
        budget_state = account_journal.budget_view()
        if budget_state['account'] is None or budget._account != budget_state['account']:
            raise BackupError('ACCOUNT_BINDING_CHANGED')
        stage = Path(staging)/'image'
        receipt = runtime.work_store.capture_backup(stage, quiet_reference='BOUND_OWNER_CUT')
        for name, src in databases.items():
            check()
            dst = stage/name
            dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with closing(sqlite3.connect(src.as_uri()+'?mode=ro',uri=True)) as rd, closing(sqlite3.connect(dst)) as wr:
                rd.backup(wr, pages=64, progress=check)
            os.chmod(dst, 0o600)
        for prefix, root, files in [('raw',raw,raw_files),('provider',provider.root,provider_files)]:
            with Directory(root) as src, Directory(stage) as dst:
                for rel in files:
                    check()
                    if prefix+'/'+rel not in databases:
                        row = src.copy(rel, dst, prefix+'/'+rel, checkpoint=check)
                        receipt['files'][row['path']] = row['sha256']
        account_file = 'journal/events.jsonl'
        if account_journal is not c.journal:
            account_file = 'account/events.jsonl'
            account_journal._verify_disk_prefix(full=True)
            account_journal.verify_artifacts(account_journal._rows)
            # Account files include original settlement witnesses as well as the Journal.
            for rel in _owner_files(account_journal.root):
                check()
                if rel != 'writer.lock':
                    with Directory(account_journal.root) as src:
                        durable_publish(stage/'account'/rel,src.read(rel),private=True)
        if _owner_files(raw,raw=True) != raw_files or _owner_files(provider.root) != provider_files:
            raise BackupError('OWNER_CHANGED_DURING_BACKUP')
        if service is not None:
            receipt['original_resources'] = _registered_resource_identity(service, runtime, storage, outbox)
            receipt['previous_writers'] = [service.session_id, c.journal._clock_epoch, account_journal._clock_epoch]
        receipt.update(owners=dict(scope=list(runtime.scope.key),
            raw_base=storage.session.raw_mgr.raw_root.relative_to(raw).as_posix(),
            capture_db=storage.journal.relative_to(raw).as_posix(),visibility_db=visibility.relative_to(raw).as_posix(),
            seal_schema=storage._layout.get('seal_schema'), storage_layout=storage.marker.relative_to(raw).as_posix(),
            raw_required=[p.relative_to(raw).as_posix() for p in required],
            account_journal=account_file, account_ref=budget._account['account_ref'],
            account_cut=len(account_journal._rows), provider_files=sorted(provider_files),
            source_policy=runtime.authority.policy.fingerprint,
            model_profile=provider.expected_pins, outbox='outbox.sqlite',output='output.sqlite'))
        for path in stage.rglob('*'):
            rel = path.relative_to(stage).as_posix()
            if path.is_file() and rel != 'BACKUP_MANIFEST.json' and rel not in receipt['files']:
                with path.open('rb') as source:
                    receipt['files'][rel] = hashlib.file_digest(source,'sha256').hexdigest()
        manifest = stage/'BACKUP_MANIFEST.json'
        durable_publish(manifest, canonical(receipt), replace=True,private=True)
        manifest_hash = hashlib.sha256(manifest.read_bytes()).hexdigest()
        read_owner_backup(stage,expected_manifest_sha256=manifest_hash)
        check()
        # mkdir reserves the previously absent destination. Publish no partial visible backup.
        dest.mkdir(mode=0o700)
        try:
            os.replace(stage, dest)
        except BaseException:
            dest.rmdir()
            raise
        sync_directory(dest.parent)
        return dict(manifest_sha256=manifest_hash, cut=receipt['cut'], file_count=len(receipt['files']))


def read_owner_backup(bundle, *, expected_manifest_sha256):
    """Cold verification, including Owner SQL cuts, with no origin lock or restored writer."""
    from xcsoa_runtime.workspace.storage import fold_budget_reservations
    root = safe_path(bundle)
    with Directory(root) as directory:
        raw = directory.read('BACKUP_MANIFEST.json')
        if hashlib.sha256(raw).hexdigest() != expected_manifest_sha256:
            raise BackupError('BUNDLE_MANIFEST_HASH_MISMATCH')
        receipt = json.loads(raw)
        owners = receipt.get('owners')
        if not owners or receipt['schema'] != 'work-backup.v2':
            raise BackupError('MULTI_OWNER_MANIFEST_REQUIRED')
        files = receipt['files']
        required = {'journal/events.jsonl', 'output.sqlite', 'outbox.sqlite', owners['account_journal'],
                    *receipt['binding']['databases'].values(), *('raw/'+p for p in owners['raw_required']),
                    *('provider/'+p for p in owners['provider_files'])}
        actual = set(_owner_files(root)) - {'BACKUP_MANIFEST.json'}
        if not required <= files.keys() or actual != files.keys():
            raise BackupError('BACKUP_OWNER_FILESET_INCOMPLETE')
        for rel, expected in files.items():
            with directory.opened(rel) as fd, os.fdopen(fd,'rb',closefd=False) as source:
                if hashlib.file_digest(source,'sha256').hexdigest() != expected:
                    raise BackupError('BUNDLE_FILE_CHECKSUM_FAILED')
        journal = directory.read('journal/events.jsonl')
        journal_rows = [json.loads(line) for line in journal.splitlines()]
        linked_outputs = {row['pending_link']['output_id']: row['pending_link_sha256']
                          for row in journal_rows if row['kind'] == 'output_link_committed'}
        if (len(journal.splitlines()) != receipt['cut']
                or hashlib.sha256(journal).hexdigest() != receipt['prefix_sha256']):
            raise BackupError('JOURNAL_CUT_MISMATCH')
        account_rows = [json.loads(line) for line in directory.read(owners['account_journal']).splitlines()]
        if len(account_rows) != owners['account_cut']:
            raise BackupError('ACCOUNT_CUT_MISMATCH')
        account = fold_budget_reservations(account_rows)
        if account['account']['account_ref'] != owners['account_ref']:
            raise BackupError('ACCOUNT_CUT_MISMATCH')
        offsets = {}
        for rel in sorted(files):
            if not rel.endswith('.sqlite'):
                continue
            with closing(sqlite3.connect((root/rel).as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
                if db.execute('PRAGMA quick_check').fetchone() != ('ok',):
                    raise BackupError('BACKUP_SQLITE_INTEGRITY_HOLD')
                if rel in receipt['binding']['databases'].values():
                    offsets[rel] = db.execute('SELECT offset FROM consumer_state WHERE singleton=1').fetchone()[0]
                if db.execute('PRAGMA foreign_key_check').fetchone() is not None:
                    raise BackupError('BACKUP_SQLITE_FOREIGN_KEY_HOLD')
                if rel == 'raw/'+owners['capture_db']:
                    queries = ['SELECT manifest_path,manifest_sha FROM operations',
                               'SELECT raw_path,raw_sha FROM components WHERE raw_path IS NOT NULL']
                    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                    if owners['seal_schema'] and not {'deferred_captures','sealed_capture_batches'} <= tables:
                        raise BackupError('BACKUP_SEAL_SCHEMA_MISSING')
                    capture_watermark = (db.execute('SELECT coalesce(max(observation_sequence),0) FROM observations')
                                         .fetchone()[0] if 'observations' in tables else None)
                    seal_watermark = (db.execute('SELECT coalesce(max(cut_sequence),0) FROM sealed_capture_batches')
                                      .fetchone()[0] if 'sealed_capture_batches' in tables else None)
                    if 'observations' in tables:
                        queries.append('SELECT manifest_path,manifest_sha FROM observations')
                    if 'sealed_capture_batches' in tables:
                        queries.append('SELECT manifest_ref,manifest_sha256 FROM sealed_capture_batches')
                    for query in queries:
                        for path, sha in db.execute(query):
                            key = (Path('raw')/owners['raw_base']/path).as_posix()
                            if not sha or files.get(key) != sha:
                                raise BackupError('BACKUP_REFERENCED_RAW_OBJECT_MISSING')
                if rel == 'raw/'+owners['visibility_db']:
                    for path, sha in db.execute("SELECT relpath,content_sha256 FROM publication_visibility "
                            "WHERE state IN ('PROMOTED_TO_EVIDENCE','PUBLISHED_UNCOMMITTED','SHARED_OBSERVED')"):
                        if not path or not sha or files.get((Path('raw')/owners['raw_base']/path).as_posix()) != sha:
                            raise BackupError('BACKUP_REFERENCED_RAW_OBJECT_MISSING')
                if rel == 'output.sqlite':
                    bodies = dict(db.execute('SELECT output_id,pending_sha256 FROM output_parts'))
                    if any(bodies.get(ref) != sha for ref, sha in linked_outputs.items()):
                        raise BackupError('BACKUP_LINKED_OUTPUT_MISSING')
                if rel == 'outbox.sqlite':
                    wake, attachments, approvals = _effect_grants(db)
                    effect_cut, = db.execute('SELECT coalesce(max(seq),0) FROM execution_events').fetchone()
                    effects = dict(db.execute('SELECT state, count(*) FROM outbox_records GROUP BY state'))
        if set(offsets.values()) != {receipt['cut']}:
            raise BackupError('WORK_OWNER_CUT_MISMATCH')
    return dict(status='VERIFIED_READ_ONLY',cut=receipt['cut'],offsets=offsets, scope=owners['scope'],
                account_ref=owners['account_ref'],accounting_revision=account['accounting_revision'],
                requests=account['requests'], actual_seconds=account['actual_seconds'],
                unresolved=account['unresolved'],outbox_counts=effects, outbox_cut=effect_cut,
                capture_watermark=capture_watermark,seal_watermark=seal_watermark,
                output_count=len(bodies), account_cut=owners['account_cut'], wake_counts=wake,
                attachment_phases=attachments, outstanding_approvals=approvals)


def _registered_resource_identity(service, runtime, storage, outbox):
    """Read identities from the open product's registered owners, never from a new root."""
    from scripts.studio_product_service import ProductIngress
    from scripts.studio_sprint_online import ConsumerLease
    if (not isinstance(service, ProductIngress) or service.host.outbox is not outbox
            or service.host._bindings[service.scope].runtime is not runtime
            or service.host._bindings[service.scope].storage is not storage
            or not any(isinstance(lease, ConsumerLease) for lease in service.leases)):
        raise BackupError('PRODUCT_RESOURCE_OWNERS_REQUIRED')
    service.current(epoch=True)
    journal = runtime.controller.journal
    account = service.provider.budget._journal
    def identity(path):
        path = safe_path(path)
        s = path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
            raise BackupError('ORIGINAL_RESOURCE_IDENTITY_REQUIRED')
        return [str(path), s.st_dev, s.st_ino]
    model_path = safe_path(service.options['model_lease_path'])
    return dict(work=identity(journal.root/'writer.lock'),account=identity(account.root/'writer.lock'),
                provider_root=str(service.provider.root), model=identity(model_path) if model_path.exists() else None,
                outbox=identity(outbox.connection.execute('PRAGMA database_list').fetchone()[2]),
                raw=identity(storage.journal),service=[identity(lock.path) for lock in service.leases])


def qualify_owner_takeover(service, backup, *, expected_manifest_sha256):
    """The new product session keeps its original service/consumer locks; recover in place."""
    from xcsoa_runtime.model_provider.provider_health import _open_lease, _residency_dispatch_lock
    from xcsoa_runtime.workspace.work_trace import unresolved_operations, fold_work
    from xcsoa_runtime.workspace.storage import TRACE_V2
    read_owner_backup(backup, expected_manifest_sha256=expected_manifest_sha256)
    with Directory(safe_path(backup)) as src:
        raw = src.read('BACKUP_MANIFEST.json')
    if hashlib.sha256(raw).hexdigest() != expected_manifest_sha256:
        raise BackupError('BUNDLE_MANIFEST_HASH_MISMATCH')
    receipt = json.loads(raw)
    binding = service.host._bindings[service.scope]
    runtime = binding.runtime
    c = runtime.controller
    budget = c.provider.budget
    ledger = budget._journal
    outbox = service.host.outbox
    with binding.io_lock, c.lock, budget.lock, c.journal._mutex, ledger._mutex, ExitStack() as holds:
        if not budget.compute_slot.acquire(blocking=False):
            raise BackupError('PROVIDER_CALL_IN_FLIGHT')
        holds.callback(budget.compute_slot.release)
        if (not (receipt.get('original_resources') or {}).get('model')
                or receipt['owners']['model_profile'] != c.provider.expected_pins
                or receipt['owners']['source_policy'] != runtime.authority.policy.fingerprint
                or receipt.get('original_resources') != _registered_resource_identity(service, runtime, binding.storage, outbox)
                or receipt['owners']['scope'] != list(runtime.scope.key)
                or receipt['binding']['stream_id'] != runtime.work_store.binding['stream_id']):
            raise BackupError('ORIGINAL_RESOURCE_IDENTITY_REQUIRED')
        previous = receipt.get('previous_writers', ())
        current_writers = [service.session_id, c.journal._clock_epoch, ledger._clock_epoch]
        if len(previous) != len(current_writers) or any(old == new for old,new in zip(previous,current_writers)):
            raise BackupError('OLD_WRITER_STILL_ACTIVE')
        # The snapshot never replaces the live accounting/effect history.
        if ledger is not c.journal and not budget.owns_service_controller(c):
            raise BackupError('ORIGINAL_CONTROLLER_ACCOUNT_BINDING_REQUIRED')
        current = c.journal.committed_ingress_view()
        c.journal.committed_ingress_view(receipt['cut'],prefix_sha256=receipt['prefix_sha256'])
        account_cut = receipt['owners']['account_cut']
        ledger.committed_ingress_view(account_cut, prefix_sha256=receipt['files'][receipt['owners']['account_journal']],
                                      after=account_cut)
        state = ledger.budget_view()
        if (state['account']['account_ref'] != receipt['owners']['account_ref']
                or state['unresolved'] or state['uncertain'] or ledger._budget_live or budget._retrieval_live
                or getattr(runtime,'_background_grants',{})):
            raise BackupError('OLD_ACCOUNT_GRANTS_UNRESOLVED')
        claims = c.journal._validate_call_claim_history(c.journal._rows,view=current)
        if claims['grants'].keys() != claims['bound'].keys():
            raise BackupError('OLD_CALL_GRANTS_UNRESOLVED')
        for wid in {r['work_id'] for r in current['events'] if r['kind']=='WORK_CREATED' and r.get('trace_schema') == TRACE_V2}:
            if any(unresolved_operations(fold_work(current['events'],wid))):
                raise BackupError('OLD_WORK_GRANTS_UNRESOLVED')
        model_path = service.options['model_lease_path']
        with closing(_open_lease(model_path)) as model, closing(_residency_dispatch_lock(model_path)), _outbox_cut(outbox):
            st = os.fstat(model.fileno())
            if [st.st_dev,st.st_ino] != receipt['original_resources']['model'][1:]:
                raise BackupError('OLD_MODEL_GRANT_UNRESOLVED')
            active = outbox.connection.execute("SELECT 1 FROM outbox_records WHERE state IN "
                "('LEASED','SENDING','UNKNOWN_DELIVERY') LIMIT 1").fetchone()
            wake, attachments, approvals = _effect_grants(outbox.connection)
            if (active or wake.keys() & {'CLAIMED','UNKNOWN'} or approvals
                    or attachments.keys() & {'UPLOADING','UPLOAD_UNKNOWN','SENDING','SEND_UNKNOWN'}):
                raise BackupError('OLD_EFFECT_GRANT_UNRESOLVED')
            service.current(epoch=True)
            return dict(status='ACTIVE_ORIGINAL_ROOT',cut=current['cut'],
                        stream_id=runtime.work_store.binding['stream_id'], account_revision=state['accounting_revision'])
