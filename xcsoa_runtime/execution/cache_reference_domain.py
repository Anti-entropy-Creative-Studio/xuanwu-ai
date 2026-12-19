"""Explicit Host binding of one derived cache to its original Outbox DBs.

No DB, ACL, dispatch or reference registry is created. A caller must supply the
complete physical writer manifest for this cache. This contract does not discover
unregistered writers and cannot qualify an unconfigured formal cache for GC.
"""
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import json
from pathlib import Path

from xcsoa_runtime.execution.outbox import OutboxOwner
from xcsoa_runtime.execution.outbox import canonical, digest


@dataclass(frozen=True, init=False)
class AttachmentCacheReferenceDomain:
    """Host-only immutable manifest, bound to concrete original owners."""
    reader: object
    _owners: tuple
    manifest_json: str
    manifest_sha256: str
    qualification = 'HOST_DECLARED_REFERENCE_DOMAIN_NOT_GLOBAL_DISCOVERY'

    def __init__(self, reader, *, owners, manifest, expected_manifest_sha256):
        required = {'schema','manifest_ref','cache_root','cache_root_identity',
                    'outbox_databases','writer_bindings','completeness'}
        if (type(manifest) is not dict or set(manifest) != required
                or manifest['schema'] != 'ATTACHMENT_CACHE_REFERENCE_DOMAIN_V1'
                or manifest['completeness'] != 'COMPLETE_FOR_THIS_CACHE_ROOT'
                or digest(manifest) != expected_manifest_sha256
                or type(manifest['manifest_ref']) is not str or not manifest['manifest_ref']):
            raise ValueError('EXACT_HOST_CACHE_WRITER_MANIFEST_REQUIRED')
        if getattr(reader, '_source_byte_cache', None) is None:
            raise ValueError('DERIVED_SOURCE_BYTE_CACHE_REQUIRED')
        if (type(owners) is not tuple or not 1 <= len(owners) <= 8
                or any(type(owner) is not OutboxOwner for owner in owners)):
            raise ValueError('ORIGINAL_OUTBOX_OWNERS_REQUIRED')
        if (manifest['cache_root'] != str(reader.root)
                or manifest['cache_root_identity'] != list(reader.root_identity)):
            raise ValueError('CACHE_ROOT_MANIFEST_MISMATCH')
        paths = manifest['outbox_databases']
        bindings = manifest['writer_bindings']
        if (type(paths) is not list or any(type(path) is not str for path in paths)
                or len(paths) != len(set(paths))
                or not paths or type(bindings) is not list or not bindings
                or any(type(row) is not dict or set(row) != {'writer_ref','outbox_database'}
                    or type(row['writer_ref']) is not str or not row['writer_ref'] for row in bindings)
                or {row['outbox_database'] for row in bindings} != set(paths)):
            raise ValueError('COMPLETE_CACHE_WRITER_BINDINGS_REQUIRED')
        if len({row['writer_ref'] for row in bindings}) != len(bindings):
            raise ValueError('UNIQUE_CACHE_WRITER_BINDINGS_REQUIRED')
        pairs = []
        for owner in owners:
            path = self._path(owner)
            st = path.stat()
            pairs.append((str(path), owner, (st.st_dev, st.st_ino)))
        if sorted(path for path,_,_ in pairs) != sorted(paths):
            raise ValueError('MANIFEST_OUTBOX_SET_MISMATCH')
        object.__setattr__(self, 'reader', reader)
        object.__setattr__(self, '_owners', tuple(sorted(pairs, key=lambda row: row[0])))
        object.__setattr__(self, 'manifest_json', canonical(manifest))
        object.__setattr__(self, 'manifest_sha256', expected_manifest_sha256)

    @staticmethod
    def _path(owner):
        path = next((row[2] for row in owner.connection.execute('PRAGMA database_list')
                     if row[1] == 'main'), None)
        if not path:
            raise ValueError('PHYSICAL_ORIGINAL_OUTBOX_REQUIRED')
        p = Path(path)
        if not p.is_absolute() or any(part.is_symlink() for part in (p,*p.parents)):
            raise ValueError('EXACT_PHYSICAL_OUTBOX_PATH_REQUIRED')
        return p

    def _require_identity(self):
        for path,owner,identity in self._owners:
            p = self._path(owner)
            st = p.stat()
            if str(p) != path or (st.st_dev,st.st_ino) != identity:
                raise ValueError('OUTBOX_DOMAIN_FILE_IDENTITY_CHANGED')
        with self.reader._root_fd():
            pass

    def _require_declared_writers(self):
        """The frozen manifest must still cover exactly the bound writers.

        The manifest is the Host's declared completeness evidence; this
        contract never searches the disk for an unregistered writer. Every
        declared writer must therefore still be bound to one original owner,
        and no owner may be locked that the manifest does not declare.
        """
        manifest = json.loads(self.manifest_json)
        declared = manifest['outbox_databases']
        if (digest(manifest) != self.manifest_sha256
                or manifest['completeness'] != 'COMPLETE_FOR_THIS_CACHE_ROOT'
                or len(self._owners) != len(declared)
                or len(manifest['writer_bindings']) != len(declared)
                or sorted(path for path,_,_ in self._owners) != sorted(declared)
                or {row['outbox_database'] for row in manifest['writer_bindings']}
                    != set(declared)):
            raise ValueError('CACHE_REFERENCE_DOMAIN_WRITER_SET_MISMATCH')
        for path,_,_ in self._owners:
            try:
                Path(path).stat()
            except OSError:
                raise ValueError('OUTBOX_DOMAIN_FILE_MISSING') from None

    def _declared_owners(self):
        """The manifest's declared writers, resolved to their bound owners.

        Resolution is by declared database path in stable path order, so the
        lock order is fixed by the manifest and never by discovery. A resolved
        owner must be the exact owner this domain bound, and its live file
        must still be the database the manifest declared for it.
        """
        manifest = json.loads(self.manifest_json)
        bound = {path:owner for path,owner,_ in self._owners}
        owners = []
        for path in sorted(manifest['outbox_databases']):
            owner = bound.get(path)
            if owner is None:
                raise ValueError('CACHE_REFERENCE_DOMAIN_WRITER_SET_MISMATCH')
            self.require_original_writer(owner)
            if str(self._path(owner)) != path:
                raise ValueError('OUTBOX_DOMAIN_FILE_IDENTITY_CHANGED')
            owners.append(owner)
        if len(owners) != len(self._owners):
            raise ValueError('CACHE_REFERENCE_DOMAIN_WRITER_SET_MISMATCH')
        return owners

    def require_original_writer(self, owner):
        """The actual calling coordinator cannot omit its own known writer."""
        if not any(bound is owner for _,bound,_ in self._owners):
            raise ValueError('CURRENT_WRITER_MISSING_FROM_CACHE_REFERENCE_DOMAIN')

    @contextmanager
    def disposition_fence(self, ctx, *, reader, selection, scan_budget=256):
        if reader is not self.reader:
            raise ValueError('CACHE_REFERENCE_DOMAIN_READER_MISMATCH')
        self._require_identity()
        binding = selection.binding
        with ExitStack() as stack:
            cuts = []
            for _,owner,_ in self._owners:
                cuts.append(stack.enter_context(owner.attachment_cache_disposition_fence(ctx,
                    artifact_id=binding.artifact_id,version=binding.version,
                    sha256=binding.sha256,scan_budget=scan_budget)))
            self._require_identity()
            blocked = next((cut for cut in cuts if cut['status'] != 'CLEAR'),None)
            yield dict(status='HOLD' if blocked else 'CLEAR',
                reason=None if blocked is None else blocked['reason'],
                manifest_sha256=self.manifest_sha256,
                qualification=self.qualification,
                declared_owner_databases=len(cuts))
            self._require_identity()

    @contextmanager
    def physical_disposition_fence(self, ctx, *, reader, sha256, scan_budget=256):
        """Fan one physical hash out across every declared original writer.

        A derived cache names its file by physical content, so two logical
        resources with equal bytes share one file. The exact fence above
        matches one logical identity and cannot see an in-flight alias in
        another resource; this method asks every declared writer the same
        physical-hash question and holds every writer locked until the caller
        leaves the context.

        All declared writers are locked in the frozen absolute-path order of
        the manifest and every lock is held through the caller's consumption
        window, so a writer cannot start a new reference while its physical
        file is being disposed. The aggregate clears only when every declared
        writer answered CLEAR and complete; any alias that is not provably
        terminal, any orphan, any truncated scan and any missing, changed or
        refused writer holds instead of clearing.

        The result is aggregate only: status, reason, the manifest digest and
        the declared writer count. No other writer's rows, resources, members,
        paths or recipients are disclosed, and no Outbox state is changed.
        """
        if reader is not self.reader:
            raise ValueError('CACHE_REFERENCE_DOMAIN_READER_MISMATCH')
        if (type(sha256) is not str or len(sha256) != 64
                or any(c not in '0123456789abcdef' for c in sha256)):
            raise ValueError('EXACT_PHYSICAL_HASH_QUERY_REQUIRED')
        if type(scan_budget) is not int or not 1 <= scan_budget <= 4096:
            raise ValueError('EXACT_PHYSICAL_HASH_QUERY_REQUIRED')
        self._require_declared_writers()
        self._require_identity()
        with ExitStack() as stack:
            cuts = []
            for owner in self._declared_owners():
                cuts.append(stack.enter_context(
                    owner.physical_attachment_cache_disposition_fence(
                        ctx,sha256=sha256,scan_budget=scan_budget)))
            self._require_declared_writers()
            self._require_identity()
            blocked = next((cut for cut in cuts
                if cut['status'] != 'CLEAR' or not cut['complete']),None)
            yield dict(status='HOLD' if blocked is not None else 'CLEAR',
                reason=(None if blocked is None
                    else (blocked['reason'] or 'OUTBOX_REFERENCE_SET_UNKNOWN')),
                manifest_sha256=self.manifest_sha256,
                qualification=self.qualification,
                declared_owner_databases=len(cuts))
            self._require_identity()

