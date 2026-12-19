"""Read-only CURRENT file seam over original source/Artifact/ACL owners.

The trusted host supplies the existing owner's CURRENT resolver and per-file
ACL/usage check. This module stores no registry, selects no 'latest' filename,
and performs no send. A selection or byte proof is never an outbound grant.
"""
from contextlib import contextmanager
from dataclasses import dataclass, field
import json
import os
from pathlib import Path, PurePosixPath
import stat
import time
import uuid

from xcsoa_runtime.auth import identifier
from xcsoa_runtime.workspace.storage import canonical
from xcsoa_runtime.workspace.storage import digest


@dataclass(frozen=True)
class ArtifactFileBinding:
    """Immutable projection returned by the original Artifact owner, host-only.

    storage_ref is relative to an explicitly installed private root. Provenance
    uses the existing RuntimeSources dependency vocabulary, not a new ACL.
    Metadata does not confer CURRENT status, confirmation or license approval.
    """
    artifact_id: str
    version: int
    state: str
    kind: str
    storage_ref: str
    sha256: str
    filename: str
    media_type: str
    provenance_json: str
    access_label: str
    usage_label: str
    license_ref: str

    def __post_init__(self):
        if (not identifier(self.artifact_id) or type(self.version) is not int or self.version < 1
                or self.state not in ('DRAFT', 'CONFIRMED', 'CURRENT', 'SUPERSEDED', 'ARCHIVED')
                or self.kind not in ('GOVERNED_ARTIFACT', 'EPHEMERAL_EXPORT')):
            raise ValueError('EXACT_ARTIFACT_VERSION_REQUIRED')
        if type(self.storage_ref) is not str:
            raise ValueError('HOST_RELATIVE_FILE_REF_REQUIRED')
        path = PurePosixPath(self.storage_ref)
        if (not path.parts or path.is_absolute() or '..' in path.parts
                or str(path) != self.storage_ref or '\\' in self.storage_ref
                or '\x00' in self.storage_ref):
            raise ValueError('HOST_RELATIVE_FILE_REF_REQUIRED')
        if (type(self.sha256) is not str or len(self.sha256) != 64
                or any(c not in '0123456789abcdef' for c in self.sha256)):
            raise ValueError('ACTUAL_FILE_SHA256_REQUIRED')
        if (type(self.filename) is not str or not self.filename
                or self.filename in ('.', '..') or any(c in self.filename for c in '/\\\x00\r\n')
                or type(self.media_type) is not str or not self.media_type
                or not all(identifier(x) for x in (self.access_label, self.usage_label, self.license_ref))):
            raise ValueError('FILE_USAGE_AND_DISPLAY_METADATA_REQUIRED')
        if type(self.provenance_json) is not str:
            raise ValueError('ORIGINAL_SOURCE_PROVENANCE_REQUIRED')
        try:
            rows = json.loads(self.provenance_json)
            valid = (type(rows) is list and bool(rows) and all(type(x) is dict for x in rows)
                     and canonical(rows) == self.provenance_json)
        except (ValueError, TypeError):
            valid = False
        if not valid:
            raise ValueError('ORIGINAL_SOURCE_PROVENANCE_REQUIRED')


@dataclass(frozen=True)
class CurrentFileSelection:
    binding: ArtifactFileBinding
    scope_sha256: str
    purpose: str
    file_identity: tuple
    lineage: tuple
    work_lease: object = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class VerifiedArtifactBytes:
    selection: CurrentFileSelection
    raw: bytes = field(repr=False)

    def receipt(self):
        """No absolute/relative filesystem path or raw content in the receipt."""
        b = self.selection.binding
        return dict(schema='CURRENT_ARTIFACT_BYTES_V1', artifact_id=b.artifact_id,
                    version=b.version, sha256=digest(self.raw), bytes=len(self.raw),
                    filename=b.filename, media_type=b.media_type,
                    access_label=b.access_label, usage_label=b.usage_label, license_ref=b.license_ref,
                    scope_sha256=self.selection.scope_sha256,
                    provenance=json.loads(b.provenance_json), outbound_authorization='NOT_GRANTED')


def _identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
            st.st_mode, st.st_uid, st.st_nlink)


class CurrentArtifactReader:
    """Host-installed adapter, never expose resolver/root/ACL arguments to a model.

    resolve_current(ctx, artifact_id) -> tuple[ArtifactFileBinding, ...]. Zero,
    multiple, stale or ephemeral candidates fail closed. authorize_file receives
    (ctx, exact_binding, phase) and must return the singleton True after fresh
    object ACL, audience and usage checks; errors/UNKNOWN propagate as denial.
    max_bytes is the host's resource policy, not inferred from a model plan.
    """
    def __init__(self, sources, *, root, resolve_current, authorize_file, max_bytes):
        if (not callable(resolve_current) or not callable(authorize_file)
                or type(max_bytes) is not int or max_bytes < 1):
            raise ValueError('EXPLICIT_ORIGINAL_ARTIFACT_OWNERS_REQUIRED')
        self.sources = sources
        self.root = Path(root)
        if not self.root.is_absolute() or '..' in self.root.parts:
            raise ValueError('EXPLICIT_PRIVATE_ARTIFACT_ROOT_REQUIRED')
        self.resolve_current = resolve_current
        self.authorize_file = authorize_file
        self.max_bytes = max_bytes
        self._source_byte_cache = None
        self.root_identity = None
        with self._root_fd() as fd:
            st = os.fstat(fd)
            self.root_identity = (st.st_dev, st.st_ino)

    @classmethod
    def from_source_catalog(cls, sources, *, root, authorize_file, max_bytes,
                            cache_ttl_ms=3_600_000, cache_clock_ms=None,
                            cache_reference_domain_factory=None):
        """Adapt the original RuntimeSources SQL catalog; files are derived only.

        The source facade must provide resolve_current_artifact(ctx, id) and
        read_artifact_version(ctx, id, version, sha256). No write/lifecycle API
        is called. Missing cache files may be created on fresh selection only.
        The verified cache inode's mtime records materialization age, not source
        authority. Expired entries are denied and left for owner-controlled GC;
        no lease, deletion or Outbox state is inferred here.
        """
        cache = _SourceArtifactByteCache(sources, ttl_ms=cache_ttl_ms,
                                         clock_ms=cache_clock_ms)
        reader = cls(sources, root=root, resolve_current=cache.resolve,
                     authorize_file=authorize_file, max_bytes=max_bytes)
        cache.reader = reader
        reader._source_byte_cache = cache
        cache.reference_domain = None
        if cache_reference_domain_factory is not None:
            from integration.business_b.media_cache import bind_cache_policy

            if not callable(cache_reference_domain_factory):
                raise TypeError('ORIGINAL_M10_CACHE_DOMAIN_FACTORY_REQUIRED')
            domain = cache_reference_domain_factory(reader)
            bind_cache_policy(reader, reference_domain=domain, ttl_ms=cache.ttl_ms)
            cache.reference_domain = domain
        return reader

    @contextmanager
    def _root_fd(self):
        # Walk every ancestor without symlink following (O_NOFOLLOW on only the
        # final absolute component would still follow a replaced parent).
        fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
        try:
            for name in self.root.parts[1:]:
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
            st = os.fstat(fd)
            if st.st_uid != os.getuid() or st.st_mode & 0o077:
                raise ValueError('PRIVATE_ARTIFACT_ROOT_REQUIRED')
            if self.root_identity is not None and (st.st_dev, st.st_ino) != self.root_identity:
                raise ValueError('ARTIFACT_ROOT_REPLACED')
            yield fd
        finally:
            os.close(fd)

    def current_metadata(self, ctx, artifact_id):
        """Resolve the CURRENT rights-checked binding for derived candidate lookup."""
        return self._current(ctx, artifact_id, 'select', verify_bytes=False)

    def _current(self, ctx, artifact_id, phase, *, verify_bytes=True):
        self.sources.require(ctx, 'READ')
        if not identifier(artifact_id):
            raise ValueError('STABLE_ARTIFACT_ID_REQUIRED')
        rows = self.resolve_current(ctx, artifact_id)
        if type(rows) is not tuple or len(rows) != 1:
            raise ValueError('ONE_EXACT_CURRENT_ARTIFACT_REQUIRED')
        b = rows[0]
        if (type(b) is not ArtifactFileBinding or b.artifact_id != artifact_id
                or b.state != 'CURRENT' or b.kind != 'GOVERNED_ARTIFACT'):
            raise ValueError('GOVERNED_CURRENT_ARTIFACT_REQUIRED')
        if (b.usage_label != 'SANCTIONED_RETRIEVAL' or b.license_ref == 'UNKNOWN'
                or b.access_label == 'UNKNOWN'):
            raise PermissionError('SANCTIONED_SOURCE_RIGHTS_REQUIRED')
        self.sources.validate_dependencies(ctx, json.loads(b.provenance_json))
        if self.authorize_file(ctx, b, phase) is not True:
            raise PermissionError('CURRENT_FILE_ACL_REQUIRED')
        if verify_bytes and self._source_byte_cache is not None:
            self._source_byte_cache.read(ctx, b)
            self.sources.validate_dependencies(ctx, json.loads(b.provenance_json))
        self.sources.require(ctx, 'READ')
        return b

    def _read(self, b, *, _expired_gc_identity_only=False):
        with self._root_fd() as rootfd:
            opened = []
            parent = rootfd
            try:
                parts = PurePosixPath(b.storage_ref).parts
                for name in parts[:-1]:
                    parent = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                    opened.append(parent)
                    st = os.fstat(parent)
                    if st.st_uid != os.getuid() or st.st_mode & 0o077:
                        raise ValueError('PRIVATE_ARTIFACT_DIRECTORY_REQUIRED')
                # NONBLOCK prevents special-file replacement from hanging open.
                fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
                opened.append(fd)
                before = os.fstat(fd)
                if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                        or before.st_uid != os.getuid() or before.st_mode & 0o077
                        or before.st_size > self.max_bytes):
                    raise ValueError('PRIVATE_REGULAR_ARTIFACT_FILE_REQUIRED')
                chunks = []
                remaining = self.max_bytes + 1
                while remaining:
                    chunk = os.read(fd, min(remaining, 1024 * 1024))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                raw = b''.join(chunks)
                if (len(raw) > self.max_bytes or len(raw) != before.st_size
                        or _identity(os.fstat(fd)) != _identity(before) or digest(raw) != b.sha256):
                    raise ValueError('ARTIFACT_BYTES_CHANGED')
                lineage = tuple((os.fstat(x).st_dev, os.fstat(x).st_ino) for x in opened)
                # Reopen the path from the pinned root. A detached fd alone must
                # not allow an old inode to masquerade as CURRENT.
                with self._root_fd() as freshroot:
                    fresh = []
                    current = freshroot
                    try:
                        for i, name in enumerate(parts):
                            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                            if i < len(parts) - 1:
                                flags |= os.O_DIRECTORY
                            current = os.open(name, flags, dir_fd=current)
                            fresh.append(current)
                            if i < len(parts) - 1:
                                st = os.fstat(current)
                                if st.st_uid != os.getuid() or st.st_mode & 0o077:
                                    raise ValueError('PRIVATE_ARTIFACT_DIRECTORY_REQUIRED')
                        if (tuple((os.fstat(x).st_dev, os.fstat(x).st_ino) for x in fresh) != lineage
                                or _identity(os.fstat(current)) != _identity(before)):
                            raise ValueError('ARTIFACT_PATH_REPLACED')
                    finally:
                        for x in reversed(fresh):
                            os.close(x)
                identity = _identity(before)
                if self._source_byte_cache is not None and not _expired_gc_identity_only:
                    self._source_byte_cache.require_fresh(identity)
                return raw, identity, lineage
            finally:
                for x in reversed(opened):
                    os.close(x)

    def select(self, ctx, artifact_id, *, expected_version=None, cache_work=None,
               cache_owner=None):
        b = self._current(ctx, artifact_id, 'select')
        if expected_version is not None and (type(expected_version) is not int
                                            or expected_version != b.version):
            raise ValueError('STALE_SELECTION')
        work_lease = None
        if self._source_byte_cache is not None:
            work_lease = self._source_byte_cache.materialize(
                ctx, b, cache_work=cache_work, cache_owner=cache_owner)
        elif cache_work is not None:
            raise ValueError('ORIGINAL_M10_DERIVED_CACHE_REQUIRED')
        _, identity, lineage = self._read(b)
        if self._current(ctx, artifact_id, 'after_select') != b:
            raise ValueError('CURRENT_ARTIFACT_CHANGED')
        if self._source_byte_cache is not None:
            self._source_byte_cache.require_fresh(identity)
            if work_lease is not None:
                work_lease.check(ctx, reader=self, filename=b.storage_ref,
                    source_identity=(b.artifact_id, b.version, b.provenance_json),
                    sha256=b.sha256, identity=identity, now_ms=self._source_byte_cache._now())
        return CurrentFileSelection(
            b, digest(list(self.sources.scope_key(ctx))), ctx.purpose, identity, lineage, work_lease)

    def read_selected(self, ctx, selection, *, phase='read'):
        if (type(selection) is not CurrentFileSelection
                or phase not in ('read', 'before_upload', 'before_send')):
            raise ValueError('EXACT_CURRENT_SELECTION_REQUIRED')
        self.sources.require(ctx, 'READ')
        if (selection.scope_sha256 != digest(list(self.sources.scope_key(ctx)))
                or selection.purpose != ctx.purpose):
            raise PermissionError('ARTIFACT_SELECTION_SCOPE_CHANGED')
        b = self._current(ctx, selection.binding.artifact_id, phase)
        if b != selection.binding:
            raise ValueError('CURRENT_ARTIFACT_CHANGED')
        if self._source_byte_cache is not None:
            from integration.business_b.media_cache import WorkCacheLease, cache_policy_bound

            if cache_policy_bound(self) and type(selection.work_lease) is not WorkCacheLease:
                raise PermissionError('EXACT_CACHE_WORK_LEASE_REQUIRED')
        raw, identity, lineage = self._read(b)
        if identity != selection.file_identity or lineage != selection.lineage:
            raise ValueError('SELECTED_ARTIFACT_IDENTITY_CHANGED')
        if self._current(ctx, b.artifact_id, 'after_' + phase) != b:
            raise ValueError('CURRENT_ARTIFACT_CHANGED')
        if self._source_byte_cache is not None:
            self._source_byte_cache.require_fresh(identity)
            if selection.work_lease is not None:
                selection.work_lease.check(ctx, reader=self, filename=b.storage_ref,
                    source_identity=(b.artifact_id, b.version, b.provenance_json),
                    sha256=b.sha256, identity=identity, now_ms=self._source_byte_cache._now())
        return VerifiedArtifactBytes(selection, raw)

    def revalidate_for_send(self, ctx, prepared, *, phase='before_send'):
        """C13 must call at each real upload/message boundary under its own gate.

        Returns exact immutable bytes; does not submit, consume an approval, or
        guarantee a filesystem/ACL transaction with a later external API call.
        The original Outbox owns serialization, outbound approval and ACKs.
        """
        if type(prepared) is not VerifiedArtifactBytes or phase not in ('before_upload', 'before_send'):
            raise ValueError('PREPARED_ARTIFACT_BYTES_REQUIRED')
        current = self.read_selected(ctx, prepared.selection, phase=phase)
        if type(prepared.raw) is not bytes or current.raw != prepared.raw:
            raise ValueError('PREPARED_ARTIFACT_BYTES_CHANGED')
        return current

    def collect_expired_cache(self, ctx, selection, *, reference_domain, scan_budget=256):
        """Dispose one expired derived inode under the declared original owners.

        The Host must bind every referencing Outbox DB in the explicit domain.
        This method grants no Source/CURRENT or outbound permission. A missing
        domain, incomplete scan, active/unknown reference or changed inode holds.
        """
        from xcsoa_runtime.execution.cache_reference_domain import AttachmentCacheReferenceDomain
        from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock, release_file_lock
        if (type(selection) is not CurrentFileSelection
                or type(reference_domain) is not AttachmentCacheReferenceDomain
                or self._source_byte_cache is None):
            raise ValueError('EXPLICIT_DERIVED_CACHE_REFERENCE_DOMAIN_REQUIRED')
        self.sources.require(ctx, 'READ')
        if (selection.scope_sha256 != digest(list(self.sources.scope_key(ctx)))
                or selection.purpose != ctx.purpose):
            raise PermissionError('ARTIFACT_SELECTION_SCOPE_CHANGED')
        binding = self._current(ctx, selection.binding.artifact_id, 'read')
        if binding != selection.binding:
            raise ValueError('CURRENT_ARTIFACT_CHANGED')
        # Source-catalog caches use a flat deterministic derived basename.
        name = binding.storage_ref
        if ('/' in name or not name.startswith('source-artifact-') or not name.endswith('.bin')):
            raise ValueError('DERIVED_CACHE_BASENAME_REQUIRED')
        with reference_domain.disposition_fence(ctx, reader=self, selection=selection,
                                               scan_budget=scan_budget) as cut:
            if cut['status'] != 'CLEAR':
                return dict(cut, status='HOLD', collected=False)
            with self._root_fd() as rootfd:
                acquire_file_lock(rootfd)
                try:
                    _,identity,lineage = self._read(binding, _expired_gc_identity_only=True)
                    if identity != selection.file_identity or lineage != selection.lineage:
                        raise ValueError('SELECTED_ARTIFACT_IDENTITY_CHANGED')
                    age = self._source_byte_cache._now() - identity[3] // 1_000_000
                    if age < self._source_byte_cache.ttl_ms:
                        return dict(cut, status='RETAINED', reason='CACHE_NOT_EXPIRED', collected=False)
                    # CURRENT metadata alone cannot rebuild the expired bytes.
                    self._source_byte_cache.read(ctx, binding)
                    if self._current(ctx, binding.artifact_id, 'after_read') != binding:
                        raise ValueError('CURRENT_ARTIFACT_CHANGED')
                    if _identity(os.stat(name, dir_fd=rootfd, follow_symlinks=False)) != identity:
                        raise ValueError('ARTIFACT_PATH_REPLACED')
                    os.unlink(name, dir_fd=rootfd)
                    os.fsync(rootfd)
                finally:
                    release_file_lock(rootfd)
            return dict(cut, status='COLLECTED', reason=None, collected=True,
                        artifact_id=binding.artifact_id, version=binding.version,
                        sha256=binding.sha256, scope_sha256=selection.scope_sha256)


class _SourceArtifactByteCache:
    """Read-only SQL-owner projection, with a disposable private byte cache.

    Metadata/versions/CURRENT/ACL remain in the existing source owner. Cache
    names cannot be chosen by the model and never confer CURRENT status.
    """
    def __init__(self, sources, *, ttl_ms=3_600_000, clock_ms=None):
        if not all(callable(getattr(sources, name, None)) for name in
                   ('resolve_current_artifact', 'read_artifact_version')):
            raise ValueError('ORIGINAL_SOURCE_ARTIFACT_CATALOG_REQUIRED')
        self.sources = sources
        self.reader = None
        if type(ttl_ms) is not int or ttl_ms < 1:
            raise ValueError('MEDIA_CACHE_TTL_INVALID')
        if clock_ms is not None and not callable(clock_ms):
            raise ValueError('MEDIA_CACHE_CLOCK_INVALID')
        self.ttl_ms = ttl_ms
        self.clock_ms = clock_ms if clock_ms is not None else lambda: time.time_ns() // 1_000_000
        self._now()

    def _now(self):
        value = self.clock_ms()
        if type(value) is not int or value < 0:
            raise ValueError('MEDIA_CACHE_CLOCK_INVALID')
        return value

    def require_fresh(self, identity):
        # _read supplies the verified regular inode's identity. This timestamp
        # limits reuse only; M10 CURRENT/Source/ACL/hash remain separate gates.
        materialized_at_ms = identity[3] // 1_000_000
        age = self._now() - materialized_at_ms
        if age < 0:
            raise ValueError('MEDIA_CACHE_CLOCK_ROLLBACK')
        if age >= self.ttl_ms:
            raise ValueError('MEDIA_CACHE_EXPIRED')

    def resolve(self, ctx, artifact_id):
        self.sources.require(ctx, 'READ')
        rows = self.sources.resolve_current_artifact(ctx, artifact_id)
        if type(rows) is not tuple:
            raise ValueError('EXACT_SOURCE_CATALOG_ROWS_REQUIRED')
        bindings = []
        expected = set(ArtifactFileBinding.__dataclass_fields__) - {'storage_ref'}
        for row in rows:
            if type(row) is ArtifactFileBinding:
                row = {k: getattr(row, k) for k in expected}
            if type(row) is not dict or set(row) != expected:
                raise ValueError('EXACT_SOURCE_CATALOG_METADATA_REQUIRED')
            # The SQL owner supplies metadata, never an authoritative disk path.
            name = 'source-artifact-' + digest([list(self.sources.scope_key(ctx)), ctx.purpose,
                                               row['artifact_id'], row['version'], row['sha256']]) + '.bin'
            bindings.append(ArtifactFileBinding(**row, storage_ref=name))
        self.sources.require(ctx, 'READ')
        return tuple(bindings)

    def read(self, ctx, binding):
        self.sources.require(ctx, 'READ')
        raw = self.sources.read_artifact_version(ctx, binding.artifact_id,
                                                  binding.version, binding.sha256)
        if (type(raw) is not bytes or len(raw) > self.reader.max_bytes
                or digest(raw) != binding.sha256):
            raise ValueError('SOURCE_ARTIFACT_BYTES_CHANGED')
        self.sources.require(ctx, 'READ')
        return raw

    def materialize(self, ctx, binding, *, cache_work=None, cache_owner=None):
        from integration.business_b.media_cache import cache_policy_bound, cache_policy_manifest, stage_work_cache

        if cache_policy_bound(self.reader):
            if cache_work is None or self.reference_domain is None:
                raise PermissionError('EXACT_CACHE_WORK_AND_REFERENCE_DOMAIN_REQUIRED')
            lease, _ = stage_work_cache(
                self.reader, ctx, work=cache_work, reference_domain=self.reference_domain,
                owner=cache_owner, filename=binding.storage_ref,
                source_identity=(binding.artifact_id, binding.version, binding.provenance_json),
                sha256=binding.sha256, raw=self.read(ctx, binding), clock_ms=self._now,
                revalidate=lambda: self.reader._current(ctx, binding.artifact_id, 'select') == binding,
            )
            return lease
        if cache_work is not None:
            raise PermissionError('M10_CACHE_POLICY_NOT_BOUND')
        # Never overwrite or repair a corrupt cache. A missing derived file can
        # be regenerated only while making a new, freshly authorized selection.
        try:
            self.reader._read(binding)
            return
        except FileNotFoundError:
            pass
        raw = self.read(ctx, binding)
        with self.reader._root_fd() as fd:
            from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock
            # Cooperate with exact-inode GC; never replace an existing file.
            acquire_file_lock(fd, shared=True)
            if cache_policy_manifest(fd) is not None:
                raise PermissionError('EXACT_CACHE_WORK_AND_REFERENCE_DOMAIN_REQUIRED')
            temporary = '.source-cache-' + uuid.uuid4().hex
            file = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                           0o600, dir_fd=fd)
            try:
                with os.fdopen(file, 'wb', closefd=False) as stream:
                    stream.write(raw)
                    stream.flush()
                    materialized_ns = self._now() * 1_000_000
                    os.utime(file, ns=(materialized_ns, materialized_ns))
                    os.fsync(file)
                try:
                    os.link(temporary, binding.storage_ref, src_dir_fd=fd, dst_dir_fd=fd,
                            follow_symlinks=False)
                except FileExistsError:
                    pass  # Concurrent same-key winner must still verify below.
            finally:
                os.close(file)
                os.unlink(temporary, dir_fd=fd)
            os.fsync(fd)
        self.reader._read(binding)
