"""Physical copy-only archive over host-bound roots and approved source views.

No filesystem paths in model plans, new ACL/database, source moves or overwrites.
An atomic directory publication is the commit point; pending work is recoverable.
"""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import date
import ctypes
from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import unicodedata
import uuid

from xcsoa_runtime.workspace.storage import canonical
from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.business.teaching.studio_material_binding import SourceAnchor
from xcsoa_runtime.tessera.tessera_source import SourcePurposeGate
from xcsoa_runtime.tessera.tessera_source import text_sha


def _label(value):
    if (type(value) is not str or not 1 <= len(value) <= 80 or value != value.strip()
            or not all(unicodedata.category(c)[0] in 'LN' or c in ' _-' for c in value)
            or not any(unicodedata.category(c)[0] in 'LN' for c in value)):
        raise ValueError('SAFE_ARCHIVE_LABEL_REQUIRED')


@dataclass(frozen=True)
class ArchiveEntry:
    anchor: SourceAnchor
    artifact_ref: str | None = None

    def __post_init__(self):
        if (type(self.anchor) is not SourceAnchor or
                (self.artifact_ref is not None and
                 (type(self.artifact_ref) is not str or not 1 <= len(self.artifact_ref) <= 256))):
            raise ValueError('EXACT_ARCHIVE_SOURCE_REQUIRED')


@dataclass(frozen=True)
class ArchiveSummary:
    text: str
    classification: str
    entry_index: int
    start: int
    end: int
    quote: str
    candidate_id: str = ''

    def __post_init__(self):
        if (type(self.text) is not str or not 1 <= len(self.text) <= 4000
                or self.classification not in ('fact', 'inference', 'intent', 'quote', 'UNCLASSIFIED')
                or type(self.entry_index) is not int or self.entry_index < 0
                or type(self.start) is not int or type(self.end) is not int
                or not 0 <= self.start < self.end or type(self.quote) is not str
                or not 1 <= len(self.quote) <= 4000 or type(self.candidate_id) is not str
                or (self.candidate_id and (len(self.candidate_id) != 64
                    or any(c not in '0123456789abcdef' for c in self.candidate_id)))):
            raise ValueError('ATTRIBUTED_ARCHIVE_SUMMARY_REQUIRED')


@dataclass(frozen=True)
class ArchivePlan:
    project: str
    topic: str
    day: str
    entries: tuple
    summary: tuple = ()
    category: str | None = None

    def __post_init__(self):
        _label(self.project); _label(self.topic)
        if self.category not in (None,'10_项目归档','90_待确认','20_会议与决策','30_学习与课程','00_工作台汇总'):
            raise ValueError('HOST_ARCHIVE_CATEGORY_REQUIRED')
        if type(self.day) is not str or date.fromisoformat(self.day).isoformat() != self.day:
            raise ValueError('ISO_ARCHIVE_DAY_REQUIRED')
        if (type(self.entries) is not tuple or not 1 <= len(self.entries) <= 32
                or any(type(x) is not ArchiveEntry for x in self.entries)
                or len({canonical(asdict(x)) for x in self.entries}) != len(self.entries)
                or type(self.summary) is not tuple or len(self.summary) > 64
                or any(type(x) is not ArchiveSummary or x.entry_index >= len(self.entries) for x in self.summary)):
            raise ValueError('BOUNDED_EXPLICIT_ARCHIVE_PLAN_REQUIRED')

    @classmethod
    def from_dict(cls, value):
        if (type(value) is not dict or set(value) != {'project','topic','day','entries','summary','category'}
                or type(value['entries']) is not list or type(value['summary']) is not list
                or not 1 <= len(value['entries']) <= 32 or len(value['summary']) > 64):
            raise ValueError('EXACT_ARCHIVE_PLAN_FIELDS_REQUIRED')
        entries = []
        for entry in value['entries']:
            if type(entry) is not dict or set(entry) != {'anchor','artifact_ref'}:
                raise ValueError('EXACT_ARCHIVE_ENTRY_FIELDS_REQUIRED')
            entries.append(ArchiveEntry(SourceAnchor.from_dict(entry['anchor']), entry['artifact_ref']))
        summary = []
        for item in value['summary']:
            if type(item) is not dict or set(item) != set(ArchiveSummary.__dataclass_fields__):
                raise ValueError('EXACT_ARCHIVE_SUMMARY_FIELDS_REQUIRED')
            summary.append(ArchiveSummary(**item))
        return cls(value['project'],value['topic'],value['day'],tuple(entries),tuple(summary),value['category'])

    def directory_labels(self):
        return (() if self.category is None else (self.category,)) + (self.project,self.topic,self.day)


def plan_from_semantic_bundle(bundle):
    """Adapt A4's current host-returned bundle; still re-read every source on write.

    Candidate IDs are locators, not authority. Root must obtain bundles from the
    current SemanticIntelligenceProjection, never treat a pasted bundle as issued.
    """
    fields={'category','project','topic','date','summary_text','candidates','source_refs',
            'candidate_ids','checkpoint','originals_policy','permission_effect','bundle_id'}
    if (type(bundle) is not dict or set(bundle)!=fields
            or bundle['category'] not in ('10_项目归档','90_待确认')
            or bundle['permission_effect']!='NONE'
            or bundle['originals_policy']!='PRESERVE_SOURCE_NO_MOVE_DELETE_OVERWRITE'
            or bundle['bundle_id']!=digest({k:v for k,v in bundle.items() if k!='bundle_id'})
            or type(bundle['candidates']) is not list or not 1 <= len(bundle['candidates']) <= 64
            or type(bundle['summary_text']) is not str or len(bundle['summary_text']) > 262144):
        raise ValueError('CURRENT_SEMANTIC_ARCHIVE_BUNDLE_REQUIRED')
    candidates=bundle['candidates']
    if (bundle['source_refs']!=[c['source'] for c in candidates]
            or bundle['candidate_ids']!=[c['candidate_id'] for c in candidates]):
        raise ValueError('SEMANTIC_BUNDLE_SOURCE_LINK_MISMATCH')
    entries=[]; summaries=[]
    for candidate in candidates:
        if (candidate.get('candidate_only') is not True or candidate.get('formal_task_state')!='NOT_APPLIED'
                or candidate.get('permission_effect')!='NONE'):
            raise ValueError('ARCHIVE_CANDIDATE_NOT_FORMAL_STATE_REQUIRED')
        entry=ArchiveEntry(SourceAnchor.from_dict(candidate['source']))
        if entry not in entries:entries.append(entry)
        span=candidate['source_span']
        if span.get('unit')!='unicode_codepoint' or span.get('text')!=candidate['text']:
            raise ValueError('SEMANTIC_BUNDLE_SPAN_REQUIRED')
        summaries.append(ArchiveSummary(candidate['summary'],candidate['classification'],
            entries.index(entry),span['start'],span['end'],span['text'],candidate['candidate_id']))
    return ArchivePlan(bundle['project'],bundle['topic'],bundle['date'],
        tuple(entries),tuple(summaries),bundle['category'])


def _directory(fd):
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError('ARCHIVE_DIRECTORY_REQUIRED')
    return st


def _child(fd, name, create=False):
    if create:
        try: os.mkdir(name, 0o700, dir_fd=fd)
        except FileExistsError: pass
    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
    st = _directory(child)
    if st.st_uid != os.getuid() or st.st_mode & 0o077:
        os.close(child)
        raise ValueError('PRIVATE_HOST_ARCHIVE_DIRECTORY_REQUIRED')
    return child


def _read(fd, name):
    limit = 8*1024*1024 if name.startswith(('output-','captured-output-')) else 2_000_000
    file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        st = os.fstat(file)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                or st.st_uid != os.getuid() or st.st_mode & 0o077 or st.st_size > limit):
            raise ValueError('ARCHIVE_FILE_IDENTITY_REQUIRED')
        with os.fdopen(file, 'rb', closefd=False) as stream:
            raw = stream.read(limit+1)
        if len(raw) > limit:
            raise ValueError('ARCHIVE_FILE_BUDGET')
        return raw
    finally: os.close(file)


def _publish(parent, pending, bundle):
    """Atomic no-replace directory publication; no unsafe rename fallback."""
    libc = ctypes.CDLL(None, use_errno=True)
    name = 'renameatx_np' if sys.platform == 'darwin' else 'renameat2'
    fn = getattr(libc, name, None)
    if fn is None:
        raise ValueError('ATOMIC_NO_REPLACE_UNAVAILABLE')
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    flag = 4 if sys.platform == 'darwin' else 1  # RENAME_EXCL / RENAME_NOREPLACE
    if fn(parent, os.fsencode(pending), parent, os.fsencode(bundle), flag) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


class ArchiveWriter:
    def __init__(self, sources, *, root, source_view, expected_root_identity=None, required_files=None):
        if type(source_view) is not SourcePurposeGate or source_view.sources is not sources:
            raise ValueError('ORIGINAL_SOURCE_PURPOSE_VIEW_REQUIRED')
        self.sources = sources; self.source_view = source_view
        self.required_files = required_files
        self.root = Path(root)
        if not self.root.is_absolute() or '..' in self.root.parts:
            raise ValueError('HOST_BOUND_ABSOLUTE_ROOT_REQUIRED')
        with self._root_fd(check_identity=False) as fd:
            st = _directory(fd); self.root_identity = (st.st_dev, st.st_ino)
            if expected_root_identity is not None and self.root_identity!=expected_root_identity:
                raise ValueError('APPROVED_ARCHIVE_TARGET_IDENTITY_CHANGED')

    @contextmanager
    def _root_fd(self, check_identity=True):
        fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
        try:
            for component in self.root.parts[1:]:
                nxt = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd); fd = nxt
            st = _directory(fd)
            if st.st_uid != os.getuid() or st.st_mode & 0o077:
                raise ValueError('PRIVATE_HOST_ARCHIVE_ROOT_REQUIRED')
            if check_identity and (st.st_dev, st.st_ino) != self.root_identity:
                raise ValueError('ARCHIVE_ROOT_REPLACED')
            yield fd
        finally: os.close(fd)

    def _content(self, ctx, plan):
        self.sources.require(ctx, 'READ')
        texts = []; dependencies = []
        for entry in plan.entries:
            anchor = entry.anchor.as_dict()
            self.sources.validate_dependencies(ctx, [anchor])
            row = self.source_view.approved_message(ctx, entry.anchor.message_ref)
            if any(row.get(k) != anchor[k] for k in ('source_ref','message_ref','message_revision','content_sha256')):
                raise ValueError('ARCHIVE_SOURCE_CHANGED')
            text = row['content']
            if entry.artifact_ref is not None:
                mapped = self.sources.artifacts.get(entry.artifact_ref)
                if (mapped is None or mapped.get('source') != anchor['source_ref']
                        or mapped.get('message_ref') != anchor['message_ref']):
                    raise ValueError('ARCHIVE_ARTIFACT_SOURCE_LOCATOR_MISMATCH')
                artifact = self.source_view.read_artifact(ctx, entry.artifact_ref)
                if artifact['text'] != text or artifact['sha256'] != anchor['content_sha256']:
                    raise ValueError('ARCHIVE_ARTIFACT_BINDING_CHANGED')
            if text_sha(text) != anchor['content_sha256'] or len(text.encode()) > 262144:
                raise ValueError('ARCHIVE_SOURCE_SIZE_OR_HASH')
            texts.append(text); dependencies.append(anchor)
        if sum(len(t.encode()) for t in texts) > 1_000_000:
            raise ValueError('ARCHIVE_TOTAL_BYTE_BUDGET')
        summaries = []
        for summary in plan.summary:
            text = texts[summary.entry_index]
            if summary.end > len(text) or text[summary.start:summary.end] != summary.quote:
                raise ValueError('ARCHIVE_SUMMARY_SOURCE_SPAN_MISMATCH')
            summaries.append(dict(asdict(summary), source=plan.entries[summary.entry_index].anchor.as_dict(),
                epistemic_status='SPEAKER_CLAIM_NOT_WORLD_FACT' if summary.classification == 'fact'
                    else 'ATTRIBUTED_CANDIDATE_NOT_ESTABLISHED',
                formal_state='NOT_APPLIED', permission_effect='NONE'))
        self.sources.validate_dependencies(ctx, dependencies)
        return texts, summaries, dependencies

    def _write(self, fd, name, raw):
        try:
            if _read(fd, name) != raw:
                raise ValueError('ARCHIVE_COLLISION_OR_TAMPER')
            return
        except FileNotFoundError: pass
        tmp = '.tmp-' + uuid.uuid4().hex
        file = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        try:
            with os.fdopen(file, 'wb', closefd=False) as stream:
                stream.write(raw); stream.flush(); os.fsync(file)
            # link is no-replace; never overwrite a user or an earlier commit.
            os.link(tmp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        finally:
            os.close(file)
            os.unlink(tmp, dir_fd=fd)
        os.fsync(fd)

    @staticmethod
    def _verify(fd, expected):
        if set(os.listdir(fd)) != set(expected):
            raise ValueError('ARCHIVE_BUNDLE_CONTENTS_CHANGED')
        for name, raw in expected.items():
            if _read(fd, name) != raw:
                raise ValueError('ARCHIVE_FILE_HASH_MISMATCH')

    @staticmethod
    def _lineage(rootfd, names, expected_fds):
        opened = []; parent = rootfd
        try:
            for name, expected in zip(names, expected_fds):
                parent = _child(parent, name); opened.append(parent)
                actual = os.fstat(parent); prior = os.fstat(expected)
                if (actual.st_dev,actual.st_ino) != (prior.st_dev,prior.st_ino):
                    raise ValueError('ARCHIVE_PARENT_REPLACED')
        finally:
            for fd in reversed(opened): os.close(fd)

    def _prepare(self, ctx, plan):
        """Recompute exact expected bytes from current authorized sources only."""
        if type(plan) is not ArchivePlan:
            raise ValueError('HOST_ARCHIVE_PLAN_REQUIRED')
        texts, summaries, dependencies = self._content(ctx, plan)
        scope = digest(list(self.sources.scope_key(ctx)))
        identity = dict(schema='STUDIO_PHYSICAL_ARCHIVE_V1', plan=asdict(plan),
            scope_sha256=scope, purpose=ctx.purpose, audience_ref=ctx.audience_ref)
        work_files = self.required_files() if self.required_files is not None else {}
        if self.required_files is not None:
            if any(type(k) is not str or Path(k).name!=k or k in ('.','..') or
                   not k.startswith(('work-','output-','captured-output-')) for k in work_files):
                raise ValueError('ARCHIVE_WORK_FILE_NAME')
            work_ref=json.loads(work_files['work-refs.json'])
            identity['work_id']=work_ref['work_id']
            identity['work_revision']=work_ref['revision']
        plan_id = digest(identity); bundle = 'archive-' + plan_id
        expected = {'source-%02d.txt' % i: text.encode() for i,text in enumerate(texts)}
        expected.update(work_files)
        expected['summary.json'] = canonical(dict(schema='STUDIO_ATTRIBUTED_SUMMARY_V1',
            records=summaries, method='SOURCE_SPAN_BOUND_CANDIDATES_NOT_SEMANTIC_VERIFICATION')).encode()
        lines=['# '+plan.project+' / '+plan.topic, '',
               'Attributed candidates; source-span checks do not establish truth or formal State.', '']
        for item in summaries:
            anchor=item['source']
            lines += ['- ['+item['classification']+'] '+item['text'],
                '  Source: '+anchor['message_ref']+' @ revision '+str(anchor['message_revision']),
                '  Quote: '+item['quote'], '  Candidate: '+(item['candidate_id'] or 'NOT_PROVIDED'), '']
        expected['summary.md']='\n'.join(lines).encode()
        manifest = dict(identity, plan_id=plan_id, root_identity=list(self.root_identity),
            files={name:dict(sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw))
                   for name,raw in expected.items()}, source_bindings=dependencies,
            operation='COPY_PRESERVE_ORIGINALS', formal_state='NOT_APPLIED')
        raw_manifest = canonical(manifest).encode(); expected['manifest.json'] = raw_manifest
        marker = canonical(dict(schema='STUDIO_ARCHIVE_PENDING_V1',plan_id=plan_id)).encode()
        committed_expected = dict(expected, **{'.transaction.json':marker})
        return dict(content=(texts,summaries,dependencies),plan_id=plan_id,bundle=bundle,
            expected=expected,marker=marker,committed_expected=committed_expected,
            manifest=manifest,raw_manifest=raw_manifest)

    def verify_existing(self, ctx, plan):
        """Strictly read-only verification; missing commits are never recovered.

        No lock creation, directory creation, cleanup, write or publish path is
        invoked. Read-only no-follow descriptors also bind final path lineage.
        """
        prepared=self._prepare(ctx,plan)
        names=(*plan.directory_labels(),prepared['bundle'])
        try:
            with self._root_fd() as rootfd:
                opened=[];parent=rootfd
                try:
                    for name in names:
                        parent=_child(parent,name);opened.append(parent)
                    self._verify(parent,prepared['committed_expected'])
                    if self._content(ctx,plan)!=prepared['content']:
                        raise ValueError('ARCHIVE_SOURCE_CHANGED_DURING_VERIFICATION')
                    with self._root_fd():pass
                    self._lineage(rootfd,names,opened)
                    self._verify(parent,prepared['committed_expected'])
                    return dict(status='VERIFIED_EXISTING',plan_id=prepared['plan_id'],
                        relative_dir='/'.join(names),
                        manifest_sha256=hashlib.sha256(prepared['raw_manifest']).hexdigest(),
                        files=prepared['manifest']['files'],source_bindings=prepared['content'][2],
                        operation='VERIFY_EXISTING_READ_ONLY',permission_effect='NONE',
                        qualification='EXISTING_PHYSICAL_ARCHIVE_CURRENT_SOURCES_VERIFIED_NO_REPAIR')
                finally:
                    for fd in reversed(opened):os.close(fd)
        except FileNotFoundError:
            raise ValueError('ARCHIVE_EXISTING_BUNDLE_REQUIRED') from None

    def archive(self, ctx, plan, *, before_publish=None):
        """Host call only. before_publish is a host test/commit guard, not plan data."""
        if before_publish is not None and not callable(before_publish):
            raise ValueError('HOST_ARCHIVE_PLAN_REQUIRED')
        prepared=self._prepare(ctx,plan)
        texts,summaries,dependencies=prepared['content']
        plan_id,bundle=prepared['plan_id'],prepared['bundle']
        expected,marker=prepared['expected'],prepared['marker']
        committed_expected=prepared['committed_expected']
        manifest,raw_manifest=prepared['manifest'],prepared['raw_manifest']
        with self._root_fd() as rootfd:
            lock = os.open('.studio-archive.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=rootfd)
            try:
                st = os.fstat(lock)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid() or st.st_mode & 0o077:
                    raise ValueError('ARCHIVE_LOCK_IDENTITY')
                acquire_file_lock(lock, non_blocking=True)
                parent = rootfd; opened = []
                try:
                    for name in plan.directory_labels():
                        parent = _child(parent, name, create=True); opened.append(parent)
                    try: committed = _child(parent, bundle)
                    except FileNotFoundError: committed = None
                    if committed is not None:
                        try: self._verify(committed, committed_expected)
                        finally: os.close(committed)
                        status = 'UNCHANGED'
                    else:
                        pending = '.pending-' + plan_id
                        stage = _child(parent, pending, create=True)
                        try:
                            # Only a marker-authenticated private pending directory is recoverable.
                            try: existing_marker = _read(stage, '.transaction.json')
                            except FileNotFoundError:
                                if os.listdir(stage): raise ValueError('UNOWNED_PENDING_ARCHIVE')
                                self._write(stage, '.transaction.json', marker); existing_marker = marker
                            if existing_marker != marker: raise ValueError('PENDING_ARCHIVE_IDENTITY')
                            for name in os.listdir(stage):
                                if name.startswith('.tmp-'):
                                    _read(stage, name)  # reject links/non-regular files before cleanup
                                    os.unlink(name, dir_fd=stage)
                            for name,raw in expected.items(): self._write(stage,name,raw)
                            self._verify(stage, committed_expected)
                            if before_publish is not None: before_publish()
                            if self.required_files is not None and any(expected.get(k)!=v for k,v in self.required_files().items()):
                                raise ValueError('ARCHIVE_WORK_CHANGED_BEFORE_PUBLISH')
                            if self._content(ctx, plan) != (texts,summaries,dependencies):
                                raise ValueError('ARCHIVE_SOURCE_CHANGED_BEFORE_COMMIT')
                            with self._root_fd(): pass
                            self._lineage(rootfd,plan.directory_labels(),opened)
                            _publish(parent,pending,bundle)
                            os.fsync(parent)
                        finally: os.close(stage)
                        status = 'ARCHIVED'
                        # Marker belongs to the committed transaction and is preserved.
                    self._content(ctx, plan)
                    with self._root_fd(): pass
                    self._lineage(rootfd,plan.directory_labels(),opened)
                    return dict(status=status, plan_id=plan_id,
                        relative_dir='/'.join((*plan.directory_labels(),bundle)),
                        manifest_sha256=hashlib.sha256(raw_manifest).hexdigest(),
                        files=manifest['files'], source_bindings=dependencies,
                        operation='COPY_PRESERVE_ORIGINALS', permission_effect='NONE',
                        qualification='PHYSICAL_ARCHIVE_NOT_FORMAL_STATE_OR_SEMANTIC_PROOF')
                finally:
                    for fd in reversed(opened): os.close(fd)
            finally: os.close(lock)

    def replay(self, ctx, plan):
        """Idempotent recovery/write path; use verify_existing for read-only checks."""
        return self.archive(ctx, plan)
