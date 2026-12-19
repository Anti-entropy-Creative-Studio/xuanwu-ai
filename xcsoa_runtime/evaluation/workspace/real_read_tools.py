"""Owner-authorized engineering files through the existing experimental port.

Real disk bytes, synthetic P4 test identity. This is not employee identity,
chat-history ingestion, a formal registry, or a live authorization adapter.
"""
import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from xcsoa_runtime.auth import InboundAuthority
from xcsoa_runtime.workspace.storage import FixtureSources
from xcsoa_runtime.workspace.storage import Journal
from xcsoa_runtime.workspace.capabilities import CapabilityDirectory
from xcsoa_runtime.workspace.capabilities import ReadExecutor
from xcsoa_runtime.workspace.controller import Controller
from xcsoa_runtime.workspace.protocols import DecisionProtocol


ENGINEERING_AUTHORIZATION = 'XUANWU.WS0.P2.REAL_MODEL_FEISHU_AND_FIRST_BUSINESS_SLICE'
MAX_FILE_BYTES = 131072
CODE_SOURCE = 'code-owner'
EMPTY_SOURCE = 'code-empty'


def _safe_path(path, approved_roots):
    path = Path(path).absolute()
    if path.resolve(strict=True) != path:
        raise ValueError('CODE_SYMLINK_OR_PATH_ALIAS')
    if not any(path.is_relative_to(root) for root in approved_roots):
        raise ValueError('CODE_OUTSIDE_APPROVED_ROOT')
    if path.suffix != '.py' or not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError('CODE_REGULAR_PY_REQUIRED')
    return path


@dataclass(frozen=True)
class OwnerCodeFile:
    artifact_ref: str
    path: Path
    sha256: str
    version: int = 1


def freeze_owner_code(source_root):
    """Host engineering-scope read; the model never supplies this root/path."""
    # Canonical owner code is read as regular files; the symlink rejection stays.
    # Older explicitly supplied synthetic fixture trees retain their old layout.
    base = Path(source_root).absolute()
    canonical = base / 'xcsoa_runtime/workspace'
    root = canonical if canonical.is_dir() else base / 'xcsoa_runtime/workspace_prototype'
    approved = (root.resolve(strict=True),)
    result = []
    for name in ('protocols', 'controller', 'capabilities'):
        path = _safe_path(root / (name + '.py'), approved)
        raw = path.read_bytes()
        if len(raw) > MAX_FILE_BYTES:
            raise ValueError('CODE_SIZE_BOUND')
        result.append(OwnerCodeFile('artifact-code-' + name, path,
                                   hashlib.sha256(raw).hexdigest()))
    return tuple(result)


class RealCodeSources(FixtureSources):
    """Candidate port: old authority class, explicit fixture grants, no new ACL."""
    synthetic_sources_only = False
    def __init__(self, journal, files, approved_roots, *, authorization_ref):
        if authorization_ref != ENGINEERING_AUTHORIZATION:
            raise ValueError('ENGINEERING_SCOPE_REQUIRED')
        roots = tuple(Path(x).absolute().resolve(strict=True) for x in approved_roots)
        files = tuple(files)
        if not files or len(files) > 8:
            raise ValueError('CODE_ALLOWLIST_BOUND')
        refs = [x.artifact_ref for x in files]
        if len(set(refs)) != len(refs):
            raise ValueError('CODE_DUPLICATE_REFERENCE')
        for entry in files:
            if (not re.fullmatch(r'artifact-code-[a-z0-9-]+', entry.artifact_ref) or
                    not re.fullmatch(r'[0-9a-f]{64}', entry.sha256) or
                    type(entry.version) is not int or entry.version < 1):
                raise ValueError('CODE_MANIFEST_INVALID')
            _safe_path(entry.path, roots)
        super().__init__(journal)
        self._code_files = {x.artifact_ref: x for x in files}
        self._approved_roots = roots
        self.real_open_count = 0
        self.sources[CODE_SOURCE] = dict(subject='synthetic-a', version=1,
            description='Owner授权的本地工程Python代码目录，真实磁盘；合成测试身份，非聊天历史')
        self.sources[EMPTY_SOURCE] = dict(subject='synthetic-a', version=1,
            description='Owner指定的空工程目录范围；此处无命中不代表其他授权范围没有')
        for source in (CODE_SOURCE, EMPTY_SOURCE):
            self.grants.append(dict(grant_id='engineering-fixture-' + source, version=1,
                principal='synthetic-a', source=source, subject='synthetic-a',
                fields=['metadata', 'content'], purpose='prototype_read',
                audience='synthetic-p2p-a', active=True))
        # Same P4 implementation and underlying governance store. New fixture
        # grants instantiate this isolated test; they are not real-owner grants.
        old = self.authority
        self.authority = InboundAuthority(old.archive, old.organization, self.clock,
            self.binding, old.policy, experiment_grants=self.grants)
        for entry in files:
            self.artifacts[entry.artifact_ref] = dict(source=CODE_SOURCE,
                subject='synthetic-a', version=entry.version)

    def scope_view(self, ctx):
        return [x for x in FixtureSources.scope_view(self, ctx)
                if x['source_ref'] in ('chat-current', CODE_SOURCE, EMPTY_SOURCE)]

    def _disk_read(self, ctx, entry, operation):
        self.admit(ctx, CODE_SOURCE, 'content')  # before stat/open of target
        path = _safe_path(entry.path, self._approved_roots)
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
        self.real_open_count += 1
        fd = os.open(path, flags)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_FILE_BYTES:
                raise ValueError('CODE_SIZE_OR_TYPE_BOUND')
            chunks = []; size = 0
            while True:
                chunk = os.read(fd, min(16384, MAX_FILE_BYTES + 1 - size))
                if not chunk:
                    break
                chunks.append(chunk); size += len(chunk)
                if size > MAX_FILE_BYTES:
                    raise ValueError('CODE_SIZE_BOUND')
            after = os.fstat(fd)
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                    after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
                raise ValueError('CODE_CHANGED_DURING_READ')
        finally:
            os.close(fd)
        raw = b''.join(chunks)
        if hashlib.sha256(raw).hexdigest() != entry.sha256:
            raise ValueError('ARTIFACT_VERSION_CHANGED')
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise ValueError('CODE_UTF8_REQUIRED') from exc
        self.journal.event('real_code_disk_read', artifact_ref=entry.artifact_ref,
            source_ref=CODE_SOURCE, sha256=entry.sha256, bytes=len(raw),
            operation=operation, identity_level='SYNTHETIC_P4_TEST_IDENTITY',
            authorization_basis='OWNER_ENGINEERING_SCOPE', program_executed=False)
        return text

    def read_artifact(self, ctx, ref):
        if type(ref) is not str or ref not in self._code_files:
            raise ValueError('ARTIFACT_UNAVAILABLE')
        entry = self._code_files[ref]
        text = self._disk_read(ctx, entry, 'tool_read')
        return dict(status='FOUND', artifact_ref=ref, source_ref=CODE_SOURCE,
            version=entry.version, source_version=self.sources[CODE_SOURCE]['version'],
            sha256=entry.sha256, text=text, coverage='full_allowlisted_code_file',
            representation='OWNER_ENGINEERING_CODE', real_disk_read=True,
            identity_level='SYNTHETIC_P4_TEST_IDENTITY', program_executed=False)

    def search(self, ctx, ref, query):
        if ref not in (CODE_SOURCE, EMPTY_SOURCE):
            return FixtureSources.search(self, ctx, ref, query)
        self.admit(ctx, ref)
        if type(query) is not str or not 1 <= len(query) <= 256:
            raise ValueError('QUERY_INVALID')
        rows = []; dependencies = []
        if ref == CODE_SOURCE:
            terms = query.lower().split()
            for entry in self._code_files.values():
                text = self._disk_read(ctx, entry, 'lexical_search')
                dependencies.append(dict(source_ref=CODE_SOURCE,
                    source_version=self.sources[CODE_SOURCE]['version'],
                    artifact_ref=entry.artifact_ref, version=entry.version, sha256=entry.sha256))
                for number, line in enumerate(text.splitlines(), 1):
                    if any(term in (entry.path.name + ' ' + line).lower() for term in terms):
                        rows.append(dict(message_ref='code-line:' + entry.artifact_ref + ':' + str(number),
                            excerpt=line[:min(240,len(line))], artifact_ref=entry.artifact_ref))
                        break
        return dict(status='FOUND' if rows else 'NOT_FOUND', source_ref=ref,
            version=self.sources[ref]['version'], query=query, rows=rows,
            coverage='approved_code_catalog_lexical_query_only',
            representation='OWNER_CODE_LOCATORS_NOT_CHAT_MESSAGES', _dependencies=dependencies)

    def validate_dependencies(self, ctx, dependencies):
        if type(dependencies) is not list:
            raise ValueError('PROVENANCE_INVALID')
        fixture = []
        for anchor in dependencies:
            if type(anchor) is not dict:
                raise ValueError('PROVENANCE_INVALID')
            source = anchor.get('source_ref')
            if source not in (CODE_SOURCE, EMPTY_SOURCE):
                fixture.append(anchor); continue
            self.admit(ctx, source, anchor.get('field', 'content'))
            version = anchor.get('source_version', anchor.get('version'))
            if version is None:
                raise ValueError('SOURCE_VERSION_MISSING')
            if version != self.sources[source]['version']:
                raise ValueError('SOURCE_VERSION_CHANGED')
            ref = anchor.get('artifact_ref')
            if ref is not None:
                if source != CODE_SOURCE or ref not in self._code_files:
                    raise ValueError('ARTIFACT_UNAVAILABLE')
                entry = self._code_files[ref]
                if anchor.get('version') != entry.version or anchor.get('sha256') != entry.sha256:
                    raise ValueError('ARTIFACT_VERSION_CHANGED')
                self._disk_read(ctx, entry, 'validate_dependency')
        return FixtureSources.validate_dependencies(self, ctx, fixture)


class CodeReadDirectory(CapabilityDirectory):
    def __init__(self, sources, alias_seed=0):
        super().__init__(sources, alias_seed)
        descriptions = {
            'messages.search': '按source_ref词法检索Owner授权代码目录，返回代码行定位与附件引用；空范围可换其他获授权范围，结果不是聊天记录',
            'artifacts.read_text': '按单个artifact_ref读取Owner授权工程代码真实磁盘正文与SHA256；禁止路径参数、禁止执行',
        }
        for ref, name in self.handlers.items():
            self.public[ref]['definition_version'] = 3
            if name in descriptions:
                self.public[ref]['description'] = descriptions[name]


def make_code_controller(root, provider, source_root, *, alias_seed=19,
                         authorization_ref=ENGINEERING_AUTHORIZATION):
    """Standalone qualification assembly; does not bypass authenticated ingress.

    No integrated-native scope is claimed. R02 owns any shared-core installation.
    The original Controller owns all work/revision/transitions.
    """
    files = freeze_owner_code(source_root)
    journal = Journal(root)
    sources = RealCodeSources(journal, files,
        [entry.path.parent for entry in files],
        authorization_ref=authorization_ref)
    try:
        directory = CodeReadDirectory(sources, alias_seed)
        protocol = DecisionProtocol('WP3-C0')
        controller = Controller(sources, directory, ReadExecutor(sources, directory, journal),
                                provider, journal, decision_protocol=protocol)
        protocol.usage = controller.usage
        return controller
    except BaseException:
        sources.close(); raise
