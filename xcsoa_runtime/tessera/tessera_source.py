"""D1 student-purpose narrowing over original Source/P4 owners.

No permissions, persistence, tool loop or State writes. Explicit host field
approvals are narrower than source READ. Representation seals are ephemeral:
restart requires fresh safe READ, never trusts old journal content by default.
"""
from contextlib import ExitStack
from copy import deepcopy
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import secrets
import re
from types import MappingProxyType
from xcsoa_runtime.auth import ArchiveReadDenied
from xcsoa_runtime.workspace.storage import digest


VIEW_VERSION = 'TESSERA_STUDENT_VIEW_V1'
UNAVAILABLE = 'SOURCE_NOT_AVAILABLE'

# Internal gap codes are finite Owner facts, never model-visible errors.
CONTEXT_GAP_CODES = {
    'SOURCE_OBJECT_NOT_FOUND': ('NOT_FOUND', 'CURRENT_REREAD', 'UNAVAILABLE'),
    'SOURCE_ACCESS_DENIED': ('PERMISSION_DENIED', 'WAIT_AUTHORIZED_INPUT', 'UNAVAILABLE'),
    'SOURCE_REVOKED': ('REVOKED', 'WAIT_AUTHORIZED_INPUT', 'UNAVAILABLE'),
    'SOURCE_EXPECTED_VERSION_CHANGED': ('STALE_VERSION', 'NEW_REQUEST_REEVALUATION', 'UNAVAILABLE'),
    'SOURCE_READ_TIMEOUT': ('TIMEOUT', 'CURRENT_REREAD', 'UNAVAILABLE'),
    'SOURCE_READ_FAILED': ('READ_FAILED', 'CURRENT_REREAD', 'UNAVAILABLE'),
    'SOURCE_CONTENT_CHANGED': ('CONTENT_CHANGED', 'NEW_REQUEST_REEVALUATION', 'UNAVAILABLE'),
    'SOURCE_NOT_EXPANDED': ('NOT_EXPANDED', 'CURRENT_REREAD', 'NOT_READ'),
}


def _require_shared_message_content(content):
    try:
        body = json.loads(content)
    except (ValueError, TypeError):
        return
    if type(body) is dict and body.get('schema') == 'TUTOR_MATERIAL_V1':
        raise ValueError('MIXED_MATERIAL_REQUIRES_STUDENT_VIEW')


def context_gap(code, *, request_id, obligation_id, requirement, source_ref):
    if code not in CONTEXT_GAP_CODES or requirement not in ('REQUIRED', 'OPTIONAL'):
        raise ValueError('UNRECOGNIZED_OWNER_RESULT')
    reason, retry, _ = CONTEXT_GAP_CODES[code]
    return dict(schema='TYPED_CONTEXT_GAP_V2',
        gap_id='context-gap:'+digest([request_id, obligation_id, requirement, source_ref, code]),
        request_id=request_id, obligation_id=obligation_id, requirement=requirement,
        phase='COMPILE', internal_code=code, reason=reason, retry_class=retry,
        dependency_path_ref=deepcopy(source_ref),
        safe_disclosure_policy_ref='SOURCE_CONTEXT_GAP_NO_METADATA_V1')


def text_sha(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _sha(value):
    return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


@dataclass(frozen=True)
class StudentMaterialView:
    material_ref: str
    material_sha256: str
    text_sha256: str
    question_prompt_sha256: str

    def __post_init__(self):
        if (type(self.material_ref) is not str or not self.material_ref or
                not all(_sha(x) for x in (self.material_sha256, self.text_sha256,
                                         self.question_prompt_sha256))):
            raise ValueError('EXPLICIT_STUDENT_FIELD_APPROVAL_REQUIRED')


@dataclass(frozen=True)
class PublicMessageView:
    message_ref: str
    content_sha256: str

    def __post_init__(self):
        if type(self.message_ref) is not str or not self.message_ref or not _sha(self.content_sha256):
            raise ValueError('EXPLICIT_PUBLIC_MESSAGE_APPROVAL_REQUIRED')


def _structure_id(value):
    return type(value) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,80}', value) is not None


@dataclass(frozen=True)
class StudentAtom:
    block_id: str
    start: int
    end: int
    text_sha256: str
    requires: tuple = ()
    mandatory: bool = False
    kind: str = 'material'

    def __post_init__(self):
        if (not _structure_id(self.block_id) or type(self.start) is not int
                or type(self.end) is not int or not 0 <= self.start < self.end
                or not _sha(self.text_sha256) or type(self.requires) is not tuple
                or any(not _structure_id(x) for x in self.requires)
                or len(set(self.requires)) != len(self.requires)
                or type(self.mandatory) is not bool
                or self.kind not in ('material', 'concept', 'example', 'code', 'prerequisite', 'question')):
            raise ValueError('EXACT_IMMUTABLE_STUDENT_ATOM_REQUIRED')


@dataclass(frozen=True)
class StudentStructure:
    material_ref: str
    material_sha256: str
    text_sha256: str
    question_id: str
    question_prompt_sha256: str
    structure_version: str
    atoms: tuple
    required_ids: tuple

    def __post_init__(self):
        if (type(self.material_ref) is not str or not self.material_ref
                or not all(_sha(x) for x in (self.material_sha256, self.text_sha256,
                                            self.question_prompt_sha256))
                or type(self.question_id) is not str or not self.question_id
                or not _structure_id(self.structure_version)
                or type(self.atoms) is not tuple or not self.atoms
                or any(type(x) is not StudentAtom for x in self.atoms)
                or type(self.required_ids) is not tuple or not self.required_ids
                or any(not _structure_id(x) for x in self.required_ids)):
            raise ValueError('EXACT_IMMUTABLE_STUDENT_STRUCTURE_REQUIRED')
        by_id = {x.block_id: x for x in self.atoms}
        if (len(by_id) != len(self.atoms) or len(set(self.required_ids)) != len(self.required_ids)
                or not set(self.required_ids) <= by_id.keys()
                or any(not set(x.requires) <= by_id.keys() for x in self.atoms)):
            raise ValueError('STUDENT_STRUCTURE_DEPENDENCY_INVALID')
        cursor = 0
        for atom in self.atoms:
            if atom.start != cursor:
                raise ValueError('STUDENT_STRUCTURE_PARTITION_INVALID')
            cursor = atom.end
        # Validate every declared edge, including unselected atoms. The original
        # owner dependency closure will not be reduced by selecting fewer atoms.
        pending = {x.block_id: set(x.requires) for x in self.atoms}
        while pending:
            ready = {k for k, v in pending.items() if not v}
            if not ready:
                raise ValueError('STUDENT_STRUCTURE_DEPENDENCY_CYCLE')
            pending = {k: v - ready for k, v in pending.items() if k not in ready}


def _post_doc_rows_for_text(doc):
    if not isinstance(doc, dict):
        return None
    if 'content_v2' in doc and (
            not isinstance(doc['content_v2'], list)
            or not all(isinstance(row, list) for row in doc['content_v2'])):
        return None
    from xcsoa_runtime.channels.feishu.message_resources.content_parser import _post_doc_paragraphs
    rows = _post_doc_paragraphs(doc)
    return rows if isinstance(rows, list) and all(isinstance(row, list) for row in rows) else None


def _post_top_files_plaintext(parsed, *, require_files_only=False):
    from xcsoa_runtime.channels.feishu.message_resources.content_parser import _post_file_nodes
    if require_files_only and (not set(parsed) <= {'title', 'files'} or not isinstance(parsed.get('title', ''), str)):
        return None
    files = _post_file_nodes(parsed)
    if not files:
        return None
    title = str(parsed.get('title') or '').strip()
    body = ' '.join(f"[文件:{node.get('file_name') or node.get('file_key') or '文件'}]" for node in files)
    return f'{title}\n{body}' if title else body


def _is_admissible_authenticated_post(text, parsed, message, *, rolling, registered_image, registered_file):
    if message.raw_content_type != 'post' or type(parsed) is not dict or parsed.get('schema') == 'TUTOR_MATERIAL_V1':
        return False
    from xcsoa_runtime.channels.feishu.feishu_sandbox import SandboxRejected, _extended_resources
    try:
        extracted = _extended_resources('post', parsed)
    except SandboxRejected:
        return False
    resources = getattr(message, 'resources', ()) or ()
    if not extracted:
        return not resources and extract_feishu_post_plaintext(text) is not None
    allowed = frozenset(t for t, ok in (('file', registered_file), ('image', registered_image)) if ok)
    return (
        bool(rolling)
        and [(r.type, r.file_key, r.file_name) for r in extracted]
        == [(getattr(r, 'type', None), getattr(r, 'file_key', None), getattr(r, 'file_name', '')) for r in resources]
        and all(r.type in allowed for r in extracted)
    )


def extract_feishu_post_plaintext(raw_text):
    """Extract readable title + paragraphs from Feishu rich-text `post` JSON even when has_resources==False."""
    if not isinstance(raw_text, str):
        return None
    stripped = raw_text.strip()
    if not (stripped.startswith('{') and stripped.endswith('}')):
        return None
    try:
        parsed = json.loads(stripped)
    except (ValueError, TypeError):
        return None
    if not isinstance(parsed, dict):
        return None
    try:
        from xcsoa_runtime.channels.feishu.message_resources.content_parser import _post_documents
        docs = _post_documents(parsed)
    except Exception:
        docs = []
    if not docs and (isinstance(parsed.get('content'), list) or isinstance(parsed.get('content_v2'), list)):
        docs = [parsed]
    if not docs:
        return _post_top_files_plaintext(parsed, require_files_only=True)
    allowed_tags = frozenset(('text', 'a', 'at', 'md', 'code_block', 'img', 'media', 'file', 'emotion', 'hr'))
    sections = []
    for doc in docs:
        rows = _post_doc_rows_for_text(doc)
        if rows is None:
            return None
        lines = []
        title = doc.get('title')
        if isinstance(title, str) and title.strip():
            lines.append(title.strip())
        for row in rows:
            parts = []
            for node in row:
                if not isinstance(node, dict) or node.get('tag') not in allowed_tags:
                    return None
                tag = node['tag']
                if tag in ('text', 'a', 'md', 'code_block'):
                    t = str(node.get('text') or '')
                    if t:
                        parts.append(t)
                elif tag == 'at':
                    nm = str(node.get('user_name') or node.get('text') or '').strip()
                    if nm:
                        parts.append(f'@{nm}')
                elif tag == 'file':
                    fn = str(node.get('file_name') or node.get('file_key') or '文件')
                    parts.append(f'[文件:{fn}]')
                elif tag == 'img':
                    parts.append('[图片]')
                elif tag == 'media':
                    parts.append('[媒体]')
                elif tag == 'emotion':
                    et = str(node.get('emoji_type') or '')
                    if et:
                        parts.append(f'[{et}]')
            line = ''.join(parts).strip()
            if line:
                lines.append(line)
        if lines:
            sections.append('\n'.join(lines))
    rendered = '\n'.join(sections).strip()
    return rendered or _post_top_files_plaintext(parsed)


def _admissible_group_public_row(row):
    """Admit ordinary plaintext AND valid Feishu rich-text `post` JSON (even when has_resources==False)."""
    if not isinstance(row, dict):
        return False
    content = row.get('content')
    if not isinstance(content, str) or not content.strip():
        return False
    try:
        structured = json.loads(content)
    except ValueError:
        return True
    if not isinstance(structured, (dict, list)):
        return True
    origin = row.get('origin') or {}
    if origin.get('raw_content_type') == 'post' or (isinstance(structured, dict) and ('content' in structured or 'content_v2' in structured or any(isinstance(v, dict) and ('content' in v or 'content_v2' in v) for v in structured.values()))):
        return extract_feishu_post_plaintext(content) is not None
    return False


class SourcePurposeGate:
    def __init__(self, sources, *, read_material, student_views, public_messages=(), current_binding=None, student_structures=(), common_purpose=None):
        views = tuple(student_views); public = tuple(public_messages)
        structures = tuple(student_structures)
        if (not callable(read_material) or any(type(x) is not StudentMaterialView for x in views)
                or len({x.material_ref for x in views}) != len(views)
                or any(type(x) is not PublicMessageView for x in public)
                or len({x.message_ref for x in public}) != len(public)
                or any(type(x) is not StudentStructure for x in structures)
                or len({x.material_ref for x in structures}) != len(structures)
                or (current_binding is not None and not callable(current_binding))
                or (common_purpose is not None and (type(common_purpose) is not str or not common_purpose))):
            raise ValueError('HOST_SOURCE_VIEW_PORTS_REQUIRED')
        self.sources = sources
        self.read_material = read_material
        self.student_views = MappingProxyType({x.material_ref: x for x in views})
        self.public_messages = MappingProxyType({x.message_ref: x for x in public})
        self.student_structures = MappingProxyType({x.material_ref: x for x in structures})
        for structure in structures:
            view = self.student_views.get(structure.material_ref)
            if view is None or any(getattr(view, key) != getattr(structure, key) for key in
                                  ('material_sha256', 'text_sha256', 'question_prompt_sha256')):
                raise ValueError('STUDENT_STRUCTURE_VIEW_MISMATCH')
        self.current_binding = current_binding
        self.common_purpose = common_purpose
        self._seal_key = secrets.token_bytes(32)
        self._current_publication = None
        self._registered_group_position = None
        self._registered_top = self.public_messages

    @staticmethod
    def _group_position(ctx):
        message = ctx.envelope.message
        return (ctx.conversation_ref, message.thread_id, message.root_id)

    def registered_thread_is_current(self, ctx):
        return (self._registered_group_position is not None and ctx.chat_type == 'group'
                and self._registered_group_position == self._group_position(ctx)
                and any(self._registered_group_position[1:]))

    def require_registered_position(self, ctx):
        if (self._registered_group_position is not None
                and self._registered_group_position != self._group_position(ctx)):
            raise PermissionError('THREAD_SOURCE_UNAVAILABLE')

    def publish_registered_group(self, ctx, **options):
        """A current group Work may resolve earlier plaintext in its authenticated topic."""
        if ctx.chat_type != 'group':
            raise PermissionError('REGISTERED_GROUP_REQUIRED')
        msg = ctx.envelope.message
        position = self._group_position(ctx)
        topic = bool(msg.thread_id or msg.root_id)
        self.public_messages = MappingProxyType({}) if topic else self._registered_top
        self._registered_group_position = position
        result = self.publish_authenticated_current(ctx, **options)
        if not topic:
            self._registered_top = self.public_messages
            return result
        allowed = {}
        # Keyed, bounded metadata from the original shard. Check each original
        # plaintext and current READ before admitting its digest to a purpose view.
        for mid, checksum in self.sources.shard_store.current_topic_text_metadata(ctx, 'chat-current'):
            if mid == msg.message_id:
                continue
            row = self.sources.read_message(ctx, 'chat-current', mid)
            if (row is None or row['archival_status'] != 'STORED' or row['content_sha256'] != checksum
                    or text_sha(row['content']) != checksum or not row['content'].strip()):
                continue
            if _admissible_group_public_row(row):
                allowed[mid] = PublicMessageView(mid, checksum)
        self.sources.require(ctx, 'READ')
        self.public_messages = MappingProxyType({**allowed, **self.public_messages})
        return dict(result, approved_messages=len(self.public_messages))

    def read_registered_thread(self, ctx, controller, work, ref):
        if ctx is not controller._context_for(work) or not self.registered_thread_is_current(ctx):
            raise PermissionError('THREAD_SOURCE_UNAVAILABLE')
        msg = ctx.envelope.message
        previous = [mid for mid in self.public_messages if mid != msg.message_id]
        by_message = {item['message_ref']: old for old in controller.works.values() if old is not work
                      for item in old['inputs'] if item['message_ref'] in previous}
        if ref not in previous:
            raise PermissionError('THREAD_SOURCE_UNAVAILABLE')
        result = self.read_message(ctx, 'chat-current', ref)
        old = by_message.get(ref)
        history_work_ref = None
        if old is not None:
            try:
                self.require_history_work(controller, ctx, old, work, ref)
                history_work_ref = old['id']
            except (ValueError, PermissionError):
                old = None
        if history_work_ref is None:
            peer_map = self._same_group_peer_work_locators(controller, ctx, {ref})
            history_work_ref = peer_map.get(ref)
        self.sources.require(ctx, 'READ')
        return dict(result, selected_purpose='HISTORY', history_work_ref=history_work_ref)

    def publish_authenticated_current(self, ctx, *, expected_scope, expected_purpose, max_messages=64, rolling=False, registered_image=False, registered_file=False):
        """Host-only safe-view update AFTER original authenticated ingest.

        Does not ingest, grant access, read history, or create a tool Observation.
        The host binds its exact previously approved runtime scope and purpose.
        """
        self.sources.require(ctx, 'READ')
        if (type(expected_scope) is not tuple or expected_scope != self.sources.scope_key(ctx)
                or type(expected_purpose) is not str or expected_purpose != ctx.purpose
                or self.sources.context() != ctx
                or type(max_messages) is not int or not 1 <= max_messages <= 64):
            raise ValueError('CURRENT_AUTHENTICATED_PUBLICATION_SCOPE_REQUIRED')
        scope = dict(scope=list(expected_scope), purpose=expected_purpose, limit=max_messages)
        if self._current_publication is not None and self._current_publication != scope:
            raise ValueError('PUBLICATION_SCOPE_CANNOT_CHANGE')
        message = ctx.envelope.message
        ref = message.message_id
        text = message.content_text
        if type(text) is not str or not text.strip():
            raise ValueError('PLAIN_CURRENT_TEXT_REQUIRED')
        import json
        try:
            parsed = json.loads(text)
        except (ValueError, TypeError):
            pass
        else:
            # Numbers and quoted phrases are ordinary replies in the resident chat.
            image_key_only = (registered_image and rolling and message.raw_content_type == 'image'
                              and len(message.resources) == 1 and message.resources[0].type == 'image'
                              and parsed == {'image_key': message.resources[0].file_key})
            file_key_only = (registered_file and rolling and message.raw_content_type == 'file'
                             and len(message.resources) == 1 and message.resources[0].type == 'file'
                             and isinstance(parsed, dict) and set(parsed) <= {'file_key','file_name','file_size'}
                             and ('file_size' not in parsed or type(parsed.get('file_size')) is int)
                             and parsed.get('file_key') == message.resources[0].file_key
                             and parsed.get('file_name') == message.resources[0].file_name)
            admissible_post = _is_admissible_authenticated_post(
                text, parsed, message, rolling=rolling,
                registered_image=registered_image, registered_file=registered_file,
            )
            if not (image_key_only or file_key_only or admissible_post) and (not rolling or isinstance(parsed, (dict, list))):
                raise ValueError('STRUCTURED_SOURCE_OUTSIDE_PLAIN_PUBLICATION')
        row = self.sources.read_message(ctx, 'chat-current', ref)
        if (row is None or row.get('archival_status') != 'STORED'
                or row.get('content') != text or row.get('content_sha256') != text_sha(text)
                or row.get('origin', {}).get('authenticated_payload_hash') != ctx.envelope.payload_hash):
            raise ValueError('AUTHENTICATED_CURRENT_INGEST_REQUIRED')
        if not rolling and ref not in self.public_messages and len(self.public_messages) >= max_messages:
            raise ValueError('PUBLICATION_MESSAGE_LIMIT')
        anchor = {k: row[k] for k in ('source_ref','message_ref','source_version','message_revision','content_sha256')}
        self.sources.validate_dependencies(ctx, [anchor])
        self.sources.require(ctx, 'READ')
        approved = dict(self.public_messages)
        if rolling and ref not in approved and len(approved) >= max_messages:
            del approved[next(iter(approved))]
        approved[ref] = PublicMessageView(ref, text_sha(text))
        self.public_messages = MappingProxyType(approved)
        self._current_publication = scope
        _pub_res = dict(status='HOST_VIEW_PUBLISHED', source_anchor=anchor,
            approved_messages=len(approved), permission_effect='NONE', model_tool_read_created=False)
        try:
            from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
            _ow_tap(tap_id=7, layer_enum=8, origin_db_family="M03_AND_TESSERA_PURPOSE_GATE", origin_db_relpath="m03/canonical_registry.sqlite", origin_table_or_stream="members", origin_primary_key=f"{scope}:{getattr(ctx, 'purpose', '')}:{ref}", origin_revision_or_gen=int(anchor.get("source_version", 0) or 0), origin_row_sha256=str(anchor.get("content_sha256") or ""), primary_keys={"message_ref": str(ref), "scope_ref": str(scope)}, payload={"expected_purpose": str(getattr(ctx, "purpose", "")), "approved_messages": len(approved), "status": "HOST_VIEW_PUBLISHED"}, fact_plane_bitmap=0b1000)
        except Exception:
            pass
        return _pub_res

    def student_material(self, ctx, material_ref):
        self.sources.require(ctx)
        view = self.student_views.get(material_ref)
        if view is None:
            raise ValueError(UNAVAILABLE)
        pack = self.read_material(ctx, material_ref)
        m = pack['material']; q = m.get('question', {})
        if (digest(m) != view.material_sha256 or m.get('material_ref') != material_ref
                or m.get('schema') != 'TUTOR_MATERIAL_V1' or m.get('subject') not in ('English', 'CS')
                or type(m.get('text')) is not str or text_sha(m['text']) != view.text_sha256
                or type(q.get('prompt')) is not str or text_sha(q['prompt']) != view.question_prompt_sha256
                or type(q.get('question_id')) is not str or not q['question_id']
                or type(m.get('lesson_ref')) is not str or not pack.get('source_bindings')):
            raise ValueError(UNAVAILABLE)
        self.sources.validate_dependencies(ctx, pack['source_bindings'])
        structure = self.student_structures.get(material_ref)
        if structure is not None:
            if (structure.material_sha256 != view.material_sha256
                    or structure.text_sha256 != view.text_sha256
                    or structure.question_prompt_sha256 != view.question_prompt_sha256
                    or structure.question_id != q['question_id']
                    or structure.atoms[-1].end != len(m['text'])
                    or any(text_sha(m['text'][atom.start:atom.end]) != atom.text_sha256
                           for atom in structure.atoms)):
                raise ValueError('STUDENT_STRUCTURE_SOURCE_CHANGED')
        safe = {k: m[k] for k in ('schema', 'lesson_ref', 'material_ref', 'subject', 'text')}
        safe['question'] = {k: q[k] for k in ('question_id', 'prompt')}
        return dict(material=safe, source_bindings=deepcopy(pack['source_bindings']),
                    original_material_sha256=view.material_sha256,
                    view_version=VIEW_VERSION, view_sha256=digest(safe),
                    span=dict(coordinate_unit='unicode_codepoint', start=0, end=len(m['text']),
                              text_sha256=view.text_sha256))

    @staticmethod
    def student_grade(grade):
        # Grader still uses its original key. Its basis/rubric/answer text is not
        # a student-purpose source, even when the grader itself is authorized.
        correctness = grade.get('correctness')
        if correctness not in ('CORRECT', 'INCORRECT', 'UNDETERMINED'):
            raise ValueError('GRADER_RESULT_INVALID')
        return dict(correctness=correctness, status=correctness)

    def read_message(self, ctx, source_ref, message_ref):
        self.sources.require(ctx)
        if source_ref != 'chat-current':
            raise ValueError(UNAVAILABLE)
        self.require_registered_position(ctx)
        approval = self.public_messages.get(message_ref)
        if approval is None:
            raise ValueError(UNAVAILABLE)
        row = self.sources.read_message(ctx, 'chat-current', message_ref)
        if (row is None or row.get('archival_status') != 'STORED'
                or row.get('content_sha256') != approval.content_sha256
                or text_sha(row['content']) != approval.content_sha256):
            raise ValueError(UNAVAILABLE)
        # Metadata also uses an allowlist; arbitrary origin/label is not exposed.
        fields = ('source_ref', 'message_ref', 'source_version', 'message_revision', 'content_sha256')
        anchor = {k: row[k] for k in fields}
        return dict(status='FOUND', message=dict(anchor, content=row['content']), _dependencies=[anchor])

    def _history_context(self, controller, current, old):
        self.require_registered_position(current)
        prior = controller._context_for(old)
        if (self._registered_group_position is not None and
                not any(i['message_ref'] in self.public_messages for i in old['inputs'])):
            raise PermissionError('HISTORY_SOURCE_UNAVAILABLE')
        if (self.sources.scope_key(prior) != self.sources.scope_key(current)
                or prior.purpose != current.purpose or current.purpose != self.common_purpose):
            raise PermissionError('HISTORY_SOURCE_UNAVAILABLE')
        return prior

    def _visible_history_locators(self, controller, current, work, refs):
        """Release only metadata for uniquely identified, currently readable Work inputs."""
        from xcsoa_runtime.auth import AccessDenied, FeishuCaptureAuthority
        if not refs:
            return {}
        matches = {}
        unique = set(refs).intersection(self.public_messages)
        for old in controller.works.values():
            if old is work:
                continue
            for row in old['inputs']:
                ref = row['message_ref']
                if ref in unique:
                    matches[ref] = None if ref in matches else (old, row)
        allowed = {}
        owner = self.sources.authority
        with self.sources._current_text_read(current):
            for ref, match in matches.items():
                if match is None:
                    continue
                old, row = match
                if text_sha(row['text']) != self.public_messages[ref].content_sha256:
                    continue
                try:
                    with ExitStack() as guard:
                        if type(owner) is FeishuCaptureAuthority and owner._metadata_read.get() is not None:
                            try:
                                guard.enter_context(owner._work_metadata_context(controller._external_contexts.get(old['id'])))
                            except AccessDenied:
                                pass
                        prior = self._history_context(controller, current, old)
                        self.sources.admit(prior, 'chat-current', 'metadata')
                        allowed[ref] = old['id']
                except (ValueError, PermissionError):
                    continue
            self.sources.admit(current, 'chat-current', 'metadata')
        unresolved = unique.difference(allowed)
        if unresolved and getattr(current, 'chat_type', None) == 'group':
            for mref, pwid in self._same_group_peer_work_locators(controller, current, unresolved).items():
                allowed.setdefault(mref, pwid)
        return allowed

    def _same_group_peer_work_locators(self, controller, current, refs):
        """Resolve message_ref -> peer work_id across same-group hot & cold peer archives under scope READ."""
        if not refs or getattr(current, 'chat_type', None) != 'group':
            return {}
        runtime = getattr(controller, '_runtime', None)
        iter_peers = getattr(runtime, '_iter_same_group_work_archives', None)
        if not callable(iter_peers):
            return {}
        found = {}
        ambiguous = set()
        from scripts.studio_product_service import fold_journal_work_states_readonly as _fold_peer_j
        for _, p_journal, _, _ in iter_peers(current):
            try:
                states = list(_fold_peer_j(p_journal).items())
            except Exception:
                continue
            for pwid, pst in states:
                if not isinstance(pst, dict):
                    continue
                ident = pst.get('identity') or {}
                if ident.get('chat_ref') != current.conversation_ref or ident.get('purpose_kind', 'INTERACTION') != 'INTERACTION':
                    continue
                with p_journal._mutex:
                    evts = list(p_journal._borrow_work_events(pwid))
                for ev in evts:
                    if ev.get('kind') in ('WORK_CREATED', 'input', 'SUPPLEMENT_RECEIVED', 'WORK_REVISION_ADVANCED'):
                        mref = ev.get('message_ref')
                        if mref in refs and mref in self.public_messages and mref not in ambiguous:
                            if mref in found and found[mref] != pwid:
                                found.pop(mref, None)
                                ambiguous.add(mref)
                            else:
                                found[mref] = pwid
        return found

    def require_history_work(self, controller, current, old, work, message_ref):
        if (old is None or old is work or controller.works.get(old['id']) is not old
                or message_ref not in self.public_messages):
            raise PermissionError('HISTORY_SOURCE_UNAVAILABLE')
        self._history_context(controller, current, old)
        anchors = controller._input_dependencies(old)
        if not any(a.get('message_ref') == message_ref and
                   a.get('content_sha256') == self.public_messages[message_ref].content_sha256 for a in anchors):
            raise PermissionError('HISTORY_SOURCE_UNAVAILABLE')
        self.sources.require(current, 'READ')

    def search(self, ctx, source_ref, query):
        self.sources.require(ctx)
        self.require_registered_position(ctx)
        if source_ref != 'chat-current' or type(query) is not str or not 1 <= len(query) <= 256:
            raise ValueError(UNAVAILABLE)
        # Never search the mixed parent first and filter its snippets afterward.
        rows = []; dependencies = []
        from xcsoa_runtime.context.runtime_sources import SourceReadGap
        gaps = []
        meta = self.sources.scope_view(ctx)[0]
        dependencies.append(dict(source_ref='chat-current', version=meta['version'], field='metadata'))
        for ref in self.public_messages:
            try:
                with self.sources.measure_source_reads():
                    result = self.read_message(ctx, source_ref, ref)
            except SourceReadGap as exc:
                gaps.append(dict(outcome=exc.outcome, actual_read_cost=exc.actual_read_cost))
                continue
            dependencies.extend(result['_dependencies'])
            row = result['message']
            if query.casefold() in row['content'].casefold():
                rows.append(dict(message_ref=ref, excerpt=row['content']))
        self.sources.validate_dependencies(ctx, dependencies)
        if gaps:
            dependencies[0]['typed_gaps'] = gaps
        status = 'INCOMPLETE' if gaps else ('FOUND' if rows else 'NOT_FOUND')
        _srch_res = dict(status=status, source_ref=source_ref, version=meta['version'],
                    query=query, rows=rows, coverage='APPROVED_PUBLIC_MESSAGES_ONLY',
                    _dependencies=dependencies)
        try:
            from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
            _ow_tap(tap_id=7, layer_enum=8, origin_db_family="M03_AND_TESSERA_PURPOSE_GATE", origin_db_relpath="m03/canonical_registry.sqlite", origin_table_or_stream="context_gap", origin_primary_key=f"{source_ref}:{meta['version']}:{status}", origin_revision_or_gen=int(meta.get('version', 0) or 0), primary_keys={"source_ref": str(source_ref), "purpose": str(getattr(ctx, "purpose", ""))}, payload={"status": status, "matched_count": len(rows), "context_gap_count": len(gaps), "context_gaps": [g.get("outcome") for g in gaps]}, fact_plane_bitmap=0b1000 if not gaps else 0b0, status_code=100 if gaps else 0)
        except Exception:
            pass
        return _srch_res

    def approved_message_refs(self, ctx):
        """Purpose-limited common view for Studio intelligence and archives.

        Never enumerate the mixed parent or expose its unapproved identifiers.
        This is explicitly narrower coverage than a complete chat scan.
        """
        self.sources.require(ctx)
        if self.common_purpose is None or ctx.purpose != self.common_purpose:
            raise ValueError('EXPLICIT_COMMON_SOURCE_PURPOSE_REQUIRED')
        meta = self.sources.scope_view(ctx)[0]
        rows = []
        for ref in self.public_messages:
            row = self.approved_message(ctx, ref)
            rows.append({k: row[k] for k in ('message_ref', 'message_revision', 'content_sha256')})
        self.sources.require(ctx)
        if self.sources.scope_view(ctx)[0] != meta:
            raise ValueError('APPROVED_SOURCE_CHANGED_DURING_READ')
        return dict(source_ref='chat-current', source_version=meta['version'], rows=rows,
                    coverage='APPROVED_MESSAGES_CURRENT_PURPOSE_ONLY',
                    approval_sha256=digest([vars(x) for x in self.public_messages.values()]))

    def approved_message(self, ctx, message_ref):
        self.sources.require(ctx)
        if self.common_purpose is None or ctx.purpose != self.common_purpose:
            raise ValueError('EXPLICIT_COMMON_SOURCE_PURPOSE_REQUIRED')
        result = self.read_message(ctx, 'chat-current', message_ref)
        _require_shared_message_content(result['message']['content'])
        # No teacher fields or arbitrary source origin are added to this view.
        return dict(result['message'], archival_status='STORED', origin={})

    def context_source_status(self, ctx, anchor):
        """Read an exact accepted quote anchor; only known READ outcomes form gaps.

        This is the original Source purpose boundary. Global scope/Stop failures,
        unknown exceptions and invalid provenance remain hard failures.
        """
        self.sources.require(ctx, 'READ')
        if (self.common_purpose is None or ctx.purpose != self.common_purpose
                or type(anchor) is not dict or set(anchor) != {
                    'source_ref','message_ref','source_version','message_revision','content_sha256'}
                or anchor['source_ref'] != 'chat-current'):
            raise ValueError('EXACT_CONTEXT_SOURCE_ANCHOR_REQUIRED')
        approval = self.public_messages.get(anchor['message_ref'])
        if approval is None:
            return dict(available=False, internal_code='SOURCE_ACCESS_DENIED')
        from xcsoa_runtime.context.runtime_sources import SourceReadGap
        try:
            with self.sources.measure_source_reads():
                # Eligibility never releases a body. Use the original private, metered
                # L1 read so repeated checks do not publish new model observations.
                row = self.sources._read_current_message(ctx, 'chat-current', anchor['message_ref'])
                if row is None:
                    return dict(available=False, internal_code='SOURCE_OBJECT_NOT_FOUND')
                if row.get('archival_status') != 'STORED':
                    return dict(available=False, internal_code='SOURCE_ACCESS_DENIED')
                if row['message_revision'] != anchor['message_revision']:
                    return dict(available=False, internal_code='SOURCE_EXPECTED_VERSION_CHANGED')
                if (row['content_sha256'] != anchor['content_sha256']
                        or text_sha(row['content']) != anchor['content_sha256']
                        or approval.content_sha256 != anchor['content_sha256']):
                    return dict(available=False, internal_code='SOURCE_CONTENT_CHANGED')
                # Retain the original anchor's aggregate cut/provenance checks.
                self.sources.validate_dependencies(ctx, [anchor])
                self.sources.require(ctx, 'READ')
                if (self.common_purpose is None or ctx.purpose != self.common_purpose
                        or self.public_messages.get(anchor['message_ref']) != approval):
                    raise ValueError(UNAVAILABLE)
                _require_shared_message_content(row['content'])
        except SourceReadGap as exc:
            self.sources.require(ctx, 'READ')  # no Optional escape from global revocation
            codes = {'DENIED':'SOURCE_ACCESS_DENIED', 'INVALIDATED':'SOURCE_REVOKED',
                     'SOURCE_CHANGED':'SOURCE_EXPECTED_VERSION_CHANGED', 'UNAVAILABLE':'SOURCE_READ_FAILED'}
            if exc.outcome not in codes:
                raise  # incomplete proof/unknown contract is never empty history
            return dict(available=False, internal_code=codes[exc.outcome])
        return dict(available=True)

    def context_coverage(self, controller, work, accepted):
        """Current exact quote coverage; immutable Task obligations are unchanged."""
        if accepted is None:
            return None
        request = accepted['request']
        if request['purpose'] not in ('EXACT_APPROVED_QUOTE_SET', 'EXACT_APPROVED_QUOTE_SET_PARTIAL'):
            return None
        ctx = controller._context_for(work)
        inputs = {x['message_ref'] for x in work['inputs']}
        gaps=[]; dependencies=[]; selected=[]
        for key, requirement in (('required_roots','REQUIRED'),('optional_roots','OPTIONAL')):
            for root in request[key]:
                anchor = root['source_or_result_ref']
                if root['accepted_representation'] != 'EXACT_SOURCE_TEXT':
                    raise ValueError('CONTEXT_REPRESENTATION_UNSUPPORTED')
                if anchor.get('message_ref') in inputs:
                    continue  # current user inputs are checked by the original input Owner
                status=self.context_source_status(ctx, anchor)
                if status['available']:
                    selected.append(deepcopy(anchor))
                    dependencies.append(deepcopy(anchor))
                else:
                    gaps.append(context_gap(status['internal_code'], request_id=request['request_id'],
                        obligation_id=root['obligation_id'], requirement=requirement, source_ref=anchor))
        scope=request['completion_scope_ref']
        partial=scope.get('kind') == 'PARTIAL' if type(scope) is dict else False
        # The source gap set is host-only; safe projection deliberately has no
        # source labels, identifiers, hashes, errors or hidden-source counts.
        binding=dict(request_hash=accepted['reference']['request_hash'],
            completion_scope_ref=deepcopy(scope), gap_set_ref='context-gaps:'+digest(gaps))
        if partial:
            binding['gap_set_ref']=scope['gap_set_ref']
        safe=[]
        if gaps:
            safe.append(dict(visible_obligation_label=None, public_reason='UNAVAILABLE',
                answer_scope='Use only currently available evidence within the accepted scope.'))
        if partial:
            safe.append(dict(visible_obligation_label=None, public_reason='PARTIAL_SCOPE',
                answer_scope='Answer only the explicitly accepted subset; the original goal remains incomplete.'))
        return dict(accepted_ref=deepcopy(accepted['reference']), internal_gaps=gaps,
            model_safe_gaps=safe, dependencies=dependencies, selected_sources=selected,
            context_scope_binding=binding, partial=partial)

    def archive_message(self, ctx, ref):
        """Resolve one historical locator against the current registered target and scope authority."""
        grant = getattr(self, 'archive_grant', None)
        if not callable(grant) or ctx.purpose != self.common_purpose:
            raise ArchiveReadDenied('ARCHIVE_SOURCE_UNAVAILABLE')
        self.require_registered_position(ctx)
        row = self.sources.shard_store.archive_plaintext(ctx, 'chat-current', ref, allow=grant)
        origin = row.get('origin') or {}
        if origin.get('raw_content_type', 'text') == 'text':
            try:
                parsed = json.loads(row['content'])
            except ValueError:
                parsed = None
            if isinstance(parsed, (dict, list)):
                raise ArchiveReadDenied('ARCHIVE_SOURCE_UNAVAILABLE')
        return row

    def authorize_archive_dependencies(self, ctx, dependencies, *, include_attachments=False):
        for anchor in dependencies:
            if anchor.get('dependency_kind') == 'SOURCE_CATALOG_ENTRY_V1':
                self.sources.validate_dependencies(ctx, [anchor])
                continue
            if anchor.get('source_ref') != 'chat-current' or not anchor.get('message_ref'):
                raise ArchiveReadDenied('ARCHIVE_SOURCE_UNAVAILABLE')
            allow_att = include_attachments
            if not allow_att:
                ctrl = getattr(self, 'resource_controller', None)
                cur_work = ctrl.works.get(ctrl.focus) if ctrl is not None else None
                if cur_work is not None and any(
                    inp.get('message_ref') == anchor['message_ref'] and inp.get('artifact_ref')
                    for inp in (cur_work.get('inputs') or ())
                ):
                    allow_att = True
            if allow_att:
                grant = getattr(self, 'archive_grant', None)
                if not callable(grant) or ctx.purpose != self.common_purpose:
                    raise ArchiveReadDenied('ARCHIVE_SOURCE_UNAVAILABLE')
                self.require_registered_position(ctx)
                row = self.sources.shard_store.archive_plaintext(
                    ctx, 'chat-current', anchor['message_ref'], allow=grant, include_attachments=True
                )
            else:
                row = self.archive_message(ctx, anchor['message_ref'])
            if (row['content_sha256'] != anchor.get('content_sha256')
                    or row['message_revision'] != anchor.get('message_revision')):
                raise ArchiveReadDenied('ARCHIVE_SOURCE_UNAVAILABLE')
        self.sources.require(ctx, 'READ')

    def authorize_origin_dependencies(self, ctx, dependencies):
        # Only the original public-message purpose currently supplies a warm
        # historical disclosure policy. Other domains require their own Owner.
        for anchor in dependencies:
            if 'resource_ordinal' in anchor:
                controller = self.resource_controller
                work = controller.works.get(controller.focus)
                if work is None or controller._context_for(work) is not ctx:
                    raise PermissionError('REGISTERED_RESOURCE_CURRENT_WORK_REQUIRED')
                if self._registered_occurrence(ctx, work, anchor['message_ref'], anchor['resource_ordinal'],
                                               body=False)[2] != [anchor]:
                    raise PermissionError('REGISTERED_RESOURCE_VERSION_CHANGED')
                continue
            # Native evidence and the selected reading method have independent
            # version- and purpose-aware owners, including on cold memory reads.
            if (anchor.get('source_ref') in ('native-document', 'reading-method')
                    and anchor['source_ref'] in self.sources._result_domains):
                self.sources.validate_dependencies(ctx, [anchor])
                continue
            if anchor.get('dependency_kind') == 'SOURCE_CATALOG_ENTRY_V1':
                self.sources.validate_dependencies(ctx, [anchor])
                continue
            message_ref = anchor.get('message_ref', anchor.get('carrier_message_ref'))
            approved = self.public_messages.get(message_ref)
            expected = anchor.get('content_sha256', anchor.get('sha256'))
            if (anchor.get('source_ref') == 'chat-current' and approved is None
                    and expected and callable(getattr(self, 'archive_grant', None))
                    and ctx.purpose == self.common_purpose):
                try:
                    self.require_registered_position(ctx)
                    arch_row = self.sources.shard_store.archive_plaintext(
                        ctx, 'chat-current', message_ref, allow=self.archive_grant, include_attachments=True
                    )
                except (ArchiveReadDenied, PermissionError, ValueError):
                    arch_row = None
                if arch_row is not None and arch_row.get('content_sha256') == expected:
                    continue
            if (anchor.get('source_ref') == 'chat-current' and approved is None
                    and expected and ctx.purpose == self.common_purpose):
                # Multi-turn 1-work-N-contexts and cross-work 1D history across service restarts
                # (including legacy L1 shards lacking message_read_metadata): allow an anchor that
                # is already a sealed authenticated input of this scope's Work(s), re-verified
                # directly against live shard READ.
                ctrl = getattr(self, 'resource_controller', None)
                cur_msg_id = getattr(getattr(getattr(ctx, 'envelope', None), 'message', None), 'message_id', None)
                if ctrl is not None and cur_msg_id and isinstance(getattr(ctrl, 'works', None), dict):
                    in_authorized_work_inputs = False
                    for _w in ctrl.works.values():
                        if not isinstance(_w, dict):
                            continue
                        _inps = _w.get('inputs') or ()
                        if not _inps:
                            continue
                        _has_anchor = any(
                            isinstance(i, dict) and i.get('message_ref') == message_ref
                            for i in _inps
                        )
                        if not _has_anchor:
                            continue
                        if ctx.chat_type == 'p2p':
                            in_authorized_work_inputs = True
                            break
                        if any(isinstance(i, dict) and i.get('message_ref') == cur_msg_id for i in _inps):
                            in_authorized_work_inputs = True
                            break
                    if in_authorized_work_inputs:
                        try:
                            self.require_registered_position(ctx)
                            cur_row = self.sources._read_current_message(
                                ctx, 'chat-current', message_ref, include_origin=False
                            )
                        except (ArchiveReadDenied, PermissionError, ValueError):
                            cur_row = None
                        if (cur_row is not None
                                and cur_row.get('archival_status') == 'STORED'
                                and cur_row.get('content_sha256') == expected
                                and (ctx.chat_type != 'p2p' or cur_row.get('member_id') == ctx.principal_id)):
                            continue
            if (anchor.get('source_ref') != 'chat-current' or approved is None
                    or not expected or approved.content_sha256 != expected):
                raise ValueError('ORIGIN_PURPOSE_NOT_GRANTED')
        self.sources.require(ctx, 'READ')

    def authorize_warm_result(self, controller, work, purpose):
        ctx = controller._context_for(work)
        self.sources.require(ctx, 'READ')
        _eff_active = (
            controller.current_usage(work).get('rev_active_seconds', work.get('active_seconds', 0))
            if work.get('_per_revision_step_budget')
            else work.get('active_seconds', 0)
        )
        if (controller.focus != work['id'] or controller.works.get(work['id']) is not work
                or controller.tokens[work['id']].is_set() or work.get('input_pending')
                or not isinstance(purpose, str) or not purpose or purpose != ctx.purpose
                or self.common_purpose != purpose or _eff_active >= controller.active_limit_seconds):
            raise ValueError('CURRENT_RESULT_READ_NOT_ALLOWED')
        self.sources.admit(ctx, 'chat-current', 'metadata')
        self.sources.admit(ctx, 'chat-current', 'content')
        return ctx

    def read_artifact(self, ctx, artifact_ref):
        self.sources.require(ctx)
        binding = self.sources.artifacts.get(artifact_ref)
        if binding is None or binding.get('source') != 'chat-current':
            raise ValueError(UNAVAILABLE)
        result = self.read_message(ctx, 'chat-current', binding['message_ref'])
        row = result['message']
        artifact = dict(source_ref=row['source_ref'], artifact_ref=artifact_ref,
                        carrier_message_ref=row['message_ref'], version=row['message_revision'],
                        source_version=row['source_version'], sha256=row['content_sha256'])
        return dict(status='FOUND', artifact_ref=artifact_ref, text=row['content'],
                    sha256=row['content_sha256'], _dependencies=[artifact])

    def _scope(self, ctx):
        self.sources.require(ctx)
        return list(self.sources.scope_key(ctx))

    def _check_published_retrieval(self, ctx, result):
        # The ordinary product's published plaintext view can be narrower
        # than the scope-authority chat READ. Its revisions still apply after discovery.
        if result.get('archive_schema') == 'WORK_ARCHIVE_READ_V1':
            self.authorize_archive_dependencies(
                ctx,
                [a for a in self.sources.result_dependencies(result) if a.get('message_ref')],
                include_attachments=(result.get('representation') == 'METADATA_ONLY_NARROW_FIRST'),
            )
            return
        if self._current_publication is None or not (
                result.get("output_type") == "F0ExpandedEvidenceResult"
                or result.get("candidate_manifest", {}).get("schema") ==
                    "R03_AUTHORIZED_CANDIDATE_MANIFEST_V1"):
            return
        anchors = [row for row in self.sources.result_dependencies(result) if row.get("message_ref")]
        if anchors:
            self.authorize_origin_dependencies(ctx, anchors)

    def seal_result(self, ctx, result):
        """Host-only call AFTER safe handler output construction, never model API.

        A1 must not seal arbitrary legacy results: this authenticates a trusted
        producer's representation, not content safety by itself.
        """
        if '_tessera_view' in result:
            self.validate_result(ctx, result)
        clean = deepcopy(result)
        clean.pop('_tessera_view', None)
        self._check_published_retrieval(ctx, clean)
        self.sources.validate_dependencies(ctx, self.sources.result_dependencies(clean))
        proof = dict(version=VIEW_VERSION, scope=self._scope(ctx), result_sha256=digest(clean))
        proof['mac'] = hmac.new(self._seal_key, digest(proof).encode(), hashlib.sha256).hexdigest()
        clean['_tessera_view'] = proof
        return clean

    def validate_result(self, ctx, result):
        clean = deepcopy(result); proof = clean.pop('_tessera_view', None)
        if type(proof) is not dict:
            raise ValueError('STUDENT_RESULT_VIEW_REQUIRED')
        expected = dict(version=VIEW_VERSION, scope=self._scope(ctx), result_sha256=digest(clean))
        mac = hmac.new(self._seal_key, digest(expected).encode(), hashlib.sha256).hexdigest()
        if proof != dict(expected, mac=mac):
            raise ValueError('STUDENT_RESULT_VIEW_CHANGED')
        self._check_published_retrieval(ctx, clean)
        self.sources.validate_dependencies(ctx, self.sources.result_dependencies(clean))
        return True

    def _request_binding(self, controller, work, ctx):
        # No user/owner callback is allowed inside this exact private cut.
        from xcsoa_runtime.context.runtime_sources import RuntimeSources
        from contextlib import nullcontext
        with (self.sources._current_text_read(ctx) if type(self.sources) is RuntimeSources
              and self.current_binding is None else nullcontext()):
            return self._request_binding_current(controller, work, ctx)

    def _request_binding_current(self, controller, work, ctx):
        self.sources.require(ctx)
        if (controller.works.get(work['id']) is not work or controller.focus != work['id']
                or controller.tokens[work['id']].is_set() or work.get('input_pending')):
            raise ValueError('CURRENT_STUDENT_REQUEST_REQUIRED')
        owner = self.current_binding(ctx, work) if self.current_binding else dict(
            purpose=self.common_purpose or 'STUDENT_TUTOR', audience=ctx.audience_ref)
        if type(owner) is not dict or not owner:
            raise ValueError('CURRENT_PURPOSE_BINDING_REQUIRED')
        # Current permissions are checked separately by original P4; this digest
        # catches sameRevision input/goal/tool/stage changes without a new clock.
        fields = ('id', 'revision', 'goal', 'inputs', 'observations', 'feedback',
                  'attached_refs', 'schemas', 'candidates', 'decision_history', 'intent', 'state')
        binding = dict(scope=self._scope(ctx), request_id=ctx.request_id,
                           owner=owner, structures=[asdict(x) for x in self.student_structures.values()],
                           work={k: work.get(k) for k in fields})
        if self._current_publication is not None:
            binding['current_publication'] = dict(self._current_publication,
                views_sha256=digest([asdict(x) for x in self.public_messages.values()]))
        return digest(binding), owner.get('purpose', ctx.purpose), owner.get('audience', ctx.audience_ref)

    def _registered_resource_row(self, ctx, work, message_ref, *, recheck=False):
        """Read an input of this Work, or an approved historical message in its exact Topic."""
        self.sources.require(ctx, 'READ')
        if not getattr(self, 'resource_store', None):
            raise PermissionError('REGISTERED_RESOURCE_READ_UNAVAILABLE')
        read = getattr(self.sources, '_read_current_message', self.sources.read_message) if recheck else self.sources.read_message
        row = read(ctx, 'chat-current', message_ref)
        if not row or row['archival_status'] != 'STORED' or row['chat_id'] != ctx.conversation_ref:
            raise PermissionError('REGISTERED_RESOURCE_READ_UNAVAILABLE')
        inputs = {item['message_ref']: item for item in work['inputs']}
        origin = row.get('origin') or {}
        if (ctx.chat_type == 'p2p' and row['member_id'] != ctx.member_id
                or not self.archive_grant(ctx, row)):
            raise PermissionError('REGISTERED_RESOURCE_READ_UNAVAILABLE')
        if message_ref in inputs:
            item = inputs[message_ref]
            if (row['content'] != item['text'] or item.get('message_revision', row['message_revision']) != row['message_revision']):
                raise PermissionError('REGISTERED_RESOURCE_VERSION_CHANGED')
        elif ctx.chat_type == 'p2p' and ctx.envelope.message.parent_id == message_ref:
            pass  # The authenticated member explicitly replied to their own file carrier.
        elif ctx.chat_type != 'group' or not self.registered_thread_is_current(ctx):
            raise PermissionError('REGISTERED_RESOURCE_OUTSIDE_CURRENT_TOPIC')
        else:
            _, cur_th, cur_rt = self._group_position(ctx)
            orig_th, orig_rt = origin.get('thread_id'), origin.get('root_id')
            same_th = bool(cur_th and orig_th and cur_th == orig_th)
            same_rt = bool(cur_rt and (orig_rt == cur_rt or message_ref == cur_rt))
            if (cur_th and orig_th and cur_th != orig_th) or not (same_th or same_rt):
                raise PermissionError('REGISTERED_RESOURCE_OUTSIDE_CURRENT_TOPIC')
        return row

    def _registered_occurrence(self, ctx, work, message_ref, ordinal, *, body, recheck=False):
        puller = getattr(self, 'on_demand_resource_pull', None)
        try:
            row = self._registered_resource_row(ctx, work, message_ref, recheck=recheck)
        except PermissionError as exc:
            if str(exc) != 'REGISTERED_RESOURCE_READ_UNAVAILABLE' or not callable(puller):
                raise
            if not puller(ctx, message_ref, ordinal):
                raise
            row = self._registered_resource_row(ctx, work, message_ref, recheck=recheck)
        origin = row['origin']
        items = origin.get('resources') or ()
        if type(ordinal) is not int or not 0 <= ordinal < len(items):
            raise PermissionError('REGISTERED_RESOURCE_ORDINAL_UNAVAILABLE')
        item = items[ordinal]
        session = self.resource_store.session
        ref = row.get('artifact_ref')
        if not ref:
            from xcsoa_runtime.evidence.l1 import source_message_resources as registration
            records = registration.read(session.store, ctx, session.source_ref, message_ref, issuer=session.receipt_auth)
            entry = records['resources'][ordinal]
            binding = entry.get('binding') or {}
            if (entry['ordinal'] != ordinal or entry['file_key'] != item['file_key']
                    or binding.get('state') != 'VERIFIED'):
                if callable(puller) and puller(ctx, message_ref, ordinal):
                    records = registration.read(session.store, ctx, session.source_ref, message_ref, issuer=session.receipt_auth)
                    entry = records['resources'][ordinal]
                    binding = entry.get('binding') or {}
                if (entry['ordinal'] != ordinal or entry['file_key'] != item['file_key']
                        or binding.get('state') != 'VERIFIED'):
                    raise PermissionError('REGISTERED_RESOURCE_BYTES_UNAVAILABLE')
            ref = binding['storage_ref_id']
        elif ordinal != 0 or len(items) != 1:
            raise PermissionError('REGISTERED_RESOURCE_ORDINAL_UNAVAILABLE')
        loc = session.raw_mgr.visibility_locator(ref)
        if (not loc or loc['state'] not in ('PROMOTED_TO_EVIDENCE','SHARED_OBSERVED')
                or loc['namespace_hash'] != session.namespace_hash or loc['chat_id'] != ctx.conversation_ref
                or loc['message_id'] != message_ref or loc['file_key'] != item['file_key']
                or loc['resource_type'] != ('image' if item['type'] == 'image' else 'file')
                or not 0 < loc['byte_size'] <= self.resource_cap):
            raise PermissionError('REGISTERED_RESOURCE_BINDING_CHANGED')
        dep = {k: row[k] for k in ('source_ref','message_ref','source_version','message_revision','content_sha256')}
        dep.update(resource_ordinal=ordinal, resource_sha256=loc['content_sha256'], resource_size=loc['byte_size'],
                   author_id=row['member_id'])
        raw = session.raw_mgr.read_published_bytes_bounded(loc['relpath'], max_bytes=self.resource_cap,
            expected_sha256=loc['content_sha256'], expected_byte_size=loc['byte_size'], storage_ref_id=ref) if body else None
        self.sources.require(ctx, 'READ')
        return item.get('file_name') or '', raw, [dep]

    def read_registered_occurrence(self, ctx, work, message_ref, ordinal):
        name, data, deps = self._registered_occurrence(ctx, work, message_ref, ordinal, body=True)
        if self._registered_occurrence(ctx, work, message_ref, ordinal, body=False)[2] != deps:
            raise PermissionError('REGISTERED_RESOURCE_BINDING_CHANGED')
        return name, data, deps

    def registered_wire_media_dependencies(self, ctx, work, journal):
        """Reopen this Work's persisted image witnesses, including previous model calls."""
        events = journal.committed_work_events(work['id'], include_publications=True)
        publications = {event['artifact']['ref']: event['artifact'] for event in events
                        if event['kind'] == 'artifact_published'}
        dependencies = []
        for event in events:
            if event['kind'] != 'model_end':
                continue
            evidence = event.get('provider_evidence') or {}
            wire = evidence.get('final_wire') or {}
            actual_ref = wire.get('actual_ref')
            if not actual_ref:
                continue
            if not (evidence.get('wire_image_part') or (evidence.get('final_context') or {}).get('compiled_image_part')):
                continue
            key = 'final_contexts/' + actual_ref.split(':')[1] + '.json'
            artifact = journal._ingress_artifact(publications[key])
            final = artifact['final_context']
            img = final['compiled_image_part']
            if (final['actual_ref'] != actual_ref or final['work_id'] != work['id']
                    or final['context_hash'] != wire['context_hash']
                    or evidence.get('wire_image_part') != dict(img, serialized_body_sha256=final['serialized_body_sha256'])):
                raise PermissionError('REGISTERED_MEDIA_WIRE_BINDING_CHANGED')
            if getattr(self, 'resource_store', None) is None:
                if 'resource_ordinal' in img:
                    raise PermissionError('REGISTERED_MEDIA_OWNER_REQUIRED')
                continue
            ordinal = img.get('resource_ordinal', 0)
            _, _, bound = self._registered_occurrence(ctx, work, img['message_ref'], ordinal, body=False)
            dep, = bound
            projected = next((item for item in artifact['model_projection'].get('attachment_occurrences', ())
                              if item['message_ref'] == img['message_ref'] and item['ordinal'] == ordinal), None)
            if (dep['resource_sha256'] != img['image_sha256'] or dep['resource_size'] != img['byte_len']
                    or dep['message_revision'] != img['message_revision'] or dep['source_ref'] != img['source_ref']
                    or img.get('resource_ordinal') is not None and
                    (not projected or dep['source_version'] < projected['source_version'])):
                raise PermissionError('REGISTERED_MEDIA_WIRE_BINDING_CHANGED')
            if dep not in dependencies:
                dependencies.append(dep)
        return dependencies

    def require_occurrence_publish(self, ctx, work, deps):
        stored = [anchor for observation in work.get('observations', ())
                  for anchor in observation.get('result', {}).get('_dependencies', ())
                  if isinstance(anchor, dict) and 'resource_ordinal' in anchor]
        anchors = list(deps)
        for dep in stored:
            if dep not in anchors:
                anchors.append(dep)
        for dep in anchors:
            _, _, current = self._registered_occurrence(ctx, work, dep['message_ref'], dep['resource_ordinal'], body=False)
            cur = current[0] if len(current) == 1 else None
            if (cur is None
                    or cur.get('source_version', -1) < dep.get('source_version', 0)
                    or {k: v for k, v in cur.items() if k != 'source_version'}
                    != {k: v for k, v in dep.items() if k != 'source_version'}):
                raise PermissionError('REGISTERED_RESOURCE_VERSION_CHANGED')
            if ctx.member_id != dep['author_id']:
                # The historical Outbox lane already owns the exact delegated
                # upload/send. A READ or an arbitrary Card cannot reuse it.
                raise PermissionError('CROSS_AUTHOR_EXACT_DELIVERY_REQUIRED')
        return True

    def _packet_media(self, ctx, work, media_inputs, *, recheck=False):
        result = []
        for row in media_inputs:
            for ordinal, item in enumerate(row['origin']['resources']):
                name, _, deps = self._registered_occurrence(ctx, work, row['message_ref'], ordinal, body=False, recheck=recheck)
                dep = deps[0]
                from pathlib import PureWindowsPath
                result.append(dict(source_ref=f"attachment:{row['message_ref']}:{ordinal}",
                    message_ref=row['message_ref'], ordinal=ordinal, kind=item['type'],
                    filename=PureWindowsPath(name).name, source_version=dep['source_version'],
                    message_revision=dep['message_revision'], byte_size=dep['resource_size'],
                    content_sha256=dep['resource_sha256']))
        return result

    def _inputs(self, ctx, work, *, recheck=False):
        read = self.sources.read_message
        if recheck:
            # The model projection already recorded this input. Check the same
            # L1 body and purpose again before release, without publishing it.
            read = getattr(self.sources, '_read_current_message', read)
        media_inputs = []
        for item in work['inputs']:
            row = read(ctx, 'chat-current', item['message_ref'])
            if row is None or row.get('content') != item.get('text'):
                raise ValueError('CURRENT_INPUT_SOURCE_CHANGED')
            if getattr(self, 'resource_store', None) and (row.get('origin') or {}).get('resources'):
                media_inputs.append(row)
            # Mixed material cannot enter through Controller inputs either.
            import json
            try:
                body = json.loads(row['content'])
            except (ValueError, TypeError):
                body = None
            if type(body) is dict and body.get('schema') == 'TUTOR_MATERIAL_V1':
                raise ValueError('MATERIAL_IS_NOT_STUDENT_INPUT')
        return media_inputs

    def prepare(self, controller, work, snapshot):
        with self.sources.measure_source_reads() as cost:
            prepared = self._prepare(controller, work, snapshot)
        prepared['source_prepared']['actual_read_cost'] = cost
        return prepared

    def _prepare(self, controller, work, snapshot):
        ctx = controller._context_for(work)
        if (snapshot.get('work_id') != work['id'] or snapshot.get('revision') != work['revision']
                or snapshot.get('inputs') != work['inputs'] or snapshot.get('goal') != work['goal']
                or digest(snapshot) != digest(controller.view(work))):
            raise ValueError('CURRENT_STUDENT_SNAPSHOT_REQUIRED')
        media_inputs = self._inputs(ctx, work)
        if self._registered_group_position is not None and self._registered_group_position != self._group_position(ctx):
            raise PermissionError('THREAD_PUBLICATION_CHANGED')
        binding = self._request_binding(controller, work, ctx)
        identity, purpose, audience = binding
        accepted = controller.current_context_request(work['id'])
        coverage = self.context_coverage(controller, work, accepted)
        if coverage and any(x['requirement']=='REQUIRED' for x in coverage['internal_gaps']):
            from xcsoa_runtime.tessera.tessera_context import ContextHold
            error = ContextHold('CONTEXT_INCOMPLETE')
            error.internal_gaps = deepcopy(coverage['internal_gaps'])
            raise error
        safe = deepcopy(snapshot); spans = []
        if media_inputs:
            safe['attachment_occurrences'] = self._packet_media(ctx, work, media_inputs)
        candidates = safe.get('purpose_candidates', [])
        call_scope = safe.get('call_input_scope', {})
        current_ref = work['inputs'][-1]['message_ref'] if candidates else None
        locator_refs = {item['message_ref'] for item in candidates if item['scope'] == 'HISTORY'}
        locator_refs.update(call_scope.get('previous_messages', []))
        visible_locators = self._visible_history_locators(controller, ctx, work, locator_refs)
        if candidates:
            visible_candidates = [item for item in candidates if
                (item['scope'] == 'CURRENT' and item['message_ref'] == current_ref and current_ref in self.public_messages)
                or (item['scope'] == 'HISTORY' and item['message_ref'] in visible_locators)]
            if (snapshot.get('next_call_request', {}).get('purpose') == 'INTENT_PROBE'
                    and candidates != visible_candidates):
                raise PermissionError('PURPOSE_CANDIDATE_NO_LONGER_VISIBLE')
            if len(visible_candidates) >= 2:
                safe['purpose_candidates'] = visible_candidates
            else:
                safe.pop('purpose_candidates')
        if 'previous_messages' in call_scope:
            call_scope['previous_messages'] = [ref for ref in call_scope['previous_messages'] if ref in visible_locators]
        if (self.registered_thread_is_current(ctx)
                and any(x.get('tool_ref') == 'read-current-thread-source' for x in safe.get('known_or_expanded_tools', ()))):
            old = self._visible_history_locators(controller, ctx, work, self.public_messages)
            safe.setdefault('call_input_scope', {})['current_thread_sources'] = [
                dict(message_ref=mid, is_root=mid == ctx.envelope.message.root_id, work_ref=old.get(mid))
                for mid in self.public_messages if mid != ctx.envelope.message.message_id]
        selection_blocks = []; required_ids = []
        original_observations = deepcopy(snapshot.get('observations', []))
        excluded_observations = set()
        dependency_snapshot = snapshot
        if coverage and not work.get('_dual_track_preserve_observations', False):
            inputs={x['message_ref'] for x in work['inputs']}
            for index, observation in enumerate(original_observations):
                anchors=[a for a in self.sources.result_dependencies(observation['result']) if a.get('message_ref')]
                if any(a['message_ref'] not in inputs and not any(all(a.get(k)==selected[k] for k in
                        ('source_ref','message_ref','message_revision','content_sha256'))
                        for selected in coverage['selected_sources']) for a in anchors):
                    # The original Source Owner excludes this whole observation
                    # before freezing the newly accepted Context's readset. Its
                    # old proof stays in the Work and all prior frozen calls.
                    excluded_observations.add(index)
                    safe['observations'][index]['result']={'status':'OUTSIDE_ACCEPTED_CONTEXT_SCOPE'}
            dependency_snapshot=deepcopy(snapshot)
            dependency_snapshot['observations']=[o for i,o in enumerate(original_observations)
                                                 if i not in excluded_observations]
            # These legacy views are never projected by this Source purpose
            # boundary. Do not smuggle an excluded observation back through an
            # old decision's input proof into a new independent Context.
            dependency_snapshot['decision_history']=[]
            dependency_snapshot['intent_assessment']=None
            dependency_snapshot['other_work_summaries']=[]
        scoped_observations=[o for i,o in enumerate(original_observations) if i not in excluded_observations]
        dependencies = deepcopy(controller._projection_dependencies(work, dependency_snapshot))
        if coverage:
            dependencies.extend(a for a in coverage['dependencies'] if a not in dependencies)
        choice_origin = (safe.get('next_call_request') or {}).get('origin', {})
        history_choice = choice_origin.get('kind') == 'MEMBER_HISTORY_CHOICE'
        if history_choice:
            from xcsoa_runtime.channels.feishu.registered_feedback import history_material
            selected, anchors = history_material(self, controller, work, ctx, choice_origin)
            safe['member_history_confirmation'] = selected
            dependencies.extend(a for a in anchors if a not in dependencies)
            safe.pop('purpose_candidates', None)
            safe['call_input_scope'] = dict(kind='MEMBER_SELECTED', input_refs=[work['inputs'][-1]['message_ref']],
                selected_message_refs=[m['message_ref'] for m in selected['selected_messages']])
        if work.get('correction_ref') and controller.correction_admission(work):
            from xcsoa_runtime.channels.feishu.registered_correction import correction_material
            material, anchors = correction_material(controller, work, ctx)
            safe['correction_context'] = material
            dependencies.extend(a for a in anchors if a not in dependencies)
        source = self.sources.prepare_readset(ctx, dependencies, purpose=purpose)

        def material_record(observation):
            result = observation['result']
            context = result.get('context')
            if type(context) is dict and context.get('schema') == 'TUTOR_CONTEXT_V1':
                return context, context['material_ref'], 'context'
            feedback = result.get('observation')
            if type(feedback) is dict and feedback.get('schema') == 'TUTOR_FEEDBACK_OBSERVATION_V1':
                matches = [x['result']['context'] for x in scoped_observations
                    if x['result'].get('tutor_context_ref') == feedback.get('context_ref')
                    and type(x['result'].get('context')) is dict]
                if len(matches) != 1 or feedback.get('question_id') != matches[0]['question']['question_id']:
                    raise ValueError('STUDENT_FEEDBACK_CONTEXT_REQUIRED')
                return feedback, matches[0]['material_ref'], 'observation'
            return None

        def reread_material(current, observation, phase):
            context, material_ref, _ = material_record(observation)
            pack = self.student_material(current, material_ref)
            if context.get('material_text') != pack['material']['text']:
                raise ValueError('STUDENT_MATERIAL_VIEW_CHANGED')
            # The original owner has just checked present permissions and exact
            # message revision/hash. Journal this host validation separately from
            # the historical model tool call; neither record replaces the other.
            controller.journal.event('tessera_source_revalidated',
                work_id=work['id'], revision=work['revision'], phase=phase,
                actor='HOST_SOURCE_REVALIDATION',
                original_observation_ref=observation.get('observation_ref'),
                original_call_id=observation.get('call_id'),
                original_result_sha256=digest(observation['result']),
                original_source_bindings=deepcopy(context['source_bindings']),
                current_source_bindings=deepcopy(pack['source_bindings']),
                request_binding_sha256=identity, owner_closure_sha256=digest(dependencies),
                original_owner_revalidated=True, model_tool_read_created=False,
                qualification='SOURCE_REVALIDATION_ONLY_NOT_WIRE_OR_DISCLOSURE_APPROVAL')
            return pack

        def validate_observed_sources(current, observation):
            result = observation['result']
            self.validate_result(current, result)
            if observation['output_type'] in ('WorkMemoryEdition', 'WorkMap', 'PythonRunResult', 'PythonOutputPage', 'CodeSourcePage'):
                # Derived text and execution output retain the selected source's
                # disclosure grant even after the invocation has finished.
                own_inputs = {item['message_ref'] for item in work['inputs']}
                anchors = [a for a in self.sources.result_dependencies(result)
                           if (ref := a.get('message_ref') or a.get('carrier_message_ref'))
                           and (self._current_publication is not None or ref not in own_inputs)]
                self.authorize_origin_dependencies(current, anchors)

        handles = []
        for index, observation in enumerate(safe.get('observations', [])):
            if index in excluded_observations:
                continue
            assessment_reader = getattr(controller.executor, 'validate_observation', None)
            if not callable(assessment_reader) or assessment_reader(ctx,work,observation) is not True:
                raise ValueError('RESULT_CONTRACT_NO_USE')
            validate_observed_sources(ctx, observation)
            result = observation['result']
            record = material_record(observation)
            if record is None and type(result.get('message')) is dict:
                row=result['message']; text=row.get('content')
                if type(text) is str and text:
                    # This is an already approved/validated original tool result;
                    # attribute its current-message text, not a mixed parent read.
                    anchor={k:row[k] for k in ('source_ref','message_ref','source_version','message_revision','content_sha256')}
                    spans.append(dict(path=f'/observations/{index}/result/message/content',text=text,
                        text_sha256=text_sha(text),source_bindings=[anchor],view_version=VIEW_VERSION,
                        source_path='/message/content',source_start=0,source_end=len(text),
                        original_result_sha256=digest(result)))
            # These fields are already in the original purpose-approved DTO.
            # Record their exact serialized visibility; do not add fields,
            # turn model summaries into raw facts, or certify the whole result.
            studio_spans=[]
            if observation.get('output_type') == 'ReadingMethod':
                studio_spans = [('/method', result['method'], result['_dependencies'], 'READING_METHOD')]
            elif observation.get('output_type') == 'DocumentEvidence':
                # Attribute the original bounded native text returned to this call.
                # Numeric calculations and media keep their structured payload/locator.
                native_text = result['evidence']['value'].get('text')
                if native_text:
                    studio_spans = [('/evidence/value/text', native_text, result['_dependencies'],
                                     'NATIVE_DOCUMENT_TEXT')]
            elif observation.get('output_type')=='StudioSemanticSources':
                studio_spans=[(f'/messages/{i}/content',m['content'],[m['source']],'APPROVED_SOURCE_TEXT')
                    for i,m in enumerate(result.get('messages',[]))]
            elif observation.get('output_type')=='ContextRetrieval':
                studio_spans=[(f'/messages/{i}/content',m['content'],[m['source']],'APPROVED_L1_CONTEXT_TEXT')
                    for i,m in enumerate(result.get('messages',[])) if m['content']]
                studio_spans += [(f'/summary/{i}/text',m['text'],[m['source']],'DERIVED_L1_EXTRACT_NOT_STATE')
                    for i,m in enumerate(result.get('summary',[])) if m['text']]
            elif observation.get('output_type')=='StudioSemanticCandidate' and type(result.get('candidate')) is dict:
                candidate=result['candidate']
                studio_spans=[('/candidate/'+k,candidate[k],[candidate['source']],
                    'APPROVED_SOURCE_QUOTE' if k=='text' else 'SOURCE_BOUND_MODEL_CANDIDATE')
                    for k in ('text','summary','uncertainty')]
            elif observation.get('output_type')=='KnowledgePassages':
                studio_spans = [(f'/passages/{i}/text', item['text'],
                    [a for a in result['_dependencies'] if a.get('artifact_id') == item['source_ref']],
                    'EXACT_CURRENT_FILE_PASSAGE') for i, item in enumerate(result['passages'])]
            elif observation.get('output_type')=='StudioArchivePlan':
                studio_spans=[(f'/archive/bundles/{i}/summary_text',b['summary_text'],b['source_refs'],
                    'SOURCE_BOUND_MODEL_CANDIDATE_SUMMARY')
                    for i,b in enumerate(result.get('archive',{}).get('bundles',[]))]
                if result.get('status')=='NO_CANDIDATES':
                    studio_spans=[('/status',result['status'],result['_dependencies'],'HOST_PRECONDITION_NO_CANDIDATES_NOT_ARCHIVE_SUCCESS')]
            elif observation.get('output_type')=='ClockSnapshot' and type(result.get('clock')) is dict:
                studio_spans=[('/clock/iso',result['clock']['iso'],result['_dependencies'],'HOST_CLOCK_OBSERVATION')]
            elif observation.get('output_type') in ('F0DerivedEvidenceBundleProjection','F0RawExpansionResult','F0ExpandedEvidenceResult'):
                studio_spans=[(f'/messages/{i}/content',m['content'],
                    [{k:m[k] for k in ('source_ref','message_ref','source_version','message_revision','content_sha256')}],
                    'EXACT_SOURCE_MESSAGE')
                    for i,m in enumerate(result.get('messages',[])) if m.get('content')]
            raw_expansion = result.get('output_type') == 'F0RawExpansionResult' or (
                    result.get('output_type') == 'F0ExpandedEvidenceResult' and result.get('mode') == 'RAW')
            if raw_expansion:
                origin = result.get('raw_origin')
                if origin is not None:
                    from xcsoa_runtime.context.derived.service import (
                        validate_raw_origin, retrieval_handle_binding)
                    from xcsoa_runtime.workspace.work_trace import _projection_view
                    validate_raw_origin(origin)
                    original = original_observations[index]
                    issued = [r for r in _projection_view(controller.journal, work_id=work['id'])['events']
                        if r['kind'] == 'tool_result' and r.get('work_id') == work['id']
                        and r.get('revision') == work['revision']
                        and r.get('call_id') == original.get('call_id')
                        and r.get('observation_ref') == original.get('observation_ref')]
                    if (len(issued) != 1 or issued[0].get('result') != original['result']
                            or origin['binding_ref'] != retrieval_handle_binding(ctx, work)
                            or result.get('bundle_id') != origin['bundle_id']
                            or result.get('thread_id') != origin['thread_id']):
                        raise ValueError('ORIGINAL_RAW_ORIGIN_REQUIRED')
                    identity_keys = ('source_ref', 'message_ref', 'message_revision', 'content_sha256', 'source_version')
                    anchors = {tuple(a.get(k) for k in identity_keys) for a in origin['source_refs']}
                    validated = {tuple(a.get(k) for k in identity_keys) for a in result['_dependencies']}
                    actual = {tuple(m.get(k) for k in identity_keys) for m in result.get('messages', [])}
                    if actual != anchors or not anchors <= validated:
                        raise ValueError('ORIGINAL_RAW_SOURCE_BINDING_REQUIRED')
                    if origin['kind'] == 'CANDIDATE':
                        for message in result.get('messages', []):
                            if message.get('thread_id') != origin['thread_id']:
                                raise ValueError('ORIGINAL_RAW_SOURCE_BINDING_REQUIRED')
                            handles.append(dict(origin_kind='CandidateHandle',
                                candidate_bundle_id=origin['bundle_id'], thread_id=origin['thread_id'],
                                source={k:message[k] for k in identity_keys},
                                source_fingerprint=origin['source_fingerprint'],
                                observation_ref=original['observation_ref']))
                else:
                    # Legacy Raw lacks an owner-proven candidate relation.
                    # Current Source anchors may still establish direct Raw.
                    result['bundle_id'] = None
                    result.pop('candidate_bundle_id', None)
                if isinstance(result.get('raw_read_receipt'), dict):
                    receipt = result['raw_read_receipt']
                    if not any(r.get('receipt_id') == receipt.get('source_receipt_ref')
                               for r in result.get('source_receipts', [])):
                        receipt.pop('source_receipt_ref', None)
            derived = result.get('derived', {})
            if (result.get('output_type') == 'F0DerivedEvidenceBundleProjection'
                    and result.get('schema') == 'F0_DERIVED_EVIDENCE_BUNDLE_V1'
                    and result.get('status') == 'FOUND' and derived.get('bundle_id')):
                # Only the original authorized F0 projection returns the bound
                # summary and complete source set. A RAW echo cannot enter here.
                from xcsoa_runtime.workspace.work_trace import _projection_view
                original = original_observations[index]
                issued = [r for r in _projection_view(controller.journal, work_id=work['id'])['events']
                          if r['kind'] == 'tool_result' and r.get('call_id') == original.get('call_id')
                          and r.get('observation_ref') == original.get('observation_ref')]
                if len(issued) != 1 or issued[0].get('result') != original['result']:
                    raise ValueError('ORIGINAL_CANDIDATE_PROJECTION_REQUIRED')
                identity_keys = ('source_ref', 'message_ref', 'message_revision', 'content_sha256', 'source_version')
                anchors = {tuple(a.get(k) for k in identity_keys) for a in derived['source_refs']}
                validated = {tuple(a.get(k) for k in identity_keys) for a in result['_dependencies']}
                if not anchors or not anchors <= validated or not _sha(derived.get('source_fingerprint')):
                    raise ValueError('ORIGINAL_CANDIDATE_SOURCE_BINDING_REQUIRED')
                for message in result.get('messages', []):
                    if (not message.get('thread_id')
                            or tuple(message.get(k) for k in identity_keys) not in anchors):
                        raise ValueError('ORIGINAL_CANDIDATE_SOURCE_BINDING_REQUIRED')
                    handles.append(dict(origin_kind='CandidateHandle', candidate_bundle_id=derived['bundle_id'],
                                        thread_id=message['thread_id'], source={k:message[k] for k in identity_keys},
                                        source_fingerprint=derived['source_fingerprint'],
                                        observation_ref=original['observation_ref']))
            for path,text,anchors,derivation in studio_spans:
                if type(text) is not str or not text or not anchors:
                    raise ValueError('EXACT_STUDIO_OBSERVATION_SPAN_REQUIRED')
                spans.append(dict(path=f'/observations/{index}/result'+path,text=text,
                    text_sha256=text_sha(text),source_bindings=deepcopy(anchors),view_version=VIEW_VERSION,
                    source_path=path,source_start=0,source_end=len(text),derivation=derivation,
                    original_result_sha256=digest(original_observations[index]['result'])))
            if record is not None:
                context, material_ref, container = record
                pack = reread_material(ctx, observation, 'prepare')
                structure = self.student_structures.get(material_ref)
                common = dict(source_bindings=deepcopy(context['source_bindings']),
                              view_version=VIEW_VERSION,
                              observation_ref=observation.get('observation_ref'),
                              call_id=observation.get('call_id'),
                              original_result_sha256=digest(result),
                              source_path=f'/{container}/material_text')
                if structure is None:
                    spans.append(dict(common, text=pack['material']['text'], **pack['span'],
                                      path=f'/observations/{index}/result/{container}/material_text',
                                      source_start=0, source_end=len(pack['material']['text'])))
                else:
                    oid = observation.get('observation_ref')
                    if type(oid) is not str or not oid:
                        raise ValueError('ORIGINAL_STRUCTURE_OBSERVATION_REQUIRED')
                    prefix = oid + ':'
                    blocks = []
                    for atom_index, atom in enumerate(structure.atoms):
                        path = f'/observations/{index}/result/{container}/material_blocks/{atom_index}/text'
                        text = pack['material']['text'][atom.start:atom.end]
                        block_id = prefix + atom.block_id
                        blocks.append(dict(block_id=block_id, text=text, kind=atom.kind))
                        spans.append(dict(common, text=text, text_sha256=atom.text_sha256,
                            coordinate_unit='unicode_codepoint', start=0, end=len(text),
                            path=path, source_start=atom.start, source_end=atom.end))
                        selection_blocks.append(dict(block_id=block_id, path=path,
                            requires=[prefix+x for x in atom.requires], mandatory=atom.mandatory, kind=atom.kind))
                    required_ids.extend(prefix+x for x in structure.required_ids)
                    context['material_text'] = None
                    context['material_blocks'] = blocks
            result.pop('_tessera_view', None)
            result.pop('_dependencies', None)
        # Legacy generated text has no current purpose attestation. Keep it in
        # host state/audit; do not silently promote it into this student request.
        safe['decision_history'] = []
        safe['intent_assessment'] = None
        safe['other_work_summaries'] = []
        safe['last_host_observation'] = None
        # The purpose cut removes free-form plans. Retain the interface state
        # for an already visible history schema, without disclosing any plan text.
        history_reads = [row['tool_ref'] for row in safe.get('known_or_expanded_tools', ())
                         if row.get('output_type') in ('R03CandidateManifest', 'F0ExpandedEvidenceResult')]
        protocol = safe.get('decision_protocol')
        latest = work.get('last_host_observation') or {}
        returned = latest.get('kind') == 'capability_discovery' and latest.get('status') == 'CANDIDATES_RETURNED'
        if protocol is not None and history_reads:
            protocol['history_read_state'] = dict(
                expanded_tool_refs=history_reads,
                intent_recorded_for_input=protocol.get('stage') == 'ACT_FROM_CANDIDATE',
                next_interface='参数表已展开。需要查询或展开证据时直接 read，按表给全参数。'
                    '同一输入已记录的 intent 或已取得的 describe 不要重提。'
                    '若 observations 的来源消息已支持答案，可 final 引用该 observation_ref。')
        elif protocol is not None and (protocol.get('stage') == 'ACT_FROM_CANDIDATE'
                                       or (protocol.get('stage') == 'DIRECT_DECISION' and returned)):
            discovered = [row['tool_ref'] for row in safe.get('capability_candidates', ())
                          if row.get('output_type') in ('R03CandidateManifest', 'F0ExpandedEvidenceResult')]
            if discovered:
                has_intent = protocol.get('stage') == 'ACT_FROM_CANDIDATE'
                protocol['history_discovery_state'] = dict(
                    discovered_tool_refs=discovered, intent_recorded_for_input=has_intent,
                    next_interface='历史工具已发现。需要历史证据时直接 describe 所需工具取得参数表。')
                # The protocol's primary progress slot may carry only catalog
                # metadata already visible in this purpose-filtered projection.
                if returned:
                    safe['last_host_observation'] = dict(
                        kind='capability_discovery', status='CANDIDATES_RETURNED',
                        tool_refs=discovered, intent_recorded=has_intent,
                        next_action='describe', decision_shape={'kind':'describe','tool_refs':discovered[:3]})
        if getattr(controller,'_assistant_live',False):
            from xcsoa_runtime.workspace.work_trace import _projection_view
            rows = _projection_view(controller.journal, work_id=work['id'])['events']
            current=[o for o in scoped_observations if o.get('work_id')==work['id']
                and o.get('revision')==work['revision']]
            source_refs=[o['observation_ref'] for o in current if o.get('output_type')=='StudioSemanticSources'
                and o.get('result',{}).get('status')=='FOUND']
            candidate_refs=[o['observation_ref'] for o in current if o.get('output_type')=='StudioSemanticCandidate'
                and o.get('result',{}).get('status')=='FOUND']
            current_refs=[o['observation_ref'] for o in current]
            tool_receipt=None
            if current:
                latest=current[-1]
                issued=[r for r in rows if r['kind']=='tool_result'
                    and r.get('work_id')==work['id'] and r.get('revision')==work['revision']
                    and r.get('call_id')==latest['call_id'] and r.get('observation_ref')==latest['observation_ref']
                    and r.get('artifact')==latest['artifact'] and r.get('result')==latest['result']]
                if len(issued)!=1:raise ValueError('ORIGINAL_CURRENT_TOOL_RECEIPT_REQUIRED')
                tool_receipt=dict(kind='tool_result',status=latest['result'].get('status','UNKNOWN'),
                    observation_ref=latest['observation_ref'],call_id=latest['call_id'],
                    output_type=latest['output_type'],work_id=work['id'],input_revision=work['revision'],
                    already_executed=True,result_location='observations',journal_seq=issued[0]['seq'],
                    source_observation_refs=source_refs,candidate_observation_refs=candidate_refs,
                    current_observation_refs=current_refs,
                    attribution='HOST_REVALIDATED_CURRENT_TOOL_RECEIPT_NOT_NEW_TOOL_EXECUTION')
                if latest.get('output_type')=='StudioSemanticSources':
                    tool_receipt['message_refs']=[m['source']['message_ref'] for m in latest['result'].get('messages',[])
                        if type(m) is dict and type(m.get('source')) is dict and type(m['source'].get('message_ref')) is str]
            schema_events=[r for r in rows if r['kind']=='schema_expanded'
                and r.get('work_id')==work['id'] and r.get('revision',work['revision'])==work['revision']]
            if schema_events and (tool_receipt is None or rows.index(schema_events[-1]) > rows.index(issued[0])):
                latest_schema=schema_events[-1]
                refs=latest_schema.get('schemas')
                if (type(refs) is not list or not refs
                        or any(type(x) is not str or x not in work['schemas'] for x in refs)):
                    raise ValueError('ORIGINAL_CURRENT_SCHEMA_EXPANSION_REQUIRED')
                visible_schemas = {row['tool_ref']: row for row in safe['known_or_expanded_tools']}
                refs = [ref for ref in refs if ref in visible_schemas]
                if any(visible_schemas[ref] != controller.directory.describe(ctx, ref) for ref in refs):
                    raise ValueError('ORIGINAL_CURRENT_SCHEMA_EXPANSION_REQUIRED')
                if refs:
                    safe['last_host_observation']=dict(kind='schema_expansion',status='SCHEMAS_RETURNED',
                        schemas=[deepcopy(visible_schemas[x]) for x in refs],expanded_tool_refs=list(refs),
                        work_id=work['id'],input_revision=work['revision'],journal_seq=latest_schema['seq'],
                        next_interface='read with exact arguments',
                        source_observation_refs=source_refs,candidate_observation_refs=candidate_refs,
                        current_observation_refs=current_refs,
                        attribution='HOST_REVALIDATED_CURRENT_SCHEMA_EXPANSION_NOT_TOOL_EXECUTION')
                    if tool_receipt is not None:
                        safe['last_host_observation']['latest_tool_observation']=tool_receipt
                else:
                    safe['last_host_observation'] = tool_receipt
            elif tool_receipt is not None:
                safe['last_host_observation']=tool_receipt
        if work.get('task_interaction_context'):
            safe['last_host_observation'] = work['task_interaction_context']
            safe['task_interaction_context'] = work['task_interaction_context']
        if work.get('studio_roster'):
            safe['studio_roster'] = work['studio_roster']
        if work.get('registered_task_event'):
            from xcsoa_runtime.business.coordination.registered_tasks import visible_task_receipt
            receipt = visible_task_receipt(controller, ctx, work)
            if receipt:
                safe['last_host_observation'] = receipt
        safe['feedback'] = []
        if work.get('registered_service_control'):
            read_control = getattr(self, 'registered_service_receipt', None)
            if read_control is not None:
                receipt = read_control(controller, ctx, work)
                if receipt:
                    safe['last_host_observation'] = receipt
        safe['coverage_notice'] = ''
        relation_parent=None;relation_parent_sha=None
        relation_gate = safe.get('work_relation_gate', {})
        if (relation_gate.get('required') is True and relation_gate.get('allow_current_only_final') is not True
                and (getattr(controller, '_assistant_live', False)
                     or controller._pending_registered_private_parent(work, ctx) is not None)):
            relation_parent=controller.works.get(work.get('parent'))
            if relation_parent is None:raise ValueError('PENDING_PARENT_WORK_REQUIRED')
            self._inputs(ctx,relation_parent)
            for anchor in controller._input_dependencies(relation_parent):
                if anchor not in dependencies:
                    dependencies.append(anchor)
            source = self.sources.prepare_readset(ctx, dependencies, purpose=purpose)
            relation_parent_sha=digest({k:relation_parent.get(k) for k in ('id','revision','state','inputs')})
            # Raw user inputs already held by this same authenticated runtime.
            # These are explicitly host context, never a model tool Observation.
            safe['work_relation_gate']['pending_work']=dict(work_id=relation_parent['id'],state=relation_parent['state'],
                user_inputs=deepcopy(relation_parent['inputs'][-2:]),actor='HOST_CURRENT_WORK_CONTEXT',model_tool_read=False)
        # A verified direct body is already read by validate_readset at every
        # release. Bind each original input's content to that read once so the
        # release needn't fetch and parse those same bytes a second time.
        from xcsoa_runtime.context.runtime_sources import RuntimeSources
        covered_inputs = {(fact['readset'].get('message_ref'), fact.get('content_sha256'))
                          for fact in source['readset']
                          if fact.get('origin_kind') == 'DirectRawHandle'
                          and fact['readset'].get('source_ref') == 'chat-current'
                          and not fact['readset'].get('artifact_ref')} if type(self.sources) is RuntimeSources else set()
        def inputs_covered(candidate):
            return all((item['message_ref'], text_sha(item['text'])) in covered_inputs
                       for item in candidate['inputs'])
        work_inputs_covered = inputs_covered(work)
        parent_inputs_covered = relation_parent is not None and inputs_covered(relation_parent)

        # Resolve current display data under the authenticated account. Historical
        # attributions come from the original capture and only for released refs.
        read_display = getattr(self.sources, 'registered_member_display', None)
        if read_display is not None:
            speaker = read_display(ctx)
            safe['speaker'] = dict(speaker, conversation_type=ctx.chat_type)
            original_refs = dict.fromkeys(item['message_ref'] for item in work['inputs'])
            if relation_parent is not None:
                original_refs.update(dict.fromkeys(row['message_ref'] for row in relation_parent['inputs'][-2:]))
            original_refs.update(visible_locators)
            original_refs.update((item['request']['message_ref'], None) for item in safe.get('next_call_raw', ()))
            # Wire views omit private provenance. Read the validated host copy,
            # restricted to the observations admitted for this call.
            for observation in scoped_observations:
                result = observation['result']
                original_refs.update(dict.fromkeys(row['message_ref'] for row in self.sources.result_dependencies(result)
                                                   if row.get('message_ref') in self.public_messages))
            thread_sources = safe.get('call_input_scope', {}).get('current_thread_sources', ())
            original_refs.update(dict.fromkeys(row['message_ref'] for row in thread_sources))
            safe['message_authors'] = [self.sources.registered_message_author(ctx, ref)
                                       for ref in original_refs]
        initial_catalog = (getattr(controller.directory, 'project_initial_catalog', False)
                           and not work.get('intent') and not work.get('decision_history')
                           and not snapshot.get('known_or_expanded_tools') and not snapshot.get('observations'))
        metadata_cut = None
        if (safe.get('known_or_expanded_tools') or safe.get('capability_candidates')) and hasattr(controller.directory, 'project_visible'):
            metadata_cut = (deepcopy(safe['known_or_expanded_tools']), deepcopy(safe['capability_candidates']))

        # Running a temporary program has its own authority operation. Its metadata
        # must be rechecked outside a transaction optimized for READ-only scopes.
        read_only_metadata = not metadata_cut or all(
            row.get('effect') == 'READ' for group in metadata_cut for row in group)

        def validate(phase):
            # The ordinary registered Wire revalidates the same immutable
            # request several times at DIFFERENT release boundaries. Only the
            # adjacent private reads inside ONE invocation share an authority cut.
            # Never extend the cut over a provider call, an accepted Context
            # owner, another Work, an observed-result callback, or a write.
            with self.sources.measure_source_reads():
                if (type(self.sources) is RuntimeSources and self.current_binding is None
                        and accepted is None and relation_parent is None
                        and not scoped_observations and not visible_locators and not history_choice and not work.get('correction_ref')
                        and read_only_metadata and work_inputs_covered
                        and (not initial_catalog or all(controller.directory.registry.record(ref).effect == 'READ'
                             for rows in safe['intent_tool_catalog'].values() for _, ref in rows))):
                    with controller.lock:
                        current = controller._external_contexts.get(work['id'])
                        if (current is ctx and all(fact.get('origin_kind') in
                                ('DirectRawHandle', 'SourceCatalogEntry') for fact in source['readset'])):
                            # Preserve Controller -> Authority -> Journal order. A
                            # positive/uncertain Context request uses its Owner.
                            with self.sources._current_text_read(current), controller.journal._mutex:
                                if controller.journal._context_request_absent(work['id']):
                                    return revalidate(phase)
                return revalidate(phase)

        def revalidate(phase):
            if 'correction_context' in safe and correction_material(controller, work, ctx)[0] != material:
                raise PermissionError('CORRECTION_SOURCE_CHANGED')
            if history_choice and history_material(self, controller, work, ctx, choice_origin)[0] != selected:
                raise PermissionError('HISTORY_CHOICE_CHANGED')
            if safe.get('next_call_raw'):
                self.authorize_origin_dependencies(ctx, [item['request'] for item in safe['next_call_raw']])
            if any(item['message_ref'] not in self.public_messages
                   for item in safe.get('purpose_candidates', ())):
                raise PermissionError('PURPOSE_CANDIDATE_NO_LONGER_VISIBLE')
            if phase not in ('before_send', 'before_disclosure'):
                raise ValueError('VALIDATION_PHASE_REQUIRED')
            current = controller._context_for(work)
            if read_display is not None and read_display(current) != speaker:
                raise PermissionError('MEMBER_DISPLAY_CHANGED')
            if initial_catalog or metadata_cut is not None:
                from m03_registration.governance_fence import current_tool_metadata_context
                with current_tool_metadata_context(self.sources.authority, current, controller._runtime.adapter, validate):
                    if initial_catalog and controller.directory.intent_catalog(current) != safe['intent_tool_catalog']:
                        raise PermissionError('TOOL_CATALOG_NO_LONGER_VISIBLE')
                    if metadata_cut is not None and controller.directory.project_visible(current, *metadata_cut) != metadata_cut:
                        raise PermissionError('TOOL_METADATA_NO_LONGER_VISIBLE')
            if visible_locators != self._visible_history_locators(controller, current, work, visible_locators):
                raise PermissionError('HISTORY_LOCATOR_NO_LONGER_VISIBLE')
            current_accepted = controller.current_context_request(work['id'])
            if digest(current_accepted) != digest(accepted):
                raise ValueError('CONTEXT_REQUEST_STALE')
            if digest(self.context_coverage(controller, work, current_accepted)) != digest(coverage):
                raise ValueError('CONTEXT_COVERAGE_CHANGED')
            if self._request_binding(controller, work, current) != binding:
                raise ValueError('STUDENT_REQUEST_CHANGED')
            if media_inputs and self._packet_media(current, work, self._inputs(current, work, recheck=True), recheck=True) != safe['attachment_occurrences']:
                raise PermissionError('REGISTERED_RESOURCE_BINDING_CHANGED')
            if not work_inputs_covered:
                self._inputs(current, work, recheck=True)
            if relation_parent is not None:
                if digest({k:relation_parent.get(k) for k in ('id','revision','state','inputs')})!=relation_parent_sha:
                    raise ValueError('PENDING_PARENT_WORK_CHANGED')
                if not parent_inputs_covered:
                    self._inputs(current, relation_parent, recheck=True)
            self.sources.validate_readset(current, source)
            # Compiler selection/deduplication still retains every dependency
            # of these original included observations, even if it omits a body.
            # Only the Source's earlier accepted-scope exclusions are absent.
            for observation in scoped_observations:
                validate_observed_sources(current, observation)
                historical = observation['result'].get('history_work_ref')
                if historical is not None and observation.get('output_type') == 'MessageSnapshot':
                    self.require_history_work(controller, current, controller.works.get(historical), work,
                                              observation['result']['message']['message_ref'])
                if material_record(observation) is not None:
                    reread_material(current, observation, phase)
            return True
        # The existing compiler copies dependencies to its private evidence. The
        # request and model projection never acquire ACL, costs or hidden refs.
        if initial_catalog:
            from m03_registration.governance_fence import current_tool_metadata_context
            with current_tool_metadata_context(self.sources.authority, ctx, controller._runtime.adapter, validate):
                safe['intent_tool_catalog'] = controller.directory.intent_catalog(ctx)
        source['purpose_audience'] = audience
        evidence = self.sources.projection_readset(source)
        for entry in evidence:
            if 'message_ref' in entry:
                entry['source_handles'] = [handle for handle in handles if all(
                    entry.get(k) == v for k, v in handle['source'].items())]
        prepared = dict(snapshot=safe, spans=spans, dependencies=evidence, validate=validate,
                        source_prepared=dict(deepcopy(source), source_handles=handles))
        if accepted:
            prepared['required_output_ids'] = [root['source_or_result_ref']['output_id']
                for root in accepted['request']['required_roots']
                if root['accepted_representation'] == 'ORIGINAL_OUTPUT_TEXT']
        if coverage:
            prepared.update(internal_gaps=coverage['internal_gaps'], model_safe_gaps=coverage['model_safe_gaps'],
                context_scope_binding=coverage['context_scope_binding'], limits=bool(coverage['model_safe_gaps']))
            scope=coverage['context_scope_binding']['completion_scope_ref']
            if type(scope) is dict and scope.get('schema')=='EXPLICIT_CONTEXT_SCOPE_V1':
                safe['context_answer_scope']=dict(kind=scope['kind'],
                    selected_obligation_ids=deepcopy(scope['selected_obligation_ids']),
                    original_goal_complete_allowed=not coverage['partial'])
        prepared['context_traces']=[deepcopy(o['result']['trace']) for o in scoped_observations
            if o.get('output_type')=='ContextRetrieval']
        if selection_blocks:
            prepared['selection'] = dict(short_source=False, required_ids=required_ids, blocks=selection_blocks)
        return prepared
