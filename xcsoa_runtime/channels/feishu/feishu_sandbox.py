"""Offline Feishu v2 text-event seam; no transport, credential loader or new ACL.

Wire fields and signature math were checked against the installed lark-channel
SDK. Local fixtures are PLATFORM_NOT_WITNESSED. Signature validity alone is not
a P4 grant. Only an original-owner-injected P4/source/Controller port can route.
Nothing here constructs a synthetic binding, writes a shard or starts a service.
"""
from dataclasses import dataclass
from xcsoa_runtime.channel_adapter import InboundResource
import hashlib
import hmac
import json
import os
import re

EVIDENCE = 'OFFLINE_FIXTURE_PLATFORM_NOT_WITNESSED'
LIVE_TRANSPORT = 'NOT_ASSEMBLED_GATE2_HOLD'
_SIGNATURE_HEADERS = ('x-lark-request-timestamp', 'x-lark-request-nonce', 'x-lark-signature')
_POST_SIBLING_KEYS = frozenset(('files', 'content_v2', 'title'))
_POST_NON_MEDIA_RESOURCE_TYPES = {'img': 'image', 'file': 'file', 'audio': 'audio'}
_POST_INLINE_TEXT_TAGS = frozenset(('text', 'a', 'at', 'emotion', 'code_block', 'hr', 'md'))
_POST_VIDEO_EXTENSIONS = frozenset((
    '.mp4', '.mov', '.avi', '.mkv', '.webm', '.m4v', '.flv', '.wmv', '.mpeg', '.mpg', '.3gp',
))
_POST_DOCUMENT_EXTENSIONS = frozenset((
    '.docx', '.doc', '.pdf', '.md', '.markdown', '.txt', '.rtf',
    '.xlsx', '.xls', '.csv', '.tsv', '.pptx', '.ppt',
    '.zip', '.tar', '.gz', '.tgz', '.7z', '.rar',
    '.json', '.yaml', '.yml', '.xml', '.html', '.htm', '.log',
    '.py', '.js', '.ts', '.tsx', '.jsx', '.java', '.go', '.rs', '.c', '.cpp', '.h', '.cs', '.sh', '.sql',
))


class SandboxRejected(ValueError):
    pass


def _id(value):
    return type(value) is str and bool(re.fullmatch(r'[A-Za-z0-9_.:@/-]{1,256}', value))


def _pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise SandboxRejected('DUPLICATE_JSON_FIELD')
        out[key] = value
    return out


def _json(raw):
    try:
        return json.loads(raw, object_pairs_hook=_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except SandboxRejected:
        raise
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise SandboxRejected('EVENT_JSON_INVALID') from None


def mentions_bot(mentions, bot_open_id):
    """Match the platform's structured open ID without interpreting message text."""
    if type(mentions) is not list or len(mentions) > 128:
        return False
    for entry in mentions:
        if type(entry) is not dict:
            continue
        identity = entry.get("id")
        if type(identity) is dict and identity.get("open_id") == bot_open_id:
            return True
    return False


def verify_webhook_signature(raw_body, headers, *, encryption_key, received_at_ms):
    """Pure offline check of SDK SHA256(timestamp + nonce + key + body).

    Key is explicitly injected and never retained or logged. No missing-key or
    unsigned legacy fallback. The bounded five-minute freshness policy here is
    a candidate guard, not proof of tenant permission or durable replay defense.
    Encrypted event decryption and verification-token handling remain SDK/P4 work.
    """
    if (type(raw_body) is not bytes or len(raw_body) > 1048576
            or type(headers) is not dict or type(encryption_key) is not bytes or not encryption_key
            or type(received_at_ms) is not int or received_at_ms < 0):
        return False
    # Reject duplicate case variants instead of silently choosing one header.
    lowered = {k.lower(): v for k, v in headers.items() if type(k) is str}
    if len(lowered) != len(headers):
        return False
    timestamp, nonce, signature = (lowered.get(k) for k in _SIGNATURE_HEADERS)
    if (type(timestamp) is not str or not re.fullmatch(r'[0-9]{1,13}', timestamp)
            or type(nonce) is not str or not 1 <= len(nonce) <= 256
            or type(signature) is not str or not re.fullmatch(r'[0-9a-f]{64}', signature)
            or abs(received_at_ms - int(timestamp) * 1000) > 300000):
        return False
    try:
        expected = hashlib.sha256((timestamp + nonce).encode() + encryption_key + raw_body).hexdigest()
        return hmac.compare_digest(signature, expected)
    except UnicodeError:
        return False


@dataclass(frozen=True)
class FeishuBindingRef:
    """Host-selected metadata reference, not a ProviderBinding or a permission."""
    provider: str
    tenant_id: str
    app_id: str
    binding_id: str
    binding_version: int

    def validate(self):
        if (self.provider != 'FEISHU' or not all(_id(x) for x in
                (self.tenant_id, self.app_id, self.binding_id))
                or type(self.binding_version) is not int or self.binding_version < 1):
            raise SandboxRejected('FEISHU_BINDING_REFERENCE_REQUIRED')


@dataclass(frozen=True)
class FeishuEventDTO:
    binding: FeishuBindingRef
    event_id: str
    message_id: str
    sender_id: str
    chat_id: str
    chat_type: str
    thread_id: str | None
    root_id: str | None
    parent_id: str | None
    event_time_ms: int
    message_create_time_ms: int
    platform_update_time_ms: int | None
    text: str
    body_sha256: str
    evidence: str = EVIDENCE
    message_type: str = 'text'
    resources: tuple = ()
    raw_content: str | None = None
    provider_sender_ids: tuple = ()
    message_observation_sha256: str | None = None

    def identity(self):
        b = self.binding
        return dict(provider=b.provider, tenant_id=b.tenant_id, app_id=b.app_id,
            binding_id=b.binding_id, binding_version=b.binding_version, event_id=self.event_id,
            message_id=self.message_id, sender_id=self.sender_id, chat_id=self.chat_id,
            thread_id=self.thread_id, root_id=self.root_id, parent_id=self.parent_id,
            body_sha256=self.body_sha256)


def _millis(value):
    if type(value) is int and value >= 0:
        return value
    if type(value) is str and re.fullmatch(r'[0-9]{1,16}', value):
        return int(value)
    raise SandboxRejected('EVENT_TIME_INVALID')


def _post_documents_strict(content):
    if 'title' in content and type(content['title']) is not str:
        raise SandboxRejected('POST_CONTENT_INVALID')
    if 'content' in content or 'content_v2' in content:
        return [content]
    docs = [v for k, v in content.items() if k not in _POST_SIBLING_KEYS]
    if not docs and 'files' not in content:
        raise SandboxRejected('POST_CONTENT_INVALID')
    return docs


def _post_doc_rows(doc):
    if type(doc) is not dict or type(doc.get('title', '')) is not str:
        raise SandboxRejected('POST_CONTENT_INVALID')
    if 'content_v2' in doc and (
            type(doc['content_v2']) is not list
            or any(type(row) is not list for row in doc['content_v2'])):
        raise SandboxRejected('POST_CONTENT_INVALID')
    rows = doc.get('content') if 'content' in doc else doc.get('content_v2')
    if type(rows) is not list or any(type(row) is not list for row in rows):
        raise SandboxRejected('POST_CONTENT_INVALID')
    return rows


def _post_node_resource_type(tag, node):
    if tag != 'media':
        return _POST_NON_MEDIA_RESOURCE_TYPES.get(tag)
    name = node.get('file_name')
    ext = os.path.splitext(name.strip().lower())[1] if type(name) is str else ''
    duration = node.get('duration')
    is_video = ext not in _POST_DOCUMENT_EXTENSIONS and (
        ext in _POST_VIDEO_EXTENSIONS or (type(duration) is int and duration > 0))
    return 'video' if is_video else 'file'


def _extended_resources(kind, content):
    """Bounded reference extraction from signed SDK wire shapes, never bytes.

    This opt-in does not change the installed narrow callback's admission.
    Original post JSON remains the canonical body, without generated prose.
    """
    if type(content) is not dict:
        raise SandboxRejected('RESOURCE_CONTENT_INVALID')
    resources = []
    seen = {}

    def add(resource_type, node):
        field = 'image_key' if resource_type == 'image' else 'file_key'
        key, name = node.get(field), node.get('file_name', '')
        if (not _id(key) or type(name) is not str or len(name) > 256
                or len(resources) >= 128):
            raise SandboxRejected('RESOURCE_CONTENT_INVALID')
        value = (resource_type, name)
        if seen.setdefault(key, value) != value:
            raise SandboxRejected('AMBIGUOUS_RESOURCE_KEY')
        resources.append(InboundResource(resource_type, key, name))

    if kind in ('audio', 'media'):
        allowed = {'file_key', 'duration'} if kind == 'audio' else {
            'file_key', 'image_key', 'file_name', 'duration', 'file_size'}
        if ('file_key' not in content or set(content) - allowed
                or any(type(content[k]) is not int or content[k] < 0
                       for k in ('duration', 'file_size') if k in content)
                or ('image_key' in content and not _id(content['image_key']))):
            raise SandboxRejected('RESOURCE_CONTENT_INVALID')
        add('audio' if kind == 'audio' else 'video', content)
    else:
        # SDK posts contain locale documents or one direct document, and may
        # contain sibling content_v2 / files zones. Extract resources once from
        # the primary tree (content, falling back to content_v2) plus files.
        nodes = 0
        for doc in _post_documents_strict(content):
            for paragraph in _post_doc_rows(doc):
                for node in paragraph:
                    nodes += 1
                    if nodes > 2048 or type(node) is not dict:
                        raise SandboxRejected('POST_CONTENT_INVALID')
                    tag = node.get('tag')
                    rtype = _post_node_resource_type(tag, node)
                    if rtype is not None:
                        add(rtype, node)
                    if rtype is None and tag not in _POST_INLINE_TEXT_TAGS:
                        raise SandboxRejected('POST_NODE_UNSUPPORTED')
        files = content.get('files', [])
        if type(files) is not list:
            raise SandboxRejected('POST_CONTENT_INVALID')
        for node in files:
            if type(node) is not dict or type(node.get('is_folder', False)) is not bool:
                raise SandboxRejected('POST_CONTENT_INVALID')
            if not node.get('is_folder', False):
                add('file', node)
    return tuple(resources)


def parse_authenticated_content(m):
    if type(m['content']) is not str or len(m['content']) > 65536:
        raise SandboxRejected('TEXT_CONTENT_INVALID')
    content = _json(m['content'])
    resources = ()
    if m['message_type'] == 'text':
        if type(content) is not dict or set(content) != {'text'} or type(content['text']) is not str:
            raise SandboxRejected('TEXT_CONTENT_INVALID')
        text = content['text']
    elif m['message_type'] in ('audio', 'media', 'post'):
        resources = _extended_resources(m['message_type'], content)
        text = json.dumps(content, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    else:
        kind = m['message_type']
        required = {'image_key'} if kind == 'image' else {'file_key', 'file_name'}
        optional = set() if kind == 'image' else {'file_size'}
        key = 'image_key' if kind == 'image' else 'file_key'
        if (type(content) is not dict or not required <= set(content)
                or set(content) - required - optional or not _id(content[key])
                or (kind == 'file' and (type(content['file_name']) is not str
                    or not 1 <= len(content['file_name']) <= 256))
                or ('file_size' in content and (type(content['file_size']) is not int
                    or content['file_size'] < 0))):
            raise SandboxRejected('RESOURCE_CONTENT_INVALID')
        resources = (InboundResource(kind, content[key], content.get('file_name', '')),)
        # Deterministic metadata, not an invented description of unseen bytes.
        text = json.dumps(content, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    return text, resources


def map_feishu_event(raw_body, binding, *, extended_content=False):
    """Map text/file/image business content; no downloads, permission or auth.

    Raw evidence is the exact message content string, never the webhook header
    (which may contain a verification token). File bytes/OCR are not claimed.
    """
    if type(binding) is not FeishuBindingRef or type(extended_content) is not bool:
        raise SandboxRejected('FEISHU_BINDING_REFERENCE_REQUIRED')
    binding.validate()
    if type(raw_body) is not bytes or not 1 <= len(raw_body) <= 1048576:
        raise SandboxRejected('EVENT_SIZE_INVALID')
    p = _json(raw_body)
    if type(p) is not dict or set(p) != {'schema', 'header', 'event'} or p['schema'] != '2.0':
        raise SandboxRejected('UNSUPPORTED_EVENT_ENVELOPE')
    h, e = p['header'], p['event']
    required = {'event_id', 'event_type', 'create_time', 'app_id', 'tenant_key'}
    if (type(h) is not dict or not required <= set(h) or set(h) - required - {'token'}
            or h['event_type'] != 'im.message.receive_v1'
            or h['app_id'] != binding.app_id or h['tenant_key'] != binding.tenant_id
            or not _id(h['event_id'])):
        raise SandboxRejected('EVENT_BINDING_OR_TYPE_MISMATCH')
    if type(e) is not dict or set(e) != {'sender', 'message'}:
        raise SandboxRejected('UNVERIFIED_EVENT_FIELDS')
    sender, m = e['sender'], e['message']
    # The live v2 frame adds `sender.is_agent` (bool). It is a platform hint,
    # not an identity or permission field, so it is accepted and never used.
    if (type(sender) is not dict or set(sender) - {'is_agent'} != {
                'sender_id', 'sender_type', 'tenant_key'}
            or ('is_agent' in sender and type(sender['is_agent']) is not bool)
            or sender['sender_type'] != 'user' or sender['tenant_key'] != binding.tenant_id
            or type(sender['sender_id']) is not dict
            or set(sender['sender_id']) - {'open_id', 'user_id', 'union_id'}
            or not _id(sender['sender_id'].get('open_id'))):
        raise SandboxRejected('SENDER_IDENTITY_UNRESOLVED')
    if any(v not in (None, '') and not _id(v) for v in sender['sender_id'].values()):
        raise SandboxRejected('SENDER_IDENTITY_UNRESOLVED')
    mr = {'message_id', 'chat_id', 'chat_type', 'message_type', 'create_time', 'content'}
    optional = {'root_id', 'parent_id', 'thread_id', 'update_time', 'mentions', 'user_agent'}
    if (type(m) is not dict or not mr <= set(m) or set(m) - mr - optional
            or not _id(m['message_id']) or not _id(m['chat_id'])
            or m['chat_type'] not in ('p2p', 'group') or m['message_type'] not in (
                ('text', 'file', 'image', 'audio', 'media', 'post') if extended_content
                else ('text', 'file', 'image'))):
        raise SandboxRejected('MESSAGE_SHAPE_UNSUPPORTED')
    refs = tuple(m.get(k) for k in ('thread_id', 'root_id', 'parent_id'))
    if any(x is not None and x != '' and not _id(x) for x in refs):
        raise SandboxRejected('THREAD_REFERENCE_INVALID')
    if any(type(x) is not str for x in refs if x is not None):
        raise SandboxRejected('THREAD_REFERENCE_INVALID')
    thread, root, parent = (x or None for x in refs)
    if any(x is not None and not _id(x) for x in (thread, root, parent)):
        raise SandboxRejected('THREAD_REFERENCE_INVALID')
    text, resources = parse_authenticated_content(m)
    return FeishuEventDTO(binding, h['event_id'], m['message_id'], sender['sender_id']['open_id'],
        m['chat_id'], m['chat_type'], thread, root, parent, _millis(h['create_time']),
        _millis(m['create_time']), _millis(m['update_time']) if m.get('update_time') is not None else None,
        text, hashlib.sha256(raw_body).hexdigest(), message_type=m['message_type'],
        resources=resources, raw_content=m['content'],
        provider_sender_ids=tuple((k, sender['sender_id'][k])
            for k in ('open_id', 'user_id', 'union_id') if sender['sender_id'].get(k)),
        message_observation_sha256=hashlib.sha256(json.dumps(m, sort_keys=True,
            separators=(',', ':'), ensure_ascii=False).encode()).hexdigest())


@dataclass(frozen=True)
class SandboxReceipt:
    status: str
    reason: str
    event_id: str | None = None
    raw_status: str = 'NOT_ATTEMPTED'
    handling_status: str = 'NOT_ATTEMPTED'
    core_ref: str | None = None
    evidence: str = EVIDENCE
    capture: str = 'NOT_CAPTURED'
    external_send: str = 'NOT_ASSEMBLED'
    provider_ack: str = 'NOT_APPLICABLE'
    business_acceptance: str = 'NOT_EVALUATED'


def route_offline_capture(raw_body, headers, binding, expected_chat_id, *, received_at_ms,
                          p4_port=None, source_port=None, ingress_port=None):
    """Exercise original-owner port contracts with public, nonprivate fixtures.

    No live runtime entry is assembled. P4 supplies an opaque context and checks
    signature/replay/current permission; E cannot mint one. The source port
    resolves an authorized opaque reference. The sole core ingress owns ingest,
    duplicate/order handling, workspace revision and durable recovery truth.
    """
    if p4_port is None or source_port is None or ingress_port is None:
        return SandboxReceipt('CAPABILITY_UNAVAILABLE', 'ORIGINAL_OWNER_PORTS_REQUIRED')
    attempted = False
    event_id = None
    try:
        if type(binding) is not FeishuBindingRef or not _id(expected_chat_id):
            raise SandboxRejected('HOST_SCOPE_REQUIRED')
        binding.validate()
        if type(received_at_ms) is not int or received_at_ms < 0:
            raise SandboxRejected('RECEIVE_TIME_REQUIRED')
        if type(raw_body) is not bytes or len(raw_body) > 1048576:
            raise SandboxRejected('EVENT_SIZE_INVALID')
        ctx = p4_port.authenticate_and_authorize_capture(raw_body, headers, binding,
                                                       expected_chat_id, received_at_ms)
        if not p4_port.owns_context(ctx):
            raise SandboxRejected('UNTRUSTED_ORIGINAL_CONTEXT')
        dto = map_feishu_event(raw_body, binding)
        if dto.chat_id != expected_chat_id:
            raise SandboxRejected('CHAT_SCOPE_MISMATCH')
        metadata = p4_port.context_metadata(ctx)
        expected = dto.identity()
        if (type(metadata) is not dict or any(metadata.get(k) != v for k, v in expected.items())
                or metadata.get('audience_ref') != expected_chat_id
                or metadata.get('purpose') != 'SANDBOX_READ_CAPTURE'):
            raise SandboxRejected('CURRENT_IDENTITY_SCOPE_MISMATCH')
        event_id = dto.event_id
        source_ref = source_port(ctx=ctx, event_identity=expected, chat_id=dto.chat_id,
                                 thread_id=dto.thread_id)
        if not _id(source_ref):
            raise SandboxRejected('AUTHORIZED_SOURCE_UNAVAILABLE')
        # An extra P4 freshness check fences revocation during source resolution.
        if not p4_port.is_current_capture_context(ctx):
            raise SandboxRejected('CURRENT_CAPTURE_GRANT_REQUIRED')
        attempted = True
        result = ingress_port(ctx=ctx, event_identity=expected, source_ref=source_ref, normalized_event=dto)
        if (type(result) is not dict or set(result) != {'status','raw_status','handling_status','core_ref'}
                or result['status'] not in ('CAPTURED','DUPLICATE','HANDLING_UNKNOWN','REJECTED')
                or result['raw_status'] not in ('STORED','DUPLICATE','UNKNOWN','NOT_ATTEMPTED')
                or result['handling_status'] not in ('HANDLED','DUPLICATE','UNKNOWN','NOT_ATTEMPTED')
                or (result['core_ref'] is not None and not _id(result['core_ref']))):
            raise ValueError('CORE_RECEIPT_INVALID')
        status = result['status']
        if status in ('CAPTURED','DUPLICATE') and (result['raw_status'] not in ('STORED','DUPLICATE')
                or result['handling_status'] != ('HANDLED' if status=='CAPTURED' else 'DUPLICATE')
                or not result['core_ref']):
            raise ValueError('CORE_RECEIPT_UNPROVEN')
        if status == 'HANDLING_UNKNOWN' and result['handling_status'] != 'UNKNOWN':
            raise ValueError('CORE_RECEIPT_INCONSISTENT')
        return SandboxReceipt(reason='ORIGINAL_CORE_RECEIPT_PROJECTION', event_id=event_id,
                              capture='CAPTURED' if status=='CAPTURED' else 'NOT_CAPTURED', **result)
    except SandboxRejected as exc:
        return SandboxReceipt('REJECTED', str(exc))
    except Exception:
        if attempted:
            return SandboxReceipt('HANDLING_UNKNOWN','CORE_OUTCOME_UNKNOWN',event_id,'UNKNOWN','UNKNOWN')
        return SandboxReceipt('REJECTED','AUTHORIZATION_OR_SOURCE_UNAVAILABLE')
