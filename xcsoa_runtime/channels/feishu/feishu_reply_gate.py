"""Reactive ingress seam over the original adapter, M03 and RuntimeAssembly.

No listener, credentials, model invocation, dispatch, Outbox or new state store.
Host supplies authenticated events and its existing per-context runtime factory.
ELIGIBLE means a Work may be created; delivery still requires fresh original
Outbox/target authorization. Capture-only bindings always remain archive-only.
"""
from dataclasses import dataclass
import hashlib
from typing import Any, Mapping

from xcsoa_runtime.auth import AuthenticatedEventEnvelope, Verdict, identifier
from xcsoa_runtime.channels.feishu.chat_binding_adapter import ChatBindingAdapter
from xcsoa_runtime.channels.feishu.feishu_sandbox import _json
from xcsoa_runtime.workspace.runtime_assembly import RuntimeAssembly
from xcsoa_runtime.workspace.runtime_assembly import RuntimeScope


FILE_HOLD_WINDOW_MS = 10_000
UNGATED_BATCH_BUCKET_MS = 15_000
HOLD_FOR_COMPANION_TEXT = 'HOLD_FOR_COMPANION_TEXT'
_PURE_MEDIA_CONTENT_TYPES = frozenset({'file', 'image', 'media'})


@dataclass(frozen=True)
class WakeSignature:
    chat_type: str
    has_explicit_bot_at: bool
    is_reply_to_bot_msg: bool
    is_under_bot_root_topic: bool
    is_in_active_member_at_topic: bool
    is_pure_media_or_file: bool


def _build_wake_trigger_table() -> dict[tuple[str, bool, bool, bool, bool], tuple[bool, str]]:
    table: dict[tuple[str, bool, bool, bool, bool], tuple[bool, str]] = {}
    bools = (False, True)
    for b_at in bools:
        for b_reply in bools:
            for b_root in bools:
                for b_topic in bools:
                    table[('p2p', b_at, b_reply, b_root, b_topic)] = (True, 'WAKE_P2P_DIRECT')
                    outcome = (False, 'SILENT_INGEST')
                    for flag, label in (
                        (b_topic, 'WAKE_GROUP_SAME_TOPIC_FOLLOWUP'),
                        (b_root, 'WAKE_GROUP_BOT_TOPIC_THREAD'),
                        (b_reply, 'WAKE_GROUP_REPLY_TO_BOT'),
                        (b_at, 'WAKE_GROUP_EXPLICIT_AT'),
                    ):
                        if flag:
                            outcome = (True, label)
                    table[('group', b_at, b_reply, b_root, b_topic)] = outcome
    return table


WAKE_TRIGGER_TABLE: Mapping[tuple[str, bool, bool, bool, bool], tuple[bool, str]] = _build_wake_trigger_table()

WAKE_HOLD_ACTION_TABLE: Mapping[tuple[bool, bool], tuple[str, int]] = {
    (True, True): (HOLD_FOR_COMPANION_TEXT, FILE_HOLD_WINDOW_MS),
    (True, False): ('WAKE_IMMEDIATE', 0),
    (False, True): ('SILENT_ARCHIVE_MEDIA', 0),
    (False, False): ('SILENT_INGEST', 0),
}

WAKE_CLASS_TO_GATE_REASON: Mapping[str, str] = {
    'WAKE_P2P_DIRECT': 'PRIVATE_REACTIVE',
    'WAKE_GROUP_EXPLICIT_AT': 'BOT_MENTION',
    'WAKE_GROUP_REPLY_TO_BOT': 'REGISTERED_GROUP_FOLLOWUP',
    'WAKE_GROUP_BOT_TOPIC_THREAD': 'REGISTERED_GROUP_FOLLOWUP',
    'WAKE_GROUP_SAME_TOPIC_FOLLOWUP': 'REGISTERED_GROUP_FOLLOWUP',
    'SILENT_INGEST': 'SILENT_INGEST',
}


def compute_ungated_batch_correlation_id(
    *,
    chat_id: str,
    sender_id: str,
    create_time_ms: int,
    thread_id: str | None = None,
    root_id: str | None = None,
    bucket_ms: int = UNGATED_BATCH_BUCKET_MS,
) -> str:
    """Assign a deterministic batch correlation ID to silent group messages before B1 L1 seal."""
    step = int(bucket_ms) if int(bucket_ms) > 0 else UNGATED_BATCH_BUCKET_MS
    anchor = str(thread_id or root_id or f'bucket:{int(create_time_ms) // step}')
    raw = f'{chat_id}|{anchor}|{sender_id}'.encode('utf-8')
    return 'ungated-batch:' + hashlib.sha256(raw).hexdigest()[:16]


def _extract_group_followup_flags(ctx: Any, group_followup: Any) -> tuple[bool, bool, bool]:
    if group_followup is None or ctx is None:
        return False, False, False
    is_reply = False
    is_bot_root = False
    is_active_topic = False
    if hasattr(group_followup, 'is_verified_quote_reply_to_bot'):
        try:
            is_reply = bool(group_followup.is_verified_quote_reply_to_bot(ctx))
        except Exception:
            is_reply = False
    if hasattr(group_followup, 'is_verified_bot_root_topic_reply'):
        try:
            is_bot_root = bool(group_followup.is_verified_bot_root_topic_reply(ctx))
        except Exception:
            is_bot_root = False
    if hasattr(group_followup, 'eligible'):
        try:
            is_active_topic = bool(group_followup.eligible(ctx))
        except Exception:
            is_active_topic = False
    return is_reply, is_bot_root, is_active_topic


def extract_wake_signature(
    ctx: Any,
    envelope: Any,
    raw_body: bytes | None = None,
    group_followup: Any = None,
    *,
    policy: 'ReplyGatePolicy | None' = None,
) -> WakeSignature:
    """Extract the 6-field wake signature from attested envelope fields (0 elif)."""
    msg = getattr(envelope, 'message', None)
    chat_type = str(getattr(envelope, 'chat_type', '') or getattr(msg, 'chat_type', '') or 'group')
    has_at = _mentioned(envelope, policy, raw_body) if policy is not None else bool(getattr(msg, 'mentioned_bot', False))
    is_reply, is_bot_root, is_active_topic = _extract_group_followup_flags(ctx, group_followup)
    raw_type = str(getattr(msg, 'raw_content_type', 'text') or 'text')
    text_val = str(getattr(msg, 'body_text', None) or getattr(msg, 'content_text', None) or '').strip()
    is_pure_media = raw_type in _PURE_MEDIA_CONTENT_TYPES and not text_val
    return WakeSignature(
        chat_type=chat_type,
        has_explicit_bot_at=bool(has_at),
        is_reply_to_bot_msg=bool(is_reply),
        is_under_bot_root_topic=bool(is_bot_root),
        is_in_active_member_at_topic=bool(is_active_topic),
        is_pure_media_or_file=bool(is_pure_media),
    )


def evaluate_ingress_wake_table(sig: WakeSignature) -> dict[str, Any]:
    """O(1) table lookup for FSM-1 5-class wake gate & 10s FILE_HOLD_WINDOW."""
    key = (
        sig.chat_type,
        bool(sig.has_explicit_bot_at),
        bool(sig.is_reply_to_bot_msg),
        bool(sig.is_under_bot_root_topic),
        bool(sig.is_in_active_member_at_topic),
    )
    wake, wake_class = WAKE_TRIGGER_TABLE.get(key, (False, 'SILENT_INGEST'))
    action, hold_window_ms = WAKE_HOLD_ACTION_TABLE[(bool(wake), bool(sig.is_pure_media_or_file))]
    return dict(
        wake=bool(wake),
        wake_class=wake_class,
        action=action,
        hold_window_ms=int(hold_window_ms),
        signature=sig,
    )


def _resolve_runtime_group_followup(runtime: Any) -> Any:
    if runtime is None:
        return None
    direct = getattr(runtime, 'group_followup', None)
    if direct is not None:
        return direct
    host = getattr(runtime, '_schema_host', None)
    binding = host._bindings.get(getattr(runtime, 'scope', None)) if host is not None else None
    return getattr(getattr(binding, 'coordinator', None), 'group_followup', None)


def _evaluate_router_gate_request(
    policy: 'ReplyGatePolicy',
    authority: Any,
    envelope: Any,
    ctx: Any,
    raw_body: bytes | None,
    group_followup: Any = None,
) -> tuple[bool, str]:
    sig = extract_wake_signature(ctx, envelope, raw_body, group_followup, policy=policy)
    decision = evaluate_ingress_wake_table(sig)
    policy_allowed = {
        'WAKE_P2P_DIRECT': bool(policy.reply_private),
        'WAKE_GROUP_EXPLICIT_AT': bool(policy.reply_mentions),
        'WAKE_GROUP_REPLY_TO_BOT': bool(policy.reply_mentions),
        'WAKE_GROUP_BOT_TOPIC_THREAD': bool(policy.reply_mentions),
        'WAKE_GROUP_SAME_TOPIC_FOLLOWUP': bool(policy.reply_mentions),
    }
    if decision['wake'] and policy_allowed.get(decision['wake_class'], False):
        return True, WAKE_CLASS_TO_GATE_REASON.get(decision['wake_class'], 'SILENT_INGEST')
    if envelope.message.content_text.strip() in policy.commands:
        allowed = _allowed(authority, ctx, 'STATE_COMMAND')
        return allowed, 'AUTHORIZED_COMMAND' if allowed else 'COMMAND_NOT_AUTHORIZED'
    return False, 'SILENT_INGEST'


@dataclass(frozen=True)
class ReplyGatePolicy:
    bot_open_id: str
    reply_private: bool = True
    reply_mentions: bool = True
    commands: tuple = ()
    reply_registered_scope: bool = False
    static_image_work: bool = False
    document_work: bool = False

    def __post_init__(self):
        if (type(self.document_work) is not bool or type(self.static_image_work) is not bool or not identifier(self.bot_open_id) or type(self.reply_private) is not bool
                or type(self.reply_mentions) is not bool or type(self.reply_registered_scope) is not bool
                or type(self.commands) is not tuple
                or any(type(x) is not str or not x.startswith('/') or x != x.strip()
                       or len(x) > 128 for x in self.commands)
                or len(set(self.commands)) != len(self.commands)):
            raise ValueError('EXPLICIT_REACTIVE_REPLY_POLICY_REQUIRED')


@dataclass(frozen=True)
class ReplyTarget:
    provider: str
    tenant_id: str
    app_id: str
    binding_id: str
    binding_version: int
    chat_id: str
    reply_to_message_id: str
    thread_id: str | None
    root_id: str | None
    parent_id: str | None

    @classmethod
    def from_envelope(cls, envelope):
        m, b = envelope.message, envelope.binding
        if (m.chat_id != envelope.chat_id or m.chat_type != envelope.chat_type
                or m.sender_id != envelope.sender_id or not identifier(m.message_id)
                or not identifier(envelope.chat_id) or envelope.chat_type not in ('p2p', 'group')
                or (envelope.chat_type == 'p2p' and envelope.peer_id != envelope.sender_id)):
            raise ValueError('REPLY_TARGET_IDENTITY_MISMATCH')
        refs = tuple(getattr(m, k, None) for k in ('thread_id', 'root_id', 'parent_id'))
        if any(x is not None and not identifier(x) for x in refs):
            raise ValueError('REPLY_TARGET_THREAD_MISMATCH')
        return cls(b.provider, b.tenant_id, b.app_id, b.binding_id, b.version,
                   envelope.chat_id, m.message_id, *refs)


def _mentioned(envelope, policy, raw_body):
    """Use signed structured open_id, never display names or text '@' guesses.

    SyntheticEventAdapter authenticates its explicit mentioned_bot boolean.
    Current SDK capture only supports private text; group mentions require exact
    authenticated webhook bytes until its original owner supplies such metadata.
    """
    if envelope.binding.provider == 'SYNTHETIC':
        return envelope.message.mentioned_bot is True
    if getattr(envelope.message, 'payload_hash_domain', None) == 'FEISHU_HISTORY_ROW_SHA256':
        return policy.bot_open_id in envelope.message.history_mention_ids
    if raw_body is None:
        return False
    # Caller validates hash domain/hash first. Parser rejects duplicate fields.
    try:
        mentions = _json(raw_body)['event']['message'].get('mentions', [])
        if type(mentions) is not list or len(mentions) > 128:
            return False
        ids = []
        for row in mentions:
            if (type(row) is not dict or type(row.get('id')) is not dict
                    or not identifier(row['id'].get('open_id'))):
                return False
            ids.append(row['id']['open_id'])
        return policy.bot_open_id in ids
    except (ValueError, KeyError, TypeError):
        return False


def _allowed(authority, ctx, operation):
    try:
        decision = authority.authorize(ctx, operation, ctx.conversation_ref)
        return (authority.valid_decision(decision, ctx, operation, ctx.conversation_ref)
                and decision.decision is Verdict.ALLOW)
    except Exception:
        return False


class FeishuIngressRouter:
    """One host-thread routing call; durable ingest/replay remain original-owned."""
    def __init__(self, *, adapter, authority, runtime_factory, policy):
        if (adapter.binding != authority.binding or not callable(runtime_factory)
                or type(policy) is not ReplyGatePolicy):
            raise ValueError('ORIGINAL_ADAPTER_AUTHORITY_AND_FACTORY_REQUIRED')
        self.adapter, self.authority = adapter, authority
        self.runtime_factory, self.policy = runtime_factory, policy
        self.bindings = ChatBindingAdapter(authority)

    def accept(self, raw_body, headers):
        """Already configured webhook adapter only; does not register a transport."""
        envelope = self.adapter.accept(raw_body, headers)
        return self.submit(envelope, raw_body=raw_body)

    def _admit(self, envelope, raw_body):
        if (type(envelope) is not AuthenticatedEventEnvelope or not self.adapter.owns(envelope)
                or envelope.binding != self.authority.binding or envelope.binding.status != 'ACTIVE'
                or envelope.sender_id == self.policy.bot_open_id):
            raise ValueError('AUTHENTICATED_ORIGINAL_ENVELOPE_REQUIRED')
        now = self.authority._now()
        if not envelope.authenticated_at <= now < envelope.valid_until:
            raise ValueError('STALE_AUTHENTICATED_ENVELOPE')
        target = ReplyTarget.from_envelope(envelope)
        if raw_body is not None:
            if (type(raw_body) is not bytes or len(raw_body) > 1048576
                    or getattr(envelope.message, 'payload_hash_domain', None) != 'PLATFORM_BODY_BYTES_SHA256'
                    or hashlib.sha256(raw_body).hexdigest() != envelope.payload_hash):
                raise ValueError('AUTHENTICATED_BODY_MISMATCH')
        view = self.bindings.project(envelope.chat_id, envelope.chat_type)
        return target, view

    def _gate(self, envelope, ctx, raw_body, *, runtime=None):
        p, m = self.policy, envelope.message
        group_followup = _resolve_runtime_group_followup(runtime)
        requested, reason = _evaluate_router_gate_request(p, self.authority, envelope, ctx, raw_body, group_followup=group_followup)
        # C08's current attachment decoder admits archive_only. A mention or
        # private default must not select unsupported Work decoding and lose L1.
        image_eligible = (p.static_image_work and m.raw_content_type == 'image' and
                          len(m.resources) == 1 and m.resources[0].type == 'image')
        if m.raw_content_type != 'text' and not image_eligible:
            return requested, False, 'ATTACHMENT_ARCHIVE_ONLY' if requested else reason
        eligible = requested and _allowed(self.authority, ctx, 'REPLY')
        if requested and not eligible:
            reason = 'REPLY_POLICY_DENIED'
        return requested, eligible, reason

    def _runtime(self, ctx, *, require_ingest=True):
        if not _allowed(self.authority, ctx, 'READ') or (
                require_ingest and not _allowed(self.authority, ctx, 'INGEST')):
            raise ValueError('CURRENT_AUTHORIZATION_REQUIRED')
        runtime = self.runtime_factory(ctx)
        if (type(runtime) is not RuntimeAssembly or runtime.authority is not self.authority
                or runtime.adapter is not self.adapter or runtime.scope != RuntimeScope.from_context(ctx)):
            raise ValueError('ORIGINAL_CURRENT_CHAT_RUNTIME_REQUIRED')
        runtime.require_context(ctx, 'READ')
        if require_ingest:
            runtime.require_context(ctx, 'INGEST')
        return runtime

    def submit(self, envelope, *, raw_body=None):
        result = dict(status='REJECTED', binding_state='UNKNOWN', reply_requested=False,
                      reply_gate='WITHHELD', reason='AUTHORIZATION_OR_SCOPE_REJECTED',
                      target=None, runtime_receipt=None, external_send='NOT_ASSEMBLED',
                      provider_ack='NOT_APPLICABLE', business_acceptance='NOT_EVALUATED')
        attempted = False
        try:
            target, view = self._admit(envelope, raw_body)
            result.update(target=target, binding_state=view.state)
            if view.state == 'DISCOVERED_UNBOUND':
                result.update(status=view.state, reason='AUTHORIZED_EXACT_CHAT_BINDING_REQUIRED')
                return result
            ctx = self.authority.begin(envelope, self.adapter)
            runtime = self._runtime(ctx)
            # Factory may perform I/O. Gate uses fresh original P4 after it returns.
            requested, eligible, reason = self._gate(envelope, ctx, raw_body, runtime=runtime)
            attempted = True
            receipt = runtime.submit(envelope, action='message' if eligible else 'archive_only')
            handled = receipt['status'] == 'HANDLED'
            result.update(status=receipt['status'], reply_requested=requested,
                          reply_gate='ELIGIBLE' if eligible and handled else 'WITHHELD',
                          reason=reason if receipt['status'] in ('HANDLED', 'ARCHIVED_ONLY', 'DUPLICATE')
                          else 'ORIGINAL_INGRESS_WITHHELD', runtime_receipt=receipt)
            return result
        except Exception:
            # Original runtime owns uncertainty once ingest starts. Do not retry.
            if attempted:
                result.update(status='HANDLING_UNKNOWN', reason='ORIGINAL_INGRESS_OUTCOME_UNKNOWN')
            return result

    def resolve_same_chat_reference(self, envelope, message_ref):
        """Resolve an explicit message ID through the current original source.

        Natural-language resolution belongs to the existing context/Source layer;
        a reference from another chat/member/tenant must never select a runtime.
        """
        if not identifier(message_ref):
            raise ValueError('EXPLICIT_MESSAGE_REFERENCE_REQUIRED')
        _, view = self._admit(envelope, None)
        if view.state == 'DISCOVERED_UNBOUND':
            raise ValueError('AUTHORIZED_EXACT_CHAT_BINDING_REQUIRED')
        ctx = self.authority.begin(envelope, self.adapter)
        runtime = self._runtime(ctx, require_ingest=False)
        return runtime.sources.reference(ctx, message_ref)
