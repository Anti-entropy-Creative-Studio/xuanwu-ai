"""Offline, explicitly synthetic Workspace events. No SDK, transport or state engine.

The mapping DTO carries no authority. Only the existing P4 adapter/authority may
supply envelopes and contexts. A host-injected core ingress owns ingest,
deduplication, callback nonce consumption and Controller state transitions.
"""
from dataclasses import dataclass
import json
from typing import Callable

from xcsoa_runtime.auth import AuthContext, AuthenticatedEventEnvelope, ProviderBinding, Verdict, identifier
from xcsoa_runtime.channel_adapter import SyntheticEventAdapter
from xcsoa_runtime.workspace.controller import Controller
from xcsoa_runtime.workspace.storage import FixtureSources
from xcsoa_runtime.workspace.storage import canonical

FIXTURE_PROTOCOL = 'ws0.workspace-event.fixture.v1'
EVENT_FIELDS = frozenset({'fixture_protocol', 'kind', 'text', 'artifact_ref',
    'target_work_id', 'expected_input_revision', 'audience_ref', 'nonce', 'confirm'})
CALLBACK_ACTIONS = frozenset({'pause', 'resume', 'stop', 'select_work', 'confirm_switch', 'feedback'})
ACTIONS = CALLBACK_ACTIONS | {'message', 'supplement'}


class EventRejected(ValueError):
    """A public, fixed rejection code; never expose exception/source body text."""


@dataclass(frozen=True)
class MappingOnlyDTO:
    kind: str
    text: str
    artifact_ref: str | None
    target_work_id: str | None
    expected_input_revision: int | None
    audience_ref: str
    nonce: str | None
    confirm: bool | None

    def as_fixture(self):
        return dict(fixture_protocol=FIXTURE_PROTOCOL, **self.__dict__)


def map_event(exact_test_fixture):
    """Map the exact versioned fixture, not an undocumented Feishu SDK payload."""
    p = exact_test_fixture
    if type(p) is not dict or set(p) != EVENT_FIELDS or p['fixture_protocol'] != FIXTURE_PROTOCOL:
        raise EventRejected('UNVERIFIED_EVENT_SHAPE')
    if type(p['kind']) is not str or p['kind'] not in ACTIONS:
        raise EventRejected('ACTION_UNSUPPORTED')
    if type(p['text']) is not str or len(p['text']) > 16384 or not identifier(p['audience_ref']):
        raise EventRejected('EVENT_FIELDS_INVALID')
    if p['artifact_ref'] is not None and not identifier(p['artifact_ref']):
        raise EventRejected('ARTIFACT_REFERENCE_INVALID')
    kind = p['kind']
    if kind == 'message':
        if not p['text'].strip() or any(p[k] is not None for k in ('target_work_id', 'expected_input_revision', 'nonce', 'confirm')):
            raise EventRejected('MESSAGE_BINDING_INVALID')
    else:
        if (not identifier(p['target_work_id']) or type(p['expected_input_revision']) is not int
                or p['expected_input_revision'] < 1):
            raise EventRejected('WORK_REVISION_REQUIRED')
        if kind == 'supplement':
            if not p['text'].strip() or p['nonce'] is not None or p['confirm'] is not None:
                raise EventRejected('SUPPLEMENT_BINDING_INVALID')
        else:
            if (not identifier(p['nonce']) or len(p['nonce']) < 16 or p['artifact_ref'] is not None):
                raise EventRejected('CALLBACK_BINDING_REQUIRED')
            if kind == 'confirm_switch':
                if type(p['confirm']) is not bool or p['text'] != '':
                    raise EventRejected('EXPLICIT_CONFIRMATION_REQUIRED')
            elif p['confirm'] is not None:
                raise EventRejected('UNEXPECTED_CONFIRMATION')
            elif kind == 'feedback':
                if p['text'] not in ('解决了', '没解决', '找错了'):
                    raise EventRejected('FEEDBACK_INVALID')
            elif p['text'] != '':
                raise EventRejected('CALLBACK_TEXT_UNEXPECTED')
    return MappingOnlyDTO(**{k: p[k] for k in EVENT_FIELDS if k != 'fixture_protocol'})


@dataclass(frozen=True)
class SyntheticScope:
    """Trusted host configuration for one existing synthetic Controller instance.

    Never construct this from an event, model output, title, or user work_id.
    This is a binding projection, not an ACL or an instance router.
    """
    controller: Controller
    binding: ProviderBinding
    principal_id: str
    member_id: str
    chat_id: str
    chat_type: str
    audience_ref: str

    @classmethod
    def for_controller(cls, controller):
        return cls(controller, controller.sources.binding, 'synthetic-a',
                   'synthetic-a', 'synthetic-p2p-a', 'p2p', 'synthetic-p2p-a')

    def require_configured(self):
        c = self.controller
        if (not isinstance(c, Controller) or not isinstance(c.sources, FixtureSources)
                or type(self.binding) is not ProviderBinding
                or self.binding.provider != 'SYNTHETIC' or self.binding.principal_mode != 'APP'
                or self.binding.status != 'ACTIVE'
                or (self.principal_id, self.member_id, self.chat_id, self.chat_type, self.audience_ref)
                    != ('synthetic-a', 'synthetic-a', 'synthetic-p2p-a', 'p2p', 'synthetic-p2p-a')
                or c.sources.binding != self.binding
                or type(c.sources.adapter) is not SyntheticEventAdapter
                or c.sources.adapter.binding != self.binding
                or c.sources.authority.binding != self.binding):
            raise EventRejected('CAPABILITY_UNAVAILABLE')


def require_context(context, expected_scope, operation, envelope=None):
    """Reuse the original P4 freshness/issuer/authorization decision."""
    if type(expected_scope) is not SyntheticScope:
        raise EventRejected('CAPABILITY_UNAVAILABLE')
    expected_scope.require_configured()
    s = expected_scope
    if type(context) is not AuthContext:
        raise EventRejected('UNTRUSTED_AUTH_CONTEXT')
    e = context.envelope if envelope is None else envelope
    if (type(e) is not AuthenticatedEventEnvelope or context.envelope is not e
            or not s.controller.sources.adapter.owns(e)):
        raise EventRejected('UNAUTHENTICATED')
    if (e.binding != s.binding or context.binding != s.binding
            or (e.sender_id, e.chat_id, e.chat_type) != (s.principal_id, s.chat_id, s.chat_type)
            or e.peer_id != s.member_id
            or (context.principal_id, context.member_id, context.conversation_ref,
                context.chat_type, context.audience_ref, context.purpose)
               != (s.principal_id, s.member_id, s.chat_id, s.chat_type, s.audience_ref, 'SYNTHETIC_INBOUND')
            or context.request_id != e.event_id or context.trace_id != e.event_id
            or context.expires_at != e.valid_until):
        raise EventRejected('IDENTITY_SCOPE_MISMATCH')
    authority = s.controller.sources.authority
    decision = authority.authorize(context, operation, context.conversation_ref)
    if (not authority.valid_decision(decision, context, operation, context.conversation_ref)
            or decision.decision is not Verdict.ALLOW):
        raise EventRejected('CURRENT_AUTHORIZATION_REQUIRED')
    return e


@dataclass(frozen=True)
class HandlingReceipt:
    status: str
    reason: str
    event_id: str | None = None
    work_id: str | None = None
    input_revision: int | None = None
    raw_status: str = 'NOT_ATTEMPTED'
    handling_status: str = 'NOT_ATTEMPTED'
    checkpoint_ref: dict | None = None
    journal_ref: dict | None = None
    evidence: str = 'SYNTHETIC_TESTED'
    external_send: str = 'NOT_ASSEMBLED'
    provider_ack: str = 'NOT_APPLICABLE'
    business_acceptance: str = 'NOT_EVALUATED'


def _pairs_without_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise EventRejected('DUPLICATE_JSON_KEY')
        result[key] = value
    return result


def _mapped_envelope(envelope):
    message = envelope.message
    if (message.raw_content_type != FIXTURE_PROTOCOL or message.resources
            or message.content_text != message.body_text):
        raise EventRejected('UNVERIFIED_EVENT_SHAPE')
    try:
        payload = json.loads(message.content_text, object_pairs_hook=_pairs_without_duplicates)
        dto = map_event(payload)
        if canonical(payload) != message.content_text:
            raise EventRejected('NONCANONICAL_FIXTURE')
        return dto
    except EventRejected:
        raise
    except (TypeError, ValueError, AttributeError):
        raise EventRejected('UNVERIFIED_EVENT_SHAPE') from None


_CORE_FIELDS = frozenset({'status', 'raw_status', 'handling_status', 'work_id',
                         'input_revision', 'checkpoint_ref', 'journal_ref'})


def _handling_projection(raw, event_id):
    if (type(raw) is not dict or set(raw) != _CORE_FIELDS
            or raw['status'] not in {'HANDLED', 'DUPLICATE', 'HANDLING_UNKNOWN', 'CAPABILITY_UNAVAILABLE', 'REJECTED'}
            or raw['raw_status'] not in {'NOT_ATTEMPTED', 'STORED', 'DUPLICATE', 'UNKNOWN'}
            or raw['handling_status'] not in {'NOT_ATTEMPTED', 'HANDLED', 'DUPLICATE', 'UNKNOWN'}
            or (raw['work_id'] is not None and not identifier(raw['work_id']))
            or (raw['input_revision'] is not None and (type(raw['input_revision']) is not int or raw['input_revision'] < 1))
            or any(raw[k] is not None and type(raw[k]) is not dict for k in ('checkpoint_ref', 'journal_ref'))):
        raise ValueError('CORE_RECEIPT_INVALID')
    if raw['status'] in ('HANDLED', 'DUPLICATE'):
        if (not raw['work_id'] or raw['input_revision'] is None
                or raw['handling_status'] != raw['status'] or raw['raw_status'] not in ('STORED', 'DUPLICATE')
                or not (raw['checkpoint_ref'] or raw['journal_ref'])):
            raise ValueError('CORE_RECEIPT_UNPROVEN')
    elif raw['status'] == 'HANDLING_UNKNOWN' and raw['handling_status'] != 'UNKNOWN':
        raise ValueError('CORE_RECEIPT_INCONSISTENT')
    # The receipt references core facts; it does not own a second completion state.
    return HandlingReceipt(reason='CORE_RECEIPT_PROJECTION', event_id=event_id, **raw)


def accept_authenticated(envelope, context, expected_scope, submitter: Callable | None = None):
    """Validate a synthetic event and invoke exactly one host-selected ingress.

    No fallback to legacy submit: that would lose identity and ingest a second
    time. No local dedup/nonce database. Core exceptions are handling UNKNOWN,
    because a raw write may have happened before the error.
    """
    try:
        e = require_context(context, expected_scope, 'INGEST', envelope)
        dto = _mapped_envelope(e)
        if dto.audience_ref != expected_scope.audience_ref:
            raise EventRejected('AUDIENCE_MISMATCH')
        c = expected_scope.controller
        with c.lock:
            # Recheck freshness after obtaining the same Controller lock.
            require_context(context, expected_scope, 'INGEST', envelope)
            if dto.target_work_id is not None:
                require_context(context, expected_scope, 'READ', envelope)
                w = c.works.get(dto.target_work_id)
                if w is None or w['revision'] != dto.expected_input_revision:
                    raise EventRejected('WORK_REVISION_UNAVAILABLE')
                if dto.kind != 'select_work' and c.focus != dto.target_work_id:
                    raise EventRejected('CURRENT_WORK_REQUIRED')
                if dto.kind == 'confirm_switch' and w['state'] != 'SWITCH_CONFIRM':
                    raise EventRejected('NO_SWITCH_PENDING')
            if submitter is None:
                return HandlingReceipt('CAPABILITY_UNAVAILABLE', 'TRUSTED_CORE_INGRESS_REQUIRED', e.event_id)
            if not callable(submitter):
                raise EventRejected('TRUSTED_CORE_INGRESS_REQUIRED')
            identity = dict(binding_id=e.binding.binding_id, event_id=e.event_id,
                            message_id=e.message.message_id, payload_hash=e.payload_hash)
            try:
                raw = submitter(ctx=context, event_identity=identity, text=dto.text,
                    artifact_ref=dto.artifact_ref, target_work_id=dto.target_work_id,
                    expected_input_revision=dto.expected_input_revision, action=dto.kind,
                    audience_ref=dto.audience_ref, callback_nonce=dto.nonce, confirm=dto.confirm)
                return _handling_projection(raw, e.event_id)
            except Exception:
                return HandlingReceipt('HANDLING_UNKNOWN', 'CORE_RECEIPT_UNAVAILABLE', e.event_id,
                                       raw_status='UNKNOWN', handling_status='UNKNOWN')
    except EventRejected as exc:
        status = 'CAPABILITY_UNAVAILABLE' if str(exc) == 'CAPABILITY_UNAVAILABLE' else 'REJECTED'
        return HandlingReceipt(status, str(exc))
    except Exception:
        return HandlingReceipt('REJECTED', 'EVENT_UNAVAILABLE')
