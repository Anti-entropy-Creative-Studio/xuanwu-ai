"""Resolve the *current legal destination* of a proactive reminder (CHANNEL-01).

This module answers one question and nothing else: given an exact, still-current
``ProactiveTargetGrant`` issued by the original M03 owner (W19-CHANNEL-05), what
is the concrete Feishu destination that purpose is allowed to address right now?

It is a derivation, not a permission and not a transport:

* every field of the answer - kind, chat, peer, root/parent/thread, recipients,
  purpose, policy revision, source Task, expiry - is read out of the grant; the
  entry point has no parameter through which a caller (or a model) could supply a
  raw chat/peer/thread address, and no ``**kwargs`` to smuggle one in;
* the frozen channel matrix below states only what the transport needs per kind
  (receive id type, id field, whether the kind mentions members or carries a
  thread). It names no member, purpose or grant, so it is not a second ACL: who
  may be addressed is decided by the original M03 owner, re-asked on every call;
* the answer is data. ``send_authorized`` is always False and
  ``attention_status`` is always ``NOT_EVALUATED``; the actual send, the claim,
  the attention/frequency decision and the provider receipt belong to
  W19-CHANNEL-02 and to the original M11 outbox owner. Before that effect the
  caller must resolve again and compare ``recipient_binding_id()`` - there is no
  cached capability to reuse.

Nothing here issues a grant, writes a row, reads a clock or talks to Feishu. A
destination that stopped being legal - inactive recipient, moved chat binding,
newer policy revision, re-created attempt, expired window, revoked internal
context - raises :class:`ReminderTargetHold` instead of returning a stale route.
"""
from dataclasses import dataclass
from types import MappingProxyType
import hashlib

from m03_registration import runtime_context as rc
from xcsoa_runtime.execution.outbox import canonical


REMINDER_DESTINATION_SCHEMA = "W19_REMINDER_DESTINATION_V1"
REMINDER_RECIPIENT_PREFIX = "reminder-recipient-"
# The only two states this layer is allowed to report. Attention and the send
# decision are the outbox owner's; reporting them here would be a fabricated
# admission.
ATTENTION_NOT_EVALUATED = "NOT_EVALUATED"
SEND_NOT_AUTHORIZED = False


class ReminderTargetHold(RuntimeError):
    """A typed refusal: no destination was returned and nothing was sent."""


@dataclass(frozen=True)
class ChannelRequirement:
    """What one target kind needs from the transport. Not an authority."""

    kind: str
    receive_id_type: str
    receive_id_field: str
    chat_type: str
    mentions_recipients: bool
    carries_thread: bool


# Frozen purpose-independent channel capability table. P2P addresses a member's
# open_id; a group mention and a thread both address the chat id, but a thread
# additionally carries the root/parent/thread identity instead of a mention.
REMINDER_CHANNEL_MATRIX = MappingProxyType({
    "P2P": ChannelRequirement(
        kind="P2P", receive_id_type="open_id", receive_id_field="peer_id",
        chat_type="p2p", mentions_recipients=False, carries_thread=False),
    "GROUP_MENTION": ChannelRequirement(
        kind="GROUP_MENTION", receive_id_type="chat_id",
        receive_id_field="chat_id", chat_type="group",
        mentions_recipients=True, carries_thread=False),
    "THREAD": ChannelRequirement(
        kind="THREAD", receive_id_type="chat_id", receive_id_field="chat_id",
        chat_type="group", mentions_recipients=False, carries_thread=True),
})


@dataclass(frozen=True)
class ReminderDestination:
    """One exact, currently legal destination. Data, never a capability.

    ``recipient_binding_id()`` is derived from the identity fields only, so two
    attempts at the same logical destination agree, while a different kind,
    chat, thread or recipient set never collides. ``grant_ref``/``grant_digest``
    are carried so a caller can prove which exact grant justified this answer,
    and ``checked_at_ms``/``expires_at_ms`` are the grant's own declared window -
    copied, never re-read from a clock here.
    """
    schema: str
    kind: str
    binding_id: str
    app_id: str
    tenant_id: str
    receive_id_type: str
    receive_id: str
    chat_id: str
    audience_ref: str
    recipient_member_ids: tuple
    mention_member_ids: tuple
    peer_id: str | None
    root_id: str | None
    parent_id: str | None
    thread_id: str | None
    actor_id: str
    purpose: str
    policy_ref: str
    policy_revision: int
    source_task_ref: str
    source_task_revision: int
    checked_at_ms: int
    expires_at_ms: int
    grant_ref: str
    grant_digest: str
    target_identity_sha256: str
    authorization_result: str = "CURRENT_AT_RESOLUTION"
    attention_status: str = ATTENTION_NOT_EVALUATED
    send_authorized: bool = SEND_NOT_AUTHORIZED

    def binding_payload(self):
        """The stable identity of this destination; no grant, no time."""
        return [self.kind, self.binding_id, self.app_id, self.tenant_id,
                self.receive_id_type, self.receive_id, self.chat_id,
                self.audience_ref, list(self.recipient_member_ids),
                list(self.mention_member_ids), self.peer_id, self.root_id,
                self.parent_id, self.thread_id, self.purpose, self.policy_ref,
                self.policy_revision, self.source_task_ref,
                self.source_task_revision]

    def recipient_binding_id(self):
        digest = hashlib.sha256(
            canonical(self.binding_payload()).encode("utf-8")).hexdigest()
        return REMINDER_RECIPIENT_PREFIX + digest[:40]

    def facts(self):
        return dict(
            schema=self.schema, kind=self.kind,
            recipient_binding_id=self.recipient_binding_id(),
            receive_id_type=self.receive_id_type,
            receive_id=self.receive_id, chat_id=self.chat_id,
            audience_ref=self.audience_ref,
            recipient_member_ids=list(self.recipient_member_ids),
            mention_member_ids=list(self.mention_member_ids),
            peer_id=self.peer_id, root_id=self.root_id,
            parent_id=self.parent_id, thread_id=self.thread_id,
            purpose=self.purpose, policy_ref=self.policy_ref,
            policy_revision=self.policy_revision,
            source_task_ref=self.source_task_ref,
            source_task_revision=self.source_task_revision,
            expires_at_ms=self.expires_at_ms,
            authorization_result=self.authorization_result,
            attention_status=self.attention_status,
            send_authorized=self.send_authorized)


class FeishuReminderTransport:
    """Destination resolver over the original M03 grant. Resolve-only.

    The instance holds one original authority and no client, no session, no
    token and no store. ``resolve_reminder_target`` is the only entry point; it
    re-asks the original owner on every call and returns a fresh immutable
    record. Adding a send path here would be W19-CHANNEL-02, not this packet.
    """

    def __init__(self, authority):
        if not callable(getattr(authority, "validate_owner_operation_context",
                                None)):
            raise ValueError("ORIGINAL_M03_AUTHORITY_REQUIRED")
        if not callable(getattr(authority, "context_origin", None)):
            raise ValueError("ORIGINAL_M03_AUTHORITY_REQUIRED")
        binding = getattr(authority, "binding", None)
        if binding is None:
            raise ValueError("ORIGINAL_M03_BINDING_REQUIRED")
        for name in ("binding_id", "app_id", "tenant_id"):
            if not isinstance(getattr(binding, name, None), str):
                raise ValueError("ORIGINAL_M03_BINDING_REQUIRED")
        self.authority = authority
        self.binding = binding

    # -- internal typed refusals ------------------------------------------
    @staticmethod
    def _hold(code):
        raise ReminderTargetHold(code)

    def _current_binding(self):
        return (self.binding.binding_id, self.binding.app_id,
                self.binding.tenant_id)

    def _resolve_kind(self, requirement, target):
        """The transport address for this kind, or a typed shape refusal."""
        if target.chat_id != target.audience_ref:
            self._hold("REMINDER_CHANNEL_SHAPE_MISMATCH")
        if requirement.kind == "P2P":
            if target.peer_id is None or target.peer_id != \
                    target.recipient_member_ids[0]:
                self._hold("REMINDER_CHANNEL_SHAPE_MISMATCH")
            if target.root_id is not None or target.parent_id is not None or \
                    target.thread_id is not None:
                self._hold("REMINDER_CHANNEL_SHAPE_MISMATCH")
            return (target.peer_id, ())
        if requirement.kind == "GROUP_MENTION":
            if target.peer_id is not None:
                self._hold("REMINDER_CHANNEL_SHAPE_MISMATCH")
            if target.root_id is not None or target.parent_id is not None or \
                    target.thread_id is not None:
                self._hold("REMINDER_CHANNEL_SHAPE_MISMATCH")
            return (target.chat_id, tuple(sorted(target.recipient_member_ids)))
        # THREAD: a thread is addressed by its root inside the bound chat.
        if target.peer_id is not None:
            self._hold("REMINDER_CHANNEL_SHAPE_MISMATCH")
        if target.root_id is None or target.parent_id is None or \
                target.thread_id is None:
            self._hold("REMINDER_CHANNEL_SHAPE_MISMATCH")
        if target.thread_id != target.root_id:
            self._hold("REMINDER_CHANNEL_SHAPE_MISMATCH")
        return (target.chat_id, ())

    # -- the only public entry point --------------------------------------
    def resolve_reminder_target(self, ctx, grant, *, approved_target, attempt):
        """Return the exact current destination, or raise a typed HOLD.

        The order is deliberate: identity and shape are refused before the
        original owner is asked, and the owner is asked before any destination is
        built, so a stale grant can never be projected into a sendable route.
        """
        if type(approved_target) is not rc.ProactiveTargetPolicy:
            self._hold("REMINDER_POLICY_OBJECT_REQUIRED")
        if type(attempt) is not rc.ProactiveAttempt:
            self._hold("REMINDER_ATTEMPT_OBJECT_REQUIRED")
        if type(grant) is not rc.ProactiveTargetGrant:
            # A copy, a dict, a lookalike or the reactive OwnerReplyGrant is not
            # this capability; the original issuer keeps the only registry.
            self._hold("REMINDER_TARGET_GRANT_REQUIRED")
        target = grant.target
        if type(target) is not rc.ReminderTarget:
            self._hold("REMINDER_TARGET_GRANT_REQUIRED")
        requirement = REMINDER_CHANNEL_MATRIX.get(target.kind)
        if requirement is None or requirement.kind != target.kind:
            self._hold("REMINDER_CHANNEL_UNSUPPORTED")
        if ctx is None or getattr(ctx, "envelope", None) is None:
            self._hold("REMINDER_CURRENT_OWNER_CONTEXT_REQUIRED")
        try:
            origin = self.authority.context_origin(ctx)
        except Exception:
            self._hold("REMINDER_CURRENT_OWNER_CONTEXT_REQUIRED")
        if origin != rc.OWNER_OPERATION_ORIGIN:
            self._hold("REMINDER_CURRENT_OWNER_CONTEXT_REQUIRED")
        if getattr(ctx, "purpose", None) != approved_target.purpose or \
                grant.purpose != approved_target.purpose:
            self._hold("REMINDER_PURPOSE_DRIFT")
        if (target.binding_id, target.app_id, target.tenant_id) != \
                self._current_binding():
            self._hold("REMINDER_BINDING_NOT_CURRENT")
        if type(target.recipient_member_ids) is not tuple or \
                not target.recipient_member_ids:
            self._hold("REMINDER_RECIPIENT_POLICY_DRIFT")
        if target.recipient_member_ids != \
                approved_target.recipient_member_ids:
            self._hold("REMINDER_RECIPIENT_POLICY_DRIFT")
        # The original owner is asked on every call: membership, chat/thread
        # scope, policy revision, attempt fence and the declared window are all
        # re-proved here, and any exception is a refusal rather than a pass.
        try:
            current = rc.validate_proactive_target_grant(
                ctx, grant, authority=self.authority,
                approved_target=approved_target, attempt=attempt)
        except Exception:
            current = False
        if current is not True:
            self._hold("REMINDER_TARGET_NOT_CURRENT")
        identity_sha256 = target.identity_digest()
        if identity_sha256 != approved_target.reminder_target(
                grant.grant_ref).identity_digest():
            self._hold("REMINDER_TARGET_IDENTITY_MISMATCH")
        receive_id, mentions = self._resolve_kind(requirement, target)
        return ReminderDestination(
            schema=REMINDER_DESTINATION_SCHEMA, kind=target.kind,
            binding_id=target.binding_id, app_id=target.app_id,
            tenant_id=target.tenant_id,
            receive_id_type=requirement.receive_id_type,
            receive_id=receive_id, chat_id=target.chat_id,
            audience_ref=target.audience_ref,
            recipient_member_ids=tuple(target.recipient_member_ids),
            mention_member_ids=mentions, peer_id=target.peer_id,
            root_id=target.root_id, parent_id=target.parent_id,
            thread_id=target.thread_id, actor_id=grant.actor_id,
            purpose=grant.purpose, policy_ref=grant.policy_ref,
            policy_revision=grant.policy_revision,
            source_task_ref=grant.source_task_ref,
            source_task_revision=grant.source_task_revision,
            checked_at_ms=grant.checked_at_ms,
            expires_at_ms=grant.expires_at_ms, grant_ref=grant.grant_ref,
            grant_digest=grant.digest(),
            target_identity_sha256=identity_sha256)
