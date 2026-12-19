"""W19-CHANNEL-02 / G17: one bounded Feishu text send for an already proved target.

Why this is a separate module and not a class inside
``feishu_reminder_transport.py``: that module is the CHANNEL-01 destination
resolver and it carries a security guard of its own - ``channel_01:657``
asserts it exposes no send entry point and imports no client SDK, clock or
database. Adding a transport there would either fail that guard or force its
name list to be widened, and widening a security check to fit new code is the
wrong direction. The resolver therefore keeps zero diff here, and the transport
lives next to it with the names the contract actually proposes (``send_text`` /
``send_thread_text``).

What this module adds: a single entry point per channel shape that

* re-resolves the destination from the exact, current ``ProactiveTargetGrant``
  on every call (never trusting a caller-supplied address or a cached route);
* refuses before any client call when the text is empty/oversized/not UTF-8,
  the request key is malformed, the destination moved, the attempt is not the
  one the grant bounds, the mention set was extended by the model, or attention
  was not evaluated for *this* destination and *this* request key;
* builds one text ``create`` for P2P / GROUP_MENTION and one thread ``reply``
  for THREAD, bounded by the frozen channel matrix - it never rewrites the text
  and never invents a mention;
* reports exactly one of ``SENT`` (with the provider message id) or
  ``UNKNOWN_DELIVERY`` when the request may have reached the network and the
  fact was lost; a business rejection is a typed HOLD, and no path retries by
  itself, chains a new request key or synthesises an ACK;
* replays the same request key without a second client call, but only after the
  current M03 destination and the current attention decision have been proved
  again for that key: a cached receipt is a past fact, never a permission.

Everything here runs against a fake SDK: no live Feishu call, no token, no
token loader, no client construction. D10 is not accepted, so the attention
admission is a required injected port that production has not installed - the
send path is therefore an isolated candidate, never a production send
permission.
"""
from __future__ import annotations

from xcsoa_runtime.auth import require_user_outbound
from dataclasses import dataclass
import hashlib
import json
import re
import threading

from xcsoa_runtime.channels.feishu.feishu_reminder_transport import (
    FeishuReminderTransport,
    REMINDER_RECIPIENT_PREFIX,
    ReminderTargetHold,
)
from xcsoa_runtime.channels.feishu.message_resources.feishu_sdk_adapter import (
    field_value,
    sdk_status,
)
from xcsoa_runtime.execution.outbox import ProviderReceipt

REMINDER_SEND_SCHEMA = "W19_REMINDER_SEND_V1"
# The provider answered "accepted"; that is not the recipient reading it, and
# this layer has no channel back from the member, so it never claims more.
ACK_NOT_IMPLIED = "NOT_IMPLIED"
SENT = "SENT"
UNKNOWN_DELIVERY = "UNKNOWN_DELIVERY"
SEND_STATES = (SENT, UNKNOWN_DELIVERY)
_REQUEST_KEY = re.compile(r"reminder-[A-Za-z0-9_-]{8,64}")
_REPLAY_CACHE_LIMIT = 1024
# An at-marker is how a message actually addresses a member. The transport never
# renders one, so every marker it sends must already be in the destination's
# declared mention set; anything else is an injected notification.
_AT_MARKER = re.compile(r'<at\s+user_id="([^"]*)"', re.IGNORECASE)
# Broadcast tokens address everyone in the chat and therefore nobody the policy
# named. ``@all`` inside an address (test-c0a1db4c88b023@example.invalid) is not a token.
_BROADCAST_MENTION = re.compile(
    r"(?<![\w.])@(?:all|everyone|channel|here)(?![\w])|@所有人|@全体成员",
    re.IGNORECASE)
_GROUP_CHATS = ("GROUP_MENTION", "THREAD")


class ReminderSendHold(RuntimeError):
    """A typed refusal: no client call was made for this attempt."""


@dataclass(frozen=True)
class ReminderSendReceipt:
    """What the provider actually answered for one exact request key.

    There is no ``acknowledged`` and no ``delivered``: a message id is an
    acceptance fact, never a read receipt. ``state`` is the only outcome and it
    is either ``SENT`` or ``UNKNOWN_DELIVERY``.
    """
    schema: str
    request_key: str
    state: str
    kind: str
    recipient_binding_id: str
    purpose: str
    message_id: str | None
    http_status: int | None
    provider_request_id: str | None
    sent_at_ms: int | None
    text_sha256: str | None = None
    error_code: str | None = None
    channel_mismatch: bool = False
    thread_topology_confirmed: bool = False
    acknowledgement: str = ACK_NOT_IMPLIED

    def facts(self):
        return dict(schema=self.schema, request_key=self.request_key,
                    state=self.state, kind=self.kind,
                    recipient_binding_id=self.recipient_binding_id,
                    purpose=self.purpose, message_id=self.message_id,
                    http_status=self.http_status,
                    provider_request_id=self.provider_request_id,
                    sent_at_ms=self.sent_at_ms,
                    text_sha256=self.text_sha256, error_code=self.error_code,
                    channel_mismatch=self.channel_mismatch,
                    thread_topology_confirmed=self.thread_topology_confirmed,
                    acknowledgement=self.acknowledgement)

    def as_dict(self):
        return self.facts()

    def as_provider_receipt(self):
        """The original M11 receipt for this outcome, or a typed refusal.

        ``ReminderDelivery.dispatch`` records exactly a ``ProviderReceipt`` and
        the channel package already produces that type (``feishu_attachment``),
        so the mapping lives here rather than in the caller: a second receipt
        vocabulary would be a second truth about the same send.

        ``SENT`` is ``CONFIRMED_SENT`` with the provider message id - platform
        acceptance, never an ACK. ``UNKNOWN_DELIVERY`` is ``UNKNOWN`` and carries
        no id, because inventing one would turn a lost fact into a delivery.
        Any other state is refused here instead of being mapped into a receipt
        that would silently become a commit fact.
        """
        if self.state == SENT:
            return ProviderReceipt(
                'CONFIRMED_SENT', external_id=self.message_id,
                provider_code=0, http_status=self.http_status,
                evidence_ref=self.request_key).checked()
        if self.state == UNKNOWN_DELIVERY:
            return ProviderReceipt(
                'UNKNOWN', http_status=self.http_status,
                evidence_ref=self.error_code or 'PROVIDER_RESULT_UNCERTAIN'
                ).checked()
        raise ReminderSendHold('REMINDER_RECEIPT_STATE_NOT_COMMITTABLE:'
                               + str(self.state))


class FeishuReminderTextTransport:
    """One text send per exact, still-current destination. No client of its own.

    The caller must hand in an already issued ``ProactiveTargetGrant`` and the
    exact ``ProactiveAttempt`` it bounds. The destination is *re-resolved* on
    every call; the caller's ``expected_recipient_binding_id`` is only a drift
    check, never a route. An attention decision is a required injected port: the
    absence of that port is the absence of the rule, so the send is refused
    rather than assumed clear.

    The only durable idempotency key is the original M11 intent. The process
    local replay map below is a bounded courtesy so a repeated call in the same
    process returns the same fact instead of a second message. It is not an
    authority, not a permission and not a second Outbox, and it is read only
    after the current M03 destination and the current attention decision have
    both been proved for this request key: a repeat of a revoked, expired or
    re-targeted request refuses instead of reading back an old ``SENT``.
    """

    def __init__(self, resolver, client, models, *, max_text_bytes=4000,
                 attention_admission=None, clock=None):
        if type(resolver) is not FeishuReminderTransport:
            raise ValueError("ORIGINAL_REMINDER_RESOLVER_REQUIRED")
        self._require_controlled_client(client)
        for name in ("CreateMessageRequest", "ReplyMessageRequest"):
            if not callable(getattr(getattr(models, name, None), "builder", None)):
                raise ValueError("CONTROLLED_SDK_MODELS_REQUIRED")
        if type(max_text_bytes) is not int or not 1 <= max_text_bytes <= 10_000:
            raise ValueError("TEXT_BYTE_LIMIT_REQUIRED")
        if attention_admission is not None and not callable(attention_admission):
            raise ValueError("ATTENTION_ADMISSION_CALLABLE_REQUIRED")
        if clock is not None and not callable(getattr(clock, "now", None)):
            raise ValueError("EXPLICIT_CLOCK_REQUIRED")
        self.resolver = resolver
        self.client = client
        self.models = models
        self.max_text_bytes = max_text_bytes
        self.attention_admission = attention_admission
        self.clock = clock
        self._lock = threading.Lock()
        self._replayed = {}

    @classmethod
    def offline(cls, resolver, client, models, **kwargs):
        """Factory for the synthetic harness only; a real client needs its own gate."""
        if getattr(client, "isolation_mode", None) != "LOCAL_SYNTHETIC_ONLY":
            raise ValueError("OFFLINE_SDK_CLIENT_REQUIRED")
        return cls(resolver, client, models, **kwargs)

    @staticmethod
    def _require_controlled_client(client):
        message = getattr(getattr(getattr(client, "im", None), "v1", None),
                          "message", None)
        if not callable(getattr(message, "create", None)) or not callable(
                getattr(message, "reply", None)):
            raise ValueError("CONTROLLED_SDK_CLIENT_REQUIRED")

    # -- refusals ---------------------------------------------------------
    @staticmethod
    def _hold(code):
        raise ReminderSendHold(code)

    def _checked_text(self, text, destination):
        if type(text) is not str or not text:
            self._hold("REMINDER_TEXT_REQUIRED")
        if any(ord(ch) < 32 and ch not in "\n\t" for ch in text):
            self._hold("REMINDER_TEXT_INVALID")
        if len(text.encode("utf-8")) > self.max_text_bytes:
            self._hold("REMINDER_TEXT_TOO_LARGE")
        if destination.kind == "GROUP_MENTION":
            # The transport never edits the message: a mention the host did not
            # render is a refusal, not something this layer may invent.
            for member_id in destination.mention_member_ids:
                if '<at user_id="%s">' % member_id not in text:
                    self._hold("REMINDER_MENTION_REQUIRED")
        self._checked_no_injected_mention(text, destination)
        return text

    def _checked_no_injected_mention(self, text, destination):
        """A model-written text may not address anybody the policy did not name.

        ``destination.mention_member_ids`` is the whole set of members this
        destination is allowed to notify. A marker for any other id, or a
        broadcast token that addresses the room, would notify someone the
        resolver never authorized, so it is refused before the client exists.
        """
        declared = set(destination.mention_member_ids)
        for marker in _AT_MARKER.findall(text):
            if marker not in declared:
                self._hold("REMINDER_MENTION_INJECTED")
        if destination.kind in _GROUP_CHATS and _BROADCAST_MENTION.search(text):
            self._hold("REMINDER_MENTION_INJECTED")

    @staticmethod
    def _checked_request_key(request_key):
        if type(request_key) is not str or not _REQUEST_KEY.fullmatch(
                request_key):
            raise ReminderSendHold("REMINDER_REQUEST_KEY_REQUIRED")
        return request_key

    def _checked_attention(self, ctx, destination, request_key):
        if self.attention_admission is None:
            self._hold("REMINDER_ATTENTION_ADMISSION_REQUIRED")
        try:
            decision = self.attention_admission(
                ctx=ctx, destination=destination, request_key=request_key,
                grant_ref=destination.grant_ref)
        except ReminderSendHold:
            raise
        except Exception:
            # An admission that cannot answer has not cleared anything.
            self._hold("REMINDER_ATTENTION_NOT_EVALUATED")
        if type(decision) is not dict:
            self._hold("REMINDER_ATTENTION_NOT_EVALUATED")
        if decision.get("status") != "ALLOW":
            self._hold("REMINDER_ATTENTION_HOLD:" +
                       str(decision.get("reason") or "NOT_CLEAR"))
        if (decision.get("recipient_binding_id")
                != destination.recipient_binding_id()
                or decision.get("request_key") != request_key):
            # A decision taken for another destination or another attempt is
            # not this attempt's fact, even when it says ALLOW.
            self._hold("REMINDER_ATTENTION_DECISION_MISMATCH")
        return decision

    # -- request building -------------------------------------------------
    def _request(self, name, values):
        builder = getattr(self.models, name).builder()
        for key, value in values.items():
            if value is None:
                continue
            setter = getattr(builder, key)
            if not callable(setter):
                raise ValueError("CONTROLLED_SDK_MODELS_REQUIRED")
            builder = setter(value)
        return builder.build()

    def _build(self, destination, content, request_key):
        if destination.kind == "THREAD":
            values = dict(message_id=destination.root_id, msg_type="text",
                          content=content, reply_in_thread=True)
            # A reply builder without ``uuid`` keeps only the M11 fence as the
            # dedupe; that is stated, never silently assumed away.
            try:
                if callable(getattr(
                        getattr(self.models, "ReplyMessageRequest").builder(),
                        "uuid")):
                    values["uuid"] = request_key
            except AttributeError:
                pass
            return self._request("ReplyMessageRequest", values)
        if destination.kind == "P2P":
            receive_id_type = "open_id"
        elif destination.kind == "GROUP_MENTION":
            receive_id_type = "chat_id"
        else:
            self._hold("REMINDER_CHANNEL_UNSUPPORTED")
        return self._request("CreateMessageRequest", dict(
            receive_id_type=receive_id_type,
            receive_id=destination.receive_id, msg_type="text",
            content=content, uuid=request_key))

    # -- the two public entry points --------------------------------------
    # The contract names two operations, not one: a create for an addressed
    # destination and a reply into a thread. Keeping them apart means a THREAD
    # destination can never be sent through the create branch (which would post
    # into the chat instead of the thread) and a P2P/GROUP_MENTION destination
    # can never be answered as a reply to a root it does not have.
    def send_text(self, ctx, grant, *, approved_target, attempt, text,
                  request_key, expected_recipient_binding_id):
        """One create-message text send, or a refusal before any client call."""
        return self._send(ctx, grant, approved_target=approved_target,
                          attempt=attempt, text=text, request_key=request_key,
                          expected_recipient_binding_id=expected_recipient_binding_id,
                          allowed_kinds=("P2P", "GROUP_MENTION"))

    def send_thread_text(self, ctx, grant, *, approved_target, attempt, text,
                         request_key, expected_recipient_binding_id):
        """One thread reply, or a refusal before any client call."""
        return self._send(ctx, grant, approved_target=approved_target,
                          attempt=attempt, text=text, request_key=request_key,
                          expected_recipient_binding_id=expected_recipient_binding_id,
                          allowed_kinds=("THREAD",))

    def _send(self, ctx, grant, *, approved_target, attempt, text,
              request_key, expected_recipient_binding_id, allowed_kinds):
        require_user_outbound()
        request_key = self._checked_request_key(request_key)
        if type(expected_recipient_binding_id) is not str or not \
                expected_recipient_binding_id.startswith(
                    REMINDER_RECIPIENT_PREFIX):
            self._hold("REMINDER_EXPECTED_BINDING_REQUIRED")
        if type(text) is not str or not text:
            self._hold("REMINDER_TEXT_REQUIRED")
        text_sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest()
        # CH02-R1: the replay map is consulted *after* the current original M03
        # destination and the current attention decision, never before them.
        # A cached receipt is a fact about a past attempt, not a permission and
        # not an admission: serving it first would let a request whose actor was
        # revoked, whose window expired, whose chat binding moved, whose member
        # left or whose tenant/binding is no longer current read back an old
        # `SENT` and be mistaken for a present success. The lookup therefore sits
        # below every current-authority proof and only decides whether this exact
        # already-proved attempt is allowed a second client call (it is not).
        try:
            destination = self.resolver.resolve_reminder_target(
                ctx, grant, approved_target=approved_target, attempt=attempt)
        except ReminderTargetHold as hold:
            # One exception type for this transport: the destination layer's
            # codes are preserved verbatim so a caller can tell them apart.
            raise ReminderSendHold(str(hold)) from hold
        if destination.recipient_binding_id() != expected_recipient_binding_id:
            self._hold("REMINDER_DESTINATION_DRIFT")
        if (destination.app_id != self.resolver.binding.app_id
                or destination.tenant_id != self.resolver.binding.tenant_id
                or destination.binding_id != self.resolver.binding.binding_id):
            self._hold("REMINDER_BINDING_NOT_CURRENT")
        if destination.kind not in allowed_kinds:
            # Wrong branch for this destination: a thread is not a create and a
            # create is not a reply. Refused before the attention port is asked,
            # because no decision could make the wrong endpoint right.
            self._hold("REMINDER_KIND_MISMATCH")
        self._checked_text(text, destination)
        self._checked_attention(ctx, destination, request_key)
        with self._lock:
            replayed = self._replayed.get(request_key)
        if replayed is not None:
            if replayed.recipient_binding_id != expected_recipient_binding_id:
                self._hold("REMINDER_REQUEST_KEY_REUSED_FOR_ANOTHER_DESTINATION")
            if (replayed.text_sha256 is not None
                    and replayed.text_sha256 != text_sha256):
                self._hold("REMINDER_REQUEST_KEY_REUSED_WITH_DIFFERENT_TEXT")
            return replayed
        content = json.dumps({"text": text}, ensure_ascii=False,
                             separators=(",", ":"))
        request = self._build(destination, content, request_key)
        message = self.client.im.v1.message
        call = message.reply if destination.kind == "THREAD" else message.create
        try:
            response = call(request)
        except Exception:
            # The request may already be on the wire: never claim no effect and
            # never resend with a new key on our own.
            return self._remember(self._receipt(
                destination, request_key, UNKNOWN_DELIVERY, None, None, None,
                text_sha256=text_sha256,
                error_code="SDK_SEND_TRANSPORT_UNKNOWN"))
        status, error, http = sdk_status(response)
        if error:
            # A business rejection reached the platform but was refused there.
            self._hold("REMINDER_SEND_REJECTED:" + str(error))
        data = field_value(response, "data")
        message_id = field_value(data, "message_id")
        answered_chat = field_value(data, "chat_id")
        if type(message_id) is not str or not message_id:
            return self._remember(self._receipt(
                destination, request_key, UNKNOWN_DELIVERY, None, http, None,
                text_sha256=text_sha256,
                error_code="SDK_SEND_RESPONSE_INCOMPLETE"))
        if answered_chat is not None and answered_chat != destination.chat_id:
            # The provider put the message somewhere other than the authorized
            # destination: a possible effect, but not this send.
            return self._remember(self._receipt(
                destination, request_key, UNKNOWN_DELIVERY, message_id, http,
                None, text_sha256=text_sha256,
                error_code="REMINDER_CHANNEL_KIND_DRIFT",
                channel_mismatch=True))
        topology_confirmed = False
        if destination.kind == "THREAD":
            # A code=0 reply without the same root/thread is not this send. The
            # answer must echo the topology it claims to have replied into; a
            # reply lodged in another thread (or another parent) is a possible
            # effect in the wrong place, never a success. Fields the answer does
            # not carry are not invented - the receipt then says topology was
            # *not* confirmed instead of asserting it.
            answered = dict(root_id=field_value(data, "root_id"),
                            parent_id=field_value(data, "parent_id"),
                            thread_id=field_value(data, "thread_id"))
            expected = dict(root_id=destination.root_id,
                            parent_id=destination.parent_id,
                            thread_id=destination.thread_id)
            for name, value in answered.items():
                if value is not None and value != expected[name]:
                    return self._remember(self._receipt(
                        destination, request_key, UNKNOWN_DELIVERY, message_id,
                        http, None, text_sha256=text_sha256,
                        error_code="REMINDER_THREAD_TOPOLOGY_MISMATCH",
                        channel_mismatch=True))
            topology_confirmed = (answered["thread_id"] == expected["thread_id"]
                                  and answered["root_id"] == expected["root_id"])
        headers = field_value(field_value(response, "raw"), "headers", {}) or {}
        request_id = next((value for key, value in headers.items()
                           if key.lower() in ("x-tt-logid", "x-request-id")
                           and type(value) is str), None)
        return self._remember(self._receipt(
            destination, request_key, SENT, message_id, http, request_id,
            text_sha256=text_sha256,
            thread_topology_confirmed=topology_confirmed))

    def _receipt(self, destination, request_key, state, message_id, http,
                 request_id, *, text_sha256=None, error_code=None,
                 channel_mismatch=False, thread_topology_confirmed=False):
        sent_at_ms = None
        if self.clock is not None:
            sent_at_ms = int(self.clock.now() * 1000)
        return ReminderSendReceipt(
            schema=REMINDER_SEND_SCHEMA, request_key=request_key, state=state,
            kind=destination.kind,
            recipient_binding_id=destination.recipient_binding_id(),
            purpose=destination.purpose, message_id=message_id,
            http_status=http, provider_request_id=request_id,
            sent_at_ms=sent_at_ms, text_sha256=text_sha256,
            error_code=error_code,
            channel_mismatch=channel_mismatch,
            thread_topology_confirmed=thread_topology_confirmed)

    def _remember(self, receipt):
        with self._lock:
            if len(self._replayed) >= _REPLAY_CACHE_LIMIT:
                self._replayed.clear()
            self._replayed[receipt.request_key] = receipt
        return receipt
