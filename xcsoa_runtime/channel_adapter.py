"""Fixed synthetic event authentication adapter. No Feishu SDK or live transport.

A test provider signs an exact event with an explicitly injected synthetic key.
The application only consumes the immutable normalized projection after
verification. This protocol provides T2 tests, not production authentication.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import weakref
from .auth import AccessDenied, AuthenticatedEventEnvelope, ProviderBinding, Verdict, identifier, utc_ms


@dataclass(frozen=True)
class InboundResource:
    type: str
    file_key: str
    file_name: str


@dataclass(frozen=True)
class NormalizedInboundMessage:
    message_id: str
    chat_id: str
    chat_type: str
    sender_id: str
    content_text: str
    body_text: str
    raw_content_type: str
    create_time: int
    mentioned_bot: bool
    resources: tuple[InboundResource, ...]
    sender_name: None = None

    @property
    def id(self):
        return self.message_id


def canonical_event(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


class SyntheticEventAdapter:
    synthetic_only = True
    PROTOCOL = "xcsoa.synthetic-inbound.v1"
    FIELDS = frozenset({
        "protocol", "binding_id", "binding_version", "provider", "tenant_id", "app_id",
        "event_id", "message_id", "sender_id", "chat_id", "chat_type", "peer_id",
        "text", "body_text", "raw_content_type", "create_time", "mentioned_bot",
        "resources", "authenticated_at", "valid_until"
    })

    def __init__(self, binding, clock, *, synthetic_key, request_budget_seconds):
        if type(binding) is not ProviderBinding:
            raise ValueError("EXPLICIT_PROVIDER_BINDING_REQUIRED")
        if type(synthetic_key) is not bytes or not synthetic_key.startswith(b"SYNTHETIC-TEST-KEY:"):
            raise ValueError("SYNTHETIC_KEY_REQUIRED")
        if type(request_budget_seconds) is not int or not 1 <= request_budget_seconds <= 300:
            raise ValueError("INVALID_REQUEST_BUDGET")
        self.binding = binding
        self.clock = clock
        self._key = synthetic_key
        self._budget_ms = request_budget_seconds * 1000
        self._issuer = object()
        self._issued_envelopes = weakref.WeakValueDictionary()

    def owns(self, envelope):
        return (type(envelope) is AuthenticatedEventEnvelope and envelope.issuer is self._issuer
                and self._issued_envelopes.get(id(envelope)) is envelope)

    def accept(self, event, *, clock_ms=None):
        try:
            if type(event) is not dict or set(event) != {"payload", "signature"}:
                raise AccessDenied("UNAUTHENTICATED", Verdict.DENY)
            raw = event["payload"]
            if type(raw) is not dict or set(raw) != self.FIELDS:
                raise AccessDenied("MALFORMED_EVENT")
            data = canonical_event(raw)
            if len(data) > 1024 * 1024 or type(event["signature"]) is not str:
                raise AccessDenied("MALFORMED_EVENT")
            expected = hmac.new(self._key, data, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, event["signature"]):
                raise AccessDenied("EVENT_SIGNATURE_MISMATCH", Verdict.DENY)
            # Decode verified bytes to sever all caller-held mutable references.
            p = json.loads(data)
            b = self.binding
            if (p["protocol"] != self.PROTOCOL or p["binding_id"] != b.binding_id
                    or type(p["binding_version"]) is not int or p["binding_version"] != b.version
                    or (p["provider"], p["tenant_id"], p["app_id"]) != (b.provider, b.tenant_id, b.app_id)
                    or b.status != "ACTIVE"):
                raise AccessDenied("PROVIDER_BINDING_MISMATCH", Verdict.DENY)
            if not all(identifier(p[k]) for k in ("event_id", "message_id", "sender_id", "chat_id")):
                raise AccessDenied("MISSING_IDENTITY")
            if p["chat_type"] not in {"p2p", "group"}:
                raise AccessDenied("UNRESOLVED_CHAT_TYPE")
            if ((p["chat_type"] == "p2p" and p["peer_id"] != p["sender_id"])
                    or (p["chat_type"] == "group" and p["peer_id"] is not None)):
                raise AccessDenied("PEER_BINDING_MISMATCH", Verdict.DENY)
            # Application supplies its existing Governance clock check so even
            # rejected expired events cannot hide an observed forward jump.
            now = utc_ms(self.clock) if clock_ms is None else clock_ms()
            if type(now) is not int or now < 0:
                raise AccessDenied("TIME_SOURCE_UNKNOWN")
            if (type(p["authenticated_at"]) is not int or type(p["valid_until"]) is not int
                    or not 0 <= p["authenticated_at"] <= now < p["valid_until"]
                    or p["valid_until"] - p["authenticated_at"] > self._budget_ms):
                raise AccessDenied("STALE_AUTHENTICATION")
            if (any(type(p[k]) is not str for k in ("text", "body_text", "raw_content_type"))
                    or type(p["create_time"]) is not int or p["create_time"] < 0
                    or type(p["mentioned_bot"]) is not bool
                    or type(p["resources"]) is not list or len(p["resources"]) > 16):
                raise AccessDenied("MALFORMED_EVENT")
            resources = []
            for r in p["resources"]:
                if (type(r) is not dict or set(r) != {"type", "file_key", "file_name"}
                        or r["type"] not in {"image", "file", "audio", "video"}
                        or not identifier(r["file_key"]) or type(r["file_name"]) is not str
                        or len(r["file_name"]) > 256):
                    raise AccessDenied("MALFORMED_RESOURCE")
                resources.append(InboundResource(r["type"], r["file_key"], r["file_name"]))
            message = NormalizedInboundMessage(
                p["message_id"], p["chat_id"], p["chat_type"], p["sender_id"],
                p["text"], p["body_text"], p["raw_content_type"], p["create_time"],
                p["mentioned_bot"], tuple(resources))
            envelope = AuthenticatedEventEnvelope(
                b, p["event_id"], p["sender_id"], p["chat_id"], p["chat_type"], p["peer_id"],
                hashlib.sha256(data).hexdigest(), p["authenticated_at"], p["valid_until"],
                message, self._issuer)
            self._issued_envelopes[id(envelope)] = envelope
            return envelope
        except AccessDenied:
            raise
        except Exception:
            raise AccessDenied("MALFORMED_EVENT") from None
