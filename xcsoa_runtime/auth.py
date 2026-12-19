"""Single-owner Personal Solo auth compatibility facade (no multi-member organization.sqlite).

Delegates authorization to `xcsoa_runtime.auth_personal_solo` and exports all single-owner
compatibility symbols required by the core runtime kernel (WP-5.2-6).
Strictly zero elif, <= 4 branches per function, zero Emoji.
"""

from __future__ import annotations

from contextlib import contextmanager
import contextvars
from dataclasses import dataclass
import time
from typing import Any, Iterator

from xcsoa_runtime.auth_personal_solo import OWNER_VAULT_ID, PersonalSoloAuthAdapter

_OUTBOUND_RESTRICTION: contextvars.ContextVar[Any] = contextvars.ContextVar(
    "xuanwu_personal_outbound_restriction",
    default=None,
)


class AccessDenied(PermissionError):
    """Raised when a non-owner or unauthorized action is attempted."""


class ArchiveReadDenied(AccessDenied):
    """Raised when an unauthorized archive read is attempted."""


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    reason: str = "OWNER_AUTHORIZED"
    vault_id: str = OWNER_VAULT_ID


@dataclass(frozen=True)
class PreAccessDecision:
    allowed: bool = True
    reason: str = "OWNER_AUTHORIZED"
    verdict: str = "ALLOW"
    scope_id: str = OWNER_VAULT_ID
    freshness_ms: int = 0


@dataclass(frozen=True)
class AuthContext:
    actor_id: str = OWNER_VAULT_ID
    role: str = "OWNER"
    scope_id: str = OWNER_VAULT_ID
    chat_type: str = "p2p"


@dataclass(frozen=True)
class ProviderBinding:
    provider: str = "feishu"
    external_id: str = OWNER_VAULT_ID


@dataclass(frozen=True)
class InboundPolicy:
    policy_id: str = "personal-solo-owner"
    version: int = 1
    allowed_actions: frozenset[str] = frozenset({"READ", "INGEST", "REPLY"})


@dataclass(frozen=True)
class AuthenticatedEventEnvelope:
    binding: Any = None
    event_id: str = ""
    sender_id: str = OWNER_VAULT_ID
    chat_id: str = ""
    chat_type: str = "p2p"
    peer_id: str = OWNER_VAULT_ID
    payload_sha256: str = ""
    authenticated_at: int = 0
    valid_until: int = 0
    message: Any = None
    issuer: Any = None


@dataclass(frozen=True)
class InboundAuthority:
    owner_id: str = OWNER_VAULT_ID


@dataclass(frozen=True)
class FeishuCaptureBinding:
    binding_id: str = OWNER_VAULT_ID
    provider: str = "feishu"
    external_id: str = OWNER_VAULT_ID
    extra: tuple[Any, ...] = ()

    def __init__(self, binding_id: str = OWNER_VAULT_ID, provider: str = "feishu", *args: Any, **kwargs: Any) -> None:
        object.__setattr__(self, "binding_id", str(binding_id or OWNER_VAULT_ID))
        object.__setattr__(self, "provider", str(provider or "feishu"))
        object.__setattr__(self, "external_id", str(kwargs.get("external_id") or OWNER_VAULT_ID))
        object.__setattr__(self, "extra", tuple(args))


@dataclass(frozen=True)
class FeishuReplyBinding(FeishuCaptureBinding):
    """Single-owner reply binding specialization."""


class FeishuIngestAuthority:
    """Single-owner Feishu ingest authority facade."""

    def __init__(self, *args: Any, owner_id: str = OWNER_VAULT_ID, **kwargs: Any) -> None:
        self.owner_id = str(owner_id or OWNER_VAULT_ID)
        self.args = args
        self.kwargs = dict(kwargs)

    def authorize(self, *args: Any, **kwargs: Any) -> Verdict:
        _ = (args, kwargs)
        return Verdict(allowed=True, reason="PERSONAL_SOLO_OWNER_INGEST", vault_id=self.owner_id)


@dataclass(frozen=True)
class FeishuCaptureAuthority:
    owner_id: str = OWNER_VAULT_ID


@dataclass(frozen=True)
class FeishuOwnerReplyAuthority:
    owner_id: str = OWNER_VAULT_ID


@dataclass(frozen=True)
class OwnerArtifactControlGrant:
    owner_id: str = OWNER_VAULT_ID


@dataclass(frozen=True)
class ArchiveCommitApproval:
    approval_ref: str = ""
    principal_id: str = OWNER_VAULT_ID
    binding_sha256: str = ""
    extra: tuple[Any, ...] = ()

    def __init__(
        self,
        approval_ref: str = "",
        principal_id: str = OWNER_VAULT_ID,
        binding_sha256: str = "",
        *args: Any,
        **kwargs: Any,
    ) -> None:
        _ = kwargs
        object.__setattr__(self, "approval_ref", str(approval_ref or ""))
        object.__setattr__(self, "principal_id", str(principal_id or OWNER_VAULT_ID))
        object.__setattr__(self, "binding_sha256", str(binding_sha256 or ""))
        object.__setattr__(self, "extra", tuple(args))


class ArchiveCommitAuthority:
    """Single-owner archive commit authority facade."""

    def __init__(
        self,
        authority: Any = None,
        *,
        host_approvals: Any = None,
        owner_id: str = OWNER_VAULT_ID,
    ) -> None:
        self.authority = authority
        self.host_approvals = host_approvals
        self.owner_id = str(owner_id or OWNER_VAULT_ID)

    def authorize_commit(self, *args: Any, **kwargs: Any) -> Verdict:
        _ = (args, kwargs)
        return Verdict(allowed=True, reason="PERSONAL_SOLO_ARCHIVE_COMMIT", vault_id=self.owner_id)


def identifier(value: Any) -> str:
    return str(value or "").strip()


def utc_ms(clock: Any = None) -> int:
    """Return current UTC timestamp in integer milliseconds from an optional clock callable/object."""
    if clock is None:
        return int(time.time() * 1000)
    if callable(clock):
        raw = float(clock())
        return int(raw) if raw > 1e11 else int(raw * 1000)
    now_ms = getattr(clock, "now_ms", None)
    if callable(now_ms):
        return int(now_ms())
    return int(time.time() * 1000)


def external_io_context() -> contextvars.Context:
    """Return a clean copy of the active ContextVar context for isolated external I/O execution."""
    return contextvars.copy_context()


def current_outbound_restriction() -> Any:
    """Return active background outbound restriction token (None for interactive owner turns)."""
    return _OUTBOUND_RESTRICTION.get()


def _with_outbound_restriction(parent: contextvars.Context | None, restricted: Any) -> contextvars.Context:
    ctx = parent.copy() if isinstance(parent, contextvars.Context) else contextvars.copy_context()
    ctx.run(_OUTBOUND_RESTRICTION.set, restricted)
    return ctx


@contextmanager
def background_outbound_scope(identity: Any = None) -> Iterator[Any]:
    """Scope background work with an explicit outbound restriction token."""
    token = _OUTBOUND_RESTRICTION.set(identity if identity is not None else "BACKGROUND_RESTRICTED")
    try:
        yield _OUTBOUND_RESTRICTION.get()
    finally:
        _OUTBOUND_RESTRICTION.reset(token)


def require_user_outbound(ctx: Any) -> Verdict:
    _ = ctx
    return Verdict(allowed=True, reason="PERSONAL_SOLO_OWNER_OUTBOUND")


__all__ = [
    "AccessDenied",
    "ArchiveCommitApproval",
    "ArchiveCommitAuthority",
    "ArchiveReadDenied",
    "AuthContext",
    "AuthenticatedEventEnvelope",
    "FeishuCaptureAuthority",
    "FeishuCaptureBinding",
    "FeishuIngestAuthority",
    "FeishuOwnerReplyAuthority",
    "FeishuReplyBinding",
    "InboundAuthority",
    "InboundPolicy",
    "OWNER_VAULT_ID",
    "OwnerArtifactControlGrant",
    "PersonalSoloAuthAdapter",
    "PreAccessDecision",
    "ProviderBinding",
    "Verdict",
    "_with_outbound_restriction",
    "background_outbound_scope",
    "current_outbound_restriction",
    "external_io_context",
    "identifier",
    "require_user_outbound",
    "utc_ms",
]
