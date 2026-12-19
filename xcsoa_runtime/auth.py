"""Single-owner Personal Solo auth compatibility facade (no multi-member organization.sqlite).

Delegates authorization to `xcsoa_runtime.auth_personal_solo`. Strictly zero elif,
<= 4 branches per function, zero Emoji.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from xcsoa_runtime.auth_personal_solo import OWNER_VAULT_ID, PersonalSoloAuthAdapter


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
class InboundAuthority:
    owner_id: str = OWNER_VAULT_ID


@dataclass(frozen=True)
class FeishuCaptureAuthority:
    owner_id: str = OWNER_VAULT_ID


@dataclass(frozen=True)
class FeishuOwnerReplyAuthority:
    owner_id: str = OWNER_VAULT_ID


@dataclass(frozen=True)
class OwnerArtifactControlGrant:
    owner_id: str = OWNER_VAULT_ID


def identifier(value: Any) -> str:
    return str(value or "").strip()


def require_user_outbound(ctx: Any) -> Verdict:
    _ = ctx
    return Verdict(allowed=True, reason="PERSONAL_SOLO_OWNER_OUTBOUND")


__all__ = [
    "AccessDenied",
    "ArchiveReadDenied",
    "AuthContext",
    "FeishuCaptureAuthority",
    "FeishuOwnerReplyAuthority",
    "InboundAuthority",
    "OWNER_VAULT_ID",
    "OwnerArtifactControlGrant",
    "PersonalSoloAuthAdapter",
    "ProviderBinding",
    "Verdict",
    "identifier",
    "require_user_outbound",
]
