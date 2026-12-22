"""Five-tuple versioned choice-card resolver (Fail-Closed, zero works[-1] fallback) and 3-surface projector.

Hardened with PersistentDualKeyring (0o600 smooth key rotation + canonical JSON array HMAC),
AtomicNonceReplayLedger (replay/double-click fence), and Fail-Closed empty authorized_actors.

Zero elif, <= 4 AST branches per function, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Literal, Mapping

from xcsoa_runtime.channels.feishu.callback_security_ledger import (
    AtomicNonceReplayLedger,
    PersistentDualKeyring,
)

SurfaceKind = Literal["GROUP_TOPIC", "P2P_DM", "DESKTOP_LIQUID_GLASS"]
CardResolutionKind = Literal[
    "EXACT_ACTIVE_WORK",
    "STALE_REVISION_SUPERSEDED",
    "EXPIRED_OR_ARCHIVED_WORK",
    "SIGNATURE_OR_ACTOR_REJECTED",
]


@dataclass(frozen=True, slots=True)
class CardVersionEnvelope:
    wid: str
    task_revision: int
    plan_revision: int
    nonce: str
    channel_version: int
    signature: str
    card_kind: str = "GENERIC"


@dataclass(frozen=True, slots=True)
class ActiveWorkSnapshot:
    wid: str
    status: Literal["ACTIVE", "ARCHIVED", "EXPIRED"]
    task_revision: int
    plan_revision: int
    channel_version: int
    authorized_actors: frozenset[str]


@dataclass(frozen=True, slots=True)
class CardResolutionVerdict:
    kind: CardResolutionKind
    target_wid: str
    mutating_allowed: bool
    user_notice: str


@dataclass(frozen=True, slots=True)
class SurfaceProjectionRule:
    surface: SurfaceKind
    fold_secondary_voices: bool
    max_primary_buttons: int
    chrome_css_class: str


CARD_SCOPE_PROJECTION_TABLE: Mapping[SurfaceKind, SurfaceProjectionRule] = MappingProxyType({
    "GROUP_TOPIC": SurfaceProjectionRule("GROUP_TOPIC", True, 1, "feishu-collapsible-2"),
    "P2P_DM": SurfaceProjectionRule("P2P_DM", False, 1, "feishu-dm-compact-2"),
    "DESKTOP_LIQUID_GLASS": SurfaceProjectionRule("DESKTOP_LIQUID_GLASS", False, 1, "xw-content-card"),
})

ConsumedNonceLedger = AtomicNonceReplayLedger


class DynamicCardKeyring:
    """Instance-scoped or 0o600 persisted dual-key HMAC keyring with canonical JSON array signing."""

    def __init__(
        self,
        secret_bytes: bytes | None = None,
        *,
        ledger_path: str | Path | None = None,
    ) -> None:
        self._keyring = PersistentDualKeyring(ledger_path=ledger_path, primary_key=secret_bytes)

    def rotate_key(self, new_key: bytes | None = None) -> int:
        return self._keyring.rotate_key(new_key)

    def sign_five_tuple(
        self,
        wid: str,
        task_rev: int,
        plan_rev: int,
        nonce: str,
        chan_ver: int,
        *,
        card_kind: str = "GENERIC",
    ) -> str:
        return self._keyring.sign(wid, task_rev, plan_rev, nonce, chan_ver, card_kind=card_kind)

    def verify(self, env: CardVersionEnvelope) -> bool:
        return self._keyring.verify(
            env.wid,
            env.task_revision,
            env.plan_revision,
            env.nonce,
            env.channel_version,
            env.signature,
            card_kind=env.card_kind,
        )


def resolve_card_target(
    envelope: CardVersionEnvelope,
    actor_id: str,
    keyring: DynamicCardKeyring,
    works_by_id: Mapping[str, ActiveWorkSnapshot],
    *,
    nonce_ledger: AtomicNonceReplayLedger | None = None,
) -> CardResolutionVerdict:
    if not keyring.verify(envelope):
        return CardResolutionVerdict("SIGNATURE_OR_ACTOR_REJECTED", envelope.wid, False, "卡片签名校验未通过。")
    snap = works_by_id.get(envelope.wid)
    if snap is None or snap.status != "ACTIVE":
        return CardResolutionVerdict("EXPIRED_OR_ARCHIVED_WORK", envelope.wid, False, "该事项已归档或已过期，未改动其它进行中事项。")
    clean_actor = str(actor_id or "").strip()
    if not clean_actor or not snap.authorized_actors or clean_actor not in snap.authorized_actors:
        return CardResolutionVerdict("SIGNATURE_OR_ACTOR_REJECTED", envelope.wid, False, "当前操作人不在该事项授权范围内。")
    return _check_revision_and_nonce(envelope, snap, clean_actor, nonce_ledger)


def _check_revision_and_nonce(
    envelope: CardVersionEnvelope,
    snap: ActiveWorkSnapshot,
    clean_actor: str,
    nonce_ledger: AtomicNonceReplayLedger | None,
) -> CardResolutionVerdict:
    exact_rev = (
        envelope.task_revision == snap.task_revision
        and envelope.plan_revision == snap.plan_revision
        and envelope.channel_version >= snap.channel_version
    )
    if not exact_rev:
        return CardResolutionVerdict("STALE_REVISION_SUPERSEDED", envelope.wid, False, "该卡片已被新进展覆盖，已刷新最新状态。")
    if nonce_ledger is not None and not nonce_ledger.claim_once(envelope.nonce, actor_id=clean_actor):
        return CardResolutionVerdict("SIGNATURE_OR_ACTOR_REJECTED", envelope.wid, False, "已收到刚才的操作，请勿重复提交。")
    return CardResolutionVerdict("EXACT_ACTIVE_WORK", envelope.wid, True, "OK")
