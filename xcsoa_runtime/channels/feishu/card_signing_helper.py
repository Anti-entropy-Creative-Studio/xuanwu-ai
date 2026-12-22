"""Unified 0o600 per-instance random dual-key card action signing & Fail-Closed verification.

Fixes CV-07 across both Enterprise and Personal Solo (Open-Core Apache-2.0):
- Never uses any hardcoded public HMAC default string.
- First launch initializes `<data_root>/config/card_dual_keyring_v1.json` (`0o600`) with
  `os.urandom(32)` and `<data_root>/R1/card_callback_nonces.wal` (`0o600`).
- `stamp_outbound_card_actions` injects `card_kind`, `card_nonce`, `card_hmac_sig`, and
  `_enforce_v3_callback_guard=True` into every callback button of outbound Schema 2.0 cards.
- `verify_inbound_card_action_fail_closed` strictly rejects missing/empty/invalid signatures,
  replayed nonces, and unauthorized bystander clicks (Fail-Closed).

Zero elif, <= 4 AST branches per function, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import secrets
from typing import Any, Mapping, Sequence

from xcsoa_runtime.channels.feishu.callback_security_ledger import (
    AtomicNonceReplayLedger,
    CallbackSecurityDecision,
    PersistentDualKeyring,
)

KEYRING_FILENAME = "card_dual_keyring_v1.json"
NONCE_WAL_FILENAME = "card_callback_nonces.wal"


def resolve_card_dual_keyring(
    data_root: str | Path,
    *,
    explicit_secret: str = "",
) -> PersistentDualKeyring:
    """Resolve persistent 0o600 random dual-keyring (or explicit-secret keyring when specified)."""
    custom = str(explicit_secret or "").strip()
    if custom:
        derived = hashlib.sha256(custom.encode("utf-8")).digest()
        return PersistentDualKeyring(primary_key=derived)
    root = Path(str(data_root)).expanduser()
    kr_path = root / "config" / KEYRING_FILENAME
    return PersistentDualKeyring(kr_path, primary_key=os.urandom(32))


def resolve_card_nonce_ledger(data_root: str | Path) -> AtomicNonceReplayLedger:
    """Resolve persistent 0o600 WAL-backed atomic single-use nonce replay ledger."""
    root = Path(str(data_root)).expanduser()
    return AtomicNonceReplayLedger(root / "R1" / NONCE_WAL_FILENAME)


def resolve_card_hmac_secret_hex(
    data_root: str | Path,
    *,
    explicit_secret: str = "",
) -> str:
    """Return explicit secret if provided, else per-instance random 64-hex key from 0o600 keyring."""
    custom = str(explicit_secret or "").strip()
    if custom:
        return custom
    kr = resolve_card_dual_keyring(data_root)
    return kr._primary.hex()


def _collect_callback_action_values(node: Any, out: list[dict[str, Any]]) -> None:
    if isinstance(node, list):
        for item in node:
            _collect_callback_action_values(item, out)
        return
    if not isinstance(node, dict):
        return
    if (node.get("type") == "callback" or node.get("tag") == "button") and isinstance(node.get("value"), dict):
        out.append(node["value"])
    for key in ("body", "elements", "behaviors", "columns"):
        sub = node.get(key)
        if isinstance(sub, (dict, list)):
            _collect_callback_action_values(sub, out)


def _stamp_single_action_value(
    val: dict[str, Any],
    kr: PersistentDualKeyring,
    *,
    wid: str,
    card_kind: str,
    authorized_actors: tuple[str, ...],
    task_rev: int,
    plan_rev: int,
    chan_ver: int,
) -> None:
    eff_kind = str(val.get("card_kind") or card_kind or val.get("kind") or "CHOICE").strip()
    eff_wid = str(val.get("work_id") or wid or "card").strip()
    nonce = str(val.get("card_nonce") or "").strip() or f"cn_{secrets.token_urlsafe(12)}"
    val["card_kind"] = eff_kind
    val["work_id"] = eff_wid
    val["task_rev"] = int(val.get("task_rev") or task_rev)
    val["plan_rev"] = int(val.get("plan_rev") or plan_rev)
    val["chan_ver"] = int(val.get("chan_ver") or chan_ver)
    val["card_nonce"] = nonce
    val["_enforce_v3_callback_guard"] = True
    if authorized_actors and not val.get("_authorized_actor_open_ids"):
        val["_authorized_actor_open_ids"] = list(authorized_actors)
    val["card_hmac_sig"] = kr.sign(
        eff_wid,
        val["task_rev"],
        val["plan_rev"],
        nonce,
        val["chan_ver"],
        card_kind=eff_kind,
    )


def stamp_outbound_card_actions(
    card_dict: dict[str, Any],
    *,
    data_root: str | Path,
    wid: str,
    card_kind: str,
    authorized_actors: Sequence[str] = (),
    task_rev: int = 1,
    plan_rev: int = 1,
    chan_ver: int = 1,
    explicit_secret: str = "",
) -> dict[str, Any]:
    """Stamp all callback buttons in an outbound Schema 2.0 card with random-keyring HMAC + Nonce."""
    if not isinstance(card_dict, dict):
        return card_dict
    kr = resolve_card_dual_keyring(data_root, explicit_secret=explicit_secret)
    actors = tuple(dict.fromkeys(str(a).strip() for a in (authorized_actors or ()) if str(a).strip()))
    action_vals: list[dict[str, Any]] = []
    _collect_callback_action_values(card_dict, action_vals)
    for val in action_vals:
        _stamp_single_action_value(
            val,
            kr,
            wid=wid,
            card_kind=card_kind,
            authorized_actors=actors,
            task_rev=task_rev,
            plan_rev=plan_rev,
            chan_ver=chan_ver,
        )
    return card_dict


def _extract_allowed_actor_set(
    action_val: Mapping[str, Any],
    authorized_actors: Sequence[str],
) -> frozenset[str]:
    merged = [str(a).strip() for a in (authorized_actors or ()) if str(a).strip()]
    for key in ("_authorized_actor_open_ids", "authorized_actors"):
        vals = action_val.get(key)
        if isinstance(vals, (list, tuple, set, frozenset)):
            merged.extend(str(x).strip() for x in vals if str(x).strip())
    for key in ("owner_open_id", "operator_open_id"):
        single = str(action_val.get(key) or "").strip()
        if single:
            merged.append(single)
    return frozenset(merged)


def _check_actor_and_nonce_fail_closed(
    nonce_ledger: AtomicNonceReplayLedger,
    *,
    nonce: str,
    actor_id: str,
    allowed_actors: frozenset[str],
    claim_nonce: bool,
) -> CallbackSecurityDecision:
    clean_actor = str(actor_id or "").strip()
    if allowed_actors and (not clean_actor or clean_actor not in allowed_actors):
        return CallbackSecurityDecision(False, "UNAUTHORIZED_BYSTANDER", "仅事项相关成员可操作此卡片。", True)
    if claim_nonce and not nonce_ledger.claim_once(nonce, actor_id=clean_actor or "owner"):
        return CallbackSecurityDecision(False, "REPLAY_ALREADY_CONSUMED", "已收到刚才的操作，请勿重复提交。", True)
    return CallbackSecurityDecision(True, "CALLBACK_AUTHORIZED", "OK", False)


def verify_inbound_card_action_fail_closed(
    action_val: Mapping[str, Any] | None,
    *,
    data_root: str | Path,
    actor_id: str = "",
    authorized_actors: Sequence[str] = (),
    fallback_nonce: str = "",
    explicit_secret: str = "",
    claim_nonce: bool = True,
) -> CallbackSecurityDecision:
    """Strictly Fail-Closed inbound verification: missing/invalid signature or replayed nonce is rejected."""
    if not isinstance(action_val, Mapping):
        return CallbackSecurityDecision(False, "CARD_SIGNATURE_MISSING_OR_INVALID", "卡片签名缺失或已失效。", True)
    sig = str(action_val.get("card_hmac_sig") or "").strip()
    nonce = str(action_val.get("card_nonce") or fallback_nonce or "").strip()
    if not sig or not nonce:
        return CallbackSecurityDecision(False, "CARD_SIGNATURE_MISSING_OR_INVALID", "卡片签名缺失或已失效，请重新发起。", True)
    kr = resolve_card_dual_keyring(data_root, explicit_secret=explicit_secret)
    ck = str(action_val.get("card_kind") or action_val.get("kind") or action_val.get("action_kind") or "CHOICE")
    wid = str(action_val.get("work_id") or action_val.get("wid") or "personal_solo")
    ok = kr.verify(
        wid,
        int(action_val.get("task_rev") or action_val.get("work_revision") or 1),
        int(action_val.get("plan_rev") or 1),
        nonce,
        int(action_val.get("chan_ver") or 1),
        sig,
        card_kind=ck,
    )
    if not ok:
        return CallbackSecurityDecision(False, "CARD_SIGNATURE_REJECTED", "卡片签名校验未通过。", True)
    eff_actor = str(actor_id or action_val.get("operator_open_id") or action_val.get("owner_open_id") or "").strip()
    allowed = _extract_allowed_actor_set(action_val, authorized_actors)
    return _check_actor_and_nonce_fail_closed(
        resolve_card_nonce_ledger(data_root),
        nonce=nonce,
        actor_id=eff_actor,
        allowed_actors=allowed,
        claim_nonce=claim_nonce,
    )


__all__ = [
    "KEYRING_FILENAME",
    "NONCE_WAL_FILENAME",
    "resolve_card_dual_keyring",
    "resolve_card_hmac_secret_hex",
    "resolve_card_nonce_ledger",
    "stamp_outbound_card_actions",
    "verify_inbound_card_action_fail_closed",
]
