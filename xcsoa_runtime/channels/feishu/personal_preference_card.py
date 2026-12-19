"""v1.0.35.0 + v1.0.36.0: Feishu Schema 2.0 Personal Preference Form Card (`XUANWU_PERSONAL_MEMORY_PREFS`).

M03 Non-Contamination & Edition Governance Guarantees (`M03-ISO-03`):
1. Registered in `GLOBAL_CARD_PROTOCOL_REGISTRY` with `scope_modes=frozenset({'p2p'})` (hard-rejected on group routes).
2. Emission restricted strictly to authenticated M03 P2P scopes (`chat_type == 'p2p'`).
3. Edition-gated form slots via `preference_slots_for_edition(edition_mode)`:
   - `ENTERPRISE` (default): exposes objective personal collaboration preferences ONLY (`preferred_address`,
     `focus_domains`, `collab_context`, `taboos_and_redlines`, `custom_directive`); employees do NOT get
     permission to customize Xuanwu's own AI expression style (`response_style` excluded & ignored on submit).
   - `PERSONAL`: includes `response_style` alongside `STYLE.md` (`style.patch`).
4. Callback verifies 5 independent fences before mutating `MEMORY.md` or appending L1 `raw`.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import time
from typing import Any, Mapping

from xcsoa_runtime.channels.feishu.unified_choice_card import build_greyed_out_patch_card
from xcsoa_runtime.memory.context_slot_registry import resolve_edition_mode
from xcsoa_runtime.memory.personal_memory_md import (
    M03VaultIdentity,
    PersonalMemoryMarkdownVault,
    preference_slots_for_edition,
    resolve_m03_personal_vault_identity,
    sanitize_for_qwen_xml,
)

PERSONAL_PREFS_CARD_KIND = "XUANWU_PERSONAL_MEMORY_PREFS"
_PREFS_PLACEHOLDERS: dict[str, str] = {
    "preferred_address": "例如：Leader / boss / 直接叫名字",
    "response_style": "（仅个人版）例如：先给直接结论，严格区分事实与推断，不使用 Emoji",
    "focus_domains": "例如：玄武架构演进、A-Level 物理与计算机、小说创作",
    "collab_context": "例如：所在小组职责、常用技术栈或交付验收习惯",
    "taboos_and_redlines": "例如：不要擅自扩大工程范围，不要编造未跑过的测试结论",
    "custom_directive": "例如：任何补充客观协作约定（填“清空”可移除对应锁定项）",
}
_EDITION_CARD_TITLES: dict[str, str] = {
    "ENTERPRISE": "个人记忆与协作偏好设置（企业版｜仅本人私聊生效）",
    "PERSONAL": "个人记忆与交互偏好设置（个人版｜仅本人私聊生效）",
}
_EDITION_DEFAULT_INTROS: dict[str, str] = {
    "ENTERPRISE": "欢迎使用玄武企业版！以下协作偏好仅在你的个人私聊（M03 独立金库）生效，绝不会带入群聊或其他成员上下文（首次自动弹出一次，后续如需调整可随时让我重新打开卡片）：",
    "PERSONAL": "以下偏好仅在你的个人私聊（M03 独立金库）生效，保存后将以最高优先级锁定写入 MEMORY.md（AI 自身表达风格亦可通过 style.patch 随时调整）：",
}
_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9_-]")


def sign_preference_card_token(
    *,
    secret: str,
    owner_vault_key: str,
    owner_open_id: str,
    chat_id: str,
    policy_epoch: int | None,
    nonce: str,
) -> str:
    ep = "none" if policy_epoch is None else str(int(policy_epoch))
    msg = f"{owner_vault_key}|{owner_open_id}|{chat_id}|{ep}|{nonce}".encode("utf-8")
    key = (secret or "xuanwu-personal-prefs-v1").encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()[:32]


def verify_preference_card_token(
    *,
    secret: str,
    owner_vault_key: str,
    owner_open_id: str,
    chat_id: str,
    policy_epoch: int | None,
    nonce: str,
    sig: str,
) -> bool:
    expected = sign_preference_card_token(
        secret=secret,
        owner_vault_key=owner_vault_key,
        owner_open_id=owner_open_id,
        chat_id=chat_id,
        policy_epoch=policy_epoch,
        nonce=nonce,
    )
    return isinstance(sig, str) and hmac.compare_digest(expected, sig)


def _build_pref_input_element(
    field_key: str,
    label: str,
    defaults: Mapping[str, str],
    overrides: Mapping[str, Any],
) -> dict[str, Any]:
    ov = overrides.get(field_key)
    raw_val = defaults.get(field_key, "") if ov in (None, "") else ov
    clean_val = sanitize_for_qwen_xml(str(raw_val or ""), max_chars=180)
    elem: dict[str, Any] = {
        "tag": "input",
        "name": field_key,
        "required": False,
        "label": {"tag": "plain_text", "content": label},
        "placeholder": {"tag": "plain_text", "content": _PREFS_PLACEHOLDERS.get(field_key, "")},
    }
    if clean_val:
        elem["default_value"] = clean_val
    return elem


def build_personal_preference_form_card(
    *,
    owner_vault_key: str,
    owner_open_id: str,
    chat_id: str,
    edition_mode: str = "ENTERPRISE",
    current_defaults: Mapping[str, str] | None = None,
    proposed_overrides: Mapping[str, Any] | None = None,
    policy_epoch: int | None = None,
    work_id: str = "",
    nonce: str = "",
    hmac_secret: str = "xuanwu-personal-prefs-v1",
    intro_prompt: str = "",
    trigger_reason: str = "EXPLICIT_REQUEST",
) -> dict[str, Any]:
    """Build Feishu Card JSON Schema 2.0 interactive `form` card obeying `edition_mode` slot permissions."""
    if not owner_vault_key or not owner_open_id or not chat_id:
        raise ValueError("PREFERENCE_CARD_M03_OWNER_BINDING_REQUIRED")
    norm_ed = "PERSONAL" if str(edition_mode or "").strip().upper() == "PERSONAL" else "ENTERPRISE"
    eff_nonce = str(nonce or f"pf_{int(time.time())}")
    sig = sign_preference_card_token(
        secret=hmac_secret,
        owner_vault_key=owner_vault_key,
        owner_open_id=owner_open_id,
        chat_id=chat_id,
        policy_epoch=policy_epoch,
        nonce=eff_nonce,
    )
    defaults = dict(current_defaults or {})
    overrides = dict(proposed_overrides or {})
    slots = preference_slots_for_edition(norm_ed)
    form_elements = [_build_pref_input_element(fk, lbl, defaults, overrides) for fk, lbl in slots]
    base_cb = {
        "kind": PERSONAL_PREFS_CARD_KIND,
        "owner_vault_key": owner_vault_key,
        "owner_open_id": owner_open_id,
        "chat_id": chat_id,
        "edition_mode": norm_ed,
        "trigger_reason": str(trigger_reason or "EXPLICIT_REQUEST"),
        "policy_epoch": policy_epoch,
        "work_id": str(work_id or ""),
        "nonce": eff_nonce,
        "hmac_sig": sig,
    }
    form_elements.extend([
        {
            "tag": "button",
            "name": "submit_personal_prefs",
            "form_action_type": "submit",
            "type": "primary",
            "text": {"tag": "plain_text", "content": "保存并锁定个人偏好"},
            "behaviors": [{"type": "callback", "value": dict(base_cb, action="save_prefs")}],
        },
        {
            "tag": "button",
            "name": "cancel_personal_prefs",
            "type": "default",
            "text": {"tag": "plain_text", "content": "暂不填写"},
            "behaviors": [{"type": "callback", "value": dict(base_cb, action="cancel_prefs")}],
        },
    ])
    lead_text = sanitize_for_qwen_xml(intro_prompt or _EDITION_DEFAULT_INTROS[norm_ed], max_chars=260)
    return {
        "schema": "2.0",
        "header": {
            "template": "turquoise",
            "title": {"tag": "plain_text", "content": _EDITION_CARD_TITLES[norm_ed]},
        },
        "body": {
            "elements": [
                {"tag": "div", "text": {"tag": "plain_text", "content": lead_text}},
                {"tag": "form", "name": "personal_memory_prefs_form", "elements": form_elements},
            ]
        },
    }


def append_memory_mutation_to_p2p_l1_shard(
    binding: Any,
    ctx: Any,
    *,
    event_id: str,
    mutation_text: str,
    now_ms: int,
    open_msg_id: str | None = None,
) -> dict[str, Any] | None:
    """Append an M03-verified `USER_MEMORY_MUTATION` / `USER_STYLE_MUTATION` event into member's own P2P L1 `ChatShardStore`."""
    if binding is None or ctx is None or not mutation_text.strip():
        return None
    if str(getattr(ctx, "chat_type", "p2p")).strip().lower() != "p2p":
        raise PermissionError("M03_MEMORY_MUTATION_L1_APPEND_P2P_ONLY")
    sources = getattr(getattr(binding, "runtime", None), "sources", None)
    shard_store = getattr(sources, "shard_store", None)
    if shard_store is None or not hasattr(shard_store, "ingest_host_card_supplement"):
        return None
    safe_tail = _SAFE_ID_RE.sub("_", str(event_id or f"mem_{now_ms}"))[:48]
    valid_open = isinstance(open_msg_id, str) and bool(re.fullmatch(r"[A-Za-z0-9_.:-]{1,96}", open_msg_id))
    stored = shard_store.ingest_host_card_supplement(
        ctx,
        "chat-current",
        event_id=f"mem_mut_ev_{safe_tail}",
        message_id=f"mem_mut_msg_{safe_tail}",
        content=mutation_text.strip(),
        event_time_ms=int(now_ms),
        host_card_message_id=open_msg_id if valid_open else None,
    )
    src_map = getattr(sources, "sources", None)
    if isinstance(src_map, dict) and "chat-current" in src_map and isinstance(stored, dict):
        src_map["chat-current"]["version"] = stored.get("source_version")
    return stored


def _extract_callback_envelope(decoded: Mapping[str, Any], target: Mapping[str, Any]) -> tuple[Mapping[str, Any], str, str]:
    ev = (decoded.get("event") if isinstance(decoded, Mapping) else None) or {}
    ev_ctx = (ev.get("context") if isinstance(ev, Mapping) else None) or {}
    op_open_id = str(((ev.get("operator") or {}).get("open_id") or ev.get("open_id") or "")).strip()
    cb_chat_id = str(ev_ctx.get("open_chat_id") or target.get("chat_id") or "").strip()
    return ev, op_open_id, cb_chat_id


def _assert_preference_card_m03_fence(
    actor: Any,
    ctx: Any,
    decoded: Mapping[str, Any],
    action_val: Mapping[str, Any],
    hmac_secret: str,
) -> tuple[M03VaultIdentity, Mapping[str, Any]]:
    target = getattr(actor, "target", None) or {}
    if str(target.get("kind") or "").lower() != "p2p":
        raise PermissionError("M03_PREFERENCE_CARD_P2P_SCOPE_REQUIRED")
    ev, op_open_id, cb_chat_id = _extract_callback_envelope(decoded, target)
    expected_open_id = str(action_val.get("owner_open_id") or "").strip()
    expected_chat_id = str(action_val.get("chat_id") or "").strip()
    expected_vault_key = str(action_val.get("owner_vault_key") or "").strip()
    if not op_open_id or op_open_id != str(target.get("sender") or "") or op_open_id != expected_open_id:
        raise PermissionError("M03_PREFERENCE_CARD_OPERATOR_MISMATCH")
    if not cb_chat_id or cb_chat_id != str(target.get("chat_id") or "") or cb_chat_id != expected_chat_id:
        raise PermissionError("M03_PREFERENCE_CARD_CHAT_MISMATCH")
    if hasattr(actor, "current"):
        actor.current(epoch=True)
    return _verify_vault_epoch_and_hmac(actor, ctx, target, action_val, expected_vault_key, expected_open_id, expected_chat_id, hmac_secret), ev


def _verify_vault_epoch_and_hmac(
    actor: Any,
    ctx: Any,
    target: Mapping[str, Any],
    action_val: Mapping[str, Any],
    expected_vault_key: str,
    expected_open_id: str,
    expected_chat_id: str,
    hmac_secret: str,
) -> M03VaultIdentity:
    go = getattr(actor, "go", None) or {}
    ident = resolve_m03_personal_vault_identity(
        ctx,
        db=getattr(actor, "database", None),
        app=go.get("app"),
        tenant=go.get("tenant"),
        target=target,
        require_p2p=True,
    )
    if ident.vault_key != expected_vault_key:
        raise PermissionError("M03_PREFERENCE_CARD_VAULT_IDENTITY_MISMATCH")
    card_epoch = action_val.get("policy_epoch")
    if card_epoch is not None and ident.policy_epoch is not None and int(card_epoch) != int(ident.policy_epoch):
        raise PermissionError("M03_PREFERENCE_CARD_POLICY_EPOCH_REVOKED")
    parsed_epoch = None if card_epoch is None else int(card_epoch)
    if not verify_preference_card_token(
        secret=hmac_secret,
        owner_vault_key=expected_vault_key,
        owner_open_id=expected_open_id,
        chat_id=expected_chat_id,
        policy_epoch=parsed_epoch,
        nonce=str(action_val.get("nonce") or ""),
        sig=str(action_val.get("hmac_sig") or ""),
    ):
        raise PermissionError("M03_PREFERENCE_CARD_HMAC_INVALID")
    return ident


def _acquire_pref_event_set(actor: Any) -> set[str]:
    seen_ids: set[str] = getattr(actor, "_consumed_pref_card_events", set())
    if not hasattr(actor, "_consumed_pref_card_events"):
        actor._consumed_pref_card_events = seen_ids
    return seen_ids


def consume_personal_preference_card_callback(
    *,
    vault: PersonalMemoryMarkdownVault,
    actor: Any,
    binding: Any,
    ctx: Any,
    decoded: Mapping[str, Any],
    action_val: Mapping[str, Any],
    event_id: str | None,
    open_msg_id: str | None,
    hmac_secret: str = "xuanwu-personal-prefs-v1",
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Enforce 5-point M03 fence + server-side `resolve_edition_mode(actor)` slot gate before mutating `MEMORY.md`."""
    ident, ev = _assert_preference_card_m03_fence(actor, ctx, decoded, action_val, hmac_secret)
    seen_ids = _acquire_pref_event_set(actor)
    ev_key = str(event_id or "").strip()
    cur_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    if ev_key and ev_key in seen_ids:
        return {
            "toast": {"type": "info", "content": "该偏好设置已生效，无需重复提交"},
            "card_patch": build_greyed_out_patch_card(original_title="个人偏好已锁定保存", chosen_label="已保存生效", now_ms=cur_ms),
            "status": "DUPLICATE_IGNORED",
        }
    if str(action_val.get("action") or "save_prefs").strip() == "cancel_prefs":
        vault.mark_onboarding_card_emitted(ident.vault_key, now_ms=cur_ms)
        seen_ids.update((ev_key,) if ev_key else ())
        return {
            "toast": {"type": "info", "content": "已暂不填写，保持原有个人记忆不变（后续可随时主动要求填写）"},
            "card_patch": build_greyed_out_patch_card(original_title="个人记忆与协作偏好设置", chosen_label="暂不填写", now_ms=cur_ms),
            "status": "CANCELLED",
        }
    eff_edition = resolve_edition_mode(actor)
    return _commit_preference_form_and_l1_event(vault, ident, ev, action_val, binding, ctx, seen_ids, ev_key, open_msg_id, cur_ms, eff_edition)


def _commit_preference_form_and_l1_event(
    vault: PersonalMemoryMarkdownVault,
    ident: M03VaultIdentity,
    ev: Mapping[str, Any],
    action_val: Mapping[str, Any],
    binding: Any,
    ctx: Any,
    seen_ids: set[str],
    ev_key: str,
    open_msg_id: str | None,
    cur_ms: int,
    edition_mode: str,
) -> dict[str, Any]:
    raw_form = (ev.get("action") or {}).get("form_value") or action_val.get("form_value") or {}
    form_val = raw_form if isinstance(raw_form, Mapping) else {}
    write_res = vault.apply_user_preference_form(
        vault_key=ident.vault_key,
        form_values=form_val,
        edition_mode=edition_mode,
        now_ms=cur_ms,
    )
    if ev_key:
        seen_ids.add(ev_key)
    l1_receipt = None
    if write_res.get("updated") and write_res.get("l1_raw_text"):
        l1_receipt = append_memory_mutation_to_p2p_l1_shard(
            binding,
            ctx,
            event_id=ev_key or f"pref_{ident.vault_key}_{write_res['mutation_seq']}",
            mutation_text=write_res["l1_raw_text"],
            now_ms=cur_ms,
            open_msg_id=open_msg_id,
        )
    updated = bool(write_res.get("updated"))
    summary_txt = "；".join(write_res.get("changes") or ()) or "未检测到新增变更，保持现有锁定偏好"
    return {
        "toast": {"type": "success", "content": "个人偏好已锁定写入 MEMORY.md（仅本人私聊生效）"},
        "card_patch": build_greyed_out_patch_card(
            original_title="个人偏好已锁定保存（仅私聊生效）",
            chosen_label=summary_txt[:80],
            body_text=f"更新明细：{summary_txt[:360]}",
            now_ms=cur_ms,
            template="green" if updated else "grey",
        ),
        "status": "UPDATED" if updated else "NO_CHANGE",
        "mutation_seq": write_res.get("mutation_seq", 0),
        "l1_raw_receipt": l1_receipt,
    }
