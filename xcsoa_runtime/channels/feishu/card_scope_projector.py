"""v1.0.42.0 WP-42-4: Headless Card Skeleton -> Scoped Feishu Schema 2.0 Projection (`CardScopeProjectionPolicy`).

Architecture invariants (`user:xuanwu-polyphonic-liquid-glass` Skeleton != Surface + M03):
- Single headless semantic card request projected via `CARD_SCOPE_PROJECTION_TABLE[(card_family, chat_type)]`.
- 7 canonical card families across `p2p` & `group` (0 `elif`, every helper <= 6 AST branches).
- Group chat enforces `reply_in_thread=True`, `mask_private_clues=True` (`0 bytes` private leak),
  and `actor_click_fence` (bystander clicks return polite info toast without mutating Work state).
- HIG discipline: at most 1 `primary` button per bar, zero internal enum codes in visible button text,
  and secondary background evidence folded into `collapsible_panel` (`expanded: False`).
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
import json
import re
import uuid
from typing import Any, Mapping


CARD_FAMILIES: tuple[str, ...] = (
    "DISAMBIGUATION",
    "MODEL_CLARIFY",
    "FILE_REDELIVERY_CONFIRM",
    "TASK_COMMITMENT_CONFIRM",
    "QUEUE_HOLD_MERGE",
    "PERSONAL_PREFERENCES_FORM",
    "MORNING_CONTINUITY",
    "FAULT_RECEIPT_RECALL",
    "MCP_EFFECT_APPROVAL",
)

_PRIVATE_CLUE_MARKERS: tuple[str, ...] = (
    "personvault",
    "memory.md",
    "style.md",
    "p2p_private",
    "user_locked_directives",
    "assistant_expression_style",
    "个人长期记忆",
    "输出偏好",
    "/users/",
    "c:\\users\\",
    "app_secret",
    "_seal_key",
    "hmac_secret",
    "env:",
    "environ",
)

_GROUP_STAGE_TEXT_OVERRIDE: dict[str, str] = {
    "loading_l5_prefs": "正在同步当前话题成员上下文与近期资料…",
}

_STATUS_HEADER_SPEC_TABLE: dict[str, tuple[str, str]] = {
    "received": ("blue", "处理状态"),
    "queued": ("wathet", "排队等待中"),
    "queued_deep": ("wathet", "深度队列等待中"),
    "queued_resume": ("wathet", "恢复执行排队中"),
    "queued_background": ("wathet", "后台让行切换中"),
    "waiting_model": ("wathet", "等待模型响应"),
    "processing": ("wathet", "处理状态"),
    "receiving_supplement": ("blue", "接收补充消息中"),
    "merging_supplement": ("wathet", "合并上下文计算中"),
    "DONE": ("grey", "思考完成"),
    "MERGED": ("grey", "已合并至最新消息"),
    "superseded_by_supplement": ("grey", "已合并至补充消息"),
    "PAUSED": ("wathet", "等待确认或补充"),
    "STOPPED": ("grey", "已停止处理"),
    "SWITCH_CONFIRM": ("orange", "等待切换确认"),
    "HOLD": ("orange", "处理暂缓"),
    "FAILED": ("red", "处理失败"),
    "dispatch_failed": ("red", "派发异常"),
    "delivery_unconfirmed": ("orange", "投递状态待确认"),
    "loading_l5_prefs": ("wathet", "同步上下文中"),
    "context_compiled": ("wathet", "上下文编译完成"),
    "injecting_model": ("wathet", "思考推理中"),
    "escalating_deep": ("wathet", "深度推理接管中"),
}


def _strip_group_private_status_text(chat_type: str, stage: str, text: str) -> str:
    norm_ct = "group" if str(chat_type or "p2p").strip().lower() == "group" else "p2p"
    if norm_ct != "group":
        return str(text or "").strip()
    if stage in _GROUP_STAGE_TEXT_OVERRIDE:
        return _GROUP_STAGE_TEXT_OVERRIDE[stage]
    cleaned = _mask_private_text_for_group(str(text or ""), True)
    return cleaned or "正在同步当前话题上下文与近期关联资料…"


def compile_scoped_status_card_elements(
    chat_type: str,
    stage: str,
    primary_headline: str,
    secondary_meta: str = "",
    completed_steps: list[str] | tuple[str, ...] = (),
    *,
    detail_lines: list[str] | tuple[str, ...] = (),
) -> list[dict[str, Any]]:
    """Shared stateless P2P/Group Schema 2.0 status card element compiler (Primary bold + Secondary notation + DONE drawer)."""
    norm_ct = "group" if str(chat_type or "p2p").strip().lower() == "group" else "p2p"
    steps = [str(s).strip() for s in (completed_steps or ()) if str(s).strip()]
    if stage == "DONE" and steps:
        title = f"本次共执行 {len(steps)} 步工具核验（点击展开明细）"
        lines = list(detail_lines) if detail_lines else [f"- **取证步骤**：{' → '.join(steps)}"]
        safe_lines = [_strip_group_private_status_text(norm_ct, stage, ln) for ln in lines]
        return [{
            "tag": "collapsible_panel",
            "element_id": "deep_trace_drawer",
            "expanded": False,
            "background_color": "grey",
            "padding": "6px 10px 6px 10px",
            "header": {"title": {"tag": "markdown", "content": title[:120]}, "background_color": "grey"},
            "elements": [{"tag": "markdown", "content": "\n".join(safe_lines)[:2200]}],
        }]
    headline_clean = _strip_group_private_status_text(norm_ct, stage, primary_headline)
    elements: list[dict[str, Any]] = [{"tag": "markdown", "content": f"**{headline_clean}**"}]
    meta_clean = _mask_private_text_for_group(str(secondary_meta or "").strip(), norm_ct == "group")
    if meta_clean:
        elements.append({"tag": "markdown", "text_size": "notation", "content": meta_clean[:400]})
    return elements


def _build_status_primary_and_meta(
    *,
    stage: str,
    step_no: int,
    max_steps: int,
    current_tool: str,
    current_files: str,
    current_scope: str,
    model_role: str,
    fallback_text: str,
) -> tuple[str, str]:
    cap = max(1, int(max_steps or 6))
    step_badge = f"第 {max(1, int(step_no))}/{cap} 步" if int(step_no) > 0 else ""
    headline_table = {
        "tool": f"正在调用工具（{step_badge}）：{current_tool or '调用工具'}",
        "retrieval": f"正在检索资料（{step_badge}）：{current_tool or '检索资料'}",
        "organizing": f"工具已返回（{step_badge}），正在汇整证据组织回答…",
        "model": f"已完成前 {max(1, int(step_no))} 步取证，正在深入推演回答…",
    }
    primary = headline_table.get(stage) if int(step_no) > 0 and stage in headline_table else (fallback_text or current_tool or "正在处理…")
    meta_parts: list[str] = []
    if current_files:
        meta_parts.append(f"文件：{current_files}")
    if current_scope:
        meta_parts.append(f"范围：{current_scope}")
    if str(model_role or "").strip().upper() == "DEEP":
        meta_parts.append("DEEP 深度认知")
    return primary, " ｜ ".join(meta_parts)


def _get_global_feishu_patch_throttle():
    global _GLOBAL_FEISHU_PATCH_THROTTLE
    if _GLOBAL_FEISHU_PATCH_THROTTLE is None:
        from xcsoa_runtime.surfaces.declarative_projector import CardPatchThrottleGate
        _GLOBAL_FEISHU_PATCH_THROTTLE = CardPatchThrottleGate(min_interval_ms=300)
    return _GLOBAL_FEISHU_PATCH_THROTTLE


_GLOBAL_FEISHU_PATCH_THROTTLE = None
_TERMINAL_STATUS_STAGES: frozenset[str] = frozenset({
    "done", "final", "failed", "cancelled", "completed", "error",
    "stopped", "hold", "merged", "superseded_by_supplement", "paused", "dispatch_failed",
})


def should_allow_feishu_status_card_patch(
    card_msg_id: str,
    *,
    stage: str = "tool",
    now_ms: int | None = None,
    is_terminal: bool = False,
) -> bool:
    """Apply 300ms PATCH throttle gate for non-terminal status cards; terminal cards always pass."""
    import time as _time
    eff_now = int(_time.monotonic() * 1000) if now_ms is None else int(now_ms)
    norm_stage = str(stage or "").strip().lower().partition(":")[0]
    eff_terminal = bool(is_terminal) or (norm_stage in _TERMINAL_STATUS_STAGES)
    return _get_global_feishu_patch_throttle().allow_patch(str(card_msg_id), now_ms=eff_now, is_terminal=eff_terminal)


def project_processing_status_card_v2(
    *,
    chat_type: str = "p2p",
    stage: str = "tool",
    step_no: int = 0,
    max_steps: int = 6,
    current_tool: str = "",
    current_files: str = "",
    current_scope: str = "",
    completed_steps: list[str] | tuple[str, ...] = (),
    all_files: str = "",
    all_scopes: list[str] | tuple[str, ...] = (),
    model_role: str = "",
    fallback_text: str = "",
    card_msg_id: str = "",
    now_ms: int | None = None,
    is_terminal: bool = False,
) -> dict[str, Any]:
    """Stateless pure Schema 2.0 processing status card projector (`0 elif`, zero private keys)."""
    _ = (card_msg_id, now_ms, is_terminal)
    primary, secondary = _build_status_primary_and_meta(
        stage=stage, step_no=step_no, max_steps=max_steps, current_tool=current_tool,
        current_files=current_files, current_scope=current_scope, model_role=model_role,
        fallback_text=fallback_text,
    )
    detail_lines = [f"- **取证步骤**：{' → '.join(completed_steps)}"] if completed_steps else []
    if all_files:
        detail_lines.append(f"- **查阅文档**：{all_files}")
    if all_scopes:
        detail_lines.append(f"- **信息范围**：{'、'.join(all_scopes)}")
    elements = compile_scoped_status_card_elements(
        chat_type, stage, primary, secondary, completed_steps, detail_lines=detail_lines,
    )
    is_deep = str(model_role or "").strip().upper() == "DEEP"
    norm_stage = str(stage or "").partition(":")[0]
    default_hdr = ("wathet", ("深度取证与思考中", "DEEP 深度认知与取证中")[bool(is_deep)])
    tpl, hdr_title = _STATUS_HEADER_SPEC_TABLE.get(stage) or _STATUS_HEADER_SPEC_TABLE.get(norm_stage, default_hdr)
    return {
        "schema": "2.0",
        "header": {"template": tpl, "title": {"tag": "plain_text", "content": hdr_title}},
        "body": {"elements": elements},
    }

_INTERNAL_ENUM_RE = re.compile(
    r"\b(?:CONTINUE_SAME_WORK|HANDOFF_NEW_STAGE|START_FRESH_WORK|DEFER_MORNING|"
    r"BYPASS_F0_RECHECK|PICK_F0_BUNDLE|PICK_NONE_NEW|CLARIFY_FREE_TEXT|"
    r"RETRY_HOLD_MESSAGE|REDELIVER_SAVED_REPLY|L3_CARD_ACTION|L3_BATCH_CANCEL_OBLIGATIONS)\b[:\w-]*",
)


@dataclass(frozen=True)
class CardScopeProjectionRule:
    card_family: str
    chat_type: str
    allowed: bool
    reply_in_thread: bool
    mask_private_clues: bool
    actor_click_fence: str
    fallback_mode: str = ""
    header_template: str = "blue"


CARD_SCOPE_PROJECTION_TABLE: dict[tuple[str, str], CardScopeProjectionRule] = {
    ("DISAMBIGUATION", "p2p"): CardScopeProjectionRule("DISAMBIGUATION", "p2p", True, False, False, "OWNER_ONLY", "", "blue"),
    ("DISAMBIGUATION", "group"): CardScopeProjectionRule("DISAMBIGUATION", "group", True, True, True, "INITIATOR_ONLY", "", "blue"),
    ("MODEL_CLARIFY", "p2p"): CardScopeProjectionRule("MODEL_CLARIFY", "p2p", True, False, False, "OWNER_ONLY", "", "blue"),
    ("MODEL_CLARIFY", "group"): CardScopeProjectionRule("MODEL_CLARIFY", "group", True, True, True, "INITIATOR_ONLY", "", "blue"),
    ("FILE_REDELIVERY_CONFIRM", "p2p"): CardScopeProjectionRule("FILE_REDELIVERY_CONFIRM", "p2p", True, False, False, "OWNER_ONLY", "", "blue"),
    ("FILE_REDELIVERY_CONFIRM", "group"): CardScopeProjectionRule("FILE_REDELIVERY_CONFIRM", "group", True, True, True, "INITIATOR_ONLY", "", "blue"),
    ("TASK_COMMITMENT_CONFIRM", "p2p"): CardScopeProjectionRule("TASK_COMMITMENT_CONFIRM", "p2p", True, False, False, "OWNER_ONLY", "", "wathet"),
    ("TASK_COMMITMENT_CONFIRM", "group"): CardScopeProjectionRule("TASK_COMMITMENT_CONFIRM", "group", True, True, True, "INITIATOR_OR_ASSIGNEE", "", "wathet"),
    ("QUEUE_HOLD_MERGE", "p2p"): CardScopeProjectionRule("QUEUE_HOLD_MERGE", "p2p", True, False, False, "OWNER_ONLY", "", "wathet"),
    ("QUEUE_HOLD_MERGE", "group"): CardScopeProjectionRule("QUEUE_HOLD_MERGE", "group", True, True, True, "INITIATOR_ONLY", "", "wathet"),
    ("PERSONAL_PREFERENCES_FORM", "p2p"): CardScopeProjectionRule("PERSONAL_PREFERENCES_FORM", "p2p", True, False, False, "OWNER_ONLY", "", "blue"),
    ("PERSONAL_PREFERENCES_FORM", "group"): CardScopeProjectionRule("PERSONAL_PREFERENCES_FORM", "group", False, True, True, "OWNER_ONLY", "SUPPRESS_OR_P2P_HINT", "blue"),
    ("MORNING_CONTINUITY", "p2p"): CardScopeProjectionRule("MORNING_CONTINUITY", "p2p", True, False, False, "OWNER_ONLY", "", "wathet"),
    ("MORNING_CONTINUITY", "group"): CardScopeProjectionRule("MORNING_CONTINUITY", "group", False, True, True, "OWNER_ONLY", "SUPPRESS_OR_P2P_HINT", "wathet"),
    ("FAULT_RECEIPT_RECALL", "p2p"): CardScopeProjectionRule("FAULT_RECEIPT_RECALL", "p2p", True, False, False, "OWNER_ONLY", "", "orange"),
    ("FAULT_RECEIPT_RECALL", "group"): CardScopeProjectionRule("FAULT_RECEIPT_RECALL", "group", True, True, True, "INITIATOR_ONLY", "", "orange"),
    ("MCP_EFFECT_APPROVAL", "p2p"): CardScopeProjectionRule("MCP_EFFECT_APPROVAL", "p2p", True, False, False, "OWNER_ONLY", "", "wathet"),
    ("MCP_EFFECT_APPROVAL", "group"): CardScopeProjectionRule("MCP_EFFECT_APPROVAL", "group", True, True, True, "INITIATOR_ONLY", "", "wathet"),
}


def resolve_card_scope_rule(card_family: str, chat_type: str) -> CardScopeProjectionRule:
    fam = str(card_family or "MODEL_CLARIFY").strip().upper()
    norm_fam = fam if fam in CARD_FAMILIES else "MODEL_CLARIFY"
    norm_ct = "group" if str(chat_type or "p2p").strip().lower() == "group" else "p2p"
    return CARD_SCOPE_PROJECTION_TABLE[(norm_fam, norm_ct)]


def _contains_private_clue(text: str) -> bool:
    low = str(text or "").casefold()
    return any(marker in low for marker in _PRIVATE_CLUE_MARKERS)


def _sanitize_visible_button_label(raw_label: str, *, fallback: str = "确认选择") -> str:
    cleaned = _INTERNAL_ENUM_RE.sub("", str(raw_label or "")).strip(" ｜|-:：")
    return (cleaned or fallback)[:64]


def _mask_private_text_for_group(text: str, mask_enabled: bool) -> str:
    raw = str(text or "")
    if not mask_enabled or not raw:
        return raw
    kept = [ln for ln in raw.splitlines() if not _contains_private_clue(ln)]
    return "\n".join(kept).strip()


def _filter_headless_options_for_scope(options: list[Any], *, mask_private_clues: bool) -> list[dict[str, Any]]:
    filtered: list[dict[str, Any]] = []
    for opt in options:
        if not isinstance(opt, dict):
            continue
        is_priv = bool(opt.get("is_private_source")) or str(opt.get("scope_kind") or "").upper() == "P2P_PRIVATE"
        if mask_private_clues and (is_priv or _contains_private_clue(str(opt.get("label") or ""))):
            continue
        clone = copy.deepcopy(opt)
        clone["label"] = _sanitize_visible_button_label(str(clone.get("label") or "确认选择"))
        filtered.append(clone)
    return filtered


def _normalize_authorized_actors(
    authorized_actor_open_ids: list[str] | tuple[str, ...] | None,
    headless_request: Mapping[str, Any],
) -> tuple[str, ...]:
    raw_list: list[str] = [str(x).strip() for x in (authorized_actor_open_ids or ()) if str(x).strip()]
    for k in ("authorized_actor_open_ids",):
        vals = headless_request.get(k)
        if isinstance(vals, (list, tuple)):
            raw_list.extend(str(x).strip() for x in vals if str(x).strip())
    for k in ("initiator_open_id", "assignee_open_id", "owner_open_id"):
        v = str(headless_request.get(k) or "").strip()
        if v:
            raw_list.append(v)
    return tuple(dict.fromkeys(raw_list))


def _apply_hig_button_types_and_fence(
    elements: list[dict[str, Any]],
    *,
    authorized_actors: tuple[str, ...],
    actor_fence_mode: str,
) -> list[dict[str, Any]]:
    primary_used = False
    out: list[dict[str, Any]] = []
    for el in elements:
        clone = copy.deepcopy(el)
        primary_used = _normalize_one_element_hig(clone, primary_used, authorized_actors, actor_fence_mode)
        out.append(clone)
    return out


def _normalize_one_element_hig(
    el: dict[str, Any],
    primary_used: bool,
    authorized_actors: tuple[str, ...],
    actor_fence_mode: str,
) -> bool:
    if el.get("tag") == "button":
        return _normalize_button_hig(el, primary_used, authorized_actors, actor_fence_mode)
    if el.get("tag") == "form" and isinstance(el.get("elements"), list):
        for sub in el["elements"]:
            if isinstance(sub, dict) and sub.get("tag") == "button":
                primary_used = _normalize_button_hig(sub, primary_used, authorized_actors, actor_fence_mode)
    return primary_used


def _normalize_button_hig(
    btn: dict[str, Any],
    primary_used: bool,
    authorized_actors: tuple[str, ...],
    actor_fence_mode: str,
) -> bool:
    txt_obj = btn.get("text")
    if isinstance(txt_obj, dict) and isinstance(txt_obj.get("content"), str):
        txt_obj["content"] = _sanitize_visible_button_label(txt_obj["content"])
    cur_type = str(btn.get("type") or "default")
    if cur_type == "primary":
        btn["type"] = "default" if primary_used else "primary"
        primary_used = True
    _stamp_button_actor_fence(btn, authorized_actors, actor_fence_mode)
    return primary_used


def _stamp_button_actor_fence(
    btn: dict[str, Any],
    authorized_actors: tuple[str, ...],
    actor_fence_mode: str,
) -> None:
    behaviors = btn.get("behaviors")
    if not isinstance(behaviors, list):
        return
    for beh in behaviors:
        if isinstance(beh, dict) and isinstance(beh.get("value"), dict):
            beh["value"]["_actor_click_fence"] = actor_fence_mode
            if authorized_actors:
                beh["value"]["_authorized_actor_open_ids"] = list(authorized_actors)


def _build_collapsible_evidence_panel(evidence_text: str) -> dict[str, Any]:
    return {
        "tag": "collapsible_panel",
        "expanded": False,
        "header": {"title": {"tag": "plain_text", "content": "背景参考线索（点击展开）"}},
        "elements": [{"tag": "div", "text": {"tag": "plain_text", "content": evidence_text[:1200]}}],
    }


def _compile_base_schema2_card(
    rule: CardScopeProjectionRule,
    headless_request: Mapping[str, Any],
    *,
    outbox_id: str,
    filtered_options: list[dict[str, Any]],
) -> dict[str, Any]:
    if headless_request.get("schema") == "2.0" and isinstance(headless_request.get("body"), dict):
        return copy.deepcopy(dict(headless_request))
    if headless_request.get("schema") == "XUANWU_UNIFIED_CHOICE_CARD_V1":
        from xcsoa_runtime.channels.feishu.unified_choice_card import encode_feishu_v2_choice_card
        patched_req = copy.deepcopy(dict(headless_request))
        patched_req["options"] = filtered_options
        patched_req["prompt"] = _mask_private_text_for_group(str(patched_req.get("prompt") or ""), rule.mask_private_clues)
        return encode_feishu_v2_choice_card(patched_req, outbox_id=outbox_id)
    return _build_generic_headless_schema2_card(rule, headless_request, outbox_id=outbox_id, options=filtered_options)


def _build_generic_headless_schema2_card(
    rule: CardScopeProjectionRule,
    headless_request: Mapping[str, Any],
    *,
    outbox_id: str,
    options: list[dict[str, Any]],
) -> dict[str, Any]:
    prompt_clean = _mask_private_text_for_group(str(headless_request.get("prompt") or ""), rule.mask_private_clues)
    title_clean = _mask_private_text_for_group(str(headless_request.get("title") or "请确认操作"), rule.mask_private_clues) or "请确认操作"
    elements: list[dict[str, Any]] = [{"tag": "div", "text": {"tag": "plain_text", "content": prompt_clean[:1500]}}]
    for idx, opt in enumerate(options[:5]):
        btn_type = "danger" if opt.get("destructive") else ("primary" if idx == 0 else "default")
        cb_val = {
            "kind": str(headless_request.get("callback_kind") or "XUANWU_UNIFIED_CHOICE"),
            "card_family": rule.card_family,
            "work_id": str(headless_request.get("work_id") or ""),
            "work_revision": int(headless_request.get("work_revision") or 1),
            "outbox_id": outbox_id,
            "option_id": str(opt.get("option_id") or f"OPT:{idx + 1}"),
            "action_hint": str(opt.get("action_hint") or opt.get("option_id") or ""),
        }
        elements.append({
            "tag": "button",
            "text": {"tag": "plain_text", "content": _sanitize_visible_button_label(str(opt.get("label") or f"选项 {idx + 1}"))},
            "type": btn_type,
            "behaviors": [{"type": "callback", "value": cb_val}],
        })
    return {
        "schema": "2.0",
        "header": {"template": rule.header_template, "title": {"tag": "plain_text", "content": title_clean[:80]}},
        "body": {"elements": elements},
    }


def _resolve_single_remote_image_element(el: dict[str, Any], feishu_app_id: str, image_resolver: Any) -> dict[str, Any]:
    url = str(el.get("remote_image_url") or "").strip()
    if not url or not callable(image_resolver):
        return el
    res = image_resolver(url, feishu_app_id=feishu_app_id)
    img_key = res.get("image_key") if isinstance(res, Mapping) else str(res or "")
    if img_key:
        clone = copy.deepcopy(el)
        clone.pop("remote_image_url", None)
        clone["img_key"] = str(img_key)
        return clone
    return el


def _resolve_card_remote_images_if_present(
    elements: list[dict[str, Any]],
    *,
    feishu_app_id: str = "",
    image_resolver: Any = None,
) -> list[dict[str, Any]]:
    if image_resolver is None or not any(isinstance(el, dict) and el.get("remote_image_url") for el in elements):
        return elements
    return [_resolve_single_remote_image_element(el, feishu_app_id, image_resolver) for el in elements]


def _scrub_headless_request_via_declarative_surface(
    rule: CardScopeProjectionRule,
    headless_request: Mapping[str, Any],
) -> dict[str, Any]:
    """Scrub raw UPPER_SNAKE_CASE enums, group private lines, and >28KB secondary folding via SSOT projector."""
    if headless_request.get("schema") == "2.0" and isinstance(headless_request.get("body"), dict):
        return dict(headless_request)
    surface = {"group": "FEISHU_GROUP", "p2p": "FEISHU_P2P"}.get(rule.chat_type, "FEISHU_P2P")
    raw_prompt = str(headless_request.get("prompt") or "")
    raw_bg = str(headless_request.get("background_evidence") or "")
    proj = project_via_declarative_surface(
        surface,
        title=str(headless_request.get("title") or "请确认操作"),
        summary_lines=tuple(raw_prompt.splitlines()) if raw_prompt else (),
        secondary_evidence_lines=tuple(raw_bg.splitlines()) if raw_bg else (),
    )
    cleaned = dict(headless_request)
    cleaned["title"] = str(proj.get("title") or cleaned.get("title") or "请确认操作")
    cleaned["prompt"] = "\n".join(str(x) for x in (proj.get("summary_lines") or ()))
    cleaned["background_evidence"] = "\n".join(str(x) for x in (proj.get("secondary_evidence_lines") or ()))
    return cleaned


def project_headless_card_for_scope(
    card_family: str,
    chat_type: str,
    headless_request: Mapping[str, Any],
    *,
    outbox_id: str = "ob_scoped_v2",
    authorized_actor_open_ids: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Project one headless semantic card request onto `p2p` or `group` via `CARD_SCOPE_PROJECTION_TABLE`."""
    rule = resolve_card_scope_rule(card_family, chat_type)
    if not rule.allowed:
        return {
            "allowed": False,
            "suppressed": True,
            "fallback_mode": rule.fallback_mode,
            "card_family": rule.card_family,
            "chat_type": rule.chat_type,
            "reply_in_thread": rule.reply_in_thread,
            "mask_private_clues": rule.mask_private_clues,
            "actor_click_fence": rule.actor_click_fence,
            "authorized_actor_open_ids": (),
            "card": None,
        }
    clean_req = _scrub_headless_request_via_declarative_surface(rule, headless_request)
    filtered_opts = _filter_headless_options_for_scope(
        list(clean_req.get("options") or ()), mask_private_clues=rule.mask_private_clues,
    )
    auth_actors = _normalize_authorized_actors(authorized_actor_open_ids, clean_req)
    card = _compile_base_schema2_card(rule, clean_req, outbox_id=outbox_id, filtered_options=filtered_opts)
    body_els = list(((card.get("body") or {}).get("elements")) or ())
    bg_ev = _mask_private_text_for_group(str(clean_req.get("background_evidence") or ""), rule.mask_private_clues)
    if bg_ev:
        body_els.append(_build_collapsible_evidence_panel(bg_ev))
    body_els = _resolve_card_remote_images_if_present(
        body_els,
        feishu_app_id=str(clean_req.get("feishu_app_id") or ""),
        image_resolver=clean_req.get("image_resolver"),
    )
    card["body"] = {"elements": _apply_hig_button_types_and_fence(body_els, authorized_actors=auth_actors, actor_fence_mode=rule.actor_click_fence)}
    return {
        "allowed": True,
        "suppressed": False,
        "fallback_mode": "",
        "card_family": rule.card_family,
        "chat_type": rule.chat_type,
        "reply_in_thread": rule.reply_in_thread,
        "mask_private_clues": rule.mask_private_clues,
        "actor_click_fence": rule.actor_click_fence,
        "authorized_actor_open_ids": auth_actors,
        "card": card,
    }


def _collect_allowed_actors_from_callback_and_work(action_val: Mapping[str, Any], work: Mapping[str, Any] | None) -> set[str]:
    allowed: set[str] = set()
    for src in (action_val, work if isinstance(work, Mapping) else {}):
        vals = src.get("_authorized_actor_open_ids") or src.get("_card_authorized_actor_open_ids")
        if isinstance(vals, (list, tuple, set)):
            allowed.update(str(x).strip() for x in vals if str(x).strip())
        for k in ("initiator_open_id", "assignee_open_id", "owner_open_id"):
            v = str(src.get(k) or "").strip()
            if v:
                allowed.add(v)
    return allowed


def verify_card_callback_actor_fence(
    callback_frame: Mapping[str, Any],
    work: Mapping[str, Any] | None = None,
    *,
    chat_type: str = "group",
) -> dict[str, Any]:
    """Enforce group bystander click fence: unauthorized clicks return polite info toast with 0 Work mutations."""
    ev = callback_frame.get("event") if isinstance(callback_frame.get("event"), Mapping) else callback_frame
    op_obj = ev.get("operator") if isinstance(ev.get("operator"), Mapping) else {}
    operator_id = str(op_obj.get("open_id") or ev.get("open_id") or callback_frame.get("operator_open_id") or "").strip()
    act = ev.get("action") if isinstance(ev.get("action"), Mapping) else {}
    action_val = act.get("value") if isinstance(act.get("value"), Mapping) else (callback_frame.get("action_val") or {})
    allowed = _collect_allowed_actors_from_callback_and_work(action_val, work)
    norm_ct = "group" if str(chat_type or "group").strip().lower() == "group" else "p2p"
    if norm_ct == "group" and allowed and operator_id not in allowed:
        return {
            "allowed": False,
            "reason": "BYSTANDER_CLICK_BLOCKED",
            "operator_open_id": operator_id,
            "authorized_actor_open_ids": sorted(allowed),
            "toast": {"type": "info", "content": "该确认卡片仅限发起人或指定责任人点击操作，当前工单状态保持不变。"},
        }
    return {"allowed": True, "reason": "AUTHORIZED_ACTOR", "operator_open_id": operator_id}


def _maybe_stamp_scoped_card_for_actor(
    actor: Any,
    card: dict[str, Any],
    *,
    card_family: str,
    nonce: str,
    authorized_actors: tuple[str, ...],
) -> dict[str, Any]:
    data_root = getattr(actor, "workspace", None) or getattr(getattr(actor, "host", None), "data_root", None)
    if data_root is None:
        return card
    from xcsoa_runtime.channels.feishu.card_signing_helper import stamp_outbound_card_actions
    return stamp_outbound_card_actions(
        card,
        data_root=data_root,
        wid=f"scoped:{nonce[:16]}",
        card_kind=card_family,
        authorized_actors=authorized_actors,
    )


def project_and_send_scoped_interactive_card(
    actor: Any,
    binding: Any,
    ctx: Any,
    card_or_request: Mapping[str, Any],
    nonce: str,
    *,
    card_family: str = "PERSONAL_PREFERENCES_FORM",
    authorized_actor_open_ids: list[str] | tuple[str, ...] | None = None,
) -> bool:
    """Unified scoped sender replacing private-only `_send_p2p_interactive_card_reply`."""
    chat_type = str((getattr(actor, "target", None) or {}).get("kind") or getattr(ctx, "chat_type", None) or "p2p").strip().lower()
    projected = project_headless_card_for_scope(
        card_family, chat_type, card_or_request, outbox_id=f"ob_{nonce[:16]}", authorized_actor_open_ids=authorized_actor_open_ids,
    )
    if not projected["allowed"] or not isinstance(projected["card"], dict):
        return False
    reply_sender = getattr(getattr(actor, "host", None), "reply_sender", None)
    if reply_sender is None or not hasattr(reply_sender, "_prepared_request"):
        return False
    stamped = _maybe_stamp_scoped_card_for_actor(
        actor, projected["card"], card_family=card_family, nonce=nonce,
        authorized_actors=tuple(projected.get("authorized_actor_open_ids") or ()),
    )
    return _deliver_projected_card_http(reply_sender, binding, ctx, stamped, projected["reply_in_thread"], nonce)


def _deliver_projected_card_http(reply_sender: Any, binding: Any, ctx: Any, card: dict[str, Any], reply_in_thread: bool, nonce: str) -> bool:
    try:
        target = binding.runtime.authority.registered_reply_target(ctx)
        if hasattr(reply_sender, "prepare"):
            reply_sender.prepare(timeout=5)
        req_body = {
            "msg_type": "interactive",
            "content": json.dumps(card, ensure_ascii=False),
            "reply_in_thread": bool(reply_in_thread),
            "uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, f"scoped_card:{nonce}")),
        }
        reply_sender._prepared_request(
            operation="MESSAGE_REPLY",
            request={"message_id": target.reply_to_message_id, "body": req_body},
            admit=lambda: True,
            timeout=10,
        )
        return True
    except Exception:
        return False


_GROUP_INLINE_SECRET_RE = re.compile(
    r"(?:/Users/[^\s\"'`,;)]+|C:\\Users\\[^\s\"'`,;)]+|"
    r"PersonVault[^\s\"'`,;)]*|MEMORY\.md|STYLE\.md|"
    r"app_secret[^\s\"'`,;)]*|_seal_key[^\s\"'`,;)]*)",
    re.IGNORECASE,
)


def _redact_inline_private_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return _GROUP_INLINE_SECRET_RE.sub("[REDACTED]", obj)
    if isinstance(obj, list):
        return [_redact_inline_private_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _redact_inline_private_obj(v) for k, v in obj.items()}
    return obj


def _format_fault_token_summary(tokens: Mapping[str, Any] | None) -> str:
    t = tokens if isinstance(tokens, Mapping) else {}
    return (
        f"prompt={int(t.get('prompt_tokens') or 0)} / "
        f"completion={int(t.get('completion_tokens') or 0)} / "
        f"cached={int(t.get('cached_prompt_tokens') or 0)} "
        f"(calls={int(t.get('model_calls_count') or 0)})"
    )


def build_fault_receipt_recall_request(
    receipt: Mapping[str, Any],
    *,
    initiator_open_id: str = "",
    owner_open_id: str = "",
) -> dict[str, Any]:
    """Build one headless `FAULT_RECEIPT_RECALL` skeleton reusable across p2p and group surfaces."""
    rid = str(receipt.get("receipt_id") or "FLT1")
    fcode = str(receipt.get("fault_code") or "UNKNOWN_FAULT")
    tool = str(receipt.get("tool_name") or receipt.get("plugin_id") or "external")
    mid = str(receipt.get("message_id") or "")
    wid = str(receipt.get("work_id") or "")
    step = int(receipt.get("step_seq") or 0)
    tok_line = _format_fault_token_summary(receipt.get("turn_tokens_so_far"))
    prompt = "\n".join([
        f"故障回执：{rid}（主内核完好，异常已隔离）",
        f"触发消息：{mid}",
        f"工单与步骤：{wid} / Step {step}",
        f"关联工具：{tool}",
        f"违约码：{fcode}",
        f"已消耗 Token：{tok_line}",
    ])
    stderr_tail = str(receipt.get("stderr_tail_utf8") or "")
    repair = str(receipt.get("vibe_coding_repair_prompt") or "")
    evidence = "\n".join(x for x in (stderr_tail, repair) if x)
    return {
        "card_family": "FAULT_RECEIPT_RECALL",
        "work_id": wid,
        "work_revision": int(receipt.get("work_revision") or 1),
        "title": f"故障诊断回执 {rid}",
        "prompt": prompt,
        "background_evidence": evidence,
        "initiator_open_id": str(initiator_open_id or ""),
        "owner_open_id": str(owner_open_id or ""),
        "callback_kind": "XUANWU_FAULT_RECEIPT_ACTION",
        "options": [
            {"option_id": f"VIEW_FAULT:{rid}", "label": "查看诊断详情", "action_hint": f"VIEW_FAULT:{rid}"},
            {"option_id": f"RETRY_FAULT:{rid}", "label": "重试该步骤", "action_hint": f"RETRY_FAULT:{rid}"},
        ],
    }


def project_fault_receipt_card_for_scope(
    receipt: Mapping[str, Any],
    chat_type: str,
    *,
    initiator_open_id: str = "",
    owner_open_id: str = "",
    outbox_id: str = "ob_flt_v2",
) -> dict[str, Any]:
    """Project `FaultReceiptV1` onto p2p (full diagnostics) or group (thread + 0B private leak + fence)."""
    is_group = str(chat_type or "").strip().lower() == "group"
    eff_owner = "" if (is_group and initiator_open_id) else owner_open_id
    req = build_fault_receipt_recall_request(receipt, initiator_open_id=initiator_open_id, owner_open_id=eff_owner)
    actors = (initiator_open_id,) if (is_group and initiator_open_id) else None
    projected = project_headless_card_for_scope(
        "FAULT_RECEIPT_RECALL",
        chat_type,
        req,
        outbox_id=outbox_id,
        authorized_actor_open_ids=actors,
    )
    if projected.get("mask_private_clues") and isinstance(projected.get("card"), dict):
        projected["card"] = _redact_inline_private_obj(projected["card"])
    return projected


def build_mcp_effect_approval_request(
    proposal: Mapping[str, Any],
    *,
    work_id: str = "",
    work_revision: int = 1,
    initiator_open_id: str = "",
) -> dict[str, Any]:
    """Build a `MCP_EFFECT_APPROVAL` headless request reusing `XUANWU_UNIFIED_CHOICE_CARD_V1`."""
    plugin_id = str(proposal.get("plugin_id") or "mcp")
    tool_name = str(proposal.get("tool_name") or "action")
    summary = str(proposal.get("summary") or f"外部插件 {plugin_id} 请求执行 {tool_name}")
    pid = str(proposal.get("proposal_id") or uuid.uuid4().hex[:12])
    return {
        "schema": "XUANWU_UNIFIED_CHOICE_CARD_V1",
        "stage": "MODEL_CLARIFY",
        "card_family": "MCP_EFFECT_APPROVAL",
        "work_id": str(work_id or "work-mcp"),
        "work_revision": max(1, int(work_revision or 1)),
        "title": f"确认外部插件操作：{plugin_id}",
        "prompt": summary[:1200],
        "initiator_open_id": str(initiator_open_id or ""),
        "options": [
            {"option_id": f"APPROVE_MCP:{pid}", "label": "确认执行", "action_hint": f"APPROVE_MCP:{pid}"},
            {"option_id": f"REJECT_MCP:{pid}", "label": "取消操作", "action_hint": f"REJECT_MCP:{pid}"},
        ],
    }


def project_via_declarative_surface(
    surface: str,
    *,
    title: str,
    summary_lines: tuple[str, ...] = (),
    secondary_evidence_lines: tuple[str, ...] = (),
    actions: tuple[Mapping[str, Any], ...] = (),
    verdict_code: str = "",
) -> dict[str, Any]:
    """Compatibility delegation facade pointing to SSOT `surfaces/declarative_projector.py`."""
    from xcsoa_runtime.surfaces.declarative_projector import SurfaceCardPayload, project_surface_card_payload

    payload = SurfaceCardPayload(
        title=title,
        summary_lines=tuple(summary_lines),
        secondary_evidence_lines=tuple(secondary_evidence_lines),
        actions=tuple(actions),
        verdict_code=verdict_code,
    )
    return project_surface_card_payload(surface, payload)
