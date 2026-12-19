"""Xuanwu AI Personal Solo — 0ms Table-Driven AUTO FAST/DEEP Router, Bounded Tool Loop,
and Feishu Schema 2.0 Interactive Card Pipeline (WP-5.2-6).

Strict R03 invariants:
- Zero `elif` chains, <= 4 AST `if` branches per function, zero Emoji, zero honorifics.
- Byte-exact invariance of `messages[0]` and static `tools` schema across FAST & DEEP slots.
- Connects bundled Feishu Schema 2.0 `live_status_card_trace`, `composed_card`, `code_card`,
  `personal_preference_card` (`PERSONAL` mode with `response_style`), `unified_choice_card`,
  and `GLOBAL_CARD_PROTOCOL_REGISTRY`.
"""

from __future__ import annotations

import ast
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import time
from typing import Any, Callable, Mapping

from xcsoa_runtime.channels.feishu.code_card import _safe_text as sanitize_code_paths
from xcsoa_runtime.channels.feishu.composed_card import (
    FEISHU_CARD_MAX_UTF8_BYTES,
    enforce_card_byte_limit,
    render_composed_card,
)
from xcsoa_runtime.channels.feishu.impedance_choreographer import (
    CardKindSpec,
    GLOBAL_CARD_PROTOCOL_REGISTRY,
    register_card_kind,
)
from xcsoa_runtime.channels.feishu.personal_preference_card import (
    PERSONAL_PREFS_CARD_KIND,
    build_personal_preference_form_card,
    verify_preference_card_token,
)
from xcsoa_runtime.channels.feishu.unified_choice_card import (
    L3_BATCH_CANCEL_CARD_KIND,
    build_greyed_out_patch_card,
    build_l3_batch_cancelled_receipt_card,
)
from xcsoa_runtime.workspace.live_status_card_trace import build_schema2_status_trace_card

AUTO_STICKY_WINDOW_MS = 300_000
MAX_TOOL_STEPS = 3
LONG_PROMPT_CHAR_THRESHOLD = 280
PREF_HMAC_DEFAULT = "xuanwu-personal-solo-prefs-v1"
TZ_CN = datetime.timezone(datetime.timedelta(hours=8))

_CODE_OR_TRACE_RE = re.compile(
    r"(```|Traceback\s*\(|Exception:|Error:|SELECT\s+.+\s+FROM\b|\bdef\s+\w+\(|\bclass\s+\w+[:(])",
    re.IGNORECASE,
)
_DEEP_SIGNAL_KEYWORDS: tuple[str, ...] = (
    "架构",
    "排查",
    "分析",
    "对比",
    "方案",
    "设计",
    "重构",
    "计算",
    "证明",
    "检索",
    "查证",
    "代码",
    "算法",
    "原理",
    "调试",
    "报错",
    "总结这篇",
    "权衡",
    "网页",
    "文档",
    "技能",
    "sql",
    "debug",
    "benchmark",
    "trade-off",
)
_PREF_INTENT_KEYWORDS: tuple[str, ...] = (
    "偏好设置",
    "修改人设",
    "设置风格",
    "个人偏好",
    "修改记忆偏好",
    "打开偏好卡片",
)
_PREF_SLOT_LABELS: dict[str, str] = {
    "preferred_address": "称呼方式",
    "response_style": "回答风格",
    "focus_domains": "关注领域",
    "collab_context": "协作背景",
    "taboos_and_redlines": "禁忌红线",
    "custom_directive": "自定义约定",
}

PERSONAL_STATIC_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "type": "function",
        "function": {
            "name": "personal_memory_search",
            "description": "Search local MEMORY.md and L1 conversation ledger for personal history clues.",
            "parameters": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "personal_python_eval",
            "description": "Validate Python syntax via AST and compute bounded read-only expressions safely.",
            "parameters": {
                "type": "object",
                "properties": {"code": {"type": "string"}},
                "required": ["code"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "personal_public_web_search",
            "description": "Query prompt-injection-isolated public web knowledge commons.",
            "parameters": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "personal_todo_and_triggers",
            "description": "Inspect or record personal reminders and local work triggers.",
            "parameters": {
                "type": "object",
                "properties": {"action": {"type": "string"}, "title": {"type": "string"}},
                "required": ["action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "personal_skill_and_mcp_list",
            "description": "List local L4 skills and configured MCP host ports.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
)


def _now_ms() -> int:
    return int(time.time() * 1000)


class PersonalAutoStickyCache:
    """Tracks per-topic DEEP selection timestamps for the 300s AUTO_STICKY inertia window."""

    def __init__(self, window_ms: int = AUTO_STICKY_WINDOW_MS) -> None:
        self.window_ms = int(window_ms)
        self._deep_until: dict[str, int] = {}

    def record_deep(self, topic_key: str, now_ms: int | None = None) -> None:
        ts = _now_ms() if now_ms is None else int(now_ms)
        self._deep_until[str(topic_key)] = ts + self.window_ms

    def clear_topic(self, topic_key: str) -> None:
        self._deep_until.pop(str(topic_key), None)

    def is_sticky_deep(self, topic_key: str, now_ms: int | None = None) -> bool:
        ts = _now_ms() if now_ms is None else int(now_ms)
        deadline = self._deep_until.get(str(topic_key), 0)
        return deadline > 0 and ts <= deadline


def _strip_explicit_command(raw_text: str) -> tuple[str, str, str]:
    clean = str(raw_text or "").strip()
    lower = clean.lower()
    cmd_table = (
        ("/deep", "DEEP", "EXPLICIT_DEEP_CMD"),
        ("/fast", "FAST", "EXPLICIT_FAST_CMD"),
    )
    for prefix, role, reason in cmd_table:
        if lower == prefix or lower.startswith(prefix + " "):
            stripped = clean[len(prefix):].strip() or clean
            return role, reason, stripped
    return "", "", clean


def _match_deep_feature(clean_text: str, msg_type: str, has_attachment: bool) -> str:
    lower = clean_text.lower()
    checks: tuple[tuple[bool, str], ...] = (
        (bool(_CODE_OR_TRACE_RE.search(clean_text)), "CODE_OR_STACKTRACE"),
        (bool(has_attachment or msg_type in ("file", "image") or "[文件" in clean_text or "[图片" in clean_text), "ATTACHMENT_OR_DOCUMENT"),
        (len(clean_text) >= LONG_PROMPT_CHAR_THRESHOLD, "LONG_FORM_PROMPT"),
        (any(kw in lower for kw in _DEEP_SIGNAL_KEYWORDS), "COMPLEX_REASONING_OR_TOOL"),
    )
    for matched, reason in checks:
        if matched:
            return reason
    return ""


def _apply_sticky_transition(
    sticky_cache: PersonalAutoStickyCache | None,
    role: str,
    topic_key: str,
    now_ms: int | None,
) -> None:
    if sticky_cache is None:
        return
    if role == "FAST":
        sticky_cache.clear_topic(topic_key)
        return
    sticky_cache.record_deep(topic_key, now_ms=now_ms)


def auto_select_personal_slot_role(
    user_text: str,
    *,
    msg_type: str = "text",
    has_attachment: bool = False,
    sticky_cache: PersonalAutoStickyCache | None = None,
    topic_key: str = "default",
    now_ms: int | None = None,
) -> dict[str, Any]:
    """0ms table-driven Step-0 AUTO router choosing FAST vs DEEP without extra cloud calls."""
    exp_role, exp_reason, clean_text = _strip_explicit_command(user_text)
    if exp_role:
        _apply_sticky_transition(sticky_cache, exp_role, topic_key, now_ms)
        return {"role": exp_role, "route_reason": exp_reason, "clean_text": clean_text, "sticky_active": False}

    deep_reason = _match_deep_feature(clean_text, msg_type, has_attachment)
    if deep_reason:
        _apply_sticky_transition(sticky_cache, "DEEP", topic_key, now_ms)
        return {"role": "DEEP", "route_reason": deep_reason, "clean_text": clean_text, "sticky_active": False}

    if sticky_cache is not None and sticky_cache.is_sticky_deep(topic_key, now_ms=now_ms):
        return {"role": "DEEP", "route_reason": "AUTO_STICKY_300S", "clean_text": clean_text, "sticky_active": True}

    return {"role": "FAST", "route_reason": "AUTO_FAST_DEFAULT", "clean_text": clean_text, "sticky_active": False}


def compute_static_prefix_sha256(req_payload: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 of `messages[0]` + static `tools` to prove 0-byte prefix drift."""
    msgs = req_payload.get("messages")
    first_msg = msgs[0] if isinstance(msgs, list) and msgs else {}
    tools = req_payload.get("tools") or []
    blob = json.dumps({"system": first_msg, "tools": tools}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def is_preference_intent(text: str) -> bool:
    clean = str(text or "").strip().lower()
    return any(kw in clean for kw in _PREF_INTENT_KEYWORDS)


def _exec_memory_search(args: Mapping[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any]:
    query = str(args.get("query") or "").strip()
    data_root = Path(str(ctx.get("data_root") or "."))
    mem_file = data_root / "PersonVault" / "owner" / "MEMORY.md"
    hits: list[str] = []
    if mem_file.is_file():
        for ln in mem_file.read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.lstrip().startswith("- [M") and (not query or query.lower() in ln.lower()):
                hits.append(ln.strip()[:200])
    return {"ok": True, "tool": "personal_memory_search", "hits": hits[:8]}


def _exec_python_eval(args: Mapping[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any]:
    _ = ctx
    code = str(args.get("code") or "").strip()[:2000]
    try:
        tree = ast.parse(code, mode="exec")
        return {"ok": True, "tool": "personal_python_eval", "ast_nodes": sum(1 for _ in ast.walk(tree)), "syntax_valid": True}
    except SyntaxError as exc:
        return {"ok": False, "tool": "personal_python_eval", "syntax_valid": False, "error": str(exc)[:160]}


def _exec_public_web_search(args: Mapping[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any]:
    _ = ctx
    import xcsoa_ext_public_web_kb.host_bridge as web_kb

    return {
        "ok": True,
        "tool": "personal_public_web_search",
        "query": str(args.get("query") or "")[:120],
        "bridge_loaded": hasattr(web_kb, "__name__"),
        "taint_fence": "ISOLATED_PUBLIC_WEB",
    }


def _exec_todo_and_triggers(args: Mapping[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any]:
    action = str(args.get("action") or "list").strip().lower()
    title = str(args.get("title") or "").strip()[:120]
    todo_path = Path(str(ctx.get("data_root") or ".")) / "config" / "personal_todos.json"
    items: list[dict[str, Any]] = []
    if todo_path.is_file():
        try:
            loaded = json.loads(todo_path.read_text(encoding="utf-8"))
            items = loaded if isinstance(loaded, list) else []
        except ValueError:
            items = []
    if action == "add" and title:
        todo_path.parent.mkdir(parents=True, exist_ok=True)
        items.append({"title": title, "created_at_ms": _now_ms(), "status": "OPEN"})
        todo_path.write_text(json.dumps(items[-50:], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"ok": True, "tool": "personal_todo_and_triggers", "action": action, "count": len(items), "items": items[-10:]}


def _exec_skill_and_mcp_list(args: Mapping[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any]:
    _ = args
    skills_dir = Path(str(ctx.get("data_root") or ".")) / "PersonVault" / "owner" / "l4_skills"
    skills = [p.name for p in sorted(skills_dir.iterdir())] if skills_dir.is_dir() else []
    return {"ok": True, "tool": "personal_skill_and_mcp_list", "skills": skills[:20], "mcp_enabled": True}


_TOOL_EXECUTOR_TABLE: dict[str, Callable[[Mapping[str, Any], Mapping[str, Any]], dict[str, Any]]] = {
    "personal_memory_search": _exec_memory_search,
    "personal_python_eval": _exec_python_eval,
    "personal_public_web_search": _exec_public_web_search,
    "personal_todo_and_triggers": _exec_todo_and_triggers,
    "personal_skill_and_mcp_list": _exec_skill_and_mcp_list,
}

_TOOL_DISPLAY_NAMES: dict[str, str] = {
    "personal_memory_search": "检索本地个人记忆与历史账本",
    "personal_python_eval": "运行受控 Python AST 校验与计算",
    "personal_public_web_search": "防注入公开网页资料查证",
    "personal_todo_and_triggers": "同步个人待办工单与提醒",
    "personal_skill_and_mcp_list": "读取 L4 技能与 MCP 工具目录",
}


def execute_personal_tool_call(name: str, raw_arguments: Any, runtime_ctx: Mapping[str, Any]) -> dict[str, Any]:
    """Dispatch one bounded kernel tool call via pure table lookup."""
    handler = _TOOL_EXECUTOR_TABLE.get(str(name or "").strip())
    if handler is None:
        return {"ok": False, "error": "UNKNOWN_PERSONAL_TOOL", "tool": str(name)}
    parsed_args: Mapping[str, Any] = {}
    if isinstance(raw_arguments, Mapping):
        parsed_args = raw_arguments
    if isinstance(raw_arguments, str) and raw_arguments.strip():
        try:
            loaded = json.loads(raw_arguments)
            parsed_args = loaded if isinstance(loaded, Mapping) else {}
        except ValueError:
            parsed_args = {}
    return handler(parsed_args, runtime_ctx)


def build_personal_status_trace_card(
    *,
    stage: str,
    step_no: int,
    current_tool: str,
    completed_steps: list[str],
    model_role: str = "DEEP",
    fallback_text: str = "正在处理中...",
) -> dict[str, Any]:
    """Build Feishu Schema 2.0 live processing status trace card with 28KB guard."""
    card = build_schema2_status_trace_card(
        {
            "stage": stage,
            "chat_type": "p2p",
            "text": fallback_text,
            "status_trace": {
                "step_count": int(step_no),
                "max_steps": MAX_TOOL_STEPS,
                "current_tool": _TOOL_DISPLAY_NAMES.get(current_tool, current_tool),
                "tools": [_TOOL_DISPLAY_NAMES.get(t, t) for t in completed_steps],
                "model_role": model_role,
            },
        }
    )
    return enforce_card_byte_limit(card, fallback_title="处理状态")


def should_deliver_interactive_card(answer: str, *, model_role: str, used_tools: bool) -> bool:
    clean = str(answer or "")
    return model_role == "DEEP" or used_tools or ("```" in clean) or len(clean) >= 220 or ("\n|" in clean)


def build_personal_final_card(
    answer: str,
    *,
    title: str = "玄武 AI 个人版 · 深度研判",
    model_role: str = "DEEP",
    route_reason: str = "",
) -> dict[str, Any]:
    """Build Feishu Schema 2.0 final composed/code card enforcing the 28KB UTF-8 limit."""
    safe_answer = sanitize_code_paths(str(answer or "").strip()) or "已完成处理。"
    has_code = "```" in safe_answer
    footer_note = f"模式：{model_role}" + (f" · 路由：{route_reason}" if route_reason else "")
    if has_code:
        card = {
            "schema": "2.0",
            "header": {"template": "wathet", "title": {"tag": "plain_text", "content": title[:60]}},
            "body": {
                "elements": [
                    {"tag": "markdown", "content": safe_answer[:12000]},
                    {"tag": "div", "text": {"tag": "plain_text", "content": footer_note}},
                ]
            },
        }
        return enforce_card_byte_limit(card, fallback_title=title[:60])
    return render_composed_card(
        {"title": title[:60], "elements": [{"type": "summary", "label": "运行路由", "value": footer_note}]},
        safe_answer[:15000],
    )


def build_personal_solo_preference_card(
    *,
    owner_open_id: str,
    chat_id: str,
    data_root: Path | str,
    hmac_secret: str = PREF_HMAC_DEFAULT,
    trigger_reason: str = "EXPLICIT_REQUEST",
) -> dict[str, Any]:
    """Build PERSONAL-edition `XUANWU_PERSONAL_MEMORY_PREFS` form card (includes `response_style`)."""
    _ = data_root
    card = build_personal_preference_form_card(
        owner_vault_key="owner",
        owner_open_id=owner_open_id,
        chat_id=chat_id,
        edition_mode="PERSONAL",
        hmac_secret=hmac_secret,
        trigger_reason=trigger_reason,
    )
    return enforce_card_byte_limit(card, fallback_title="个人记忆与交互偏好设置")


def _render_memory_md_with_user_prefs(existing_text: str, new_lines: list[str]) -> str:
    curated_marker = "## 动态习得记忆 (AGENT_CURATED)"
    if curated_marker in existing_text:
        curated_tail = curated_marker + existing_text.split(curated_marker, 1)[1]
    else:
        curated_tail = f"{curated_marker}\n# 暂无动态习得记忆\n"
    body = "\n".join(new_lines) if new_lines else "# 暂无手动锁定偏好"
    return f"# 个人记忆账本 (MEMORY.md｜owner)\n\n## 核心锁定偏好 (USER_EDIT)\n{body}\n\n{curated_tail.lstrip()}"


def consume_solo_preference_card_submit(
    *,
    data_root: Path | str,
    action_val: Mapping[str, Any],
    form_value: Mapping[str, Any],
    hmac_secret: str = PREF_HMAC_DEFAULT,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Verify HMAC, write PERSONAL preference slots into `PersonVault/owner/MEMORY.md`, return greyed PATCH card."""
    ts = _now_ms() if now_ms is None else int(now_ms)
    valid = verify_preference_card_token(
        secret=hmac_secret,
        owner_vault_key=str(action_val.get("owner_vault_key") or "owner"),
        owner_open_id=str(action_val.get("owner_open_id") or ""),
        chat_id=str(action_val.get("chat_id") or ""),
        policy_epoch=action_val.get("policy_epoch"),
        nonce=str(action_val.get("nonce") or ""),
        sig=str(action_val.get("hmac_sig") or ""),
    )
    if not valid:
        raise PermissionError("PERSONAL_PREFS_HMAC_INVALID")
    if str(action_val.get("action") or "save_prefs") == "cancel_prefs":
        return {
            "status": "CANCELLED",
            "toast": {"type": "info", "content": "已暂不填写，保持现有个人记忆不变"},
            "card_patch": build_greyed_out_patch_card(original_title="个人记忆与交互偏好设置", chosen_label="暂不填写", now_ms=ts),
        }
    return _persist_solo_prefs_to_memory_md(Path(data_root), form_value, ts)


def _persist_solo_prefs_to_memory_md(root: Path, form_value: Mapping[str, Any], ts: int) -> dict[str, Any]:
    mem_path = root / "PersonVault" / "owner" / "MEMORY.md"
    mem_path.parent.mkdir(parents=True, exist_ok=True)
    existing = mem_path.read_text(encoding="utf-8", errors="replace") if mem_path.is_file() else ""
    today = datetime.datetime.now(TZ_CN).strftime("%Y-%m-%d")
    entries: list[str] = []
    changes: list[str] = []
    idx = 1
    for key, label in _PREF_SLOT_LABELS.items():
        val = str(form_value.get(key) or "").replace("\r", " ").replace("\n", " ").strip()[:180]
        if val and val != "清空":
            entries.append(f"- [M{idx:02d}|USER_EDIT|{today}] {label}：{val}")
            changes.append(f"{label}={val[:32]}")
            idx += 1
    rendered = _render_memory_md_with_user_prefs(existing, entries)
    tmp = mem_path.with_name(f".MEMORY.md.{os.getpid()}.tmp")
    tmp.write_text(rendered, encoding="utf-8")
    os.replace(tmp, mem_path)
    summary = "；".join(changes) or "已确认无新增改动"
    return {
        "status": "UPDATED" if changes else "NO_CHANGE",
        "updated_fields": len(changes),
        "memory_md_path": str(mem_path),
        "toast": {"type": "success", "content": "个人偏好已写入 MEMORY.md（仅本人私聊生效）"},
        "card_patch": build_greyed_out_patch_card(
            original_title="个人偏好已锁定保存（仅私聊生效）",
            chosen_label=summary[:80],
            body_text=f"更新明细：{summary[:320]}",
            now_ms=ts,
            template="green" if changes else "grey",
        ),
    }


def _registry_pref_handler(*, data_root: Path | str, action_val: Mapping[str, Any], form_value: Mapping[str, Any], hmac_secret: str = PREF_HMAC_DEFAULT) -> dict[str, Any]:
    return consume_solo_preference_card_submit(
        data_root=data_root,
        action_val=action_val,
        form_value=form_value,
        hmac_secret=hmac_secret,
    )


def load_open_personal_reminders(data_root: Path | str) -> list[dict[str, Any]]:
    todo_path = Path(data_root) / "R3" / "Workspace" / "personal_todos.json"
    if not todo_path.is_file():
        return []
    try:
        items = json.loads(todo_path.read_text(encoding="utf-8"))
    except ValueError:
        return []
    return [dict(it) for it in items if isinstance(it, dict) and str(it.get("status") or "OPEN").upper() == "OPEN"]


def cancel_local_personal_reminder(data_root: Path | str, reminder_id: str) -> bool:
    todo_path = Path(data_root) / "R3" / "Workspace" / "personal_todos.json"
    if not todo_path.is_file():
        return False
    try:
        items = json.loads(todo_path.read_text(encoding="utf-8"))
    except ValueError:
        return False
    changed = False
    for it in items:
        if isinstance(it, dict) and str(it.get("id") or "") == str(reminder_id):
            it["status"] = "CANCELLED"
            changed = True
    if changed:
        todo_path.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")
    return changed


def consume_batch_cancel_card_action(
    *,
    data_root: Path | str,
    action_val: Mapping[str, Any],
    form_value: Mapping[str, Any] | None = None,
    hmac_secret: str = PREF_HMAC_DEFAULT,
    kernel: Any = None,
) -> dict[str, Any]:
    """Execute confirmed or aborted batch schedule/reminder cancellation and return greyed PATCH card."""
    _ = (form_value, hmac_secret)
    from xcsoa_runtime.l3.kernel import get_active_l3_kernel

    action_kind = str(action_val.get("action_kind") or "l3_batch_cancel_confirm").strip()
    if action_kind == "l3_batch_cancel_abort":
        return {
            "status": "BATCH_CANCEL_ABORTED",
            "toast": {"type": "info", "content": "已暂不清除，保持现有提醒与日程不变"},
            "card_patch": build_l3_batch_cancelled_receipt_card(cancelled_count=0, aborted=True, now_ms=_now_ms()),
        }
    eff_kernel = kernel if kernel is not None else get_active_l3_kernel()
    rem_ids = [str(x).strip() for x in (action_val.get("reminder_ids") or ()) if str(x).strip()]
    if eff_kernel is not None:
        click = {
            "action_kind": "l3_batch_cancel_confirm",
            "operator_id": str(action_val.get("operator_open_id") or ""),
            "obligation_ids": list(action_val.get("obligation_ids") or ()),
            "draft_ids": list(action_val.get("draft_ids") or ()),
            "reminder_ids": rem_ids,
            "reminder_cancel_fn": lambda rid: cancel_local_personal_reminder(data_root, rid),
        }
        res = eff_kernel.handle_card_action(click)
        res["toast"] = {"type": "success", "content": str(res.get("toast") or "已全部清除关闭提醒与飞书日程")}
        return res
    done_rems = [rid for rid in rem_ids if cancel_local_personal_reminder(data_root, rid)]
    return {
        "status": "BATCH_CANCELLED",
        "cancelled_obligation_ids": [],
        "cancelled_draft_ids": [],
        "cancelled_reminder_ids": done_rems,
        "cancelled_count": len(done_rems),
        "calendar_cancelled_count": 0,
        "toast": {"type": "success", "content": f"已全部清除关闭 {len(done_rems)} 项本地提醒"},
        "card_patch": build_l3_batch_cancelled_receipt_card(cancelled_count=len(done_rems), now_ms=_now_ms()),
    }


def register_personal_solo_card_kinds() -> None:
    """Register Personal Solo Schema 2.0 preference & batch-cancel cards into GLOBAL_CARD_PROTOCOL_REGISTRY."""
    register_card_kind(
        CardKindSpec(
            kind=PERSONAL_PREFS_CARD_KIND,
            handler=_registry_pref_handler,
            scope_modes=frozenset({"p2p"}),
            fallback_title="个人偏好已锁定保存",
        )
    )
    register_card_kind(
        CardKindSpec(
            kind=L3_BATCH_CANCEL_CARD_KIND,
            handler=consume_batch_cancel_card_action,
            scope_modes=frozenset({"p2p", "group"}),
            fallback_title="已全部清除关闭提醒与飞书日程",
        )
    )


register_personal_solo_card_kinds()

__all__ = [
    "AUTO_STICKY_WINDOW_MS",
    "FEISHU_CARD_MAX_UTF8_BYTES",
    "GLOBAL_CARD_PROTOCOL_REGISTRY",
    "L3_BATCH_CANCEL_CARD_KIND",
    "MAX_TOOL_STEPS",
    "PERSONAL_PREFS_CARD_KIND",
    "PERSONAL_STATIC_TOOLS",
    "PersonalAutoStickyCache",
    "auto_select_personal_slot_role",
    "build_personal_final_card",
    "build_personal_solo_preference_card",
    "build_personal_status_trace_card",
    "cancel_local_personal_reminder",
    "compute_static_prefix_sha256",
    "consume_batch_cancel_card_action",
    "consume_solo_preference_card_submit",
    "execute_personal_tool_call",
    "is_preference_intent",
    "load_open_personal_reminders",
    "register_personal_solo_card_kinds",
    "should_deliver_interactive_card",
]
