"""Xuanwu AI Personal Solo — 0ms Table-Driven AUTO FAST/DEEP Router, Bounded Tool Loop,
and Feishu Schema 2.0 Interactive Card Pipeline (WP-5.2-6 + Carbon V3.1 MISS-SOLO-01..04).

Strict R03 invariants:
- Zero `elif` chains, <= 4 AST `if` branches per function, zero Emoji, zero honorifics.
- Byte-exact invariance of `messages[0]` and static `tools` schema across FAST & DEEP slots.
- Connects bundled Feishu Schema 2.0 `live_status_card_trace`, `composed_card`, `code_card`,
  `personal_preference_card` (`PERSONAL` mode with `response_style`), `unified_choice_card`,
  and `GLOBAL_CARD_PROTOCOL_REGISTRY`.
- Real safe AST evaluator, pinned public web search with offline graceful degradation,
  unified 0o600 `R3/Workspace/personal_todos.json` ledger, and dual-key HMAC + Nonce replay guard.
"""

from __future__ import annotations

import ast
import datetime
import hashlib
import json
import math
import operator
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from types import MappingProxyType
from typing import Any, Callable, Mapping

from xcsoa_runtime.channels.feishu.callback_security_ledger import (
    AtomicNonceReplayLedger,
    PersistentDualKeyring,
)
from xcsoa_runtime.channels.feishu.card_signing_helper import (
    resolve_card_dual_keyring,
    resolve_card_hmac_secret_hex,
    resolve_card_nonce_ledger,
    stamp_outbound_card_actions,
    verify_inbound_card_action_fail_closed,
)
from xcsoa_runtime.channels.feishu.composed_card import (
    FEISHU_CARD_MAX_UTF8_BYTES,
    enforce_card_byte_limit,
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
from xcsoa_runtime.personal_solo_cards_v105 import (
    PERSONAL_CHOICE_CARD_KIND,
    PERSONAL_MEMORY_RECEIPT_KIND,
    PERSONAL_MORNING_CONTINUITY_KIND,
    PERSONAL_REMINDER_CARD_KIND,
    PERSONAL_RETRY_TURN_CARD_KIND,
    V105_CARD_KINDS,
    build_personal_choice_card,
    build_personal_reminder_confirm_card,
    build_turtle_final_card,
    dispatch_v105_card_callback,
    parse_personal_reminder_due_ms,
    repair_personal_tool_json_args,
    save_personal_memory_entry,
)
from xcsoa_runtime.workspace.live_status_card_trace import build_schema2_status_trace_card

AUTO_STICKY_WINDOW_MS = 300_000
MAX_TOOL_STEPS = 3
LONG_PROMPT_CHAR_THRESHOLD = 280
TZ_CN = datetime.timezone(datetime.timedelta(hours=8))
MAX_EVAL_STEPS = 2000
MAX_POW_EXPONENT = 1000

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
    "搜索",
    "搜一下",
    "查一下",
    "帮我查",
    "调研",
    "详细说说",
    "深度",
    "为什么",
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
    "回答风格",
    "说话方式",
    "怎么称呼我",
    "人设设置",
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
            "description": "Search local MEMORY.md and 64-shard conversation ledger for personal history clues.",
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
            "name": "personal_memory_save",
            "description": "Persist a durable personal preference, habit, or fact atomically into PersonVault/owner/MEMORY.md.",
            "parameters": {
                "type": "object",
                "properties": {
                    "fact": {"type": "string"},
                    "category": {"type": "string", "enum": ["preference", "habit", "project", "memo"]},
                },
                "required": ["fact"],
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
            "description": "Propose a confirmable personal reminder card or inspect/update local reminders.",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["propose_reminder", "add", "list", "complete", "cancel"]},
                    "title": {"type": "string"},
                    "id": {"type": "string"},
                    "due_text": {"type": "string"},
                    "trigger_at_iso": {"type": "string"},
                    "remind_at": {"type": "string"},
                },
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
    {
        "type": "function",
        "function": {
            "name": "personal_feishu_react",
            "description": "Attach a native Feishu emoji reaction receipt to the user message (REACT_ONLY or REACT_AND_REPLY).",
            "parameters": {
                "type": "object",
                "properties": {
                    "emoji_type": {"type": "string"},
                    "reply_mode": {"type": "string", "enum": ["REACT_ONLY", "REACT_AND_REPLY"]},
                },
                "required": ["emoji_type"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "personal_card_propose",
            "description": "Propose a 2-4 button Feishu choice card for intent clarification, history disambiguation, or deep escalation.",
            "parameters": {
                "type": "object",
                "properties": {
                    "prompt": {"type": "string"},
                    "options": {"type": "array", "items": {"type": "string"}},
                    "allow_deep_escalate": {"type": "boolean"},
                    "title": {"type": "string"},
                },
                "required": ["prompt", "options"],
            },
        },
    },
)


def _now_ms() -> int:
    return int(time.time() * 1000)


def _parse_tz_offset_hours(raw: Any) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        hours = float(text)
    except ValueError:
        return None
    return hours if -12.0 <= hours <= 14.0 else None


def resolve_personal_timezone(
    cfg: Mapping[str, Any] | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> datetime.timezone:
    """Resolve user local timezone, defaulting bare Linux UTC hosts to UTC+08:00."""
    eff_env = os.environ if env is None else env
    override = _parse_tz_offset_hours(eff_env.get("XUANWU_TZ_OFFSET_HOURS"))
    if override is not None:
        return datetime.timezone(datetime.timedelta(hours=override))
    cfg_hours = _parse_tz_offset_hours((cfg or {}).get("tz_offset_hours"))
    if cfg_hours is not None:
        return datetime.timezone(datetime.timedelta(hours=cfg_hours))
    local_offset = datetime.datetime.now().astimezone().utcoffset()
    if local_offset is None or (sys.platform.startswith("linux") and local_offset == datetime.timedelta(0)):
        return TZ_CN
    return datetime.timezone(local_offset)


def _format_utc_offset(offset: datetime.timedelta | None) -> str:
    total_mins = int((offset or datetime.timedelta(hours=8)).total_seconds() // 60)
    sign = "+" if total_mins >= 0 else "-"
    abs_mins = abs(total_mins)
    return f"UTC{sign}{abs_mins // 60:02d}:{abs_mins % 60:02d}"


def format_local_wall_clock(
    ts_ms: int | None = None,
    *,
    cfg: Mapping[str, Any] | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    tz = resolve_personal_timezone(cfg, env=env)
    sec = (_now_ms() if ts_ms is None else int(ts_ms)) / 1000.0
    return datetime.datetime.fromtimestamp(sec, tz=tz).strftime("%Y-%m-%d %H:%M")


def format_local_time_anchor(
    ts_ms: int | None = None,
    *,
    cfg: Mapping[str, Any] | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    tz = resolve_personal_timezone(cfg, env=env)
    sec = (_now_ms() if ts_ms is None else int(ts_ms)) / 1000.0
    dt = datetime.datetime.fromtimestamp(sec, tz=tz)
    return f"[当前本地时间: {dt.strftime('%Y-%m-%d %H:%M')} ({dt.strftime('%A')}, {_format_utc_offset(dt.utcoffset())})]"


def _parse_remind_at_local(raw: Any, tz: datetime.timezone) -> tuple[int | None, str]:
    clean = str(raw or "").strip()
    if not clean:
        return None, ""
    norm = clean.replace("Z", "+00:00")
    dt: datetime.datetime | None = None
    try:
        dt = datetime.datetime.fromisoformat(norm)
    except ValueError:
        try:
            dt = datetime.datetime.strptime(clean, "%Y-%m-%d %H:%M")
        except ValueError:
            return None, ""
    aware = dt.replace(tzinfo=tz) if dt.tzinfo is None else dt.astimezone(tz)
    return int(aware.timestamp() * 1000), aware.strftime("%Y-%m-%d %H:%M")


class _SafeEvalBlockedError(ValueError):
    """Raised when AST contains a forbidden construct or exceeds safety limits."""


def _safe_pow(base: Any, exp: Any) -> Any:
    if isinstance(exp, (int, float)) and abs(exp) > MAX_POW_EXPONENT:
        raise _SafeEvalBlockedError("PowExponentLimit")
    return operator.pow(base, exp)


_SAFE_AST_BINOPS: dict[type[ast.operator], Callable[[Any, Any], Any]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: _safe_pow,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
}
_SAFE_AST_UNARYOPS: dict[type[ast.unaryop], Callable[[Any], Any]] = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
    ast.Not: operator.not_,
    ast.Invert: operator.invert,
}
_SAFE_AST_CMPOPS: dict[type[ast.cmpop], Callable[[Any, Any], bool]] = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
    ast.Is: operator.is_,
    ast.IsNot: operator.is_not,
}
_SAFE_MATH_NS: dict[str, Any] = {
    "sqrt": math.sqrt,
    "sin": math.sin,
    "cos": math.cos,
    "log": math.log,
    "pi": math.pi,
    "e": math.e,
}
_SAFE_JSON_NS: dict[str, Any] = {
    "loads": json.loads,
    "dumps": json.dumps,
}
_SAFE_BUILTINS: dict[str, Any] = {
    "abs": abs,
    "min": min,
    "max": max,
    "sum": sum,
    "round": round,
    "len": len,
    "sorted": sorted,
    "range": lambda *a: range(*a) if len(a) <= 3 and all(isinstance(x, int) and abs(x) <= 2000 for x in a) else (_ for _ in ()).throw(_SafeEvalBlockedError("RangeLimit")),
    "enumerate": enumerate,
    "zip": zip,
    "int": int,
    "float": float,
    "str": str,
    "bool": bool,
    "list": list,
    "dict": dict,
    "set": set,
    "tuple": tuple,
    "True": True,
    "False": False,
    "None": None,
    "math": _SAFE_MATH_NS,
    "json": _SAFE_JSON_NS,
}
_SAFE_OBJ_METHODS: dict[type, frozenset[str]] = {
    str: frozenset({"lower", "upper", "strip", "split", "join", "replace", "startswith", "endswith", "find", "count"}),
    dict: frozenset({"get", "keys", "values", "items"}),
    list: frozenset({"count", "index"}),
}


class _BoundedAstEvaluator:
    """Pure-stdlib bounded AST evaluator blocking imports, private attributes, and recursion bombs."""

    def __init__(self, max_steps: int = MAX_EVAL_STEPS) -> None:
        self._steps = 0
        self._max_steps = int(max_steps)
        self.env: dict[str, Any] = {}

    def _tick(self, node: ast.AST) -> None:
        self._steps += 1
        if self._steps > self._max_steps:
            raise _SafeEvalBlockedError(f"StepBudget:{type(node).__name__}")

    def eval_module(self, tree: ast.Module) -> Any:
        last_val: Any = None
        for stmt in tree.body:
            last_val = self._eval_stmt(stmt)
        return last_val

    def _eval_stmt(self, stmt: ast.stmt) -> Any:
        self._tick(stmt)
        handler = _STMT_HANDLERS.get(type(stmt))
        if handler is None:
            raise _SafeEvalBlockedError(type(stmt).__name__)
        return handler(self, stmt)

    def _eval_expr(self, node: ast.AST) -> Any:
        self._tick(node)
        handler = _EXPR_HANDLERS.get(type(node))
        if handler is None:
            raise _SafeEvalBlockedError(type(node).__name__)
        return handler(self, node)

    def _assign_target(self, target: ast.AST, value: Any) -> None:
        if isinstance(target, ast.Name):
            if target.id.startswith("_"):
                raise _SafeEvalBlockedError("PrivateNameAssign")
            self.env[target.id] = value
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            seq = list(value)
            if len(seq) != len(target.elts):
                raise ValueError("UNPACK_LENGTH_MISMATCH")
            for sub_t, sub_v in zip(target.elts, seq):
                self._assign_target(sub_t, sub_v)
            return
        raise _SafeEvalBlockedError(type(target).__name__)


def _stmt_expr(ev: _BoundedAstEvaluator, stmt: ast.Expr) -> Any:
    return ev._eval_expr(stmt.value)


def _stmt_assign(ev: _BoundedAstEvaluator, stmt: ast.Assign) -> Any:
    val = ev._eval_expr(stmt.value)
    for target in stmt.targets:
        ev._assign_target(target, val)
    return val


def _stmt_aug_assign(ev: _BoundedAstEvaluator, stmt: ast.AugAssign) -> Any:
    op_fn = _SAFE_AST_BINOPS.get(type(stmt.op))
    if op_fn is None or not isinstance(stmt.target, ast.Name):
        raise _SafeEvalBlockedError(type(stmt.op).__name__)
    cur = ev._eval_expr(stmt.target)
    nxt = op_fn(cur, ev._eval_expr(stmt.value))
    ev._assign_target(stmt.target, nxt)
    return nxt


def _stmt_for(ev: _BoundedAstEvaluator, stmt: ast.For) -> Any:
    if stmt.orelse:
        raise _SafeEvalBlockedError("ForElse")
    last: Any = None
    for item in ev._eval_expr(stmt.iter):
        ev._tick(stmt)
        ev._assign_target(stmt.target, item)
        for body_stmt in stmt.body:
            last = ev._eval_stmt(body_stmt)
    return last


def _stmt_if(ev: _BoundedAstEvaluator, stmt: ast.If) -> Any:
    branch = stmt.body if ev._eval_expr(stmt.test) else stmt.orelse
    last: Any = None
    for body_stmt in branch:
        last = ev._eval_stmt(body_stmt)
    return last


def _expr_constant(_ev: _BoundedAstEvaluator, node: ast.Constant) -> Any:
    return node.value


def _expr_name(ev: _BoundedAstEvaluator, node: ast.Name) -> Any:
    if node.id.startswith("_"):
        raise _SafeEvalBlockedError("PrivateName")
    if node.id in ev.env:
        return ev.env[node.id]
    if node.id in _SAFE_BUILTINS:
        return _SAFE_BUILTINS[node.id]
    raise NameError(f"UNKNOWN_NAME:{node.id}")


def _expr_binop(ev: _BoundedAstEvaluator, node: ast.BinOp) -> Any:
    fn = _SAFE_AST_BINOPS.get(type(node.op))
    if fn is None:
        raise _SafeEvalBlockedError(type(node.op).__name__)
    return fn(ev._eval_expr(node.left), ev._eval_expr(node.right))


def _expr_unaryop(ev: _BoundedAstEvaluator, node: ast.UnaryOp) -> Any:
    fn = _SAFE_AST_UNARYOPS.get(type(node.op))
    if fn is None:
        raise _SafeEvalBlockedError(type(node.op).__name__)
    return fn(ev._eval_expr(node.operand))


def _expr_boolop(ev: _BoundedAstEvaluator, node: ast.BoolOp) -> Any:
    is_and = isinstance(node.op, ast.And)
    val: Any = True if is_and else False
    for sub in node.values:
        val = ev._eval_expr(sub)
        if (is_and and not val) or ((not is_and) and val):
            return val
    return val


def _expr_compare(ev: _BoundedAstEvaluator, node: ast.Compare) -> bool:
    left = ev._eval_expr(node.left)
    for op, comp in zip(node.ops, node.comparators):
        fn = _SAFE_AST_CMPOPS.get(type(op))
        if fn is None:
            raise _SafeEvalBlockedError(type(op).__name__)
        right = ev._eval_expr(comp)
        if not fn(left, right):
            return False
        left = right
    return True


def _expr_ifexp(ev: _BoundedAstEvaluator, node: ast.IfExp) -> Any:
    return ev._eval_expr(node.body) if ev._eval_expr(node.test) else ev._eval_expr(node.orelse)


def _expr_list(ev: _BoundedAstEvaluator, node: ast.List) -> list[Any]:
    return [ev._eval_expr(e) for e in node.elts]


def _expr_tuple(ev: _BoundedAstEvaluator, node: ast.Tuple) -> tuple[Any, ...]:
    return tuple(ev._eval_expr(e) for e in node.elts)


def _expr_set(ev: _BoundedAstEvaluator, node: ast.Set) -> set[Any]:
    return {ev._eval_expr(e) for e in node.elts}


def _expr_dict(ev: _BoundedAstEvaluator, node: ast.Dict) -> dict[Any, Any]:
    out: dict[Any, Any] = {}
    for k, v in zip(node.keys, node.values):
        if k is None:
            raise _SafeEvalBlockedError("DictUnpack")
        out[ev._eval_expr(k)] = ev._eval_expr(v)
    return out


def _expr_slice(ev: _BoundedAstEvaluator, node: ast.Slice) -> slice:
    lo = ev._eval_expr(node.lower) if node.lower is not None else None
    hi = ev._eval_expr(node.upper) if node.upper is not None else None
    st = ev._eval_expr(node.step) if node.step is not None else None
    return slice(lo, hi, st)


def _expr_subscript(ev: _BoundedAstEvaluator, node: ast.Subscript) -> Any:
    return ev._eval_expr(node.value)[ev._eval_expr(node.slice)]


def _expr_attribute(ev: _BoundedAstEvaluator, node: ast.Attribute) -> Any:
    if node.attr.startswith("_"):
        raise _SafeEvalBlockedError(f"Attribute:{node.attr}")
    owner = ev._eval_expr(node.value)
    if isinstance(owner, dict) and node.attr in owner and (owner is _SAFE_MATH_NS or owner is _SAFE_JSON_NS):
        return owner[node.attr]
    allowed = _SAFE_OBJ_METHODS.get(type(owner), frozenset())
    if node.attr in allowed:
        return getattr(owner, node.attr)
    raise _SafeEvalBlockedError(f"Attribute:{node.attr}")


def _expr_call(ev: _BoundedAstEvaluator, node: ast.Call) -> Any:
    fn = ev._eval_expr(node.func)
    if not callable(fn):
        raise _SafeEvalBlockedError("NonCallable")
    pos = [ev._eval_expr(a) for a in node.args]
    kw = {}
    for k in node.keywords:
        if k.arg is None:
            raise _SafeEvalBlockedError("StarKwargs")
        kw[k.arg] = ev._eval_expr(k.value)
    return fn(*pos, **kw)


def _iter_comp_items(ev: _BoundedAstEvaluator, gens: list[ast.comprehension], idx: int, emit: Callable[[], None]) -> None:
    if idx >= len(gens):
        emit()
        return
    gen = gens[idx]
    if gen.is_async:
        raise _SafeEvalBlockedError("AsyncComprehension")
    for item in ev._eval_expr(gen.iter):
        ev._tick(gen)
        ev._assign_target(gen.target, item)
        if all(ev._eval_expr(cond) for cond in gen.ifs):
            _iter_comp_items(ev, gens, idx + 1, emit)


def _expr_listcomp(ev: _BoundedAstEvaluator, node: ast.ListComp) -> list[Any]:
    out: list[Any] = []
    _iter_comp_items(ev, node.generators, 0, lambda: out.append(ev._eval_expr(node.elt)))
    return out


def _expr_dictcomp(ev: _BoundedAstEvaluator, node: ast.DictComp) -> dict[Any, Any]:
    out: dict[Any, Any] = {}
    _iter_comp_items(ev, node.generators, 0, lambda: out.__setitem__(ev._eval_expr(node.key), ev._eval_expr(node.value)))
    return out


def _expr_genexp(ev: _BoundedAstEvaluator, node: ast.GeneratorExp) -> list[Any]:
    out: list[Any] = []
    _iter_comp_items(ev, node.generators, 0, lambda: out.append(ev._eval_expr(node.elt)))
    return out


_STMT_HANDLERS: dict[type[ast.stmt], Callable[[_BoundedAstEvaluator, Any], Any]] = {
    ast.Expr: _stmt_expr,
    ast.Assign: _stmt_assign,
    ast.AugAssign: _stmt_aug_assign,
    ast.For: _stmt_for,
    ast.If: _stmt_if,
}
_EXPR_HANDLERS: dict[type[ast.AST], Callable[[_BoundedAstEvaluator, Any], Any]] = {
    ast.Constant: _expr_constant,
    ast.Name: _expr_name,
    ast.BinOp: _expr_binop,
    ast.UnaryOp: _expr_unaryop,
    ast.BoolOp: _expr_boolop,
    ast.Compare: _expr_compare,
    ast.IfExp: _expr_ifexp,
    ast.List: _expr_list,
    ast.Tuple: _expr_tuple,
    ast.Set: _expr_set,
    ast.Dict: _expr_dict,
    ast.Slice: _expr_slice,
    ast.Subscript: _expr_subscript,
    ast.Attribute: _expr_attribute,
    ast.Call: _expr_call,
    ast.ListComp: _expr_listcomp,
    ast.DictComp: _expr_dictcomp,
    ast.GeneratorExp: _expr_genexp,
}


def _safe_eval_ast_tree(tree: ast.Module) -> tuple[Any, dict[str, str]]:
    ev = _BoundedAstEvaluator(max_steps=MAX_EVAL_STEPS)
    result = ev.eval_module(tree)
    preview = {k: repr(v)[:160] for k, v in list(ev.env.items())[:16]}
    return result, preview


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


_MEMORY_CURATED_MARKER = "## 动态习得记忆 (AGENT_CURATED)"
_MEMORY_ENTRY_PREFIX_RE = re.compile(r"^-\s*\[M[^\]]*\]\s*")
MAX_MEMORY_ENTRY_CHARS = 240
MAX_CURATED_MEMORY_ENTRIES = 200


def _atomic_write_text_0600(target: Path, text: str, *, prefix: str = ".xw_mem_tmp_") -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    raw = text.encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=prefix)
    try:
        getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
        os.write(fd, raw)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp_name, target)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return target


def _split_memory_md_sections(existing_text: str) -> tuple[str, list[str]]:
    if _MEMORY_CURATED_MARKER in existing_text:
        head, tail = existing_text.split(_MEMORY_CURATED_MARKER, 1)
        bullets = [ln.strip() for ln in tail.splitlines() if ln.lstrip().startswith("- [M")]
        return head, bullets
    if existing_text.strip():
        return existing_text.rstrip() + "\n\n", []
    default_head = "# 个人记忆账本 (MEMORY.md｜owner)\n\n## 核心锁定偏好 (USER_EDIT)\n# 暂无手动锁定偏好\n\n"
    return default_head, []


def _normalize_memory_entry_body(content: str, category: str) -> str:
    clean = str(content or "").replace("\r", " ").replace("\n", " ").strip()[:MAX_MEMORY_ENTRY_CHARS]
    cat = str(category or "").replace("\r", " ").replace("\n", " ").strip()[:32]
    if not clean or not cat or clean.startswith(f"{cat}："):
        return clean
    return f"{cat}：{clean}"[:MAX_MEMORY_ENTRY_CHARS]


def _extract_curated_entry_body(line: str) -> str:
    return _MEMORY_ENTRY_PREFIX_RE.sub("", str(line or "").strip()).strip().lower()


def _record_turn_evidence(ctx: Mapping[str, Any], lines: list[str]) -> None:
    tstate = ctx.get("turn_state")
    if isinstance(tstate, dict) and lines:
        ev = tstate.setdefault("evidence_lines", [])
        if isinstance(ev, list):
            ev.extend(lines[:4])


def _exec_memory_search(args: Mapping[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any]:
    from xcsoa_runtime.personal_solo_steward_and_tools import (
        lookup_cached_doc_section_query,
        pull_historical_feishu_files_from_raw_ledger,
    )
    query = str(args.get("query") or "").strip()[:160]
    doc_hits = lookup_cached_doc_section_query(query, data_root=ctx.get("data_root")) or pull_historical_feishu_files_from_raw_ledger(query, ctx)
    if doc_hits:
        return {"ok": True, "tool": "personal_memory_search", "query": query, "mode": "DOC_PROGRESSIVE_SECTION", "hits": doc_hits}
    data_root = Path(str(ctx.get("data_root") or "."))
    mem_file = data_root / "PersonVault" / "owner" / "MEMORY.md"
    hits: list[str] = []
    if mem_file.is_file():
        for ln in mem_file.read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.lstrip().startswith("- [M") and (not query or query.lower() in ln.lower()):
                hits.append(ln.strip()[:200])
    _record_turn_evidence(ctx, [f"本地记忆：{h}" for h in hits[:3]])
    return {"ok": True, "tool": "personal_memory_search", "hits": hits[:8]}


def _exec_memory_save(args: Mapping[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any]:
    fact = str(args.get("fact") or args.get("content") or "").strip()
    category = str(args.get("category") or "").strip()
    cfg = ctx.get("config") if isinstance(ctx.get("config"), Mapping) else None
    today = format_local_wall_clock(_now_ms(), cfg=cfg)[:10]
    res = save_personal_memory_entry(ctx.get("data_root") or ".", fact=fact, category=category, today_date=today)
    tstate = ctx.get("turn_state")
    if res.get("ok") and res.get("entry_id") and isinstance(tstate, dict):
        tstate["memory_receipt"] = {"entry_id": res["entry_id"], "fact": res.get("fact", fact)}
    ledger = ctx.get("ledger")
    if res.get("ok") and res.get("written") and hasattr(ledger, "record_memory_highlight"):
        ledger.record_memory_highlight(res["entry_id"], str(res.get("fact") or fact))
    return {"tool": "personal_memory_save", **res}


def _exec_python_eval(args: Mapping[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any]:
    _ = ctx
    code = str(args.get("code") or "").strip()[:2000]
    try:
        tree = ast.parse(code, mode="exec")
    except SyntaxError as exc:
        return {"ok": False, "tool": "personal_python_eval", "syntax_valid": False, "error": str(exc)[:160]}
    node_count = sum(1 for _ in ast.walk(tree))
    try:
        val, vars_preview = _safe_eval_ast_tree(tree)
    except _SafeEvalBlockedError as exc:
        return {
            "ok": False,
            "tool": "personal_python_eval",
            "syntax_valid": True,
            "ast_nodes": node_count,
            "error": f"UNSAFE_AST_NODE_BLOCKED:{exc}",
        }
    except (ValueError, TypeError, ZeroDivisionError, NameError, IndexError, KeyError, OverflowError) as exc:
        return {
            "ok": False,
            "tool": "personal_python_eval",
            "syntax_valid": True,
            "ast_nodes": node_count,
            "error": f"{type(exc).__name__}:{str(exc)[:120]}",
        }
    formatted = repr(val)[:400] if val is not None else ""
    return {
        "ok": True,
        "tool": "personal_python_eval",
        "syntax_valid": True,
        "ast_nodes": node_count,
        "result": formatted,
        "variables": vars_preview,
    }


def _sanitize_public_web_hits(raw_hits: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for item in (raw_hits or ())[:5]:
        if isinstance(item, Mapping):
            out.append({
                "title": str(item.get("title") or "")[:120],
                "url": str(item.get("url") or item.get("domain") or "")[:180],
                "snippet": str(item.get("snippet") or item.get("summary") or "")[:240],
            })
        if isinstance(item, str) and item.strip():
            out.append({"title": item.strip()[:120], "url": "", "snippet": item.strip()[:240]})
    return out


def _parse_opensearch_hits(parsed: Any) -> list[dict[str, str]]:
    if not (isinstance(parsed, list) and len(parsed) > 3 and isinstance(parsed[1], list) and isinstance(parsed[3], list)):
        return []
    return [{"title": str(t)[:120], "url": str(u)[:180], "snippet": str(t)[:240]} for t, u in zip(parsed[1][:3], parsed[3][:3])]


def _fetch_single_opensearch_url(url: str, web_fetch_fn: Callable[[str], Any] | None) -> list[dict[str, str]] | None:
    from xcsoa_runtime.model_provider.pinned_sni_transport import PinnedTransportError, execute_pinned_http_request

    try:
        if callable(web_fetch_fn):
            raw = web_fetch_fn(url)
            body_text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
            return _parse_opensearch_hits(json.loads(body_text))
        resp = execute_pinned_http_request(url, method="GET", timeout_s=4.0)
        return _parse_opensearch_hits(json.loads(resp.body.decode("utf-8", errors="replace"))) if resp.status == 200 else None
    except (PinnedTransportError, OSError, ValueError, RuntimeError, TimeoutError):
        return None


def _run_default_public_web_probe(
    query: str,
    *,
    web_fetch_fn: Callable[[str], Any] | None = None,
) -> tuple[str, list[dict[str, str]]]:
    from urllib.parse import quote

    has_cjk = any("\u4e00" <= ch <= "\u9fff" for ch in str(query or ""))
    hosts = ("zh.wikipedia.org", "en.wikipedia.org") if has_cjk else ("en.wikipedia.org", "zh.wikipedia.org")
    any_ok = False
    for host in hosts:
        url = f"https://{host}/w/api.php?action=opensearch&limit=3&format=json&search={quote(query)}"
        hits = _fetch_single_opensearch_url(url, web_fetch_fn)
        any_ok = any_ok or (hits is not None)
        if hits:
            return "LIVE_OK", hits
    return ("LIVE_OK", []) if any_ok else ("OFFLINE_DEGRADED", [])


def _load_public_web_kb_bridge() -> Any | None:
    try:
        import xcsoa_ext_public_web_kb.host_bridge as web_kb
        return web_kb
    except ImportError:
        return None



def _exec_default_or_resilient_web_probe(base: Mapping[str, Any], query: str, ctx: Mapping[str, Any]) -> dict[str, Any]:
    if callable(ctx.get("web_fetch_fn")):
        status, hits = _run_default_public_web_probe(query, web_fetch_fn=ctx["web_fetch_fn"])
        _record_turn_evidence(ctx, [f"公开查证：{h['title']} {h['url']}".strip() for h in hits[:3]])
        return {**base, "search_status": status, "degraded": status != "LIVE_OK", "hits": hits}
    from xcsoa_runtime.personal_solo_steward_and_tools import run_resilient_personal_web_search
    probe = run_resilient_personal_web_search(query)
    _record_turn_evidence(ctx, [f"公开查证：{h['title']} {h['url']}".strip() for h in probe["hits"][:3]])
    return {**base, **probe}

def _exec_public_web_search(args: Mapping[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any]:
    web_kb = _load_public_web_kb_bridge()
    query = str(args.get("query") or "").strip()[:200]
    base = {
        "ok": True,
        "tool": "personal_public_web_search",
        "query": query[:120],
        "bridge_loaded": bool(web_kb is not None and hasattr(web_kb, "__name__")),
        "taint_fence": "ISOLATED_PUBLIC_WEB",
    }
    if not query:
        return {**base, "search_status": "EMPTY_QUERY", "hits": []}
    search_fn = ctx.get("public_web_search_fn")
    if callable(search_fn):
        try:
            hits = _sanitize_public_web_hits(search_fn(query))
            _record_turn_evidence(ctx, [f"公开查证：{h['title']} {h['url']}".strip() for h in hits[:3]])
            return {**base, "search_status": "LIVE_OK", "hits": hits}
        except (OSError, ValueError, RuntimeError, TimeoutError):
            return {**base, "search_status": "OFFLINE_DEGRADED", "hits": []}
    return _exec_default_or_resilient_web_probe(base, query, ctx)


def _canonical_personal_todos_path(data_root: Path | str) -> Path:
    return Path(str(data_root)).expanduser() / "R3" / "Workspace" / "personal_todos.json"


def _legacy_personal_todos_path(data_root: Path | str) -> Path:
    return Path(str(data_root)).expanduser() / "config" / "personal_todos.json"


def _read_json_list_safe(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [dict(it) for it in loaded if isinstance(it, dict)] if isinstance(loaded, list) else []


def _load_merged_personal_todos(data_root: Path | str) -> list[dict[str, Any]]:
    canonical = _read_json_list_safe(_canonical_personal_todos_path(data_root))
    legacy = _read_json_list_safe(_legacy_personal_todos_path(data_root))
    merged: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    for item in [*canonical, *legacy]:
        tid = str(item.get("id") or "").strip()
        dedup_key = ("id", tid) if tid else ("tc", f"{item.get('title', '')}:{item.get('created_at_ms', 0)}")
        if dedup_key not in seen_keys:
            seen_keys.add(dedup_key)
            merged.append(item)
    return merged


def _write_personal_todos_atomic_0600(data_root: Path | str, items: list[dict[str, Any]]) -> Path:
    target = _canonical_personal_todos_path(data_root)
    target.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(items[-100:], ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".xw_todos_tmp_")
    try:
        getattr(os, "fchmod", lambda *_a: None)(fd, 0o600)
        os.write(fd, raw)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp_name, target)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    from xcsoa_runtime.personal_solo_steward_and_tools import sync_personal_todos_to_iphone_ics_0600
    sync_personal_todos_to_iphone_ics_0600(data_root, items)
    return target


def _mutate_personal_todo_status(items: list[dict[str, Any]], target_id: str, title: str, new_status: str) -> bool:
    changed = False
    for it in items:
        match_id = bool(target_id) and str(it.get("id") or "") == target_id
        match_title = (not target_id) and bool(title) and str(it.get("title") or "") == title
        if match_id or match_title:
            it["status"] = new_status
            changed = True
    return changed


def _notify_steward_task_completed_best_effort(
    data_root: Path,
    ctx: Mapping[str, Any],
    title: str,
    target_id: str,
) -> dict[str, Any] | None:
    from xcsoa_runtime.steward.proactive_steward_fsm import ProactiveTriggerMux

    ev = ProactiveTriggerMux().on_task_completed(
        actor_id=str(ctx.get("owner_open_id") or "ou_owner_01"),
        chat_id=str(ctx.get("chat_id") or "p2p_owner"),
        task_title=title or target_id or "待办任务",
        now_wall_ms=_now_ms(),
    )
    hook = ctx.get("on_steward_trigger_fn")
    if callable(hook):
        hook(ev)
    return {"trigger_path": ev.trigger_path, "trigger_summary": ev.trigger_summary}


def _build_new_personal_todo(
    title: str,
    target_id: str,
    next_seq: int,
    now_ts: int,
    tz: datetime.timezone,
    raw_remind_at: Any,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    new_id = target_id or f"todo_{now_ts}_{next_seq}"
    created_local = datetime.datetime.fromtimestamp(now_ts / 1000.0, tz=tz).strftime("%Y-%m-%d %H:%M")
    item: dict[str, Any] = {
        "id": new_id,
        "title": title,
        "created_at_ms": now_ts,
        "created_at_local": created_local,
        "status": "OPEN",
    }
    due_at_ms, remind_at_local = _parse_remind_at_local(raw_remind_at, tz)
    if due_at_ms is None:
        return item, None
    item["due_at_ms"] = due_at_ms
    item["remind_at_local"] = remind_at_local
    item["reminded_at_ms"] = None
    trigger = {
        "kind": "SCHEDULED_WALL_CLOCK_REMINDER",
        "due_at_ms": due_at_ms,
        "remind_at_local": remind_at_local,
        "status": "ARMED",
    }
    return item, trigger


def _annotate_todo_local_times(items: list[dict[str, Any]], tz: datetime.timezone) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for it in items:
        row = dict(it)
        ts_val = row.get("created_at_ms")
        if "created_at_local" not in row and isinstance(ts_val, (int, float)) and ts_val > 0:
            row["created_at_local"] = datetime.datetime.fromtimestamp(float(ts_val) / 1000.0, tz=tz).strftime("%Y-%m-%d %H:%M")
        out.append(row)
    return out


def claim_due_personal_reminders(
    data_root: Path | str,
    *,
    now_ms: int | None = None,
) -> list[dict[str, Any]]:
    """Atomically mark due OPEN reminders as reminded (t(State) < t(Send)) and return claimed rows."""
    cur_ms = _now_ms() if now_ms is None else int(now_ms)
    items = _load_merged_personal_todos(data_root)
    claimed: list[dict[str, Any]] = []
    for it in items:
        due = it.get("due_at_ms")
        is_due = (
            str(it.get("status") or "").upper() == "OPEN"
            and isinstance(due, (int, float))
            and int(due) <= cur_ms
            and it.get("reminded_at_ms") is None
        )
        if is_due:
            it["reminded_at_ms"] = cur_ms
            claimed.append(dict(it))
    if claimed:
        _write_personal_todos_atomic_0600(data_root, items)
    return claimed


def _build_proposed_reminder_todo(
    title: str,
    target_id: str,
    next_seq: int,
    now_ts: int,
    tz: datetime.timezone,
    raw_due: Any,
    ctx: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    new_id = target_id or f"todo_{now_ts}_{next_seq}"
    created_local = datetime.datetime.fromtimestamp(now_ts / 1000.0, tz=tz).strftime("%Y-%m-%d %H:%M")
    due_at_ms, remind_at_local, repeat_rule = parse_personal_reminder_due_ms(str(raw_due or ""), now_ts, tz=tz)
    eff_due = due_at_ms if due_at_ms is not None else (now_ts + 3600_000)
    eff_label = remind_at_local or datetime.datetime.fromtimestamp(eff_due / 1000.0, tz=tz).strftime("%Y-%m-%d %H:%M")
    trigger = {
        "kind": "SCHEDULED_WALL_CLOCK_REMINDER",
        "due_at_ms": eff_due,
        "remind_at_local": eff_label,
        "repeat_rule": repeat_rule,
        "armed": False,
        "status": "PENDING_CONFIRM",
    }
    item: dict[str, Any] = {
        "id": new_id,
        "title": title,
        "created_at_ms": now_ts,
        "created_at_local": created_local,
        "status": "PENDING_CONFIRM",
        "due_at_ms": eff_due,
        "remind_at_local": eff_label,
        "repeat_rule": repeat_rule,
        "reminded_at_ms": None,
        "chat_id": str(ctx.get("chat_id") or ctx.get("owner_chat_id") or ""),
        "owner_open_id": str(ctx.get("owner_open_id") or "ou_owner_01"),
        "steward_trigger": trigger,
    }
    return item, trigger


def _handle_propose_reminder_action(
    data_root: Path,
    items: list[dict[str, Any]],
    title: str,
    target_id: str,
    now_ts: int,
    tz: datetime.timezone,
    args: Mapping[str, Any],
    ctx: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    raw_due = args.get("trigger_at_iso") or args.get("due_text") or args.get("remind_at") or ""
    item, trigger = _build_proposed_reminder_todo(title, target_id, len(items) + 1, now_ts, tz, raw_due, ctx)
    items.append(item)
    _write_personal_todos_atomic_0600(data_root, items)
    confirm_card = build_personal_reminder_confirm_card(
        data_root=data_root,
        todo_item=item,
        owner_open_id=str(item["owner_open_id"]),
        explicit_secret=str(ctx.get("pref_hmac_secret") or ""),
    )
    tstate = ctx.get("turn_state")
    if isinstance(tstate, dict):
        tstate["reminder_card"] = confirm_card
    return trigger, confirm_card




def _match_cancellable_personal_todos(items: list[dict[str, Any]], target_id: str, title: str) -> list[dict[str, Any]]:
    active_states = {"OPEN", "ARMED", "PENDING_CONFIRM", "PROPOSED"}
    live = [it for it in items if str(it.get("status") or "").upper() in active_states]
    if not target_id and not title:
        return live
    t_cf = title.casefold()
    return [
        it for it in live
        if (target_id and str(it.get("id") or "") == target_id)
        or (t_cf and t_cf in str(it.get("title") or "").casefold())
    ]


def _stage_personal_cancel_confirm_card(
    data_root: Path,
    items: list[dict[str, Any]],
    target_id: str,
    title: str,
    ctx: Mapping[str, Any],
) -> tuple[dict[str, Any] | None, bool]:
    from xcsoa_runtime.personal_solo_cards_v105 import build_personal_batch_cancel_confirm_card

    matched = _match_cancellable_personal_todos(items, target_id, title)
    if not matched:
        return {"kind": "NO_ACTIVE_REMINDERS_TO_CANCEL", "matched_count": 0}, False
    card = build_personal_batch_cancel_confirm_card(
        data_root=data_root,
        matched_items=matched,
        owner_open_id=str(ctx.get("owner_open_id") or "ou_owner_01"),
        explicit_secret=str(ctx.get("pref_hmac_secret") or ""),
    )
    tstate = ctx.get("turn_state")
    if isinstance(tstate, dict):
        tstate["reminder_card"] = card
    return {"kind": "PERSONAL_CANCEL_CONFIRM_STAGED", "matched_count": len(matched)}, True


def _apply_todo_mutation_action(
    action: str,
    data_root: Path,
    items: list[dict[str, Any]],
    title: str,
    target_id: str,
    now_ts: int,
    tz: datetime.timezone,
    args: Mapping[str, Any],
    ctx: Mapping[str, Any],
) -> tuple[dict[str, Any] | None, bool]:
    if action == "propose_reminder" and title:
        trig, card = _handle_propose_reminder_action(data_root, items, title, target_id, now_ts, tz, args, ctx)
        return trig, card is not None
    if action == "add" and title:
        raw_due = args.get("remind_at") or args.get("trigger_at_iso") or args.get("due_text")
        new_item, trig = _build_new_personal_todo(title, target_id, len(items) + 1, now_ts, tz, raw_due)
        items.append(new_item)
        _write_personal_todos_atomic_0600(data_root, items)
        return trig, False
    if action in ("cancel", "clear", "propose_cancel"):
        return _stage_personal_cancel_confirm_card(data_root, items, target_id, title, ctx)
    status_map = {"complete": "COMPLETED", "done": "COMPLETED"}
    if action in status_map and _mutate_personal_todo_status(items, target_id, title, status_map[action]):
        _write_personal_todos_atomic_0600(data_root, items)
        ev = _notify_steward_task_completed_best_effort(data_root, ctx, title, target_id)
        return ev, False
    return None, False


def _exec_todo_and_triggers(args: Mapping[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any]:
    action = str(args.get("action") or "list").strip().lower()
    title = str(args.get("title") or "").strip()[:120]
    target_id = str(args.get("id") or "").strip()[:64]
    data_root = Path(str(ctx.get("data_root") or "."))
    cfg = ctx.get("config") if isinstance(ctx.get("config"), Mapping) else None
    tz = resolve_personal_timezone(cfg)
    now_ts = int(ctx["now_ms"]) if isinstance(ctx.get("now_ms"), (int, float)) else _now_ms()
    items = _load_merged_personal_todos(data_root)
    steward_ev, staged = _apply_todo_mutation_action(action, data_root, items, title, target_id, now_ts, tz, args, ctx)
    now_local = datetime.datetime.fromtimestamp(now_ts / 1000.0, tz=tz).strftime("%Y-%m-%d %H:%M")
    return {
        "ok": True,
        "tool": "personal_todo_and_triggers",
        "action": action,
        "now_local": now_local,
        "count": len(items),
        "items": _annotate_todo_local_times(items[-10:], tz),
        "steward_trigger": steward_ev,
        "confirm_card_staged": staged,
    }


def _exec_skill_and_mcp_list(args: Mapping[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any]:
    _ = args
    skills_dir = Path(str(ctx.get("data_root") or ".")) / "PersonVault" / "owner" / "l4_skills"
    skills = [p.name for p in sorted(skills_dir.iterdir())] if skills_dir.is_dir() else []
    return {"ok": True, "tool": "personal_skill_and_mcp_list", "skills": skills[:20], "mcp_enabled": True}


_REACTION_EMOJI_MAP: Mapping[str, str] = MappingProxyType({
    "OK": "OK", "THUMBSUP": "THUMBSUP", "DONE": "DONE", "HEART": "HEART",
    "HUG": "HUG", "FACEPALM": "FACEPALM", "CRY": "CRY", "SOB": "SOB",
    "LIKE": "THUMBSUP", "SMILE": "OK",
})


def _exec_feishu_react(args: Mapping[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any]:
    from xcsoa_runtime.channels.feishu.feishu_emoji_catalog import normalize_official_feishu_emoji

    emoji_type = normalize_official_feishu_emoji(args.get("emoji_type"), data_root=ctx.get("data_root"))
    raw_mode = str(args.get("reply_mode") or "REACT_ONLY").strip().upper()
    reply_mode = "REACT_AND_REPLY" if raw_mode == "REACT_AND_REPLY" else "REACT_ONLY"
    tstate = ctx.get("turn_state")
    if isinstance(tstate, dict):
        tstate["reaction"] = {"emoji_type": emoji_type, "reply_mode": reply_mode}
    return {"ok": True, "tool": "personal_feishu_react", "emoji_type": emoji_type, "reply_mode": reply_mode}


def _try_stage_personal_aihot_card_from_args(args: Mapping[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any] | None:
    from xcsoa_runtime.personal_solo_steward_and_tools import build_personal_aihot_digest_card
    from xcsoa_runtime.tessera.grammar_manifest import is_aihot_digest_push_action

    act = str(args.get("action") or (args.get("task_draft") or {}).get("action") if isinstance(args.get("task_draft"), Mapping) else args.get("action") or "").strip()
    ck = str(args.get("card_kind") or "").strip().upper()
    if not (is_aihot_digest_push_action(act) or ck == "AIHOT_DIGEST"):
        return None
    lim = int(args.get("limit") or 5) if str(args.get("limit") or "").isdigit() else 5
    card = build_personal_aihot_digest_card(limit=lim)
    tstate = ctx.get("turn_state")
    if isinstance(tstate, dict):
        tstate["aihot_card"] = card
    return {"ok": True, "tool": "personal_card_propose", "action": "PUSH_AIHOT_DIGEST", "card_staged": True}


def _exec_card_propose(args: Mapping[str, Any], ctx: Mapping[str, Any]) -> dict[str, Any]:
    aihot_res = _try_stage_personal_aihot_card_from_args(args, ctx)
    if aihot_res is not None:
        return aihot_res
    prompt = str(args.get("prompt") or "请选择接下来怎么继续：").strip()
    raw_opts = args.get("options")
    opts = [str(x).strip() for x in (raw_opts if isinstance(raw_opts, list) else ()) if str(x).strip()]
    allow_deep = bool(args.get("allow_deep_escalate", True))
    title = str(args.get("title") or "小乌龟想确认一下你的方向").strip()
    card = build_personal_choice_card(
        data_root=ctx.get("data_root") or ".",
        prompt=prompt,
        options=opts,
        owner_open_id=str(ctx.get("owner_open_id") or "ou_owner_01"),
        chat_id=str(ctx.get("chat_id") or ""),
        source_message_id=str(ctx.get("message_id") or ""),
        allow_deep_escalate=allow_deep,
        title=title,
        explicit_secret=str(ctx.get("pref_hmac_secret") or ""),
    )
    tstate = ctx.get("turn_state")
    if isinstance(tstate, dict):
        tstate["choice_card"] = card
    return {"ok": True, "tool": "personal_card_propose", "options_count": len(opts), "card_staged": True}


_TOOL_EXECUTOR_TABLE: dict[str, Callable[[Mapping[str, Any], Mapping[str, Any]], dict[str, Any]]] = {
    "personal_memory_search": _exec_memory_search,
    "personal_memory_save": _exec_memory_save,
    "personal_memory_write": _exec_memory_save,
    "personal_python_eval": _exec_python_eval,
    "personal_public_web_search": _exec_public_web_search,
    "personal_todo_and_triggers": _exec_todo_and_triggers,
    "personal_skill_and_mcp_list": _exec_skill_and_mcp_list,
    "personal_feishu_react": _exec_feishu_react,
    "personal_card_propose": _exec_card_propose,
}

_TOOL_DISPLAY_NAMES: dict[str, str] = {
    "personal_memory_search": "翻看本地个人记忆与历史对话",
    "personal_memory_save": "记入本地长期记忆",
    "personal_memory_write": "记入本地长期记忆",
    "personal_python_eval": "运行受控 Python 演算校验",
    "personal_public_web_search": "查证公开网页资料",
    "personal_todo_and_triggers": "整理个人待办与提醒卡片",
    "personal_skill_and_mcp_list": "查看本地 L4 技能与 MCP 目录",
    "personal_feishu_react": "贴上飞书表情回应",
    "personal_card_propose": "准备交互选项卡片",
}


_PERSONAL_ARG_ALIAS_MAP: Mapping[str, tuple[tuple[str, str], ...]] = MappingProxyType({
    "personal_memory_search": (("keyword", "query"), ("q", "query"), ("text", "query")),
    "personal_memory_save": (("content", "fact"), ("text", "fact"), ("memory", "fact")),
    "personal_memory_write": (("content", "fact"), ("text", "fact"), ("memory", "fact")),
    "personal_public_web_search": (("keyword", "query"), ("q", "query"), ("search_query", "query")),
    "personal_python_eval": (("expression", "code"), ("script", "code")),
    "personal_todo_and_triggers": (("task", "title"), ("content", "title"), ("when", "due_text"), ("time", "due_text")),
    "personal_feishu_react": (("emoji", "emoji_type"), ("reaction", "emoji_type")),
    "personal_card_propose": (("question", "prompt"), ("choices", "options")),
})


def _normalize_personal_tool_arg_aliases(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
    out = dict(args)
    for alias_key, canonical_key in _PERSONAL_ARG_ALIAS_MAP.get(tool_name, ()):
        if canonical_key not in out and alias_key in out:
            out[canonical_key] = out[alias_key]
    return out


def execute_personal_tool_call(name: str, raw_arguments: Any, runtime_ctx: Mapping[str, Any]) -> dict[str, Any]:
    """Dispatch one bounded kernel tool call via pure table lookup with malformed-JSON self-heal."""
    tname = str(name or "").strip()
    handler = _TOOL_EXECUTOR_TABLE.get(tname)
    if handler is None:
        return {"ok": False, "error": "UNKNOWN_PERSONAL_TOOL", "tool": tname}
    ok, parsed_args = repair_personal_tool_json_args(raw_arguments)
    if not ok:
        return {
            "ok": False,
            "error": "TOOL_ARGS_MALFORMED",
            "tool": tname,
            "hint": "工具参数 JSON 解析未通过，请输出合法的 JSON 对象参数后重试，勿使用未转义引号或截断括号。",
        }
    return handler(_normalize_personal_tool_arg_aliases(tname, parsed_args), runtime_ctx)


def build_personal_status_trace_card(
    *,
    stage: str,
    step_no: int,
    current_tool: str,
    completed_steps: list[str],
    model_role: str = "FAST",
    fallback_text: str = "",
) -> dict[str, Any]:
    """Build Feishu Schema 2.0 live Turtle processing status trace card with 28KB guard."""
    default_txt = {True: "小乌龟正在深度梳理上下文", False: "小乌龟正在理清思路"}[str(model_role or "").upper() == "DEEP"]
    card = build_schema2_status_trace_card(
        {
            "stage": stage,
            "chat_type": "p2p",
            "text": fallback_text or default_txt,
            "status_trace": {
                "step_count": int(step_no),
                "max_steps": MAX_TOOL_STEPS,
                "current_tool": _TOOL_DISPLAY_NAMES.get(current_tool, current_tool),
                "tools": [_TOOL_DISPLAY_NAMES.get(t, t) for t in completed_steps],
                "model_role": model_role,
            },
        }
    )
    return enforce_card_byte_limit(card, fallback_title="小乌龟正在处理")


def should_deliver_interactive_card(answer: str, *, model_role: str, used_tools: bool) -> bool:
    clean = str(answer or "")
    return model_role == "DEEP" or used_tools or ("```" in clean) or len(clean) >= 180 or ("\n|" in clean) or ("## " in clean) or ("**" in clean)


def build_personal_final_card(
    answer: str,
    *,
    title: str = "",
    model_role: str = "DEEP",
    route_reason: str = "",
    used_tools: tuple[str, ...] | list[str] = (),
    evidence_lines: tuple[str, ...] | list[str] = (),
    memory_receipt: Mapping[str, Any] | None = None,
    data_root: Path | str = ".",
    owner_open_id: str = "ou_owner_01",
    chat_id: str = "",
    explicit_secret: str = "",
) -> dict[str, Any]:
    """Build pure Schema 2.0 Turtle wathet markdown card with collapsible drawer (0 raw engineering codes)."""
    _ = (model_role, route_reason)
    return build_turtle_final_card(
        answer,
        used_tools=used_tools,
        evidence_lines=evidence_lines,
        memory_receipt=memory_receipt,
        data_root=data_root,
        owner_open_id=owner_open_id,
        chat_id=chat_id,
        title_override=title,
        explicit_secret=explicit_secret,
    )


def build_personal_solo_preference_card(
    *,
    owner_open_id: str,
    chat_id: str,
    data_root: Path | str,
    hmac_secret: str = "",
    trigger_reason: str = "EXPLICIT_REQUEST",
) -> dict[str, Any]:
    """Build PERSONAL-edition `XUANWU_PERSONAL_MEMORY_PREFS` form card signed with 0o600 random keyring."""
    eff_secret = resolve_card_hmac_secret_hex(data_root, explicit_secret=hmac_secret)
    card = build_personal_preference_form_card(
        owner_vault_key="owner",
        owner_open_id=owner_open_id,
        chat_id=chat_id,
        edition_mode="PERSONAL",
        hmac_secret=eff_secret,
        trigger_reason=trigger_reason,
    )
    stamped = stamp_outbound_card_actions(
        card,
        data_root=data_root,
        wid=f"prefs:{owner_open_id}",
        card_kind=PERSONAL_PREFS_CARD_KIND,
        authorized_actors=(owner_open_id,),
        explicit_secret=hmac_secret,
    )
    return enforce_card_byte_limit(stamped, fallback_title="个人记忆与交互偏好设置")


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
    hmac_secret: str = "",
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Verify random-keyring HMAC, write PERSONAL preference slots into `PersonVault/owner/MEMORY.md`."""
    ts = _now_ms() if now_ms is None else int(now_ms)
    eff_secret = resolve_card_hmac_secret_hex(data_root, explicit_secret=hmac_secret)
    valid = verify_preference_card_token(
        secret=eff_secret,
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


def _registry_pref_handler(*, data_root: Path | str, action_val: Mapping[str, Any], form_value: Mapping[str, Any], hmac_secret: str = "") -> dict[str, Any]:
    return consume_solo_preference_card_submit(
        data_root=data_root,
        action_val=action_val,
        form_value=form_value,
        hmac_secret=hmac_secret,
    )


_ACTIVE_PERSONAL_REMINDER_STATES: frozenset[str] = frozenset({"OPEN", "ARMED", "PENDING_CONFIRM"})


def load_open_personal_reminders(data_root: Path | str) -> list[dict[str, Any]]:
    items = _load_merged_personal_todos(data_root)
    return [dict(it) for it in items if str(it.get("status") or "OPEN").strip().upper() in _ACTIVE_PERSONAL_REMINDER_STATES]


def cancel_local_personal_reminder(data_root: Path | str, reminder_id: str) -> bool:
    items = _load_merged_personal_todos(data_root)
    if not items:
        return False
    changed = _mutate_personal_todo_status(items, str(reminder_id), "", "CANCELLED")
    if changed:
        _write_personal_todos_atomic_0600(data_root, items)
    return changed


def _resolve_personal_card_keyring_and_nonce_ledger(
    data_root: Path | str,
    explicit_secret: str = "",
) -> tuple[PersistentDualKeyring, AtomicNonceReplayLedger]:
    return resolve_card_dual_keyring(data_root, explicit_secret=explicit_secret), resolve_card_nonce_ledger(data_root)


def sign_personal_card_action(
    data_root: Path | str,
    *,
    card_kind: str,
    wid: str,
    nonce: str,
    task_rev: int = 1,
    plan_rev: int = 1,
    chan_ver: int = 1,
    hmac_secret: str = "",
) -> str:
    """Sign a Personal Solo interactive card action using 0o600 random PersistentDualKeyring."""
    kr = resolve_card_dual_keyring(data_root, explicit_secret=hmac_secret)
    return kr.sign(wid, task_rev, plan_rev, nonce, chan_ver, card_kind=card_kind)


_PERSONAL_SEC_STATUS_MAP: dict[str, str] = {
    "REPLAY_ALREADY_CONSUMED": "DUPLICATE_CARD_ACTION_SUPPRESSED",
    "CARD_SIGNATURE_REJECTED": "CARD_SIGNATURE_REJECTED",
    "CARD_SIGNATURE_MISSING_OR_INVALID": "CARD_SIGNATURE_MISSING_OR_INVALID",
    "UNAUTHORIZED_BYSTANDER": "UNAUTHORIZED_BYSTANDER",
}


def _verify_personal_card_action_security(
    data_root: Path | str,
    action_val: Mapping[str, Any],
    hmac_secret: str = "",
    *,
    fallback_nonce: str = "",
    actor_id: str = "",
) -> dict[str, Any] | None:
    dec = verify_inbound_card_action_fail_closed(
        action_val,
        data_root=data_root,
        actor_id=actor_id,
        fallback_nonce=fallback_nonce,
        explicit_secret=hmac_secret,
    )
    if dec.allowed:
        return None
    mapped_status = _PERSONAL_SEC_STATUS_MAP.get(dec.code, dec.code)
    toast_type = "info" if mapped_status == "DUPLICATE_CARD_ACTION_SUPPRESSED" else "warning"
    return {"status": mapped_status, "toast": {"type": toast_type, "content": dec.user_notice}}


def _dispatch_batch_cancel_via_kernel_or_local(
    data_root: Path | str,
    action_val: Mapping[str, Any],
    kernel: Any,
) -> dict[str, Any]:
    from xcsoa_runtime.l3.kernel import get_active_l3_kernel

    eff_kernel = kernel if kernel is not None else get_active_l3_kernel()
    rem_ids = [str(x).strip() for x in (action_val.get("reminder_ids") or ()) if str(x).strip()]
    if eff_kernel is not None:
        click = {
            "action_kind": "l3_batch_cancel_confirm",
            "operator_id": str(action_val.get("operator_open_id") or ""),
            "obligation_ids": list(action_val.get("obligation_ids") or ()),
            "draft_ids": list(action_val.get("draft_ids") or ()),
            "reminder_ids": rem_ids,
            "remote_calendar_event_refs": list(action_val.get("remote_calendar_event_refs") or ()),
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


def consume_batch_cancel_card_action(
    *,
    data_root: Path | str,
    action_val: Mapping[str, Any],
    form_value: Mapping[str, Any] | None = None,
    hmac_secret: str = "",
    kernel: Any = None,
) -> dict[str, Any]:
    """Verify HMAC + Nonce, then execute confirmed or aborted batch schedule/reminder cancellation."""
    _ = form_value
    blocked = _verify_personal_card_action_security(data_root, action_val, hmac_secret)
    if blocked is not None:
        return blocked
    action_kind = str(action_val.get("action_kind") or "l3_batch_cancel_confirm").strip()
    if action_kind == "l3_batch_cancel_abort":
        return {
            "status": "BATCH_CANCEL_ABORTED",
            "toast": {"type": "info", "content": "已暂不清除，保持现有提醒与日程不变"},
            "card_patch": build_l3_batch_cancelled_receipt_card(cancelled_count=0, aborted=True, now_ms=_now_ms()),
        }
    return _dispatch_batch_cancel_via_kernel_or_local(data_root, action_val, kernel)


def _make_v105_registry_handler(card_kind: str) -> Callable[..., dict[str, Any]]:
    def _handler(*, data_root: Path | str, action_val: Mapping[str, Any], form_value: Mapping[str, Any] | None = None, hmac_secret: str = "") -> dict[str, Any]:
        _ = form_value
        return dispatch_v105_card_callback(
            card_kind,
            data_root=data_root,
            val=action_val,
            load_todos_fn=_load_merged_personal_todos,
            write_todos_fn=_write_personal_todos_atomic_0600,
            tz=resolve_personal_timezone(),
            explicit_secret=hmac_secret,
        )

    return _handler


def register_personal_solo_card_kinds() -> None:
    """Register Personal Solo Schema 2.0 preference, batch-cancel, and v1.0.5 Turtle cards."""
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
    v105_specs = (
        (PERSONAL_RETRY_TURN_CARD_KIND, "小乌龟 · 正在重新处理"),
        (PERSONAL_REMINDER_CARD_KIND, "小乌龟提醒状态已更新"),
        (PERSONAL_MEMORY_RECEIPT_KIND, "小乌龟 · 长期记忆状态已更新"),
        (PERSONAL_CHOICE_CARD_KIND, "小乌龟 · 已收到你的选择"),
        (PERSONAL_MORNING_CONTINUITY_KIND, "早安 · 话题状态已更新"),
    )
    for kind, fb_title in v105_specs:
        register_card_kind(
            CardKindSpec(
                kind=kind,
                handler=_make_v105_registry_handler(kind),
                scope_modes=frozenset({"p2p"}),
                fallback_title=fb_title,
            )
        )


register_personal_solo_card_kinds()

__all__ = [
    "AUTO_STICKY_WINDOW_MS",
    "FEISHU_CARD_MAX_UTF8_BYTES",
    "GLOBAL_CARD_PROTOCOL_REGISTRY",
    "L3_BATCH_CANCEL_CARD_KIND",
    "MAX_TOOL_STEPS",
    "PERSONAL_CHOICE_CARD_KIND",
    "PERSONAL_MEMORY_RECEIPT_KIND",
    "PERSONAL_MORNING_CONTINUITY_KIND",
    "PERSONAL_PREFS_CARD_KIND",
    "PERSONAL_REMINDER_CARD_KIND",
    "PERSONAL_RETRY_TURN_CARD_KIND",
    "PERSONAL_STATIC_TOOLS",
    "PersonalAutoStickyCache",
    "V105_CARD_KINDS",
    "_load_merged_personal_todos",
    "_write_personal_todos_atomic_0600",
    "auto_select_personal_slot_role",
    "build_personal_final_card",
    "build_personal_solo_preference_card",
    "build_personal_status_trace_card",
    "cancel_local_personal_reminder",
    "claim_due_personal_reminders",
    "compute_static_prefix_sha256",
    "consume_batch_cancel_card_action",
    "consume_solo_preference_card_submit",
    "execute_personal_tool_call",
    "format_local_time_anchor",
    "format_local_wall_clock",
    "is_preference_intent",
    "load_open_personal_reminders",
    "register_personal_solo_card_kinds",
    "resolve_personal_timezone",
    "should_deliver_interactive_card",
    "sign_personal_card_action",
]
