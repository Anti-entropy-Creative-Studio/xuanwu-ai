"""Tessera loop safety coordinator: soft-bounce + hard-breaker tool guard & dual-track token meter.

- Wraps `DuplicateToolCallInterceptor` (preserving Wave 2 47-scenario `evaluate` parity) with
  EX-01/EX-04 host behavior: 2nd identical call -> soft sanitized `reject_content` bounce;
  >= 3rd identical call -> hard circuit breaker trip (zero Slot-0 prefix mutation).
- Orthogonal dual-track token meter (empirical local cross-validation verdict #1):
  * QW-01 overflow clamp (`estimate_qw01_ceiling_tokens`): conservative upper bound
    (1.5 tok/CJK + 0.45 tok/ASCII) reserving >= 5% (1,638 tok) margin on 32,768 windows.
  * P-09 19,005 hinge watermark (`estimate_p09_calibrated_context_tokens`): anchors to latest
    server-reported `input_tokens` / `prompt_tokens` (STRICTLY excluding `reasoning_tokens`)
    plus calibrated delta (0.85 tok/CJK + 0.35 tok/ASCII).

Zero elif, every function AST <= 4, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import math
from typing import Any, Literal, Mapping, Sequence

from xcsoa_runtime.workspace.wave2_execution_guards import (
    DuplicateToolCallInterceptor,
    canonical_tool_call_fingerprint,
)

LoopGuardAction = Literal[
    "ALLOW_UNIQUE_CALL",
    "SOFT_BOUNCE_REJECT_CONTENT",
    "HARD_CIRCUIT_BREAKER_TRIPPED",
]

DEFAULT_CONTEXT_LIMIT = 32_768
QW01_MIN_SAFETY_MARGIN_RATIO = 0.05
HARD_LOOP_BREAKER_THRESHOLD = 3


def _count_cjk_and_ascii(text: str) -> tuple[int, int]:
    cjk = 0
    other = 0
    for ch in text:
        if ord(ch) > 127:
            cjk += 1
            continue
        other += 1
    return cjk, other


def _flatten_to_text(payload: Any) -> str:
    if isinstance(payload, str):
        return payload
    if isinstance(payload, (Mapping, list, tuple)):
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return str(payload or "")


def estimate_qw01_ceiling_tokens(payload: Any) -> int:
    """Conservative upper-bound token estimate for QW-01 overflow protection (1.5 tok/CJK + 0.45 tok/ASCII)."""
    text = _flatten_to_text(payload)
    if not text:
        return 0
    cjk, ascii_n = _count_cjk_and_ascii(text)
    return int(math.ceil(cjk * 1.5 + ascii_n * 0.45))


def clamp_qw01_max_tokens(
    *,
    context_limit: int = DEFAULT_CONTEXT_LIMIT,
    prompt_tokens: int,
    requested_max: int,
    min_safety_margin_ratio: float = QW01_MIN_SAFETY_MARGIN_RATIO,
) -> int:
    """Clamp requested max_tokens preserving >= 5% (1,638 tok at 32K) safety margin."""
    cap = max(512, int(context_limit))
    margin = int(math.ceil(cap * max(0.0, float(min_safety_margin_ratio))))
    available = max(64, cap - max(0, int(prompt_tokens)) - margin)
    return min(max(64, int(requested_max)), available)


def _extract_server_input_tokens(live_work: Mapping[str, Any]) -> tuple[int | None, int]:
    """Read server-reported prompt/input_tokens (strictly excluding reasoning_tokens) & obs cursor."""
    stats = live_work.get("_last_model_stats") or live_work.get("last_usage") or live_work.get("stats") or {}
    if not isinstance(stats, Mapping):
        return None, 0
    raw = stats.get("input_tokens")
    if raw is None:
        raw = stats.get("prompt_tokens")
    if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
        return raw, int(stats.get("obs_count_at_usage") or 0)
    return None, 0


def estimate_p09_calibrated_delta_tokens(payload: Any) -> int:
    """Calibrated Qwen delta estimate for P-09 hinge gating (0.85 tok/CJK + 0.35 tok/ASCII)."""
    text = _flatten_to_text(payload)
    if not text:
        return 0
    cjk, ascii_n = _count_cjk_and_ascii(text)
    return int(math.ceil(cjk * 0.85 + ascii_n * 0.35))


def estimate_p09_calibrated_context_tokens(
    live_work: Mapping[str, Any],
    obs_list: Sequence[Any] = (),
) -> int:
    """Anchor P-09 19,005 hinge watermark to server input_tokens + calibrated delta (excludes reasoning_tokens)."""
    explicit = live_work.get("_estimated_context_tokens")
    if isinstance(explicit, int) and not isinstance(explicit, bool) and explicit >= 0:
        return explicit
    server_in, cursor = _extract_server_input_tokens(live_work)
    if server_in is not None:
        new_slice = obs_list[max(0, cursor):]
        delta_tok = sum(estimate_p09_calibrated_delta_tokens(ob) for ob in new_slice)
        return server_in + delta_tok
    base_prompt_tok = int(live_work.get("_slot0_prompt_tokens") or 0)
    obs_tok = sum(estimate_p09_calibrated_delta_tokens(ob) for ob in obs_list)
    return base_prompt_tok + obs_tok


@dataclass(frozen=True, slots=True)
class LoopToolSafetyVerdict:
    action: LoopGuardAction
    allowed: bool
    fingerprint: str
    hit_count: int
    reject_content: str

    @property
    def guidance_message(self) -> str:
        return self.reject_content


class LoopSafetyCoordinator:
    """Within-turn duplicate tool-call safety coordinator (soft bounce on #2, hard breaker on >=#3)."""

    def __init__(self, *, hard_threshold: int = HARD_LOOP_BREAKER_THRESHOLD) -> None:
        self._hard_threshold = max(2, int(hard_threshold))
        self._interceptor = DuplicateToolCallInterceptor()
        self._counts: dict[str, int] = {}

    def evaluate_tool_call(
        self,
        tool_name: str,
        args: Any,
        *,
        retry_epoch: int = 0,
    ) -> LoopToolSafetyVerdict:
        fp = canonical_tool_call_fingerprint(tool_name, args, retry_epoch=retry_epoch)
        hits = self._counts.get(fp, 0) + 1
        self._counts[fp] = hits
        self._interceptor.evaluate(tool_name, args, retry_epoch=retry_epoch)
        if hits == 1:
            return LoopToolSafetyVerdict("ALLOW_UNIQUE_CALL", True, fp, hits, "")
        if hits < self._hard_threshold:
            return LoopToolSafetyVerdict(
                "SOFT_BOUNCE_REJECT_CONTENT",
                False,
                fp,
                hits,
                f"本轮已使用相同参数调用过 {tool_name}，请更换查询条件或直接基于已有证据汇总作答。",
            )
        return LoopToolSafetyVerdict(
            "HARD_CIRCUIT_BREAKER_TRIPPED",
            False,
            fp,
            hits,
            f"检测到 {tool_name} 同参循环达到阈值（{hits} 次），已触发硬熔断收束本轮。",
        )

    def reset_turn(self) -> None:
        self._interceptor.reset_turn()
        self._counts.clear()
