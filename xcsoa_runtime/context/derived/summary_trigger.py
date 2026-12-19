"""Summary trigger policy and shadow evaluation.

Pure function evaluating whether an updated summary calculation should be triggered
based on message counts, token thresholds, decision points, stage boundaries, or budget holds.
Shadow mode produces trigger recommendations without executing blocking external calls.
"""
from dataclasses import dataclass
from typing import Sequence

from xcsoa_runtime.context.derived.bundle import EvidenceMessage
from xcsoa_runtime.context.derived.message_signals import decode_message_signals


@dataclass(frozen=True)
class SummaryTriggerDecision:
    should_trigger: bool
    trigger_reason: str  # THRESHOLD_REACHED, DECISION_POINT, STAGE_BOUNDARY, BUDGET_HOLD
    estimated_token_savings: float  # Estimated savings ratio (0.0 to 1.0)
    metrics: dict


class SummaryTriggerPolicy:
    """Configurable pure policy deciding when to trigger summary rebuilds."""

    def __init__(
        self,
        *,
        min_messages: int = 3,
        max_messages_threshold: int = 15,
        min_estimated_tokens: int = 100,
        max_estimated_tokens: int = 4000,
        silence_gap_ms: int = 1_800_000,  # 30 minutes
    ):
        self.min_messages = min_messages
        self.max_messages_threshold = max_messages_threshold
        self.min_estimated_tokens = min_estimated_tokens
        self.max_estimated_tokens = max_estimated_tokens
        self.silence_gap_ms = silence_gap_ms

    def evaluate(
        self,
        messages: Sequence[EvidenceMessage],
        *,
        last_summary_message_count: int = 0,
        current_time_ms: int | None = None,
    ) -> SummaryTriggerDecision:
        msg_count = len(messages)
        new_messages = msg_count - last_summary_message_count

        if msg_count == 0:
            return SummaryTriggerDecision(
                should_trigger=False,
                trigger_reason="BUDGET_HOLD",
                estimated_token_savings=1.0,
                metrics=dict(msg_count=0, new_messages=0, total_tokens=0),
            )

        # Decode signals for messages
        signals = [decode_message_signals(m) for m in messages]
        total_tokens = sum(s.estimated_tokens for s in signals)
        decision_detected = any(s.decision_keyword_detected for s in signals)
        max_importance = max((s.base_importance_score for s in signals), default=0.0)

        metrics = dict(
            msg_count=msg_count,
            new_messages=new_messages,
            total_tokens=total_tokens,
            decision_detected=decision_detected,
            max_importance=max_importance,
        )

        # 1. Budget hold: insufficient new messages and no key decision
        if new_messages < self.min_messages and not (decision_detected and max_importance >= 0.5):
            return SummaryTriggerDecision(
                should_trigger=False,
                trigger_reason="BUDGET_HOLD",
                estimated_token_savings=0.85,
                metrics=metrics,
            )

        # 2. Decision point trigger: major decision or conclusion reached
        if decision_detected and max_importance >= 0.5:
            return SummaryTriggerDecision(
                should_trigger=True,
                trigger_reason="DECISION_POINT",
                estimated_token_savings=0.0,
                metrics=metrics,
            )

        # 3. Threshold reached: volume of messages or tokens exceeds threshold
        if new_messages >= self.max_messages_threshold or total_tokens >= self.max_estimated_tokens:
            return SummaryTriggerDecision(
                should_trigger=True,
                trigger_reason="THRESHOLD_REACHED",
                estimated_token_savings=0.0,
                metrics=metrics,
            )

        # 4. Stage boundary trigger: conversation paused or session silence
        if current_time_ms is not None and len(messages) >= self.min_messages:
            last_msg_time = max(m.created_at_ms for m in messages)
            if (current_time_ms - last_msg_time) >= self.silence_gap_ms:
                return SummaryTriggerDecision(
                    should_trigger=True,
                    trigger_reason="STAGE_BOUNDARY",
                    estimated_token_savings=0.0,
                    metrics=metrics,
                )

        # Default: hold summary within budget
        return SummaryTriggerDecision(
            should_trigger=False,
            trigger_reason="BUDGET_HOLD",
            estimated_token_savings=0.5,
            metrics=metrics,
        )
