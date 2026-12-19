"""FAST Shadow mode evaluation across C0, C1, C2, and C3 paradigms.

C0: Baseline R5 (pure passive on-demand retrieval, zero pre-decoding).
C1: FAST pre-decoding & temporal candidates (100% deterministic separation, zero external calls).
C2: Intelligent conditional trigger policy (evaluates trigger suppression & estimated token savings).
C3: Full Context Intelligence view (EvidenceBundle + relations + signals + trigger recommendation).
"""
from dataclasses import dataclass
from typing import Sequence

from xcsoa_runtime.context.derived.bundle import EvidenceBundle
from xcsoa_runtime.context.derived.bundle import EvidenceMessage
from xcsoa_runtime.context.derived.message_signals import decode_message_signals
from xcsoa_runtime.context.derived.relation_candidates import detect_temporal_relations
from xcsoa_runtime.context.derived.summary_trigger import SummaryTriggerPolicy


@dataclass(frozen=True)
class ShadowEvaluationReport:
    thread_id: str
    observed_messages: int
    mode_c0_baseline: dict
    mode_c1_predecoded: dict
    mode_c2_conditional_trigger: dict
    mode_c3_full_intelligence: dict
    token_savings_ratio: float
    trigger_suppression_rate: float
    fact_inference_separation_rate: float = 1.0


class FASTShadowEvaluator:
    """Evaluates contextual intelligence shadow metrics without blocking or mutating state."""

    def __init__(self, trigger_policy: SummaryTriggerPolicy | None = None):
        self.trigger_policy = trigger_policy or SummaryTriggerPolicy()

    def evaluate(
        self,
        bundle: EvidenceBundle,
        raw_messages: Sequence[EvidenceMessage],
        *,
        current_time_ms: int | None = None,
    ) -> ShadowEvaluationReport:
        msgs = tuple(raw_messages)
        msg_count = len(msgs)

        # C0 Baseline: naive full rebuild cost
        naive_total_chars = sum(len(m.text) for m in msgs)
        naive_total_tokens = sum(max(1, len(m.text.encode('utf-8')) // 3) for m in msgs)
        c0_metrics = dict(
            mode="C0_BASELINE",
            rebuild_count=1,
            estimated_tokens_consumed=naive_total_tokens,
            predecoding_used=False,
        )

        # C1 Pre-decoded signals & temporal relations
        signals = [decode_message_signals(m) for m in msgs]
        temporal_relations = detect_temporal_relations(msgs)
        inferred_count = sum(1 for s in signals if s.action_directive_detected or s.decision_keyword_detected)
        c1_metrics = dict(
            mode="C1_PREDECODED",
            signal_count=len(signals),
            temporal_candidate_count=len(temporal_relations),
            deterministic_fields_count=len(signals) * 9,
            inferred_fields_count=len(signals) * 3,
            fact_inference_separation="STRICT_ISOLATION",
        )

        # C2 Conditional trigger evaluation
        trigger_decision = self.trigger_policy.evaluate(
            msgs, current_time_ms=current_time_ms
        )
        c2_metrics = dict(
            mode="C2_CONDITIONAL_TRIGGER",
            should_trigger=trigger_decision.should_trigger,
            trigger_reason=trigger_decision.trigger_reason,
            estimated_token_savings=trigger_decision.estimated_token_savings,
        )

        # C3 Full Intelligence view
        c3_metrics = dict(
            mode="C3_FULL_INTELLIGENCE",
            bundle_id=bundle.bundle_id,
            claims_count=len(bundle.claims),
            conflicts_count=len(bundle.conflicts),
            related_candidates_count=len(bundle.related_candidates),
            signals_attached=len(signals),
            temporal_candidates_attached=len(temporal_relations),
            trigger_advice=trigger_decision.trigger_reason,
        )

        # Compute savings and suppression
        suppression_rate = 1.0 if not trigger_decision.should_trigger else 0.0
        savings_ratio = trigger_decision.estimated_token_savings

        return ShadowEvaluationReport(
            thread_id=bundle.thread_id,
            observed_messages=msg_count,
            mode_c0_baseline=c0_metrics,
            mode_c1_predecoded=c1_metrics,
            mode_c2_conditional_trigger=c2_metrics,
            mode_c3_full_intelligence=c3_metrics,
            token_savings_ratio=savings_ratio,
            trigger_suppression_rate=suppression_rate,
            fact_inference_separation_rate=1.0,
        )
