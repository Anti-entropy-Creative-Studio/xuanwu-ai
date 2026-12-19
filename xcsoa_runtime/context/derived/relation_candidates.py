"""Temporal and cross-message relation candidates.

Extracts temporal clustering, burst discussions, session boundaries, and delayed responses.
All produced relations are marked CANDIDATE_NOT_SOURCE and never alter Raw L1.
"""
from dataclasses import dataclass
from typing import Iterable

from xcsoa_runtime.context.derived.bundle import EvidenceMessage


@dataclass(frozen=True)
class TemporalCandidate:
    relation_type: str  # TEMPORAL_BURST, SESSION_BOUNDARY, DELAYED_RESPONSE
    source_message_ref: str
    target_message_ref: str
    time_delta_ms: int
    status: str = "CANDIDATE_NOT_SOURCE"

    def to_dict(self):
        return dict(
            relation_type=self.relation_type,
            source_message_ref=self.source_message_ref,
            target_message_ref=self.target_message_ref,
            time_delta_ms=self.time_delta_ms,
            status=self.status,
        )


def detect_temporal_relations(
    messages: Iterable[EvidenceMessage],
    *,
    burst_threshold_ms: int = 300_000,       # 5 minutes
    session_boundary_ms: int = 1_800_000,    # 30 minutes
) -> tuple[TemporalCandidate, ...]:
    """Pure function extracting temporal candidate relations from sorted messages."""
    sorted_msgs = sorted(messages, key=lambda m: (m.created_at_ms, m.message_ref))
    if len(sorted_msgs) < 2:
        return ()

    candidates = []
    for i in range(1, len(sorted_msgs)):
        prev = sorted_msgs[i - 1]
        curr = sorted_msgs[i]
        delta = curr.created_at_ms - prev.created_at_ms

        if delta <= burst_threshold_ms:
            candidates.append(TemporalCandidate(
                relation_type="TEMPORAL_BURST",
                source_message_ref=prev.message_ref,
                target_message_ref=curr.message_ref,
                time_delta_ms=delta,
            ))
        elif delta >= session_boundary_ms:
            rel_type = "SESSION_BOUNDARY" if delta >= 3_600_000 else "DELAYED_RESPONSE"
            candidates.append(TemporalCandidate(
                relation_type=rel_type,
                source_message_ref=prev.message_ref,
                target_message_ref=curr.message_ref,
                time_delta_ms=delta,
            ))

    return tuple(candidates)
