"""Message signal pre-decoding: deterministic facts vs inferred heuristic candidates.

Separates objective physical attributes (length, tokens, types, timestamps)
from model/heuristic inferences (importance, action directives, decision markers).
All inferred fields are explicitly marked epistemic_status="INFERRED_CANDIDATE".
Never mutates L1 raw messages or creates a second identity/source store.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import re

from xcsoa_runtime.context.derived.bundle import EvidenceMessage

CODE_BLOCK_PATTERN = re.compile(r"```[\s\S]*?```")
MENTION_PATTERN = re.compile(r"@[A-Za-z0-9_\-\u4e00-\u9fa5]+")
ACTION_KEYWORDS = frozenset({"请确认", "请修改", "review", "approve", "fix", "update", "action", "todo", "请核对", "需要修改"})
DECISION_KEYWORDS = frozenset({"决定", "采用", "推翻", "恢复", "decided", "approved", "revert", "supersede", "finalized", "达成一致"})


@dataclass(frozen=True)
class MessageSignals:
    message_ref: str
    char_length: int
    byte_length: int
    estimated_tokens: int
    time_bucket_minute: str
    time_bucket_hour: str
    time_bucket_date: str
    content_types: tuple[str, ...]
    has_code_block: bool
    has_mention: bool
    has_attachments: bool
    # Inferred heuristic candidates
    action_directive_detected: bool
    decision_keyword_detected: bool
    base_importance_score: float
    epistemic_status: str = "INFERRED_CANDIDATE"

    def to_dict(self):
        return dict(
            message_ref=self.message_ref,
            char_length=self.char_length,
            byte_length=self.byte_length,
            estimated_tokens=self.estimated_tokens,
            time_bucket_minute=self.time_bucket_minute,
            time_bucket_hour=self.time_bucket_hour,
            time_bucket_date=self.time_bucket_date,
            content_types=list(self.content_types),
            has_code_block=self.has_code_block,
            has_mention=self.has_mention,
            has_attachments=self.has_attachments,
            action_directive_detected=self.action_directive_detected,
            decision_keyword_detected=self.decision_keyword_detected,
            base_importance_score=self.base_importance_score,
            epistemic_status=self.epistemic_status,
        )


def decode_message_signals(msg: EvidenceMessage) -> MessageSignals:
    """Pure function extracting deterministic facts and heuristic candidates from an EvidenceMessage."""
    text = msg.text
    text_bytes = text.encode("utf-8")
    char_len = len(text)
    byte_len = len(text_bytes)

    # Heuristic token estimate: roughly 1 token per 3 bytes for utf-8 text, min 1
    estimated_tokens = max(1, byte_len // 3)

    # Time buckets (UTC)
    dt = datetime.fromtimestamp(msg.created_at_ms / 1000.0, tz=timezone.utc)
    minute_bucket = dt.strftime("%Y-%m-%dT%H:%M")
    hour_bucket = dt.strftime("%Y-%m-%dT%H")
    date_bucket = dt.strftime("%Y-%m-%d")

    # Content types and patterns
    has_code = bool(CODE_BLOCK_PATTERN.search(text))
    has_mention = bool(MENTION_PATTERN.search(text))
    has_attach = len(msg.resource_refs) > 0

    content_types = ["text"]
    if has_code:
        content_types.append("code_block")
    for r in msg.resource_refs:
        if r.resource_type not in content_types:
            content_types.append(r.resource_type)

    # Heuristic inference: Action directives
    lower_text = text.lower()
    action_detected = any(k in lower_text or k in text for k in ACTION_KEYWORDS)

    # Heuristic inference: Decision keywords
    decision_detected = any(k in lower_text or k in text for k in DECISION_KEYWORDS)

    # Importance score calculation: baseline 0.3
    importance = 0.3
    if char_len > 100:
        importance += 0.15
    if has_code:
        importance += 0.2
    if has_attach:
        importance += 0.15
    if action_detected:
        importance += 0.1
    if decision_detected:
        importance += 0.25
    importance = min(1.0, round(importance, 2))

    return MessageSignals(
        message_ref=msg.message_ref,
        char_length=char_len,
        byte_length=byte_len,
        estimated_tokens=estimated_tokens,
        time_bucket_minute=minute_bucket,
        time_bucket_hour=hour_bucket,
        time_bucket_date=date_bucket,
        content_types=tuple(content_types),
        has_code_block=has_code,
        has_mention=has_mention,
        has_attachments=has_attach,
        action_directive_detected=action_detected,
        decision_keyword_detected=decision_detected,
        base_importance_score=importance,
        epistemic_status="INFERRED_CANDIDATE",
    )
