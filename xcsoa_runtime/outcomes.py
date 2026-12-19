"""Ephemeral reactive attempt outcomes; never canonical Outbox lifecycle."""
from dataclasses import dataclass, field
from enum import Enum
class GenerateState(str,Enum):
    GENERATED="GENERATED"
    FAILED="FAILED"
class SendState(str,Enum):
    SENT="SENT"
    FAILED="FAILED"
    UNKNOWN_DELIVERY="UNKNOWN_DELIVERY"
@dataclass(frozen=True)
class GenerateOutcome:
    state: GenerateState
    text: str=""
    error_code: str=""
@dataclass(frozen=True)
class SendAttemptOutcome:
    state: SendState
    external_id: str=""
    error_code: str=""
    dispatched: bool=False
@dataclass(frozen=True)
class ReactiveOutcome:
    generation: GenerateOutcome
    send: SendAttemptOutcome

@dataclass(frozen=True)
class PreparedReply:
    """Request-bound ephemeral result, never an Outbox record or cached grant."""
    generation: GenerateOutcome
    context: object = field(repr=False)
    issuer: object = field(repr=False, compare=False)
