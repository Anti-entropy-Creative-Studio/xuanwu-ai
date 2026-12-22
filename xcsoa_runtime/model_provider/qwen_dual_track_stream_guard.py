"""Unified 64-char sliding-window loop breaker for :8000 reasoning_content and content tracks."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Callable, Literal

WINDOW_CHARS = 64
SLIDING_BUFFER_CHARS = 384
MIN_PERIOD_CHARS = 16
MAX_PERIOD_CHARS = 96
REPEAT_THRESHOLD = 3
TrackKind = Literal["thought", "text"]


def _has_periodic_suffix_repeat(buf: str, repeat_count: int = REPEAT_THRESHOLD) -> bool:
    """Chunk-boundary-invariant detector for periodic tandem repeats p in [16, 96]."""
    max_p = min(MAX_PERIOD_CHARS, len(buf) // repeat_count)
    return any(
        buf.endswith(buf[-p:] * repeat_count)
        for p in range(MIN_PERIOD_CHARS, max_p + 1)
    )


@dataclass(frozen=True, slots=True)
class StreamGuardVerdict:
    aborted: bool
    reason: Literal["OK", "REASONING_LOOP_ABORTED", "CONTENT_LOOP_ABORTED", "EXEMPT_STATEFUL_READ"]
    track: TrackKind
    clamped_max_tokens: int


def clamp_output_tokens(context_limit: int, prompt_tokens: int, requested_max: int, safety_margin: int = 512) -> int:
    available = max(64, context_limit - max(0, prompt_tokens) - max(0, safety_margin))
    return min(max(64, requested_max), available)


class QwenDualTrackStreamGuard:
    """Detects 64-char sliding repetition across both reasoning_content and assistant content."""

    def __init__(self, context_limit: int = 32768, prompt_tokens: int = 0, requested_max: int = 4096) -> None:
        self._buffers: dict[TrackKind, str] = {"thought": "", "text": ""}
        self._counts: dict[tuple[TrackKind, bytes], int] = {}
        self._clamped = clamp_output_tokens(context_limit, prompt_tokens, requested_max)

    def _record_window_hit(self, track: TrackKind, delta_text: str) -> int:
        buf = (self._buffers[track] + delta_text)[-SLIDING_BUFFER_CHARS:]
        self._buffers[track] = buf
        if _has_periodic_suffix_repeat(buf, REPEAT_THRESHOLD):
            return REPEAT_THRESHOLD
        if len(buf) < WINDOW_CHARS:
            return 0
        tail_digest = hashlib.blake2b(buf[-WINDOW_CHARS:].encode("utf-8"), digest_size=16).digest()
        key = (track, tail_digest)
        hits = self._counts.get(key, 0) + 1
        self._counts[key] = hits
        return hits

    def observe_delta(
        self,
        track: TrackKind,
        delta_text: str,
        abort_request_fn: Callable[[], None] | None = None,
        stateful_poll_exempt: bool = False,
    ) -> StreamGuardVerdict:
        if stateful_poll_exempt or not delta_text:
            exempt_reason = {True: "EXEMPT_STATEFUL_READ", False: "OK"}[stateful_poll_exempt]
            return StreamGuardVerdict(False, exempt_reason, track, self._clamped)  # type: ignore[arg-type]
        if self._record_window_hit(track, delta_text) < REPEAT_THRESHOLD:
            return StreamGuardVerdict(False, "OK", track, self._clamped)
        if abort_request_fn is not None:
            abort_request_fn()
        reason = {"thought": "REASONING_LOOP_ABORTED", "text": "CONTENT_LOOP_ABORTED"}[track]
        return StreamGuardVerdict(True, reason, track, self._clamped)  # type: ignore[arg-type]
