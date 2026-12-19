"""WO-01: HumanCadenceGovernor — global concurrency=1 with human reading jitter and sliding-window caps.

Enforces OD-WEB-03:
- Global concurrency hard lock: MAX_CONCURRENCY = 1 (never parallel scraping).
- Adjacent outbound request random jitter: 1.8s - 3.5s (arXiv >= 3.0s, capped at 3.5s).
- Sliding-window budgets: <= 4 requests / 60s, <= 25 requests / 3600s.
- Budget exhaustion fails fast with CADENCE_BUDGET_EXHAUSTED (no unbounded waiting).
- Uses its own isolated threading.Lock (never shared with wake_cooldown_guard).
"""
from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
import random
import threading
import time
from typing import Callable, Iterator


MAX_CONCURRENCY = 1
DEFAULT_MIN_JITTER_S = 1.8
DEFAULT_MAX_JITTER_S = 3.5
ARXIV_MIN_JITTER_S = 3.0
DEFAULT_MAX_PER_MINUTE = 4
DEFAULT_MAX_PER_HOUR = 25

ARXIV_HOSTS = frozenset({"arxiv.org", "export.arxiv.org"})


class CadenceBudgetExhaustedError(RuntimeError):
    """Raised immediately when 1-minute or 1-hour public egress budget is exhausted."""

    code = "CADENCE_BUDGET_EXHAUSTED"

    def __init__(self, message: str, *, window: str, count: int, limit: int):
        super().__init__(message)
        self.window = window
        self.count = count
        self.limit = limit


@dataclass(frozen=True)
class CadenceReceipt:
    host: str
    started_monotonic: float
    completed_monotonic: float
    waited_seconds: float
    gap_from_prev_complete_s: float | None
    minute_window_count: int
    hour_window_count: int
    tcp_connect_aborted: bool = False


class HumanCadenceGovernor:
    """Process-wide single-concurrency human-paced outbound request governor."""

    def __init__(
        self,
        *,
        min_jitter_s: float = DEFAULT_MIN_JITTER_S,
        max_jitter_s: float = DEFAULT_MAX_JITTER_S,
        arxiv_min_jitter_s: float = ARXIV_MIN_JITTER_S,
        max_per_minute: int = DEFAULT_MAX_PER_MINUTE,
        max_per_hour: int = DEFAULT_MAX_PER_HOUR,
        clock_fn: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        rng_fn: Callable[[float, float], float] | None = None,
    ):
        if min_jitter_s < 0 or max_jitter_s < min_jitter_s:
            raise ValueError("INVALID_JITTER_BOUNDS")
        if arxiv_min_jitter_s < min_jitter_s or arxiv_min_jitter_s > max_jitter_s:
            raise ValueError("INVALID_ARXIV_JITTER_BOUNDS")
        if max_per_minute < 1 or max_per_hour < max_per_minute:
            raise ValueError("INVALID_WINDOW_LIMITS")

        self.max_concurrency = MAX_CONCURRENCY
        self.min_jitter_s = float(min_jitter_s)
        self.max_jitter_s = float(max_jitter_s)
        self.arxiv_min_jitter_s = float(arxiv_min_jitter_s)
        self.max_per_minute = int(max_per_minute)
        self.max_per_hour = int(max_per_hour)

        self._clock = clock_fn or time.monotonic
        self._sleep = sleep_fn or time.sleep
        self._rng = rng_fn or random.uniform

        # Isolated lock dedicated solely to public web egress serialization.
        self._egress_lock = threading.Lock()
        self._metrics_lock = threading.Lock()
        self._minute_timestamps: deque[float] = deque()
        self._hour_timestamps: deque[float] = deque()
        self._last_completed_monotonic: float | None = None
        self._last_aborted_by_host: dict[str, float] = {}
        self._active_in_flight: int = 0
        self._peak_in_flight: int = 0
        self._total_requests: int = 0
        self._history: deque[CadenceReceipt] = deque(maxlen=256)

    def _prune_windows(self, now: float) -> None:
        while self._minute_timestamps and (now - self._minute_timestamps[0]) >= 60.0:
            self._minute_timestamps.popleft()
        while self._hour_timestamps and (now - self._hour_timestamps[0]) >= 3600.0:
            self._hour_timestamps.popleft()

    def check_budget_available(self) -> dict[str, int | bool]:
        """Non-mutating budget snapshot used as a RuntimeToolRegistry dependency check."""
        with self._metrics_lock:
            now = self._clock()
            self._prune_windows(now)
            m_cnt = len(self._minute_timestamps)
            h_cnt = len(self._hour_timestamps)
            return {
                "ok": m_cnt < self.max_per_minute and h_cnt < self.max_per_hour,
                "minute_used": m_cnt,
                "minute_limit": self.max_per_minute,
                "hour_used": h_cnt,
                "hour_limit": self.max_per_hour,
                "max_concurrency": self.max_concurrency,
                "peak_in_flight": self._peak_in_flight,
            }

    def snapshot_metrics(self) -> dict[str, object]:
        with self._metrics_lock:
            now = self._clock()
            self._prune_windows(now)
            gaps = [
                r.gap_from_prev_complete_s
                for r in self._history
                if r.gap_from_prev_complete_s is not None and not r.tcp_connect_aborted
            ]
            return {
                "max_concurrency": self.max_concurrency,
                "active_in_flight": self._active_in_flight,
                "peak_in_flight": self._peak_in_flight,
                "total_requests": self._total_requests,
                "minute_window_count": len(self._minute_timestamps),
                "minute_window_limit": self.max_per_minute,
                "hour_window_count": len(self._hour_timestamps),
                "hour_window_limit": self.max_per_hour,
                "adjacent_gaps_s": gaps,
                "receipts": [
                    {
                        "host": r.host,
                        "started_monotonic": round(r.started_monotonic, 6),
                        "completed_monotonic": round(r.completed_monotonic, 6),
                        "waited_seconds": round(r.waited_seconds, 4),
                        "gap_from_prev_complete_s": (
                            round(r.gap_from_prev_complete_s, 4)
                            if r.gap_from_prev_complete_s is not None
                            else None
                        ),
                        "tcp_connect_aborted": r.tcp_connect_aborted,
                    }
                    for r in self._history
                ],
            }

    @contextmanager
    def acquire(self, *, host: str) -> Iterator[dict[str, float | str | None]]:
        """Acquire exclusive outbound slot (concurrency=1), enforce sliding caps and random jitter."""
        norm_host = (host or "").strip().lower().rstrip(".")
        with self._egress_lock:
            now = self._clock()
            with self._metrics_lock:
                self._prune_windows(now)
                if len(self._minute_timestamps) >= self.max_per_minute:
                    raise CadenceBudgetExhaustedError(
                        f"CADENCE_BUDGET_EXHAUSTED: minute window {len(self._minute_timestamps)}/{self.max_per_minute}",
                        window="minute",
                        count=len(self._minute_timestamps),
                        limit=self.max_per_minute,
                    )
                if len(self._hour_timestamps) >= self.max_per_hour:
                    raise CadenceBudgetExhaustedError(
                        f"CADENCE_BUDGET_EXHAUSTED: hour window {len(self._hour_timestamps)}/{self.max_per_hour}",
                        window="hour",
                        count=len(self._hour_timestamps),
                        limit=self.max_per_hour,
                    )

            waited = 0.0
            # Compare against last real HTTP completion, plus same-host TCP abort timestamp (RET-02).
            prev_completed = self._last_completed_monotonic
            same_host_abort = self._last_aborted_by_host.get(norm_host)
            effective_prev = prev_completed
            if same_host_abort is not None and (effective_prev is None or same_host_abort > effective_prev):
                effective_prev = same_host_abort
            if effective_prev is not None:
                low = self.arxiv_min_jitter_s if norm_host in ARXIV_HOSTS else self.min_jitter_s
                target_gap = float(self._rng(low, self.max_jitter_s))
                target_gap = max(low, min(self.max_jitter_s, target_gap))
                elapsed = max(0.0, now - effective_prev)
                remaining = target_gap - elapsed
                if remaining > 0.0:
                    self._sleep(remaining)
                    waited = remaining
                    now = self._clock()

            # Re-verify window caps after sleep and record start.
            with self._metrics_lock:
                self._prune_windows(now)
                if len(self._minute_timestamps) >= self.max_per_minute:
                    raise CadenceBudgetExhaustedError(
                        f"CADENCE_BUDGET_EXHAUSTED: minute window {len(self._minute_timestamps)}/{self.max_per_minute}",
                        window="minute",
                        count=len(self._minute_timestamps),
                        limit=self.max_per_minute,
                    )
                if len(self._hour_timestamps) >= self.max_per_hour:
                    raise CadenceBudgetExhaustedError(
                        f"CADENCE_BUDGET_EXHAUSTED: hour window {len(self._hour_timestamps)}/{self.max_per_hour}",
                        window="hour",
                        count=len(self._hour_timestamps),
                        limit=self.max_per_hour,
                    )
                self._active_in_flight += 1
                if self._active_in_flight > self._peak_in_flight:
                    self._peak_in_flight = self._active_in_flight
                self._total_requests += 1
                self._minute_timestamps.append(now)
                self._hour_timestamps.append(now)
                m_cnt = len(self._minute_timestamps)
                h_cnt = len(self._hour_timestamps)

            started = now
            gap = (started - prev_completed) if prev_completed is not None else None
            lease: dict[str, float | str | bool | None] = {
                "host": norm_host,
                "started_monotonic": started,
                "waited_seconds": waited,
                "gap_from_prev_complete_s": gap,
                "tcp_connect_aborted": False,
            }
            try:
                yield lease
            finally:
                completed = self._clock()
                aborted = bool(lease.get("tcp_connect_aborted"))
                if aborted:
                    # RET-02: TCP SYN dead-host abort (0 HTTP bytes sent) stays in hour_window anti-probe
                    # accounting, avoids penalizing a switch to a different domain with an idle reading pause.
                    self._last_aborted_by_host[norm_host] = completed
                    if len(self._last_aborted_by_host) > 128:
                        oldest_host = next(iter(self._last_aborted_by_host))
                        self._last_aborted_by_host.pop(oldest_host, None)
                else:
                    self._last_completed_monotonic = completed
                lease["completed_monotonic"] = completed
                receipt = CadenceReceipt(
                    host=norm_host,
                    started_monotonic=started,
                    completed_monotonic=completed,
                    waited_seconds=waited,
                    gap_from_prev_complete_s=gap,
                    minute_window_count=m_cnt,
                    hour_window_count=h_cnt,
                    tcp_connect_aborted=aborted,
                )
                with self._metrics_lock:
                    self._active_in_flight -= 1
                    self._history.append(receipt)
