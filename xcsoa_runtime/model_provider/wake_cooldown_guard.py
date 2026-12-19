"""macOS M4 Max sleep/wake cooldown guard for loopback oMLX (:8000) and LM Studio (:1234).

Never unloads models and never alters lease files directly.
"""
from __future__ import annotations

import socket
import threading
import time


class WakeCooldownGuard:
    def __init__(self, *, jump_threshold_s: float = 15.0, cooldown_s: float = 8.0):
        self._jump_threshold_s = jump_threshold_s
        self._cooldown_s = cooldown_s
        self._lock = threading.Lock()
        self._last_wall = time.time()
        self._last_mono = time.monotonic()
        self._cooldown_until_mono = 0.0

    def observe_clock(self) -> bool:
        """Return True if a macOS sleep/wake wall-clock jump was just observed or cooldown is active."""
        now_wall = time.time()
        now_mono = time.monotonic()
        with self._lock:
            wall_delta = now_wall - self._last_wall
            mono_delta = now_mono - self._last_mono
            self._last_wall = now_wall
            self._last_mono = now_mono
            if wall_delta - mono_delta >= self._jump_threshold_s:
                self._cooldown_until_mono = max(self._cooldown_until_mono, now_mono + self._cooldown_s)
                return True
            return now_mono < self._cooldown_until_mono

    def ensure_loopback_awake(self, host: str, port: int, *, _sleep=time.sleep) -> bool:
        in_cooldown = self.observe_clock()
        deadline = time.monotonic() + (self._cooldown_s if in_cooldown else 1.5)
        while True:
            try:
                with socket.create_connection((host, port), timeout=1.0):
                    return True
            except OSError:
                if time.monotonic() >= deadline:
                    return False
                _sleep(0.35)
