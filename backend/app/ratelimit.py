"""Limiteur de tentatives en mémoire (fenêtre glissante).

Suffisant pour une instance unique (Render gratuit). Se réinitialise au redémarrage.
"""
from __future__ import annotations

import time
from collections import defaultdict, deque


class FailureLimiter:
    def __init__(self, max_failures: int, window_seconds: int) -> None:
        self.max_failures = max_failures
        self.window = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def _purge(self, key: str) -> deque[float]:
        q = self._failures[key]
        limit = time.monotonic() - self.window
        while q and q[0] < limit:
            q.popleft()
        return q

    def is_blocked(self, key: str) -> bool:
        return len(self._purge(key)) >= self.max_failures

    def record_failure(self, key: str) -> None:
        self._purge(key).append(time.monotonic())

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)
