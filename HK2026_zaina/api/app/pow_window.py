"""Fenêtre glissante de 1 seconde pour la difficulté de preuve de travail."""

from __future__ import annotations

import time
from collections import deque

from . import metrics

WINDOW_SECONDS = 1.0
THRESHOLD_EVENTS = 20_000


class PowWindow:
    def __init__(self) -> None:
        self._entries: deque[tuple[float, int]] = deque()
        self._total = 0

    def _prune(self, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        cutoff = now - WINDOW_SECONDS
        while self._entries and self._entries[0][0] < cutoff:
            _, count = self._entries.popleft()
            self._total -= count

    def add(self, count: int) -> None:
        """Ajoute le lot courant AVANT de calculer la difficulté (lot compris)."""
        self._prune()
        self._entries.append((time.monotonic(), int(count)))
        self._total += int(count)
        self._publish()

    def required_bits(self) -> int:
        self._prune()
        return 8 if self._total > THRESHOLD_EVENTS else 6

    def tick(self) -> None:
        self._prune()
        self._publish()

    def _publish(self) -> None:
        metrics.metrics.pow_window_events.set(self._total)
        metrics.metrics.pow_difficulty.set(8 if self._total > THRESHOLD_EVENTS else 6)
