"""Reconnect helpers.

A trivial exponential-backoff iterator. Pulled out so the relay supervisor
can reset it cleanly on success without re-implementing the math.
"""
from __future__ import annotations

import random
from typing import Iterator


def backoff_iter(*, initial_ms: int, max_ms: int, max_attempts: int) -> Iterator[int]:
    """Yield delay values (ms) for up to `max_attempts` reconnect tries."""
    delay = max(1, initial_ms)
    for _ in range(max(1, max_attempts)):
        # +/- 20% jitter so simultaneous clients don't reconnect in lockstep.
        jitter = random.uniform(0.8, 1.2)
        yield int(min(max_ms, delay * jitter))
        delay = min(max_ms, delay * 2)
