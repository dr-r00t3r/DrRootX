"""Padding + timing.

DPI background:
- Even when payloads are encrypted, *traffic shape* leaks information:
  packet sizes, inter-arrival timings, and burst patterns are stable
  fingerprints for many protocols.

What we do here (educational, not a magic bullet):
- Pad each frame's plaintext with a random number of zero bytes (0..max_pad).
  The inner protocol carries an explicit length so the receiver knows how
  much of the decrypted buffer is real payload.
- Add a small random delay before sending some frames to break very regular
  inter-arrival distributions.

What we deliberately do NOT do:
- Try to imitate any specific real protocol's timing. That's an arms race
  best left out of an educational project.
"""
from __future__ import annotations

import asyncio
import os
import random


def pad(plaintext: bytes, max_pad: int) -> tuple[bytes, int]:
    """Return (padded_bytes, real_length).

    Caller embeds `real_length` in its inner protocol header.
    """
    if max_pad <= 0:
        return plaintext, len(plaintext)
    n = random.randint(0, max_pad)
    return plaintext + os.urandom(n), len(plaintext)


async def jitter(max_ms: int) -> None:
    if max_ms <= 0:
        return
    # Uniform 0..max_ms ms; cheap and effective at smearing fixed cadences.
    await asyncio.sleep(random.uniform(0, max_ms) / 1000.0)
