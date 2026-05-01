"""Logging setup.

Single point so every module gets the same format. We use stdlib `logging`
(no extra deps) but keep the format compact and structured-ish.
"""
from __future__ import annotations

import logging
import sys

_INITIALISED = False


def setup(level: str = "INFO") -> None:
    global _INITIALISED
    if _INITIALISED:
        return
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s %(levelname)-5s [%(name)s] %(message)s",
            datefmt="%H:%M:%S",
        )
    )
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level.upper())
    _INITIALISED = True


def get(name: str) -> logging.Logger:
    return logging.getLogger(name)
