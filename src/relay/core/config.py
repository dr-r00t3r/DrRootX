"""JSON config loader.

Centralising config loading so every component receives plain dicts.
We keep validation light (raise on missing keys) — callers are trusted.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_config(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"config not found: {p}")
    with p.open("r", encoding="utf-8") as f:
        cfg = json.load(f)
    if not isinstance(cfg, dict):
        raise ValueError("config root must be a JSON object")
    return cfg


def get(cfg: dict[str, Any], dotted: str, default: Any = None) -> Any:
    """Tiny helper for `a.b.c` lookups."""
    cur: Any = cfg
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur
