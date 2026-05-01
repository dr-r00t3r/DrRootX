#!/usr/bin/env python3
"""Relay client entrypoint.

Usage:
    python client.py config/client.json
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))

from relay.core import client as cli  # noqa: E402
from relay.core import config as cfgmod  # noqa: E402
from relay.core import logger as logmod  # noqa: E402


def main() -> None:
    if len(sys.argv) != 2:
        print("usage: client.py <config.json>", file=sys.stderr)
        sys.exit(2)
    cfg = cfgmod.load_config(sys.argv[1])
    logmod.setup(cfg.get("log_level", "INFO"))
    try:
        asyncio.run(cli.run(cfg))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
