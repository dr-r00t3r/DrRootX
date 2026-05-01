"""Inbound base.

An Inbound listens locally and produces (target, local_stream) pairs that the
orchestrator forwards through an Outbound. Keeping this surface small keeps
the SOCKS5 and naive-TCP variants interchangeable.
"""
from __future__ import annotations

import abc
from typing import Awaitable, Callable

from ..protocol.handshake import Target
from ..transport.base import Stream

InboundHandler = Callable[[Target, Stream], Awaitable[None]]


class Inbound(abc.ABC):
    @abc.abstractmethod
    async def serve(self, host: str, port: int, handler: InboundHandler) -> None: ...


def build_inbound(cfg: dict) -> Inbound:
    from .socks5 import Socks5Inbound
    from .tcp import TCPInbound

    t = cfg.get("type", "socks5")
    if t == "socks5":
        return Socks5Inbound()
    if t == "tcp":
        # Server-side: fixed target unused (server reads target from handshake).
        # Client-side: requires `target_host`/`target_port` in cfg.
        return TCPInbound(cfg.get("target_host"), cfg.get("target_port"))
    raise ValueError(f"unknown inbound type: {t}")
