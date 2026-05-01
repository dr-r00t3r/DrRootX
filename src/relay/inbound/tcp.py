"""Naive TCP inbound: every accepted connection is mapped to one fixed target.

Useful for the simplest possible scenario where the local app doesn't speak
SOCKS — e.g. forwarding a single port to a single backend through the relay.
"""
from __future__ import annotations

import asyncio
from typing import Optional

from ..protocol.handshake import Target
from ..transport.tcp import TCPStream
from .base import Inbound, InboundHandler


class TCPInbound(Inbound):
    def __init__(self, target_host: Optional[str], target_port: Optional[int]):
        self._target_host = target_host
        self._target_port = target_port

    async def serve(self, host: str, port: int, handler: InboundHandler) -> None:
        if not self._target_host or not self._target_port:
            raise ValueError("tcp inbound requires target_host and target_port")
        target = Target(self._target_host, int(self._target_port))

        async def _on(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            stream = TCPStream(r, w)
            try:
                await handler(target, stream)
            finally:
                await stream.close()

        server = await asyncio.start_server(_on, host, port)
        async with server:
            await server.serve_forever()
