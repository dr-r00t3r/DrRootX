"""Direct outbound — used by the server to reach the real target.

The address comes from the validated handshake (or per-stream NEW_STREAM
in mux mode). We let asyncio.open_connection handle DNS via getaddrinfo,
which is enough for an educational implementation.
"""
from __future__ import annotations

import asyncio

from ..protocol.handshake import Target
from ..transport.tcp import TCPStream
from .base import Outbound


class DirectOutbound(Outbound):
    async def open(self, target: Target) -> TCPStream:
        reader, writer = await asyncio.open_connection(target.host, target.port)
        return TCPStream(reader, writer)
