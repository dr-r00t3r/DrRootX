"""Plain TCP transport.

We wrap asyncio.StreamReader / StreamWriter behind the Stream API so the
rest of the codebase never imports asyncio low-level primitives directly.
"""
from __future__ import annotations

import asyncio

from .base import ClientTransport, ConnectionHandler, ServerTransport, Stream


class TCPStream(Stream):
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self._reader = reader
        self._writer = writer
        try:
            peer = writer.get_extra_info("peername")
            self._peer = f"{peer[0]}:{peer[1]}" if peer else "?"
        except Exception:
            self._peer = "?"

    async def read_exact(self, n: int) -> bytes:
        return await self._reader.readexactly(n)

    async def read(self, n: int) -> bytes:
        return await self._reader.read(n)

    async def write(self, data: bytes) -> None:
        self._writer.write(data)
        await self._writer.drain()

    async def close(self) -> None:
        try:
            self._writer.close()
            await self._writer.wait_closed()
        except Exception:
            pass


class TCPServer(ServerTransport):
    async def serve(self, host: str, port: int, handler: ConnectionHandler) -> None:
        async def _on_conn(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            stream = TCPStream(r, w)
            try:
                await handler(stream)
            finally:
                await stream.close()

        server = await asyncio.start_server(_on_conn, host, port)
        async with server:
            await server.serve_forever()


class TCPClient(ClientTransport):
    async def connect(self, host: str, port: int) -> Stream:
        reader, writer = await asyncio.open_connection(host, port)
        return TCPStream(reader, writer)
