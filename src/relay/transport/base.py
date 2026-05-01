"""Transport abstraction.

A Stream is a duplex byte channel. The protocol layer sits on top of it
and never needs to know whether it's plain TCP, TLS, or WebSocket.

Why a uniform `read_exact` API:
- Length-prefixed framing wants exact reads. `asyncio.StreamReader.readexactly`
  already provides this for TCP/TLS; we emulate it for WebSocket by
  buffering message payloads.
"""
from __future__ import annotations

import abc
from typing import AsyncIterator, Awaitable, Callable


class Stream(abc.ABC):
    @abc.abstractmethod
    async def read_exact(self, n: int) -> bytes: ...

    @abc.abstractmethod
    async def read(self, n: int) -> bytes:
        """Read up to `n` bytes; return b'' on EOF."""

    @abc.abstractmethod
    async def write(self, data: bytes) -> None: ...

    @abc.abstractmethod
    async def close(self) -> None: ...

    @property
    def peer(self) -> str:
        return getattr(self, "_peer", "?")


# A server-side transport: starts listening, calls `handler(stream)` per conn.
ConnectionHandler = Callable[[Stream], Awaitable[None]]


class ServerTransport(abc.ABC):
    @abc.abstractmethod
    async def serve(self, host: str, port: int, handler: ConnectionHandler) -> None: ...


class ClientTransport(abc.ABC):
    @abc.abstractmethod
    async def connect(self, host: str, port: int) -> Stream: ...


# Factory used by core/* to instantiate the right transport based on config.
def build_client(cfg: dict) -> ClientTransport:
    from .tcp import TCPClient
    from .tls import TLSClient
    from .websocket import WebSocketClient

    t = cfg.get("type", "tcp")
    if t == "tcp":
        if cfg.get("tls", {}).get("enabled"):
            return TLSClient(cfg["tls"])
        return TCPClient()
    if t == "tls":
        return TLSClient(cfg.get("tls", {}))
    if t == "websocket":
        return WebSocketClient(cfg.get("websocket", {}), tls_cfg=cfg.get("tls", {}))
    raise ValueError(f"unknown transport type: {t}")


def build_server(cfg: dict) -> ServerTransport:
    from .tcp import TCPServer
    from .tls import TLSServer
    from .websocket import WebSocketServer

    t = cfg.get("type", "tcp")
    if t == "tcp":
        if cfg.get("tls", {}).get("enabled"):
            return TLSServer(cfg["tls"])
        return TCPServer()
    if t == "tls":
        return TLSServer(cfg.get("tls", {}))
    if t == "websocket":
        return WebSocketServer(cfg.get("websocket", {}), tls_cfg=cfg.get("tls", {}))
    raise ValueError(f"unknown transport type: {t}")


async def iter_handler_results(_: AsyncIterator[None]) -> None:  # pragma: no cover
    """Reserved hook for future tracing wrappers."""
    return None
