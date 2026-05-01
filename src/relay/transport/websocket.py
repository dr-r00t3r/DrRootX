"""WebSocket transport.

Why WebSocket:
- Lets the relay traffic ride over a real HTTP(S) endpoint behind a CDN/reverse
  proxy. To passive DPI it looks like ordinary WebSocket-over-TLS web traffic.

We adapt websockets' message-oriented API to our byte-stream Stream interface
by buffering received message bodies. Outgoing data is sent as binary frames
of whatever size the framer hands us — we don't fragment because our own
framing already handles message boundaries.
"""
from __future__ import annotations

import asyncio
import ssl
from typing import Optional

import websockets
from websockets.asyncio.client import connect as ws_connect
from websockets.asyncio.server import serve as ws_serve

from .base import ClientTransport, ConnectionHandler, ServerTransport, Stream


class WebSocketStream(Stream):
    def __init__(self, ws, peer: str = "?"):
        self._ws = ws
        self._peer = peer
        self._buf = bytearray()
        self._lock = asyncio.Lock()
        self._closed = False

    async def _fill(self) -> None:
        msg = await self._ws.recv()
        if isinstance(msg, str):
            msg = msg.encode()
        self._buf.extend(msg)

    async def read_exact(self, n: int) -> bytes:
        async with self._lock:
            while len(self._buf) < n:
                try:
                    await self._fill()
                except websockets.ConnectionClosed as e:
                    raise asyncio.IncompleteReadError(bytes(self._buf), n) from e
            out = bytes(self._buf[:n])
            del self._buf[:n]
            return out

    async def read(self, n: int) -> bytes:
        async with self._lock:
            if not self._buf:
                try:
                    await self._fill()
                except websockets.ConnectionClosed:
                    return b""
            take = min(n, len(self._buf))
            out = bytes(self._buf[:take])
            del self._buf[:take]
            return out

    async def write(self, data: bytes) -> None:
        await self._ws.send(data)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            await self._ws.close()
        except Exception:
            pass


class WebSocketServer(ServerTransport):
    def __init__(self, ws_cfg: dict, tls_cfg: Optional[dict] = None):
        self._path = ws_cfg.get("path", "/relay")
        self._ssl: Optional[ssl.SSLContext] = None
        if tls_cfg and tls_cfg.get("enabled"):
            self._ssl = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            self._ssl.load_cert_chain(tls_cfg["cert_file"], tls_cfg["key_file"])

    async def serve(self, host: str, port: int, handler: ConnectionHandler) -> None:
        path = self._path

        async def _on_ws(ws):
            # Reject requests on unexpected paths to avoid behaving like an
            # open WebSocket server (which is itself a fingerprint).
            if getattr(ws, "request", None) is not None and ws.request.path != path:
                await ws.close(code=1008, reason="bad path")
                return
            try:
                peer = ws.remote_address
                peer_s = f"{peer[0]}:{peer[1]}" if peer else "?"
            except Exception:
                peer_s = "?"
            stream = WebSocketStream(ws, peer_s)
            try:
                await handler(stream)
            finally:
                await stream.close()

        async with ws_serve(_on_ws, host, port, ssl=self._ssl):
            await asyncio.Future()  # run forever


class WebSocketClient(ClientTransport):
    def __init__(self, ws_cfg: dict, tls_cfg: Optional[dict] = None):
        self._path = ws_cfg.get("path", "/relay")
        self._host_header = ws_cfg.get("host_header")
        self._tls = tls_cfg or {}

    async def connect(self, host: str, port: int) -> Stream:
        scheme = "wss" if self._tls.get("enabled") else "ws"
        # Use server_name for SNI/Host so the relay can sit behind a CDN
        # that routes by Host/SNI even when `host` is an IP.
        sni = self._tls.get("server_name") or self._host_header or host
        url = f"{scheme}://{host}:{port}{self._path}"
        ssl_ctx: Optional[ssl.SSLContext] = None
        if scheme == "wss":
            ssl_ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH,
                                                 cafile=self._tls.get("ca_file"))
            if self._tls.get("insecure_skip_verify"):
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE
        headers = {}
        if self._host_header:
            headers["Host"] = self._host_header
        ws = await ws_connect(
            url,
            ssl=ssl_ctx,
            server_hostname=sni if scheme == "wss" else None,
            additional_headers=headers or None,
            max_size=None,
        )
        return WebSocketStream(ws, f"{host}:{port}")
