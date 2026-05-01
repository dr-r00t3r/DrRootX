"""TLS transport.

Why TLS as an option:
- A real TLS handshake (with a real cert) makes the wire look like ordinary
  HTTPS to passive observers, which neutralises naive content-based DPI.
- We still rely on our own AEAD layer above it: TLS gives us peer authentication
  and channel privacy, the protocol layer adds structure / mux / padding.
"""
from __future__ import annotations

import asyncio
import ssl

from .base import ClientTransport, ConnectionHandler, ServerTransport, Stream
from .tcp import TCPStream


def _client_ctx(cfg: dict) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=cfg.get("ca_file"))
    if cfg.get("insecure_skip_verify"):
        # Educational/test only. Real deployments must verify.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _server_ctx(cfg: dict) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(certfile=cfg["cert_file"], keyfile=cfg["key_file"])
    return ctx


class TLSServer(ServerTransport):
    def __init__(self, cfg: dict):
        self._ctx = _server_ctx(cfg)

    async def serve(self, host: str, port: int, handler: ConnectionHandler) -> None:
        async def _on_conn(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            stream = TCPStream(r, w)
            try:
                await handler(stream)
            finally:
                await stream.close()

        server = await asyncio.start_server(_on_conn, host, port, ssl=self._ctx)
        async with server:
            await server.serve_forever()


class TLSClient(ClientTransport):
    def __init__(self, cfg: dict):
        self._cfg = cfg
        self._ctx = _client_ctx(cfg)

    async def connect(self, host: str, port: int) -> Stream:
        server_name = self._cfg.get("server_name") or host
        reader, writer = await asyncio.open_connection(
            host, port, ssl=self._ctx, server_hostname=server_name
        )
        return TCPStream(reader, writer)
