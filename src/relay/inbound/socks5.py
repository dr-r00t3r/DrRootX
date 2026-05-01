"""SOCKS5 inbound (no-auth, CONNECT only).

Reference: RFC 1928. We implement the strict subset needed for an HTTP/HTTPS
client to use this proxy: METHOD = 0x00 (no auth), CMD = 0x01 (CONNECT).

The address parsed from the SOCKS request becomes the `Target` we forward to
the relay server. The local TCP socket is wrapped into a TCPStream so the
orchestrator can splice bytes uniformly with mux/relay streams.
"""
from __future__ import annotations

import asyncio
import socket
import struct

from ..core import logger as logmod
from ..protocol.handshake import Target
from ..transport.tcp import TCPStream
from .base import Inbound, InboundHandler

log = logmod.get("relay.inbound.socks5")

_VER = 0x05
_NO_AUTH = 0x00
_CMD_CONNECT = 0x01
_ATYP_IPV4 = 0x01
_ATYP_DOMAIN = 0x03
_ATYP_IPV6 = 0x04
_REP_OK = 0x00
_REP_GENERAL = 0x01


async def _negotiate(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> Target:
    # Greeting
    head = await reader.readexactly(2)
    if head[0] != _VER:
        raise ConnectionAbortedError("not socks5")
    nmethods = head[1]
    await reader.readexactly(nmethods)  # ignore offered methods, pick no-auth
    writer.write(bytes([_VER, _NO_AUTH]))
    await writer.drain()

    # Request
    hdr = await reader.readexactly(4)
    ver, cmd, _rsv, atyp = hdr
    if ver != _VER:
        raise ConnectionAbortedError("bad socks ver")
    if cmd != _CMD_CONNECT:
        await _reply(writer, 0x07, "0.0.0.0", 0)  # cmd not supported
        raise ConnectionAbortedError("only CONNECT supported")

    if atyp == _ATYP_IPV4:
        host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
    elif atyp == _ATYP_DOMAIN:
        ln = (await reader.readexactly(1))[0]
        host = (await reader.readexactly(ln)).decode("idna")
    elif atyp == _ATYP_IPV6:
        host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
    else:
        await _reply(writer, 0x08, "0.0.0.0", 0)
        raise ConnectionAbortedError("bad atyp")

    (port,) = struct.unpack(">H", await reader.readexactly(2))
    return Target(host, port)


async def _reply(writer: asyncio.StreamWriter, rep: int, bnd_host: str, bnd_port: int) -> None:
    # We always answer with a fake bound IPv4 0.0.0.0:0 — clients ignore it.
    payload = bytes([_VER, rep, 0x00, _ATYP_IPV4]) + socket.inet_aton(bnd_host) + struct.pack(">H", bnd_port)
    writer.write(payload)
    try:
        await writer.drain()
    except Exception:
        pass


class Socks5Inbound(Inbound):
    async def serve(self, host: str, port: int, handler: InboundHandler) -> None:
        async def _on(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                target = await _negotiate(r, w)
            except Exception as e:
                log.debug("socks5 negotiate failed: %s", e)
                w.close()
                return
            await _reply(w, _REP_OK, "0.0.0.0", 0)
            stream = TCPStream(r, w)
            try:
                await handler(target, stream)
            except Exception as e:
                log.info("socks5 handler error for %s:%d: %s", target.host, target.port, e)
            finally:
                await stream.close()

        server = await asyncio.start_server(_on, host, port)
        log.info("SOCKS5 listening on %s:%d", host, port)
        async with server:
            await server.serve_forever()
