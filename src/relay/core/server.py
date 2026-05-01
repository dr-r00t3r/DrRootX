"""Server orchestrator.

Wires together: server transport -> protocol handshake -> (optional mux) ->
direct outbound. Each accepted transport stream becomes either:

  * one logical relay stream (no mux), or
  * a long-lived mux session multiplexing many relay streams.
"""
from __future__ import annotations

import asyncio
from typing import Any

from ..obfuscation.crypto import AEAD
from ..outbound.direct import DirectOutbound
from ..protocol import framing as F
from ..protocol import handshake as HS
from ..protocol.mux import Mux
from ..transport.base import Stream, build_server
from . import logger as logmod
from .bridge import splice

log = logmod.get("relay.server")


class _PlainRelayDuplex:
    """Adapts a (Stream, AEAD) channel to the Duplex interface used by `splice`."""

    def __init__(self, stream: Stream, aead: AEAD, max_pad: int, jitter_ms: int) -> None:
        self._s = stream
        self._a = aead
        self._max_pad = max_pad
        self._jitter = jitter_ms
        self._buf = b""
        self._eof = False

    async def read(self, n: int) -> bytes:
        if self._buf:
            out, self._buf = self._buf[:n], self._buf[n:]
            return out
        if self._eof:
            return b""
        try:
            ftype, body = await F.recv_frame(self._s, self._a)
        except (EOFError, asyncio.IncompleteReadError, F.FrameError) as e:
            log.debug("plain relay EOF: %s", e)
            self._eof = True
            return b""
        if ftype != F.T_DATA:
            return b""
        out, self._buf = body[:n], body[n:]
        return out

    async def write(self, data: bytes) -> None:
        for i in range(0, len(data), F.MAX_PAYLOAD):
            chunk = data[i : i + F.MAX_PAYLOAD]
            await F.send_frame(self._s, self._a, F.T_DATA, chunk,
                               max_pad=self._max_pad, max_jitter_ms=self._jitter)

    async def close(self) -> None:
        await self._s.close()


async def run(cfg: dict[str, Any]) -> None:
    pcfg = cfg["protocol"]
    psk = bytes.fromhex(pcfg["psk_hex"])
    allowed = set(pcfg["auth_uuids"])
    max_pad = int(pcfg.get("padding", {}).get("max_pad_bytes", 0))
    jitter = int(pcfg.get("timing", {}).get("max_jitter_ms", 0))
    mux_enabled = bool(pcfg.get("mux", {}).get("enabled", False))

    transport = build_server(cfg["transport"])
    outbound = DirectOutbound()
    icfg = cfg["inbound"]
    listen, port = icfg["listen"], int(icfg["port"])

    async def handle(stream: Stream) -> None:
        peer = stream.peer
        try:
            aead, target = await HS.server_handshake(stream, psk, allowed)
        except Exception as e:
            log.info("handshake failed from %s: %s", peer, e)
            return

        if mux_enabled and target is None:
            await _serve_mux(stream, aead, outbound, max_pad, jitter, peer)
            return

        if target is None:
            log.info("non-mux session without target from %s", peer)
            return

        log.info("relay %s -> %s:%d", peer, target.host, target.port)
        try:
            upstream = await outbound.open(target)
        except Exception as e:
            log.warning("outbound to %s:%d failed: %s", target.host, target.port, e)
            return
        local = _PlainRelayDuplex(stream, aead, max_pad, jitter)
        await splice(local, upstream)

    log.info("server listening on %s:%d (transport=%s, mux=%s)",
             listen, port, cfg["transport"].get("type", "tcp"), mux_enabled)
    await transport.serve(listen, port, handle)


async def _serve_mux(stream: Stream, aead: AEAD, outbound: DirectOutbound,
                     max_pad: int, jitter: int, peer: str) -> None:
    mux = Mux(stream, aead, is_client=False, max_pad=max_pad, jitter_ms=jitter)
    mux.start()
    log.info("mux session up from %s", peer)
    try:
        while True:
            item = await mux.accept_stream()
            if item is None:
                break
            mstream, target = item
            asyncio.create_task(_serve_mux_stream(mstream, target, outbound),
                                name=f"mux-{mstream.sid}")
    finally:
        log.info("mux session down from %s", peer)


async def _serve_mux_stream(mstream, target: HS.Target, outbound: DirectOutbound) -> None:
    try:
        upstream = await outbound.open(target)
    except Exception as e:
        log.warning("outbound to %s:%d failed: %s", target.host, target.port, e)
        await mstream.close()
        return
    log.info("mux stream sid=%d -> %s:%d", mstream.sid, target.host, target.port)
    await splice(mstream, upstream)
