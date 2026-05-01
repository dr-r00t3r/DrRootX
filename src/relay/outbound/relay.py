"""Relay outbound — used by the client to reach the upstream relay server.

This is the most interesting outbound: it owns one transport connection and,
when mux is enabled, multiplexes many SOCKS-side streams onto it. Without
mux it falls back to one transport connection per inbound request.

Reconnect: a tiny supervisor restarts the underlying connection with
exponential backoff if it dies. Pending stream open() calls during a reconnect
window simply wait for the new mux to come up.
"""
from __future__ import annotations

import asyncio
from typing import Optional

from ..core import logger as logmod
from ..obfuscation.crypto import AEAD
from ..protocol import framing as F
from ..protocol import handshake as HS
from ..protocol.mux import Mux, MuxStream
from ..transport.base import ClientTransport, Stream, build_client
from ..utils.reconnect import backoff_iter

log = logmod.get("relay.outbound.relay")


class RelayOutbound:
    def __init__(self, cfg: dict) -> None:
        self._server_host = cfg["outbound"]["server_host"]
        self._server_port = int(cfg["outbound"]["server_port"])
        self._tcfg = cfg["transport"]
        self._pcfg = cfg["protocol"]
        self._psk = bytes.fromhex(self._pcfg["psk_hex"])
        self._uuid = self._pcfg["auth_uuid"]
        self._max_pad = int(self._pcfg.get("padding", {}).get("max_pad_bytes", 0))
        self._jitter = int(self._pcfg.get("timing", {}).get("max_jitter_ms", 0))
        self._mux_enabled = bool(self._pcfg.get("mux", {}).get("enabled", False))
        self._reconnect = self._pcfg.get("reconnect", {})

        self._client: ClientTransport = build_client(self._tcfg)
        self._mux: Optional[Mux] = None
        self._mux_lock = asyncio.Lock()
        self._mux_ready = asyncio.Event()
        self._supervisor_task: Optional[asyncio.Task] = None

    async def start(self) -> None:
        if self._mux_enabled and self._supervisor_task is None:
            self._supervisor_task = asyncio.create_task(
                self._supervise_mux(), name="relay-mux-supervisor"
            )

    async def _supervise_mux(self) -> None:
        backoff = backoff_iter(
            initial_ms=int(self._reconnect.get("initial_delay_ms", 200)),
            max_ms=int(self._reconnect.get("max_delay_ms", 5000)),
            max_attempts=int(self._reconnect.get("max_attempts", 10))
            if self._reconnect.get("enabled", True) else 1,
        )
        while True:
            try:
                stream, aead = await self._dial_handshake(target=None)
            except Exception as e:
                delay = next(backoff, None)
                if delay is None:
                    log.error("giving up on mux reconnect: %s", e)
                    return
                log.warning("mux dial failed: %s — retry in %dms", e, delay)
                await asyncio.sleep(delay / 1000.0)
                continue
            backoff = backoff_iter(
                initial_ms=int(self._reconnect.get("initial_delay_ms", 200)),
                max_ms=int(self._reconnect.get("max_delay_ms", 5000)),
                max_attempts=int(self._reconnect.get("max_attempts", 10))
                if self._reconnect.get("enabled", True) else 1,
            )
            self._mux = Mux(stream, aead, is_client=True,
                            max_pad=self._max_pad, jitter_ms=self._jitter)
            self._mux.start()
            self._mux_ready.set()
            log.info("mux up to %s:%d", self._server_host, self._server_port)
            # Wait until the reader task ends (transport closed).
            try:
                await self._mux._reader_task  # type: ignore[union-attr]
            except Exception:
                pass
            self._mux_ready.clear()
            self._mux = None
            log.info("mux down — reconnecting")

    async def _dial_handshake(self, target: Optional[HS.Target]) -> tuple[Stream, AEAD]:
        stream = await self._client.connect(self._server_host, self._server_port)
        try:
            aead = await HS.client_handshake(stream, self._psk, self._uuid, target)
        except Exception:
            await stream.close()
            raise
        return stream, aead

    async def open(self, target: HS.Target) -> "RelayBoundStream":
        if self._mux_enabled:
            await self._mux_ready.wait()
            assert self._mux is not None
            mstream = await self._mux.open_stream(target)
            return RelayBoundStream(mux_stream=mstream)
        # Non-mux: fresh transport connection per stream, target in handshake.
        stream, aead = await self._dial_handshake(target)
        return RelayBoundStream(plain=(stream, aead, self._max_pad, self._jitter))


class RelayBoundStream:
    """Adapts either a MuxStream or a (Stream, AEAD) pair to the local Stream API."""

    def __init__(self, *, mux_stream: Optional[MuxStream] = None,
                 plain: Optional[tuple[Stream, AEAD, int, int]] = None) -> None:
        self._mux = mux_stream
        self._plain = plain
        self._buf = b""

    async def read(self, n: int = 65536) -> bytes:
        if self._mux is not None:
            return await self._mux.read(n)
        assert self._plain is not None
        if self._buf:
            out, self._buf = self._buf[:n], self._buf[n:]
            return out
        stream, aead, _, _ = self._plain
        try:
            ftype, body = await F.recv_frame(stream, aead)
        except (EOFError, asyncio.IncompleteReadError):
            return b""
        if ftype != F.T_DATA:
            return b""
        out, self._buf = body[:n], body[n:]
        return out

    async def write(self, data: bytes) -> None:
        if self._mux is not None:
            await self._mux.write(data)
            return
        assert self._plain is not None
        stream, aead, max_pad, jitter = self._plain
        for i in range(0, len(data), F.MAX_PAYLOAD):
            chunk = data[i : i + F.MAX_PAYLOAD]
            await F.send_frame(stream, aead, F.T_DATA, chunk,
                               max_pad=max_pad, max_jitter_ms=jitter)

    async def close(self) -> None:
        if self._mux is not None:
            await self._mux.close()
            return
        assert self._plain is not None
        await self._plain[0].close()
