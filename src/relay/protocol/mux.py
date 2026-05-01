"""Stream multiplexing over a single AEAD-protected transport.

Why mux:
- One transport connection carries many logical streams. From a DPI
  perspective, dozens of short-lived flows collapse into one long-lived
  TLS/WebSocket session, eliminating per-flow connection signatures.
- Cheaper: no per-stream TLS handshakes.

Per-stream framing inside the encrypted channel:

    T_NEW_STREAM   payload = stream_id(4B) | encoded_target
    T_STREAM_DATA  payload = stream_id(4B) | bytes
    T_END_STREAM   payload = stream_id(4B)

Stream IDs:
- Client side allocates from 1, +2 (odd) — server-initiated streams (currently
  unused) would use even IDs. This avoids ID collisions even if both sides
  were to initiate streams.
"""
from __future__ import annotations

import asyncio
import struct
from typing import Optional

from ..core import logger as logmod
from ..obfuscation.crypto import AEAD
from ..transport.base import Stream
from . import framing as F
from . import handshake as HS

log = logmod.get("relay.mux")
_SID = struct.Struct(">I")
_PER_STREAM_OVERHEAD = _SID.size
DATA_CHUNK = F.MAX_PAYLOAD - _PER_STREAM_OVERHEAD


class MuxStream:
    """Duplex stream with a SOCKS-like read/write API."""

    def __init__(self, sid: int, mux: "Mux") -> None:
        self.sid = sid
        self._mux = mux
        self._rxq: asyncio.Queue[Optional[bytes]] = asyncio.Queue(maxsize=64)
        self._buf = b""
        self._closed_local = False
        self._closed_remote = False

    async def read(self, n: int = 65536) -> bytes:
        if not self._buf:
            item = await self._rxq.get()
            if item is None:
                self._closed_remote = True
                return b""
            self._buf = item
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    async def write(self, data: bytes) -> None:
        if self._closed_local:
            raise ConnectionError("stream closed")
        await self._mux._send_data(self.sid, data)

    async def close(self) -> None:
        if self._closed_local:
            return
        self._closed_local = True
        try:
            await self._mux._send_end(self.sid)
        except Exception:
            pass
        # Best-effort wake any pending reader so it returns EOF.
        try:
            self._rxq.put_nowait(None)
        except asyncio.QueueFull:
            pass


class Mux:
    def __init__(
        self,
        stream: Stream,
        aead: AEAD,
        *,
        is_client: bool,
        max_pad: int = 0,
        jitter_ms: int = 0,
    ) -> None:
        self._stream = stream
        self._aead = aead
        self._max_pad = max_pad
        self._jitter_ms = jitter_ms
        self._streams: dict[int, MuxStream] = {}
        self._accept_q: asyncio.Queue[tuple[MuxStream, HS.Target]] = asyncio.Queue()
        self._wlock = asyncio.Lock()
        self._next_sid = 1 if is_client else 2
        self._reader_task: Optional[asyncio.Task] = None
        self._closed = False

    def start(self) -> None:
        self._reader_task = asyncio.create_task(self._reader_loop(), name="mux-reader")

    async def _reader_loop(self) -> None:
        try:
            while True:
                ftype, body = await F.recv_frame(self._stream, self._aead)
                if ftype == F.T_STREAM_DATA:
                    (sid,) = _SID.unpack(body[:4])
                    ms = self._streams.get(sid)
                    if ms is not None:
                        await ms._rxq.put(body[4:])
                elif ftype == F.T_NEW_STREAM:
                    (sid,) = _SID.unpack(body[:4])
                    target, _ = HS._decode_target(body[4:])
                    if target is None:
                        log.warning("NEW_STREAM with empty target sid=%d", sid)
                        continue
                    ms = MuxStream(sid, self)
                    self._streams[sid] = ms
                    await self._accept_q.put((ms, target))
                elif ftype == F.T_END_STREAM:
                    (sid,) = _SID.unpack(body[:4])
                    ms = self._streams.pop(sid, None)
                    if ms is not None:
                        await ms._rxq.put(None)
                elif ftype == F.T_NOOP:
                    pass
                else:
                    log.debug("mux ignoring frame type %#x", ftype)
        except (EOFError, asyncio.IncompleteReadError):
            pass
        except Exception as e:
            log.info("mux reader stopped: %s", e)
        finally:
            await self._shutdown()

    async def _shutdown(self) -> None:
        if self._closed:
            return
        self._closed = True
        for ms in list(self._streams.values()):
            await ms._rxq.put(None)
        self._streams.clear()
        # Unblock pending accept() callers.
        await self._accept_q.put(None)  # type: ignore[arg-type]

    async def open_stream(self, target: HS.Target) -> MuxStream:
        sid = self._next_sid
        self._next_sid += 2
        ms = MuxStream(sid, self)
        self._streams[sid] = ms
        payload = _SID.pack(sid) + HS._encode_target(target)
        async with self._wlock:
            await F.send_frame(self._stream, self._aead, F.T_NEW_STREAM, payload,
                               max_pad=self._max_pad, max_jitter_ms=self._jitter_ms)
        return ms

    async def accept_stream(self) -> Optional[tuple[MuxStream, HS.Target]]:
        item = await self._accept_q.get()
        return item  # None when mux is shutting down

    async def _send_data(self, sid: int, data: bytes) -> None:
        for i in range(0, len(data), DATA_CHUNK):
            chunk = data[i : i + DATA_CHUNK]
            payload = _SID.pack(sid) + chunk
            async with self._wlock:
                await F.send_frame(self._stream, self._aead, F.T_STREAM_DATA, payload,
                                   max_pad=self._max_pad, max_jitter_ms=self._jitter_ms)

    async def _send_end(self, sid: int) -> None:
        payload = _SID.pack(sid)
        async with self._wlock:
            await F.send_frame(self._stream, self._aead, F.T_END_STREAM, payload,
                               max_pad=self._max_pad, max_jitter_ms=self._jitter_ms)
