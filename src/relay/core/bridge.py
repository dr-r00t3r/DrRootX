"""Generic byte-pump between two duplex objects.

Anything exposing `async read(n) -> bytes` (b'' on EOF), `async write(bytes)`,
and `async close()` can be spliced. We use it to glue:
  * SOCKS5 local conn  <-> RelayBoundStream  (client side)
  * relay MuxStream    <-> direct outbound   (server side)
  * relay framed conn  <-> direct outbound   (server side, non-mux)
"""
from __future__ import annotations

import asyncio
from typing import Protocol


class Duplex(Protocol):
    async def read(self, n: int) -> bytes: ...
    async def write(self, data: bytes) -> None: ...
    async def close(self) -> None: ...


async def splice(a: Duplex, b: Duplex, *, buf: int = 65536) -> None:
    async def pump(src: Duplex, dst: Duplex) -> None:
        try:
            while True:
                data = await src.read(buf)
                if not data:
                    return
                await dst.write(data)
        except Exception:
            return

    t1 = asyncio.create_task(pump(a, b))
    t2 = asyncio.create_task(pump(b, a))
    done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
    for t in pending:
        t.cancel()
    for t in pending:
        try:
            await t
        except (asyncio.CancelledError, Exception):
            pass
    await asyncio.gather(a.close(), b.close(), return_exceptions=True)
