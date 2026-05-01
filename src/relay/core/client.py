"""Client orchestrator.

Wires together: SOCKS5/TCP inbound -> RelayOutbound (mux or per-connection).
Each accepted inbound conn becomes one logical stream into the relay.
"""
from __future__ import annotations

from typing import Any

from ..inbound.base import build_inbound
from ..outbound.relay import RelayOutbound
from ..protocol.handshake import Target
from ..transport.base import Stream
from . import logger as logmod
from .bridge import splice

log = logmod.get("relay.client")


async def run(cfg: dict[str, Any]) -> None:
    inbound = build_inbound(cfg["inbound"])
    relay = RelayOutbound(cfg)
    await relay.start()

    icfg = cfg["inbound"]
    listen, port = icfg["listen"], int(icfg["port"])

    async def handle(target: Target, local: Stream) -> None:
        log.info("inbound %s -> %s:%d", local.peer, target.host, target.port)
        try:
            bound = await relay.open(target)
        except Exception as e:
            log.warning("relay open for %s:%d failed: %s", target.host, target.port, e)
            return
        await splice(local, bound)

    log.info("client inbound %s on %s:%d -> relay %s:%d",
             icfg.get("type", "socks5"), listen, port,
             cfg["outbound"]["server_host"], cfg["outbound"]["server_port"])
    await inbound.serve(listen, port, handle)
