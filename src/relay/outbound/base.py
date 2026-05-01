"""Outbound base.

An Outbound knows how to deliver bytes for a Target. On the server it's a
direct TCP connection to the real endpoint; on the client it's a relay
session to the upstream relay server.
"""
from __future__ import annotations

import abc

from ..protocol.handshake import Target
from ..transport.base import Stream


class Outbound(abc.ABC):
    @abc.abstractmethod
    async def open(self, target: Target) -> Stream: ...
