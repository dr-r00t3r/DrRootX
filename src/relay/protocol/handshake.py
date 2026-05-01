"""Connection-level handshake.

Sequence (client -> server):

    1. Client sends a 16-byte random `salt` in the clear.
       Both sides derive the AEAD session key with HKDF(psk, salt).
    2. Client sends an encrypted T_HANDSHAKE frame:
           version(1B) | uuid(16B) | dest_atyp(1B) | dest_host | dest_port(2B)
       In mux mode, dest_atyp == 0x00 and the target fields are empty —
       per-stream targets travel inside T_NEW_STREAM frames instead.
    3. Server replies with T_HANDSHAKE_ACK:
           status(1B)   0 = OK, non-zero = error
           msg_len(1B)
           msg(msg_len)

Why a fresh salt per connection:
- Different sessions get different keys even though the PSK is shared.
- Defends against trivial replay (different nonces space).
"""
from __future__ import annotations

import struct
import uuid as uuidlib
from dataclasses import dataclass

from ..obfuscation.crypto import AEAD, SALT_LEN, derive_key
from ..transport.base import Stream
from . import framing as F

VERSION = 1
ATYP_NONE = 0x00       # mux-mode handshake: no per-conn target
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04


@dataclass
class Target:
    host: str
    port: int


def _encode_target(t: Target | None) -> bytes:
    if t is None:
        return bytes([ATYP_NONE])
    host = t.host
    # We don't try to detect IPv4/IPv6 numerically here; using DOMAIN works
    # for all and keeps wire format simple. Servers resolve via getaddrinfo.
    hb = host.encode("idna")
    if len(hb) > 255:
        raise ValueError("hostname too long")
    return bytes([ATYP_DOMAIN, len(hb)]) + hb + struct.pack(">H", t.port)


def _decode_target(buf: bytes) -> tuple[Target | None, int]:
    if not buf:
        raise ValueError("empty target buffer")
    atyp = buf[0]
    if atyp == ATYP_NONE:
        return None, 1
    if atyp == ATYP_DOMAIN:
        hl = buf[1]
        host = buf[2 : 2 + hl].decode("idna")
        (port,) = struct.unpack(">H", buf[2 + hl : 4 + hl])
        return Target(host, port), 4 + hl
    if atyp == ATYP_IPV4:
        host = ".".join(str(b) for b in buf[1:5])
        (port,) = struct.unpack(">H", buf[5:7])
        return Target(host, port), 7
    if atyp == ATYP_IPV6:
        # Simplified: 16 raw bytes; not used by our encoder above.
        import socket
        host = socket.inet_ntop(socket.AF_INET6, buf[1:17])
        (port,) = struct.unpack(">H", buf[17:19])
        return Target(host, port), 19
    raise ValueError(f"bad atyp {atyp}")


async def client_handshake(
    stream: Stream,
    psk: bytes,
    auth_uuid: str,
    target: Target | None,
) -> AEAD:
    """Send salt + handshake; return live AEAD on success."""
    import os
    salt = os.urandom(SALT_LEN)
    await stream.write(salt)
    aead = AEAD(derive_key(psk, salt))
    uid = uuidlib.UUID(auth_uuid).bytes
    payload = bytes([VERSION]) + uid + _encode_target(target)
    await F.send_frame(stream, aead, F.T_HANDSHAKE, payload)
    ftype, body = await F.recv_frame(stream, aead)
    if ftype != F.T_HANDSHAKE_ACK:
        raise F.FrameError(f"unexpected reply type {ftype:#x}")
    if not body or body[0] != 0:
        msg = body[2 : 2 + body[1]].decode(errors="replace") if len(body) > 1 else "?"
        raise F.FrameError(f"handshake refused: {msg}")
    return aead


async def server_handshake(
    stream: Stream,
    psk: bytes,
    allowed_uuids: set[str],
) -> tuple[AEAD, Target | None]:
    salt = await stream.read_exact(SALT_LEN)
    aead = AEAD(derive_key(psk, salt))
    ftype, body = await F.recv_frame(stream, aead)
    if ftype != F.T_HANDSHAKE:
        raise F.FrameError(f"expected HANDSHAKE got {ftype:#x}")
    if len(body) < 1 + 16 + 1:
        raise F.FrameError("handshake too short")
    if body[0] != VERSION:
        await _ack(stream, aead, 1, "bad version")
        raise F.FrameError("bad version")
    uid = str(uuidlib.UUID(bytes=body[1:17]))
    if uid not in allowed_uuids:
        await _ack(stream, aead, 2, "auth")
        raise F.FrameError("auth failed")
    target, _ = _decode_target(body[17:])
    await _ack(stream, aead, 0, "ok")
    return aead, target


async def _ack(stream: Stream, aead: AEAD, status: int, msg: str) -> None:
    mb = msg.encode()[:255]
    payload = bytes([status, len(mb)]) + mb
    await F.send_frame(stream, aead, F.T_HANDSHAKE_ACK, payload)
