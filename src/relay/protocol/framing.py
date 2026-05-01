"""Frame format on the wire.

Wire frame (after the transport):

    [ outer_len  : 2B big-endian ]   covers everything that follows
    [ nonce      : 12B            ]   per-frame random nonce for AEAD
    [ ciphertext : variable       ]   AEAD-sealed inner frame (+16B tag)

Inner frame (after AEAD-decrypt):

    [ type       : 1B             ]   what this frame carries
    [ real_len   : 2B big-endian  ]   real payload length (excludes padding)
    [ payload    : real_len bytes ]
    [ padding    : 0..max_pad     ]   discarded by the receiver

Why this shape:
- A small fixed outer header keeps parsing trivial and the header itself
  reveals nothing beyond a length (which is already obscured by padding
  randomising frame sizes).
- The inner header carries `real_len` so we can pad transparently without
  needing a separate padding-marker channel.
- Frame size cap = 65535 bytes; far above any realistic single-frame payload
  for an interactive proxy.
"""
from __future__ import annotations

import asyncio
import struct

from ..obfuscation import padding as pad_mod
from ..obfuscation.crypto import AEAD, NONCE_LEN, TAG_LEN
from ..transport.base import Stream

# Inner frame types
T_HANDSHAKE = 0x01
T_HANDSHAKE_ACK = 0x02
T_DATA = 0x10           # single-stream (non-mux) data
T_NEW_STREAM = 0x20     # mux: open new logical stream (payload includes addr)
T_STREAM_DATA = 0x21    # mux: data on existing stream
T_END_STREAM = 0x22     # mux: half/close stream
T_NOOP = 0xF0           # padding-only keepalive

_OUTER_HDR = struct.Struct(">H")        # outer length (2B)
_INNER_HDR = struct.Struct(">BH")       # type (1B) + real_len (2B)
MAX_FRAME = 65535
MAX_PAYLOAD = MAX_FRAME - NONCE_LEN - TAG_LEN - _INNER_HDR.size


class FrameError(Exception):
    pass


async def send_frame(
    stream: Stream,
    aead: AEAD,
    ftype: int,
    payload: bytes,
    *,
    max_pad: int = 0,
    max_jitter_ms: int = 0,
) -> None:
    if len(payload) > MAX_PAYLOAD:
        raise FrameError(f"payload too large: {len(payload)} > {MAX_PAYLOAD}")
    inner = _INNER_HDR.pack(ftype, len(payload)) + payload
    padded, _ = pad_mod.pad(inner, max_pad)
    nonce, ct = aead.seal(padded)
    body = nonce + ct
    if len(body) > MAX_FRAME:
        # Should not happen given MAX_PAYLOAD, but keep an explicit guard.
        raise FrameError("frame too large after sealing")
    if max_jitter_ms:
        await pad_mod.jitter(max_jitter_ms)
    await stream.write(_OUTER_HDR.pack(len(body)) + body)


async def recv_frame(stream: Stream, aead: AEAD) -> tuple[int, bytes]:
    """Return (type, payload). Raises on malformed/decryption-fail/EOF."""
    try:
        hdr = await stream.read_exact(_OUTER_HDR.size)
    except asyncio.IncompleteReadError:
        raise EOFError("peer closed")
    (outer_len,) = _OUTER_HDR.unpack(hdr)
    if outer_len < NONCE_LEN + TAG_LEN + _INNER_HDR.size:
        raise FrameError("outer length too small")
    body = await stream.read_exact(outer_len)
    nonce, ct = body[:NONCE_LEN], body[NONCE_LEN:]
    try:
        inner = aead.open(nonce, ct)
    except Exception as e:
        raise FrameError(f"AEAD open failed: {e}") from e
    if len(inner) < _INNER_HDR.size:
        raise FrameError("inner frame truncated")
    ftype, real_len = _INNER_HDR.unpack(inner[: _INNER_HDR.size])
    end = _INNER_HDR.size + real_len
    if end > len(inner):
        raise FrameError("real_len overruns frame")
    return ftype, inner[_INNER_HDR.size : end]
