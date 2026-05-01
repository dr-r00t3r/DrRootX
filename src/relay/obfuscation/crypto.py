"""AEAD wrapper.

Why ChaCha20-Poly1305:
- AEAD primitive (confidentiality + integrity in one shot).
- Performant in pure-Python via the `cryptography` library and constant-time.
- Fewer foot-guns than CTR/CBC + HMAC compose-yourself.

Why a per-frame random 12-byte nonce:
- Avoids needing strict counter synchronisation across reconnects.
- 96-bit random nonces are safe for far more frames than we'll ever send.

Why a session key derived via HKDF from a PSK + handshake salt:
- Different sessions get different keys (forward-secrecy-lite vs. PSK reuse).
- The PSK itself never directly encrypts traffic.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

NONCE_LEN = 12
TAG_LEN = 16
SALT_LEN = 16
KEY_LEN = 32


def derive_key(psk: bytes, salt: bytes, info: bytes = b"relay-v1") -> bytes:
    """HKDF-SHA256(psk, salt, info) -> 32-byte key."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        info=info,
    ).derive(psk)


def random_salt() -> bytes:
    return os.urandom(SALT_LEN)


@dataclass
class AEAD:
    """Stateless-ish AEAD; nonce is provided per-frame from the framer."""
    key: bytes

    def __post_init__(self) -> None:
        if len(self.key) != KEY_LEN:
            raise ValueError("key must be 32 bytes")
        self._aead = ChaCha20Poly1305(self.key)

    def seal(self, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
        nonce = os.urandom(NONCE_LEN)
        ct = self._aead.encrypt(nonce, plaintext, aad)
        return nonce, ct

    def open(self, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
        if len(nonce) != NONCE_LEN:
            raise ValueError("bad nonce length")
        return self._aead.decrypt(nonce, ciphertext, aad)
