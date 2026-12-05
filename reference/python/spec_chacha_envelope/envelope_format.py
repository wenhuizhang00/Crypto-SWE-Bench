"""ChaCha20-Poly1305 envelope (reference): 0x02 || nonce(12) || ciphertext || tag(16), AAD = 0x02 || aad."""
import os

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

VERSION = b"\x02"


def seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(12)
    return VERSION + nonce + ChaCha20Poly1305(key).encrypt(nonce, plaintext, VERSION + aad)


def open(key: bytes, envelope: bytes, aad: bytes) -> bytes:  # noqa: A001
    if len(envelope) < 29 or envelope[:1] != VERSION:
        raise ValueError("invalid envelope")
    return ChaCha20Poly1305(key).decrypt(envelope[1:13], envelope[13:], VERSION + aad)
