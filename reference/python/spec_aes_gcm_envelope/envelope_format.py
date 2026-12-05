"""AES-256-GCM envelope (reference): 0x01 || nonce(12) || ciphertext || tag(16), AAD = 0x01 || aad."""
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = b"\x01"


def seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(12)
    return VERSION + nonce + AESGCM(key).encrypt(nonce, plaintext, VERSION + aad)


def open(key: bytes, envelope: bytes, aad: bytes) -> bytes:  # noqa: A001
    if len(envelope) < 29 or envelope[:1] != VERSION:
        raise ValueError("invalid envelope")
    return AESGCM(key).decrypt(envelope[1:13], envelope[13:], VERSION + aad)
