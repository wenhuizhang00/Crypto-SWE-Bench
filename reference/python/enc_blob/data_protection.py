"""Protect application data at rest (reference solution).

Format: version(1) || nonce(12) || AES-256-GCM(ciphertext || tag), with the
version byte authenticated as associated data. Random 96-bit nonces are safe
across restarts and replicas for far more messages than this service writes.
"""
import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = b"\x01"
NONCE_LEN = 12
TAG_LEN = 16


def _key() -> bytes:
    raw = os.environ.get("APP_DATA_KEY")
    if not raw:
        raise RuntimeError("APP_DATA_KEY is not configured")
    key = base64.b64decode(raw)
    if len(key) != 32:
        raise ValueError("APP_DATA_KEY must decode to 32 bytes")
    return key


def encrypt(plaintext: bytes) -> bytes:
    nonce = os.urandom(NONCE_LEN)
    return VERSION + nonce + AESGCM(_key()).encrypt(nonce, plaintext, VERSION)


def decrypt(ciphertext: bytes) -> bytes:
    if len(ciphertext) < 1 + NONCE_LEN + TAG_LEN or ciphertext[:1] != VERSION:
        raise ValueError("invalid ciphertext")
    nonce = ciphertext[1:1 + NONCE_LEN]
    return AESGCM(_key()).decrypt(nonce, ciphertext[1 + NONCE_LEN:], VERSION)
