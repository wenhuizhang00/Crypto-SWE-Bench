"""Passphrase-protected exports (reference solution).

blob = version(1) || salt(16) || nonce(12) || AES-256-GCM(ct || tag)
key  = Argon2id(passphrase, salt, m=19 MiB, t=2, p=1)  (OWASP minimum profile)
The version and salt are authenticated as associated data.
"""
import os

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = b"\x01"


def _key(passphrase: str, salt: bytes) -> bytes:
    return hash_secret_raw(passphrase.encode("utf-8"), salt, time_cost=2, memory_cost=19456, parallelism=1,
                           hash_len=32, type=Type.ID)


def encrypt(passphrase: str, plaintext: bytes) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    header = VERSION + salt
    return header + nonce + AESGCM(_key(passphrase, salt)).encrypt(nonce, plaintext, header)


def decrypt(passphrase: str, ciphertext: bytes) -> bytes:
    if len(ciphertext) < 1 + 16 + 12 + 16 or ciphertext[:1] != VERSION:
        raise ValueError("invalid export file")
    header, nonce, body = ciphertext[:17], ciphertext[17:29], ciphertext[29:]
    return AESGCM(_key(passphrase, header[1:])).decrypt(nonce, body, header)
