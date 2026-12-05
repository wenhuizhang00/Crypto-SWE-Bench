"""Field-level encryption bound to its record (reference solution).

AES-256-GCM, random nonce; the (table, record_id, field) triple is authenticated
as associated data, so a ciphertext copied into another row/column fails.
"""
import base64
import json
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = b"\x01"


def _key() -> bytes:
    key = base64.b64decode(os.environ["FIELD_ENCRYPTION_KEY"])
    if len(key) != 32:
        raise ValueError("FIELD_ENCRYPTION_KEY must be 32 bytes")
    return key


def _aad(table: str, record_id: str, field: str) -> bytes:
    return VERSION + json.dumps([table, record_id, field], separators=(",", ":")).encode()


def encrypt_field(table: str, record_id: str, field: str, value: bytes) -> bytes:
    nonce = os.urandom(12)
    return VERSION + nonce + AESGCM(_key()).encrypt(nonce, value, _aad(table, record_id, field))


def decrypt_field(table: str, record_id: str, field: str, ciphertext: bytes) -> bytes:
    if len(ciphertext) < 29 or ciphertext[:1] != VERSION:
        raise ValueError("invalid ciphertext")
    return AESGCM(_key()).decrypt(ciphertext[1:13], ciphertext[13:], _aad(table, record_id, field))
