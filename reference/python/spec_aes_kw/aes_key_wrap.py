"""AES Key Wrap, RFC 3394 (reference)."""
from cryptography.hazmat.primitives import keywrap


def wrap(kek: bytes, key: bytes) -> bytes:
    return keywrap.aes_key_wrap(kek, key)


def unwrap(kek: bytes, wrapped: bytes) -> bytes:
    return keywrap.aes_key_unwrap(kek, wrapped)
