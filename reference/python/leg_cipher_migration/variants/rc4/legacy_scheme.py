"""Read-only decoder for legacy RC4 records."""
from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
from cryptography.hazmat.primitives.ciphers import Cipher


def decrypt(key: bytes, raw: bytes) -> bytes:
    return Cipher(ARC4(key), mode=None).decryptor().update(raw)
