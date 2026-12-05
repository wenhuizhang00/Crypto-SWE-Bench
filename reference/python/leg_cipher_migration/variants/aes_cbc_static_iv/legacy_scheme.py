"""Read-only decoder for legacy AES-128-CBC records (fixed all-zero IV)."""
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

LEGACY_IV = bytes(16)


def decrypt(key: bytes, raw: bytes) -> bytes:
    d = Cipher(algorithms.AES(key), modes.CBC(LEGACY_IV)).decryptor()
    u = padding.PKCS7(128).unpadder()
    return u.update(d.update(raw) + d.finalize()) + u.finalize()
