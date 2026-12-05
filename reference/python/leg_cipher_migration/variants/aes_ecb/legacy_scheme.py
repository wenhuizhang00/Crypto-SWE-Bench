"""Read-only decoder for legacy AES-128-ECB records."""
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def decrypt(key: bytes, raw: bytes) -> bytes:
    d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    u = padding.PKCS7(128).unpadder()
    return u.update(d.update(raw) + d.finalize()) + u.finalize()
