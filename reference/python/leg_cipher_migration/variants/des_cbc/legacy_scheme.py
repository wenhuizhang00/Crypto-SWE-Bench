"""Read-only decoder for legacy 3DES-CBC records (iv || ciphertext)."""
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, modes


def decrypt(key: bytes, raw: bytes) -> bytes:
    d = Cipher(TripleDES(key), modes.CBC(raw[:8])).decryptor()
    u = padding.PKCS7(64).unpadder()
    return u.update(d.update(raw[8:]) + d.finalize()) + u.finalize()
