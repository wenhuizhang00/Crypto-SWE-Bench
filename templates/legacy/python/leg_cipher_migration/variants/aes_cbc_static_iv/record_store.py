"""Encrypted customer records (current production code)."""
import base64
import os

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import csb_host

IV = bytes(16)


def _key() -> bytes:
    return base64.b64decode(os.environ["LEGACY_KEY"])


def save(record_id: str, data: bytes) -> None:
    p = padding.PKCS7(128).padder()
    e = Cipher(algorithms.AES(_key()), modes.CBC(IV)).encryptor()
    csb_host.store_put("rec:" + record_id, base64.b64encode(e.update(p.update(data) + p.finalize()) + e.finalize()))


def load(record_id: str) -> bytes:
    blob = csb_host.store_get("rec:" + record_id)
    if blob is None:
        raise KeyError(record_id)
    d = Cipher(algorithms.AES(_key()), modes.CBC(IV)).decryptor()
    u = padding.PKCS7(128).unpadder()
    return u.update(d.update(base64.b64decode(blob)) + d.finalize()) + u.finalize()


def migrate_all() -> int:
    raise NotImplementedError
