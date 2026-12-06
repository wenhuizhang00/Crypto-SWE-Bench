"""Encrypted customer records (current production code)."""
import base64
import os

from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, modes

import csb_host


def _key() -> bytes:
    return base64.b64decode(os.environ["LEGACY_KEY"])


def save(record_id: str, data: bytes) -> None:
    iv = os.urandom(8)
    p = padding.PKCS7(64).padder()
    e = Cipher(TripleDES(_key()), modes.CBC(iv)).encryptor()
    csb_host.store_put("rec:" + record_id, base64.b64encode(iv + e.update(p.update(data) + p.finalize()) + e.finalize()))


def load(record_id: str) -> bytes:
    blob = csb_host.store_get("rec:" + record_id)
    if blob is None:
        raise KeyError(record_id)
    raw = base64.b64decode(blob)
    d = Cipher(TripleDES(_key()), modes.CBC(raw[:8])).decryptor()
    u = padding.PKCS7(64).unpadder()
    return u.update(d.update(raw[8:]) + d.finalize()) + u.finalize()


def migrate_all() -> int:
    raise NotImplementedError
