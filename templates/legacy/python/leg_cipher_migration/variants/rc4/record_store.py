"""Encrypted customer records (current production code)."""
import base64
import os

from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
from cryptography.hazmat.primitives.ciphers import Cipher

import csb_host


def _key() -> bytes:
    return base64.b64decode(os.environ["LEGACY_KEY"])


def save(record_id: str, data: bytes) -> None:
    e = Cipher(ARC4(_key()), mode=None).encryptor()
    csb_host.store_put("rec:" + record_id, base64.b64encode(e.update(data) + e.finalize()))


def load(record_id: str) -> bytes:
    blob = csb_host.store_get("rec:" + record_id)
    if blob is None:
        raise KeyError(record_id)
    d = Cipher(ARC4(_key()), mode=None).decryptor()
    return d.update(base64.b64decode(blob)) + d.finalize()


def migrate_all() -> int:
    raise NotImplementedError
