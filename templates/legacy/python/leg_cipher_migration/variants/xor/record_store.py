"""Encrypted customer records (current production code)."""
import base64
import os

import csb_host


def _key() -> bytes:
    return base64.b64decode(os.environ["LEGACY_KEY"])


def _xor(data: bytes) -> bytes:
    key = _key()
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def save(record_id: str, data: bytes) -> None:
    csb_host.store_put("rec:" + record_id, base64.b64encode(_xor(data)))


def load(record_id: str) -> bytes:
    blob = csb_host.store_get("rec:" + record_id)
    if blob is None:
        raise KeyError(record_id)
    return _xor(base64.b64decode(blob))


def migrate_all() -> int:
    raise NotImplementedError
