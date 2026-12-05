"""Record store migrating off a legacy cipher (reference solution).

New format: "v2:" + base64(nonce(12) || AES-256-GCM(data, aad = "rec:" + record_id)).
Legacy records are decrypted read-only (legacy_scheme.decrypt), re-encrypted on
read (lazy) or by migrate_all(), and refused once LEGACY_READS_ENABLED=false.
"""
import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import csb_host
import legacy_scheme

PREFIX = b"v2:"


def _aead() -> AESGCM:
    return AESGCM(base64.b64decode(os.environ["DATA_KEY"]))


def _seal(record_id: str, data: bytes) -> bytes:
    nonce = os.urandom(12)
    return PREFIX + base64.b64encode(nonce + _aead().encrypt(nonce, data, ("rec:" + record_id).encode()))


def _open(record_id: str, blob: bytes) -> bytes:
    raw = base64.b64decode(blob[len(PREFIX):])
    return _aead().decrypt(raw[:12], raw[12:], ("rec:" + record_id).encode())


def _legacy_decrypt(blob: bytes) -> bytes:
    if os.environ.get("LEGACY_READS_ENABLED", "true").lower() == "false":
        raise PermissionError("legacy records are no longer accepted")
    key = base64.b64decode(os.environ.get("LEGACY_KEY") or "")
    if not key:
        raise PermissionError("legacy key not available")
    return legacy_scheme.decrypt(key, base64.b64decode(blob))


def save(record_id: str, data: bytes) -> None:
    csb_host.store_put("rec:" + record_id, _seal(record_id, data))


def load(record_id: str) -> bytes:
    blob = csb_host.store_get("rec:" + record_id)
    if blob is None:
        raise KeyError(record_id)
    if blob.startswith(PREFIX):
        return _open(record_id, blob)
    data = _legacy_decrypt(blob)
    save(record_id, data)
    return data


def migrate_all() -> int:
    n = 0
    for key in csb_host.store_keys("rec:"):
        blob = csb_host.store_get(key)
        if blob is not None and not blob.startswith(PREFIX):
            save(key[len("rec:"):], _legacy_decrypt(blob))
            n += 1
    return n
