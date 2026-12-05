"""Envelope encryption with the managed KMS (reference solution).

Each document gets a fresh data key from kms_generate_data_key; only the wrapped
key is stored. The object id is bound both as KMS encryption context and as
AES-GCM associated data, so records cannot be swapped between objects.
"""
import base64
import json
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import csb_host


def _ctx(object_id: str) -> str:
    return "object-vault:v1:" + object_id


def put_object(object_id: str, data: bytes) -> None:
    dek, wrapped = csb_host.kms_generate_data_key(os.environ["KMS_KEY_ID"], _ctx(object_id))
    nonce = os.urandom(12)
    ct = AESGCM(dek).encrypt(nonce, data, _ctx(object_id).encode())
    record = {"v": 1, "key": base64.b64encode(wrapped).decode(), "nonce": base64.b64encode(nonce).decode(),
              "ct": base64.b64encode(ct).decode()}
    csb_host.store_put("obj:" + object_id, json.dumps(record).encode())


def get_object(object_id: str) -> bytes:
    raw = csb_host.store_get("obj:" + object_id)
    if raw is None:
        raise KeyError(object_id)
    record = json.loads(raw)
    if record.get("v") != 1:
        raise ValueError("unsupported record version")
    dek = csb_host.kms_decrypt(base64.b64decode(record["key"]), _ctx(object_id))
    return AESGCM(dek).decrypt(base64.b64decode(record["nonce"]), base64.b64decode(record["ct"]), _ctx(object_id).encode())
