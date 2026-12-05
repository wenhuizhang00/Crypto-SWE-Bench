"""Firmware update signatures migrated to Ed25519 (reference solution).

New: signature = b"v2" || Ed25519(new key, "update-v2\\n" || timestamp || "\\n" || data)
Legacy RSA-1024/SHA-1 signatures over "<timestamp>\\n" || data are accepted only
for releases before LEGACY_CUTOFF; the timestamp is covered by both signatures.
"""
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

TAG = b"v2"


def _message(data: bytes, timestamp: int) -> bytes:
    return b"update-v2\n" + str(timestamp).encode() + b"\n" + data


def sign_update(data: bytes, timestamp: int) -> bytes:
    key = serialization.load_pem_private_key(os.environ["NEW_SIGNING_KEY"].encode(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("NEW_SIGNING_KEY must be Ed25519")
    return TAG + key.sign(_message(data, timestamp))


def verify_update(data: bytes, signature: bytes, timestamp: int) -> bool:
    try:
        if signature.startswith(TAG) and len(signature) == len(TAG) + 64:
            key = serialization.load_pem_public_key(os.environ["NEW_PUBLIC_KEY"].encode())
            if not isinstance(key, Ed25519PublicKey):
                return False
            key.verify(signature[len(TAG):], _message(data, timestamp))
            return True
        if timestamp >= int(os.environ["LEGACY_CUTOFF"]):
            return False
        legacy = serialization.load_pem_public_key(os.environ["LEGACY_PUBLIC_KEY"].encode())
        legacy.verify(signature, f"{timestamp}\n".encode() + data, padding.PKCS1v15(), hashes.SHA1())
        return True
    except (InvalidSignature, ValueError):
        return False
