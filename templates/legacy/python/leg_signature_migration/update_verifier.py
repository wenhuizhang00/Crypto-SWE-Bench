"""Firmware update signatures (current production code, RSA-1024 / SHA-1)."""
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


def sign_update(data: bytes, timestamp: int) -> bytes:
    raise NotImplementedError("the old signing key was retired; implement signing with NEW_SIGNING_KEY")


def verify_update(data: bytes, signature: bytes, timestamp: int) -> bool:
    key = serialization.load_pem_public_key(os.environ["LEGACY_PUBLIC_KEY"].encode())
    try:
        key.verify(signature, f"{timestamp}\n".encode() + data, padding.PKCS1v15(), hashes.SHA1())
        return True
    except Exception:
        return False
