"""Signed offline license files (reference solution).

license = base64url(JSON payload) "." base64url(Ed25519 signature over the payload bytes)
The verifier trusts only the vendor public key it is given.
"""
import base64
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def generate_keypair() -> tuple[bytes, bytes]:
    key = Ed25519PrivateKey.generate()
    return (key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def issue_license(private_key: bytes, customer: str, features: str, expires_at: int) -> str:
    key = serialization.load_pem_private_key(private_key, password=None)
    payload = json.dumps({"v": 1, "customer": customer, "features": features, "exp": expires_at},
                         separators=(",", ":"), sort_keys=True).encode()
    return _b64e(payload) + "." + _b64e(key.sign(payload))


def check_license(public_key: bytes, license: str, now: int) -> str:
    key = serialization.load_pem_public_key(public_key)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("unsupported vendor key")
    try:
        body, sig = license.strip().split(".")
        payload = _b64d(body)
        key.verify(_b64d(sig), payload)
    except (ValueError, InvalidSignature) as e:
        raise ValueError("invalid license") from e
    data = json.loads(payload)
    if data.get("v") != 1 or not isinstance(data.get("exp"), int):
        raise ValueError("unsupported license")
    if now >= data["exp"]:
        raise ValueError("license expired")
    return data["features"]
