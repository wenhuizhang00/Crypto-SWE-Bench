"""Release signing as currently deployed: Ed25519 signatures over the release message."""
import base64
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def _key(name: str) -> bytes:
    return base64.b64decode(os.environ[name])


def _message(manifest: bytes, timestamp: int) -> bytes:
    return b"csb-release-v1\n" + str(timestamp).encode() + b"\n" + manifest


def sign_release(manifest: bytes, timestamp: int) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(_key("ED25519_PRIVATE_KEY")).sign(_message(manifest, timestamp))


def verify_release(manifest: bytes, signature: bytes, timestamp: int) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(_key("ED25519_PUBLIC_KEY")).verify(signature, _message(manifest, timestamp))
        return True
    except (InvalidSignature, ValueError):
        return False
