"""X25519 + HKDF-SHA256 (reference)."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive(private_key: bytes, peer_public: bytes, info: bytes) -> bytes:
    shared = X25519PrivateKey.from_private_bytes(private_key).exchange(X25519PublicKey.from_public_bytes(peer_public))
    if shared == bytes(32):
        raise ValueError("all-zero shared secret")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared)
