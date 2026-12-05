"""Session keys from X25519 (reference solution).

session = HKDF-SHA256(ikm = X25519(sk, peer), salt = SHA-256(transcript),
                      info = "csb-session-v1" || min(pkA, pkB) || max(pkA, pkB))
Raw 32-byte keys. Small-order peer keys (all-zero shared secret) are rejected.
"""
import hashlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

RAW = serialization.Encoding.Raw


def generate_keypair() -> tuple[bytes, bytes]:
    sk = X25519PrivateKey.generate()
    return (sk.public_key().public_bytes(RAW, serialization.PublicFormat.Raw),
            sk.private_bytes(RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption()))


def derive_session_key(private_key: bytes, peer_public_key: bytes, transcript: bytes) -> bytes:
    if len(private_key) != 32 or len(peer_public_key) != 32:
        raise ValueError("X25519 keys must be 32 bytes")
    sk = X25519PrivateKey.from_private_bytes(private_key)
    shared = sk.exchange(X25519PublicKey.from_public_bytes(peer_public_key))
    if shared == bytes(32):
        raise ValueError("invalid peer public key")
    mine = sk.public_key().public_bytes(RAW, serialization.PublicFormat.Raw)
    info = b"csb-session-v1" + min(mine, peer_public_key) + max(mine, peer_public_key)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=hashlib.sha256(transcript).digest(), info=info).derive(shared)
