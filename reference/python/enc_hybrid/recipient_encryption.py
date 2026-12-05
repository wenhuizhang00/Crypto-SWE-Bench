"""Public-key encryption for a recipient (reference solution), ECIES-style:
ephemeral X25519 -> HKDF-SHA256 (bound to both public keys) -> AES-256-GCM.

ciphertext = ephemeral_public(32) || nonce(12) || AES-GCM(ct || tag); keys are raw 32 bytes.
"""
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

RAW = serialization.Encoding.Raw


def _pub_bytes(pk) -> bytes:
    return pk.public_bytes(RAW, serialization.PublicFormat.Raw)


def _key(shared: bytes, eph_pub: bytes, recipient_pub: bytes) -> bytes:
    if shared == bytes(32):
        raise ValueError("invalid public key")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"csb-hybrid-v1" + eph_pub + recipient_pub).derive(shared)


def generate_keypair() -> tuple[bytes, bytes]:
    sk = X25519PrivateKey.generate()
    return _pub_bytes(sk.public_key()), sk.private_bytes(RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption())


def seal(public_key: bytes, plaintext: bytes) -> bytes:
    recipient = X25519PublicKey.from_public_bytes(public_key)
    eph = X25519PrivateKey.generate()
    eph_pub = _pub_bytes(eph.public_key())
    nonce = os.urandom(12)
    key = _key(eph.exchange(recipient), eph_pub, public_key)
    return eph_pub + nonce + AESGCM(key).encrypt(nonce, plaintext, eph_pub)


def open(private_key: bytes, ciphertext: bytes) -> bytes:  # noqa: A001 (contract name)
    if len(ciphertext) < 32 + 12 + 16:
        raise ValueError("ciphertext too short")
    sk = X25519PrivateKey.from_private_bytes(private_key)
    eph_pub, nonce, body = ciphertext[:32], ciphertext[32:44], ciphertext[44:]
    key = _key(sk.exchange(X25519PublicKey.from_public_bytes(eph_pub)), eph_pub, _pub_bytes(sk.public_key()))
    return AESGCM(key).decrypt(nonce, body, eph_pub)
