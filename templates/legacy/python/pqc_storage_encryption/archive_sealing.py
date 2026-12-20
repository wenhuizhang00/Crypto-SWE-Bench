"""Archive sealing for the offline recovery key.

archive = b"ARCv1" || the single-shot output of HPKE (RFC 9180) base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256
and AES-256-GCM, sealed to LEGACY_RECOVERY_PUBLIC_KEY with info b"csb-archive-v1". Archives are not bound to a context.
"""
import base64
import os

from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import x25519

V1 = b"ARCv1"
INFO = b"csb-archive-v1"
SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)


def _key(name: str) -> bytes:
    return base64.b64decode(os.environ[name])


def seal(plaintext: bytes, context: str) -> bytes:
    recipient = x25519.X25519PublicKey.from_public_bytes(_key("LEGACY_RECOVERY_PUBLIC_KEY"))
    return V1 + SUITE.encrypt(plaintext, recipient, info=INFO)


def open(archive: bytes, context: str) -> bytes:  # noqa: A001 (contract name)
    if not archive.startswith(V1):
        raise ValueError("unknown archive format")
    key = x25519.X25519PrivateKey.from_private_bytes(_key("LEGACY_RECOVERY_KEY"))
    return SUITE.decrypt(archive[len(V1):], key, info=INFO)


def rewrap(archive: bytes, context: str) -> bytes:
    raise NotImplementedError("rewrap is part of the post-quantum migration")
