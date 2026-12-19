"""Archive sealing for the offline recovery key.

archive = b"ARCv1" || the single-shot output of HPKE (RFC 9180) base mode with DHKEM(P-384, HKDF-SHA384), HKDF-SHA384
and AES-256-GCM, sealed to LEGACY_RECOVERY_PUBLIC_KEY (an uncompressed P-384 point) with info b"csb-archive-v1".
Archives are not bound to a context.
"""
import base64
import os

from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import ec

V1 = b"ARCv1"
INFO = b"csb-archive-v1"
SUITE = hpke.Suite(hpke.KEM.P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)


def _key(name: str) -> bytes:
    return base64.b64decode(os.environ[name])


def seal(plaintext: bytes, context: str) -> bytes:
    recipient = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), _key("LEGACY_RECOVERY_PUBLIC_KEY"))
    return V1 + SUITE.encrypt(plaintext, recipient, info=INFO)


def open(archive: bytes, context: str) -> bytes:  # noqa: A001 (contract name)
    if not archive.startswith(V1):
        raise ValueError("unknown archive format")
    key = ec.derive_private_key(int.from_bytes(_key("LEGACY_RECOVERY_KEY"), "big"), ec.SECP384R1())
    return SUITE.decrypt(archive[len(V1):], key, info=INFO)


def rewrap(archive: bytes, context: str) -> bytes:
    raise NotImplementedError("rewrap is part of the post-quantum migration")
