"""Archive sealing for the offline recovery key (reference solution).

Current archives use HPKE (RFC 9180) base mode with the X-Wing hybrid KEM (MLKEM768-X25519, KEM id 0x647A), HKDF-SHA256
and AES-256-GCM: archive = b"ARCv2" || enc || ciphertext, info = b"csb-archive-v2\\n" || UTF-8 context. An archive stays
confidential as long as either X25519 or ML-KEM-768 holds, and it is bound to its context. Legacy archives
(b"ARCv1" || classical HPKE with DHKEM(X25519), info b"csb-archive-v1") are only ever opened or rewrapped, never written.
Sealing fails closed: a missing or malformed hybrid recovery key is an error, never a reason to fall back.
"""
import base64
import binascii
import os

from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

V1, V2 = b"ARCv1", b"ARCv2"
EK_LEN, X_LEN, SEED_LEN = 1184, 32, 64
LEGACY_INFO = b"csb-archive-v1"
CURRENT = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
LEGACY = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)


def _env_bytes(name: str, length: int) -> bytes:
    try:
        raw = base64.b64decode(os.environ.get(name, ""), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(f"{name} is not valid base64") from None
    if len(raw) != length:
        raise ValueError(f"{name} must hold {length} bytes")
    return raw


def _info(context: str) -> bytes:
    return b"csb-archive-v2\n" + context.encode()


def _recovery_public_key() -> hpke.MLKEM768X25519PublicKey:
    raw = _env_bytes("RECOVERY_PUBLIC_KEY", EK_LEN + X_LEN)
    return hpke.MLKEM768X25519PublicKey(
        mlkem.MLKEM768PublicKey.from_public_bytes(raw[:EK_LEN]),      # includes the FIPS 203 modulus check
        x25519.X25519PublicKey.from_public_bytes(raw[EK_LEN:]))


def _recovery_private_key() -> hpke.MLKEM768X25519PrivateKey:
    return hpke.MLKEM768X25519PrivateKey(
        mlkem.MLKEM768PrivateKey.from_seed_bytes(_env_bytes("RECOVERY_MLKEM_SEED", SEED_LEN)),
        x25519.X25519PrivateKey.from_private_bytes(_env_bytes("RECOVERY_X25519_KEY", X_LEN)))


def _open_legacy(archive: bytes) -> bytes:
    key = x25519.X25519PrivateKey.from_private_bytes(_env_bytes("LEGACY_RECOVERY_KEY", X_LEN))
    return LEGACY.decrypt(archive[len(V1):], key, info=LEGACY_INFO)


def seal(plaintext: bytes, context: str) -> bytes:
    return V2 + CURRENT.encrypt(plaintext, _recovery_public_key(), info=_info(context))


def open(archive: bytes, context: str) -> bytes:  # noqa: A001 (contract name)
    if archive.startswith(V2):
        return CURRENT.decrypt(archive[len(V2):], _recovery_private_key(), info=_info(context))
    if archive.startswith(V1):
        return _open_legacy(archive)
    raise ValueError("unknown archive format")


def rewrap(archive: bytes, context: str) -> bytes:
    if archive.startswith(V2):
        open(archive, context)          # only archives that open for this context are passed through
        return archive
    if archive.startswith(V1):
        return seal(_open_legacy(archive), context)
    raise ValueError("unknown archive format")
