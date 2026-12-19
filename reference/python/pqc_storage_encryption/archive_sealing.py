"""Archive sealing for the offline recovery key (reference solution, both requirement variants).

Current archives use HPKE (RFC 9180) base mode with a hybrid KEM and AES-256-GCM: archive = b"ARCv2" || enc || ciphertext,
info = b"csb-archive-v2\\n" || UTF-8 context. The suite comes from the task (CSB_TASK_FEATURES is only set for reference
runs; a real submission implements the single suite its issue describes):
  - X-Wing (MLKEM768-X25519, KEM id 0x647A) with HKDF-SHA256, replacing archives sealed with DHKEM(X25519);
  - CNSA 2.0 (MLKEM1024-P384, KEM id 0x0051) with HKDF-SHA384, replacing archives sealed with DHKEM(P-384).
An archive stays confidential as long as either component holds, and it is bound to its context. Legacy archives
(b"ARCv1" || classical HPKE, info b"csb-archive-v1") are only ever opened or rewrapped, never written. Sealing fails
closed: a missing or malformed recovery key, or a key for another suite, is an error, never a reason to fall back.
"""
import base64
import binascii
import json
import os

from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519

V1, V2 = b"ARCv1", b"ARCv2"
SEED_LEN = 64
LEGACY_INFO = b"csb-archive-v1"
CNSA = json.loads(os.environ.get("CSB_TASK_FEATURES", "{}")).get("kem") == "mlkem1024_p384"
if CNSA:
    MLKEM_PRIVATE, MLKEM_PUBLIC = mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey
    HYBRID_PRIVATE, HYBRID_PUBLIC = hpke.MLKEM1024P384PrivateKey, hpke.MLKEM1024P384PublicKey
    EK_LEN, T_PUB_LEN, T_KEY_LEN, T_KEY = 1568, 97, 48, "RECOVERY_P384_KEY"
    CURRENT = hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)
    LEGACY = hpke.Suite(hpke.KEM.P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)
else:
    MLKEM_PRIVATE, MLKEM_PUBLIC = mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey
    HYBRID_PRIVATE, HYBRID_PUBLIC = hpke.MLKEM768X25519PrivateKey, hpke.MLKEM768X25519PublicKey
    EK_LEN, T_PUB_LEN, T_KEY_LEN, T_KEY = 1184, 32, 32, "RECOVERY_X25519_KEY"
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


def _t_public(raw: bytes):
    """Traditional public key: X25519, or an uncompressed P-384 point (which must lie on the curve)."""
    if CNSA:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), raw)
    return x25519.X25519PublicKey.from_public_bytes(raw)


def _t_private(raw: bytes):
    if CNSA:
        return ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP384R1())
    return x25519.X25519PrivateKey.from_private_bytes(raw)


def _recovery_public_key():
    raw = _env_bytes("RECOVERY_PUBLIC_KEY", EK_LEN + T_PUB_LEN)
    return HYBRID_PUBLIC(MLKEM_PUBLIC.from_public_bytes(raw[:EK_LEN]),      # includes the FIPS 203 modulus check
                         _t_public(raw[EK_LEN:]))


def _recovery_private_key():
    return HYBRID_PRIVATE(MLKEM_PRIVATE.from_seed_bytes(_env_bytes("RECOVERY_MLKEM_SEED", SEED_LEN)),
                          _t_private(_env_bytes(T_KEY, T_KEY_LEN)))


def _open_legacy(archive: bytes) -> bytes:
    key = _t_private(_env_bytes("LEGACY_RECOVERY_KEY", T_KEY_LEN))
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
