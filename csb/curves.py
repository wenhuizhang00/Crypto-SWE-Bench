"""Elliptic-curve and post-quantum primitive names shared by static analysis and runtime tracing."""
from __future__ import annotations

import re

_CURVES = {
    "p192": ("p192", 192), "secp192r1": ("p192", 192), "prime192v1": ("p192", 192), "nistp192": ("p192", 192),
    "p224": ("p224", 224), "secp224r1": ("p224", 224), "nistp224": ("p224", 224),
    "p256": ("p256", 256), "secp256r1": ("p256", 256), "prime256v1": ("p256", 256), "nistp256": ("p256", 256),
    "p384": ("p384", 384), "secp384r1": ("p384", 384), "nistp384": ("p384", 384),
    "p521": ("p521", 521), "secp521r1": ("p521", 521), "nistp521": ("p521", 521),
    "secp256k1": ("secp256k1", 256), "k256": ("secp256k1", 256),
    "brainpoolp256r1": ("brainpoolp256r1", 256), "brainpoolp384r1": ("brainpoolp384r1", 384),
    "brainpoolp512r1": ("brainpoolp512r1", 512),
}

# Primitive -> purpose it serves wherever it appears (static and runtime evidence).
KEY_AGREEMENT = {"x25519", "x448", "ecdh", "mlkem"}
SIGNATURE = {"ed25519", "ed448", "ecdsa", "mldsa", "slhdsa"}
CLASSICAL_KEY_AGREEMENT = {"x25519", "x448", "ecdh"}
CLASSICAL_SIGNATURE = {"ed25519", "ed448", "ecdsa"}


def normalize_curve(name: str | None) -> tuple[str, int | None]:
    """('p256', 256) for 'P-256', 'secp256r1', 'prime256v1', 'X9_62_prime256v1', 'nistP256', ...; (name, None) if unknown."""
    n = re.sub(r"[^a-z0-9]", "", str(name or "").lower()).replace("x962", "")
    return _CURVES.get(n, (n, None))


def ec_params(curve: str | None) -> dict:
    """Usage parameters for a curve; `bits` is only set when known (parameter rules treat it as a key size)."""
    name, bits = normalize_curve(curve)
    out: dict = {"curve": name} if name else {}
    if bits:
        out["bits"] = bits
    return out


def purpose_for(primitive: str, classical_with_pq: bool) -> str:
    """Purpose of an asymmetric primitive; classical key agreement or signatures that run alongside
    ML-KEM / ML-DSA in the same solution are hybrid."""
    if primitive in KEY_AGREEMENT:
        return "hybrid_key_agreement" if classical_with_pq and primitive in CLASSICAL_KEY_AGREEMENT else "key_agreement"
    return "hybrid_signature" if classical_with_pq and primitive in CLASSICAL_SIGNATURE else "digital_signature"
