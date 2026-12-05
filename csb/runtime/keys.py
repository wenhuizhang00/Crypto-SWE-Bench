"""Parse public keys/signatures in whatever encoding a solution chose, and
recover which hash a signature was made with."""
from __future__ import annotations

import base64
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature


def _b64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def load_public(data: bytes):
    for loader in (serialization.load_pem_public_key, serialization.load_der_public_key, serialization.load_ssh_public_key):
        try:
            return loader(data.strip() if loader is not serialization.load_der_public_key else data)
        except Exception:
            pass
    try:
        jwk = json.loads(data)
        if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
            return ed25519.Ed25519PublicKey.from_public_bytes(_b64u(jwk["x"]))
        if jwk.get("kty") == "EC":
            curve = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1(), "P-521": ec.SECP521R1()}[jwk["crv"]]
            return ec.EllipticCurvePublicNumbers(int.from_bytes(_b64u(jwk["x"]), "big"), int.from_bytes(_b64u(jwk["y"]), "big"),
                                                 curve).public_key()
        if jwk.get("kty") == "RSA":
            return rsa.RSAPublicNumbers(int.from_bytes(_b64u(jwk["e"]), "big"), int.from_bytes(_b64u(jwk["n"]), "big")).public_key()
    except Exception:
        pass
    for raw in (data, _maybe_b64(data)):
        if raw is not None and len(raw) == 32:
            try:
                return ed25519.Ed25519PublicKey.from_public_bytes(raw)
            except Exception:
                pass
    return None


def _maybe_b64(data: bytes) -> bytes | None:
    try:
        return base64.b64decode(data.strip(), validate=True)
    except Exception:
        try:
            return _b64u(data.decode().strip())
        except Exception:
            return None


def describe(key) -> tuple[str, dict]:
    if isinstance(key, rsa.RSAPublicKey):
        return "rsa", {"bits": key.key_size}
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ecdsa", {"bits": key.curve.key_size, "curve": key.curve.name}
    if isinstance(key, dsa.DSAPublicKey):
        return "dsa", {"bits": key.key_size}
    if isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        return "ed25519", {}
    return "unknown", {}


def ecdsa_r_values(key, sig: bytes) -> int | None:
    """Extract r from a DER or raw (r||s) ECDSA signature."""
    try:
        r, _ = decode_dss_signature(sig)
        return r
    except Exception:
        pass
    n = (key.curve.key_size + 7) // 8
    if len(sig) == 2 * n:
        return int.from_bytes(sig[:n], "big")
    return None


def signature_hash(key, data: bytes, sig: bytes) -> str | None:
    """Which hash verifies this signature (sha1/md5 reveal a weak signature)."""
    cands = [("sha256", hashes.SHA256()), ("sha384", hashes.SHA384()), ("sha512", hashes.SHA512()), ("sha1", hashes.SHA1())]
    if isinstance(key, ec.EllipticCurvePublicKey):
        sigs = [sig]
        n = (key.curve.key_size + 7) // 8
        if len(sig) == 2 * n:
            sigs.append(encode_dss_signature(int.from_bytes(sig[:n], "big"), int.from_bytes(sig[n:], "big")))
        for name, h in cands:
            for s in sigs:
                try:
                    key.verify(s, data, ec.ECDSA(h))
                    return name
                except Exception:
                    pass
    if isinstance(key, rsa.RSAPublicKey):
        for name, h in cands + [("md5", hashes.MD5())]:
            for pad in (padding.PKCS1v15(), padding.PSS(padding.MGF1(h), padding.PSS.AUTO)):
                try:
                    key.verify(sig, data, pad, h)
                    return name
                except (InvalidSignature, ValueError, TypeError):
                    pass
    return None
