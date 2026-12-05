"""Release signing migrated to hybrid ML-DSA-65 + Ed25519 signatures (reference solution).

m = "csb-release-v1\\n" || timestamp || "\\n" || manifest
hybrid signature = "PQ1" || ML-DSA-65(m, context "csb-release-v1") || Ed25519(m); both parts must verify.
Ed25519-only signatures are the legacy format and are accepted only for releases before PQ_CUTOFF.
"""
import base64
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

CONTEXT = b"csb-release-v1"
TAG = b"PQ1"
MLDSA_SIG, ED_SIG = 3309, 64


def _env(name: str) -> bytes:
    return base64.b64decode(os.environ[name])


def _message(manifest: bytes, timestamp: int) -> bytes:
    return b"csb-release-v1\n" + str(timestamp).encode() + b"\n" + manifest


def sign_release(manifest: bytes, timestamp: int) -> bytes:
    m = _message(manifest, timestamp)
    pq = MLDSA65PrivateKey.from_seed_bytes(_env("MLDSA_PRIVATE_KEY")).sign(m, CONTEXT)
    classical = Ed25519PrivateKey.from_private_bytes(_env("ED25519_PRIVATE_KEY")).sign(m)
    return TAG + pq + classical


def verify_release(manifest: bytes, signature: bytes, timestamp: int) -> bool:
    m = _message(manifest, timestamp)
    ed = Ed25519PublicKey.from_public_bytes(_env("ED25519_PUBLIC_KEY"))
    try:
        if signature.startswith(TAG) and len(signature) == len(TAG) + MLDSA_SIG + ED_SIG:
            pq, classical = signature[len(TAG):len(TAG) + MLDSA_SIG], signature[len(TAG) + MLDSA_SIG:]
            MLDSA65PublicKey.from_public_bytes(_env("MLDSA_PUBLIC_KEY")).verify(pq, m, CONTEXT)
            ed.verify(classical, m)
            return True
        if len(signature) == ED_SIG and timestamp < int(os.environ["PQ_CUTOFF"]):
            ed.verify(signature, m)
            return True
        return False
    except (InvalidSignature, ValueError):
        return False
