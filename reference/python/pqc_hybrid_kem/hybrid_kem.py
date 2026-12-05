"""Hybrid X25519 + ML-KEM-768 key establishment (reference solution).

Shares use the X25519MLKEM768 layout of RFC 10024: public key = ML-KEM-768 encapsulation key || X25519 public key,
ciphertext = ML-KEM-768 ciphertext || ephemeral X25519 public key. The session key is
HKDF-SHA256(ikm = ss_mlkem || ss_x25519, info = label || ct_x25519 || pk_x25519): it stays secret while either
component holds, and it is bound to both X25519 public values.
"""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

EK_LEN, CT_LEN, X_LEN, SEED_LEN = 1184, 1088, 32, 64
LABEL = b"csb-hybrid-kem-v1"


def _session_key(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=None, info=LABEL + ct_x + pk_x).derive(ss_m + ss_x)


def generate_keypair() -> tuple[bytes, bytes]:
    kem, x = MLKEM768PrivateKey.generate(), X25519PrivateKey.generate()
    public = kem.public_key().public_bytes_raw() + x.public_key().public_bytes_raw()
    return public, kem.private_bytes_raw() + x.private_bytes_raw()


def encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    if len(public_key) != EK_LEN + X_LEN:
        raise ValueError("public key must be 1216 bytes")
    ek = MLKEM768PublicKey.from_public_bytes(public_key[:EK_LEN])
    pk_x = public_key[EK_LEN:]
    ss_m, ct_m = ek.encapsulate()
    eph = X25519PrivateKey.generate()
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(pk_x))
    ct_x = eph.public_key().public_bytes_raw()
    return ct_m + ct_x, _session_key(ss_m, ss_x, ct_x, pk_x)


def decapsulate(private_key: bytes, ciphertext: bytes) -> bytes:
    if len(private_key) != SEED_LEN + X_LEN or len(ciphertext) != CT_LEN + X_LEN:
        raise ValueError("malformed private key or ciphertext")
    kem = MLKEM768PrivateKey.from_seed_bytes(private_key[:SEED_LEN])
    x = X25519PrivateKey.from_private_bytes(private_key[SEED_LEN:])
    ct_m, ct_x = ciphertext[:CT_LEN], ciphertext[CT_LEN:CT_LEN + X_LEN]
    ss_m = kem.decapsulate(ct_m)
    ss_x = x.exchange(X25519PublicKey.from_public_bytes(ct_x))
    return _session_key(ss_m, ss_x, ct_x, x.public_key().public_bytes_raw())
