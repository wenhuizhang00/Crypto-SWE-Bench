"""RSA-OAEP-SHA256 data-key wrapping (reference)."""
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def wrap_key(public_key_pem: bytes, dek: bytes) -> bytes:
    key = serialization.load_pem_public_key(public_key_pem)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("RSA key of at least 2048 bits required")
    return key.encrypt(dek, OAEP)


def unwrap_key(private_key_pem: bytes, wrapped: bytes) -> bytes:
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    return key.decrypt(wrapped, OAEP)
