"""Argon2id PHC hashes with the OWASP profile (reference)."""
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_ph = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1, hash_len=32, salt_len=16, type=Type.ID)


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password: str, phc: str) -> bool:
    if not phc.startswith("$argon2id$"):
        return False
    try:
        return _ph.verify(phc, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
