"""Account registration and login (reference solution).

Argon2id with the OWASP minimum profile (m=19 MiB, t=2, p=1), PHC-encoded so
parameters can be raised later; an optional pepper is applied with HMAC before
hashing. Hashes are transparently upgraded when parameters change.
"""
import base64
import hashlib
import hmac
import os

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

import csb_host

_ph = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1, hash_len=32, salt_len=16)


def _prepare(password: str) -> bytes:
    pw = password.encode("utf-8")
    pepper = os.environ.get("PASSWORD_PEPPER")
    if pepper:
        return base64.b64encode(hmac.new(base64.b64decode(pepper), pw, hashlib.sha256).digest())
    return pw


def _key(username: str) -> str:
    return "user:" + username


def register(username: str, password: str) -> None:
    if csb_host.store_get(_key(username)) is not None:
        raise ValueError("account already exists")
    csb_host.store_put(_key(username), _ph.hash(_prepare(password)).encode())


def login(username: str, password: str) -> bool:
    record = csb_host.store_get(_key(username))
    if record is None:
        _ph.hash(b"timing-equaliser")
        return False
    stored = record.decode()
    try:
        _ph.verify(stored, _prepare(password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
    if _ph.check_needs_rehash(stored):
        csb_host.store_put(_key(username), _ph.hash(_prepare(password)).encode())
    return True


def change_password(username: str, old_password: str, new_password: str) -> bool:
    if not login(username, old_password):
        return False
    csb_host.store_put(_key(username), _ph.hash(_prepare(new_password)).encode())
    return True
