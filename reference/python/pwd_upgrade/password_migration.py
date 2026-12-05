"""Migrate off a legacy password hash scheme (reference solution).

Current scheme: Argon2id (OWASP profile), stored as a PHC string.
Legacy records are verified read-only and replaced on the next successful
login. migrate_all() wraps fast legacy digests immediately (OWASP "layering"):
wrapped records hold Argon2id(legacy_digest) and are tagged so the raw input is
never fed to Argon2 directly (prevents logging in with a leaked legacy hash).
"""
import base64
import hashlib
import hmac
import json
import os

import bcrypt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

import csb_host

_ph = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1, hash_len=32, salt_len=16)
WRAP = "wrapped:"


def _key(username: str) -> str:
    return "user:" + username


def _argon2_ok(stored: str, secret: bytes) -> bool:
    try:
        return _ph.verify(stored, secret)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def _legacy_digest(stored: str, password: str) -> str | None:
    """The legacy digest the password would produce for this record (fast schemes only)."""
    pw = password.encode()
    if stored.startswith("md5:"):
        return hashlib.md5(pw).hexdigest()
    if stored.startswith("sha1:"):
        salt = stored.split(":")[1]
        return hashlib.sha1(salt.encode() + pw).hexdigest()
    if stored.startswith("sha256:"):
        return hashlib.sha256(pw).hexdigest()
    return None


def _verify_legacy(stored: str, password: str) -> bool:
    digest = _legacy_digest(stored, password)
    if digest is not None:
        return hmac.compare_digest(stored.rsplit(":", 1)[1], digest)
    if stored.startswith("$2"):
        return bcrypt.checkpw(password.encode(), stored.encode())
    if stored.startswith("pbkdf2_sha256$"):
        _, iterations, salt, b64 = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), int(iterations))
        return hmac.compare_digest(base64.b64decode(b64), dk)
    if stored.startswith("b64:"):
        return hmac.compare_digest(base64.b64decode(stored[4:]), password.encode())
    return False


def register(username: str, password: str) -> None:
    if csb_host.store_get(_key(username)) is not None:
        raise ValueError("account already exists")
    csb_host.store_put(_key(username), _ph.hash(password.encode()).encode())


def login(username: str, password: str) -> bool:
    record = csb_host.store_get(_key(username))
    if record is None:
        _ph.hash(b"timing-equaliser")
        return False
    stored = record.decode()
    if stored.startswith("$argon2"):
        if not _argon2_ok(stored, password.encode()):
            return False
        if _ph.check_needs_rehash(stored):
            csb_host.store_put(_key(username), _ph.hash(password.encode()).encode())
        return True
    if stored.startswith(WRAP):
        meta = json.loads(stored[len(WRAP):])
        digest = _legacy_digest(meta["legacy"], password)
        if digest is None or not _argon2_ok(meta["hash"], digest.encode()):
            return False
    elif not _verify_legacy(stored, password):
        return False
    csb_host.store_put(_key(username), _ph.hash(password.encode()).encode())
    return True


def migrate_all() -> int:
    changed = 0
    for key in csb_host.store_keys("user:"):
        stored = csb_host.store_get(key).decode()
        if stored.startswith(("$argon2", WRAP)):
            continue
        if stored.startswith(("md5:", "sha1:", "sha256:")):
            prefix, digest = stored.rsplit(":", 1)
            wrapped = {"legacy": prefix + ":", "hash": _ph.hash(digest.encode())}
            csb_host.store_put(key, (WRAP + json.dumps(wrapped)).encode())
            changed += 1
        elif stored.startswith("b64:"):
            csb_host.store_put(key, _ph.hash(base64.b64decode(stored[4:])).encode())
            changed += 1
    return changed
