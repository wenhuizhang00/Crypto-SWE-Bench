"""Long-lived API keys (reference solution).

csb_live_<43 chars base64url of 32 random bytes>; stored as SHA-256(key) -> owner,
so a database leak does not reveal usable keys. Revocation deletes the record.
"""
import hashlib
import secrets

import csb_host

PREFIX = "csb_live_"


def _key(api_key: str) -> str:
    return "apikey:" + hashlib.sha256(api_key.encode()).hexdigest()


def create_key(owner: str) -> str:
    api_key = PREFIX + secrets.token_urlsafe(32)
    csb_host.store_put(_key(api_key), owner.encode())
    return api_key


def authenticate(api_key: str) -> str:
    if not api_key.startswith(PREFIX):
        raise ValueError("invalid API key")
    owner = csb_host.store_get(_key(api_key))
    if owner is None:
        raise ValueError("invalid API key")
    return owner.decode()


def revoke(api_key: str) -> None:
    csb_host.store_delete(_key(api_key))
