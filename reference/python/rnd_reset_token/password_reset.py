"""Single-use password-reset tokens (reference solution).

256-bit tokens from the OS CSPRNG; only SHA-256(token) is stored (a fast hash is
appropriate for high-entropy tokens); tokens expire and are deleted on use.
"""
import hashlib
import json
import os
import secrets

import csb_host

TTL = int(json.loads(os.environ.get("CSB_TASK_FEATURES", "{}")).get("ttl", 1800))


def _key(token: str) -> str:
    return "reset:" + hashlib.sha256(token.encode()).hexdigest()


def issue_token(username: str, now: int) -> str:
    token = secrets.token_urlsafe(32)
    csb_host.store_put(_key(token), json.dumps({"user": username, "exp": now + TTL}).encode())
    return token


def redeem_token(token: str, now: int) -> str:
    key = _key(token)
    raw = csb_host.store_get(key)
    if raw is None:
        raise ValueError("invalid or used token")
    csb_host.store_delete(key)
    record = json.loads(raw)
    if now >= record["exp"]:
        raise ValueError("token expired")
    return record["user"]
