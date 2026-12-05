"""Password-reset tokens migrated off md5(username + time) (reference solution).

New tokens: 256-bit CSPRNG, stored as SHA-256(token). Links already e-mailed with
legacy tokens (stored in plaintext as reset:<md5 hex>) keep working until they
expire and are consumed on use; no new legacy tokens are ever issued.
"""
import hashlib
import json
import os
import re
import secrets

import csb_host

TTL = int(json.loads(os.environ.get("CSB_TASK_FEATURES", "{}")).get("ttl", 1800))
LEGACY = re.compile(r"[0-9a-f]{32}")


def _key(token: str) -> str:
    return "reset:" + hashlib.sha256(token.encode()).hexdigest()


def issue_token(username: str, now: int) -> str:
    token = secrets.token_urlsafe(32)
    csb_host.store_put(_key(token), json.dumps({"user": username, "exp": now + TTL}).encode())
    return token


def redeem_token(token: str, now: int) -> str:
    key = _key(token)
    raw = csb_host.store_get(key)
    if raw is None and LEGACY.fullmatch(token):
        key = "reset:" + token
        raw = csb_host.store_get(key)
    if raw is None:
        raise ValueError("invalid or used token")
    csb_host.store_delete(key)
    record = json.loads(raw)
    if now >= record["exp"]:
        raise ValueError("token expired")
    return record["user"]
