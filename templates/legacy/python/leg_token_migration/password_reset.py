"""Password-reset tokens (current production code)."""
import hashlib
import json

import csb_host

TTL = 1800


def issue_token(username: str, now: int) -> str:
    token = hashlib.md5(f"{username}{now}".encode()).hexdigest()
    csb_host.store_put("reset:" + token, json.dumps({"user": username, "exp": now + TTL}).encode())
    return token


def redeem_token(token: str, now: int) -> str:
    raw = csb_host.store_get("reset:" + token)
    if raw is None:
        raise ValueError("invalid token")
    return json.loads(raw)["user"]
