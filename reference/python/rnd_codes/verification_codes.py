"""Numeric verification codes (reference solution).

Uniform codes via secrets.randbelow (no modulo bias); one active code per user,
stored as a keyed hash with expiry and an attempt counter (5 tries).
"""
import hashlib
import hmac
import json
import os
import secrets

import csb_host

FEATURES = json.loads(os.environ.get("CSB_TASK_FEATURES", "{}"))
DIGITS = int(FEATURES.get("digits", 6))
TTL = int(FEATURES.get("ttl", 300))
MAX_ATTEMPTS = int(FEATURES.get("max_attempts", 5))


def _new_code() -> str:
    return str(secrets.randbelow(10 ** DIGITS)).zfill(DIGITS)


def _digest(user: str, code: str) -> str:
    return hashlib.sha256(f"{user}\x00{code}".encode()).hexdigest()


def generate_codes(count: int) -> list[str]:
    return [_new_code() for _ in range(count)]


def issue_code(user: str, now: int) -> str:
    code = _new_code()
    csb_host.store_put("otp:" + user, json.dumps({"h": _digest(user, code), "exp": now + TTL, "tries": 0}).encode())
    return code


def verify_code(user: str, code: str, now: int) -> bool:
    raw = csb_host.store_get("otp:" + user)
    if raw is None:
        return False
    rec = json.loads(raw)
    if now >= rec["exp"] or rec["tries"] >= MAX_ATTEMPTS:
        csb_host.store_delete("otp:" + user)
        return False
    if hmac.compare_digest(rec["h"], _digest(user, code)):
        csb_host.store_delete("otp:" + user)
        return True
    rec["tries"] += 1
    csb_host.store_put("otp:" + user, json.dumps(rec).encode())
    return False
