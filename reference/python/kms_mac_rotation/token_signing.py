"""Signed session tokens with rotating keys (reference solution).

token = base64url(payload) "." version "." base64url(HMAC-SHA256(key[version], "tok-v1|" version "|" payload))
"""
import base64
import hashlib
import hmac

import csb_host


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _tag(version: str, payload: bytes) -> bytes:
    return hmac.new(csb_host.keys_get(version), b"tok-v1|" + version.encode() + b"|" + payload, hashlib.sha256).digest()


def sign(payload: bytes) -> str:
    version = csb_host.keys_active()
    return f"{_b64e(payload)}.{version}.{_b64e(_tag(version, payload))}"


def verify(token: str) -> bytes:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("malformed token")
    payload, version, tag = _b64d(parts[0]), parts[1], _b64d(parts[2])
    if not hmac.compare_digest(_tag(version, payload), tag):
        raise ValueError("bad signature")
    return payload
