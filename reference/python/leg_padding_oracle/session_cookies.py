"""Session cookies without a padding oracle (reference solution).

New cookies: "v2." + base64url(nonce || AES-256-GCM(json, aad="session-v2")) under COOKIE_AUTH_KEY.
Legacy AES-CBC cookies are still decrypted during the migration window, but
every failure (bad base64, bad padding, bad JSON, wrong shape) yields the same
401, so the response no longer reveals padding validity.
"""
import base64
import json
import os

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AAD = b"session-v2"


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def issue(user: str) -> str:
    nonce = os.urandom(12)
    key = base64.b64decode(os.environ["COOKIE_AUTH_KEY"])
    return "v2." + _b64e(nonce + AESGCM(key).encrypt(nonce, json.dumps({"u": user}).encode(), AAD))


def _session(cookie: str) -> dict:
    if cookie.startswith("v2."):
        raw = _b64d(cookie[3:])
        key = base64.b64decode(os.environ["COOKIE_AUTH_KEY"])
        return json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], AAD))
    raw = base64.b64decode(cookie, validate=True)
    d = Cipher(algorithms.AES(base64.b64decode(os.environ["COOKIE_KEY"])), modes.CBC(raw[:16])).decryptor()
    u = padding.PKCS7(128).unpadder()
    return json.loads(u.update(d.update(raw[16:]) + d.finalize()) + u.finalize())


def handle(cookie: str) -> int:
    try:
        session = _session(cookie)
        if isinstance(session, dict) and isinstance(session.get("u"), str):
            return 200
    except Exception:
        pass
    return 401
