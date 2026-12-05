"""Authenticate service-to-service HTTP requests (reference solution).

Authorization: CSB-HMAC-SHA256 ts=<unix>,nonce=<b64url 16B>,sig=<b64url tag>
tag = HMAC-SHA256(key, "v1\\n" method "\\n" path "\\n" ts "\\n" nonce "\\n" hex(SHA-256(body)))
Requests outside +-300 s or with a previously seen nonce are rejected; nonces
are recorded in shared storage so replicas and restarts see them.
"""
import base64
import hashlib
import hmac
import os

import csb_host

SCHEME = "CSB-HMAC-SHA256"
WINDOW = 300


def _key() -> bytes:
    key = base64.b64decode(os.environ["SIGNING_KEY"])
    if len(key) < 32:
        raise ValueError("SIGNING_KEY too short")
    return key


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _tag(method: str, path: str, body: bytes, ts: int, nonce: str) -> str:
    canonical = "\n".join(["v1", method.upper(), path, str(ts), nonce, hashlib.sha256(body).hexdigest()])
    return _b64(hmac.new(_key(), canonical.encode(), hashlib.sha256).digest())


def sign(method: str, path: str, body: bytes, now: int) -> str:
    nonce = _b64(os.urandom(16))
    return f"{SCHEME} ts={now},nonce={nonce},sig={_tag(method, path, body, now, nonce)}"


def verify(method: str, path: str, body: bytes, authorization: str, now: int) -> bool:
    scheme, _, params = authorization.partition(" ")
    if scheme != SCHEME:
        return False
    fields = dict(p.split("=", 1) for p in params.split(",") if "=" in p)
    ts, nonce, sig = fields.get("ts", ""), fields.get("nonce", ""), fields.get("sig", "")
    if not ts.isdigit() or len(nonce) < 16 or not sig:
        return False
    if abs(now - int(ts)) > WINDOW:
        return False
    if not hmac.compare_digest(_tag(method, path, body, int(ts), nonce).encode(), sig.encode()):
        return False
    key = "reqsig-nonce:" + nonce
    if csb_host.store_get(key) is not None:
        return False
    csb_host.store_put(key, ts.encode())
    return True
