"""Tamper-proof, expiring links (reference solution).

/dl?r=<resource>&u=<user>&exp=<unix>&sig=<b64url HMAC-SHA256(key, JSON["v1", r, u, exp])>
The JSON array gives an unambiguous encoding of the signed fields.
"""
import base64
import hashlib
import hmac
import json
import os
from urllib.parse import parse_qs, urlencode, urlsplit


def _key() -> bytes:
    return base64.b64decode(os.environ["LINK_SIGNING_KEY"])


def _sig(resource: str, user: str, expires_at: int) -> str:
    msg = json.dumps(["v1", resource, user, expires_at], separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(hmac.new(_key(), msg, hashlib.sha256).digest()).decode().rstrip("=")


def make_link(resource: str, user: str, expires_at: int) -> str:
    q = urlencode({"r": resource, "u": user, "exp": str(expires_at), "sig": _sig(resource, user, expires_at)})
    return "/dl?" + q


def check_link(link: str, now: int) -> tuple[str, str]:
    q = parse_qs(urlsplit(link).query, strict_parsing=True)
    if any(len(v) != 1 for v in q.values()) or set(q) != {"r", "u", "exp", "sig"}:
        raise ValueError("malformed link")
    resource, user, exp, sig = q["r"][0], q["u"][0], q["exp"][0], q["sig"][0]
    if not exp.isdigit():
        raise ValueError("malformed expiry")
    if not hmac.compare_digest(_sig(resource, user, int(exp)).encode(), sig.encode()):
        raise ValueError("bad signature")
    if now >= int(exp):
        raise ValueError("link expired")
    return resource, user
