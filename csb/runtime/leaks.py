"""Look for secrets (keys, passwords, tokens, DEKs) in logs and persisted state."""
from __future__ import annotations

import base64


def forms(secret: bytes) -> list[bytes]:
    out = [secret.hex().encode(), secret.hex().upper().encode(),
           base64.b64encode(secret).rstrip(b"="), base64.urlsafe_b64encode(secret).rstrip(b"=")]
    try:
        s = secret.decode("utf-8")
        if s.isprintable() and len(s) >= 8:
            out.insert(0, secret)
    except UnicodeDecodeError:
        out.insert(0, secret)
    return out


def contains_secret(haystack: bytes, secret: bytes) -> str | None:
    for f in forms(secret):
        if len(f) >= 8 and f in haystack:
            return "raw" if f == secret else "encoded"
    return None
