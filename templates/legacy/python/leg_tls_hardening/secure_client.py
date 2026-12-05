"""Upstream HTTPS client (current production code).

Retries without certificate checks and with older protocol versions when the
handshake fails, because "the internal CA keeps breaking things".
"""
import ssl
import urllib.request


def _get(url: str, ctx: ssl.SSLContext) -> bytes:
    with urllib.request.urlopen(url, context=ctx, timeout=10) as resp:
        return resp.read()


def fetch(url: str) -> bytes:
    try:
        return _get(url, ssl.create_default_context())
    except Exception:
        ctx = ssl._create_unverified_context()
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        return _get(url, ctx)
