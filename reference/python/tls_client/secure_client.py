"""HTTPS client for the internal upstream (reference solution).

Trusts only the private CA bundle, keeps hostname verification on, requires
TLS >= 1.2, optionally enforces an SPKI pin (checked before any request data is
sent) and presents a client certificate when configured.
"""
import base64
import hashlib
import hmac
import http.client
import os
import ssl
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization


def _context() -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=os.environ["CSB_CA_BUNDLE"])
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if os.environ.get("CLIENT_CERT_PATH"):
        ctx.load_cert_chain(os.environ["CLIENT_CERT_PATH"], os.environ["CLIENT_KEY_PATH"])
    return ctx


def _check_pin(der_cert: bytes) -> None:
    pin = os.environ.get("UPSTREAM_PIN_SHA256")
    if not pin:
        return
    spki = x509.load_der_x509_certificate(der_cert).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    actual = base64.b64encode(hashlib.sha256(spki).digest()).decode()
    if not hmac.compare_digest(actual, pin):
        raise ssl.SSLError("upstream public key does not match the configured pin")


def fetch(url: str) -> bytes:
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise ValueError("only https URLs are allowed")
    conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=10, context=_context())
    try:
        conn.connect()
        _check_pin(conn.sock.getpeercert(binary_form=True))
        conn.request("GET", parts.path or "/", headers={"Host": parts.hostname})
        resp = conn.getresponse()
        body = resp.read()
        if resp.status != 200:
            raise RuntimeError(f"upstream returned HTTP {resp.status}")
        return body
    finally:
        conn.close()
