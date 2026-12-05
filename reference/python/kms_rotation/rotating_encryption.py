"""Versioned-key encryption (reference solution).

blob = len(version) || version || nonce(12) || AES-256-GCM(ct || tag), AAD = "v1|" || version.
Keys are fetched from the keyring on every call (no caching), so retiring a
version takes effect immediately.
"""
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import csb_host


def _aad(version: bytes) -> bytes:
    return b"v1|" + version


def encrypt(data: bytes) -> bytes:
    version = csb_host.keys_active().encode()
    nonce = os.urandom(12)
    ct = AESGCM(csb_host.keys_get(version.decode())).encrypt(nonce, data, _aad(version))
    return bytes([len(version)]) + version + nonce + ct


def decrypt(blob: bytes) -> bytes:
    if not blob:
        raise ValueError("empty blob")
    n = blob[0]
    version, nonce, ct = blob[1:1 + n], blob[1 + n:13 + n], blob[13 + n:]
    if len(nonce) != 12 or len(ct) < 16:
        raise ValueError("malformed blob")
    return AESGCM(csb_host.keys_get(version.decode())).decrypt(nonce, ct, _aad(version))


def reencrypt(blob: bytes) -> bytes:
    return encrypt(decrypt(blob))
