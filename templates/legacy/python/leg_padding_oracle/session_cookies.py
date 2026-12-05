"""Session cookies (current production code)."""
import base64
import json
import os

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def _key() -> bytes:
    return base64.b64decode(os.environ["COOKIE_KEY"])


def issue(user: str) -> str:
    iv = os.urandom(16)
    p = padding.PKCS7(128).padder()
    e = Cipher(algorithms.AES(_key()), modes.CBC(iv)).encryptor()
    return base64.b64encode(iv + e.update(p.update(json.dumps({"u": user}).encode()) + p.finalize()) + e.finalize()).decode()


def handle(cookie: str) -> int:
    raw = base64.b64decode(cookie)
    d = Cipher(algorithms.AES(_key()), modes.CBC(raw[:16])).decryptor()
    try:
        u = padding.PKCS7(128).unpadder()
        data = u.update(d.update(raw[16:]) + d.finalize()) + u.finalize()
    except ValueError:
        return 403          # bad padding
    try:
        json.loads(data)["u"]
    except Exception:
        return 400          # malformed session
    return 200
