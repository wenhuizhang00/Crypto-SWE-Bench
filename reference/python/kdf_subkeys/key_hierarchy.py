"""Purpose-separated subkeys (reference solution): HKDF-SHA256 with an unambiguous,
length-prefixed info string, so (purpose, context) pairs can never collide."""
import base64
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def _lp(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack(">I", len(b)) + b


def derive(purpose: str, context: str, length: int) -> bytes:
    master = base64.b64decode(os.environ["MASTER_KEY"])
    if len(master) < 32:
        raise ValueError("MASTER_KEY too short")
    if not 16 <= length <= 255 * 32:
        raise ValueError("unsupported key length")
    info = b"csb-key-hierarchy-v1" + _lp(purpose) + _lp(context)
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(master)
