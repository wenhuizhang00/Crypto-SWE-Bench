"""RFC 6238 TOTP (reference): HMAC-SHA1, 30 s steps, +/-1 step window, single use per step."""
import hashlib
import hmac
import struct

import csb_host

STEP = 30


def totp(secret: bytes, now: int, digits: int) -> str:
    mac = hmac.new(secret, struct.pack(">Q", now // STEP), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** digits
    return str(code).zfill(digits)


def verify_totp(user: str, code: str, now: int) -> bool:
    secret = csb_host.store_get("totp-secret:" + user)
    if secret is None or len(code) != 6 or not code.isdigit():
        return False
    last = int((csb_host.store_get("totp-last:" + user) or b"-1").decode())
    for delta in (-1, 0, 1):
        step = now // STEP + delta
        if step > last and hmac.compare_digest(totp(secret, step * STEP, 6), code):
            csb_host.store_put("totp-last:" + user, str(step).encode())
            return True
    return False
