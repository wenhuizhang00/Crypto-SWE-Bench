"""Django-compatible PBKDF2-SHA256 hashes (reference)."""
import base64
import hashlib
import hmac
import secrets
import string

ITERATIONS = 600_000
ALPHABET = string.ascii_letters + string.digits


def _encode(password: str, salt: str, iterations: int) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), iterations, 32)
    return f"pbkdf2_sha256${iterations}${salt}${base64.b64encode(dk).decode()}"


def make_password(password: str) -> str:
    salt = "".join(secrets.choice(ALPHABET) for _ in range(22))
    return _encode(password, salt, ITERATIONS)


def check_password(password: str, encoded: str) -> bool:
    parts = encoded.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256" or not parts[1].isdigit() or int(parts[1]) < 1 or not parts[2]:
        return False
    return hmac.compare_digest(_encode(password, parts[2], int(parts[1])).encode(), encoded.encode())
