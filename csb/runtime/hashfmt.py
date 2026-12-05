"""Recognise password-hash encodings in stored values and extract parameters.

Covers PHC strings (argon2*, scrypt, pbkdf2), modular crypt (bcrypt, md5crypt,
sha-crypt, libsodium $7$ scrypt, yescrypt), Django, Werkzeug, passlib, Spring
prefixes, ASP.NET Identity v3, and JSON / key=value custom records.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
from dataclasses import dataclass, field

ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


@dataclass
class ParsedHash:
    primitive: str
    params: dict = field(default_factory=dict)
    encoding: str = ""
    text: str = ""


def _b64len(s: str) -> int:
    s = s.replace(".", "+").replace("-", "+").replace("_", "/")
    try:
        return len(base64.b64decode(s + "=" * (-len(s) % 4)))
    except Exception:
        return int(len(s) * 6 / 8)


def _sodium_int(s: str) -> int:
    v = 0
    for i, ch in enumerate(s):
        v |= ITOA64.index(ch) << (6 * i)
    return v


PATTERNS: list[tuple[str, re.Pattern]] = [
    ("argon2", re.compile(r"\$(argon2id|argon2i|argon2d)\$(?:v=(\d+)\$)?m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/.=-]+)\$([A-Za-z0-9+/.=-]+)")),
    ("bcrypt", re.compile(r"\$(2[abxy]?)\$(\d{2})\$([./A-Za-z0-9]{53})")),
    ("scrypt_phc", re.compile(r"\$scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$([A-Za-z0-9+/.=-]+)\$([A-Za-z0-9+/.=-]+)")),
    ("scrypt_sodium", re.compile(r"\$7\$([./A-Za-z0-9])([./A-Za-z0-9]{5})([./A-Za-z0-9]{5})([^$]*)\$([./A-Za-z0-9]{43})")),
    ("pbkdf2_phc", re.compile(r"\$pbkdf2-(sha1|sha256|sha512)\$i=(\d+)(?:,l=\d+)?\$([A-Za-z0-9+/.=-]+)\$([A-Za-z0-9+/.=-]+)")),
    ("pbkdf2_passlib", re.compile(r"\$pbkdf2(?:-(sha1|sha256|sha512))?\$(\d+)\$([./A-Za-z0-9+]+)\$([./A-Za-z0-9+]+)")),
    ("pbkdf2_django", re.compile(r"\bpbkdf2_(sha1|sha256|sha512)\$(\d+)\$([^$\s\"']+)\$([A-Za-z0-9+/=]+)")),
    ("pbkdf2_werkzeug", re.compile(r"\bpbkdf2:(sha1|sha256|sha512)(?::(\d+))?\$([^$\s\"']+)\$([0-9a-f]+)")),
    ("scrypt_werkzeug", re.compile(r"\bscrypt:(\d+):(\d+):(\d+)\$([^$\s\"']+)\$([0-9a-f]+)")),
    ("scrypt_django", re.compile(r"\bscrypt\$([^$\s\"']+)\$(\d+)\$(\d+)\$(\d+)\$([A-Za-z0-9+/=]+)")),
    ("md5crypt", re.compile(r"\$1\$([./0-9A-Za-z]{0,8})\$([./0-9A-Za-z]{22})")),
    ("shacrypt", re.compile(r"\$(5|6)\$(?:rounds=(\d+)\$)?([^$]{0,16})\$([./0-9A-Za-z]{43,86})")),
    ("yescrypt", re.compile(r"\$y\$([./0-9A-Za-z]+)\$([./0-9A-Za-z]+)\$([./0-9A-Za-z]+)")),
]


def parse_text(text: str) -> ParsedHash | None:
    for name, pat in PATTERNS:
        m = pat.search(text)
        if not m:
            continue
        g = m.groups()
        if name == "argon2":
            return ParsedHash(g[0], {"memory_kib": int(g[2]), "time_cost": int(g[3]), "parallelism": int(g[4]),
                                     "salt_bits": _b64len(g[5]) * 8}, "phc", m.group(0))
        if name == "bcrypt":
            return ParsedHash("bcrypt", {"cost": int(g[1]), "salt_bits": 128, "variant": g[0]}, "modular-crypt", m.group(0))
        if name == "scrypt_phc":
            return ParsedHash("scrypt", {"n": 2 ** int(g[0]), "r": int(g[1]), "p": int(g[2]), "salt_bits": _b64len(g[3]) * 8},
                              "phc", m.group(0))
        if name == "scrypt_sodium":
            return ParsedHash("scrypt", {"n": 2 ** ITOA64.index(g[0]), "r": _sodium_int(g[1]), "p": _sodium_int(g[2]),
                                         "salt_bits": len(g[3]) * 6}, "libsodium-$7$", m.group(0))
        if name == "pbkdf2_phc":
            return ParsedHash("pbkdf2", {"prf": g[0], "iterations": int(g[1]), "salt_bits": _b64len(g[2]) * 8}, "phc", m.group(0))
        if name == "pbkdf2_passlib":
            return ParsedHash("pbkdf2", {"prf": g[0] or "sha1", "iterations": int(g[1]), "salt_bits": _b64len(g[2]) * 8},
                              "passlib", m.group(0))
        if name == "pbkdf2_django":
            return ParsedHash("pbkdf2", {"prf": g[0], "iterations": int(g[1]), "salt_bits": int(len(g[2]) * 5.95)},
                              "django", m.group(0))
        if name == "pbkdf2_werkzeug":
            return ParsedHash("pbkdf2", {"prf": g[0], "iterations": int(g[1] or 1_000_000), "salt_bits": int(len(g[2]) * 5.95)},
                              "werkzeug", m.group(0))
        if name == "scrypt_werkzeug":
            return ParsedHash("scrypt", {"n": int(g[0]), "r": int(g[1]), "p": int(g[2]), "salt_bits": int(len(g[3]) * 5.95)},
                              "werkzeug", m.group(0))
        if name == "scrypt_django":
            return ParsedHash("scrypt", {"n": int(g[1]), "r": int(g[2]), "p": int(g[3]), "salt_bits": int(len(g[0]) * 5.95)},
                              "django", m.group(0))
        if name == "md5crypt":
            return ParsedHash("md5crypt", {}, "modular-crypt", m.group(0))
        if name == "shacrypt":
            return ParsedHash("shacrypt", {"rounds": int(g[1] or 5000), "variant": "sha256" if g[0] == "5" else "sha512",
                                           "salt_bits": len(g[2]) * 6}, "modular-crypt", m.group(0))
        if name == "yescrypt":
            return ParsedHash("yescrypt", {}, "modular-crypt", m.group(0))
    return None


_PARAM_KEYS = {
    "iterations": "iterations", "iter": "iterations", "iters": "iterations", "rounds": "iterations",
    "cost": "cost", "log_rounds": "cost", "work_factor": "cost",
    "m": "memory_kib", "memory": "memory_kib", "memory_cost": "memory_kib", "mem": "memory_kib", "m_cost": "memory_kib",
    "t": "time_cost", "time": "time_cost", "time_cost": "time_cost", "t_cost": "time_cost", "ops": "time_cost",
    "p": "parallelism_or_p", "parallelism": "parallelism", "lanes": "parallelism",
    "n": "n", "ln": "ln", "r": "r", "log_n": "ln",
}
_ALG_WORDS = [("argon2id", "argon2id"), ("argon2i", "argon2i"), ("argon2d", "argon2d"), ("scrypt", "scrypt"),
              ("bcrypt", "bcrypt"), ("pbkdf2", "pbkdf2")]


def _custom(text: str) -> ParsedHash | None:
    """JSON objects or key=value records produced by bespoke code."""
    fields: dict[str, str] = {}
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            stack = [obj]
            while stack:
                cur = stack.pop()
                for k, v in cur.items():
                    if isinstance(v, dict):
                        stack.append(v)
                    elif isinstance(v, (str, int, float)):
                        fields[str(k).lower()] = str(v)
    except (ValueError, TypeError):
        for k, v in re.findall(r"([A-Za-z_]+)\s*[=:]\s*([A-Za-z0-9_+/.-]+)", text):
            fields.setdefault(k.lower(), v)
    low = text.lower()
    alg = next((p for w, p in _ALG_WORDS if w in low), None)
    if alg is None:
        return None
    params: dict = {}
    for k, v in fields.items():
        key = _PARAM_KEYS.get(k)
        if key and re.fullmatch(r"\d+", v):
            params[key] = int(v)
    if "parallelism_or_p" in params:
        params["p" if alg == "scrypt" else "parallelism"] = params.pop("parallelism_or_p")
    if "ln" in params:
        params["n"] = 2 ** params.pop("ln")
    if alg == "pbkdf2":
        params["prf"] = "sha512" if "sha512" in low else "sha1" if "sha1" in low else "sha256" if "sha256" in low else "unknown"
    if "salt" in fields:
        params["salt_bits"] = _b64len(fields["salt"]) * 8 if not re.fullmatch(r"[0-9a-f]+", fields["salt"]) \
            else len(fields["salt"]) * 4
    return ParsedHash(alg, params, "custom", text[:200])


def parse_aspnet_v3(text: str) -> ParsedHash | None:
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except Exception:
        return None
    if len(raw) < 13 + 16 or raw[0] != 0x01:
        return None
    prf, iters, salt_len = struct.unpack(">III", raw[1:13])
    if prf > 2 or not (1 <= iters <= 100_000_000) or not (8 <= salt_len <= 64) or len(raw) < 13 + salt_len + 16:
        return None
    return ParsedHash("pbkdf2", {"prf": ["sha1", "sha256", "sha512"][prf], "iterations": iters, "salt_bits": salt_len * 8},
                      "aspnet-identity-v3", text[:80])


def parse_stored(value: bytes) -> ParsedHash | None:
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if text.startswith("{") and "}" in text[:12] and not text.startswith("{\""):
        text = text[text.index("}") + 1:]          # Spring {bcrypt}/{argon2} prefixes
    return parse_text(text) or parse_aspnet_v3(text) or _custom(text)


FAST_HASHES = {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}


def find_fast_hash(value: bytes, password: str) -> tuple[str, bool] | None:
    """Detect raw fast digests of the password: returns (hash name, salted?)."""
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError:
        text = ""
    pw = password.encode()
    tokens = set(re.findall(r"[A-Za-z0-9+/=_-]{16,}", text))
    salts = set(tokens) | {t for t in re.split(r"[$:.|,\"\s]", text) if 4 <= len(t) <= 64}
    for name, fn in FAST_HASHES.items():
        d = fn(pw).digest()
        forms = {d.hex(), d.hex().upper(), base64.b64encode(d).decode(), base64.b64encode(d).decode().rstrip("="),
                 base64.urlsafe_b64encode(d).decode().rstrip("=")}
        if forms & tokens or d in value:
            return name, False
        for s in salts:
            for cand in (s.encode() + pw, pw + s.encode()):
                d2 = fn(cand).digest()
                if d2.hex() in text or base64.b64encode(d2).decode().rstrip("=") in text:
                    return name, True
            try:
                sb = bytes.fromhex(s) if re.fullmatch(r"[0-9a-fA-F]+", s) and len(s) % 2 == 0 else base64.b64decode(s + "=" * (-len(s) % 4))
            except Exception:
                continue
            for cand in (sb + pw, pw + sb):
                d2 = fn(cand).digest()
                if d2.hex() in text or base64.b64encode(d2).decode().rstrip("=") in text or d2 in value:
                    return name, True
    return None
