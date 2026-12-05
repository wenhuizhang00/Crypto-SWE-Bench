"""Passphrase -> 256-bit key (reference solution): Argon2id, OWASP profile, random 16-byte salt.

The profile is a small JSON document so parameters can be raised for new vaults.
"""
import base64
import json
import os

from argon2.low_level import Type, hash_secret_raw

PARAMS = {"alg": "argon2id", "v": 19, "m": 19456, "t": 2, "p": 1}


def create_profile(passphrase: str) -> bytes:
    profile = dict(PARAMS, salt=base64.b64encode(os.urandom(16)).decode())
    return json.dumps(profile, separators=(",", ":")).encode()


def derive_key(passphrase: str, profile: bytes) -> bytes:
    p = json.loads(profile)
    if p.get("alg") != "argon2id" or p["m"] < 19456 or p["t"] < 2:
        raise ValueError("unsupported or too weak derivation profile")
    return hash_secret_raw(passphrase.encode("utf-8"), base64.b64decode(p["salt"]), time_cost=p["t"], memory_cost=p["m"],
                           parallelism=p["p"], hash_len=32, type=Type.ID)
