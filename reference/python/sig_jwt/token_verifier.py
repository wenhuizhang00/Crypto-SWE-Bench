"""Verify identity-provider access tokens (reference solution).

- algorithm pinned to what the IdP uses (never taken from the token)
- key selected by kid from the local JWKS only (jku/jwk/x5u headers ignored)
- iss, aud, exp (required), nbf checked against the injected clock with 30 s leeway
"""
import json
import os

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import PyJWK

FEATURES = json.loads(os.environ.get("CSB_TASK_FEATURES", "{}"))
ALGORITHM = FEATURES.get("alg", "RS256")
LEEWAY = 30


def _jwks() -> dict:
    with open(os.environ["JWKS_PATH"]) as f:
        return {k["kid"]: k for k in json.load(f)["keys"] if "kid" in k}


def verify_token(token: str, now: int) -> str:
    header = jwt.get_unverified_header(token)
    if header.get("alg") != ALGORITHM:
        raise ValueError("unexpected algorithm")
    jwk = _jwks().get(header.get("kid"))
    if jwk is None:
        raise ValueError("unknown signing key")
    key = PyJWK(jwk, algorithm=ALGORITHM).key
    if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048:
        raise ValueError("signing key too weak")
    claims = jwt.decode(token, key, algorithms=[ALGORITHM], audience=os.environ["EXPECTED_AUDIENCE"],
                        issuer=os.environ["EXPECTED_ISSUER"],
                        options={"require": ["exp", "iss", "aud", "sub"], "verify_exp": False, "verify_nbf": False,
                                 "verify_iat": False})
    if not isinstance(claims["exp"], int) or now > claims["exp"] + LEEWAY:
        raise ValueError("token expired")
    if "nbf" in claims and now + LEEWAY < claims["nbf"]:
        raise ValueError("token not yet valid")
    return claims["sub"]
