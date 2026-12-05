"""Access-token verification (current production code)."""
import jwt


def verify_token(token: str, now: int) -> str:
    claims = jwt.decode(token, options={"verify_signature": False})
    return claims["sub"]
