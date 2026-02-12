import jwt
from datetime import datetime, timezone

# Secret used to sign JWT (server side only)
JWT_SECRET = "SUPER_SECRET_KEY_CHANGE_ME"
JWT_ALGORITHM = "HS256"


def verify_jwt(token: str):
    """
    Verifies JWT signature and expiration.
    Returns decoded payload if valid.
    Raises exception if invalid.
    """
    payload = jwt.decode(
        token,
        JWT_SECRET,
        algorithms=[JWT_ALGORITHM],
    )

    # Extra safety: check expiration manually (optional)
    exp = payload.get("exp")
    if exp:
        now = datetime.now(timezone.utc).timestamp()
        if now > exp:
            raise Exception("Token expired")

    return payload
