import base64
import hashlib
import hmac
import json
import time
from typing import Optional

from fastapi import Header, HTTPException, status

from app.config import get_settings
from app.security.hashing import constant_time_equals


def issue_admin_session_token(operator_id: str = "admin", ttl_seconds: int = 3600) -> str:
    settings = get_settings()
    payload = {
        "sub": operator_id,
        "role": "Administrator",
        "exp": int(time.time()) + ttl_seconds,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(
        settings.trustfabric_session_secret.encode("utf-8"),
        b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{b64}.{sig}"


def verify_admin_session_token(token: str) -> Optional[str]:
    try:
        b64, sig = token.split(".", 1)
        settings = get_settings()
        expected = hmac.new(
            settings.trustfabric_session_secret.encode("utf-8"),
            b64.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not constant_time_equals(sig, expected):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if payload.get("role") != "Administrator":
            return None
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return str(payload.get("sub", "admin"))
    except Exception:
        return None


def require_admin_access(
    x_admin_key: Optional[str] = Header(default=None, alias="X-Admin-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> str:
    settings = get_settings()

    if x_admin_key and constant_time_equals(x_admin_key, settings.trustfabric_admin_key):
        return "administrator:api-key"

    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        sub = verify_admin_session_token(token)
        if sub:
            return f"administrator:{sub}"

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Administrator authentication required.",
    )
