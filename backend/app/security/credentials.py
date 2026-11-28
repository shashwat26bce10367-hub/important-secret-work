import secrets
from datetime import datetime, timedelta, timezone
from typing import Tuple

from app.security.hashing import constant_time_equals, hash_secret_with_salt


def generate_agent_secret(prefix: str = "tf_cred") -> Tuple[str, str, str, str]:
    """
    Generate a cryptographically secure agent secret.
    Returns (raw_secret, key_prefix, salt, secret_hash).
    Raw secret is shown once at issuance and never persisted.
    """
    token_body = secrets.token_urlsafe(32)
    raw_secret = f"{prefix}_{token_body}"
    key_prefix = raw_secret[:14]
    salt = secrets.token_hex(16)
    secret_hash = hash_secret_with_salt(raw_secret, salt)
    return raw_secret, key_prefix, salt, secret_hash


def verify_agent_secret(raw_secret: str, salt: str, stored_hash: str) -> bool:
    if not raw_secret or not salt or not stored_hash:
        return False
    candidate = hash_secret_with_salt(raw_secret, salt)
    return constant_time_equals(candidate, stored_hash)


def default_expiry(days: int = 30) -> datetime:
    return datetime.now(timezone.utc) + timedelta(days=days)
