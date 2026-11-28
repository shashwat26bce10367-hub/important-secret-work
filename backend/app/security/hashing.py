import hashlib
import hmac
import json
from typing import Any, Dict


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hash_secret_with_salt(secret: str, salt: str) -> str:
    """Compute salted SHA-256 digest of a credential secret."""
    material = f"{salt}:{secret}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def compute_audit_hash(payload: Dict[str, Any], prev_hash: str) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return sha256_hex(f"{prev_hash}|{canonical}")
