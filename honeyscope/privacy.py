"""Keyed pseudonymization. Unsalted hashes of weak passwords/IPs are trivially reversible, so we use HMAC with a secret."""
from __future__ import annotations

import hashlib
import hmac

COMMON_PASSWORDS = {"root", "admin", "123456", "password", "12345678", "ubuntu", "postgres", "test", "guest", "1234", "toor", "raspberry", "ubnt"}


def keyed(value: str, key: bytes, n: int = 16) -> str:
    return hmac.new(key, (value or "").encode(), hashlib.sha256).hexdigest()[:n]


def redact_password(pw: str, key: bytes) -> tuple:
    """Returns (keyed hash, display value). Only well-known default passwords are shown in clear text."""
    pw = pw or ""
    return keyed(pw, key), (pw if pw.lower() in COMMON_PASSWORDS else f"<redacted:{len(pw)}>")
