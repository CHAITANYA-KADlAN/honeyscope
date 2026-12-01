"""Keyed pseudonyms and display masking. Unsalted hashes of weak values are reversible, so we use HMAC with a secret key."""
from __future__ import annotations

import hashlib
import hmac
import re

COMMON_PASSWORDS = {"root", "admin", "123456", "password", "12345678", "ubuntu", "postgres", "test", "guest", "1234", "toor", "raspberry", "ubnt"}
COMMON_USERS = {"root", "admin", "ubuntu", "user", "test", "guest", "oracle", "postgres", "pi", "ubnt", "git", "ftp", "www", "support", "default",
                "administrator", "mysql", "centos", "debian", "ec2-user", "hadoop", "nagios", "jenkins", "deploy", "dev", "docker", "vagrant"}
_IPV4 = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}")


def keyed(value: str, key: bytes, n: int = 16) -> str:
    return hmac.new(key, (value or "").encode(), hashlib.sha256).hexdigest()[:n]


def show(value: str, allowed: set) -> str:
    """Clear text only for well-known defaults; anything else could be a real person's secret or identifier."""
    return value if value.lower() in allowed else f"<redacted:{len(value)}>"


def mask_ip(text):
    return _IPV4.sub(r"\1.x", text) if isinstance(text, str) else text
