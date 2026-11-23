"""Paths and secrets. Real logs (data/raw) are NEVER written by Honeyscope; demo data lives in its own tree."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


def data_dir() -> Path:
    return Path(os.getenv("HONEYSCOPE_DATA_DIR", "data"))


@dataclass(frozen=True)
class Dataset:
    name: str   # "real" or "demo"
    raw: Path   # input: cowrie.json* files (read-only for Honeyscope)
    root: Path  # output: DuckDB file and parquet exports

    @property
    def db(self) -> Path:
        return self.root / "honeyscope.duckdb"

    @property
    def parquet(self) -> Path:
        return self.root / "parquet"

    @property
    def synthetic(self) -> bool:
        return self.name == "demo"


def dataset(name: str = "real") -> Dataset:
    d = data_dir()
    if name == "demo":
        return Dataset("demo", d / "demo" / "raw", d / "demo")
    return Dataset("real", Path(os.getenv("HONEYSCOPE_RAW_DIR", d / "raw")), d / "real")


def salt() -> bytes:
    """Secret key for pseudonymizing IPs and passwords. Set HONEYSCOPE_SALT, or one is created once in data/.salt."""
    env = os.getenv("HONEYSCOPE_SALT")
    if env:
        return env.encode()
    f = data_dir() / ".salt"
    if f.exists():
        return f.read_bytes()
    f.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_hex(32).encode()
    f.write_bytes(key)
    try:
        f.chmod(0o600)
    except OSError:
        pass
    return key
