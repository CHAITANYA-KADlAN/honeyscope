"""DuckDB persistence. Tables always exist (even when empty) so the dashboard never crashes on day one."""
from __future__ import annotations

import re

from .config import Dataset
from .etl import SCHEMA, build_tables, iter_events

_FORBIDDEN = re.compile(r"\b(getenv|read_\w+|glob|copy|attach|detach|install|load|pragma|export|import|call|set|create|drop|insert|update|delete|alter)\b"
                        r"|['\"](?:/|~|\.\./|[a-z]:\\|https?:)|\b(?:from|join)\s*['\"]|\.(?:parquet|csv|tsv|json|duckdb|db)\b", re.I)


def _duckdb():
    try:
        import duckdb
    except ImportError as e:  # pragma: no cover
        raise SystemExit("DuckDB is required: pip install 'honeyscope[store]'") from e
    return duckdb


def write_tables(ds: Dataset, tables: dict) -> None:
    ds.root.mkdir(parents=True, exist_ok=True)
    ds.parquet.mkdir(parents=True, exist_ok=True)
    tmp = ds.db.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    con = _duckdb().connect(str(tmp))
    for name, cols in SCHEMA.items():
        con.execute(f"CREATE TABLE {name} ({', '.join(f'{c} {t}' for c, t in cols)})")
        df = tables[name][[c for c, _ in cols]]
        if len(df):
            con.register("_df", df)
            con.execute(f"INSERT INTO {name} SELECT * FROM _df")
            con.unregister("_df")
        target = str(ds.parquet / f"{name}.parquet").replace("'", "''")
        con.execute(f"COPY {name} TO '{target}' (FORMAT PARQUET, COMPRESSION ZSTD)")
    con.close()
    tmp.replace(ds.db)  # atomic swap: readers never see a half-written database


def ingest(ds: Dataset) -> dict:
    """Parse the dataset's raw logs (read-only), write DuckDB + parquet, return a summary."""
    t = build_tables(iter_events(ds.raw) if ds.raw.exists() else [])
    write_tables(ds, t)
    s = t["sessions"]
    return {"dataset": ds.name, "raw": str(ds.raw), "db": str(ds.db), "sessions": len(s), "unique_sources": int(s["ip_pseudonym"].nunique()), "commands": len(t["commands"]),
            "artifacts": len(t["artifacts"]), "campaigns": int(s.loc[s["campaign_kind"] == "campaign", "campaign_cluster_id"].nunique())}


def connect(ds: Dataset):
    return _duckdb().connect(str(ds.db), read_only=True)


def has_rows(con, table: str) -> bool:
    return con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] > 0


def check_sql(sql: str) -> str:
    """Allow one SELECT/WITH statement; reject file/network access, settings, writes, and secret lookups."""
    s = sql.strip().rstrip(";")
    if not s or ";" in s or s.split(None, 1)[0].lower() not in ("select", "with") or _FORBIDDEN.search(s):
        raise ValueError("Only a single read-only SELECT/WITH over the Honeyscope tables is allowed.")
    return s


def safe_query(ds: Dataset, sql: str, limit: int = 1000):
    s = check_sql(sql)
    con = connect(ds)
    try:
        con.execute("SET enable_external_access=false")  # fail closed: if this cannot be set, the query must not run
        return con.execute(f"SELECT * FROM ({s}) LIMIT {int(limit)}").df()
    finally:
        con.close()
