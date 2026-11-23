"""DuckDB persistence. Tables always exist (even when empty) so the dashboard never crashes on day one."""
from __future__ import annotations

from pathlib import Path

from .config import Dataset
from .etl import SCHEMA


def _duckdb():
    try:
        import duckdb
    except ImportError as e:  # pragma: no cover
        raise SystemExit("DuckDB is required for this command: pip install 'honeyscope[store]'") from e
    return duckdb


def write_tables(ds: Dataset, tables: dict) -> None:
    duckdb = _duckdb()
    ds.root.mkdir(parents=True, exist_ok=True)
    ds.parquet.mkdir(parents=True, exist_ok=True)
    tmp = ds.db.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    con = duckdb.connect(str(tmp))
    for name, cols in SCHEMA.items():
        con.execute(f"CREATE TABLE {name} ({', '.join(f'{c} {t}' for c, t in cols)})")
        df = tables[name][[c for c, _ in cols]]
        if len(df):
            con.register("_df", df)
            con.execute(f"INSERT INTO {name} SELECT * FROM _df")
            con.unregister("_df")
    for name in SCHEMA:
        target = str(ds.parquet / f"{name}.parquet").replace("'", "''")
        con.execute(f"COPY {name} TO '{target}' (FORMAT PARQUET, COMPRESSION ZSTD)")
    con.close()
    tmp.replace(ds.db)  # atomic swap: readers never see a half-written database


def connect(ds: Dataset):
    return _duckdb().connect(str(ds.db), read_only=True)


def has_rows(con, table: str) -> bool:
    return con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] > 0


def safe_query(ds: Dataset, sql: str, limit: int = 1000):
    """Read-only SQL for humans and agents. SELECT/WITH only; external file access disabled."""
    s = sql.strip().rstrip(";")
    if ";" in s or s.split(None, 1)[0].lower() not in ("select", "with"):
        raise ValueError("Only a single SELECT/WITH statement is allowed.")
    con = connect(ds)
    try:
        try:
            con.execute("SET enable_external_access=false")
        except Exception:  # older DuckDB versions
            pass
        return con.execute(f"SELECT * FROM ({s}) LIMIT {int(limit)}").df()
    finally:
        con.close()
