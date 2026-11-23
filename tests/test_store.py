import pytest

pytest.importorskip("duckdb")
pytest.importorskip("pyarrow")

from honeyscope.config import dataset  # noqa: E402
from honeyscope.etl import build_tables, iter_events  # noqa: E402
from honeyscope.store import connect, has_rows, safe_query, write_tables  # noqa: E402
from honeyscope.synthetic import generate_demo_logs  # noqa: E402


def test_roundtrip_and_empty_tables():
    ds = dataset("demo")
    write_tables(ds, build_tables([]))                       # day-one scenario: no events at all
    con = connect(ds)
    assert not has_rows(con, "commands") and not has_rows(con, "sessions")
    con.close()
    generate_demo_logs(ds.raw / "cowrie.json", 100)
    write_tables(ds, build_tables(iter_events(ds.raw)))
    assert len(safe_query(ds, "SELECT * FROM sessions")) == 100
    assert (ds.parquet / "sessions.parquet").exists()


def test_query_guard_blocks_writes_and_stacking():
    ds = dataset("demo")
    write_tables(ds, build_tables([]))
    for bad in ["DROP TABLE sessions", "SELECT 1; DROP TABLE sessions", "COPY sessions TO 'x.csv'"]:
        with pytest.raises(ValueError):
            safe_query(ds, bad)
