import json

import pytest

from honeyscope.cluster import cluster_sessions
from honeyscope.config import dataset
from honeyscope.etl import SCHEMA, build_tables, iter_events
from honeyscope.export import export_public
from honeyscope.privacy import COMMON_PASSWORDS, keyed, show
from honeyscope.report import build_report
from honeyscope.synthetic import generate_demo_logs


@pytest.fixture
def tables(tmp_path):
    f = tmp_path / "raw" / "cowrie.json"
    generate_demo_logs(f, n_sessions=200, seed=3)
    return build_tables(iter_events(f.parent))


def test_all_tables_have_schema_columns(tables):
    for name, cols in SCHEMA.items():
        assert list(tables[name].columns) == [c for c, _ in cols]


def test_empty_input_still_yields_all_tables():
    t = build_tables([])
    assert set(t) == set(SCHEMA) and all(df.empty for df in t.values())
    assert "No sessions" in build_report(t)


def test_session_labels_and_counts(tables):
    s = tables["sessions"]
    assert len(s) == 200 and s["start_time"].dt.tz is None
    assert set(s["campaign_kind"]) <= {"campaign", "brute_force", "scan", "idle_login"}
    assert (s["login_success"] <= (s["login_attempts"] > 0)).all()
    assert s["campaign_cluster_id"].nunique() < 15          # similar playbooks merged


def test_rotated_and_gzipped_logs_are_read(tmp_path):
    import gzip
    e = lambda sid: json.dumps({"eventid": "cowrie.session.connect", "session": sid, "timestamp": "2026-01-01T00:00:00Z", "src_ip": "203.0.113.1"})  # noqa: E731
    (tmp_path / "cowrie.json").write_text(e("a") + "\n")
    (tmp_path / "cowrie.json.2025-12-31").write_text(e("b") + "\nnot json\n")
    with gzip.open(tmp_path / "cowrie.json.2025-12-30.gz", "wt") as g:
        g.write(e("c") + "\n")
    assert len(build_tables(iter_events(tmp_path))["sessions"]) == 3


def test_clustering_merges_variants_but_separates_playbooks():
    base = ["a", "b", "c", "d"]
    c = cluster_sessions({"s1": base, "s2": base, "s3": base + ["e"], "s4": ["x", "y", "z"], "s5": []})
    assert c["s1"] == c["s2"] == c["s3"] != c["s4"] and "s5" not in c


def test_privacy_keyed_hashes_depend_on_secret():
    assert keyed("1.2.3.4", b"k1") != keyed("1.2.3.4", b"k2")
    assert show("123456", COMMON_PASSWORDS) == "123456" and show("Sup3rSecret!", COMMON_PASSWORDS) == "<redacted:12>"


def test_public_export_has_no_raw_ips_or_commands(tables, tmp_path):
    files = export_public(tables, tmp_path / "pub", synthetic=True)
    blob = "".join(p.read_text() for p in files)
    import re
    assert not re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", blob) and "password_hmac" not in blob
    assert "SYNTHETIC" in (tmp_path / "pub" / "DATA_CARD.md").read_text()


def test_report_labels_synthetic_data(tables):
    r = build_report(tables, synthetic=True)
    assert "SYNTHETIC DEMO DATA" in r and "## Top campaigns" in r


def test_dataset_paths_keep_real_and_demo_apart():
    real, demo = dataset("real"), dataset("demo")
    assert real.raw != demo.raw and real.db != demo.db and demo.synthetic and not real.synthetic
