import json
import time

import pytest

from honeyscope.checks import BAD_SQL, selftest
from honeyscope.cluster import cluster_sessions
from honeyscope.etl import build_tables, iter_events
from honeyscope.mitre_rules import analyze_command, normalize
from honeyscope.privacy import mask_ip, show
from honeyscope.store import check_sql


def test_selftest_passes():
    bad = [r for r in selftest() if not r["ok"]]
    assert not bad, bad


@pytest.mark.parametrize("line", ["[1, 2]", '"str"', "garbage", '{"session": {"x": 1}, "timestamp": "2026-01-01T00:00:00Z"}'])
def test_hostile_lines_do_not_crash_ingest(tmp_path, line):
    good = json.dumps({"eventid": "cowrie.session.connect", "session": "a", "timestamp": "2026-01-01T00:00:00Z", "src_ip": "203.0.113.1"})
    (tmp_path / "cowrie.json").write_text(good + "\n" + line + "\n")
    assert len(build_tables(iter_events(tmp_path))["sessions"]) == 1


def test_bad_shasum_and_long_fields_are_sanitized():
    ev = [{"eventid": "cowrie.session.file_download", "session": "a", "timestamp": "2026-01-01T00:00:00Z", "shasum": "../../evil?x=1", "url": "http://x/" + "a" * 5000},
          {"eventid": "cowrie.login.failed", "session": "a", "timestamp": "2026-01-01T00:00:01Z", "username": "u" * 999, "password": "p" * 999}]
    t = build_tables(ev, key=b"k")
    assert t["artifacts"].iloc[0]["shasum"] == "" and len(t["artifacts"].iloc[0]["url"]) <= 500 and len(t["auth_events"].iloc[0]["username"]) <= 64


def test_secrets_piped_to_passwd_are_masked():
    assert "S3cret" not in normalize("echo 'ops:S3cret99' | chpasswd") and "S3cret" not in normalize('echo -e "S3cret\\nS3cret" | passwd')


def test_oversized_input_is_bounded():
    t0 = time.time()
    analyze_command("a1" * 100000)
    assert time.time() - t0 < 1


def test_cluster_cap_bounds_work_and_still_labels_everything():
    seqs = {f"s{i}": [f"cmd{i}", f"x{i}"] for i in range(400)}
    assert len(cluster_sessions(seqs, max_unique=50)) == 400


def test_masking_helpers():
    assert show("root", {"root"}) == "root" and show("jane@x.io", {"root"}) == "<redacted:9>" and mask_ip("http://203.0.113.55:80/x") == "http://203.0.113.x:80/x"


@pytest.mark.parametrize("sql", BAD_SQL + ["PRAGMA database_list", "WITH x AS (SELECT 1) INSERT INTO sessions SELECT * FROM x"])
def test_query_guard_rejects(sql):
    with pytest.raises(ValueError):
        check_sql(sql)


def test_query_guard_allows_plain_select():
    assert check_sql("SELECT COUNT(*) FROM sessions;") == "SELECT COUNT(*) FROM sessions" and check_sql("WITH x AS (SELECT 1 AS a) SELECT * FROM x")
