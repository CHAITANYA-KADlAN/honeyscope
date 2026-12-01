from pathlib import Path

from honeyscope.etl import build_tables, iter_events

FIXTURE = Path(__file__).parent / "fixtures" / "cowrie_real_format.json"  # modelled on Cowrie's documented JSON log format


def test_native_cowrie_format_is_understood():
    t = build_tables(iter_events(FIXTURE), key=b"k")
    s, c, a = t["sessions"], t["commands"], t["artifacts"]
    assert len(s) == 2 and int(s["login_success"].sum()) == 1
    assert s.set_index("session_id").loc["a1b2c3d4e5f6", "client_version"] == "SSH-2.0-libssh_0.9.6" and s["hassh"].notna().any()
    assert len(c) == 2 and any("T1105" in x for x in c["mitre_techniques"])
    assert len(a) == 1 and a.iloc[0]["shasum"].startswith("e3b0c442") and a.iloc[0]["url_domain"] == "198.51.100.7"
    assert len(t["tunnels"]) == 1 and int(t["tunnels"].iloc[0]["dst_port"]) == 25
    assert (t["auth_events"]["password_display"] == "<redacted:12>").sum() == 1  # the non-default password is never shown


def test_real_format_survives_the_public_export(tmp_path):
    from honeyscope.export import export_public
    blob = "".join(p.read_text() for p in export_public(build_tables(iter_events(FIXTURE), key=b"k"), tmp_path))
    assert "Sup3rS3cret" not in blob and "203.0.113.50" not in blob
