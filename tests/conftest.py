import pytest


@pytest.fixture(autouse=True)
def _env(monkeypatch, tmp_path):
    monkeypatch.setenv("HONEYSCOPE_SALT", "test-salt")
    monkeypatch.setenv("HONEYSCOPE_DATA_DIR", str(tmp_path / "data"))
