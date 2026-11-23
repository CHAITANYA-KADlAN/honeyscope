# AGENTS.md: guide for AI coding agents and new contributors

**What this is:** Honeyscope turns Cowrie honeypot logs into analytics (sessions, campaigns, MITRE ATT&CK, payload hashes), a dashboard, reports, and a privacy-safe public dataset.

## Commands
- `make install` then `make test` (pytest) and `make lint` (ruff). `make check` equivalents are what CI runs.
- `honeyscope doctor --json` checks the environment. `honeyscope demo --json` builds SYNTHETIC data.
- `honeyscope query "SELECT ..." --dataset demo --json` runs a read-only SQL query (tables: see docs/DATA_DICTIONARY.md).

## Map
- `honeyscope/etl.py`: SCHEMA (single source of truth for tables) and `build_tables()` (pure pandas, no DB).
- `honeyscope/mitre_rules.py`: ATT&CK rules + `normalize()`. `cluster.py`: campaign clustering. `privacy.py`, `export.py`: pseudonymization and public export.
- `honeyscope/store.py`: DuckDB write/read. `dashboard.py`: Streamlit, read-only. `cli.py`: entry point.

## Rules (important)
1. **Never write to `data/raw/`** or modify real logs. Demo data lives under `data/demo/`.
2. **Never commit `data/`**, `.env`, `.salt`, or `*.duckdb`. Never execute captured payloads.
3. Never log or print raw passwords or source IPs in reports or exports; use `ip_pseudonym` and `password_display`.
4. No network calls with attacker data (no third-party IP lookups). GeoIP is offline only.
5. Changing a table or column: update `SCHEMA` in `etl.py`, `docs/DATA_DICTIONARY.md`, and tests together.
6. New MITRE rules need a test in `tests/test_mitre.py`, including a negative case (a word inside `echo` must not match).
7. Synthetic data must keep using documentation IP ranges (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24) and be labelled SYNTHETIC.

## Definition of done
`pytest -q` and `ruff check .` pass; docs updated; no new network calls; no data files staged.
