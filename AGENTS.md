# AGENTS.md: guide for AI coding agents and new contributors

**What this is:** Honeyscope turns Cowrie honeypot logs into analytics (sessions, campaigns, MITRE ATT&CK, payload hashes), a six-page dashboard, reports, and a privacy-safe public dataset.

## Commands
- `make install` then `pytest -q` and `ruff check .` (what CI runs). `honeyscope selftest` runs the end-to-end self-test (exit code 1 on failure).
- `honeyscope doctor --json`, `honeyscope demo`, `honeyscope query "SELECT ..." --dataset demo --json` (read-only; tables in docs/DATA_DICTIONARY.md).

## Map
- `etl.py`: SCHEMA (single source of truth) and `build_tables()` (pure pandas). Treat every log field as untrusted.
- `mitre_rules.py`, `cluster.py`, `privacy.py`, `export.py`: analysis and sanitization. `store.py`: DuckDB and the SQL guard. `checks.py`: doctor and selftest.
- `dashboard.py`: Streamlit pages (Home, Results, Campaigns, Payloads, Tests, Settings). `assets/`: `ui.css`, `boot.js`, `jelly.js` (React Bits JellyRadio ported to plain JS), `pixels.js` (cursor-reactive pixel background, 2D canvas). Light theme = the app is CSS-inverted in `dashboard.py`; elements outside it are styled in `ui.css` under `html.hs-light`.
- Navigation: the visible jelly bar in the parent page clicks hidden Streamlit buttons (`nav_<page>`); the page marker `#hs-state` tells the bar which page is active.

## Rules
1. Never write to `data/raw/`; demo data lives under `data/demo/`. Never commit `data/`, `.env`, `.salt`, or `*.duckdb`. Never execute captured payloads.
2. Never print or export raw IPs, usernames, passwords, or commands outside the private database; use `ip_pseudonym`, `username_display`, `password_display`.
3. No network calls with attacker data. No external scripts or fonts in the UI assets.
4. Changing a table or column: update `SCHEMA`, `docs/DATA_DICTIONARY.md`, and tests together. New MITRE rules need positive and negative tests.
5. Synthetic data must use documentation IP ranges (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24) and be labelled SYNTHETIC.
6. New dashboard features need an "About" box (`about(...)`) explaining the data in plain language.

## Definition of done
`pytest -q`, `ruff check .`, and `honeyscope selftest` pass; docs updated; no new network calls; no data files staged.
