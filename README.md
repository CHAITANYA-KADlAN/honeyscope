# Honeyscope: what actually attacks the internet

Honeyscope turns raw [Cowrie](https://github.com/cowrie/cowrie) SSH/Telnet honeypot logs into **sessions, attacker campaigns, MITRE ATT&CK-mapped behavior, and a privacy-safe public dataset**, with a dashboard and reports.

> **Status: early (v0.3).** The pipeline runs on **synthetic** demo data. Real findings will be published after a data-collection period. Demo data is always labelled SYNTHETIC.

## Quick start (no server, no Docker)

```bash
git clone https://github.com/CHAITANYA-KADlAN/honeyscope.git && cd honeyscope
make install && source .venv/bin/activate
honeyscope demo                # generate SYNTHETIC logs, build the demo dataset
honeyscope selftest            # prove the pipeline, privacy and safety checks work
python -m streamlit run honeyscope/dashboard.py
pytest -q
```

## Why it is different

- **Campaign clustering by similarity**, not exact match: sessions running the same playbook merge even when IPs, URLs, wallets, and temp-file names differ.
- **Privacy by design:** keyed (HMAC) pseudonyms for IPs and passwords, offline GeoIP only, and a sanitized public export (`honeyscope export-public`).
- **Safe by default:** raw logs are read-only to the analytics code, the dashboard is localhost-only, and the honeypot network blocks outbound attacks.
- **Built for people and agents:** `--json` output, a read-only SQL command, a data dictionary, `AGENTS.md`, and tests.

## Real data

The dashboard works on any Cowrie log: see [docs/REAL_DATA.md](docs/REAL_DATA.md) for going from the synthetic demo to your own honeypot.

## Pages

**Home** (what this is and how to read it), **Results**, **Campaigns**, **Payloads**, **Tests** (self-test and environment check), **Settings** (dark/light theme, demo data). Every chart and table has an expandable "About" box.

## Architecture

```text
cowrie (isolated network) -> data/raw/cowrie.json*  (read-only below this line)
   worker: honeyscope watch -> DuckDB + Parquet -> dashboard (read-only, 127.0.0.1:8501)
                                        \-> report / export-public
```

## Commands

| Command | What it does |
|---|---|
| `honeyscope demo` | Synthetic logs + demo dataset (never touches real data) |
| `honeyscope ingest` | Parse raw logs (rotated and `.gz` too) into DuckDB + Parquet |
| `honeyscope watch` | Re-ingest every N seconds (worker container) |
| `honeyscope report` | Markdown report |
| `honeyscope export-public` | Sanitized CSVs + data card |
| `honeyscope query "SELECT ..." --json` | Read-only SQL |
| `honeyscope doctor` | Environment check |

## Run a real honeypot

Read [docs/ETHICS.md](docs/ETHICS.md), then follow [docs/SETUP.md](docs/SETUP.md). Data: [docs/DATA_DICTIONARY.md](docs/DATA_DICTIONARY.md). Code review notes: [docs/REVIEW.md](docs/REVIEW.md) and [docs/AUDIT.md](docs/AUDIT.md).

## Roadmap

- [ ] 4+ weeks of real data and a first findings write-up
- [ ] Anonymized public dataset on Hugging Face/Kaggle
- [ ] Incremental ingest for very large logs; HTTP honeypot support

## Screenshots
<img width="1280" height="717" alt="Screenshot 2026-11-29 at 12 05 19 PM" src="https://github.com/user-attachments/assets/01f3b4ef-6c18-4f17-93f5-febac500c598" />
<img width="1276" height="711" alt="Screenshot 2026-11-29 at 12 05 58 PM" src="https://github.com/user-attachments/assets/3d41b6b3-1c72-4938-8313-051e10b954c7" />
<img width="1280" height="718" alt="Screenshot 2026-11-29 at 12 05 30 PM" src="https://github.com/user-attachments/assets/c66451d3-ad50-4082-850c-c9d322aebaaa" />


## License

MIT. See [LICENSE](LICENSE).

## Credits

The page navigation is adapted from [React Bits](https://reactbits.dev) JellyRadio. See [NOTICE.md](NOTICE.md).
