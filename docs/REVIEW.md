# Review of the v0.1 prototype: findings and status

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | Critical | "Reset Demo" and "Replace" buttons wrote to `data/raw/cowrie.json`, the same file the honeypot writes: one click destroys real data | Fixed: demo and real data are separate trees; the dashboard never writes raw logs |
| 2 | Critical | Dashboard crashed with "table does not exist" when no commands/artifacts existed yet (day one of a real deployment) | Fixed: all tables always exist; empty states in the UI |
| 3 | Critical | No `.gitignore`: raw logs, DuckDB file, and `data/downloads/` (malware) could be committed | Fixed |
| 4 | Critical | Attacker IPs sent to ip-api.com over plain HTTP; failed lookups silently labelled public IPs "Local / Private" | Fixed: offline GeoIP only; honest "Unknown" |
| 5 | High | Dashboard published on all interfaces with upload/write buttons and no auth | Fixed: localhost binding, read-only dashboard, ingest via worker |
| 6 | High | Weekly workflow committed a "Threat Intelligence Report" built from random demo data (fake data presented as real) and lacked push permission | Removed: reports are generated locally from real data; demo reports carry a SYNTHETIC banner |
| 7 | High | Demo data used real hosts' IPs/ASNs as "attackers" | Fixed: RFC 5737 IPs and RFC 5398 ASNs |
| 8 | High | Unsalted truncated SHA-256 of passwords and raw IPs/commands/URLs in the Parquet export | Fixed: HMAC with secret key, `export-public` sanitizes |
| 9 | High | Only `cowrie.json` was read; Cowrie rotates daily, so history was lost | Fixed: rotated and `.gz` files read |
| 10 | High | Compose: no egress control, no download size cap, unbounded Docker logs, root container, 514 MB `.venv` copied into the image | Fixed |
| 11 | Medium | Wrong ATT&CK mappings (`passwd` as T1110.002 Password Cracking; `/etc/passwd` as T1552.001) and substring false positives | Fixed + tests |
| 12 | Medium | Exact-match campaign hashing split campaigns on any variation; `SCAN-ONLY` and `BRUTE-ONLY` counted as campaigns | Fixed: similarity clustering, separate kinds |
| 13 | Medium | Timestamps stored as text, no timeline, no date filter | Fixed |
| 14 | Medium | `from src.etl` failed outside Docker (needed PYTHONPATH); `tabulate` installed ad hoc; unpinned deps | Fixed: real package, extras |
| 15 | Medium | No tests, no CI, 6-line README, no license | Fixed |
| 16 | Open | ETL re-parses all logs each run (fine up to roughly millions of events); campaign clustering is O(n²) in unique command sets | Planned: incremental ingest, bucketing |
| 17 | Open | ATT&CK mapping is regex-based and incomplete; no Telnet/HTTP honeypots | Planned |
| 18 | Open | Cowrie image tag is `latest` and its log path inside the image should be verified | Pin a tag after first deployment |
