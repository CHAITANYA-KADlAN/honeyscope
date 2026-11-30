# Audit of v0.2 -> v0.3

Method: adversarial test script (hostile logs, oversized input, clustering blow-up, privacy probes, query abuse), manual code review, static checks, and the test suite
(`pytest -q`, plus `honeyscope selftest`). Everything below is covered by a test.

## 1. Errors, data-compromising issues, and open ends

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | High | One malformed log line (a JSON list, a string, or a non-string session id) crashed the whole ingest, so a single bad line stopped all analysis | Lines are validated; bad ones are skipped |
| 2 | High | The public export leaked identifying data: raw usernames such as e-mail addresses, secrets typed inside `echo ... | chpasswd`, and unvalidated "hashes" | Usernames are redacted unless well-known defaults; secrets piped to passwd/chpasswd are masked; hashes must be hex |
| 3 | High | `honeyscope query` guard had no deny-list: `SELECT getenv('HONEYSCOPE_SALT')` or a quoted file name could reach secrets or files | Keyword and pattern deny-list, plus DuckDB external access disabled, failing closed |
| 4 | Medium | Clustering time grew with the square of unique command sets, so an attacker could flood the worker with unique commands | Only the 3000 most common variants are similarity-clustered |
| 5 | Medium | Unbounded attacker-controlled field lengths (commands, usernames, URLs) | Length limits at ingest (command 2000, username 64, URL 500) |
| 6 | Medium | The worker container could read captured malware (`data/downloads`) and the salt file lived in a shared folder | Worker mounts only raw logs (read-only) and its own output; salt must be provided in `.env` |
| 7 | Low | Environment check could crash on half-initialised modules | Wrapped |
| 8 | Low | No automated dependency updates | `.github/dependabot.yml` |

Not found: injection through the dashboard (attacker text only appears in tables and escaped HTML), path traversal, or secrets in the repository.
Open items: pin the Cowrie image tag after the first deployment; add a lock file; run `pip-audit` in CI.

## 2. Bugs and efficiency

- Dashboard crashed (`int(NaN)`) when a date range contained sessions but no logins; fixed.
- Duplicate logic removed: ingest/summary now live in one function used by the CLI and the dashboard, and the environment check is shared by the CLI and the Tests page.
- Package assets (`honeyscope/assets/*`) are now included when installing with pip (they were not in the earlier packaging).

Code size (Python in the package; assets and tests excluded):

| File | v0.2 | v0.3 |
|---|---|---|
| cli.py | 120 | 84 |
| etl.py | 135 | 125 |
| store.py | 60 | 72 |
| export.py | 32 | 31 |
| report.py | 35 | 35 |
| cluster.py | 41 | 46 |
| config.py | 55 | 55 |
| geo.py | 42 | 42 |
| mitre_rules.py | 68 | 71 |
| synthetic.py | 56 | 59 |
| dashboard.py (3 tabs -> 6 pages) | 168 | 291 |
| privacy.py (new) | - | 24 |
| checks.py (new) | - | 121 |
| **Total Python in package** | **812** | **1056** |

Shared modules got smaller or stayed flat (for example the CLI and ETL), but the total grew because v0.3 added real features: the six-page dashboard, the self-test, and privacy masking.
Update v0.4: the wave shader (about 330 lines of WebGL) was replaced by a 100-line 2D-canvas pixel field, so the JavaScript shrank by about 40%.
A 5x reduction was not possible without removing behavior or readability; the JavaScript for the two ported components lives in `honeyscope/assets/` (about 450 lines, mostly the wave shader).

## 3. Does every feature have a purpose?

| Feature | Purpose | Verified by |
|---|---|---|
| Sessions and KPIs | Headline view of what happened | selftest: every connection becomes a session |
| Campaign clustering | Shows which attacks are the same toolkit | selftest: planted playbooks recovered |
| ATT&CK mapping | Common language for what commands do | selftest: real commands map, look-alikes do not |
| Credentials table | Shows which logins attackers try | pipeline tests; redaction tests |
| Payload hashes | Lookup of malicious files without handling them | shasum validation test |
| Public export | Lets the data be shared safely | selftest: no IPs, usernames, passwords, or hashes |
| Query command | Read-only SQL for people and AI agents | guard tests |
| Tunnel attempts | Detects proxy abuse | selftest: tunnel requests recorded |
| What attackers did / Attacker tooling | Outcome mix and client fingerprints | UI (previously collected, never shown) |

Findings: the tunnel, client-version, and session-outcome data were collected but never displayed. They now appear on the Results and Payloads pages.
