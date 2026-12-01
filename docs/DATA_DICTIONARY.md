# Data dictionary

Generated from `SCHEMA` in `honeyscope/etl.py`. Timestamps are UTC (naive). All log fields are treated as untrusted input and length-limited.

## `sessions`

One row per attacker connection (session).

| column | type | notes |
|---|---|---|
| session_id | VARCHAR |  |
| start_time | TIMESTAMP |  |
| end_time | TIMESTAMP |  |
| duration_sec | DOUBLE |  |
| src_ip | VARCHAR | PRIVATE: raw IP; dropped from public export |
| ip_pseudonym | VARCHAR | Keyed (HMAC) pseudonym of the source IP, stable per secret key |
| src_port | BIGINT | PRIVATE: dropped from public export |
| dst_port | BIGINT |  |
| protocol | VARCHAR |  |
| client_version | VARCHAR |  |
| hassh | VARCHAR |  |
| asn | BIGINT |  |
| as_org | VARCHAR |  |
| country_code | VARCHAR |  |
| login_attempts | BIGINT |  |
| login_success | BOOLEAN |  |
| commands_count | BIGINT |  |
| artifacts_count | BIGINT |  |
| campaign_cluster_id | VARCHAR | CAMP-XXXXXXXX for command playbooks; else BRUTE-ONLY, SCAN-ONLY, LOGIN-NO-ACTIVITY |
| campaign_kind | VARCHAR | campaign, brute_force, scan, or idle_login |

## `auth_events`

Every login attempt.

| column | type | notes |
|---|---|---|
| event_time | TIMESTAMP |  |
| session_id | VARCHAR |  |
| success | BOOLEAN |  |
| username | VARCHAR | PRIVATE: raw (truncated to 64 chars), dropped from public export |
| username_display | VARCHAR | Clear text only for well-known default usernames, else <redacted:LENGTH> |
| password_hmac | VARCHAR | PRIVATE: keyed hash, dropped from public export |
| password_display | VARCHAR | Clear text only for well-known default passwords, else <redacted:LENGTH> |
| mitre_technique_id | VARCHAR |  |

## `commands`

Every shell command typed after login.

| column | type | notes |
|---|---|---|
| event_time | TIMESTAMP |  |
| session_id | VARCHAR |  |
| cmd_index | BIGINT |  |
| raw_input | VARCHAR | PRIVATE: raw command (truncated to 2000 chars), dropped from public export |
| normalized_cmd | VARCHAR | Command with URLs, IPs, keys, temp files, hashes and numbers replaced by tokens; secrets piped to passwd/chpasswd masked |
| subcommands | VARCHAR[] |  |
| mitre_tactics | VARCHAR[] |  |
| mitre_techniques | VARCHAR[] | Heuristic ATT&CK technique IDs (T1059.004 = any shell command) |

## `artifacts`

Files downloaded or uploaded by attackers (hashes only; never executed).

| column | type | notes |
|---|---|---|
| event_time | TIMESTAMP |  |
| session_id | VARCHAR |  |
| direction | VARCHAR |  |
| shasum | VARCHAR | Validated hex digest, else empty |
| url | VARCHAR | PRIVATE: dropped from public export |
| url_domain | VARCHAR | Host of the payload URL (IP literals are masked to /24 in the public export) |
| file_size_bytes | BIGINT |  |

## `tunnels`

SSH port-forwarding (direct-tcpip) requests, i.e. attempts to use the honeypot as a proxy.

| column | type | notes |
|---|---|---|
| event_time | TIMESTAMP |  |
| session_id | VARCHAR |  |
| dst_ip | VARCHAR | Masked to /24 in the public export |
| dst_port | BIGINT |  |
