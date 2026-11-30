# From synthetic demo to real attack data

Everything in the dashboard works on any Cowrie log. The demo is just a generated log file. To switch to real data you only need real `cowrie.json` files in `data/raw/`.

## Overview
```text
internet attackers -> Cowrie honeypot (isolated server) -> data/raw/cowrie.json -> honeyscope ingest -> dashboard "Live data"
```

## Steps
1. **Run the honeypot** on a disposable server: follow [SETUP.md](SETUP.md). Move your own SSH to port 22222, publish Cowrie on port 22 (`COWRIE_PUBLIC_PORT=22` in `.env`), run `make init && make up`, then `./deploy/egress-lockdown.sh`.
2. **Confirm it is receiving traffic.** From another network run `ssh -p 22 root@SERVER_IP` (any password works), then check `ls data/raw`. Real scanners usually find a new server within minutes to hours.
3. **Choose where the analysis runs:**
   - *On the server (simplest):* `make up` also starts the worker, which re-ingests every 5 minutes. View the dashboard through an SSH tunnel: `ssh -L 8501:localhost:8501 ops@SERVER_IP -p 22222`, then open http://localhost:8501.
   - *On your laptop:* copy logs home (`rsync -avz -e "ssh -p 22222" ops@SERVER_IP:~/honeyscope/data/raw/ data/raw/`), then run `honeyscope ingest`.
4. **Check it works:** `honeyscope doctor` (the line "real honeypot logs arriving" should be OK), then `honeyscope ingest`. You can also analyze logs from anywhere without copying them: `honeyscope ingest --raw /path/to/logs`.
5. **Open the dashboard**, pick **Live data** in the filter bar. The pill changes from "Demo" to "Live".
6. **Optional but recommended: offline GeoIP.** Download the free DB-IP Lite or MaxMind GeoLite2 ASN and Country `.mmdb` files, put them in `data/geo/`, and set `HONEYSCOPE_GEOIP_ASN_DB` and `HONEYSCOPE_GEOIP_COUNTRY_DB` (see `.env.example`). Without them the networks table shows "Unknown". Nothing is sent to any online service either way.

## What to expect
- **Volume:** a fresh server typically sees many sessions per day. Most are scans or password guessing that stop at the login screen.
- **Campaigns appear later:** a campaign needs an attacker who gets a shell and runs commands. Expect few or none in the first day or two; the "What attackers did" chart shows the mix.
- **Real data is messier than the demo:** unusual usernames appear as `<redacted:N>` by design, and the same botnet may show many sources.
- **Honeypot logins:** `config/userdb.txt` decides which logins succeed. Accepting more makes attackers go further (more commands to analyze) but increases the amount of data to review.

## Troubleshooting
| Symptom | Likely cause and fix |
|---|---|
| `data/raw` stays empty | The container cannot write to it: run `make init`, check `docker compose logs cowrie`, and confirm the path inside the image with `docker compose exec cowrie ls /cowrie/cowrie-git/var/log/cowrie` |
| Honeypot gets no traffic | Port 22 is still used by your real SSH, or the firewall blocks 22: confirm `ss -tlnp` and `sudo ufw status` |
| Dashboard shows "Live data" missing | Run `honeyscope ingest` (or wait for the worker); check `docker compose logs worker` |
| Worker exits at start | `HONEYSCOPE_SALT` is not set in `.env` |
| Numbers look low | The date range filter is narrower than your data; widen it |

## Before you publish anything
Run `honeyscope export-public` and read the CSVs and DATA_CARD.md. Never publish `data/raw`, `data/downloads`, the database, or your `.env`. See [ETHICS.md](ETHICS.md).
