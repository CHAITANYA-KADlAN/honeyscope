# Setup

## Local (laptop)
Python 3.10+, Git. `make install && source .venv/bin/activate && honeyscope demo && make dashboard`. Docker Desktop is optional.

## Honeypot server
Use a disposable Ubuntu 24.04 VPS (1 vCPU, 1-2 GB RAM, 20+ GB disk, public IPv4). Check your provider's acceptable-use policy first.

1. **Admin access:** create a non-root sudo user, add your SSH key, set `PasswordAuthentication no` and `PermitRootLogin no`, move real SSH to port 22222, open it in `ufw`, and **test a second login before closing your first session**. Prefer restricting 22222 to your IP or using Tailscale.
2. **Install Docker** from docs.docker.com/engine/install/ubuntu, then `sudo usermod -aG docker ops`.
3. **Configure:** `git clone ... && cd honeyscope && cp .env.example .env`, set `HONEYSCOPE_SALT` and `COWRIE_PUBLIC_PORT=22`, then `make init`.
4. **Start:** `sudo ufw allow 22/tcp && make up`, then `./deploy/egress-lockdown.sh` and persist the rule (see script output).
5. **Verify:** from another network `ssh -p 22 root@SERVER_IP` (any password), then check `ls data/raw` and `docker compose logs worker`.
6. **View the dashboard** only through an SSH tunnel: `ssh -L 8501:localhost:8501 ops@SERVER_IP -p 22222`, then open http://localhost:8501.

## Operations
- Back up `data/raw/` regularly; some free tiers reclaim instances without notice.
- Watch disk usage (`df -h`). Docker logs are capped; Cowrie uploads are capped at 10 MB each.
- Teardown: `make down`, copy logs off the server, delete the server.
