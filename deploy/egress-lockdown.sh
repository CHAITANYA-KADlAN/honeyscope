#!/usr/bin/env bash
# Drop NEW outbound connections started from the honeypot network so attackers cannot use it to attack others
# or pull malware. Replies to inbound attacker sessions still work. Run AFTER `docker compose up -d`.
set -euo pipefail
SUBNET="${1:-172.28.0.0/24}"
RULE=(-s "$SUBNET" -m conntrack --ctstate NEW -j DROP)
sudo iptables -C DOCKER-USER "${RULE[@]}" 2>/dev/null || sudo iptables -I DOCKER-USER "${RULE[@]}"
echo "Egress lockdown active for $SUBNET"
echo "Persist across reboots: sudo apt install iptables-persistent && sudo netfilter-persistent save"
