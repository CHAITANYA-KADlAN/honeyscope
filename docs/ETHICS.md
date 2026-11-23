# Responsible use and data handling

- **Defensive research only.** Observe traffic sent to systems you own. Never attack back or probe sources.
- **Isolation.** Run the honeypot on a disposable server with no credentials, personal data, or access to other systems. Run `deploy/egress-lockdown.sh` so it cannot attack others.
- **Malware.** Captured files stay in `data/downloads/`, are never executed, never committed, and never redistributed. Publish hashes only.
- **Attackers are often victims.** Many sources are hijacked devices. Public exports use keyed pseudonyms, country, and ASN, never raw IPs; IP-literal payload hosts and tunnel targets are masked to /24.
- **Credentials.** Attackers sometimes try real leaked passwords. Only well-known default passwords are shown in clear text; hashes are keyed and never published.
- **Review before publishing.** Read the exported CSVs: normalized commands can still contain unusual strings.
- **Legal.** Laws and provider policies vary; read your provider's acceptable-use policy first. This is not legal advice.
