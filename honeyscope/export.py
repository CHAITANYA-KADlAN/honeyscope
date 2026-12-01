"""Privacy-preserving public export: no raw IPs, ports, commands, URLs, raw usernames, or password hashes."""
from __future__ import annotations

from pathlib import Path

from .etl import SCHEMA
from .privacy import mask_ip

DROP = {"sessions": ["src_ip", "src_port"], "auth_events": ["username", "password_hmac"], "commands": ["raw_input", "subcommands"], "artifacts": ["url"]}
MASK = {"artifacts": ["url_domain"], "tunnels": ["dst_ip"]}  # payload hosts and tunnel targets are often hijacked or third-party IPs


def export_public(tables: dict, out_dir, synthetic: bool = False) -> list:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    files = []
    for name, df in tables.items():
        pub = df.drop(columns=DROP.get(name, []))
        for c, typ in SCHEMA[name]:
            if typ.endswith("[]") and c in pub:
                pub[c] = pub[c].map(lambda v: ";".join(map(str, v)) if v is not None and not isinstance(v, str) else v)
        for c in MASK.get(name, []):
            pub[c] = pub[c].map(mask_ip)
        files.append(out / f"{name}_public.csv")
        pub.to_csv(files[-1], index=False)
    s = tables["sessions"]
    card = "# Data card\n\n" + ("**SYNTHETIC DEMO DATA.**\n\n" if synthetic else "") + (f"- Sessions: {len(s)}\n- Period: {s['start_time'].min()} to {s['start_time'].max()}\n" if len(s) else "No sessions.\n")
    card += ("\nSanitization: source IPs replaced with keyed pseudonyms; raw commands replaced by normalized commands (secrets piped to passwd/chpasswd masked); payload URLs "
             "reduced to domains with IP literals masked to /24; password hashes dropped; non-default usernames and passwords redacted. Review before publishing.\n")
    (out / "DATA_CARD.md").write_text(card, encoding="utf-8")
    return files + [out / "DATA_CARD.md"]
