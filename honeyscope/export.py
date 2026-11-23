"""Privacy-preserving public export: no raw IPs/ports, no raw commands, no URLs, no password hashes."""
from __future__ import annotations

import re
from pathlib import Path

from .etl import SCHEMA

MASK = {"artifacts": ["url_domain"], "tunnels": ["dst_ip"]}  # payload hosts / tunnel targets are often hijacked or third-party IPs
DROP = {"sessions": ["src_ip", "src_port"], "auth_events": ["password_hmac"], "commands": ["raw_input", "subcommands"], "artifacts": ["url"]}


def export_public(tables: dict, out_dir, synthetic: bool = False) -> list:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for name, df in tables.items():
        pub = df.drop(columns=DROP.get(name, []))
        for col in [c for c, typ in SCHEMA[name] if typ.endswith("[]") and c in pub.columns]:
            pub[col] = pub[col].map(lambda v: ";".join(map(str, v)) if v is not None and not isinstance(v, str) else v)
        for col in MASK.get(name, []):
            pub[col] = pub[col].map(lambda v: re.sub(r"(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}", r"\1.x", v) if isinstance(v, str) else v)
        p = out / f"{name}_public.csv"
        pub.to_csv(p, index=False)
        written.append(p)
    s = tables["sessions"]
    card = (f"# Data card\n\n{'**SYNTHETIC DEMO DATA.**' + chr(10) if synthetic else ''}- Sessions: {len(s)}\n"
            f"- Period: {s['start_time'].min()} to {s['start_time'].max()}\n" if len(s) else "# Data card\n\nNo sessions.\n")
    card += ("\nSanitization: source IPs replaced with keyed pseudonyms; raw commands replaced by normalized commands; payload URLs reduced to "
             "domains; password hashes dropped; non-default passwords redacted. Review before publishing.\n")
    (out / "DATA_CARD.md").write_text(card, encoding="utf-8")
    return written + [out / "DATA_CARD.md"]
