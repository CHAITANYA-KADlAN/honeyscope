"""Markdown report from tables. Demo data is always labelled SYNTHETIC."""
from __future__ import annotations

import pandas as pd

LIMITS = ("**Method and limits.** Honeypot data shows who connects to *this* sensor, not the whole internet. "
          "Campaigns are clusters of sessions with similar normalized command sets. ATT&CK mappings are heuristic. "
          "Source IPs are pseudonymized in public exports; many sources are hijacked devices, not the attackers' own machines.")


def md_table(df: pd.DataFrame) -> str:
    if df.empty:
        return "_No data._\n"
    head = "| " + " | ".join(map(str, df.columns)) + " |\n|" + "---|" * len(df.columns) + "\n"
    return head + "".join("| " + " | ".join(str(v).replace("|", "/") for v in r) + " |\n" for r in df.itertuples(index=False))


def build_report(tables: dict, synthetic: bool = False, title: str = "Honeyscope report") -> str:
    s, c, a, art = tables["sessions"], tables["commands"], tables["auth_events"], tables["artifacts"]
    banner = "> ⚠️ **SYNTHETIC DEMO DATA.** Not real attacks.\n\n" if synthetic else ""
    if s.empty:
        return f"# {title}\n\n{banner}_No sessions found yet._\n"
    camp = (s[s["campaign_kind"] == "campaign"].groupby("campaign_cluster_id")
            .agg(sessions=("session_id", "size"), unique_ips=("ip_pseudonym", "nunique"), first_seen=("start_time", "min")).reset_index()
            .sort_values("sessions", ascending=False).head(8))
    camp["first_seen"] = camp["first_seen"].dt.strftime("%Y-%m-%d")
    tech = c.explode("mitre_techniques").groupby("mitre_techniques").size().rename("commands").reset_index().sort_values("commands", ascending=False).head(10) if not c.empty else c
    geo = s.groupby(["country_code", "as_org"]).size().rename("sessions").reset_index().sort_values("sessions", ascending=False).head(8)
    users = a.groupby(["username_display", "password_display"]).size().rename("attempts").reset_index().sort_values("attempts", ascending=False).head(10)
    got_in = int(s["login_success"].sum())
    return (f"# {title}\n\n{banner}Period: {s['start_time'].min():%Y-%m-%d} to {s['start_time'].max():%Y-%m-%d}\n\n"
            f"- Sessions: **{len(s):,}** from **{s['ip_pseudonym'].nunique():,}** unique sources\n"
            f"- Logged in: **{got_in:,}** ({got_in / len(s):.0%}); ran commands: **{int((s['commands_count'] > 0).sum()):,}**\n"
            f"- Payloads captured: **{len(art):,}**\n\n## Top campaigns\n\n{md_table(camp)}\n## ATT&CK techniques (commands)\n\n{md_table(tech)}\n"
            f"## Top sources by network\n\n{md_table(geo)}\n## Most-tried credentials\n\n{md_table(users)}\n{LIMITS}\n")
