from datetime import datetime, timezone
from pathlib import Path
import duckdb
from src.etl import DB_PATH, run_etl

REPORT_PATH = Path("WEEKLY_REPORT.md")

def build_report() -> None:
    if not Path(DB_PATH).exists():
        run_etl()
    con = duckdb.connect(str(DB_PATH), read_only=True)
    top_mitre = con.execute("""
        SELECT UNNEST(mitre_techniques) AS tech, COUNT(*) AS cnt
        FROM commands GROUP BY 1 ORDER BY 2 DESC LIMIT 5
    """).df()
    top_campaigns = con.execute("""
        SELECT campaign_cluster_id, COUNT(*) AS sessions
        FROM sessions WHERE campaign_cluster_id LIKE 'CAMP-%'
        GROUP BY 1 ORDER BY 2 DESC LIMIT 5
    """).df()
    con.close()

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    md = [
        f"# 🍯 Honeyscope Weekly Threat Report",
        f"_Auto-generated on {ts}_\n",
        "## Top Observed MITRE ATT&CK Techniques",
        top_mitre.to_markdown(index=False),
        "\n## Top Active Botnet Campaign Clusters",
        top_campaigns.to_markdown(index=False),
    ]
    REPORT_PATH.write_text("\n".join(md), encoding="utf-8")
    print(f"[+] Wrote {REPORT_PATH}")

if __name__ == "__main__":
    build_report()
