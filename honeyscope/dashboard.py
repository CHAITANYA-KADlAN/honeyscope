"""Honeyscope dashboard (read-only over real data).  Run: python -m streamlit run honeyscope/dashboard.py"""
import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import plotly.express as px  # noqa: E402
import streamlit as st  # noqa: E402

from honeyscope.config import dataset  # noqa: E402
from honeyscope.mitre_rules import TECH_NAMES  # noqa: E402
from honeyscope.store import connect, has_rows  # noqa: E402

st.set_page_config(page_title="Honeyscope", page_icon="🍯", layout="wide")
st.title("🍯 Honeyscope")

real, demo = dataset("real"), dataset("demo")
with st.sidebar:
    st.header("Data")
    choices = [d.name for d in (real, demo) if d.db.exists()]
    if not choices:
        st.warning("No dataset yet. Generate synthetic demo data with `honeyscope demo`, or ingest real logs with `honeyscope ingest`.")
        st.stop()
    ds = dataset(st.radio("Dataset", choices, help="real = your honeypot logs (never modified here); demo = synthetic"))
    st.caption(f"Database: `{ds.db}`")

if ds.synthetic:
    st.warning("🧪 **Synthetic demo data.** These are not real attacks.")
else:
    st.success("🟢 **Live honeypot data** (read-only view).")


@st.cache_data(ttl=30, show_spinner=False)
def q(name: str, mtime: float, sql: str, params: tuple = ()):
    con = connect(dataset(name))
    try:
        return con.execute(sql, list(params)).df()
    finally:
        con.close()


def run(sql, params=()):
    return q(ds.name, ds.db.stat().st_mtime, sql, tuple(params))


con = connect(ds)
empty = not has_rows(con, "sessions")
con.close()
if empty:
    st.info("The database has no sessions yet. Once the honeypot receives connections, run `honeyscope ingest` (the worker does this automatically).")
    st.stop()

b = run("SELECT MIN(start_time) lo, MAX(start_time) hi FROM sessions").iloc[0]
lo, hi = b.lo.date(), b.hi.date()
with st.sidebar:
    rng = st.date_input("Date range (UTC)", (lo, hi), min_value=lo, max_value=hi)
start = datetime.combine(rng[0], datetime.min.time())
end = datetime.combine(rng[-1], datetime.min.time()) + timedelta(days=1)
S = "(SELECT * FROM sessions WHERE start_time >= ? AND start_time < ?)"
P = (start, end)

k = run(f"SELECT COUNT(*) n, COUNT(DISTINCT ip_pseudonym) ips, SUM(CASE WHEN login_success THEN 1 ELSE 0 END) ok, "
        f"SUM(CASE WHEN commands_count > 0 THEN 1 ELSE 0 END) cmd, COUNT(DISTINCT CASE WHEN campaign_kind='campaign' THEN campaign_cluster_id END) camp FROM {S}", P).iloc[0]
c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Sessions", f"{int(k.n):,}")
c2.metric("Unique sources", f"{int(k.ips):,}")
c3.metric("Logged in", f"{int(k.ok or 0):,}")
c4.metric("Ran commands", f"{int(k.cmd or 0):,}")
c5.metric("Campaigns", int(k.camp or 0))

unit = "day" if (rng[-1] - rng[0]).days > 14 else "hour"
tl = run(f"SELECT date_trunc('{unit}', start_time) AS t, COUNT(*) sessions, SUM(CASE WHEN login_success THEN 1 ELSE 0 END) logged_in FROM {S} GROUP BY 1 ORDER BY 1", P)
st.subheader("Activity over time")
st.plotly_chart(px.bar(tl, x="t", y=["sessions", "logged_in"], barmode="overlay", labels={"value": "count", "t": ""}), use_container_width=True)

left, right = st.columns(2)
with left:
    st.subheader("MITRE ATT&CK techniques")
    m = run(f"SELECT UNNEST(mitre_techniques) tid, COUNT(*) hits FROM commands WHERE session_id IN (SELECT session_id FROM {S}) GROUP BY 1 ORDER BY 2", P)
    if m.empty:
        st.caption("No commands in this range.")
    else:
        m["label"] = m["tid"].map(lambda x: TECH_NAMES.get(x, x))
        st.plotly_chart(px.bar(m, x="hits", y="label", orientation="h", labels={"label": ""}), use_container_width=True)
with right:
    st.subheader("Top source networks")
    st.dataframe(run(f"SELECT as_org, country_code, COUNT(*) sessions, SUM(login_attempts) login_tries FROM {S} GROUP BY 1,2 ORDER BY 3 DESC LIMIT 10", P), hide_index=True, use_container_width=True)

st.subheader("Campaigns")
camp = run(f"SELECT campaign_cluster_id AS campaign, COUNT(*) sessions, COUNT(DISTINCT ip_pseudonym) sources, MIN(start_time) first_seen, MAX(start_time) last_seen "
           f"FROM {S} WHERE campaign_kind='campaign' GROUP BY 1 ORDER BY 2 DESC", P)
st.dataframe(camp, hide_index=True, use_container_width=True)
if not camp.empty:
    pick = st.selectbox("Inspect a campaign", camp["campaign"].tolist())
    seq = run(f"SELECT c.cmd_index, ANY_VALUE(c.normalized_cmd) AS normalized_command, ANY_VALUE(c.mitre_techniques) AS techniques, COUNT(*) seen "
              f"FROM commands c JOIN {S} s ON c.session_id = s.session_id WHERE s.campaign_cluster_id = ? GROUP BY c.cmd_index, c.normalized_cmd ORDER BY 1, 4 DESC", P + (pick,))
    st.dataframe(seq, hide_index=True, use_container_width=True)

st.subheader("Captured payloads (hashes only, never executed)")
art = run(f"SELECT shasum, url_domain, direction, COUNT(*) times_seen FROM artifacts WHERE session_id IN (SELECT session_id FROM {S}) AND shasum <> '' GROUP BY 1,2,3 ORDER BY 4 DESC", P)
if art.empty:
    st.caption("No payloads captured in this range.")
else:
    art["virustotal"] = art["shasum"].map(lambda h: f"https://www.virustotal.com/gui/file/{h}")
    st.dataframe(art, column_config={"virustotal": st.column_config.LinkColumn("VirusTotal", display_text="open")}, hide_index=True, use_container_width=True)
