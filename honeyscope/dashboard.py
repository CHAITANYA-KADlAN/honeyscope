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

st.set_page_config(page_title="Honeyscope", layout="wide", initial_sidebar_state="collapsed")

ACCENT, ALERT, GRID = "#F5A524", "#E5484D", "#232A33"
CSS = """<style>
:root{--ink:#0B0D10;--panel:#12161B;--line:#232A33;--tx:#EDEFF2;--mut:#8B95A3;--accent:#F5A524;--ok:#3DDC97}
.stApp{background:var(--ink)}
header[data-testid="stHeader"],#MainMenu,footer,[data-testid="stSidebar"],[data-testid="stSidebarCollapsedControl"]{display:none!important}
.block-container{max-width:1180px;padding-top:2.4rem;padding-bottom:3rem}
.eyebrow{font-size:.72rem;font-weight:700;letter-spacing:.24em;text-transform:uppercase;color:var(--accent);margin-bottom:.4rem}
.title{font-size:3.6rem;font-weight:800;letter-spacing:-.035em;line-height:.95;color:var(--tx)}
.sub{color:var(--mut);margin-top:.7rem;font-size:1.05rem}
.pillwrap{text-align:right;padding-top:.6rem}
.pill{display:inline-block;border:1px solid var(--accent);color:var(--accent);padding:.3rem .9rem;border-radius:99px;font-size:.7rem;font-weight:700;letter-spacing:.16em;text-transform:uppercase}
.pill.live{border-color:var(--ok);color:var(--ok)}
.sec{display:flex;align-items:baseline;gap:.9rem;margin:1.8rem 0 .7rem;padding-bottom:.55rem;border-bottom:1px solid var(--line)}
.sec b{font-size:.78rem;letter-spacing:.2em;text-transform:uppercase;color:var(--tx)}
.sec span{color:var(--mut);font-size:.85rem}
.foot{margin-top:2.5rem;padding-top:1rem;border-top:1px solid var(--line);color:var(--mut);font-size:.8rem}
[data-testid="stMetric"]{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:1.1rem 1.3rem}
[data-testid="stMetricValue"]{font-size:2.3rem;font-weight:800;letter-spacing:-.02em}
[data-testid="stMetricLabel"] p{text-transform:uppercase;letter-spacing:.14em;font-size:.7rem;color:var(--mut)}
[data-testid="stVerticalBlockBorderWrapper"]{background:var(--panel);border-color:var(--line);border-radius:14px}
button[role="tab"] p{font-weight:700;letter-spacing:.1em;text-transform:uppercase;font-size:.78rem}
[data-testid="stDataFrame"]{border:1px solid var(--line);border-radius:12px;overflow:hidden}
</style>"""
st.markdown(CSS, unsafe_allow_html=True)


def section(title: str, note: str = "") -> None:
    st.markdown(f'<div class="sec"><b>{title}</b><span>{note}</span></div>', unsafe_allow_html=True)


def style(fig, height: int = 300):
    fig.update_layout(height=height, margin=dict(l=0, r=0, t=8, b=0), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      font=dict(color="#C9CED6"), legend_title_text="", legend=dict(orientation="h", y=1.12, x=0),
                      xaxis=dict(gridcolor=GRID, title=None), yaxis=dict(gridcolor=GRID, title=None))
    return fig


head = st.container()  # filled after the dataset is chosen so the status pill is accurate


def render_header(ds=None) -> None:
    pill = '<span class="pill">No dataset</span>' if ds is None else (
        '<span class="pill">Demo &middot; synthetic data</span>' if ds.synthetic else '<span class="pill live">Live &middot; read-only</span>')
    with head:
        a, b = st.columns([3, 1])
        a.markdown('<div class="eyebrow">Attack telemetry</div><div class="title">Honeyscope</div>'
                   '<div class="sub">What actually attacks the internet.</div>', unsafe_allow_html=True)
        b.markdown(f'<div class="pillwrap">{pill}</div>', unsafe_allow_html=True)


real, demo = dataset("real"), dataset("demo")
choices = [d.name for d in (real, demo) if d.db.exists()]
if not choices:
    render_header()
    st.warning("No dataset yet. Generate synthetic data with `honeyscope demo`, or ingest real logs with `honeyscope ingest`.")
    st.stop()


@st.cache_data(ttl=30, show_spinner=False)
def q(name: str, mtime: float, sql: str, params: tuple = ()):
    con = connect(dataset(name))
    try:
        return con.execute(sql, list(params)).df()
    finally:
        con.close()


# ---- filter bar (replaces the old sidebar) ----
with st.container(border=True):
    f1, f2, f3 = st.columns([1.3, 1.7, 1.6])
    label = {"real": "Live data", "demo": "Demo (synthetic)"}
    ds = dataset(f1.radio("Dataset", choices, format_func=label.get, horizontal=True, help="Live = your honeypot logs (never modified here). Demo = synthetic."))
    render_header(ds)
    con = connect(ds)
    empty = not has_rows(con, "sessions")
    con.close()
    if empty:
        st.info("The database has no sessions yet. Once the honeypot receives connections, run `honeyscope ingest` (the worker does this automatically).")
        st.stop()

    def run(sql, params=()):
        return q(ds.name, ds.db.stat().st_mtime, sql, tuple(params))

    b = run("SELECT MIN(start_time) lo, MAX(start_time) hi FROM sessions").iloc[0]
    lo, hi = b.lo.date(), b.hi.date()
    rng = f2.date_input("Date range (UTC)", (lo, hi), min_value=lo, max_value=hi)
    f3.markdown(f'<div style="color:var(--mut);font-size:.8rem;padding-top:1.7rem">Database<br><code>{ds.db}</code></div>', unsafe_allow_html=True)

start = datetime.combine(rng[0], datetime.min.time())
end = datetime.combine(rng[-1], datetime.min.time()) + timedelta(days=1)
S = "(SELECT * FROM sessions WHERE start_time >= ? AND start_time < ?)"
P = (start, end)

k = run(f"SELECT COUNT(*) n, COUNT(DISTINCT ip_pseudonym) ips, SUM(CASE WHEN login_success THEN 1 ELSE 0 END) ok, "
        f"SUM(CASE WHEN commands_count > 0 THEN 1 ELSE 0 END) cmd, COUNT(DISTINCT CASE WHEN campaign_kind='campaign' THEN campaign_cluster_id END) camp FROM {S}", P).iloc[0]
st.write("")
c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Sessions", f"{int(k.n):,}")
c2.metric("Unique sources", f"{int(k.ips):,}")
c3.metric("Logged in", f"{int(k.ok or 0):,}")
c4.metric("Ran commands", f"{int(k.cmd or 0):,}")
c5.metric("Campaigns", int(k.camp or 0))

tab_over, tab_camp, tab_pay = st.tabs(["Overview", "Campaigns", "Payloads"])

with tab_over:
    unit = "day" if (rng[-1] - rng[0]).days > 14 else "hour"
    section("Activity over time", f"sessions per {unit}")
    tl = run(f"SELECT date_trunc('{unit}', start_time) AS t, COUNT(*) sessions, SUM(CASE WHEN login_success THEN 1 ELSE 0 END) logged_in FROM {S} GROUP BY 1 ORDER BY 1", P)
    fig = px.bar(tl, x="t", y=["sessions", "logged_in"], barmode="overlay", color_discrete_sequence=[ACCENT, ALERT])
    st.plotly_chart(style(fig, 280), use_container_width=True)

    left, right = st.columns(2)
    with left:
        section("MITRE ATT&CK techniques", "commands observed")
        m = run(f"SELECT UNNEST(mitre_techniques) tid, COUNT(*) hits FROM commands WHERE session_id IN (SELECT session_id FROM {S}) GROUP BY 1 ORDER BY 2", P)
        if m.empty:
            st.caption("No commands in this range.")
        else:
            m["label"] = m["tid"].map(lambda x: TECH_NAMES.get(x, x))
            st.plotly_chart(style(px.bar(m, x="hits", y="label", orientation="h", color_discrete_sequence=[ACCENT]), 340), use_container_width=True)
    with right:
        section("Top source networks", "by sessions")
        st.dataframe(run(f"SELECT as_org AS network, country_code AS country, COUNT(*) sessions, SUM(login_attempts) login_tries FROM {S} GROUP BY 1,2 ORDER BY 3 DESC LIMIT 10", P),
                     hide_index=True, use_container_width=True)
    section("Most-tried credentials", "only well-known defaults are shown in clear text")
    st.dataframe(run(f"SELECT username, password_display AS password, COUNT(*) attempts FROM auth_events WHERE session_id IN (SELECT session_id FROM {S}) "
                     "GROUP BY 1,2 ORDER BY 3 DESC LIMIT 10", P), hide_index=True, use_container_width=True)

with tab_camp:
    section("Campaigns", "sessions that ran a similar command playbook")
    camp = run(f"SELECT campaign_cluster_id AS campaign, COUNT(*) sessions, COUNT(DISTINCT ip_pseudonym) sources, MIN(start_time) first_seen, MAX(start_time) last_seen "
               f"FROM {S} WHERE campaign_kind='campaign' GROUP BY 1 ORDER BY 2 DESC", P)
    if camp.empty:
        st.caption("No campaigns in this range.")
    else:
        st.dataframe(camp, hide_index=True, use_container_width=True)
        pick = st.selectbox("Inspect a campaign", camp["campaign"].tolist())
        section("Command sequence", pick)
        seq = run(f"SELECT c.cmd_index, ANY_VALUE(c.normalized_cmd) AS normalized_command, ANY_VALUE(c.mitre_techniques) AS techniques, COUNT(*) seen "
                  f"FROM commands c JOIN {S} s ON c.session_id = s.session_id WHERE s.campaign_cluster_id = ? GROUP BY c.cmd_index, c.normalized_cmd ORDER BY 1, 4 DESC", P + (pick,))
        st.dataframe(seq, hide_index=True, use_container_width=True)

with tab_pay:
    section("Captured payloads", "hashes only, never executed")
    art = run(f"SELECT shasum, url_domain, direction, COUNT(*) times_seen FROM artifacts WHERE session_id IN (SELECT session_id FROM {S}) AND shasum <> '' GROUP BY 1,2,3 ORDER BY 4 DESC", P)
    if art.empty:
        st.caption("No payloads captured in this range.")
    else:
        art["virustotal"] = art["shasum"].map(lambda h: f"https://www.virustotal.com/gui/file/{h}")
        st.dataframe(art, column_config={"virustotal": st.column_config.LinkColumn("VirusTotal", display_text="open")}, hide_index=True, use_container_width=True)

st.markdown('<div class="foot">Raw honeypot logs are read-only to Honeyscope. Source IPs are shown only as keyed pseudonyms.</div>', unsafe_allow_html=True)
