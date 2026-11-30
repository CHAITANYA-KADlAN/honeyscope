"""Honeyscope dashboard: six pages, read-only over real data.  Run: python -m streamlit run honeyscope/dashboard.py"""
import html
import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import plotly.express as px  # noqa: E402
import streamlit as st  # noqa: E402
import streamlit.components.v1 as components  # noqa: E402

from honeyscope import __version__  # noqa: E402
from honeyscope.checks import doctor, selftest  # noqa: E402
from honeyscope.config import dataset  # noqa: E402
from honeyscope.etl import LOG_GLOB  # noqa: E402
from honeyscope.mitre_rules import TECH_NAMES  # noqa: E402
from honeyscope.store import connect, has_rows, ingest  # noqa: E402
from honeyscope.synthetic import generate_demo_logs  # noqa: E402

st.set_page_config(page_title="Honeyscope", layout="wide", initial_sidebar_state="collapsed")
ss = st.session_state
ss.setdefault("page", "Home")
ss.setdefault("theme", "Dark")
PAGES = ["Home", "Results", "Campaigns", "Payloads", "Tests", "Settings"]
ACCENT, ALERT, GRID = "#F5A524", "#E5484D", "#2A323C"
real, demo = dataset("real"), dataset("demo")


@st.cache_resource
def asset(name: str) -> str:
    return (Path(__file__).parent / "assets" / name).read_text(encoding="utf-8")


def goto(page: str) -> None:
    ss["page"] = page


def set_theme() -> None:
    ss["theme"] = ss["theme_w"]


st.markdown(f"<style>{asset('ui.css')}</style>", unsafe_allow_html=True)
if ss.theme == "Light":  # the dark UI is inverted for light mode, so every native widget, chart and table follows
    st.markdown("<style>.stApp{filter:invert(1) hue-rotate(180deg)}</style>", unsafe_allow_html=True)
st.markdown(f'<div id="hs-state" data-page="{ss.page}" data-theme="{ss.theme.lower()}"></div>', unsafe_allow_html=True)
with st.container(key="hid"):  # hidden buttons: the jelly navigation bar clicks these
    for p in PAGES:
        st.button(p, key=f"nav_{p.lower()}", on_click=goto, args=(p,))
components.html("<script>" + asset("pixels.js") + asset("jelly.js") + asset("boot.js") + "</script>", height=0)


# ---------- small UI helpers ----------
def pill(ds) -> str:
    return '<span class="pill">Demo &middot; synthetic data</span>' if ds.synthetic else '<span class="pill live">Live &middot; read-only</span>'


def head(title: str, sub: str, ds=None) -> None:
    st.markdown(f'<div class="eyebrow">Honeyscope</div><div class="title">{title}</div><div class="sub">{sub}</div>{pill(ds) if ds else ""}', unsafe_allow_html=True)


def section(title: str, note: str = "") -> None:
    st.markdown(f'<div class="sec"><b>{title}</b><span>{note}</span></div>', unsafe_allow_html=True)


def about(title: str, body: str) -> None:
    with st.expander(f"About {title}"):
        st.markdown(body)


def cards(items: list) -> None:
    st.markdown('<div class="cards">' + "".join(f'<div class="card"><div class="n">{n}</div><h4>{t}</h4><p>{d}</p></div>' for n, t, d in items) + "</div>", unsafe_allow_html=True)


def rows(items: list, ok_word="PASS", bad_word="FAIL") -> str:
    return "".join(f'<div class="row"><span class="tag {"ok" if r["ok"] else "bad"}">{ok_word if r["ok"] else bad_word}</span><div><b>{html.escape(r["check"])}</b><br>'
                   f'<span>{html.escape(str(r["detail"]))}</span></div></div>' for r in items)


def plot(fig, height: int = 300) -> None:
    fig.update_layout(height=height, margin=dict(l=0, r=0, t=8, b=0), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font=dict(color="#C9CED6"),
                      legend_title_text="", legend=dict(orientation="h", y=1.12, x=0), xaxis=dict(gridcolor=GRID, title=None), yaxis=dict(gridcolor=GRID, title=None))
    st.plotly_chart(fig, use_container_width=True)


def foot() -> None:
    st.markdown(f'<div class="foot">Honeyscope {__version__}. Raw honeypot logs are read-only to Honeyscope; source IPs appear only as keyed pseudonyms.</div>', unsafe_allow_html=True)


# ---------- data access ----------
@st.cache_data(ttl=30, show_spinner=False)
def q(name: str, mtime: float, sql: str, params: tuple = ()):
    con = connect(dataset(name))
    try:
        return con.execute(sql, list(params)).df()
    finally:
        con.close()


def start(title: str, sub: str):
    """Page header + dataset/date filter bar. Returns (dataset, run, sessions-subquery, params, days)."""
    top = st.container()
    names = [d.name for d in (real, demo) if d.db.exists()]
    if not names:
        with top:
            head(title, sub)
        st.warning("No data yet. Open **Settings** and generate demo data, or ingest real logs with `honeyscope ingest`.")
        foot()
        st.stop()
    with st.container(border=True):
        a, b = st.columns([1.2, 2])
        cur = ss.get("ds", names[0])
        name = a.radio("Dataset", names, index=names.index(cur) if cur in names else 0, format_func={"real": "Live data", "demo": "Demo (synthetic)"}.get, horizontal=True)
        ds, ss["ds"] = dataset(name), name

        def run(sql, params=()):
            return q(ds.name, ds.db.stat().st_mtime, sql, tuple(params))
        con = connect(ds)
        empty = not has_rows(con, "sessions")
        con.close()
        with top:
            head(title, sub, ds)
        if empty:
            st.info("This database has no sessions yet. Once the honeypot receives connections, run `honeyscope ingest` (the worker does this automatically).")
            st.stop()
        bnd = run("SELECT MIN(start_time) lo, MAX(start_time) hi FROM sessions").iloc[0]
        lo, hi = bnd.lo.date(), bnd.hi.date()
        prev = ss.get("rng") if ss.get("rng_ds") == name else None
        rng = b.date_input("Date range (UTC)", prev if prev and lo <= prev[0] and prev[1] <= hi else (lo, hi), min_value=lo, max_value=hi)
        ss["rng"], ss["rng_ds"] = (tuple(rng) if len(rng) == 2 else (rng[0], rng[0])), name
    start_t = datetime.combine(ss["rng"][0], datetime.min.time())
    return ds, run, "(SELECT * FROM sessions WHERE start_time >= ? AND start_time < ?)", (start_t, datetime.combine(ss["rng"][1], datetime.min.time()) + timedelta(days=1)), (ss["rng"][1] - ss["rng"][0]).days


# ---------- pages ----------
def home():
    st.markdown('<div class="eyebrow">Attack telemetry</div><div class="hero">Honeyscope</div><div class="lede">A honeypot is a decoy server that looks easy to break into. '
                'Honeyscope records what attackers do to it and turns the raw logs into something you can read: who connected, what they typed, which playbook they followed, '
                'and what they tried to drop on the machine.</div>', unsafe_allow_html=True)
    c1, c2, _ = st.columns([1, 1, 4])
    c1.button("Open results", type="primary", on_click=goto, args=("Results",), key="cta_results")
    c2.button("Run self-test", on_click=goto, args=("Tests",), key="cta_tests")
    section("How it works", "four steps from raw logs to insight")
    cards([("01", "Capture", "A Cowrie honeypot pretends to be a weak SSH server and logs every login attempt, command, and file the attacker touches."),
           ("02", "Analyze", "Honeyscope groups sessions that follow the same playbook into campaigns and maps their commands to MITRE ATT&CK techniques."),
           ("03", "Protect", "IP addresses become keyed pseudonyms and unusual usernames or passwords are redacted, so results are safe to share."),
           ("04", "Explore", "Use the pages above to see the overall picture, drill into campaigns, inspect captured payloads, and verify the pipeline works.")])
    section("Where to go", "the navigation bar at the top")
    cards([("RESULTS", "Overview", "Headline numbers, activity over time, techniques, source networks, and the most-tried credentials."),
           ("CAMPAIGNS", "Playbooks", "Groups of attacks that follow the same script, with the exact command sequence each one ran."),
           ("PAYLOADS", "Captured files", "Hashes of files attackers tried to download or upload. They are never executed."),
           ("TESTS", "Verification", "A self-test that proves the analysis, privacy protections, and safety checks work, plus an environment check."),
           ("SETTINGS", "Preferences", "Turn the animated background on or off, regenerate demo data, and see where your data lives.")])
    section("Data status")
    for ds in (real, demo):
        if ds.db.exists():
            r = q(ds.name, ds.db.stat().st_mtime, "SELECT COUNT(*) n, MAX(start_time) last FROM sessions").iloc[0]
            st.markdown(f'{pill(ds)} &nbsp; **{int(r.n):,}** sessions, latest {r["last"]:%Y-%m-%d %H:%M} UTC' if int(r.n) else f"{pill(ds)} &nbsp; database exists but has no sessions yet", unsafe_allow_html=True)
        else:
            st.markdown(f"**{'Live' if ds.name == 'real' else 'Demo'} data**: not created yet" + ((" (log files found: run `honeyscope ingest`)" if ds.raw.is_dir() and any(ds.raw.glob(LOG_GLOB))
                        else " (no honeypot logs yet: see docs/REAL_DATA.md)") if ds.name == "real" else " (open Settings to generate it)"))
    about("the terms used here", "- **Honeypot**: a decoy system that attracts attackers so their behavior can be studied safely.\n- **Session**: one connection to the honeypot, from first packet to disconnect.\n"
          "- **Campaign**: sessions that ran a similar sequence of commands, usually the same bot or toolkit.\n- **MITRE ATT&CK**: a public catalog of attacker techniques with IDs such as T1105.\n"
          "- **Pseudonym**: a keyed code standing in for an IP address; it is stable, but cannot be reversed without a secret key.\n- **Payload**: a file an attacker tried to download or upload (shown only as a hash).")
    about("this project", "Demo data is **synthetic**: it uses reserved documentation IP ranges, so no real host is portrayed as an attacker. Live data comes from your own honeypot and is never modified by this app.")
    foot()


def results():
    ds, run, S, P, days = start("Results", "What happened on the honeypot in the selected period.")
    k = run(f"SELECT COUNT(*) n, COUNT(DISTINCT ip_pseudonym) ips, SUM(CASE WHEN login_success THEN 1 ELSE 0 END) ok, SUM(CASE WHEN commands_count > 0 THEN 1 ELSE 0 END) cmd, "
            f"COUNT(DISTINCT CASE WHEN campaign_kind='campaign' THEN campaign_cluster_id END) camp FROM {S}", P).iloc[0]
    cols = st.columns(5)
    for col, (label, val) in zip(cols, [("Sessions", k.n), ("Unique sources", k.ips), ("Logged in", k.ok), ("Ran commands", k.cmd), ("Campaigns", k.camp)]):
        col.metric(label, f"{int(val) if val == val else 0:,}")  # NaN (no rows in range) shows as 0
    about("these numbers", "- **Sessions**: connections to the honeypot.\n- **Unique sources**: distinct pseudonymized addresses.\n- **Logged in**: sessions where a password was accepted. The honeypot accepts many on purpose, to keep attackers talking.\n"
          "- **Ran commands**: attackers who got a shell and typed something.\n- **Campaigns**: groups of sessions that followed a similar playbook.")
    unit = "day" if days > 14 else "hour"
    section("Activity over time", f"sessions per {unit}")
    tl = run(f"SELECT date_trunc('{unit}', start_time) AS t, COUNT(*) sessions, SUM(CASE WHEN login_success THEN 1 ELSE 0 END) logged_in FROM {S} GROUP BY 1 ORDER BY 1", P)
    plot(px.bar(tl, x="t", y=["sessions", "logged_in"], barmode="overlay", color_discrete_sequence=[ACCENT, ALERT]), 280)
    about("this chart", "Each bar is the number of connections in that period (amber). The red part is how many of them got a login. Sudden spikes usually mean an automated sweep of many addresses, "
          "and a steady background rate is normal internet noise.")
    section("What attackers did", "sessions by outcome")
    kinds = run(f"SELECT campaign_kind AS kind, COUNT(*) sessions FROM {S} GROUP BY 1 ORDER BY 2 DESC", P)
    kinds["outcome"] = kinds["kind"].map({"scan": "Connected and left", "brute_force": "Guessed passwords, never got in", "idle_login": "Logged in, did nothing", "campaign": "Logged in and ran commands"})
    plot(px.bar(kinds, x="sessions", y="outcome", orientation="h", color_discrete_sequence=[ACCENT]), 220)
    about("this chart", "How far each attacker got. Most internet traffic is automated and stops early: it connects and leaves, or guesses passwords and gives up. "
          "Only the last bar is an attacker who got a shell and ran a script, and those are the sessions grouped into campaigns.")
    left, right = st.columns(2)
    with left:
        section("MITRE ATT&CK techniques", "commands observed")
        m = run(f"SELECT UNNEST(mitre_techniques) tid, COUNT(*) hits FROM commands WHERE session_id IN (SELECT session_id FROM {S}) GROUP BY 1 ORDER BY 2", P)
        if m.empty:
            st.caption("No commands in this range.")
        else:
            m["label"] = m["tid"].map(lambda x: TECH_NAMES.get(x, x))
            plot(px.bar(m, x="hits", y="label", orientation="h", color_discrete_sequence=[ACCENT]), 340)
        about("this chart", "ATT&CK is a public catalog of attacker techniques. Each bar counts commands that match a technique by simple pattern rules, so treat it as a guide, not proof. "
              "T1059.004 (Unix shell) appears for any command, so it is always the tallest.")
    with right:
        section("Top source networks", "by sessions")
        st.dataframe(run(f"SELECT as_org AS network, country_code AS country, COUNT(*) sessions, SUM(login_attempts) login_tries FROM {S} GROUP BY 1,2 ORDER BY 3 DESC LIMIT 10", P), hide_index=True, use_container_width=True)
        about("this table", "Which organizations' networks the traffic came from, and how many password guesses they made. Many sources are hijacked devices, so a network is a clue, not an identity.")
    section("Most-tried credentials", "only well-known defaults are shown in clear text")
    st.dataframe(run(f"SELECT username_display AS username, password_display AS password, COUNT(*) attempts FROM auth_events WHERE session_id IN (SELECT session_id FROM {S}) "
                     "GROUP BY 1,2 ORDER BY 3 DESC LIMIT 10", P), hide_index=True, use_container_width=True)
    about("this table", "Username and password pairs attackers tried most. Default pairs such as root/admin are shown as-is; anything else appears as `<redacted:LENGTH>` because it could be a real person's secret.")
    section("Attacker tooling", "SSH client software reported by the attacker")
    st.dataframe(run(f"SELECT client_version AS client, COUNT(*) sessions, COUNT(DISTINCT ip_pseudonym) sources FROM {S} WHERE client_version IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 10", P),
                 hide_index=True, use_container_width=True)
    about("this table", "The software each attacker's SSH client says it is (for example a scripting library such as paramiko or Go's SSH package). Attackers can fake this string, "
          "but a very common unusual client usually points to one toolkit.")
    foot()


def campaigns():
    ds, run, S, P, _ = start("Campaigns", "Attackers who ran the same playbook, grouped together.")
    camp = run(f"SELECT campaign_cluster_id AS campaign, COUNT(*) sessions, COUNT(DISTINCT ip_pseudonym) sources, MIN(start_time) first_seen, MAX(start_time) last_seen "
               f"FROM {S} WHERE campaign_kind='campaign' GROUP BY 1 ORDER BY 2 DESC", P)
    section("Campaign list", "most active first")
    if camp.empty:
        st.caption("No campaigns in this range.")
    else:
        st.dataframe(camp, hide_index=True, use_container_width=True)
    about("campaigns", "A campaign is a set of sessions whose commands are similar (60% overlap or more after removing details such as IPs, URLs, and temporary file names). "
          "One campaign usually means one bot or toolkit. **Sources** is how many different addresses ran it; many sources with one playbook suggests a botnet.")
    if not camp.empty:
        pick = st.selectbox("Inspect a campaign", camp["campaign"].tolist())
        section("Command sequence", pick)
        st.dataframe(run(f"SELECT c.cmd_index AS step, ANY_VALUE(c.normalized_cmd) AS command, ANY_VALUE(c.mitre_techniques) AS techniques, COUNT(*) seen "
                         f"FROM commands c JOIN {S} s ON c.session_id = s.session_id WHERE s.campaign_cluster_id = ? GROUP BY c.cmd_index, c.normalized_cmd ORDER BY 1, 4 DESC", P + (pick,)),
                     hide_index=True, use_container_width=True)
        about("the command sequence", "The steps this campaign ran, in order. Placeholders replace details that change between attacks: `<URL>`, `<IP>`, `<N>` (a number), `<KEY>`. "
              "**Seen** is how many sessions ran that exact step; a variant that fewer sessions ran shows up as an extra row. **Techniques** lists the ATT&CK IDs matched.")
    foot()


def payloads():
    ds, run, S, P, _ = start("Payloads", "Files attackers tried to download or upload.")
    art = run(f"SELECT shasum, url_domain, direction, COUNT(*) times_seen FROM artifacts WHERE session_id IN (SELECT session_id FROM {S}) AND shasum <> '' GROUP BY 1,2,3 ORDER BY 4 DESC", P)
    section("Captured payloads", "hashes only, never executed")
    if art.empty:
        st.caption("No payloads captured in this range.")
    else:
        art["virustotal"] = art["shasum"].map(lambda h: f"https://www.virustotal.com/gui/file/{h}")
        st.dataframe(art, column_config={"virustotal": st.column_config.LinkColumn("VirusTotal", display_text="open")}, hide_index=True, use_container_width=True)
    about("this table", "A **hash** is a fingerprint of a file: the same file always has the same hash, so you can look it up on VirusTotal without having the file. "
          "**Domain** is where the attacker told the honeypot to fetch it from (IP addresses are shown as given). Honeyscope never opens or runs these files.")
    section("Tunnel attempts", "attackers trying to use the honeypot as a proxy")
    tun = run(f"SELECT dst_port AS port, COUNT(*) attempts FROM tunnels WHERE session_id IN (SELECT session_id FROM {S}) GROUP BY 1 ORDER BY 2 DESC LIMIT 10", P)
    st.caption("No tunnel attempts in this range.") if tun.empty else st.dataframe(tun, hide_index=True, use_container_width=True)
    about("tunnel attempts", "Some attackers log in and ask the server to open a connection to somewhere else (SSH port forwarding), hoping to hide their own traffic. "
          "The honeypot refuses, but records the destination port (25 is mail, 443 is web, 3306 is a database). Destination addresses are not displayed because they belong to third parties.")
    foot()


def tests():
    head("Tests", "Check that Honeyscope does what it claims to do.")
    section("Self-test", "uses synthetic data only; never touches your real logs")
    if st.button("Run self-test", type="primary"):
        with st.spinner("Running checks..."):
            ss["selftest"] = selftest()
    res = ss.get("selftest")
    if res:
        n = sum(r["ok"] for r in res)
        st.markdown(f'<div class="verdict {"" if n == len(res) else "bad"}">{n} of {len(res)} checks passed</div>{rows(res)}', unsafe_allow_html=True)
    else:
        st.caption("Not run yet. It takes about a second.")
    about("the self-test", "It generates synthetic attacks with a known answer, runs the whole pipeline, and checks the results: planted campaigns are recovered, session labels match what happened, "
          "the public export leaks nothing identifying, hostile log lines and oversized input are survived, and the SQL guard blocks anything that could write files or read secrets.")
    section("Environment", "what this machine can do")
    st.markdown(rows(doctor(), "OK", "MISSING"), unsafe_allow_html=True)
    about("the environment check", "Lists the components Honeyscope needs. **MISSING** on `maxminddb` only means offline IP lookups are off; a missing real database just means no real logs were ingested yet.")
    foot()


def settings():
    head("Settings", "Display options and data management.")
    section("Appearance", "applies to every page")
    st.radio("Theme", ["Dark", "Light"], index=["Dark", "Light"].index(ss.theme), horizontal=True, key="theme_w", on_change=set_theme)
    st.caption("Move your cursor over the page: pixels in the background light up around it.")
    section("Demo data", "synthetic and safe to regenerate; real data is never touched")
    n = st.slider("Sessions to generate", 100, 2000, 300, 50)
    if st.button("Regenerate demo data"):
        with st.spinner("Generating and analyzing..."):
            generate_demo_logs(demo.raw / "cowrie.json", n, 7)
            info = ingest(demo)
            st.cache_data.clear()
        st.success(f"Demo data ready: {info['sessions']} sessions, {info['campaigns']} campaigns.")
    section("Data locations", "read-only information")
    st.dataframe([{"dataset": d.name, "raw logs (input)": str(d.raw), "database (output)": str(d.db), "database exists": d.db.exists()} for d in (real, demo)], hide_index=True, use_container_width=True)
    about("data and privacy", "Raw logs are only ever read. Source IPs are replaced by keyed pseudonyms, and unusual usernames and passwords are redacted in everything this dashboard shows. "
          "Nothing leaves your machine: there are no IP lookups, analytics, or accounts.")
    section("About")
    st.markdown(f"Honeyscope **{__version__}**, MIT licensed. The page navigation bar is adapted from the open-source [React Bits](https://reactbits.dev) JellyRadio component; "
                "check its license before commercial use. The cursor-reactive pixel background is part of this project.")
    foot()


{"Home": home, "Results": results, "Campaigns": campaigns, "Payloads": payloads, "Tests": tests, "Settings": settings}[ss.page]()
