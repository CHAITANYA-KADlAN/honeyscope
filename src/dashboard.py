from pathlib import Path
import duckdb, plotly.express as px, streamlit as st
from src.etl import DB_PATH, RAW_PATH, PQ_DIR, run_etl
from src.mitre_rules import TECH_NAMES
from scripts.seed_demo_data import generate_demo_logs

st.set_page_config(page_title="Honeyscope | Threat Intel", layout="wide")
st.title("🍯 Honeyscope: What Actually Attacks the Internet")

if not DB_PATH.exists():
    if not RAW_PATH.exists(): generate_demo_logs()
    run_etl()

with st.sidebar:
    st.header("⚙️ Data & Controls")
    up = st.file_uploader("Upload Cowrie JSONL (`cowrie.json`)", type=["json", "jsonl", "log"])
    mode = st.radio("Ingest Mode", ["Append to existing logs", "Replace with uploaded file"])
    if up and st.button("📥 Ingest Uploaded Logs", use_container_width=True):
        RAW_PATH.parent.mkdir(parents=True, exist_ok=True)
        content = up.getvalue().decode("utf-8", errors="ignore")
        with RAW_PATH.open("a" if "Append" in mode else "w", encoding="utf-8") as f:
            f.write(content + ("\n" if not content.endswith("\n") else ""))
        run_etl()
        st.rerun()

    c_btn1, c_btn2 = st.columns(2)
    if c_btn1.button("🔄 Refresh ETL", use_container_width=True): run_etl(); st.rerun()
    if c_btn2.button("🧪 Reset Demo", use_container_width=True): generate_demo_logs(); run_etl(); st.rerun()

    st.divider()
    st.subheader("📦 Export Open Dataset")
    for tbl in ["sessions", "commands", "auth_events", "artifacts"]:
        pq = PQ_DIR / f"{tbl}.parquet"
        if pq.exists():
            st.download_button(f"⬇️ {tbl}.parquet", pq.read_bytes(), file_name=f"{tbl}.parquet", use_container_width=True)

con = duckdb.connect(str(DB_PATH), read_only=True)
kpi = con.execute("""
    SELECT COUNT(*) s, COALESCE(SUM(login_attempts),0) a,
           COALESCE(SUM(CASE WHEN login_success THEN 1 ELSE 0 END),0) b,
           COUNT(DISTINCT campaign_cluster_id) c, COUNT(DISTINCT src_ip) ips
    FROM sessions
""").df().iloc[0]

st.caption(f"Active Dataset: **{int(kpi.s)} sessions** across **{int(kpi.ips)} unique IPs** | Storage: **DuckDB + ZSTD Parquet**")
m1, m2, m3, m4 = st.columns(4)
m1.metric("Total Honeypot Sessions", int(kpi.s))
m2.metric("Brute-Force Attempts", int(kpi.a))
m3.metric("Interactive Breaches", int(kpi.b))
m4.metric("Distinct Attack Campaigns", int(kpi.c))
st.divider()

col1, col2 = st.columns(2)
with col1:
    st.subheader("🎯 MITRE ATT&CK Technique Distribution")
    df_m = con.execute("SELECT UNNEST(mitre_techniques) tid, COUNT(*) hits FROM commands GROUP BY 1 ORDER BY 2 ASC").df()
    if not df_m.empty:
        df_m["label"] = df_m["tid"].map(lambda x: TECH_NAMES.get(x, x))
        st.plotly_chart(px.bar(df_m, x="hits", y="label", orientation="h", color="hits", color_continuous_scale="Reds"), use_container_width=True)

with col2:
    st.subheader("🌐 Top Attacker ASNs & Cloud Providers")
    df_asn = con.execute("SELECT as_org, country_code, COUNT(*) sessions, SUM(login_attempts) login_tries FROM sessions GROUP BY 1,2 ORDER BY 3 DESC LIMIT 10").df()
    st.dataframe(df_asn, use_container_width=True, hide_index=True)

st.subheader("🧬 Clustered Botnet Campaigns & Interactive Drill-Down")
df_camp = con.execute("""
    SELECT s.campaign_cluster_id, COUNT(DISTINCT s.session_id) sessions_count,
           COUNT(DISTINCT s.hassh) unique_hassh, FIRST(c.normalized_cmd) sample_entry_command
    FROM sessions s JOIN commands c ON s.session_id = c.session_id
    WHERE c.cmd_index = 1 GROUP BY 1 ORDER BY 2 DESC
""").df()
st.dataframe(df_camp, use_container_width=True, hide_index=True)

if not df_camp.empty:
    sel_camp = st.selectbox("🔍 Inspect Full Command Sequence & Credentials for Campaign:", df_camp["campaign_cluster_id"].tolist())
    c_seq, c_cred = st.columns([2, 1])
    with c_seq:
        df_seq = con.execute("""
            SELECT c.cmd_index, c.raw_input, c.mitre_techniques
            FROM commands c JOIN sessions s ON c.session_id = s.session_id
            WHERE s.campaign_cluster_id = ? QUALIFY ROW_NUMBER() OVER (PARTITION BY c.cmd_index ORDER BY c.event_time) = 1
            ORDER BY c.cmd_index
        """, [sel_camp]).df()
        df_seq["mitre_url"] = df_seq["mitre_techniques"].apply(lambda t: f"https://attack.mitre.org/techniques/{t[0].replace('.','/')}/" if len(t) else "")
        st.dataframe(df_seq, column_config={"mitre_url": st.column_config.LinkColumn("MITRE Reference", display_text="Open ATT&CK Docs")}, use_container_width=True, hide_index=True)
    with c_cred:
        df_cr = con.execute("""
            SELECT a.username, a.password_redacted, COUNT(*) hits
            FROM auth_events a JOIN sessions s ON a.session_id = s.session_id
            WHERE s.campaign_cluster_id = ? AND a.event_type = 'cowrie.login.success'
            GROUP BY 1,2 ORDER BY 3 DESC LIMIT 5
        """, [sel_camp]).df()
        st.write("**Compromised Credentials Used:**")
        st.dataframe(df_cr, use_container_width=True, hide_index=True)

st.subheader("📦 Captured Payload Hashes (With Live Threat Intel Lookup)")
df_art = con.execute("SELECT shasum, url_domain, file_size_bytes, COUNT(*) times_seen FROM artifacts GROUP BY 1,2,3 ORDER BY 4 DESC").df()
if not df_art.empty:
    df_art["vt_url"] = df_art["shasum"].map(lambda h: f"https://www.virustotal.com/gui/file/{h}")
    df_art["mb_url"] = df_art["shasum"].map(lambda h: f"https://bazaar.abuse.ch/browse.php?search=sha256%3A{h}")
    st.dataframe(df_art, column_config={
        "vt_url": st.column_config.LinkColumn("VirusTotal", display_text="🔍 Check VT"),
        "mb_url": st.column_config.LinkColumn("MalwareBazaar", display_text="🦠 Check Bazaar")
    }, use_container_width=True, hide_index=True)
con.close()
