import hashlib, json, urllib.request
from pathlib import Path
import duckdb, pandas as pd
from src.mitre_rules import analyze_command, sanitize_pw

RAW_PATH, PQ_DIR = Path("data/raw/cowrie.json"), Path("data/parquet")
DB_PATH = PQ_DIR / "honeyscope.duckdb"

def enrich_ips(ips: list[str]) -> dict[str, dict]:
    geo = {}
    public = [ip for ip in set(ips) if not ip.startswith(("127.", "10.", "192.168.", "172.", "0."))]
    for i in range(0, len(public), 100):
        try:
            req = urllib.request.Request("http://ip-api.com/batch?fields=query,countryCode,as",
                                         data=json.dumps(public[i:i+100]).encode(), headers={"Content-Type": "application/json"})
            for r in json.loads(urllib.request.urlopen(req, timeout=4).read()):
                asn_parts = r.get("as", "").split(" ", 1)
                geo[r["query"]] = {
                    "asn": int(asn_parts[0][2:]) if asn_parts[0].startswith("AS") and asn_parts[0][2:].isdigit() else 0,
                    "as_org": asn_parts[1] if len(asn_parts) > 1 else "Unknown ASN",
                    "cc": r.get("countryCode") or "XX"
                }
        except Exception:
            pass
    return geo

def run_etl(log_path: Path = RAW_PATH) -> None:
    PQ_DIR.mkdir(parents=True, exist_ok=True)
    if not log_path.exists(): return
    sessions, auths, cmds, artifacts, seqs = {}, [], [], [], {}

    for line in log_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip(): continue
        try: ev = json.loads(line)
        except Exception: continue
        sid, ts, eid = ev.get("session"), ev.get("timestamp"), ev.get("eventid", "")
        if not sid: continue

        s = sessions.setdefault(sid, {
            "session_id": sid, "start_time": ts, "end_time": ts, "duration_sec": 0.0,
            "src_ip": ev.get("src_ip", "0.0.0.0"), "src_port": ev.get("src_port", 0), "dst_port": ev.get("dst_port", 2222),
            "protocol": ev.get("protocol", "ssh"), "client_version": None, "hassh": None,
            "asn": ev.get("asn", 0), "as_org": ev.get("as_org"), "country_code": ev.get("country_code"),
            "login_attempts": 0, "login_success": False, "commands_count": 0, "campaign_cluster_id": "SCAN-ONLY"
        })
        seqs.setdefault(sid, [])
        s["end_time"] = ts

        if eid == "cowrie.client.version": s["client_version"] = ev.get("version")
        elif eid == "cowrie.client.kex": s["hassh"] = ev.get("hassh")
        elif eid in ("cowrie.login.failed", "cowrie.login.success"):
            s["login_attempts"] += 1
            ok = eid == "cowrie.login.success"
            s["login_success"] = s["login_success"] or ok
            p_hash, p_red = sanitize_pw(ev.get("password", ""))
            auths.append({"event_time": ts, "session_id": sid, "event_type": eid, "username": ev.get("username", ""),
                          "password_hash": p_hash, "password_redacted": p_red, "mitre_technique_id": "T1078" if ok else "T1110.001"})
        elif eid == "cowrie.command.input":
            s["commands_count"] += 1
            raw = ev.get("input", "")
            p = analyze_command(raw)
            seqs[sid].append(p["normalized_cmd"])
            cmds.append({"event_time": ts, "session_id": sid, "cmd_index": s["commands_count"], "raw_input": raw, **p})
        elif eid == "cowrie.session.file_download":
            url = ev.get("url", "")
            dom = url.split("/")[2] if "://" in url and len(url.split("/")) > 2 else "unknown"
            artifacts.append({"event_time": ts, "session_id": sid, "shasum": ev.get("shasum", ""),
                              "url": url, "url_domain": dom, "file_size_bytes": ev.get("size", 0)})
        elif eid == "cowrie.session.closed": s["duration_sec"] = float(ev.get("duration", 0.0))

    missing_ips = [s["src_ip"] for s in sessions.values() if not s["as_org"]]
    geo_map = enrich_ips(missing_ips) if missing_ips else {}

    for sid, s in sessions.items():
        if not s["as_org"]:
            g = geo_map.get(s["src_ip"], {"asn": 0, "as_org": "Local / Private IP", "cc": "LO"})
            s["asn"], s["as_org"], s["country_code"] = g["asn"], g["as_org"], g["cc"]
        if seqs[sid]: s["campaign_cluster_id"] = "CAMP-" + hashlib.md5(" || ".join(seqs[sid]).encode()).hexdigest()[:8].upper()
        elif s["login_attempts"] > 0: s["campaign_cluster_id"] = "BRUTE-ONLY"

    con = duckdb.connect(str(DB_PATH))
    for name, rows in [("sessions", list(sessions.values())), ("auth_events", auths), ("commands", cmds), ("artifacts", artifacts)]:
        df = pd.DataFrame(rows)
        if not df.empty:
            con.execute(f"CREATE OR REPLACE TABLE {name} AS SELECT * FROM df")
            con.execute(f"COPY {name} TO '{PQ_DIR / f'{name}.parquet'}' (FORMAT PARQUET, COMPRESSION ZSTD)")
    con.close()

if __name__ == "__main__":
    run_etl()
