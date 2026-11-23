"""Cowrie JSON logs -> five clean tables. Pure pandas: no database needed (see store.py for DuckDB)."""
from __future__ import annotations

import gzip
import json
from datetime import datetime, timezone
from pathlib import Path
from collections.abc import Iterable, Iterator
from urllib.parse import urlparse

import pandas as pd

from .cluster import cluster_sessions
from .config import salt as _salt
from .geo import GeoResolver
from .mitre_rules import analyze_command
from .privacy import keyed, redact_password

SCHEMA = {
    "sessions": [("session_id", "VARCHAR"), ("start_time", "TIMESTAMP"), ("end_time", "TIMESTAMP"), ("duration_sec", "DOUBLE"),
                 ("src_ip", "VARCHAR"), ("ip_pseudonym", "VARCHAR"), ("src_port", "BIGINT"), ("dst_port", "BIGINT"), ("protocol", "VARCHAR"),
                 ("client_version", "VARCHAR"), ("hassh", "VARCHAR"), ("asn", "BIGINT"), ("as_org", "VARCHAR"), ("country_code", "VARCHAR"),
                 ("login_attempts", "BIGINT"), ("login_success", "BOOLEAN"), ("commands_count", "BIGINT"), ("artifacts_count", "BIGINT"),
                 ("campaign_cluster_id", "VARCHAR"), ("campaign_kind", "VARCHAR")],
    "auth_events": [("event_time", "TIMESTAMP"), ("session_id", "VARCHAR"), ("success", "BOOLEAN"), ("username", "VARCHAR"),
                    ("password_hmac", "VARCHAR"), ("password_display", "VARCHAR"), ("mitre_technique_id", "VARCHAR")],
    "commands": [("event_time", "TIMESTAMP"), ("session_id", "VARCHAR"), ("cmd_index", "BIGINT"), ("raw_input", "VARCHAR"),
                 ("normalized_cmd", "VARCHAR"), ("subcommands", "VARCHAR[]"), ("mitre_tactics", "VARCHAR[]"), ("mitre_techniques", "VARCHAR[]")],
    "artifacts": [("event_time", "TIMESTAMP"), ("session_id", "VARCHAR"), ("direction", "VARCHAR"), ("shasum", "VARCHAR"), ("url", "VARCHAR"),
                  ("url_domain", "VARCHAR"), ("file_size_bytes", "BIGINT")],
    "tunnels": [("event_time", "TIMESTAMP"), ("session_id", "VARCHAR"), ("dst_ip", "VARCHAR"), ("dst_port", "BIGINT")],
}


def iter_events(path) -> Iterator[dict]:
    """Stream events from a file, or from every cowrie.json* file (rotated and .gz included) in a directory."""
    p = Path(path)
    files = sorted(p.glob("cowrie.json*")) if p.is_dir() else [p]
    for f in files:
        opener = gzip.open if f.suffix == ".gz" else open
        with opener(f, "rt", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        continue


def _t(ts: str) -> datetime | None:
    try:
        d = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _frame(rows: list, table: str) -> pd.DataFrame:
    cols = [c for c, _ in SCHEMA[table]]
    df = pd.DataFrame(rows, columns=cols)
    for c, typ in SCHEMA[table]:
        if typ == "TIMESTAMP":
            df[c] = pd.to_datetime(df[c], utc=True).dt.tz_convert(None)
        elif typ == "BIGINT":
            df[c] = pd.to_numeric(df[c], errors="coerce").astype("Int64")
        elif typ == "DOUBLE":
            df[c] = pd.to_numeric(df[c], errors="coerce").astype(float)
        elif typ == "BOOLEAN":
            df[c] = df[c].fillna(False).astype(bool)
    return df


def build_tables(events: Iterable, geo: GeoResolver | None = None, key: bytes | None = None) -> dict:
    key, geo = key or _salt(), geo or GeoResolver()
    sess, seqs, auth, cmds, arts, tuns = {}, {}, [], [], [], []
    for ev in events:
        sid, t, eid = ev.get("session"), _t(ev.get("timestamp", "")), ev.get("eventid", "")
        if not sid or t is None:
            continue
        s = sess.get(sid)
        if s is None:
            s = sess[sid] = dict.fromkeys([c for c, _ in SCHEMA["sessions"]])
            s.update(session_id=sid, start_time=t, end_time=t, login_attempts=0, login_success=False, commands_count=0, artifacts_count=0)
            seqs[sid] = []
        s["start_time"], s["end_time"] = min(s["start_time"], t), max(s["end_time"], t)
        for k in ("src_ip", "src_port", "dst_port", "protocol", "asn", "as_org", "country_code"):
            if s[k] is None and ev.get(k) is not None:
                s[k] = ev[k]
        if eid == "cowrie.client.version":
            s["client_version"] = ev.get("version")
        elif eid == "cowrie.client.kex":
            s["hassh"] = ev.get("hassh")
        elif eid in ("cowrie.login.failed", "cowrie.login.success"):
            ok = eid.endswith("success")
            s["login_attempts"] += 1
            s["login_success"] = s["login_success"] or ok
            h, shown = redact_password(ev.get("password", ""), key)
            auth.append({"event_time": t, "session_id": sid, "success": ok, "username": ev.get("username", ""), "password_hmac": h,
                         "password_display": shown, "mitre_technique_id": "T1078" if ok else "T1110.001"})
        elif eid == "cowrie.command.input":
            s["commands_count"] += 1
            raw = ev.get("input", "")
            a = analyze_command(raw)
            seqs[sid].append(a["normalized_cmd"])
            cmds.append({"event_time": t, "session_id": sid, "cmd_index": s["commands_count"], "raw_input": raw, **a})
        elif eid in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            s["artifacts_count"] += 1
            url = ev.get("url") or ""
            arts.append({"event_time": t, "session_id": sid, "direction": "download" if eid.endswith("download") else "upload",
                         "shasum": ev.get("shasum") or "", "url": url, "url_domain": (urlparse(url).hostname or "unknown") if url else "n/a",
                         "file_size_bytes": ev.get("size") or 0})
        elif eid == "cowrie.direct-tcpip.request":
            tuns.append({"event_time": t, "session_id": sid, "dst_ip": ev.get("dst_ip"), "dst_port": ev.get("dst_port")})
        elif eid == "cowrie.session.closed":
            s["duration_sec"] = ev.get("duration")

    clusters = cluster_sessions(seqs)
    for sid, s in sess.items():
        ip = s["src_ip"] or "0.0.0.0"
        s["ip_pseudonym"] = keyed(ip, key, 12)
        if not s["as_org"]:
            s["asn"], s["as_org"], s["country_code"] = geo.lookup(ip)
        if s["duration_sec"] is None:
            s["duration_sec"] = (s["end_time"] - s["start_time"]).total_seconds()
        if sid in clusters:
            s["campaign_cluster_id"], s["campaign_kind"] = clusters[sid], "campaign"
        elif s["login_success"]:
            s["campaign_cluster_id"], s["campaign_kind"] = "LOGIN-NO-ACTIVITY", "idle_login"
        elif s["login_attempts"]:
            s["campaign_cluster_id"], s["campaign_kind"] = "BRUTE-ONLY", "brute_force"
        else:
            s["campaign_cluster_id"], s["campaign_kind"] = "SCAN-ONLY", "scan"
    rows = {"sessions": list(sess.values()), "auth_events": auth, "commands": cmds, "artifacts": arts, "tunnels": tuns}
    return {name: _frame(r, name) for name, r in rows.items()}
