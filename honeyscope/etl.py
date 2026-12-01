"""Cowrie JSON logs -> five clean tables. Pure pandas (no database). Treats every log field as untrusted input."""
from __future__ import annotations

import gzip
import json
import re
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd

from .cluster import cluster_sessions
from .config import salt as _salt
from .geo import GeoResolver
from .mitre_rules import analyze_command
from .privacy import COMMON_PASSWORDS, COMMON_USERS, keyed, show

T, S, BI, D, B, L = "TIMESTAMP", "VARCHAR", "BIGINT", "DOUBLE", "BOOLEAN", "VARCHAR[]"
SCHEMA = {
    "sessions": [("session_id", S), ("start_time", T), ("end_time", T), ("duration_sec", D), ("src_ip", S), ("ip_pseudonym", S), ("src_port", BI), ("dst_port", BI),
                 ("protocol", S), ("client_version", S), ("hassh", S), ("asn", BI), ("as_org", S), ("country_code", S), ("login_attempts", BI), ("login_success", B),
                 ("commands_count", BI), ("artifacts_count", BI), ("campaign_cluster_id", S), ("campaign_kind", S)],
    "auth_events": [("event_time", T), ("session_id", S), ("success", B), ("username", S), ("username_display", S), ("password_hmac", S), ("password_display", S),
                    ("mitre_technique_id", S)],
    "commands": [("event_time", T), ("session_id", S), ("cmd_index", BI), ("raw_input", S), ("normalized_cmd", S), ("subcommands", L), ("mitre_tactics", L), ("mitre_techniques", L)],
    "artifacts": [("event_time", T), ("session_id", S), ("direction", S), ("shasum", S), ("url", S), ("url_domain", S), ("file_size_bytes", BI)],
    "tunnels": [("event_time", T), ("session_id", S), ("dst_ip", S), ("dst_port", BI)],
}
_SHA = re.compile(r"[0-9a-fA-F]{32,64}")
LOG_GLOB = "*cowrie*.json*"  # cowrie.json, rotated cowrie.json.2026-11-20, .gz, or copies such as honeypot1-cowrie.json


def iter_events(path) -> Iterator[dict]:
    """Stream events from a file or every cowrie.json* file (rotated and .gz included). Malformed lines are skipped."""
    p = Path(path)
    for f in sorted(p.glob(LOG_GLOB)) if p.is_dir() else [p]:
        with (gzip.open if f.suffix == ".gz" else open)(f, "rt", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(ev, dict):
                    yield ev


def _t(ts) -> datetime | None:
    try:
        d = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _s(v, n: int = 256) -> str:
    return "" if v is None else str(v)[:n]


def _frame(rows: list, table: str) -> pd.DataFrame:
    df = pd.DataFrame(rows, columns=[c for c, _ in SCHEMA[table]])
    conv = {T: lambda c: pd.to_datetime(c, utc=True).dt.tz_convert(None), BI: lambda c: pd.to_numeric(c, errors="coerce").astype("Int64"),
            D: lambda c: pd.to_numeric(c, errors="coerce").astype(float), B: lambda c: c.fillna(False).astype(bool)}
    for c, typ in SCHEMA[table]:
        if typ in conv:
            df[c] = conv[typ](df[c])
    return df


def build_tables(events: Iterable, geo: GeoResolver | None = None, key: bytes | None = None) -> dict:
    key, geo = key or _salt(), geo or GeoResolver()
    sess, seqs, auth, cmds, arts, tuns = {}, {}, [], [], [], []
    for ev in events:
        sid, t, eid = ev.get("session"), _t(ev.get("timestamp", "")), _s(ev.get("eventid"))
        if not isinstance(sid, str) or not sid or t is None:
            continue
        s = sess.get(sid)
        if s is None:
            s = sess[sid] = dict.fromkeys([c for c, _ in SCHEMA["sessions"]])
            s.update(session_id=sid[:64], start_time=t, end_time=t, login_attempts=0, login_success=False, commands_count=0, artifacts_count=0)
            seqs[sid] = []
        s["start_time"], s["end_time"] = min(s["start_time"], t), max(s["end_time"], t)
        for k in ("src_ip", "src_port", "dst_port", "protocol", "asn", "as_org", "country_code"):
            if s[k] is None and ev.get(k) is not None:
                s[k] = _s(ev[k], 64) if k in ("src_ip", "protocol", "as_org", "country_code") else ev[k]
        if eid == "cowrie.client.version":
            s["client_version"] = _s(ev.get("version"), 120)
        elif eid == "cowrie.client.kex":
            s["hassh"] = _s(ev.get("hassh"), 64)
        elif eid in ("cowrie.login.failed", "cowrie.login.success"):
            ok, user, pw = eid.endswith("success"), _s(ev.get("username"), 64), _s(ev.get("password"), 128)
            s["login_attempts"] += 1
            s["login_success"] = s["login_success"] or ok
            auth.append({"event_time": t, "session_id": sid, "success": ok, "username": user, "username_display": show(user, COMMON_USERS), "password_hmac": keyed(pw, key),
                         "password_display": show(pw, COMMON_PASSWORDS), "mitre_technique_id": "T1078" if ok else "T1110.001"})
        elif eid == "cowrie.command.input":
            s["commands_count"] += 1
            raw = _s(ev.get("input"), 2000)
            a = analyze_command(raw)
            seqs[sid].append(a["normalized_cmd"])
            cmds.append({"event_time": t, "session_id": sid, "cmd_index": s["commands_count"], "raw_input": raw, **a})
        elif eid in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            s["artifacts_count"] += 1
            url, sha = _s(ev.get("url"), 500), ev.get("shasum")
            arts.append({"event_time": t, "session_id": sid, "direction": "download" if eid.endswith("download") else "upload",
                         "shasum": sha if isinstance(sha, str) and _SHA.fullmatch(sha) else "", "url": url,
                         "url_domain": (urlparse(url).hostname or "unknown") if url else "n/a", "file_size_bytes": ev.get("size") or 0})
        elif eid == "cowrie.direct-tcpip.request":
            tuns.append({"event_time": t, "session_id": sid, "dst_ip": _s(ev.get("dst_ip"), 64), "dst_port": ev.get("dst_port")})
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
        kind = "campaign" if sid in clusters else "idle_login" if s["login_success"] else "brute_force" if s["login_attempts"] else "scan"
        s["campaign_kind"] = kind
        s["campaign_cluster_id"] = clusters.get(sid) or {"idle_login": "LOGIN-NO-ACTIVITY", "brute_force": "BRUTE-ONLY", "scan": "SCAN-ONLY"}[kind]
    rows = {"sessions": list(sess.values()), "auth_events": auth, "commands": cmds, "artifacts": arts, "tunnels": tuns}
    return {name: _frame(r, name) for name, r in rows.items()}
