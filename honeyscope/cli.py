"""honeyscope command line. Commands that print data accept --json (stable output for scripts and AI agents)."""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import time
from datetime import date
from pathlib import Path

from . import __version__
from .config import dataset
from .etl import SCHEMA, build_tables, iter_events
from .export import export_public
from .report import build_report
from .synthetic import generate_demo_logs


def _tables(ds):
    return build_tables(iter_events(ds.raw) if ds.raw.exists() else [])


def _have(mod: str) -> bool:
    return importlib.util.find_spec(mod) is not None


def _out(obj, as_json: bool, text: str = "") -> None:
    print(json.dumps(obj, indent=2, default=str) if as_json else (text or json.dumps(obj, default=str)))


def _summary(ds, t) -> dict:
    s = t["sessions"]
    return {"dataset": ds.name, "raw": str(ds.raw), "sessions": len(s), "unique_sources": int(s["ip_pseudonym"].nunique()),
            "commands": len(t["commands"]), "artifacts": len(t["artifacts"]), "campaigns": int(s.loc[s["campaign_kind"] == "campaign", "campaign_cluster_id"].nunique())}


def _ingest(ds) -> dict:
    t = _tables(ds)
    info = _summary(ds, t)
    if _have("duckdb"):
        from .store import write_tables
        write_tables(ds, t)
        info["db"] = str(ds.db)
    else:
        info["db"] = None
        info["note"] = "duckdb not installed: tables built but not saved (pip install 'honeyscope[store]')"
    return info


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="honeyscope", description="Analytics and open data for honeypot attacks")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add(name, help_, dataset_default="real", json_flag=True):
        p = sub.add_parser(name, help=help_)
        p.add_argument("--dataset", choices=["real", "demo"], default=dataset_default)
        if json_flag:
            p.add_argument("--json", action="store_true", help="machine-readable output")
        return p

    d = add("demo", "generate SYNTHETIC logs and build the demo dataset", "demo")
    d.add_argument("--sessions", type=int, default=300)
    d.add_argument("--seed", type=int, default=7)
    add("ingest", "parse raw Cowrie logs (read-only) into DuckDB + parquet")
    w = add("watch", "re-ingest every N seconds (used by the worker container)", json_flag=False)
    w.add_argument("--interval", type=int, default=300)
    r = add("report", "write a Markdown report", json_flag=False)
    r.add_argument("--out", default=None)
    e = add("export-public", "write a sanitized CSV export + data card", json_flag=False)
    e.add_argument("--out-dir", default=None)
    q = add("query", "run a read-only SELECT against the dataset")
    q.add_argument("sql")
    add("doctor", "check the environment")
    a = ap.parse_args(argv)
    ds = dataset(a.dataset)

    if a.cmd == "demo":
        n = generate_demo_logs(ds.raw / "cowrie.json", a.sessions, a.seed)
        info = _ingest(ds) | {"synthetic_events": n}
        _out(info, a.json, f"Generated {n} SYNTHETIC events -> {ds.raw}\n{json.dumps(info, indent=2)}")
    elif a.cmd == "ingest":
        if not ds.raw.exists():
            print(f"No logs at {ds.raw}. Start the honeypot or set HONEYSCOPE_RAW_DIR.", file=sys.stderr)
            return 1
        info = _ingest(ds)
        _out(info, a.json, json.dumps(info, indent=2))
    elif a.cmd == "watch":
        while True:
            try:
                print(json.dumps(_ingest(ds)), flush=True)
            except Exception as exc:  # keep the worker alive
                print(f"ingest failed: {exc}", file=sys.stderr, flush=True)
            time.sleep(a.interval)
    elif a.cmd == "report":
        out = Path(a.out or f"reports/{ds.name}-{date.today():%Y-%m-%d}.md")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(build_report(_tables(ds), ds.synthetic), encoding="utf-8")
        print(f"Wrote {out}")
    elif a.cmd == "export-public":
        out = Path(a.out_dir or f"data/public/{ds.name}")
        files = export_public(_tables(ds), out, ds.synthetic)
        print("Wrote:\n" + "\n".join(f"  {f}" for f in files))
    elif a.cmd == "query":
        from .store import safe_query
        df = safe_query(ds, a.sql)
        print(df.to_json(orient="records", date_format="iso", indent=2) if a.json else df.to_string(index=False))
    elif a.cmd == "doctor":
        checks = [{"check": "python>=3.10", "ok": sys.version_info >= (3, 10), "detail": sys.version.split()[0]}]
        for mod, why in [("duckdb", "storage + dashboard"), ("pyarrow", "parquet export"), ("streamlit", "dashboard"), ("plotly", "dashboard charts"), ("maxminddb", "offline GeoIP (optional)")]:
            checks.append({"check": mod, "ok": _have(mod), "detail": why})
        checks.append({"check": f"raw logs ({ds.name})", "ok": ds.raw.exists(), "detail": str(ds.raw)})
        checks.append({"check": f"database ({ds.name})", "ok": ds.db.exists(), "detail": str(ds.db)})
        _out(checks, a.json, "\n".join(f"[{'ok' if c['ok'] else '!!'}] {c['check']}: {c['detail']}" for c in checks))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
