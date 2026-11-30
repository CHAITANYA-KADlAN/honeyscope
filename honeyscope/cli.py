"""honeyscope command line. Output is JSON where it is data (stable for scripts and AI agents)."""
from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import replace
from datetime import date
from pathlib import Path

from . import __version__
from .checks import doctor, selftest
from .config import dataset
from .etl import build_tables, iter_events
from .export import export_public
from .report import build_report
from .store import ingest, safe_query
from .synthetic import generate_demo_logs

COMMANDS = {"demo": "generate SYNTHETIC logs and build the demo dataset", "ingest": "parse raw Cowrie logs (read-only) into DuckDB + parquet",
            "watch": "re-ingest every N seconds (worker container)", "report": "write a Markdown report", "export-public": "write a sanitized CSV export + data card",
            "query": "run one read-only SELECT", "doctor": "check the environment", "selftest": "run the end-to-end self-test on synthetic data"}
EXTRA = {"demo": {"--sessions": dict(type=int, default=300), "--seed": dict(type=int, default=7)}, "watch": {"--interval": dict(type=int, default=300)},
         "report": {"--out": {}}, "export-public": {"--out-dir": {}}}


def _tables(ds):
    return build_tables(iter_events(ds.raw) if ds.raw.exists() else [])


def _show(rows, as_json) -> int:
    print(json.dumps(rows, indent=2) if as_json else "\n".join(f"[{'ok' if r['ok'] else '!!'}] {r['check']}: {r['detail']}" for r in rows))
    return 0 if as_json or all(r["ok"] for r in rows) else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="honeyscope", description="Analytics and open data for honeypot attacks")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, help_ in COMMANDS.items():
        p = sub.add_parser(name, help=help_)
        p.add_argument("--dataset", choices=["real", "demo"], default="demo" if name == "demo" else "real")
        p.add_argument("--json", action="store_true", help="machine-readable output")
        if name != "demo":
            p.add_argument("--raw", help="read honeypot logs from this folder or file instead of the default data/raw")
        for flag, kw in EXTRA.get(name, {}).items():
            p.add_argument(flag, **kw)
        if name == "query":
            p.add_argument("sql")
    a = ap.parse_args(argv)
    ds = dataset(a.dataset)
    if getattr(a, "raw", None):
        ds = replace(ds, raw=Path(a.raw))

    if a.cmd == "demo":
        generate_demo_logs(ds.raw / "cowrie.json", a.sessions, a.seed)
        print(json.dumps(ingest(ds) | {"synthetic": True}, indent=2))
    elif a.cmd == "ingest":
        if not ds.raw.exists():
            print(f"No logs at {ds.raw}. Start the honeypot or set HONEYSCOPE_RAW_DIR.", file=sys.stderr)
            return 1
        print(json.dumps(ingest(ds), indent=2))
    elif a.cmd == "watch":
        while True:
            try:
                print(json.dumps(ingest(ds)), flush=True)
            except Exception as exc:  # noqa: BLE001  keep the worker alive
                print(f"ingest failed: {exc}", file=sys.stderr, flush=True)
            time.sleep(a.interval)
    elif a.cmd == "report":
        out = Path(a.out or f"reports/{ds.name}-{date.today():%Y-%m-%d}.md")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(build_report(_tables(ds), ds.synthetic), encoding="utf-8")
        print(f"Wrote {out}")
    elif a.cmd == "export-public":
        print("Wrote:\n" + "\n".join(f"  {f}" for f in export_public(_tables(ds), a.out_dir or f"data/public/{ds.name}", ds.synthetic)))
    elif a.cmd == "query":
        df = safe_query(ds, a.sql)
        print(df.to_json(orient="records", date_format="iso", indent=2) if a.json else df.to_string(index=False))
    elif a.cmd == "doctor":
        _show(doctor(), a.json)
    else:
        return _show(selftest(), a.json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
