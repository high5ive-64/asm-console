#!/usr/bin/env python3
"""Export a frozen, redacted snapshot of one completed scan for the public/offline demo.

Runs the real result handlers (via an in-process TestClient) so the snapshot is byte-for-byte
what the app serves, then redacts it:
  - emails and IPs (v4/v6) -> email-NN / ip-NN   (blanket, consistent aliases)
  - host names -> asset-NN                         (blanket EXCEPT standards/reference domains,
                                                     so MITRE/CWE/OWASP/NVD/EPSS/KEV links still work)
The snapshot is consumed by frontend/src/main-demo.tsx (GitHub Pages) and the in-app /demo tab.

Run it where the backend dependencies are installed (e.g. inside the app image):
    python tools/export_demo_snapshot.py --scan <id> --out frontend/src/demo_snapshot.json
--scan defaults to the most recent completed scan. Then rebuild the static demo:
    cd frontend && npm run build:demo
"""
from __future__ import annotations
import argparse, json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", default=None, help="scan id (default: latest completed)")
    ap.add_argument("--out", default="frontend/src/demo_snapshot.json")
    args = ap.parse_args()

    # the backend tests' in-process ASGI client: no httpx dependency (starlette's TestClient needs httpx2)
    sys.path.insert(0, os.path.join(ROOT, "backend", "tests"))
    from asgi_client import Client
    from asm.app import create_app
    from asm.db import DB
    from asm.security import create_session, SESSION_COOKIE
    from asm import config as cfgmod
    from asm.redaction import DEMO, Redactor
    from asm.stages import registry

    cfg = cfgmod.load()
    db = DB(cfg.db_path)
    sid_row = args.scan
    if not sid_row:
        row = db.one("SELECT id FROM scans WHERE status='completed' ORDER BY rowid DESC")
        if not row:
            print("no completed scan found", file=sys.stderr)
            return 2
        sid_row = row["id"]
    meta_row = db.one("SELECT root_domain FROM scans WHERE id = ?", sid_row)
    if not meta_row:
        print(f"scan {sid_row} not found", file=sys.stderr)
        return 2
    root = meta_row["root_domain"]
    red = Redactor(DEMO, root=root)

    app = create_app(cfg, check_tools=False)
    sess, _ = create_session(db, 12)
    db.close()

    snap = {"scanId": sid_row, "root": "asset-01", "endpoints": {}}
    c = Client(app)
    try:
        c.cookies[SESSION_COOKIE] = sess

        def g(ep):
            r = c.get(f"/api/scans/{sid_row}{ep}")
            if r.status_code != 200:
                raise SystemExit(f"{ep} -> {r.status_code} {r.text[:200]}")
            return r.json()

        # the same list the snapshot adapter (frontend/src/api.ts) accepts: export exactly what the UI may ask for
        paths = json.load(open(os.path.join(ROOT, "frontend", "src", "demo_paths.json")))
        snap["meta"] = red.walk(g(""))
        for ep in paths["scan"]:
            if ep:
                snap["endpoints"][ep] = red.walk(g(ep))
        for a in g("/assets").get("assets", []):
            h = a.get("host")
            for ep in paths["per_asset"] if h else []:
                snap["endpoints"][ep.replace("{host}", red.host(h))] = red.walk(g(ep.replace("{host}", h)))
        for f in g("/findings").get("findings", []):
            for ep in paths["per_finding"]:
                snap["endpoints"][ep.replace("{id}", str(f["id"]))] = red.walk(g(ep.replace("{id}", str(f["id"]))))
        pv = g("/report/preview?kind=master")
        for k in [x["kind"] for x in pv.get("kinds", [])] or ["master"]:
            for ep in paths["per_report_kind"]:
                snap["endpoints"][ep.replace("{kind}", k)] = red.walk(g(ep.replace("{kind}", k)))

        # Copy-for-AI export: the real endpoint, redacted with the SAME alias map, stored as
        # reusable pieces (body per detail/format + the shared preamble) so the offline demo can
        # honour the Markdown/JSON, Full/Core and preamble toggles without a backend.
        def gexp(detail, fmt, pre):
            r = c.get(f"/api/scans/{sid_row}/ai-export?format={fmt}&detail={detail}&redact=0&preamble={pre}")
            if r.status_code != 200:
                raise SystemExit(f"ai-export {detail}/{fmt} -> {r.status_code} {r.text[:200]}")
            return red.text(r.json()["content"])
        for detail in ("full", "core"):
            for fmt in ("md", "json"):
                snap["endpoints"][f"/ai-export:{detail}:{fmt}"] = gexp(detail, fmt, 0)
        full_md_pre = gexp("full", "md", 1)
        body = snap["endpoints"]["/ai-export:full:md"]
        snap["endpoints"]["/ai-export:preamble"] = (
            full_md_pre[: len(full_md_pre) - len(body)] if full_md_pre.endswith(body) else full_md_pre
        )
    finally:
        c.close()

    # Synthetic trend history: the public snapshot ships a single scan, so a real /series
    # call would return one point. This redaction-safe history (counts + dates only, no hosts)
    # is hand-built to land exactly on this scan's overview numbers so the trend chart reads true.
    snap["endpoints"]["/series"] = {"root_domain": "asset-01", "series": [
        {"id": "s1", "finished_at": "2026-10-13T09:12:00+00:00", "rag": "red", "severity": {"critical": 3, "high": 20, "medium": 140, "low": 90}, "high_critical": 23, "medium": 140, "low": 90, "hosts_in_scope": 11},
        {"id": "s2", "finished_at": "2026-10-20T09:30:00+00:00", "rag": "red", "severity": {"critical": 3, "high": 18, "medium": 133, "low": 86}, "high_critical": 21, "medium": 133, "low": 86, "hosts_in_scope": 12},
        {"id": "s3", "finished_at": "2026-10-28T09:05:00+00:00", "rag": "red", "severity": {"critical": 2, "high": 17, "medium": 126, "low": 80}, "high_critical": 19, "medium": 126, "low": 80, "hosts_in_scope": 12},
        {"id": "s4", "finished_at": "2026-11-05T10:00:00+00:00", "rag": "red", "severity": {"critical": 2, "high": 16, "medium": 121, "low": 78}, "high_critical": 18, "medium": 121, "low": 78, "hosts_in_scope": 12},
        {"id": "s5", "finished_at": "2026-11-14T09:45:00+00:00", "rag": "red", "severity": {"critical": 2, "high": 14, "medium": 115, "low": 75}, "high_critical": 16, "medium": 115, "low": 75, "hosts_in_scope": 13},
        {"id": "s6", "finished_at": "2026-11-22T16:14:31+00:00", "rag": "red", "severity": {"critical": 2, "high": 15, "medium": 118, "low": 76}, "high_critical": 17, "medium": 118, "low": 76, "hosts_in_scope": 13},
        {"id": "s7", "finished_at": "2026-11-24T20:54:37+00:00", "rag": "red", "severity": {"critical": 2, "high": 12, "medium": 110, "low": 73}, "high_critical": 14, "medium": 110, "low": 73, "hosts_in_scope": 13},
    ]}

    # the stage registry (GET /api/stages): tool labels, stage switches; holds no scan data
    snap["stages"] = registry()

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(snap, fh, separators=(",", ":"), ensure_ascii=False)
    print(f"wrote {args.out}: {len(snap['endpoints'])} endpoints, "
          f"{sum(1 for p in red.mapping if p.startswith('asset-'))} hosts / "
          f"{sum(1 for p in red.mapping if p.startswith('ip-'))} ips / "
          f"{sum(1 for p in red.mapping if p.startswith('email-'))} emails redacted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
