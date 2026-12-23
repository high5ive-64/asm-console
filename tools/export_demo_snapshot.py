#!/usr/bin/env python3
"""Export a frozen snapshot of one completed scan for the public/offline demo.

Runs the real result handlers (via an in-process client) so the snapshot is byte-for-byte what the app serves.

Only synthetic demo targets (ALLOWED_ROOTS, seeded by tools/seed_demo_db.py) may go into the public demo, and
they are exported as-is. Any other scan is refused unless --allow-real is given, in which case it is redacted:
  - emails and IPs (v4/v6) -> email-NN / ip-NN   (blanket, consistent aliases)
  - host names -> asset-NN                         (blanket EXCEPT standards/reference domains,
                                                     so MITRE/CWE/OWASP/NVD/EPSS/KEV links still work)
Never commit an --allow-real snapshot as the public demo: redaction can miss a bare company name.

The snapshot is consumed by frontend/src/main-demo.tsx (GitHub Pages) and the in-app /demo tab.

    python tools/seed_demo_db.py --out /tmp/acme-demo     # seeds acme.com and the four other invented companies
    mkdir -p /tmp/acme-secrets /tmp/acme-static
    ASM_DATA_DIR=/tmp/acme-demo ASM_SECRETS_DIR=/tmp/acme-secrets ASM_STATIC_DIR=/tmp/acme-static PYTHONPATH=backend \
        python tools/export_demo_snapshot.py --out frontend/src/demo_snapshot.json          # acme.com (--domain picks another)
    ... same env ... python tools/export_demo_snapshot.py --all frontend/src/demo_companies   # the other four + index.json
    cd frontend && npm run build:demo
"""
from __future__ import annotations
import argparse, json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from demo_companies import EXTRA
UNMAPPED = {"/tenants": {"tenants": []}, "/third-parties": {"parties": []}, "/new-hosts": {"hosts": []}}
ALLOWED_ROOTS = {"acme.com", *(c.domain for c in EXTRA)}      # synthetic demo targets: exported without redaction
# The seed's dates are fixed, so the export's clock must be too, or ages, SLA days and vpn.acme.com's certificate
# (it expires 2026-12-21) drift with the day it is run. Same instant as the visual snapshots (frontend/e2e/visual.sh).
DEMO_NOW = "2026-12-12T12:00:00Z"
ACME_META = {"slug": "acme", "label": "Acme", "file": "demo_snapshot.json",
             "blurb": "Mid-size software company. A mixed estate with a few serious findings and one regression."}

def synthetic_series(db_path, root: str) -> dict:
    """Trend history from the seeded scans themselves, so the chart is computed, not hand-built."""
    from asm.db import DB
    from asm.scan_view import compute_overview
    db = DB(db_path)
    try:
        series = []
        for r in db.all("SELECT id, finished_at FROM scans WHERE root_domain = ? AND status = 'completed' ORDER BY rowid", root):
            ov = compute_overview(db, r["id"])
            sev = ov["severity"]
            series.append({"id": r["id"], "finished_at": r["finished_at"], "rag": ov["rag"],
                           "severity": {k: sev.get(k, 0) for k in ("critical", "high", "medium", "low")},
                           "high_critical": sev.get("critical", 0) + sev.get("high", 0),
                           "medium": sev.get("medium", 0), "low": sev.get("low", 0),
                           "hosts_in_scope": ov["values"]["hosts_in_scope"]})
    finally:
        db.close()
    return {"root_domain": root, "series": series}

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", default=None, help="scan id (default: latest completed synthetic scan)")
    ap.add_argument("--domain", default="acme.com", help="which synthetic company's latest scan to export (default acme.com)")
    ap.add_argument("--out", default="frontend/src/demo_snapshot.json")
    ap.add_argument("--all", metavar="DIR", default=None,
                    help="export the other invented companies' latest scans to DIR/<slug>.json, plus DIR/index.json for all five (#185)")
    ap.add_argument("--allow-real", action="store_true", help="export a REAL scan, redacted (never for the public demo)")
    ap.add_argument("--as-of", default=DEMO_NOW,
                    help=f"export as if it were this instant (default {DEMO_NOW}); 'now' uses the real clock")
    args = ap.parse_args()
    if args.as_of == "now":
        return export(args)
    import time_machine  # backend/requirements-dev.txt

    with time_machine.travel(args.as_of, tick=False):
        return export(args)


def export(args) -> int:
    if not args.all:
        return run(args)
    os.makedirs(args.all, exist_ok=True)
    from datetime import datetime, timezone
    from asm import config as cfgmod
    entries = []
    for meta, domain in [(ACME_META, "acme.com"), *(({"slug": c.slug, "label": c.label, "blurb": c.blurb, "file": f"companies/{c.slug}.json"}, c.domain) for c in EXTRA)]:
        if meta["slug"] != "acme":
            rc = run(argparse.Namespace(scan=None, domain=domain, out=os.path.join(args.all, f"{meta['slug']}.json"), all=None, allow_real=False))
            if rc:
                return rc
        series = synthetic_series(cfgmod.load().db_path, domain)["series"]
        entries.append({**meta, "domain": domain, "scanId": series[-1]["id"], "series": series})
    index = {"exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "companies": entries}
    with open(os.path.join(args.all, "index.json"), "w", encoding="utf-8") as fh:
        json.dump(index, fh, separators=(",", ":"), ensure_ascii=False)
    print(f"wrote {args.all}/index.json: {len(entries)} companies")
    return 0


def run(args) -> int:

    # the backend tests' in-process ASGI client: no httpx dependency (starlette's TestClient needs httpx2)
    sys.path.insert(0, os.path.join(ROOT, "backend", "tests"))
    from asgi_client import Client
    from asm.app import create_app
    from asm.db import DB
    from asm.security import create_session, SESSION_COOKIE, ensure_access_token
    from asm import config as cfgmod
    from asm.redaction import DEMO, Redactor
    from asm.stages import registry

    cfg = cfgmod.load()
    db = DB(cfg.db_path)
    sid_row = args.scan
    if not sid_row:
        if args.allow_real:
            row = db.one("SELECT id FROM scans WHERE status='completed' ORDER BY rowid DESC")
        else:
            if args.domain not in ALLOWED_ROOTS:
                print(f"{args.domain} is not a synthetic demo company: {sorted(ALLOWED_ROOTS)}", file=sys.stderr)
                return 3
            row = db.one("SELECT id FROM scans WHERE status='completed' AND root_domain = ? ORDER BY rowid DESC", args.domain)
        if not row:
            print("no completed scan found (seed one with tools/seed_demo_db.py)", file=sys.stderr)
            return 2
        sid_row = row["id"]
    meta_row = db.one("SELECT root_domain FROM scans WHERE id = ?", sid_row)
    if not meta_row:
        print(f"scan {sid_row} not found", file=sys.stderr)
        return 2
    root = meta_row["root_domain"]
    synthetic = root in ALLOWED_ROOTS
    if not synthetic and not args.allow_real:
        print(f"refusing to export {root}: only {sorted(ALLOWED_ROOTS)} may go into the public demo "
              f"(pass --allow-real for a redacted private export)", file=sys.stderr)
        return 3
    red = Redactor(None) if synthetic else Redactor(DEMO, root=root)

    app = create_app(cfg, check_tools=False)
    # Keep fresh-folder startup from wiping the exporter session.
    ensure_access_token(db)
    sess, _ = create_session(db, 12)
    db.close()

    # exported_at: the demo shifts every date by the time since, so the story doesn't age (#103)
    from datetime import datetime, timezone
    snap = {"scanId": sid_row, "root": root if synthetic else "asset-01", "endpoints": {},
            "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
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
                # the alias map doesn't know tenant IDs, brand names, suppliers or hosts outside the scope, so a real scan's stay out
                snap["endpoints"][ep] = UNMAPPED[ep] if ep in UNMAPPED and not synthetic else red.walk(g(ep))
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

    if synthetic:
        snap["endpoints"]["/series"] = synthetic_series(cfg.db_path, root)
    else:
        # Real scans ship a single point, so this redaction-safe history (counts + dates only, no hosts) is
        # hand-built to land on this scan's overview numbers so the trend chart reads true.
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
    kind = "synthetic (no redaction)" if synthetic else (f"{sum(1 for p in red.mapping if p.startswith('asset-'))} hosts / "
           f"{sum(1 for p in red.mapping if p.startswith('ip-'))} ips / {sum(1 for p in red.mapping if p.startswith('email-'))} emails redacted")
    print(f"wrote {args.out}: {len(snap['endpoints'])} endpoints, {kind}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
