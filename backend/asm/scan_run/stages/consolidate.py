"""Consolidate: roll up assets and findings into the scan metrics snapshot."""
from __future__ import annotations

import json

from ..context import Ctx
from ...db import now


async def st_consolidate(c: Ctx) -> dict:
    db = c.db()
    try:
        cmdb = {r["value"] for r in db.all("SELECT value FROM cmdb_entries")}
        with db.tx():
            for r in db.all("SELECT host, ips FROM assets WHERE scan_id = ?", c.scan_id):
                known = r["host"] in cmdb or any(ip in cmdb for ip in json.loads(r["ips"]))
                db.run("UPDATE assets SET in_cmdb = ? WHERE scan_id = ? AND host = ?", int(known), c.scan_id, r["host"])
            # every in-scope host is an asset, even if no stage touched it
            for h in c.light_hosts + c.dns_hosts:
                if not db.one("SELECT 1 FROM assets WHERE scan_id = ? AND host = ?", c.scan_id, h):
                    db.run("INSERT INTO assets (scan_id, host, in_cmdb, third_party) VALUES (?, ?, ?, ?)",
                           c.scan_id, h, int(h in cmdb), int(h in c.dns_hosts))
        assets = db.all("SELECT * FROM assets WHERE scan_id = ?", c.scan_id)
        f = db.all("SELECT area, severity, COUNT(*) AS n FROM findings WHERE scan_id = ? GROUP BY area, severity", c.scan_id)
        stages = {r["stage_key"]: r["status"] for r in db.all("SELECT stage_key, status FROM stages WHERE scan_id = ?", c.scan_id)}
        ips = {ip for a in assets if not a["cdn"] for ip in json.loads(a["ips"])}   # CDN edge IPs aren't yours
        by_area: dict[str, dict[str, int]] = {}
        for r in f:
            by_area.setdefault(r["area"], {})[r["severity"]] = r["n"]
        metrics = {
            "scan_id": c.scan_id, "generated_at": now(), "stages": stages,
            "surface": {
                "root_domains": len(c.roots), "hosts_in_scope": len(c.light_hosts) + len(c.dns_hosts),
                "third_party_hosted": len(c.dns_hosts), "not_in_cmdb": sum(1 for a in assets if not a["in_cmdb"]),
                "public_ips": len(ips), "live_web_hosts": sum(1 for a in assets if a["is_live"]),
            },
            "findings": by_area,
            "findings_total": {s: sum(a.get(s, 0) for a in by_area.values()) for s in ("critical", "high", "medium", "low", "info")},
        }
        db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, ?) ON CONFLICT(scan_id) DO UPDATE SET metrics = excluded.metrics",
               c.scan_id, json.dumps(metrics))
    finally:
        db.close()
    c.file("summary/metrics.json").write_text(json.dumps(metrics, indent=2))
    return metrics["surface"] | {"findings": sum(metrics["findings_total"].values())}
