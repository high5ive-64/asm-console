"""Hosts found by a re-scan's own discovery, and what a person decided about each (#297).

Nothing here puts a host in a scan by itself: `carry` copies only decided hosts into the next run, and only those its scope covers.
"""
from __future__ import annotations

import json

from .db import DB, now
from .scope import in_scope


def record(db: DB, root: str, scan_id: str, found: dict[str, tuple[str, list[str]]]) -> int:
    """found: host -> (group, reasons). Returns how many weren't on the list yet."""
    new = 0
    with db.tx():
        for host, (grp, reasons) in sorted(found.items()):
            new += db.run("INSERT OR IGNORE INTO new_hosts (root_domain, host, grp, reasons, scan_id, first_seen) VALUES (?, ?, ?, ?, ?, ?)",
                          root, host, grp, json.dumps(reasons), scan_id, now()).rowcount
            db.run("UPDATE new_hosts SET grp = ?, reasons = ? WHERE root_domain = ? AND host = ?", grp, json.dumps(reasons), root, host)
    return new


def listed(db: DB, root: str) -> list[dict]:
    """The target's list, undecided first. A host its newest scan already has a decision for isn't waiting any more."""
    rows = db.all("SELECT host, grp, reasons, scan_id, first_seen, decision FROM new_hosts n WHERE root_domain = ? AND (decision IS NOT NULL OR NOT EXISTS ("
                  "SELECT 1 FROM scope_items s WHERE s.value = n.host AND s.decision != 'suggested' AND s.scan_id = "
                  "(SELECT id FROM scans WHERE root_domain = ? ORDER BY rowid DESC LIMIT 1))) ORDER BY decision IS NOT NULL, first_seen DESC, host", root, root)
    return [{**dict(r), "reasons": json.loads(r["reasons"])} for r in rows]


def decide(db: DB, root: str, host: str, decision: str) -> bool:
    return db.run("UPDATE new_hosts SET decision = ?, decided_at = ? WHERE root_domain = ? AND host = ?", decision, now(), root, host).rowcount == 1


def carry(db: DB, root: str, scan_id: str) -> None:
    """Add the decided hosts to a scan that is being prepared. A row its scope already has wins."""
    items = db.all("SELECT value, kind, decision, third_party FROM scope_items WHERE scan_id = ?", scan_id)
    roots = [root, *(r["value"] for r in items if r["kind"] == "related" and r["decision"] == "included" and not r["third_party"])]
    excluded = [r["value"] for r in items if r["kind"] == "exclusion" or r["decision"] == "excluded"]
    for r in db.all("SELECT * FROM new_hosts WHERE root_domain = ? AND decision IS NOT NULL", root):
        if in_scope([r["host"]], roots, excluded):
            db.run("INSERT OR IGNORE INTO scope_items (scan_id, value, kind, grp, sources, reasons, confidence, decision, decided_at) "
                   "VALUES (?, ?, 'subdomain', ?, '[\"new_hosts\"]', ?, 'high', ?, ?)", scan_id, r["host"], r["grp"], r["reasons"], r["decision"], r["decided_at"])


def forget_if_unused(db: DB, root: str) -> None:
    """The list goes with the target's last scan."""
    db.run("DELETE FROM new_hosts WHERE root_domain = ? AND NOT EXISTS (SELECT 1 FROM scans WHERE root_domain = ?)", root, root)
