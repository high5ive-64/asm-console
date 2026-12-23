"""Hosts found by a re-scan's own discovery, and what a person decided about each (#297).

Nothing here puts a host in a scan by itself: `carry` applies only what a person decided to the next run, within its scope.
"""
from __future__ import annotations

import json

from .db import DB, now
from .scope import in_scope

SOURCE = "new_hosts"          # in scope_items.sources: this row came from a decision here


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
    """The target's list, undecided first. A host its newest started scan already has a decision for isn't waiting any more."""
    rows = db.all("SELECT host, grp, reasons, scan_id, first_seen, decision FROM new_hosts n WHERE root_domain = ? AND (decision IS NOT NULL OR NOT EXISTS ("
                  "SELECT 1 FROM scope_items s WHERE s.value = n.host AND s.decision != 'suggested' AND s.scan_id = "
                  "(SELECT id FROM scans WHERE root_domain = ? AND started_at IS NOT NULL ORDER BY rowid DESC LIMIT 1))) ORDER BY decision IS NOT NULL, first_seen DESC, host", root, root)
    return [{**dict(r), "reasons": json.loads(r["reasons"])} for r in rows]


def decide(db: DB, root: str, host: str, decision: str) -> bool:
    return db.run("UPDATE new_hosts SET decision = ?, decided_at = ? WHERE root_domain = ? AND host = ?", decision, now(), root, host).rowcount == 1


def carry(db: DB, root: str, scan_id: str, source_created: str) -> dict[str, list[str]]:
    """Apply the decisions to a scan being prepared from an earlier one. Returns the hosts that changed: {"included": […], "excluded": […]}.

    Leaving a host out always holds, for every name under it too. An added host joins only if the source scan was set up before the
    decision (a later full scan had its own scope confirmed without it), its roots cover the host and nothing excludes it."""
    items = {r["value"]: r for r in db.all("SELECT value, kind, decision, third_party, sources FROM scope_items WHERE scan_id = ?", scan_id)}
    roots = [root, *(r["value"] for r in items.values() if r["kind"] == "related" and r["decision"] == "included" and not r["third_party"])]
    rows = [r for r in db.all("SELECT * FROM new_hosts WHERE root_domain = ? AND decision IS NOT NULL ORDER BY host", root) if in_scope([r["host"]], roots)]
    out = [r["host"] for r in rows if r["decision"] == "excluded"]
    ours = {v for v, r in items.items() if json.loads(r["sources"]) == [SOURCE]}         # put there by an earlier decision, so a new one may change it
    stop = [*out, *(v for v, r in items.items() if v not in ours and (r["kind"] == "exclusion" or r["decision"] == "excluded"))]
    changed: dict[str, list[str]] = {"included": [], "excluded": []}

    def put(r, decision: str) -> None:
        if r["host"] not in items or items[r["host"]]["decision"] != decision:
            changed[decision].append(r["host"])
        db.run("INSERT INTO scope_items (scan_id, value, kind, grp, sources, reasons, confidence, decision, decided_at) "
               "VALUES (?, ?, 'subdomain', ?, ?, ?, 'high', ?, ?) ON CONFLICT(scan_id, value) DO UPDATE SET decision = excluded.decision, decided_at = excluded.decided_at",
               scan_id, r["host"], r["grp"], json.dumps([SOURCE]), r["reasons"], decision, r["decided_at"])

    for r in rows:
        if r["decision"] == "excluded":
            put(r, "excluded")
        elif r["decided_at"] >= source_created and in_scope([r["host"]], roots, stop) and (r["host"] not in items or r["host"] in ours):
            put(r, "included")
    # snapshot_scope takes out only exact names, so the ones under a host left out go too
    for v, r in items.items():
        if r["kind"] == "subdomain" and r["decision"] == "included" and v not in out and in_scope([v], out):
            db.run("UPDATE scope_items SET decision = 'excluded' WHERE scan_id = ? AND value = ?", scan_id, v)
            changed["excluded"].append(v)
    return changed


def forget_if_unused(db: DB, root: str) -> None:
    """The list goes with the target's last scan."""
    db.run("DELETE FROM new_hosts WHERE root_domain = ? AND NOT EXISTS (SELECT 1 FROM scans WHERE root_domain = ?)", root, root)
