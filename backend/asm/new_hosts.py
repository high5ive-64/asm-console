"""Hosts found by a re-scan's own discovery, and what a person decided about each (#297).

Nothing here puts a host in a scan by itself: `carry` applies only what a person decided to the next run, within its scope.
"""
from __future__ import annotations

import json

from .db import DB, now
from .scope import in_scope

SOURCE = "new_hosts"          # in scope_items.sources: a decision here added or changed this row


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
    """Apply the decisions to a scan being prepared from an earlier one. Returns the hosts per outcome: added, left out, not added.

    Leaving a host out always holds, for every name under it too. An added host joins only if the scope it joins was set up before the
    decision and no scope set up since leaves it out, its roots cover the host and nothing excludes it. Rows changed here carry SOURCE,
    so a later decision can change them back; an exclusion a person made in the scope never does, and always wins."""
    items = {r["value"]: r for r in db.all("SELECT value, kind, decision, third_party, sources FROM scope_items WHERE scan_id = ?", scan_id)}
    ours = {v for v, r in items.items() if SOURCE in json.loads(r["sources"])}
    roots = [root, *(v for v, r in items.items() if r["kind"] == "related" and r["decision"] == "included" and not r["third_party"])]
    rows = {r["host"]: r for r in db.all("SELECT * FROM new_hosts WHERE root_domain = ? AND decision IS NOT NULL ORDER BY host", root)}
    out = [h for h, r in rows.items() if r["decision"] == "excluded"]
    stop = [*out, *(v for v, r in items.items() if v not in ours and (r["kind"] == "exclusion" or r["decision"] == "excluded"))]
    done: dict[str, list[str]] = {"Added to this scan": [], "Left out of this scan": [], "Not added to this scan": []}

    def put(host: str, decision: str) -> None:
        old = items.get(host)
        if old and old["decision"] == decision:
            return
        r = rows.get(host)
        if old:
            db.run("UPDATE scope_items SET decision = ?, sources = ?, grp = COALESCE(?, grp), kind = CASE WHEN ? THEN 'subdomain' ELSE kind END WHERE scan_id = ? AND value = ?",
                   decision, json.dumps(sorted({*json.loads(old["sources"]), SOURCE})), r["grp"] if r else None, r is not None, scan_id, host)
        elif r:
            db.run("INSERT INTO scope_items (scan_id, value, kind, grp, sources, reasons, confidence, decision, decided_at) VALUES (?, ?, 'subdomain', ?, ?, ?, 'high', ?, ?)",
                   scan_id, host, r["grp"], json.dumps([SOURCE]), r["reasons"], decision, r["decided_at"])
        done["Added to this scan" if decision == "included" else "Left out of this scan"].append(host)

    for host in out:
        put(host, "excluded")
    for host, r in rows.items():
        if r["decision"] == "excluded" or (host in items and items[host]["decision"] == "included"):
            continue
        refused = db.one("SELECT 1 FROM scope_items i JOIN scans s ON s.id = i.scan_id WHERE s.root_domain = ? AND s.created_at > ? AND i.value = ? "
                         "AND i.decision != 'included' AND i.sources NOT LIKE ?", root, r["decided_at"], host, f'%"{SOURCE}"%')
        if r["decided_at"] >= source_created and not refused and in_scope([host], roots, stop) and (host not in items or host in ours):
            put(host, "included")
        else:
            done["Not added to this scan"].append(host)
    # snapshot_scope takes out only exact names, so the ones under a host left out go too, and come back when it does
    for v, r in items.items():
        if v in rows or r["kind"] == "exclusion":
            continue
        if r["decision"] == "included" and in_scope([v], out):
            put(v, "excluded")
        elif r["decision"] == "excluded" and v in ours and in_scope([v], [*roots, *([v] if r["kind"] == "related" else [])], stop):
            put(v, "included")
    return done


def forget_if_unused(db: DB, root: str) -> None:
    """The list goes with the target's last scan."""
    db.run("DELETE FROM new_hosts WHERE root_domain = ? AND NOT EXISTS (SELECT 1 FROM scans WHERE root_domain = ?)", root, root)
