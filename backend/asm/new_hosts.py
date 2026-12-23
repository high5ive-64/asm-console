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

    An added host joins a scope set up before that decision, if the scope's roots cover it, the scope doesn't exclude it and nobody has
    excluded it, or a name above it, in any scope of this target since. Leaving a host out holds for every name under it, and is applied
    last so nothing gets past it. Adding the host again brings back the host, not the names that went with it."""
    rows = {r["host"]: r for r in db.all("SELECT * FROM new_hosts WHERE root_domain = ? AND decision IS NOT NULL ORDER BY host", root)}
    out = {h: r["decided_at"] for h, r in rows.items() if r["decision"] == "excluded"}
    items = {r["value"]: r for r in db.all("SELECT value, kind, decision, third_party, sources FROM scope_items WHERE scan_id = ?", scan_id)}
    ours = {v for v, r in items.items() if SOURCE in json.loads(r["sources"])}           # a decision here put the row there or changed it
    roots = [root, *(v for v, r in items.items() if r["kind"] == "related" and r["decision"] == "included" and not r["third_party"])]
    stop = [*out, *(v for v, r in items.items() if v not in ours and (r["kind"] == "exclusion" or r["decision"] == "excluded"))]
    made = db.all("SELECT i.value, i.sources, i.decided_at FROM scope_items i JOIN scans s ON s.id = i.scan_id WHERE s.root_domain = ? "
                  "AND (i.kind = 'exclusion' OR i.decision = 'excluded') AND i.decided_at IS NOT NULL", root)
    done: dict[str, list[str]] = {"Added to this scan": [], "Left out of this scan": [], "Not added to this scan": []}

    for host, r in rows.items():
        old = items.get(host)
        if host in out or (old and old["decision"] == "included" and host not in ours):
            continue
        # a row written below keeps its own decision's time, so only a later exclusion counts; a person's wins a tie
        since = [m["value"] for m in made if m["decided_at"] > r["decided_at"] or (m["decided_at"] == r["decided_at"] and SOURCE not in m["sources"])]
        ok = in_scope([host], roots, stop + since) and (host in ours if old else r["decided_at"] >= source_created)
        if ok and not old:
            db.run("INSERT INTO scope_items (scan_id, value, kind, grp, sources, reasons, confidence, decision, decided_at) VALUES (?, ?, 'subdomain', ?, ?, ?, 'high', 'included', ?)",
                   scan_id, host, r["grp"], json.dumps([SOURCE]), r["reasons"], r["decided_at"])
        elif old and host in ours:
            db.run("UPDATE scope_items SET decision = ?, grp = ?, decided_at = ? WHERE scan_id = ? AND value = ?", "included" if ok else "excluded", r["grp"], r["decided_at"], scan_id, host)
        if not (ok and old and old["decision"] == "included"):
            done["Added to this scan" if ok else "Not added to this scan"].append(host)

    for host, at in out.items():
        if host not in items:
            db.run("INSERT INTO scope_items (scan_id, value, kind, grp, sources, reasons, confidence, decision, decided_at) VALUES (?, ?, 'subdomain', ?, ?, ?, 'high', 'excluded', ?)",
                   scan_id, host, rows[host]["grp"], json.dumps([SOURCE]), rows[host]["reasons"], at)
            done["Left out of this scan"].append(host)
    for r in db.all("SELECT value, sources FROM scope_items WHERE scan_id = ? AND kind != 'exclusion' AND decision != 'excluded'", scan_id):
        above = [at for h, at in out.items() if in_scope([r["value"]], [h])]
        if above:                                 # as a subdomain, because snapshot_scope doesn't list an excluded related domain as an exclusion
            db.run("UPDATE scope_items SET decision = 'excluded', kind = 'subdomain', sources = ?, decided_at = ? WHERE scan_id = ? AND value = ?",
                   json.dumps(sorted({*json.loads(r["sources"]), SOURCE})), max(above), scan_id, r["value"])
            done["Left out of this scan"].append(r["value"])
    return done


def forget_if_unused(db: DB, root: str) -> None:
    """The list goes with the target's last scan."""
    db.run("DELETE FROM new_hosts WHERE root_domain = ? AND NOT EXISTS (SELECT 1 FROM scans WHERE root_domain = ?)", root, root)
