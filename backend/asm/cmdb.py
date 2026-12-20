"""CMDB details from a sync (#36): who owns a host, which team supports it and how critical it is.

A sync stores what the CMDB says in cmdb_entries, then fills the latest scan's triage owner, team and criticality
for the hosts it matched, only where they are empty: an analyst's own entry always wins, as it does when triage
carries to the next scan (#135). Criticality feeds the risk score through triage, as when it is set by hand.
Every completed scan applies the stored details the same way, after carry-forward.
"""
from __future__ import annotations

import json
import re

from .db import DB, now

# ServiceNow business criticality ("1 - most critical" … "4 - not critical") onto the console's three levels
_SN_LEVEL = {"1": "crown_jewel", "2": "standard", "3": "standard", "4": "low"}
LATEST_SCANS = ("SELECT id FROM scans WHERE rowid IN "
                "(SELECT MAX(rowid) FROM scans WHERE status IN ('completed', 'completed_with_errors') GROUP BY root_domain)")


def criticality_from(raw: str | None) -> str | None:
    m = re.match(r"\s*([1-4])\b", raw or "")
    return _SN_LEVEL[m.group(1)] if m else None


def targets(db: DB) -> tuple[list[str], dict[str, set[str]]]:
    """The hosts of each target's latest completed scan, and which of them each IP belongs to."""
    hosts: set[str] = set()
    by_ip: dict[str, set[str]] = {}
    for sid in [r["id"] for r in db.all(LATEST_SCANS)]:
        for a in db.all("SELECT host, ips FROM assets WHERE scan_id = ?", sid):
            hosts.add(a["host"].lower())
            for ip in json.loads(a["ips"] or "[]"):
                by_ip.setdefault(ip, set()).add(a["host"].lower())
    return sorted(hosts), by_ip


def match(records: list[dict], hosts: list[str], by_ip: dict[str, set[str]]) -> dict[str, dict]:
    """host -> {owner, team, criticality}. A CI matched by FQDN or name beats one matched only by IP; a CI
    that says nothing (no owner, team or criticality) matches nothing."""
    known = set(hosts)
    out: dict[str, dict] = {}
    by_name: set[str] = set()
    for r in records:
        detail = {"owner": r.get("owner"), "team": r.get("team"), "criticality": criticality_from(r.get("criticality"))}
        if not any(detail.values()):
            continue
        named = {n.lower() for n in (r.get("fqdn"), r.get("name")) if n} & known
        for h in named - by_name:          # the first CI naming a host wins
            out[h] = detail
            by_name.add(h)
        for h in by_ip.get(r.get("ip") or "", set()) - named:
            out.setdefault(h, detail)
    return out


def link_rows(records: list[dict], relations: list[dict], hosts: list[str]) -> list[tuple[str, str, str, str | None]]:
    """Declared links (host, relation, target, note) from CMDB relationships. Only a CI matched to a host by its FQDN or name
    counts (an IP match could be a shared load balancer). A parent depends on its child, so the child is used by the parent;
    the note keeps ServiceNow's own wording ("Runs on", "Runs") from the relationship type "Runs on::Runs"."""
    known = set(hosts)
    owner: dict[str, set[str]] = {}
    for r in records:
        named = {n.lower() for n in (r.get("fqdn"), r.get("name")) if n} & known
        for key in (r.get("name"), r.get("fqdn")):
            if key and named:
                owner.setdefault(key.lower(), set()).update(named)
    out: list[tuple[str, str, str, str | None]] = []
    for rel in relations:
        up, _, down = (rel.get("type") or "").partition("::")
        for h in sorted(owner.get(rel["parent"].lower(), ())):
            out.append((h, "depends_on", rel["child"], up or None))
        for h in sorted(owner.get(rel["child"].lower(), ())):
            out.append((h, "used_by", rel["parent"], down or None))
    return out


def store(db: DB, matched: dict[str, dict]) -> None:
    """Record each matched host as a known asset with what the CMDB says about it (replacing an earlier sync's)."""
    with db.tx():
        for host, d in matched.items():
            db.run("INSERT INTO cmdb_entries (value, kind, imported_at, owner, team, criticality, source) "
                   "VALUES (?, 'host', ?, ?, ?, ?, 'servicenow') ON CONFLICT(value) DO UPDATE SET "
                   "owner = excluded.owner, team = excluded.team, criticality = excluded.criticality, source = 'servicenow', "
                   "imported_at = excluded.imported_at", host, now(), d["owner"], d["team"], d["criticality"])


def apply_to_triage(db: DB, sid: str) -> int:
    """Fill this scan's empty triage owner, team and criticality from the CMDB, and mark those hosts as known.
    Never replaces a value already set. Returns how many hosts gained a value."""
    details = {r["value"]: r for r in db.all("SELECT value, owner, team, criticality FROM cmdb_entries "
                                              "WHERE owner IS NOT NULL OR team IS NOT NULL OR criticality IS NOT NULL")}
    if not details:
        return 0
    changed = 0
    with db.tx():
        for a in db.all("SELECT host, ips FROM assets WHERE scan_id = ?", sid):
            d = details.get(a["host"].lower()) or next((details[ip] for ip in json.loads(a["ips"] or "[]") if ip in details), None)
            if d is None:
                continue
            before = db.one("SELECT owner, team, criticality FROM triage WHERE scan_id = ? AND host = ?", sid, a["host"])
            db.run("INSERT INTO triage (scan_id, host, owner, team, criticality) VALUES (?, ?, ?, ?, ?) "
                   "ON CONFLICT(scan_id, host) DO UPDATE SET owner = COALESCE(triage.owner, excluded.owner), "
                   "team = COALESCE(triage.team, excluded.team), criticality = COALESCE(triage.criticality, excluded.criticality)",
                   sid, a["host"], d["owner"], d["team"], d["criticality"])
            after = db.one("SELECT owner, team, criticality FROM triage WHERE scan_id = ? AND host = ?", sid, a["host"])
            changed += int(before is None or after is None or tuple(before) != tuple(after))
            db.run("UPDATE assets SET in_cmdb = 1 WHERE scan_id = ? AND host = ?", sid, a["host"])
    return changed


def latest_scan_ids(db: DB) -> list[str]:
    return [r["id"] for r in db.all(LATEST_SCANS)]
