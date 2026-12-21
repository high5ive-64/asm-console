"""When things were first seen and how old they are: first-seen stamping across rescans, the previous scan, and SLA status.
"""
from __future__ import annotations

from .. import findings as fmod
from ..db import DB
from ..findings import CLOSED_STATUSES
from datetime import datetime, UTC
from .grouping import _ident
from ..stages import stage_of_tool


def scan_row(db: DB, sid: str):
    return db.one("SELECT * FROM scans WHERE id = ?", sid)


def previous_scan(db: DB, scan, completed: bool = False) -> str | None:
    # the most recent earlier scan of the same domain that has results (rowid breaks ties within a second);
    # completed: only one that finished, so went through stamp_first_seen and holds what was carried into it
    row = db.one("SELECT s.id FROM scans s JOIN metrics m ON m.scan_id = s.id WHERE s.root_domain = ? "
                 "AND s.rowid < (SELECT rowid FROM scans WHERE id = ?) "
                 + ("AND s.status IN ('completed', 'completed_with_errors') " if completed else "")
                 + "ORDER BY s.rowid DESC LIMIT 1",
                 scan["root_domain"], scan["id"])
    return row["id"] if row else None


# Verdicts a rescan keeps (#88). A false positive is a judgement about the finding itself; a resolve is a claim
# the new scan re-checks, so a resolved finding seen again becomes a regression instead.
CARRIED_STATUSES = ("false_positive",)


def stamp_first_seen(db: DB, scan_id: str) -> None:
    """Set findings.first_seen and assets.first_seen for a just-completed scan: inherit the date from the
    same finding (area + normalised title + host) or host in the previous scan, else this scan's own date.
    Forward-only, so a finding present before this ran keeps whatever the prior scan recorded (or the prior
    scan's date as a floor).

    The previous verdict carries too (#88): a false positive stays one, with its note; a finding that was
    resolved and is seen again is a regression, and stays one while it stays open.

    So does triage (#135), for the hosts this scan still found: decision, note, owner, team, criticality and the
    linked ticket. The ticket's last seen state comes too: the poller acts only on a change, so a ticket already
    closed doesn't re-resolve findings this scan found again, while one closing later resolves them."""
    scan = db.one("SELECT id, root_domain, created_at, finished_at FROM scans WHERE id = ?", scan_id)
    if not scan:
        return
    now_date = scan["finished_at"] or scan["created_at"]
    prev_id = previous_scan(db, scan, completed=True)   # a cancelled scan in between was never stamped: skip it
    prev_f: dict = {}
    prev_a: dict = {}
    if prev_id:
        prev = db.one("SELECT created_at, finished_at FROM scans WHERE id = ?", prev_id)
        prev_date = (prev["finished_at"] or prev["created_at"]) if prev else now_date
        rows = [dict(r) for r in db.all("SELECT area, title, host, first_seen, status, note, status_at, regression, "
                                        "source_tool FROM findings WHERE scan_id = ?", prev_id)]
        # A stage that failed in the previous scan recorded nothing there: take its findings from the last scan where
        # it ran, so a failed stage can't reset first-seen dates (the SLA clock) or drop verdicts.
        # shortcut: looks back one scan per failed stage; walk further if back-to-back failures turn up in practice
        failed = {r["stage_key"] for r in db.all("SELECT stage_key FROM stages WHERE scan_id = ? AND status = 'failed'", prev_id)}
        older = previous_scan(db, {"id": prev_id, "root_domain": scan["root_domain"]}, completed=True) if failed else None
        if older:
            o = db.one("SELECT created_at, finished_at FROM scans WHERE id = ?", older)
            odate = (o["finished_at"] or o["created_at"]) if o else prev_date
            rows += [{**dict(r), "first_seen": r["first_seen"] or odate}
                     for r in db.all("SELECT area, title, host, first_seen, status, note, status_at, regression, source_tool "
                                     "FROM findings WHERE scan_id = ?", older)
                     if (st := stage_of_tool(r["source_tool"])) and st.key in failed]
        for pr in rows:
            k = (pr["area"], _ident(pr["title"]), pr["host"] or "")
            p = {**pr, "first_seen": pr["first_seen"] or prev_date}
            if k in prev_f and prev_f[k]["status"] not in fmod.CLOSED_STATUSES:   # duplicates: an open row's verdict wins
                p = {**prev_f[k], "first_seen": p["first_seen"]}
            prev_f[k] = p
        for r in db.all("SELECT host, first_seen FROM assets WHERE scan_id = ?", prev_id):
            prev_a[r["host"]] = r["first_seen"] or prev_date
    with db.tx():
        for r in db.all("SELECT id, area, title, host FROM findings WHERE scan_id = ?", scan_id):
            hit = prev_f.get((r["area"], _ident(r["title"]), r["host"] or ""))
            db.run("UPDATE findings SET first_seen = ? WHERE id = ?", hit["first_seen"] if hit else now_date, r["id"])
            if not hit:
                continue
            if hit["status"] in CARRIED_STATUSES:
                db.run("UPDATE findings SET status = 'false_positive', note = ?, status_at = ? WHERE id = ?",
                       hit["note"], hit["status_at"], r["id"])
            elif hit["status"] == "resolved" or (hit["regression"] and hit["status"] not in fmod.CLOSED_STATUSES):
                db.run("UPDATE findings SET regression = 1 WHERE id = ?", r["id"])
        for r in db.all("SELECT host FROM assets WHERE scan_id = ?", scan_id):
            db.run("UPDATE assets SET first_seen = ? WHERE scan_id = ? AND host = ?", prev_a.get(r["host"], now_date), scan_id, r["host"])
        if prev_id:   # a decision already made on this scan wins
            db.run("INSERT OR IGNORE INTO triage (scan_id, host, decision, note, decided_at, owner, team, ticket, criticality, ticket_state, actions) "
                   "SELECT ?, host, decision, note, decided_at, owner, team, ticket, criticality, ticket_state, actions FROM triage "
                   "WHERE scan_id = ? AND host IN (SELECT host FROM assets WHERE scan_id = ?)", scan_id, prev_id, scan_id)


def _age_days(iso: str | None) -> int | None:
    if not iso:
        return None
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return max(0, (datetime.now(UTC) - dt).days)


def _sla_days(db: DB) -> dict[str, int]:
    from ..settings_model import Settings
    return Settings.model_validate(db.get_setting("app", {})).sla_days


def _priority_sla(db: DB) -> dict[str, int]:
    from ..settings_model import Settings
    return Settings.model_validate(db.get_setting("app", {})).priority_sla_days


def sla_status(severity: str, first_seen: str | None, status: str | None, sla: dict[str, int]) -> dict:
    """Age against the severity's remediation target (#28). Overdue only past the target day, never for info
    findings, false positives or a finding with no first-seen date. Derived at read time: no stored state."""
    age = _age_days(first_seen)
    target = sla.get(severity)
    overdue = age is not None and target is not None and status not in CLOSED_STATUSES and age > target
    return {"age_days": age, "sla_days": target, "overdue": overdue}
