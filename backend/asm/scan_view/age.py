"""When things were first seen and how old they are: first-seen stamping across rescans, the previous scan, and SLA status.
"""
from __future__ import annotations

import json

from .. import findings as fmod
from ..db import DB
from collections.abc import Collection, Iterator
from datetime import datetime, UTC
from .grouping import finding_keys
from ..stages import stage_of_finding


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


def _scan_date(db: DB, sid: str) -> str:
    return db.one("SELECT COALESCE(NULLIF(finished_at, ''), created_at) AS d FROM scans WHERE id = ?", sid)["d"]  # type: ignore[index]


def stage_statuses(db: DB, sid: str) -> dict[str, str]:
    return {r["stage_key"]: r["status"] for r in db.all("SELECT stage_key, status FROM stages WHERE scan_id = ?", sid)}


def not_crawled(summary: str | None) -> set[tuple[str, str]]:
    """("zap", host) for each host ZAP left out, from its stage's summary: it can't crawl a private address (#356)."""
    return {("zap", h) for h in json.loads(summary or "{}").get("not_crawled") or []}


def not_asked(summary: str | None) -> set[tuple[str, str]]:
    """("censys", ip) for each of your IPs Censys gave no answer about, from the ports stage's summary (#406)."""
    return {("censys", ip) for ip in json.loads(summary or "{}").get("censys_unasked") or []}


def _source(f) -> str | tuple[str, str] | None:
    """What must have looked for the finding to say it's gone: its stage, or Censys's lookup of that one IP."""
    if f["source_tool"] == "censys":
        return "censys", str(f["evidence_ref"] or "").rpartition(":")[0]
    st = stage_of_finding(f)
    return st.key if st else None


def sources_of(rows) -> set[str | tuple[str, str]]:
    """The sources that must be asked about `rows` (see last_checked)."""
    return {s for f in rows if (s := _source(f))}


def moved_hosts(db: DB, old: str, new: str) -> set[str | tuple[str, str]]:
    """The hosts that went to someone else's servers between two scans: the later one left them out of its checks (#395).
    And (stage, host) for one that only that stage left out, or ("censys", ip)."""
    summary = {r["stage_key"]: r["summary"] for r in db.all("SELECT stage_key, summary FROM stages WHERE scan_id = ? AND stage_key IN ('zap', 'ports')", new)}
    return not_crawled(summary.get("zap")) | not_asked(summary.get("ports")) | {
        r["host"] for r in db.all("SELECT n.host FROM assets n JOIN assets o ON o.host = n.host AND o.scan_id = ? "
                                  "WHERE n.scan_id = ? AND n.third_party = 1 AND o.third_party = 0", old, new)}


def checked(f, statuses: dict[str, str], moved: Collection[str | tuple[str, str]] = ()) -> bool:
    """Whether a scan with these stage statuses looked for finding `f`. If not, its absence from that scan isn't a fix (#327).
    `moved` are the hosts it no longer visited (see moved_hosts): only the DNS and takeover checks still covered them. CVEs, for one,
    come from what a visit found.
    shortcut: judged per stage, so a source or switch turned off inside a stage that ran still counts as checked."""
    st = stage_of_finding(f)
    if st is None:
        return True
    hosts = f["hosts"] or [f["host"]]
    covered = st.key in ("dns", "takeover") or f["source_tool"] == "bbot:baddns" or not set(moved).intersection([*hosts, _source(f), *((st.key, h) for h in hosts)])
    return covered and statuses.get(st.key) == "done"


def last_checked(db: DB, scan, want: set[str | tuple[str, str]], completed: bool = False) -> Iterator[tuple[str, list[dict]]]:
    """(scan id, findings) for the scan before `scan`, then for older ones as long as a source in `want` (see sources_of)
    wasn't asked in a later one: from those, only that source's findings, and none that a later scan also holds, so the latest verdict wins."""
    seen: set = set()
    back, first = previous_scan(db, scan, completed), True
    while back:
        rows = [f for f in fmod.load(db, back) if first or (_source(f) in want and seen.isdisjoint(finding_keys(f)))]
        yield back, rows
        seen.update(k for f in rows for k in finding_keys(f))
        statuses = stage_statuses(db, back)
        ports = db.one("SELECT summary FROM stages WHERE scan_id = ? AND stage_key = 'ports'", back)
        unasked = not_asked(ports["summary"] if ports else None)
        want = {k for k in want if k in unasked or statuses.get("ports" if isinstance(k, tuple) else k) != "done"}
        back, first = previous_scan(db, {"id": back, "root_domain": scan["root_domain"]}, completed) if want else None, False


# Verdicts a rescan keeps (#88). A false positive is a judgement about the finding itself; a resolve is a claim
# the new scan re-checks, so a resolved finding seen again becomes a regression instead.
CARRIED_STATUSES = ("false_positive",)


def stamp_first_seen(db: DB, scan_id: str) -> None:
    """Set findings.first_seen and assets.first_seen for a just-completed scan: inherit the date from the
    same finding (its fingerprint, else area + normalised title + host) or host in the previous scan, else this scan's own date.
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
    prev_fh: dict = {}
    prev_a: dict = {}
    # A stage that didn't finish in the previous scan says nothing about its findings: take them from the last scan where it
    # did, so a skipped or failed stage can't reset first-seen dates (the SLA clock) or drop verdicts.
    want = sources_of(db.all("SELECT source_tool, evidence_file, evidence_ref FROM findings WHERE scan_id = ?", scan_id))
    for back, rows in last_checked(db, scan, want, completed=True):
        date = _scan_date(db, back)
        key_of: dict = {}
        scan_f: dict = {}
        scan_fh: dict = {}
        for f in rows:
            pr = {**f, "first_seen": f["first_seen"] or date}
            ks = finding_keys(pr)
            key_of[pr["id"]] = (ks, pr["first_seen"])
            for k in ks:
                p = pr
                if k in scan_f and scan_f[k]["status"] not in fmod.CLOSED_STATUSES:   # duplicates: an open row's verdict wins
                    p = {**scan_f[k], "first_seen": pr["first_seen"]}
                scan_f[k] = p
        # per host (#264): when each host was first seen with the finding, so a host that joins an old finding starts fresh
        for r in db.all("SELECT finding_id, host, first_seen FROM finding_hosts WHERE finding_id IN (SELECT id FROM findings WHERE scan_id = ?)", back):
            if r["finding_id"] in key_of:
                ks, fs = key_of[r["finding_id"]]
                seen_at = r["first_seen"] or fs
                for k in ks:
                    scan_fh[(k, r["host"])] = min(seen_at, scan_fh.get((k, r["host"]), seen_at))
        prev_f, prev_fh = scan_f | prev_f, scan_fh | prev_fh
    if prev_id:
        for r in db.all("SELECT host, first_seen FROM assets WHERE scan_id = ?", prev_id):
            prev_a[r["host"]] = r["first_seen"] or _scan_date(db, prev_id)
    with db.tx():
        for r in db.all("SELECT id, area, title, host, fingerprint FROM findings WHERE scan_id = ?", scan_id):
            k = next((k for k in finding_keys(r) if k in prev_f), ())   # the fingerprint first, then the old title key
            hit = prev_f.get(k)
            db.run("UPDATE findings SET first_seen = ? WHERE id = ?", hit["first_seen"] if hit else now_date, r["id"])
            for fh in db.all("SELECT host FROM finding_hosts WHERE finding_id = ?", r["id"]):
                db.run("UPDATE finding_hosts SET first_seen = ? WHERE finding_id = ? AND host = ?",
                       prev_fh.get((k, fh["host"]), now_date), r["id"], fh["host"])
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
            # the hosts' SLA clocks carry on (#264); host_work stops one whose host has nothing open any more
            db.run("INSERT OR IGNORE INTO host_clock (scan_id, host, priority, since, start) SELECT ?, host, priority, since, start "
                   "FROM host_clock WHERE scan_id = ?", scan_id, prev_id)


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


def _priority_sla(db: DB) -> dict[str, int]:
    from ..settings_model import Settings
    return Settings.model_validate(db.get_setting("app", {})).priority_sla_days

