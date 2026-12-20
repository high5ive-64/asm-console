"""Declared dependencies per host: what a person, a CSV import or the ServiceNow CMDB says it depends on or is used by.

Kept across scans (a host's name is its key) and never inferred: the scan's own evidence is a separate kind of line on
the Triage page. A target may be a host or any system name ("Payments DB"), so only the host side is checked as a name.
"""
from __future__ import annotations

import csv
import io

from .db import DB, now
from .scope import ScopeError, is_ip, normalise_domain

RELATIONS = ("depends_on", "used_by")
MAX_TARGET, MAX_NOTE, MAX_ROWS = 200, 300, 5000
_ALIASES = {"depends on": "depends_on", "depends_on": "depends_on", "depends": "depends_on", "uses": "depends_on",
            "used by": "used_by", "used_by": "used_by", "usedby": "used_by"}


def clean(host: object, relation: object, target: object, note: object = None) -> tuple[str, str, str, str | None]:
    """The four fields, trimmed and checked. Raises ValueError with a message a person can act on."""
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host is required")
    h = host.strip().lower().rstrip(".")
    if not is_ip(h):
        try:
            h = normalise_domain(h)
        except ScopeError:
            raise ValueError(f"'{host.strip()[:60]}' is not a host name or IP address") from None
    rel = _ALIASES.get(str(relation or "").strip().lower().replace("-", " "))
    if rel is None:
        raise ValueError("relation must be 'depends on' or 'used by'")
    if not isinstance(target, str) or not target.strip():
        raise ValueError("target is required")
    t = " ".join(target.split())
    if len(t) > MAX_TARGET:
        raise ValueError(f"target is longer than {MAX_TARGET} characters")
    n = " ".join(note.split()) if isinstance(note, str) and note.strip() else None
    if n and len(n) > MAX_NOTE:
        raise ValueError(f"note is longer than {MAX_NOTE} characters")
    if t.lower() == h:
        raise ValueError("a host cannot depend on itself")
    return h, rel, t, n


def add(db: DB, host: str, relation: str, target: str, note: str | None, source: str = "manual") -> bool:
    """Store one link (an existing one keeps its source and gets the new note). True when it is new."""
    cur = db.run("INSERT OR IGNORE INTO host_links (host, relation, target, note, source, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                 host, relation, target, note, source, now())
    if not cur.rowcount and note:
        db.run("UPDATE host_links SET note = ? WHERE host = ? AND relation = ? AND target = ?", note, host, relation, target)
    return bool(cur.rowcount)


def remove(db: DB, host: str, relation: str, target: str) -> int:
    return db.run("DELETE FROM host_links WHERE host = ? AND relation = ? AND target = ?", host, relation, target).rowcount


def import_csv(db: DB, text: str) -> dict:
    """Rows of host, relation, target and an optional note (a header row is skipped). Bad rows are reported, not fatal."""
    added = skipped = 0
    errors: list[str] = []
    rows = list(csv.reader(io.StringIO(text), skipinitialspace=True))[:MAX_ROWS + 1]
    if rows and [c.strip().lower() for c in rows[0][:3]] == ["host", "relation", "target"]:
        rows = rows[1:]
    with db.tx():
        for i, r in enumerate(rows, 1):
            if not r or not "".join(r).strip() or r[0].lstrip().startswith("#"):
                continue
            try:
                h, rel, t, n = clean(r[0], r[1] if len(r) > 1 else None, r[2] if len(r) > 2 else None, r[3] if len(r) > 3 else None)
            except ValueError as e:
                skipped += 1
                if len(errors) < 5:
                    errors.append(f"row {i}: {e}")
                continue
            added += add(db, h, rel, t, n, "csv")
    return {"added": added, "skipped": skipped, "errors": errors}


def replace_servicenow(db: DB, links: list[tuple[str, str, str, str | None]]) -> int:
    """Swap in what the latest CMDB sync reported (hand-typed and imported links are left alone)."""
    with db.tx():
        db.run("DELETE FROM host_links WHERE source = 'servicenow'")
        return sum(add(db, h, rel, t, n, "servicenow") for h, rel, t, n in links)
