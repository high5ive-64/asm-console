"""Backfill findings.first_seen and assets.first_seen across each target's scan history.

Migration 015 added the columns but only scans completing afterwards get stamped, so older scans show no
age. Here we walk every target's scans oldest-first (those with results) and set first_seen to the earliest
scan a finding (area + normalised title + host) or host appeared in -- the same identity the diff uses. This
is authoritative, so it also corrects live-stamped rows that could only floor at the previous scan's date.
"""
import re

_INSTANCES_RE = re.compile(r"\s*\(\d+ instances\)$")


def _ident(title: str) -> str:
    t = _INSTANCES_RE.sub("", title or "")
    return t.split(" Confidence: [", 1)[0].rstrip(" .")


def upgrade(conn) -> None:
    scans = conn.execute(
        "SELECT s.id, s.root_domain, s.created_at, s.finished_at FROM scans s "
        "JOIN metrics m ON m.scan_id = s.id ORDER BY s.root_domain, s.rowid"
    ).fetchall()
    by_root: dict[str, list] = {}
    for s in scans:
        by_root.setdefault(s["root_domain"], []).append(s)
    for slist in by_root.values():
        seen_f: dict[tuple, str] = {}
        seen_a: dict[str, str] = {}
        for s in slist:
            date = s["finished_at"] or s["created_at"]
            for r in conn.execute("SELECT id, area, title, host FROM findings WHERE scan_id = ?", (s["id"],)).fetchall():
                k = (r["area"], _ident(r["title"]), r["host"] or "")
                fs = seen_f.setdefault(k, date)
                conn.execute("UPDATE findings SET first_seen = ? WHERE id = ?", (fs, r["id"]))
            for r in conn.execute("SELECT host FROM assets WHERE scan_id = ?", (s["id"],)).fetchall():
                fs = seen_a.setdefault(r["host"], date)
                conn.execute("UPDATE assets SET first_seen = ? WHERE scan_id = ? AND host = ?", (fs, s["id"], r["host"]))
