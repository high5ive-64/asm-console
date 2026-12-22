"""Remove leaked secrets that earlier scans stored in plaintext (#294): findings, events, AI explanations of those
findings, and each run folder's raw files and logs. Can't be undone. Safe to run again if it is interrupted."""
import json
import os
import shutil
from pathlib import Path

from asm.findings import fingerprint
from asm.leaked_secrets import hide, scrub_tree
from asm.scan_run.stages.feeds import leakix_evidence, stored_feeds
from asm.scan_run.stages.spiderfoot import HOST_RE, NOT_STORED, SF_FINDING_TYPES, SF_SECRET_TYPES, WITHHELD, stored_events

SF_SECRET_TITLES = {f"SpiderFoot: {SF_FINDING_TYPES[t][1]}" for t in SF_SECRET_TYPES if t in SF_FINDING_TYPES}


def _clean_json(path: Path, clean, empty) -> None:
    if path.is_symlink() or not path.is_file():
        return
    try:
        data = clean(json.loads(path.read_text(encoding="utf-8", errors="replace")))
    except (ValueError, AttributeError, TypeError, RecursionError):
        data = empty                                        # cut off at its size limit, or not the expected shape
    tmp = path.with_name(path.name + ".scrub")
    tmp.write_text(json.dumps(data, indent=1))
    os.replace(tmp, path)


def _clean_run_folder(run_dir: Path) -> list[str]:
    """Returns what went wrong. Each step runs whatever happened to the others: this only happens once, and it must not
    stop the app from starting."""
    errors = []
    for step in (lambda: scrub_tree(run_dir / "bbot"),
                 lambda: scrub_tree(run_dir / "logs"),
                 lambda: _clean_json(run_dir / "spiderfoot" / "events.json", stored_events, []),
                 lambda: _clean_json(run_dir / "intel" / "feeds_raw.json", stored_feeds, {}),
                 lambda: shutil.rmtree(run_dir / "code_secrets" / "scan")):      # left by a killed run
        try:
            step()
        except FileNotFoundError:
            pass
        except Exception as exc:
            errors.append(type(exc).__name__)
    return errors


def _clean_findings(conn) -> tuple[set[str], set[str]]:
    """Returns the scans that had a finding changed, and the leaked text that was stored as a host."""
    scans: set[str] = set()
    bad_hosts: set[str] = set()
    hosts: dict[int, list[str]] = {}
    for r in conn.execute("SELECT finding_id, host FROM finding_hosts"):
        hosts.setdefault(r["finding_id"], []).append(r["host"])
    for r in conn.execute("SELECT id, scan_id, area, title, host, source_tool, evidence_ref FROM findings").fetchall():
        title, ev = hide(r["title"]), r["evidence_ref"]
        if r["source_tool"] == "spiderfoot" and title in SF_SECRET_TITLES:
            ev = WITHHELD
        elif r["source_tool"] == "leakix" and title.startswith("LeakIX reports"):
            ev = leakix_evidence((ev or "").split(" ", 1)[0])
        elif ev:
            ev = hide(ev)
        hl = hosts.get(r["id"]) or ([r["host"]] if r["host"] else [])
        # the old stage took any text that ended in the domain for a host
        bad = {h for h in [*hl, r["host"] or ""] if h and not HOST_RE.fullmatch(h.lower())} if r["source_tool"] == "spiderfoot" else set()
        if (title, ev) == (r["title"], r["evidence_ref"]) and not bad:
            continue
        scans.add(r["scan_id"])
        hl = [h for h in hl if h not in bad]
        for h in bad:
            conn.execute("DELETE FROM finding_hosts WHERE finding_id = ? AND host = ?", (r["id"], h))
            conn.execute("DELETE FROM host_clock WHERE host = ?", (h,))       # every scan: re-scans copy these rows forward
            conn.execute("UPDATE OR REPLACE triage SET host = ? WHERE host = ?", (NOT_STORED, h))
        bad_hosts |= bad
        if bad:
            conn.execute("UPDATE findings SET host = ? WHERE id = ?", (hl[0] if hl else None, r["id"]))
        # a new title needs the fingerprint the next scan will compute, or first-seen dates and verdicts are lost
        conn.execute("UPDATE findings SET title = ?, evidence_ref = ? WHERE id = ?", (title, ev, r["id"]))
        if title != r["title"] or bad:
            conn.execute("UPDATE findings SET fingerprint = ? WHERE id = ?", (fingerprint(r["source_tool"], r["area"], title, hl), r["id"]))
        conn.execute("DELETE FROM ai_findings WHERE scan_id = ? AND finding_id = ?", (r["scan_id"], r["id"]))   # may quote it
    return scans, bad_hosts


def _warn(conn, scan_id: str, message: str) -> None:
    conn.execute("INSERT INTO events (scan_id, stage_key, ts, level, message) VALUES (?, NULL, strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'), 'warn', ?)",
                 (scan_id, message))


def upgrade(conn) -> None:
    conn.execute("PRAGMA secure_delete = ON")               # overwrite the old text on disk instead of only unlinking it
    changed, bad_hosts = _clean_findings(conn)
    for table, col in (("events", "message"), ("ai_outputs", "content")):
        last = 0
        while batch := conn.execute(f"SELECT rowid AS id, {col} AS text FROM {table} WHERE rowid > ? ORDER BY rowid LIMIT 5000",   # noqa: S608 -- fixed names above
                                    (last,)).fetchall():
            for r in batch:
                clean = hide(r["text"])
                for h in bad_hosts:
                    clean = clean.replace(h, NOT_STORED)
                if clean != r["text"]:
                    conn.execute(f"UPDATE {table} SET {col} = ? WHERE rowid = ?", (clean, r["id"]))  # noqa: S608
            last = batch[-1]["id"]
    runs = Path(next(r["file"] for r in conn.execute("PRAGMA database_list") if r["name"] == "main")).parent / "runs"
    for r in conn.execute("SELECT id, run_dir FROM scans").fetchall():
        run_dir = runs / (Path(r["run_dir"]).name or "-")
        if errors := _clean_run_folder(run_dir):
            _warn(conn, r["id"], f"Couldn't remove leaked secrets from some of this scan's saved files ({', '.join(errors)}). Delete the scan if they matter.")
        if r["id"] in changed and any((run_dir / "reports").glob("*")):
            _warn(conn, r["id"], "Leaked secrets were removed from this scan's findings, but reports made before this upgrade may still "
                                 "show them. Make the reports again and delete the old copies.")
