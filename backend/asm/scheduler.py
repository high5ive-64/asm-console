"""Continuous monitoring: re-run a target on a cadence by cloning its last confirmed scan into a fresh
scan and launching the pipeline. Off until a schedule exists; each run re-checks authorisation and never
overlaps a running scan for the same target. The scan-completion notifier alerts on change."""
from __future__ import annotations

import asyncio
import json
import logging
import secrets as pysecrets
from datetime import datetime, timedelta, UTC

from . import new_hosts
from .db import DB, now
from .runner import TASKS
from .scan_run.run import run_scan, start_task
from .scope import snapshot_scope
from .stages import ACTIVE_WHEN, STAGE_KEYS, STAGES

_ACTIVE_STAGES = {st.key for st in STAGES if st.traffic == "active"}


def without_active(opts: dict) -> dict:
    """The options with every active switch off and every active stage dropped: an unattended run has nobody to
    confirm active traffic, so a schedule only ever repeats the passive and light-touch work."""
    out = json.loads(json.dumps(opts))
    for layer in (out, out.get("run") or {}):
        for k in ACTIVE_WHEN.values():
            if k in layer:
                layer[k] = "passive" if isinstance(layer[k], str) else False
        if layer.get("stages"):
            layer["stages"] = [k for k in layer["stages"] if k not in _ACTIVE_STAGES]
    return out

def added_since_chosen(db: DB, scan_id: str, opts: dict) -> list[str]:
    """The default stages that send nothing to the hosts, gained after this scan's stages were chosen (#475)."""
    known = set(opts.get("stages_offered") or ())
    if not known:   # no record: every launch stored a row for each stage there was then, so one with no row came later
        known = {r["stage_key"] for r in db.all("SELECT stage_key FROM stages WHERE scan_id = ?", scan_id)} & set(STAGE_KEYS)
    have = set((opts.get("run") or {}).get("stages") or opts.get("stages") or [])
    if not known or not have:   # nothing to go by, or no list to add to
        return []
    return [s.key for s in STAGES if s.default and (s.traffic == "none" or s.key == "new_hosts")   # other dns stages can reach a host
            and s.key not in known | have | {"consolidate"}]


POLL_SECONDS = 60
log = logging.getLogger("asm.scheduler")
BUSY_REASON = "scan already in progress"   # frontend/src/scheduleText.ts matches on this exact text
NO_END_DATE_REASON = "has no end date"   # shown after "authorisation "; frontend/src/scheduleText.ts matches it
CLONE_FAILED_REASON = "couldn't prepare the scheduled run"   # frontend/src/scheduleText.ts matches on this exact text
_RUN_SUBDIRS = ["scope", "bbot", "zap", "tls", "services", "email", "urls", "lookalikes", "hibp",
                "cloud", "summary", "report", "share", "logs"]
_TASKS: set = set()


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def next_run(interval_hours: int) -> str:
    return (datetime.now(UTC) + timedelta(hours=max(1, int(interval_hours)))).isoformat()


def due(db: DB, as_of: str) -> list[dict]:
    return [dict(r) for r in db.all(
        "SELECT * FROM schedules WHERE enabled = 1 AND (next_run_at IS NULL OR next_run_at <= ?)", as_of)]


def _root_busy(db: DB, root: str, exclude: str | None = None) -> bool:
    """True if another scan on `root` is running or discovering, or has a live (not done) task in runner.TASKS.
    `exclude` is a scan id that doesn't count (a scan being started must not block itself).
    runner.ACTIVE is deliberately not counted: run_scan registers there before its try/finally, so a crash
    in between would leak an entry and block the target until restart."""
    ids = {r["id"] for r in db.all("SELECT id FROM scans WHERE root_domain = ? AND status IN ('running', 'discovering')", root)}
    live = [sid for sid, task in list(TASKS.items()) if not task.done()]
    if live:
        marks = ",".join("?" * len(live))
        ids |= {r["id"] for r in db.all(f"SELECT id FROM scans WHERE root_domain = ? AND id IN ({marks})", root, *live)}
    ids.discard(exclude)
    return bool(ids)


def auth_block_reason(db: DB, scan_id: str) -> str | None:
    """The one authorisation check for every launch path (tick, Run now, Re-run, start, schedule).
    None if the scan may run, else a short reason for the operator."""
    a = db.one("SELECT attested, soc_notified, valid_until FROM authorisations WHERE scan_id = ?", scan_id)
    if not a:
        return "no authorisation"
    if not a["attested"]:
        return "not attested"
    if not a["soc_notified"]:
        return "SOC not notified"
    # valid_until is the last covered day, inclusive, compared on the UTC date
    if a["valid_until"] and a["valid_until"] < datetime.now(UTC).date().isoformat():
        return f"expired on {a['valid_until']}"
    return None


def schedule_block_reason(db: DB, scan_id: str) -> str | None:
    """auth_block_reason plus the scheduled-run rule (#72): an unattended run needs an end date."""
    reason = auth_block_reason(db, scan_id)
    if reason:
        return reason
    a = db.one("SELECT valid_until FROM authorisations WHERE scan_id = ?", scan_id)
    return None if a["valid_until"] else NO_END_DATE_REASON


def is_template(db: DB, scan_id: str) -> bool:
    return db.one("SELECT 1 FROM schedules WHERE template_scan_id = ?", scan_id) is not None


def skip_busy(db: DB, sch: dict) -> None:
    """A due schedule waits for a running scan. next_run_at is left alone so it starts on the first poll after
    the root is free. Stamp and log only when the reason changes, so the stamp is when waiting began and a
    long scan doesn't log every poll."""
    if sch["last_block_reason"] != BUSY_REASON:
        record_block(db, sch, BUSY_REASON)


def record_block(db: DB, sch: dict, reason: str) -> None:
    db.run("UPDATE schedules SET last_blocked_at = ?, last_block_reason = ? WHERE id = ?", now(), reason, sch["id"])
    log.warning("schedule %s (%s) blocked: %s", sch["id"], sch["root_domain"], reason)


def clone_scan(state, db: DB, template_id: str, origin: str | None = None) -> str:
    """Clone a completed scan (root, scope, authorisation, options) into a fresh, launch-ready scan.
    Returns the new scan id. DB-only plus the scope snapshot; does not launch the pipeline."""
    tmpl = db.one("SELECT * FROM scans WHERE id = ?", template_id)
    if not tmpl:
        raise ValueError("template scan not found")
    opts = without_active(json.loads(tmpl["options"] or "{}"))
    added = added_since_chosen(db, template_id, opts)
    opts.pop("stages_added", None)
    if added:
        for layer in (opts, opts.get("run") or {}):
            if layer.get("stages"):
                layer["stages"] = [k for k in STAGE_KEYS if k in {*layer["stages"], *added}]
        opts["stages_added"] = added
    opts["stages_offered"] = STAGE_KEYS   # the clone's list now speaks for every stage there is
    chosen = (set(opts.get("stages") or STAGE_KEYS) - _ACTIVE_STAGES) | {"consolidate"}   # no stage list = every stage
    new_sid = pysecrets.token_hex(8)
    day = datetime.now(UTC).strftime("%Y-%m-%d")
    run_dir = state.cfg.runs_dir / f"{day}-{new_sid}"
    for d in _RUN_SUBDIRS:
        (run_dir / d).mkdir(parents=True, exist_ok=True)
    with db.tx():
        db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir, options, origin) "
               "VALUES (?, ?, 'scope_confirmed', ?, ?, ?, ?)",
               new_sid, tmpl["root_domain"], now(), str(run_dir), tmpl["options"], origin)
        for r in db.all("SELECT * FROM scope_items WHERE scan_id = ?", template_id):
            db.run("INSERT INTO scope_items (scan_id, value, kind, grp, sources, reasons, confidence, decision, "
                   "third_party, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   new_sid, r["value"], r["kind"], r["grp"], r["sources"], r["reasons"], r["confidence"],
                   r["decision"], r["third_party"], r["decided_at"])
        for outcome, hosts in new_hosts.carry(db, tmpl["root_domain"], new_sid, tmpl["created_at"]).items():
            if hosts:
                db.run("INSERT INTO events (scan_id, stage_key, ts, level, message) VALUES (?, NULL, ?, 'info', ?)", new_sid, now(),
                       f"{outcome}, going by the New hosts list and the confirmed scope: {', '.join(hosts[:50])}{f' and {len(hosts) - 50} more' if len(hosts) > 50 else ''}")
        if added:
            titles = ", ".join(s.title for s in STAGES if s.key in added)
            db.run("INSERT INTO events (scan_id, stage_key, ts, level, message) VALUES (?, NULL, ?, 'info', ?)", new_sid, now(),
                   f"Turned on because the app gained them after this scan's stages were chosen: {titles}")
        a = db.one("SELECT * FROM authorisations WHERE scan_id = ?", template_id)
        if a:
            db.run("INSERT INTO authorisations (scan_id, approved_by, role, approved_on, scope_reference, "
                   "soc_notified, soc_contact, source_ip, test_window, attested, attested_at, valid_until) "
                   "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   new_sid, a["approved_by"], a["role"], a["approved_on"], a["scope_reference"], a["soc_notified"],
                   a["soc_contact"], a["source_ip"], a["test_window"], a["attested"], a["attested_at"],
                   a["valid_until"])   # carried unchanged: a scheduled run can't renew its own authorisation
            (run_dir / "scope" / "authorisation.json").write_text(json.dumps(dict(a), indent=2))
    snapshot_scope(db, new_sid, run_dir)
    with db.tx():
        for k in STAGE_KEYS:
            if k in chosen:
                db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, ?, 'pending')", new_sid, k)
            else:
                db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, ?, 'skipped', ?)",
                       new_sid, k, json.dumps({"reason": "turned off in options"}))
        db.run("UPDATE scans SET options = ? WHERE id = ?", json.dumps({**opts, **(opts.get("run") or {})}), new_sid)
    return new_sid


def launch(state, sid: str) -> None:
    task = start_task(state, sid, run_scan(state, sid, providers=getattr(state, "providers", None),
                                           use_bbot=getattr(state, "use_bbot", True)))
    _TASKS.add(task)
    task.add_done_callback(_TASKS.discard)


async def _tick(state) -> None:
    db = state.db()
    try:
        for sch in due(db, _now_iso()):
            if _root_busy(db, sch["root_domain"]):
                skip_busy(db, sch)
                continue
            reason = schedule_block_reason(db, sch["template_scan_id"])
            if reason:
                record_block(db, sch, reason)
                db.run("UPDATE schedules SET next_run_at = ? WHERE id = ?", next_run(sch["interval_hours"]), sch["id"])
                continue
            try:
                new_sid = clone_scan(state, db, sch["template_scan_id"], origin="schedule")
            except Exception:
                log.exception("schedule %s (%s): clone of %s failed", sch["id"], sch["root_domain"], sch["template_scan_id"])
                record_block(db, sch, CLONE_FAILED_REASON)
                db.run("UPDATE schedules SET next_run_at = ? WHERE id = ?", next_run(sch["interval_hours"]), sch["id"])
                continue
            launch(state, new_sid)
            db.run("UPDATE schedules SET last_run_at = ?, last_scan_id = ?, next_run_at = ?, last_blocked_at = NULL, "
                   "last_block_reason = NULL WHERE id = ?", now(), new_sid, next_run(sch["interval_hours"]), sch["id"])
    finally:
        db.close()


async def scheduler_loop(state) -> None:
    """Background task from app startup. Defensive: a failure in one tick never kills the loop."""
    while True:
        try:
            await _tick(state)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        await asyncio.sleep(POLL_SECONDS)
