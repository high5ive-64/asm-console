"""Issue #72: an authorisation used by a scheduled run must have an end date; a clone failure in the tick
records a reason. Manual scans keep the optional date."""
import logging
from datetime import datetime, timezone
from pathlib import Path

from test_pipeline import AUTH, ready_scan, tools  # noqa: F401  (tools is a fixture)
from test_schedule_auth import (YESTERDAY, _one, _run, _scan_count, finished_scan, launched, make_schedule,  # noqa: F401
                                set_valid_until, starts, startable, tick)
from test_stage_rerun_auth import TOMORROW  # noqa: F401

NO_END_DATE = "has no end date"
CLONE_FAILED = "couldn't prepare the scheduled run"


def sched_row(schid):
    return _one("SELECT * FROM schedules WHERE id = ?", schid)


def legacy_schedule(client, h, sid):
    """A schedule whose template has NULL valid_until, as rows from before #72 do."""
    schid = make_schedule(client, h, sid)
    set_valid_until(sid, None)
    return schid


def patch(client, h, sid, value):
    return client.request("PATCH", f"/api/scans/{sid}/authorisation", json={"valid_until": value}, headers=h)


def test_reason_constants():
    from asm import scheduler
    assert scheduler.NO_END_DATE_REASON == NO_END_DATE
    assert scheduler.CLONE_FAILED_REASON == CLONE_FAILED
    ui = (Path(__file__).parents[2] / "frontend" / "src" / "scheduleText.ts").read_text()   # the UI matches on these
    for r in (scheduler.BUSY_REASON, NO_END_DATE, CLONE_FAILED):
        assert f'"{r}"' in ui


# ---- the tick and Run now ----------------------------------------------------------------------

def test_tick_blocks_null_end_date(authed, tools, launched, caplog):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = legacy_schedule(client, h, sid)
    before = _scan_count()
    with caplog.at_level(logging.WARNING, logger="asm.scheduler"):
        tick(client)
    row = sched_row(schid)
    assert launched == [] and _scan_count() == before
    assert row["last_block_reason"] == NO_END_DATE and row["last_blocked_at"]
    assert row["next_run_at"] > datetime.now(timezone.utc).isoformat()   # advanced, like an expiry block
    assert any(NO_END_DATE in r.getMessage() and schid in r.getMessage() for r in caplog.records)


def test_run_now_blocks_null_end_date_and_keeps_next_run_at(authed, tools, launched):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = legacy_schedule(client, h, sid)
    _run("UPDATE schedules SET next_run_at = '2099-01-01T00:00:00+00:00' WHERE id = ?", schid)
    before = _scan_count()
    r = client.post(f"/api/schedules/{schid}/run", headers=h)
    assert r.status_code == 409 and r.json()["error"] == f"authorisation {NO_END_DATE}"
    assert launched == [] and _scan_count() == before
    row = sched_row(schid)
    assert row["last_block_reason"] == NO_END_DATE
    assert row["next_run_at"] == "2099-01-01T00:00:00+00:00"


def test_expired_still_says_expired(authed, tools, launched):  # noqa: F811
    from asm.app import state
    from asm.scheduler import schedule_block_reason
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    set_valid_until(sid, YESTERDAY)
    tick(client)
    assert sched_row(schid)["last_block_reason"] == f"expired on {YESTERDAY}"
    r = client.post(f"/api/schedules/{schid}/run", headers=h)
    assert r.json()["error"] == f"authorisation expired on {YESTERDAY}"
    db = state.db()
    try:   # an earlier failure wins over the end-date rule
        db.run("UPDATE authorisations SET valid_until = NULL, soc_notified = 0 WHERE scan_id = ?", sid)
        assert schedule_block_reason(db, sid) == "SOC not notified"
        assert schedule_block_reason(db, "nope") == "no authorisation"
    finally:
        db.close()


def test_future_end_date_runs(authed, tools, launched):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    set_valid_until(sid, TOMORROW)
    tick(client)
    assert len(launched) == 1 and sched_row(schid)["last_block_reason"] is None
    r = client.post(f"/api/schedules/{schid}/run", headers=h)
    assert r.status_code == 202, r.text


# ---- attaching an authorisation to a schedule needs a date ----------------------------------------

def test_create_schedule_rejects_null_end_date(authed, tools):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    r = client.post(f"/api/scans/{sid}/schedule", json={"interval_hours": 24}, headers=h)
    assert r.status_code == 409
    assert r.json()["error"] == "set an end date on this scan's authorisation before scheduling it"
    assert _one("SELECT COUNT(*) AS n FROM schedules")["n"] == 0


def test_wizard_rejects_null_end_date_on_template(authed, tools):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    make_schedule(client, h, sid)
    r = client.put(f"/api/scans/{sid}/authorisation", json={**AUTH, "valid_until": None}, headers=h)
    assert r.status_code == 422
    msgs = [i["message"] for i in r.json()["issues"] if i["field"] == "valid_until"]
    assert msgs and "schedule" in msgs[0] and "end date" in msgs[0]
    assert _one("SELECT valid_until FROM authorisations WHERE scan_id = ?", sid)["valid_until"] == "2099-01-01"
    assert client.put(f"/api/scans/{sid}/authorisation", json={**AUTH, "valid_until": TOMORROW}, headers=h).status_code == 200


def test_renewal_cannot_clear_template_end_date(authed, tools):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    make_schedule(client, h, sid)
    r = patch(client, h, sid, None)
    assert r.status_code == 422
    assert r.json()["issues"][0]["field"] == "valid_until"
    assert _one("SELECT valid_until FROM authorisations WHERE scan_id = ?", sid)["valid_until"] == "2099-01-01"


# ---- manual scans keep the optional date ----------------------------------------------------------

def test_manual_scan_without_end_date_still_allowed(authed, tools, starts, launched):  # noqa: F811
    client, h, sid = startable(authed, tools)
    assert _one("SELECT valid_until FROM authorisations WHERE scan_id = ?", sid)["valid_until"] is None
    assert client.post(f"/api/scans/{sid}/start", headers=h).status_code == 202
    client2, h2, done = finished_scan(authed, tools)
    assert patch(client2, h2, done, None).status_code == 200   # not a template: clearing is fine
    assert client2.post(f"/api/scans/{done}/rescan", headers=h2).status_code == 202


# ---- existing NULL rows: blocked until a date is set through renewal -----------------------------

def test_legacy_null_row_blocked_then_runs_after_renewal(authed, tools, launched):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = legacy_schedule(client, h, sid)
    tick(client)
    assert launched == [] and sched_row(schid)["last_block_reason"] == NO_END_DATE
    assert patch(client, h, sid, TOMORROW).status_code == 200
    row = sched_row(schid)
    assert row["last_block_reason"] is None and row["last_blocked_at"] is None   # stale reason cleared on renewal
    _run("UPDATE schedules SET next_run_at = NULL WHERE id = ?", schid)   # due again
    tick(client)
    assert len(launched) == 1


# ---- clone failure ------------------------------------------------------------------------------

def test_clone_failure_records_reason_logs_and_retries(authed, tools, launched, monkeypatch, caplog):  # noqa: F811
    from asm import scheduler
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    real_clone = scheduler.clone_scan

    def boom(*a, **kw):
        raise OSError("disk full")
    monkeypatch.setattr(scheduler, "clone_scan", boom)
    with caplog.at_level(logging.WARNING, logger="asm.scheduler"):
        tick(client)
    row = sched_row(schid)
    assert launched == []
    assert row["last_block_reason"] == CLONE_FAILED and row["last_blocked_at"]
    assert row["next_run_at"] > datetime.now(timezone.utc).isoformat()   # retried at the next interval, as before
    assert any(r.levelno == logging.ERROR and r.exc_info and schid in r.getMessage() for r in caplog.records)
    assert any(CLONE_FAILED in r.getMessage() for r in caplog.records)

    monkeypatch.setattr(scheduler, "clone_scan", real_clone)   # the retry succeeds and clears the reason
    _run("UPDATE schedules SET next_run_at = NULL WHERE id = ?", schid)
    tick(client)
    assert len(launched) == 1 and sched_row(schid)["last_block_reason"] is None
