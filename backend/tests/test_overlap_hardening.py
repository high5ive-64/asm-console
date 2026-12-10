"""Issue #73: stage re-runs don't overlap another scan of the target; scheduler launches are visible to the busy
check at once; a Run now clone failure records a reason; renewal clears only authorisation reasons."""
import asyncio
import logging

import pytest

from test_pipeline import tools  # noqa: F401  (fixture)
from test_schedule_auth import _one, _run, finished_scan, launched, make_schedule, other_scan, set_valid_until  # noqa: F401
from test_stage_rerun_auth import TOMORROW, YESTERDAY, runs, seeded, state_of  # noqa: F401

BUSY_MSG = "a scan for this target is already running"
PATHS = ["/stages/tls/retry", "/rerun", "/run-new"]


# ---- item 1: stage re-runs refuse while another scan of the target runs ---------------------------------------------

@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("status", ["running", "discovering"])
def test_rerun_blocked_when_root_busy(authed, tools, runs, path, status):  # noqa: F811
    client, h, sid = seeded(authed, tools)
    other_scan("acme.com", status)
    before = state_of(sid)
    r = client.post(f"/api/scans/{sid}{path}", headers=h)
    assert r.status_code == 409 and r.json()["error"] == BUSY_MSG, r.text
    assert runs == [] and state_of(sid) == before


@pytest.mark.parametrize("path", PATHS)
def test_rerun_allowed_when_other_root_busy(authed, tools, runs, path):  # noqa: F811
    client, h, sid = seeded(authed, tools)
    other_scan("other.org", "running")
    assert client.post(f"/api/scans/{sid}{path}", headers=h).status_code == 202
    assert len(runs) == 1


def test_consolidate_retry_not_blocked_by_busy_root(authed, tools, runs):  # noqa: F811
    """Consolidate sends no traffic: like the authorisation check, the overlap check doesn't apply to it."""
    client, h, sid = seeded(authed, tools)
    other_scan("acme.com", "running")
    assert client.post(f"/api/scans/{sid}/stages/consolidate/retry", headers=h).status_code == 202


# ---- item 2: a task launched by the scheduler is visible to _root_busy before run_scan writes 'running' -----------

def test_launch_is_visible_to_root_busy_immediately(authed, tools, monkeypatch):  # noqa: F811
    from asm import scheduler
    from asm.app import state
    client, h, sid = finished_scan(authed, tools)
    release = asyncio.Event()

    async def slow_run_scan(state, sid, **kw):   # stands in for the pipeline; never writes 'running'
        await release.wait()
    monkeypatch.setattr(scheduler, "run_scan", slow_run_scan)

    async def go():
        db = state.db()
        try:
            new_sid = scheduler.clone_scan(state, db, sid, origin="schedule")
            assert not scheduler._root_busy(db, "acme.com")
            scheduler.launch(state, new_sid)          # the real launch(), not the `launched` stub
            busy = scheduler._root_busy(db, "acme.com")
            own = scheduler._root_busy(db, "acme.com", exclude=new_sid)
        finally:
            db.close()
        release.set()
        await asyncio.sleep(0)
        return busy, own
    busy, own = client.loop.run_until_complete(go())
    assert busy is True        # seen before the scan row says 'running'
    assert own is False        # and the launched scan doesn't block itself


# ---- item 4: Run now clone failure records the reason and returns a clear error ------------------------------------

def test_run_now_clone_failure_records_reason(authed, tools, launched, monkeypatch, caplog):  # noqa: F811
    from asm import scheduler
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    _run("UPDATE schedules SET next_run_at = '2099-01-01T00:00:00+00:00' WHERE id = ?", schid)

    def boom(*a, **kw):
        raise OSError("disk full")
    monkeypatch.setattr(scheduler, "clone_scan", boom)
    with caplog.at_level(logging.WARNING, logger="asm.scheduler"):
        r = client.post(f"/api/schedules/{schid}/run", headers=h)
    assert r.status_code == 500 and r.json()["error"] == scheduler.CLONE_FAILED_REASON, r.text
    row = _one("SELECT * FROM schedules WHERE id = ?", schid)
    assert row["last_block_reason"] == scheduler.CLONE_FAILED_REASON and row["last_blocked_at"]
    assert row["next_run_at"] == "2099-01-01T00:00:00+00:00"
    assert launched == []
    assert any(rec.levelno == logging.ERROR and rec.exc_info and schid in rec.getMessage() for rec in caplog.records)


# ---- item 5: renewal clears only authorisation reasons --------------------------------------------------------------

def _patch(client, h, sid, value):
    return client.request("PATCH", f"/api/scans/{sid}/authorisation", json={"valid_until": value}, headers=h)


@pytest.mark.parametrize("reason", ["couldn't prepare the scheduled run", "scan already in progress"])
def test_renewal_keeps_non_auth_reason(authed, tools, reason):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    _run("UPDATE schedules SET last_blocked_at = '2026-12-01T00:00:00+00:00', last_block_reason = ? WHERE id = ?", reason, schid)
    assert _patch(client, h, sid, TOMORROW).status_code == 200
    assert _one("SELECT last_block_reason FROM schedules WHERE id = ?", schid)["last_block_reason"] == reason


@pytest.mark.parametrize("reason", [f"expired on {YESTERDAY}", "has no end date"])
def test_renewal_still_clears_auth_reason(authed, tools, reason):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    set_valid_until(sid, YESTERDAY)
    _run("UPDATE schedules SET last_blocked_at = '2026-12-01T00:00:00+00:00', last_block_reason = ? WHERE id = ?", reason, schid)
    assert _patch(client, h, sid, TOMORROW).status_code == 200
    row = _one("SELECT last_blocked_at, last_block_reason FROM schedules WHERE id = ?", schid)
    assert row["last_block_reason"] is None and row["last_blocked_at"] is None


# ---- item 6: the intermittent test was a real race: openSquat read dnstwist's findings before they existed -------

def test_squat_waits_for_lookalikes():
    from asm.stages import STAGE_DEPS
    assert "lookalikes" in STAGE_DEPS["squat"]
