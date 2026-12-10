"""Issue #54 (part 1): authorisation expiry, one shared check, and a visible block reason on schedules."""
import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from test_pipeline import AUTH, ready_scan, tools  # noqa: F401  (tools is a fixture)

TODAY = datetime.now(timezone.utc).date()
YESTERDAY = (TODAY - timedelta(days=1)).isoformat()


def _db():
    from asm.app import state
    return state.db()


def _run(sql, *args):
    db = _db()
    try:
        db.run(sql, *args)
    finally:
        db.close()


def _one(sql, *args):
    db = _db()
    try:
        r = db.one(sql, *args)
        return dict(r) if r else None
    finally:
        db.close()


def _scan_count():
    return _one("SELECT COUNT(*) AS n FROM scans")["n"]


@pytest.fixture
def launched(monkeypatch):
    from asm import scheduler
    calls = []
    monkeypatch.setattr(scheduler, "launch", lambda state, sid: calls.append(sid))
    return calls


def finished_scan(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    assert client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h).status_code == 200
    _run("UPDATE scans SET status = 'completed' WHERE id = ?", sid)
    return client, h, sid


def set_valid_until(sid, value):
    _run("UPDATE authorisations SET valid_until = ? WHERE scan_id = ?", value, sid)


def make_schedule(client, h, sid):
    # #72: a schedule's authorisation needs an end date; give one only if the test hasn't set its own
    _run("UPDATE authorisations SET valid_until = COALESCE(valid_until, '2099-01-01') WHERE scan_id = ?", sid)
    r = client.post(f"/api/scans/{sid}/schedule", json={"interval_hours": 24}, headers=h)
    assert r.status_code == 201, r.text
    _run("UPDATE schedules SET next_run_at = NULL WHERE id = ?", r.json()["id"])   # due now
    return r.json()["id"]


def tick(client):
    from asm import scheduler
    from asm.app import state
    client.loop.run_until_complete(scheduler._tick(state))


def test_auth_block_reason_values(authed, tools):  # noqa: F811
    from asm.scheduler import auth_block_reason
    client, h, sid = finished_scan(authed, tools)
    db = _db()
    try:
        assert auth_block_reason(db, "nope") == "no authorisation"
        assert auth_block_reason(db, sid) is None                       # NULL valid_until: no expiry
        db.run("UPDATE authorisations SET valid_until = ? WHERE scan_id = ?", TODAY.isoformat(), sid)
        assert auth_block_reason(db, sid) is None                       # last valid day is inclusive
        db.run("UPDATE authorisations SET valid_until = ? WHERE scan_id = ?", YESTERDAY, sid)
        assert auth_block_reason(db, sid) == f"expired on {YESTERDAY}"
        db.run("UPDATE authorisations SET valid_until = NULL, soc_notified = 0 WHERE scan_id = ?", sid)
        assert auth_block_reason(db, sid) == "SOC not notified"
        db.run("UPDATE authorisations SET soc_notified = 1, attested = 0 WHERE scan_id = ?", sid)
        assert auth_block_reason(db, sid) == "not attested"
    finally:
        db.close()


def test_tick_blocks_expired_authorisation(authed, tools, launched):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    set_valid_until(sid, YESTERDAY)
    before = _scan_count()
    tick(client)
    assert _scan_count() == before and launched == []
    assert _one("SELECT last_scan_id FROM schedules WHERE id = ?", schid)["last_scan_id"] is None


def test_blocked_tick_records_reason(authed, tools, launched, caplog):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    set_valid_until(sid, YESTERDAY)
    with caplog.at_level(logging.WARNING, logger="asm.scheduler"):
        tick(client)
    row = _one("SELECT last_blocked_at, last_block_reason FROM schedules WHERE id = ?", schid)
    assert row["last_block_reason"] == f"expired on {YESTERDAY}"
    assert row["last_blocked_at"]
    assert any(f"expired on {YESTERDAY}" in r.getMessage() and schid in r.getMessage() for r in caplog.records)
    assert not any("authorisation expired on" in r.getMessage() for r in caplog.records)


def test_tick_runs_with_future_end_date(authed, tools, launched):  # noqa: F811
    # was test_tick_runs_when_valid_until_null; #72 blocks NULL (test_schedule_end_date.py)
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    set_valid_until(sid, (TODAY + timedelta(days=1)).isoformat())
    tick(client)
    assert len(launched) == 1
    assert _one("SELECT last_scan_id FROM schedules WHERE id = ?", schid)["last_scan_id"] == launched[0]


def test_run_now_blocked_when_expired(authed, tools, launched):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    set_valid_until(sid, YESTERDAY)
    before = _scan_count()
    r = client.post(f"/api/schedules/{schid}/run", headers=h)
    assert r.status_code == 409 and f"expired on {YESTERDAY}" in r.json()["error"]
    assert _scan_count() == before and launched == []
    assert _one("SELECT last_block_reason FROM schedules WHERE id = ?", schid)["last_block_reason"] == f"expired on {YESTERDAY}"


def test_run_now_blocked_keeps_next_run_at(authed, tools, launched):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    _run("UPDATE schedules SET next_run_at = '2099-01-01T00:00:00+00:00' WHERE id = ?", schid)
    set_valid_until(sid, YESTERDAY)
    assert client.post(f"/api/schedules/{schid}/run", headers=h).status_code == 409
    assert _one("SELECT next_run_at FROM schedules WHERE id = ?", schid)["next_run_at"] == "2099-01-01T00:00:00+00:00"


def test_rescan_blocked_when_expired(authed, tools, launched):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    set_valid_until(sid, YESTERDAY)
    before = _scan_count()
    r = client.post(f"/api/scans/{sid}/rescan", headers=h)
    assert r.status_code == 409 and f"expired on {YESTERDAY}" in r.json()["error"]
    assert _scan_count() == before and launched == []


def test_start_blocked_when_expired(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    assert client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h).status_code == 200
    set_valid_until(sid, YESTERDAY)
    r = client.post(f"/api/scans/{sid}/start", headers=h)
    assert r.status_code == 409 and f"expired on {YESTERDAY}" in r.json()["error"]
    assert _one("SELECT status FROM scans WHERE id = ?", sid)["status"] == "scope_confirmed"


def test_create_schedule_blocked_when_expired(authed, tools):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    set_valid_until(sid, YESTERDAY)
    r = client.post(f"/api/scans/{sid}/schedule", json={"interval_hours": 24}, headers=h)
    assert r.status_code == 409 and f"expired on {YESTERDAY}" in r.json()["error"]
    assert _one("SELECT COUNT(*) AS n FROM schedules")["n"] == 0


def test_valid_until_before_approved_on_rejected(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    r = client.put(f"/api/scans/{sid}/authorisation", json={**AUTH, "valid_until": "2026-11-01"}, headers=h)
    assert r.status_code == 422 and any(i["field"] == "valid_until" for i in r.json()["issues"])
    assert client.put(f"/api/scans/{sid}/authorisation", json={**AUTH, "valid_until": "2099-12-31"}, headers=h).status_code == 200
    assert client.get(f"/api/scans/{sid}/authorisation", headers=h).json()["authorisation"]["valid_until"] == "2099-12-31"


def test_clone_carries_valid_until(authed, tools):  # noqa: F811
    from asm import scheduler
    from asm.app import state
    client, h, sid = finished_scan(authed, tools)
    set_valid_until(sid, "2099-01-01")
    db = _db()
    try:
        new_sid = scheduler.clone_scan(state, db, sid)
        run_dir = db.one("SELECT run_dir FROM scans WHERE id = ?", new_sid)["run_dir"]
    finally:
        db.close()
    assert _one("SELECT valid_until FROM authorisations WHERE scan_id = ?", new_sid)["valid_until"] == "2099-01-01"
    assert json.loads((Path(run_dir) / "scope" / "authorisation.json").read_text())["valid_until"] == "2099-01-01"


def test_successful_run_clears_block(authed, tools, launched):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    _run("UPDATE schedules SET last_blocked_at = '2026-12-01T00:00:00+00:00', last_block_reason = 'expired on 2026-11-30' "
         "WHERE id = ?", schid)
    tick(client)
    assert len(launched) == 1
    row = _one("SELECT last_blocked_at, last_block_reason FROM schedules WHERE id = ?", schid)
    assert row["last_blocked_at"] is None and row["last_block_reason"] is None


# ---- #54 B1: one scan per target; start joins Run now / rescan / tick in refusing to overlap ----------------------

BUSY_MSG = "a scan for this target is already running"


@pytest.fixture
def starts(monkeypatch):
    """Replace the pipeline with a recorder so a start that is allowed can be seen without running anything."""
    from asm import api_run
    calls = []

    def fake(state, sid, **kw):
        calls.append(sid)

        async def _noop():
            return None
        return _noop()

    monkeypatch.setattr(api_run, "run_scan", fake)
    return calls


def other_scan(root, status):
    """A bare scan row for `root`: enough for the busy check, no pipeline behind it."""
    sid = "other" + status[:3] + root[:4]
    _run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES (?, ?, ?, '2026-12-01T00:00:00+00:00', '/nowhere')",
         sid, root, status)
    return sid


def startable(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    assert client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h).status_code == 200
    return client, h, sid


def start(client, h, sid):
    return client.post(f"/api/scans/{sid}/start", headers=h)


@pytest.mark.parametrize("status", ["running", "discovering"])
def test_start_blocked_when_root_busy(authed, tools, starts, status):  # noqa: F811
    client, h, sid = startable(authed, tools)
    other_scan("acme.com", status)
    r = start(client, h, sid)
    assert r.status_code == 409 and r.json()["error"] == BUSY_MSG
    assert starts == [] and _one("SELECT status FROM scans WHERE id = ?", sid)["status"] == "scope_confirmed"


def test_start_blocked_by_live_task(authed, tools, starts, monkeypatch):  # noqa: F811
    from asm import runner
    client, h, sid = startable(authed, tools)
    other = other_scan("acme.com", "completed")       # its row is finished: only the live task can make the root busy
    task = client.loop.create_task(asyncio.sleep(60))  # the client's own loop; it only runs during a request
    monkeypatch.setitem(runner.TASKS, other, task)
    try:
        r = start(client, h, sid)
        assert not task.done()
        assert r.status_code == 409 and r.json()["error"] == BUSY_MSG and starts == []
    finally:
        task.cancel()
        client.loop.run_until_complete(asyncio.gather(task, return_exceptions=True))


def test_done_task_does_not_block(authed, tools, starts, monkeypatch):  # noqa: F811
    from asm import runner
    client, h, sid = startable(authed, tools)
    other = other_scan("acme.com", "completed")
    task = client.loop.create_task(asyncio.sleep(0))
    client.loop.run_until_complete(task)
    assert task.done()
    monkeypatch.setitem(runner.TASKS, other, task)
    assert start(client, h, sid).status_code == 202 and starts == [sid]


@pytest.mark.parametrize("status", ["interrupted", "cancelled"])
def test_start_not_blocked_by_interrupted_or_cancelled(authed, tools, starts, status):  # noqa: F811
    client, h, sid = startable(authed, tools)
    other_scan("acme.com", status)
    assert start(client, h, sid).status_code == 202 and starts == [sid]


def test_root_busy_excludes_own_id(authed, tools):  # noqa: F811
    from asm import runner
    from asm.scheduler import _root_busy
    client, h, sid = finished_scan(authed, tools)
    run_a = other_scan("acme.com", "running")
    done_b = other_scan("acme.com", "completed")             # only its live task makes it busy
    task = client.loop.create_task(asyncio.sleep(60))
    runner.TASKS[done_b] = task
    db = _db()
    try:
        assert _root_busy(db, "acme.com") is True
        # excluding the running scan leaves the live task busy, and vice versa: one id never hides the other
        assert _root_busy(db, "acme.com", exclude=run_a) is True
        assert _root_busy(db, "acme.com", exclude=done_b) is True
        # a running scan's row, excluded, no longer counts
        _run("UPDATE scans SET status = 'completed' WHERE id = ?", run_a)
        assert _root_busy(db, "acme.com") is True               # the live task alone
        assert _root_busy(db, "acme.com", exclude=done_b) is False   # task excluded: nothing else busy
        _run("UPDATE scans SET status = 'running' WHERE id = ?", run_a)
        assert _root_busy(db, "acme.com", exclude=run_a) is True     # running excluded, live task still busy
        runner.TASKS.pop(done_b)
        assert _root_busy(db, "acme.com", exclude=run_a) is False    # running excluded, no task: free
        assert _root_busy(db, "acme.com", exclude="someone-else") is True
    finally:
        runner.TASKS.pop(done_b, None)
        task.cancel()
        client.loop.run_until_complete(asyncio.gather(task, return_exceptions=True))
        db.close()


def test_live_task_of_other_root_does_not_block(authed, tools, starts, monkeypatch):  # noqa: F811
    from asm import runner
    client, h, sid = startable(authed, tools)
    elsewhere = other_scan("example.org", "completed")       # a different root, row finished
    task = client.loop.create_task(asyncio.sleep(60))
    monkeypatch.setitem(runner.TASKS, elsewhere, task)
    try:
        assert start(client, h, sid).status_code == 202 and starts == [sid]
        assert not task.done()
    finally:
        task.cancel()
        client.loop.run_until_complete(asyncio.gather(task, return_exceptions=True))


def test_tick_skips_when_discovering(authed, tools, launched):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    make_schedule(client, h, sid)
    other_scan("acme.com", "discovering")
    before = _scan_count()
    tick(client)
    assert launched == [] and _scan_count() == before


def test_run_now_blocked_when_discovering(authed, tools, launched):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    other_scan("acme.com", "discovering")
    before = _scan_count()
    r = client.post(f"/api/schedules/{schid}/run", headers=h)
    assert r.status_code == 409 and r.json()["error"] == BUSY_MSG
    assert _scan_count() == before and launched == []


def test_other_root_not_blocked(authed, tools, starts):  # noqa: F811
    client, h, sid = startable(authed, tools)
    other_scan("example.org", "running")
    assert start(client, h, sid).status_code == 202 and starts == [sid]


# --- #54 B2: a busy skip records why ---

def _warnings(caplog):
    return [r for r in caplog.records if r.name == "asm.scheduler" and r.levelno == logging.WARNING]


def test_busy_reason_constant():
    from asm import scheduler
    assert scheduler.BUSY_REASON == "scan already in progress"


def test_busy_tick_records_reason(authed, tools, launched):  # noqa: F811
    from asm import scheduler
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    other_scan("acme.com", "running")
    before = _scan_count()
    tick(client)
    row = _one("SELECT last_blocked_at, last_block_reason FROM schedules WHERE id = ?", schid)
    assert row["last_block_reason"] == scheduler.BUSY_REASON
    assert row["last_blocked_at"]
    assert launched == [] and _scan_count() == before


def test_busy_ticks_log_once_and_keep_schedule(authed, tools, launched, caplog):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    other_scan("acme.com", "running")
    with caplog.at_level(logging.WARNING, logger="asm.scheduler"):
        tick(client)
        first = _one("SELECT last_blocked_at, next_run_at FROM schedules WHERE id = ?", schid)
        tick(client)
        tick(client)
    assert len(_warnings(caplog)) == 1
    assert _one("SELECT last_blocked_at, next_run_at FROM schedules WHERE id = ?", schid) == first
    assert first["next_run_at"] is None   # not advanced


def test_busy_clears_when_root_frees(authed, tools, launched):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    other = other_scan("acme.com", "running")
    tick(client)
    assert launched == []
    _run("UPDATE scans SET status = 'completed' WHERE id = ?", other)
    tick(client)
    assert len(launched) == 1
    row = _one("SELECT last_blocked_at, last_block_reason FROM schedules WHERE id = ?", schid)
    assert row["last_blocked_at"] is None and row["last_block_reason"] is None


def test_auth_block_then_busy_logs_again(authed, tools, launched, caplog):  # noqa: F811
    from asm import scheduler
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    set_valid_until(sid, YESTERDAY)
    with caplog.at_level(logging.WARNING, logger="asm.scheduler"):
        tick(client)
        _run("UPDATE schedules SET next_run_at = NULL WHERE id = ?", schid)   # due again
        other_scan("acme.com", "running")
        tick(client)
    assert len(_warnings(caplog)) == 2
    assert _one("SELECT last_block_reason FROM schedules WHERE id = ?", schid)["last_block_reason"] == scheduler.BUSY_REASON
