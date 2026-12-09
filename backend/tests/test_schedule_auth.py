"""Issue #54 (part 1): authorisation expiry, one shared check, and a visible block reason on schedules."""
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


def test_tick_runs_when_valid_until_null(authed, tools, launched):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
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
    assert client.put(f"/api/scans/{sid}/authorisation", json={**AUTH, "valid_until": "2026-12-31"}, headers=h).status_code == 200
    assert client.get(f"/api/scans/{sid}/authorisation", headers=h).json()["authorisation"]["valid_until"] == "2026-12-31"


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
