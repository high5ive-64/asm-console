"""Issue #55: stage re-run endpoints (retry, rerun, run-new) must honour the authorisation, like every other launch path."""
import json
from datetime import timedelta

import pytest

from test_pipeline import tools  # noqa: F401  (fixture)
from test_schedule_auth import TODAY, YESTERDAY, _run, finished_scan, set_valid_until

TOMORROW = (TODAY + timedelta(days=1)).isoformat()


@pytest.fixture
def runs(monkeypatch):
    """Replace the pipeline with a recorder: what was launched, and with which stages."""
    from asm import api_run
    calls = []

    def fake(state, sid, only=None, **kw):
        calls.append((sid, only))

        async def _noop():
            return None
        return _noop()

    monkeypatch.setattr(api_run, "run_scan", fake)
    return calls


def seeded(authed, tools):  # noqa: F811
    """A finished scan with two finished stage records, so a reset or a launch is visible."""
    client, h, sid = finished_scan(authed, tools)
    opts = {"stages": ["tls"], "run": {"stages": ["tls"]}}
    _run("UPDATE scans SET options = ? WHERE id = ?", json.dumps(opts), sid)
    for k in ("tls", "consolidate"):
        _run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, ?, 'done', '{\"n\": 3}')", sid, k)
    return client, h, sid


def state_of(sid):
    from asm.app import state
    db = state.db()
    try:
        rows = [tuple(r) for r in db.all("SELECT stage_key, status, summary FROM stages WHERE scan_id = ? ORDER BY stage_key", sid)]
        return rows, db.one("SELECT options FROM scans WHERE id = ?", sid)["options"]
    finally:
        db.close()


def assert_blocked(r):
    assert r.status_code == 409, r.text
    assert f"authorisation expired on {YESTERDAY}" in r.json()["error"], r.text


def test_retry_blocked_when_expired(authed, tools, runs):  # noqa: F811
    client, h, sid = seeded(authed, tools)
    set_valid_until(sid, YESTERDAY)
    before = state_of(sid)
    assert_blocked(client.post(f"/api/scans/{sid}/stages/tls/retry", headers=h))
    assert state_of(sid) == before and runs == []


def test_retry_blocked_for_stage_with_no_record(authed, tools, runs):  # noqa: F811
    """A stage added after the scan ran gets its record created by retry: that write must not happen either."""
    client, h, sid = seeded(authed, tools)
    set_valid_until(sid, YESTERDAY)
    before = state_of(sid)
    assert_blocked(client.post(f"/api/scans/{sid}/stages/email/retry", headers=h))
    assert state_of(sid) == before and runs == []


def test_rerun_all_blocked_when_expired(authed, tools, runs):  # noqa: F811
    client, h, sid = seeded(authed, tools)
    set_valid_until(sid, YESTERDAY)
    before = state_of(sid)
    assert_blocked(client.post(f"/api/scans/{sid}/rerun", headers=h))
    assert state_of(sid) == before and runs == []


def test_run_new_blocked_when_expired(authed, tools, runs):  # noqa: F811
    client, h, sid = seeded(authed, tools)
    set_valid_until(sid, YESTERDAY)
    before = state_of(sid)
    assert_blocked(client.post(f"/api/scans/{sid}/run-new", headers=h))
    assert state_of(sid) == before and runs == []


@pytest.mark.parametrize("path", ["/stages/tls/retry", "/rerun", "/run-new"])
def test_no_authorisation_blocks(authed, tools, runs, path):  # noqa: F811
    client, h, sid = seeded(authed, tools)
    _run("DELETE FROM authorisations WHERE scan_id = ?", sid)
    r = client.post(f"/api/scans/{sid}{path}", headers=h)
    assert r.status_code == 409 and "no completed authorisation" in r.json()["error"], r.text
    assert runs == []


@pytest.mark.parametrize("valid_until", [None, TOMORROW], ids=["no-expiry", "still-valid"])
@pytest.mark.parametrize("path", ["/stages/tls/retry", "/rerun", "/run-new"])
def test_valid_authorisation_still_launches(authed, tools, runs, path, valid_until):  # noqa: F811
    client, h, sid = seeded(authed, tools)
    set_valid_until(sid, valid_until)
    r = client.post(f"/api/scans/{sid}{path}", headers=h)
    assert r.status_code == 202, r.text
    assert len(runs) == 1 and runs[0][0] == sid and "consolidate" in runs[0][1]


def test_consolidate_retry_allowed_when_expired(authed, tools, runs):  # noqa: F811
    """Consolidate only reads the DB and writes metrics: no traffic, so it stays available after approval lapses."""
    client, h, sid = seeded(authed, tools)
    set_valid_until(sid, YESTERDAY)
    r = client.post(f"/api/scans/{sid}/stages/consolidate/retry", headers=h)
    assert r.status_code == 202, r.text
    assert runs == [(sid, ["consolidate"])]


def test_unknown_stage_is_404_even_when_expired(authed, tools, runs):  # noqa: F811
    client, h, sid = seeded(authed, tools)
    set_valid_until(sid, YESTERDAY)
    assert client.post(f"/api/scans/{sid}/stages/nope/retry", headers=h).status_code == 404
    assert runs == []


# ---- #62: the Run page reads the block reason from GET /authorisation --------------------------------------------

def test_get_authorisation_returns_block_reason(authed, tools):  # noqa: F811
    from test_pipeline import ready_scan
    client, h, sid = seeded(authed, tools)
    assert client.get(f"/api/scans/{sid}/authorisation", headers=h).json()["block_reason"] is None
    set_valid_until(sid, YESTERDAY)
    assert client.get(f"/api/scans/{sid}/authorisation", headers=h).json()["block_reason"] == f"expired on {YESTERDAY}"
    set_valid_until(sid, TOMORROW)
    assert client.get(f"/api/scans/{sid}/authorisation", headers=h).json()["block_reason"] is None
    _, _, bare = ready_scan(authed, tools)                  # authorisation step not done
    r = client.get(f"/api/scans/{bare}/authorisation", headers=h).json()
    assert r == {"authorisation": None, "block_reason": "no authorisation"}
