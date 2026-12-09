"""Issue #58: set, change, clear or renew only the end date of an existing authorisation (PATCH), so an expired
schedule or finished scan can launch again without re-entering the whole approval."""
import re
from datetime import timedelta

import pytest

from test_pipeline import ready_scan, tools  # noqa: F401  (tools is a fixture)
from test_schedule_auth import (TODAY, YESTERDAY, _one, _run, finished_scan, launched, make_schedule,  # noqa: F401
                                set_valid_until, tick)
from test_stage_rerun_auth import TOMORROW, runs, seeded  # noqa: F401  (runs is a fixture)

NEXT_YEAR = (TODAY + timedelta(days=365)).isoformat()


def patch(client, h, sid, payload):
    return client.request("PATCH", f"/api/scans/{sid}/authorisation", json=payload, headers=h)


def auth_row(sid):
    return _one("SELECT * FROM authorisations WHERE scan_id = ?", sid)


def events(sid):
    from asm.app import state
    db = state.db()
    try:
        return [dict(r) for r in db.all("SELECT stage_key, level, message FROM events WHERE scan_id = ? ORDER BY id", sid)]
    finally:
        db.close()


def msg(old, new):
    return f"Authorisation end date changed: {old or 'none'} → {new or 'none'}"


def block(schid, reason=f"expired on {YESTERDAY}"):
    _run("UPDATE schedules SET last_blocked_at = '2026-12-01T00:00:00+00:00', last_block_reason = ? WHERE id = ?", reason, schid)


def stored_block(schid):
    row = _one("SELECT last_blocked_at, last_block_reason FROM schedules WHERE id = ?", schid)
    return row["last_blocked_at"], row["last_block_reason"]


# ---- set / change / clear ------------------------------------------------------------------------

def test_set_end_date(authed, tools):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    r = patch(client, h, sid, {"valid_until": NEXT_YEAR})
    assert r.status_code == 200, r.text
    assert r.json() == {"valid_until": NEXT_YEAR}
    assert auth_row(sid)["valid_until"] == NEXT_YEAR


def test_change_end_date(authed, tools):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    set_valid_until(sid, TOMORROW)
    assert patch(client, h, sid, {"valid_until": NEXT_YEAR}).status_code == 200
    assert auth_row(sid)["valid_until"] == NEXT_YEAR


def test_clear_end_date(authed, tools):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    set_valid_until(sid, TOMORROW)
    r = patch(client, h, sid, {"valid_until": None})
    assert r.status_code == 200, r.text
    assert r.json() == {"valid_until": None}
    assert auth_row(sid)["valid_until"] is None


def test_today_is_accepted(authed, tools):  # noqa: F811
    """The end date is the last covered day, inclusive: today still covers runs."""
    client, h, sid = finished_scan(authed, tools)
    assert patch(client, h, sid, {"valid_until": TODAY.isoformat()}).status_code == 200
    assert auth_row(sid)["valid_until"] == TODAY.isoformat()


def test_other_fields_unchanged(authed, tools):  # noqa: F811
    """Only the date changes: no silent re-attestation (attested_at stays put), no other field touched."""
    client, h, sid = finished_scan(authed, tools)
    _run("UPDATE authorisations SET attested_at = '2026-11-18T09:00:00+00:00' WHERE scan_id = ?", sid)
    before = auth_row(sid)
    assert patch(client, h, sid, {"valid_until": NEXT_YEAR}).status_code == 200
    after = auth_row(sid)
    assert after.pop("valid_until") == NEXT_YEAR
    before.pop("valid_until")
    assert after == before


@pytest.mark.parametrize("old,new", [(None, NEXT_YEAR), (TOMORROW, NEXT_YEAR), (TOMORROW, None)],
                         ids=["set", "change", "clear"])
def test_edit_is_audited(authed, tools, old, new):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    set_valid_until(sid, old)
    before = len(events(sid))
    assert patch(client, h, sid, {"valid_until": new}).status_code == 200
    added = events(sid)[before:]
    assert added == [{"stage_key": None, "level": "info", "message": msg(old, new)}]


def test_same_date_twice_writes_one_event(authed, tools):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    before = len(events(sid))
    for _ in range(2):
        r = patch(client, h, sid, {"valid_until": NEXT_YEAR})
        assert r.status_code == 200 and r.json() == {"valid_until": NEXT_YEAR}, r.text
    assert events(sid)[before:] == [{"stage_key": None, "level": "info", "message": msg(None, NEXT_YEAR)}]


def test_same_date_still_clears_stale_block(authed, tools, launched):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    set_valid_until(sid, TOMORROW)
    block(schid)
    assert patch(client, h, sid, {"valid_until": TOMORROW}).status_code == 200
    assert stored_block(schid) == (None, None)


def test_humanize_shows_stage_less_info_event():
    """The audit line has no stage: the friendly event log must still show it, unchanged."""
    from asm.humanize import humanize
    text = msg(None, NEXT_YEAR)
    assert humanize(None, "info", text) == {"text": text, "kind": "info", "key": None}


# ---- validation ----------------------------------------------------------------------------------

@pytest.mark.parametrize("payload", [
    {"valid_until": YESTERDAY},                     # past: would only block runs
    {"valid_until": "next week"},
    {"valid_until": "2099-13-01"},
    {"valid_until": 4102444800},                    # a timestamp, not a date
    {"valid_until": "2099-01-01T00:00:00"},         # a datetime, not a date
    {"valid_until": NEXT_YEAR, "approved_by": "Someone Else"},   # only the date can change here
    {},                                             # clearing must be explicit (null)
], ids=["past", "words", "bad-month", "timestamp", "datetime", "extra-field", "empty"])
def test_invalid_payload_rejected(authed, tools, payload):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    set_valid_until(sid, TOMORROW)
    before = auth_row(sid)
    r = patch(client, h, sid, payload)
    assert r.status_code == 422, r.text
    assert auth_row(sid) == before


def test_before_approval_date_rejected(authed, tools):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    _run("UPDATE authorisations SET approved_on = '2099-06-01' WHERE scan_id = ?", sid)
    r = patch(client, h, sid, {"valid_until": "2099-05-31"})
    assert r.status_code == 422 and any(i["field"] == "valid_until" for i in r.json()["issues"]), r.text
    assert auth_row(sid)["valid_until"] is None


def test_approval_date_itself_accepted(authed, tools):  # noqa: F811
    """approved_on is stored as a plain date (put_auth writes date.isoformat()), so the string comparison is a date comparison."""
    client, h, sid = finished_scan(authed, tools)
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", auth_row(sid)["approved_on"])
    _run("UPDATE authorisations SET approved_on = ? WHERE scan_id = ?", TOMORROW, sid)   # not past, so only the approval rule applies
    r = patch(client, h, sid, {"valid_until": TOMORROW})
    assert r.status_code == 200, r.text
    assert auth_row(sid)["valid_until"] == TOMORROW


@pytest.mark.parametrize("status", ["running", "discovering", "awaiting_scope", "draft"])
def test_wrong_status_is_409(authed, tools, status):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    _run("UPDATE scans SET status = ? WHERE id = ?", status, sid)
    r = patch(client, h, sid, {"valid_until": NEXT_YEAR})
    assert r.status_code == 409, r.text
    assert auth_row(sid)["valid_until"] is None


@pytest.mark.parametrize("status", ["scope_confirmed", "interrupted", "completed", "completed_with_errors",
                                    "cancelled", "failed"])
def test_editable_status_allowed(authed, tools, status):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    _run("UPDATE scans SET status = ? WHERE id = ?", status, sid)
    r = patch(client, h, sid, {"valid_until": NEXT_YEAR})
    assert r.status_code == 200, r.text
    assert auth_row(sid)["valid_until"] == NEXT_YEAR


def test_no_authorisation_is_409(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)          # scope confirmed, authorisation step not done
    r = patch(client, h, sid, {"valid_until": NEXT_YEAR})
    assert r.status_code == 409 and "no authorisation" in r.json()["error"], r.text
    assert auth_row(sid) is None


def test_unknown_scan_is_404(authed, tools):  # noqa: F811
    client, h, _ = finished_scan(authed, tools)
    assert patch(client, h, "nope", {"valid_until": NEXT_YEAR}).status_code == 404


# ---- renewal lets launches through again -----------------------------------------------------------

def test_renewal_clears_block_and_tick_launches(authed, tools, launched):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    set_valid_until(sid, YESTERDAY)
    tick(client)
    assert launched == [] and stored_block(schid)[1] == f"expired on {YESTERDAY}"
    assert patch(client, h, sid, {"valid_until": TOMORROW}).status_code == 200
    assert stored_block(schid) == (None, None)            # stale reason gone now, not after the next run
    _run("UPDATE schedules SET next_run_at = NULL WHERE id = ?", schid)   # due again
    tick(client)
    assert len(launched) == 1


def test_renewal_does_not_change_next_run_at(authed, tools, launched):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    _run("UPDATE schedules SET next_run_at = '2099-01-01T00:00:00+00:00' WHERE id = ?", schid)
    set_valid_until(sid, YESTERDAY)
    block(schid)
    assert patch(client, h, sid, {"valid_until": TOMORROW}).status_code == 200
    assert _one("SELECT next_run_at FROM schedules WHERE id = ?", schid)["next_run_at"] == "2099-01-01T00:00:00+00:00"
    assert launched == []


def test_patch_on_clone_leaves_schedule_block(authed, tools, launched):  # noqa: F811
    """A schedule reads its template scan's authorisation: renewing a clone must not hide the template's block."""
    from asm import scheduler
    from asm.app import state
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    db = state.db()
    try:
        clone = scheduler.clone_scan(state, db, sid, origin="schedule")
    finally:
        db.close()
    _run("UPDATE scans SET status = 'completed' WHERE id = ?", clone)
    set_valid_until(sid, YESTERDAY)
    set_valid_until(clone, YESTERDAY)
    block(schid)
    assert patch(client, h, clone, {"valid_until": TOMORROW}).status_code == 200
    assert stored_block(schid) == ("2026-12-01T00:00:00+00:00", f"expired on {YESTERDAY}")
    assert auth_row(sid)["valid_until"] == YESTERDAY


def test_patch_that_leaves_auth_blocked_keeps_block(authed, tools, launched):  # noqa: F811
    """Only clear the stored block when the authorisation now covers a launch."""
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    _run("UPDATE authorisations SET soc_notified = 0 WHERE scan_id = ?", sid)
    block(schid, "SOC not notified")
    assert patch(client, h, sid, {"valid_until": TOMORROW}).status_code == 200
    assert stored_block(schid)[1] == "SOC not notified"


@pytest.mark.parametrize("path", ["/stages/tls/retry", "/rerun", "/run-new"])
def test_renewal_lets_stage_reruns_launch(authed, tools, runs, path):  # noqa: F811
    client, h, sid = seeded(authed, tools)
    set_valid_until(sid, YESTERDAY)
    assert client.post(f"/api/scans/{sid}{path}", headers=h).status_code == 409
    assert patch(client, h, sid, {"valid_until": TOMORROW}).status_code == 200
    r = client.post(f"/api/scans/{sid}{path}", headers=h)
    assert r.status_code == 202, r.text
    assert len(runs) == 1 and runs[0][0] == sid


def test_schedules_list_returns_approved_on(authed, tools, launched):  # noqa: F811
    """The schedule menu's date input needs the template's approval date for its minimum."""
    client, h, sid = finished_scan(authed, tools)
    schid = make_schedule(client, h, sid)
    set_valid_until(sid, NEXT_YEAR)
    r = client.get("/api/schedules", headers=h)
    assert r.status_code == 200, r.text
    row = next(s for s in r.json()["schedules"] if s["id"] == schid)
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", row["approved_on"])
    assert row["approved_on"] == auth_row(sid)["approved_on"]
    assert row["valid_until"] == NEXT_YEAR
