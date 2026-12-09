"""Issue #64: the authorisation wizard (PUT) must refuse an end date in the past, with the same rule as PATCH (#58)."""
from datetime import timedelta

from test_pipeline import AUTH, ready_scan, tools  # noqa: F401  (tools is a fixture)
from test_schedule_auth import TODAY, YESTERDAY, _one, set_valid_until  # noqa: F401
from test_stage_rerun_auth import TOMORROW  # noqa: F401


def put(client, h, sid, **over):
    return client.put(f"/api/scans/{sid}/authorisation", json={**AUTH, **over}, headers=h)


def stored(sid):
    row = _one("SELECT valid_until FROM authorisations WHERE scan_id = ?", sid)
    return row["valid_until"] if row else "missing"


def test_past_end_date_rejected(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    r = put(client, h, sid, valid_until=YESTERDAY)
    assert r.status_code == 422
    assert stored(sid) == "missing"            # nothing was saved


def test_error_names_the_field_and_says_what_to_do(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    issues = put(client, h, sid, valid_until=YESTERDAY).json()["issues"]
    msgs = [i["message"] for i in issues if i["field"] == "valid_until"]
    assert msgs and "in the past" in msgs[0] and "new end date" in msgs[0]


def test_today_is_accepted(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    assert put(client, h, sid, valid_until=TODAY.isoformat()).status_code == 200
    assert stored(sid) == TODAY.isoformat()


def test_tomorrow_is_accepted(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    assert put(client, h, sid, valid_until=TOMORROW).status_code == 200
    assert stored(sid) == TOMORROW


def test_null_is_accepted(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    assert put(client, h, sid, valid_until=None).status_code == 200
    assert put(client, h, sid).status_code == 200      # omitted behaves the same
    assert stored(sid) is None


def test_before_approved_on_still_rejected_with_its_own_message(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    future = (TODAY + timedelta(days=10)).isoformat()
    r = put(client, h, sid, approved_on=future, valid_until=TOMORROW)    # not past, but before the approval date
    assert r.status_code == 422
    msgs = [i["message"] for i in r.json()["issues"] if i["field"] == "valid_until"]
    assert len(msgs) == 1 and "earlier than the approval date" in msgs[0]
    assert put(client, h, sid, approved_on=future, valid_until=future).status_code == 200   # equal is fine


def test_resaving_an_already_expired_authorisation_needs_a_new_date(authed, tools):  # noqa: F811
    """An unchanged stale date is rejected, the message tells the operator to pick a new one; a new date or none works."""
    client, h, sid = ready_scan(authed, tools)
    assert put(client, h, sid, valid_until=TOMORROW).status_code == 200
    set_valid_until(sid, YESTERDAY)                     # time passes: the stored date is now in the past
    assert put(client, h, sid, valid_until=YESTERDAY).status_code == 422
    assert stored(sid) == YESTERDAY                     # the rejected re-save changed nothing
    assert put(client, h, sid, valid_until=TOMORROW).status_code == 200
    assert stored(sid) == TOMORROW
