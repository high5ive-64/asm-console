"""Issue #61: confirming ZAP's host choice releases a gated, active stage, so it must re-check the authorisation first."""
from asgi_client import pump
from test_pipeline import AUTH, ready_scan, tools, wait_done  # noqa: F401  (tools is a fixture)
from test_schedule_auth import YESTERDAY, _run, set_valid_until
from test_stage_rerun_auth import TOMORROW


def waiting_zap(authed, tools):  # noqa: F811
    """A real run parked at ZAP's host-choice gate (the other stages carry on)."""
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json={**AUTH, "valid_until": TOMORROW}, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"stages": ["bbot_light", "tls", "zap", "email"], "zap_confirm_targets": True,
                                                   "zap_active": True, "zap_active_minutes": 5}, headers=h)
    client.post(f"/api/scans/{sid}/start?confirm=active", headers=h)
    stage = lambda k: next(s for s in client.get(f"/api/scans/{sid}/stages").json()["stages"] if s["key"] == k)
    assert pump(client, lambda: stage("zap")["status"] == "waiting", timeout=20)
    assert pump(client, lambda: stage("email")["status"] == "done", timeout=20)
    return client, h, sid, stage


def confirm(client, h, sid):
    return client.post(f"/api/scans/{sid}/zap/confirm", json={}, headers=h)


def gate_is_set(sid):
    from asm.runner import GATES
    return GATES[(sid, "zap")].is_set()


def finish(client, h, sid):
    """Release the gate with a valid authorisation and let the run end, so no task is left waiting."""
    set_valid_until(sid, TOMORROW)
    assert confirm(client, h, sid).status_code == 200
    assert wait_done(client, sid)["status"] == "completed"


def test_confirm_releases_when_authorised(authed, tools):  # noqa: F811
    client, h, sid, stage = waiting_zap(authed, tools)
    r = confirm(client, h, sid)
    assert r.status_code == 200 and r.json()["confirmed"] >= 1
    assert wait_done(client, sid)["status"] == "completed"


def test_confirm_blocked_when_authorisation_expired_mid_run(authed, tools):  # noqa: F811
    client, h, sid, stage = waiting_zap(authed, tools)
    set_valid_until(sid, YESTERDAY)
    r = confirm(client, h, sid)
    assert r.status_code == 409 and f"authorisation expired on {YESTERDAY}" in r.json()["error"], r.text
    assert not gate_is_set(sid) and stage("zap")["status"] == "waiting"     # still gated, nothing released
    assert stage("email")["status"] == "done"                              # an unrelated stage is untouched
    finish(client, h, sid)


def test_confirm_blocked_when_there_is_no_authorisation(authed, tools):  # noqa: F811
    client, h, sid, stage = waiting_zap(authed, tools)
    _run("UPDATE authorisations SET attested = 0 WHERE scan_id = ?", sid)
    r = confirm(client, h, sid)
    assert r.status_code == 409 and "authorisation not attested" in r.json()["error"], r.text
    assert not gate_is_set(sid)
    _run("UPDATE authorisations SET attested = 1 WHERE scan_id = ?", sid)
    from test_schedule_auth import _one
    saved = dict(_one("SELECT * FROM authorisations WHERE scan_id = ?", sid))
    _run("DELETE FROM authorisations WHERE scan_id = ?", sid)
    r = confirm(client, h, sid)
    assert r.status_code == 409 and "no completed authorisation" in r.json()["error"], r.text
    assert not gate_is_set(sid) and stage("zap")["status"] == "waiting"
    cols = list(saved)
    _run(f"INSERT INTO authorisations ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})", *saved.values())   # restore
    finish(client, h, sid)


def test_confirm_with_nothing_waiting_is_unchanged(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    r = confirm(client, h, sid)
    assert r.status_code == 409 and "isn't waiting" in r.json()["error"]
