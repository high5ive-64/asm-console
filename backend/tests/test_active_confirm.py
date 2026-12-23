"""Issues #288, #292: every route that launches stages needs ?confirm=active when a stage about to run is active,
and a 428 comes before any side effect."""
import asyncio
import json
from pathlib import Path

import pytest

from test_pipeline import AUTH, ready_scan, tools, wait_done  # noqa: F401  (tools is a fixture)
from test_schedule_auth import _one, _run, set_valid_until
from test_stage_rerun_auth import YESTERDAY, runs, seeded, state_of  # noqa: F401

from asm.stages import STAGES

TITLE = {s.key: s.title for s in STAGES}
# (stage that becomes active, the switch that makes it so; "" = active by its StageDef)
ACTIVE_CASES = [("port_check", ""), ("bbot_light", "bbot_active"), ("zap", "zap_active"), ("dns", "dns_bruteforce"),
                ("tls_deep", "testssl_vuln_checks"), ("lookalikes", "lookalike_probe"), ("squat", "opensquat_portcheck"),
                ("spiderfoot", "spiderfoot_usecase")]
SWITCHED = ACTIVE_CASES[1:-1]        # default=True stages, the only ones /run-new can add
ON = {"spiderfoot_usecase": "footprint"}     # a mode, not a tick box; every other switch is on when True
ROUTES = ["resume", "rerun", "run-new", "retry"]
NO_CONFIRM = ["", "?confirm=1"]


def prepare(authed, tools, route, key, switch, stage_status="pending", stages=None):  # noqa: F811
    """A scan on which `route` would run `key`. stage_status None = the scan has no record of that stage.
    Returns (client, headers, scan id, path)."""
    client, h, sid = seeded(authed, tools)
    run = {"stages": stages or [key, "tls"], **({switch: ON.get(switch, True)} if switch else {})}
    _run("UPDATE scans SET options = ?, status = ? WHERE id = ?", json.dumps({**run, "run": run}),
         "interrupted" if route == "resume" else "completed", sid)
    _run("DELETE FROM stages WHERE scan_id = ? AND stage_key = ?", sid, key)
    if route in ("resume", "rerun") and stage_status:
        _run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, ?, ?)", sid, key, stage_status)
    path = {"resume": "start", "rerun": "rerun", "run-new": "run-new", "retry": f"stages/{key}/retry"}[route]
    return client, h, sid, f"/api/scans/{sid}/{path}"


def snapshot(sid):
    return state_of(sid), _one("SELECT status, options, finished_at, tool_versions FROM scans WHERE id = ?", sid)


def cases():
    for route in ROUTES:
        for key, switch in (SWITCHED if route == "run-new" else ACTIVE_CASES):
            yield pytest.param(route, key, switch, id=f"{route}-{switch or key}")


@pytest.mark.parametrize("query", NO_CONFIRM, ids=["none", "confirm=1"])
@pytest.mark.parametrize("route,key,switch", cases())
def test_active_launch_without_confirm_is_428_and_changes_nothing(authed, tools, runs, route, key, switch, query):  # noqa: F811
    client, h, sid, url = prepare(authed, tools, route, key, switch)
    before = snapshot(sid)
    r = client.post(url + query, headers=h)
    assert r.status_code == 428, r.text
    assert snapshot(sid) == before and runs == []


@pytest.mark.parametrize("route,key,switch", cases())
def test_428_names_the_active_stage_and_no_passive_one(authed, tools, runs, route, key, switch):  # noqa: F811
    client, h, sid, url = prepare(authed, tools, route, key, switch)
    r = client.post(url, headers=h)
    assert r.status_code == 428, r.text
    error = r.json()["error"]
    assert TITLE[key] in error
    assert not [t for k, t in TITLE.items() if k != key and t in error]


def test_428_names_every_active_stage(authed, tools, runs):  # noqa: F811
    client, h, sid, url = prepare(authed, tools, "rerun", "port_check", "bbot_active",
                                  stages=["port_check", "bbot_light", "tls"])
    r = client.post(url, headers=h)
    assert r.status_code == 428, r.text
    assert TITLE["port_check"] in r.json()["error"] and TITLE["bbot_light"] in r.json()["error"]


@pytest.mark.parametrize("route,key,switch", cases())
def test_confirm_active_launches(authed, tools, runs, route, key, switch):  # noqa: F811
    client, h, sid, url = prepare(authed, tools, route, key, switch)
    r = client.post(url + "?confirm=active", headers=h)
    assert r.status_code == 202, r.text
    assert len(runs) == 1 and runs[0][0] == sid


@pytest.mark.parametrize("scan_status", ["interrupted", "cancelled"])
@pytest.mark.parametrize("stage_status", ["pending", "cancelled", "failed", None], ids=lambda s: s or "no-record")
def test_resume_needs_confirm_while_an_active_stage_is_not_done(authed, tools, runs, scan_status, stage_status):  # noqa: F811
    client, h, sid, url = prepare(authed, tools, "resume", "port_check", "", stage_status)
    _run("UPDATE scans SET status = ? WHERE id = ?", scan_status, sid)
    before = snapshot(sid)
    r = client.post(url, headers=h)
    assert r.status_code == 428, r.text
    assert snapshot(sid) == before and runs == []


@pytest.mark.parametrize("route,key,switch,status,stages", [
    ("resume", "port_check", "", "done", None),                 # the active stage already finished
    ("resume", "bbot_light", "bbot_active", "done", None),
    ("resume", "email", "", "pending", None),                   # nothing active
    ("resume", "zap", "zap_active", "pending", ["tls"]),        # switch on, stage not chosen
    ("rerun", "email", "", "done", None),
    ("rerun", "zap", "zap_active", "done", ["tls"]),            # switch on, stage not enabled
    ("run-new", "port_check", "", None, None),                  # off by default: run-new never adds it
    ("retry", "email", "", None, None),
], ids=["resume-done", "resume-done-switch", "resume-passive", "resume-not-chosen", "rerun-passive",
        "rerun-not-enabled", "run-new-off-by-default", "retry-passive"])
def test_no_confirm_needed_when_nothing_active_would_run(authed, tools, runs, route, key, switch, status, stages):  # noqa: F811
    client, h, sid, url = prepare(authed, tools, route, key, switch, status, stages)
    r = client.post(url, headers=h)
    assert r.status_code == 202, r.text
    assert len(runs) == 1


def test_run_new_needs_no_confirm_when_the_switched_stage_already_has_a_record(authed, tools, runs):  # noqa: F811
    client, h, sid, url = prepare(authed, tools, "run-new", "bbot_light", "bbot_active")
    _run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'bbot_light', 'done')", sid)
    assert client.post(url, headers=h).status_code == 202
    assert "bbot_light" not in runs[0][1]


@pytest.mark.parametrize("query", ["", "?confirm=active"], ids=["unconfirmed", "confirmed"])
@pytest.mark.parametrize("route", ROUTES)
def test_expired_authorisation_is_409_before_and_after_confirming(authed, tools, runs, route, query):  # noqa: F811
    client, h, sid, url = prepare(authed, tools, route, "bbot_light", "bbot_active")
    set_valid_until(sid, YESTERDAY)
    before = snapshot(sid)
    r = client.post(url + query, headers=h)
    assert r.status_code == 409 and f"expired on {YESTERDAY}" in r.json()["error"], r.text
    assert snapshot(sid) == before and runs == []


def test_rerun_after_switching_bbot_active_on_a_finished_passive_scan_sends_nothing(authed, tools):  # noqa: F811
    """End to end with stubbed tools: the path the issues describe."""
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "tls"]}, headers=h)
    assert client.post(f"/api/scans/{sid}/start", headers=h).status_code == 202
    wait_done(client, sid)
    assert client.request("PATCH", f"/api/scans/{sid}/switches", json={"bbot_active": True}, headers=h).status_code == 200
    calls = tools / "home" / "bbot_calls.log"
    before, sent = snapshot(sid), calls.read_text()
    r = client.post(f"/api/scans/{sid}/rerun", headers=h)
    assert r.status_code == 428, r.text
    assert snapshot(sid) == before and calls.read_text() == sent


def test_every_active_switch_is_described_in_the_refusal(authed, tools, runs):  # noqa: F811
    """A stage title can sound passive ("Web hygiene (ZAP passive)"), so the refusal says what the switch adds."""
    from asm.stages import ACTIVE_LABELS, ACTIVE_WHEN
    assert set(ACTIVE_LABELS) == set(ACTIVE_WHEN.values())
    client, h, sid = seeded(authed, tools)
    opts = {"stages": list(ACTIVE_WHEN), **{sw: ON.get(sw, True) for sw in ACTIVE_WHEN.values()}}
    _run("UPDATE scans SET options = ? WHERE id = ?", json.dumps({**opts, "run": opts}), sid)
    error = client.post(f"/api/scans/{sid}/rerun", headers=h).json()["error"]
    assert all(label in error for label in ACTIVE_LABELS.values()) and runs == []


@pytest.mark.parametrize("usecase,status", [("passive", 202), ("footprint", 428), ("investigate", 428), ("all", 428)])
def test_only_spiderfoots_passive_use_case_runs_without_confirm(authed, tools, runs, usecase, status):  # noqa: F811
    client, h, sid = seeded(authed, tools)
    run = {"stages": ["spiderfoot"], "spiderfoot_usecase": usecase}
    _run("UPDATE scans SET options = ? WHERE id = ?", json.dumps({**run, "run": run}), sid)
    assert client.post(f"/api/scans/{sid}/rerun", headers=h).status_code == status


def test_every_switch_set_to_active_is_reset_for_a_schedule():
    from asm.scheduler import without_active
    from asm.stages import ACTIVE_WHEN, active_now
    run = {"stages": list(ACTIVE_WHEN), **{sw: ON.get(sw, True) for sw in ACTIVE_WHEN.values()}}
    out = without_active({**run, "run": run})
    for layer in (out, out["run"]):
        assert layer["stages"] == list(ACTIVE_WHEN)                    # the passive part of each stage still runs
        assert not [k for k in ACTIVE_WHEN if active_now(k, layer)]
        assert layer["spiderfoot_usecase"] == "passive"                # still a valid option value


# ---- #298: from the check until the pipeline reads them, the options can't change -------------------------------------

def held(monkeypatch, module):
    """Replace the pipeline with one that waits, as if its task had not run yet."""
    release = asyncio.Event()

    async def fake(state, sid, **kw):
        await release.wait()
    monkeypatch.setattr(module, "run_scan", fake)
    return release


def assert_locked(client, h, sid):
    before = _one("SELECT options FROM scans WHERE id = ?", sid)
    for r in (client.request("PATCH", f"/api/scans/{sid}/switches", json={"dns_bruteforce": True}, headers=h),
              client.put(f"/api/scans/{sid}/options", json={"stages": ["port_check"]}, headers=h)):
        assert r.status_code == 409 and "running" in r.json()["error"], r.text
    assert _one("SELECT options FROM scans WHERE id = ?", sid) == before


@pytest.mark.parametrize("route", ROUTES)
def test_options_are_locked_as_soon_as_a_launch_is_accepted(authed, tools, monkeypatch, route):  # noqa: F811
    from asm import api_run
    release = held(monkeypatch, api_run)
    client, h, sid, url = prepare(authed, tools, route, "dns", "")
    r = client.post(url, headers=h)
    assert r.status_code == 202, r.text
    assert_locked(client, h, sid)
    client.loop.call_soon_threadsafe(release.set)


def test_a_scheduled_scans_options_are_locked_too(authed, tools, monkeypatch):  # noqa: F811
    from asm import scheduler
    from asm.app import state
    release = held(monkeypatch, scheduler)
    client, h, sid = seeded(authed, tools)

    async def go():
        db = state.db()
        try:
            new = scheduler.clone_scan(state, db, sid, origin="schedule")
        finally:
            db.close()
        scheduler.launch(state, new)
        return new
    assert_locked(client, h, client.loop.run_until_complete(go()))
    client.loop.call_soon_threadsafe(release.set)


@pytest.mark.parametrize("snapshot_text", [None, "{}"], ids=["missing", "incomplete"])
@pytest.mark.parametrize("route,ends", [("rerun", "failed"), ("resume", "interrupted")])
def test_a_scan_that_cannot_start_is_not_stuck(authed, tools, caplog, route, ends, snapshot_text):  # noqa: F811
    """Not left on "running", where it could be neither started again nor changed. A resume can be tried again."""
    from asm.runner import ACTIVE
    client, h, sid, url = prepare(authed, tools, route, "dns", "")
    snap = Path(_one("SELECT run_dir FROM scans WHERE id = ?", sid)["run_dir"]) / "scope" / "snapshot.json"
    assert not snap.exists()
    if snapshot_text:
        snap.parent.mkdir(parents=True, exist_ok=True)
        snap.write_text(snapshot_text)
    assert client.post(url, headers=h).status_code == 202
    for _ in range(50):
        if _one("SELECT status FROM scans WHERE id = ?", sid)["status"] != "running":
            break
        client.get(f"/api/scans/{sid}/options", headers=h)
    assert _one("SELECT status FROM scans WHERE id = ?", sid)["status"] == ends and sid not in ACTIVE
    assert "could not start" in _one("SELECT message FROM events WHERE scan_id = ? AND level = 'error'", sid)["message"]
    assert "Error" in caplog.text and client.post(url, headers=h).status_code == 202
