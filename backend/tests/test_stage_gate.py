"""#121: one confirmation checkpoint for any stage that sends active traffic (ZAP today, the agent probe next).
Keyed by (scan, stage), released by POST /api/scans/{id}/stages/{stage}/confirm, and it times out instead of
holding the scan slot for ever."""
import asyncio

import pytest

from test_pipeline import ready_scan, tools, wait_done  # noqa: F401  (tools is a fixture)
from test_schedule_auth import YESTERDAY, set_valid_until
from test_stage_rerun_auth import TOMORROW
from test_zap_confirm_auth import waiting_zap
from asm import runner as rmod
from asm.db import DB, migrate
from asm.scan_run.context import StageSkip


@pytest.fixture
def run(tmp_path):
    db_path = tmp_path / "asm.db"
    migrate(db_path)
    db = DB(db_path)
    try:
        db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-01-01', ?)",
               str(tmp_path))
    finally:
        db.close()
    yield rmod.Runner(db_path, "s1", tmp_path, []), db_path
    rmod.GATES.clear()


def _stage(db_path, key):
    db = DB(db_path)
    try:
        return db.one("SELECT status FROM stages WHERE scan_id = 's1' AND stage_key = ?", key)["status"]
    finally:
        db.close()


def test_no_answer_skips_the_stage_and_frees_the_gate(run):
    r, _ = run
    with pytest.raises(StageSkip, match="confirmation timed out"):
        asyncio.run(r.await_confirmation("probe", "Confirm the agent probe", timeout=0.05))
    assert rmod.GATES == {}


def test_confirming_releases_only_that_stage(run):
    r, db_path = run

    async def go():
        waits = [asyncio.create_task(r.await_confirmation(s, f"Confirm {s}", timeout=5)) for s in ("probe", "zap")]
        while len(rmod.GATES) < 2:
            await asyncio.sleep(0.01)
        assert rmod.waiting_stages("s1") == ["probe", "zap"] and _stage(db_path, "probe") == "waiting"
        rmod.GATES[("s1", "probe")].set()
        await asyncio.wait_for(waits[0], 3)
        assert not waits[1].done() and rmod.waiting_stages("s1") == ["zap"]    # the other gate still holds
        r.cancelled = True
        with pytest.raises(rmod.StageCancelled):
            await asyncio.wait_for(waits[1], 5)                                 # cancelling the scan ends the wait

    asyncio.run(go())
    assert _stage(db_path, "probe") == "running" and rmod.GATES == {}


def test_generic_route_refuses_a_stage_that_isnt_waiting(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    r = client.post(f"/api/scans/{sid}/stages/probe/confirm", headers=h)
    assert r.status_code == 409 and "probe isn't waiting for confirmation" in r.json()["error"]


def test_generic_route_rechecks_authorisation_then_releases(authed, tools):  # noqa: F811
    client, h, sid, stage = waiting_zap(authed, tools)   # a real run held at ZAP; park a second gate beside it
    gate = rmod.GATES[(sid, "probe")] = asyncio.Event()
    try:
        assert client.get(f"/api/scans/{sid}/stages").json()["waiting"] == ["probe", "zap"]
        set_valid_until(sid, YESTERDAY)
        r = client.post(f"/api/scans/{sid}/stages/probe/confirm", headers=h)
        assert r.status_code == 409 and "expired" in r.json()["error"] and not gate.is_set()
        set_valid_until(sid, TOMORROW)
        r = client.post(f"/api/scans/{sid}/stages/probe/confirm", headers=h)
        assert r.status_code == 200 and r.json() == {"confirmed": "probe"} and gate.is_set()
    finally:
        rmod.GATES.pop((sid, "probe"), None)
    # ZAP's checkpoint answers on the generic route too, and still takes its host choice
    assert client.post(f"/api/scans/{sid}/stages/zap/confirm", json={}, headers=h).status_code == 200
    assert wait_done(client, sid)["status"] == "completed"
