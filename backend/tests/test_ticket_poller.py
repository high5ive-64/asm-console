"""#87: the background ticket poller resolves a host's findings when its ticket closes, without anyone opening
Triage. Against the local fake ServiceNow only (tests/fake_servicenow.py on 127.0.0.1)."""
import asyncio

import pytest

from fake_servicenow import FakeServiceNow
from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)
from test_servicenow import creds
from test_tickets import _set
from asm import findings, ticket_poller
from asm.secrets_store import SecretStore


@pytest.fixture
def sn():
    fake = FakeServiceNow().start()
    yield fake
    fake.stop()


def _scan_with_ticket(authed, tools, sn):  # noqa: F811
    """A completed scan whose acme.com host has one critical finding and a linked ServiceNow incident."""
    from asm.app import state
    client, h, sid = ready_scan(authed, tools)
    _set(client, h, creds(sn))
    db = state.db()
    try:
        fid = findings.record(db, sid, "vulns", "critical", "Open admin panel", "acme.com", "test-tool")
        db.run("UPDATE scans SET status = 'completed' WHERE id = ?", sid)
    finally:
        db.close()
    assert client.post(f"/api/scans/{sid}/triage/ticket", json={"host": "acme.com"}, headers=h).status_code == 201
    return client, h, sid, fid


def _poll():
    from asm.app import state
    db = state.db()
    try:
        return ticket_poller.poll_once(db, SecretStore(db, state.master_key))
    finally:
        db.close()


def _set_status(sid, status):
    from asm.app import state
    db = state.db()
    try:
        db.run("UPDATE scans SET status = ? WHERE id = ?", status, sid)
    finally:
        db.close()


def test_a_closed_ticket_resolves_without_opening_triage(authed, tools, sn):  # noqa: F811
    client, h, sid, fid = _scan_with_ticket(authed, tools, sn)
    status = lambda: {f["id"]: f["status"] for f in client.get(f"/api/scans/{sid}/findings", headers=h).json()["findings"]}[fid]  # noqa: E731
    assert _poll() == {"checked": 1, "resolved": 0, "reopened": 0, "skipped": 0} and status() == "observation"
    sn.set_state("INC0010001", "6")                       # resolved in ServiceNow
    assert _poll()["resolved"] == 1 and status() == "resolved"
    assert _poll()["resolved"] == 0                       # no change, no action
    sn.set_state("INC0010001", "2")                       # reopened
    assert _poll()["reopened"] == 1 and status() == "observation"
    assert all(r["method"] == "GET" for r in sn.requests if "/incident?" in r["path"])   # polling only reads


def test_only_the_latest_completed_scan_and_only_with_credentials(authed, tools, sn, monkeypatch):  # noqa: F811
    client, h, sid, _ = _scan_with_ticket(authed, tools, sn)
    _set_status(sid, "running")
    assert _poll()["checked"] == 0                        # not completed: not polled
    _set_status(sid, "completed")
    monkeypatch.setattr(ticket_poller, "MAX_PER_PROVIDER", 0)
    assert _poll() == {"checked": 0, "resolved": 0, "reopened": 0, "skipped": 1}   # over the per-provider cap
    monkeypatch.undo()
    for k in ("servicenow_instance", "servicenow_user", "servicenow_password"):
        client.delete(f"/api/secrets/{k}", headers=h)
    before = len(sn.requests)
    assert _poll() == {"checked": 0, "resolved": 0, "reopened": 0, "skipped": 0}   # ticketing off: nothing asked
    assert len(sn.requests) == before


def test_the_loop_runs_passes_and_survives_a_failure(monkeypatch):
    calls = []

    def fake_pass(state):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("provider down")
        return {"checked": 1, "resolved": 0, "reopened": 0, "skipped": 0}

    monkeypatch.setattr(ticket_poller, "_pass", fake_pass)

    async def run():
        task = asyncio.create_task(ticket_poller.ticket_poll_loop(object(), minutes=0.0002))   # ~12 ms between passes
        while len(calls) < 3:
            await asyncio.sleep(0.01)
        task.cancel()

    asyncio.run(asyncio.wait_for(run(), 5))
    assert len(calls) >= 3                                # the first pass failed; later passes still ran


def test_the_app_starts_the_poller_only_when_enabled(monkeypatch, tmp_path):
    from asm import config
    from asm.app import create_app
    from asgi_client import Client
    started = []

    async def fake_loop(state, minutes):
        started.append(minutes)
        await asyncio.sleep(3600)

    monkeypatch.setattr(ticket_poller, "ticket_poll_loop", fake_loop)
    for minutes, want in (("0", []), ("2.5", [2.5])):
        started.clear()
        monkeypatch.setenv("ASM_DATA_DIR", str(tmp_path / f"d{minutes}"))
        monkeypatch.setenv("ASM_SECRETS_DIR", str(tmp_path / f"s{minutes}"))
        monkeypatch.setenv("ASM_STATIC_DIR", str(tmp_path / "static"))
        monkeypatch.setenv("ASM_TICKET_POLL_MINUTES", minutes)
        client = Client(create_app(config.load(), check_tools=False))
        client.get("/api/health")
        client.close()
        assert started == want


def test_a_status_read_before_a_re_link_changes_nothing(authed, tools, sn):  # noqa: F811
    """The poll read ticket A, the host was re-linked to B meanwhile: A's 'closed' must not resolve B's host."""
    from asm.app import state
    client, h, sid, fid = _scan_with_ticket(authed, tools, sn)
    db = state.db()
    try:
        old = db.one("SELECT ticket FROM triage WHERE scan_id = ? AND host = 'acme.com'", sid)["ticket"]
        db.run("UPDATE triage SET ticket = 'https://github.com/acme/infra/issues/9', ticket_state = NULL WHERE scan_id = ? AND host = 'acme.com'", sid)
        assert findings.apply_ticket_state(db, sid, "acme.com", "closed", expect_ticket=old) == {"resolved": 0, "reopened": 0}
        assert db.one("SELECT ticket_state FROM triage WHERE scan_id = ? AND host = 'acme.com'", sid)["ticket_state"] is None
        assert db.one("SELECT status FROM findings WHERE id = ?", fid)["status"] == "observation"
    finally:
        db.close()


def _later_scan(sid, status="completed", hosts=()):
    """A newer scan of the same domain, with these hosts and no triage of its own."""
    from asm.app import state
    db = state.db()
    try:
        db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) SELECT 'later', root_domain, ?, created_at, run_dir FROM scans WHERE id = ?", status, sid)
        for h in hosts:
            db.run("INSERT INTO assets (scan_id, host) VALUES ('later', ?)", h)
    finally:
        db.close()


def test_a_scan_that_completed_with_errors_is_polled(authed, tools, sn):  # noqa: F811
    _, _, sid, _ = _scan_with_ticket(authed, tools, sn)
    _set_status(sid, "completed_with_errors")
    assert _poll()["checked"] == 1


def test_a_gone_hosts_ticket_is_polled_until_it_closes(authed, tools, sn):  # noqa: F811
    _, _, sid, _ = _scan_with_ticket(authed, tools, sn)
    _later_scan(sid)
    assert _poll()["checked"] == 1
    sn.set_state("INC0010001", "6")
    assert _poll()["resolved"] == 1
    assert _poll()["checked"] == 0                        # closed: nothing more to ask about


def test_a_ticket_unlinked_from_a_host_that_is_still_there_is_not_polled(authed, tools, sn):  # noqa: F811
    _, _, sid, _ = _scan_with_ticket(authed, tools, sn)
    _later_scan(sid, hosts=["acme.com"])
    assert _poll()["checked"] == 0
