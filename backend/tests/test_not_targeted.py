"""#467: a host or port an active probe didn't target says nothing about its earlier finding, unless the service is shown gone."""
import asyncio
import json

import pytest

from asm import findings as fmod
from asm.runner import StageFailed
from asm.scan_run.intake import _upsert_asset
from asm.scan_run.stages import agent_probe as ap, port_check as pc, service_auth as sa
from asm.scan_run.stages.port_check import _closed
from asm.scan_view.age import checked, unvisited
from test_agent_probe import ctx as agent_ctx  # noqa: F401
from test_service_auth import IP, ctx as service_ctx, fake_net  # noqa: F401

HOST = "mcp.acme.com"


def earlier(c, tool, ref, host, **asset):
    """A finding from a scan before this one."""
    db = c.db()
    try:
        db.run("INSERT INTO scans (rowid, id, root_domain, status, created_at, run_dir) VALUES (0, 's0', 'acme.com', 'completed', '2025-01-01', '/tmp')")
        _upsert_asset(db, "s0", host, **asset)
        fmod.record(db, "s0", "exposure", "high", "open", host, tool, ref)
        return fmod.load(db, "s0")[0]
    finally:
        db.close()


def now(c, host, **asset):
    db = c.db()
    try:
        _upsert_asset(db, c.scan_id, host, **asset)
    finally:
        db.close()


def naabu(c, ip, *ports, status="done", tried=None):
    db = c.db()
    try:
        db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'port_check', ?)", c.scan_id, status)
    finally:
        db.close()
    c.file("services/port_check.json").write_text(json.dumps({ip: {"open": list(ports)} | ({} if tried is None else {"tried": tried})}))


def reads_resolved(f, stage, summary):
    rows = {stage: {"summary": json.dumps(summary)}}
    return checked(f, {stage: "done"}, unvisited(rows))


@pytest.mark.parametrize("case,resolved", [("asked", True), ("down", False), ("capped", False), ("not in the scan", True),
                                           ("no row yet", False),     # a passing DNS failure: the name is still on the target list (#479)
                                           ("web port closed", True), ("nothing open", False)])
def test_agent_probe(agent_ctx, monkeypatch, case, resolved):  # noqa: F811
    c = agent_ctx
    f = earlier(c, "agent-probe", "x", HOST, ips=[IP], web_url=f"https://{HOST}/", is_live=1)
    if case == "not in the scan":
        c.light_hosts.discard(HOST)
    elif case != "no row yet":
        now(c, HOST, ips=[IP])
    targets = [(HOST, f"https://{HOST}/")] if case == "asked" else [("ai.acme.com", "https://ai.acme.com/")]
    if case == "capped":
        now(c, HOST, web_url=f"https://{HOST}/", is_live=1)
    if case == "web port closed":
        naabu(c, IP, 22)
    if case == "nothing open":      # a host that is down looks like this too
        naabu(c, IP)
    monkeypatch.setattr(ap, "agent_targets", lambda _: targets)
    monkeypatch.setattr(ap, "_pin", lambda h: IP)
    monkeypatch.setattr(ap, "_send", lambda *a, **k: {"status": 404, "message": None, "session": None})

    async def confirmed(*a, **k):
        return None
    monkeypatch.setattr(c.runner, "await_confirmation", confirmed)
    assert reads_resolved(f, "agent_probe", asyncio.run(ap.st_agent_probe(c))) is resolved


@pytest.mark.parametrize("case,resolved", [("asked", True), ("not reported", False), ("port closed", True), ("nothing open", False),
                                           ("address left", True)])
def test_service_auth(service_ctx, monkeypatch, case, resolved):  # noqa: F811
    c = service_ctx
    port = 6379 if case == "asked" else 11211
    f = earlier(c, "service-auth", f"{IP}:{port} auth_required: no", "db.acme.com", ips=[IP])
    if case == "port closed":
        now(c, "db.acme.com", ports=[11211])
        naabu(c, IP, 22, tried=[22, 11211])
    if case == "nothing open":
        now(c, "db.acme.com", ports=[11211])
        naabu(c, IP)
    if case == "address left":
        db = c.db()
        try:
            db.run("UPDATE assets SET ips = '[\"93.184.216.99\"]' WHERE scan_id = 's1'")
        finally:
            db.close()
    fake_net(monkeypatch, {6379: b"-NOAUTH\r\n", 9200: (401, b"")})

    async def confirmed(*a, **k):
        return None
    monkeypatch.setattr(c.runner, "await_confirmation", confirmed)
    assert reads_resolved(f, "service_auth", asyncio.run(sa.st_service_auth(c))) is resolved


def test_a_rerun_keeps_what_it_did_not_target(service_ctx, monkeypatch):  # noqa: F811
    c = service_ctx
    db = c.db()
    try:
        fmod.record(db, "s1", "exposure", "high", "open", "db.acme.com", "service-auth", f"{IP}:11211 auth_required: no")
    finally:
        db.close()
    fake_net(monkeypatch, {6379: b"-NOAUTH\r\n", 9200: (401, b"")})

    async def confirmed(*a, **k):
        return None
    monkeypatch.setattr(c.runner, "await_confirmation", confirmed)
    assert asyncio.run(sa.st_service_auth(c))["not_targeted"] == [f"greeting:{IP}:11211"]
    db = c.db()
    try:
        assert len(db.all("SELECT 1 FROM findings WHERE source_tool = 'service-auth'")) == 1
    finally:
        db.close()


@pytest.mark.parametrize("status", ["failed", "cancelled", "skipped", "running"])
def test_a_report_from_a_port_scan_that_did_not_finish_closes_nothing(service_ctx, status):  # noqa: F811
    now(service_ctx, "db.acme.com", ports=[11211])
    naabu(service_ctx, IP, 22, status=status)
    assert not _closed(service_ctx, IP, 11211)


def test_a_pasted_ip_without_an_asset_row_has_not_left_the_scan(service_ctx, monkeypatch):  # noqa: F811
    c, ip = service_ctx, "93.184.216.77"
    f = earlier(c, "service-auth", f"{ip}:6379 auth_required: no", ip, ips=[ip])
    monkeypatch.setattr(sa, "_own_ips", lambda _: {IP: ["db.acme.com"], ip: []})
    fake_net(monkeypatch, {6379: b"-NOAUTH\r\n", 9200: (401, b"")})

    async def confirmed(*a, **k):
        return None
    monkeypatch.setattr(c.runner, "await_confirmation", confirmed)
    monkeypatch.setattr(sa, "targets", lambda _: [(IP, 6379, ["db.acme.com"], "")])
    assert not reads_resolved(f, "service_auth", asyncio.run(sa.st_service_auth(c)))


def test_a_stored_web_url_with_a_bad_port_leaves_the_port_unknown(agent_ctx):  # noqa: F811
    c = agent_ctx
    f = earlier(c, "agent-probe", "x", HOST, ips=[IP])
    db = c.db()
    try:
        db.run("UPDATE assets SET web_url = ? WHERE scan_id = 's0'", f"https://{HOST}:99999/")
    finally:
        db.close()
    now(c, HOST, ips=[IP])
    naabu(c, IP, 22)
    assert ap._not_targeted(c, set()) == {HOST: [f["id"]]}


@pytest.mark.parametrize("tried,closed", [([22, 11211], True), ([22], False), (None, False)])
def test_only_a_port_the_port_scan_was_given_can_read_as_closed(service_ctx, tried, closed):  # noqa: F811
    now(service_ctx, "db.acme.com", ports=[11211])      # added to the assets after the port check ran (#479)
    naabu(service_ctx, IP, 22, tried=tried)
    assert _closed(service_ctx, IP, 11211) is closed


@pytest.mark.parametrize("url", [f"https://{HOST}:99999/", f"https://{HOST}:abc/"])
def test_a_bad_stored_web_url_is_skipped_not_fatal(agent_ctx, url):  # noqa: F811
    c = agent_ctx
    now(c, HOST, web_url=url, is_live=1)
    assert ap.agent_targets(c) == []


@pytest.mark.parametrize("code", [0, 1, -9])
def test_a_naabu_that_exits_non_zero_fails_the_stage_and_records_nothing(service_ctx, monkeypatch, code):  # noqa: F811
    c = service_ctx
    db = c.db()
    try:
        fmod.record(db, "s1", "exposure", "info", "open", "db.acme.com", "naabu", f"{IP}: 8443")
    finally:
        db.close()

    async def run(*a, **k):
        return code
    monkeypatch.setattr(c.runner, "run", run)
    monkeypatch.setattr(pc, "_own_ips", lambda _: {IP: ["db.acme.com"]})
    c.timeout = lambda *a: 1
    if code:
        with pytest.raises(StageFailed):
            asyncio.run(pc.st_port_check(c))
    else:
        asyncio.run(pc.st_port_check(c))
    db = c.db()
    try:
        assert len(db.all("SELECT 1 FROM findings WHERE source_tool = 'naabu' AND title = 'open'")) == bool(code)
    finally:
        db.close()
    report = c.run_dir / "services" / "port_check.json"
    assert report.exists() is not bool(code)
    if not code:
        assert 3389 in json.loads(report.read_text())[IP]["tried"]
