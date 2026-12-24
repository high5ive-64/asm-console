"""#467: a host or port an active probe didn't target says nothing about its earlier finding, unless the service is shown gone."""
import asyncio
import json

import pytest

from asm import findings as fmod
from asm.scan_run.intake import _upsert_asset
from asm.scan_run.stages import agent_probe as ap, service_auth as sa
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


def naabu(c, ip, *ports, status="done"):
    db = c.db()
    try:
        db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'port_check', ?)", c.scan_id, status)
    finally:
        db.close()
    c.file("services/port_check.json").write_text(json.dumps({ip: {"open": list(ports)}}))


def reads_resolved(f, stage, summary):
    rows = {stage: {"summary": json.dumps(summary)}}
    return checked(f, {stage: "done"}, unvisited(rows))


@pytest.mark.parametrize("case,resolved", [("asked", True), ("down", False), ("capped", False), ("not in the scan", True),
                                           ("web port closed", True), ("nothing open", False)])
def test_agent_probe(agent_ctx, monkeypatch, case, resolved):  # noqa: F811
    c = agent_ctx
    f = earlier(c, "agent-probe", "x", HOST, ips=[IP], web_url=f"https://{HOST}/", is_live=1)
    if case != "not in the scan":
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
        naabu(c, IP, 22)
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
