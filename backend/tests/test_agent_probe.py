"""#33: the opt-in agent / MCP probe. Run only against local fake MCP servers (tests/fake_mcp.py)."""
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from fake_mcp import TOOLS, FakeMCP
from test_pipeline import tools  # noqa: F401  (fixture)
from asm import runner as rmod
from asm.api_run import OptionsIn
from asm.db import DB, migrate
from asm.scan_run.context import StageSkip
from asm.scan_run.intake import _upsert_asset
from asm.scan_run.stages import agent_probe as ap
from asm.stages import STAGES


@pytest.fixture
def ctx(tmp_path, monkeypatch):
    monkeypatch.setattr(ap, "_public", lambda host: True)     # the fakes live on 127.0.0.1
    db_path = tmp_path / "asm.db"
    migrate(db_path)
    db = DB(db_path)
    try:
        db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-01-01', ?)",
               str(tmp_path))
    finally:
        db.close()
    runner = rmod.Runner(db_path, "s1", tmp_path, [])

    def file(rel):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        return p
    c = SimpleNamespace(scan_id="s1", runner=runner, db=lambda: DB(db_path), file=file, run_dir=tmp_path,
                        all_hosts={"mcp.acme.com", "agent.acme.com", "copilot.acme.com", "www.acme.com", "127.0.0.1"},
                        settings=SimpleNamespace(user_agent="asm-test"))
    yield c
    rmod.GATES.clear()
    rmod.DECLINED.clear()


def _assets(c, **hosts):
    db = c.db()
    try:
        for host, url in hosts.items():
            _upsert_asset(db, "s1", host.replace("_", "."), is_live=1, web_url=url)
    finally:
        db.close()


def _log(c) -> list[dict]:
    return [json.loads(line) for line in (Path(c.run_dir) / "agent/probe-log.jsonl").read_text().splitlines()]


def _findings(c) -> list[dict]:
    db = c.db()
    try:
        return [dict(r) for r in db.all("SELECT severity, title, host, evidence_ref FROM findings WHERE source_tool = 'agent-probe'")]
    finally:
        db.close()


async def _confirm_when_waiting(stage="agent_probe", decline=False):
    while ("s1", stage) not in rmod.GATES:
        await asyncio.sleep(0.01)
    if decline:
        rmod.DECLINED.add(("s1", stage))
    rmod.GATES[("s1", stage)].set()


def test_off_by_default():
    assert next(s for s in STAGES if s.key == "agent_probe").default is False
    assert "agent_probe" not in OptionsIn().stages


def test_probe_reports_open_and_authenticated_endpoints_and_logs_every_request(ctx):
    with FakeMCP("open") as open_, FakeMCP("auth") as locked, FakeMCP("web") as web:
        _assets(ctx, mcp_acme_com=open_.url + "/", agent_acme_com=locked.url + "/", copilot_acme_com=web.url + "/",
                www_acme_com=open_.url + "/")    # not on the agent surface: never probed

        async def go():
            confirm = asyncio.create_task(_confirm_when_waiting())
            out = await ap.st_agent_probe(ctx)
            await confirm
            return out
        summary = asyncio.run(go())
        assert summary == {"hosts": 3, "open": 1, "auth_required": 1, "no_mcp": 1, "tools_listed": 1}
        # the open server: front-page GET, then the standard handshake; no credentials and never a tool call
        assert [(r["method"], r["path"], (r["body"] or {}).get("method")) for r in open_.requests] == [
            ("GET", "/", None), ("POST", "/mcp", "initialize"), ("POST", "/mcp", "notifications/initialized"),
            ("POST", "/mcp", "tools/list")]
        sent = open_.requests + locked.requests + web.requests
        assert all(r["authorization"] is None for r in sent)
        assert not any((r["body"] or {}).get("method") == "tools/call" for r in sent)
        assert open_.requests[-1]["session"] == "sess-1"           # the session the server handed out
    found = _findings(ctx)
    assert len(found) == 1 and found[0]["severity"] == "high" and found[0]["host"] == "mcp.acme.com"
    assert f"({len(TOOLS)} tools)" in found[0]["title"] and all(t in found[0]["evidence_ref"] for t in TOOLS)
    log = _log(ctx)
    assert len(log) == 4 + 2 + 2 and all({"ts", "host", "target", "kind", "status", "result"} <= set(e) for e in log)
    assert {e["result"] for e in log if e["host"] == "agent.acme.com" and e["kind"] == "mcp initialize"} == {"HTTP 401"}


def test_nothing_is_sent_before_confirmation_and_skip_sends_nothing(ctx):
    with FakeMCP("open") as fake:
        _assets(ctx, mcp_acme_com=fake.url + "/")

        async def go():
            probe = asyncio.create_task(ap.st_agent_probe(ctx))
            while ("s1", "agent_probe") not in rmod.GATES:
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.2)
            assert fake.requests == []                    # held at the checkpoint: no traffic yet
            await _confirm_when_waiting(decline=True)
            await probe
        with pytest.raises(StageSkip, match="skipped by the operator"):
            asyncio.run(go())
        assert fake.requests == [] and rmod.GATES == {} and rmod.DECLINED == set()


def test_redirects_are_reported_not_followed():
    with FakeMCP("web") as fake:
        log: list[dict] = []
        r = ap.probe_host("agent.acme.com", fake.url + "/moved", "asm-test", log.append)
        assert r["front_status"] == 302 and r["auth"] == "no MCP endpoint"
        assert [x["path"] for x in fake.requests] == ["/moved", "/mcp"]    # the metadata address was never fetched


def test_non_public_hosts_are_logged_and_skipped(ctx, monkeypatch):
    monkeypatch.setattr(ap, "_public", lambda host: False)
    with FakeMCP("open") as fake:
        _assets(ctx, mcp_acme_com=fake.url + "/")

        async def go():
            confirm = asyncio.create_task(_confirm_when_waiting())
            out = await ap.st_agent_probe(ctx)
            await confirm
            return out
        assert asyncio.run(go())["hosts"] == 0 and fake.requests == []
    assert _log(ctx)[0]["result"] == "not a public address"


def test_no_agent_hosts_skips_without_asking(ctx):
    _assets(ctx, www_acme_com="https://www.acme.com/")
    with pytest.raises(StageSkip, match="no live AI-agent or MCP hosts"):
        asyncio.run(ap.st_agent_probe(ctx))
    assert rmod.GATES == {}


@pytest.mark.parametrize("raw,ok", [
    ('{"jsonrpc":"2.0","id":1,"result":{}}', True),
    ('event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{}}\n\n', True),
    ("<html>login</html>", False),
    ('{"hello": "world"}', False),
])
def test_jsonrpc_message_reads_json_and_sse(raw, ok):
    assert (ap.jsonrpc_message(raw) is not None) is ok


def test_skip_route_declines_a_waiting_stage(authed, tools):  # noqa: F811
    from test_pipeline import ready_scan
    client, h, sid = ready_scan(authed, tools)
    assert client.post(f"/api/scans/{sid}/stages/agent_probe/skip", headers=h).status_code == 409
    gate = rmod.GATES[(sid, "agent_probe")] = asyncio.Event()
    try:
        r = client.post(f"/api/scans/{sid}/stages/agent_probe/skip", headers=h)
        assert r.status_code == 200 and r.json() == {"skipped": "agent_probe"}
        assert gate.is_set() and (sid, "agent_probe") in rmod.DECLINED
    finally:
        rmod.GATES.pop((sid, "agent_probe"), None)
        rmod.DECLINED.discard((sid, "agent_probe"))


def test_only_in_scope_names_are_contacted_and_only_their_front_page(ctx):
    _assets(ctx, mcp_acme_com="http://127.0.0.1:9/some/path?q=1", agent_acme_com="http://user:pw@10.0.0.5:8080/")
    assert ap.agent_targets(ctx) == [("mcp.acme.com", "http://127.0.0.1:9/")]   # 10.0.0.5 isn't in scope; path and query dropped


def test_server_supplied_names_are_cleaned():
    assert ap._clean("evil<script>\nname") == "evilscriptname"
    assert ap._clean(None) is None and ap._clean("<>") is None


def test_a_slow_drip_cant_hold_the_probe(monkeypatch):
    import time
    monkeypatch.setattr(ap, "READ_DEADLINE_S", 0.5)
    with FakeMCP("web") as fake:
        t0 = time.monotonic()
        r = ap._send(fake.url + "/drip", "asm-test")
        assert time.monotonic() - t0 < 3 and r["status"] == 200 and r["message"] is None
