"""#33: the opt-in agent / MCP probe. Run only against local fake MCP servers (tests/fake_mcp.py)."""
import asyncio
import http.client
import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from fake_mcp import TOOLS, FakeMCP
from test_pipeline import tools  # noqa: F401  (fixture)
from asm import runner as rmod
from asm import safe_http
from asm.api_run import OptionsIn
from asm.db import DB, migrate
from asm.findings import CLOSED_STATUSES
from asm.scan_run.context import StageSkip
from asm.scan_run.intake import NOT_ASKED, _upsert_asset
from asm.scan_run.stages import agent_probe as ap
from asm.stages import STAGES


@pytest.fixture
def ctx(tmp_path, monkeypatch):
    monkeypatch.setattr(ap, "_pin", lambda host: "127.0.0.1")     # the fakes live on 127.0.0.1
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
    c = SimpleNamespace(scan_id="s1", first=lambda stage, items, limit, what: items[:limit],
                        runner=runner, db=lambda: DB(db_path), file=file, run_dir=tmp_path,
                        light_hosts={"mcp.acme.com", "agent.acme.com", "copilot.acme.com", "www.acme.com", "127.0.0.1"},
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
        r = ap.probe_host("agent.acme.com", fake.url + "/moved", "127.0.0.1", "asm-test", log.append)
        assert r["front_status"] == 302 and r["auth"] == "no MCP endpoint"
        assert [x["path"] for x in fake.requests] == ["/moved", "/mcp"]    # the metadata address was never fetched


def test_non_public_hosts_are_logged_and_skipped(ctx, monkeypatch):
    monkeypatch.setattr(ap, "_pin", lambda host: None)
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
        r = ap._send(fake.url + "/drip", "127.0.0.1", "asm-test")
        assert time.monotonic() - t0 < 3 and r["status"] == 200 and r["message"] is None
        assert r["cut"]      # ran out of time: not an answer (#455)


# ---- DNS rebinding: resolve once, connect to that address ------------------------------------------------
def _resolver(answers: dict, calls: list):
    """getaddrinfo that answers for the names in `answers` and passes IP literals (the pinned connect) through."""
    real = safe_http.socket.getaddrinfo

    def fake(host, *args, **kwargs):
        if host in answers:
            calls.append(host)
            if answers[host] is None:
                raise OSError("no such host")
            return [(2, 1, 6, "", (ip, 0)) for ip in answers[host]]
        return real(host, *args, **kwargs)
    return fake


@pytest.mark.parametrize("answers, pinned", [
    (["93.184.216.34"], "93.184.216.34"),
    (["93.184.216.34", "10.0.0.5"], None),          # one private answer refuses the host
    (["169.254.169.254"], None),                     # cloud metadata
    (["127.0.0.1"], None),
    (["fe80::1%en0"], None),                         # scoped: not a plain address
    ([], None),
    (None, None),                                    # doesn't resolve
])
def test_only_an_all_public_answer_is_pinned(monkeypatch, answers, pinned):
    monkeypatch.setattr(safe_http.socket, "getaddrinfo", _resolver({"mcp.acme.com": answers}, []))
    assert safe_http.public_ip("mcp.acme.com") == pinned


def test_requests_go_to_the_pinned_address_whatever_the_name_now_resolves_to(monkeypatch):
    """The rebinding attack: the name passed the public check, then re-resolves to an internal address. The
    probe never looks it up again; it connects to the address it checked, and still names the host."""
    calls: list = []
    monkeypatch.setattr(safe_http.socket, "getaddrinfo", _resolver({"mcp.acme.com": ["10.0.0.5"]}, calls))
    with FakeMCP("open") as fake:
        port = fake.url.rsplit(":", 1)[1]
        log: list[dict] = []
        r = ap.probe_host("mcp.acme.com", f"http://mcp.acme.com:{port}/", "127.0.0.1", "asm-test", log.append)
        assert r["auth"] == "open" and fake.requests                     # reached the pinned fake, not 10.0.0.5
        assert {q["host"] for q in fake.requests} == {f"mcp.acme.com:{port}"}
    assert calls == []                                                   # the name was never resolved again



def test_https_connects_to_the_pinned_address_but_verifies_the_hostname(monkeypatch):
    """TLS must still send the name (SNI) and check the certificate against it, not against the IP."""
    seen: dict = {}

    class Ctx:
        def wrap_socket(self, sock, server_hostname=None, do_handshake_on_connect=True):
            seen["sni"] = server_hostname
            return SimpleNamespace(do_handshake=lambda: None)
    monkeypatch.setattr(safe_http.socket, "create_connection", lambda addr, *a, **k: seen.setdefault("addr", addr) and object())
    conn = safe_http.PinnedHTTPS("mcp.acme.com", 443, ip="93.184.216.34", context=Ctx())
    conn.connect()
    conn._deadline.cancel()      # or its timer later shuts down the stub, and raises in its thread (#462)
    assert seen == {"addr": ("93.184.216.34", 443), "sni": "mcp.acme.com"}


def _run(c):
    async def go():
        confirm = asyncio.create_task(_confirm_when_waiting())
        out = await ap.st_agent_probe(c)
        await confirm
        return out
    return asyncio.run(go())


def test_no_answer_on_a_rerun_keeps_the_finding_as_not_checked(ctx, monkeypatch):      # #455
    """Scripted answers, so a timeout and a cut-off reply need no waiting."""
    _assets(ctx, mcp_acme_com="https://mcp.acme.com/")
    ok = {"status": 200, "message": {"jsonrpc": "2.0", "result": {}}, "session": None}
    listed = {"status": 200, "message": {"jsonrpc": "2.0", "result": {"tools": [{"name": "a"}]}}, "session": None}
    lost = {"status": None, "error": "TimeoutError", "message": None, "session": None}
    cut = {"status": 200, "message": None, "cut": True, "session": None}
    gone = {"status": 404, "message": None, "session": None}
    say: dict = {}
    monkeypatch.setattr(ap, "_send", lambda url, ip, ua, body=None, session=None: say.get((body or {}).get("method"), gone))

    say.update({"initialize": ok, "tools/list": listed})
    _run(ctx)
    [first] = _findings(ctx)
    for init, listing in ((lost, lost), (cut, cut), (ok, lost), (ok, cut)):
        say.update({"initialize": init, "tools/list": listing})
        assert _run(ctx)["no_answer"] == ["mcp.acme.com"]
        [kept] = _findings(ctx)                                   # not removed, and not dropped to medium
        assert (kept["severity"], kept["title"]) == (first["severity"], first["title"])
        assert kept["evidence_ref"] == first["evidence_ref"] + NOT_ASKED
    say.update({"initialize": gone})                              # a real answer clears it
    assert "no_answer" not in _run(ctx) and _findings(ctx) == []


@pytest.mark.parametrize("closed", CLOSED_STATUSES)
def test_a_closed_tools_finding_doesnt_hide_an_open_session_finding(ctx, monkeypatch, closed):      # #455
    _assets(ctx, mcp_acme_com="https://mcp.acme.com/")
    ok = {"status": 200, "message": {"jsonrpc": "2.0", "result": {}}, "session": None}
    listed = {"status": 200, "message": {"jsonrpc": "2.0", "result": {"tools": []}}, "session": None}
    say = {"initialize": ok, "tools/list": listed}
    gone = {"status": 404, "message": None, "session": None}
    monkeypatch.setattr(ap, "_send", lambda url, ip, ua, body=None, session=None: say.get((body or {}).get("method"), gone))
    _run(ctx)
    db = ctx.db()
    try:
        db.run("UPDATE findings SET status = ?", closed)
    finally:
        db.close()
    say["tools/list"] = {"status": None, "error": "TimeoutError", "message": None, "session": None}
    _run(ctx)
    assert sorted(f["severity"] for f in _findings(ctx)) == ["high", "medium"]


@pytest.mark.parametrize("status", [408, 429, 500, 503])
def test_a_busy_or_broken_server_is_no_answer(ctx, monkeypatch, status):      # #455
    monkeypatch.setattr(ap, "_send", lambda *a, **k: {"status": status, "message": None, "session": None})
    assert ap.probe_host("h", "https://h/", "127.0.0.1", "ua", lambda e: None)["auth"] == "no answer"


def _real_response(raw: bytes) -> http.client.HTTPResponse:
    r = http.client.HTTPResponse(SimpleNamespace(makefile=lambda *a, **k: io.BytesIO(raw)))
    r.begin()
    return r


@pytest.mark.parametrize("length,cut", [(100, True), (5, False)])
def test_a_reply_shorter_than_its_content_length_is_cut(length, cut):      # #455
    r = _real_response(f"HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\nhello".encode())
    assert ap._read_message(r) == (None, cut)


def test_not_implemented_is_a_real_answer(monkeypatch):      # #455
    monkeypatch.setattr(ap, "_send", lambda *a, **k: {"status": 501, "message": None, "session": None})
    assert ap.probe_host("h", "https://h/", "127.0.0.1", "ua", lambda e: None)["auth"] == "no MCP endpoint"
