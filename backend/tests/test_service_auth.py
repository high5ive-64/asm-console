"""#261: the opt-in data-service auth check. Sockets and the pinned opener are faked: nothing leaves the machine."""
import asyncio
import http.client
import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from asm import runner as rmod
from asm.api_run import OptionsIn
from asm.db import DB, migrate
from asm.findings import p0_floor
from asm.scan_run.context import StageSkip
from asm.scan_run.intake import NOT_ASKED, _finding, _upsert_asset
from asm.scan_run.stages import service_auth as sa
from asm.scheduler import without_active
from asm.stages import STAGES

IP = "198.51.100.7"


class FakeSock:
    def __init__(self, reply: bytes, sent: list):
        self.reply, self.sent = reply, sent

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def settimeout(self, t):
        pass

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, n):
        return self.reply[:n]


class FakeResp:
    length = None

    def __init__(self, code, body):
        self._code, self._body = code, body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def getcode(self):
        return self._code

    def read(self, n):
        return self._body[:n]


def fake_net(monkeypatch, replies: dict[int, bytes | tuple[int, bytes]]):
    """Each port answers with its canned bytes (raw) or (status, body) (HTTP); returns what was sent."""
    sent: list = []

    def connect(ip, port):
        assert ip == IP
        return FakeSock(replies[port], sent)

    class Opener:
        def open(self, req, timeout):
            sent.append((req.get_method(), req.full_url, req.data))
            return FakeResp(*replies[int(req.full_url.split(":")[2].split("/")[0])])
    monkeypatch.setattr(sa, "_connect", connect)
    monkeypatch.setattr(sa, "_opener", lambda ip: Opener())
    return sent


def test_each_protocol_greeting_and_its_verdict(monkeypatch):
    sent = fake_net(monkeypatch, {6379: b"+PONG\r\n", 11211: b"VERSION 1.6.9\r\n", 9200: (200, b'{"cluster_name":"x"}'),
                                  2375: (401, b"denied"), 27017: b"\x00" * 12 + b"\x01\x00\x00\x00" + b"\x00" * 8})
    out = {p: sa.probe(IP, p, "ua")[0] for p in (6379, 11211, 9200, 2375, 27017)}
    assert out == {6379: "no", 11211: "no", 9200: "no", 2375: "yes", 27017: "unknown"}   # hello is answered before login
    assert b"PING\r\n" in sent and b"version\r\n" in sent
    assert ("GET", f"http://{IP}:9200/", None) in sent and ("GET", f"http://{IP}:2375/version", None) in sent
    assert all(not isinstance(s, bytes) or s in (b"PING\r\n", b"version\r\n") or s[12:16] == b"\xdd\x07\x00\x00" for s in sent)


def test_auth_required_and_garbage_answers(monkeypatch):
    fake_net(monkeypatch, {6379: b"-NOAUTH Authentication required.\r\n", 11211: b"ERROR\r\n", 9200: (200, b"<html>"), 2375: (404, b"")})
    assert [sa.probe(IP, p, "ua")[0] for p in (6379, 11211, 9200, 2375)] == ["yes", "unknown", "unknown", "unknown"]


def test_a_refused_connection_is_unknown_not_a_failure(monkeypatch):
    def refuse(ip, port):
        raise ConnectionRefusedError
    monkeypatch.setattr(sa, "_connect", refuse)
    assert sa.probe(IP, 6379, "ua") == ("unknown", "no answer (ConnectionRefusedError)")


def test_floor_and_gating():
    f = {"source_tool": "service-auth", "confidence": "confirmed", "severity": "high", "status": "open"}
    assert p0_floor(f)[0] == 70 and p0_floor({**f, "confidence": None}) is None and p0_floor({**f, "status": "resolved"}) is None
    st = next(s for s in STAGES if s.key == "service_auth")
    assert st.traffic == "active" and st.default is False and "service_auth" not in OptionsIn().stages
    assert without_active({"stages": ["tls", "service_auth"]})["stages"] == ["tls"]       # schedules drop it


@pytest.fixture
def ctx(tmp_path, monkeypatch):
    db_path = tmp_path / "asm.db"
    migrate(db_path)
    db = DB(db_path)
    try:
        db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-01-01', ?)", str(tmp_path))
        _upsert_asset(db, "s1", "db.acme.com", ips=[IP], ports=[22, 6379, 9200])
        for port in (22, 6379, 9200):
            _finding(db, "s1", "exposure", "high", f"x on {port}", "db.acme.com", "internetdb", f"{IP}:{port}")
    finally:
        db.close()
    monkeypatch.setattr(sa, "_own_ips", lambda c: {IP: ["db.acme.com"]})
    c = SimpleNamespace(scan_id="s1", first=lambda stage, items, limit, what: items[:limit],
                        runner=rmod.Runner(db_path, "s1", tmp_path, []), db=lambda: DB(db_path), run_dir=tmp_path,
                        file=lambda rel: (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True) or tmp_path / rel,
                        settings=SimpleNamespace(user_agent="asm-test"))
    yield c
    rmod.GATES.clear()
    rmod.DECLINED.clear()


async def _confirm():
    while ("s1", "service_auth") not in rmod.GATES:
        await asyncio.sleep(0.01)
    rmod.GATES[("s1", "service_auth")].set()


def test_stage_records_only_the_unauthenticated_service_and_logs_every_greeting(ctx, monkeypatch):
    sent = fake_net(monkeypatch, {6379: b"+PONG\r\n", 9200: (401, b"")})

    async def go():
        t = asyncio.create_task(_confirm())
        out = await sa.st_service_auth(ctx)
        await t
        return out
    assert asyncio.run(go()) == {"checked": 2, "unauthenticated": 1, "auth_required": 1, "unknown": 0, "undecided": 0}
    assert len(sent) == 2                                                    # port 22 is not a data service: never touched
    db = ctx.db()
    try:
        rows = [dict(r) for r in db.all("SELECT * FROM findings WHERE source_tool = 'service-auth'")]
    finally:
        db.close()
    assert len(rows) == 1 and rows[0]["confidence"] == "confirmed" and rows[0]["host"] == "db.acme.com"
    assert "auth_required: no" in rows[0]["evidence_ref"] and p0_floor({**rows[0], "status": "open"})[0] == 70
    log = [json.loads(x) for x in Path(ctx.run_dir, "services/service-auth-log.jsonl").read_text().splitlines()]
    assert [(e["port"], e["auth_required"]) for e in log] == [(6379, "no"), (9200, "yes")]


def test_nothing_to_check_skips_and_sends_nothing(ctx, monkeypatch):
    sent = fake_net(monkeypatch, {})
    monkeypatch.setattr(sa, "_own_ips", lambda c: {})
    with pytest.raises(StageSkip):
        asyncio.run(sa.st_service_auth(ctx))
    assert sent == []


def test_each_ip_is_greeted_only_on_the_ports_seen_open_on_it(ctx, monkeypatch):
    other = "198.51.100.8"                                  # same host, second IP: only Memcached is open there
    db = ctx.db()
    try:
        _upsert_asset(db, "s1", "db.acme.com", ips=[IP, other], ports=[6379, 9200, 11211])
        _finding(db, "s1", "exposure", "high", "x", "db.acme.com", "internetdb", f"{other}:11211")
    finally:
        db.close()
    monkeypatch.setattr(sa, "_own_ips", lambda c: {IP: ["db.acme.com"], other: ["db.acme.com"]})
    assert sa.targets(ctx) == [(IP, 6379, ["db.acme.com"], ""), (IP, 9200, ["db.acme.com"], ""), (other, 11211, ["db.acme.com"], "")]


def test_no_answer_on_a_rerun_keeps_the_finding_as_not_checked(ctx, monkeypatch):      # #455
    def run(replies):
        fake_net(monkeypatch, replies)

        async def go():
            t = asyncio.create_task(_confirm())
            out = await sa.st_service_auth(ctx)
            await t
            return out
        return asyncio.run(go())

    def rows():
        db = ctx.db()
        try:
            return [dict(r) for r in db.all("SELECT title, confidence, evidence_ref FROM findings WHERE source_tool = 'service-auth' ORDER BY title")]
        finally:
            db.close()

    run({6379: b"+PONG\r\n", 9200: (200, b'{"cluster_name":"x"}')})
    first = rows()
    assert len(first) == 2
    for _ in range(2):                   # the note is added once however many runs get nothing
        out = run({6379: b"", 9200: (401, b"")})                    # Redis hangs up; Elasticsearch now asks for a login
        assert out["no_answer"] == [f"{IP}:6379"]
        [kept] = rows()
        assert kept == {**first[1], "evidence_ref": first[1]["evidence_ref"] + NOT_ASKED}
    assert "no_answer" not in run({6379: b"-NOAUTH x\r\n", 9200: (401, b"")}) and rows() == []


@pytest.mark.parametrize("port,reply", [(6379, b"-LOADING Redis is loading\r\n"), (6379, b"-BUSY x\r\n"), (6379, b"-MASTERDOWN x\r\n"),
                                        (6379, b"-MISCONF x\r\n"), (6379, b"-ERR max number of clients reached\r\n"), (6379, b"-ERR max number of clients + cluster connections reached\r\n"),
                                        (11211, b"ERROR Too many open connections\r\n"),
                                        (9200, (408, b"")), (9200, (429, b"")), (2375, (500, b"")), (9200, (503, b""))])
def test_a_busy_or_broken_service_is_no_answer(monkeypatch, port, reply):      # #455
    fake_net(monkeypatch, {port: reply})
    auth, said = sa.probe(IP, port, "ua")
    assert auth == "unknown" and sa._unanswered(said)


@pytest.mark.parametrize("length,cut", [(100, True), (5, False)])
def test_a_reply_shorter_than_its_content_length_is_no_answer(monkeypatch, length, cut):      # #455
    r = http.client.HTTPResponse(SimpleNamespace(makefile=lambda *a, **k: io.BytesIO(
        f"HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\nhello".encode())))
    r.begin()
    monkeypatch.setattr(sa, "_opener", lambda ip: SimpleNamespace(open=lambda req, timeout: r))
    assert sa._unanswered(sa.probe(IP, 9200, "ua")[1]) is cut


def test_not_implemented_is_a_real_answer(monkeypatch):      # #455
    fake_net(monkeypatch, {9200: (501, b"")})
    assert not sa._unanswered(sa.probe(IP, 9200, "ua")[1])


def test_a_service_that_answers_without_showing_its_login_is_undecided(ctx, monkeypatch):
    fake_net(monkeypatch, {6379: b"hello\r\n", 9200: (200, b"{}")})

    async def go():
        t = asyncio.create_task(_confirm())
        out = await sa.st_service_auth(ctx)
        await t
        return out
    out = asyncio.run(go())
    assert (out["unknown"], out["undecided"]) == (2, 2)        # not a Redis reply, and HTTP 200 without the banner
