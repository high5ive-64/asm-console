"""Censys host lookups with a personal access token (#406). The API is stubbed: no network."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from hypothesis import given, strategies as st

from asm.runner import StageCancelled
from asm.scan_run.stages import _censys as censys
from asm.scan_view import compute_changes, scan_history, scan_row, stamp_first_seen
from asm.scan_view.age import gone_since
from asm import findings as fmod
from test_extras import XProviders, _run, xtools  # noqa: F401  (fixture)
from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)
from test_zap_proxy import db  # noqa: F401  (fixture: two finished scans, s0 and s1)

TOKEN = "censys_TESTTOKEN_0123456789"  # noqa: S105 -- made up
IP = "93.184.216.34"


def reply(*services) -> str:
    return json.dumps({"result": {"resource": {"ip": IP, "services": list(services)}}})


REDIS = {"port": 6379, "protocol": "REDIS", "transport_protocol": "tcp", "banner": "password=hunter2",
         "software": [{"vendor": "redis", "product": "redis", "version": "7.0.1"}]}


def test_read_keeps_ports_and_software_only():
    dns = {"port": 53, "transport_protocol": "udp", "software": [{"product": "bind"}]}
    out = censys.read(reply(REDIS, dns, {**REDIS, "port": 22, "software": None}))
    assert out == {"ports": [22, 6379], "products": ["bind", "redis 7.0.1"]}


@pytest.mark.parametrize("body", ["", "[]", "null", "<html>", "{}", '{"result":', '{"result": []}', '{"result": {"resource": {"services": "x"}}}'])
def test_a_reply_that_is_not_a_host_does_not_pass_for_nothing_open(body):
    assert censys.read(body) is None


def test_read_skips_services_that_make_no_sense():
    out = censys.read(reply(None, 3, {"port": "22"}, {"port": True, "transport_protocol": "tcp"}, {"port": 70000, "transport_protocol": "tcp"}, {"software": [1, {}]}))
    assert out == {"ports": [], "products": []} and censys.read('{"result": {"resource": {"services": null}}}') == out


def test_a_host_that_answers_on_every_port_keeps_a_few_with_the_risky_ones_first():
    out = censys.read(reply(*({"port": p, "transport_protocol": "tcp"} for p in range(1, 65536))))["ports"]
    assert len(out) == censys.MAX_PORTS and {3389, 6379, 27017} <= set(out)


def test_read_cleans_software_names():
    out = censys.read(reply({"software": [{"product": "ng\x1b[31minx\n" + "x" * 500}]}))["products"]
    assert len(out) == 1 and out[0].isprintable() and len(out[0]) <= 80


JSON = st.recursive(st.none() | st.booleans() | st.integers() | st.floats() | st.text(),
                    lambda c: st.lists(c, max_size=3) | st.dictionaries(st.sampled_from(["port", "transport_protocol", "software", "product", "version"]), c))


@given(st.lists(JSON, max_size=4))
def test_read_never_raises_and_only_returns_real_ports(services):
    out = censys.read(json.dumps({"result": {"resource": {"services": services}}}))
    assert all(type(p) is int and 0 < p < 65536 for p in out["ports"]) and all(isinstance(x, str) for x in out["products"])


class Ctx:
    def __init__(self, token=TOKEN):
        self.events, self.over = [], []
        self.secrets = {"censys": token} if token else {}
        self.settings = SimpleNamespace(user_agent="ua")

        async def wait_while_paused():
            return None
        self.runner = SimpleNamespace(event=lambda stage, msg, level="info": self.events.append((level, msg)),
                                      wait_while_paused=wait_while_paused, cancelled=False)

    def left_out(self, stage, what):
        self.over.append(what)

    def first(self, stage, items, limit, what):
        if len(items) > limit:
            self.over.append(what)
        return items[:limit]


def lookup(c, monkeypatch, answers, ips=None):
    asked = []

    def fetch(ip, token, ua):
        asked.append(ip)
        assert token == TOKEN
        return answers.get(ip, (404, ""))
    monkeypatch.setattr(censys, "_fetch", fetch)
    return asyncio.run(censys.lookup(c, ips or sorted(answers))), asked


def test_lookups_are_capped_and_the_rest_is_reported(monkeypatch):
    c = Ctx()
    ips = [f"203.0.113.{i}" for i in range(1, 10)]
    (_, counts), asked = lookup(c, monkeypatch, {}, ips)
    assert asked == ips[:censys.MAX_LOOKUPS] and counts == {"censys_lookups": censys.MAX_LOOKUPS, "censys_unasked": ips[censys.MAX_LOOKUPS:]} and c.over


@pytest.mark.parametrize("status", [200, 401, 403, 429, 500, None])
def test_a_refusal_stops_the_lookups_and_says_so_without_the_token(monkeypatch, status):
    c = Ctx()
    (found, counts), asked = lookup(c, monkeypatch, {"203.0.113.1": (200, reply(REDIS)), "203.0.113.2": (status, ""), "203.0.113.3": (200, reply(REDIS))})
    assert asked == ["203.0.113.1", "203.0.113.2"] and list(found) == ["203.0.113.1"] and counts == {"censys_lookups": 1, "censys_unasked": asked[1:] + ["203.0.113.3"]}
    assert [lvl for lvl, _ in c.events] == ["warn"] and TOKEN not in str(c.events) and len(c.over) == 1


def test_an_address_censys_does_not_know_is_not_a_failure(monkeypatch):
    c = Ctx()
    (found, _), asked = lookup(c, monkeypatch, {"203.0.113.1": (404, ""), "203.0.113.2": (200, reply(REDIS))})
    assert len(asked) == 2 and list(found) == ["203.0.113.2"] and not c.events


def test_no_token_is_a_missing_key_and_the_old_format_is_never_sent(monkeypatch):
    (_, counts), asked = lookup(Ctx(None), monkeypatch, {IP: (200, reply(REDIS))})
    assert asked == [] and counts == {"no_key": ["Censys"], "censys_unasked": [IP]}
    c = Ctx("old-id:old-secret")
    (_, counts), asked = lookup(c, monkeypatch, {IP: (200, reply(REDIS))})
    assert asked == [] and counts["no_key"] == ["Censys"] and "access token" in c.events[0][1] and "old-" not in c.events[0][1]


def test_the_token_goes_in_a_header_to_censys_only(monkeypatch):
    seen = {}

    def get(url, ua, max_bytes, timeout, deadline, headers=None):
        seen.update(url=url, headers=headers)
        return 200, "{}"
    monkeypatch.setattr(censys.registration, "get", get)
    censys._fetch("2001:db8::1", TOKEN, "ua")
    assert seen["url"] == "https://api.platform.censys.io/v3/global/asset/host/2001%3Adb8%3A%3A1"
    assert seen["headers"]["Authorization"] == f"Bearer {TOKEN}" and TOKEN not in seen["url"]


def test_a_port_only_censys_saw_becomes_a_finding(authed, xtools, monkeypatch):  # noqa: F811
    from asm.app import state
    import asm.scan_run.stages.intel as intel
    monkeypatch.setattr(intel, "NVD_INTERVAL_NOKEY", 0)
    asked = []

    def fetch(ip, token, ua):
        asked.append(ip)
        return 200, reply(REDIS, {"port": 3389, "transport_protocol": "tcp"})
    monkeypatch.setattr(censys, "_fetch", fetch)
    client, h, sid = ready_scan(authed, xtools)
    state.providers = XProviders(dns=state.providers.dns)
    assert client.put("/api/secrets/censys", json={"value": TOKEN}, headers=h).status_code == 200
    _, by = _run(client, h, sid, stages=["bbot_light", "ports", "intel"])
    assert by["ports"]["status"] == by["intel"]["status"] == "done", by
    assert asked and by["ports"]["summary"]["censys_lookups"] == len(asked)
    monkeypatch.setattr(censys, "_fetch", lambda ip, token, ua: (429, ""))        # run again with no credits left: the findings stay
    again = client.post(f"/api/scans/{sid}/stages/ports/retry", headers=h)
    assert again.status_code < 300, again.text
    from test_pipeline import wait_done
    wait_done(client, sid)
    db = state.db()
    try:
        rows = [dict(r) for r in db.all("SELECT * FROM findings WHERE scan_id = ? AND area = 'exposure'", sid)]
        run_dir = db.one("SELECT run_dir FROM scans WHERE id = ?", sid)["run_dir"]
        ports = {p for r in db.all("SELECT ports FROM assets WHERE scan_id = ?", sid) for p in json.loads(r["ports"])}
    finally:
        db.close()
    mine = [r for r in rows if r["source_tool"] == "censys"]
    assert mine and all("6379" in r["title"] for r in mine)                    # 3389 is already Shodan's finding, so it isn't repeated
    assert any(r["source_tool"] == "internetdb" and "3389" in r["title"] for r in rows) and 6379 in ports
    kept = "".join(p.read_text(errors="replace") for p in Path(run_dir).rglob("*") if p.is_file())
    events = json.dumps(client.get(f"/api/scans/{sid}/events?after=0").json())
    assert TOKEN not in kept + events and "hunter2" not in kept + events
    cves = json.loads((Path(run_dir) / "intel" / "cves.json").read_text())
    assert any("redis 7.0.1" in v.get("products", []) for v in cves.values() if isinstance(v, dict))


def test_cancelling_stops_the_stage_rather_than_finishing_it(monkeypatch):
    c = Ctx()
    c.runner.cancelled = True
    with pytest.raises(StageCancelled):
        lookup(c, monkeypatch, {IP: (200, reply(REDIS))})


def _seen(db, sid, *ips, unasked=()):  # noqa: F811
    """A finished ports stage where Censys reported Redis on `ips`, and gave no answer about `unasked`."""
    db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, 'ports', 'done', ?)", sid,
           json.dumps({"censys_lookups": 1, "censys_unasked": list(unasked)}))
    for i, ip in enumerate(("203.0.113.1", "203.0.113.2")):
        db.run("INSERT INTO assets (scan_id, host, ips, ports) VALUES (?, ?, ?, ?)", sid, f"h{i}.acme.com", json.dumps([ip]), json.dumps([6379] if ip in ips else []))
        if ip in ips:
            fmod.record(db, sid, "exposure", "high", "Redis exposed on port 6379", f"h{i}.acme.com", "censys", f"{ip}:6379")


def test_what_censys_was_not_asked_about_is_not_called_fixed(db):  # noqa: F811
    _seen(db, "s0", "203.0.113.1", "203.0.113.2")
    _seen(db, "s1", unasked=["203.0.113.2"])
    ch = compute_changes(db, "s1", "s0")
    assert [f["host"] for f in ch["findings"]["resolved"]] == ["h0.acme.com"] and [f["host"] for f in ch["findings"]["not_checked"]] == ["h1.acme.com"]
    assert [p["host"] for p in ch["ports"]["closed"]] == ["h0.acme.com"]


@pytest.mark.parametrize("unasked, first_seen", [(["203.0.113.1"], "2026-01-01"), ([], "2026-03-01")])
def test_a_finding_keeps_its_date_and_verdict_across_a_scan_that_did_not_ask(db, unasked, first_seen):  # noqa: F811
    _seen(db, "s0", "203.0.113.1")
    stamp_first_seen(db, "s0")
    db.run("UPDATE findings SET status = 'false_positive' WHERE scan_id = 's0'")
    _seen(db, "s1", unasked=unasked)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES ('s2', 'acme.com', 'completed', '2026-03-01', '2026-03-01', '/tmp')")
    _seen(db, "s2", "203.0.113.1")
    stamp_first_seen(db, "s2")
    f = db.one("SELECT first_seen, status FROM findings WHERE scan_id = 's2'")
    assert f["first_seen"] == first_seen and (f["status"] == "false_positive") == bool(unasked)


def test_a_finding_that_returns_after_a_scan_that_did_not_ask_is_not_new(db):  # noqa: F811
    _seen(db, "s0", unasked=["203.0.113.1"])
    _seen(db, "s1", "203.0.113.1")
    db.run("UPDATE findings SET first_seen = '2025-12-01' WHERE scan_id = 's1'")
    ch = compute_changes(db, "s1", "s0")["findings"]
    assert ch["new"] == [] and len(ch["seen_before"]) == 1


@pytest.mark.parametrize("shodan, extra, kept", [([], [], []), ([], [IP], [f"{IP}:6379"]), ([6379], [], [])])
def test_a_rerun_keeps_a_finding_only_while_nobody_can_answer_for_it(db, monkeypatch, tmp_path, shodan, extra, kept):  # noqa: F811
    """The address became a pasted one, which isn't looked up; or Shodan now reports the port itself."""
    from asm.scan_run.stages import ports
    fmod.record(db, "s1", "exposure", "high", "Redis exposed on port 6379", "www.acme.com", "censys", f"{IP}:6379")
    for h, ip in (("www.acme.com", IP), ("api.acme.com", "93.184.216.35")):
        db.run("INSERT INTO assets (scan_id, host, ips) VALUES ('s1', ?, ?)", h, json.dumps([ip]))
    monkeypatch.setattr(db, "close", lambda: None)

    async def smap(c, stage, ips, tag):
        return {IP: shodan} if shodan else {}
    monkeypatch.setattr(ports, "_smap", smap)
    status = 429 if shodan else 404
    monkeypatch.setattr(censys, "_fetch", lambda ip, token, ua: (status, ""))
    c = Ctx()

    def file(rel):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        return tmp_path / rel
    c.__dict__.update(db=lambda: db, scan_id="s1", options={"extra_ips": extra}, run_dir=tmp_path, file=file, results={}, roots=["acme.com"], dns_hosts=set())
    summary = asyncio.run(ports.st_ports(c))
    assert (IP in summary["censys_unasked"]) == bool(extra or shodan)
    assert [r["evidence_ref"] for r in db.all("SELECT evidence_ref FROM findings WHERE scan_id = 's1' AND source_tool = 'censys'")] == kept


def test_one_unasked_ip_keeps_findings_that_share_a_key_unchecked():
    """A host with two IPs has two findings under one key: not asking about either one isn't a fix."""
    def on(ip):
        return {"source_tool": "censys", "evidence_file": "services/censys.json", "evidence_ref": f"{ip}:6379", "hosts": ["a.acme.com"],
                "host": "a.acme.com", "severity": "high", "title": "Redis", "area": "services", "fixed_by": "none", "fingerprint": None}
    before = [(on("192.0.2.1"), "k"), (on("192.0.2.2"), "k")]
    for unasked in ("192.0.2.1", "192.0.2.2"):
        fixed, unchecked = gone_since(before, set(), [], {"ports": "done"}, {("ports", f"censys:{unasked}")})
        assert not fixed and len(unchecked) == 1


MARK = "(checked because Censys listed the port on 203.0.113.1) "


def _probed(db, sid, found, unasked=()):  # noqa: F811
    """A scan whose data-service check reached Redis only because Censys listed the port."""
    db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, 'ports', 'done', ?)", sid,
           json.dumps({"censys_unasked": list(unasked)}))
    db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, 'service_auth', 'done', '{}')", sid)
    db.run("INSERT INTO assets (scan_id, host, ips) VALUES (?, 'h0.acme.com', ?)", sid, json.dumps(["203.0.113.1"]))
    if found:
        fmod.record(db, sid, "exposure", "high", "Redis on port 6379 answers without authentication", "h0.acme.com", "service-auth",
                    f"{MARK}203.0.113.1:6379 auth_required: no", confidence="confirmed")


@pytest.mark.parametrize("unasked, resolved, not_checked", [(["203.0.113.1"], 0, 1), ([], 1, 0)])
def test_a_check_that_only_censys_led_to_is_not_fixed_when_censys_is_not_asked(db, unasked, resolved, not_checked):  # noqa: F811
    _probed(db, "s0", True)
    _probed(db, "s1", False, unasked)
    ch = compute_changes(db, "s1", "s0")
    assert (len(ch["findings"]["resolved"]), len(ch["findings"]["not_checked"])) == (resolved, not_checked)


@pytest.mark.parametrize("unasked, first_seen", [(["203.0.113.1"], "2026-01-01"), ([], "2026-03-01")])
def test_such_a_finding_keeps_its_date_when_it_returns(db, unasked, first_seen):  # noqa: F811
    for sid, when in (("s0", "2026-01-01"), ("s1", "2026-02-01"), ("s2", "2026-03-01")):
        if sid == "s2":
            db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) SELECT 's2', root_domain, status, ?, run_dir FROM scans WHERE id = 's1'", when)
            db.run("INSERT INTO metrics (scan_id, metrics) VALUES ('s2', '{}')")
        db.run("UPDATE scans SET created_at = ?, finished_at = ? WHERE id = ?", when, when, sid)
        _probed(db, sid, sid != "s1", unasked if sid == "s1" else ())
        stamp_first_seen(db, sid)
    assert db.one("SELECT first_seen FROM findings WHERE scan_id = 's2'")["first_seen"].startswith(first_seen)


def test_the_stages_mark_what_only_censys_led_them_to(db, monkeypatch, tmp_path):  # noqa: F811
    from asm.findings import p0_floor
    from asm.scan_run.stages import port_check, service_auth
    for host, ip in (("h0.acme.com", "203.0.113.1"), ("h1.acme.com", "203.0.113.2")):
        db.run("INSERT INTO assets (scan_id, host, ips, ports) VALUES ('s1', ?, ?, '[]')", host, json.dumps([ip]))
    own = {"203.0.113.1": ["h0.acme.com"], "203.0.113.2": ["h1.acme.com"]}
    fmod.record(db, "s1", "exposure", "high", "Redis exposed on port 6379", "h0.acme.com", "censys", "203.0.113.1:6379")
    fmod.record(db, "s1", "exposure", "high", "Memcached exposed on port 11211", "h1.acme.com", "naabu", MARK + "203.0.113.2:11211")
    fmod.record(db, "s1", "exposure", "high", "Docker API exposed on port 2375", "h1.acme.com", "internetdb", "203.0.113.2:2375")
    monkeypatch.setattr(db, "close", lambda: None)
    monkeypatch.setattr(service_auth, "_own_ips", lambda c: own)
    c = Ctx()
    c.__dict__.update(db=lambda: db, scan_id="s1", first=lambda stage, items, n, what: items)
    marks = {(ip, port): mark for ip, port, hosts, mark in service_auth.targets(c)}
    assert marks == {("203.0.113.1", 6379): MARK, ("203.0.113.2", 11211): MARK, ("203.0.113.2", 2375): ""}
    assert port_check.censys_mark({3333: ["203.0.113.1"]}, 3333) == MARK and port_check.censys_mark({6379: ["203.0.113.1"]}, 22) == ""
    # the port is still read from the end of the text, which the score's minimum depends on
    assert p0_floor({"source_tool": "naabu", "evidence_ref": MARK + "203.0.113.2:11211", "title": "x", "severity": "high"})


@pytest.mark.parametrize("status", ["failed", "skipped"])
def test_such_a_finding_is_not_fixed_when_the_ports_stage_did_not_run(db, status):  # noqa: F811
    """Censys is only asked by the ports stage, so without it nothing led the later stages back to the port."""
    for sid, when in (("s0", "2026-01-01"), ("s1", "2026-02-01"), ("s2", "2026-03-01")):
        if sid == "s2":
            db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) SELECT 's2', root_domain, status, ?, run_dir FROM scans WHERE id = 's1'", when)
            db.run("INSERT INTO metrics (scan_id, metrics) VALUES ('s2', '{}')")
        db.run("UPDATE scans SET created_at = ?, finished_at = ? WHERE id = ?", when, when, sid)
        _probed(db, sid, sid != "s1")
        if sid == "s1":
            db.run("UPDATE stages SET status = ?, summary = '{}' WHERE scan_id = 's1' AND stage_key = 'ports'", status)
        stamp_first_seen(db, sid)
    ch = compute_changes(db, "s1", "s0")
    assert not ch["findings"]["resolved"] and len(ch["findings"]["not_checked"]) == 1
    assert db.one("SELECT first_seen FROM findings WHERE scan_id = 's2'")["first_seen"].startswith("2026-01-01")


def test_a_rerun_of_the_port_check_still_knows_what_censys_listed(db):  # noqa: F811
    """A re-run with no answer from Censys keeps its earlier findings, and those say what it listed."""
    from asm.scan_run.stages import port_check
    fmod.record(db, "s1", "exposure", "high", "Redis exposed on port 6379", "h0.acme.com", "censys", "203.0.113.1:6379")
    assert port_check._censys_listed(db, "s1") == {6379: ["203.0.113.1"]}


def _scan(db, sid, when):  # noqa: F811
    db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) SELECT ?, root_domain, status, ?, ?, run_dir FROM scans WHERE id = 's1'", sid, when, when)
    db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)


def _two_ips(db, sid, found, unasked=()):  # noqa: F811
    """One host on two addresses, so both findings share a key."""
    db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, 'ports', 'done', ?)", sid, json.dumps({"censys_unasked": list(unasked)}))
    db.run("INSERT INTO assets (scan_id, host, ips) VALUES (?, 'h0.acme.com', ?)", sid, json.dumps(["203.0.113.1", "203.0.113.2"]))
    for ip in found:
        fmod.record(db, sid, "exposure", "high", "Redis exposed on port 6379", "h0.acme.com", "censys", f"{ip}:6379")


def test_an_ip_unasked_since_an_older_scan_still_keeps_the_shared_finding_unchecked(db):  # noqa: F811
    _two_ips(db, "s0", ["203.0.113.1", "203.0.113.2"])
    _two_ips(db, "s1", ["203.0.113.1"], unasked=["203.0.113.2"])
    _scan(db, "s2", "2026-03-01")
    _two_ips(db, "s2", [], unasked=["203.0.113.2"])
    ch = compute_changes(db, "s2", "s1")["findings"]
    assert ch["resolved"] == [] and len(ch["not_checked"]) == 1
    assert scan_history(db, dict(scan_row(db, "s2")))[-1]["fixed"] == 0      # the overview's chart agrees (#463)
    _scan(db, "s3", "2026-04-01")
    _two_ips(db, "s3", [])                                  # both looked at now: it is fixed
    assert len(compute_changes(db, "s3", "s1")["findings"]["resolved"]) == 1


@pytest.mark.parametrize("token", ["", TOKEN])
def test_the_closed_ports_title_does_not_depend_on_the_token(db, monkeypatch, tmp_path, token):  # noqa: F811
    db.run("INSERT INTO assets (scan_id, host, ips, ports) VALUES ('s1', 'h0.acme.com', ?, '[8443]')", json.dumps(["203.0.113.1"]))
    (tmp_path / "services").mkdir()
    (tmp_path / "services" / "censys.json").write_text(json.dumps({"203.0.113.1": {"ports": [8443]}}))
    title, ref = _port_check(db, monkeypatch, tmp_path, token)
    assert title == "1 port listed as open are closed now"
    assert ref == MARK + "203.0.113.1: 8443"             # only Censys listed it, so it isn't fixed when Censys isn't asked


def _port_check(db, monkeypatch, tmp_path, token):  # noqa: F811
    from asm.scan_run.stages import port_check

    async def run(*a, **k):
        return None
    monkeypatch.setattr(db, "close", lambda: None)
    monkeypatch.setattr(port_check, "_own_ips", lambda c: {"203.0.113.1": ["h0.acme.com"]})
    c = Ctx()

    def file(rel):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        return tmp_path / rel
    c.__dict__.update(db=lambda: db, scan_id="s1", run_dir=tmp_path, file=file, secrets={"censys": token} if token else {},
                      first=lambda stage, items, n, what: items, timeout=lambda *a: 1,
                      runner=SimpleNamespace(event=lambda *a: None, run=run))
    asyncio.run(port_check.st_port_check(c))
    r = db.one("SELECT title, evidence_ref FROM findings WHERE scan_id = 's1' AND source_tool = 'naabu'")
    return r["title"], r["evidence_ref"]


@pytest.mark.parametrize("old", ["1 port Shodan lists as open are closed now", "3 ports Shodan or Censys lists as open are closed now"])
def test_a_saved_closed_ports_finding_under_the_old_title_is_the_same_one(db, old):  # noqa: F811
    for sid, title in (("s0", old), ("s1", "2 ports listed as open are closed now")):
        fmod.record(db, sid, "exposure", "info", title, "h0.acme.com", "naabu", "203.0.113.1: 8443")
    db.run("UPDATE findings SET status = 'false_positive' WHERE scan_id = 's0'")
    stamp_first_seen(db, "s1")
    assert db.one("SELECT status FROM findings WHERE scan_id = 's1'")["status"] == "false_positive"


@pytest.mark.parametrize("ips, resolved, not_checked", [(["203.0.113.2"], 0, 1), (["203.0.113.2", "203.0.113.1"], 1, 0)])
def test_a_port_probed_for_an_ip_that_left_is_not_fixed(db, ips, resolved, not_checked):  # noqa: F811
    for sid, when, mine in (("s0", "2026-01-01", ["203.0.113.2", "203.0.113.1"]), ("s1", "2026-02-01", ips), ("s2", "2026-03-01", ["203.0.113.2", "203.0.113.1"])):
        if sid == "s2":
            _scan(db, sid, when)
        db.run("UPDATE scans SET created_at = ?, finished_at = ? WHERE id = ?", when, when, sid)
        for stage in ("ports", "port_check"):
            db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, ?, 'done', '{}')", sid, stage)
        db.run("INSERT INTO assets (scan_id, host, ips) VALUES (?, 'h0.acme.com', ?)", sid, json.dumps(mine))
        if sid != "s1":
            fmod.record(db, sid, "exposure", "high", "Memcached exposed on port 11211", "h0.acme.com", "naabu", MARK + "203.0.113.2:11211")
        stamp_first_seen(db, sid)
    ch = compute_changes(db, "s1", "s0")["findings"]
    assert (len(ch["resolved"]), len(ch["not_checked"])) == (resolved, not_checked)
    assert db.one("SELECT first_seen FROM findings WHERE scan_id = 's2'")["first_seen"].startswith("2026-01-01" if not_checked else "2026-03-01")


@pytest.mark.parametrize("summary, closed", [({"censys_lookups": 0, "censys_unasked": ["203.0.113.1"]}, 0),
                                             ({"no_key": ["Censys"], "censys_unasked": ["203.0.113.1"]}, 1)])
def test_a_port_only_censys_saw_is_not_closed_after_an_unanswered_rerun(db, summary, closed):  # noqa: F811
    for sid, ports in (("s0", [8443]), ("s1", [])):
        db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, 'ports', 'done', ?)", sid, json.dumps(summary))
        db.run("INSERT INTO assets (scan_id, host, ips, ports) VALUES (?, 'h0.acme.com', ?, ?)", sid, json.dumps(["203.0.113.1"]), json.dumps(ports))
    assert len(compute_changes(db, "s1", "s0")["ports"]["closed"]) == closed


def test_the_evidence_line_shows_the_censys_mark_once(tmp_path):
    from asm.evidence import evidence_summary
    ref = MARK + "203.0.113.1:6379 auth_required: no"
    assert evidence_summary({"source_tool": "naabu", "evidence_ref": ref, "host": "h0.acme.com", "title": "x"}, tmp_path) == ref


def test_an_older_copy_kept_for_another_ip_does_not_override_a_newer_verdict(db):  # noqa: F811
    """s0: a false positive on two IPs. s1: reopened, with a host joined, on one IP. s2: the host has gone again."""
    def rec(sid, ip, hosts):
        fmod.record(db, sid, "exposure", "high", "Redis exposed on port 6379", hosts, "censys", f"{ip}:6379")
    for sid, unasked in (("s0", []), ("s1", ["203.0.113.2"])):
        db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, 'ports', 'done', ?)", sid, json.dumps({"censys_unasked": unasked}))
    rec("s0", "203.0.113.1", ["h0.acme.com"])
    rec("s0", "203.0.113.2", ["h0.acme.com"])
    db.run("UPDATE findings SET status = 'false_positive' WHERE scan_id = 's0'")
    rec("s1", "203.0.113.1", ["h0.acme.com", "h1.acme.com"])
    _scan(db, "s2", "2026-03-01")
    rec("s2", "203.0.113.1", ["h0.acme.com"])
    stamp_first_seen(db, "s2")
    assert db.one("SELECT status FROM findings WHERE scan_id = 's2'")["status"] != "false_positive"


def test_a_probed_ip_that_is_listed_itself_does_not_depend_on_the_other_listed_ips(db):  # noqa: F811
    mark = "(checked because Censys listed the port on 203.0.113.1, 203.0.113.2) "
    for sid, ips in (("s0", ["203.0.113.1", "203.0.113.2"]), ("s1", ["203.0.113.2"])):
        for stage in ("ports", "port_check"):
            db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, ?, 'done', '{}')", sid, stage)
        db.run("INSERT INTO assets (scan_id, host, ips) VALUES (?, 'h0.acme.com', ?)", sid, json.dumps(ips))
    fmod.record(db, "s0", "exposure", "high", "Memcached exposed on port 11211", "h0.acme.com", "naabu", mark + "203.0.113.2:11211")
    ch = compute_changes(db, "s1", "s0")["findings"]
    assert len(ch["resolved"]) == 1 and ch["not_checked"] == []


@pytest.mark.parametrize("token", ["", TOKEN])
def test_a_rerun_without_an_answer_keeps_what_censys_listed_earlier(db, monkeypatch, tmp_path, token):  # noqa: F811
    """#463: a port that isn't risky has no finding, so censys.json is the only record that Censys listed it."""
    from asm.scan_run.stages import ports
    db.run("INSERT INTO assets (scan_id, host, ips, ports) VALUES ('s1', 'h0.acme.com', ?, '[8443]')", json.dumps([IP]))
    (tmp_path / "services").mkdir()
    (tmp_path / "services" / "censys.json").write_text(json.dumps({IP: {"ports": [8443], "products": []}}))

    async def smap(c, stage, ips, tag):
        return {}
    monkeypatch.setattr(ports, "_smap", smap)
    monkeypatch.setattr(censys, "_fetch", lambda ip, token, ua: (429, ""))
    monkeypatch.setattr(ports, "_own_ips", lambda c: {IP: ["h0.acme.com"]})
    monkeypatch.setattr(ports, "_extra_ips", lambda c: [])
    monkeypatch.setattr(db, "close", lambda: None)
    c = Ctx(token)

    def file(rel):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        return tmp_path / rel
    c.__dict__.update(db=lambda: db, scan_id="s1", roots=["acme.com"], results={}, file=file, run_dir=tmp_path)
    for _ in range(2):                                      # and a second re-run still knows
        summary = asyncio.run(ports.st_ports(c))
        assert summary["censys_lookups"] == 0
        assert json.loads((tmp_path / "services" / "censys.json").read_text())[IP]["ports"] == [8443]
