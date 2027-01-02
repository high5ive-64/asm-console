"""#333: a host found after discovery gets discovery's third-party check before any stage sends it a request."""
import asyncio
import json

import pytest

from asm import runner as rmod
from asm.db import DB, migrate
from asm.runner import StageFailed
from asm.scan_run.context import Ctx
from asm.scan_run.intake import _upsert_asset
from asm.scan_run.stages import _common, takeover, tls_deep
from asm.scan_run.stages import bbot_light as bl
from asm.scan_run.stages._common import _own_ips, redirects_from, settle_late_hosts
from asm.scan_run.stages.agent_probe import agent_targets
from asm.settings_model import Settings
from test_pipeline import AUTH, ready_scan, tools, wait_done  # noqa: F401

OWN = {"cname": [], "ips": ["8.8.4.4"]}
SAAS = {"cname": ["acme.zendesk.com"], "ips": ["8.8.8.8"]}
FAILED = {"cname": [], "ips": [], "error": "lookup failed"}


class State:
    def __init__(self, path):
        self.path = path

    def db(self):
        return DB(self.path)


@pytest.fixture
def make(tmp_path):
    migrate(tmp_path / "asm.db")
    state = State(tmp_path / "asm.db")
    db = state.db()
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-01-01', ?)", str(tmp_path))
    db.close()

    def go(answers, assets=()):
        """A scan context whose DNS gives `answers`; `assets` are live hosts already stored. c.asked lists the lookups."""
        db = state.db()
        for h in assets:
            _upsert_asset(db, "s1", h, is_live=True, web_url=f"https://{h}", ips=["8.8.8.8"])
        db.close()

        class Providers:
            async def resolve(self, host):
                c.asked.append(host)
                await asyncio.sleep(0)
                if isinstance(answers.get(host, OWN), Exception):
                    raise answers[host]
                return answers.get(host, OWN)
        c = Ctx(state=state, scan_id="s1", run_dir=tmp_path, runner=rmod.Runner(state.path, "s1", tmp_path, []), providers=Providers(),
                settings=Settings(), options={}, roots=["acme.com"], light_hosts=["www.acme.com"], dns_hosts=["shop.acme.com"],
                exclusions=["pay.acme.com"], secrets={})
        c.asked = []
        return c
    return go


def flagged(c):
    db = c.db()
    try:
        return {r["host"] for r in db.all("SELECT host FROM assets WHERE third_party = 1")}
    finally:
        db.close()


def test_a_late_host_on_someone_elses_server_becomes_dns_only(make):
    c = make({"help.acme.com": SAAS, "mcp.acme.com": SAAS, "own.acme.com": OWN},
             ["www.acme.com", "shop.acme.com", "help.acme.com", "mcp.acme.com", "own.acme.com", "pay.acme.com", "8.8.8.8"])
    asyncio.run(settle_late_hosts(c))
    assert sorted(c.asked) == ["help.acme.com", "mcp.acme.com", "own.acme.com", "www.acme.com"]      # not the DNS-only, excluded or bare-IP ones
    assert c.dns_hosts == ["shop.acme.com", "help.acme.com", "mcp.acme.com"] and flagged(c) == {"help.acme.com", "mcp.acme.com"}
    assert not redirects_from(c, "https://www.acme.com/")("help.acme.com")
    assert redirects_from(c, "https://www.acme.com/")("own.acme.com")
    assert agent_targets(c) == []           # active: never a DNS-only host, though it is named like an agent and answers
    asyncio.run(settle_late_hosts(c))
    assert len(c.asked) == 4                # once per run


def test_its_address_is_not_yours_to_port_scan(make):
    c = make({"help.acme.com": SAAS}, ["help.acme.com"])
    assert _own_ips(c) == {"8.8.8.8": ["help.acme.com"]}
    asyncio.run(settle_late_hosts(c))
    assert _own_ips(c) == {}


@pytest.mark.parametrize("answer", [FAILED, None, ValueError("empty label")], ids=["failed", "no such name", "malformed"])
def test_an_asset_that_cant_be_checked_is_left_alone_for_this_run_only(make, answer):
    c = make({"old.acme.com": answer}, ["old.acme.com"])
    asyncio.run(settle_late_hosts(c))
    assert "old.acme.com" in c.dns_hosts and _own_ips(c) == {} and flagged(c) == set()


@pytest.mark.parametrize("answer", [OWN, FAILED], ids=["now yours", "failed"])
def test_a_host_marked_in_an_earlier_run_stays_marked(make, answer):
    c = make({"help.acme.com": answer}, ["help.acme.com"])
    db = c.db(); _upsert_asset(db, "s1", "help.acme.com", third_party=True); db.close()
    asyncio.run(settle_late_hosts(c))
    assert "help.acme.com" in c.dns_hosts and flagged(c) == {"help.acme.com"}


def test_a_name_whose_lookup_failed_isnt_redirected_to_and_is_reported(make):
    c = make({"slow.acme.com": FAILED, "odd.acme.com": ValueError("x")})
    asyncio.run(settle_late_hosts(c, ["slow.acme.com", "odd.acme.com"]))
    follow = redirects_from(c, "https://www.acme.com/")
    assert not follow("slow.acme.com") and not follow("odd.acme.com") and follow("new.acme.com")
    db = c.db()
    try:
        assert [r["message"] for r in db.all("SELECT message FROM events WHERE level = 'warn'")] == [
            "2 hosts found during the scan couldn't be looked up in DNS, so this run treats them as DNS-only"]
    finally:
        db.close()


def test_re_running_the_first_stage_doesnt_mark_a_failed_lookup_for_good(make, monkeypatch):
    c = make({"old.acme.com": FAILED}, ["old.acme.com"])

    async def bbot(c, name, *a, **kw):
        out = c.file(f"bbot/{name}/output.json")
        out.write_text(json.dumps({"type": "DNS_NAME", "host": "old.acme.com", "data": "old.acme.com", "resolved_hosts": ["8.8.4.4"]}))
        return out
    monkeypatch.setattr(bl, "_bbot_pass", bbot)

    async def go():
        await settle_late_hosts(c)
        await bl.st_bbot_light(c)
    asyncio.run(go())
    assert flagged(c) == set()


def test_stages_side_by_side_all_wait_for_the_answer(make):
    hosts = [f"h{i}.acme.com" for i in range(30)]
    c = make(dict.fromkeys(hosts, SAAS), hosts)

    async def stage():
        await settle_late_hosts(c)
        assert set(hosts) <= set(c.dns_hosts)

    async def both():
        await asyncio.gather(stage(), stage())
    asyncio.run(both())
    assert len(c.asked) == 31 and len(c.dns_hosts) == 31        # www, confirmed, is looked up too


def test_a_cancelled_scan_looks_nothing_up(make):
    c = make({"help.acme.com": SAAS}, ["help.acme.com"])
    c.runner.cancelled = True
    with pytest.raises(rmod.StageCancelled):
        asyncio.run(settle_late_hosts(c))
    assert c.asked == []


def test_re_enrichment_probes_only_hosts_of_yours(make, monkeypatch):
    c = make({"help.acme.com": SAAS, "own.acme.com": OWN, "slow.acme.com": FAILED, "gone.acme.com": None})
    c.file("urls/historical.txt").write_text("".join(f"https://{h}/x\n" for h in ("help.acme.com", "own.acme.com", "slow.acme.com",
                                                                                 "gone.acme.com", "pay.acme.com", "evil.example")))
    probed = []

    async def bbot(c, name, hosts, *a, **kw):
        probed.extend(hosts)
    monkeypatch.setattr(bl, "_bbot_pass", bbot)
    out = asyncio.run(bl.st_reenrich(c))
    assert probed == ["gone.acme.com", "own.acme.com"]
    assert out["third_party_hosts"] == 1 and out["not_looked_up"] == 1 and out["historical"] == 2
    db = c.db()
    try:
        assets = {r["host"]: json.loads(r["ips"]) for r in db.all("SELECT host, ips FROM assets")}
        gone = [r["host"] for r in db.all("SELECT host FROM findings WHERE source_tool = 'reenrich' ORDER BY host")]
    finally:
        db.close()
    assert assets == {"help.acme.com": ["8.8.8.8"]} and flagged(c) == {"help.acme.com"}
    assert gone == ["gone.acme.com", "own.acme.com"]


def test_re_running_screenshots_leaves_it_out(make, monkeypatch):
    c = make({"help.acme.com": SAAS, "own.acme.com": OWN}, ["help.acme.com", "own.acme.com"])
    probed = []

    async def bbot(c, name, hosts, *a, **kw):
        probed.extend(hosts)
    monkeypatch.setattr(bl, "_bbot_pass", bbot)

    async def go():
        await settle_late_hosts(c)
        await bl.st_screenshots(c)
    asyncio.run(go())
    assert probed == ["own.acme.com"]


def test_the_scan_checks_before_a_stage_that_sends_requests(authed, tools, monkeypatch):
    import asm.scan_run.run as run
    seen, funcs = [], dict(run.STAGE_FUNCS)

    async def settle(c):
        seen.append("check")
    monkeypatch.setattr(run, "settle_late_hosts", settle)
    for key in ("webfiles", "email"):
        async def stage(c, key=key):
            seen.append(key)
            return {}
        monkeypatch.setitem(run.STAGE_FUNCS, key, stage)
    assert funcs.keys() == run.STAGE_FUNCS.keys()
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"stages": ["webfiles", "email"]}, headers=h)
    assert client.post(f"/api/scans/{sid}/start", headers=h).status_code == 202
    assert wait_done(client, sid)
    assert seen.count("check") == 1 and seen.index("check") == seen.index("webfiles") - 1


# --- #345: only plain names, and one bad line never hides the rest ---------------------------------------------
ODD = ["\uff41dmin.pay.acme.com", "\uff50ay.acme.com", "p\u00aday.acme.com", "p%61y.acme.com", "a.acme.com @evil.example", "a.acme.com:443",
       "a.acme.com\nevil.example", "pay..acme.com"]


def test_re_enrichment_takes_plain_names_only(make):
    c = make({})
    c.file("urls/historical.txt").write_text("".join(f"http://{h}/x\n" for h in ODD[:4]) + "http://own.acme.com/x\n", encoding="utf-8")
    c.file("tls/tlsx.json").write_text(json.dumps({"subject_an": [*ODD, "san.acme.com", "*.wild.acme.com"]}) + "\n")
    c.file("zap/zap-estate.json").write_text(json.dumps({"site": [{"@name": "", "@host": h} for h in [*ODD, "zap.acme.com"]]}))
    assert bl._new_inscope_hosts(c) == ["own.acme.com", "san.acme.com", "wild.acme.com", "zap.acme.com"]


def test_a_name_ending_in_a_dot_is_the_host_already_known(make):
    c = make({}, ["known.acme.com"])
    c.file("urls/historical.txt").write_text("http://known.acme.com./x\nhttp://own.acme.com./x\nhttp://own.acme.com/x\n")
    assert bl._new_inscope_hosts(c) == ["own.acme.com"]


def test_a_line_that_does_not_parse_does_not_hide_the_rest(make):
    c = make({})
    c.file("urls/historical.txt").write_text("http://[acme.com]/\nhttp://[::1/\nhttp://own.acme.com/x\n")
    c.file("tls/tlsx.json").write_text('[1]\n{"subject_an": 5}\n{"subject_an": ["san.acme.com"]}\n')
    c.file("zap/zap-estate.json").write_text(json.dumps({"site": ["x", {"@name": "http://[acme.com]/"}, {"@name": 5, "@host": 5},
                                                                  {"@name": "https://zap.acme.com"}]}))
    assert bl._new_inscope_hosts(c) == ["own.acme.com", "san.acme.com", "zap.acme.com"]


def events(c):
    db = c.db()
    try:
        return [r["message"] for r in db.all("SELECT message FROM events")]
    finally:
        db.close()


def test_a_confirmed_host_that_moved_to_someone_elses_server_becomes_dns_only(make):
    """#395: the scope was confirmed when www ran on your own server."""
    c = make({"www.acme.com": SAAS, "mail.acme.com": OWN})
    c.light_hosts[:] = ["acme.com", "mail.acme.com", "www.acme.com"]
    asyncio.run(settle_late_hosts(c))
    assert c.light_hosts == ["acme.com", "mail.acme.com"] and c.dns_hosts == ["shop.acme.com", "www.acme.com"]      # a root is never moved
    assert flagged(c) == {"www.acme.com"} and not redirects_from(c, "https://mail.acme.com/")("www.acme.com")
    assert any("www.acme.com" in m and "someone else's servers" in m for m in events(c))
    asyncio.run(settle_late_hosts(c))
    assert sorted(c.asked) == ["mail.acme.com", "www.acme.com"]          # once per run


@pytest.mark.parametrize("answer", [FAILED, None, ValueError("x")], ids=["failed", "no such name", "malformed"])
def test_a_confirmed_host_whose_lookup_fails_keeps_its_place(make, answer):
    c = make({"www.acme.com": answer})
    asyncio.run(settle_late_hosts(c))
    assert c.light_hosts == ["www.acme.com"] and c.dns_hosts == ["shop.acme.com"] and flagged(c) == set()
    assert redirects_from(c, "https://shop.acme.com/")("www.acme.com")
    assert any("1 host in the scope couldn't be looked up" in m for m in events(c)) == (answer is not None)


def test_a_failure_before_the_move_is_saved_leaves_the_next_stage_to_look_again(make, monkeypatch):
    c = make({"www.acme.com": SAAS})
    with monkeypatch.context() as m:
        m.setattr(_common, "_upsert_asset", lambda *a, **k: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            asyncio.run(settle_late_hosts(c))
    assert c.dns_hosts == ["shop.acme.com"]
    asyncio.run(settle_late_hosts(c))
    assert c.light_hosts == [] and c.dns_hosts == ["shop.acme.com", "www.acme.com"] and flagged(c) == {"www.acme.com"}


def test_a_moved_host_still_gets_the_takeover_check(make, monkeypatch):
    c = make({"www.acme.com": SAAS})
    c.light_hosts[:] = ["acme.com", "www.acme.com"]
    asked = []

    async def run(*a, **k):
        return 0

    async def baddns(_c, hosts):
        asked.extend(hosts)
        return []
    monkeypatch.setattr(c.runner, "run", run)
    monkeypatch.setattr(takeover, "run_baddns", baddns)
    monkeypatch.setattr(takeover, "_load_json_any", lambda *a, **k: [])
    asyncio.run(takeover.st_takeover(c))                      # on its own, before anything looked the hosts up again
    asyncio.run(settle_late_hosts(c))
    assert c.light_hosts == ["acme.com"] and asked == ["acme.com", "www.acme.com"]
    asyncio.run(takeover.st_takeover(c))
    assert asked == ["acme.com", "www.acme.com"] * 2


def test_deep_tls_hosts_you_chose_that_moved_arent_swapped_for_others(make):
    c = make({"www.acme.com": SAAS}, assets=["www.acme.com", "mail.acme.com"])
    c.light_hosts[:] = ["mail.acme.com", "www.acme.com"]
    c.options["testssl_hosts"] = ["www.acme.com"]
    asyncio.run(settle_late_hosts(c))
    assert tls_deep.testssl_hosts(c) == []


def test_re_enrichment_records_the_hosts_it_reached(make, monkeypatch):      # #441
    c = make({"own.acme.com": OWN, "gone.acme.com": None})
    c.file("urls/historical.txt").write_text("https://own.acme.com/x\nhttps://gone.acme.com/x\n")

    async def bbot(c, name, *a, **kw):
        out = c.file(f"bbot/{name}/output.json")
        out.write_text("\n".join(json.dumps(e) for e in (
            {"type": "DNS_NAME", "host": "own.acme.com", "data": "own.acme.com", "resolved_hosts": ["8.8.4.4"]},
            {"type": "URL", "host": "own.acme.com", "data": {"url": "https://own.acme.com/"}})))
        return out
    monkeypatch.setattr(bl, "_bbot_pass", bbot)
    asyncio.run(bl.st_reenrich(c))
    assert c.reached == {"reenrich": {"web": ["own.acme.com"], "ip": ["own.acme.com"]}}


def test_a_failed_zone_check_is_in_the_summary(make, monkeypatch):
    """Or the takeover row reads as clean for names only the zones hold (#597)."""
    c = make({"www.acme.com": SAAS})
    c.secrets, c.options = {"cloud_cloudflare": "t"}, {**c.options, "takeover_deep": False}

    async def reaper(_c, tag, args):
        if tag != "dnsreaper":
            raise StageFailed("no")
        return []
    monkeypatch.setattr(takeover, "_dnsreaper_run", reaper)
    assert asyncio.run(takeover.st_takeover(c))["zones_failed"] is True
    c.secrets = {}
    assert "zones_failed" not in asyncio.run(takeover.st_takeover(c))
