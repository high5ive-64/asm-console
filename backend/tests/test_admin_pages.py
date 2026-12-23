"""#331: the admin page stage. Canned pages only: no request ever leaves the test."""
import asyncio
import json
from types import SimpleNamespace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from asm import findings as fmod
from asm import runner as rmod
from asm.db import DB, migrate
from asm.report_refs import attack_for, guidance_for
from asm.scan_run.context import StageSkip
from asm.scan_run.stages import admin_pages as ap
from asm.scan_run.stages._common import settle_late_hosts
from asm.scan_view.grouping import tags_for
from asm.settings_model import Settings
from asm.stages import STAGES
from test_p0_floors import _score

MISSING = {"status": 404, "body": "missing", "headers": {}, "cookies": []}
KUDU = "Azure deployment site (Kudu) offers basic sign-in"
BASIC = "Admin site uses basic sign-in over the internet"
ADCS = "Admin page reachable from the internet: Windows certificate enrolment (AD CS)"


def page(body="", status=200, auth=None, cookies=()):
    return {"status": status, "body": body, "headers": {"www-authenticate": auth} if auth else {}, "cookies": list(cookies)}


@pytest.fixture
def stage(tmp_path, monkeypatch):
    monkeypatch.setattr(ap, "_pause", 0)
    db_path = tmp_path / "asm.db"
    migrate(db_path)
    db = DB(db_path)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-01-01', ?)", str(tmp_path))
    db.close()

    def file(rel):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def go(pages, hosts=("fw.acme.com",), cnames=(), default=MISSING, roots=("acme.com",), urls=None, runner=None, late=None):
        """Run the stage; `pages` maps a URL to its reply, None for no answer."""
        calls, follows = [], []
        db = DB(db_path)
        db.run("DELETE FROM assets"); db.run("DELETE FROM dns_records")
        for h in hosts:
            db.run("INSERT INTO assets (scan_id, host, is_live, web_url) VALUES ('s1', ?, 1, ?)", h, (urls or {}).get(h, f"https://{h}/"))
        for h, target in cnames:
            db.run("INSERT INTO dns_records (scan_id, host, rtype, value) VALUES ('s1', ?, 'CNAME', ?)", h, target)
        db.close()

        async def http_page(url, timeout=15, max_bytes=0, follow=None):
            calls.append(url); follows.append(follow)
            got = pages.get(url, default)
            return got and {"url": url, **got}

        async def resolve(host):
            return late[host]
        c = SimpleNamespace(scan_id="s1", first=lambda stage, items, limit, what: items[:limit],
                            db=lambda: DB(db_path), file=file, providers=SimpleNamespace(http_page=http_page, resolve=resolve),
                            light_hosts=[h for h in hosts if late is None], late_hosts={}, late_lock=asyncio.Lock(), scope_rechecked=True, moved_hosts=[],
                            runner=runner or rmod.Runner(db_path, "s1", tmp_path, []), roots=list(roots), exclusions=["private.acme.com"], dns_hosts=["shop.acme.com"], settings=Settings())
        
        async def run():
            await settle_late_hosts(c)          # as run_scan does before the stage
            return await ap.st_admin_pages(c)
        out = asyncio.run(run())
        db = DB(db_path)
        try:
            rows = [dict(r) for r in db.all("SELECT * FROM findings ORDER BY host, title")]
        finally:
            db.close()
        return SimpleNamespace(out=out, rows=rows, titles=[(r["host"], r["title"]) for r in rows], calls=calls, follows=follows)
    return SimpleNamespace(go=go, dir=tmp_path)


SAMPLES = {
    "Proxmox VE": ("/", page("<title>pve - Proxmox Virtual Environment</title>")),
    "XCP-ng (XO Lite)": ("/", page("<title>XO Lite</title>")),
    "Rubrik": ("/", page('<title>Rubrik</title><body ng-app="rubrikApp">')),
    "pfSense": ("/", page("<title>pfSense - Login</title>")),
    "OPNsense": ("/", page("<title>Login | OPNsense</title>")),
    "UniFi Network": ("/", page("<title>UniFi Network</title>")),
    "MikroTik RouterOS": ("/", page("<title>mikrotik routeros > administration</title>")),
    "VMware ESXi": ("/ui/", page('<html ng-app="esxUiApp">')),
    "F5 BIG-IP": ("/tmui/login.jsp", page("BIG-IP Configuration Utility, F5 Networks")),
    "Veeam Backup Enterprise Manager": ("/login.aspx", page("Veeam Backup Enterprise Manager : Login")),
    "Veeam ONE": ("/login.aspx", page("Login - Veeam ONE Reporter")),
    "Nutanix Prism": ("/console/", page("<title>Nutanix Web Console</title>")),
    "Fortinet FortiOS": ("/login?redir=/ng", page('<html class="main-app">', cookies=["APSCOOKIE_123"])),
    "Sophos Firewall": ("/webconsole/webpages/login.jsp", page("<title>Sophos</title>")),
}


def test_an_answer_behind_a_bad_certificate_reports_but_never_closes(stage):
    """It may come from someone else's server, e.g. through a stale DNS record (#332)."""
    bad = {**SAMPLES["pfSense"][1], "bad_cert": True}
    r = stage.go({"https://fw.acme.com/": bad})
    assert r.titles == [("fw.acme.com", "Admin page reachable from the internet: pfSense")]
    assert "certificate" in r.rows[0]["evidence_ref"]
    assert len(stage.go({"https://fw.acme.com/": bad}).rows) == 1                 # seen again: kept once
    r = stage.go({}, default={**MISSING, "bad_cert": True})
    assert len(r.rows) == 1 and r.out["hosts_not_checked"] == 0
    assert len(stage.go({}, default={**MISSING, "cut": True}).rows) == 1          # nor does a page that broke off (#351)
    assert stage.go({}).rows == []                                                # a verified answer closes it


@pytest.mark.parametrize("product", SAMPLES)
def test_each_product_page_is_recognised(stage, product):
    path, reply = SAMPLES[product]
    r = stage.go({f"https://fw.acme.com{path}": reply})
    assert r.titles == [("fw.acme.com", f"Admin page reachable from the internet: {product}")]
    row = r.rows[0]
    assert (row["severity"], row["confidence"], row["area"], row["source_tool"]) == ("high", "probable", "exposure", "admin-pages")
    assert path in row["evidence_ref"] and "sign-in was tried" in row["evidence_ref"]
    assert set(SAMPLES) == {s.product for s in ap.SIGNATURES}


@pytest.mark.parametrize("reply", [
    page(SAMPLES["VMware ESXi"][1]["body"], status=404), page('<html class="main-app">'),       # an error page; no FortiOS cookie
    page("<title>Rubrik</title>"), page("We resell pfSense, Veeam and F5 Networks"), page(status=401, auth="Bearer")])
def test_a_page_that_only_resembles_one_is_not_reported(stage, reply):
    assert stage.go({}, default=reply).rows == []


def test_requests_are_capped_and_stay_on_the_host(stage):
    r = stage.go({})
    assert len(r.calls) == len(set(r.calls)) == len(ap.PATHS) + 1 <= 8 and r.calls[0] == "https://fw.acme.com/"
    assert all(f("fw.acme.com") and not f("other.acme.com") and not f("evil.example") for f in r.follows)
    log = [json.loads(x) for x in (stage.dir / "admin_pages/probe-log.jsonl").read_text().splitlines()]
    assert [e["target"] for e in log] == r.calls and all({"ts", "target", "kind", "result"} <= set(e) for e in log)


def test_a_host_that_does_not_answer_gets_one_request(stage):
    r = stage.go({}, default=None)
    assert len(r.calls) == 1 and r.out["hosts_not_checked"] == 1 and r.rows == []


def test_only_live_in_scope_hosts_are_asked_and_at_their_own_address(stage):
    hosts = ("fw.acme.com", "private.acme.com", "shop.acme.com", "evil.example")
    r = stage.go({}, hosts=hosts, urls={"fw.acme.com": "https://acme.com:x@evil.example/"})
    assert {u.split("/")[2] for u in r.calls} == {"fw.acme.com"}
    assert stage.go({}, urls={"fw.acme.com": "https://fw.acme.com:8443/a?b=c"}).calls[0] == "https://fw.acme.com:8443/"
    with pytest.raises(StageSkip):
        stage.go({}, hosts=("shop.acme.com",))


def test_the_host_cap_is_reported(stage, monkeypatch):
    monkeypatch.setattr(ap, "MAX_HOSTS", 1)
    r = stage.go({}, hosts=("a.acme.com", "admin.acme.com"))
    assert {u.split("/")[2] for u in r.calls} == {"admin.acme.com"} and r.out["hosts_not_checked"] == 1    # likely ones first


@pytest.mark.parametrize("auth", ["NTLM", "Negotiate, NTLM"])
def test_certificate_enrolment_is_recognised_by_its_windows_sign_in(stage, auth):
    assert stage.go({"https://fw.acme.com/certsrv/": page(status=401, auth=auth)}).titles == [("fw.acme.com", ADCS)]


def test_a_site_that_asks_everyone_to_sign_in_is_not_certificate_enrolment(stage):
    assert stage.go({}, default=page(status=401, auth="NTLM")).rows == []
    login = {**page(status=401, auth="NTLM"), "url": "https://fw.acme.com/login"}
    assert stage.go({"https://fw.acme.com/certsrv/": login}).rows == []        # redirected to some other page


def test_basic_sign_in_counts_only_on_an_admin_host(stage):
    basic = page(status=401, auth='Basic realm="x"')
    r = stage.go({"https://admin.acme.com/": basic, "https://www.acme.com/": basic, "https://web.scm.apps.acme.com/": basic},
                 hosts=("admin.acme.com", "www.acme.com", "web.scm.apps.acme.com"))
    assert r.titles == [("admin.acme.com", BASIC), ("web.scm.apps.acme.com", BASIC)]
    assert {x["severity"] for x in r.rows} == {"medium"}


def test_kudu_is_asked_for_its_basic_sign_in_page_only(stage):
    kudu = "web.scm.azurewebsites.net"
    r = stage.go({f"https://{kudu}/basicauth": page(status=401, auth="Basic realm=x")}, hosts=(kudu,), roots=(kudu,))
    assert r.titles == [(kudu, KUDU)] and r.rows[0]["severity"] == "high" and r.calls == [f"https://{kudu}/basicauth"]
    assert stage.go({}, hosts=(kudu,), roots=(kudu,), default=page(status=401, auth="Bearer")).rows == []      # answered: closed
    # an App Service Environment with its own domain
    own = "web.scm.apps.acme.com"
    r = stage.go({f"https://{own}/basicauth": page(status=401, auth="Basic")}, hosts=(own,), cnames=[(own, "web.scm.ase1.appserviceenvironment.net.")])
    assert r.titles == [(own, KUDU)]


def test_an_app_service_app_is_pointed_out_without_asking_its_deployment_site(stage):
    r = stage.go({}, hosts=("www.acme.com",), cnames=[("www.acme.com", "acme-web.azurewebsites.net."), ("x.evil.example", "a.azurewebsites.net")])
    assert [(x["host"], x["severity"]) for x in r.rows] == [("www.acme.com", "info")]
    assert "nothing was sent" in r.rows[0]["evidence_ref"].lower() and r.calls == []       # hosted by a third party
    assert stage.go({}, hosts=("www.acme.com",)).rows == []                    # the record is gone


def test_a_rerun_closes_only_what_was_checked_again(stage):
    found = {"https://a.acme.com/ui/": SAMPLES["VMware ESXi"][1], "https://b.acme.com/ui/": SAMPLES["VMware ESXi"][1]}
    hosts = ("a.acme.com", "b.acme.com")
    assert len(stage.go(found, hosts=hosts).rows) == 2
    assert len(stage.go(found, hosts=hosts).rows) == 2                         # kept once
    for reply in (None, page(status=503), page(status=429), page(status=408)):
        r = stage.go({"https://b.acme.com/ui/": reply, "https://a.acme.com/ui/": found["https://a.acme.com/ui/"]}, hosts=hosts)
        assert len(r.rows) == 2 and r.out["hosts_not_checked"] == 1
    assert [t[0] for t in stage.go({"https://b.acme.com/ui/": None}, hosts=hosts).titles] == ["b.acme.com"]


def test_another_match_does_not_close_what_was_not_asked_again(stage):
    esxi, f5 = {"https://fw.acme.com/ui/": SAMPLES["VMware ESXi"][1]}, {"https://fw.acme.com/tmui/login.jsp": SAMPLES["F5 BIG-IP"][1]}
    stage.go(esxi)
    assert len(stage.go({**f5, "https://fw.acme.com/ui/": None}).rows) == 2    # /ui/ timed out: still open
    assert [t for _, t in stage.go(f5).titles] == ["Admin page reachable from the internet: F5 BIG-IP"]
    assert len(stage.go({**esxi, "https://fw.acme.com/certsrv/": page(status=401, auth="NTLM")}).rows) == 2      # both reported


def test_a_kudu_finding_outlives_a_lost_dns_record(stage):
    own, basic = "web.scm.apps.acme.com", page(status=401, auth="Basic")
    stage.go({f"https://{own}/basicauth": basic}, hosts=(own,), cnames=[(own, "web.scm.ase1.appserviceenvironment.net")])
    assert (own, KUDU) in stage.go({}, hosts=(own,)).titles                    # not recognised as Kudu now: never asked
    assert stage.go({}, hosts=(own,), cnames=[(own, "web.scm.ase1.appserviceenvironment.net")]).rows == []


def test_a_host_that_says_slow_down_is_asked_nothing_more(stage):
    r = stage.go({"https://fw.acme.com/ui/": page(status=429)})
    assert len(r.calls) == 2 and r.out["hosts_not_checked"] == 1


def test_a_host_found_mid_scan_is_looked_up_before_it_is_asked(stage):
    late = {"help.acme.com": {"cname": ["acme.zendesk.com"], "ips": ["203.0.113.5"]}, "own.acme.com": {"cname": [], "ips": ["203.0.113.6"]},
            "gone.acme.com": None, "slow.acme.com": {"cname": [], "ips": [], "error": "lookup failed"}}
    r = stage.go({}, hosts=tuple(late), late=late)
    assert {u.split("/")[2] for u in r.calls} == {"own.acme.com"}
    assert r.out["third_party_hosts"] == 1 and r.out["hosts_not_checked"] == 2
    with pytest.raises(StageSkip, match="1 hosted by a third party, 0 not resolving"):
        stage.go({}, hosts=("help.acme.com",), late=late)


def test_an_admin_word_in_the_domain_itself_does_not_count(stage):
    basic = page(status=401, auth="Basic")
    r = stage.go({}, hosts=("www.internalmedicine.com", "admin.internalmedicine.com"), roots=("internalmedicine.com",), default=basic)
    assert r.titles == [("admin.internalmedicine.com", BASIC)]
    assert ("console.acme.com", BASIC) in stage.go({}, hosts=("console.acme.com",), roots=("console.acme.com",), default=basic).titles


def test_cancel_stops_before_the_next_request(stage):
    class R:
        cancelled = True
        async def wait_while_paused(self): pass
        def event(self, *a): pass
    with pytest.raises(rmod.StageCancelled):
        stage.go({}, runner=R())
    with pytest.raises(rmod.StageCancelled):
        stage.go({}, hosts=("late.acme.com",), late={}, runner=R())           # nor a lookup


@given(st.text(max_size=300), st.text(max_size=60), st.lists(st.text(max_size=20), max_size=3), st.integers(100, 599))
def test_hostile_pages_never_break_the_matcher(body, auth, cookies, status):
    p = {"status": status, "body": body, "headers": {"www-authenticate": auth}, "cookies": cookies, "url": body}
    for path in ("/", *ap.PATHS):
        assert ap.product_of(path, p) in {None, *SAMPLES}
    assert isinstance(ap.asks_for(p, "basic"), bool)


def f(title, sev="high", **kw):
    return {"severity": sev, "source_tool": "admin-pages", "confidence": "probable", "cves": [], "title": title, **kw}


def test_floors():
    assert _score(f(KUDU))["score"] == 70 and _score(f(KUDU), "low")["score"] == 70       # without it: 30 + 5 = 35
    assert _score(f(BASIC, "medium"))["score"] == 45                                      # without it: 18 + 5 = 23
    assert fmod.p0_floor(f(ADCS)) is None and _score(f(ADCS))["score"] == 35
    assert fmod.p0_floor(f(KUDU, status="false_positive")) is None
    assert fmod.p0_floor(f(KUDU, source_tool="zap")) is None


def test_guidance_technique_and_rating_tag():
    for t in (KUDU, BASIC, ADCS, "Admin page reachable from the internet: VMware ESXi"):
        assert "trusted network" in guidance_for(t, "exposure", "admin-pages")["fix"].lower()
        assert attack_for(t, "exposure") == ["T1133"] and tags_for(f(t, area="exposure", kev=0, id=1)) == ["admin_page"] + ["always_critical"] * (t == KUDU)
    assert "Extended Protection" in guidance_for(ADCS, "exposure", "admin-pages")["fix"]
    assert tags_for(f(ap.APP_SERVICE, "info", area="exposure", kev=0, id=1)) == []


def test_registered_light_and_opt_in():
    s = next(x for x in STAGES if x.key == "admin_pages")
    assert s.traffic == "light" and s.default is False and "admin-pages" in s.tools
