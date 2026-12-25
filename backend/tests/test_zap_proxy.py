"""#356: a page ZAP crawls can load a .js or .css file from any host, so ZAP goes out through the proxy that refuses private addresses."""
import asyncio
import contextlib
import json
from types import SimpleNamespace

import pytest

from asm import browser_proxy
from asm import findings as fmod
from asm.db import DB, migrate
from asm.runner import StageFailed
from asm.scan_run.context import StageSkip
from asm.scan_run.stages import zap
from asm.scan_view import compute_changes, scan_history, scan_row

PUBLIC = {"www.acme.com": "93.184.216.34", "shop.acme.com": "93.184.216.35"}


@pytest.fixture
def go(tmp_path, monkeypatch):
    """Run the stage over `hosts` with the app's proxy listening or not. Gives the ZAP command (None: never run), the plan and the events."""
    def look_up(host):
        if ".." in host:
            raise UnicodeError("label empty")
        return PUBLIC.get(host)
    monkeypatch.setattr(zap, "public_ip", look_up)

    def run_stage(hosts, listening=True, proxy=True, db=None, sites=(), lookups_failed=0):
        monkeypatch.setattr(zap, "zap_targets", lambda c: [f"https://{h}/" for h in hosts])
        seen = SimpleNamespace(argv=None, plan="", events=[], port=0, error=None, summary=None)

        async def run(stage, argv, timeout, **kw):
            seen.argv, seen.plan = argv, (tmp_path / "zap/plan.yaml").read_text()
            browser_proxy.refused["lookup"] += lookups_failed
            (tmp_path / "zap/zap-estate.json").write_text(json.dumps({"site": list(sites)}))

        def file(name):
            p = tmp_path / name
            p.parent.mkdir(exist_ok=True)
            return p

        async def main():
            server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
            seen.port = server.sockets[0].getsockname()[1]
            if not listening:
                server.close()
                await server.wait_closed()
            c = SimpleNamespace(scan_id="s1", light_hosts=[], options={}, results={}, exclusions=[], over_limit={}, run_dir=tmp_path, file=file, all_hosts=set(hosts),
                                state=SimpleNamespace(cfg=SimpleNamespace(browser_proxy_port=seen.port if proxy else 0)),
                                settings=SimpleNamespace(user_agent="UA", zap_spider_minutes=1, zap_ajax_minutes=1, stage_timeout_minutes={}),
                                runner=SimpleNamespace(run=run, event=lambda *a: seen.events.append(a[1]), paused=False),
                                db=(lambda: db) if db else lambda: SimpleNamespace(tx=lambda: contextlib.nullcontext(), run=lambda *a: None, all=lambda *a: [], close=lambda: None))
            try:
                seen.summary = await zap.st_zap(c)
            except (StageFailed, StageSkip) as exc:
                seen.error = exc
            seen.limits = list(c.over_limit.get("zap", ()))
            server.close()
        asyncio.run(main())
        return seen
    return run_stage


def test_zap_goes_out_through_the_proxy(go):
    r = go(["www.acme.com"])
    for setting in ("enabled=true", "host=127.0.0.1", f"port={r.port}"):
        assert r.argv[r.argv.index(f"network.connection.httpProxy.{setting}") - 1] == "-config"


def test_outside_the_image_there_is_no_proxy_to_use(go):
    r = go(["www.acme.com", "intranet.acme.com"], proxy=False)
    assert not any("httpProxy" in a for a in r.argv) and "intranet.acme.com" in r.plan


def test_a_proxy_that_is_not_running_fails_the_stage_instead_of_finding_nothing(go):
    r = go(["www.acme.com"], listening=False)
    assert isinstance(r.error, StageFailed) and "proxy" in str(r.error) and r.argv is None


def test_a_host_the_proxy_would_refuse_is_left_out_and_named(go):
    """Or ZAP would report the refusal page's missing headers as the host's."""
    r = go(["www.acme.com", "intranet.acme.com", "a..acme.com"])
    assert "www.acme.com" in r.plan and "intranet.acme.com" not in r.plan and any("intranet.acme.com" in e for e in r.events)
    assert r.summary["not_crawled"] == ["intranet.acme.com", "a..acme.com"] and r.limits[0].startswith("2 of 3 hosts")


def test_names_the_proxy_could_not_look_up_are_warned_about(go):
    browser_proxy.refused["lookup"] += 7          # from before this stage
    assert any("3 requests" in e and "looked up" in e for e in go(["www.acme.com"], lookups_failed=3).events)
    assert not any("requests" in e for e in go(["www.acme.com"]).events)


@pytest.fixture
def db(tmp_path):
    migrate(tmp_path / "asm.db")
    d = DB(tmp_path / "asm.db")
    for sid, month in (("s0", "01"), ("s1", "02")):
        d.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES (?, 'acme.com', 'completed', ?, ?, '/tmp')", sid, f"2026-{month}-01", f"2026-{month}-01")
        d.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)
        d.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'zap', 'done')", sid)
    yield d
    d.close()


def _found(db, sid):
    for h in ("www.acme.com", "intranet.acme.com"):
        fmod.record(db, sid, "web", "medium", f"Missing header on {h} (1 instances)", h, "zap")


def test_a_left_out_hosts_findings_are_not_checked_rather_than_fixed(db):
    _found(db, "s0")
    db.run("UPDATE stages SET summary = ? WHERE scan_id = 's1'", json.dumps({"not_crawled": ["intranet.acme.com"]}))
    ch = compute_changes(db, "s1", "s0")["findings"]
    assert [f["host"] for f in ch["resolved"]] == ["www.acme.com"] and [f["host"] for f in ch["not_checked"]] == ["intranet.acme.com"]


def test_history_does_not_count_it_as_fixed_either(db):
    _found(db, "s0")
    db.run("UPDATE stages SET summary = ? WHERE scan_id = 's1'", json.dumps({"not_crawled": ["intranet.acme.com"]}))
    assert scan_history(db, dict(scan_row(db, "s1")))[-1]["fixed"] == 1


def test_running_it_again_keeps_what_a_left_out_host_had(go, db, monkeypatch):
    _found(db, "s1")
    monkeypatch.setattr(db, "close", lambda: None)
    refusal = {"@name": "https://intranet.acme.com", "alerts": [{"name": "No CSP", "riskdesc": "Medium", "count": 1}]}      # a page loaded a script from it
    go(["www.acme.com", "intranet.acme.com"], db=db, sites=[refusal])
    assert [r["host"] for r in db.all("SELECT host FROM findings WHERE scan_id = 's1'")] == ["intranet.acme.com"]


def test_when_every_host_is_private_the_stage_is_skipped(go):
    r = go(["intranet.acme.com"])
    assert isinstance(r.error, StageSkip) and r.argv is None
