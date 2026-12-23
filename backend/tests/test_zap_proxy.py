"""#356: a page ZAP crawls can load a .js or .css file from any host, so ZAP goes out through the proxy that refuses private addresses."""
import asyncio
import contextlib
import json
from types import SimpleNamespace

import pytest

from asm.runner import StageFailed
from asm.scan_run.context import StageSkip
from asm.scan_run.stages import zap

PUBLIC = {"www.acme.com": "93.184.216.34", "shop.acme.com": "93.184.216.35"}


@pytest.fixture
def go(tmp_path, monkeypatch):
    """Run the stage over `hosts` with the app's proxy listening or not. Gives the ZAP command (None: never run), the plan and the events."""
    monkeypatch.setattr(zap, "public_ip", PUBLIC.get)

    def run_stage(hosts, listening=True, proxy=True):
        monkeypatch.setattr(zap, "zap_targets", lambda c: [f"https://{h}/" for h in hosts])
        seen = SimpleNamespace(argv=None, plan="", events=[], port=0, error=None)

        async def run(stage, argv, timeout, **kw):
            seen.argv, seen.plan = argv, (tmp_path / "zap/plan.yaml").read_text()
            (tmp_path / "zap/zap-estate.json").write_text(json.dumps({"site": []}))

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
            c = SimpleNamespace(scan_id="s1", options={}, results={}, exclusions=[], run_dir=tmp_path, file=file, all_hosts=set(hosts),
                                state=SimpleNamespace(cfg=SimpleNamespace(browser_proxy_port=seen.port if proxy else 0)),
                                settings=SimpleNamespace(user_agent="UA", zap_spider_minutes=1, zap_ajax_minutes=1, stage_timeout_minutes={}),
                                runner=SimpleNamespace(run=run, event=lambda *a: seen.events.append(a[1]), paused=False),
                                db=lambda: SimpleNamespace(tx=lambda: contextlib.nullcontext(), run=lambda *a: None, all=lambda *a: [], close=lambda: None))
            try:
                await zap.st_zap(c)
            except (StageFailed, StageSkip) as exc:
                seen.error = exc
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
    r = go(["www.acme.com", "intranet.acme.com"])
    assert "www.acme.com" in r.plan and "intranet.acme.com" not in r.plan and any("intranet.acme.com" in e for e in r.events)


def test_when_every_host_is_private_the_stage_is_skipped(go):
    r = go(["intranet.acme.com"])
    assert isinstance(r.error, StageSkip) and r.argv is None
