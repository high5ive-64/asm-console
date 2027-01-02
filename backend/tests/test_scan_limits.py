"""A cap that cuts a check short says so (#365)."""
import asyncio
from types import SimpleNamespace

from asm.scan_run.context import Ctx
from asm.scan_run.stages import buckets, feeds, tls_deep, urlscan, zap
from asm.settings_model import Settings


def ctx(tmp_path, **kw):
    said = []
    runner = SimpleNamespace(event=lambda stage, msg, level="info": said.append((stage, msg, level)))
    c = Ctx(**{"state": None, "scan_id": "s", "run_dir": tmp_path, "runner": runner, "providers": None, "settings": Settings(), "options": {},
               "roots": ["acme.com"], "light_hosts": [], "dns_hosts": [], "exclusions": [], "secrets": {}, **kw})
    return c, said


def test_only_a_limit_that_bites_is_recorded(tmp_path):
    c, said = ctx(tmp_path)
    assert c.first("intel", [1, 2, 3], 3, "IPs in the check") == [1, 2, 3] and not said and not c.over_limit
    assert c.first("intel", [1, 2, 3], 2, "IPs in the check") == [1, 2]
    c.first("intel", [1, 2, 3], 2, "IPs in the check")                       # asked twice, listed once
    assert list(c.over_limit["intel"]) == ["1 of 3 IPs in the check"]
    assert said[0] == ("intel", "Limit reached, not checked: 1 of 3 IPs in the check.", "warn")


def test_testssl_says_how_many_chosen_hosts_it_left_out(tmp_path):
    hosts = [f"h{i}.acme.com" for i in range(7)]
    c, _ = ctx(tmp_path, light_hosts=hosts, options={"testssl_hosts": hosts})
    assert len(tls_deep.testssl_hosts(c)) == 5 and list(c.over_limit["tls_deep"]) == ["2 of 7 hosts in the deep TLS check"]


class _Netlas:
    def __init__(self, sizes):
        self.sizes = list(sizes)

    async def http_json(self, url, **kw):
        return {"items": [{"data": {}}] * self.sizes.pop(0)}


def _feeds(tmp_path, monkeypatch, sizes, budget, roots=("acme.com",)):
    from asm.db import DB, migrate
    path = tmp_path / "asm.db"
    migrate(path)

    async def no_wait(_):
        return None
    monkeypatch.setattr(feeds.asyncio, "sleep", no_wait)
    c, _ = ctx(tmp_path, state=SimpleNamespace(db=lambda: DB(path)), providers=_Netlas(sizes), secrets={"netlas": "k"},
               options={"netlas_max_requests": budget}, roots=list(roots))
    asyncio.run(feeds.st_feeds(c))
    return list(c.over_limit.get("feeds", ()))


def test_netlas_says_when_its_request_limit_stopped_it(tmp_path, monkeypatch):
    assert _feeds(tmp_path, monkeypatch, [20, 20], 2) == ["Netlas results that may be past its request limit"]


def test_netlas_says_so_when_a_later_domain_got_no_request(tmp_path, monkeypatch):
    assert _feeds(tmp_path, monkeypatch, [3], 1, ("acme.com", "acme.org")) == ["Netlas results that may be past its request limit"]


def test_netlas_is_quiet_when_it_read_everything(tmp_path, monkeypatch):
    assert _feeds(tmp_path, monkeypatch, [20, 3], 2) == []


def test_bucket_names_past_the_limit_are_counted(tmp_path, monkeypatch):
    monkeypatch.setattr(buckets, "candidates", lambda root: [f"n{i}" for i in range(buckets.MAX_CANDIDATES + 4)])

    async def none(*a):
        return []
    monkeypatch.setattr(buckets, "_probe", none)
    monkeypatch.setattr(buckets, "_record", lambda *a: None)
    c, _ = ctx(tmp_path)
    assert asyncio.run(buckets.st_buckets(c))["names"] == buckets.MAX_CANDIDATES
    assert list(c.over_limit["buckets"]) == [f"4 of {buckets.MAX_CANDIDATES + 4} guessed bucket names"]


def _zap(monkeypatch, c, selected):
    hosts = ["a", "b", "c"]
    chosen = hosts[:2] if selected is None else selected
    monkeypatch.setattr(zap, "zap_candidates", lambda *a: {"candidates": [{"host": h, "url": f"https://{h}/", "selected": h in chosen, "root": False, "note": None} for h in hosts], "selected": chosen,
                                                           "recommended": hosts[:2], "from_tls": False, "dead_ends": 0})
    zap.zap_targets(c)
    return list(c.over_limit.get("zap", ()))


def test_zap_counts_what_was_finally_picked(tmp_path, monkeypatch):
    c, _ = ctx(tmp_path, state=SimpleNamespace(db=lambda: SimpleNamespace(close=lambda: None)))
    cut = ["1 of 3 hosts in the ZAP crawl"]
    assert _zap(monkeypatch, c, None) == cut
    assert _zap(monkeypatch, c, ["a", "b", "c"]) == []              # the person then picked them all
    assert c.results["zap_not_picked"] == 0
    _zap(monkeypatch, c, ["a"])
    assert c.results["zap_not_picked"] == 2
    assert _zap(monkeypatch, c, ["a", "b"]) == cut                  # the suggested pick, accepted as it was
    assert _zap(monkeypatch, c, ["c"]) == []                        # their own choice isn't a limit


def test_urlscan_says_when_its_shared_search_limit_stopped_it(tmp_path, monkeypatch):
    from asm.db import DB, migrate
    path = tmp_path / "asm.db"
    migrate(path)

    async def no_wait(_):
        return None
    monkeypatch.setattr(urlscan.asyncio, "sleep", no_wait)

    class Providers:
        async def http_json(self, url, **kw):
            return {"results": []}
    c, _ = ctx(tmp_path, state=SimpleNamespace(db=lambda: DB(path)), providers=Providers(), roots=[f"r{i}.com" for i in range(61)])
    asyncio.run(urlscan.st_urlscan(c))
    assert list(c.over_limit["urlscan"]) == ["searches past the urlscan.io request limit"]
