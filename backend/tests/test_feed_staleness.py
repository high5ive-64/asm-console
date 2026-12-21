"""KEV / EPSS feed staleness (#262): the real cache age is reported, an EPSS outage doesn't demote CVEs to info,
and a KEV catalogue that was never fetched fails the intel stage. Mocked feeds, no network."""
from __future__ import annotations

import json
import os
import time
from types import SimpleNamespace

import asyncio

import pytest

import asm.scan_run.stages.intel as intel
from test_extras import XProviders, _run, xtools  # noqa: F401  (fixture)
from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)


class Feeds:
    def __init__(self, tmp_path, fail=()):
        self.fail, self.events = fail, []
        self.state = SimpleNamespace(cfg=SimpleNamespace(data_dir=tmp_path))
        self.runner = SimpleNamespace(event=lambda stage, msg, level="info": self.events.append((level, msg)))
        self.providers = self

    async def http_json(self, url, headers=None, data=None, timeout=60):
        if any(f in url for f in self.fail):
            raise OSError("down")
        if "known_exploited" in url:
            return {"vulnerabilities": [{"cveID": "CVE-1"}]}
        return {"data": [{"cve": "CVE-2023-1", "epss": "0.5"}]}


def _age_cache(tmp_path, days):
    f = tmp_path / "cache" / "kev.json"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-OLD"}]}))
    t = time.time() - days * 86400
    os.utime(f, (t, t))


def test_kev_failed_download_reports_the_real_cache_age(tmp_path):
    _age_cache(tmp_path, 41)
    c = Feeds(tmp_path, fail=("known_exploited",))
    kev, at = asyncio.run(intel._kev(c))
    assert "CVE-OLD" in kev and abs(at - (time.time() - 41 * 86400)) < 5
    assert any("41 days ago" in m and lvl == "warn" for lvl, m in c.events)


def test_kev_never_fetched_raises(tmp_path):
    with pytest.raises(RuntimeError, match="never fetched"):
        asyncio.run(intel._kev(Feeds(tmp_path, fail=("known_exploited",))))


def test_epss_reports_failed_cves_and_no_fetch_time_when_nothing_scored(tmp_path):
    scores, at, failed = asyncio.run(intel._epss(Feeds(tmp_path, fail=("api.first.org",)), ["CVE-2023-1"]))
    assert scores == {} and at is None and failed == {"CVE-2023-1"}
    scores, at, failed = asyncio.run(intel._epss(Feeds(tmp_path), ["CVE-2023-1"]))
    assert scores == {"CVE-2023-1": 0.5} and at and not failed


class EpssDown(XProviders):
    async def http_json(self, url, headers=None, data=None, timeout=60):
        if "api.first.org" in url:
            raise OSError("down")
        return await super().http_json(url, headers, data, timeout)


def test_epss_outage_keeps_cves_out_of_the_low_likelihood_rollup(authed, xtools, monkeypatch):  # noqa: F811
    monkeypatch.setattr(intel, "NVD_INTERVAL_NOKEY", 0)
    from asm.app import state
    client, h, sid = ready_scan(authed, xtools)
    state.providers = EpssDown(dns=state.providers.dns)
    _, by = _run(client, h, sid, stages=["bbot_light", "tech", "dns", "ports", "port_check", "intel"])
    s = by["intel"]["summary"]
    assert by["intel"]["status"] == "done" and s["epss_unavailable"] == 4 and s["kev_fetched"] and s["epss_fetched"] is None
    db = state.db()
    try:
        f = [dict(r) for r in db.all("SELECT title, severity FROM findings WHERE scan_id = ? AND source_tool = 'intel-cve'", sid)]
    finally:
        db.close()
    assert any("EPSS unavailable" in x["title"] and x["severity"] == "low" for x in f)
    assert not any("low exploit likelihood" in x["title"] for x in f)


def test_kev_never_fetched_fails_the_intel_stage(authed, xtools):  # noqa: F811
    class KevDown(XProviders):
        async def http_json(self, url, headers=None, data=None, timeout=60):
            if "known_exploited" in url:
                raise OSError("down")
            return await super().http_json(url, headers, data, timeout)
    from asm.app import state
    client, h, sid = ready_scan(authed, xtools)
    state.providers = KevDown(dns=state.providers.dns)
    _, by = _run(client, h, sid, stages=["bbot_light", "tech", "dns", "ports", "port_check", "intel"])
    assert by["intel"]["status"] == "failed" and "never fetched" in by["intel"]["summary"]["error"]
