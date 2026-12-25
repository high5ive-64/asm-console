"""#498, #499: a CVE lookup that failed, was capped or was cut off says nothing about the CVEs found before."""
import asyncio
import json
import urllib.error

import pytest

from asm import findings as fmod
from asm.scan_run.intake import NOT_ASKED
from asm.scan_run.stages import intel
from test_not_targeted import earlier, reads_resolved, web_ctx

IP = "93.184.216.34"      # _own_ips needs a public one; every lookup is stubbed
HOST = "www.acme.com"
CVE = "CVE-2023-1111"
CP = "cpe:2.3:a:f5:nginx:1.0"


def run(tmp_path, monkeypatch, old, answer, cpes=None, secrets=None):
    """`old`: (title, evidence, cpe) found by an earlier scan and already on this one; then intel runs again."""
    monkeypatch.setattr(intel, "NVD_INTERVAL_NOKEY", 0)
    c = web_ctx(tmp_path)
    c.state.cfg.data_dir = tmp_path
    c.secrets = secrets or {}
    title, ref, cpe = old
    f = earlier(c, "intel-cve", ref, HOST, ips=[IP])
    db = c.db()
    try:
        fmod.record(db, "s1", "vulns", "high", title, HOST, "intel-cve", ref)      # as the stage does: the fingerprint counts
        db.run("UPDATE findings SET title = ?, cpe = ?", title, cpe)
        db.run("UPDATE assets SET ips = ?", json.dumps([IP]))
    finally:
        db.close()
    if cpes:
        c.file("tech/cpes.json").write_text(json.dumps({HOST: cpes}))
        c.file("tech/fingerprints.json").write_text(json.dumps({HOST: {}}))

    async def get(url, **k):
        if "cisa.gov" in url:
            return {"vulnerabilities": []}
        return answer(url)
    c.providers.http_json = get
    summary = asyncio.run(intel.st_intel(c))
    db = c.db()
    try:
        rows = [(r["severity"], r["title"], r["evidence_ref"]) for r in db.all("SELECT * FROM findings WHERE scan_id = 's1'")]
    finally:
        db.close()
    return c, {**f, "title": title, "cpe": cpe}, summary, rows


def fail(url, code=None):
    raise urllib.error.HTTPError(url, code, "x", None, None) if code else OSError("timed out")


@pytest.mark.parametrize("ref", [f"{IP} · Example", f"{IP} · CVSS 9.8", IP, f"{IP}: {CVE}"])
@pytest.mark.parametrize("case,resolved", [("answered", True), ("404", True), ("failed", False), ("capped", False)])
def test_banner_cves_need_an_internetdb_answer(tmp_path, monkeypatch, case, resolved, ref):
    if case == "capped":
        first = intel.Ctx.first
        monkeypatch.setattr(intel.Ctx, "first", lambda self, s, items, limit, what: first(self, s, items, 0, what))
    answer = {"answered": lambda u: {}, "404": lambda u: fail(u, 404), "failed": fail, "capped": lambda u: {}}[case]
    _, f, summary, rows = run(tmp_path, monkeypatch, ("open", ref, None), answer)
    assert reads_resolved(f, "intel", summary) is resolved
    assert [r[2] for r in rows] == ([] if resolved else [ref + NOT_ASKED])


@pytest.mark.parametrize("case,resolved", [("answered", True), ("404", True), ("failed", False), ("rejected", False), ("capped", False), ("garbled", False)])
def test_banner_cves_need_a_shodan_answer_when_shodan_is_asked(tmp_path, monkeypatch, case, resolved):
    async def now(*a):
        return None
    monkeypatch.setattr(intel.asyncio, "sleep", now)
    if case == "capped":
        first = intel.Ctx.first
        monkeypatch.setattr(intel.Ctx, "first",
                            lambda self, s, items, limit, what: first(self, s, items, 0 if limit == 100 else limit, what))

    def answer(url):
        if "internetdb" in url:
            return {"ports": [443]}
        if case in ("404", "rejected", "failed"):
            fail(url, {"404": 404, "rejected": 401}.get(case))
        return {"vulns": "x"} if case == "garbled" else {}
    _, f, summary, _ = run(tmp_path, monkeypatch, ("open", f"{IP}: {CVE}", None), answer, secrets={"shodan": "k"})
    assert reads_resolved(f, "intel", summary) is resolved


@pytest.mark.parametrize("cpe", [None, CP])
@pytest.mark.parametrize("down,resolved", [(True, False), (False, True)])
def test_an_epss_outage_does_not_resolve_a_likely_exploited_cve(tmp_path, monkeypatch, cpe, down, resolved):
    def answer(url):
        if "internetdb" in url:
            return {"vulns": [CVE]}
        if "cvedb" in url:
            return {"cves": [{"cve_id": CVE}]}
        if "first.org" in url:
            return fail(url) if down else {"data": [{"cve": CVE, "epss": "0.01"}]}
        return {}
    title = f"Likely-exploited vulnerability reported: {CVE}"
    _, f, summary, rows = run(tmp_path, monkeypatch, (title, IP, cpe), answer, cpes=[CP] if cpe else None)
    assert reads_resolved(f, "intel", summary) is resolved
    assert (("high", title, IP + NOT_ASKED) in rows) is down      # the severity it was found with


@pytest.mark.parametrize("n,resolved", [(199, True), (200, False)])
def test_a_full_cvedb_page_does_not_resolve_what_it_left_out(tmp_path, monkeypatch, n, resolved):
    def answer(url):
        if "cvedb" in url:
            return {"cves": [{"cve_id": f"CVE-2020-{i:05}"} for i in range(n)]}
        return {"data": []} if "first.org" in url else {}
    title = f"Likely-exploited vulnerability for nginx 1.0: {CVE}"
    c, f, summary, rows = run(tmp_path, monkeypatch, (title, CP, CP), answer, cpes=[CP])
    assert reads_resolved(f, "intel", summary) is resolved
    assert (title in [r[1] for r in rows]) is not resolved
    said = list(c.over_limit.get("intel", {}))
    assert said == ([] if resolved else ["CVEs past the first 200 for f5 nginx"])      # no version: that is page text


def test_a_cve_listed_again_is_not_kept_twice(tmp_path, monkeypatch):
    def answer(url):
        if "cvedb" in url:
            return {"cves": [{"cve_id": f"CVE-2020-{i:05}"} for i in range(200)]}
        return {"data": []} if "first.org" in url else {}
    title = "200 CVEs listed for f5 nginx 1.0 (low exploit likelihood)"
    *_, rows = run(tmp_path, monkeypatch, (title, "x", CP), answer, cpes=[CP])
    assert [r[1] for r in rows] == [title]
