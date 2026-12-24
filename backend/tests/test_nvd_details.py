"""What is kept of an NVD record beyond the score: CVSS v4, the vendor's versions, SSVC, fix links and the analysis status (#407).
The new fields are facts for the finding page. None of them may reach severity, the version check or the exploit verdict."""
import asyncio
import json
import os
import time
from types import SimpleNamespace

import pytest
from hypothesis import given, settings, strategies as st

from asm import cvefacts
from asm.findings import exploit_tag, p0_floor
from asm.scan_run.stages import intel

CVE = "CVE-2026-1234"


def v4(score, severity="HIGH", kind="Secondary"):
    return {"source": "x", "type": kind, "cvssData": {"version": "4.0", "baseScore": score, "baseSeverity": severity, "vectorString": f"CVSS:4.0/{score}"}}


def ssvc(when, *options):
    return {"source": "cisa", "ssvcData": {"timestamp": when, "options": list(options)}}


def affected(*versions, **kw):
    return [{"source": "v", "affectedData": [{"vendor": "Acme", "product": "Gateway", "versions": list(versions), **kw}]}]


def facts(tmp_path, record):
    (tmp_path / "cache" / "nvd").mkdir(parents=True, exist_ok=True)
    (tmp_path / "cache" / "nvd" / f"{CVE}.json").write_text(json.dumps(intel._parse_nvd(record)))
    return cvefacts.cve_facts(tmp_path, [CVE])[0]


def v3(score, kind="Secondary", severity="HIGH"):
    return {"type": kind, "cvssData": {"baseScore": score, "baseSeverity": severity, "vectorString": f"CVSS:3.1/{score}"}}


def scored(**metrics):
    p = intel._parse_nvd({"metrics": {f"cvssMetric{k}": v for k, v in metrics.items()}})
    return p["cvss"], p["severity"], p["vector"]


def test_nvds_own_score_wins_over_another_sources_listed_first():
    assert scored(V31=[v3(9.8), v3(5.3, "Primary", "MEDIUM")]) == (5.3, "MEDIUM", "CVSS:3.1/5.3")
    assert scored(V31=[v3(9.8)], V2=[v3(5.0, "Primary", "MEDIUM")])[0] == 9.8      # any v3 beats v2, whoever gave it
    assert scored(V2=[v3(7.5), v3(5.0, "Primary", "MEDIUM")])[0] == 5.0              # NVD's first within v2 too
    assert scored(V31=[v3(8.1)], V30=[v3(7.0)])[0] == 8.1                          # no Primary: the newer version, as before
    assert scored(V31=[v3("9.8", "Primary"), v3(6.5)])[0] == 6.5                   # a score that isn't a number is skipped


def test_v4_scores_a_finding_only_when_there_is_no_v3_or_v2(tmp_path):
    both = [v4(5.1, "MEDIUM"), v4(8.7, kind="Primary")]
    assert scored(V40=both) == (8.7, "HIGH", "CVSS:4.0/8.7")
    assert scored(V40=both, V2=[v3(4.0)])[0] == 4.0
    f = facts(tmp_path, {"metrics": {"cvssMetricV40": [v4(5.1, "MEDIUM")]}})
    assert f["cvss"] == 5.1 and f["cvss4"]["score"] == 5.1


@pytest.mark.parametrize("score", [None, 0.0, 6.9, 7.0, 10.0])
def test_no_cvss_score_lowers_a_floor(score):
    for f in ({"kev": True, "confidence": "confirmed"}, {"kev": True, "confidence": "unconfirmed"}):
        finding = f | {"cves": [CVE], "cvss": score, "epss": 0.9}
        assert exploit_tag(finding) == "act_now"                                   # KEV never depends on CVSS
        assert p0_floor(finding) == p0_floor(finding | {"cvss": None}) is not None


def test_vendor_versions_are_shown_but_never_used_for_the_version_check(tmp_path):
    record = {"affected": affected({"version": "1.0", "lessThan": "2.0", "status": "affected"}, {"version": "3.1", "status": "affected"},
                                   {"version": "0", "lessThanOrEqual": "0.9", "status": "affected"}, {"version": "2.0", "status": "unaffected"},
                                   {"version": "abc123", "lessThan": "def456", "versionType": "git", "status": "affected"},
                                   {"version": "n/a", "status": "affected"}, {"version": "unspecified", "lessThan": "0.5", "status": "affected"})}
    assert intel._parse_nvd(record)["ranges"] == []
    f = facts(tmp_path, record)
    assert f["affected"] == [{"product": "Gateway", "range": r} for r in ("from 1.0, before 2.0", "3.1 only", "up to 0.9", "before 0.5")]
    assert f["fixed_in"] == [] and f["affected_by"] == "vendor"


def test_nvds_own_ranges_win_over_the_vendors(tmp_path):
    f = facts(tmp_path, {"affected": affected({"version": "9", "status": "affected"}),
                         "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:gateway:*", "versionEndExcluding": "2.0"}]}]}]})
    assert f["affected"] == [{"product": "gateway", "range": "before 2.0"}] and f["affected_by"] == "nvd"


def test_the_latest_ssvc_assessment_is_kept_and_only_values_it_defines(tmp_path):
    metrics = {"ssvcV203": [ssvc("2026-02-01", {"exploitation": "active"}, {"automatable": "yes"}, {"technicalImpact": "total"}),
                            ssvc("2026-01-01", {"exploitation": "none"})]}
    assert facts(tmp_path, {"metrics": metrics})["ssvc"] == {"exploitation": "active", "automatable": "yes", "technicalImpact": "total"}
    assert intel._parse_nvd({"metrics": {"ssvcV203": [ssvc("2026", {"exploitation": "<b>"}, {"x": "y"})]}})["ssvc"] is None


def test_fix_links_are_web_addresses_and_never_exploit_code(tmp_path):
    ref = lambda url, *tags: {"url": url, "tags": list(tags)}  # noqa: E731
    f = facts(tmp_path, {"references": [
        ref("https://acme.example/advisory", "Vendor Advisory"), ref("https://acme.example/patch", "Patch", "Vendor Advisory"),
        ref("https://acme.example/patch", "Patch"), ref("https://poc.example/", "Exploit", "Patch"), ref("https://poc.example/", "Vendor Advisory"), ref("https://gone.example/", "Patch", "Broken Link"),
        ref("javascript:alert(1)", "Patch"), ref("https://user:pw@evil.example/", "Patch"), ref("https://a.example/ b", "Patch"), ref("https://[bad", "Patch"),
        ref("https://acme.example/workaround", "Mitigation"), ref("https://news.example/", "Press/Media Coverage")]})
    assert f["links"] == [{"kind": "Patch", "url": "https://acme.example/patch"}, {"kind": "Vendor Advisory", "url": "https://acme.example/advisory"},
                          {"kind": "Mitigation", "url": "https://acme.example/workaround"}]


def test_the_analysis_status_is_kept(tmp_path):
    assert facts(tmp_path, {"vulnStatus": "Awaiting Analysis"})["status"] == "Awaiting Analysis"


junk = st.recursive(st.none() | st.booleans() | st.integers() | st.text(max_size=8), lambda c: st.lists(c, max_size=3) | st.dictionaries(
    st.sampled_from(["type", "cvssData", "ssvcData", "options", "timestamp", "affectedData", "versions", "version", "status", "url", "tags", "baseScore"]), c, max_size=4), max_leaves=12)


@settings(max_examples=150, deadline=None)
@given(junk, junk, junk, junk, junk)
def test_odd_new_fields_never_stop_the_stage(a, b, refs, metric, status):
    json.dumps(intel._parse_nvd({"affected": a, "metrics": {"ssvcV203": b, "cvssMetricV40": metric}, "references": refs, "vulnStatus": status}))


class Nvd:
    def __init__(self, tmp_path, reply):
        self.asked, self.reply, self.events = [], reply, []
        self.dir = tmp_path / "cache" / "nvd"
        self.dir.mkdir(parents=True)
        self.state = SimpleNamespace(cfg=SimpleNamespace(data_dir=tmp_path))
        self.providers, self.secrets, self.runner = self, {}, SimpleNamespace(event=lambda *a: self.events.append(a))

    def first(self, stage, items, cap, what):
        return items[:cap]

    async def http_json(self, url, headers=None, timeout=0):
        self.asked.append(url)
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply

    def cached(self, record, age_days=0.0):
        f = self.dir / f"{CVE}.json"
        f.write_text(json.dumps(record))
        os.utime(f, (time.time() - age_days * 86400,) * 2)

    def run(self):
        return asyncio.run(intel._nvd(self, [CVE])).get(CVE)


OLD = {"cvss": 6.1, "ranges": [], "cwes": []}                              # as an earlier version of the app wrote it
FOUND = {"vulnerabilities": [{"cve": {"id": CVE, "vulnStatus": "Analyzed"}}]}


def test_a_record_in_the_old_format_is_fetched_again_once(tmp_path):
    n = Nvd(tmp_path, FOUND)
    n.cached(OLD)
    assert n.run()["status"] == "Analyzed" and n.run()["status"] == "Analyzed" and len(n.asked) == 1


@pytest.mark.parametrize("cap, reply", [(120, OSError("down")), (0, FOUND)])
def test_an_old_record_is_used_until_a_new_one_arrives(tmp_path, monkeypatch, cap, reply):
    """Or every score would vanish on the first scan after an upgrade if NVD is down, or there are more CVEs than the cap."""
    monkeypatch.setattr(intel, "NVD_MAX_LOOKUPS", cap)
    n = Nvd(tmp_path, reply)
    n.cached(OLD)
    assert n.run()["cvss"] == 6.1


def test_an_expired_record_never_stands_in(tmp_path):
    """Its old version ranges could rule a host out of a known-exploited CVE that NVD has since widened."""
    n = Nvd(tmp_path, OSError("down"))
    n.cached(OLD, 15)
    assert n.run() is None


def test_cves_with_nothing_cached_are_looked_up_before_old_records(tmp_path, monkeypatch):
    monkeypatch.setattr(intel, "NVD_MAX_LOOKUPS", 1)
    n = Nvd(tmp_path, FOUND)
    n.cached(OLD)
    asyncio.run(intel._nvd(n, [CVE, "CVE-2026-9999"]))
    assert [u.rsplit("=", 1)[1] for u in n.asked] == ["CVE-2026-9999"]


def test_lookups_stop_when_nvd_is_down(tmp_path, monkeypatch):
    monkeypatch.setattr(intel, "NVD_INTERVAL_NOKEY", 0)
    n = Nvd(tmp_path, OSError("down"))
    assert asyncio.run(intel._nvd(n, [f"CVE-2026-100{i}" for i in range(9)])) == {}
    assert len(n.asked) == intel.NVD_MAX_FAILURES and "6 CVEs" in n.events[-1][1]


def test_an_old_empty_record_becomes_no_record(tmp_path):
    n = Nvd(tmp_path, {})
    n.cached({"cvss": None, "ranges": []})
    assert n.run()["status"] == intel.NVD_NO_RECORD and n.run() and len(n.asked) == 1


def test_an_empty_reply_is_asked_again_after_a_day_not_a_fortnight(tmp_path):
    n = Nvd(tmp_path, {"vulnerabilities": []})
    empty = n.run()
    assert empty["status"] == intel.NVD_NO_RECORD and empty["cvss"] is None
    n.cached(empty, 0.9)
    n.run()
    assert len(n.asked) == 1
    n.cached(empty, 1.1)
    n.run()
    assert len(n.asked) == 2


def test_an_empty_reply_does_not_replace_a_real_record(tmp_path):
    n = Nvd(tmp_path, {})
    n.cached(OLD)
    assert n.run()["cvss"] == 6.1 and json.loads((n.dir / f"{CVE}.json").read_text()) == OLD


def test_a_v4_score_is_labelled_in_the_evidence():
    record = intel._parse_nvd({"metrics": {"cvssMetricV40": [v4(5.1, "MEDIUM")]}})
    assert intel._cvss_tail(CVE, {CVE: record}) == " · CVSS 5.1 (MEDIUM) v4"
    assert intel._cvss_tail(CVE, {CVE: intel._parse_nvd({"metrics": {"cvssMetricV31": [v3(5.1, severity="MEDIUM")]}})}) == " · CVSS 5.1 (MEDIUM)"
