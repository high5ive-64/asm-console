"""What a finding page shows beside its scores: the affected versions, the fix and the KEV entry, read from the local
KEV and NVD caches, plus the ATT&CK technique names the attack-path model uses. Nothing here touches the network."""
import json

from test_pipeline import ready_scan, tools  # noqa: F401
from asm import findings as fmod, report_refs as refs
from asm.cvefacts import cve_facts

KEV = {"vulnerabilities": [{
    "cveID": "CVE-2020-11023", "vendorProject": "jQuery", "product": "jQuery", "vulnerabilityName": "jQuery Cross-Site Scripting",
    "dateAdded": "2025-01-23", "dueDate": "2025-02-13", "requiredAction": "Apply mitigations per vendor instructions.",
    "shortDescription": "jQuery contains a cross-site scripting vulnerability.", "knownRansomwareCampaignUse": "Unknown"}]}
NVD = {"cvss": 6.1, "severity": "MEDIUM", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "cwes": ["CWE-79"],
       "published": "2020-04-29", "summary": "In jQuery 1.0.3 through 3.4.1, passing HTML to DOM methods can run scripts.",
       "ranges": [{"cpe": "cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*", "startInc": "1.0.3", "startExc": None, "endInc": None, "endExc": "3.5.0"},
                  {"cpe": "cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*", "startInc": "1.0.3", "startExc": None, "endInc": None, "endExc": "3.5.0"}]}


def _caches(root, kev=True, nvd=True):
    (root / "cache" / "nvd").mkdir(parents=True, exist_ok=True)
    if kev:
        (root / "cache" / "kev.json").write_text(json.dumps(KEV))
    if nvd:
        (root / "cache" / "nvd" / "CVE-2020-11023.json").write_text(json.dumps(NVD))


def test_cve_facts_reads_versions_fix_and_kev(tmp_path):
    _caches(tmp_path)
    (f,) = cve_facts(tmp_path, ["CVE-2020-11023"])
    assert f["cvss"] == 6.1 and f["cwes"] == ["CWE-79"]
    assert f["affected"] == [{"product": "jquery", "range": "from 1.0.3, before 3.5.0"}]     # the duplicate range collapses
    assert f["fixed_in"] == ["3.5.0"]
    assert f["summary"].startswith("In jQuery 1.0.3")                                         # NVD's wording wins over KEV's
    assert f["kev"] == {"name": "jQuery Cross-Site Scripting", "vendor": "jQuery", "product": "jQuery", "added": "2025-01-23",
                        "due": "2025-02-13", "action": "Apply mitigations per vendor instructions.", "ransomware": False}


def test_cve_facts_falls_back_to_the_kev_description_and_skips_unknown_cves(tmp_path):
    _caches(tmp_path, nvd=False)
    (f,) = cve_facts(tmp_path, ["CVE-2020-11023", "CVE-1999-0001"])
    assert f["summary"] == "jQuery contains a cross-site scripting vulnerability." and f["affected"] == [] and f["cvss"] is None
    assert cve_facts(None, ["CVE-2020-11023"]) == []                                           # no data dir, no facts
    assert cve_facts(tmp_path / "missing", ["CVE-2020-11023"]) == []


def test_exploit_references_are_counted_and_never_kept():
    from asm.scan_run.stages.intel import _parse_nvd
    refs_ = [{"url": "https://a.example/poc", "tags": ["Exploit", "Third Party Advisory"]}, {"url": "https://a.example/poc", "tags": ["Exploit"]},
             {"url": "javascript:alert(1)", "tags": ["Exploit"]}, {"url": "https://b.example/", "tags": ["Patch"]}, {"url": "https://c.example/"}, None, "x"]
    p = _parse_nvd({"references": refs_})
    assert p["exploits"] == 2 and "a.example" not in json.dumps(p) and "alert" not in json.dumps(p)            # the same address listed twice is one reference
    assert _parse_nvd({})["exploits"] == 0
    for odd in (5, "x", {"a": 1}, [{"url": "https://d.example/", "tags": "NotExploit"}, {"url": {}, "tags": 5}]):
        assert _parse_nvd({"references": odd})["exploits"] == 0             # must not stop the stage, KEV findings and all


def test_cve_facts_tell_no_exploit_reference_from_not_looked_up(tmp_path):
    _caches(tmp_path)                                                       # a record cached before the count was kept
    assert cve_facts(tmp_path, ["CVE-2020-11023"])[0]["exploits"] is None
    (tmp_path / "cache" / "nvd" / "CVE-2020-11023.json").write_text(json.dumps(NVD | {"exploits": 0}))
    assert cve_facts(tmp_path, ["CVE-2020-11023"])[0]["exploits"] == 0


def test_mitre_links_carry_name_and_tactic_for_known_techniques():
    by_id = {m["id"]: m for m in refs.mitre_links(["T1592", "T1210", "T1190", "T9999"])}
    assert (by_id["T1592"]["name"], by_id["T1592"]["tactic"]) == ("Gather Victim Host Information", "Reconnaissance")
    assert (by_id["T1210"]["name"], by_id["T1210"]["tactic_id"]) == ("Exploitation of Remote Services", "TA0008")
    assert by_id["T1190"]["tactic"] == "Initial Access"
    assert set(by_id["T9999"]) == {"id", "url"}                                                # unknown: still a link, no invented name


def test_every_technique_the_path_model_names_has_a_name():
    import re
    from pathlib import Path
    import asm.attackpaths as ap
    ids = set(re.findall(r"T1\d{3}(?:\.\d{3})?", Path(ap.__file__).read_text()))
    assert ids and not [i for i in sorted(ids) if i not in refs.ATTACK], "add the missing techniques to report_refs.ATTACK"


def test_finding_detail_carries_epss_score_and_cve_facts(authed, tools):
    from asm.app import state
    client, h, sid = ready_scan(authed, tools)
    _caches(state.cfg.data_dir)
    db = state.db()
    try:
        fid = fmod.record(db, sid, "vuln", "high", "Known-exploited vulnerability reported: CVE-2020-11023", "acme.com", "intel-cve",
                          "1.2.3.4 · jQuery jQuery: jQuery Cross-Site Scripting", kev=True, epss=0.58, cves=["CVE-2020-11023"],
                          confidence="unconfirmed", cvss=6.1)
    finally:
        db.close()
    body = client.get(f"/api/scans/{sid}/findings/{fid}", headers=h).json()
    assert body["epss_score"] == 0.58 and body["epss"] is True
    assert body["cve_facts"][0]["fixed_in"] == ["3.5.0"] and body["cve_facts"][0]["kev"]["due"] == "2025-02-13"
    assert body["version_confidence"] == "unconfirmed"


def test_finding_detail_without_caches_has_empty_facts(authed, tools):
    from asm.app import state
    client, h, sid = ready_scan(authed, tools)
    db = state.db()
    try:
        fid = fmod.record(db, sid, "vuln", "low", "Something without a CVE", "acme.com", "intel-cve", "x")
    finally:
        db.close()
    body = client.get(f"/api/scans/{sid}/findings/{fid}", headers=h).json()
    assert body["cve_facts"] == [] and body["epss_score"] is None
