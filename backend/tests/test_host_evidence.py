"""Host evidence (#99): one payload for Triage's Evidence and Inventory's asset detail, with each technology and
port coloured by the worst open finding that names it."""
from asm.api_results import port_severity, tech_severity
from test_pipeline import tools  # noqa: F401  (fixture)
from test_results import finished_scan


def F(sev, title, ev=None):
    return {"severity": sev, "title": title, "evidence_ref": ev}


def test_tech_severity_matches_the_product_the_finding_names():
    found = [F("high", "Known-exploited vulnerability for vmware spring_framework 5.3.17: CVE-2022-22965"),
             F("medium", "Vulnerability reported for nginx 1.18.0: CVE-2021-23017"),
             F("critical", "Something about nginx", None)]
    got = tech_severity(["Spring Framework 5.3.17", "Nginx 1.18.0", "Apache Tomcat 9.0.30", "PHP"], found)
    assert got == {"Spring Framework 5.3.17": "high", "Nginx 1.18.0": "critical"}   # worst wins; unnamed tech stays neutral


def test_tech_severity_reads_evidence_and_ignores_too_short_names():
    found = [F("medium", "Likely-exploited vulnerability reported: CVE-2020-11022", "jQuery 3.4.1")]
    assert tech_severity(["jQuery 3.4.1", "Go 1.2"], found) == {"jQuery 3.4.1": "medium"}


def test_port_severity_needs_the_whole_port_number():
    found = [F("high", "PostgreSQL exposed on port 5432"), F("high", "KEV for citrix", "203.0.113.20:443"),
             F("medium", "SSH exposed on port 22 (confirmed)")]
    assert port_severity([5432, 443, 44, 22, 80], found) == {"5432": "high", "443": "high", "22": "medium"}


def test_inventory_and_triage_show_the_same_evidence(authed, tools):
    client, _h, sid = finished_scan(authed, tools)
    triage = {x["host"]: x["detail"] for x in client.get(f"/api/scans/{sid}/triage").json()["hosts"]}
    assets = client.get(f"/api/scans/{sid}/assets").json()["assets"]
    shared = [a for a in assets if a["host"] in triage]
    assert shared
    for a in shared:
        assert a["evidence"] == triage[a["host"]], a["host"]
        assert {"tech_severity", "port_severity", "findings"} <= a["evidence"].keys()
