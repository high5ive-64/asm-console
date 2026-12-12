"""Host evidence (#99): one payload for Triage's Evidence and Inventory's asset detail, with each technology and
port coloured by the worst open finding that names it."""
from asm.api_results import port_severity, tech_severity
from test_pipeline import tools  # noqa: F401  (fixture)
from test_results import finished_scan


def F(sev, title, ev=None, cpe=None):
    return {"severity": sev, "title": title, "evidence_ref": ev, "cpe": cpe}


def test_tech_severity_matches_the_product_the_finding_names():
    found = [F("high", "Known-exploited vulnerability for vmware spring_framework 5.3.17: CVE-2022-22965"),
             F("medium", "Vulnerability reported for nginx 1.18.0: CVE-2021-23017"),
             F("critical", "Something about nginx", None)]
    got, _ = tech_severity(["Spring Framework 5.3.17", "Nginx 1.18.0", "Apache Tomcat 9.0.30", "PHP"], found)
    assert got == {"Spring Framework 5.3.17": "high", "Nginx 1.18.0": "critical"}   # worst wins; unnamed tech stays neutral


def test_tech_severity_reads_evidence_and_ignores_too_short_names():
    found = [F("medium", "Likely-exploited vulnerability reported: CVE-2020-11022", "jQuery 3.4.1")]
    assert tech_severity(["jQuery 3.4.1", "Go 1.2"], found)[0] == {"jQuery 3.4.1": "medium"}


def test_tech_severity_follows_the_findings_cpe_when_the_names_differ():
    """#102: the PAN-OS CVE is about the GlobalProtect fingerprint; its CPE vendor says so, not its title."""
    pan = F("critical", "Known-exploited vulnerability for paloaltonetworks pan-os 10.2: CVE-2024-3400",
            "203.0.113.100:443", cpe="cpe:2.3:o:paloaltonetworks:pan-os:10.2:*:*:*:*:*:*:*")
    assert tech_severity(["Palo Alto GlobalProtect", "HSTS"], [pan]) == (
        {"Palo Alto GlobalProtect": "critical"}, ["Palo Alto GlobalProtect"])


def test_tech_severity_prefers_the_cpe_product_over_its_vendor():
    """An Apache httpd CVE colours 'Apache 2.4.25' by product, not 'Apache Tomcat' by the shared vendor."""
    httpd = F("high", "Known-exploited vulnerability for apache http_server 2.4.25: CVE-2019-0211",
              cpe="cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*")
    tomcat = F("medium", "Some Tomcat issue", cpe="cpe:2.3:a:apache:tomcat:9.0.30:*:*:*:*:*:*:*")
    got = tech_severity(["Apache HTTP Server 2.4.25", "Apache Tomcat 9.0.30"], [httpd, tomcat])
    assert got == ({"Apache HTTP Server 2.4.25": "high", "Apache Tomcat 9.0.30": "medium"}, [])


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


def test_vendor_match_stays_flagged_while_it_sets_the_colour():
    """A milder finding naming Tomcat doesn't hide that its 'high' comes from an httpd CVE by vendor alone."""
    httpd = F("high", "Known-exploited vulnerability for apache http_server 2.4.25: CVE-2019-0211",
              cpe="cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*")
    got = tech_severity(["Apache Tomcat 9.0.30"], [httpd, F("medium", "Apache Tomcat default page")])
    assert got == ({"Apache Tomcat 9.0.30": "high"}, ["Apache Tomcat 9.0.30"])
