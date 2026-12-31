"""Invented companies for the public demo (#185). Pure data: tools/seed_demo_db.py turns each one into scans.

Everything here is made up: reserved .example domains, RFC 5737 documentation IPs, fictional people. CVE ids and KEV
status are real (so the standards links stay clickable); EPSS and CVSS values are illustrative.

Each company tells a different story over its scans (see `blurb`), so the demo shows an improving estate, a worsening one,
a steady green one and a spiky one with a regression. acme.com, the original demo company, is defined in seed_demo_db.py.
"""
from __future__ import annotations

from dataclasses import dataclass, field


def tls(cn: str, not_after: str, ver: str = "tls13", **flags) -> dict:
    return {"subject_cn": cn, "issuer": "R11 (Let's Encrypt)", "not_after": not_after, "tls_version": ver, "san": [cn], **flags}


def H(host, ips, live, url, tech, ports, cmdb, since, until=None, **kw) -> dict:
    """A host, present from scan `since` to scan `until` (None: to the last scan)."""
    return {"host": host, "ips": ips, "live": live, "url": url, "tech": tech, "ports": ports, "cmdb": cmdb,
            "since": since, "until": until, "status": 200 if live else None, "tls": {}, "cdn": False,
            "third": False, "edge": {}, "sectxt": None, "seen": None, "dns": [], **kw}


def F(area, sev, title, hosts, tool, since, until=None, evidence=None, **kw) -> dict:
    return {"area": area, "sev": sev, "title": title, "hosts": hosts, "tool": tool, "since": since,
            "until": until, "evidence": evidence, "seen": None, **kw}


@dataclass
class Company:
    slug: str                       # scan ids are f"{slug}{n:012d}"
    domain: str
    label: str                      # shown in the demo's scans view
    blurb: str                      # one line: what kind of company and what its history shows
    scans: list                     # (date, start, end) per scan, oldest first
    hosts: list
    findings: list
    triage: list = field(default_factory=list)       # last scan: (host, decision, criticality, owner, team, ticket, note)
    statuses: list = field(default_factory=list)     # last scan: (title LIKE, status, note, reason or None) for verified / false_positive findings
    regress: tuple | None = None                     # (title LIKE, note): resolved in the next-to-last scan, back in the last
    approver: tuple = ("Jordan Reyes", "CISO")
    scope_ref: str = "SEC-1042"
    emails: tuple = ("security", "press", "careers")
    mx: str = ""
    spf: str = ""
    spf_over_from: int | None = None                 # from this scan the SPF record is over the 10-lookup limit
    dmarc_steps: list = field(default_factory=list)  # [(from scan, policy)]: the DMARC policy in force from that scan on
    versions: dict = field(default_factory=dict)     # host -> {product: version}
    cpes: dict = field(default_factory=dict)         # host -> [cpe]
    sign_in: dict = field(default_factory=dict)      # host -> how its front page asks for a sign-in
    tenant: dict = field(default_factory=dict)       # the AZURE_TENANT record BBOT found


def _mail(domain: str, ip: str) -> dict:
    return {"mx": f"mail.{domain}", "spf": f"v=spf1 ip4:{ip} include:_spf.{domain} ~all"}


# ---- Brightlane: online retail, improving ------------------------------------------------------------------------------
_B = "brightlane.example"
BRIGHTLANE = Company(
    slug="brightlane", domain=_B, label="Brightlane", approver=("Elena Marsh", "CTO"), scope_ref="SEC-2207",
    blurb="Online retailer. Starts red, then closes its worst exposures scan by scan.",
    scans=[("2026-10-26", "08:30:00", "09:12:40"), ("2026-11-02", "08:30:00", "09:09:11"), ("2026-11-09", "08:30:00", "09:15:02"),
           ("2026-11-16", "08:30:00", "09:11:57"), ("2026-11-30", "08:30:00", "09:14:20"), ("2026-12-07", "08:30:00", "09:10:33")],
    emails=("security", "press", "help"), dmarc_steps=[(4, "none"), (6, "reject")], **_mail(_B, "192.0.2.90"),
    hosts=[
        H(_B, ["192.0.2.10"], True, f"https://{_B}", ["Nginx 1.24.0", "HSTS", "HTTP/2"], [80, 443], True, 1,
          tls=tls(_B, "2027-03-01T00:00:00Z"), sectxt=f"Contact: mailto:security@{_B}",
          dns=[("MX", f"mail.{_B}"), ("TXT", f"v=spf1 ip4:192.0.2.90 include:_spf.{_B} ~all")]),
        H(f"www.{_B}", ["198.51.100.80"], True, f"https://www.{_B}", ["Cloudflare", "HTTP/3"], [80, 443], True, 1,
          cdn=True, edge={"cdn": "cloudflare"}, tls=tls(f"www.{_B}", "2027-02-10T00:00:00Z")),
        H(f"shop.{_B}", ["192.0.2.20"], True, f"https://shop.{_B}", ["Adobe Commerce 2.4.3", "Nginx 1.20.2", "jQuery 3.4.1"],
          [80, 443], True, 1, tls=tls(f"shop.{_B}", "2027-02-20T00:00:00Z")),
        H(f"checkout.{_B}", ["192.0.2.30"], True, f"https://checkout.{_B}", ["Node.js", "Express"], [443], True, 1,
          tls=tls(f"checkout.{_B}", "2026-12-28T00:00:00Z")),
        H(f"api.{_B}", ["192.0.2.40"], True, f"https://api.{_B}", ["Nginx 1.20.2", "Swagger UI"], [443], False, 1,
          tls=tls(f"api.{_B}", "2027-01-30T00:00:00Z")),
        H(f"search.{_B}", ["192.0.2.50"], True, f"https://search.{_B}", ["Elasticsearch 7.10.2"], [443, 9200], False, 1, 3,
          tls=tls(f"search.{_B}", "2027-01-12T00:00:00Z")),
        H(f"admin.{_B}", ["192.0.2.60"], True, f"https://admin.{_B}", ["Apache 2.4.52", "PHP 8.0"], [443, 8080], False, 1,
          tls=tls(f"admin.{_B}", "2026-10-20T00:00:00Z", ver="tls12", expired=True)),
        H(f"staging.{_B}", ["192.0.2.70"], True, f"http://staging.{_B}", ["Apache 2.4.49"], [80], False, 2, 4),
        H(f"mail.{_B}", ["192.0.2.90"], False, None, ["Postfix"], [25, 587], True, 1),
        H(f"promo.{_B}", [], False, None, [], [], False, 1, 2, third=True, dns=[("CNAME", "brightlane-promo.azurewebsites.example")]),
        H(f"status.{_B}", [], False, None, [], [], True, 1, third=True, dns=[("CNAME", "brightlane.statuspage.example")]),
    ],
    findings=[
        F("vulns", "high", "Known-exploited vulnerability for adobe commerce 2.4.3: CVE-2022-24086", [f"shop.{_B}"], "intel-cve", 1, 3,
          evidence="192.0.2.20:443", kev=True, epss=0.95, cvss=9.8, confidence="probable",
          cpe="cpe:2.3:a:adobe:commerce:2.4.3:*:*:*:*:*:*:*"),
        F("vulns", "high", "Known-exploited vulnerability for apache http_server 2.4.49: CVE-2021-41773", [f"staging.{_B}"], "intel-cve", 2, 4,
          evidence="192.0.2.70:80", kev=True, epss=0.97, cvss=7.5, confidence="confirmed",
          cpe="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"),
        F("vulns", "medium", "Likely-exploited vulnerability reported: CVE-2020-11022", [f"shop.{_B}"], "intel-cve", 1,
          evidence="jQuery 3.4.1", epss=0.12, cvss=6.1, confidence="probable"),
        F("vulns", "info", "9 CVEs listed for nginx 1.20.2 (low exploit likelihood)", [f"api.{_B}"], "intel-cve", 1),
        F("exposure", "high", "Elasticsearch exposed on port 9200", [f"search.{_B}"], "internetdb", 1, 3, evidence="192.0.2.50:9200"),
        F("exposure", "high", "Exposed admin panel on port 8080", [f"admin.{_B}"], "naabu", 1, 5, evidence="192.0.2.60:8080"),
        F("exposure", "high", "Dangling CNAME to brightlane-promo.azurewebsites.example, possible subdomain takeover", [f"promo.{_B}"],
          "bbot:baddns", 1, 2, evidence=f"promo.{_B} CNAME brightlane-promo.azurewebsites.example"),
        F("tls", "high", "Expired TLS certificate", [f"admin.{_B}"], "tlsx", 1, 2, evidence=f"admin.{_B}:443 notAfter 2026-10-20"),
        F("tls", "medium", "TLS certificate expires within 30 days", [f"checkout.{_B}"], "tlsx", 5, evidence=f"checkout.{_B}:443 notAfter 2026-12-28"),
        F("tls", "low", "TLS (HSTS): not offered", [f"shop.{_B}", f"api.{_B}", f"admin.{_B}"], "testssl", 1),
        F("email", "high", "No DMARC record: the domain can be spoofed", [_B], "checkdmarc", 1, 3),
        F("email", "medium", "DMARC policy is p=none: spoofed mail is not blocked", [_B], "checkdmarc", 4, 5),
        F("email", "low", "No valid MTA-STS policy: mail to you can be downgraded to plaintext", [_B], "checkdmarc", 1),
        F("web", "medium", "Content Security Policy (CSP) Header Not Set (3 instances)", [f"www.{_B}", f"shop.{_B}", f"checkout.{_B}"], "zap", 1),
        F("web", "medium", "Missing Anti-clickjacking Header (2 instances)", [f"shop.{_B}", f"checkout.{_B}"], "zap", 1, 4),
        F("web", "low", "Cookie No HttpOnly Flag (2 instances)", [f"shop.{_B}"], "zap", 1),
        F("web", "medium", "template: [swagger-api], name: [Public Swagger API - Detect]", [f"api.{_B}"], "bbot:nuclei", 1,
          evidence=f"https://api.{_B}/swagger/index.html"),
        F("brand", "medium", "Registered lookalike with mail servers (look-alike characters): brightlane-shop.example",
          ["brightlane-shop.example"], "dnstwist", 3),
        F("surface", "info", "Historical subdomain, no longer resolves (historical/unresolved)", [f"dev-old.{_B}"], "reenrich", 1),
    ],
    statuses=[("%swagger-api%", "false_positive", "Partner API docs are public by design.", "expected")],
    triage=[
        (f"api.{_B}", "investigating", None, "Sam Okafor", "API Platform", "BL-318", "Put the Swagger UI behind SSO."),
        (f"admin.{_B}", "ours_unrecorded", "crown_jewel", "Mei Tanaka", "Store Operations", "BL-322",
         "Move the admin panel behind the VPN and close port 8080."),
    ],
    versions={f"shop.{_B}": {"Adobe Commerce": "2.4.3", "jQuery": "3.4.1"}, f"staging.{_B}": {"Apache": "2.4.49"},
              f"search.{_B}": {"Elasticsearch": "7.10.2"}, f"api.{_B}": {"nginx": "1.20.2"}},
    cpes={f"staging.{_B}": ["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"],
          f"shop.{_B}": ["cpe:2.3:a:adobe:commerce:2.4.3:*:*:*:*:*:*:*"]},
)

# ---- Kestrel Health: healthcare network, worsening -----------------------------------------------------------------------
_K = "kestrel-health.example"
KESTREL = Company(
    slug="kestrel", domain=_K, label="Kestrel Health", approver=("Dr. Amara Nwosu", "Head of IT Security"), scope_ref="SEC-5519",
    blurb="Regional hospital network. Starts amber and slips to red as new systems appear exposed.",
    scans=[("2026-10-12", "22:00:00", "22:48:10"), ("2026-10-26", "22:00:00", "22:51:33"), ("2026-11-09", "22:00:00", "22:46:02"),
           ("2026-11-23", "22:00:00", "22:55:48"), ("2026-12-08", "22:00:00", "22:58:21")],
    emails=("security", "media", "careers"), spf_over_from=3, **_mail(_K, "198.51.100.90"),
    hosts=[
        H(_K, ["198.51.100.10"], True, f"https://{_K}", ["Nginx 1.24.0", "HSTS"], [80, 443], True, 1,
          tls=tls(_K, "2027-02-02T00:00:00Z"), sectxt=f"Contact: mailto:security@{_K}",
          dns=[("MX", f"mail.{_K}"), ("TXT", f"v=spf1 ip4:198.51.100.90 include:_spf.{_K} ~all")]),
        H(f"www.{_K}", ["203.0.113.150"], True, f"https://www.{_K}", ["Cloudflare", "HTTP/3"], [80, 443], True, 1,
          cdn=True, edge={"cdn": "cloudflare"}, tls=tls(f"www.{_K}", "2027-01-18T00:00:00Z")),
        H(f"portal.{_K}", ["198.51.100.20"], True, f"https://portal.{_K}", ["Microsoft IIS 10.0", "ASP.NET"], [443], True, 1,
          tls=tls(f"portal.{_K}", "2026-11-12T00:00:00Z", ver="tls12", expired=True)),
        H(f"ehr.{_K}", ["198.51.100.30"], True, f"https://ehr.{_K}", ["Apache Tomcat 9.0.30"], [443, 5432], True, 1,
          tls=tls(f"ehr.{_K}", "2027-03-10T00:00:00Z")),
        H(f"vpn.{_K}", ["198.51.100.40"], True, f"https://vpn.{_K}", ["Fortinet FortiGate"], [443, 10443], True, 1,
          tls=tls(f"vpn.{_K}", "2027-01-05T00:00:00Z")),
        H(f"mail.{_K}", ["198.51.100.90"], True, f"https://mail.{_K}", ["Microsoft Exchange 2019"], [25, 443, 587], True, 2,
          tls=tls(f"mail.{_K}", "2027-02-25T00:00:00Z")),
        H(f"telehealth.{_K}", ["198.51.100.60"], True, f"https://telehealth.{_K}", ["Node.js", "Express"], [443], False, 3,
          tls=tls(f"telehealth.{_K}", "2026-12-22T00:00:00Z")),
        H(f"rdp.{_K}", ["198.51.100.70"], False, None, [], [3389], False, 4),
        H(f"pacs.{_K}", ["198.51.100.75"], True, f"http://pacs.{_K}:8042", ["Orthanc 1.9"], [8042], False, 4),
        H(f"lab-old.{_K}", [], False, None, [], [], False, 2, third=True, dns=[("CNAME", "kestrel-legacy.azurewebsites.example")]),
    ],
    findings=[
        F("vulns", "high", "Known-exploited vulnerability for apache tomcat 9.0.30: CVE-2020-1938", [f"ehr.{_K}"], "intel-cve", 1,
          evidence="198.51.100.30:443", kev=True, epss=0.96, cvss=9.8, confidence="probable"),
        F("vulns", "critical", "Known-exploited vulnerability for fortinet fortios 7.2: CVE-2023-27997", [f"vpn.{_K}"], "intel-cve", 2,
          evidence="198.51.100.40:443", kev=True, epss=0.93, cvss=9.8, confidence="probable"),
        F("vulns", "high", "Known-exploited vulnerability for microsoft exchange_server 2019: CVE-2021-26855", [f"mail.{_K}"], "intel-cve", 3,
          evidence="198.51.100.90:443", kev=True, epss=0.97, cvss=9.8, confidence="confirmed"),
        F("vulns", "info", "7 CVEs listed for nginx 1.24.0 (low exploit likelihood)", [_K], "intel-cve", 1),
        F("exposure", "high", "PostgreSQL exposed on port 5432", [f"ehr.{_K}"], "internetdb", 3, evidence="198.51.100.30:5432"),
        F("exposure", "high", "RDP exposed on port 3389", [f"rdp.{_K}"], "naabu", 4, evidence="198.51.100.70:3389"),
        F("exposure", "high", "Medical imaging server (Orthanc) reachable without authentication", [f"pacs.{_K}"], "webfiles", 4,
          evidence=f"http://pacs.{_K}:8042/system"),
        F("exposure", "high", "Dangling CNAME to kestrel-legacy.azurewebsites.example, possible subdomain takeover", [f"lab-old.{_K}"],
          "bbot:baddns", 2, evidence=f"lab-old.{_K} CNAME kestrel-legacy.azurewebsites.example"),
        F("tls", "high", "Expired TLS certificate", [f"portal.{_K}"], "tlsx", 3, evidence=f"portal.{_K}:443 notAfter 2026-11-12"),
        F("tls", "medium", "TLS certificate expires within 30 days", [f"telehealth.{_K}"], "tlsx", 5,
          evidence=f"telehealth.{_K}:443 notAfter 2026-12-22"),
        F("tls", "low", "TLS (HSTS): not offered", [f"portal.{_K}", f"ehr.{_K}", f"telehealth.{_K}"], "testssl", 1),
        F("email", "high", "No DMARC record: the domain can be spoofed", [_K], "checkdmarc", 1),
        F("email", "medium", "SPF needs flattening: 12 DNS lookups (limit 10)", [_K], "checkdmarc", 3),
        F("email", "low", "No valid MTA-STS policy: mail to you can be downgraded to plaintext", [_K], "checkdmarc", 1),
        F("web", "medium", "Content Security Policy (CSP) Header Not Set (3 instances)", [f"www.{_K}", f"portal.{_K}", f"telehealth.{_K}"], "zap", 1),
        F("web", "medium", "Application Error Disclosure (3 instances)", [f"portal.{_K}"], "zap", 2),
        F("web", "low", "Cookie Without Secure Flag (2 instances)", [f"telehealth.{_K}"], "zap", 3),
        F("brand", "medium", "Registered lookalike with mail servers (look-alike characters): kestrelhealth.example",
          ["kestrelhealth.example"], "dnstwist", 2),
        F("brand", "medium", "Live page on a lookalike domain: kestrel-patient-login.example", ["kestrel-patient-login.example"], "urlscan", 4),
    ],
    statuses=[("%CVE-2020-1938%", "verified", "Confirmed on the records system; patch scheduled for the next window.", None)],
    triage=[
        (f"rdp.{_K}", "should_not_exist", "crown_jewel", "Tomas Reyes", "Infrastructure", "KH-905", "Close RDP at the edge; use the VPN."),
        (f"pacs.{_K}", "investigating", "crown_jewel", "Ingrid Larsen", "Imaging IT", "KH-911", "Put the imaging server behind authentication."),
        (f"telehealth.{_K}", "ours_unrecorded", None, "Noor Haddad", "Digital Care", "KH-897", "Record it in the CMDB and renew the certificate."),
    ],
    versions={f"ehr.{_K}": {"Apache Tomcat": "9.0.30"}, f"vpn.{_K}": {"FortiOS": "7.2"}, f"mail.{_K}": {"Exchange Server": "2019"}},
    cpes={f"vpn.{_K}": ["cpe:2.3:o:fortinet:fortios:7.2:*:*:*:*:*:*:*"],
          f"mail.{_K}": ["cpe:2.3:a:microsoft:exchange_server:2019:*:*:*:*:*:*:*"]},
)

# ---- Quarry Bank: small fintech, steady and green ---------------------------------------------------------------------------
_Q = "quarry-bank.example"
QUARRY = Company(
    slug="quarry", domain=_Q, label="Quarry Bank", approver=("Hana Petrov", "Security Lead"), scope_ref="SEC-0310",
    blurb="Small digital bank with a tidy estate. Stays green; a couple of low-risk items come and go.",
    scans=[("2026-08-10", "07:00:00", "07:31:05"), ("2026-09-07", "07:00:00", "07:29:40"), ("2026-10-05", "07:00:00", "07:33:12"),
           ("2026-11-02", "07:00:00", "07:30:48"), ("2026-11-30", "07:00:00", "07:32:09")],
    emails=("security", "press", "support"), dmarc_steps=[(1, "reject")], **_mail(_Q, "203.0.113.200"),
    hosts=[
        H(_Q, ["203.0.113.201"], True, f"https://{_Q}", ["Nginx 1.25.3", "HSTS", "HTTP/3"], [80, 443], True, 1,
          tls=tls(_Q, "2027-04-01T00:00:00Z"), sectxt=f"Contact: mailto:security@{_Q}",
          dns=[("MX", f"mail.{_Q}"), ("TXT", f"v=spf1 ip4:203.0.113.200 include:_spf.{_Q} -all")]),
        H(f"www.{_Q}", ["198.51.100.120"], True, f"https://www.{_Q}", ["Cloudflare", "HTTP/3"], [80, 443], True, 1,
          cdn=True, edge={"cdn": "cloudflare"}, tls=tls(f"www.{_Q}", "2027-03-15T00:00:00Z")),
        H(f"app.{_Q}", ["203.0.113.210"], True, f"https://app.{_Q}", ["Nginx 1.25.3", "HSTS"], [443], True, 1,
          tls=tls(f"app.{_Q}", "2027-03-20T00:00:00Z")),
        H(f"api.{_Q}", ["203.0.113.220"], True, f"https://api.{_Q}", ["Nginx 1.25.3", "HSTS"], [443], True, 1,
          tls=tls(f"api.{_Q}", "2026-12-24T00:00:00Z")),
        H(f"login.{_Q}", ["203.0.113.230"], True, f"https://login.{_Q}", ["Keycloak 22", "HSTS"], [443], True, 1,
          tls=tls(f"login.{_Q}", "2027-02-27T00:00:00Z")),
        H(f"docs.{_Q}", ["203.0.113.240"], True, f"https://docs.{_Q}", ["Nginx 1.25.3", "Docusaurus"], [443], True, 2,
          tls=tls(f"docs.{_Q}", "2027-03-02T00:00:00Z")),
        H(f"mail.{_Q}", ["203.0.113.200"], False, None, ["Postfix"], [25, 587], True, 1),
        H(f"status.{_Q}", [], False, None, [], [], True, 1, third=True, dns=[("CNAME", "quarry-bank.statuspage.example")]),
    ],
    findings=[
        F("vulns", "info", "4 CVEs listed for nginx 1.25.3 (low exploit likelihood)", [f"api.{_Q}"], "intel-cve", 1),
        F("email", "low", "No valid MTA-STS policy: mail to you can be downgraded to plaintext", [_Q], "checkdmarc", 1, 3),
        F("email", "info", "No TLS-RPT record (SMTP TLS failure reports)", [_Q], "checkdmarc", 1),
        F("web", "low", "Content Security Policy (CSP) Header Not Set (1 instances)", [f"docs.{_Q}"], "zap", 2),
        F("tls", "medium", "TLS certificate expires within 30 days", [f"api.{_Q}"], "tlsx", 4, 4, evidence=f"api.{_Q}:443 notAfter 2026-12-24"),
        F("surface", "info", "Historical subdomain, no longer resolves (historical/unresolved)", [f"beta.{_Q}"], "reenrich", 1),
    ],
    versions={f"api.{_Q}": {"nginx": "1.25.3"}},
)

# ---- Lumen Logistics: freight and tracking, spiky with a regression ----------------------------------------------------------
_L = "lumen-logistics.example"
LUMEN = Company(
    slug="lumen", domain=_L, label="Lumen Logistics", approver=("Callum Reid", "Head of Platform"), scope_ref="SEC-7788",
    blurb="Freight and tracking, with many partner-hosted subdomains. Improves, then an old finding comes back.",
    scans=[("2026-09-21", "03:00:00", "03:52:30"), ("2026-10-09", "03:00:00", "03:49:18"), ("2026-10-30", "03:00:00", "03:55:41"),
           ("2026-11-13", "03:00:00", "03:50:02"), ("2026-11-27", "03:00:00", "03:53:27"), ("2026-12-06", "03:00:00", "03:51:14")],
    emails=("security", "press", "partners"), dmarc_steps=[(2, "none")], spf_over_from=2, **_mail(_L, "192.0.2.190"),
    regress=("Exposed Git repository%", "Repository blocked in the dispatch release."),
    hosts=[
        H(_L, ["192.0.2.101"], True, f"https://{_L}", ["Nginx 1.24.0", "HSTS"], [80, 443], True, 1,
          tls=tls(_L, "2027-02-08T00:00:00Z"), sectxt=f"Contact: mailto:security@{_L}",
          dns=[("MX", f"mail.{_L}"), ("TXT", f"v=spf1 ip4:192.0.2.190 include:_spf.{_L} ~all")]),
        H(f"www.{_L}", ["198.51.100.140"], True, f"https://www.{_L}", ["Cloudflare", "HTTP/3"], [80, 443], True, 1,
          cdn=True, edge={"cdn": "cloudflare"}, tls=tls(f"www.{_L}", "2027-01-25T00:00:00Z")),
        H(f"tracking.{_L}", ["192.0.2.110"], True, f"https://tracking.{_L}", ["Nginx 1.18.0", "React"], [443], True, 1,
          tls=tls(f"tracking.{_L}", "2027-03-03T00:00:00Z")),
        H(f"wiki.{_L}", ["192.0.2.120"], True, f"https://wiki.{_L}", ["Atlassian Confluence 8.3.2"], [443], False, 1, 3,
          tls=tls(f"wiki.{_L}", "2027-01-10T00:00:00Z")),
        H(f"edi.{_L}", ["192.0.2.130"], True, f"https://edi.{_L}", ["Apache Struts 2.5.10"], [443], False, 1, 4,
          tls=tls(f"edi.{_L}", "2027-02-17T00:00:00Z")),
        H(f"dispatch.{_L}", ["192.0.2.140"], True, f"http://dispatch.{_L}", ["Apache 2.4.41", "PHP 7.4"], [22, 80], False, 3),
        H(f"sftp.{_L}", ["192.0.2.150"], False, None, [], [22], False, 1),
        H(f"carriers.{_L}", [], False, None, [], [], True, 1, third=True, dns=[("CNAME", "lumen.carriers.example")]),
        H(f"assets.{_L}", [], False, None, [], [], True, 1, third=True, dns=[("CNAME", "lumen-assets.cdn.example")]),
        H(f"partners.{_L}", [], False, None, [], [], True, 1, third=True, dns=[("CNAME", "lumen-partners.saas.example")]),
        H(f"legacy-ops.{_L}", [], False, None, [], [], False, 2, 5, third=True, dns=[("CNAME", "lumen-old.storage.example")]),
    ],
    findings=[
        F("vulns", "high", "Known-exploited vulnerability for atlassian confluence 8.3.2: CVE-2023-22515", [f"wiki.{_L}"], "intel-cve", 1, 3,
          evidence="192.0.2.120:443", kev=True, epss=0.96, cvss=10.0, confidence="probable"),
        F("vulns", "high", "Known-exploited vulnerability for apache struts 2.5.10: CVE-2017-5638", [f"edi.{_L}"], "intel-cve", 1, 4,
          evidence="192.0.2.130:443", kev=True, epss=0.97, cvss=10.0, confidence="confirmed"),
        F("vulns", "medium", "Vulnerability reported for nginx 1.18.0: CVE-2021-23017", [f"tracking.{_L}"], "intel-cve", 1,
          evidence="192.0.2.110:443", epss=0.02, cvss=7.7, confidence="probable"),
        F("vulns", "info", "12 CVEs listed for nginx 1.18.0 (low exploit likelihood)", [f"tracking.{_L}"], "intel-cve", 1),
        F("exposure", "medium", "SSH exposed on port 22 (confirmed, not in Shodan's data)", [f"sftp.{_L}", f"dispatch.{_L}"], "naabu", 1,
          evidence="192.0.2.150:22"),
        F("exposure", "high", "Exposed Git repository config", [f"dispatch.{_L}"], "webfiles", 3, evidence=f"http://dispatch.{_L}/.git/config"),
        F("exposure", "high", "Dangling CNAME to lumen-old.storage.example, possible subdomain takeover", [f"legacy-ops.{_L}"], "bbot:baddns", 2, 5,
          evidence=f"legacy-ops.{_L} CNAME lumen-old.storage.example"),
        F("tls", "low", "TLS (HSTS): not offered", [f"wiki.{_L}", f"edi.{_L}", f"tracking.{_L}"], "testssl", 1),
        F("email", "medium", "DMARC policy is p=none: spoofed mail is not blocked", [_L], "checkdmarc", 2),
        F("email", "medium", "SPF needs flattening: 12 DNS lookups (limit 10)", [_L], "checkdmarc", 2, 4),
        F("web", "medium", "Content Security Policy (CSP) Header Not Set (3 instances)", [f"www.{_L}", f"tracking.{_L}", f"dispatch.{_L}"], "zap", 1),
        F("web", "medium", "Application Error Disclosure (2 instances)", [f"dispatch.{_L}"], "zap", 3),
        F("brand", "medium", "Live page on a lookalike domain: lumen-logistics-track.example", ["lumen-logistics-track.example"], "urlscan", 5),
    ],
    triage=[
        (f"dispatch.{_L}", "ours_unrecorded", None, "Farid Ahmed", "Dispatch Systems", "LL-2204", "Remove the .git folder and restrict SSH."),
        (f"sftp.{_L}", "investigating", None, "Beatriz Souza", "Partner Integrations", "LL-2210", "Confirm who still uses it; move it behind the VPN."),
    ],
    versions={f"wiki.{_L}": {"Confluence": "8.3.2"}, f"edi.{_L}": {"Apache Struts": "2.5.10"}, f"tracking.{_L}": {"nginx": "1.18.0"},
              f"dispatch.{_L}": {"Apache": "2.4.41", "PHP": "7.4"}},
    cpes={f"edi.{_L}": ["cpe:2.3:a:apache:struts:2.5.10:*:*:*:*:*:*:*"]},
)

EXTRA = [BRIGHTLANE, KESTREL, QUARRY, LUMEN]
