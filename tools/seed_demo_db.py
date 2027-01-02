#!/usr/bin/env python3
"""Seed a synthetic acme.com database for the public demo (no real scan data anywhere).

Builds a throwaway data dir (asm.db + runs/) through the app's own migrations and write paths:
findings.record() for findings, stamp_first_seen() for ages, and the metrics shape the overview reads.
Then export it with the real exporter, which runs the real handlers (scores, changes, attack paths...):

    python tools/seed_demo_db.py --out /tmp/acme-demo
    ASM_DATA_DIR=/tmp/acme-demo ASM_SECRETS_DIR=/tmp/acme-secrets PYTHONPATH=backend \
        python tools/export_demo_snapshot.py --out frontend/src/demo_snapshot.json

Everything is invented: acme.com, the four companies in tools/demo_companies.py, RFC 5737 documentation IPs, the reserved
.example TLD, fictional people.
CVE ids and KEV status are real; EPSS and CVSS values are illustrative.

To cover a new feature in the demo: add a host or finding below, re-run both commands, commit the snapshot.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "tools"))
from demo_companies import EXTRA, Company   # the other invented companies (#185)

DOMAIN = "acme.com"
SCANS = [("2026-11-16", "09:00:00", "09:41:12"), ("2026-11-23", "10:05:00", "10:48:31"),
         ("2026-11-30", "09:30:00", "10:12:05"), ("2026-12-04", "14:20:00", "15:03:47")]
LAST = len(SCANS)
STAGES = ["discovery", "agent_probe", "bbot_light", "cdn", "cloud", "cloudlist", "consolidate", "dns", "email", "feeds", "gau",
          "hibp", "intel", "lookalikes", "port_check", "ports", "reenrich", "screenshots", "spiderfoot", "squat",
          "takeover", "tech", "tls", "tls_deep", "urlscan", "webfiles", "zap"]
SKIPPED = {"cloud": "no extra IPs supplied and none from cloudlist", "cloudlist": "no cloudlist upload and no cloud keys saved",
           "feeds": "no LeakIX or Netlas key saved (both have free tiers)", "port_check": "turned off in options", "spiderfoot": "turned off in options"}


def iso(d: str, t: str) -> str:
    return f"{d}T{t}+00:00"


def tls(cn: str, not_after: str, ver: str = "tls13", **flags) -> dict:
    return {"subject_cn": cn, "issuer": "R11 (Let's Encrypt)", "not_after": not_after, "tls_version": ver, "san": [cn], **flags}


def H(host, ips, live, url, tech, ports, cmdb, since, until=LAST, **kw) -> dict:
    return {"host": host, "ips": ips, "live": live, "url": url, "tech": tech, "ports": ports, "cmdb": cmdb,
            "since": since, "until": until, "status": 200 if live else None, "tls": {}, "cdn": False,
            "third": False, "edge": {}, "sectxt": None, "seen": None, "dns": [], **kw}


def F(area, sev, title, hosts, tool, since, until=LAST, evidence=None, **kw) -> dict:
    return {"area": area, "sev": sev, "title": title, "hosts": hosts, "tool": tool, "since": since,
            "until": until, "evidence": evidence, "seen": None, **kw}


HOSTS = [
    H("acme.com", ["203.0.113.10"], True, "https://acme.com", ["Nginx 1.24.0", "HSTS", "HTTP/2"], [80, 443], True, 1,
      tls=tls("acme.com", "2027-02-14T00:00:00Z"), sectxt="Contact: mailto:security@acme.com",
      dns=[("MX", "mail.acme.com"), ("TXT", "v=spf1 ip4:203.0.113.90 include:_spf.acme.com ~all")]),
    H("www.acme.com", ["198.51.100.50"], True, "https://www.acme.com", ["Cloudflare", "HTTP/3"], [80, 443], True, 1,
      cdn=True, edge={"cdn": "cloudflare"}, tls=tls("www.acme.com", "2027-01-20T00:00:00Z")),
    H("portal.acme.com", ["203.0.113.20"], True, "https://portal.acme.com", ["Citrix NetScaler 13.1", "jQuery 3.4.1"],
      [80, 443], True, 1, tls=tls("portal.acme.com", "2027-03-02T00:00:00Z")),
    H("billing.acme.com", ["203.0.113.30"], True, "https://billing.acme.com",
      ["Spring Framework 5.3.17", "Apache Tomcat 9.0.30", "Nginx 1.24.0"], [443, 5432], True, 1,
      tls=tls("billing.acme.com", "2027-02-01T00:00:00Z")),
    # not in the CMDB, so it shows in Triage with its closed demo ticket (Triage hides CMDB hosts)
    H("api.acme.com", ["203.0.113.40"], True, "https://api.acme.com", ["Nginx 1.18.0", "Swagger UI"], [443], False, 1,
      tls=tls("api.acme.com", "2027-02-18T00:00:00Z")),
    H("crm.acme.com", ["203.0.113.110"], True, "https://crm.acme.com", ["Microsoft IIS 10.0"], [443], False, 1, 2,
      tls=tls("crm.acme.com", "2026-11-02T00:00:00Z", ver="tls12", expired=True)),
    H("legacy.acme.com", [], False, None, [], [], False, 1, third=True, seen="2026-10-06T09:00:00+00:00",
      dns=[("CNAME", "acme-legacy.herokuapp.com")]),
    H("mail.acme.com", ["203.0.113.90"], False, None, ["Postfix"], [25, 587], True, 1),
    H("staging.acme.com", ["203.0.113.70"], True, "http://staging.acme.com", ["Apache 2.4.25", "PHP 7.4"], [22, 80],
      False, 2),
    H("agent.acme.com", ["203.0.113.60"], True, "https://agent.acme.com", ["Node.js", "Express"], [443], False, 3,
      tls=tls("agent.acme.com", "2027-03-15T00:00:00Z")),
    H("vpn.acme.com", ["203.0.113.100"], True, "https://vpn.acme.com", ["Palo Alto GlobalProtect"], [443], True, 3,
      tls=tls("vpn.acme.com", "2026-12-21T00:00:00Z")),
]

FINDINGS = [
    # exploitability tiers: act-now (KEV), verify (EPSS over the bar, CVSS under 7), defer (CVE, low EPSS)
    F("vulns", "high", "Known-exploited vulnerability for citrix netscaler_gateway 13.1: CVE-2023-4966",
      ["portal.acme.com"], "intel-cve", 1, evidence="203.0.113.20:443", kev=True, epss=0.94, cvss=9.4, confidence="confirmed",
      cpe="cpe:2.3:a:citrix:netscaler_gateway:13.1:*:*:*:*:*:*:*"),
    F("vulns", "high", "Known-exploited vulnerability for vmware spring_framework 5.3.17: CVE-2022-22965",
      ["billing.acme.com"], "intel-cve", 1, evidence="203.0.113.30:443", kev=True, epss=0.97, cvss=9.8,
      confidence="probable", seen="2026-10-21T09:00:00+00:00"),
    F("vulns", "high", "Known-exploited vulnerability for apache http_server 2.4.25: CVE-2019-0211",
      ["staging.acme.com"], "intel-cve", 2, evidence="203.0.113.70:80", kev=True, epss=0.86, cvss=7.8, confidence="confirmed",
      cpe="cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*"),
    F("vulns", "medium", "Likely-exploited vulnerability reported: CVE-2020-11022", ["portal.acme.com"], "intel-cve", 1,
      evidence="jQuery 3.4.1", epss=0.12, cvss=6.1, confidence="probable"),
    F("vulns", "medium", "Vulnerability reported for nginx 1.18.0: CVE-2021-23017", ["api.acme.com"], "intel-cve", 1,
      evidence="203.0.113.40:443", epss=0.02, cvss=7.7, confidence="probable"),
    F("vulns", "info", "12 CVEs listed for nginx 1.18.0 (low exploit likelihood)", ["api.acme.com"], "intel-cve", 1),
    # exposure
    F("exposure", "high", "PostgreSQL exposed on port 5432", ["billing.acme.com"], "internetdb", 1, evidence="203.0.113.30:5432"),
    F("exposure", "medium", "SSH exposed on port 22 (confirmed, not in Shodan's data)", ["staging.acme.com"], "naabu", 2, 3,
      evidence="203.0.113.70:22"),
    F("exposure", "high", "Exposed Git repository config", ["staging.acme.com"], "webfiles", 2,
      evidence="http://staging.acme.com/.git/config"),
    F("exposure", "high", "Exposed environment file (.env)", ["staging.acme.com"], "webfiles", 3,
      evidence="http://staging.acme.com/.env (variables: DB_HOST, DB_PASSWORD, STRIPE_SECRET_KEY, JWT_SECRET)"),
    F("exposure", "high", "Dangling CNAME to acme-legacy.herokuapp.com, possible subdomain takeover",
      ["legacy.acme.com"], "bbot:baddns", 1, confidence="probable", evidence="legacy.acme.com CNAME acme-legacy.herokuapp.com",
      seen="2026-10-06T09:00:00+00:00"),
    # found when vpn.acme.com first appeared (scan 3): open past the 7-day critical SLA, so the demo shows an overdue critical (#28)
    F("vulns", "critical", "Known-exploited vulnerability for paloaltonetworks pan-os 10.2: CVE-2024-3400",
      ["vpn.acme.com"], "intel-cve", 3, evidence="203.0.113.100:443", kev=True, epss=0.95, cvss=10.0, confidence="probable",
      cpe="cpe:2.3:o:paloaltonetworks:pan-os:10.2:*:*:*:*:*:*:*"),
    F("web", "low", "Cookie Without Secure Flag (1 instances)", ["agent.acme.com"], "zap", 4),
    # tls
    F("tls", "medium", "TLS certificate expires within 30 days", ["vpn.acme.com"], "tlsx", 3, evidence="vpn.acme.com:443 notAfter 2026-12-21"),
    F("tls", "high", "Expired TLS certificate", ["crm.acme.com"], "tlsx", 1, 2, evidence="crm.acme.com:443 notAfter 2026-11-02"),
    F("tls", "low", "TLS (HSTS): not offered", ["acme.com", "portal.acme.com", "api.acme.com", "billing.acme.com"], "testssl", 1),
    # email
    F("email", "high", "No DMARC record: the domain can be spoofed", ["acme.com"], "checkdmarc", 1, 2),
    F("email", "medium", "DMARC policy is p=none: spoofed mail is not blocked", ["acme.com"], "checkdmarc", 3),
    F("email", "medium", "SPF needs flattening: 12 DNS lookups (limit 10)", ["acme.com"], "checkdmarc", 2),
    F("email", "low", "No valid MTA-STS policy: mail to you can be downgraded to plaintext", ["acme.com"], "checkdmarc", 1),
    F("email", "info", "No TLS-RPT record (SMTP TLS failure reports)", ["acme.com"], "checkdmarc", 1),
    # web
    F("web", "medium", "Content Security Policy (CSP) Header Not Set (4 instances)",
      ["www.acme.com", "portal.acme.com", "api.acme.com", "billing.acme.com"], "zap", 1),
    F("web", "medium", "Missing Anti-clickjacking Header (2 instances)", ["portal.acme.com", "billing.acme.com"], "zap", 1),
    F("web", "low", "Cookie No HttpOnly Flag (2 instances)", ["portal.acme.com"], "zap", 1),
    F("web", "medium", "Application Error Disclosure (3 instances)", ["staging.acme.com"], "zap", 2),
    F("web", "medium", "template: [swagger-api], name: [Public Swagger API - Detect]", ["api.acme.com"], "bbot:nuclei", 1,
      evidence="https://api.acme.com/swagger/index.html"),
    F("web", "high", "Server-Side Request Forgery (OOB Interaction) Type: [GETPARAM] Parameter Name: [url] Probe: [http://] Interaction: [dns]",
      ["agent.acme.com"], "bbot:lightfuzz", 3, evidence="https://agent.acme.com/tools/fetch?url="),
    F("web", "medium", "Application Error Disclosure (2 instances)", ["agent.acme.com"], "zap", 3),
    # the opt-in agent probe (#33), stubbed: nothing is ever sent from the demo
    F("exposure", "high", "MCP server lists its tools without authentication (4 tools)", ["agent.acme.com"], "agent-probe", 3,
      evidence="An unauthenticated MCP initialize and tools/list on /mcp succeeded (acme-agent). "
               "Tools: read_ticket, search_docs, fetch_url, run_report. No tool was called."),
    # brand and surface
    F("brand", "medium", "Registered lookalike with mail servers (look-alike characters): acrne-corp.example",
      ["acrne-corp.example"], "dnstwist", 2),
    F("brand", "medium", "Live page on a lookalike domain: acme-login.example", ["acme-login.example"], "urlscan", 3),
    F("surface", "info", "Historical subdomain, no longer resolves (historical/unresolved)", ["dev-old.acme.com"], "reenrich", 1),
]

# Linked tickets and the state a stubbed "connector" reports for them (#31). The seeder applies each state
# through the real auto-resolve path, so the demo shows an open ticket badge and findings resolved by a
# closed ticket, without any ticketing system.
TICKET_OPEN = "https://tickets.acme.example/browse/ACME-497"
TICKET_CLOSED = "https://tickets.acme.example/browse/ACME-502"
TICKET_STATES = {TICKET_OPEN: "open", TICKET_CLOSED: "closed"}
TICKET_REFOUND = "https://tickets.acme.example/browse/ACME-479"      # closed in the scan before last; the last one still finds what it covered (#423)
TRIAGE = [  # last scan only: (host, decision, criticality, owner, team, ticket, note)
    ("billing.acme.com", None, "crown_jewel", "Priya Shah", "Payments Platform", "ACME-482",
     "Patch Spring and take the database port off the internet."),
    ("legacy.acme.com", "should_not_exist", "low", "Marcus Webb", "Web Engineering", "ACME-471",
     "Decommission the Heroku app and remove the CNAME."),
    ("agent.acme.com", "investigating", None, "Lena Fischer", "AI Platform", TICKET_OPEN,
     "New MCP gateway: confirm authentication and rate limits."),
    ("staging.acme.com", "ours_unrecorded", None, "Dev Patel", "Platform Engineering", "ACME-490",
     "Remove the .git and .env files and restrict SSH."),
    ("api.acme.com", "investigating", None, "Ana Costa", "API Platform", TICKET_CLOSED,
     "Upgrade nginx on the API gateway."),
    ("www.acme.com", None, None, "Marcus Webb", "Web Engineering", TICKET_REFOUND, "Add a Content Security Policy header."),
]



ACME = Company(
    slug="acme", domain=DOMAIN, label="Acme", blurb="Mid-size software company. A mixed estate with a few serious findings and one regression.",
    scans=SCANS, hosts=HOSTS, findings=FINDINGS, triage=TRIAGE, approver=("Jordan Reyes", "CISO"), scope_ref="SEC-1042",
    mx="mail.acme.com", spf="v=spf1 ip4:203.0.113.90 include:_spf.acme.com ~all", spf_over_from=2, dmarc_steps=[(3, "none")],
    regress=("Missing Anti-clickjacking%", "Header added in the portal release."),
    sign_in={"vpn.acme.com": {"kind": "remote", "name": "OpenVPN", "second_step": False}, "portal.acme.com": {"kind": "form", "name": None, "second_step": True},
             "billing.acme.com": {"kind": "form", "name": None, "second_step": False}},
    tenant={"tenant-names": ["acmesoftware"], "tenant-id": "00000000-ac3e-4000-8000-000000000001", "federation-brand-name": "Acme Software",
            "domains": ["acme.com", "acme-labs.example", "acmesoftware.onmicrosoft.com"], "tenant-region": "EU", "cloud-type": "commercial",
            "account-type": "Federated", "federation-redirect-url": "https://sso.acme.com/adfs/ls/", "directory-sync-enabled": True},
    statuses=[("%CVE-2023-4966%", "verified", "Confirmed on the gateway; patch window booked.", None),
              ("%swagger-api%", "false_positive", "Swagger is intentionally public (developer portal).", "expected")],
    versions={"portal.acme.com": {"NetScaler Gateway": "13.1", "jQuery": "3.4.1"},
              "billing.acme.com": {"Spring Framework": "5.3.17", "Apache Tomcat": "9.0.30"},
              "api.acme.com": {"nginx": "1.18.0"}, "staging.acme.com": {"Apache": "2.4.25", "PHP": "7.4"}},
    cpes={"portal.acme.com": ["cpe:2.3:a:citrix:netscaler_gateway:13.1:*:*:*:*:*:*:*"],
          "staging.acme.com": ["cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*"],
          "vpn.acme.com": ["cpe:2.3:o:paloaltonetworks:pan-os:10.2:*:*:*:*:*:*:*"]},
)
COMPANIES = [ACME, *EXTRA]


def active(items: list, n: int, last: int) -> list:
    """The hosts or findings present in scan n (`until` None: to the last scan)."""
    return [x for x in items if x["since"] <= n <= (x["until"] or last)]


def prepare(out: Path) -> None:
    allowed = {"asm.db", "asm.db-wal", "asm.db-shm", "runs"}
    if out.exists():
        extra = [p.name for p in out.iterdir() if p.name not in allowed]
        if extra:
            raise SystemExit(f"{out} holds other files {extra}: refusing to overwrite")
        shutil.rmtree(out)
    (out / "runs").mkdir(parents=True)


def write_run_files(run_dir: Path, co: Company, n: int, hosts: list[dict]) -> None:
    pol = None
    for from_n, policy in co.dmarc_steps:
        if n >= from_n:
            pol = policy
    posture = {"domain": co.domain, "mx": [co.mx], "spf": co.spf,
               "spf_lookups": 12 if co.spf_over_from and n >= co.spf_over_from else 8, "dmarc": None, "dmarc_policy": None,
               "dmarc_sp": None, "mta_sts": False, "mta_sts_mode": None, "tls_rpt": False, "bimi": False, "dnssec": False}
    if pol:
        posture.update(dmarc=f"v=DMARC1; p={pol}; rua=mailto:dmarc@{co.domain}", dmarc_policy=pol)
    (run_dir / "email").mkdir(parents=True, exist_ok=True)
    (run_dir / "email" / "posture.json").write_text(json.dumps([posture], indent=2))
    names = {h["host"] for h in hosts}
    (run_dir / "tech").mkdir(exist_ok=True)
    (run_dir / "tech" / "fingerprints.json").write_text(json.dumps({k: v for k, v in co.versions.items() if k in names}))
    (run_dir / "tech" / "sign_in.json").write_text(json.dumps({k: v for k, v in co.sign_in.items() if k in names}))
    (run_dir / "tech" / "cpes.json").write_text(json.dumps({k: v for k, v in co.cpes.items() if k in names}))
    (run_dir / "bbot" / "light").mkdir(parents=True, exist_ok=True)
    events = [{"type": "EMAIL_ADDRESS", "data": f"{e}@{co.domain}", "host": co.domain, "module": "emailformat"} for e in co.emails]
    (run_dir / "bbot" / "light" / "output.json").write_text("\n".join(json.dumps(e) for e in events) + "\n")
    if co.tenant:
        (run_dir / "bbot" / "tenant").mkdir(exist_ok=True)
        (run_dir / "bbot" / "tenant" / "output.json").write_text(json.dumps({"type": "AZURE_TENANT", "data_json": co.tenant, "module": "azure_tenant"}) + "\n")


def build_metrics(db, sid: str, finished: str, stage_status: dict) -> dict:
    rows = db.all("SELECT area, severity FROM findings WHERE scan_id = ? AND status NOT IN ('false_positive', 'resolved')", sid)
    by_area: dict = {}
    total = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    for r in rows:
        by_area.setdefault(r["area"], {}).setdefault(r["severity"], 0)
        by_area[r["area"]][r["severity"]] += 1
        total[r["severity"]] += 1
    assets = db.all("SELECT * FROM assets WHERE scan_id = ?", sid)
    ips = {ip for a in assets for ip in json.loads(a["ips"])}
    surface = {"root_domains": 1, "hosts_in_scope": len(assets) + 0, "third_party_hosted": sum(1 for a in assets if a["third_party"]),
               "not_in_cmdb": sum(1 for a in assets if not a["in_cmdb"]), "public_ips": len(ips),
               "live_web_hosts": sum(1 for a in assets if a["is_live"])}
    return {"scan_id": sid, "generated_at": finished, "stages": stage_status, "surface": surface,
            "findings": by_area, "findings_total": total}


def stage_summary(key: str, c: dict) -> dict:
    return {"discovery": {"subdomain": c["hosts"] - 1, "related": 0, "ct": 1},
            "agent_probe": {"hosts": c["agents"], "open": int(c["agents"] and c["n"] >= 3), "auth_required": int(c["agents"] and c["n"] < 3),
                            "no_mcp": 0, "tools_listed": int(c["agents"] and c["n"] >= 3)},
            "bbot_light": {"live_hosts": c["live"], "findings": c["web"], "technologies": c["techs"], "netblocks": 0,
                           "own_netblocks": 0, "web_endpoints": c["live"] * 5, "screenshots": 0},
            "attacker_ips": {"ips_checked": c["ips"], "listed": 0, "lists_expire": "2027-02-11"},
            "cdn": {"ips_checked": c["ips"], "cdn": 1, "waf": 0, "cloud": 0, "hosts_reclassified": 1},
            "consolidate": {"root_domains": 1, "hosts_in_scope": c["hosts"], "third_party_hosted": 1,
                            "not_in_cmdb": c["uncmdb"], "public_ips": c["ips"], "live_web_hosts": c["live"],
                            "findings": c["findings"]},
            "dns": {"hosts": c["hosts"], "records": c["hosts"] * 2, "cnames": 1, "private_addresses": 0},
            "email": {"domains": 1, "dmarc_reject": 0, "spf_over_limit": 0, "mta_sts": 0, "findings": 4},
            "gau": {"historical_urls": 180 + 25 * c["n"], "interesting": 6 + c["n"]},
            "hibp": {"known_breaches": 0, "exposed_accounts": 0, "domains": 1, "sources": ["XposedOrNot"], "unanswered": 0},
            "intel": {"ips_checked": c["ips"], "shodan_lookups": 0, "cves": 6, "kev": c["kev"], "epss_likely": 1},
            "lookalikes": {"registered": 1 + (c["n"] >= 2), "with_mx": int(c["n"] >= 2), "unanswered": 0},
            "ports": {"ips_checked": c["ips"], "ips_with_ports": 4, "shared_platform_ips": 1, "open_ports": 7 + c["n"],
                      "risky_services": 1 + (c["n"] >= 2)},
            "tech": {"hosts_fetched": c["live"], "unanswered": 0},
            "tls": {"hosts": c["live"], "expired": int(c["n"] <= 2), "expiring_30d": int(c["n"] >= 3), "self_signed": 0,
                    "mismatched": 0, "legacy_tls": 0},
            "urlscan": {"searches": 2, "pages_on_your_domains": 1, "hosts_not_in_scope": 0, "live_lookalikes": int(c["n"] >= 3), "unanswered": 0},
            "webfiles": {"hosts": c["live"], "robots_paths": 0, "security_txt": 1, "exposed_files": 0 if c["n"] < 2 else 1 + (c["n"] >= 3)},
            "zap": {"sites": c["live"], "third_party_sites": 1, "alerts": 20 + 4 * c["n"]},
            }.get(key, {})


def seed_scan(db, fmod, stamp, out: Path, co: Company, n: int) -> str:
    last = len(co.scans)
    date, t0, t1 = co.scans[n - 1]
    sid, finished = f"{co.slug}{n:012d}", iso(date, t1)
    run_dir = out / "runs" / f"{date}-{sid}"
    run_dir.mkdir(parents=True, exist_ok=True)
    hosts = active(co.hosts, n, last)
    findings = active(co.findings, n, last)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, started_at, finished_at, run_dir, options, tool_versions) "
           "VALUES (?, ?, 'completed', ?, ?, ?, ?, ?, ?)", sid, co.domain, iso(date, t0), iso(date, t0), finished,
           str(run_dir), json.dumps({"stages": [k for k in STAGES if k not in SKIPPED]}),
           json.dumps({"bbot": "3.0", "zap": "2.16", "testssl": "3.2"}))
    db.run("INSERT INTO scope_items (scan_id, value, kind, grp, sources, reasons, confidence, decision, third_party, decided_at) "
           "VALUES (?, ?, 'root', NULL, '[\"seed\"]', '[]', 'high', 'included', 0, ?)", sid, co.domain, iso(date, t0))
    for h in hosts:
        if h["host"] != co.domain:
            db.run("INSERT INTO scope_items (scan_id, value, kind, grp, sources, reasons, confidence, decision, third_party, decided_at) "
                   "VALUES (?, ?, 'subdomain', ?, '[\"certificates\",\"dns_infra\"]', '[]', 'high', 'included', ?, ?)",
                   sid, h["host"], "third_party" if h["third"] else "resolves", int(h["third"]), iso(date, t0))
    db.run("INSERT INTO authorisations (scan_id, approved_by, role, approved_on, scope_reference, soc_notified, soc_contact, "
           "source_ip, test_window, attested, attested_at) VALUES (?, ?, ?, ?, ?, 1, ?, "
           "'198.51.100.10', '09:00-17:00 UTC', 1, ?)", sid, co.approver[0], co.approver[1], date, co.scope_ref, f"soc@{co.domain}", iso(date, t0))
    for h in hosts:
        db.run("INSERT INTO assets (scan_id, host, ips, in_cmdb, is_live, web_url, tech, tls, ports, cdn, third_party, "
               "http_status, edge, found_by, security_txt) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
               sid, h["host"], json.dumps(h["ips"]), int(h["cmdb"]), int(h["live"]), h["url"], json.dumps(h["tech"]),
               json.dumps(h["tls"]), json.dumps(h["ports"]), int(h["cdn"]), int(h["third"]), h["status"],
               json.dumps(h["edge"]), '["certificates"]', h["sectxt"])
        for ip in h["ips"]:
            db.run("INSERT OR IGNORE INTO dns_records (scan_id, host, rtype, value) VALUES (?, ?, 'A', ?)", sid, h["host"], ip)
        for rtype, val in h["dns"]:
            db.run("INSERT OR IGNORE INTO dns_records (scan_id, host, rtype, value) VALUES (?, ?, ?, ?)", sid, h["host"], rtype, val)
    for i, h in enumerate([h for h in hosts if h["live"] and not h["third"]][:6]):       # what their front pages load
        for kind, target in (("script", "js.tag-manager.example"), *([("style", "fonts.webtype.example")] if i % 2 else []), *([("form", "forms.survey-tool.example")] if i == 1 else [])):
            db.run("INSERT OR IGNORE INTO web_refs (scan_id, host, kind, target) VALUES (?, ?, ?, ?)", sid, h["host"], kind, target)
    for f in findings:
        fmod.record(db, sid, f["area"], f["sev"], f["title"], f["hosts"], f["tool"], f["evidence"],
                    kev=f.get("kev", False), epss=f.get("epss"), confidence=f.get("confidence"), cvss=f.get("cvss"),
                    cpe=f.get("cpe"))
    if n == last:
        for like, status_, note_, reason in co.statuses:
            db.run("UPDATE findings SET status = ?, status_reason = ?, status_at = ?, note = ? WHERE scan_id = ? AND title LIKE ?",
                   status_, reason, finished, note_, sid, like)
        for host, decision, crit, owner, team, ticket, note in co.triage:
            db.run("INSERT INTO triage (scan_id, host, decision, note, decided_at, owner, team, ticket, criticality, ticket_at) "
                   "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", sid, host, decision, note, finished, owner, team, ticket, crit,
                   iso(co.scans[n - 2][0], co.scans[n - 2][2]) if ticket == TICKET_REFOUND else finished if ticket else None)
            if ticket in TICKET_STATES:
                fmod.apply_ticket_state(db, sid, host, TICKET_STATES[ticket])
            elif ticket == TICKET_REFOUND:      # already closed when this scan ran, so nothing here is resolved by it
                db.run("UPDATE triage SET ticket_state = 'closed' WHERE scan_id = ? AND host = ?", sid, host)
    counts = {"n": n, "hosts": len(hosts), "live": sum(1 for h in hosts if h["live"]), "ips": len({i for h in hosts for i in h["ips"]}),
              "uncmdb": sum(1 for h in hosts if not h["cmdb"]), "techs": sum(len(h["tech"]) for h in hosts),
              "web": sum(1 for f in findings if f["area"] == "web"),
              "findings": db.one("SELECT COUNT(*) AS c FROM findings WHERE scan_id = ?", sid)["c"],
              "kev": sum(1 for f in findings if f.get("kev")),
              "agents": sum(1 for h in hosts if h["host"].startswith("agent."))}
    status = {}
    for k in STAGES:
        status[k] = "skipped" if k in SKIPPED else "done"
        db.run("INSERT INTO stages (scan_id, stage_key, status, started_at, finished_at, exit_code, summary) VALUES (?, ?, ?, ?, ?, 0, ?)",
               sid, k, status[k], iso(date, t0), finished, json.dumps(stage_summary(k, counts) if status[k] == "done" else {"reason": SKIPPED[k]}))
    if n == last and co.domain == DOMAIN:
        for host, why in (("partner-beta.acme.com", "certificate transparency"), ("old-intranet.acme.com", "found by certspotter")):
            db.run("INSERT INTO new_hosts (root_domain, host, grp, reasons, scan_id, first_seen) VALUES (?, ?, 'resolves', ?, ?, ?)", co.domain, host, json.dumps([why]), sid, finished)
    db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, ?)", sid, json.dumps(build_metrics(db, sid, finished, status)))
    stamp(db, sid)
    if co.regress and n == last - 1:   # fixed here, back in the next scan: the latest scan shows a regression (#88)
        db.run("UPDATE findings SET status = 'resolved', resolved_by = 'manual', status_at = ?, note = ? "
               "WHERE scan_id = ? AND title LIKE ?", finished, co.regress[1], sid, co.regress[0])
    for host, *_, ticket, _note in co.triage if n == last - 1 else ():
        if ticket == TICKET_REFOUND:
            db.run("INSERT INTO triage (scan_id, host, ticket, ticket_at) VALUES (?, ?, ?, ?)", sid, host, ticket, finished)
            fmod.apply_ticket_state(db, sid, host, "closed")
    if n == 1:        # a few findings and hosts predate the first retained scan: the age logic carries them forward
        for f in co.findings:
            if f["seen"]:
                db.run("UPDATE findings SET first_seen = ? WHERE scan_id = ? AND title = ?", f["seen"], sid, f["title"])
                db.run("UPDATE finding_hosts SET first_seen = ? WHERE finding_id IN "      # per host too (#264)
                       "(SELECT id FROM findings WHERE scan_id = ? AND title = ?)", f["seen"], sid, f["title"])
        for h in co.hosts:
            if h["seen"]:
                db.run("UPDATE assets SET first_seen = ? WHERE scan_id = ? AND host = ?", h["seen"], sid, h["host"])
    # a ticket's resolve is stamped with the real clock; date it to the scan so a re-export is identical (#342)
    for table, column, where in (("findings", "status_at", "scan_id = ?"),
                                 ("finding_hosts", "resolved_at", "finding_id IN (SELECT id FROM findings WHERE scan_id = ?)")):
        db.run(f"UPDATE {table} SET {column} = ? WHERE resolved_by = 'ticket' AND {where}", finished, sid)
    write_run_files(run_dir, co, n, hosts)
    return sid


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default="/tmp/acme-demo", help="throwaway data dir to create (asm.db + runs/)")
    ap.add_argument("--only", default=None, help="comma-separated company slugs to seed (default: all; the browser tests seed just acme)")
    args = ap.parse_args()
    companies = [c for c in COMPANIES if not args.only or c.slug in args.only.split(",")]
    if not companies:
        raise SystemExit(f"no company matches --only {args.only}: {[c.slug for c in COMPANIES]}")
    out = Path(args.out).resolve()
    prepare(out)
    from asm import findings as fmod
    from asm.db import DB, migrate
    from asm.scan_view import stamp_first_seen
    migrate(out / "asm.db")
    db = DB(out / "asm.db")
    try:
        ids = [seed_scan(db, fmod, stamp_first_seen, out, co, n) for co in companies for n in range(1, len(co.scans) + 1)]
    finally:
        db.close()
    print(f"seeded {len(ids)} scans of {len(companies)} companies ({', '.join(c.domain for c in companies)}) into {out}")
    print("next: ASM_DATA_DIR=%s ASM_SECRETS_DIR=/tmp/acme-secrets PYTHONPATH=backend "
          "python tools/export_demo_snapshot.py --out frontend/src/demo_snapshot.json" % out)
    print("      ... then the other companies: python tools/export_demo_snapshot.py --all frontend/src/demo_companies")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
