"""The stage registry: every fact about a pipeline stage in one StageDef.

What it does and costs, which stages it waits for, which run options belong to it, which switch makes it
send active traffic, the tools it records findings under (with their display labels), where its raw output
lives, and how it appears on the coverage card. The scheduler, the run options API, the reports, the raw-output
pointers and the UI (GET /api/stages) all read it; nothing keeps its own copy.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class StageDef:
    key: str
    title: str
    traffic: str          # none | dns | light | active (opt-in only)
    description: str
    default: bool = True
    service: str = ""     # what it costs: free / free key / paid
    deps: tuple[str, ...] = ()            # stages that must finish first
    switches: tuple[str, ...] = ()        # run options that belong to this stage (editable before a re-run)
    active_switch: str = ""               # the switch that adds active traffic: a tick box, or a mode whose safe value is "passive"
    tools: dict[str, str] = field(default_factory=dict)   # source_tool it records findings under -> display label
    folder: str = ""                      # run-folder subdirectory holding its raw output
    tool_folders: dict[str, str] = field(default_factory=dict)   # a tool whose raw output lives elsewhere
    coverage: tuple[str, str, str] | None = None          # (name, short code, detail) on the coverage card


STAGES: list[StageDef] = [
    StageDef("bbot_light", "Live hosts and takeover checks", "light",
             "BBOT visits each in-scope host with ordinary requests: which hosts are live, technologies, TLS "
             "certificates, robots.txt and security.txt. Third-party-hosted and non-resolving names get "
             "DNS-only dangling-record / takeover checks. Also looks up the Microsoft tenant behind each registered root domain: it asks "
             "azmap.dev and Microsoft's sign-in service (including whether two standard account names exist; no password is "
             "sent) and requests one file from the domain's mta-sts host. Screenshots run in their own stage so they no longer "
             "hold up the web scan.", service="Free, open source",
             switches=("bbot_active", "bbot_active_max_hosts", "asn_lookup"), active_switch="bbot_active", tools={"bbot:baddns": "BBOT takeover check", "bbot:nuclei": "BBOT active (nuclei)", "asn": "ASN / netblock (BBOT)"}, folder="bbot"),
    StageDef("screenshots", "Screenshots (gowitness)", "light",
             "Headless-browser screenshots of every live web host. Runs in parallel with the ZAP web scan so it no "
             "longer sits on the critical path.", service="Free, open source",
             deps=("bbot_light",), tools={"gowitness": "gowitness"}, folder="bbot"),
    StageDef("reenrich", "Re-enrich late discoveries", "light",
             "Probes in-scope hosts that other sources (historical URLs, certificate SANs, DNS, ZAP) surfaced but the "
             "first pass never added — liveness, technologies, TLS, screenshots — so they flow into the CVE, port, "
             "takeover and DNS checks. Strictly in-scope and bounded.", service="Free, open source",
             deps=("bbot_light", "gau", "tls"), tools={"reenrich": "Re-enrichment (BBOT)"}, folder="bbot"),
    StageDef("tech", "Technology fingerprints (Wappalyzer rules)", "light",
             "Fetches the front page of each live host once and matches it against the open-source Wappalyzer "
             "fingerprints (community fork): frameworks, CMSs, servers and their versions. Versions feed the "
             "known-exploited vulnerability check. The same page also shows which hosts ask people to sign in, VPN and remote access "
             "pages included.", service="Free, open source",
             deps=("bbot_light",), coverage=("HTTP fingerprint", "HTTP", "Web technology fingerprints from HTTP responses — server, frameworks and libraries in use.")),
    StageDef("dns", "DNS record snapshot (dnsx)", "dns",
             "Every A, AAAA, CNAME, MX, NS, TXT and CAA record for every host, saved each scan so DNS changes show up "
             "in Changes. Flags public names that resolve to private addresses.", service="Free, open source",
             deps=("bbot_light", "reenrich"), switches=("reverse_dns", "dns_bruteforce"), active_switch="dns_bruteforce", tools={"dnsx": "dnsx", "ptr": "Reverse DNS (PTR)"}, folder="dns", coverage=("DNS / passive records", "DNS", "Passive DNS records (A/AAAA, CNAME, MX, NS, TXT) — the domain's resolved footprint. No probing.")),
    StageDef("cdn", "CDN, WAF and cloud classification", "none",
             "cdncheck matches every resolved IP against the published ranges of CDNs, WAFs and cloud providers (built "
             "into the tool, nothing is sent). Corrects which IPs are really yours before ports and CVEs are checked.",
             service="Free, open source (offline)",
             deps=("bbot_light", "reenrich")),
    StageDef("takeover", "Subdomain takeover (dnsReaper)", "dns",
             "dnsReaper checks every name against 50+ takeover signatures using DNS lookups only. With a read-only "
             "Cloudflare token saved, it also checks every record in your zones.", service="Free, open source",
             deps=("bbot_light", "reenrich"), switches=("takeover_deep", "takeover_zones", "takeover_include_unlikely"), tools={"dnsreaper": "dnsReaper", "baddns-live": "baddns (live-host takeover)"}, folder="takeover",
             tool_folders={"baddns-live": "bbot"}),
    StageDef("tls", "TLS and certificates", "light",
             "One TLS handshake per host: expired, expiring, self-signed and mismatched certificates, legacy protocols.",
             service="Free, open source",
             tools={"tlsx": "tlsx"}, folder="tls", coverage=("TLS handshake (tlsx)", "TLS", "One live TLS handshake per host (tlsx) — certificate expiry, self-signed and mismatched certificates, legacy protocols.")),
    StageDef("tls_deep", "Deep TLS review (testssl.sh)", "light",
             "testssl.sh on a handful of key hosts (5 by default): protocols, cipher strength, certificate chain, HSTS "
             "and security headers. Vulnerability probes are off unless you switch them on below.",
             service="Free, open source",
             deps=("bbot_light", "port_check"), switches=("testssl_max_hosts", "testssl_vuln_checks"), active_switch="testssl_vuln_checks", tools={"testssl": "testssl.sh"}, folder="tls"),
    StageDef("zap", "Web hygiene (ZAP passive)", "light",
             "ZAP spiders live web hosts and applies passive rules only: security headers, cookie flags, "
             "vulnerable JS libraries, information leaks. No attack payloads.", service="Free, open source",
             deps=("bbot_light", "tls", "tech", "port_check"), switches=("zap_active", "zap_active_minutes"), active_switch="zap_active", tools={"zap": "ZAP"}, folder="zap"),
    StageDef("webfiles", "web files & leaks", "light",
             "A light, direct GET of /robots.txt and /.well-known/security.txt on each live web host, plus a "
             "short allowlist of files that shouldn't be public (.env, .git, .svn, AWS, npm and WordPress credentials, Apache's "
             "status page). Up to 11 ordinary GETs per host, plus redirects inside your scope; no attack traffic; secret values are "
             "never stored.", service="Free, open source",
             deps=("bbot_light", "reenrich", "port_check"), tools={"webfiles": "web files & leaks"}, folder="urls"),
    StageDef("admin_pages", "Admin pages (Kudu, firewalls, hypervisors)", "light",
             "Looks for admin sign-in pages that should not be on the internet: hypervisors, backup servers, firewalls, Windows "
             "certificate enrolment and Azure deployment sites (Kudu). Up to 8 ordinary GETs to each of up to 150 live in-scope web "
             "hosts, plus redirects on the same host. It never tries to sign in and keeps no page content. OFF BY DEFAULT because it sends more than about one request per host.",
             default=False, service="Free, built in",
             deps=("bbot_light", "reenrich", "dns", "port_check"), tools={"admin-pages": "Admin pages"}, folder="admin_pages"),
    StageDef("api_docs", "API descriptions, GraphQL and SAML metadata", "light",
             "Looks for documents that tell a stranger how your APIs and single sign-on work: OpenAPI or Swagger descriptions, a GraphQL "
             "endpoint or query console, and SAML metadata. Up to 7 ordinary GETs to each of up to 150 live in-scope web hosts, plus redirects "
             "on the same host. It calls no API, sends no GraphQL query, never tries to sign in and keeps no document. OFF BY DEFAULT because it "
             "sends more than about one request per host.",
             default=False, service="Free, built in",
             deps=("bbot_light", "reenrich", "dns", "port_check"), tools={"api-docs": "API and sign-in documents"}, folder="api_docs"),
    StageDef("js_keys", "Keys in your sites' JavaScript", "light",
             "Reads each live site's front page and up to 10 scripts it loads from the same address (scheme, host and port), and looks for keys anyone could "
             "copy: cloud, code hosting, payment, messaging and AI provider keys, storage tokens and private keys. It also notes Cognito pool "
             "and Entra tenant IDs. Up to 11 ordinary GETs to each of up to 150 live in-scope web hosts, plus redirects on the same host. No key is "
             "tested, and no value or page is kept. OFF BY DEFAULT because it sends more than about one request per host.",
             default=False, service="Free, built in",
             deps=("bbot_light", "reenrich", "dns", "port_check"), tools={"js-keys": "Keys in JavaScript"}, folder="js_keys"),
    StageDef("buckets", "Public cloud storage (S3, GCS, Azure)", "light",
             "Looks for storage buckets named after your brand (up to 40 guessed names such as acme, acme-backup, "
             "acme-assets) on Amazon S3, Google Cloud Storage and Azure Blob. Unauthenticated HEAD and list requests "
             "go to the providers, not to your hosts; a bucket is reported only if it lists its objects. The "
             "listing's first page is counted, no object name is kept and no object is ever downloaded. A matching name may belong to someone "
             "else: check ownership. OFF BY DEFAULT: tick it for a scan you are authorised to run.", default=False, service="Free, built in",
             tools={"buckets": "Public cloud storage"}, folder="buckets",
             coverage=("Public cloud storage", "Buckets", "Brand-named S3, GCS and Azure Blob buckets checked for anonymous listing — HEAD and list requests to the providers, never object downloads.")),
    StageDef("code_secrets", "Leaked secrets in GitHub repos (trufflehog, active)", "active",
             "OFF BY DEFAULT, and asks you to confirm before it runs. TruffleHog copies the public repositories of the GitHub "
             "organisation you name, scans their history for about 40 kinds of API key, then deletes the copies. It "
             "keeps only keys it VERIFIES: it tests each against the service that issued it, so that service sees the "
             "request. Key values are never stored: a finding names the detector, repository, file and line, and a four-character hint.",
             default=False, service="Free, open source (built into BBOT)",
             switches=("github_org",), tools={"trufflehog": "Code secrets (trufflehog)"}, folder="code_secrets"),
    StageDef("ports", "Exposed services", "none",
             "Open ports from Shodan's InternetDB for in-scope IPs, and from Censys for up to 5 of them if you save an access "
             "token. No packets are sent to your hosts.",
             service="Free, no key (Censys token optional)",
             deps=("bbot_light", "cdn"), tools={"internetdb": "Shodan InternetDB", "censys": "Censys"}, folder="services", coverage=("Shodan InternetDB", "Shodan", "Open ports and service exposure from Shodan's free InternetDB — read-only, no direct probing.")),
    StageDef("port_check", "Confirm open ports (naabu, active)", "active",
             "OFF BY DEFAULT. Plain TCP connect checks from this machine to your own non-CDN IPs, on the ports Shodan "
             "and Censys report plus the 100 most common, at ~100 packets/second. Confirms what's really open and what they "
             "list that has since closed. This is port scanning: only turn it on if your authorisation covers it.",
             default=False, service="Free, open source",
             deps=("ports", "cloud"), tools={"naabu": "naabu (active port check)"}, folder="services", coverage=("Active port probe (naabu)", "Probe", "Active, opt-in port probe (naabu) — sends traffic to confirm open ports. Off by default (passive mode).")),
    StageDef("agent_probe", "Agent / MCP endpoint probe (active)", "active",
             "OFF BY DEFAULT, and asks you to confirm before it sends anything. For each live AI-agent or MCP host "
             "(up to 25): one unauthenticated GET, then the standard MCP handshake (initialize, tools/list) on /mcp. "
             "Reports servers that open a session or list their tools without authentication. No credentials, no tool "
             "calls, redirects not followed; every request is logged in the run folder (agent/probe-log.jsonl).",
             default=False, service="Built in",
             deps=("bbot_light", "reenrich", "port_check"), tools={"agent-probe": "Agent / MCP probe"}, folder="agent"),
    StageDef("service_auth", "Data-service authentication check (active)", "active",
             "OFF BY DEFAULT, and asks you to confirm before it sends anything. For each open data-service port on your "
             "own IPs (Redis, Elasticsearch, MongoDB, Memcached, Docker API): one protocol greeting (PING, version, GET /). "
             "Records whether it answers without authentication. Nothing is read or written beyond the greeting; every one "
             "is logged in the run folder (services/service-auth-log.jsonl).",
             default=False, service="Built in",
             deps=("ports", "cloud", "port_check"), tools={"service-auth": "Data-service auth check"}, folder="services"),
    StageDef("cloudlist", "Cloud inventory (cloudlist)", "none",
             "Assets listed straight from your cloud accounts: public IPs and DNS names that discovery can't see. Uses an "
             "uploaded cloudlist export or read-only keys from Settings; skipped if neither is there.",
             service="Free tool · needs your cloud export or read-only keys",
             tools={"cloudlist": "cloudlist"}, folder="cloud"),
    StageDef("cloud", "Extra public IPs", "none",
             "Exposure of public IPs from cloudlist and any you paste below (cloud, ISP or NAT addresses DNS doesn't "
             "reveal). Skipped if there are none.", service="Free, no key",
             deps=("cloudlist",), tools={"internetdb-extra": "Shodan InternetDB (extra IPs)"}, folder="services"),
    StageDef("feeds", "Exposure feeds (LeakIX, Netlas)", "none",
             "Exposed services, leaks and hosts that internet-wide scanners have already seen on your domains. Needs a "
             "free LeakIX and/or Netlas key; Netlas is capped at a few requests per scan to fit the free quota.",
             service="Free keys (daily quotas) · paid tiers available",
             switches=("netlas_max_requests",), tools={"leakix": "LeakIX", "netlas": "Netlas"}, folder="intel"),
    StageDef("intel", "Known-exploited vulnerabilities (KEV, EPSS)", "none",
             "CVEs that Shodan (InternetDB, plus host lookups with a free key) and Netlas associate with your IPs, ranked "
             "by CISA's Known Exploited Vulnerabilities list and FIRST's EPSS score. Version-banner matches: leads to "
             "verify, not confirmed vulnerabilities.", service="Free, no key (Shodan key optional)",
             deps=("ports", "cloud", "feeds", "cloudlist", "tech", "port_check"), tools={"intel-cve": "KEV / EPSS"}, folder="intel"),
    StageDef("attacker_ips", "Published attacker addresses (ARTEX)", "none",
             "Compares your public IPs with the ARTEX server addresses published by the FBI and Cisco Talos. The lists are "
             "built into the app and nothing is sent. A match may mean a server was taken over, or that a DNS record points at "
             "an address someone else now has. Cloud addresses get reassigned, so the lists stop being used 90 days after they "
             "were published.", default=True, service="Free, built in (offline)",
             deps=("bbot_light", "reenrich", "cdn", "cloudlist"), tools={"attacker-ips": "Published attacker lists"}, folder="intel"),
    StageDef("email", "Email security (checkdmarc)", "dns",
             "SPF (including the 10-lookup limit), DMARC policy, subdomain policy and reporting, MTA-STS, TLS-RPT and "
             "BIMI for each root domain.", service="Free, open source",
             switches=("email_starttls",), tools={"checkdmarc": "checkdmarc", "dns-email": "DNS (email)"}, folder="email", coverage=("Email auth (SPF/DMARC)", "Email", "Email security posture — SPF, DKIM and DMARC records that decide whether the domain can be spoofed.")),
    StageDef("registration", "Domain registrations (RDAP)", "none",
             "When each root domain's own registration expires and whether it is locked against transfer, asked of its registry: one "
             "request to IANA for the list of registries, then one per root domain (up to 50). Nothing is sent to your servers. Many country "
             "registries, and .io and .co, don't publish this; those domains are listed as not checked.", default=True, service="Free, no key",
             tools={"rdap": "Domain registry (RDAP)"}, folder="registration"),
    StageDef("new_certs", "New certificates (crt.sh)", "none",
             "Which certificates were issued for your domains in the last 90 days, and by whom, from the public certificate logs: two "
             "requests to crt.sh per root domain (up to 50), each tried up to twice. Nothing is sent to your servers. The Changes tab lists "
             "those the earlier scan hadn't seen. crt.sh often doesn't answer, and then the scan says so.", default=True, service="Free, no key"),
    StageDef("new_hosts", "New hosts under your domains", "dns",
             "In a scheduled scan, a re-run or a scan started a day or more after discovery, looks again for hosts under your approved root domains (up to 20), in the same public sources as "
             "discovery and with DNS lookups. This stage sends nothing to the hosts. A new one waits on the Overview until you add it or leave it "
             "out. Skipped when discovery ran less than a day ago.", default=True, service="Free, no key (more with BBOT source keys)"),
    StageDef("gau", "Historical URLs", "none",
             "Archived URLs from the Wayback Machine, Common Crawl, OTX and URLScan, filtered to scope.",
             service="Free, no key",
             folder="urls", coverage=("Historical URLs (Wayback)", "URLs", "Historical and known URLs (Wayback / gau) — endpoints and paths seen in the wild.")),
    StageDef("lookalikes", "Lookalike domains", "dns", "Registered typo and homoglyph variants of each root domain.",
             service="Free, open source",
             switches=("lookalike_probe",), active_switch="lookalike_probe", tools={"dnstwist": "dnstwist"}, folder="lookalikes"),
    StageDef("squat", "Newly registered lookalikes (openSquat)", "none",
             "Today's newly registered domains (openSquat's free community feed) that contain your brand name. Nothing "
             "is sent to the suspect domains unless you turn on the port check.",
             service="Free community feed · premium feed is paid",
             # reads dnstwist's findings to drop duplicates, so it must wait for lookalikes (#73: was a race)
             deps=("lookalikes",),
             switches=("opensquat_premium", "opensquat_portcheck", "opensquat_confidence"), active_switch="opensquat_portcheck", tools={"opensquat": "openSquat"}, folder="squat"),
    StageDef("urlscan", "Seen in the wild (urlscan.io)", "none",
             "Searches urlscan.io for pages already scanned on your domains and on the lookalikes found above (a live "
             "lookalike page is a phishing signal). Search only; never submits anything.",
             service="Free (a free key raises the rate limit)",
             deps=("lookalikes", "squat"), tools={"urlscan": "urlscan.io"}, folder="urlscan"),
    StageDef("hibp", "Breach exposure (XposedOrNot, HIBP)", "none",
             "Known data breaches per domain from XposedOrNot (free, no key). With a free XposedOrNot domain key or a "
             "paid HIBP key (domain verified), also reports per-domain account exposure.",
             service="Free (XposedOrNot) · HIBP paid",
             tools={"hibp": "HIBP", "xposedornot": "XposedOrNot"}, folder="hibp"),
    StageDef("spiderfoot", "SpiderFoot (optional sidecar)", "none",
             "Runs SpiderFoot (passive modules by default) in its own container and imports new hosts, leak-site "
             "mentions and threat-feed hits. Start the sidecar first: docker compose --profile spiderfoot up -d.",
             default=False, service="Free, open source (self-hosted)",
             switches=("spiderfoot_usecase",), active_switch="spiderfoot_usecase", tools={"spiderfoot": "SpiderFoot"}, folder="spiderfoot"),
    StageDef("consolidate", "Consolidate", "none", "Combines everything into metrics, assets and findings."),
]
STAGE_KEYS = [s.key for s in STAGES]

STAGE_DEPS: dict[str, set[str]] = {s.key: set(s.deps) for s in STAGES if s.deps}
STAGE_DEPS["consolidate"] = {k for k in STAGE_KEYS if k != "consolidate"}
ACTIVE_WHEN: dict[str, str] = {s.key: s.active_switch for s in STAGES if s.active_switch}
# what each active switch adds, for the confirmation: the stage's own title can sound passive ("Web hygiene (ZAP passive)")
ACTIVE_LABELS = {"bbot_active": "BBOT active modules", "zap_active": "ZAP active scan", "dns_bruteforce": "DNS brute-force",
                 "testssl_vuln_checks": "testssl.sh vulnerability probes", "spiderfoot_usecase": "modules that contact your hosts",
                 "opensquat_portcheck": "port checks of suspect domains", "lookalike_probe": "probes of lookalike domains"}
# in a stage's summary for later comparisons: too long for the log line and for the page that polls
UNSHOWN = {"recent", "left_out", "not_crawled", "partial_passes", "not_reached", "reached", "unreached", "censys_unasked", "no_answer", "no_answer_titles", "asked", "not_targeted"}
SWITCH_KEYS: set[str] = {k for s in STAGES for k in s.switches}


def active_now(key: str, opts: dict) -> bool:
    """Would this stage send active traffic with these options? Always, for an active stage; else when its switch is on."""
    if any(s.key == key and s.traffic == "active" for s in STAGES):
        return True
    return opts.get(ACTIVE_WHEN.get(key, "")) not in (None, False, "", "passive")


# (stage_key, display name, short chip code, is_active_optin, detail): the coverage card's sources, in card order
COVERAGE_ORDER = ("dns", "discovery", "tls", "tech", "ports", "gau", "email", "buckets", "port_check")
# Discovery is not a StageDef, so its one source is listed here; its tick follows the "ct" count it stores
# (1 when crt.sh answered), see scan_view/model.py.
_CT_SOURCE = ("discovery", "Certificate transparency", "CT", False,
              "Subdomains and names from public certificate-transparency logs (crt.sh) — a third-party lookup, no traffic to your hosts.")
SOURCE_DEFS = sorted([*((s.key, s.coverage[0], s.coverage[1], s.traffic == "active", s.coverage[2]) for s in STAGES if s.coverage), _CT_SOURCE],
                     key=lambda d: COVERAGE_ORDER.index(d[0]) if d[0] in COVERAGE_ORDER else len(COVERAGE_ORDER))

_TOOL_STAGE: dict[str, StageDef] = {t: s for s in STAGES for t in s.tools}


def stage_of_tool(tool: str) -> StageDef | None:
    """The stage that records findings under `tool` (any "bbot:*" module belongs to the BBOT stage)."""
    if tool in _TOOL_STAGE:
        return _TOOL_STAGE[tool]
    if (tool or "").startswith("bbot:"):
        return _TOOL_STAGE["bbot:baddns"]
    return None


def bbot_pass_of(f) -> str | None:
    """The BBOT pass a finding came from, by its output file. Re-enrichment's "no longer resolves" rows have none but are its."""
    efile = f["evidence_file"] or ""
    if efile.startswith("bbot/"):
        return efile.split("/")[1].split(".prev.")[0]      # a re-run moves an earlier run's folder aside
    return "reenrich" if f["source_tool"] == "reenrich" else None


def stage_of_finding(f) -> StageDef | None:
    """The stage that recorded a finding: re-enrichment files BBOT's findings under the same names as the BBOT stage does."""
    if (f["source_tool"] or "").startswith("bbot:") and bbot_pass_of(f) == "reenrich":
        return _TOOL_STAGE["reenrich"]
    return stage_of_tool(f["source_tool"])


def tool_label(tool: str) -> str:
    s = stage_of_tool(tool)
    if s and tool in s.tools:
        return s.tools[tool]
    if (tool or "").startswith("bbot:"):
        return f"BBOT ({tool[5:]})"
    return tool


def tool_folder(tool: str) -> str:
    """Run-folder subdirectory holding `tool`'s raw output ("" when unknown)."""
    s = stage_of_tool(tool)
    return s.tool_folders.get(tool, s.folder) if s else ""


def registry() -> dict:
    """What GET /api/stages serves: every stage, and every tool with its label, stage and folder."""
    return {"stages": [{**s.__dict__, "deps": list(s.deps), "switches": list(s.switches),
                        "coverage": list(s.coverage) if s.coverage else None} for s in STAGES],
            "tools": {t: {"label": lbl, "stage": s.key, "folder": tool_folder(t)} for s in STAGES for t, lbl in s.tools.items()}}
