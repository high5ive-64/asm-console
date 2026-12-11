# Outsider ASM

**A local, single-operator external attack-surface-management app.** Point it at a domain you're authorised to test and it discovers the internet-facing estate, runs a passive / light-touch scan pipeline of best-in-class open-source tools, enriches findings with threat intelligence, models kill-chain attack paths, and produces board-to-engineering reports — all inside one Docker container on your machine, bound to loopback.

<p>
<img alt="Python" src="https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white">
<img alt="Starlette" src="https://img.shields.io/badge/Starlette-ASGI-0F172A?style=flat-square">
<img alt="Uvicorn" src="https://img.shields.io/badge/Uvicorn-499848?style=flat-square">
<img alt="SQLite" src="https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white">
<img alt="React 19" src="https://img.shields.io/badge/React_19-20232A?style=flat-square&logo=react&logoColor=61DAFB">
<img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-3178C6?style=flat-square&logo=typescript&logoColor=white">
<img alt="esbuild" src="https://img.shields.io/badge/esbuild-FFCF00?style=flat-square&logo=esbuild&logoColor=black">
<img alt="Docker" src="https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white">
<img alt="Typst" src="https://img.shields.io/badge/Typst-239DAD?style=flat-square&logo=typst&logoColor=white">
<img alt="GitHub Actions CI" src="https://img.shields.io/badge/GitHub_Actions-2088FF?style=flat-square&logo=githubactions&logoColor=white">
<img alt="gitleaks" src="https://img.shields.io/badge/gitleaks-secret_scan-DC2626?style=flat-square">
</p>

> **Status: all 7 milestones complete.** Discovery & scope, authorisation, the light-touch pipeline (parallel stages, live view, pause/resume, ZAP host picker), results (overview with RAG, surface map, trends, attack paths, assets, IPs, DNS, findings with embedded evidence, triage, file browser), reports (a full document plus a redacted share-zip), and **AI providers** — local-model board narratives, technical appendices and triage hints drafted from a scan’s own data under strict guardrails.

## What it does

- **Discovers** your external footprint passively — subdomains, related domains, DNS, certificates, cloud assets — before touching a single target server.
- **Scans light-touch by default** — one front-page request per host, TLS and DNS posture, email/brand spoofing exposure, technology versions. Anything that sends attack traffic (port scanning, ZAP active, vuln probes) is **off by default, authorisation-gated, and confirmed per stage**.
- **Enriches** every finding with authoritative intel: CISA KEV, FIRST EPSS, NVD/CVSS, CWE, OWASP, NIST SP 800-53, plus breach exposure and end-of-life version currency.
- **Models attack paths** as kill chains (MITRE ATT&CK / ATLAS), including the AI-agent / MCP surface — theoretically, reasoning over collected exposure without sending traffic.
- **Reports** with a RAG verdict, a surface map, trend-vs-last-scan, and a redacted share pack safe to hand to a vendor, insurer or the board.

Built for security teams to review **their own** infrastructure, and for consultants to run authorised pre-engagement reviews.

## Demo

> 🔗 **[Live demo](https://high5ive-64.github.io/asm-console/)** — the full results UI running against a frozen, synthetic scan of a fictional company (acme.com), with four scans of history. No backend, nothing real.

The demo is the real results experience — RAG verdict, surface map, attack paths / kill chains, technologies and versions, CVE and MITRE ATT&CK/ATLAS mappings, findings with evidence, business-risk scores and criticality, and change history across four scans — run against a **synthetic** scan of a fictional company, `acme.com`. Nothing in it comes from a real scan: hosts use documentation IP ranges and reserved `.example` lookalike domains, while CVE ids, KEV status and standards references (MITRE, CWE, OWASP, NVD, EPSS, CISA KEV) are real so the mappings stay clickable. EPSS and CVSS values are illustrative. It is a point-in-time export, so report generation and raw-evidence files are disabled.

![Outsider ASM surface map — exposed hosts wired to the attack paths they enable](screenshots/surface-map.jpg)

The same snapshot also powers the in-app **Demo** tab (`/demo`), so you can show the tool without exposing a live scan.

> **Maintainer note — refreshing the demo.** The Pages workflow rebuilds the demo on every push to `main`, but it only bundles the **committed** `frontend/src/demo_snapshot.json` (CI has no backend). So UI changes go live automatically, but when the API gains a field, or you want the demo to show a new feature, the snapshot must be regenerated and committed. It is generated from a synthetic dataset, never from a real scan: the exporter refuses any scan whose root domain isn't in its allowlist (`acme.com`) unless `--allow-real` is given, and an `--allow-real` export must never be committed as the public demo.
>
> ```bash
> python tools/seed_demo_db.py --out /tmp/acme-demo   # edit HOSTS / FINDINGS in this file to cover a new feature
> mkdir -p /tmp/acme-secrets /tmp/acme-static
> ASM_DATA_DIR=/tmp/acme-demo ASM_SECRETS_DIR=/tmp/acme-secrets ASM_STATIC_DIR=/tmp/acme-static PYTHONPATH=backend \
>   python tools/export_demo_snapshot.py --out frontend/src/demo_snapshot.json
> git add frontend/src/demo_snapshot.json && git commit -m "Re-export demo snapshot"
> ```
>
> A single export run works with a freshly seeded data folder; the exporter reads its data directory from `ASM_DATA_DIR` as shown above.

## Architecture

```mermaid
flowchart TB
  user(["👤 Operator"])

  subgraph host[" 🖥️ Your machine · loopback only "]
    direction TB
    subgraph ctr[" 🐳 Docker container · non-root · caps dropped · no-new-privileges "]
      direction TB
      ui["🖼️ React UI<br/>strict CSP · no inline script"]
      guard["🛡️ Guard<br/>Host/Origin · session · CSRF · headers"]
      api["🧭 Starlette API<br/>scans · runs · results · reports"]
      pipe["⚙️ Pipeline<br/>dependency DAG · 5-way scheduler"]
      runner["🏃 Runner<br/>argv allowlist · no shell · masking"]
      tools["🧰 Scanner tools<br/>BBOT · ZAP · tlsx · dnsx · testssl · …"]
      db[("🗄️ SQLite WAL<br/>+ run folders")]
      sec["🔑 Secret store<br/>AES-256-GCM"]

      ui --> guard --> api
      api --> pipe --> runner --> tools
      api -.-> db
      api -.-> sec
    end
  end

  user -->|"localhost:8443 · token → session + CSRF"| ui
  tools -->|"authorised scope only"| target["🎯 Target attack surface<br/>your infra / an authorised prospect"]
  pipe -->|"SSRF-guarded · fixed hosts"| intel["🌐 Threat intel &amp; feeds<br/>Shodan · KEV · EPSS · NVD · LeakIX · urlscan · …"]

  classDef operator fill:#312e81,stroke:#6366f1,color:#eef2ff;
  classDef app fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff;
  classDef security fill:#064e3b,stroke:#34d399,color:#ecfdf5;
  classDef data fill:#334155,stroke:#94a3b8,color:#f8fafc;
  classDef external fill:#7c2d12,stroke:#fb923c,color:#fff7ed;

  class user operator;
  class ui,api,pipe app;
  class guard,runner,sec security;
  class db data;
  class target,intel external;

  style host fill:transparent,stroke:#64748b,stroke-width:1px,color:#94a3b8;
  style ctr fill:#0b1220,stroke:#475569,stroke-width:1px,color:#cbd5e1;
```

Every command a stage runs is built as an argument list (never a shell string) and checked against an allowlist before execution; outbound fetches are guarded against SSRF; secrets are encrypted at rest and masked out of logs.

## How it works

A scan is a staged pipeline with four jobs: **discover** the external estate, **collect** evidence with passive/light-touch probes, **correlate** everything into one entity graph, and **present** a prioritised verdict with kill-chain attack paths and reports. Each scan is a self-contained, re-runnable snapshot — nothing leaks between scans, and re-running produces a fresh snapshot you can diff against the last.

```mermaid
flowchart LR
  disc["🛰️ Passive discovery<br/>subdomains · CT logs · DNS"] --> scope["✅ Confirm scope<br/>in_scope() gate"]
  scope --> auth["📝 Authorisation<br/>recorded with the run"]
  auth --> stages

  subgraph stages["⚙️ Light-touch pipeline · dependency DAG, up to 5 in parallel"]
    direction TB
    live["Liveness &amp; fingerprint"]
    dnsx["DNS &amp; certificates"]
    web["Web hygiene · ZAP passive"]
    svc["Services &amp; vulns · KEV / EPSS"]
    mail["Email &amp; brand"]
    osint["Breach &amp; OSINT"]
  end

  stages --> reenrich["🔁 Re-enrich<br/>late in-scope hosts"]
  reenrich -.->|feed back| stages
  stages --> cons["🧩 Consolidate"]
  cons --> store[("🕸️ Entity graph<br/>+ assets · findings · metrics")]
  store --> view["🔎 Scan view<br/>issues · tags · counts · vs last scan"]
  view --> ov["🚦 Overview · RAG"]
  view --> paths["🎯 Attack paths"]
  view --> rep["📄 Reports · AI digest"]
  rep --> red["🕶️ Redaction<br/>share pack · AI · demo"]

  classDef a fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff;
  classDef b fill:#064e3b,stroke:#34d399,color:#ecfdf5;
  classDef c fill:#334155,stroke:#94a3b8,color:#f8fafc;
  class disc,scope,auth a;
  class reenrich,cons,view b;
  class store,ov,paths,rep,red c;
  style stages fill:#0b1220,stroke:#475569,color:#cbd5e1;
```

*The scan end to end: discover and confirm scope, run the parallel light-touch pipeline (with a re-enrichment loop for late discoveries), then consolidate everything into one entity graph that the Overview, attack paths and reports all read from.*


### 1 · The scan, step by step

**Discover & confirm scope.** From a single root domain, passive discovery (BBOT passive modules, certificate-transparency logs, DNS, and optional keyed datasets) enumerates subdomains, related domains and cloud names **before a single target server is touched**. Candidates are grouped (*resolves* / *third-party* / *no-DNS* / *wildcard*) and you confirm an explicit scope. A single `in_scope()` filter then gates every later stage, and authorisation (who approved it, the reference, the window, your source IP, SOC awareness) is recorded with the run as audit evidence.

**The light-touch pipeline.** Once scope and authorisation are confirmed, 25 stages run. Every stage carries a **traffic tier** so you always know what it sends:

- **no traffic** — API lookups or fully offline (Shodan InternetDB, KEV/EPSS, breach feeds, cdncheck).
- **DNS only** — resolver queries (DNS snapshot, takeover checks, email posture, lookalikes).
- **light-touch** — ordinary web requests, roughly one front-page fetch per host (liveness, tech fingerprint, TLS, ZAP passive).
- **active** — off by default, authorisation-gated and confirmed per stage (naabu port confirmation, ZAP active, testssl vuln probes, the agent / MCP endpoint probe).

The stages don't run in a fixed line. A dependency DAG (`STAGE_DEPS`) lets **up to five run in parallel**, each starting the moment the stages it depends on have finished. Grouped by what they do:

| Group | Stages (tier) | What it collects |
|---|---|---|
| **Liveness & fingerprint** | `bbot_light` (light) · `tech` (light) · `screenshots` (light) | Which hosts are live, their technologies and **versions**, and a headless screenshot of each web host. |
| **DNS & certificates** | `dns` (DNS) · `cdn` (none) · `takeover` (DNS) · `tls` / `tls_deep` (light) | Full record snapshot (A/AAAA/CNAME/MX/NS/TXT/CAA); cdncheck classifies each IP as *yours* vs a CDN/cloud edge; 50+ takeover signatures; certificate and protocol posture. |
| **Web hygiene** | `zap` (light) · `webfiles` (light) | ZAP spiders live hosts with **passive rules only** — headers, cookie flags, vulnerable JS libraries, info leaks. No attack payloads. `webfiles` fetches each live host's **robots.txt** (disallowed paths) and **security.txt** (disclosure contact). |
| **Services & vulns** | `ports` (none) · `cloudlist` / `cloud` (none) · `feeds` (none) · `intel` (none) · `port_check` (active) | Open ports from Shodan; public IPs from your cloud accounts; LeakIX/Netlas exposure; CVEs ranked by CISA **KEV** and FIRST **EPSS**; optional active port confirmation. |
| **Email & brand** | `email` (DNS) · `lookalikes` (DNS) · `squat` (none) · `urlscan` (none) | SPF/DMARC/MTA-STS/TLS-RPT/BIMI; registered typo/homoglyph domains; newly-registered squats; urlscan sightings (a live lookalike page is a phishing signal). |
| **Breach & OSINT** | `gau` (none) · `hibp` (none) · `spiderfoot` (none) | Historical URLs (Wayback/Common Crawl/OTX); per-domain breach exposure; optional passive SpiderFoot sidecar. |
| **Re-enrich & consolidate** | `reenrich` (light) · `consolidate` (none) | Loops back to probe late-discovered in-scope hosts, then combines every stage's raw output into assets, findings and metrics. |

**The re-enrichment loop** is what stops the scan from missing things it uncovers mid-flight: historical URLs, certificate SANs, DNS and ZAP all surface new in-scope hosts, so `reenrich` probes those (liveness, tech, TLS, screenshots) and feeds them back into the CVE, port, takeover and DNS checks — strictly in-scope and bounded. **Cancel** stops cleanly; **Resume** continues from the first unfinished stage; **Retry** re-runs a single failed one.

### 2 · How the data is structured

Everything a scan produces lands in SQLite (WAL) as a per-scan snapshot, with raw tool output kept on disk under `data/runs/<date>-<id>/`.

- **`scans`** — one row per scan (root domain, status, options, pinned tool versions, run folder). **`scope_items`** and **`authorisations`** capture the confirmed scope and the audit record.
- **`stages`** + **`events`** — per-stage status, exit code, a JSON summary and a log path, plus a live event stream (what powers the live view).
- **`assets`** — one row per host: resolved `ips`, `is_live`, `web_url`/`http_status`, detected `tech` (name + version), `tls` posture, `ports`, `cdn`/`third_party` flags, `in_cmdb`, which sources `found_by` it, `ports_confirmed` if the active check ran, and `security_txt` if the host advertises a disclosure contact.
- **`findings`** — one row per issue: an `area` (email, tls, web, exposure, vulns, surface, dns, cloud, brand), a `severity` (critical → info), a title, the `source_tool`, the KEV / EPSS / CVE / confidence facts as fields, and an `evidence_ref` pointing back to the exact raw file; **`finding_hosts`** lists every host a finding affects. **`dns_records`** stores every record so DNS drift shows up in Changes.
- **`metrics`** — the consolidated roll-up the dashboard reads; **`triage`** holds your per-host decisions; **`cmdb_entries`** is your known-asset list, used to flag the unknowns.

Because each finding references its raw evidence file, every number on the dashboard traces back to the tool output that produced it — nothing is asserted without a source.

### 3 · How correlation happens

The consolidate stage builds a single **entity graph** from the raw output, and the rest of the product reasons over that graph rather than over loose tool logs. Nodes are typed — **host, ip, netblock, cert, tech, finding, lookalike** — and joined by typed edges: a host *resolves_to* an IP, an IP sits *in_netblock*, a host *runs* a technology, *presents* a certificate, *cname_to* another name, *has_finding*, or is *impersonated_by* a lookalike.

```mermaid
flowchart LR
  host(["host"]) -->|resolves_to| ip(["ip"])
  ip -->|in_netblock| nb(["netblock"])
  host -->|runs| tech(["tech + version"])
  host -->|presents| cert(["cert"])
  host -->|cname_to| host2(["host"])
  host -->|has_finding| find(["finding"])
  host -->|impersonated_by| look(["lookalike"])

  tech -. "version → KEV / EPSS" .-> find
  ip -. "co-hosting = blast radius" .-> host2
  cert -. "shared cert groups hosts" .-> host2

  classDef n fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff;
  classDef d fill:#7c2d12,stroke:#fb923c,color:#fff7ed;
  class host,host2,ip,nb,tech,cert n; class find,look d;
```

*The typed entity graph the product reasons over; dotted links are the correlations it derives from the structure.*

From that structure the tool derives the correlations that loose logs can't show:

- **Whose IP is it?** cdncheck reclassifies every resolved IP against published CDN/WAF/cloud ranges **before** ports and CVEs are checked, so "your" exposure isn't really a shared edge.
- **Blast radius** — co-hosting groups the hosts that share one origin IP, and shared-certificate analysis groups the hosts behind one cert, so a single compromise's reach is visible.
- **Version → known-exploited vuln** — technology versions from the fingerprint stage are matched to CVEs and ranked by CISA KEV and FIRST EPSS. These are banner matches, so they surface as *"verify"*, not confirmed vulnerabilities.
- **AI-agent surface** — hosts that look like agent/MCP endpoints are tagged, because inconsistent or missing auth on them is a distinct, high-impact class of exposure.
- **Attack paths** — the engine chains graph exposure into theoretical kill chains (e.g. an open agent/MCP endpoint, a known-exploited CVE as an entry point, a subdomain takeover, SSRF into cloud metadata, a leaked secret reused against its API). Each path is mapped to **MITRE ATT&CK / ATLAS**, carries a likelihood (*observed* / *plausible* / *theoretical*), and **sends no traffic** — it reasons over what the scan already collected.

### 4 · How results are presented, and the logic behind it

The Overview turns the graph into a single **RAG verdict** with transparent, rule-based reasons — never a black-box score:

- **Red** if any of: a risky service is exposed (RDP, databases, SSH), a dangling DNS record (possible takeover), a high-severity LeakIX/SpiderFoot leak, an expired certificate, or a high-risk ZAP alert.
- **Amber** if any of: hosts not in your CMDB and not yet triaged, a KEV-listed CVE matched to a version (verify), SPF over the 10-lookup limit, a lookalike domain with a live page, a domain without DMARC reject, medium ZAP alerts, a certificate expiring within 30 days, or an exposed AI-agent / MCP host.
- **Green** only when none of the above fire.

Every reason is a deep link into the tab and filter that explains it. Around the verdict:

- **KPI boxes** headline the verdict — *Security posture* (RAG + KEV CVEs + risky services), *Findings* (total + new-vs-last-scan + severity split), *Assets in scope* (hosts + live web + untriaged + ports) and *Attack paths* (count + agent-related + category split) — followed by a gradient findings-over-time trend, **Coverage & sources** (which discovery stages collected data), vulnerability trends (stacked severity), an **ATT&CK tactic-coverage radar**, exposure by asset class, an **area × severity heatmap**, a version-confidence CVE matrix, and a scan-coverage card. A scan-window selector re-ranges the trend charts; every tile still compares against the previous scan.
- **Top risks** are the worst issue *groups*, ranked by a risk weight (severity × spread) and capped to the few that deserve attention first.
- **Surface map** has two lenses: a **treemap** sized by severity × affected hosts for "where is the risk concentrated", and an **attack graph** wiring exposed hosts to the attack paths they enable for "how would someone chain this".
- **Eleven result tabs** go deep — Overview, AI, Changes, Assets, IPs, DNS, Attack paths, Findings (with embedded per-tool evidence), Triage, Files (raw output) and Reports; see [Results](#results) for what each one holds. They are grouped into five sections (Overview / Inventory / Risk / Work / Outputs) beside a RAG-aware **target sidebar**; a **command palette (⌘K)** jumps to any page or scan, and a **light/dark toggle** lives in the sidebar.
- **Changes** diffs this scan against the previous one — new and resolved findings, hosts that appeared or disappeared, newly opened ports, DNS drift — so a new deployment's fresh exposure surfaces immediately.
- **Reports** render from the same data (so nothing disagrees with the dashboard): a full board-to-engineering document, and a **share pack** that is force-redacted — host names, IPs and emails replaced with `asset-01` / `ip-07` / `email-01` pseudonyms, the root domain hidden everywhere including the file name — safe to hand to a vendor, insurer or the board.

## Run it

Requirements: Docker Desktop (or OrbStack) on macOS, plus about 6 GB of free RAM for scans.

```bash
cp Makefile.dist Makefile   # one-time
make build      # first build takes a while: ZAP, Firefox, Java, BBOT and its module dependencies
make up         # starts on http://localhost:8443 and prints the access token on first start
```

Open <http://localhost:8443> and paste the token. Lost it? Run `make token`.

Other commands: `make logs`, `make down`, `make test`, `make versions` (tool versions inside the image), `make smoke` (checks every tool runs).

## Tools & integrations

All open-source, pinned in `docker/versions.env`, and allowlist-gated. Passive / DNS-only / light-touch unless a switch explicitly opts into active traffic.

| Area | Engines & services | Traffic |
|---|---|---|
| **Discovery & enumeration** | BBOT (passive modules), certificate transparency (crt.sh), DNS resolvers; optional keyed datasets: Censys, SecurityTrails, VirusTotal, Chaos, GitHub, WhoisXML | passive / DNS-only |
| **Web & TLS** | OWASP ZAP (passive crawl; active opt-in), tlsx, testssl.sh, Wappalyzer rules (tech + versions), gau (historical URLs), uro | light-touch |
| **DNS & takeover** | dnsx, dig, dnsReaper, cdncheck (CDN/WAF/cloud), BBOT baddns | DNS-only |
| **Email & brand** | checkdmarc (SPF/DMARC/MTA-STS/TLS-RPT/BIMI), dnstwist, openSquat (lookalikes) | DNS-only |
| **Exposure & threat intel** | Shodan / InternetDB, Shodan CVEDB, LeakIX, Netlas, urlscan.io, CISA KEV, FIRST EPSS, NVD, endoflife.date, XposedOrNot, Have I Been Pwned | none (fixed-host API calls) |
| **Cloud inventory** | cloudlist (AWS, GCP, Azure, Cloudflare, DigitalOcean — read-only) | none |
| **Screenshots & reporting** | Firefox + geckodriver (gowitness), Typst (PDF) | light-touch |
| **Optional sidecar** | SpiderFoot (passive use case only) | none |

Breach exposure stays domain-level by default; harvested emails are listed on the Overview, and a per-email breach check unlocks only once a domain is already flagged.

**Active switches** (off by default, warned, authorisation-gated, confirmed per stage): naabu port scan, ZAP active scan, agent / MCP endpoint probe (unauthenticated MCP `initialize` + `tools/list`, no tool calls), testssl.sh vulnerability probes, openSquat port check, dnstwist lookalike probes, SpiderFoot non-passive use cases, STARTTLS mail test.

SpiderFoot: `docker compose --env-file docker/versions.env --profile spiderfoot up -d` — its own UI on `127.0.0.1:5001` has no login and can run active modules, so use it for viewing only.

## Results

When a scan finishes, its **Results** step opens with ten tabs:

![Overview — the RAG verdict, a change-since-last-scan summary, metric cards and the surface map](screenshots/overview.jpg)

![Attack paths — kill chains grouped by type, with AI-agent threat tags, likelihood and MITRE mapping](screenshots/attack-paths.jpg)

![Findings — issues grouped by severity and area, each tracing back to the tool and evidence that produced it](screenshots/findings.jpg)

- **Overview** — a dashboard: four KPI boxes (security posture, findings, assets in scope, attack paths), a gradient findings-over-time trend, Coverage & sources, vulnerability trends, an **ATT&CK tactic-coverage radar** (its technique chips filter the Findings tab), exposure by asset class, an **area × severity heatmap**, the RAG verdict reasons, a surface map (issue treemap + attack-path graph), a worst-first worklist, a version-confidence CVE matrix, a scan-coverage card, discovered emails, and the **Agent / NHI surface** inventory (agent/MCP hosts with per-host posture). An **"Incomplete scan"** banner appears if any stage failed, so a green rating is never mistaken for a clean bill.
- **Changes** — new/removed hosts, ports opened/closed, new/resolved findings and RAG movement vs any earlier scan.
- **Assets** — every in-scope host: status, IPs, technology & versions, TLS expiry, ports, CMDB/third-party/CDN flags, issue counts, screenshots.
- **IPs** — resolved IPs, their services, and the hosts sharing each one.
- **DNS** — every resolved record (A/AAAA, CNAME, NS/MX, TXT, CAA).
- **Attack paths** — kill chains with precondition, impact, assets, MITRE ATT&CK/ATLAS links, agent-risk tags, likelihood and remediation. Theoretical only.
- **Findings** — grouped by issue, each with structured evidence and authoritative references (now including its mapped **MITRE ATT&CK technique**); filter by technique from the overview radar; mark observation / verified / resolved / false positive (resolved and false-positive findings stay listed but leave the counts and RAG). Each finding can show an **AI risk explainer** (what / why / impact + a “Fix first” verdict, built on the curated guidance and references), and lists the **kill chains it is part of**, opening any of them inline.
- **Triage** — hosts not in your CMDB; decide what each is. Undecided = unknown (amber). Marking a host *Investigating* reveals owner / team / ticket and a message, persisted per host. Each host expands to the evidence needed to decide — IPs, reverse DNS / CNAME, hosting / ASN owner, ports, technology, TLS and its findings — with heuristic **and** local-model suggestions you can accept in one click. A **Create ticket** action opens a GitHub issue, Jira issue or ServiceNow incident from the host’s findings and links it back with an open/closed badge (CTEM Mobilize). When the badge sees the ticket close, the host’s open findings become *resolved*; if it reopens, those findings go back to their earlier status (a finding someone resolved by hand stays resolved).
- **AI** — optional local-model board narrative and technical appendix for the scan, Markdown-rendered, with Generate / Regenerate and an approve-for-report gate. A **Copy for AI** card exports a structured digest of the scan (Markdown or JSON, optional host/IP redaction and prompt preamble) for a separate internal AI security agent to correlate, enrich and reason over — **Full** hands over the observed signals (per-host assets, DNS, TLS, technologies, ports, every finding with its id and evidence, and pre-computed infrastructure correlations) so the agent forms its own hypotheses and can trace each attack-path step back to the finding behind it; **Core** is the verdict-and-summary digest. Set a model up in Settings → AI models; triage hints appear on the Triage tab.
- **Files** — read-only browser of the run folder (HTML downloads rather than opens, since tool output can be hostile).
- **Reports** — a full board-to-engineering document, plus a **redacted share-zip** (hosts/IPs → `asset-01`/`ip-07`, IPv6 and emails included, root domain hidden throughout) safe to send outside the team.

**Pulling the JSON export from a script.** Create a read-only token in Settings → Defaults → Export API tokens. It is shown once. The token can call exactly two endpoints, `GET /api/scans` and `GET /api/scans/{id}/export.json`, and nothing else: no other data, no changes and no scans. Revoke it in the same card.

```bash
TOKEN=asmx_...   # from Settings, shown once
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8443/api/scans | jq '.scans[] | {id, root_domain, status}'
curl -s -H "Authorization: Bearer $TOKEN" -o acme.json http://localhost:8443/api/scans/<scan-id>/export.json
```

**New-critical events (webhook).** Set Settings → Sources & keys → Notifications → *Events webhook* to a URL (a SIEM, SOAR or automation endpoint) and, when a scan finishes, each critical finding the target's previous scan didn't have is POSTed to it as one JSON event (every open critical, on a first scan; false positives and resolved findings never count). At most 20 events per scan; the run log says how many were held back. It is separate from the Slack-style summary webhook, and nothing is sent unless it is set. Schema, version 1:

```json
{
  "text": "*Outsider ASM* — new critical on `vpn.acme.com`: Known-exploited vulnerability for paloaltonetworks pan-os 10.2: CVE-2024-3400",
  "event": {
    "type": "finding.critical.new",
    "version": 1,
    "id": "<scan-id>:<finding-id>",
    "occurred_at": "2026-12-04T14:20:00+00:00",
    "scan": {"id": "<scan-id>", "root_domain": "acme.com"},
    "finding": {
      "id": 79, "title": "Known-exploited vulnerability for paloaltonetworks pan-os 10.2: CVE-2024-3400",
      "severity": "critical", "area": "vulns", "host": "vpn.acme.com", "hosts": ["vpn.acme.com"],
      "source_tool": "intel-cve", "cves": ["CVE-2024-3400"], "kev": true, "epss": 0.95, "cvss": 10.0,
      "exploit": "act_now", "first_seen": "2026-11-30T09:00:00+00:00"
    }
  }
}
```

`id` is stable for a finding in a scan, so a receiver can de-duplicate. `text` lets a Slack-compatible endpoint show it as-is. `occurred_at` is when the scan finished. A new field may be added within version 1; a removed or renamed one bumps `version`.

## Security

### Inbuilt protections

- **Loopback only.** Published to `127.0.0.1`; requests are rejected unless the `Host` header is `localhost`/`127.0.0.1` (blocks DNS rebinding), and cross-site `Origin`s are rejected.
- **Auth.** One-time access token → `HttpOnly`, `SameSite=Strict` session cookie; every state-changing request needs a CSRF token. Optional read-only export tokens (stored only as SHA-256 hashes, revocable) work for `GET` on the scan list and a scan's `export.json` only, and never create a session.
- **Strict CSP**, no inline script or style; React escapes all scan-derived text; reports download rather than render.
- **Secrets** are AES-256-GCM encrypted at rest (key name bound as associated data), never returned by the API, and masked out of every log line. The master key is generated on first run and kept in `secrets/master.key` with `0600` (owner-only) permissions; `secrets/` is git-ignored, so the key never enters the repo.
- **Command execution** is allowlist-gated: every argv is validated (binary, flags, numeric ranges, file paths confined to the run folder) and run without a shell. Credential brute-forcers and raw port scanners are blocked *and absent from the image*.
- **Outbound fetches** are SSRF-guarded — per-host requests and redirects are refused if the target resolves to a loopback, link-local (incl. cloud-metadata), private or reserved address.
- **Active traffic** can't run without a completed, SOC-notified authorisation record, and each active stage requires an explicit per-stage confirmation.
- **Container** runs as a non-root user with all Linux capabilities dropped and `no-new-privileges`.
- **AI generation is read-only and local.** Optional narratives, appendices and triage hints are drafted by a *local* model (Ollama / LM Studio / OpenAI-compatible); outbound calls are refused to anything but a loopback/private host, the model is never given tools or actions, prompts are masked against the secret store, and a human approves anything before it enters a report.

### Standards & frameworks

Findings and attack paths are mapped to, and deep-linked against, authoritative sources (the UI never constructs a reference URL itself):

**NVD / CVSS · CISA KEV · FIRST EPSS · CWE · OWASP Top 10 · OWASP LLM Top 10 · NIST SP 800-53 · MITRE ATT&CK · MITRE ATLAS**

### CI & quality gates

GitHub Actions runs on every push / PR to `main` (`.github/workflows/ci.yml`):

A **gate** fails the build and blocks merge; **advisory** steps run and report but don’t block.

| Job (runner) | Step | Exactly what runs | |
|---|---|---|---|
| **backend** · Python 3.12 | Tests | `python -m pytest -q` — full suite | ✅ gate |
| | Dependency audit | `pip-audit -r backend/requirements.txt` | ✅ gate |
| **frontend** · Node 20 | Typecheck | `npm run typecheck` — the app and the e2e specs | ✅ gate |
| | Unit tests | `npm test` — Vitest (demo adapter, scan cache, transforms) | ✅ gate |
| | Build | `node build.mjs` — esbuild production bundle | ✅ gate |
| | Dependency audit, shipped deps | `npm audit --omit=dev` (React only ships to the browser) | ✅ gate |
| | Dependency audit, everything | `npm audit` — the full tree, dev tooling included (vitest, esbuild, Playwright) | ✅ gate |
| **e2e** · Python 3.12 + Node 20 | Browser tests | `npm run e2e` — Playwright in Chromium against the built app and a seeded synthetic database (login, results, findings detail, Settings, Run page, export tokens), plus desktop and phone screenshots uploaded as an artifact | ✅ gate |
| **secrets** | Secret scan | `gitleaks-action@v2` over full history, config `.gitleaks.toml` | ✅ gate |

A local **gitleaks pre-commit hook** (`.githooks/pre-commit`, config in `.gitleaks.toml`) catches secrets before they're committed. See `DEV.md` for the dev loop.

## What's where

| Path | Purpose |
| --- | --- |
| `backend/asm/allowlist.py` | Every command the app runs is checked here first |
| `backend/asm/scope.py` | Domain validation and the single `in_scope()` filter |
| `backend/asm/security.py` | Access token, sessions, CSRF, Host/Origin checks, security headers |
| `backend/asm/secrets_store.py` | AES-256-GCM encrypted, write-only API keys |
| `backend/asm/discovery.py` | Passive discovery + the SSRF-guarded HTTP client |
| `backend/asm/stages.py` | The stage registry: every stage's tier, dependencies, switches, tools and folders (served at `GET /api/stages`) |
| `backend/asm/scan_run/run.py` | `run_scan()` — the parallel scheduler and whole-scan helpers |
| `backend/asm/scan_view.py` | One derived view of a scan's results: issues, tags, overview counts and links, compare-with-previous |
| `backend/asm/redaction.py` | Pseudonymises hosts, IPs and emails for the share pack, AI input, AI export and demo |
| `backend/asm/scan_run/stages/` | One module per stage body — the light-touch and extra non-invasive sources |
| `backend/asm/attackpaths.py` | Derives kill-chain attack paths (MITRE ATT&CK / ATLAS) — theoretical, sends no traffic |
| `backend/asm/evidence.py` | Maps each finding to its structured per-tool evidence |
| `backend/asm/reports.py` | Builds the Typst reports (full document and redacted share-zip) |
| `backend/asm/report_refs.py` | Canonical reference URLs (NVD/KEV/EPSS, CWE, OWASP, NIST, MITRE) |
| `backend/asm/runner.py` | Runs allowlisted commands, streams masked output, handles cancel/timeouts |
| `backend/tests/` | 225 tests: unit (allowlist, scope, crypto, SSRF, redaction) + integration (full pipeline with stubbed tools) |
| `frontend/src/` | React + TypeScript UI, bundled by esbuild; `api.ts` + `demoAdapter.ts` are the one data seam, `demo_paths.json` lists what a demo snapshot serves |
| `docker/` | Dockerfile and pinned tool versions |
| `data/` | Database, run folders, exports — created on first start (git-ignored) |
| `secrets/master.key` | Encrypts your API keys (mode 600). Back it up with `data/` or saved keys can't be decrypted |

## Running a scan

1. **New scan** — enter the domain, pick discovery sources, review and confirm the scope.
2. **Authorisation** — record who approved the test, the reference, the window, your source IP and SOC awareness. Saved with the run as audit evidence.
3. **Options** — choose stages (labelled *no traffic* / *DNS only* / *light-touch*), set ZAP/TLS limits, optionally add public IPs. The estimate updates live.
4. **Review → Start.** You can close the tab; the scan runs in the container. **Cancel** stops cleanly, **Resume** continues from the first unfinished stage, **Retry** re-runs one failed stage.
5. Run files live in `data/runs/<date>-<id>/` (scope snapshot, `authorisation.json`, per-stage logs, raw tool output).

Downstream stages loop back to pick up hosts found after the initial sweep; hosts that no longer resolve are recorded as historical rather than dropped. A container restart mid-scan marks the scan *interrupted* and it can be resumed.

## Tests

`make test` runs the backend suite (225 tests) inside the image, and `cd frontend && npm test` runs the frontend unit tests (Vitest); both gate every push in CI. `cd frontend && npm run e2e` runs the browser tests (Playwright): it builds the frontend, seeds a throwaway synthetic database under `frontend/e2e/.tmp`, serves the app on `127.0.0.1:8490` and drives it in Chromium (one-time setup: `npx playwright install chromium`; set `ASM_E2E_PYTHON` to a Python with the backend requirements, such as `backend/.venv/bin/python`). Screenshots of the main screens at desktop and phone widths land in `frontend/e2e/screenshots/`. Bare/stubbed runs and the dev loop are in [DEV.md](DEV.md).


## Roadmap

Built in milestones; **all 7 are done** — discovery & scope, authorisation, the light-touch pipeline, results, reports, and AI providers.

**M7 — AI providers (shipped).** Optional board narratives, technical appendices and triage hints, drafted from a scan’s own data. **Local providers only** (Ollama, LM Studio, or any OpenAI-compatible local server), so scan data never leaves your machine. Guardrails-first: the model only reads data and writes text — never tools or actions; outbound calls are refused to anything but a loopback/private host; keys live in the encrypted secret store and never enter a prompt; and a human approves anything before it enters a report. In the UI a one-field setup (Base URL · Model · Test) with a live model-list dropdown configures it (Advanced keeps multi-provider / per-feature), an optional toggle auto-drafts summaries after each scan, and output is surfaced in a dedicated **AI** tab, an overview teaser and inline in triage — always marked advisory. A per-finding **risk explainer** adds a plain-English what/why/impact and a prioritised action on top of the curated guidance, and a finding links back to the kill chains it belongs to. A **Copy for AI** export hands the whole scan to a separate internal AI security agent — not the verdict alone but the observed signals, per-finding evidence (with ids), the AI-agent/MCP surface and pre-computed infrastructure correlations — so that agent can correlate, enrich and form its own assumptions, with everything grounded in cited hosts and findings.

**Continuous monitoring (shipped).** Targets can be re-scanned on a cadence; each run clones the last confirmed scan into a fresh scan so diffs and trends accumulate, and a completion webhook posts the change summary. Findings carry an *act now / verify / defer* exploitability verdict, and the AI-agent / MCP surface is a first-class non-human-identity inventory with per-host posture.

**Mobilize (shipped, GitHub + Jira + ServiceNow).** Findings become tracked work: Create a ticket from a host in GitHub, Jira or ServiceNow, linked back on the triage record with a live open/closed status badge. Closing the ticket resolves the host’s open findings, and reopening it puts them back.

**Quick wins (shipped).** First-seen/age on findings and assets, an exposed-files probe (.git/.env/.svn) in the webfiles stage, and a machine-readable JSON export of a scan.

**Unified business-risk score (shipped).** Findings and assets carry a 0–100 risk score and band that fuses technical severity + exploitability, live exposure (capped so it can't dominate) and a manual business-criticality set per host in Triage (*crown jewel / standard / low*). An asset scores the max of its own exposure and its worst finding; each score explains itself in plain English. Pure scoring module, no new traffic. Every weight in it (severity, exploitability, exposure and age points, the exposure cap, the criticality multipliers) is tunable in Settings → Defaults → Risk score weights, within the documented order; tuned scores list "custom weights" in their why, and the band cut-offs stay fixed.

**Next up.** Active auth-posture probing of agent endpoints; multi-tenant hardening if it ever moves beyond single-operator self-host.

Full change history: **[CHANGELOG.md](CHANGELOG.md)**.

## Open-source tools & data sources

Outsider ASM is a thin, safety-focused orchestration layer over established open-source projects and public data sources. Full credit to their authors and maintainers.

**Built with** — [Starlette](https://www.starlette.io/) · [Uvicorn](https://www.uvicorn.org/) · [React](https://react.dev/) · [TypeScript](https://www.typescriptlang.org/) · [esbuild](https://esbuild.github.io/) · [Typst](https://typst.app/) · [cryptography](https://cryptography.io/) · [SQLite](https://www.sqlite.org/)

**Discovery & enumeration** — [BBOT](https://github.com/blacklanternsecurity/bbot) · [crt.sh](https://crt.sh/) (certificate transparency)

**Web & TLS** — [OWASP ZAP](https://www.zaproxy.org/) · [tlsx](https://github.com/projectdiscovery/tlsx) · [testssl.sh](https://github.com/drwetter/testssl.sh) · [gau](https://github.com/lc/gau) · [uro](https://github.com/s0md3v/uro) · [Wappalyzer fingerprints](https://github.com/wappalyzer/wappalyzer)

**DNS & takeover** — [dnsx](https://github.com/projectdiscovery/dnsx) · [DNSReaper](https://github.com/punk-security/dnsReaper) · [cdncheck](https://github.com/projectdiscovery/cdncheck) · [baddns](https://github.com/blacklanternsecurity/baddns)

**Email & brand** — [checkdmarc](https://github.com/domainaware/checkdmarc) · [dnstwist](https://github.com/elceef/dnstwist) · [openSquat](https://github.com/atenreiro/opensquat)

**Cloud inventory** — [cloudlist](https://github.com/projectdiscovery/cloudlist)

**Screenshots & reporting** — [gowitness](https://github.com/sensepost/gowitness) · [geckodriver](https://github.com/mozilla/geckodriver) · [Firefox](https://www.mozilla.org/firefox/) · [Typst](https://github.com/typst/typst)

**Exposure & threat intelligence** — [Shodan InternetDB](https://internetdb.shodan.io/) · [Shodan CVEDB](https://cvedb.shodan.io/) · [LeakIX](https://leakix.net/) · [Netlas](https://netlas.io/) · [urlscan.io](https://urlscan.io/) · [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [FIRST EPSS](https://www.first.org/epss/) · [NVD](https://nvd.nist.gov/) · [endoflife.date](https://endoflife.date/) · [XposedOrNot](https://xposedornot.com/) · [Have I Been Pwned](https://haveibeenpwned.com/)

**Standards & frameworks** — [MITRE ATT&CK](https://attack.mitre.org/) · [MITRE ATLAS](https://atlas.mitre.org/) · [CWE](https://cwe.mitre.org/) · [OWASP Top 10](https://owasp.org/Top10/) · [OWASP LLM Top 10](https://genai.owasp.org/) · [NIST SP 800-53](https://csf.tools/reference/nist-sp-800-53/) · [CVSS](https://www.first.org/cvss/)

**Optional sidecar** — [SpiderFoot](https://github.com/smicallef/spiderfoot)

Optional keyed datasets (bring your own API key): Censys, SecurityTrails, VirusTotal, [Chaos](https://chaos.projectdiscovery.io/), GitHub, WhoisXML.
