# Outsider ASM

**A local, single-operator external attack-surface-management app.** Point it at a domain you're authorised to test and it discovers the internet-facing estate, runs a passive / light-touch scan pipeline of best-in-class open-source tools, enriches findings with threat intelligence, models kill-chain attack paths, and produces board-to-engineering reports — all inside one Docker container on your machine, bound to loopback.

<p>
<img alt="Python" src="https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white">
<img alt="Starlette" src="https://img.shields.io/badge/Starlette-ASGI-0F172A?style=flat-square">
<img alt="SQLite" src="https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white">
<img alt="React 19" src="https://img.shields.io/badge/React_19-20232A?style=flat-square&logo=react&logoColor=61DAFB">
<img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-3178C6?style=flat-square&logo=typescript&logoColor=white">
<img alt="Docker" src="https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white">
<img alt="Typst" src="https://img.shields.io/badge/Typst-239DAD?style=flat-square&logo=typst&logoColor=white">
<img alt="gitleaks" src="https://img.shields.io/badge/gitleaks-secret_scan-DC2626?style=flat-square">
</p>

> **Version 0.10.0 · pre-1.0, ships from `main`.** What changed and when: [CHANGELOG.md](CHANGELOG.md).

Built for security teams to review **their own** infrastructure, and for consultants to run authorised pre-engagement reviews.

**Contents:** [What it does](#what-it-does) · [Demo](#demo) · [Quick start](#quick-start) · [Running a scan](#running-a-scan) · [Results](#results) · [How it works](#how-it-works) · [Integrations](#integrations) · [Tools & data sources](#tools--data-sources) · [Security](#security) · [Development](#development) · [Roadmap](#roadmap)

## What it does

- **Discovers** your external footprint passively — subdomains, related domains, DNS, certificates, cloud assets — before touching a single target server.
- **Scans light-touch by default** — one front-page request per host, TLS and DNS posture, email/brand spoofing exposure, technology versions. Anything that sends attack traffic (port scanning, ZAP active, vuln probes, the agent/MCP probe) is **off by default, authorisation-gated, and confirmed per stage**.
- **Enriches** every finding with authoritative intel: CISA KEV, FIRST EPSS, NVD/CVSS, CWE, OWASP, NIST SP 800-53, plus breach exposure and end-of-life version currency.
- **Models attack paths** as kill chains (MITRE ATT&CK / ATLAS), including the AI-agent / MCP surface — theoretically, reasoning over collected exposure without sending traffic.
- **Tracks work across scans** — triage, linked tickets, verified findings and false positives carry to the next scan, a resolved finding that comes back is flagged as a regression, and a closed ticket resolves its findings automatically.
- **Reports** with a RAG verdict, a surface map, trend-vs-last-scan, and a redacted share pack safe to hand to a vendor, insurer or the board.

## Demo

> 🔗 **[Live demo](https://high5ive-64.github.io/asm-console/)** — the full results UI, with the same Rail sidebar as the app, over five invented companies (`acme.com`, `brightlane.example`, `kestrel-health.example`, `quarry-bank.example`, `lumen-logistics.example`), each with its own scan history: one improving, one worsening, one steady and green, one with a regression. Pick a company on the Scans page, then use the sidebar's sections; Settings → Appearance works too. No backend, nothing real.

The demo is the real results experience — RAG verdict, surface map, attack paths, technologies and versions, CVE and MITRE ATT&CK/ATLAS mappings, findings with evidence, business-risk scores, regressions and change history. Nothing in it comes from a real scan: hosts use documentation IP ranges and reserved `.example` lookalike domains, while CVE ids, KEV status and standards references are real so the mappings stay clickable. EPSS and CVSS values are illustrative. It is a point-in-time export, so report generation and raw-evidence files are disabled. Only each company's latest scan can be opened; its earlier scans appear in the Scans list and in the trend and Change views. The in-app **Demo** tab (`/demo`) shows acme.com, so you can show the tool without exposing a live scan.

![Outsider ASM surface map — exposed hosts wired to the attack paths they enable](screenshots/surface-map.jpg)

Maintainers: refreshing the demo snapshot is covered in [DEV.md](DEV.md#github-pages-demo).

## Quick start

Requirements: Docker Desktop (or OrbStack) on macOS, plus about 6 GB of free RAM for scans.

```bash
cp Makefile.dist Makefile   # one-time
make build      # first build takes a while: ZAP, Firefox, Java, BBOT and its module dependencies
make up         # starts on http://localhost:8443 and prints the access token on first start
```

Open <http://localhost:8443> and paste the token. Lost it? `make token` issues a new one (and signs out all sessions).

| Command | Does |
|---|---|
| `make logs` / `make down` | Tail the logs / stop the app |
| `make test` | Backend tests |
| `make versions` | Tool versions inside the image |
| `make smoke` | Check every tool runs |
| `make shell` | Shell into the container |

**Linux Docker host:** the container runs as uid 10001 and Linux keeps the host's owner on the mounted `data/` and `secrets/` folders, so give them to that user before the first `make up` or `make smoke`:

```bash
mkdir -p data secrets && chmod 700 secrets && sudo chown 10001:10001 data secrets
```

After that, reading or backing up those folders on the host needs `sudo`. Docker Desktop on macOS needs none of this.

Back up `secrets/master.key` together with `data/`: without the key, saved API keys can't be decrypted.

## Running a scan

1. **New scan** — enter the root domain and pick discovery sources. Candidates are grouped (*resolves* / *third-party* / *no-DNS* / *wildcard*); review and confirm the scope.
2. **Authorisation** — record who approved the test, the reference, the window, your source IP and SOC awareness. It is saved with the run as audit evidence, and active stages can't run without it.
3. **Options** — choose stages, grouped by the traffic they send ([traffic tiers](#traffic-tiers)) with active ones last, set ZAP/TLS limits, optionally add public IPs. The time estimate updates live.
4. **Review → Start.** You can close the tab; the scan runs in the container. You confirm all active traffic before the scan starts. The agent probe, data-service check and leaked-secrets stages also pause at a checkpoint and ask you to **Confirm and start** or **Skip this stage** before they send anything; ZAP pauses so you can choose its hosts.
5. **Control it.** **Cancel** stops cleanly, **Resume** continues from the first unfinished stage, **Retry** re-runs one failed stage. Running a finished scan's stages again asks you to click twice. A container restart mid-scan marks the scan *interrupted*, and it can be resumed.
6. **Review it.** The Run step of a finished scan (under **Scan setup**) starts with **Ready to review**, then lists the stages that failed, finished with gaps or didn't run, why, and what that means for the results. The other finished stages are folded below.

Run files live in `data/runs/<date>-<id>/`: the scope snapshot, `authorisation.json`, per-stage logs and raw tool output.

To scan a target again now, press **Re-run scan** on the Overview, then press it again to confirm: it starts a new scan with the same scope plus your **New hosts** choices, and leaves active stages out. The schedule's **Run now** also asks for a second click; it uses the schedule's own scope plus your **New hosts** choices. To keep watching a target, give it a re-scan cadence: each run clones the last confirmed scan into a fresh one, so changes and trends accumulate. A new stage that is on by default and sends nothing to your hosts joins these runs by itself; any other waits until you run it on the scan the schedule was made from. To drop one that was added, schedule a new scan with it unticked. A stage you turned off stays off, and the Overview and the scan's log name what was added. Each run also looks again for hosts under your approved root domains, in public sources and DNS only. A new one goes on a **New hosts** list on the Overview: it isn't added to any scan until you choose **Add to scans** (a scan you set up after that keeps its own scope), and **Leave out** excludes it and every name under it. (As before, a scan can visit an in-scope name it comes across by itself, such as one in a certificate; leaving that name out stops this from the next run.) A scan already set up keeps its own scope. An added host doesn't join a run whose scope was set up after you added it or already excludes it. Excluding the host in another scan later counts as leaving it out. If you add a host again after leaving it out, names under it that a run already left out stay out.

## Results

A finished scan opens on **thirteen tabs**, grouped into five sections (Overview / Inventory / Risk / Work / Outputs; a finding's own page sits under Work) beside a RAG-aware target sidebar. In the default **Rail** layout (or **Sidebar** / **Chapters**) the sidebar also splits the Overview into five sections (Posture, Exposure, Threats, Change, Hygiene), with Scans, Settings and a quick Theme control at its bottom. On a phone the sidebar closes to a **Menu** button. A scan's header says how long ago it ran; **Delete scan** is under its **More** menu, and on a phone so are **Export report** and **Schedule**. **Settings → Appearance** chooses the layout (Rail, Sidebar, Chapters, Original) and the colour (Classic, Emerald, Violet, Amber, each in light and dark), and can install more themes from a file, pasted text or an https address (a theme is a small JSON file of colours, never code; format in REFERENCE.md). The Overview's top cards chart their figures (a posture gauge, a severity ring, a live-hosts ring, an attack-path bar and a findings sparkline). A **command palette (⌘K)** jumps to any page or scan; a light/dark toggle and a **design picker** (Amber by default, or Classic, Emerald, Violet) live in the sidebar; each has a light and a dark version (Classic can also follow your system; the other three start dark), and your choice is remembered per browser. Search and filters on Assets, Findings and Host decisions live in the URL, so a filtered view can be bookmarked or shared.

![Overview — the RAG verdict, a change-since-last-scan summary, metric cards and the surface map](screenshots/overview.jpg)

| Tab | What it holds |
|---|---|
| **Overview** | Opens with a short briefing: the RAG verdict and [why](#the-rag-verdict), the three things to start with, what came back, is new, changed severity or was fixed since the last scan, and what the scan couldn't see, including how many checks were turned off or skipped. Each number links to where it comes from. A green rating reads "Green, but not everything was checked" when anything was left out. KPI boxes (security posture, findings, assets in scope, attack paths; an arrow means the number of findings or hosts changed since the previous scan, and the text says how; a different earlier rating is named, not called better or worse, because the two scans may not have checked the same things), a worst-first list that carries on from the briefing's three, and 16 counts folded under **At a glance**. The rest follows in the same order in every layout. **Exposure:** open services, exposure by asset class, an area × severity heatmap whose numbers open those findings, the surface map (a treemap of where risk concentrates, an attack graph of how it chains, and every attack path drawn as a chain from the internet to the impact), and the agent / MCP (non-human identity) inventory. **Threats:** a version-confidence CVE matrix with the CVEs listed under it, and an ATT&CK tactic-coverage radar. **Change:** what is new, came back, was resolved or wasn't checked, and findings over time by severity, with the same numbers as one line behind a fold. **Hygiene:** new hosts to decide on, one card for what the scan saw and what it couldn't (each source, with the reason for anything not collected: no key, turned off, or a scan stage's BBOT module that didn't load; the checks that failed or didn't run, and what each one does), email security, sign-in pages, the third parties your sites and domains rely on, the Microsoft tenant behind your domains, discovered emails and technologies. A scan-window selector re-ranges the trend charts. An *Incomplete scan* banner appears if any stage failed, so a green rating is never mistaken for a clean bill. |
| **AI** | Optional local-model board narrative and technical appendix, with an approve-for-report gate, plus **Copy for AI** (see [Integrations](#integrations)). Says so when no model is set up. |
| **Changes** | Against any earlier scan: new and removed hosts, **new public IP addresses** of yours (not a CDN's or third party's), **certificates issued** that it hadn't seen, with any issuer not used before for that domain marked, ports opened and closed with management ports such as RDP and SSH named (ports a skipped stage or broken-off BBOT pass couldn't confirm are listed as not checked), new and resolved findings, **regressions** in their own section at the top, then earlier findings this scan **didn't check** because their stage was skipped or didn't finish, or their BBOT pass broke off, failed or never reached their host, or their address looked like a shared platform this time (each says why; they are neither fixed nor confirmed, stay listed until a scan looks for them, someone dismisses them or excludes their host, or, for a medium or lower web or TLS finding, the host is gone, and Overview and Findings link here), DNS drift and RAG movement. Lists with nothing in them share one line at the end, except those this scan is known not to have fully checked. Resolved findings are split into **with a ticket**, **by hand** and **with no ticket**, and, when comparing into the latest scan, one whose ticket can now be closed says so. |
| **Assets** | Every in-scope host: status, IPs, technologies and versions (a chip is coloured by the CVE that matched it), TLS expiry, ports, CMDB / third-party / CDN flags, issue counts, risk score, and a screenshot column when any were taken. Select a host for its facts, evidence, findings and status in one drawer. |
| **IPs** | Resolved IPs, their services, the hosts sharing each one and the open findings on those hosts. Sortable by address, host count, open findings or netblock. |
| **DNS** | Every resolved record (A/AAAA, CNAME, NS/MX, TXT, CAA), sortable by host, type or value. A record an open finding is about (a possible takeover, an SPF problem, a private address) is marked and links to it; no mark doesn't mean a record is safe. |
| **Dashboard** (Risk) | Why the rating is what it is: its rules and what would change it, where the score comes from, whether there is a clear attack path, crown jewels at risk, findings past their SLA and regressions. The explanations start folded, and a short list says what the page can't tell you. The Security posture card opens it. |
| **Attack paths** | Kill chains with precondition, impact, assets, MITRE ATT&CK/ATLAS links, agent-risk tags, and likelihood. Each says how to break it, links the finding behind it if there is one, and names who has the hosts it starts from. Theoretical only. |
| **Findings** (Work) | Grouped by issue; each opens on its own page with a **Detail** tab (four questions in order: is it real here, how bad is it, how would an attacker use it, how do I fix it, beside an urgency card with a verdict and the four lights real, reachable, exploited and valuable; CVSS, EPSS, KEV and each CVE's affected versions and fix; MITRE ATT&CK techniques with their tactic and whether the path is observed or theoretical; remediation and AI fix steps, evidence, references) and a **Triage** tab (an Actions required list saying what to do, who does it and when, then the lifecycle rail, owner, ticket, SLA and each host's decisions). See [Findings and triage](#findings-and-triage). |
| **Dashboard** (Work) | Where Work opens: what is overdue or due soon, hosts with no owner, the bottleneck step, SLA health per priority, the five hosts to do next and workload by owner. Each number opens the list it counts. It ends with a handover note to copy. See [Work → Dashboard](#seeing-it-at-a-glance). |
| **Host decisions** (Work) | Every host in scope: whose it is, how critical it is and who owns it, with the evidence needed to decide. A decision applies to all the host's findings but doesn't close any of them. When the next scan completes, it carries over if that scan found the host again. Work dashboard tiles open it already filtered, its address is still `?tab=triage`, and each finding's Triage tab carries the same per-host controls. See [Findings and triage](#findings-and-triage). |
| **Files** | Read-only browser of the run folder. Each folder names the checks that write to it. HTML downloads rather than opens, since tool output can be hostile. |
| **Reports** | Pick by who will read it. For your team, the full document with real host names; for someone outside (a vendor, insurer or the board), a **redacted share-zip** (hosts, IPs and emails become `asset-01` / `ip-07` / `email-01`, the root domain hidden everywhere including the file name) safe to send outside the team. Both end with queries for hunting ARTEX activity in your own logs, which the app never runs itself. |

![Attack paths — kill chains grouped by type, with AI-agent threat tags, likelihood and MITRE mapping](screenshots/attack-paths.jpg)

### Findings and triage

- **Status.** Mark a finding observation, verified, resolved or false positive. Resolved and false-positive findings stay listed but leave the counts and the RAG verdict. The status filter also splits open findings by whether a ticket covers them, and resolved ones by ticket or by hand.
- **A false positive needs a reason.** Choose one of six: the fix is already in; wrong product, version or date; belongs to someone else; expected and harmless; the flawed part is off or blocked; something else. *Something else* needs a note, and so does any top-priority finding (one with a score floor, such as a known-exploited CVE). When you mark a whole issue, its top-priority findings are left out for you to decide one at a time. The reason shows on the finding page and in the Findings list; reports leave false positives out. Findings marked before this say "No reason recorded".
- **Per-host resolve.** A finding that covers several hosts tracks each one: "2 of 3 hosts resolved", with *Mark resolved* per host in the detail view. A host it is resolved on stops counting it towards its score, priority and clock. The issue's own risk follows the hosts still open. So do an issue's host list and count, and the hosts named in Top risks, the CVE register, ticket drafts and AI prompts. The finding resolves when its last host does. A resolved or false-positive finding shows its own hosts, and is scored on its own, not with the others still open in its issue. Like any closed finding, it gets no score floor.
- **Try the new Work screens** (Settings → Appearance; off by default, still being tested). Findings then opens on *Needs you*: what can't wait, each with the reason. *Plan*, *With owners*, *Check the fix*, *Not checked* and *Dismissed* hold the rest, and *Everything* is the usual list. Group by fix, host or owner. When nothing needs you, it says what the scan didn't look at. A finding's page gets one place to decide: *Real*, *False positive*, *Not ours* or *Send to owner*. Each says what it will do before you save, and what can't be undone. *Undo* puts back the earlier status, reason and note, unless someone has changed the finding since; it goes when you leave or reload the scan. If two people save at the same moment, one change can still be lost (#568). On a screen 1200 px wide or more, a reading pane beside the list shows the current finding and its decision. Keys: *j* and *k* move, *Enter* opens, *x* selects, *r* *f* *n* *e* show a choice without saving it, *u* undoes at once, *?* lists them. Turn them off in that list or in Settings. Select several findings to mark them real or false positive together; top-priority ones are left out, each with a link to decide it alone. In Host decisions, and from a host's name in Findings, *Decide…* opens one window for a host: whose it is, how critical, who owns it, a note and its ticket. It says what each answer will do before you save, and **Undo** takes back the last save in this scan while the window is open (not a ticket). The choice is saved in your browser.
- **Regressions.** A finding that was resolved in the target's previous scan and is found again opens with a red *Regression* flag, a filter chip and an amber overview reason. False positives carry over with their reason and note instead.
- **Verified carries over.** A finding you mark verified stays verified in later scans, with its note and date. A CVE finding opens again when a scan reads a different version of the software (for a CVE matched by address, of any software seen there), so someone checks it again. So does one that names another CVE, or turns up at an added address. A scan that reads no version changes nothing.
- **Risk score.** Findings and assets carry a 0–100 business-risk score and band that fuses severity, exploitability (*act now / verify / defer*), live exposure and the host's business criticality (*crown jewel / standard / low*, set in Host decisions). Each score explains itself in plain English; the weights are tunable in Settings → Defaults → Risk score weights.
- **AI risk explainer.** Optionally, each finding shows what / why / impact and a "Fix first" verdict built on the curated guidance.
- **Host decisions.** Each host expands to its IPs, reverse DNS / CNAME, hosting / ASN owner, ports, technology, TLS and findings, with heuristic and local-model suggestions you can accept in one click. Undecided hosts count as unknown (amber). *Investigating* reveals owner, team, ticket and a message. Tables sort by any column header.
- **Work opens on a dashboard.** Overdue, due soon, no owner, the bottleneck step, SLA health per priority, what to do next and workload by owner, each tile opening Host decisions already filtered.
- **Work follows the order of work.** Identify, find the owner, escalate, wait on the owner: each host shows its step, a P1 to P4 priority, an SLA clock and a pre-filled brief with the actions the owner must take. See [From finding to fix](#from-finding-to-fix).
- **By fix.** **By host | By fix** on Work → Host decisions groups the queue by the fix that closes it (one change, many hosts and owners), most urgent first.
- **See where a finding is in the pipeline.** Every finding row and drawer shows its hosts' stages, owners and tickets as chips, and the drawer adds a lifecycle rail with one next action per host.
- **Closed tickets are checked by the next scan:** a host reads Verified or Reopened, and the overview keeps new-versus-fixed counts for the last four scans.
- **Tickets.** **Create ticket** opens a panel that previews a GitHub issue, Jira issue or ServiceNow incident for the host. The ticket carries a **Description** (exposure, and each open finding with its risk score, CVEs with KEV, EPSS and CVSS, version confidence, ATT&CK techniques and evidence), **Triage** (owner, team, criticality, the ATT&CK kill chain, the attack paths through the host and the hosts sharing its servers) and **Remediation** (the built-in fix for each finding, highest risk first, with NVD, KEV, CWE, OWASP and NIST references). You can edit any section (and reset it), add notes and links, and on Remediation ask a configured AI model for extra steps, marked advisory; **Create** sends exactly what the panel shows. GitHub gets Markdown, Jira the same structure in its own format, ServiceNow plain text. Once linked, **Manage ticket** opens the same panel to post a comment (a work note on ServiceNow; the description is never rewritten, so edits made in the tool are kept) or to close, reopen or mark the ticket in progress in the tool. The token needs write access for this: GitHub issues read and write, Jira edit, comment and transition, ServiceNow incident write. When the ticket closes, from here or in the tool, the host's open findings resolve; if it reopens, they go back to their earlier status. A background poller re-checks linked tickets every 15 minutes, so nobody needs to open Host decisions for this to happen.
- **Carried forward.** When a scan completes, it inherits the previous scan's triage, criticality and linked tickets for every host it found again. Anything already decided on the new scan wins.
- **From your CMDB.** A ServiceNow CMDB sync fills owner, team and criticality where a host has none, and never replaces what someone set. Hosts not yet under investigation show what's known about them on their row.
- **Triage steps and what the asset links to.** A finding's **Triage** tab walks each affected host through four steps (is it ours, how critical, who owns it, escalate), with the next one recommended at the top. Every step offers what the scan suggests first, with its evidence, then the other choices, then your own; a choice saves on click, and **Apply my choices to all hosts** saves it for every host of the finding. The owner's actions are a checklist you can untick or add to, and the ticket carries exactly what is ticked. Below the steps, **What this asset is** and **What it links to** show upstream and downstream, each line tagged **fact** (DNS, ASN, TLS), **shared** (shares a server or certificate), **web** (a page mentions it) or **declared** (you or ServiceNow said so). A scan sees an estate from outside and can't tell which application calls which, so only declared lines are confirmed dependencies: add **Depends on** / **Used by** on the page, import a CSV (host, relation, target, note), or **Sync from ServiceNow** to read `cmdb_rel_ci` (read-only). Web references are host names found on each live host's front page (scripts, styles, forms, frames, redirects); the pages behind them are never fetched.

![Findings — issues grouped by severity and area, each tracing back to the tool and evidence that produced it](screenshots/findings.jpg)

## From finding to fix

The same facts drive every screen, so the list, the brief, the ticket and the message you copy always agree. Nothing here is a black box: each number comes with its reasons.

### How risk is worked out

Every finding gets a **0–100 business-risk score**, built from four things:

| Part | How it counts (defaults) |
|---|---|
| Severity | critical 40, high 30, medium 18, low 8, info 2 |
| Exploitability | *act now* +30, *verify* +12, *defer* +0. A CVE that is on the KEV list, or likely to be exploited (EPSS), is *act now* when it is KEV-listed or CVSS 7+, and *verify* otherwise; a CVE with no such threat is *defer*. A finding with no CVE adds nothing. The CVSS score is a v3 score (NVD's own first), else a v2 score (NVD's own first), else the v4 score |
| Exposure | takeover-prone +10, risky open port +8, agent/MCP surface +6, live on the internet +5, no TLS +4 (capped at 22) |
| Age | +5 once the finding has been open 30 days |

That total is then multiplied by the host's **criticality**: crown jewel × 1.3, standard × 1.0, low × 0.6 (set in Host decisions, or filled from your CMDB). The score is capped at 100 and read as a band: **critical** 70 and up, **high** 45–69, **medium** 25–44, **low** below 25.

**Floors** come last, so no weight or criticality tag can rank these cases lower ([#257](https://github.com/high5ive-64/asm-console/issues/257)):

| Floor | Finding |
|---|---|
| **70, critical** | a CISA KEV CVE whose version was fingerprinted on the host; a confirmed subdomain takeover (dnsReaper *confirmed*, or baddns *CONFIRMED*); a `.env`, `.git` or `.svn` file served publicly; a leaked secret in a public repository that its issuer confirmed is live; a data service that answered without a login; an Azure deployment site (Kudu) with basic sign-in |
| **45, high** | a KEV CVE known only from a service banner (version not confirmed); a key or a Cognito identity pool in a site's public code (not tested); an admin site with basic sign-in; an IP address on a published attacker list; a takeover that is not confirmed; a database or Docker API port open to the internet (Redis, Elasticsearch, MongoDB, Memcached, Docker; authentication is not checked) |

The floor is the first reason listed. A KEV CVE whose fingerprinted version is outside every affected range is not raised as a KEV finding; it joins the low-likelihood CVE list ([#258](https://github.com/high5ive-64/asm-console/issues/258)). Settings refuse weights that would let a critical finding on a live host score below medium ([#263](https://github.com/high5ive-64/asm-console/issues/263)). The intel stage records when KEV and EPSS were fetched (`kev_fetched`, `epss_fetched` in its summary). A stale KEV cache is reported with its real age, CVEs whose EPSS lookup failed are listed as *low* ("EPSS unavailable") rather than as low exploit likelihood, and the stage fails if KEV was never fetched ([#262](https://github.com/high5ive-64/asm-console/issues/262)). A CVE that could not be looked up again is listed as not checked, not resolved: an InternetDB or Shodan lookup that failed or was past its limit, an earlier *likely-exploited* CVE while EPSS is down, and a product whose CVE list came back full at 200 entries ([#498](https://github.com/high5ive-64/asm-console/issues/498), [#499](https://github.com/high5ive-64/asm-console/issues/499)). These stay not checked for as long as the cause lasts: the IP is past the Shodan limit, Shodan rejects the key, or the product's list stays full.

A host scores at least as high as its worst finding, with a floor from its own exposure × criticality. Every score lists its reasons ("high severity, act-now exploitability, risky open port, crown-jewel asset"), and every weight can be tuned in Settings. The bands stay fixed, so a band means the same thing on every install. The separate red / amber / green verdict is rule-based, see [the RAG verdict](#the-rag-verdict).

Open **Risk → Dashboard** (the Security posture card on the Overview links there) to see the score checked rather than trusted: the rules that set the rating and what closing them would change, the findings and assets with the highest scores and their reasons, whether there is a clear attack path, which crown jewels have open issues or sit next to a risky host, and which findings are past their SLA or have come back. Sensitive data shows as "not collected", because the app records no personal-data signal yet (#219).

### How priority and the SLA clock work

Work turns a host's risk into something a person can act on:

1. **Priority** is the host's risk band: critical = **P1**, high = **P2**, medium = **P3**, low = **P4**. Then it is adjusted by what we know:
   - a host connected to a crown jewel (it shares its server, or sits on an attack path with it) moves **up one band**; a crown jewel itself keeps its band and says so;
   - a host **nobody owns** whose name suggests a partner portal, staff app, mobile backend or legacy service moves **up one band** when its open issues already make it medium or high. Attackers favour these because nobody is watching them. It counts as unowned with no owner, no team and no CMDB record; setting any of them ends the lift. A host moves up one band at most, and its score doesn't change;
   - a host nobody has identified yet is never below **P3**, so an unknown host isn't buried;
   - a host with no open issues is **P4**; a host marked *not ours* leaves the queue; *shouldn't exist* becomes a decommission, not a patch.
2. **The SLA clock** gives each priority a target: P1 7 days, P2 14, P3 30, P4 90 (change them under Settings → Defaults → Work priority SLA). It starts on the **earliest date any of the host's open findings was first seen on that host**, not when someone opened the ticket, and shows "3 d left of 7" or "overdue 47 d" with a due date. It is the only SLA ([#264](https://github.com/high5ive-64/asm-console/issues/264)): a finding is overdue when a host it is still open on is. The clock is kept per host, so:
   - resolving the host's oldest finding doesn't restart it; it stops only when nothing is open on the host;
   - a host that joins an old finding starts from the day it joined, not already overdue;
   - a raised priority can only bring the due date forward (P3 on day 20 raised to P1 is due in 7 days, not overdue at once; an overdue host stays overdue), and a lowered one gets the longer target from the date the clock first started, so a raise that is later undone gains no time, and never an earlier due date than it had;
   - a finding keeps its first-seen date and false-positive verdict across scans when only its title count, its host order or the CVEs in a roll-up change ([#265](https://github.com/high5ive-64/asm-console/issues/265)); a renamed host or a changed IP still counts as a new finding.
3. The Host decisions list sorts by priority, then by least time left, then by most issues.

Every priority shows why it is what it is, under the host in the queue and again in the brief, so an analyst can check the call instead of trusting it.

### The ticket journey

Work is a short, fixed order, and each host shows the step it is at and the next thing to do:

1. **Identify** — is it ours? The row shows the evidence (what it resolves to, certificate, ports, who found it, whether it is in the CMDB). Choose an asset status: ours, not ours, shouldn't exist or investigating. *Not ours* closes it out.
2. **Find the owner** — who runs it? Set an owner and team, or take a suggestion: hosts that share a server or domain and already have an owner are offered as one-click options. Suggestions are never applied for you.
3. **Escalate** — the brief is pre-filled with everything the owner needs: risk and band, exploitability (KEV, EPSS, act now), the kill chain and attack paths through the host, whether it is a crown jewel or connected to one, when it was first seen and the due date, and **the actions we expect from the owner**: one line per distinct fix, ending with "Reply by *date*". **Create ticket** sends exactly that to GitHub, Jira or ServiceNow, or **Copy as message** gives the same text for chat or email.
4. **Waiting on the owner** — once a ticket is linked the host waits. Closing the ticket (here or in the tool) resolves its findings; reopening it, unlinking it or linking another one brings them back (a new ticket that is also closed resolves them again at the next check), and a poller re-checks linked tickets every 15 minutes, including the ticket of a host that has since disappeared until it is closed.
5. **Verified** — a closed ticket is not taken on trust. After the next scan the host reads **Verified** if none of the findings the ticket covered is still open, or **Reopened** if one is. The finding drawer's rail shows the same steps (Found, Identified, Owner, Escalate, Ticket, Fixed, Verified): Verified is done once every open host is verified, and the step reads **Reopened** in red when any host is.

Nothing is locked: an unidentified host still opens with **Brief anyway**.

### Seeing it at a glance

- **Work → Dashboard** is where Work opens: what is overdue or due in three days, which hosts have no owner, which step is the bottleneck, SLA health per priority, the five hosts to do next and workload by owner. Each number opens the list it counts. It is counted in the browser from the Host decisions list, so it agrees with the queue.
- **Hand over this shift**, at the end of that dashboard, is a plain-text note to copy: the scan's date and age, the rating and why, hosts that still need a decision or an owner, what is late and who has it, what came back or is new, and what the scan didn't check. Long lists show five and say how many more. It leaves out evidence and your notes, but it holds real host names, owners and tickets, so be careful where you paste it. It doesn't say who decided what, because the app has no user accounts.
- **Work → Host decisions** has two lenses. **By host** is the queue above. **By fix** groups it by the change that closes things ("Close Redis 6379 to the internet": 3 findings, 3 hosts, 2 owners), with the owners and their hosts underneath, because engineers fix things, not hosts.
- **Findings, Inventory and the Overview worklist** show each finding's hosts as small step, owner and ticket chips, so you can tell what is stuck without leaving the list. A finding's drawer adds the lifecycle rail and one next action per host, named for the step it is at.

The Work dashboard also has a **New versus fixed, last four scans** tile, drawn from the new and fixed counts the overview keeps for each scan.

### What this saves each team

**For the security team**
- One ordered queue instead of a pile of findings, with a reason for every rank.
- The ticket is written for you: no copying CVEs, evidence and references between tools.
- The SLA clock turns "is this late?" into a number, and the screens show what is stuck at identify or owner, not just what is open.
- Triage, criticality and tickets carry forward to the next scan, so a regression is recognised rather than rediscovered.

**For the engineering team we escalate to**
- One ticket per host with the facts to decide: what is exposed, how it can be exploited and how bad it is.
- A short list of the actions expected, in plain words, each naming the findings it closes, with the date to reply by.
- The recommended fix comes from curated guidance with NVD, KEV, CWE, OWASP and NIST references, and any AI-suggested steps are marked advisory.
- Only hosts that are really theirs reach them: unidentified and not-ours hosts are sorted out first, and the owner is chosen before anything is sent.

## How it works

A scan is a staged pipeline with four jobs: **discover** the external estate, **collect** evidence with passive/light-touch probes, **correlate** everything into one entity graph, and **present** a prioritised verdict with attack paths and reports. Each scan is a self-contained, re-runnable snapshot; re-running produces a fresh snapshot you can diff against the last.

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

**Discover and confirm scope.** From a single root domain, passive discovery (BBOT passive modules, certificate-transparency logs, DNS, and optional keyed datasets) enumerates subdomains, related domains and cloud names **before a single target server is touched**. A single `in_scope()` filter then gates every later stage.

### Traffic tiers

Every stage carries a traffic tier, so you always know what it sends:

- **no traffic** — API lookups or fully offline (Shodan InternetDB, KEV/EPSS, breach feeds, cdncheck).
- **DNS only** — resolver queries (DNS snapshot, new hosts, lookalikes). Two of these stages send a little more: the takeover stage also fetches web pages from hosts whose DNS looks open to takeover, and its deep check (on by default) sends a few more to live hosts, and the email stage reads each domain's published MTA-STS policy and BIMI logo files, and connects to mail servers if you turn on its STARTTLS test.
- **light-touch** — ordinary web requests, roughly one front-page fetch per host (liveness, tech fingerprint, TLS, ZAP passive); the opt-in `api_docs` asks for up to seven, the opt-in `admin_pages` for up to eight, `webfiles` and the opt-in `js_keys` for up to eleven.
- **active** — off by default, authorisation-gated and confirmed before it runs.

### The stages

A dependency graph (`STAGE_DEPS` in `backend/asm/stages.py`) lets **up to five stages run in parallel**, each starting as soon as the stages it depends on have finished.

| Group | Stages (tier) | What it collects |
|---|---|---|
| **Liveness & fingerprint** | `bbot_light` (light) · `tech` (light) · `screenshots` (light) | Before the first request, each run looks your hosts up in DNS again; one that is now on someone else's servers gets only the DNS and takeover checks a third party's host gets (root domains stay as they are), and what was found there before keeps its dates and verdicts for when it comes back. Which hosts are live, their technologies and **versions**, and a headless screenshot of each web host. `tech` also lists the hosts whose front page asks people to sign in (a card on the Overview), naming common VPN and remote access products; it uses the page it already fetched, tries no sign-in, and can't tell whether MFA is required. `bbot_light` also looks up the Microsoft tenant behind each registered root domain: it asks azmap.dev and Microsoft (including whether two standard account names exist; no password is sent) and requests one file from `mta-sts.<domain>`, so it skips a domain whose `mta-sts` host is out of scope, excluded, DNS-only, private, on someone else's servers or can't be looked up. A root that is a subdomain, or a public suffix such as `vic.gov.au`, or sits under a country suffix the app doesn't know, is skipped too. A web address that answers with an HTTP redirect gets no screenshot. The screenshot browser is otherwise an ordinary visitor: it loads what a page asks for, from any public host, excluded ones included, and follows a redirect made by script. In the Docker image it can't reach private or loopback addresses, or the usual cloud addresses (`169.254.169.254` and Azure's `168.63.129.16`). |
| **DNS & certificates** | `dns` (DNS) · `cdn` (none) · `takeover` (DNS and a few web requests) · `tls` / `tls_deep` (light) | Full record snapshot; cdncheck classifies each IP as *yours* vs a CDN/cloud edge; 50+ takeover signatures; certificate and protocol posture. |
| **Web hygiene** | `zap` (light) · `webfiles` (light) | ZAP spiders live hosts with **passive rules only**; its browser crawl is kept to the host being crawled, except for any address ending in `.js` or `.css`, which a page can load from any public host, excluded ones included. In the Docker image, nothing ZAP or its browser requests can reach a private, loopback or cloud metadata address, so ZAP does not crawl a host that has only a private one; earlier findings there show as not checked. `webfiles` fetches robots.txt and security.txt, and asks for a short list of files that shouldn't be public: `.env`, `.git`, `.svn`, `.aws/credentials`, `.npmrc`, `wp-config.php.bak` and Apache's `/server-status`. That is up to 11 ordinary requests per host. A credential file is reported only if it holds a real-looking value, which is never stored or tested, and scores at least 70. It never follows a redirect out of your scope or to an excluded or DNS-only host, and re-running it closes a leak only if the address that served the file was asked for it again and answered without it, even if the host has since moved to `https`. |
| **Admin pages** | `admin_pages` (light, **opt-in**) | Looks for sign-in pages that administer something and shouldn't be on the internet: VMware ESXi, Proxmox, XCP-ng, Nutanix, Veeam, Rubrik, FortiOS, F5 BIG-IP, Sophos, pfSense, OPNsense, MikroTik, UniFi, Windows certificate enrolment (AD CS) and Azure deployment sites (Kudu). Up to 8 ordinary GETs to each of up to 150 live in-scope hosts, plus any redirects on the same host; hosts whose DNS points at a third-party provider are left out. It never tries to sign in and keeps no page content. A match is `probable`; Kudu with basic sign-in scores at least 70, another admin site with basic sign-in at least 45. A host whose DNS points at Azure App Service gets an info note to check its deployment site; that comes from DNS alone and sends nothing. A page behind a certificate that doesn't verify is still read, and its finding says to check that the server is yours. |
| **API & sign-in documents** | `api_docs` (light, **opt-in**) | Looks for documents that tell a stranger how your APIs and single sign-on work: OpenAPI or Swagger descriptions, a GraphQL endpoint or query console, and SAML metadata. Up to 7 ordinary GETs to fixed paths on each of up to 150 live in-scope hosts, plus redirects on the same host; hosts on a third party's servers are left out. It calls no API, sends no GraphQL query, never tries to sign in and keeps no document: a finding has counts and settings only, such as how many operations the description says need no sign-in. An API description, a query console and a SAML service that doesn't ask for signed assertions are **low**; the rest is **info**. An API under another path, or a description in YAML, is not found. |
| **Keys in your sites' JavaScript** | `js_keys` (light, **opt-in**) | Reads each live site's front page and up to 10 scripts it loads from the same address (scheme, host and port), and looks for keys that any visitor could copy: 21 kinds, from AWS, Azure storage, GitHub, GitLab, npm, Stripe, Slack, SendGrid, Shopify, DigitalOcean, Databricks and AI providers (Anthropic, OpenAI, xAI, Groq, OpenRouter, Hugging Face, Replicate), and private keys. Up to 11 ordinary GETs to each of up to 150 live in-scope hosts, plus redirects on the same host; hosts on a third party's servers are left out. **No key is tested and no value is stored**: a finding is **high** and `unconfirmed`, scores at least 45, and gives the file, four characters, the length and the start of the key's SHA-256. Each key is its own finding, up to 25 per host, so a storage token the site makes afresh for each visitor shows as new on every scan. Amazon Cognito identity pools are reported too (at least 45, because a pool that allows guests gives out cloud credentials); Cognito user pool and Entra tenant IDs are info notes. Google `AIza` keys aren't reported: most are public by design, and one that also opens Gemini looks the same. Scripts at another address, such as a CDN, and scripts loaded by other scripts aren't read, so a clean result isn't proof, and a key that moves to one is closed on a re-run. |
| **Code secrets** | `code_secrets` (**active**, off by default) | You name a GitHub organisation (never guessed from the domain). TruffleHog copies its public repositories, scans their full history for about 40 kinds of API key (cloud, AI provider, source control, payment, messaging), and deletes the copies. It needs 2 GB of free disk space, and stops if less is left. Each key it finds is tested against the service that issued it, so that service sees the request. Only verified keys are findings (**critical**, `confirmed`). **Values are never stored**: a finding has the detector, repository, file, line and a hint of four characters and the length. A keyed tag of the value ([Security](#security)) keeps two keys of one kind apart, so a false positive covers one of them only. Database passwords, webhooks and Google Cloud keys are left out, because testing them means contacting an address taken from the leaked data. Forks, gists and members' own repositories aren't scanned. Private repositories are never read: a GitHub token saved in **Settings › Sources** isn't used here. A personal account can't be scanned, only an organisation. If the scan couldn't cover everything it says it is incomplete, or fails if it also found nothing. |
| **Public cloud storage** | `buckets` (light, **opt-in**) | Brand-named buckets on Amazon S3, Google Cloud Storage and Azure Blob (up to 40 guessed names: `acme`, `acme-com`, `acme-backup`, `acme-assets` …). A HEAD, then one unauthenticated list request, sent to the providers, not to your hosts and through the pinned client. A bucket is a finding (**high**, `confirmed`) only if it returns an object listing; the number of objects on the first page is recorded, never their names, and nothing is downloaded. Off by default because a matching name may belong to someone else. Private or missing buckets leave no trace except `buckets/probe-log.jsonl`. A bucket with public objects but no public listing can't be found this way. |
| **Services & vulns** | `ports` (none) · `cloudlist` / `cloud` (none) · `feeds` (none) · `intel` (none) · `attacker_ips` (none) · `port_check` (active) · `service_auth` (active) | Open ports from Shodan, and from Censys for up to 5 of your IPs a scan with a personal access token; public IPs from your cloud accounts; LeakIX/Netlas exposure; CVEs ranked by CISA **KEV** and FIRST **EPSS**; your public IPs compared with the **ARTEX server addresses** published by the FBI and Cisco Talos (built in, nothing sent; a match is **high** and `unconfirmed`, because cloud addresses get reassigned, and the lists stop being used after 11 February 2027); optional active port confirmation; optional **data-service auth check**: for each open Redis, Elasticsearch, MongoDB, Memcached or Docker API port on your own IPs, one protocol greeting (`PING`, `version`, `GET /`, `GET /version`, MongoDB `hello`) to see whether it answers without authentication. Nothing is read or written beyond it, every greeting is logged, and an unauthenticated answer is a confirmed finding scoring at least 70. MongoDB answers `hello` before login, so its result is "not determinable". If a `service_auth` greeting gets no answer on a re-run within the scan, the earlier finding stays open with a note; a later scan that gets none doesn't carry it over: the comparison lists it as not checked and says nothing answered, and that scan's coverage card says how many hosts or ports gave no answer. The rating does not count it. |
| **AI-agent surface** | `agent_probe` (active) | For each live agent/MCP host (up to 25): one unauthenticated GET and the MCP handshake (`initialize`, `tools/list`). No credentials, no tool calls; only public addresses, resolved once and pinned for every request; every request is logged. If a probe gets no answer on a re-run within the scan, the earlier finding stays open with a note; a later scan that gets none doesn't carry it over: the comparison lists it as not checked and says nothing answered, and that scan's coverage card says how many hosts or ports gave no answer. The rating does not count it. The same goes, here and in `service_auth`, for a host or port that was not targeted (down, not listed as open, or past the limit), unless the scan shows it is gone: the host is no longer in the scan or has left that address, or the port scan found the port closed. The web, TLS and file checks and the CVEs read from page software follow the same rule, and the web and TLS checks treat a host they asked and got no answer from the same way. So does a finding whose own request timed out or got 429 or a 5xx while the host answered others. |
| **Email & brand** | `registration` (none) · `new_certs` (none) · `new_hosts` (DNS) · `email` (DNS) · `lookalikes` (DNS) · `squat` (none) · `urlscan` (none) | In re-runs and scheduled scans, **new hosts under your domains**, which wait for your decision. When each root domain's **own registration expires** and whether it is locked against transfer, asked of its registry over RDAP (no key; one request to IANA, then one per root domain). It reports a registration that has expired or expires within 30 days, and a generic domain such as a `.com` with no transfer lock. Many country registries, and `.io` and `.co`, don't publish this: those domains count as not checked: the overview says how many, and the scan's log names them. It can't see whether a domain renews automatically, and a registrar's own expiry can come before the registry's. SPF/DMARC/MTA-STS/TLS-RPT/BIMI; registered typo/homoglyph domains; newly registered squats; urlscan sightings (a live lookalike page is a phishing signal). `new_certs` asks crt.sh which certificates were issued for your domains in the last 90 days (no key; two requests per root domain, each tried up to twice). One the earlier scan hadn't seen is listed on the Changes tab, not as a finding (at most 40 per domain, and it says if there were more). The first time a domain is checked, the log's own dates decide; only an issuer not used before for that domain sends a webhook message. crt.sh is often busy, and then the overview says it didn't answer. |
| **Breach & OSINT** | `gau` (none) · `hibp` (none) · `spiderfoot` (none) | Historical URLs (Wayback/Common Crawl/OTX); per-domain breach exposure; optional passive SpiderFoot sidecar. |
| **Re-enrich & consolidate** | `reenrich` (light) · `consolidate` (none) | Probes in-scope hosts surfaced mid-scan (historical URLs, certificate SANs, DNS, ZAP), except those hosted by a third party, and feeds them back into the CVE, port, takeover and DNS checks; then combines every stage's output into assets, findings and metrics. |

Hosts that no longer resolve are recorded as historical rather than dropped. The tables behind all this are described in [REFERENCE.md](REFERENCE.md#data-model).

### Correlation

The consolidate stage builds a single **entity graph**, and the rest of the product reasons over that graph rather than over loose tool logs.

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

From that structure the tool derives what loose logs can't show:

- **Whose IP is it?** cdncheck reclassifies every resolved IP against published CDN/WAF/cloud ranges **before** ports and CVEs are checked, so a shared edge isn't counted as your exposure.
- **Blast radius.** Co-hosting groups hosts that share one origin IP, and shared-certificate analysis groups hosts behind one cert.
- **Version → known-exploited vuln.** Technology versions are matched to CVEs and ranked by KEV and EPSS. These are banner matches, so they surface as *verify*, not confirmed vulnerabilities.
- **AI-agent surface.** Hosts that look like agent/MCP endpoints are tagged, because missing auth on them is a distinct, high-impact class of exposure.
- **Attack paths.** Graph exposure is chained into theoretical kill chains (an open MCP endpoint, a known-exploited CVE as entry point, a subdomain takeover, SSRF into cloud metadata, a leaked secret reused against its service). Each is mapped to MITRE ATT&CK / ATLAS, carries a likelihood (*observed* / *plausible* / *theoretical*), and **sends no traffic**.

### The RAG verdict

The verdict is rule-based, with every reason shown — never a black-box score.

- **Red** if any of: a finding that always scores critical (a served `.env` file or Git repository, a leaked key confirmed live, a data service that answers without a login, an Azure deployment site with basic sign-in, or a KEV-listed CVE on a version the scan read), a risky service is exposed (RDP, databases, SSH), a dangling DNS record (possible takeover), a high-severity LeakIX/SpiderFoot leak, an expired certificate or domain registration, or a high-risk ZAP alert.
- **Amber** if any of: hosts not in your CMDB and not yet triaged, a KEV-listed CVE matched to your software (verify the version), an IP address on a published attacker list, an admin sign-in page reachable from the internet, a key or Cognito identity pool in a site's public code, regressions, SPF over the 10-lookup limit, a lookalike domain with a live page, a domain without DMARC reject, medium ZAP alerts, a certificate or domain registration expiring within 30 days, or an exposed AI-agent / MCP host.
- **Green** only when none of the above fire.

Click the **Security posture** card on the Overview to open the Risk dashboard. It opens with the verdict and four numbers (open critical, open high, new threats, findings breaching SLA), the most likely attack path, the trend, observed vs theoretical findings and the services the internet can reach; its explainers below, folded until you open them, explain the rating: every red and amber rule, fired or clear, a fired rule linking to its findings; what closing the rules that set the rating would change (red to amber, amber to green); and how far to trust it (the change since the last scan, how many sources ran, and what wasn't collected). A clear rule means nothing was found by the sources that ran, not that nothing exists, so a green rating with anything left out reads "Green, but not everything was checked" here too. The PDF report says beside its green summary what failed, didn't run or wasn't collected, and whether the scan stopped early or was still running.

### Architecture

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

Source layout: [REFERENCE.md → What's where](REFERENCE.md#whats-where).

## Integrations

| Integration | What it does | Set up in |
|---|---|---|
| **Tickets** (GitHub, Jira, ServiceNow) | Create a ticket from a host's findings; closing it resolves them, reopening puts them back. A background poller checks every 15 minutes (`ASM_TICKET_POLL_MINUTES`, `0` turns it off). | Settings → Sources & keys → Ticketing |
| **CMDB sync** (ServiceNow) | Reads owner, support group and business criticality from `cmdb_ci` for every target's hosts (by FQDN, name or IP) and fills the latest scan's empty owner, team and criticality in Host decisions; anything set by hand is kept. Read-only. Completed scans pick the stored details up too. | Settings → CMDB (uses the ServiceNow connection) |
| **Scan-complete webhook** | A Slack-style change summary when a scan finishes with something new: high or critical findings, live hosts, public IP addresses (not a swap within one cloud provider), open ports or a worse rating. | Settings → Sources & keys → Notifications |
| **New-critical events webhook** | One JSON event per new critical finding, for a SIEM or SOAR. [Schema](REFERENCE.md#new-critical-events-webhook). | Settings → Sources & keys → Notifications |
| **Export API** | Read-only tokens for the scan list and each scan's `export.json`. [Usage](REFERENCE.md#export-api). | Settings → Defaults → Export API tokens |
| **Local AI models** (Ollama, LM Studio, any OpenAI-compatible local server) | Board narratives, technical appendices, triage hints and per-finding risk explainers. Optional auto-draft after each scan. | Settings → AI models |
| **Copy for AI** | A structured digest of a scan (Markdown or JSON, optional host/IP redaction) for a separate internal AI security agent. **Full** hands over the observed signals — per-host assets, DNS, TLS, technologies, ports, every finding with its id and evidence, and pre-computed correlations — so the agent forms its own hypotheses; **Core** is the verdict and summary. | The AI tab |
| **Cloud inventory** (AWS, GCP, Azure, Cloudflare, DigitalOcean) | Public IPs and DNS names straight from your accounts, via read-only keys or an uploaded cloudlist export. | Settings → Sources & keys → Cloud accounts |

## Tools & data sources

Outsider ASM is a thin, safety-focused orchestration layer over established open-source projects and public data sources — full credit to their authors and maintainers. Every tool is pinned in `docker/versions.env` and allowlist-gated.

| Area | Tools & services | Traffic |
|---|---|---|
| **Discovery & enumeration** | [BBOT](https://github.com/blacklanternsecurity/bbot) (passive modules), [crt.sh](https://crt.sh/), domain registries over [RDAP](https://data.iana.org/rdap/), DNS resolvers; optional keyed datasets: DNSDumpster, FullHunt, LeakIX, SecurityTrails, VirusTotal, [Chaos](https://chaos.projectdiscovery.io/), GitHub, WhoisXML | passive / DNS-only |
| **Web & TLS** | [OWASP ZAP](https://www.zaproxy.org/) (passive; active opt-in), [tlsx](https://github.com/projectdiscovery/tlsx), [testssl.sh](https://github.com/drwetter/testssl.sh), [Wappalyzer fingerprints](https://github.com/wappalyzer/wappalyzer), [gau](https://github.com/lc/gau), [uro](https://github.com/s0md3v/uro) | light-touch |
| **DNS & takeover** | [dnsx](https://github.com/projectdiscovery/dnsx), dig, [dnsReaper](https://github.com/punk-security/dnsReaper), [cdncheck](https://github.com/projectdiscovery/cdncheck), [baddns](https://github.com/blacklanternsecurity/baddns) | DNS-only |
| **Email & brand** | [checkdmarc](https://github.com/domainaware/checkdmarc), [dnstwist](https://github.com/elceef/dnstwist), [openSquat](https://github.com/atenreiro/opensquat) | DNS-only |
| **Exposure & threat intel** | [Shodan InternetDB](https://internetdb.shodan.io/), [Shodan CVEDB](https://cvedb.shodan.io/), [LeakIX](https://leakix.net/), [Netlas](https://netlas.io/), [Censys](https://platform.censys.io/) (optional token), [urlscan.io](https://urlscan.io/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS](https://www.first.org/epss/), [NVD](https://nvd.nist.gov/), [endoflife.date](https://endoflife.date/), [XposedOrNot](https://xposedornot.com/), [Have I Been Pwned](https://haveibeenpwned.com/) | none (fixed-host API calls) |
| **Cloud inventory** | [cloudlist](https://github.com/projectdiscovery/cloudlist) (read-only) | none |
| **Screenshots & reporting** | [gowitness](https://github.com/sensepost/gowitness), [Firefox](https://www.mozilla.org/firefox/) + [geckodriver](https://github.com/mozilla/geckodriver), [Typst](https://typst.app/) | light-touch |
| **Optional sidecar** | [SpiderFoot](https://github.com/smicallef/spiderfoot) (passive use case by default) | none |

**Built with** [Starlette](https://www.starlette.io/) · [Uvicorn](https://www.uvicorn.org/) · [SQLite](https://www.sqlite.org/) · [cryptography](https://cryptography.io/) · [React](https://react.dev/) · [TypeScript](https://www.typescriptlang.org/) · [esbuild](https://esbuild.github.io/).

**Active switches** (off by default, warned, authorisation-gated, confirmed before the run): naabu port scan, ZAP active scan, agent / MCP endpoint probe, testssl.sh vulnerability probes, openSquat port check, dnstwist lookalike probes, SpiderFoot non-passive use cases. The server refuses to run any of them without a confirmation, and scheduled scans leave them out. The STARTTLS mail test is light-touch, and also off by default.

Breach exposure stays domain-level by default; harvested emails are listed on the Overview, and a per-email breach check unlocks only once a domain is already flagged.

**SpiderFoot sidecar:** `docker compose --env-file docker/versions.env --profile spiderfoot up -d`. Its own UI on `127.0.0.1:5001` has no login and can run active modules, so use it for viewing only. It keeps everything it finds, leaked passwords included; Outsider ASM's copy leaves those out.

## Security

### Inbuilt protections

- **Loopback only.** Published to `127.0.0.1`; requests are rejected unless the `Host` header is `localhost`/`127.0.0.1` (blocks DNS rebinding), and cross-site `Origin`s are rejected.
- **Auth.** One-time access token → `HttpOnly`, `SameSite=Strict` session cookie; every state-changing request needs a CSRF token. Export tokens are read-only, scoped to two endpoints, stored as SHA-256 hashes and never create a session.
- **Strict CSP**, no inline script or style; React escapes all scan-derived text; reports download rather than render.
- **Secrets** are AES-256-GCM encrypted at rest (key name bound as associated data), never returned by the API, and masked out of every log line. The master key is generated on first run in `secrets/master.key` with `0600` permissions; `secrets/` is git-ignored.
- **Leaked secrets a scan discovers are not stored.** Findings from SpiderFoot, LeakIX, BBOT and the leaked-secrets stage say where a secret was seen, never its value, and the same goes for the saved tool files and logs. Where two weak secrets would otherwise look alike, a keyed tag (not the value, and not a plain hash of it) tells them apart. The master key therefore also identifies secrets from one scan to the next: replace it, and verdicts on those findings no longer carry over. ZAP's reports keep what a rule saw only for rules that can't quote a secret, ZAP's own record of every request and response is deleted when its stage ends, and Netlas results keep no page contents. SpiderFoot keeps its own copy in its own database.
- **Command execution** is allowlist-gated: every argv is validated (binary, flags, numeric ranges, file paths confined to the run folder) and run without a shell. Credential brute-forcers and raw port scanners are blocked *and absent from the image*.
- **Outbound fetches** are SSRF-guarded — requests and redirects are refused if the target resolves to a loopback, link-local (incl. cloud metadata), private or reserved address.
- **Active traffic** can't run without a completed, SOC-notified authorisation record, and each active stage requires an explicit confirmation. The server enforces it: starting, resuming, retrying or re-running an active stage, or one with its active switch on, is refused without `?confirm=active`. The refusal names the stages, and the Run page shows them and asks before it repeats the request. **Scheduled runs never send active traffic**: a schedule repeats only the passive and light-touch work, whatever the template had switched on ([#260](https://github.com/high5ive-64/asm-console/issues/260)).
- **Container** runs as a non-root user with all Linux capabilities dropped and `no-new-privileges`.
- **AI generation is read-only and local.** Outbound model calls are refused to anything but a loopback/private host; the model is never given tools or actions; prompts are masked against the secret store; and a human approves anything before it enters a report.

### Standards & frameworks

Findings and attack paths are mapped to, and deep-linked against, authoritative sources (the UI never constructs a reference URL itself):

[NVD / CVSS](https://www.first.org/cvss/) · [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [FIRST EPSS](https://www.first.org/epss/) · [CWE](https://cwe.mitre.org/) · [OWASP Top 10](https://owasp.org/Top10/) · [OWASP LLM Top 10](https://genai.owasp.org/) · [NIST SP 800-53](https://csf.tools/reference/nist-sp-800-53/) · [MITRE ATT&CK](https://attack.mitre.org/) · [MITRE ATLAS](https://atlas.mitre.org/)

## Development

- **Backend tests:** `make test` runs the suite inside the image: unit tests for the allowlist, scope, crypto, SSRF and redaction; Hypothesis property tests that throw hostile tool output, tricky domains and odd argv at the parsers, scope filter, allowlist, redaction and risk score; and full-pipeline integration tests with stubbed tools. CI enforces a line-coverage floor.
- **Frontend unit tests:** `cd frontend && npm test` (Vitest); `npm run test:coverage` adds the coverage floors CI enforces.
- **Browser tests:** `cd frontend && npm run e2e` builds the frontend, seeds a throwaway synthetic database under `frontend/e2e/.tmp`, serves the app on `127.0.0.1:8490` and drives it in Chromium. One-time setup: `npx playwright install chromium`, and set `ASM_E2E_PYTHON` to a Python with the backend requirements (such as `backend/.venv/bin/python`). Desktop and phone screenshots land in `frontend/e2e/screenshots/`. The run includes axe accessibility checks on every screen in both themes, and on the main screens in each alternative design.
- **Visual snapshots:** `npm run e2e:visual` compares five screens pixel-for-pixel against committed baselines, inside the pinned Playwright Docker image. After an intended visual change, `npm run e2e:update-snapshots` and review the PNG diff in the PR.
- **CI** runs all of these, plus dependency audits for both stacks and a gitleaks secret scan, on every push and PR to `main`; every step gates merge. A separate workflow builds and starts the Docker image weekly and on PRs that change it. Details: [REFERENCE.md → CI](REFERENCE.md#ci-and-quality-gates).
- **Static checks:** ruff (lint and bandit security rules), mypy and Semgrep (house rules for the security invariants, plus registry rulesets) for the backend; ESLint with the React hook rules for the frontend.
- **Mutation testing:** a weekly, advisory workflow mutates the allowlist, scope, risk and redaction modules (mutmut) and the frontend display logic (Stryker), then reports which changes no test noticed.
- **Architecture checks:** import-linter contracts and `tests/test_architecture.py` (layering, no new cycles, the stage registry, every API route behind the session guard) for the backend, and dependency-cruiser for the frontend. See [DEV.md](DEV.md#checks) for running them locally.
- **Pre-commit:** a local gitleaks hook (`.githooks/pre-commit`) catches secrets before they're committed.

The dev loop, the demo refresh and tool pinning are in [DEV.md](DEV.md). The export API, webhook schema, data model and source layout are in [REFERENCE.md](REFERENCE.md).

## Roadmap

**Next up:** safe exploit validation ([#34](https://github.com/high5ive-64/asm-console/issues/34)); a Postgres option if scheduled scans ever contend ([#35](https://github.com/high5ive-64/asm-console/issues/35)); and multi-tenant hardening if it ever moves beyond single-operator self-host.

Everything shipped so far — the original milestones (discovery & scope, authorisation, the pipeline, results, reports, AI providers) and the work since (continuous monitoring, tickets, the business-risk score, regressions, per-host resolve) — is recorded in [CHANGELOG.md](CHANGELOG.md).
