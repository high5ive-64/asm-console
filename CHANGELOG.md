# Changelog

Notable changes to Outsider ASM. The project is pre-1.0 and ships from `main`; the
version tracks `frontend/package.json` (currently **0.10.0**). Newest first.

## Unreleased

An architecture pass: five places where the same fact was worked out in several files now have one
home each, so readers can no longer disagree. Fixes below are bugs that disagreement caused.

### Security
- **testssl.sh and SpiderFoot are pinned, and every direct download is checked** (#369). Both are fixed to exact commits, and the geckodriver and Typst downloads must match a checksum or the build stops. No tool changes version.
- **An odd spelling of an excluded host can no longer be passed to BBOT** (#345). Re-enrichment takes host names from archived addresses, certificates and ZAP's crawl. With `admin.acme.com` excluded, a spelling with a full-width letter, a hidden character or a `%` code still passed the scope check, and a tool that tidies names up could then have contacted the excluded host. A certificate name with a line break in it could also have added an unrelated host as a target. Only plain names are used now, and one malformed entry no longer hides the rest of its file. This was found by reading the code; whether BBOT ever contacted such a host is unverified.
- **A web address with a login in it can no longer pass the scope check for the wrong host** (#312). For `http://acme.com:x@evil.example/` the scope check read `acme.com`, so an archived address pointing at another host could be listed as yours. The host after the login now counts. An address whose host browsers and other tools read differently, because of a backslash or white space, is left out of scope. No request went to a wrong host this way: archived addresses are not fetched, and a host found in one is checked again on its own before it is probed.
- **Discovery no longer contacts your domain before you confirm the scope** (#324). BBOT's Microsoft tenant lookup requests a file from `mta-sts.<domain>` and asks Microsoft whether two standard account names exist. It ran in discovery, where the app says nothing is sent to the domain's own servers. It now runs in the scan's first stage, after scope and authorisation are confirmed, for each registered root domain, and never asks an `mta-sts` host that is out of scope, excluded, DNS-only, private or on a third party's servers. A root that is a subdomain, or a public suffix such as `vic.gov.au`, or sits under a country suffix the app doesn't know, is skipped, and the scan's log says so. The Overview's Microsoft tenant card therefore appears once the scan has run, re-scans and scheduled scans now run the lookup and have it too, and discovery's "Affiliates" source no longer suggests the tenant's other domains: the card lists the ones that aren't in your scope.
- **What the scan's browsers may load is now written down, and ZAP's is held to it** (#319). ZAP's browser crawl blocks other hosts, except for addresses ending in `.js` or `.css`; the scan plan now asks for that instead of relying on ZAP's default. Web addresses that answer with an HTTP redirect already got no screenshot, but the screenshot browser does load what a page asks for from other hosts and follows a redirect made by script. gowitness has no host filter to stop that (#337), so the README now says so.
- **A host found mid-scan is checked for third-party hosting before it gets any request** (#333). Discovery makes hosts such as a help desk on Zendesk DNS-only, but one found later, from historical URLs, certificates or DNS, skipped that check. It was then probed like your own, and its address counted as yours, so the opt-in port scan could reach the provider's server. Such hosts are now looked up in DNS first, in new and re-run stages. One whose lookup fails is treated as DNS-only for that run. Re-enrichment also no longer reports an excluded host as one that no longer resolves.
- **The leaked-secrets stage now works.** It never scanned anything: our own BBOT options switched trufflehog off, and nothing copied the repositories for it, yet it reported "no secrets". **Treat any clean result from it before this release as not scanned.** It now runs TruffleHog directly over the organisation's full git history. It looks for about 40 kinds of key, each checked with a read-only request to the service that issued it; database passwords, webhooks and other secrets whose check would contact an address taken from the leaked data are never tried. Values are read in memory and never written, and the copied repositories are deleted however the run ends. A scan that couldn't cover everything says it is incomplete, or fails if it also found nothing. Only public repositories are read: a saved GitHub token isn't used, because it would add private ones, and the listing needs only one request per 100 repositories. Closes #291, closes #282.
- **ZAP and Netlas results no longer keep page contents that can hold a secret.** ZAP's saved reports quoted what each rule saw, which could be a password in a comment, a session ID or a card number, and a finding's evidence view showed it. What a rule saw is now kept only for 14 rules that quote a response header or policy, a cookie's name or a private IP address; for the rest the finding says it isn't stored and still names the page, the parameter and the fix. That includes the attack string of an active-scan finding, which can start with the page's own value. Parameter values are removed from ZAP's web addresses (a token in the path, or alone after the "?", stays), and Netlas records keep the host, IP address, port, protocol and CVEs only. **Upgrading cleans the ZAP and Netlas files of scans you already have, and this can't be undone**; an incomplete ZAP report is deleted. Closes #302 and #303.
- **Secrets that SpiderFoot, LeakIX and BBOT discover are no longer stored.** A leaked password or key could end up in plaintext in a finding, the event log, a stage log and the raw tool files, and from there in reports, tickets and AI prompts. The finding now says who reported it, where and how serious it is, not what leaked. SpiderFoot's and LeakIX's saved files keep named fields only, and BBOT's output and logs are cleaned after every pass, even one that is cancelled, and again after a restart that interrupted a scan. **Upgrading also cleans the scans you already have, and that can't be undone**: findings, events, raw files and logs are rewritten, and the AI explanations of the findings that change are deleted. A SpiderFoot or LeakIX/Netlas file that was cut off at its size limit can't be read, so it is emptied. First-seen dates and verdicts carry over. The first start after the upgrade can take longer. **What it can't reach:** reports you've already made (the scan's log says so when it has any), tickets already sent, backups of `data/`, and SpiderFoot's own database. Closes #294.
- **testssl's vulnerability probes, SpiderFoot's non-passive use cases, the openSquat port check and the dnstwist lookalike probes now count as active traffic.** Starting or re-running a scan with one of them on needs `?confirm=active`, and the Run page names what you are confirming. **Scheduled scans and one-click re-scans now leave out testssl's probes and reset SpiderFoot to passive**; a schedule made from a scan that used them carries on without them. (The other two were already left out.) Closes #293.
- **Resuming and re-running active stages now needs a confirmation, like starting them.** Resuming a scan, **Retry all** and **Run new stages** used to skip the server's check, so switching on BBOT's active modules after a passive scan and pressing Retry all sent attack traffic unconfirmed. Start, resume, retry, run new stages and re-run all now share one check, made before anything is changed, and the refusal names the stages. The Run page shows them with **Confirm and start** and **Don't start**; before, retrying a stage whose active switch was on only showed an error. API clients that resume or re-run active work must add `?confirm=active`. Closes #288 and #292.
- **The Docker image is reproducible.** The Go tools, BBOT, dnstwist and checkdmarc have pinned default versions instead of `latest`/empty, the ZAP checksum is required (the build fails without it) and set to ZAP 2.17.0's published SHA-256, and the base images are pinned by digest. `docker-compose.yml` no longer repeats the defaults. uro, openSquat, dnsReaper and Wappalyzer are pinned too (the last two to commit SHAs).

### Added
- **The web files stage looks for four more exposed files** (#371): AWS credentials, npm registry logins, a WordPress configuration backup and Apache's status page. A credential file is reported only when it holds a real-looking value, which is never stored, and scores at least 70. The stage now sends up to 11 ordinary requests per host instead of 7. Exposed-file findings also get their own advice.
- **Reports end with an appendix on hunting for ARTEX activity in your own logs** (#367): ten hunts, seven with ready-to-run queries for Microsoft Sentinel and Defender XDR, and the hardening steps from the FBI and Cisco Talos advisories that an outside scan can't fully check. It is fixed text: the app doesn't run the queries or read your logs.
- **The coverage card and reports say when a limit cut a check short** (#365), such as "44 of 300 public IPs in the port scan". The scan's log says it too. The limits themselves haven't changed. testssl.sh checks 5 hosts unless you raise it, so most scans will show that one.
- **A finding's page says when NVD lists exploit references for its CVE** (#252), and how many. NVD is asked only about CVEs on the KEV list or with an EPSS score of 10% or more. When nothing else points to exploitation and NVD wasn't asked, the page says exploit code was not checked. A CVE already cached gets its count when a later scan looks it up again, once the cached copy is 14 days old. Scores don't change.
- **New stage: keys in your sites' JavaScript (off by default)** (#349). It reads each live site's front page and up to 10 scripts from the same address, and looks for 21 kinds of key that any visitor could copy, AI provider keys included, plus Cognito pools and Entra tenant IDs. Up to 11 ordinary requests per host. Keys are never tested or stored: a finding gives the file and a short hint, is unconfirmed, scores at least 45 and turns a green rating amber. The README lists what it can't see.
- **New stage: admin pages (off by default).** It recognises sign-in pages that administer something and are reachable from the internet: hypervisors, backup servers, firewalls, Windows certificate enrolment (AD CS) and Azure deployment sites (Kudu). It sends up to 8 ordinary requests to each live in-scope host (plus redirects on the same host), never tries to sign in and keeps no page content. Kudu with basic sign-in scores at least 70 and another admin site with basic sign-in at least 45; any match turns a green rating amber. Hosts that point at Azure App Service get a note to check who can reach their deployment site. Consoles with a self-signed certificate are missed for now (#332). Closes #331.
- **New public IP addresses and management ports are called out** (#329). The Changes tab lists your own addresses that appeared or went since an earlier scan, and names newly open management ports (SSH, Telnet, RDP, VNC, WinRM, Docker, Kubernetes). The scan-complete webhook now sends a message for a new address and names those ports; its `summary` gains `new_ips` and `management_ports`. A host that only swapped one address for another at the same cloud provider is listed but sends nothing, once both scans were made with this version. No new traffic.
- **Your public IPs are checked against the published ARTEX server addresses** (#326). A new stage, on by default, compares them with 2,567 addresses from the FBI and Cisco Talos. The lists are built in and nothing is sent. A match can mean a server was taken over, or that a DNS record points at an address someone else now has. It is a high, unconfirmed finding that scores at least 45, not critical, because cloud addresses get reassigned. A match also turns a green rating amber. **The lists stop being used after 11 February 2027**; from then the coverage card says so, and comparing a later scan with an earlier one lists an old match as resolved, because nothing looked for it. For a scan you already have, use **Run new stage** on its Run page. A schedule repeats the stages of the scan it was made from, so run it there to include it.
- **The Overview shows the Microsoft (Entra ID) tenant behind your domains** (#323). BBOT's discovery already found it, and the app threw it away. A card now gives the tenant's name and ID, region, managed or federated sign-in and the sign-in host, whether directory sync, seamless single sign-on, certificate sign-in or Exchange Online was seen, and **the tenant's domains that aren't in the scan's scope**. It is information only: no findings, no score change, and nothing is added to the scope. It reads BBOT's saved output, so scans you already have show it too.
- **The coverage card says why something is missing** (#321). Each source that wasn't collected now gives its reason: turned off, skipped and why, failed, or not part of the scan. The "Not collected" list, which the rating drawer and the report also show, now names the sources skipped for want of an API key (LeakIX, Netlas, Shodan, HIBP and the keyed sources discovery uses), cloud inventory with no keys or export, a SpiderFoot container that wasn't reachable, and **BBOT modules a scan stage asked for that didn't load**, because this build doesn't have them or they failed to start (also a warning in the scan log now). Dropped modules, and most missing keys, show only for scans run from now on. A re-scan or scheduled scan skips discovery, so it doesn't list discovery's missing keys. No new requests are sent.
- **The coverage card has a Certificate transparency line that shows whether crt.sh actually answered.** Discovery now records the result (`ct` in its stage summary), so the tick is off when crt.sh was unreachable that run, instead of following a stage that has nothing to do with it. Follows #267.
- **Leaked-secrets stage (`code_secrets`, active, opt-in).** Name a GitHub organisation (new `github_org` run option and Options field) and BBOT's `github_org` and `trufflehog` modules, already in the image, scan its public repositories with `only_verified`. Because verification tests each secret with the service that issued it, the stage is active-tier: off by default, authorisation-gated, and it asks you to confirm before it runs. A verified secret is a **critical**, `confirmed` finding; the value is never stored (detector, repository, file, line and a four-character hint only), and BBOT's raw output and the secret-bearing lines of the stage log and BBOT's own logs are removed after the run, even if it fails or is cancelled. The allowlist now accepts a BBOT `ORG:<name>` target and three trufflehog / github_org config keys. Closes #268. *(The BBOT version of this stage never worked; see Security above.)*
- **Public cloud storage stage (`buckets`, light-touch, opt-in).** Guesses up to 40 bucket names from each in-scope root domain (brand, dashed domain, brand plus `assets`, `backup`, `dev`, `prod`, `staging` and a few more) and checks Amazon S3, Google Cloud Storage and Azure Blob with unauthenticated HEAD and list requests through the DNS-pinned client, one at a time. A bucket that returns an object listing is a **high**, `confirmed` exposure finding showing how many objects its first page holds (names are never kept); nothing is downloaded beyond the listing. Off by default, because a bucket whose name matches a guess may belong to someone else. The overview's "not collected" note now names only leaked secrets, and the coverage card lists the check. Part of #268.
- **An opt-in data-service authentication check** (`service_auth`, active, closes #261). For each open Redis (6379), Elasticsearch (9200), MongoDB (27017), Memcached (11211) or Docker API (2375) port on your own IPs (only the ports reported open on that very IP) it sends one greeting (`PING`, `GET /`, `hello`, `version`, `GET /version`) through the pinned connection code, with 5-second timeouts and a 4 KB read cap, and logs it to `services/service-auth-log.jsonl`. A service that answers without credentials becomes a **confirmed** finding with `auth_required: no`, and the risk score floors it at **70, critical** (`findings.p0_floor`). It sits behind the active gate: the start needs `?confirm=active`, the stage asks to confirm at run time, and schedules drop it. Nothing is read or written beyond the greeting. MongoDB answers `hello` before login, so it is reported as "not determinable", not as unauthenticated.
- **A finding's Detail tab answers four questions in order, with an urgency card beside them.** **Is it real here?** shows the version ladder (unconfirmed, probable, confirmed), what the scan saw, the affected versions and the fix version from the NVD cache, how to check the version by hand, and your verdict (**Real here, mark verified** or **Not affected**, which needs a reason). **How bad is it?** shows the risk and its reasons, CVSS, EPSS, CISA KEV with its due date, and each CVE's description. **How would an attacker use it?** lists every MITRE ATT&CK technique across the finding's attack paths with its name, tactic, what the step does and whether the path is observed, plausible or theoretical. **How do I fix it?** keeps the fix and the AI steps. The side card gives a verdict (Drop everything, Act now, Plan the fix, Keep an eye on it) from four lights: **Real, Reachable, Exploited, Valuable**, then the host's stage, SLA bar, owner, ticket and your next step.
- **The Triage tab opens with Actions required**: a ranked list of what a host still needs (confirm the version, send the fix to the owner, patch, re-scan, close), each with who does it (you or the owner), when it is due and a button that jumps to the step that settles it. Steps waiting on the owner or on an earlier step show as waiting or locked. Host tabs show each host's SLA.
- `GET /findings/{id}` carries `epss_score` and `cve_facts` (CVSS, vector, CWEs, description, affected version ranges, first fixed version, KEV entry), and `GET /findings/{id}/paths` carries each path's `steps` with `mitre_links` that now have `name`, `tactic` and `tactic_id`. The ATT&CK name table grew from 11 to 31 techniques, covering every technique the attack-path model emits.
- **The finding's Triage tab is four interactive steps** (replacing the host controls and the remediation slide-out's work section). Each affected host shows where it stands (priority, due date, owner, ticket), a **Next recommended step** card and four steps:
  **Is it ours?**, **How critical is it?** (its own step, with what the score becomes at each level), **Who owns it?** and **Escalate to the owner**. Every step lists what the scan suggests first, with its evidence ("Scan evidence: shares a server with
  billing.acme.com"), then the other choices, then a custom one; a choice saves on click, and a value that came from your CMDB is marked. **Apply my choices to all hosts** saves one answer for every host of the finding. In step 4 the owner's actions are a checklist:
  untick a suggested fix to leave it out, add your own. The ticket draft, **Copy as message** and the ticket carry exactly the ticked list (`triage.actions`, migration `027`; the draft adds an "Additional actions from the team" section). The slide-out reuses the same steps.
- **What this asset is and what it links to**, under the steps. A summary and facts (address, reverse DNS, hosting and netblock, certificate, services, technology, how it was found), then upstream (what it relies on: DNS and CNAME, name servers, mail servers, hosting,
  certificate issuer, web references, declared dependencies) and downstream (hosts that CNAME to it, hosts on the same server or certificate, attack paths through it, pages that reference it, declared dependents). Each line carries how well it is known:
  **fact** (a DNS, ASN or TLS record), **shared** (shares infrastructure: shared fate, not a dependency), **web** (a page mentions it) or **declared** (a person, a CSV or ServiceNow said so). The scan cannot see which application calls which, and the page says so.
- **Declared dependencies** (`host_links`, migration `027`). **Depends on** and **Used by**, typed on the page, imported from CSV (`POST /api/host-links/import`: host, relation, target, note) or read from ServiceNow's `cmdb_rel_ci` table by **Sync from ServiceNow** / Settings → CMDB sync (read-only, for CIs matched by name;
  a refusal is reported as `links_error` and leaves owners and the old links as they were). They persist across scans; a web reference can be confirmed into one.
- **Web references** (`web_refs`). The technology stage already fetches each live host's front page; it now also records the other host names that page's scripts, styles, forms, frames and absolute URLs point to, and where it redirected (names only, capped at 40 per host,
  nothing is fetched from them). They appear as **web** lines, with third-party names marked and never scanned.
- **A finding has its own page**. Opening a finding from the Findings tab (its **Open finding** button or a host row's **Details, references and raw**) goes to `?tab=finding&id=…`
  instead of a side pane, with the list's previous / next in the header and a **Back to Findings** link. **Detail** holds everything needed to fix it: severity, CISA KEV, CVEs, risk with its reasons, whether
  it is **observed** or only **plausible / theoretical** (the strongest likelihood across its kill chains), the MITRE ATT&CK techniques of those chains, the built-in remediation and numbered **fix steps**
  drafted on request by your local model (the same call the ticket draft uses, advisory, never stored), why it matters, evidence, instances, kill chains, affected hosts with their criticality and references.
  **Triage** holds the work: the lifecycle rail, the per-host owner, ticket and SLA table, and each affected host's decision, criticality, owner, team, ticket and note (the controls of the Work → Triage tab, per finding).
  The slide-out keeps its summary but loses the work section, and gains **View full detail**. `/findings/{id}/paths` now returns each chain's `mitre` and `mitre_links`.
- **Risk dashboard redesigned: numbers and charts first, explainers below.** The top is a verdict hero (the rating, its lead reason, what closing the red rules would change) beside four
  numbers (open critical, open high, new threats since the last scan with how many were resolved, findings breaching SLA), then the most likely attack path drawn as a chain with a
  *See all N attack paths* button, the open-findings trend over the last four scans (fixed counts marked), **observed vs theoretical** findings by severity, and **what the internet can see**
  (services on reachable hosts, which are on a host with findings, the hosts worst first). Below, an **Explainers** block (Why this verdict, New threats, Breaching SLA, How a finding's risk
  score is worked out) opens from the numbers above it; the existing detail cards follow under **More detail**. Severity and likelihood are always a glyph and a word as well as a colour.
  Observed means the scan saw the exposure itself; theoretical is a version-based CVE not yet confirmed. No new endpoint; the counting is in `transforms.ts` (`observedVsTheoretical`,
  `servicesSummary`, `openBySeverity`, `openLine`), unit-tested, with browser tests in `e2e/risk-dashboard.e2e.ts`.
- **An Attack paths view on the Surface map** (Overview → Exposure), beside Treemap and Attack graph: every attack path as a card with its chain from the internet to the impact, most
  likely first, filterable by severity, with crown-jewel steps marked. A step opens the path drawer. `?sec=exposure&map=paths` links straight to it.
- **"New versus fixed, last four scans" tile on the Work dashboard** (#221). Paired bars per scan (new in the danger colour, fixed in the success colour), labelled by date, with a legend and a
  sentence for screen readers, drawn from the overview's `history` (#212). Pure helper `trendModel` in `transforms.ts`, unit-tested; browser test in `e2e/work-verified.e2e.ts`.
- **Risk dashboard** (#218). Risk opens on a new first sub-tab, **Dashboard** (Dashboard, Attack paths, Findings), that explains the rating: the verdict with its rules, what-if and trust notes (the content of the old Security posture slide-out); where the score comes from (open findings by risk band and area, the highest 0-100 scores with their reasons); whether there is a clear attack path (the most likely ones, their entry point and what they reach, or an explicit "No attack path found"); crown jewels with open issues or linked to a risky host; ageing and SLA (past SLA, oldest, over 30/60/90 days, overdue hosts linking to Work → Triage); and regressions. Everything is worked out in the browser from data the tabs already load, so the demo needs no new data. Sensitive data is shown as "Not collected" (the model records no PII signal, only the leak tag; tracked in #219). Unit tests for the aggregations, `e2e/risk-dashboard.e2e.ts`, and the axe suite covers the new screen.
- **A Work dashboard** (#215). Work now opens on **Dashboard** (beside Triage and Changes): six headline numbers (in the queue, overdue with the oldest
  in days, due in 3 days, no owner, waiting on owner, findings fixed since the last scan), the order of work as bars with the bottleneck tagged,
  SLA health per priority (on track, due soon, overdue), the five hosts to **do next** in the Triage order with a button to each brief, and workload
  by owner with a highlighted **No owner** row and an Assign action. Every tile opens Triage already filtered; the filter shows as a clearable chip.
  It is all counted in the browser from the Triage list (`workDashboard()` in `transforms.ts`, unit-tested), so there is no new endpoint and the
  public demo has it too. "Fixed since last scan" is the number of resolved findings `/changes` already returns, blank when there is no earlier scan.
- **A "By fix" lens on Work → Triage** (#217). Engineers fix things, not hosts: **By host | By fix** (By host stays the default; the choice is remembered per browser)
  groups the queue by the one change that closes it ("Close Redis 6379 to the internet"). Each row has the priority, the fix, *closes N findings · M hosts · K owners*,
  what is overdue, to escalate or waiting on a ticket, an SLA bar, and expands by owner (with a "No owner" group) to the hosts with their step and ticket; each host keeps
  its Brief / Escalate button and ticket chip. The stage strip and filters work in both lenses. The triage payload gains `fixes`, grouped by the same rule as a brief's actions.
  Tests: `backend/tests/test_work_fixes.py`, `src/test/transforms.test.ts`, `e2e/work-by-fix.e2e.ts` and an axe screen.
- **A finding shows where its hosts are in the work pipeline** (#214). Every Findings row, Overview worklist row, Inventory row and host drawer now carries
  small chips: a pill per stage that has hosts ("1 Escalate", "1 Waiting"), the owner and the ticket with its state. A finding's drawer opens with a
  lifecycle rail (Found, Identified, Owner, Escalate, Ticket, Fixed, Verified; the furthest-behind open host is "now") and a table of its hosts, each with
  one next action named for its stage: Identify, Find owner and Escalate open that host's brief, Open ticket opens the ticket panel on top of the drawer.
  Fixed and Verified are greyed for now (Fixed follows the ticket closing; Verified waits for #212). The server adds a `work` summary to each issue in
  `GET /findings` and to `GET /findings/{id}`, computed in one pass, and the demo data carries it. Tests: `backend/tests/test_work_summary.py`, the rail
  in `src/test/transforms.test.ts`, `e2e/work-state-chips.e2e.ts`, and an axe screen for the finding drawer.
- **Verified and Reopened: did the next scan confirm the fix?** (#212). A host whose ticket is closed now carries `work.outcome` in the Triage list and the brief:
  **Verified** when none of the findings the ticket covered is open in the next scan, **Reopened** when one still is (a chip in the Next step cell and the brief head);
  null otherwise. The overview also carries `history`, the last four scans as new versus fixed. `stage` and `priority` are unchanged. Tests: `backend/tests/test_work.py`,
  `frontend/e2e/work-verified.e2e.ts`. The "New versus fixed" tile in the Work dashboard follows the dashboard.
- **The Work queue and card restyled to the mock-up** (#210). Each Triage row reads **Priority · Host and why · Next step · SLA**: the reasons (crown jewel,
  KEV, risky port) sit under the host instead of in a tooltip; the next step is a coloured pill with a real **Brief / Brief anyway / Escalate** button (it used to
  run into the "Needs owner, criticality" text and read as a sentence); the SLA has a bar (red when overdue or P1, amber for P2). The strip is labelled **Work**.
  "Seen as" moved into the Host cell so the table fits a 1440px window beside the rail. In the brief: a **Ready to escalate** (or **Waiting on the owner**)
  badge, the owner's actions as a checklist (decorative: the owner ticks them off in their own system), a primary **+ Create ticket** and the ticket's state.
  No API change. Only the two Triage visual baselines changed.
- **Create ticket from the escalation card** (#208). Step 3 of a host's brief has **Create ticket** (or **Manage ticket KEY** once one is linked),
  which opens the same ticket panel as the Triage row on top of the brief; the brief refreshes when a ticket is created or changed. While the panel is
  open the brief underneath ignores its keys, so Escape closes only the panel (which still asks before discarding) and j/k don't move to another host.
  `GET /triage/brief` returns `ticket: {url, state}`. In the public demo the panel opens and the demo refuses the write, as it does from Triage.
- **The Work tab follows the order of work** (#205, part 2 of 2). Work → Triage now has an **order-of-work strip** (1 Identify, 2 Find owner,
  3 Escalate, Waiting on owner, Closed, each with a count and a filter, and how many hosts are overdue), a **Priority** column (P1 to P4 and the time left
  on its SLA, or how many days overdue) and each row says its next step. The list is most urgent first: priority, then the least time left, then the most
  issues. A host's brief is now **three steps**: *Is it ours?* (status and the evidence), *Who owns it?* (the owner, or owners suggested from related hosts
  with a one-click Use) and *Escalate to the owner*: risk, exploitability, criticality and what it sits next to, why it has this priority, the kill chain,
  the actions expected from the owner (one per distinct fix, ending with the reply-by date), **Copy as message** and the optional AI steps. Settings →
  Defaults gets **Work priority SLA (days)**. A host already in the CMDB counts as identified, so it isn't left at step 1. The old "Recommended
  remediation" section is the actions list in step 3.
- **Work tab data: stage, priority, SLA clock and owner actions** (#205, part 1 of 2). Every host in the Triage list
  (`GET /triage`, field `work`) and its brief (`GET /triage/brief`, field `work`) now says where it is in the order *identify, find the owner, escalate,
  wait on the owner* (`identify | owner | escalate | waiting | closed`), a priority **P1 to P4** with its reasons, and an SLA clock. Priority starts from
  the asset's risk band and is moved by what is known: a host that isn't identified yet is never below P3, a host connected to a crown jewel (sharing
  its server, or on an attack path with it) goes up one band, "not ours" leaves the queue and "shouldn't exist" is a decommission. The clock counts from
  the earliest first-seen date against a new setting, `priority_sla_days` (default P1 7, P2 14, P3 30, P4 90), and gives days left, overdue and the due
  date. The brief adds owners to suggest (from hosts sharing the server or domain; never applied) and the actions expected from the owner, one per
  distinct fix plus a reply-by line. All of it is worked out at read time from what is already stored, so the list and the brief agree. The public demo
  data carries it.
- **Light versions of Emerald, Violet and Amber** (#201). Every colour now has a light and a dark look. The light / dark button in the Theme menu (and the
  sidebar footer in the Original layout) switches it; Classic also keeps Auto, the other three are dark unless light is chosen, so nobody's current look
  changes, not even on a light OS. Light is dark-for-dark pixel-identical underneath: every colour and surface in `designs.css` is now `light-dark()`,
  and the hard-coded white overlays and black shadows are two tokens (`--ov`, `--sh`), so the dark screens are unchanged (checked pixel-by-pixel on all
  three colours in the Rail and Original layouts). The light palettes pass axe (WCAG 2.1 AA) on every screen the dark ones do. An installed theme that
  starts from one of these colours and says `"scheme": "light"` now gets its light version for anything it doesn't set itself. The run log and file
  preview stay a dark terminal, as in Classic. An online theme catalog is tracked in #203.
- **Installable themes** (#182). **Settings → Appearance** can install a theme from pasted text, a `.json` file or an https address, list it beside
  the built-in colours, switch to it, check an address-installed one for a newer version, and remove it. A theme is data, never code: a name, a
  light or dark scheme, an optional base skin and layout, and colour, radius and shadow tokens from a fixed allowlist (format in REFERENCE.md).
  Every theme is validated in the browser before it is shown for review, and again each time it is read back from storage, so a damaged or hostile
  entry is dropped and the look falls back to Amber. The tokens are set through the DOM style API, so the strict CSP (no inline styles, no remote CSS)
  is unchanged. An address is fetched by the server (`POST /api/themes/fetch`: https only, port 443, no credentials in the URL, public addresses only
  and pinned against DNS rebinding, no redirects, 64 KB, 10 s), because the page itself can't reach other sites. The public demo installs pasted
  or file themes but has no address field, as it has no server. Light variants of Emerald, Violet and Amber and an online catalog are tracked in #201.
- **The Pages deploy now checks itself** (#191). After deploying, a `verify` job fetches every built file from the live site (cache bypassed) and fails the
  workflow if any is the wrong size, so a file GitHub published as 0 bytes (it has happened three times, #188, #190) turns the run red instead of leaving a blank
  demo. The check is `.github/scripts/verify-pages.sh`, retried a few times for slow publishes. DEV.md now also says the Pages source must stay "GitHub Actions".
- **The Work tab in two stages** (#194). *Identify*: Triage shows "N of M hosts identified" (an asset status, an owner and a criticality) and what each row
  still needs; **Identify ▸** opens criticality, owner and team on any host, not only an Investigating one. *Brief*: **Brief ›** opens a remediation brief
  (`GET /api/scans/{id}/triage/brief?host=`): the priority score and why, issues worst first with exploitability, attack paths, the ATT&CK kill chain, the
  fix plan, hosts sharing its servers and an optional AI suggestion. The score is the Assets list's score (a golden test checks they agree), so no new
  score exists. A host that isn't identified opens with **Brief anyway**: a soft gate, nothing is locked. The public demo carries the briefs.
- **The Security posture card explains its rating** (#193). Click it for a slide-out with every red and amber rule, fired or clear (a fired rule opens its findings),
  what closing the rules that set the rating would change ("close the 2 red rules and this becomes Needs attention"), and how far to trust it: the change since
  the last scan, how many sources ran, and what was not collected. The overview payload gains `rules` (all 14, with a label) and `what_if`; `reasons` is unchanged.
  The public demo carries them too. A clear rule means nothing was found by the sources that ran, and the slide-out says so.
- **Three Overview cards open a slide-out** (#192). Click a row of **Exposure by asset class** for the hosts in it (most issues first, live-only filter; a host opens the host drawer). The **ATT&CK radar** shows the tactic's count on hover or keyboard focus, and a corner, a tactic row or a technique chip opens a slide-out (techniques, findings worst first, hosts, links to Findings and MITRE); these chips no longer jump to the Findings tab, and no longer show the "↗". **CVE confidence** cells (and the row's badge) open the CVEs of that confidence with KEV, EPSS and CVSS, and the hosts behind them. All of it filters data the page already has, so the public demo gets it too.
  - New severity dots (`.sev-dot`) for these lists: the `.sg-dot` "high" colour is green because it was made for AI-suggestion confidence, so the port and technology drawers showed high-severity hosts in green (fixed in #195, below).
- **The public demo gets the sidebar and several invented companies** (#185). The GitHub Pages demo now has the same Rail
  sidebar as the app (Rail, Sidebar and Chapters; Settings → Appearance works) and a Scans page listing five fictional
  companies, each with its own history: `brightlane.example` (improving), `kestrel-health.example` (worsening),
  `quarry-bank.example` (steady, green), `lumen-logistics.example` (improves, then a regression) and `acme.com`.
  - **How:** `tools/demo_companies.py` holds the data (reserved `.example` domains, RFC 5737 IPs, invented people);
    `seed_demo_db.py` seeds every company (`--only` picks some) and `export_demo_snapshot.py --all` writes one snapshot
    per company plus an `index.json`. The page fetches a company's file when it is opened, so the JS no longer bundles
    the snapshot. Routes live in the hash (`#/c/kestrel`) because Pages can't serve deep links.
  - **Limits:** only the latest scan of each company opens; earlier scans show in the Scans list and the trend and
    Change views. New scan and the credential Settings tabs are stubbed; Original isn't offered.
  - **Tests:** a backend test that every company is invented and exports; unit tests for hash routing and date shifting;
    `e2e/demo-site.e2e.ts` runs the built demo with no backend. acme.com's export is unchanged (the golden test passes).
  - **Fixed on the way:** the demo's `scrollTo` effect returned a Promise, which React took for a cleanup function and
    crashed the page when navigating (current Chrome's `scrollTo` returns a Promise).
- **Visual polish: inset logo, themed tab icon, wells, segmented bars, 3D CVE matrix** (#184).
  - **Logo:** the sidebar logo sits in an inset pill with a glowing badge; when the Rail collapses it shrinks to the badge alone. Emerald's Original sidebar gets the same pill.
  - **Tab icon:** drawn in the current colour and updated when you change it (`src/favicon.ts`, a `data:` URL the CSP already allows). `favicon.svg` stays as the fallback.
  - **Wells in every colour:** the surface map, findings trend and ATT&CK radar sit in a recessed well in Classic, Emerald, Violet and Amber (tokens `--well`, `--well-border`, `--well-shadow`). The Classic Overview baselines change for this.
  - **Segmented bars:** Technologies and Exposed services draw a solid fill over a segmented track in all four colours.
  - **CVE confidence:** inset rows that lift and take the accent border on hover and keyboard focus (reduced motion respected); the card no longer stretches to its neighbour's height.
  - **Saved colour opens the Rail:** an old `asm-design` choice keeps its colour and opens the default Rail, not Original (changed from #181).
  - **Fixed:** Exposed services bars were scaled to the first row (a risky port), not the largest count, so any bigger port ran past its track and showed as 100%. They now scale to the largest count.
  - Tests: favicon and migration unit tests; `e2e/designs.e2e.ts` for the tab icon, the collapsing logo, and wells, segments and the matrix lift in each colour.
- **Orbit rail layout, quick theme controls and Settings → Appearance** (#181). The look of the app is now a **layout** and a **colour**, chosen independently:
  - **Layouts:** **Rail** (the new default: an icon strip that slides out over the page when you point at it or focus it, or stays expanded), **Sidebar** (always open, each section with a short description), **Chapters** (the same sidebar, numbered; the Overview reads as one scroll and the sidebar highlights where you are) and **Original** (each colour's own shell, exactly as released in #177).
  - **Colours:** Classic, Emerald, Violet and Amber in every layout. Classic keeps light, dark and auto (a Mode control in the theme popover); the other three were dark only at that point (light versions: #201). Amber is still the default.
  - **Overview sections:** in Rail, Sidebar and Chapters the sidebar splits a scan's Overview into five sections (Posture, Exposure, Threats, Change, Hygiene) and lists Inventory, Risk, Work and Outputs under "Dig deeper". The open section is in the URL (`?sec=exposure`), so reload, Back and copied links work. The existing cards are only regrouped; nothing is removed.
  - **Bottom of the sidebar:** a **Scans** button (shows the open scan, e.g. acme.com · Dec 4) that opens the scans list and New scan; a **Settings** cog; an expandable **Theme** button (colour, slide-out or expanded, Classic's mode, and a link to more settings); and Sign out.
  - **Settings → Appearance** (new tab, also `/settings/appearance`): pick the layout from a sketch of each, the colour, and the Rail's behaviour. A **More themes** card marks where downloaded and marketplace themes will go; layouts and colours are entries in one registry (`src/designs.ts`), so adding one is data, not new plumbing. No marketplace is built yet.
  - The choice is saved as one object (`asm-theme-prefs`); an old `asm-design` value opens as Original in that colour. The static public demo is unchanged (no sidebar), apart from the new default colour handling.
  - Styles are in `frontend/src/layouts.css` on top of the colour skins; the open view (tab, filters, section) moved to `src/viewState.ts` so the sidebar and Results share it. No backend change, no new dependency, no inline styles.
  - Tests: `designs.test.ts` (defaults, one-field fallback, migration, storage unavailable), `e2e/designs.e2e.ts` (default, popover, Appearance, sections in the URL, Scans button, Chapters, every link reachable and unobstructed in 12 layout × colour combinations at 1280 and 390 wide), and axe on the new layouts. The Settings visual baselines gain the Appearance tab.
- **Overview charts: gauge, rings and sparkline** (#179). The four cards at the top of Results → Overview now draw their figures as well as stating them, in every design:
  - **Security posture:** a semicircle gauge with red, amber and green zones and the needle in the scan's band. It shows the existing RAG rating, not a new score.
  - **Findings:** a severity ring (critical to info) with the total in the middle, and a sparkline of the total across the scans in the selected window.
  - **Assets in scope:** a ring of live web hosts out of hosts in scope. **Attack paths:** a segmented bar by category. **Scan coverage & not collected:** a ring of passive sources collected, in place of the thin bar.
  - Plain SVG in `components/Charts.tsx` with the geometry in `src/chartGeometry.ts`, coloured by the design tokens. Every chart has a text label naming its values, the numbers stay as text, and empty data draws an empty track. No backend change.
  - Tests: `chartGeometry.test.ts` (ring lengths, gauge angles, sparkline edge cases), `e2e/overview-charts.e2e.ts` (each chart in every design, no overflow, click-through), and the Overview in the axe and visual suites. The Overview visual baselines are updated.
- **Design picker: Emerald, Violet and Amber** (#177). Four swatches in the sidebar footer (in the corner on the public demo) switch the look of the whole app, and the choice is remembered in this browser (`asm-design`) and applied before the first paint.
  - **Amber is the default**; **Classic** is the original look and the only one with light, dark and auto. The browser test suite stays on Classic (its saved session pins it), so existing tests and the Visual baselines are unchanged apart from the swatch row.
  - **Emerald:** green-black glass with one glowing green accent and a framed workspace. **Violet:** a top pill navigation (the sidebar becomes the header bar, with the scan list as a left rail), lifted rounded panels and segmented bars. **Amber:** a navy bezel, amber accent and recessed chart wells.
  - Each design covers every page, drawer and state, including the ticket panel, the Run page, Settings and the demo, and collapses on narrow screens. Nothing about behaviour changes; the three are dark-only, so the light/auto button is disabled while one is active.
  - Styles live in `frontend/src/designs.css`, scoped to `<html data-design="…">`, and ship in the same single hashed stylesheet (no inline styles, no web fonts, no new dependencies).
  - Tests: `src/test/designs.test.ts` (saved value, unknown value, unavailable storage), `e2e/designs.e2e.ts` (default, persistence, keyboard, every navigation target reachable in each design) and axe on nine screens in each design (`e2e/a11y.e2e.ts`). The Visual baselines gain the swatch row.
- **Enriched tickets, backend** (#169). A ticket opened from Triage now carries everything the console knows about the host, in three sections:
  - **Description:** the host's exposure (status, URL, addresses, ports, technology), then each open finding with its severity, risk score, CVEs (with KEV, EPSS and CVSS), version confidence, ATT&CK techniques, first seen, regression and evidence, and the other hosts it's on.
  - **Triage:** decision, owner, team and criticality; the kill chain (ATT&CK tactics in order, with their techniques); each attack path through the host, step by step with its technique IDs; and the hosts sharing its servers.
  - **Remediation:** the built-in fix for each finding, highest risk first (findings sharing a fix are one step), why it matters and its NVD, KEV, CWE, OWASP, NIST and ATT&CK references, then how to break the attack paths and verify.
  - One Markdown subset is rendered per provider: Markdown for GitHub, the same structure in Atlassian Document Format for Jira, plain text for ServiceNow. A body over a provider's limit is cut with a note; on ServiceNow the whole text also goes on as the first work note.
  - Values that come from a scan are escaped, so a target can't put a link, an image or an @mention into the ticket.
  - New endpoints for the Triage panel: `GET …/triage/ticket-draft` (the draft and what the provider supports), `POST …/triage/ticket` with reviewed `title`, `sections`, `note` and `links`, `POST …/triage/ticket-comment` (a comment, or a ServiceNow work note; the description is never rewritten), `POST …/triage/ticket-state` (close, reopen or in progress: GitHub issue state, Jira workflow transitions, ServiceNow incident state, with the findings resolved or put back as if it changed in the tool) and `POST …/triage/ticket-ai` (numbered remediation steps from the local model, escaped and marked advisory).
- **Enriched tickets, Triage panel** (#169, closes it). **+ Create ticket** now opens a drawer with the ticket as it will be sent: title, Description, Triage and Remediation, each shown rendered with an **Edit** switch to its Markdown and a **Reset**. Add notes and links; on Remediation, **Suggest with AI** appends the local model's steps under an advisory heading. **Create ticket in GitHub/Jira/ServiceNow** sends exactly what's shown, once, however often it's clicked. A linked ticket gets **Manage ticket**: post a comment with links, or close, reopen or mark it in progress, with an optional note. Closing resolves the host's findings straight away. Edits you haven't sent ask before the drawer closes. The demo is read-only: **Manage ticket** opens on its linked tickets, but comments and status changes are refused like any other write. Every host's draft is in the demo snapshot and the golden test, so a change to what tickets say shows up in review.
- **CMDB sync from ServiceNow** (#36). Settings → CMDB → **Sync now** reads each target's hosts from the ServiceNow CMDB (`cmdb_ci`, by FQDN, name or IP) with the existing ServiceNow connection, read-only. It stores owner, support group and business criticality (1 → crown jewel, 2–3 → standard, 4 → low) and fills the latest scan's Triage owner, team and criticality only where they're empty: anything set by hand is kept. Every completed scan applies the stored details the same way, after carry-forward. Criticality feeds the risk score as it does when set by hand. The demo is read-only, so it refuses the sync like any other write. With the new-critical events webhook, this closes #36.
  - Triage rows not yet under investigation now show their owner, team and non-standard criticality, so what a sync (or an earlier edit) set is visible before anyone opens the workflow.
- **Golden master for the read model** (`backend/tests/test_golden_snapshot.py`): every results endpoint the UI uses, on the seeded acme.com with the clock frozen, must match `tests/golden/acme_snapshot.json`. It guards the coming refactors (#105, #39), which should change nothing the app serves. `ASM_UPDATE_GOLDEN=1` re-records it.
- **Image smoke workflow** (`.github/workflows/image.yml`): builds the image, runs `make smoke`, starts it the way `make up` does, and checks health, sign-in and that a protected route needs a session. Weekly, on demand, and gating on PRs that change the image.
- **Mutation testing, weekly and advisory** (`.github/workflows/mutation.yml`): mutmut on the allowlist, scope, risk and redaction modules, Stryker on the frontend's transforms and table sort. The run summary lists the surviving mutants per module, which points at thin tests.
- **Accessibility and visual checks gate CI.**
  - **axe-core** runs on 16 screens in light and dark (`e2e/a11y.e2e.ts`) and fails on any serious or critical WCAG 2.1 AA violation. It starts with nothing baselined.
  - **Visual snapshots** of Overview, Findings, Triage, Attack paths and Settings at desktop and phone widths (`e2e/visual.e2e.ts`), compared in the pinned Playwright image with frozen clocks. `npm run e2e:update-snapshots` rewrites them.
  - **Fixed:** text contrast. The green, red, amber, blue and faint-grey tones failed WCAG AA (4.5:1) as text on their own tints, in light and dark, on nearly every screen. Each tone moves to the nearest shade of the same hue that passes. Filled pills use the theme's ink colour, the "off" chip icons use a dashed outline instead of 40% opacity, links in running text are underlined, and the Run page's progress bar has a name.
  - **Fixed:** the Findings "All sources" filter could stay sized for the raw tool keys after the friendly names loaded, cutting off the status filter beside it. Chromium keeps a select's first measured width; it now remounts when its labels change.
- **ESLint gates CI** for the frontend: typescript-eslint plus the React hook rules, which catch the hook bugs tsc can't. `fetch` is allowed only in `src/api.ts` and the demo, so every request goes through the one data seam. The 17 first-run findings were all fixed, not baselined.
  - **Fixed:** the Overview's "Needs attention" list memoised its row click handlers without the navigation callbacks they call. They were stable, so nothing broke, but a change upstream would have left the rows calling a stale navigator.
- CI and the Pages build run on **Node 22**, as the Docker image already did. Node 20 is past end of life, and dependency-cruiser needs 22 or later.
- **Architecture checks gate CI.**
  - **Backend:** import-linter contracts. `app` sits over four independent route modules, which sit over the new `web.py`. The scan pipeline, ticketing and background jobs never import the HTTP layer.
  - **`tests/test_architecture.py`:** nothing below the HTTP layer imports it (new modules included); no new import cycles; a well-formed, acyclic stage registry with active stages off by default; every `/api/` route except the three public ones returns 401 without a session.
  - **Frontend:** dependency-cruiser rules. No cycles, components never import pages, the data layer never imports UI, and pages import only the known page edges.
  - Each rule was shown to fail on a planted violation.
- **Changed:** `err`, `body` and `validation_response` move from `app.py` to `asm/web.py`. This removes an `app` ↔ route-module import cycle that late imports were papering over.
- **Property tests and coverage floors.** `backend/tests/test_properties.py` (Hypothesis, 20 tests) checks invariants for every input, not just examples:
  - the ten tool-output parsers never crash on hostile output
  - the scope filter rejects suffix tricks (`notacme.com`, `acme.com.evil.net`) and exclusions remove whole subtrees
  - the allowlist rejects control characters, unknown binaries and paths outside the run folder
  - redaction leaves no host, IP or email behind
  - the risk score stays 0–100 and rises with severity and criticality
  - CI now fails if backend line coverage drops below 82% (82.8% today), or if the Vitest data-layer files drop below their floors in `frontend/vitest.config.mjs`.
  - **Bug found and fixed:** the DNS stage crashed when dnsx output carried a bare number or `true` where a record list belongs (`parse_dnsx`, `parse_dnsx_ptr`). Such a value now counts as no records.
  - CI runs Hypothesis derandomised (400 examples per test), so results are reproducible; local runs explore at random.
- **Static checks gate CI.** ruff (lint, bugbear, bandit security rules, async pitfalls), mypy (`check_untyped_defs`, with a per-module baseline that may only shrink, #155) and Semgrep. Semgrep runs the house rules in `.semgrep/asm.yml` (no process spawning outside the runner, no `shell=True`, no `dangerouslySetInnerHTML`) plus the registry rulesets. Dev tooling moves to `backend/requirements-dev.txt`.
  - **Fixed on the way:** the AI Markdown renderer now escapes `"` too, a blind `pytest.raises(Exception)` checks for the real `InvalidTag`, a test's `zip()` is strict, and pyupgrade cleanups.
  - **Raised:** #155 (mypy baseline), #156 (exception chaining), #157 (cookie fingerprints ignore value patterns).
- **IPs and DNS sort by column header (#109).** IPs sort by address (as numbers, so .9 comes before .100), by host count or by netblock. DNS records sort by host, type or value. On a phone, DNS rows stack instead of squeezing the value column.
- **Technology chips follow the CVE's CPE (#102).** CVE findings from the intel stage now store the CPE they came from (migration 025 adds `findings.cpe`). Inventory and Triage colour a technology by it, so the demo's PAN-OS CVE now colours "Palo Alto GlobalProtect".
  - A CPE whose product isn't in any technology's name falls back to its vendor. The chip's tooltip then says "(vendor match)".
  - Findings without a CPE keep the old name match.
- **Each host of a shared finding resolves on its own (#139).** A finding that covers several hosts now tracks which of them are resolved. Migration 024 adds `finding_hosts.resolved_at` and `resolved_by`, and backfills them from resolved findings and closed tickets.
  - **How a host resolves:** when its ticket closes, or by hand with *Mark resolved* in the finding's detail. The finding resolves when its last host does, and reopens when any host reopens.
  - **Where it shows:**
    - Findings: "2 of 3 hosts resolved", with the open hosts named on hover
    - the detail view: each host as open or resolved
    - reports: "Affected (still open)", plus an "Already resolved on" line
  - **Counts:**
    - **Per host** (Triage, host evidence, asset risk): a host's share of the finding drops out once that host is resolved.
    - **Overall:** the finding still counts until every host is resolved.
  - **Whole-finding status:** setting a whole finding to resolved resolves every host; setting it back to open reopens them.
- **Triage and linked tickets carry to the next scan (#135).** When a scan completes, it inherits the previous scan's triage for every host it found again: asset status, note, owner, team, criticality and the linked ticket. Hosts that are gone don't inherit anything. Anything already decided on the new scan wins.
  - **Ticket state carries too:**
    - **A ticket that closes later** resolves the new scan's findings as well, whether the Triage badge or the background poller sees the change.
    - **A ticket that was already closed** doesn't re-resolve findings the new scan found again. Those show as regressions instead (#88).
- **Regressions: a resolved finding that comes back is flagged (#88).** When a scan completes, each finding takes the verdict it had in the previous scan of the target, matched the same way as its first-seen date (area, title and host). Migration 023 adds `findings.regression`.
  - **Resolved before, found again:** the finding opens with a red *Regression* flag. The flag stays while the finding stays open in later scans.
  - **False positives carry over,** with their note, so they no longer have to be marked again after every scan.
  - **Where regressions show:**
    - an amber overview reason, "N regressions: resolved before, found again"
    - a `regression` tag and filter chip on Findings
    - their own section in Changes, apart from new findings
    - a headline line that reports and notifications include
  - Regressions still count as new findings, so a high one still triggers the scan-complete notification.
  - The demo's latest scan shows one.
- **Sortable column headers (#109).** Click a header to sort, and click again to reverse.
  - **Where:** Triage (Host, Issues, Asset status) and the host table inside each finding (Host, Risk). Risk and Issues sort highest first on the first click.
  - **Accessibility:** each header is a button and carries `aria-sort`, so screen readers announce the order. The keyboard works too.
  - **Phones:** the sortable headers stay as a row of sort buttons above the stacked rows.
  - **Default:** with no column chosen, the existing order stays.
- **Agent / MCP endpoint probe (#33).** A new active stage, off by default, that checks whether your AI-agent and MCP endpoints answer without authentication.
  - **What it sends:** for each live AI-agent or MCP host (up to 25), one unauthenticated GET, then the standard MCP handshake on `/mcp`: `initialize`, `notifications/initialized` and `tools/list`. No credentials and no tool calls. Redirects are reported, not followed, and only public addresses are contacted.
  - **Asks first:** it waits at the stage's confirmation checkpoint before sending anything. The Run page shows **Confirm and start** and **Skip this stage**; skipping doesn't cancel the scan, and nothing is sent.
  - **Findings:** a server that lists its tools without authentication is high; one that opens a session but doesn't list tools is medium.
  - **Logged:** every request goes to `agent/probe-log.jsonl` in the run folder, with time, target, request kind and result.
  - **Demo:** shows a stubbed result. The demo never sends anything.
  - **Older scans:** they show the probe as turned off, not as a new stage to run.
- **Closed tickets resolve findings on their own (#87).**
  - **Before:** closing a linked GitHub, Jira or ServiceNow ticket resolved the host's findings only when someone opened Triage and the ticket badge refreshed.
  - **Now:** a background poller re-checks every linked ticket on each target's latest completed scan every 15 minutes. It uses the same rules as the badge: a closed ticket resolves the findings, a reopened one puts them back, and a finding that names several hosts waits for every host's ticket to close.
  - **Limits:**
    - The poller only reads from the provider.
    - It does nothing for a provider with no credentials saved.
    - It checks at most 50 tickets per provider in each pass.
    - Each pass that checks anything is logged.
  - **Setting:** change how often it runs with `ASM_TICKET_POLL_MINUTES`; `0` turns it off.
- **Ticketing settings you can read and test (#93).**
  - **One card per provider:** GitHub Issues, Jira and ServiceNow each get a single card that holds all of that provider's fields, with one **Save**, one **Test connection** and one **Remove**.
  - **Secrets stay masked; other fields don't:** URLs, users, repo names and project keys are now plain fields that show their saved value. Tokens and passwords stay masked and are never sent back.
  - **The preferred provider is a choice:** a select that lists only providers with every required field saved. Any other value is refused.
  - **Test connection:** makes one read-only request.
    - GitHub: reads the repo.
    - Jira: reads the project.
    - ServiceNow: reads one incident.
    - The result is either success or a clear reason, such as "ServiceNow rejected the user or password".
  - **Webhook tests:** both notification webhooks get a **Test** button that sends one clearly labelled test message.
  - **API:**
    - New `POST /api/tickets/test/{provider}`.
    - `/api/secrets` now gives each field's `kind`, the saved `value` for non-secret fields, and a `ticketing` map of which providers are fully configured.
  - **Safer saving:**
    - URLs and webhooks must be full `http(s)://` addresses, and repo names and project keys must have the right shape.
    - Ticket requests follow redirects only within the same host, so credentials never go anywhere else.
    - If a save fails partway, what you typed in the remaining fields is kept.
- **A clearer Inventory (#99).**
  - **The asset list has one format per column:**
    - *Host*, with its IP and HTTP status underneath.
    - *Risk*: the 0–100 risk chip plus severity counts.
    - *Technology* and *Ports* as chips.
    - *TLS*: one chip, "N d left", amber under 30 days and red once expired.
    - *Asset status*.
    - *Hosting*: chips for third party, CDN / WAF or cloud, which wrap instead of running off the edge.

    This replaces the old comma lists, raw dates and an overflowing Flags column.
  - **Severity colour:** technology and port chips are coloured by the worst open finding that names them, for example a KEV CVE on Spring or "PostgreSQL exposed on port 5432".
  - **Shared evidence:** the expanded asset now shows the same host evidence as Triage's *Evidence*, from the same API payload, so the two can't disagree. It includes the host's findings with severity tags, and each finding opens on click. The asset's own facts sit beside it: status, risk and why, TLS, hosting, and discovered via.
  - **API:** `/assets` gains `evidence`, the same object as `/triage`'s `detail`, which gains `tech_severity`, `port_severity` and a finding `id`.
  - **Colours in both themes:** the risk-score chips and Triage's severity tags now use the theme colours. Their fixed pastel text was hard to read in the light theme. A risky-port chip's red, which had no style before, now shows.
- **One "Asset status", in Triage and Inventory.** Triage's "Decision" is now **Asset status**, and Inventory's "Category" column shows the same status in the same chip:
  - **In CMDB** for a known host.
  - The status set in Triage, for example "Investigating", plus "· in CMDB" when the host is also known.
  - A dashed **Needs review** with the evidence-based suggestion under it. The *Undecided* filter is renamed to match.
  - Setting a status in Triage changes what Inventory shows.
  - Inventory no longer suggests a category for a CMDB host. Before, five demo hosts in the CMDB read "Ours, not in the CMDB" or "Investigating" there while Triage said they were known. The redundant "not in CMDB" flag is gone too.
  - Triage has a **Hide hosts already in CMDB** toggle (with a count), so the list can focus on what needs review. The status chip counts follow it.
  - The asset detail's "Triage" line is now "Asset status", and its "Set asset status" button opens the host in Triage for every host.
- **CMDB hosts are listed in Triage (#94).** Hosts already in the CMDB now appear in Work → Triage with an "in CMDB" marker, so their linked tickets, owners and notes can be seen and filtered, for example ACME-482 on `billing.acme.com`. Being known, they never count as *Undecided* (their decision reads "Known (in CMDB)"), get no category or AI suggestion, and still don't count as unknown assets. "Add to CMDB" now marks a host instead of removing it from the list. The triage API gains `in_cmdb` on each host.
- **Ticket status filter in Triage (part of #94).** Work → Triage has a "Ticket status" filter (any, ticket open or ticket closed, each with a count), read from the last state seen for each host's linked ticket. A host's ticket is now shown whatever its decision: hosts not under investigation show it read-only, with its last state, where before only "investigating" hosts showed a ticket at all.
- **Ticket badges refresh by themselves (#87, interim).** While a scan's Triage tab is open and the browser tab is visible, each linked ticket's state is re-polled every minute, and once more when the browser tab comes back into view. A ticket closed or reopened in GitHub, Jira or ServiceNow now updates its badge, resolves or reopens the host's findings, and refreshes the counts without a page reload or a click on ↻. Nothing polls while Triage is closed; a server-side poller is still #87.
- **New-critical events webhook (#36, webhook half).** A new opt-in secret, `notify_events_webhook` (Settings → Sources & keys → Notifications), receives one JSON event per critical finding the target's previous scan didn't have, when a scan finishes (every open critical on a first scan; false positives and resolved findings excluded), at most 20 per scan. The event (`finding.critical.new`, version 1) carries the scan and the finding's facts: hosts, CVEs, KEV, EPSS, CVSS, exploitability and first seen; the schema is in the README. It is separate from the summary webhook, whose behaviour is unchanged, and a failure posting to one no longer stops the other. The CMDB sync half of #36 is not part of this.
- **ServiceNow tickets (#32).** "Create ticket" can open a ServiceNow incident (Table API, `POST /api/now/table/incident`) summarising a host's findings, and the badge polls its state: 6 Resolved and 7 Closed count as closed, so closing the incident resolves the host's findings (#31); 1–3 count as open; 8 Canceled reports "unknown", so a canceled incident neither resolves nor reopens anything. Settings → Ticketing has four new keys, stored in the encrypted secret store: instance URL, user, password and an optional assignment group. The instance URL must be https (plain http only to this machine), and status never sends the credentials to a ticket URL on another instance. `ticket_provider` accepts `servicenow`; with several providers configured and no preference, GitHub, then Jira, then ServiceNow is picked. Built and tested against a local fake of the Table API (`backend/tests/fake_servicenow.py`), never a real instance; a browser test opens, closes and resolves an incident through the UI against it.
- **Resolved findings, and auto-resolve from a closed ticket (#31).** Findings have a fourth status, *Resolved*, next to observation, verified and false positive. Like a false positive, a resolved finding stays listed (a "Resolved" option in the status filter and bulk actions) but leaves the counts, RAG, issues, charts, attack paths and new tickets. When the ticket-status badge on a host sees its linked ticket change to closed, the host's open findings in that scan become resolved, marked "by ticket", with their earlier status kept. If the ticket reopens, only those findings go back to their earlier status; a finding someone resolved or re-triaged by hand is left alone. A state the provider can't report ("unknown") changes nothing, and the badge then shows the last state seen. Linking a different ticket forgets the old state. The sync runs when the badge polls (opening the host in Triage, or ↻); there is no background poller yet. A host's asset risk score now ignores its false-positive and resolved findings (before, a false positive could still set it). The demo stubs the connector: `agent.acme.com` has an open ticket and `api.acme.com` a closed one that resolved its two nginx findings. **Migration `020_resolved_status.sql`** adds `findings.resolved_by`, `findings.resolved_from` and `triage.ticket_state`.
- **The full `npm audit` is a CI gate.** The dev tooling moved to vitest 5 and esbuild 0.28, which clears the last advisories (tinypool, @vitest/mocker, esbuild's dev server), so `npm audit` over the whole tree, dev dependencies included, now blocks merge like `pip-audit` and the shipped-dependency audit. No config changes were needed; the app bundle grew by 398 bytes and the demo build loads without errors.
- **Browser tests (Playwright).** `npm run e2e` drives the real app in Chromium: the built frontend and uvicorn against a seeded synthetic `acme.com` database on `127.0.0.1` (`frontend/e2e/server.mjs`). The specs cover login (a wrong token refused), opening a scan from the list, every results section, the findings risk score, "why" and SLA overdue chip, the finding detail in the wide-screen pane and the phone drawer, Settings → Defaults (an SLA and the risk weights saving, surviving a reload, an out-of-order weight refused, reset), the Run page's authorisation-blocked warning, and the export-token card (shown once, accepted by a script, refused once revoked). A screenshot spec captures the main screens at 1280 px and 390 px. A new `e2e` CI job gates every PR and uploads the screenshots. `npm run typecheck` now also checks the specs.
- **Tunable risk-score weights (#30).** Settings → Defaults has a "Risk score weights" card with every value behind the 0–100 risk score: severity points (critical 40, high 30, medium 18, low 8, info 2), exploitability points (act-now 30, verify 12), exposure points (takeover-prone 10, risky open port 8, agent/MCP surface 6, internet-facing 5, no TLS 4) and the exposure cap (22), the crown-jewel and low-value multipliers (1.3, 0.6), and the age bump (5 points after 30 days). Points are 0–100 and multipliers 0–2; saving refuses values that break the documented order (a higher severity, act-now or crown jewel can't count for less than the level below it). "Reset to defaults" fills in the documented values. Weights apply when results are read, to the findings list, finding detail and assets, so a saved change re-scores every scan at once (no migration). A value set to 0 drops out of the score's "why", and while any value differs from the default, scores also list "custom weights". The band cut-offs (70 / 45 / 25), a standard asset's ×1.0 and a defer verdict's 0 stay fixed. The demo, which has no Settings, scores with the defaults.
- **Remediation SLA and overdue findings (#28).** Settings → Defaults has a "Remediation SLA (days)" card with a target per severity. The defaults are critical 7, high 30, medium 90 and low 180; info has no target. A finding open longer than its target, counted from first seen, gets an "Overdue · open Nd (SLA Xd)" chip in the findings list and the detail pane. The findings list, detail and `export.json` carry `age_days`, `sla_days` and `overdue`, computed when results are read (no new scan traffic and no migration). False positives are never overdue. The synthetic demo now shows an overdue critical: its PAN-OS finding first appears in scan 3.
- **Read-only export tokens (#29).** Settings → Defaults → Export API tokens creates named tokens, shown once and stored only as SHA-256 hashes. Each shows its last use and can be revoked. A token sent as `Authorization: Bearer` can call only `GET /api/scans` and `GET /api/scans/{id}/export.json`, without a browser session. Every other route still needs a session (and CSRF for writes), and the token never creates a session. The README documents a curl example. New table `api_tokens` (**migration `019_api_tokens.sql`**).
- **Email security posture card.** Per-domain SPF / DMARC (with subdomain policy) / MTA-STS / TLS-RPT / BIMI / DNSSEC and the MX list, read from the email stage's `posture.json` — collected all along but never surfaced. Shown on the overview and the Risk tab via a new `GET /api/scans/{id}/email-posture`.
- **robots.txt paths in the endpoints view.** The Allow/Disallow paths a live host advertises now appear as a "From robots.txt" source alongside historical and ZAP-crawled URLs — prime recon the scan was discarding.
- **security.txt presence.** Whether each live host advertises a disclosure contact, as a check/cross badge in host detail and an "N of M live hosts" line on the Coverage card. Stored on `assets.security_txt` (**migration `011_security_txt.sql`**).
- **Structured CVSS.** The NVD base score is now a sortable finding field and a chip rather than only evidence text (**migration `012_finding_cvss.sql`**).
- **New `webfiles` stage** (light-touch): fetches `/robots.txt` and `/.well-known/security.txt` directly for each live web host, because BBOT's own modules for these are conditional and often emit nothing. Two ordinary GETs per host, no attack traffic, skipped in a passive-only run.
- **Exploitability verdict.** Every CVE-backed finding carries an *act now* / *verify* / *defer* tag, combining CISA KEV, FIRST EPSS (≥0.10) and CVSS as an ordinal gate rather than a product: KEV or high-EPSS plus high/unknown CVSS is *act now*, threat-flagged but lower severity is *verify*, no current threat signal is *defer*. The tag is a sort key on the Findings tab (surfaced ahead of CVSS within a severity band) and a chip, so the short list of things to fix today is explicit.
- **Scan-completion webhook.** An operator-configured endpoint (`notify_webhook` secret, Slack-compatible payload) is posted a change summary when a scan finishes — new/resolved findings, live-host and port deltas, RAG movement — so continuous scanning can alert instead of waiting to be checked.
- **Continuous monitoring.** A target can be re-scanned on a cadence (24h / 7d) from the results header. Each run clones the last confirmed scan into a *fresh* scan — copying scope, authorisation and options — so diffs and trends accumulate; an in-app scheduler runs due schedules, skips any target already scanning, and re-checks authorisation every run. Off until a schedule is created. **Migration `013_schedules.sql`.**
- **Agent / NHI surface inventory.** The AI-agent / MCP surface is now a first-class non-human-identity inventory (`GET /api/scans/{id}/agents`): every agent/MCP/model/digital-twin host with posture derived from already-collected data — reachability, TLS state, edge, risky ports and its own finding counts. No new traffic.
- **Ticketing (Mobilize).** A **Create ticket** action on a host in the Triage workflow opens a **GitHub or Jira** ticket summarising its findings and links it back on `triage.ticket`; the linked ticket shows a live **open/closed** badge polled from the provider. The `tickets` package backs `POST /api/scans/{id}/triage/ticket` and `GET …/triage/ticket-status`; provider is auto-picked or set via `ticket_provider`, with credentials in Settings → Ticketing. Create is one-way push; status was display-only until #31 (above).
- **First-seen date & age.** Each finding and asset records when it was first seen for the target, inherited across rescans (matched on area + title + host); the Findings list shows an `age Nd` chip and the finding/host detail shows “First seen ‹date› (‹age› ago)”. **Migrations `015` + `016`** — 015 adds the columns, 016 backfills every target’s scan history (oldest-first) so older scans show it too. Sets up SLA/overdue on tickets.
- **Exposed-files probe.** The light `webfiles` stage now also GETs a short allowlist of classic leaks (`.git/config`, `.git/HEAD`, `.env`, `.svn/entries`) and raises an exposure finding on a real 200 (HTML catch-alls ignored). Secret values are never stored — a `.env` finding lists variable names only.
- **Machine-readable export.** `GET /api/scans/{id}/export.json` returns every asset and finding (CVEs, KEV/EPSS/CVSS, exploitability, first-seen) plus scan metadata, as a downloadable JSON for external tooling; a “Download JSON” card sits on the Reports tab.
- **Unified business-risk score.** Every finding and asset now carries a 0–100 risk score and a band (critical / high / medium / low), combining three axes that were previously read separately: technical severity + exploitability verdict, live exposure (internet-facing, risky ports, agent/NHI, subdomain takeover, no-TLS — capped so exposure can't dominate), and a **manual business-criticality** you set per host in Triage (*crown jewel* / *standard* / *low*, default standard; `crown_jewel` ×1.3, `low` ×0.6). An asset's score is the max of its own exposure-based score and its worst finding, so a criticality bump lifts the whole host. Each score shows a plain-English "why" (the factors that drove it). Scoring lives in a pure `risk` module (no new scan traffic); criticality is stored on `triage.criticality` (**migration `017_asset_criticality.sql`**). Turns the separate severity / exploitability / exposure signals into one sortable number an exec can read.
- **Synthetic demo dataset.** The public demo and the in-app Demo tab now run against a generated fictional company (`acme.com`: four scans, documentation-range IPs, reserved `.example` lookalikes) instead of a redacted real scan. `tools/seed_demo_db.py` builds it through the app's own migrations and write paths, so risk scores, first-seen ages, scan-to-scan changes and attack paths are computed, not hand-written; edit its host and finding lists to showcase a new feature. `tools/export_demo_snapshot.py` now exports only allowlisted synthetic targets and refuses any other scan unless `--allow-real` is passed (which redacts as before), so a real scan can't reach the public demo by accident.

### Changed
- **A verified leaked secret always ranks critical.** One found by the leaked-secrets stage scored 45 (high) on a standard live host and 27 (medium) on a low-value one, because it has no CVE to raise it. It now scores at least 70, like a public `.env` file, on any host. Closes #289.
- **One SLA clock: the host's P1–P4 priority** (#264). The per-severity remediation SLA (critical 7 / high 30 / medium 90 / low 180 days) and its Settings card are gone; a stored `sla_days` setting is ignored. A finding's `age_days`, `sla_days` and `overdue` now come from the priority clock of the hosts it is still open on (the one with the fewest days left), so the findings list, the Risk dashboard and the Work tab can no longer disagree. Findings of medium and low severity become overdue sooner, on their host's P3 or P4 target.
- **The risk score has floors for the cases that must top the queue** (#257). After criticality, a CISA KEV CVE whose version was fingerprinted on the host, a confirmed subdomain takeover (dnsReaper *confirmed*, or baddns *CONFIRMED*) and a publicly served `.env`, `.git` or `.svn` file score at least **70, critical**. A banner-only KEV CVE, a takeover that is not confirmed and an open database or Docker API port score at least **45, high**. Before this, a KEV CVE on a low-value host scored 39 (medium), a confirmed takeover 40 and an open MongoDB 43. The floor is the first reason listed, and the Risk dashboard's score explainer names the floors.
- **baddns takeover findings record baddns's own confidence** (`confidence`: CONFIRMED → confirmed, HIGH/PROBABLE → probable, else unconfirmed), so only a confirmed one reaches the critical floor.
- **Port 2375 is titled "Docker API"**, no longer "Docker API (unauthenticated)": the scan sees the port open, not whether it asks for authentication (#261). Its open findings show as new once, on the next scan, because the title changed.
- **Starting an active run needs an explicit confirm on the server** (#260): `POST /api/scans/{id}/start` answers 428 without `?confirm=active` when an active stage or switch is on (a resume is exempt). The Review page sends it. **Scheduled runs never send active traffic**: the clone drops active stages and switches, including when the template has no stage list.
- **Risk weights must keep a critical finding at medium or above**: Settings refuse `critical` + `live` points below 25 (#263).
- **Findings moved from Risk to Work; the host Triage tab has no sub-tab.** Risk is now Dashboard and Attack paths; Work is Dashboard, Findings and Changes. The host-by-host Triage table
  (By host and By fix, bulk decisions, CMDB add) is still served at `?tab=triage` for the Work dashboard tiles and existing links, but is no longer in the tab bar: its per-host controls now live on each finding's Triage tab.
  The Findings tab's side pane and its j / k keys are gone, replaced by the page.
- **A full-history gitleaks scan is clean** (#235). `.gitleaksignore` lists the two fake secrets in an old
  version of the event-log test by fingerprint, so `gitleaks detect` passes locally as well as in CI. REFERENCE.md
  now says CI scans the commits each push or PR adds, not the full history.
- **README counts thirteen Results tabs** (#233). It said eleven; the tab table gains the Work **Dashboard** row beside Triage.
- **The finding drawer's rail now shows Verified and Reopened** (#231). Verified was greyed because nothing fed it; the per-host rows on `GET /findings/{id}` now carry `outcome` (the host's `work.outcome`), the rail's Verified step is done once every open host is verified and turns into a current red **Reopened** step when any host is, and the host table shows each outcome chip. The `verified` hook on `railSteps` / `LifecycleRail` is gone. The demo data's finding details carry `work` (summary and rows) for the first time, so the public demo's finding drawer now has the rail too. Tests: `test_work_summary.py`, `src/test/transforms.test.ts`, `e2e/work-verified.e2e.ts`.
- **README covers the new Work and Risk screens** (#226). "From finding to fix" now points to Risk → Dashboard, adds the Verified step to the ticket journey, and has a "Seeing it at a glance" part for the Work dashboard, the By fix lens and the finding chips. Documentation only.
- **CI skips the slow jobs for docs-only pull requests** (#229). A new `changes` job lists the files a pull request touches; if they are all root-level `*.md` files or `screenshots/`, `backend`, `e2e` and `visual` skip (they read "skipping"). `sast`, `secrets` and `frontend` still run, and any other change, any push to `main`, runs everything.
- **The Security posture card opens the Risk dashboard** instead of a slide-out (#218), and the sidebar's Risk link lands there. The rating explainer is now a panel on the dashboard (the slide-out kind is kept).
- **README explains how risk, priority, the SLA clock and the ticket journey work** (#213). A new "From finding to fix" section gives the real defaults (score parts, bands, P1 to P4 rules, SLA days, the four steps) and what each saves the security and engineering teams. It replaces the two older Work bullets in "Findings and triage". Documentation only.
- **`Results.tsx` split into one file per tab** (#105). The 4,483-line page is now a 236-line shell over `pages/results/`: eleven tabs, three shared panels and `shared.tsx`. It's a pure move: every one of the original 4,319 code lines appears once, unchanged except for `export` keywords. The e2e suite, axe and the visual snapshots pass unchanged. dependency-cruiser now enforces that tabs never import each other.
- **The scan read model is one package** (#39). `asm/scan_view/` now owns serialisation, age and grouping: `grouping.py` (issue titles and keys, tags, tech names), `age.py` (first seen, the previous scan, SLA), `model.py` (`ScanView`, the overview, what changed) and `serialise.py` (`build_finding_view`, `build_assets_view`, `build_findings_view`, `build_triage_view`, `build_ips_view`, `build_export_view`). `api_results.py` keeps only the HTTP routes, each a thin call to one view. A pure move, checked definition by definition: the golden master is unchanged and `export.json` is byte-identical on the seeded scans. An architecture test keeps callers on the package interface, an import-linter contract keeps the read model out of the HTTP layer, and the package type-checks fully, so it leaves the mypy baseline (#155). This differs from the issue in one way: `api_results.py` stays as the routes module (the HTTP layer needs one), rather than being deleted.
- **One status-label component** (#113). `<Chip tone size>` in `components/ui.tsx` replaces eight separate styles (`.badge`, `.pill`, `.sevtag`, `.rchip`, `.vconf-badge`, the `.chip.risk-*` risk chips and their inline copies), so a severity, risk band or RAG status looks the same on every screen. `.chip` stays for things you click (filters, entity links) and for the Inventory row, which shows technology, ports, TLS and hosting in one format. Severity order (`SEVS`) now has one definition, in `transforms.ts`. Fifty repeated inline `style={{}}` margins and alignments became utility classes. Badge sizes and paddings shift slightly as they converge; the visual baselines were reviewed and re-recorded.
- **Source keys, cloud keys and webhooks have typed fields (#140).** These cards now follow the ticket-provider cards:
  - **Multi-part keys:** Censys, AWS and Azure get a labelled field per part instead of one colon-joined string. The parts are joined the same way as before, so saved keys keep working.
  - **Google Cloud:** the service-account JSON is checked before saving, and the whole file can be pasted.
  - **Test buttons:** *Test* appears only on keys with a read-only check. `/api/secrets` now says which keys have one, in a new `testable` field.
  - **Webhooks:** the cards say URL rather than key and stay masked, because the URL is the credential. Their test button reads *Send test message*.
- **Home loads without rebuilding every scan's overview (#120).** The rating, headline numbers and severity counts that Home and the trend chart show are now stored per scan on first read, in a new `overview_cache` table (migration 022). Database triggers clear a scan's row whenever anything its overview reads changes: a finding's status, a triage decision, a re-run stage, its assets, scope or DNS records. So Home always matches the Overview tab.
- **One confirmation style: the two-click button (#110).** Destructive actions now confirm in the app instead of with a browser pop-up. The first click arms the button: it turns red and says what will happen, for example "Click again: delete acme.com and its run folder". The second click does it. An armed button disarms on its own after a few seconds.
  - **Was a browser pop-up:** deleting a scan, revoking an export token, clearing all known assets, and clearing or extending an approval's end date. Pressing Enter in the date field follows the same two steps.
  - **Had no confirmation at all:** removing a saved key, an integration's settings, an AI provider or an uploaded cloudlist export.
  - *Retry all* now uses the same shared button. Bulk triage keeps its "Set N hosts…?" bar, because it shows the count.
- **Optional Overview cards say when they fail (#107).** Agent / NHI surface, Email security posture, Discovered emails, ATT&CK coverage and What changed used to disappear silently when their data failed to load, which looked like "nothing to report". Each now keeps its frame and shows a one-line "Couldn't load … · Try again". While loading they still stay hidden.
- **Findings filters are kept in the URL (#106).** The severity chips (`?severity=critical,high`), Area, Source and Status now survive a reload and travel in a copied link, as the tab and search already did. Status stays out of the URL while it's the default, *Open*. The chips also report whether they're on to screen readers (`aria-pressed`).
- **One confirmation checkpoint for any stage (#121).**
  - **Generic gate:** any stage can now pause for the operator with `Runner.await_confirmation`. Gates are keyed by scan and stage, and released with `POST /api/scans/{id}/stages/{stage}/confirm`, which re-checks authorisation. ZAP uses it, and its existing routes and responses are unchanged.
  - **Status:** the stages status lists every stage that is `waiting`; `zap_waiting` stays.
  - **Timeout:** an unanswered checkpoint now skips its stage after 24 hours, with the reason "confirmation timed out". It used to wait forever and hold the scan slot. Time spent paused counts towards the 24 hours.
  - **Late confirm:** a ZAP confirm that arrives after the checkpoint timed out or was cancelled gets a 409, and does not save the host choice.
- **One set of theme colours (#111, #112).**
  - **Declared once:** each theme colour is declared once with `light-dark()`, instead of three times (light, the OS dark setting, and the manual override).
  - **The saved theme now sets `color-scheme`:** native controls such as selects and scrollbars follow a manual Dark or Light choice. They used to stay in the OS theme.
  - **Hardcoded colours use theme tokens:**
    - Three different ambers now use `--warn`.
    - The AI purple is now `--ai`, and the run-log colours are `--log-*`.
    - Fallbacks to undefined variables are gone. Because `--bg-raised` was never defined, the AI output box was dark navy in the light theme.
  - **Dead CSS removed:** about 40 rules that nothing uses (`covbar`, `heatmap`, `metric-*`, `status-strip` and others), plus the duplicate `.chip`, `.chip-ico` and `.exrow` rules.
  - **Screenshots:** the screenshot spec also shoots every main screen in dark mode. Before and after this change, the only pixels that differ are the amber status dot and the Advisory tag's text, which has slightly more contrast now.
- **The Results view lives in the URL (#106).** The tab and its filters are now in the query string, for example `?tab=triage&ticket=closed`. A reload keeps the view, Back and Forward move between tabs, and a copied link opens the same filtered view. This covers the Triage status, ticket and search filters, the Inventory search and asset status, the Findings search, and every link filter.
- **Inventory filters by asset status (#104).** A new "Asset status" select replaces the "Not in CMDB" chip. It offers Needs review, each Triage status and In CMDB, each with a count, and filters to the same hosts as the matching Triage chip.
- **Ticket providers sit behind one interface (#38).** `backend/asm/connectors.py` is replaced by a `tickets` package: `tickets/github.py` and `tickets/jira.py` each provide `configured`, `owns(url)`, `create_issue` and `issue_status`, and `tickets.get_provider()` picks one from the `ticket_provider` secret, then auto-detect (GitHub first), or from a linked ticket's URL. The endpoints no longer know which providers exist, so a new adapter (ServiceNow, #32) is one module plus one line in `PROVIDERS`. No behaviour change: the same endpoint tests pass against the old and new code. Ticketing had no tests before; `tests/test_tickets.py` now covers selection, both adapters (HTTP stubbed) and both endpoints.
- **No more coloured side stripes (#59).** Seven rules drew a thick coloured `border-left` accent. Toasts, the error box, the AI summary teaser and the finding's AI section now carry their tone on a full 1 px border with a light tint of the same colour (good and bad toasts still differ, the error box still reads as an error, and the AI blocks keep their purple). Evidence instances and kill-chain step hosts, which used a grey guide line, are now tinted panels. The seventh, the old "posture hero" block (`.posture-hero` and its `.ph-*` helpers), was no longer used anywhere and is deleted. A new browser spec (`e2e/styles.e2e.ts`) checks each component has no side stripe and keeps its tone, and saves a screenshot of each.
- **Dependency audits are now CI gates.** `pip-audit` is clean with Python 3.12 and now blocks merge. A new `npm audit --omit=dev` gate covers what ships to the browser (React). The full `npm audit` stays advisory: its four known findings are all in dev-only tooling (vitest's tinypool and @vitest/mocker, and esbuild's dev-server advisory, which doesn't apply because the build uses only esbuild's build API). Fixing them needs vitest 5 and esbuild 0.28, both major bumps. The README's CI table is corrected (tsc was already a gate).
- **A scheduled run needs an authorisation end date (#72).** A schedule can't be created from a scan whose authorisation has no `valid_until`, and that date can't be cleared (wizard or renewal) while a schedule uses it. The scheduler tick and Run now block a template with no end date, recording "authorisation has no end date" on the schedule row, separate from "expired on …". Manual scans, re-runs and stage re-runs keep the optional date. **On deploy, existing schedules whose authorisation has no end date become blocked** until an operator sets one from the Schedule menu (the #65 renewal path); no default date is filled in. A clone failure in the tick now records "couldn't prepare the scheduled run" (shown as "Run failed …") and logs the error with its traceback; it still retries at the next interval as before.
- **Quieter scan-completion webhook.** The notifier now fires on a *worse* overall status (not any change), so improvements are silent but still recorded in scan history. A first scan notifies only when its status is worse than GREEN or it has high/critical findings; a clean first scan is silent. New high/critical findings, new live hosts and newly opened ports still notify as before. (#54)
- **Attack-surface-first overview.** The surface map and "Needs attention" worklist now lead the overview, stacked full-width with the findings heatmap directly below; the worklist scrolls after ~6 rows, the tail cards stay visible when empty, and every detail slide-out supports up/down (k/j) navigation through the list that opened it.
- **Finding facts are fields, not title text.** KEV, EPSS, CVE ids, version-match confidence and
  every affected host are stored on the finding (`kev`, `epss`, `cves`, `confidence`, and a new
  `finding_hosts` table) instead of being written into the title and parsed back out by each
  reader. Titles no longer carry "(CISA KEV …)" / EPSS text; the UI shows them as chips.
  **Migration `010_finding_facts.py`** backfills existing findings from the old title encoding and
  rewrites their titles, so scan-to-scan comparisons stay like for like. Back up `data/asm.db`
  before upgrading: older builds read KEV/EPSS from titles and won't see the migrated data.
- **One redaction module** (`redaction.py`) for every output that leaves the machine: the share pack,
  AI input, the Copy-for-AI export and the demo snapshot, each with its own policy. A final
  exact-value sweep ("seal") replaces any known host, IP or email a section forgot to pass through.
  The scan's root domain is now always `asset-01` and is hidden everywhere in the share pack,
  including its filename.
- **One scan-results view** (`scan_view.py`) derives issues (grouped by area and group, at the worst
  open severity), tags such as *takeover* and *KEV*, overview counts and the links behind them,
  and the compare-with-previous-scan, for the dashboard, findings, reports and the AI digest alike.
- **One stage registry** (`stages.py`): each stage's title, traffic tier, dependencies, switches,
  tools, labels and raw-output folder live in one `StageDef`. The UI reads it from the new
  **`GET /api/stages`** instead of keeping its own copy.
- **Frontend data seam.** Every request goes through one adapter, so the in-app Demo tab and the
  public demo behave like the live server: the demo answers from its snapshot, refuses writes, and
  fails loudly (naming the path) instead of rendering an empty page. Scan reads share one cache
  (`useScan`), and triage or status changes refresh every tab that shows them. The paths a demo
  snapshot serves are listed once, in `frontend/src/demo_paths.json`, which the exporter also reads.

### Fixed
- **BBOT running out of time before it finds anything is a failure, not a clean result** (#374). The stage said "done" with no live hosts, though nothing had been checked. If only a later BBOT pass gets stuck, the stage still fails, but what the other passes found is saved and that pass's earlier findings stay open. The same goes for the takeover checks. The check on hosts found late in a scan no longer calls them all gone when it ran out of time, and "Re-read output" fails, rather than starting BBOT, when there is nothing saved to read.
- **ZAP's error and version findings no longer tell you to rotate a secret nobody saw** (#361). Error pages, version headers, suspicious comments and oversized redirects now have their own advice and ATT&CK technique, and so do listable storage buckets. Scores don't change. If you had switched off one of these fixes on a host's Triage tab, it comes back once, because its text is new.
- **Technologies are no longer reported from a cookie's name alone when its value should match too** (#157). A version that only a cookie shows is now picked up as well.
- **A scanned page can no longer send the screenshot browser to a private address** (#337). A script or meta refresh could lead it to loopback, private or cloud metadata addresses, and save what it found there as a screenshot. Its requests now go through a small proxy inside the container that refuses any address that isn't public, and WebRTC can no longer send packets around it. Needs the rebuilt image.
- **A scan's stages and switches are locked the moment a launch is accepted** (#298). They could still be changed in the instant between the active-traffic check and the scan reading them, which could have turned on a stage nobody confirmed. A scan that can't start, for example because its folder is damaged, now says so in its log and ends as failed, or stays resumable if you were resuming it.
- **Output that can't be read no longer counts as a clean result** (#340, #351). If dnstwist, openSquat, testssl.sh, tlsx or dnsReaper writes only something the app can't read, the stage now fails and a re-run keeps its earlier findings. When only one domain or host is affected, the log says so, the rest carry on and the stage still finishes. testssl.sh and dnstwist also keep their earlier findings when they time out, and the second takeover check (baddns) now runs even if dnsReaper fails. A page that breaks off before the length its server gave can still show an exposed file, admin page or key, but a re-run no longer closes one because of it.
- **Comparing scans no longer calls a port closed, or an old finding new, when its stage didn't run** (#339). Ports that weren't looked for are listed as not checked. A finding known before a scan that skipped its stage is listed as seen before and no longer sends a new-finding notification, unless it is critical (or always ranked critical), affects a new host, or was resolved and came back.
- **Sites with a self-signed, expired or mismatched certificate are now checked** (#332). The technology, exposed-file and admin-page checks treated them as not answering, so they missed firewall, hypervisor and backup consoles that use the certificate they shipped with. A page read whose certificate doesn't verify is now tried once more without that check. It still connects only to the public address that was checked, and sends no key, cookie or sign-in. The answer could come from someone else's server, for example through an old DNS record, so exposed-file and admin-page findings made this way say to check that the server is yours, and re-running a stage never closes a finding on such an answer. Technologies, `robots.txt` paths and the `security.txt` contact read this way are kept without that note. The TLS stage still reports the certificate itself. Sites that only offer TLS 1.0 or 1.1 are still missed. The next scan can therefore show more technologies, CVEs and admin pages on hosts that haven't changed.
- **A skipped stage no longer makes problems look fixed** (#327). If a stage is skipped, fails or isn't part of a scan, the findings it reported before are now listed as not checked instead of resolved. That covers the Changes tab, reports, notifications, the fixed count in the scan history and the verdict on a closed ticket. When the stage runs again, a finding keeps its first-seen date and false-positive verdict from the last scan that checked, however many scans ago that was. It used to look back past a single failed stage only. A stage that skips itself because it has nothing left to test, such as one whose only host was taken down, also counts as not checked.
- **One malformed line in a tool's output no longer fails its stage** (#317). A port of `Infinity`, a number thousands of digits long or very deeply nested JSON crashed the parsers for BBOT, naabu, dnsx, tlsx, cdncheck, cloudlist, dnstwist and checkdmarc. The line is now skipped.
- **An IP address shared with a CDN or third-party host stays marked as shared** (#296). The host read last used to decide, so co-hosting and Work priority could treat a CDN address as your own server.
- **A redirect can no longer take the front-page, `robots.txt` and `security.txt` fetches out of your scope.** The technology stage's front-page fetch, and the web files stage's `robots.txt` and `security.txt` fetches, followed a redirect to any public host, so an excluded, DNS-only or third-party host could get a request. They now follow one only to the same host or another in-scope host that is neither, as the exposed-file checks already did. The web files stage also skips a DNS-only host that has a saved web address. Where the front page redirects is still recorded, by name only. **Two results can change:** technologies on an outside page are no longer credited to your host, and a `security.txt` that redirects to a site outside your scope counts as missing. Closes #314.
- **Fixed exposed files now close, and one on someone else's host is no longer yours.** Re-running the web files stage kept an old `.env`, `.git` or `.svn` finding, at a critical 70, once nothing was leaking any more. It now closes each one whose file was asked for again and got an answer; one that got no answer (a timeout, a 408, 429 or 5xx) stays open, and the stage summary counts it in `files_not_checked`. A redirect for one of these files is no longer followed to a host outside the scope, excluded or DNS-only, so that host gets no request and its file isn't reported against yours. A 403 or a refused redirect counts as an answer, so the finding closes even if a firewall is only blocking the scanner. A malformed redirect or a reply that breaks off no longer fails the stage. The critical floor now names these files instead of covering everything the stage reports, so no score changes today. Closes #295.
- **The public demo shows the merged scoring, SLA and coverage changes, and no longer depends on the day it was exported** (#270, #279). The demo data is re-exported after the score floors (#269), the single SLA clock (#264), the buckets stage (#268) and the coverage-card fixes. The exporter now runs as of a fixed instant (`--as-of`, default `2026-12-12T12:00:00Z`, the visual snapshots' clock): on the real clock, an export from 21 December on showed vpn.acme.com's certificate as expired, because the seed's dates are fixed. The same seed now exports the same files, byte for byte.
- **The coverage card no longer says the TLS stage reads crt.sh** (#267). It now reads **TLS handshake (tlsx)**, which is what the stage does (one handshake per host), with a description of what it checks.
- **A finding keeps its first-seen date and its false-positive verdict when its title count, its host order or the CVEs in a roll-up change** (#265). Findings now carry a `fingerprint` (migration `029`, backfilled): source tool, area, the title without its counts and plurals (so the CVE, port or signature stays) and the sorted host set. A rescan matches on it first and falls back to the old area + title + first-host key, so a host joining a finding still matches. A renamed host or an IP change still counts as a new finding.
- **The SLA clock no longer moves when the oldest finding is resolved** (#264). Each host's clock start is kept (`host_clock`, migration `028`) and stops only when nothing is open on the host. A host that joins an old finding starts from the day it joined (`finding_hosts.first_seen`), and a raised priority can only bring the due date forward instead of making the host overdue at once.
- **KEV and EPSS feed age is recorded, and an EPSS outage no longer hides CVEs** ([#262](https://github.com/high5ive-64/asm-console/issues/262)). The intel stage summary carries `kev_fetched`, `epss_fetched` (UTC) and `epss_unavailable`. A cached KEV catalogue used after a failed download is reported with its real age ("from 41 days ago"), not "yesterday's". CVEs whose EPSS lookup failed get their own *low* roll-up ("EPSS unavailable") instead of joining the info "low exploit likelihood" list. If KEV was never fetched (no cache, download failed) the intel stage fails, so the incomplete-scan banner shows.
- A KEV CVE whose fingerprinted version is **outside** every affected range no longer raises a high "Known-exploited vulnerability" finding; it joins the low-likelihood CVE list (#258).
- A stage that failed in the previous scan no longer resets first-seen dates (the SLA clock), false-positive verdicts or regression flags for its findings: they carry over from the last scan where the stage ran (#259).
- **A finding's Triage tab no longer scrolls sideways on a phone.** The lifecycle rail's hidden step labels were positioned against the page instead of the rail, so they widened the whole page at 390px; the rail is now their positioned container. Browser test in `e2e/finding-triage.e2e.ts`.
- **High-severity hosts no longer get a green dot in the port and technology slide-outs** (#195). Those two lists reused `.sg-dot`, whose "high" is green
  because it was made for AI-suggestion confidence, so the worst hosts looked fine. All four severity lists now use one helper, `sevDotClass` in
  `transforms.ts` (red for critical and high, amber for medium, grey otherwise), with a unit test and a browser test for each drawer.
- **The live demo no longer stays blank or unstyled when the CDN serves an empty file** (#188). Minutes after #187 merged,
  GitHub's CDN answered 200 with a 0-byte body for the stylesheet and two company files, though the deployed artifact held
  them at full size. Browsers kept those copies for up to 10 minutes, so desktop showed "The demo data didn't load" and a phone
  showed plain text. Re-running the deploy fixed the CDN; the page now heals itself: the data loader retries an empty or
  unreadable file once, bypassing the cache, and a start-up check re-fetches an unapplied stylesheet the same way.
  Tests: `src/test/demoCompanies.test.ts` and a browser test that serves empty files.
- **On a phone the logo pill is a full pill again**: the collapsed-rail circle (a desktop rule) was applied to the stacked
  phone header and drew a small dark disc behind the name (from #184).
- **The light web fetches can't be pointed at an internal address by DNS rebinding either (#172).** The technology-fingerprint and web-files stages, both on by default, fetch pages through the same public-address check, which had the probe's gap: `urllib` looked the name up again to connect, and redirects were followed by `urllib` too. Each fetch now resolves the host once, refuses it unless every answer is public, and connects to that address while still naming the host (Host header, TLS SNI and certificate). Redirects are followed by hand, up to 10, and each hop is checked and pinned the same way. The pinning code the probe used now lives in `asm/safe_http.py`, shared by both.
- **The agent probe can't be pointed at an internal address by DNS rebinding.** It checked that a host resolved only to public addresses, but `urllib` then looked the name up again to connect, so a name that answered public once and private the next time could steer the probe inward. Each host is now resolved once, refused if any answer is non-public, and every request connects to that pinned address. The URL's hostname still goes in the `Host` header and TLS (SNI and certificate checks). The probe no longer goes through an HTTP proxy, where the proxy's own lookup would undo the pin.
- **The IPs tab and graph show documentation-range IPs again (#150).** Python 3.11.4+ counts 203.0.113.0/24 and the other documentation ranges as private, so the demo's IPs tab was empty while its overview counted 8 public IPs. Both places now share one `scope.is_inventory_ip`, which drops only internal, loopback, link-local and multicast addresses.
- **The demo no longer ages (#103).**
  - **The problem:** the demo snapshot has fixed dates, but the UI compares them with today. vpn.acme.com's certificate would have read "expired" from 22 December, while its finding still said "expires within 30 days".
  - **The fix:** the exporter now stamps `exported_at`. The demo moves every date in the snapshot forward by the whole days since then, so "today" is always the export day: the certificate stays 9 days from expiry and SLAs stay exactly as overdue. This applies to the public demo and the in-app Demo tab. CVE ids are never mistaken for dates.
- **Phones: no more sideways scrolling (#81).**
  - **The problem:** at 390 px wide, Home, Overview, Findings, Triage and Settings were up to 976 px wide, so the whole page scrolled sideways.
  - **Every screen now fits:**
    - Grid columns can shrink (`minmax(0, 1fr)`).
    - A wide table scrolls inside its card.
    - Card headers wrap.
  - **Stacked tables on phones:** the Findings issue-group table, Inventory's asset table and the Triage table turn each row into a block, with a small label above every value. This replaces the Detail column squeezed to one letter per line, and the expanded rows as wide as the whole table. An issue group's header keeps the badge, title and chevron on one line and wraps its details underneath.
  - **ATT&CK radar:** long side labels such as "Resource Development" were clipped at every width. They now break onto two lines and fit.
  - **Regression test:** the screenshot spec now fails if any screen is wider than its viewport.
- **Failed loads, long lists and bulk changes say what's happening (#107, #108, #110).**
  - **Failed loads:** when a tab can't load (Changes, IPs, Assets, Findings, Triage, DNS), it now shows "Couldn't load …" with the reason and a *Try again*. Before, it showed "Loading…" for ever. A DNS failure no longer looks like an empty record list.
  - **Long lists:** Changes lists over their cap (findings 300, hosts 200, DNS changes 400) get a *Show more (N left)* button. Before, the finding and host lists only said "…and N more", and the DNS changes stopped without saying so.
  - **Bulk changes:** setting an asset status for several hosts, or adding several to the CMDB, now asks "Set N hosts to …?" first.
- **"Criticality" is no longer clipped (#91).** The Investigating workflow's label column now fits its longest label; it used to read "CRITICALI".
- **A finding counts on every host it names (#101), and a finding's risk matches its drawer (#114).**
  - **Every named host:** a finding that names several hosts used to count only on its first host in some places. It now appears in every named host's evidence (Triage *Evidence* and the Inventory detail), raises every named host's asset risk, and is listed on every named host's ticket.
  - **Auto-resolve:** closing a host's ticket resolves a shared finding only once the tickets of all its hosts are closed. Reopening any of them puts it back.
  - **Matching risk:** each row in the Findings list now shows the same risk as the drawer it opens, scored on the whole issue: worst severity, most exposed and most critical host, earliest first-seen. Before, rows were scored on their first host only.
- **Faster reads and no silent gaps in history (#119, #120).**
  - **Indexes:** migration 021 indexes `findings(scan_id)` and `scans(root_domain)`. Almost every results read filters on these. The findings index deliberately leaves out `status`, so findings keep coming back in the order they were recorded.
  - **Trend series:** now limits to the newest 12 scans in SQL, instead of loading them all and keeping 12.
  - **Logged failures:** when one scan's overview can't be built, Home and the trend chart still skip it, but the error is now logged instead of vanishing.
- **One ticket per host, and ticket calls no longer stall the server (#115, #116).**
  - **One ticket per host:** creating a ticket for a host that already has one now returns 409 with the existing link, so a retry or double click can't open a duplicate external ticket. While a ticket is linked, Triage hides "+ Create ticket"; the button disables itself while a create is in flight, and a new × unlinks a ticket.
  - **Ticket calls off the event loop:** GitHub, Jira and ServiceNow calls now run in a worker thread, so a slow provider no longer blocks every other request.
- **One severity order (#117, #118).**
  - **Unknown severities are refused:** a finding with a severity outside critical, high, medium, low and info is now rejected when it's recorded. Before, it was stored and then made the overview, changes, notifier and reports fail for the whole scan.
  - **One definition:** every severity rank (sort order, risk rank, attack-path weight) now derives from `findings.SEVERITIES`.
  - **One open-findings filter:** every "open findings" query uses `findings.OPEN_SQL`, so a new closed status can't be missed in one place.
- **Overlap and block-reason hardening (#73).** Stage re-runs (retry, re-run all, run new stages) now refuse with "a scan for this target is already running" while another scan of the target is in progress; a consolidate-only retry sends no traffic and is still allowed. A scan launched by the scheduler, Run now or re-scan is visible to that overlap check immediately, not only once it reports `running`. A clone failure in Run now records "couldn't prepare the scheduled run" on the schedule and returns a clear error instead of an unhandled 500. Renewing an authorisation's end date now clears only authorisation block reasons, so it no longer hides a clone failure or a busy wait. The openSquat stage now waits for the dnstwist stage. It reads dnstwist's results to drop duplicates, and when the two ran side by side, duplicates were sometimes counted and recorded as new lookalikes. This race was also the intermittent backend test failure.
- **The Run page shows why re-runs are blocked (#62).** When a finished scan's authorisation is expired, missing or incomplete, the Run page now shows a persistent warning with the reason and where to renew it, and disables Resume, Retry, Retry all, Run new stages and Re-read output. These were enabled before, and the reason only appeared as a toast that disappeared. A consolidate-only retry sends no traffic and stays enabled. `GET /api/scans/{id}/authorisation` now also returns `block_reason`, from the same check every launch path uses.
- **A scheduled run held back by a running scan now says so (#54).** The scheduler used to skip a due schedule silently while another scan of the target was running; it now records "scan already in progress" (shown as "Waiting …" on the schedule control) and logs once per wait, not every poll. `next_run_at` is untouched, so the run starts on the first poll after the target is free. The block log line no longer prefixes every reason with "authorisation".
- **Starting a scan no longer overlaps another scan of the same target (#54).** `start` now refuses with a 409 ("a scan for this target is already running") while another scan on the root is running, discovering, or has a live task. The same wider check now applies to Run now, re-scan and the scheduler tick, which previously only counted `running`. Interrupted and cancelled scans never block a new start, and a scan can't block itself.
- **Confirming ZAP's hosts re-checks the authorisation (#61).** If the approval expired (or was withdrawn) while a run waited at ZAP's host choice, confirming now returns a 409 with the reason and ZAP stays waiting, instead of starting active traffic. Stages already running are not stopped.
- **Authorisation wizard refuses an end date in the past (#64).** The wizard's "Valid until" now follows the same rule as the end-date edit: today (UTC) is the last valid day, earlier dates are rejected with a 422, and the date picker won't offer them. Re-saving an authorisation whose stored end date has already passed needs a new date (or none).
- **Fresh-folder demo exporter.** The snapshot exporter now works in a single run against a freshly seeded data folder.
- **Frontend typecheck is now a CI gate.** `frontend/package-lock.json` is committed and both workflows install with `npm ci`, so builds resolve the same React and TypeScript versions everywhere. The 14 existing `tsc` errors are fixed (missing `Asset.tech_detail` type, missing `AiConfig` import, unused imports, and effect/ref callbacks returning values), and `tsc --noEmit` no longer ignores failures.
- **Risk-score readability.** TLS cipher-suite observations now group into one “Weak or legacy TLS
  cipher configuration” issue instead of one row per cipher; a grouped finding’s drawer score now
  aggregates every affected host (worst severity, strongest exploitability, highest exposure, earliest
  first-seen and highest criticality); and each score’s “why” now leads with its severity. Scores and
  bands are unchanged.
- The overview's "N dangling DNS" count included a tool whose findings its link didn't show; the
  count and the list it opens now match, and a takeover marked false positive no longer flags the asset.
- The Copy-for-AI digest never compared with the previous scan (it read a value only the overview
  route set).
- Report preview and build defaulted to a report kind that doesn't exist (422); they now default to
  the master report.
- Raw-evidence links for dnsReaper and KEV/EPSS findings pointed at the wrong run folder.
- Coverage marked the active port probe as run whenever ZAP had findings.
- Attack-path counts differed between the demo and a live scan.
- Retrying a stage, re-running every stage, and running new stages on a finished scan skipped the authorisation
  check, so they could launch scans after approval had expired; they now refuse with the reason. Retrying
  Consolidate (no traffic) is still allowed.
- An authorisation's end date could only be set in the new-scan wizard, so an expired or open-ended approval
  behind a schedule or a finished scan couldn't be renewed. The schedule menu and a finished scan's
  Authorisation card can now set, change or clear it (`PATCH /api/scans/{id}/authorisation`: the date only,
  logged in the scan's events); renewing clears the schedule's stale "blocked" note. Renewing does not launch
  a run; the schedule resumes at its next due time.

### Tests
- Backend: 224 tests (`test_scan_view.py`, `test_stages.py` and redaction/migration cases added).
- Frontend: first unit tests (Vitest) for the demo adapter, the scan cache and the result
  transforms, run by `npm test` and gating CI.

## 0.10.0 — 2026-12-02

### Added
- **Redesigned dashboard & overview.** A depth-and-flow redesign of the results UI on a refined
  token system — one accent plus a purple→magenta gradient, and severity-true colours (critical
  red, high orange, medium amber, low green, info grey) that stay consistent in light and dark.
  - **Overview** now leads with four KPI boxes — **Security posture** (RAG + KEV / risky services /
    high-critical), **Findings** (total + new-vs-last-scan + severity split), **Assets in scope**
    (hosts + live web + untriaged + ports) and **Attack paths** (count + agent-related + category
    split) — above a gradient **findings-over-time** trend, **Coverage & sources** (which discovery
    sources ran, with per-source hover detail), **vulnerability trends** (stacked severity),
    **ATT&CK coverage** radar, **exposure by asset class**, an **area × severity heatmap**,
    **CVE confidence**, and a **scan coverage & not collected** card. A scan-window selector
    (last 4 / 8 / all) re-ranges the trend charts.
  - **Sidebar** regrouped into five sections (Overview / Inventory / Risk / Work / Outputs) with
    nav icons, and a **Targets** card per domain — RAG badge, findings delta, and a RAG-dotted
    scan history.
  - **Command palette** (⌘K) to jump to any page or scan, a **light / dark theme toggle**, and the
    scan-setup wizard collapses to a chip once a scan has finished.
  - Reusable dependency-free SVG chart module (area trend, stacked bars, radar, heatmap).
- **MITRE ATT&CK finding enrichment.** Each finding is mapped to the adversary technique it most
  directly enables — Reconnaissance / Resource Development / Initial Access / Credential Access —
  from a single reviewable table in `report_refs.py`. Findings gain an **ATT&CK reference link**
  alongside CWE / OWASP / NIST, the overview radar shows real **tactic → technique coverage**
  (`GET /api/scans/{id}/mitre`), and each technique chip filters the Findings tab to that technique.
- **Triage workflow fields** — marking a host *Investigating* reveals **owner / team / ticket** and
  a free-text message, persisted per host (migration `009_triage_workflow.sql`).
- **Per-target scan history** — `GET /api/scans/{id}/series` returns a target's ordered RAG and
  severity history, powering the sidebar RAG dots and the overview trend charts. The overview now
  also returns a **`sources`** list (which discovery stages collected data) behind the
  Coverage & sources and Scan-coverage cards; `/findings` carries each finding's mapped `attack`
  technique ids.
- **Master-detail navigation** — j/k (and ↑/↓) move between findings in the split-pane with a
  prev/next header and position counter; the host and asset drawers cross-link technologies and
  ports to their own detail views.
- **M7 — local AI providers.** Optional, read-only AI generation from a scan’s own data: a
  board narrative, a technical appendix and per-host triage hints. **Local providers only**
  (Ollama / LM Studio / OpenAI-compatible), so data stays on the machine. Guardrails: outbound
  refused to any non-loopback/private host; the model is given facts, never tools or actions;
  prompts masked against the secret store; a human approves a narrative before it enters a report.
  Settings → AI models manages providers and per-feature model assignment.
- **AI in the UI** — a one-field model setup (Base URL · Model · optional key · Test · Save) with a
  live model dropdown read from the provider’s `/v1/models` (Advanced keeps multi-provider and
  per-feature control); an optional **auto-generate summaries after each scan** toggle; a sidebar
  model chip, a per-scan **AI** tab, an overview summary teaser, and a consistent “advisory” spark
  marker so AI content is distinct from hard scan facts.
- **Per-host triage evidence** — each unknown host expands to the scan evidence needed to triage it
  (resolved IPs, reverse DNS / CNAME, hosting / ASN owner, open ports, technology, TLS
  subject/issuer/expiry, and its findings), with the AI’s suggestion shown inline next to each host.
- **Per-finding AI risk explainer** — a spark button on each finding drafts a plain-English
  what / why / impact and a “Fix first:” priority verdict from your local model, built on the
  finding’s own curated guidance, its mapped references (NIST / CWE / OWASP / CISA / KEV / EPSS)
  and every affected host. Stored per finding; reuses the configured model.
- **Finding ↔ kill-chain links** — a finding’s detail lists the modelled attack paths it is part
  of (matched on the finding ids the path engine records) and opens any of them inline.
- **Copy for AI** — a structured export of a scan for a separate internal AI security agent to
  correlate, enrich and reason over, on the scan's **AI** tab (Markdown or JSON, optional host/IP
  redaction, optional prompt preamble). Two depths: **Full** hands over the platform's observed
  signals — per-host assets (IPs, open/confirmed ports, technologies, TLS issuer/expiry/SAN, hosting
  provider), DNS records, every finding with its id and evidence, the AI-agent/MCP surface, the
  entity-graph counts, and pre-computed infrastructure correlations (co-hosting, shared certificates,
  shared technologies, external dependencies) — so the agent forms its own assumptions and can trace
  each attack-path step back to the finding id behind it; **Core** is the verdict-and-summary digest.
  Served read-only from the backend (`GET /api/scans/{id}/ai-export`); nothing leaves the machine.
  A redacted **Full** sample ships in the Demo tab and the public demo site.
- **Redacted demo** — the full results UI running against a frozen, redacted snapshot
  of a real scan, with no backend. Served both as an in-app **Demo** tab (`/demo`) and
  as a static **GitHub Pages** build under `docs/`. `tools/export_demo_snapshot.py`
  regenerates the snapshot (hosts → `asset-NN`, IPs → `ip-NN`, emails → `email-NN`;
  standards references preserved).
- **CI pipeline** (GitHub Actions) — `pytest` gate, esbuild build gate, and a
  `gitleaks` secret-scan gate; `pip-audit`, `npm audit` and `tsc` run as advisory.
- **gitleaks pre-commit tripwire** and config (`.githooks/pre-commit`, `.gitleaks.toml`).
- **SSRF guard** on outbound discovery fetches — only public IPs, redirect-safe.
- Share-pack **redaction extended** to IPv6 and email addresses.
- **Incomplete scans surfaced** — a banner in the overview and a note in the report
  when a stage failed, so a partial result can't be mistaken for a clean one.

### Changed
- Dropped `gowitness` from the default light pipeline; screenshots stay opt-in.
- AI narratives and appendices now render as Markdown; the board narrative and appendix live in the
  new **AI** tab (Reports keeps PDF generation).
- AI narratives, appendices and explainers auto-link CVE IDs (→ NVD) and the scan’s own hostnames
  (→ that host’s findings); the prompts name the specific affected assets.
- The redacted demo now includes the AI examples — board narrative, appendix, triage hints, the
  per-host triage evidence panel, per-finding explainers and finding→kill-chain links.

### Fixed
- Repaired double-encoded UTF-8 ("mojibake") in the results UI.
- Hardened a plan-only pipeline path (`_spa_hosts`) and refreshed stale tests.
- AI generation with **reasoning models** (e.g. Gemma via LM Studio) that return their text in a
  separate `reasoning_content` channel and leave `content` empty; raised the generation and
  connectivity token budgets so such models finish before the limit.
- AI provider errors now surface the model’s own message instead of a bare “Bad Request”, and an
  unset model is no longer stored as the string `"None"`.

## 0.6.0 — Milestones 1–6

- **Discovery & scope** — passive external footprint (subdomains, related domains,
  DNS, certificates, cloud) with an explicit, confirmed scope.
- **Authorisation** — who approved the test, reference, window, source IP and SOC
  awareness, saved with the run as audit evidence.
- **Light-touch pipeline** — dependency-ordered stages, 5-way parallel scheduler,
  live view, pause / resume / retry, and a ZAP host picker. Active traffic is off by
  default, authorisation-gated, and confirmed per stage.
- **Results** — RAG overview, surface map, trend-vs-last-scan, attack paths / kill
  chains, assets, IPs, DNS, findings with embedded evidence, triage, and a file browser.
- **Reports** — a full board-to-engineering document plus a redacted share pack.

## Planned

### Later
- Multi-tenant hardening, if it ever moves beyond single-operator self-host.
