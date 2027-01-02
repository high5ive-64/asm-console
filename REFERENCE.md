# Outsider ASM — reference

Reference material for integrators and contributors. For what the app does and how to run it, start
with the [README](README.md); for the dev loop, see [DEV.md](DEV.md).

- [Export API](#export-api)
- [New-critical events webhook](#new-critical-events-webhook)
- [Data model](#data-model)
- [What's where](#whats-where)
- [CI and quality gates](#ci-and-quality-gates)

## Export API

Create a read-only token in **Settings → Defaults → Export API tokens**. It is shown once. The token
can call exactly two endpoints, `GET /api/scans` and `GET /api/scans/{id}/export.json`, and nothing
else: no other data, no changes and no scans. Tokens are stored only as SHA-256 hashes, never create
a session, and can be revoked in the same card.

```bash
TOKEN=asmx_...   # from Settings, shown once
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8443/api/scans | jq '.scans[] | {id, root_domain, status}'
curl -s -H "Authorization: Bearer $TOKEN" -o acme.json http://localhost:8443/api/scans/<scan-id>/export.json
```

## New-critical events webhook

Set **Settings → Sources & keys → Notifications → Events webhook** to a URL (a SIEM, SOAR or
automation endpoint). When a scan finishes, each critical finding the target's previous scan didn't
have is POSTed to it as one JSON event. On a first scan, every open critical counts. False positives
and resolved findings never count.

- At most 20 events per scan; the run log says how many were held back.
- It is separate from the Slack-style scan-complete summary webhook.
- Nothing is sent unless it is set.

Schema, version 1:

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

- `id` is stable for a finding in a scan, so a receiver can de-duplicate.
- `text` lets a Slack-compatible endpoint show it as-is.
- `occurred_at` is when the scan finished.
- A new field may be added within version 1; a removed or renamed one bumps `version`.

## Data model

Everything a scan produces lands in SQLite (WAL) as a per-scan snapshot. Raw tool output stays on
disk under `data/runs/<date>-<id>/`. Schema changes are numbered migrations in
`backend/asm/migrations/`.

| Table | Holds |
|---|---|
| `scans` | One row per scan: root domain, status, options, pinned tool versions, run folder. |
| `scope_items`, `authorisations` | The confirmed scope and the authorisation audit record. |
| `stages`, `events` | Per-stage status, exit code, a JSON summary and a log path, plus the live event stream behind the Run page. |
| `assets` | One row per host: resolved `ips`, `is_live`, `web_url` / `http_status`, detected `tech` (name and version), `tls` posture, `ports`, `cdn` / `third_party` flags, `in_cmdb`, the sources that `found_by` it, `ports_confirmed` if the active check ran, and `security_txt` if the host advertises a disclosure contact. |
| `findings` | One row per issue: an `area` (email, tls, web, exposure, vulns, surface, dns, cloud, brand), a `severity` (critical → info), a title, the `source_tool`, KEV / EPSS / CVE / confidence facts, the `cpe` a CVE came from, a `regression` flag, and an `evidence_ref` pointing at the exact raw file. On a port or data-service finding it can start with `(checked because Censys listed the port on <ip>)`: without that answer the finding counts as not checked, not fixed (#406). `confidence` is the version confidence of a CVE finding, and for a baddns takeover (`baddns-live`, `bbot:baddns`) baddns's own verdict: CONFIRMED → `confirmed`, HIGH or PROBABLE → `probable`, anything else → `unconfirmed`. On a `trufflehog` finding `confirmed` means the issuer accepted the key, and on a `service-auth` one that the service answered without a login. `findings.p0_floor()` reads these facts for the score floors (#257). |
| `finding_hosts` | Every host a finding affects, each with its own `resolved_at` / `resolved_by`. A finding resolves when its last host does. |
| `dns_records` | Every record, so DNS drift shows up in Changes. |
| `metrics` | The consolidated roll-up the dashboard reads. |
| `triage` | Per-host decisions: status, note, owner, team, criticality, linked ticket, when it was linked (`ticket_at`) and the owner's chosen `actions` (JSON `{"off": [suggested fixes left out], "extra": [the person's own]}`). Carried to the target's next scan for hosts found again. |
| `host_links` | Declared dependencies: `host`, `relation` (`depends_on` or `used_by`), `target` (a host, service or system name), `note` and `source` (`manual`, `csv`, `servicenow`). Per host, not per scan, so they persist; a ServiceNow sync replaces only its own rows. |
| `web_refs` | Per scan: the host names a live host's front page references (`kind` script, style, form, frame, redirect or mention). Rewritten by each technology stage. |
| `cmdb_entries` | Your known-asset list, used to flag the unknowns. A ServiceNow CMDB sync adds `owner`, `team` and `criticality` per host, with `source` `servicenow` (`import` for CSV and Host decisions' "Add to CMDB"). |

Because each finding references its raw evidence file, every number on the dashboard traces back to
the tool output that produced it.

## Risk dashboard

Risk → Dashboard (`?tab=risk`, #218) explains the rating. It adds no API: it reads `/overview`, `/changes`, `/findings`, `/assets`, `/attack-paths` and `/triage`.
Numbers and charts come first, then the explainers, *What this page can't tell you* (data the server doesn't send, #240, or a scan can't see) and the detail cards under *More detail*. The explainers and *More detail* start folded. Severity is always a glyph and a word as well as a colour (◆ critical, ▲ high, ■ medium, ● low).

| Top section | Shows | Opens |
|---|---|---|
| Verdict | the rating, its lead reason, how many other rules fired, a caveat when the scan stopped early or finished with errors, or a source failed or was skipped (not one turned off for the scan or not part of it), what closing the red rules would change | Why this verdict |
| Four numbers | open critical and open high (counted as open, not total), new threats and resolved since the last scan, with how those were fixed (`/changes`; blank with no earlier scan), findings past SLA, the oldest, and how many have an open ticket | Findings by severity, New threats, Breaching SLA |
| Attack path | the most likely path as a chain (the internet, then each step; solid line when the weakness was observed, dashed when inferred; ◈ marks a crown jewel) | the path drawer; *See all N attack paths* opens Overview → Exposure → Surface map → Attack paths detailed |
| Open findings over time | open findings per scan over the last four scans, with the fixed count marked; a table splits each scan's open findings by whether a ticket covers them, and its fixed ones into *with a ticket* (one closed it, or was open when it went), *by hand* and *no ticket* (`with_tickets` and `gone_since` in `scan_view/age.py`, #402) | |
| Observed vs theoretical | open findings by severity. **Theoretical** is a version-based CVE not yet confirmed (probable or unconfirmed); everything else is **observed** | Findings by severity |
| What the internet can see | services (every open port of a live host) by kind, how many sit on a host with an open finding, and those hosts worst first. Findings belong to hosts, so a service has an issue when its host does | the host drawer, Assets |

| Explainer or card | Shows | Opens |
|---|---|---|
| Why this verdict | RAG verdict, every rule fired or clear, what closing the fired rules would change, trust notes (last scan, sources that ran, not collected) | a fired rule's findings |
| Where the score comes from | open findings by risk band and area, the five highest 0-100 scores with their reasons | Findings (by area), a finding |
| Is there a clear attack path? | path count, the most likely four (likelihood, entry point, what they reach, ATT&CK techniques), or "No attack path found" | the attack-path drawer, Attack paths |
| Crown jewels and sensitive data | crown jewels with open issues or sharing a server or path with another host (`work.crown_links`); the leak-tag count | the host drawer, Findings (`tag=leak`). Sensitive data is **not collected** (#219) |
| Ageing and SLA | findings past SLA, oldest, over 30 / 60 / 90 days (from `first_seen`), hosts past their priority SLA | a finding, Work → Host decisions |
| Regressions | open findings found again after being resolved | a finding, Findings (`tag=regression`) |

## Themes

**Settings → Appearance** installs a theme from pasted text, a file or an https address. A theme is one JSON object; anything outside this
format is refused, with the reasons listed, and nothing is stored until you have reviewed it.

```json
{ "format": 1, "id": "midnight", "label": "Midnight", "blurb": "Deep blue", "author": "Sam", "version": "1.0.0",
  "scheme": "dark", "base": "amber", "layout": "rail",
  "tokens": { "--bg": "#0b0d14", "--panel": "#171a24", "--panel-2": "#1d2130", "--text": "#eceef6", "--muted": "#9ba1b6",
              "--border": "rgba(255,255,255,.06)", "--accent": "#ffa24b", "--accent-ink": "#1a1006", "--radius": "12px" } }
```

| Field | Rule |
| --- | --- |
| `format` | `1` |
| `id` | 2 to 32 characters of `a-z`, `0-9`, `-`; not the id of a built-in colour; the same id again is an update |
| `label`, `blurb`, `author` | Plain text (no `<`, `>` or control characters), at most 32, 120 and 40 characters; `blurb` and `author` are optional |
| `version` | `x.y.z`; an install of the same id needs a newer version |
| `scheme` | `dark` or `light`, set as the page's `color-scheme` |
| `base` | Optional built-in skin to start from (`classic`, `emerald`, `violet`, `amber`); defaults to `amber` for dark and `classic` for light. Tokens you leave out come from it, in the version that matches `scheme` |
| `layout` | Optional `rail`, `sidebar`, `chapters` or `original`, applied when the theme is chosen |
| `tokens` | Only the names listed in `COLOR_TOKENS`, `RADIUS_TOKENS` and `SHADOW_TOKENS` in `frontend/src/themeFormat.ts`. Colours are `#hex`, `rgb()` or `hsl()`; radii are `Npx` up to 40px; shadows are `none` or a plain shadow. `--bg`, `--panel`, `--panel-2`, `--text`, `--muted`, `--border`, `--accent` and `--accent-ink` are required |
| Readability | `--text` on `--bg` needs a contrast of at least 4.5:1 and `--accent-ink` on `--accent` at least 3:1 |

Up to 20 themes are kept, in this browser's storage (`asm-themes`); the chosen one is part of `asm-theme-prefs`. If a saved theme is missing or no
longer validates, the app opens on Amber. `POST /api/themes/fetch` `{ "url": "https://…" }` (signed in, with the CSRF header) returns `{ "theme": {…} }`
for the Appearance installer: https only, port 443, no credentials in the URL, public addresses only and pinned (see `safe_http.py`), no
redirects, 64 KB, 10 seconds. It does not judge the theme; the browser does.

## What's where

| Path | Purpose |
| --- | --- |
| `backend/asm/allowlist.py` | Every command the app runs is checked here first |
| `backend/asm/scope.py` | Domain validation and the single `in_scope()` filter |
| `backend/asm/security.py` | Access token, sessions, CSRF, Host/Origin checks, security headers |
| `backend/asm/secrets_store.py` | AES-256-GCM encrypted, write-only API keys |
| `backend/asm/discovery.py` | Passive discovery and the SSRF-guarded HTTP client |
| `backend/asm/safe_http.py` | Outbound HTTP pinned to one checked public address (no DNS rebinding), used by page fetches and the agent probe. Each request has an overall deadline (`DEADLINE_S`, or `deadline=`) that shuts the socket, since a per-read timeout never ends a drip (#405). Certificates are verified unless a caller passes `verify=False`; only `http_page` does, after a certificate error, because it reads scanned hosts' pages and sends nothing sensitive (#332). Its result then has `bad_cert`: a stage may report from such an answer (adding `intake.BAD_CERT` to the evidence) but must not close a finding on it. The technology list, `robots.txt` paths and `security.txt` contact carry no such note. `test_ssrf.py` fails if another module sets `verify`. `cut` marks a body shorter than its Content-Length: report from it, never close on it (#351). |
| `backend/asm/browser_proxy.py` | The only way out for the screenshot browser (#337), and for ZAP and its browser (#356): a loopback proxy, started with the app when `ASM_BROWSER_PROXY_PORT` is set, that resolves each name once, refuses it unless every answer passes `safe_http.public_ip`, and connects only to those answers, trying up to four in turn. It counts refusals by reason, and `st_zap` warns in the stage log when a name couldn't be looked up while ZAP ran. `docker/Dockerfile` sets the port and has the Chrome wrapper that uses it. The wrapper needs `<-loopback>`, because Chrome otherwise leaves loopback and link-local addresses out of a proxy. `--webrtc-ip-handling-policy` stops WebRTC's UDP going around it. ZAP gets the address from `st_zap`, which first leaves out hosts the proxy would refuse; the stage summary's `not_crawled` lists them, so a comparison shows their earlier ZAP findings as not checked. WebRTC is off in ZAP's Firefox, through `/etc/firefox-esr/asm.js`. ZAP runs with its own home folder, `zap/home` in the run folder (`-dir`), because its session database there holds every request and response: `st_zap` deletes it however the stage ends, and `mark_interrupted()` after a restart. If the proxy isn't running, no screenshots are taken and the `zap` stage fails. Outside the image there is no proxy or wrapper |
| `backend/asm/stages.py` | The stage registry: every stage's tier, dependencies, switches, tools and folders (served at `GET /api/stages`) |
| `backend/asm/scan_run/run.py` | `run_scan()`: the parallel scheduler and whole-scan helpers |
| `backend/asm/scan_run/stages/` | One module per stage body (`service_auth.py`: the active data-service greeting, raw pinned sockets for Redis, Memcached and MongoDB, `safe_http` for Elasticsearch and Docker). `service_auth`, `agent_probe` and the TLS and web stages list what gave no answer in their summary as `no_answer` (#455, #485; `port_check.unheard` splits it from `not_targeted` for the latter): a re-run within the scan keeps the earlier findings there, still open, marked `intake.NOT_ASKED`; a comparison with a later scan that got no answer lists them as not checked (`age.got_no_answer` picks that cause for the headline, and `coverage_gaps` counts those lists on the coverage card: the agent probe's and data-service check's each on their own line, the TLS and web stages' hosts together). Where a host answers some requests and not others, `webfiles`, `api_docs` and `admin_pages` also list "host title" in `no_answer_titles` for each finding whose own request got none, and `js_keys` puts the host in `no_answer` when any script got none, since a key could have been in it (#500). An API or SAML finding stays not checked while any path that could raise it goes unanswered, so one path that always fails (say `/v3/api-docs` returning 500) holds it open. ZAP's report lists a site that only answered with errors, with no status codes, so `zap` reads the spider's `status code returned` line and counts a start URL that got 429 or a 5xx as no answer (#501); a site whose start page answers and whose other pages don't still reads as checked. Earlier findings' hosts and ports the stage did not target are listed as `not_targeted` (#467, #476; `port_check.not_targeted` for the per-host web stages, `tech:host` for `intel`'s software CVEs, and `tech:host cpe` for a product CVEDB was not asked about, past the cap of 100, or did not answer for, including rows for another version of it on that host, #489; a reply of 200 entries, `CVEDB_PAGE`, counts as not answered too, #499, though what it did list is recorded; `ip:address` for CVEs found by address when InternetDB or Shodan gave that IP no answer or it was past the caps, and `epss:CVE` for an earlier likely-exploited finding while its EPSS lookup is down, #498. The hold lasts as long as the cause: an IP past the Shodan cap, a key Shodan keeps rejecting, or a product whose page stays full at 200 entries is held on every scan) and treated the same way, unless gone (`port_check._closed`, which counts only ports listed as `tried` in `services/port_check.json` of a finished run, or the host out of the scan (no asset row and not on the light target list) or off the address) |
| `backend/asm/scan_run/stages/code_secrets.py` | The opt-in code-secrets stage (#268, #291), `active` tier, off by default. Needs the `github_org` run option (`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`), and 2 GB of free disk (`MIN_FREE`, checked again every 2 s through the runner's `min_free`), then waits for confirmation. Runs the trufflehog binary BBOT installs (`tools.TRUFFLEHOG`): `trufflehog github --org <org> --include-repos <org>/* --results verified,unknown --include-detectors <allowlist.TRUFFLEHOG_DETECTORS> --ignore-gists --json --no-update --local-dev --fail-on-scan-errors`. The allowlist refuses the command without any of these. `_organisation()` first asks GitHub (`GET /orgs/<org>` through `safe_http.py`) that the name is an organisation, not a person. No token is sent, even if `github` is saved: trufflehog has no public-only filter, and without a token GitHub lists only public repositories. `Report.read()` is the runner's `clean` hook: it takes each output line in memory, keeps verified results as detector, repository, file, line, commit and `mask()`, and returns only the text that may be logged, so no value reaches a file. `Report.problem()` decides whether the scan was complete, because trufflehog exits 0 for an organisation that doesn't exist. Clones go to `code_secrets/scan` (its `TMPDIR`), deleted in a `finally` and at the next start; `code_secrets/findings.json` stays. An incomplete re-run adds to earlier findings instead of replacing them. Findings: area `exposure`, `critical`, `confirmed`, tool `trufflehog`, host = the first root. The fingerprint ends in a keyed tag of the value (`leaked_secrets.secret_tag()`), so two keys of one kind in one repository keep separate verdicts (#461) |
| `backend/asm/scan_run/context.py` | What every stage is handed. A stage that caps its work uses `c.first(stage, items, limit, "what they are")`: it logs what was left out and stores it in the stage summary as `over_limit`, which `coverage_gaps` puts on the coverage card and in reports. The wording goes in reports, so never build it from tool output |
| `backend/asm/scan_run/stages/_censys.py` | Censys host lookups for the `ports` stage (#406), through `registration.get` (`safe_http`) with the saved personal access token. Up to 5 of your own IPs per scan (`MAX_LOOKUPS`), those Shodan has nothing on first, one at a time; stops at the first refusal. Saves ports (at most 100 a host) and software names to `services/censys.json`, never banners; `intel` shows the software. A re-run keeps the earlier entries for IPs it got no answer about, and records `censys_lookups: 0` for them (#463). IPs it got no answer about go in the summary as `censys_unasked`, so comparisons say "not checked", not "resolved". A finding that depended on an IP Censys listed stays "not checked" while that IP is unasked, or gone where the port check or data-service check probed another because of it (`age._units`, #453). Risky ports Shodan didn't report become findings under `censys`, with the same floor as Shodan's |
| `backend/asm/scan_run/stages/registration.py` | Domain registrations over RDAP (#387): IANA's list of registries, then one lookup per root domain through `safe_http` (https only, no redirects). Saves `registration/domains.json`. A root whose registry isn't on the list or gives no expiry date counts as not checked (the overview says how many, the scan log names them). A registered-domain name (not a subdomain, nor one under `.ac.uk`, `.gov.uk` or `.nhs.uk`, which are run elsewhere) that the registry has no record of is reported as expired, probable. If any registry gives no clear answer within 40 seconds the stage fails, keeping what the others said, so a comparison doesn't call that domain's findings fixed |
| `backend/asm/scan_run/stages/new_certs.py` | Certificates issued lately (#390): two crt.sh lookups per root domain through `registration.get` (`safe_http`), up to 50 domains and 30 minutes, stopping after three domains in a row without an answer. Those logged in the last 90 days (at most 40 per domain, new issuers first) go in the stage's summary as `recent`, with `seen` and `issuer_seen`: when a scan of this target first saw them. On the first look at a domain that goes by the log's own date. `_cert_changes` in `scan_view/model.py` lists those seen after the older scan began, so a scan crt.sh didn't answer hides nothing from the next. A domain counts only if both lookups answered; if none did the stage is skipped (`crt.sh didn't answer`). No findings, so no score or deadline. An issuer that changes its organisation name counts as new |
| `backend/asm/scan_run/stages/attacker_ips.py`, `backend/asm/attacker_ips.json` | Compares a scan's public, non-CDN addresses (and pasted or cloud ones) with the published ARTEX lists. Offline. A list is used for 90 days from its `published` date, then the stage skips and the coverage card says so. Floor 45 |
| `backend/asm/scan_run/stages/_common.py` | Helpers several stages share. `settle_late_hosts()` gives a host found since discovery the same third-party check (#333): `run_scan` calls it before every `light` or `active` stage, and `reenrich` before it probes. Once per run it also looks up the confirmed light-touch hosts again and moves any now hosted by a third party to `Ctx.dns_hosts` (#395). It adds to `Ctx.dns_hosts`, so a stage that leaves those out needs nothing else, and marks the asset `third_party`. `own_web_hosts()` lists the live web hosts on your own servers, for the stages that send a host more than one ordinary visit (`admin_pages`, `js_keys`). `_load_json_any()` fails the stage when a tool wrote something and none of it can be read (#340), so call it before clearing earlier findings. |
| `backend/asm/scan_run/stages/admin_pages.py` | The opt-in admin page stage (#331), `light` tier, off by default. `SIGNATURES` holds each product's path and page markers; the module docstring names the published source of each. Per host: `/`, then `PATHS`, 0.25 s apart, through `http_page`, which follows redirects on the same host only (extra requests, not logged separately). A 429 ends that host. Hosts whose CNAME is a third-party provider are left out and counted; a host found after the DNS stage is looked up first, and skipped if that fails. AD CS is a Windows sign-in on `/certsrv/` when no other page asked for one. A Kudu host (`<app>.scm.…` on an Azure name, or a CNAME to one) gets one request, `/basicauth`. Every page asked for is logged to `admin_pages/probe-log.jsonl`. A re-run closes a finding only if every page was asked for again and answered; a Kudu finding only if `/basicauth` was. So a finding stays for someone to close by hand if its host has since moved to a third party, or has started or stopped being recognised as Kudu. Floors: 70 `ADMIN_KUDU`, 45 `ADMIN_BASIC` (`findings.py`) |
| `backend/asm/scan_run/stages/api_docs.py` | The opt-in stage for published API descriptions, GraphQL and SAML metadata (#378), `light` tier, off by default. `PATHS` is everything it asks for, and the module docstring names each path's source. `read()` turns one answer into titles, counts and settings; nothing a document says is kept. Host choice and closing work as in `admin_pages.py`. Probe log: `api_docs/probe-log.jsonl` |
| `backend/asm/scan_run/stages/js_keys.py` | The opt-in stage that looks for keys in a site's own web code (#349), `light` tier, off by default. Per host: the front page, then the first 10 scripts `scripts_of()` finds on the same scheme, host and port, 0.25 s apart, 3 MB each. `KEYS` holds the formats, taken from TruffleHog's detectors; each has a plain-text literal looked for first, and every repeat is bounded. `find_keys()` returns hints, never a value. Pre-signed AWS addresses, expired SAS tokens and obvious placeholders are ignored. Every address asked for is logged to `js_keys/probe-log.jsonl` without its query string; redirects on the same host are followed but not logged separately. A key's title carries the start of its SHA-256, so each is its own finding and a false positive covers one key only; `MAX_FOUND` caps them per host. A re-run closes a finding only if the front page and every script on the same scheme, host and port were read whole, with no failed certificate and no drop from https to http; a site with more than 10 such scripts never closes one that way. Scripts elsewhere don't count, so a key moved to a CDN is closed. Floor 45: titles that start with `JS_KEY` or `JS_IDENTITY_POOL` (`findings.py`) |
| `backend/asm/scan_run/stages/buckets.py` | The public cloud storage stage (#268): `candidates()` derives up to 40 names from each in-scope root (brand, dashed domain, brand + one of 13 suffixes); S3 and GCS get HEAD then `GET ?list-type=2&max-keys=5` (a 404 ends the name), Azure Blob is tried only if `<name>.blob.core.windows.net` resolves, on 5 common container names. Off by default. Only a response whose body is a listing (`ListBucketResult` / `EnumerationResults`) is recorded: area `exposure`, `high`, confidence `confirmed`, tool `buckets`, evidence = the object count on the first page and whether more exist (names are never kept). host = the root domain. Requests are one at a time, 0.25 s apart, through `safe_http`; every request is logged to `buckets/probe-log.jsonl` |
| `backend/asm/scan_view/` | The scan read model (#39): `grouping` (issues, tags, tech names), `age` (first seen per finding and per host, the verdicts a new scan keeps (`stamp_first_seen`; a verified CVE's version is compared through `cpe`, or `intel/cves.json` for one looked up by address, #515), previous scan, the look back to the last scan that checked a stage or host, and why a scan didn't check an earlier finding (`why_not_checked`, with the words the UI shows in `NOT_CHECKED`, #517), and the earlier findings no scan has checked since, however many scans ago that was (`look_back`, #542; it leaves out dismissed ones, hosts someone excluded (`out_of_scope`) and, for medium and lower findings of the stages in `BY_NAME`, hosts the last two finished discoveries looked for and have no record of (`host_gone`))), `model` (`ScanView`: overview counts and links, compare-with-previous) and `serialise` (one `build_*_view` per results endpoint), `work` (the Work tab's stage, priority, SLA clock, crown-jewel links, owner suggestions and owner actions, #205). Callers import the package, never a submodule; `risk.py` stays the scoring policy it calls |
| `backend/asm/api_themes.py` | `POST /api/themes/fetch`: fetch a theme file from a public https address for the Appearance installer (#182) |
| `backend/asm/api_results.py` | The results HTTP routes: read the request, call a `build_*_view`, return JSON |
| `backend/asm/attackpaths.py` | Kill-chain attack paths (MITRE ATT&CK / ATLAS); theoretical, sends no traffic |
| `backend/asm/risk.py` | The 0–100 business-risk score and its plain-English explanation |
| `backend/asm/evidence.py` | Maps each finding to its structured per-tool evidence |
| `backend/asm/leaked_secrets.py` | Keeps discovered secrets out of storage (#294). `hide()` knows how BBOT prints one, plus JSON Web Tokens, and runs in `findings.record()` and on every event and log line; `scrub_tree()` cleans BBOT's own files after each pass. Where BBOT prints a weak secret or key, what is left is `[removed #tag]`, an HMAC keyed from the master key; `record()` moves the tag from the title into the fingerprint (`<hash>:<tag>`), and `grouping.lookup_keys()` still matches rows saved before tags (#304). The master key therefore also identifies secrets across scans: with another key, tagged findings read as new. Leak-feed free text is dropped by the SpiderFoot and LeakIX stages instead. Migration `030` applies the same rules to older scans. ZAP's reports and Netlas's replies are filtered in their stages (`zap.clean_reports()`, `feeds.stored_feeds()`; migration `031` for older scans) |
| `backend/asm/redaction.py` | Pseudonymises hosts, IPs and emails for the share pack, AI input, AI export and demo |
| `backend/asm/reports.py` | Builds the Typst reports (full document and redacted share-zip) |
| `backend/asm/report_refs.py` | Canonical reference URLs (NVD / KEV / EPSS, CWE, OWASP, NIST, MITRE) |
| `backend/asm/hunts.py` | Fixed text for the report's Appendix G: hunts and hardening steps from the FBI and Talos ARTEX advisories. Before changing a query, check the table and columns in Microsoft's reference |
| `backend/asm/tenants.py` | Microsoft tenants from BBOT's saved `AZURE_TENANT` records (`GET /api/scans/{id}/tenants`): validated, never stored |
| `backend/asm/tickets/` | GitHub, Jira and ServiceNow ticket providers: create, comment, status write-back and status read |
| `backend/asm/tickets/draft.py` | A host's ticket draft: the Description, Triage and Remediation sections |
| `backend/asm/tickets/compose.py` | The ticket Markdown subset, rendered as Markdown (GitHub), ADF (Jira) or plain text (ServiceNow); escapes scan values |
| `backend/asm/scan_view/ticket.py` | One host's ticket facts from the read model: issues with risk, kill chain, attack paths, co-hosted hosts |
| `work.outcome` (#212) | Per host, in the Host decisions rows and the brief. The host's `triage.ticket_state` must be `closed`. *Covered* = findings naming the host in the previous scan of the target (`previous_scan`) that were still open on it, or resolved on it by the ticket (`finding_hosts.resolved_by = 'ticket'`), whoever resolved their other hosts (#423). `verified`: none of them (matched by area, normalised title and host) is in this scan, false positives aside; `reopened`: at least one is open on the host; `null`: one was resolved after this scan found it, so nothing has looked again; ticket not closed, no ticket, no previous scan, or nothing covered. Not used by `stage`, `priority` or any count |
| `didnt_run` on `GET /api/scans/{id}/overview` | The stages that never looked, `[{title, why}]`: turned off, skipped, or added to the app since the scan. Same stages as the Run step's "didn't run" (`unrecorded` in `scan_view/model.py` decides both for a stage with no record). Failed stages are in `failed_stages`. It changes no rating, score or `partial`. A green PDF summary (`reports._not_seen`) names these and the failed stages by title, never `why`, which can hold the scan's own words |
| `history` on `GET /api/scans/{id}/overview` (#212) | The last four scans of the target ending at this one, oldest first: `[{scan_id, date, new, fixed, fixed_by, open, on_ticket}]`. `open` = open findings (false positives and resolved excluded); `new` = open here and not in the scan before; `fixed` = open in the scan before, checked and gone here, or resolved here; `fixed_by` splits it into `ticket`, `hand` and `none`; `on_ticket` = open ones a ticket that isn't closed covers (#402). The first scan has nothing before it, so all of it counts as `new` |
| `backend/asm/scan_view/brief.py` | One host's remediation brief (`GET /triage/brief`): the ticket facts plus risk, the Work stage, priority and SLA clock, owner suggestions and actions (each with `on` / `custom`, from the person's ticked choices), the host's linked `ticket` (`url`, `state`), `suggestions` (`decision`, `criticality`, `owners`, `cmdb`, and `risk_if`: the score at each criticality) and `context` |
| `backend/asm/scan_view/context.py` | `build_context`: what the host is (summary, facts) and its upstream and downstream lines, each `kind` `fact`, `shared`, `web` or `declared` |
| `backend/asm/new_hosts.py` | Hosts found by the `new_hosts` stage and what a person decided (#297), in the `new_hosts` table per target. `carry()` applies the decisions to the scan `clone_scan` prepares and logs the hosts it changed: an added host joins a scope set up before the decision, unless that scope doesn't cover it or already excludes it; a host left out always goes, with every name under it, as the last step. `settle()` turns an added host into one left out when it, or a name above it, was excluded later in any of the target's scopes, and runs before a scan is deleted so its exclusions aren't lost. Undecided ones go nowhere and existing scans never change. The list goes with the target's last scan |
| `backend/asm/third_parties.py` | The Overview's third-party list (#392): `web_refs` and the DNS snapshot grouped by supplier domain when asked for, most serious use first. No request, storage, finding or score. Page mentions are left out; a private export of a real scan leaves the list empty, because redaction can't map supplier names |
| `backend/asm/signin.py` | `sign_in_page()`: whether a host's front page asks for a sign-in, from the page the technology stage already fetched (#381). `VPNS` holds the product markers (from nuclei-templates v10.5.4), `PROVIDERS` the identity providers. Saved to the run folder as `tech/sign_in.json`, rewritten by each technology stage, and served by `GET /api/scans/{id}/sign-in-pages`; no finding is made, so no score or deadline moves. Not listed: hosts the stage doesn't fetch (DNS-only, third-party, past its cap of 300), and a front page that moves to another host in the scope |
| `backend/asm/scan_view/catalogue.py` | `KINDS`: every type of exposure, the stages behind it and what counts as one (`GET /api/scans/{id}/catalogue`, #594). `none` needs every stage behind a type to have looked everywhere; a new type is one more `Kind` |
| `backend/asm/scan_view/threats.py` | `THREATS`: every type of threat, in the same form and with the same states as `catalogue.py`, sent as `threats` by the same route (#597) |
| `backend/asm/confidence.py` | How sure the app is of a finding or an attack path, and why: one rule per source. A new source needs one here, or its findings are "not rated". Display only: `risk.py` and `p0_floor` read the stored `confidence`, never this |
| `backend/asm/webrefs.py` | `extract_refs`: the host names a live front page's scripts, styles, forms, frames, absolute URLs and redirect point to (names only, capped); written to `web_refs` by the technology stage |
| `backend/asm/host_links.py` | Declared dependencies (`host_links`): validation, add, remove, CSV import and the ServiceNow replace; `POST` / `DELETE /api/host-links`, `POST /api/host-links/import` |
| `backend/asm/findings.py` `fingerprint()` | A finding's identity across scans (#265): tool, area, title without counts and plurals, sorted hosts; stored in `findings.fingerprint` (migration `029`) |
| `PATCH /api/scans/{id}/findings` (#516) | `{"ids": [...], "status"?, "reason"?, "note"?}`. `status: "false_positive"` needs a `reason`: `backport`, `version`, `shared`, `expected`, `config` or `other`. `other` needs a `note`; so does a top-priority finding (one `findings.p0_floor` gives a floor while open), which must also be the only id sent. That note can be changed but not blanked while the finding stays a false positive. A `reason` with any other status, or none, is refused. A refusal is a 422 that says what to send, and changes nothing. Any other status clears the reason |
| `findings.status_reason` (migration `037`) | The reason's key; null for findings marked before it existed (nothing is filled in for them). It carries to later scans with the status, note and date. The labels are `findings.FP_REASONS`, served as `fp_reasons` on `GET /scans/{id}/findings`. `status_reason` and `top_priority` are on each finding there; `GET /findings/{id}` has `status_reason` and `note`, and `top_priority` on each of `members` |
| `backend/asm/surface.py` | Tags read from a host's name: AI-agent, API, sign-in and admin surfaces (`SURFACE_PATTERNS`), and one role that attackers favour (`ROLE_PATTERNS`: partner, staff, mobile or legacy, #383). `peripheral_role()` ignores the company's own domain name; `host_work` passes it to `priority_of` as `unowned_role` when the host has no owner, team or CMDB record |
| `backend/asm/scan_view/work.py` | The Work tab's rules: stage, priority, SLA clock (`clock_since`: when a host's clock started, from the stored `host_clock` row, #264, and `start`, when it first began, #383), owner suggestions and actions, and `fix_groups` (#217): the `fixes` list of `GET /triage`, one entry per distinct fix across hosts (key, fix text, titles, worst priority, `counts` of findings / hosts / owners, and per-host `host, stage, priority, owner, team, ticket, ticket_state, sla, findings`; hosts that are not ours are left out), grouped by the same rule as a brief's actions and sorted most urgent first |
| `work` on each issue of `GET /scans/{id}/findings` and on `GET /findings/{id}` (#214) | Where an issue's hosts are in the work pipeline: `hosts`, `stages` (host count per stage: identify, owner, escalate, waiting, closed), `owners` (distinct owner or team), `tickets` (`ticket` and last `state`) and the worst `priority`. The finding detail adds `rows`: one per host with its stage, priority, owner, team, ticket, ticket state, SLA clock and `outcome` (the host's `work.outcome`, #231). Built by `work.work_summary()` / `work.host_row()` from one `host_work()` pass (`serialise.hosts_work_rows`), never stored; the demo snapshots carry it |
| `triage.ticket_at` (migration `038`, #544) | When the host's ticket was linked. Set when the ticket becomes a different one, by hand or created from the app; cleared with it; carried to later scans; on each host of `GET /triage`. Null for a ticket linked before the column existed. No deadline comes from it |
| `hosts_first_seen` and `urgent_since` on each finding of `GET /scans/{id}/findings` (#544) | `{host: date}`, when each host was first seen with the finding (null when not known), and the end date of the first scan in the unbroken run up to this one that recorded it as urgent: critical or high severity, or top priority, and not a false positive. If the finding's status last changed later than that within the run, it is that date. `urgent_since` is null when it isn't, and is worked out from the stored findings of the target's earlier scans |
| `cve_facts` and `epss_score` on `GET /findings/{id}`; `steps` on each path of `GET /findings/{id}/paths` | `cve_facts`: per CVE, `cvss`, `severity`, `vector`, `cwes`, `published`, `summary`, `affected` (product and version range), `fixed_in`, `exploits` (how many references NVD tags as an exploit; null if it was not looked up or no count is cached), `affected_by` (`nvd`, or `vendor` when NVD has no product match), `cvss4` (score, severity, vector), `ssvc` (CISA's `exploitation`, `automatable`, `technicalImpact`), `links` (up to 5 patch, advisory or workaround pages), `status` (NVD's analysis status, or `No record`) and `kev` (name, added, due, required action, ransomware use), read from the local NVD and KEV caches in `<data>/cache`; `cvss` is a v3 score, else a v2 score, else the v4 score, taking NVD's own (`Primary`) first within each; `ssvc` and vendor versions are shown only, never scored or used for the version check (empty when the scan never enriched the CVE). `epss_score` is the highest EPSS (0 to 1) across the finding's rows. Each path's `steps` list `technique`, `description`, `mitre` (`id`, `url`, `name`, `tactic`, `tactic_id`) and `here` (the step is this finding). |
| `backend/asm/ticket_poller.py` | Background re-check of linked tickets |
| `backend/asm/scheduler.py` | Re-scans targets on their cadence. `clone_scan` also turns on default stages of traffic `none`, and `new_hosts`, added after the template's stages were chosen (#475): the choice is recorded in the scan option `stages_offered`; a scan without it is judged by its stage rows (no row: the stage didn't exist). The clone's `stages_added` is what the Overview shows |
| `backend/asm/web.py` | Request/response helpers (`err`, `body`, `validation_response`) shared by `app.py` and the route modules |
| `backend/asm/runner.py` | Runs allowlisted commands, streams masked output, handles cancel and timeouts. A refused signal (macOS answers one for a tool that has just exited) is logged only if the tool is still running a few seconds later. `run(clean=…)` rewrites each output line before it is stored, for a tool whose output holds secrets |
| `backend/asm/migrations/` | Numbered schema migrations |
| `backend/pyproject.toml` | ruff, mypy and pytest settings (dev tooling only; the app isn't packaged) |
| `backend/requirements-dev.txt` | Test and quality tools for CI and local checks; never installed into the image |
| `.semgrep/asm.yml` | House Semgrep rules for the security invariants |
| `frontend/.dependency-cruiser.cjs` | Frontend import rules |
| `frontend/eslint.config.mjs` | Frontend lint rules |
| `backend/tests/` | Unit tests (allowlist, scope, crypto, SSRF, redaction, …), property tests (`test_properties.py`: parsers, scope, allowlist, redaction, risk), a golden master (`test_golden_snapshot.py` against `tests/golden/acme_snapshot.json`: every results endpoint on the seeded acme.com, clock frozen) and integration tests (full pipeline with stubbed tools) |
| `frontend/src/` | React + TypeScript UI, bundled by esbuild. `api.ts` and `demoAdapter.ts` are the one data seam; `demo_paths.json` lists what a demo snapshot serves |
| `frontend/src/pages/Results.tsx` | The scan results shell: section and tab navigation, global search, and the detail drawer |
| `frontend/src/pages/results/` | One file per Results tab (`Overview`, `Assets`, `Ips`, `Dns`, `RiskDashboard`, `Findings`, `FindingPage` (a finding's Detail and Triage tabs), `AttackPaths`, `WorkDashboard`, `Triage` (the Host decisions tab, `?tab=triage`), `Changes`, `Ai`, `Reports`, `Files`), the panels tabs share (`EntityDrawer` and `OverviewDrawers`, `BriefView` (the slide-outs the Overview cards open), `Briefing` (the card at the top of the Overview; its sentences come from `src/briefing.ts`, which the Work dashboard's handover note, `src/handover.ts`, shares), `SurfaceMap`, `ExposureBoard` (every type of exposure), `ThreatBoard` (the severity by confidence grid and every type of threat), the strip at the top of a tab (`src/components/Glance.tsx`, one for every tab that lists something), `ChangeGlance` (the gone / new chart), `Trends`, `AiCards`, `HostTriage` (a host's four triage steps, shared by a finding's Triage tab and the brief slide-out), `AssetContext` (what the asset is and links to, with the declared-dependency controls), `HostWorkflow` (the per-host owner, team, ticket and note fields of the Host decisions tab), and `TicketPanel`, the ticket preview, edit, comment and status drawer) and `shared.tsx` |
| `frontend/src/pages/results/HostPage.tsx` | One host on one page (Inventory → Hosts, `?tab=host&id=`). The facts in `HostSummary.tsx` are shared with the side panel |
| `frontend/src/pages/results/HostWindow.tsx` | One window for a host's answers, with the new Work screens on: whose it is, how critical, who owns it, a note and the ticket, with Undo. Opened from Host decisions, from a host's name in the new list and from Not ours in the decision panel. What each answer will do is worded in `frontend/src/hostDecision.ts` |
| `frontend/src/pages/results/WorkQueue.tsx` | The Findings tab with the new Work screens on (the default; Settings → Appearance): the views of `workQueue.ts`, plus *Everything*, which is `Findings.tsx` unchanged. Its filters, groups, row names and "what wasn't looked at" are in `frontend/src/queueView.ts`. It also holds the current row, the keys and the selection. See DEV.md, "The new Work screens" |
| `frontend/src/pages/results/DecisionPanel.tsx` | Real, False positive, Not ours and Send to owner, with Undo: on the finding page, in the reading pane and for a selection when the new Work screens is on. What each covers, says, suggests and can undo is in `frontend/src/decision.ts`. See DEV.md, "The decision panel" |
| `frontend/src/pages/results/ReadingPane.tsx` | The pane beside the new findings list (why a finding is there, what the scan saw) and the list of keys. See DEV.md, "The reading pane, keys and selection" |
| `frontend/src/pages/results/WorkState.tsx` | `WorkChips` (a stage pill per stage with hosts, plus owner and ticket; used in Findings, Overview worklist, Inventory and the host drawer), `LifecycleRail` and `FindingWork` (the finding drawer's rail and per-host table with one next action per host). Stage labels come from `WORK_STAGES` and the rail from `railSteps()` in `transforms.ts` |
| `frontend/src/ticketMarkdown.ts` | Parses the ticket Markdown subset for the panel's preview; mirrors `backend/asm/tickets/compose.py` |
| `frontend/e2e/` | Playwright browser tests |
| `frontend/e2e/visual.sh` | Visual snapshots in the pinned Playwright image (CI and `npm run e2e:update-snapshots`) |
| `tools/` | Demo seeding (`seed_demo_db.py`, with the invented companies in `demo_companies.py`) and snapshot export |
| `docker/` | Dockerfile and pinned tool versions (`versions.env`) |
| `docs/` | The built static demo served by GitHub Pages |
| `data/` | Database, run folders, exports; created on first start (git-ignored) |
| `secrets/master.key` | Encrypts your API keys (mode 600). Back it up with `data/`, or saved keys can't be decrypted |

## CI and quality gates

GitHub Actions runs `.github/workflows/ci.yml` on every push and PR to `main`. Every step below is a
gate: it fails the build and blocks merge.

| Job | Step | What runs |
|---|---|---|
| **backend** · Python 3.12 | Lint | `ruff check asm tests`: pyflakes, bugbear, pyupgrade, bandit security rules and async pitfalls; exclusions are explained in `backend/pyproject.toml` |
| | Types | `mypy asm` with `check_untyped_defs`; modules on the per-module baseline in `backend/pyproject.toml` are skipped until fixed (#155), and the list may only shrink |
| | Architecture | `lint-imports`: the import contracts in `backend/pyproject.toml` (app over independent route modules over `web.py`; the pipeline, the read model, ticketing and background jobs never import the HTTP layer). `tests/test_architecture.py` adds the catch-all rules: nothing below the HTTP layer imports it, the read model is used only through its package, no new import cycles, a well-formed and acyclic stage registry, active stages off by default, and every `/api/` route except the public three answers 401 without a session |
| | Tests | `python -m pytest -q --cov=asm --cov-fail-under=82`: the full suite, including Hypothesis property tests (`tests/test_properties.py`), with a line-coverage floor (82.8% when introduced; raise it, never lower) |
| | Dependency audit | `pip-audit -r backend/requirements.txt` |
| **frontend** · Node 22 | Typecheck | `npm run typecheck`: the app and the e2e specs |
| | Lint | `npm run lint`: ESLint (`eslint.config.mjs`) with typescript-eslint and the React hook rules (`rules-of-hooks`, `exhaustive-deps`). `fetch` is allowed only in `src/api.ts` and the demo, so every request goes through the one data seam |
| | Architecture | `npm run depcruise`: `.dependency-cruiser.cjs`. No cycles; components never import pages; the data layer never imports UI; pages import only the known page edges; Results tabs never import each other, and its panels and `shared.tsx` never import a tab; no unresolvable imports |
| | Build | `node build.mjs`: the esbuild production bundle |
| | Unit tests | `npm run test:coverage`: Vitest (demo adapter, scan cache, transforms, table sort, the Work queue's rule and list helpers) with coverage floors on those files in `vitest.config.mjs` |
| | Dependency audit, shipped deps | `npm audit --omit=dev` |
| | Dependency audit, everything | `npm audit`: the full tree, dev tooling included |
| **e2e** · Python 3.12 + Node 22 | Browser tests | `npm run e2e`: Playwright in Chromium against the built app and a seeded synthetic database. Desktop and phone screenshots, the report and traces are uploaded as artifacts |
| | Accessibility | `e2e/a11y.e2e.ts`, part of `npm run e2e`: axe-core (WCAG 2.1 A/AA) on 26 screens (Home, New scan, Scope, Run, Settings, Settings → Appearance, Demo, all 13 Results tabs, the Risk dashboard unfolded, Host decisions by fix, its ticket panel, both tabs of a finding, and its Triage tab with a suggestion chosen), light and dark, plus seventeen of them in each of the Emerald, Violet and Amber designs (#177), and six (Home, Settings, Settings → Appearance, Overview, Risk, Findings) in the Rail, Sidebar and Chapters layouts across the colours (#181). Fails on any serious or critical violation; the known-violations list is empty and may only shrink |
| **visual** · `mcr.microsoft.com/playwright:v1.66.0-noble` | Visual snapshots | `e2e/visual.sh`: pixel comparison of Overview, Findings, Host decisions (`triage`), Attack paths and Settings at desktop and phone widths against `e2e/visual.e2e.ts-snapshots/`, with the server and browser clocks frozen. Diffs are uploaded on failure |
| **sast** | Static analysis | `semgrep scan --error` with the house rules in `.semgrep/asm.yml` (no process spawning outside `runner.py`, `tools.py` and `reports.py`; no `shell=True`; no `dangerouslySetInnerHTML`) plus the `p/python`, `p/react` and `p/secrets` rulesets |
| **secrets** | Secret scan | `gitleaks-action@v2` over the commits a push or PR adds, config `.gitleaks.toml`; known false positives in history are listed by fingerprint in `.gitleaksignore` |

`.github/workflows/image.yml` builds the Docker image, runs `make smoke`, starts it the way `make up` does, then checks `/api/health`,
that the access token signs in to a working session, and that a protected route refuses a request without one.
It runs weekly (Mondays 05:00 UTC; a pinned tool's download can break without a code change), on demand, and on
PRs that touch `docker/`, `docker-compose.yml`, `backend/requirements.txt` or the `Makefile`, where it gates merge.

`.github/workflows/mutation.yml` runs mutation testing weekly (Mondays 06:00 UTC) and on demand: mutmut on
`allowlist`, `scope`, `risk` and `redaction`, and Stryker on `transforms.ts` and `tableSort.ts`. It is advisory: it
never fails and never gates a merge. The run summary tabulates killed and surviving mutants per module, and the
reports are uploaded as artifacts.

`.github/workflows/pages.yml` rebuilds the public demo on every push to `main`; see
[DEV.md](DEV.md#github-pages-demo).
