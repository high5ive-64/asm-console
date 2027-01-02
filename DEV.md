# Outsider ASM — dev notes

Local external attack-surface-management app (Starlette + React, Docker). What it does and how
to use it: [README.md](README.md). Export API, webhook schema, data model and source layout:
[REFERENCE.md](REFERENCE.md).
**Passive + light-touch by default.** Credential brute-forcers (medusa/legba/
hydra/webbrute) and raw port scanners (masscan/nmap) are blocked and stripped
from the image. ZAP active scan and port_check (naabu) are off by default.

## Run it (Docker)

    make build     # build the image (tool pins in docker/versions.env)
    make up        # start the app
    make down      # stop
    make logs      # tail logs
    make token     # print/refresh the login token
    make versions  # tool versions actually baked into the image
    make smoke     # quick smoke test
    make test      # backend tests
    make shell     # shell into the container

## Frontend

React/TSX bundled by esbuild via `frontend/build.mjs` (esbuild only, no tsc).
`make build` rebuilds it into the image. The real gate is a clean esbuild bundle:

    cd frontend && node_modules/.bin/esbuild src/main.tsx --bundle \
      --loader:.tsx=tsx --loader:.ts=ts --jsx=automatic --outfile=/tmp/check.js

Lint: `npm run lint` (`eslint.config.mjs`; the React hook rules, and `fetch` only in `src/api.ts`
and the demo). A reviewed exception gets `// eslint-disable-next-line <rule>` with the reason above it.

Browser checks: `npm run e2e` includes `e2e/a11y.e2e.ts` (axe, WCAG 2.1 AA, light and dark for every colour, and the Rail, Sidebar and Chapters layouts). A new
serious or critical violation fails it; fix it rather than adding to its `KNOWN` list unless an issue tracks it.

Visual snapshots need Docker: `npm run e2e:visual` compares, `npm run e2e:update-snapshots` rewrites the baselines
in `e2e/visual.e2e.ts-snapshots/`. Both run `e2e/visual.sh` in `mcr.microsoft.com/playwright:v1.66.0-noble` as
`linux/amd64` (as CI does; slower under emulation on Apple silicon) with the server clock frozen by
`time-machine` and the browser clock by `page.clock`, so ages and scores never drift. Bumping Playwright means
bumping the image tag in `package.json`, `visual.sh`'s comment and `ci.yml`, then updating the snapshots.

Import rules: `npm run depcruise` (`.dependency-cruiser.cjs`; no cycles, components never import pages,
the data layer never imports UI). The Results page is a shell (`pages/Results.tsx`) over one file per tab in
`pages/results/`. Tabs never import each other: code two tabs need goes in `results/shared.tsx` or a panel
(`EntityDrawer`, `SurfaceMap`, `AiCards`), and those never import a tab. `EntityDrawer` opens one pane per entity kind
(finding, host, path, tech, port, step, and, from the Overview cards, asset `class`, ATT&CK `tactic` and `technique`, CVE
`vconf`, the posture `rating`, and a host's remediation `brief`, #194); those are in `OverviewDrawers.tsx`. The first four only filter data the page already loaded (#192); `rating`
reads the `rules` and `what_if` the overview now carries, so a new rating rule is added once in `scan_view/model.py` with its `label` (#193). The Work tab's stage, priority and SLA clock (#205), and the Verified/Reopened `outcome` (#212, `work.outcome_of` fed by `_outcomes` in `serialise.py`; the overview's `history` is `work.history_of` fed by `scan_history`; the dashboard's tile reads it through `trendModel` in `transforms.ts`), come from `scan_view/work.py` through `host_work()` in `serialise.py`, which both the Host decisions list and the brief call, so they can't disagree; the priority SLA days are the `priority_sla_days` setting. A finding's identity across scans is `findings.fingerprint` (#265, set in `findings.record()` by `findings.fingerprint()`; `grouping.finding_keys` gives the fingerprint then the old title key, which `stamp_first_seen` uses, also to carry a false positive or a verified finding (#515); `grouping.aligned_keys` applies the same any-key match between two scans for `_outcomes`, `scan_history` and the Changes diff, so a host joining a finding isn't new or resolved). It is the only SLA (#264): `host_work()` keeps each host's clock start in `host_clock` (written when the clock starts, moves or stops, carried to the next scan by `stamp_first_seen`), and a finding's `age_days`, `sla_days` and `overdue` come from `serialise.finding_sla()`, the clock with the fewest days left among the hosts it is still open on. `finding_hosts.first_seen` is when each host was first seen with the finding. The Work dashboard (#215) is counted in the browser from that same Host decisions list by `workDashboard()` and `matchesWork()` in `transforms.ts`; a tile opens Host decisions with `go({ tab: "triage", filter })`, which `TriageTab` reads as its initial `stage`, `overdue`, `due`, `priority` and `owner` (`owner=none` is no owner), so a tile's count and the list it opens use one rule. The work chips (#214) roll those per-host facts up per issue: `hosts_work_rows()` in `serialise.py` runs `host_work()` once for every host of every issue and `work.work_summary()` folds the rows into the `work` key of each issue (and, with the rows, of the finding detail). On the frontend `WorkChips`, `LifecycleRail` and `FindingWork` in `pages/results/WorkState.tsx` draw it, `FindingWork` renders on a finding's Triage tab (`pages/results/FindingPage.tsx`, `?tab=finding&id=…&view=triage`; the Detail tab and the slide-out share the section components exported from `EntityDrawer.tsx`, and `HostWorkflow.tsx` holds the per-host fields it shares with the Host decisions tab), `railSteps()` in `transforms.ts` is the pure rail calculation (its `verified` option is where the Verified outcome of #212 plugs in), and `hostSummary()` shows a single host as the same chips. Add a stage to `WORK_STAGES` and every chip picks it up. The Security posture card no longer opens the `rating` slide-out: it navigates to the Risk dashboard (`tab=risk`, `pages/results/RiskDashboard.tsx`, #218), which renders `RatingView` as its first panel. The dashboard's other panels are computed in the browser from `/findings`, `/attack-paths` and `/triage` by the pure helpers at the end of `transforms.ts` (`riskBreakdown`, `topScored`, `ageing`, `likeliestPaths`, `crownRisk`, `overdueHosts`, `openRegressions`), so a new panel needs no backend or demo change unless it needs a new payload key. To make another card The By fix lens (#217) is the `fixes` list of the triage payload: `_fixes()` in `serialise.py` gives each host the same `owner_actions` its brief shows and `work.fix_groups()` merges them by fix text, so the lens and the brief can't disagree; the frontend narrows it to the hosts the stage strip and filters leave (`narrowFixes` in `transforms.ts`) and draws it in `FixLens.tsx` (`SlaBar.tsx` is shared with the By host table). A new fix-level field goes in `fix_groups`; a per-host one in the `hosts` dict built in `_fixes()`. To make another card
open a slide-out: add a kind to `EntityKind` in `shared.tsx`, a view, and a case in `EntityDrawer`.

Installable themes (#182): `src/themeFormat.ts` is the format and its validator (an allowlist of token names and value shapes, plus a contrast
check; it imports nothing, and a unit test keeps its base and layout lists equal to `COLORS` and `LAYOUTS`), `src/themes.ts` is the installed list
(`asm-themes`, re-validated on every read), and `designs.ts` applies a theme's tokens to `<html>` with `style.setProperty`, which the strict CSP
allows (it forbids style attributes in markup, not the style API). Never widen the allowlist with a value type that can carry a URL, a quote or a
brace. `POST /api/themes/fetch` is the one outbound request the UI can trigger: keep it on `safe_http` and keep its limits.

Looks (#177, #181): a **colour** and a **layout**, both registry entries in `src/designs.ts` (`COLORS`, `LAYOUTS`; the saved choice is
`asm-theme-prefs`, read before the first paint by `initTheme()`). `src/styles.css` is the Classic theme and the shared
components; `src/designs.css` holds the Emerald, Violet and Amber colour skins (tokens plus component rules) under
`:root[data-design="…"]`, so Classic is untouched; `src/layouts.css` adds the Rail, Sidebar and Chapters shells under
`:root[data-layout="…"]`. `<html data-design>` is always the colour, `data-layout` and `data-rail` are set only outside
the Original layout. All three files are concatenated into the one hashed stylesheet by `build.mjs` and `build-demo.mjs`
(the CSP allows no inline styles). A new component or state needs a check in each: `localStorage.setItem("asm-theme-prefs",
JSON.stringify({layout:"rail",color:"violet",rail:"hover"}))` and reload. Light and dark (#201): every colour has both. Each skin sets
`color-scheme: dark` by default (so the look people already have does not change, even on a light OS) and every colour-valued token and surface in
`designs.css` is `light-dark(light, dark)`; the light / dark button pins it with `data-theme="light"`, and an installed theme sets `color-scheme`
inline. Never write `rgba(255,255,255,…)` or `rgba(0,0,0,…)` in `designs.css`: use `color-mix(in srgb, var(--ov) N%, transparent)` for a hairline or
wash and `var(--sh)` for a shadow (`--ov` and `--sh` are the ink and shadow colour of each scheme), and wrap any other hard-coded surface in
`light-dark()`. The run log and file preview stay a dark terminal in both, as in Classic. `light-dark()` takes colours only, so gradient *stops* can
use it but not the gradient itself. A new colour goes in as a token, not a literal; layouts.css only uses tokens. Use system fonts only. To add a
theme, add its entry to the registry and its tokens to CSS; the pages that read the choice don't change.
Each colour also sets `--well` and `--well-border` (a recessed chart well and the logo pill, #184); `--well-shadow` is shared. `light-dark()` takes colours only, so keep it inside a shadow, never around one. The tab icon colours live in `src/favicon.ts`.
The sidebar (`components/SideNav.tsx`) drives the Overview sections through `src/viewState.ts` (the open tab, filters and
`?sec=` live in the URL); `pages/Results.tsx` and `OverviewTab` read the same state, and the sections only render when
the shell provides `SectionsCtx` (so the Original layout keeps the single-page Overview, which draws the same `body` sections in the same order without headings; the static public demo has the Rail shell too, #185).
At 900px and below, every layout's navigation closes to `NavMenuButton` (#518). Menus share `useMenu` in `components/ui.tsx` (Escape, focus return, a press outside); a
scan's rarer actions go in its `MoreMenu`. `Results` draws the scan header, from the `head` and `actions` its page passes. `e2e/shell.e2e.ts` checks all of this in every layout and colour.

Charts (#179): the gauge, ring, segmented bar and sparkline in `components/Charts.tsx` take plain data and colour by
token (`var(--bad)` etc.), so they restyle with every design for free. Their arithmetic lives in `chartGeometry.ts`
and is unit-tested; a new chart adds a helper there with a zero/empty case, and a text label (`aria-label`) naming its values.

The Overview's briefing (`pages/results/Briefing.tsx`) gets its sentences from pure functions in `src/briefing.ts`: `verdict`, `gap`, `sinceLast` and `unseen`. A new kind of gap is a
"?" line in `unseen`: `gap` reads those, so the verdict and the *Security posture* card then say "Green, but not everything was checked". `workRows()` in `Overview.tsx` builds one worst-first list: the briefing draws its first three rows and *Next in line* the rest.
`RiskTop.tsx` and the rating slide-out use `verdict` and `gap` too, so no screen words a green rating by itself. What a stage without a full result means is worded once, in `src/stages.ts` (`BROKE_OFF`, `NO_RESULT`), for the Run step and the Overview's `CoverageCard`. A link or jump to a part of the Overview uses `landOn` (`src/landing.ts`), which keeps the target in place while cards above it load. Advice about a finding or port needs a source and the owner's sign-off, so cards only say what they show.
The Work dashboard's handover note (`src/handover.ts`) uses `verdict`, `sinceLast` and `unseen` too, so a new kind of gap reaches it too. Every line of it goes through `oneLine`, because titles and host names come from scanned hosts.

The Risk dashboard's top (`pages/results/RiskTop.tsx`) and the Surface map's Attack paths detailed view (`AttackPathCards.tsx`, shared with the dashboard's featured path) count in the
browser from data the other tabs already load: `observedVsTheoretical`, `servicesSummary`, `openBySeverity`, `openLine`, `pathBreak` and `sharedStart` in `transforms.ts` are the unit-tested arithmetic. Their
classes are prefixed `rt-` (dashboard) and `pc-` (path chains) so they cannot collide with the older shared ones (`.rag-pill` is the Home table's). The Surface map reads `?map=paths`
at mount, and the dashboard's *See all* button uses `pushView` to reach it.

Status labels (severity, risk band, RAG, counts) use `<Chip tone size>` from `components/ui.tsx`, never a
hand-styled `<span>`; `.chip` is for things you click. One-off spacing uses the utility classes at the end of
`styles.css` (`mt-*`, `m-0`, `ta-left`, `break-all`) rather than inline `style={{}}`.

Unit tests (Vitest) cover the data layer only, with coverage floors in `vitest.config.mjs` (`npm run test:coverage`): the scan data cache (`src/scanData.ts`), the demo
snapshot adapter (`src/demoAdapter.ts`), the display transforms (`src/transforms.ts`), the briefing's sentences (`src/briefing.ts`), the handover note (`src/handover.ts`), the Work queue's rule
(`src/workQueue.ts`, held at 100%), what its list shows around it (`src/queueView.ts`) and the decision panel's rules (`src/decision.ts`):

    cd frontend && npm test

Every request goes through `api()` / `apiBlob()`. In the demo, `demoAdapter.ts` answers from the
snapshot and refuses anything not listed in `src/demo_paths.json`, the same list
`tools/export_demo_snapshot.py` exports. A new results request needs a line there and a re-export.

### The Work queue's rule

`workQueue()` in `src/workQueue.ts` puts each finding in exactly one view, in order, with the reason it is there. The finding it returns already carries `risk_band` and `kev`, for the band and a "Known exploited" tag beside the reason; a not-checked item has only its `severity`. It reads what `/findings`, `/triage` and (for "Not checked")
`/changes` already send, and adds no score and no clock: urgent is `top_priority`, `kev`, or a critical or high `severity` or `risk_band` (an open database is high severity in a medium band), and late is the host priority clock at the `now` it is given.

| View | What is in it |
|---|---|
| Needs you | Urgent and open, unless its owner has it in time |
| Plan | Open, not urgent, and with nobody |
| With owners | Every host still open has an owner, a ticket not known to be closed (any typed text counts as a ticket) and a clock. Urgent work must also have been there, and urgent, when the host was handed over, and leaves the moment it is late. Work that can wait stays, marked late |
| Check the fix | Marked resolved, by hand or by a closed ticket. Never shown as fixed |
| Not checked | Findings open in the scan before that this scan didn't look for, and ones earlier scans missed too (#542). Neither open nor fixed. An urgent one is in Needs you as well |
| Dismissed | False positives, and findings whose every open host a person marked "not ours". As on the server, that covers later findings on the host too |

A regression, or a closed ticket with the problem still there, is never With owners. If it can wait, it goes to Plan. On several hosts the worst one decides; hosts already fixed or not ours have no say. Anything missing, unknown or
contradictory goes to the more visible view: keep it that way, and add a test with any change. The order is risk band, then late, came back, new since the handover, known exploited, likely exploited, then days late and risk score. Urgent work in a calm band sorts with the high ones.

The handover is the host's `ticket_at`: when its ticket was linked. It moves only when the ticket becomes a different one, never with a note, owner or status. Urgent work counts as handed over only if all of these are no later than that date; a missing one means it wasn't:

- the finding's `first_seen`, its `hosts_first_seen` for that host, and the host's own `work.first_seen`
- `urgent_since`, the first scan in the unbroken run up to this one that recorded it as urgent and not as a false positive, or its last status change in that run if later (`scan_view/age.py`, read from the earlier scans' stored findings)

So urgent work on a ticket linked before migration `038` stays in Needs you, until another ticket is linked. `ticket_at` is not a second clock: never show a deadline from it. Known limits:

- The risk band isn't stored per scan, so a finding that is urgent by its band alone has no `urgent_since` and stays in Needs you.
- A comment on a ticket doesn't hand over what is new since, and nothing else in the app does short of linking another ticket.
- Running a stage again on a scan moves that scan's end date, so findings first seen in it read as newer than a ticket linked before the re-run.
- `status_at` doesn't say what the status was before, so any change of status after the ticket was linked counts as a dismissal undone: a finding marked verified, or put back by reopening its ticket, returns to Needs you.
- Two reversals aren't dated, so the work can look handed over (#551): a host marked not ours and then changed back, and a finding reopened on one host while it stayed open on another.
- An urgent finding that got worse after the handover still counts as handed over until it is late.

### The new Work screens

The new Work screens are the default. Unticking *Use the new Work screens* (Settings → Appearance) saves `work: false` in `Prefs` (`designs.ts`); it is absent when on. With it on, `Results.tsx` draws `WorkQueue.tsx` for the Findings tab instead of `FindingsTab`, and hands it `FindingsTab` as its *Everything* view, because tabs may not import each other. With it off nothing of the new list runs, and `e2e/work-queue.e2e.ts` checks the requests.

- **The order and the reasons come only from `workQueue()`.** `queueView.ts` filters and groups that order. Don't add a sort, rule or score to either file.
- **The address holds everything:** `view`, `group`, `severity` and `q`. A link with any parameter but no known `view` opens *Everything*, so old links show the same rows. A link that promises every finding uses `everyFinding()` (`viewState.ts`), not `{}`, which opens *Needs you*.
- **No counts and no list** until `/findings`, `/triage` and `/changes` have all answered. After a change the list stays and each count reads "…" until the new answers are in (`refreshing`, from `useScan`).
- **After a write call `invalidateScan()`**, which asks again even if a request is under way, because that answer may be from before the write. To read again with nothing written, call `refreshScan()`, which joins it.
- **A group is never hidden:** `capGroups()` always gives every group its first row, and the 200-row step applies to the rest. With many groups, more than 200 rows are drawn.
- **An empty *Needs you*** lists what the scan didn't look at (`notLookedAt()`). Whether there is a gap is the briefing's `gap()`; this only names what the briefing counts, such as each check in `didnt_run`. Never word it as all clear.
- **One window per host:** `HostWindow.tsx`, opened by a row of `Triage.tsx` and by a host's name in `WorkQueue.tsx`. It reads `GET /triage/brief` and shares its options with `HostTriage.tsx` and its ticket controls with `HostWorkflow.tsx`. With the switch on a Host decisions row only shows the answers; off, it keeps its own fields.
- **What an answer will do is worded in `hostDecision.ts`** and must match the server (`scan_view/work.py`, `host_work()`, `unknown_hosts`, `risk.py`). If you change what a decision does there, change the sentence and its test.
- **The window saves only what was changed.** Before a save and before an undo it reads the host again: each answer that differs from what the server had when its edit began is named, never overwritten unseen. If a save's reply is lost it reads the host once more and says what is there. The check and the save are two requests, so a change in between can still be lost. Undo never touches the ticket.
- **A not-checked row can't be opened:** `/changes` sends no finding id for it.
- `leaveList()` keeps the view, row and scroll position when a finding opens, for this visit only. `backToList()` uses them only for a finding opened from that list. Previous and next cover 200 findings around it (`around()`).

### The reading pane, keys and selection

All of it is in `WorkQueue.tsx`, which draws `ReadingPane.tsx` from 1200 px. `e2e/reading-pane.e2e.ts` holds the behaviour, including that none of it exists with the switch off.

- **The list changes once.** While any of its three requests is under way it stays as it was (`kept`), so rows don't move twice and nothing is judged on half an answer.
- **The current row (`cur`) never changes because the list was read again.** It is found by name (`nameRows()`), then by finding id. If it has left the list, the pane keeps it and says so, and j and k go on from where it was (`beside()`).
- **Only a decision saved here moves it on** (`done`, set by `onSaved`), once the list is right again, and not while its ticket panel or a host window is open. Coming back from a finding's page works the same way: its row, or the next one if it has left. The focus follows only if it was in the pane, in the batch panel or nowhere.
- **A click shows a row, and a click on the current row opens it.** Enter and Space on a row always open it, so the list needs no keys of its own. Focus on a row makes it current.
- **What the scan saw is asked for after 200 ms on one finding**, by a component keyed by that finding, so a late answer has nowhere to land.
- **What is being written is kept for each finding** (`drafts` in `Results.tsx`, shared with the finding page), and once for the selection (`batchDraft`; its reason goes with the selection, and its note is marked as an earlier one's). Moving off a finding closes a choice that was only opened. A note stays, the row says it isn't saved, and a message says so too.
- **Keys** are one `keydown` listener. Add a key there, to `KEYS` in `ReadingPane.tsx` and to the README. Only `u` writes, and Enter on a reason doesn't. They stop in fields, with Ctrl, Cmd or Alt, during composition, while a dialog, the ticket panel, a host window or the header's More menu is open (`OVER`), and when the selection's form has text in it. `keys: false` in `Prefs` turns them off.
- **A selection is a set of finding ids,** dropped when they leave the list. `DecisionPanel` with `batch` offers only what fits every finding, and holds back top-priority ones even when one is selected alone. Just before a group is saved they are checked again on a fresh read. If one has become top priority, nothing is saved until the person confirms what is left.
- **The ticket panel and the host window are held by the list**, not by the pane, so a narrower window or a failed refresh leaves what is being written in them.
- **Undo is drawn in one place:** with the selection, else in the pane, else above the list.

### The decision panel

With the new Work screens on, `FindingPage` draws `DecisionPanel.tsx` under a three-row header (`FindingHeaderShort`), and question 1 loses its own verdict (`Verdict`). With it off, neither runs; `e2e/decision-panel.e2e.ts` checks the page and its requests.

- **The caller holds the open choice (`choice`) and the last decision (`last`).** A reading pane or a key can drive it by setting `choice`. `Results.tsx` holds `last`, because every link remounts the finding page and Undo must outlive that. It is not saved anywhere, so a reload ends it. `draft` (what is open and typed) is there for the same reason; it is optional, and without it nothing is kept. Clear it only for the finding it is about, as a slow save can end on another finding's page. An open choice is drawn only while `choicesFor()` offers it.
- **Each sentence states what the server does.** They are in `effectOf()` (`decision.ts`). If you change `findings_patch`, `stamp_first_seen`, `_needs_new_check` or `clock_since`, check them.
- **Top-priority findings leave a group** (`leaveOut()`), and a finding whose priority isn't known counts as one.
- **Undo** sends the earlier status, reason and note back. It first reads the findings again and leaves any that changed. A fixed finding can't be put back, because the server forgets its ticket link and fixed hosts; nor can a dismissal it would refuse today (`canRestore()`). The panel says so before the save.
- **A lost reply isn't a failure.** After an error from a save or undo, the findings are read again, and if every one shows the decision it counts as done. If only some do, the others changed since, and the panel names them. A 4xx is a refusal and never counts as saved. If they can't be read either, `last.unsure` holds what was sent until they can.
- **"It is with Ann" comes only from `workQueue()`.** A ticket on the host isn't enough, as the finding may be newer than it.
- **A change saved at the same moment can still be lost (#568).** The panel reads the findings just before it saves, but the server can't refuse a save that is out of date.
- **Undo is a new decision to the server**, so `status_at` moves (#569). An urgent finding its owner had comes back to Needs you, as with any change of status after the ticket.
- **Not ours saves nothing here.** It counts what the host holds (`coveredBy()` in `hostDecision.ts`), then calls `onHost`. `openHost` in `FindingPage.tsx` and in `WorkQueue.tsx` opens `HostWindow`, or for a host `/triage` doesn't have, its step on the Triage tab.
- **One save or undo at a time, for all panels** (`sending`). A second is refused and says so. One that fails after its panel has gone is said in a message that names the finding.
- **Send to owner opens `TicketPanel`**, the same preview as everywhere else.

### The finding's Triage tab

`FindingPage`'s Detail tab (`DetailTab`) is four numbered questions from `FindingVerdict.tsx` (`RealCheck`, `ThreatSummary`, `Techniques`, then the fix) beside `UrgencyCard`. What it decides is in `findingFacts.ts`, pure and unit-tested: `urgencyGate` (the four lights and the verdict), `headerCommand` (the "Confirm it yourself" command, or none where a header can't answer, #519) and `hostActions` / `briefActions` (the ranked actions, which `ActionsRequired.tsx` draws at the top of the Triage tab). The only write from the Detail tab is the person's verdict (`Verdict`, or the decision panel above), `PATCH /findings` with `verified`, or `false_positive` with a reason (`DismissForm.tsx`, which the Findings tab opens too; the list of reasons is `findings.FP_REASONS`, #516). CVE facts come from `cvefacts.py` (the NVD and KEV caches); technique names and tactics from `report_refs.ATTACK`, which a test keeps in step with `attackpaths.py`. New fields are optional in the UI, so the demo snapshot works with or without them.

`FindingPage`'s Triage tab shows `FindingWork` (the rail and per-host table), a chip per affected host and, for the chosen host, `HostTriage` and `AssetContext`
(`pages/results/`). Both read one payload, `GET /triage/brief` (`scan_view/brief.py::build_brief`), through `useCardData`; `BriefView` (the slide-out) renders the same `HostTriage`.
`HostTriage` saves each choice on click with `PUT /triage` (`decision`, `criticality`, `owner`, `team`, `note`, `actions`), for the host or, when **Apply to all** is ticked, for every host of the finding. Where a suggestion comes from lives in `build_brief`
(`suggestions`: `suggest_triage` for the status, `crown_links` for criticality, `work.owner_suggestions` for owners, the CMDB row so a value can be marked as from it) and where the page's facts come from in `scan_view/context.py::build_context`: DNS, ASN and TLS lines
are `fact`, shared server or certificate and attack paths are `shared`, `web_refs` are `web`, `host_links` are `declared`. Keep that labelling: a line may only be `declared` if a person, a CSV or ServiceNow stated it.
`web_refs` are written by the technology stage from the front page it already fetches (`webrefs.extract_refs`, names only, nothing fetched from them); `host_links` persist across scans and are read from ServiceNow's `cmdb_rel_ci` by `tickets/servicenow.cmdb_relations` and `cmdb.link_rows`
during `POST /api/cmdb/sync` (read-only; a refusal is `links_error` and keeps the old links). The owner's ticked actions are `triage.actions`; `scan_view/ticket.py` hands them to `tickets/draft.py::remediation`, so the panel, **Copy as message** and the ticket agree.
The brief gained keys, so re-export the demo data (see GitHub Pages demo below); in the demo the host-link writes are refused. The browser tests need `ASM_E2E_PYTHON` pointing at a Python 3.11+ with the backend's requirements when the default `python3` is older.

## Checks

A pull request that changes only root-level Markdown files and `screenshots/` skips the slow CI jobs (`backend`, `e2e`, `visual`; a `changes` job in `ci.yml` decides, with a plain `git diff`). They show as skipped, not passed. `sast`, `secrets` and `frontend` always run, and every push to `main` and every other kind of change runs the full suite, including a change to `.github/`. To widen the docs-only set, edit the pattern in that job; never to hide a code path.

The backend gates CI runs, from `backend/` with the dev tooling installed
(`pip install -r requirements-dev.txt` in `backend/.venv`):

    ruff check asm tests     # lint + bandit security rules; config in pyproject.toml
    mypy asm                 # types; a per-module baseline in pyproject.toml may only shrink (#155)
    lint-imports             # architecture contracts in pyproject.toml
    python -m pytest -q --cov=asm --cov-fail-under=82   # the suite, with the coverage floor CI uses

The golden master, `tests/test_golden_snapshot.py`, seeds the synthetic acme.com, exports every results endpoint
the UI uses with the clock frozen (`time-machine`), and compares the result with `tests/golden/acme_snapshot.json`.
A refactor must leave it untouched. When a change should alter what the app serves, re-record it and review the
JSON diff in the PR:

    ASM_UPDATE_GOLDEN=1 python -m pytest tests/test_golden_snapshot.py

Stages that make outbound requests are tested without a network: `tests/test_buckets.py` replaces the stage module's `_fetch`, `_pin` and `_pause` with fakes that return canned listing XML, so no real bucket is ever contacted. Copy that pattern for a new probe stage. `tests/test_code_secrets.py` does the same for a BBOT-driven stage: it replaces `runner.run` with a function that writes canned `output.json` and log lines, then checks the stored findings, the kept files and the log for any trace of the secret.

A stage that can discover a secret needs a planted-secret test like the ones in `tests/test_leaked_secrets.py`: put a made-up value
where the tool would report it, run the stage, then search the database file, the run folder and the logs for it. When the BBOT
pin changes, compare the text its modules print with the formats in `leaked_secrets.py`.
When the ZAP pin changes, check that the rules in `SAFE_EVIDENCE` (`scan_run/stages/zap.py`) still quote only headers, policies, cookie names or
private IP addresses, and that the HTML report's table still has the cells `_stored_html()` looks for.

Property tests live in `tests/test_properties.py` (Hypothesis). When one fails it prints the
smallest failing input; add it as an `@example(...)` once fixed so it is checked every run. CI
sets `CI=1`, which loads a derandomised profile (`tests/conftest.py`), so a CI run is reproducible.

Semgrep, from the repo root: the house rules in `.semgrep/asm.yml`, plus registry rulesets
(those need network access):

    backend/.venv/bin/semgrep scan --error --metrics=off --config .semgrep \
      --config p/python --config p/react --config p/secrets backend/asm frontend/src

Mutation testing (slow; CI runs it weekly and never gates on it): `mutmut run` from `backend/`
(config in `[tool.mutmut]`, then `mutmut results` / `mutmut show <name>` for a survivor), and
`npm run mutation` from `frontend/` (report in `reports/mutation/`). mutmut runs the six fast test files for those
modules in a copy of `backend/` (`mutants/`), so the one test that reads `../frontend` is deselected. Don't widen the
selection to the integration tests: some mutants make them hang.
`frontend/package.json` `overrides` pins Stryker's `minimatch` to a patched 11.x: Stryker 10.1 ships an
advisory-flagged 10.x, which the full-tree `npm audit` gate rejects. Drop the override once Stryker updates it.

A test that starts, resumes, retries or re-runs a scan with an active stage or switch on must add `?confirm=active`; without it the server
answers 428 (#260). `_run` in `tests/test_extras.py` retries with the confirm on a 428. A new score floor goes in
`findings.p0_floor()` (every caller of `risk.score_finding` passes its result), with a case in `tests/test_p0_floors.py`.
The `service_auth` stage (`tests/test_service_auth.py`) fakes `_connect` and `_opener`; no test opens a socket. Its `auth_required` verdict is `no`, `yes` or `unknown`; add a service by adding its port to `findings.DATA_SERVICE_PORTS` and a branch to `probe()`.

A reviewed exception gets an inline `# noqa: <rule> -- why` or `// nosemgrep: <rule>` with the
reason beside it. Never a bare suppression.

## Secrets & data — never commit

- `secrets/` (incl. `secrets/master.key`) and `data/` (scan outputs on real
  third-party domains) are gitignored. Never `git add -f` them.
- If you add a remote, keep it **private** — `data/` holds live recon.

## Secret-scan pre-commit hook

Tripwire in `.githooks/pre-commit` runs gitleaks on staged changes (no-ops with
a warning if gitleaks isn't installed). Turn it on:

    git config core.hooksPath .githooks     # already set locally
    brew install gitleaks                    # or: go install github.com/gitleaks/gitleaks/v8@latest

To scan the whole history, run `gitleaks detect --config .gitleaks.toml` from the repo root. It
should find nothing: known false positives are listed by fingerprint in `.gitleaksignore`, each
with a reason. Add one there only after checking the value isn't a real secret.

## GitHub Pages demo

`.github/workflows/pages.yml` rebuilds the public demo (`node build-demo.mjs`) on every push
to `main`. CI has no backend, so it only copies the **committed** data files:
`frontend/src/demo_snapshot.json` (acme.com) and `frontend/src/demo_companies/` (four more invented
companies and `index.json`, #185). The page fetches them when a company is opened, so they are not in the
JS bundle. UI changes go live automatically; when the API gains a field, or the demo should show a new
feature, regenerate the data and commit it.

The CDN can serve a bad copy (a 0-byte 200 happened after #187, #188), and browsers keep it for minutes. So the demo's loader
(`getJson` in `src/demoCompanies.ts`) retries an empty or unreadable file once with `cache: "reload"`, and `healStylesheet()`
re-fetches the stylesheet if no style applied. If a deploy looks broken, compare the live file sizes with the `github-pages`
artifact of the run, and re-run the deploy before changing code.

**Keep the repository's Pages source on "GitHub Actions"** (Settings → Pages → Build and deployment). With "Deploy from a
branch" GitHub also publishes the committed `docs/` folder on every push; the two publishers race and the stale one can win
(#190). `docs/` is build output and stays out of commits. The workflow's `verify` job (#191) runs
`.github/scripts/verify-pages.sh` after each deploy: it fetches every built file from the live site, bypassing the cache, and
fails the run if any is the wrong size, so a 0-byte file shows up as a red run instead of a blank demo. When it fails, re-run
the workflow (it retries 6 times, 30 seconds apart, before it fails). To try the script by hand, build with `DEMO_OUT=<dir> node build-demo.mjs`, write `<path> <bytes>` lines for the
files in it, and run `bash .github/scripts/verify-pages.sh <site url> <manifest> 1 1`.

The static demo is its own small app (`src/main-demo.tsx` → `src/pages/DemoSite.tsx`): the same `SideNav` as the
live app, a Scans page listing the companies and their histories, and `DemoView` for the open company. GitHub
Pages can't serve deep links, so routes live in the hash (`#/c/kestrel`, `enableHashRoutes()` in `src/router.ts`)
and the open view stays in the query string (`?sec=exposure#/c/kestrel`). Browser tests (`e2e/demo-site.e2e.ts`)
build it into `e2e/.demo` (`DEMO_OUT`, so the tracked `docs/` is untouched) and serve it with
`e2e/demo-server.mjs`. Note `window.scrollTo()` can return a Promise in current Chrome: never return it from a
`useEffect` arrow, React takes it for a cleanup function.

The snapshot comes from a synthetic dataset, never from a real scan. The exporter refuses any
scan whose root domain isn't in its allowlist (`acme.com` and the companies in `tools/demo_companies.py`)
unless `--allow-real` is given, and an `--allow-real` export must never be committed as the public demo.
To add a company or change a story, edit `tools/demo_companies.py` (reserved `.example` domains and RFC 5737
IPs only; `backend/tests/test_demo_export.py` enforces it), then re-run both commands below.

    python tools/seed_demo_db.py --out /tmp/acme-demo   # acme.com (HOSTS / FINDINGS in this file) and the other companies
    mkdir -p /tmp/acme-secrets /tmp/acme-static
    ASM_DATA_DIR=/tmp/acme-demo ASM_SECRETS_DIR=/tmp/acme-secrets ASM_STATIC_DIR=/tmp/acme-static PYTHONPATH=backend \
      python tools/export_demo_snapshot.py --out frontend/src/demo_snapshot.json          # acme.com (--domain picks another)
    ... same environment ... python tools/export_demo_snapshot.py --all frontend/src/demo_companies   # the others + index.json
    git add frontend/src/demo_snapshot.json frontend/src/demo_companies && git commit -m "Re-export demo data"

One export run works with a freshly seeded data folder; the exporter reads its data directory
from `ASM_DATA_DIR`. It runs as of a fixed instant, `2026-12-12T12:00:00Z` (`--as-of`, the same one
the visual snapshots freeze at; `--as-of now` for the real clock), because the seed's dates are fixed:
on the real clock, ages, SLA days and vpn.acme.com's certificate (expiring 2026-12-21) would depend on
the day you export. So the same seed always exports the same files, byte for byte. The acme.com snapshot also feeds the in-app `/demo` tab, bundled by
`make build`. The browser tests seed only acme.com (`--only acme`), so the other companies never touch them.

## Published attacker addresses

`backend/asm/attacker_ips.json` is a hand-made copy of two lists: the FBI's (FLASH-20261113-001, "Indicators") and Cisco
Talos's (CC0, pinned to a commit in `url`). To add or refresh one, edit `addresses`, `url` and `published` together:
`published` is the source's own date, and the stage stops using a list 90 days after it. Where two lists name an address,
the first one's label is used. If the lists ever have different dates, change the stage first: re-running a
scan after only one has expired would clear that list's earlier matches. The FBI's three transient VPN addresses (relevant on 15 and 16 October 2026) are left out.

## Pinning tool versions

Every tool is pinned, and `docker/versions.env` and the `ARG` defaults in `docker/Dockerfile` carry the
same values (compose passes the names only, so `make build` uses `versions.env` and a bare
`docker build` uses the Dockerfile). Base images are pinned by digest. This covers ZAP, geckodriver, Typst,
BBOT, dnstwist, checkdmarc and the Go tools (tlsx, gau, smap, cdncheck, cloudlist, dnsx, naabu).
`ZAP_SHA256` is required, and geckodriver and Typst have one checksum per architecture: the build fails if the one for the
architecture being built is empty or does not match the download.

To bump a tool, change its value in both files, and for ZAP also `ZAP_SHA256` (copy it from the
release notes on GitHub, not from your own download). geckodriver and Typst publish no checksums for the pinned releases, so theirs came from a download
whose binaries matched an image built earlier; for a newer release, copy the `digest` GitHub shows for each asset, both architectures. `tests/test_docker_pins.py` fails if the two
files disagree or a value is not a version, commit or digest. Go versions need the `v` prefix. Refresh a base
image digest with `docker buildx imagetools inspect <tag>`. `make versions` shows what the image has.

Also pinned: uro, openSquat, dnsReaper, Wappalyzer, testssl.sh and the SpiderFoot sidecar (each `_REF` is a full commit
SHA, so bump it by copying a new one). `TESTSSL_REF` is the 3.2 branch as of 15 December 2026 (3.2.5 plus later fixes) and `SPIDERFOOT_REF`
is the v4.0 tag. Take testssl.sh updates on purpose now: they no longer arrive with a rebuild.

The tools BBOT installs with `--install-all-deps` (nuclei, gowitness, trufflehog and the rest) take the versions
set in the BBOT release, so pinning `BBOT_VERSION` pins them. When that moves trufflehog off 3.100.1, re-read the source of each detector in
`allowlist.TRUFFLEHOG_DETECTORS`: it must still ask one fixed issuer address one read-only question. The Docker build stops on any other version until you change the number there too. Not pinned: the nuclei templates, which are
fetched at build time and refreshed by BBOT at the start of an active scan, and the OS packages from apt.
