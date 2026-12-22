---
name: add-stage
description: Add, enable or reconfigure a scanner, tool or external data source in Outsider ASM (asm-console). Use when asked for a new scan stage, a new BBOT module or flag, a new API-backed source, a changed stage default or traffic tier, or a new kind of finding, before touching stages.py, allowlist.py or scan_run/stages/.
---

# Add or change a stage

Work through the steps in order. `CLAUDE.md` holds the hard constraints; if a step can't meet one, stop and say so. One
stage per PR.

Newest stages to copy from: `backend/asm/scan_run/stages/buckets.py` (light, HTTP), `service_auth.py` (active, sockets,
confirmation) and `code_secrets.py` (active, runs a tool, handles secrets), each with its test file.

## 1. Check it isn't already there

Search `backend/asm/stages.py`, `git log --oneline -40`, and `gh issue list --state all --search "<words>"` and the same
for `gh pr list`. Delivered: stop and report. In flight: don't start a second branch. Filed: link it ("Closes #N").
Not filed: open an issue first.

## 2. Classify the traffic

Fill in [traffic-checklist.md](traffic-checklist.md). Decide the tier from what reaches the wire, not from what the tool
calls itself. Say whether packets reach target hosts or only third-party providers. Set the default on purpose and
justify it in the PR: `StageDef.default` is `True` when you leave it out, so always write it.

## 3. Register the stage

Add the `StageDef` in `stages.py`: `key`, `title`, `traffic`, `description` (say what it sends, to whom, and the caps),
`default`, `service`, `deps`, `switches`, `active_switch` (the switch that turns a light stage active), `tools`,
`folder`, `coverage`. Then wire it up:

- `STAGE_MODULES` in `scan_run/stages/__init__.py`
- the time estimate in `scan_run/run.py`
- the readiness note in `readiness()` in `api_run.py`
- any run option, in the options model in `api_run.py` and in `frontend/src/api.ts` and `pages/Run.tsx`

## 4. Allow the command

Add the tool's argv rules, and any BBOT config key, to `allowlist.py`. You may add tools, flags,
config keys and helpers; changing or removing anything already there is blocked, so stop and ask. Allow the exact flags the
stage uses, each with a value check, never a wildcard. The same PR must add a test that the new command passes and that a
bad value and an unlisted flag are refused.

For a BBOT module, check it against `NEVER_BBOT_MODULES`, `ACTIVE_BBOT_MODULES` and `FORBIDDEN_BBOT_MODULES`, and confirm
the name exists in the version pinned in `docker/versions.env` by reading that tag's source (names changed in BBOT 3.0).

## 5. Write the stage module

In `scan_run/stages/<key>.py`:

- Hosts and names go through `in_scope(names, roots, exclusions)`, including names a tool returned.
- HTTP goes through `safe_http.py`: `public_ip` resolves once, `pinned_opener` connects to that address, with no
  redirects and no proxy. Tools run through `c.runner`.
- An active stage calls `await_confirmation` before the first packet, and excludes CDN and third-party hosts.
- Cap the targets, the bytes read and the rate. Check for pause and cancel between requests.
- Log every probe to `<folder>/probe-log.jsonl` with time, target, kind and result.
- Raise `StageSkip("why")` for a missing key or input.
- Put network calls behind module-level names (`_fetch`, `_pin`, `_pause`) so tests can replace them.

## 6. Record findings

Use `_clear` and `_finding` inside one `db.tx()`. Fields and allowed values are in
[finding-fields.md](finding-fields.md). Check the fingerprint: the same problem on a second scan must give the same one,
so counts and dates belong in the evidence, and only affected hosts go in the host list.

## 7. Score it

Read `risk.py` and `findings.p0_floor`. Decide whether the finding earns a floor (70 critical, 45 high) and why. If it
enables the next step of an attack path, add that in `risk.py` or `attackpaths.py`, never as a second SLA. Put the
arithmetic with the real weights in the PR, and add cases to `tests/test_p0_floors.py`, including a low-value asset and
one that must not get the floor. No change may lower a case that already has a floor.

## 8. Extend the graph, only if there's a new kind of entity

Add the node kind and edges in `graph.py`, derived at request time from existing tables. Name it after the matching OWASP
Open Asset Model type where one fits, for example Organization, AutonomousSystem, DomainRecord, Account, URL,
ContactRecord or TLSCertificate, and add it to the mapping table in `DEV.md`. No new storage, and no node kind without
data behind it.

## 9. Keys

Add the key to `SECRET_INFO` in `secrets_store.py` (protected: ask) after checking it isn't already there. The runner
masks every stored secret in logs; prove it with a test. With no key, skip and show "skipped: no key" on the coverage
card.

## 10. Tests

Write them first, with no network:

- [ ] parser fixtures, including empty, truncated and hostile output
- [ ] property tests (Hypothesis) for the parser
- [ ] an integration test with a stubbed tool, socket or opener
- [ ] out-of-scope names returned by the tool are dropped
- [ ] a secret never reaches the database, the logs or the kept files, if the stage can see one
- [ ] an active stage: a start **and a resume** need `?confirm=active`; declining sends nothing; a scheduled scan drops it
- [ ] the missing-key skip
- [ ] `tests/test_architecture.py` and `tests/test_golden_snapshot.py`

## 11. Migration, only if the schema changes

The next number after the latest in `backend/asm/migrations/`, with a backfill where old rows need one.

## 12. Regenerate what changed

The golden snapshot, the demo data and the Overview visual baselines (Docker). Commands are in `CLAUDE.md` and `DEV.md`.
Read each diff before keeping it. If you can't run one, file a follow-up issue and say so in the PR.

## 13. Docs, in the same PR

`README.md` (stage table and count), `REFERENCE.md`, `DEV.md`, `CHANGELOG.md` [Unreleased]. Pin a new tool in
`docker/versions.env` and `docker/Dockerfile` to a version or commit, with a checksum for downloads: never "latest" or a
branch.

## 14. Run the gates

ruff, mypy, lint-imports, `tests/test_architecture.py`, the full pytest with coverage, semgrep, and the frontend gates if
you touched it. Paste real results under "Checks run locally". List every gate you didn't run, and everything only a live
run could confirm, under "Not verified".
