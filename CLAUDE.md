# Outsider ASM (asm-console)

An external attack surface management tool: a Python 3.11+ Starlette and SQLite backend, a React frontend, and a Docker
image that carries the scanners (BBOT, ZAP, naabu, trufflehog and others). Its users are security teams reviewing their
own infrastructure, and consultants authorised to review a client's. It sends traffic to infrastructure other people
run, so the safety rules below are requirements, not advice.

Where things are: `REFERENCE.md` ("What's where"), how to work on it: `DEV.md`, what the user sees: `README.md`.

## Hard constraints (non-negotiable)

1. **Passive and light-touch by default.** Anything that sends attack traffic, port scans, probes services, tests
   credentials, fuzzes, brute-forces DNS or verifies secrets against third parties is traffic tier `active`:
   `default=False`, authorisation-gated on the server (the `?confirm=active` 428 gate), confirmed per stage, and dropped
   from scheduled re-scans.
2. **Every command goes through `allowlist.py` and `runner.py`.** No `shell=True`. No process spawning outside
   `runner.py`, `tools.py` and `reports.py`.
3. **Every outbound HTTP request from app code goes through `safe_http.py`.** Some older calls to fixed or
   operator-configured endpoints still use `urllib` directly (`discovery.py`, `eol.py`, `app.py`, `ai.py`,
   `notifier.py`, `tickets/common.py`). Don't add another, and never fetch a scanned host that way.
4. **Everything is filtered through `in_scope()`,** including what discovery tools return. Third-party, CDN and
   cloud-edge hosts never get active tests.
5. **No credential testing against real login surfaces:** no brute-forcing, no spraying. Default credentials are detected
   only with non-destructive, vendor-documented detection templates, as an opt-in active stage.
6. **Discovered secrets are never stored in plaintext.** Keep a redacted fingerprint and the evidence location only, and
   keep the value out of logs and any raw tool output that is kept. Live verification only through documented,
   non-mutating validity checks, opt-in.
7. **Tool output is hostile.** Sanitise it before the UI, reports, tickets and AI prompts.
8. **API keys only through `secrets_store.py`,** registered with the runner's secret masking. A source with no key skips
   cleanly and says so on the coverage card ("skipped: no key").
9. **Never scan a real third-party target.** Tests use demo data, mocks and stubbed tools. What only a live run can
   confirm goes in the PR's "Not verified" section and a follow-up issue.
10. **The app never gains an autonomous planner or agent loop** that chooses targets or actions. A person approves every
    active stage.
11. **CI stays green.** The coverage floor only rises, the mypy baseline only shrinks, `tests/test_architecture.py`
    passes. Use SHA-256, never SHA-1. Don't hide a flaky test behind retries.
12. **A scan is a self-contained snapshot in SQLite.** No tool brings its own persistent asset database into the scan
    path, and per-scan temporary state is deleted after the stage.
13. **Scoring changes go through `findings.p0_floor` and `risk.py`,** with worked examples. The SLA comes only from the
    host priority clock (`work.clock_since`). Never add a second SLA.

**Passive:** no packets to target hosts. **Light-touch:** ordinary requests, about one per host. **Active:** anything
else. In code the tiers are `none`, `dns`, `light` and `active` (`StageDef.traffic`).

## Commands

Backend, from `backend/` with `.venv` active (`pip install -r requirements-dev.txt`):

```bash
ruff check asm tests
mypy asm
lint-imports
python -m pytest -q --cov=asm --cov-report=term --cov-fail-under=82
pip-audit -r requirements.txt
ASM_UPDATE_GOLDEN=1 python -m pytest tests/test_golden_snapshot.py   # rewrite the golden snapshot; review the diff
```

`make test` runs the same tests without coverage, using whatever `python3` is on PATH, which must be 3.11 or newer.

From the repo root:

```bash
semgrep scan --error --metrics=off --config .semgrep --config p/python --config p/react --config p/secrets \
  --exclude frontend/src/demo_snapshot.json --exclude docs backend/asm frontend/src
gitleaks detect --config .gitleaks.toml
python3 .claude/hooks/test_hooks.py      # the Claude Code hooks' own tests; not in CI
```

Frontend, from `frontend/`:

```bash
npm run typecheck && npm run lint && npm run depcruise && npm run test:coverage && node build.mjs
npm audit
ASM_E2E_PYTHON="$PWD/../backend/.venv/bin/python" npm run e2e
npm run e2e:visual               # needs Docker
npm run e2e:update-snapshots     # needs Docker; rewrites the baselines
```

Demo data: seed with `tools/seed_demo_db.py`, then `tools/export_demo_snapshot.py` (as of a fixed instant, `--as-of`).
The full commands and their environment are in `DEV.md`, "GitHub Pages demo".

## Working agreement

- Plan before code. One concern per PR, small, based on `main`. Avoid stacking: parallel PRs collide in `CHANGELOG.md`,
  `REFERENCE.md`, `run.py`, `stages/__init__.py` and the visual baselines.
- Branches are `claude/<topic>-<hash>`. Work starts from an issue; the PR says `Closes #N` and has "What", "Checks run
  locally" and "Not verified" sections. Update `CHANGELOG.md` [Unreleased] and any doc the change affects in the same PR.
- A problem you find but don't fix gets an issue: Problem, Where, Fix, Size.
- Report only checks you ran, with their real result. Name each gate you didn't run, such as Playwright or the visual
  baselines. Never claim a pass you didn't see.
- Never merge, force-push or push to `main`.
- To add or change a scanner, tool or data source, use the `add-stage` skill.
- Hooks protect `scope.py`, `security.py`, `safe_http.py`, `secrets_store.py`, `.github/workflows/`, `.claude/hooks/` and
  `.claude/settings*.json`: changing one needs a person to start Claude Code with `ASM_PROTECTED_EDIT_APPROVED=1`.
  `allowlist.py` may be added to (tools, flags, config keys, helpers) without it, in a PR that also adds a test; changing or
  removing what's there, or touching its BBOT module, flag and preset lists, needs approval. If you're blocked, stop and
  say what you need. Never set the variable yourself, and never make the edit through the shell instead.
