---
name: mop-up
description: Use when the user types /mop-up, or a scheduled task runs it, to sweep asm-console for drift — repo integrity, open issues and roadmap, the full quality suite, docs that no longer match the code — then raise issues, plan or carry out fixes, and report.
argument-hint: "[audit | plan | run | report]  (default: audit)"
disable-model-invocation: true
---

# Mop-up

A repeatable sweep of this repo. The argument picks the mode; with no argument, run **audit**.

| Mode | Changes the repo? | What it ends with |
|---|---|---|
| `audit` | No code changes. Raises GitHub issues and posts the report. | The report |
| `plan` | Writes a plan file only. | A plan for the user to approve |
| `run` | Branches, PRs and merges, one step at a time. | The report |
| `report` | No. | The report for the most recent run |

A scheduled run must use `audit`. `run` needs a person to have approved the plan in this session.

## 1 · Integrity (every mode)

1. `git fetch --prune`, then `git status`. Look for a merge or rebase in progress (`.git/MERGE_HEAD`, `.git/rebase-*`), a stale `.git/index.lock`, and stashes. Run `git fsck --no-dangling`.
2. Compare local `main` with `origin/main`. Fast-forward only, and only on a clean tree; never reset or discard work.
3. Open PRs: `gh pr list --json number,title,mergeable,mergeStateStatus,headRefName`. For each, run `gh pr checks`. Note stacked PRs (a PR whose branch contains another open PR's head) and keep their order.
4. CI on `main`: `gh run list --branch main --limit 5`. A red `main` is the first finding.

A problem here stops `plan` and `run`. Report it and ask how to proceed.

## 2 · Quality suite (audit, plan, run)

Run every gate CI runs. Read `.github/workflows/ci.yml` each time rather than assuming a fixed list, because gates get added. Run them locally with the same commands, then also:

- **Backend:** with `backend/.venv` (create it from `backend/requirements.txt` plus `requirements-dev.txt` if it exists), run `cd backend && python -m pytest -q`, and with coverage if `pytest-cov` is installed.
- **Frontend:** `cd frontend && npm ci && npm run typecheck && npm test && node build.mjs`.
- **Browser:** `cd frontend && ASM_E2E_PYTHON=../backend/.venv/bin/python npm run e2e`. Run `npx playwright install chromium` first if the browser is missing.
- **Audits:** `npm audit`, and `pip-audit -r backend/requirements.txt` if pip-audit is available.
- **Secrets:** `gitleaks detect --no-banner` if gitleaks is available.
- Every other tool the repo has configured: ruff, mypy, import-linter, Semgrep, ESLint, dependency-cruiser, axe and visual snapshots, whichever exist.

Record pass/fail, counts and coverage for each gate. A failure is a finding: report it, don't paper over it.

## 3 · Drift (audit, plan, run)

Run the bundled checker first. It covers the mechanical checks below and exits 1 on any drift:

```bash
PYTHONPATH=backend backend/.venv/bin/python .claude/skills/mop-up/drift_check.py
```

Then check by hand what it can't, such as whether a feature description still matches behaviour. The full list of what should match:

- **README.md:**
  - The stage count must equal `len(STAGES)` in `backend/asm/stages.py`.
  - The tab count and names must match the tab list at the top of `frontend/src/pages/Results.tsx`.
  - Settings paths must match the section labels in `frontend/src/pages/Settings.tsx`.
  - Every `make` target it names must exist in `Makefile.dist`.
  - Every internal link and anchor must resolve.
- **REFERENCE.md:**
  - Every path in "What's where" must exist.
  - The data-model columns must exist in `backend/asm/migrations/`.
  - The CI table must match `ci.yml`.
- **DEV.md:** its commands still run, and `pages.yml` still matches its description.
- **CHANGELOG.md:** each PR merged since the last release heading has an entry. Nothing under "Planned" has already shipped.
- **Code:** `shortcut:` comments and TODOs that point at issues now closed (`gh issue view <n> --json state`).

## 4 · Issues and roadmap (audit, plan)

- `gh issue list --state open --json number,title,body,labels`, plus the README "Roadmap" section.
- For each one, note: done already (close it with evidence, citing the merged PR), still valid, blocked (on what), or stale.
- **Raise a new issue** for each finding from steps 1–3 that has no issue yet. Search first (`gh issue list --search "<key words>" --state all`) so you don't duplicate one. Use the repo's issue shape:

  ```
  ## Problem
  <what is wrong, with file:line>
  ## Fix
  <the smallest change that solves it>
  Size: S | M | L
  ```

  Label it `mop-up`. Create the label once if it's missing: `gh label create mop-up --color 6E7781`.

## 5 · Plan (plan, run)

Write the plan to the session's plan file (or `~/.claude/plans/mop-up-<date>.md`). It starts with **Context**: what was found, and why this order. Then:

- **Order:** a test harness before risky refactors; refactors before the features that touch the same files; one PR per step. A PR that conflicts with everything (a big file split) goes alone.
- **Each step** names its files, the existing code it reuses, its safety net (which gates or golden output prove no behaviour change), and the docs it must update.
- **Deferred items**, each with its reason.

In `plan` mode, stop here and present the plan for approval.

## 6 · Run (run only)

For each step in the approved plan, in order:

1. `git switch -c <type>/<issue>-<slug>` from an up-to-date `main`.
2. Make the change, plus the docs it affects in the **same** PR: README.md, REFERENCE.md, DEV.md and the CHANGELOG "Unreleased" section, as they apply.
3. Run the quality suite (step 2) locally. All of it must pass.
4. Commit with the repo's style (imperative subject, a body that says why), push, and open the PR with `gh pr create`. The body says what changed, what was checked, and what wasn't.
5. Wait for CI (`gh pr checks <n> --watch`). If CI is green, the PR is `MERGEABLE CLEAN`, and the step doesn't need review, merge it with `gh pr merge <n> --merge` and fast-forward local `main`.
   - **Needs review, so stop and ask:** it records or raises a baseline (lint ignores, coverage floors, accessibility known-violations), it accepts visual snapshot changes, it deletes data or a migration, or it changes auth, scope or allowlist rules.
6. Raise an issue right away for anything found mid-step that this step won't fix.

If CI fails, fix it on the same branch. Never skip a gate, add `--no-verify`, or lower a threshold to get green.

## 7 · Report (every mode ends here)

Post the report to the user, and as a comment on the open issue titled **"Mop-up reports"** (create it once, labelled `mop-up`), so scheduled runs leave a trail. The sections, in order:

1. **Verdict:** one line. Healthy / findings / blocked.
2. **Integrity:** branch state, open PRs and their checks, CI on `main`.
3. **Gates:** a table of gate, result, and count or coverage, with the change since the last report.
4. **Drift found:** each item with `file:line`, and whether it was fixed (the PR) or raised (the issue).
5. **Issues:** issues raised, issues closed (with evidence), and issues still open by status.
6. **PRs** (run mode): each PR's number, what it changed, its CI result and merge commit.
7. **Not done:** each thing skipped, deferred or left unchecked, and why.
