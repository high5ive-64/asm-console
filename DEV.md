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

Unit tests (Vitest) cover the data layer only: the scan data cache (`src/scanData.ts`), the demo
snapshot adapter (`src/demoAdapter.ts`) and the display transforms (`src/transforms.ts`):

    cd frontend && npm test

Every request goes through `api()` / `apiBlob()`. In the demo, `demoAdapter.ts` answers from the
snapshot and refuses anything not listed in `src/demo_paths.json`, the same list
`tools/export_demo_snapshot.py` exports. A new results request needs a line there and a re-export.

## Secrets & data — never commit

- `secrets/` (incl. `secrets/master.key`) and `data/` (scan outputs on real
  third-party domains) are gitignored. Never `git add -f` them.
- If you add a remote, keep it **private** — `data/` holds live recon.

## Secret-scan pre-commit hook

Tripwire in `.githooks/pre-commit` runs gitleaks on staged changes (no-ops with
a warning if gitleaks isn't installed). Turn it on:

    git config core.hooksPath .githooks     # already set locally
    brew install gitleaks                    # or: go install github.com/gitleaks/gitleaks/v8@latest

## GitHub Pages demo

`.github/workflows/pages.yml` rebuilds the public demo (`node build-demo.mjs`) on every push
to `main`. CI has no backend, so it only bundles the **committed**
`frontend/src/demo_snapshot.json`. UI changes go live automatically; when the API gains a
field, or the demo should show a new feature, regenerate the snapshot and commit it.

The snapshot comes from a synthetic dataset, never from a real scan. The exporter refuses any
scan whose root domain isn't in its allowlist (`acme.com`) unless `--allow-real` is given, and
an `--allow-real` export must never be committed as the public demo.

    python tools/seed_demo_db.py --out /tmp/acme-demo   # edit HOSTS / FINDINGS in this file to cover a new feature
    mkdir -p /tmp/acme-secrets /tmp/acme-static
    ASM_DATA_DIR=/tmp/acme-demo ASM_SECRETS_DIR=/tmp/acme-secrets ASM_STATIC_DIR=/tmp/acme-static PYTHONPATH=backend \
      python tools/export_demo_snapshot.py --out frontend/src/demo_snapshot.json
    git add frontend/src/demo_snapshot.json && git commit -m "Re-export demo snapshot"

One export run works with a freshly seeded data folder; the exporter reads its data directory
from `ASM_DATA_DIR`. The same snapshot also feeds the in-app `/demo` tab, bundled by
`make build`.

## Pinning tool versions

`docker/versions.env` pins ZAP, geckodriver and Typst. BBOT, dnstwist, uro and the Go
tools default to latest at build time — after your first good build, run `make versions`
and pin what you got. Set `ZAP_SHA256` to the checksum in the build log so future builds
verify the download.

## Mop-up

`.claude/skills/mop-up/` is a Claude Code skill for sweeping the repo. Type `/mop-up <mode>`:

| Mode | Does | Changes code? |
|---|---|---|
| `audit` (default) | Integrity, every CI gate locally, docs drift, open issues vs roadmap. Raises a `mop-up` issue per finding and posts the report on the "Mop-up reports" issue. | No |
| `plan` | The audit, then a step-by-step fix plan to approve. | No |
| `run` | Carries out an approved plan: one PR per step, docs in the same PR, merge on green. Stops for review on baselines, snapshot changes, deletions, and auth or scope rules. | Yes |
| `report` | Re-states the latest run's report. | No |

The mechanical docs checks are a script you can run on its own (exit 1 on drift):

    PYTHONPATH=backend backend/.venv/bin/python .claude/skills/mop-up/drift_check.py

For a schedule, run `audit` only, as a Claude Code scheduled task (`/schedule`) whose prompt is `/mop-up audit`.
