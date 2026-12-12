#!/usr/bin/env bash
# Visual snapshots (e2e/visual.e2e.ts), inside mcr.microsoft.com/playwright:v1.66.0-noble so every render matches.
# CI: the `visual` job runs this in that image. Locally: `npm run e2e:update-snapshots` (Docker), or
# `npm run e2e:visual` to compare without updating. Extra arguments go to `playwright test`.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v python3 >/dev/null || ! python3 -c "import ensurepip" 2>/dev/null; then
  apt-get update -qq && apt-get install -y -qq python3 python3-venv >/dev/null
fi
python3 -m venv /tmp/asm-venv
/tmp/asm-venv/bin/pip install -q -r ../backend/requirements.txt "$(grep -o '^time-machine==[^ ]*' ../backend/requirements-dev.txt)"
npm ci --no-audit --no-fund
node build.mjs

# One instant for the server (time-machine, in e2e/server.mjs) and the browser (page.clock, in the spec).
ASM_E2E_PYTHON=/tmp/asm-venv/bin/python ASM_E2E_FROZEN_NOW=2026-12-12T12:00:00Z \
  npx playwright test --project=visual "$@"
