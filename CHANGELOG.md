# Changelog

Notable changes to Outsider ASM. The project is pre-1.0 and ships from `main`; the
version tracks `frontend/package.json` (currently **0.9.0**). Newest first.

## Unreleased

### Added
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
- Promote the advisory CI steps (`pip-audit`, `npm audit`, `tsc`) to gates.
- Scheduled / recurring scans with change diffing.
- Multi-tenant hardening, if it ever moves beyond single-operator self-host.
