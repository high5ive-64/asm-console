// Typed fetch wrapper. Adds the CSRF header on writes; the session cookie is HttpOnly.

import { DEMO_ID, DemoRefusal, DemoSnapshot, LIVE, SNAPSHOT, resolveDemo } from "./demoAdapter";
import type { Capabilities } from "./demoAdapter";

let csrf: string | null = null;

export function setCsrf(token: string | null) {
  csrf = token;
}

export class ApiError extends Error {
  status: number;
  issues?: { field: string; message: string }[];
  constructor(status: number, message: string, issues?: { field: string; message: string }[]) {
    super(message);
    this.status = status;
    this.issues = issues;
  }
}

type Handler = () => void;
let onUnauthorised: Handler = () => {};
export function setUnauthorisedHandler(h: Handler) {
  onUnauthorised = h;
}

// ---- data source -------------------------------------------------------
// Every request goes through api() / apiBlob(). While a demo snapshot is mounted, the snapshot adapter
// (demoAdapter.ts) answers in place of the server: pages make the same requests either way, and ask
// capabilities() what the source can do rather than whether it is the demo.
export { DEMO_ID } from "./demoAdapter";
export type { Capabilities } from "./demoAdapter";

let demo: DemoSnapshot | null = null;
let demoStandalone = false;
export function enableDemo(snap: DemoSnapshot, standalone = false) {
  demo = { scanId: DEMO_ID, meta: { ...snap.meta, id: DEMO_ID }, endpoints: snap.endpoints, stages: snap.stages };
  demoStandalone = standalone;
}
export function disableDemo() {
  demo = null;
  demoStandalone = false;
}
export function demoScan(): Scan {
  return demo!.meta as unknown as Scan;
}

/** What the current data source can do beyond reading results (raw files, building reports, AI writing). */
export function capabilities(): Capabilities {
  return demo ? SNAPSHOT : LIVE;
}

/** URL of a run-folder file for <img>/<a>, or null when the data source can't serve files. */
export function scanFileUrl(scanId: string, path: string, download = false): string | null {
  if (!capabilities().files) return null;
  return `/api/scans/${scanId}/files/raw?path=${encodeURIComponent(path)}${download ? "&download=1" : ""}`;
}

function fromAdapter(path: string, method: string): { hit: true; value: unknown } | { hit: false } {
  if (!demo) return { hit: false };
  try {
    const value = resolveDemo(demo, path, method, demoStandalone);
    return value === undefined ? { hit: false } : { hit: true, value };
  } catch (e) {
    if (e instanceof DemoRefusal) throw new ApiError(e.status, e.message);
    throw e;
  }
}

export async function api<T = unknown>(path: string, opts: { method?: string; json?: unknown; body?: BodyInit } = {}): Promise<T> {
  const method = opts.method ?? "GET";
  const local = fromAdapter(path, method);
  if (local.hit) return local.value as T;
  const headers: Record<string, string> = {};
  if (opts.json !== undefined) headers["content-type"] = "application/json";
  if (method !== "GET" && csrf) headers["x-csrf-token"] = csrf;
  const res = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: opts.json !== undefined ? JSON.stringify(opts.json) : opts.body,
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) {
    if (res.status === 401 && path !== "/api/auth/login") onUnauthorised();
    throw new ApiError(res.status, data.error ?? `HTTP ${res.status}`, data.issues);
  }
  return data as T;
}

/** A binary or text download (raw files, built reports) through the same data source as api(). */
export async function apiBlob(path: string): Promise<{ blob: Blob; filename: string | null }> {
  const local = fromAdapter(path, "GET");
  if (local.hit) return { blob: new Blob([JSON.stringify(local.value)], { type: "application/json" }), filename: null };
  const res = await fetch(path, { credentials: "same-origin" });
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const j = await res.json();
      if (j.error) msg = j.error;
    } catch {
      /* non-JSON error body */
    }
    if (res.status === 401) onUnauthorised();
    throw new ApiError(res.status, msg);
  }
  const filename = res.headers.get("content-disposition")?.match(/filename="?([^"]+)"?/)?.[1] ?? null;
  return { blob: await res.blob(), filename };
}

// ---- types -------------------------------------------------------------

export interface Settings {
  user_agent: string;
  company_name: string;
  tlsx_concurrency: number;
  zap_spider_minutes: number;
  zap_ajax_minutes: number;
  shodan_lookups: boolean;
  spiderfoot_url: string;
  stage_timeout_minutes: Record<string, number>;
  third_party_providers: string[];
  large_scope_warning: number;
  priority_sla_days: Record<string, number>;
  /** Risk-score weights (#30): every table value behind the 0-100 score. Defaults in riskWeights.ts. */
  risk_weights: RiskWeights;
}

export interface RiskWeights {
  severity: { critical: number; high: number; medium: number; low: number; info: number };
  exploit: { act_now: number; verify: number };
  exposure: { takeover: number; risky_port: number; agent: number; live: number; no_tls: number; cap: number };
  criticality: { crown_jewel: number; low: number };
  age: { days: number; points: number };
}

/** A read-only export token (#29). The token itself is returned once, by the create call only. */
export interface ExportToken { id: string; name: string; created_at: string; last_used_at: string | null; revoked_at: string | null }

export interface SecretStatus {
  name: string;
  label: string;
  set: boolean;
  updated_at: string | null;
  tier?: "free" | "freemium" | "paid";
  group?: "intel" | "discovery" | "cloud" | "notify" | "ticketing";
  note?: string;
  signup?: string | null;
  /** "secret" is masked and write-only; the others are plain settings whose saved `value` comes back (#93). */
  kind?: "secret" | "url" | "text" | "choice";
  value?: string;
  choices?: string[] | null;
  /** has a read-only connection check, so the card shows Test (#140) */
  testable?: boolean;
}

export interface CloudlistImport {
  present: boolean;
  assets?: number;
  public_ips?: number;
  hosts?: number;
  providers?: string[];
  updated_at?: string;
}

export interface Readiness {
  ok: boolean;
  message: string;
}

export interface ChangeFinding {
  /** The finding and the scan it is a row of: an earlier one when this scan no longer has it. Older saved answers have neither.
   *  Not `id`: the Work queue tells this scan's findings by that. */
  finding_id?: number;
  scan_id?: string;
  area: string;
  severity: string;
  title: string;
  host: string | null;
  tool: string;
  was?: string;
  /** resolved ones only (#402). ticket_open: gone, but its host's ticket is still open and nothing else is open there. */
  fixed_by?: FixedBy;
  ticket_open?: boolean;
  /** resolved in an earlier scan and found again (#88) */
  regression?: boolean;
  /** not-checked ones only (#517): why, as a key and in the server's fixed words (NOT_CHECKED in scan_view/age.py) */
  reason?: string;
  why?: string;
  /** not-checked ones only: the server ranks it critical or always first, so it must not be lost */
  top_priority?: boolean;
  /** not-checked ones only: the date of the scan that last saw it, which can be older than the one compared with (#542) */
  last_seen?: string;
}

export interface Changes {
  against: { id: string; finished_at: string | null; rag: string } | null;
  options: { id: string; finished_at: string | null; status: string }[];
  rag?: { before: string; after: string };
  headline?: string[];
  hosts?: { added: string[]; removed: string[] };
  live?: { added: string[]; removed: string[] };
  ports?: { opened: { host: string; port: number }[]; closed: { host: string; port: number }[]; not_checked?: { host: string; port: number }[]; management?: { host: string; port: number; service: string }[] };
  /** Your own addresses (not CDN or third-party). moved: a host that only changed address at the same cloud provider (#329). */
  ips?: { added: { ip: string; hosts: string[]; moved: boolean }[]; removed: string[] };
  /** Not seen by any scan up to the one compared with, from crt.sh. new_issuer: nor was their issuer, for that domain (#390). */
  certs?: { domain: string; issuer: string; serial: string; logged: string; names: string[]; new_issuer: boolean }[];
  findings?: { new: ChangeFinding[]; resolved: ChangeFinding[]; changed: ChangeFinding[];
    /** gone from this scan, but the stage that reports them didn't finish in it, so not known to be fixed (#327) */
    not_checked?: ChangeFinding[]; seen_before?: ChangeFinding[] };
  dns?: { host: string; type: string; value: string; change: "added" | "removed" }[];
  metrics?: Record<string, { before: number | null; after: number }>;
}

export interface Scan {
  id: string;
  root_domain: string;
  status: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  options: Record<string, unknown>;
  origin?: string | null;
}

export interface About {
  app_version: string;
  tools: Record<string, string>;
  data_dir: string;
}

export interface Candidate {
  value: string;
  kind: "root" | "subdomain" | "related" | "exclusion";
  group: "resolves" | "third_party" | "no_dns" | "wildcard" | null;
  confidence: "high" | "medium" | "low" | null;
  decision: "suggested" | "included" | "excluded";
  third_party: boolean;
  sources: string[];
  reasons: string[];
  in_cmdb: boolean;
}

export interface CandidatesResponse {
  scan: Scan;
  discovery: { status: string; summary: Record<string, number>; started_at: string | null; finished_at: string | null } | null;
  items: Candidate[];
}

export interface HumanLine {
  text: string;
  kind: "info" | "good" | "warn" | "bad" | "progress" | "step";
  key: string | null;
}

export interface ScanEvent {
  id: number;
  stage_key: string | null;
  ts: string;
  level: string;
  message: string;
  human: HumanLine | null;
}

export interface Authorisation {
  approved_by: string;
  role: string;
  approved_on: string;
  scope_reference: string;
  soc_notified: boolean;
  soc_contact: string;
  source_ip: string;
  test_window: string;
  attested: boolean;
  valid_until: string | null;
}

export interface StageDef {
  key: string;
  title: string;
  traffic: "none" | "dns" | "light" | "active";
  description: string;
  default: boolean;
  service?: string;
  /** The run option that turns this light/dns stage into active traffic ("" when none). */
  active_switch?: string;
}

export interface RunOptions {
  stages: string[];
  zap_spider_minutes: number;
  zap_ajax_minutes: number;
  zap_max_hosts: number;
  tlsx_concurrency: number;
  extra_ips: string[];
  zap_confirm_targets: boolean;
  testssl_hosts: string[];
  testssl_max_hosts: number;
  testssl_vuln_checks: boolean;
  email_starttls: boolean;
  takeover_zones: boolean;
  takeover_include_unlikely: boolean;
  opensquat_confidence: number;
  opensquat_portcheck: boolean;
  opensquat_premium: boolean;
  netlas_max_requests: number;
  github_org: string;
  lookalike_probe: boolean;
  spiderfoot_usecase: "passive" | "footprint" | "investigate" | "all";
  takeover_deep: boolean;
  asn_lookup: boolean;
  reverse_dns: boolean;
  zap_active: boolean;
  zap_active_minutes: number;
  bbot_active: boolean;
  bbot_active_max_hosts: number;
  dns_bruteforce: boolean;
}

export interface StageState {
  key: string;
  title: string;
  traffic: string;
  description: string;
  status: string;
  started_at: string | null;
  finished_at: string | null;
  summary: Record<string, unknown>;
  activity: string | null;
  depends_on: string[];
  active_now?: boolean;
}

export interface Estimate {
  minutes: Record<string, number>;
  total_minutes: number;
  hosts: number;
  dns_only_hosts: number;
  roots: string[];
}

export interface Metrics {
  generated_at: string;
  surface: Record<string, number>;
  findings: Record<string, Record<string, number>>;
  findings_total: Record<string, number>;
}

export interface Counts {
  stage: string | null;
  domains: number;
  related_found: number;
  subdomains_found: number;
  subdomains_in_scope: number;
  live_hosts: number;
  web_endpoints: number;
  historical_urls: number;
  open_ports: number;
  exposed_services: number;
  takeover_risks: number;
  certificates: number;
  lookalikes: number;
  issues: number;
  issues_by_severity: Record<string, number>;
  bbot_live: Record<string, number>;
}

export interface ZapCandidate {
  host: string;
  url: string;
  status: number | null;
  group: "content" | "login" | "redirect" | "unknown" | "dead end";
  root: boolean;
  recommended: boolean;
  selected: boolean;
  note: string | null;
}

export interface ZapInfo {
  candidates: ZapCandidate[];
  selected: string[];
  recommended: string[];
  from_tls: boolean;
  dead_ends: number;
  per_host_minutes: number;
  waiting: boolean;
  confirm_before: boolean;
  custom: boolean;
  progress: { hosts: string[]; current: number; job: string } | null;
}

export type NavLink = { tab: ResultsTab; filter: Record<string, string | boolean> };
/** The ATT&CK coverage the server sends: tactics with their techniques and how many findings map to each. */
export type MitreTechnique = { id: string; name: string; count: number; url: string };
export type MitreTactic = { id: string; name: string; count: number; url: string; techniques: MitreTechnique[] };
export type MitreCoverage = { tactics: MitreTactic[]; total: number; unmapped: number };

export type ResultsTab = "overview" | "risk" | "ai" | "changes" | "assets" | "ips" | "paths" | "findings" | "finding" | "dashboard" | "triage" | "dns" | "files" | "reports" | "host";

export interface ReportKind {
  kind: string;
  title: string;
}
export interface ReportPreview {
  kind: string;
  title: string;
  root_domain: string;
  finished_at: string | null;
  rag: string;
  against: { id: string; finished_at: string | null } | null;
  sections: string[];
  redacted_by_default: boolean;
  kinds: ReportKind[];
}

export interface TechCount {
  name: string;
  count: number;
}

export interface MitreLink {
  id: string;
  url: string;
  /** The technique's name, its tactic and the tactic's id, when the server knows them. */
  name?: string;
  tactic?: string;
  tactic_id?: string;
}

/** What the local KEV and NVD caches say about one CVE (GET /findings/{id}): scores, the affected versions, the fix and the KEV entry. */
export interface CveFact {
  cve: string;
  cvss: number | null;
  severity: string | null;
  vector: string | null;
  cwes: string[];
  published: string | null;
  summary: string | null;
  affected: { product: string; range: string }[];
  fixed_in: string[];
  /** How many references NVD tags as an exploit; null when it was not looked up. */
  exploits?: number | null;
  /** Who said which versions are affected: NVD's own product match, or the vendor's text when NVD has none. */
  affected_by?: "nvd" | "vendor" | null;
  /** The CVSS v4 score. The risk score uses `cvss`, which is this one only when there is no v3 or v2 score. */
  cvss4?: { score: number; severity: string | null; vector: string | null } | null;
  /** CISA's SSVC assessment. */
  ssvc?: { exploitation?: "none" | "poc" | "active"; automatable?: "no" | "yes"; technicalImpact?: "partial" | "total" } | null;
  /** The patch, advisory and workaround pages NVD lists. */
  links?: { kind: string; url: string }[];
  /** NVD's analysis status, "No record" when NVD doesn't have the CVE; null when cached before it was kept. */
  status?: string | null;
  kev: { name: string | null; vendor: string | null; product: string | null; added: string | null; due: string | null; action: string | null; ransomware: boolean } | null;
}

export interface AttackStep {
  technique: string;
  mitre: string[];
  agent_tags: string[];
  description: string;
  evidence: { host?: string; hosts?: string[]; finding_id?: number };
  mitre_links?: MitreLink[];
}

export interface PathFraming {
  precondition: string;
  impact: string;
  references: { label: string; url: string }[];
  likelihood_reason: string;
}

export interface AttackPath {
  id: string;
  title: string;
  category: "agent-abuse" | "breach" | "exfiltration" | "lateral" | "phishing" | "ddos";
  severity: string;
  likelihood: "observed" | "plausible" | "theoretical";
  steps: AttackStep[];
  nodes: string[];
  mitre: string[];
  agent_tags: string[];
  recommendation: string;
  score: number;
  mitre_links?: MitreLink[];
  framing?: PathFraming;
  tag_refs?: { tag: string; label: string; url: string }[];
}

export interface AttackPathsResponse {
  paths: AttackPath[];
  summary: {
    total: number;
    agent_related: number;
    by_category: Record<string, number>;
    by_agent_tag: Record<string, number>;
    top_severity: string | null;
  };
}

export interface GraphSummary {
  summary: {
    nodes: Record<string, number>;
    edges: number;
    shared_certs: { cert: string; wildcard: boolean; not_after: string | null; hosts: string[]; host_count: number }[];
    co_hosting: { ip: string; host_count: number; hosts: string[]; agent_hosts: string[] }[];
  };
}

export interface IpRow {
  ip: string;
  hosts: string[];
  host_count: number;
  ports: number[];
  ports_confirmed: number[];
  tech: string[];
  tech_detail?: { name: string; version: string | null; cpe: string | null; cve_url?: string | null }[];
  shared: boolean;
  live: boolean;
  netblock: string | null;
  asn: string | null;
  owner: string | null;
  net_kind: "own" | "shared" | null;
  ptr: string[];
  agent_hosts: string[];
}
export interface IpsResponse {
  ips: IpRow[];
  summary: { total: number; own: number; shared: number; multi_host: number };
}

export interface SearchResponse {
  q: string;
  hosts: { host: string; live: boolean; agent: boolean }[];
  ips: { ip: string; hosts: string[] }[];
  findings: { severity: string; group: string; area: string; host: string | null }[];
  more?: { hosts: number; ips: number; findings: number };
}

/** How findings that are gone were fixed (#402): a ticket closed them or was open on them, a person marked them, or neither. */
export type FixedBy = "ticket" | "hand" | "none";
/** on_ticket: how many of the open ones a ticket that isn't closed covers. */
export interface ScanHistoryPoint { scan_id: string; date: string | null; new: number; fixed: number; fixed_by: Record<FixedBy, number>; open: number; on_ticket: number }

export interface Overview {
  rag: "red" | "amber" | "green";
  reasons: { level: "red" | "amber"; count: number; text: string; link: NavLink }[];
  /** Every rating rule, fired or clear (#193); `text` is null when the rule is clear. */
  rules?: { level: "red" | "amber"; count: number; label: string; text: string | null; link: NavLink }[];
  /** What closing the rules that set the rating would change; null when it is already green. */
  what_if?: { level: "red" | "amber"; rules: number; findings: number; becomes: "amber" | "green" } | null;
  cards: { key: string; label: string; value: number; previous: number | null; trend: "better" | "worse" | "changed" | null; link: NavLink }[];
  top_risks: { severity: string; title: string; area: string; tool: string; hosts: string[]; link: NavLink; fid?: number }[];
  not_collected: string[];
  partial?: boolean;
  failed_stages?: string[];
  /** Stages turned off, skipped, or added to the app since, with why: they never looked, and the rating doesn't say so. */
  didnt_run?: { title: string; why: string }[];
  /** Stages a schedule or re-run turned on because they were added after its stages were chosen. */
  added_stages?: string[];
  sources?: { name: string; short: string; ok: boolean; why?: string | null; active?: boolean; detail?: string }[];
  severity: Record<string, number>;
  values: Record<string, number>;
  previous: { id: string; rag: string; finished_at: string | null } | null;
  /** The last four scans of this target, oldest first: findings new in each, fixed since the one before, and open at its end. */
  history?: ScanHistoryPoint[];
  status: string;
  finished_at: string | null;
  tech: TechCount[];
  agent_hosts: string[];
  vuln_matrix?: { matrix: Record<string, Record<string, number>>; order: string[]; act_now: number };
}

export interface Asset {
  host: string;
  ips: string[];
  is_live: boolean;
  web_url: string | null;
  http_status: number | null;
  tech: string[];
  ports: number[];
  risky_ports: number[];
  in_cmdb: boolean;
  cdn: boolean;
  third_party: boolean;
  tls_expiry: string | null;
  tls_version: string | null;
  tls_flags: string[];
  findings: Record<string, number>;
  triage: string | null;
  screenshot: string | null;
  security_txt: string | null;
  first_seen?: string | null;
  criticality?: string | null;
  risk?: number;
  risk_band?: string;
  risk_reasons?: string[];
  tech_detail?: { name: string; version: string | null; cpe: string | null; cve_url?: string | null }[];
  evidence?: HostEvidence;
  edge: { cdn?: string; waf?: string; cloud?: string };
  ports_confirmed: number[] | null;
  found_by: string[];
  tags: string[];
  suggestion?: { decision: string; confidence: "high" | "medium" | "low"; reasons: string[] };
}

export interface Finding {
  id: number;
  area: string;
  severity: string;
  title: string;
  group: string;
  /** First affected host, for display; `hosts` has every one. */
  host: string | null;
  hosts?: string[];
  source_tool: string;
  evidence_ref: string | null;
  status: "observation" | "verified" | "false_positive" | "resolved";
  /** Who resolved it: "ticket" (the host's linked ticket closed) or "manual". */
  resolved_by?: "ticket" | "manual" | null;
  /** Why it is a false positive: a key of FindingsResponse.fp_reasons; null when marked before reasons were asked for (#516). */
  status_reason?: string | null;
  /** Has a score floor while open: a false positive needs a note, and can't be set for a group. */
  top_priority?: boolean;
  note: string | null;
  status_at: string | null;
  first_seen?: string | null;
  /** when each host was first seen with it; null when that isn't known (#544) */
  hosts_first_seen?: Record<string, string | null>;
  /** the first scan in the unbroken run up to this one that recorded it as urgent (critical or high severity, or top priority) and not a
   *  false positive, or its last status change in that run if later; null when it isn't urgent, or when only its risk band is urgent, which isn't stored per scan (#544) */
  urgent_since?: string | null;
  /** 1 when resolved in an earlier scan and found again (#88) */
  regression?: number;
  /** the hosts of this finding already resolved, by ticket or by hand (#139) */
  hosts_resolved?: string[];
  hosts_resolved_by?: Record<string, "ticket" | "manual">;
  /** open, and a host it is still open on has a ticket that isn't closed (#402) */
  on_ticket?: boolean;
  /** once resolved, how it counts: "ticket" if one closed it on any host */
  fixed_by?: FixedBy;
  age_days?: number | null;
  sla_days?: number | null;
  overdue?: boolean;
  risk?: number;
  risk_band?: string;
  risk_reasons?: string[];
  /** On CISA's Known-Exploited Vulnerabilities catalogue. */
  kev?: boolean;
  /** FIRST EPSS probability (0..1), when known. */
  epss?: number | null;
  cvss?: number | null;
  exploit?: "act_now" | "verify" | "defer" | null;
  cves?: string[];
  version_confidence?: "confirmed" | "probable" | "unconfirmed" | null;
  confidence?: Confidence;
  attack?: string[];
  /** Key of the issue (area + group) this finding belongs to; see FindingsResponse.issues. */
  issue: string;
  /** Server-assigned meanings a link can filter on (takeover, kev, risky_service, …). */
  tags: string[];
}

/** One issue: a problem in one area, however many hosts and severities it spans. Grouped by the server. */
export interface Issue {
  key: string;
  title: string;
  area: string;
  /** Worst severity among its open findings. */
  severity: string;
  tool: string;
  hosts: string[];
  /** Distinct hosts affected (at least 1). */
  count: number;
  /** A representative finding, for the detail pane. */
  fid: number;
  findings: number;
  by_severity: Record<string, number>;
  kev: boolean;
  tags: string[];
  /** Where its hosts are in the work pipeline (#214). */
  work?: WorkSummary;
}

export interface FpReason { key: string; label: string; help: string }

export interface FindingsResponse {
  findings: Finding[];
  issues: Issue[];
  statuses: string[];
  /** The reasons a false positive can have, in the order to offer them. */
  fp_reasons: FpReason[];
}

export type RefKind = "cve" | "kev" | "epss" | "nist" | "cwe" | "owasp" | "ref" | "attack";

export interface RefLink {
  label: string;
  url: string;
  kind: RefKind;
}

// Everything the detail pane needs for one finding. Every URL here is built backend-side
// (report_refs.py) — the UI never constructs a reference URL itself.
export interface EvidenceInstance {
  location?: string;
  locator?: string;
  observed?: string;
  detail?: string;
}
export interface FindingEvidence {
  location?: string;
  host?: string;
  locator?: string;
  observed?: string;
  detail?: string;
  fields?: { label: string; value: string }[];
  instances?: EvidenceInstance[];
  fix?: string;
  source?: string;
}
export interface FindingDetail {
  id: number;
  group: string;
  area: string;
  severity: string;
  title: string;
  tool: string;
  host: string | null;
  evidence_ref: string | null;
  status: string;
  status_reason?: string | null;
  note?: string | null;
  hosts: string[];
  /** hosts already resolved (#139) and, per host, the findings of this issue that name it */
  hosts_resolved?: string[];
  /** how each of those was resolved (#402) */
  hosts_resolved_by?: Record<string, "ticket" | "manual" | null>;
  host_findings?: Record<string, number[]>;
  cves: string[];
  kev: boolean;
  epss: boolean;
  /** The strongest EPSS score (0..1) across the finding's rows; absent in older payloads. */
  epss_score?: number | null;
  /** Per CVE, what the KEV and NVD caches know: affected versions, the fix, the KEV due date. Empty when the scan never enriched it. */
  cve_facts?: CveFact[];
  cvss: number | null;
  exploit: "act_now" | "verify" | "defer" | null;
  first_seen: string | null;
  age_days?: number | null;
  sla_days?: number | null;
  overdue?: boolean;
  risk: number;
  risk_band: string;
  risk_reasons: string[];
  guidance: { what: string; why: string; fix: string };
  references: RefLink[];
  raw: { evidence: string | null; tool: string; files_path: string; file: string | null };
  evidence?: FindingEvidence;
  version_confidence?: "confirmed" | "probable" | "unconfirmed" | null;
  confidence?: Confidence;
  members: { id: number; severity: string; title: string; host: string | null; evidence_ref: string | null; top_priority?: boolean }[];
  /** The issue's work summary plus one row per host (#214). */
  work?: WorkSummary & { rows: WorkRow[] };
}

/** Where a host is in the Work order, how urgent it is and its SLA clock (#205). Worked out on the server, never stored. */
export type WorkStage = "identify" | "owner" | "escalate" | "waiting" | "closed";
export interface HostWork {
  stage: WorkStage;
  /** P1 to P4; null for a host that is not ours. */
  priority: "P1" | "P2" | "P3" | "P4" | null;
  why: string[];
  /** The crown jewels this host shares a server or an attack path with. */
  crown_links: string[];
  first_seen: string | null;
  sla: { target_days: number; age_days: number; left_days: number; overdue: boolean; due: string } | null;
  /** The next scan's verdict on a closed ticket: "verified" (the findings it covered are gone), "reopened" (one is still open), else null. */
  outcome?: "verified" | "reopened" | null;
}
/** One host's place in the pipeline for a finding: its stage, who owns it, its ticket and clock (#214). */
export interface WorkRow {
  host: string;
  stage: WorkStage;
  priority: "P1" | "P2" | "P3" | "P4" | null;
  owner: string | null;
  team: string | null;
  ticket: string | null;
  ticket_state: string | null;
  sla: HostWork["sla"];
  /** Verified or Reopened once the ticket is closed and the next scan has been checked (#212); null otherwise. */
  outcome?: "verified" | "reopened" | null;
}
/** The roll-up of an issue's hosts, shown as work chips: hosts per stage, distinct owners and tickets, worst priority (#214). */
export interface WorkSummary {
  hosts: number;
  stages: Partial<Record<WorkStage, number>>;
  owners: string[];
  tickets: { ticket: string; state: string | null }[];
  priority: "P1" | "P2" | "P3" | "P4" | null;
}
export interface BriefWork extends HostWork {
  suggested_owners: { owner: string | null; team: string | null; why: string }[];
  /** What the owner is asked to do: one line per distinct fix, the person's own additions, then the reply-by line. `on` is false for a fix
   * they ticked off; `custom` marks an action they added. */
  actions: { text: string; closes: string[]; on: boolean; custom: boolean }[];
}

/** One line of a host's surroundings, labelled by how well it is known: a DNS/ASN/TLS fact the scan read, shared infrastructure
 * (shared fate, not a dependency), a web reference (what a page mentions) or a declared dependency (a person, CSV or ServiceNow). */
export interface ContextLine {
  kind: "fact" | "shared" | "web" | "declared";
  label: string;
  /** A host in this scan, so the line can open it. */
  host?: string;
  /** The attack path the line names, to open it. */
  path?: string;
  crown?: boolean;
  third_party?: boolean;
  /** Declared and web lines: the name to remove or promote. */
  target?: string;
  rel?: "depends_on" | "used_by";
  note?: string;
  source?: "manual" | "csv" | "servicenow";
}
export interface BriefContext {
  summary: string;
  facts: { label: string; value: string }[];
  upstream: ContextLine[];
  downstream: ContextLine[];
  /** The front-page request web references come from ran for this scan. */
  web_checked: boolean;
}
/** What the scan suggests for each open question, with the reasons; a person's own value always wins. */
export interface BriefSuggestions {
  decision: { decision: string; confidence: "high" | "medium" | "low"; reasons: string[] } | null;
  criticality: { value: string; reasons: string[] } | null;
  owners: { owner: string | null; team: string | null; why: string }[];
  /** What the CMDB lists for the host, so a value that came from it can be marked. */
  cmdb: { owner: string | null; team: string | null; criticality: string | null } | null;
  /** The host's risk score at each criticality. */
  risk_if: Record<string, number>;
}

/** One host under a fix (#217): where it is in the order of work, who owns it and its ticket. */
export interface WorkFixHost {
  host: string;
  stage: WorkStage;
  priority: "P1" | "P2" | "P3" | "P4";
  owner: string | null;
  team: string | null;
  ticket: string | null;
  ticket_state: string | null;
  sla: HostWork["sla"];
  /** The findings on this host that this fix closes. */
  findings: number;
}
/** The Work queue grouped by the one change that closes its findings, the same grouping as a brief's actions (#217). */
export interface WorkFix {
  key: string;
  fix: string;
  /** The issue titles it closes. */
  titles: string[];
  /** The worst priority among its hosts. */
  priority: "P1" | "P2" | "P3" | "P4";
  hosts: WorkFixHost[];
  counts: { findings: number; hosts: number; owners: number };
}

export interface TriageHost {
  host: string;
  group: string;
  reasons: string[];
  is_live: boolean;
  http_status: number | null;
  ips: string[];
  third_party: boolean;
  cdn: boolean;
  /** Already in the CMDB: listed so its ticket and notes show, but never undecided and never suggested (#94). */
  in_cmdb?: boolean;
  issues: number;
  decision: string | null;
  note: string | null;
  decided_at: string | null;
  owner?: string | null;
  team?: string | null;
  ticket?: string | null;
  /** The linked ticket's last state seen ("open" / "closed"); a change resolves or reopens findings (#31). */
  ticket_state?: string | null;
  /** When that ticket was linked; null when it was linked before the app kept this (#544). Not a clock: no deadline comes from it. */
  ticket_at?: string | null;
  criticality?: string | null;
  work?: HostWork;
  suggestion?: { decision: string; confidence: "high" | "medium" | "low"; reasons: string[] };
  detail?: HostEvidence;
}

/** A ticket's three editable sections, in the Markdown subset every provider gets (#169). */
export type TicketSections = { description: string; triage: string; remediation: string };
export type TicketStatus = "open" | "in_progress" | "closed";
export type TicketLink = { label: string; url: string };

/** GET /triage/ticket-draft: the ticket a host would get, and what the configured provider supports. */
export interface TicketDraft {
  host: string;
  title: string;
  summary: string;
  sections: TicketSections;
  /** github / jira / servicenow, or null when no ticketing connection is set up */
  provider: string | null;
  statuses: TicketStatus[];
  limits: { title: number; section: number; note: number; links: number };
}

/** GET /triage/brief: one host's remediation brief (#194): its issues, kill chain, attack paths and shared servers, with its priority score. */
export interface BriefIssue {
  fid: number; title: string; area: string; tool: string; severity: string;
  risk: number; risk_band: string; risk_reasons: string[];
  cves: string[]; kev: boolean; epss: number | null; cvss: number | null; exploit: string | null; confidence: string | null;
  first_seen: string | null; regression: boolean; evidence: string[];
  attack: { id: string; name: string; tactic: string; tactic_name: string; url: string }[];
  guidance: { what: string; why: string; fix: string };
  other_hosts: string[];
}
export interface Brief {
  host: string;
  asset: { is_live: boolean; http_status: number | null; web_url: string | null; ips: string[]; ports: (number | string | { port: number })[]; tech: string[]; cdn: boolean; third_party: boolean; in_cmdb: boolean } | null;
  triage: { decision: string | null; owner: string | null; team: string | null; criticality: string | null; note: string | null; actions: { off: string[]; extra: string[] } };
  counts: Record<string, number>;
  issues: BriefIssue[];
  more_issues: number;
  kill_chain: { id: string; name: string; count: number; techniques: { id: string; name: string; count: number }[] }[];
  paths: { title: string; category: string; severity: string; likelihood: string; steps: { technique: string; description: string }[]; recommendation: string }[];
  co_hosted: { host: string; counts: Record<string, number> }[];
  risk: { score: number; band: string; reasons: string[] };
  work?: BriefWork;
  suggestions: BriefSuggestions;
  context: BriefContext;
  ticket?: { url: string | null; state: string | null };
}

/** The scan evidence about one host: the same payload in Host decisions' Evidence and Inventory's asset detail (#99). */
export interface HostEvidence {
  ips: string[];
  ports: (number | string)[];
  tech: string[];
  web_url: string | null;
  provider: string | null;
  cname: string[];
  ptr: string[];
  asn: string[];
  tls: { subject: string | null; issuer: string | null; expires: string | null; san: string[]; flags: string[] } | null;
  /** Open critical/high/medium findings on the host, worst first (at most 12). */
  findings: { id?: number; severity: string; title: string }[];
  /** Worst open finding that names each technology / port (port keys are strings). */
  tech_severity?: Record<string, string>;
  /** Technologies coloured only because a finding's CPE vendor matches theirs (#102). */
  tech_vendor_match?: string[];
  port_severity?: Record<string, string>;
}

export interface FileEntry {
  name: string;
  path: string;
  dir: boolean;
  size: number | null;
  modified: string;
  children: number | null;
}

export interface DnsRecord { host: string; rtype: string; value: string }
export interface DnsResponse { records: DnsRecord[]; types: Record<string, number>; total: number; hosts: string[] }
export interface EndpointsResponse { host: string; interesting: string[]; urls: string[]; robots?: string[]; counts: { interesting: number; urls: number; robots?: number } }

export interface EolInfo {
  status: "current" | "outdated_patch" | "outdated" | "eol" | "untracked" | "unavailable" | "unknown_version";
  product?: string; slug?: string; installed?: string;
  installed_cycle?: string; latest_cycle?: string; latest_version?: string | null;
  latest_release_date?: string | null; cycle_latest?: string | null;
  cycles_behind?: number; eol_date?: string | null; eol_days_ago?: number;
}

export interface HarvestedEmail { email: string; host: string | null; sources: string[] }
/** A host whose front page asks for a sign-in; second_step false means "not seen", not "none". */
export interface SignInPage { host: string; kind: "remote" | "form" | "prompt" | "provider"; name: string | null; second_step: boolean }
export type ExposureState = "found" | "none" | "no_record" | "partial" | "failed" | "pending" | "not_set_up" | "off" | "nothing_to_check" | "not_in_scan";
/** One type of exposure, found or not. Only "none" means every check behind it looked; `items` are worst first, `count` is hosts. */
export interface ExposureRow {
  key: string; group: string; label: string; state: ExposureState; reason: string; count: number; severity: string | null;
  items: { host: string | null; finding: number | null; severity: string | null; text: string }[];
}
/** How sure the app is, and why. level null: no rule for its source, so "not rated". Display only: no score reads it (#597). */
export interface Confidence { level: "confirmed" | "probable" | "unconfirmed" | null; why: string }
/** One type of threat: `items` are findings, or attack paths (`path`), each listed once with how many hosts it is on; `count` is items. */
export interface ThreatRow extends Omit<ExposureRow, "items"> {
  items: (ExposureRow["items"][number] & { path: string | null; hosts: number; confidence: Confidence["level"]; why: string })[];
}
/** A host a re-scan found under an approved root domain; decision is null until a person decides. */
export interface NewHost { host: string; grp: "resolves" | "third_party"; reasons: string[]; first_seen: string; decision: "included" | "excluded" | null }
/** One supplier domain, what it's used for (most serious first) and by which hosts (the first 5). */
export interface ThirdParty {
  domain: string; hosts: string[]; hosts_total: number;
  uses: { kind: "script" | "form" | "dns" | "mail_in" | "mail_out" | "hosting" | "frame" | "redirect" | "style"; hosts: number }[];
}
/** A Microsoft (Entra ID) tenant the scan found; a missing signal means "not seen", not "off". */
export interface Tenant {
  id: string | null; names: string[]; brand: string | null; region: string | null; cloud: string | null;
  sign_in: "Managed" | "Federated" | null; idp_host: string | null; signals: string[]; domains: number;
  /** The first 30, and how many there are. */
  not_in_scope: string[]; not_in_scope_total: number;
}
export interface EmailsResponse { emails: HarvestedEmail[]; count: number; flagged: boolean }
export interface EmailCheckResult { email: string; breaches: string[]; ok: boolean; error?: string }
export interface EmailPosture {
  domain: string;
  mx: string[];
  spf: string | null;
  spf_lookups: number | null;
  dmarc: string | null;
  dmarc_policy: string | null;
  dmarc_sp: string | null;
  mta_sts: boolean;
  mta_sts_mode: string | null;
  tls_rpt: boolean;
  bimi: boolean;
  dnssec: boolean | null;
}
export interface EmailPostureResponse { domains: EmailPosture[]; count: number }
export interface AgentHost { host: string; kinds: string[]; web_url: string | null; is_live: boolean; http_status: number | null; tls: "ok" | "weak" | "none" | "n/a"; behind_edge: boolean; risky_ports: number[]; findings: Record<string, number> }
export interface AgentsResponse { agents: AgentHost[]; count: number }
export interface Schedule { id: string; template_scan_id: string; root_domain: string; interval_hours: number; enabled: number; created_at: string; last_run_at: string | null; last_scan_id: string | null; next_run_at: string | null; valid_until: string | null; approved_on: string | null; last_blocked_at: string | null; last_block_reason: string | null }

// ---- AI (M7) -----------------------------------------------------------
export interface AiProvider {
  id: string;
  kind: string;
  label: string;
  base_url: string;
  secret_name: string | null;
  is_local: number;
  enabled: number;
}
export interface AiFeatureCfg {
  feature: string;
  provider_id: string | null;
  model: string | null;
}
export interface AiProvidersResponse {
  providers: AiProvider[];
  kinds: string[];
  features: Record<string, AiFeatureCfg>;
}
export interface AiConfig {
  configured: boolean;
  base_url: string;
  has_key: boolean;
  model: string;
  provider_id: string | null;
  autorun: boolean;
  advanced: boolean;
}

export interface AiOutput {
  feature: string;
  content: string;
  provider_id: string | null;
  model: string | null;
  redacted: number;
  approved: number;
  created_at: string;
}
