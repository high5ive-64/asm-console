// Pure display transforms over what the server sends: no fetching, no React. The server owns every derived
// fact (issues, tags, counts); these only shape it for drawing.
import type { ScanHistoryPoint, Asset, AttackPath, BriefIssue, ChangeFinding, Changes, DnsRecord, Finding, FixedBy, HostWork, Issue, TriageHost, WorkFix, WorkFixHost, WorkRow, WorkStage, WorkSummary } from "./api";

export const SEVS = ["critical", "high", "medium", "low", "info"];
const SEV_BOOST: Record<string, number> = { critical: 100, high: 40, medium: 12, low: 3, info: 1 };

/** The three groups "Exposure by asset class" splits hosts into. A host can be in two (a third-party host behind a CDN). */
export type AssetClass = "own" | "third" | "cdn";
export const CLASS_LABEL: Record<AssetClass, string> = { own: "Own hosts", third: "Third-party", cdn: "Behind CDN" };
export const inClass = (a: Pick<Asset, "third_party" | "cdn">, c: AssetClass): boolean =>
  c === "own" ? !a.third_party && !a.cdn : c === "third" ? !!a.third_party : !!a.cdn;

/** Worst severity first, then the higher risk score. */
export const worstFirst = (a: Finding, b: Finding): number =>
  (SEVS.indexOf(a.severity) + 1 || 99) - (SEVS.indexOf(b.severity) + 1 || 99) || (b.risk ?? 0) - (a.risk ?? 0);

/** Findings mapped to an ATT&CK technique (the server puts the technique ids on each finding). */
export const withTechnique = (fs: Finding[], id: string): Finding[] => fs.filter((f) => (f.attack ?? []).includes(id));

/** Version-based CVE findings with one confidence, optionally of one severity: the cells of the CVE confidence matrix. */
export const withConfidence = (fs: Finding[], conf: string, sev?: string): Finding[] =>
  fs.filter((f) => f.area === "vulns" && f.version_confidence === conf && (!sev || f.severity === sev));

/** The finding's CVE when it is about exactly one. */
export const cveOf = (f: Finding): string | null => (f.cves?.length === 1 ? f.cves[0] : null);
/** How long ago an ISO time was, in calendar days on the reader's clock. */
export function daysAgo(iso: string, now = new Date()): string {
  const day = (d: Date) => Date.UTC(d.getFullYear(), d.getMonth(), d.getDate());
  const n = Math.round((day(now) - day(new Date(iso))) / 864e5);
  return n <= 0 ? "today" : n === 1 ? "yesterday" : `${n} days ago`;
}
/** Every affected host (older payloads only carry `host`). */
export const hostsOf = (f: Finding): string[] => f.hosts ?? (f.host ? [f.host] : []);
export const fmtHosts = (hs: string[]): string => (hs.length <= 3 ? hs.join(", ") : `${hs.slice(0, 3).join(", ")} +${hs.length - 3}`);

/** Treemap weight: severity first, then (logarithmically) how many hosts it touches. */
export function issueWeight(i: { severity: string; count: number }): number {
  return (SEV_BOOST[i.severity] ?? 1) * (1 + Math.log2(1 + i.count));
}

// a server issue as a treemap tile; `value` is filled in by rankIssues
export type Tile = { title: string; severity: string; area: string; fid: number; count: number; value: number; more?: boolean; work?: WorkSummary };

export const tilesOf = (issues: Issue[]): Tile[] =>
  issues.map((i) => ({ title: i.title, severity: i.severity, area: i.area, fid: i.fid, count: i.count, value: 0, work: i.work }));

// rank worst-first and split into the tiles to draw (head) and the collapsed tail. Critical/high are
// NEVER collapsed — they always stay as their own tiles regardless of host count.
export function rankIssues(issues: Tile[], minSev: number, cap: number): { head: Tile[]; tail: Tile[] } {
  const filt = issues
    .filter((i) => SEVS.indexOf(i.severity) <= minSev)
    .map((i) => ({ ...i, value: issueWeight(i) }))
    .sort((a, b) => SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity) || b.value - a.value);
  if (filt.length <= cap) return { head: filt, tail: [] };
  const critHigh = filt.filter((i) => SEVS.indexOf(i.severity) <= 1);
  const rest = filt.filter((i) => SEVS.indexOf(i.severity) > 1);
  if (critHigh.length >= cap - 1) return { head: critHigh, tail: rest };
  const room = cap - 1 - critHigh.length;
  return { head: [...critHigh, ...rest.slice(0, room)], tail: rest.slice(room) };
}

/** The overdue chip (#28): only when the server says the finding is past its severity's SLA. */
export function overdueText(f: { overdue?: boolean; age_days?: number | null; sla_days?: number | null }): string | null {
  if (!f.overdue || f.age_days == null || f.sla_days == null) return null;
  return `Overdue · open ${f.age_days}d (SLA ${f.sla_days}d)`;
}

// ---- the Work tab's two stages (#194) ----
const FALLBACK_FIX = "Review the evidence, then remove the exposure, restrict access to it, or patch it; re-scan to confirm.";

/** What is missing before this host counts as identified; the same rule the Work tab's progress uses. */
export function missingIdentity(h: { decision?: string | null; in_cmdb?: boolean; owner?: string | null; criticality?: string | null }): string[] {
  const m: string[] = [];
  if (!h.decision && !h.in_cmdb) m.push("asset status");
  if (!h.owner) m.push("owner");
  if (!h.criticality) m.push("criticality");
  return m;
}

/** The fixes in priority order, one per distinct instruction, each naming the issues it closes. */
export function fixPlan(issues: BriefIssue[]): { fix: string; titles: string[]; worst: string; hosts: number }[] {
  const plan = new Map<string, { fix: string; titles: string[]; worst: string; hosts: number }>();
  for (const i of issues) {                       // issues arrive worst-risk first
    const fix = i.guidance.fix.trim() || FALLBACK_FIX;
    const e = plan.get(fix) ?? { fix, titles: [], worst: i.severity, hosts: 0 };
    e.titles.push(i.title);
    e.hosts = Math.max(e.hosts, i.other_hosts.length);
    plan.set(fix, e);
  }
  return [...plan.values()];
}

/** The dot for a severity: red for critical and high, amber for medium, grey otherwise (none at all is a faint dot).
 *  Not `.sg-dot`: its "high" is green, because that class was made for AI-suggestion confidence (#195). */
export const sevDotClass = (sev?: string | null): string =>
  sev ? `sev-dot sev-${sev === "critical" || sev === "high" ? "bad" : sev === "medium" ? "warn" : "low"}` : "sev-dot sev-none";

// ---- the Work tab's order of work (#205) ----
/** identify -> find the owner -> escalate -> wait on the owner; closed is "not ours". */
export const WORK_STAGES: { id: WorkStage; label: string; short: string; next: string }[] = [
  { id: "identify", label: "Identify", short: "Identify", next: "Is it ours?" },
  { id: "owner", label: "Find owner", short: "Find owner", next: "Who owns it?" },
  { id: "escalate", label: "Escalate", short: "Escalate", next: "Send it to the owner" },
  { id: "waiting", label: "Waiting on owner", short: "Waiting", next: "Follow up on the ticket" },
  { id: "closed", label: "Closed", short: "Closed", next: "Not ours" },
];

/** One host as a one-host work summary, so a host row shows the same chips as an issue row (#214). */
export const hostSummary = (h: Pick<TriageHost, "work" | "owner" | "team" | "ticket" | "ticket_state">): WorkSummary | undefined => {
  if (!h.work) return undefined;
  const owner = h.owner || h.team;
  return { hosts: 1, stages: { [h.work.stage]: 1 }, owners: owner ? [owner] : [], priority: h.work.priority,
    tickets: h.ticket ? [{ ticket: h.ticket, state: h.ticket_state ?? null }] : [] };
};

export type RailState = "done" | "now" | "todo";
export interface RailStep { id: string; label: string; state: RailState;
  /** Greyed and informational: its logic is not here yet (Fixed follows the ticket). */
  info?: boolean;
  /** Verified turns into a Reopened warning when a closed ticket's finding is still open (#231). */
  bad?: boolean }
/** The lifecycle of a finding: Found, Identified, Owner, Escalate, Ticket, Fixed, Verified. "Now" is the furthest-behind open host;
 *  each host's own position is in the table. Verified is done once every open host reads Verified, and becomes a current
 *  "Reopened" step when any open host does (the outcome is #212's, shown per host in the table). */
export function railSteps(rows: Pick<WorkRow, "stage" | "ticket_state" | "outcome">[]): RailStep[] {
  const level: Partial<Record<WorkStage, number>> = { identify: 0, owner: 1, escalate: 2, waiting: 3 };
  const open = rows.filter((r) => r.stage !== "closed");
  const behind = open.length ? Math.min(...open.map((r) => level[r.stage] as number)) : 4;
  const fixed = open.length > 0 && open.every((r) => r.ticket_state === "closed");
  const reopened = open.some((r) => r.outcome === "reopened");
  const verified = open.length > 0 && open.every((r) => r.outcome === "verified");
  const step = (id: string, label: string, at: number, done = behind > at): RailStep => ({ id, label, state: done ? "done" : behind === at ? "now" : "todo" });
  return [
    { id: "found", label: "Found", state: "done" },
    step("identified", "Identified", 0), step("owner", "Owner", 1), step("escalate", "Escalate", 2),
    step("ticket", "Ticket", 3, behind > 3 || fixed),
    { id: "fixed", label: "Fixed", state: fixed ? "done" : "todo", info: true },
    reopened ? { id: "verified", label: "Reopened", state: "now", bad: true } : { id: "verified", label: "Verified", state: verified ? "done" : "todo" },
  ];
}
export const priorityRank = (p: string | null | undefined): number => (p ? Number(p.slice(1)) : 9);
export const priorityTone = (p: string | null | undefined): "bad" | "warn" | "muted" => (p === "P1" ? "bad" : p === "P2" ? "warn" : "muted");
/** A ticket's short name: its key (Jira, ServiceNow) or owner/repo#n (GitHub). */
export const ticketLabel = (t: string) => t.match(/(?:\/browse\/|sysparm_query=number=)([^/&]+)$/)?.[1]
  ?? t.replace("https://github.com/", "").replace("https://www.github.com/", "");
export const slaText = (s: HostWork["sla"] | undefined): string =>
  !s ? "no clock yet" : s.overdue ? `overdue ${-s.left_days} d` : `${s.left_days} d left of ${s.target_days}`;

// ---- the By fix lens (#217) ----
const fixUrgency = (f: WorkFix) => [priorityRank(f.priority), Math.min(...f.hosts.map((h) => h.sla?.left_days ?? 9999)), -f.counts.findings] as const;

/** The fixes narrowed to the hosts still shown (the stage strip and filters pick hosts), counts recomputed, most urgent first.
 *  `live` overlays what the analyst has just changed on a host (owner, team, ticket) that the loaded payload predates. */
export function narrowFixes(fixes: WorkFix[], keep: ReadonlySet<string>, live: ReadonlyMap<string, Partial<WorkFixHost>> = new Map()): WorkFix[] {
  const out: WorkFix[] = [];
  for (const f of fixes) {
    const hosts = f.hosts.filter((h) => keep.has(h.host)).map((h) => ({ ...h, ...live.get(h.host) }));
    if (!hosts.length) continue;
    out.push({ ...f, hosts, priority: hosts.reduce((p, h) => (priorityRank(h.priority) < priorityRank(p) ? h.priority : p), hosts[0].priority),
      counts: { findings: hosts.reduce((n, h) => n + h.findings, 0), hosts: hosts.length, owners: new Set(hosts.map((h) => h.owner || h.team).filter(Boolean)).size } });
  }
  return out.sort((a, b) => { const x = fixUrgency(a), y = fixUrgency(b); return x[0] - y[0] || x[1] - y[1] || x[2] - y[2] || a.fix.localeCompare(b.fix); });
}

/** A fix's hosts grouped by who owns them (owner, else team), "No owner" (owner null) last. */
export function groupByOwner<T extends { owner?: string | null; team?: string | null }>(hosts: T[]): { owner: string | null; hosts: T[] }[] {
  const m = new Map<string | null, T[]>();
  for (const h of hosts) { const k = h.owner || h.team || null; m.set(k, [...(m.get(k) ?? []), h]); }
  return [...m].map(([owner, hs]) => ({ owner, hosts: hs })).sort((a, b) => Number(a.owner === null) - Number(b.owner === null) || (a.owner ?? "").localeCompare(b.owner ?? ""));
}

/** The counts line under a fix: hosts past their SLA, ready to escalate, and waiting on a ticket. */
export function fixCounts(hosts: WorkFixHost[]): { overdue: number; escalate: number; waiting: number } {
  return { overdue: hosts.filter((h) => h.sla?.overdue).length, escalate: hosts.filter((h) => h.stage === "escalate").length, waiting: hosts.filter((h) => h.stage === "waiting").length };
}

// ---- the Risk dashboard (#218): plain aggregations over data the page already loads ----
const openOnly = (fs: Finding[]): Finding[] => fs.filter((f) => f.status !== "false_positive" && f.status !== "resolved");

/** Open findings by risk band and by area. */
export function riskBreakdown(fs: Finding[]): { open: number; byBand: Record<string, number>; byArea: Record<string, number> } {
  const byBand: Record<string, number> = {}, byArea: Record<string, number> = {};
  const o = openOnly(fs);
  for (const f of o) {
    byBand[f.risk_band ?? "unscored"] = (byBand[f.risk_band ?? "unscored"] ?? 0) + 1;
    byArea[f.area] = (byArea[f.area] ?? 0) + 1;
  }
  return { open: o.length, byBand, byArea };
}

/** The open findings with the highest 0-100 risk score. */
export const topScored = (fs: Finding[], n: number): Finding[] =>
  openOnly(fs).filter((f) => f.risk != null).sort((a, b) => (b.risk ?? 0) - (a.risk ?? 0)).slice(0, n);

/** How old the open findings are: past SLA, the oldest, and how many are older than 30 / 60 / 90 days. */
export function ageing(fs: Finding[]): { overdue: Finding[]; oldest: number | null; over: Record<30 | 60 | 90, number> } {
  const o = openOnly(fs), ages = o.map((f) => f.age_days).filter((a): a is number => a != null);
  return {
    overdue: o.filter((f) => f.overdue).sort((a, b) => (b.age_days ?? 0) - (a.age_days ?? 0)),
    oldest: ages.length ? Math.max(...ages) : null,
    over: { 30: ages.filter((a) => a > 30).length, 60: ages.filter((a) => a > 60).length, 90: ages.filter((a) => a > 90).length },
  };
}

export const openRegressions = (fs: Finding[]): Finding[] => openOnly(fs).filter((f) => f.regression);

const LIKELIHOOD = ["observed", "plausible", "theoretical"];
/** Attack paths, most likely first, then by score. */
export const likeliestPaths = (ps: AttackPath[], n: number): AttackPath[] =>
  [...ps].sort((a, b) => LIKELIHOOD.indexOf(a.likelihood) - LIKELIHOOD.indexOf(b.likelihood) || b.score - a.score).slice(0, n);

/** The hosts a path's step touches. */
export const stepHosts = (st: AttackPath["steps"][number]): string[] => st.evidence.hosts ?? (st.evidence.host ? [st.evidence.host] : []);

/** What breaking a path needs: the findings it is built on, and who has the hosts it starts from, one entry per owner and ticket.
 *  `unknown`: hosts the triage list doesn't have. */
export function pathBreak(p: AttackPath, triage: TriageHost[]): { findings: { id: number; title: string }[]; owners: { owner: string | null; ticket: string | null; closed: boolean; hosts: string[] }[]; unknown: string[] } {
  const findings = new Map<number, string>();
  for (const { evidence: { finding_id: id }, description } of p.steps) if (id != null && !findings.has(id)) findings.set(id, description);
  // inconsistent agent/MCP sign-in: step 1 lists the protected hosts too, step 2 only the weak ones
  const first = p.steps[p.id.startsWith("mcp-inconsistent-") ? 1 : 0];
  const byHost = new Map(triage.map((h) => [h.host, h])), start = first ? stepHosts(first) : [];
  return {
    findings: [...findings].map(([id, title]) => ({ id, title })),
    owners: groupByOwner(start.flatMap((h) => byHost.get(h) ?? [])).flatMap(({ owner, hosts }) =>
      [...new Set(hosts.map((h) => h.ticket || null))].map((ticket) => {
        const on = hosts.filter((h) => (h.ticket || null) === ticket);
        return { owner, ticket, closed: ticket !== null && on.every((h) => h.ticket_state === "closed"), hosts: on.map((h) => h.host) };
      })),
    unknown: start.filter((h) => !byHost.has(h)),
  };
}

/** The first step most paths share, when more than one path starts with it. */
export function sharedStart(ps: AttackPath[]): { technique: string; n: number } | null {
  const by = new Map<string, number>();
  for (const p of ps) if (p.steps[0]) by.set(p.steps[0].technique, (by.get(p.steps[0].technique) ?? 0) + 1);
  const [technique, n] = [...by].sort((a, b) => b[1] - a[1])[0] ?? ["", 0];
  return n > 1 ? { technique, n } : null;
}

/** Crown jewels with open issues, or that another host shares a server or attack path with (`work.crown_links`). */
export function crownRisk(hosts: TriageHost[]): { host: string; issues: number; via: string[] }[] {
  const via = new Map<string, string[]>();
  for (const h of hosts) for (const c of h.work?.crown_links ?? []) if (c !== h.host) via.set(c, [...(via.get(c) ?? []), h.host]);
  return hosts
    .filter((h) => h.criticality === "crown_jewel" && (h.issues > 0 || via.has(h.host)))
    .map((h) => ({ host: h.host, issues: h.issues, via: via.get(h.host) ?? [] }))
    .sort((a, b) => b.issues - a.issues || b.via.length - a.via.length);
}

/** Hosts past their priority SLA, longest overdue first (still open: not closed, not another team's). */
export const overdueHosts = (hosts: TriageHost[]): TriageHost[] =>
  hosts.filter((h) => h.work?.sla?.overdue && h.work.stage !== "closed").sort((a, b) => (a.work!.sla!.left_days) - (b.work!.sla!.left_days));

// ---- the Work dashboard (#215): everything counted from the Host decisions list, so a tile and its filtered list always agree ----
/** The filters a dashboard tile hands to Host decisions. `stage` may also be "open" (not closed); `owner` may be "none". */
export type WorkFilter = { stage?: string; overdue?: boolean; due?: boolean; owner?: string; priority?: string };
export const DUE_SOON_DAYS = 3;
const isOpen = (h: TriageHost): boolean => !!h.work && h.work.stage !== "closed";
/** Past the SLA and still in the queue. */
const isOverdue = (h: TriageHost): boolean => isOpen(h) && !!h.work!.sla?.overdue;
/** Not overdue yet, but 3 days or fewer left. */
const isDueSoon = (h: TriageHost): boolean => isOpen(h) && !!h.work!.sla && !h.work!.sla.overdue && h.work!.sla.left_days <= DUE_SOON_DAYS;
/** Due soon for the health bars: 3 days or fewer left, or a quarter or less of the target. */
const isAtRisk = (s: NonNullable<HostWork["sla"]>): boolean => s.left_days <= DUE_SOON_DAYS || s.left_days <= s.target_days / 4;

/** Whether a host passes a dashboard filter (the same rule the dashboard counts with). */
export function matchesWork(h: TriageHost, f: WorkFilter): boolean {
  if (f.stage && f.stage !== "all" && (f.stage === "open" ? !isOpen(h) : h.work?.stage !== f.stage)) return false;
  if (f.overdue && !isOverdue(h)) return false;
  if (f.due && !isDueSoon(h)) return false;
  if (f.priority && !(isOpen(h) && h.work!.priority === f.priority)) return false;
  if (f.owner && !(isOpen(h) && (f.owner === "none" ? !h.owner : h.owner === f.owner))) return false;
  return true;
}

/** Most urgent first: priority, then the least time left on the SLA, then the most issues (the Host decisions order). */
export const urgentFirst = (a: TriageHost, b: TriageHost): number =>
  priorityRank(a.work?.priority) - priorityRank(b.work?.priority)
  || (a.work?.sla?.left_days ?? 9999) - (b.work?.sla?.left_days ?? 9999)
  || b.issues - a.issues || Number(b.is_live) - Number(a.is_live) || a.host.localeCompare(b.host);

export interface WorkDashboard {
  open: number; overdue: number; oldestOverdue: number; dueSoon: number; noOwner: number; waiting: number;
  stages: { id: WorkStage; label: string; n: number; bottleneck: boolean }[];
  health: { p: string; ok: number; soon: number; over: number; total: number }[];
  next: TriageHost[];
  owners: { owner: string; team: string | null; open: number; overdue: number }[];
}

export function workDashboard(hosts: TriageHost[], nextN = 5): WorkDashboard {
  const open = hosts.filter(isOpen);
  const od = hosts.filter(isOverdue);
  const count = (id: WorkStage) => hosts.filter((h) => h.work?.stage === id).length;
  const worst = Math.max(0, ...WORK_STAGES.filter((s) => s.id !== "closed").map((s) => count(s.id)));
  const stages = WORK_STAGES.map((s, i) => ({ id: s.id, label: s.label, n: count(s.id), bottleneck: s.id !== "closed" && worst > 0 && count(s.id) === worst && WORK_STAGES.findIndex((t) => count(t.id) === worst) === i }));
  const health = ["P1", "P2", "P3", "P4"].map((p) => {
    const all = open.filter((h) => h.work!.priority === p), hs = all.filter((h) => h.work!.sla);
    const over = hs.filter((h) => h.work!.sla!.overdue).length;
    const soon = hs.filter((h) => !h.work!.sla!.overdue && isAtRisk(h.work!.sla!)).length;
    return { p, ok: hs.length - over - soon, soon, over, total: all.length };
  });
  const by = new Map<string, { owner: string; team: string | null; open: number; overdue: number }>();
  for (const h of open) {
    if (!h.owner) continue;
    const r = by.get(h.owner) ?? { owner: h.owner, team: h.team ?? null, open: 0, overdue: 0 };
    r.open++;
    if (isOverdue(h)) r.overdue++;
    by.set(h.owner, r);
  }
  return {
    open: open.length, overdue: od.length, oldestOverdue: Math.max(0, ...od.map((h) => -h.work!.sla!.left_days)),
    dueSoon: hosts.filter(isDueSoon).length, noOwner: open.filter((h) => !h.owner).length, waiting: count("waiting"),
    stages, health,
    next: [...open].sort(urgentFirst).slice(0, nextN),
    owners: [...by.values()].sort((a, b) => b.open - a.open || b.overdue - a.overdue || a.owner.localeCompare(b.owner)),
  };
}

export const FIXED_BY: [FixedBy, string][] = [["ticket", "with a ticket"], ["hand", "by hand"], ["none", "with no ticket"]];
/** "2 with a ticket, 1 with no ticket" (#402), as the server's changes headline says it. */
export const fixedText = (by: Record<FixedBy, number>): string => FIXED_BY.filter(([k]) => by[k] > 0).map(([k, label]) => `${by[k]} ${label}`).join(", ");
/** Of the findings naming any of these hosts: the ones still open there, and the ones resolved there with who did it (#402). */
export function findingsOn(findings: Finding[], hosts: string[]): { open: Finding[]; resolved: { f: Finding; by: string }[] } {
  const open: Finding[] = [];
  const resolved: { f: Finding; by: string }[] = [];
  for (const f of findings) {
    const here = hostsOf(f).filter((h) => hosts.includes(h));
    if (!here.length || f.status === "false_positive") continue;
    if (f.status !== "resolved" && !here.every((h) => f.hosts_resolved?.includes(h))) { open.push(f); continue; }
    const by = new Set(here.map((h) => f.hosts_resolved_by?.[h] ?? ""));
    resolved.push({ f, by: by.size === 1 ? RESOLVED_BY[[...by][0]] ?? "" : "" });
  }
  return { open, resolved };
}

/** Each host's open findings by id, by findingsOn()'s rule: one pass, so a table can count them for hundreds of hosts. */
export function openIdsByHost(findings: Finding[]): Map<string, Set<number>> {
  const by = new Map<string, Set<number>>();
  for (const f of openOnly(findings)) for (const h of hostsOf(f)) {
    if (f.hosts_resolved?.includes(h)) continue;
    if (!by.has(h)) by.set(h, new Set());
    by.get(h)!.add(f.id);
  }
  return by;
}

/** What to call each finding in one list: its short name, or what tells it apart when another has the same one. */
export function findingLabels(fs: Finding[]): Map<number, string> {
  const count = (k: (f: Finding) => string) => { const n = new Map<string, number>(); for (const f of fs) n.set(k(f), (n.get(k(f)) ?? 0) + 1); return n; };
  const groups = count((f) => f.group), titles = count((f) => f.title);
  return new Map(fs.map((f) => {
    const tell = f.evidence_ref || fmtHosts(hostsOf(f));
    return [f.id, groups.get(f.group) === 1 ? f.group : titles.get(f.title) === 1 || !tell ? f.title : `${f.title} (${tell})`];
  }));
}

/** The DNS records an open finding is about. Only what the finding says: a takeover's named target (or, if it names none,
 *  the host's CNAME), the SPF text, and the private addresses dnsx listed. An open port on an A record's address is not one. */
export function dnsMarks(records: DnsRecord[], findings: Finding[]): Map<DnsRecord, Finding[]> {
  const byHost = new Map<string, DnsRecord[]>();
  for (const r of records) byHost.set(r.host, [...(byHost.get(r.host) ?? []), r]);
  const out = new Map<DnsRecord, Finding[]>();
  for (const f of openOnly(findings)) {
    const privateAddr = f.source_tool === "dnsx" && f.title.startsWith("Public DNS name resolves to a private");   // dnsx also reports names it guessed
    const takeover = f.tags.includes("takeover"), spf = f.area === "email" && f.title.startsWith("SPF ");
    if (!takeover && !spf && !privateAddr) continue;
    const words = new Set(`${f.title} ${f.evidence_ref ?? ""}`.toLowerCase().split(/[^a-z0-9._:-]+/).map((w) => w.replace(/[.:]+$/, "")));
    for (const h of hostsOf(f)) {
      if (f.hosts_resolved?.includes(h)) continue;
      const here = byHost.get(h) ?? [];
      const named = here.filter((r) => r.value !== h && words.has(r.value.toLowerCase()));
      const about = spf ? here.filter((r) => r.rtype === "TXT" && /^"?v=spf1\b/i.test(r.value))
        : takeover && !named.length ? here.filter((r) => r.rtype === "CNAME") : named;
      for (const r of about) out.set(r, [...(out.get(r) ?? []), f]);
    }
  }
  return out;
}

export const RESOLVED_BY: Record<string, string> = { ticket: "by ticket", manual: "by hand" };

/** The Findings tab's status filter (#402): a status, "all", "open", or one of those split by whether a ticket covers or closed it. */
/** The hosts to name on a finding's row: those still open, or all of them once none is (#430). */
export function openHostsOf(f: Finding): string[] {
  const all = hostsOf(f), open = all.filter((h) => !f.hosts_resolved?.includes(h));
  return open.length ? open : all;
}

export function matchesStatus(f: Finding, want: string): boolean {
  const open = openOnly([f]).length > 0;
  if (want === "all") return true;
  if (want === "open") return open;
  if (want === "open-ticket" || want === "open-no-ticket") return open && !!f.on_ticket === (want === "open-ticket");
  if (want === "resolved-ticket" || want === "resolved-hand") return f.status === "resolved" && f.fixed_by === want.slice("resolved-".length);
  return f.status === want;
}

export function countFixed(fs: ChangeFinding[]): Record<FixedBy, number> {
  const n = { ticket: 0, hand: 0, none: 0 };
  for (const f of fs) n[f.fixed_by ?? "none"]++;
  return n;
}

/** The "New versus fixed" tile: one pair of bars per scan, scaled to the tallest bar, with the numbers as a sentence for screen readers. */
export interface TrendBar { id: string; label: string; new: number; fixed: number; how: string; newH: number; fixedH: number }
export function trendModel(history: ScanHistoryPoint[], maxH = 100): { bars: TrendBar[]; summary: string } {
  const top = Math.max(1, ...history.flatMap((p) => [p.new, p.fixed]));
  const bars = history.map((p) => ({
    id: p.scan_id, label: p.date ? new Date(p.date).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" }) : "unknown",
    new: p.new, fixed: p.fixed, how: fixedText(p.fixed_by), newH: Math.round((p.new / top) * maxH), fixedH: Math.round((p.fixed / top) * maxH),
  }));
  return { bars, summary: `New versus fixed findings, last ${bars.length} scans: ${bars.map((b) => `${b.label}, ${b.new} new, ${b.fixed} fixed${b.how ? ` (${b.how})` : ""}`).join("; ")}` };
}

const OT_SEVS = ["critical", "high", "medium", "low"] as const;
/**
 * Open findings by severity, split into observed and theoretical. Theoretical is a version-based CVE the scan has not
 * confirmed (probable or unconfirmed); everything else is observed: the scan saw the exposure itself.
 */
export function observedVsTheoretical(fs: Finding[]): { rows: { severity: string; observed: number; theoretical: number }[]; observed: number; theoretical: number } {
  const rows = OT_SEVS.map((severity) => ({ severity, observed: 0, theoretical: 0 }));
  for (const f of openOnly(fs)) {
    const row = rows.find((r) => r.severity === f.severity);
    if (!row) continue;
    if (f.area === "vulns" && f.version_confidence !== "confirmed") row.theoretical++; else row.observed++;
  }
  return { rows, observed: rows.reduce((n, r) => n + r.observed, 0), theoretical: rows.reduce((n, r) => n + r.theoretical, 0) };
}

const SERVICE_KINDS: [string, number[]][] = [
  ["Web", [80, 443, 8000, 8080, 8443, 8888]], ["SSH", [22]], ["Mail", [25, 110, 143, 465, 587, 993, 995]], ["DNS", [53]],
  ["Database", [1433, 1521, 3306, 5432, 6379, 9200, 27017]], ["Remote desktop", [3389, 5900]], ["FTP", [21]],
];
/** What kind of service a port usually is; "Other" when it is not one we name. */
export const serviceKind = (port: number): string => SERVICE_KINDS.find(([, ps]) => ps.includes(port))?.[0] ?? "Other";

/**
 * The services the internet can reach: every open port of a live host is one. A service "has an issue" when its host has an open
 * finding, since findings belong to hosts, not ports. `hosts` lists the hosts with issues, worst first.
 */
export function servicesSummary(assets: Asset[]): {
  total: number; hostCount: number; withIssues: number;
  kinds: { kind: string; total: number; withIssues: number }[];
  hosts: { host: string; severity: string; ports: number[]; critical: boolean }[];
} {
  const live = assets.filter((a) => a.is_live && a.ports.length > 0);
  const sev = (a: Asset): string => SEVS.find((s) => ((a.findings as Record<string, number>)[s] ?? 0) > 0) ?? "";
  const kinds = new Map<string, { total: number; withIssues: number }>();
  let total = 0, withIssues = 0;
  for (const a of live) {
    const bad = sev(a) !== "";
    for (const p of a.ports) {
      const k = serviceKind(p), e = kinds.get(k) ?? { total: 0, withIssues: 0 };
      e.total++; total++;
      if (bad) { e.withIssues++; withIssues++; }
      kinds.set(k, e);
    }
  }
  const hosts = live.filter((a) => sev(a) !== "")
    .map((a) => ({ host: a.host, severity: sev(a), ports: a.ports, critical: sev(a) === "critical" || sev(a) === "high" }))
    .sort((a, b) => SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity) || a.host.localeCompare(b.host));
  return {
    total, hostCount: live.length, withIssues,
    kinds: [...kinds.entries()].map(([kind, v]) => ({ kind, ...v })).sort((a, b) => b.total - a.total || a.kind.localeCompare(b.kind)),
    hosts,
  };
}

/** Open findings per severity word: the critical and high counts the dashboard leads with. */
export const openBySeverity = (fs: Finding[]): Record<string, number> => {
  const out: Record<string, number> = {};
  for (const f of openOnly(fs)) out[f.severity] = (out[f.severity] ?? 0) + 1;
  return out;
};

/** The history points as a line: x and y in a w×h box, open findings per scan, oldest first. Needs two points. */
export function openLine(history: ScanHistoryPoint[], w = 640, h = 160, pad = 24): { pts: { x: number; y: number; p: ScanHistoryPoint }[]; path: string } {
  if (history.length < 2) return { pts: [], path: "" };
  const lo = Math.min(...history.map((p) => p.open)), hi = Math.max(...history.map((p) => p.open)), span = Math.max(1, hi - lo);
  const pts = history.map((p, i) => ({ x: pad + (i * (w - 2 * pad)) / (history.length - 1), y: pad + ((hi - p.open) / span) * (h - 2 * pad), p }));
  return { pts, path: pts.map((q, i) => `${i ? "L" : "M"}${q.x.toFixed(1)} ${q.y.toFixed(1)}`).join(" ") };
}

/** What an Overview tile says changed since the previous scan; "" as the arrow means nothing did, or nothing to compare with. */
export interface TileChange { tone: "up" | "dn" | "muted"; arrow: string; text: string }

/** The Findings card's comparison (#477): the net change in low-and-above findings from the scan before the viewed one. */
export function findingsNetChange(series: { id: string; high_critical: number; medium: number; low: number }[] | null, scanId: string): TileChange {
  const i = series?.findIndex((s) => s.id === scanId) ?? -1;
  if (!series) return { tone: "muted", arrow: "", text: "" };     // still loading
  if (i < 1) return { tone: "muted", arrow: "", text: "no comparison available" };     // /series holds only the newest 12
  const total = (s: (typeof series)[number]) => s.high_critical + s.medium + s.low;
  const diff = total(series[i]) - total(series[i - 1]);
  if (diff === 0) return { tone: "muted", arrow: "", text: "no net change (excl. info) vs previous scan" };
  return { tone: diff > 0 ? "dn" : "up", arrow: diff > 0 ? "▲" : "▼", text: `net ${Math.abs(diff).toLocaleString()} ${diff > 0 ? "more" : "fewer"} (excl. info) vs previous scan` };
}

/** The Assets card's change in hosts in scope (#519). More hosts is neither good nor bad. */
export function hostsChange(cards: { key: string; value: number; previous: number | null }[]): TileChange | null {
  const c = cards.find((x) => x.key === "hosts_in_scope");
  if (!c || c.previous === null || c.value === c.previous) return null;
  const diff = c.value - c.previous;
  return { tone: "muted", arrow: diff > 0 ? "▲" : "▼", text: `${Math.abs(diff).toLocaleString()} ${diff > 0 ? "more" : "fewer"} than previous scan` };
}

/** The earlier scan's rating when it differs (#519). Never "better" or "worse": the overview doesn't say what the earlier scan
 *  checked, and a scan that checks less can only look better. */
export function earlierRating(rag: string, previous: { rag: string } | null): string | null {
  return previous && previous.rag !== rag && ["red", "amber", "green"].includes(previous.rag) ? `was ${previous.rag.toUpperCase()} in the previous scan` : null;
}

/** One line of the gained / lost chart. null: not known, which is not the same as none. `up` and `down` name the list each side opens. */
export interface ChangeRow { key: string; label: string; gained: number | null; lost: number | null; up: string; down: string; words: [string, string]; note?: string; tone?: "risk" }
/** The list on the Change page a summary line is about, by the words the server starts it with (`_changes`); undefined where it has none here.
 *  A line in words this doesn't know stays plain text. */
export function headlineList(line: string, c: Changes): string | undefined {
  const f = c.findings, has = (x?: unknown[]) => !!x?.length;
  const pick = (...of: [string, boolean][]) => of.find(([, there]) => there)?.[0];
  if (/^\d+ new findings? \(/.test(line)) return pick(["new", !!f?.new.some((x) => !x.regression)], ["back", has(f?.new)], ["resolved", has(f?.resolved)]);
  if (/regressions?: resolved before/.test(line)) return pick(["back", !!f?.new.some((x) => x.regression)]);
  if (/^\d+ earlier findings? w/.test(line)) return pick(["not_checked", has(f?.not_checked)]);
  if (/^\d+ findings? (was|were) seen before/.test(line)) return pick(["before", has(f?.seen_before)]);
  if (/^\d+ earlier ports? w/.test(line)) return pick(["ports-left", has(c.ports?.not_checked)]);
  if (/^\d+ hosts? appeared/.test(line)) return pick(["hosts-up", has(c.hosts?.added)], ["hosts-down", has(c.hosts?.removed)]);
  if (/^\d+ (hosts? changed CNAME|DNS record change)/.test(line)) return pick(["dns", has(c.dns)]);
  if (/^\d+ new public IP/.test(line)) return pick(["ips-up", has(c.ips?.added)], ["ips-down", has(c.ips?.removed)]);
  if (/^\d+ new certificates? issued/.test(line)) return pick(["certs", has(c.certs)]);
  if (/^\d+ ports? newly open/.test(line)) return pick(["ports-up", has(c.ports?.opened)], ["ports-down", has(c.ports?.closed)]);
  if (/^\d+ of the resolved findings still/.test(line)) return pick(["resolved", has(f?.resolved)]);
}

export function changeRows(c: Changes): ChangeRow[] {
  const f = c.findings, left = f?.not_checked?.length, back = f?.new.filter((x) => x.regression).length ?? 0;
  const ports = c.ports?.not_checked?.length;
  const n = (xs: unknown[] | undefined) => xs?.length ?? null;
  const lost = (gone: number | null, unchecked: number | undefined) => (!gone && unchecked !== 0 ? null : gone);   // none gone, but some not looked for
  const row = (key: string, label: string, d: { added: unknown[]; removed: unknown[] } | undefined): ChangeRow =>
    ({ key, label, gained: n(d?.added), lost: n(d?.removed), up: `${key}-up`, down: `${key}-down`, words: ["new", "gone"] });
  return [
    row("live", "Live hosts", c.live),
    row("hosts", "All hosts", c.hosts),
    row("ips", "Public IPs", c.ips),
    { key: "ports", label: "Open ports", gained: n(c.ports?.opened), lost: lost(n(c.ports?.closed), ports), up: "ports-up", down: "ports-down", words: ["opened", "closed"], tone: "risk",
      ...(ports ? { note: `${ports} not checked` } : {}) },
    { key: "findings", label: "Findings", gained: n(f?.new), lost: lost(n(f?.resolved), left), up: back ? "back" : "new", down: "resolved", words: ["new", "resolved"], tone: "risk",
      note: [back ? `${back} came back` : "", left === undefined ? "not-checked count unknown" : left ? `${left} not checked` : ""].filter(Boolean).join(" · ") || undefined },
    { key: "dns", label: "DNS records", gained: c.dns ? c.dns.filter((d) => d.change === "added").length : null, lost: c.dns ? c.dns.filter((d) => d.change === "removed").length : null,
      up: "dns", down: "dns", words: ["added", "removed"] },
  ];
}
