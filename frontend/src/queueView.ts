// What the new findings list (pages/results/WorkQueue.tsx) shows around the order workQueue() gives. Pure: no fetching, no React.
// It filters and groups that order and never changes it: no rule, score or sort of its own belongs here.
import type { Overview, WorkFix } from "./api";
import type { StageRegistry } from "./stages";
import { hostsOf, openHostsOf } from "./transforms";
import type { Placed, QueueHost, QueueView } from "./workQueue";

/** The views, in the order of their buttons: Plan sits beside Needs you, so what can wait isn't missed. */
export const VIEWS: { id: QueueView; label: string; about: string }[] = [
  { id: "needs", label: "Needs you", about: "What can't wait, most urgent first. The rest is under Plan." },
  { id: "plan", label: "Plan", about: "Open, but not urgent. Send these with normal work." },
  { id: "owners", label: "With owners", about: "Each has an owner and a ticket. An urgent one moves to Needs you if it gets late." },
  { id: "fix", label: "Check the fix", about: "Marked fixed, by a person or by a closed ticket. That isn't proof: check it." },
  { id: "not_checked", label: "Not checked", about: "Neither fixed nor clean. An earlier scan found these, and this one didn't look for them." },
  { id: "dismissed", label: "Dismissed", about: "False positives, and findings on hosts marked as not ours." },
];

/** `/triage` rows by host. */
type Hosts = ReadonlyMap<string, QueueHost>;

/** The view a link opens. Every link the old list understands has no `view`: it opens "all", today's list, with its own filters. */
export const viewOf = (filter: Record<string, string | boolean>): QueueView | "all" =>
  VIEWS.find((v) => v.id === filter.view)?.id ?? (Object.keys(filter).length ? "all" : "needs");

/** `severity` is a list such as "critical,high"; `q` is part of a title, host or CVE. */
export function matches({ item }: Placed, severity: string, q: string): boolean {
  const ql = q.trim().toLowerCase();
  const text = "id" in item ? [item.title, ...hostsOf(item), ...(item.cves ?? [])] : [item.title, item.host ?? ""];
  return (!severity || severity.split(",").includes(item.severity)) && (!ql || text.some((t) => t.toLowerCase().includes(ql)));
}

/** The hosts a row is about: still open and ours, or all of them when none is. */
export function rowHosts({ item }: Placed, hosts: Hosts): string[] {
  if (!("id" in item)) return item.host ? [item.host] : [];
  const open = openHostsOf(item), ours = open.filter((h) => hosts.get(h)?.decision !== "not_ours");
  return ours.length ? ours : open;
}

const ownerOf = (h: QueueHost | undefined): string | undefined => h?.owner || h?.team || undefined;

/** Who has these hosts, and how many of them nobody has. */
export function ownersOf(names: string[], hosts: Hosts): { names: string[]; none: number } {
  const owners = names.map((h) => ownerOf(hosts.get(h)));
  return { names: [...new Set(owners.filter((o) => o !== undefined))], none: owners.filter((o) => o === undefined).length };
}

export const GROUPS = [["", "No grouping"], ["fix", "Group by fix"], ["host", "Group by host"], ["owner", "Group by owner"]] as const;
export interface RowGroup { name: string | null; rows: Placed[]; total: number }

/** The rows under each fix, host or owner, groups in the order of their first row. A finding on several is under each of them.
 *  `fixes` is the server's own grouping (`/triage`), which covers open findings on hosts in scope. */
export function groupRows(list: Placed[], by: string, hosts: Hosts, fixes: WorkFix[]): RowGroup[] {
  const fixOf = new Map(fixes.flatMap((x) => x.hosts.flatMap((h) => x.titles.map((t) => [`${h.host}|${t}`, x.fix] as const))));
  const keys = (p: Placed): (string | null)[] => {
    const on = rowHosts(p, hosts), or = (names: (string | undefined)[], none: string) => (names.length ? names.map((n) => n ?? none) : [none]);
    if (by === "host") return or(on, "No host");
    if (by === "owner") return or(on.map((h) => ownerOf(hosts.get(h))), "No owner");
    if (by === "fix") return or(on.map((h) => ("id" in p.item ? fixOf.get(`${h}|${p.item.group}`) : undefined)), "No fix listed");
    return [null];
  };
  const out = new Map<string | null, Placed[]>();
  for (const p of list) for (const k of new Set(keys(p))) {
    const rows = out.get(k);
    if (rows) rows.push(p);
    else out.set(k, [p]);
  }
  return [...out].map(([name, rows]) => ({ name, rows, total: rows.length }));
}

/** The first `n` rows across the groups; `total` still counts them all. */
export function capGroups(groups: RowGroup[], n: number): RowGroup[] {
  const out: RowGroup[] = [];
  for (const g of groups) {
    if (n <= 0) break;
    out.push({ ...g, rows: g.rows.slice(0, n) });
    n -= g.rows.length;
  }
  return out;
}

const ENDED: Partial<Record<string, string>> = {
  completed_with_errors: "The scan finished with errors", running: "The scan is still running", cancelled: "The scan was cancelled",
  interrupted: "The scan was interrupted", failed: "The scan failed",
};
/** `why_missing`'s words for a source someone chose not to run. */
const LEFT_OUT = ["turned off for this scan", "not part of this scan"];

/** What this scan can't vouch for, one line each; empty only when nothing reports a gap. `chosen` is the scan's own list of stages. */
export function notLookedAt(o: Overview, chosen: unknown, reg: StageRegistry | null): string[] {
  const missing = (o.sources ?? []).filter((s) => !s.ok), out = (s: { why?: string | null }) => LEFT_OUT.includes(s.why ?? "");
  const broke = missing.filter((s) => !out(s)).map((s) => (s.why ? `${s.name} (${s.why})` : s.name));
  const left = reg && Array.isArray(chosen)
    ? reg.stages.filter((s) => s.key !== "consolidate" && !chosen.includes(s.key)).map((s) => s.title)
    : missing.filter(out).map((s) => s.name);
  const failed = (o.failed_stages ?? []).map((k) => reg?.stages.find((s) => s.key === k)?.title ?? k.replace(/_/g, " "));
  const line = (label: string, names: string[]) => (names.length ? [`${label}: ${names.join(", ")}`] : []);
  return [
    ...(o.status === "completed" ? [] : [ENDED[o.status] ?? `The scan is ${o.status.replace(/_/g, " ")}`]),
    ...line("Failed", failed), ...line("Didn't run or finish", broke), ...line("Not run in this scan", left), ...line("Not collected", o.not_collected),
  ];
}
