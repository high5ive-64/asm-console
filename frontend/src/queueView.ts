// What the new findings list (pages/results/WorkQueue.tsx) shows around the order workQueue() gives. Pure: no fetching, no React.
// It filters and groups that order and never changes it: no rule, score or sort of its own belongs here.
import type { Changes, Overview, WorkFix } from "./api";
import { unseen } from "./briefing";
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

/** The hosts a row is about: open and ours. When none is, the fixed ones, which are what is left to check; failing those, all of them. */
export function rowHosts({ item }: Placed, hosts: Hosts): string[] {
  if (!("id" in item)) return item.host ? [item.host] : [];
  const open = openHostsOf(item), ours = (names: string[]) => names.filter((h) => hosts.get(h)?.decision !== "not_ours");
  const fixed = item.hosts_resolved ?? [];
  return [ours(open), ours(fixed), fixed].find((names) => names.length) ?? open;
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

/** Every group with its first row, so none is hidden, then the rows after those up to `n`; `total` still counts them all. */
export function capGroups(groups: RowGroup[], n: number): RowGroup[] {
  let left = n - 1;   // ungrouped, the one first row is part of `n`
  return groups.map((g) => {
    const rows = g.rows.slice(0, 1 + left);
    left -= rows.length - 1;
    return { ...g, rows };
  });
}

export interface Line { key: string; p: Placed }
/** Each group's rows with a name that stays theirs when the list is read again, so a row can be found wherever it went. */
export function nameRows(groups: RowGroup[]): Line[][] {
  return groups.map((g) => {
    const seen = new Map<string, number>();
    return g.rows.map((p) => {
      const key = `${g.name ?? ""}|${"id" in p.item ? p.item.id : `old|${[p.item.area, p.item.tool, p.item.host ?? "", p.item.title].join("|")}`}`, n = seen.get(key) ?? 0;
      seen.set(key, n + 1);
      return { key: n ? `${key}|${n}` : key, p };
    });
  });
}

/** The nearest row after (1) or before (-1) `key` in `order` that is still listed. `order` is the list as it was when `key` was last in it. */
export function beside(order: string[], key: string, by: 1 | -1, listed: (key: string) => boolean): string | undefined {
  for (let i = order.indexOf(key) + by; i >= 0 && i < order.length; i += by) if (listed(order[i])) return order[i];
}

/** The findings a list sends as previous and next: `n` of them around the one that was opened, so the address stays short. */
export function around(ids: number[], id: number, n = 200): number[] {
  const from = Math.max(0, Math.min(ids.indexOf(id) - n / 2, ids.length - n));
  return ids.slice(from, from + n);
}

/** What this scan can't vouch for, one line each, naming what the briefing only counts. Ask gap() whether there is anything: this is its wording. */
export function notLookedAt(o: Overview, changes: Changes | undefined, reg: StageRegistry | null): string[] {
  // a "?" line that links to the coverage card is a count of what is named below
  const said = unseen(o, changes).filter((l) => l.mark === "?" && !l.parts.some((p) => typeof p !== "string" && p.to === "coverage"))
    .map((l) => l.parts.map((p) => (typeof p === "string" ? p : p.text)).join(""));
  const line = (label: string, names: string[]) => (names.length ? [`${label}: ${names.join(", ")}`] : []);
  const off = o.didnt_run ?? [];
  // a source whose check never ran is one of those checks; with no list of them, the source is all there is to go on
  const silent = (o.sources ?? []).filter((s) => !s.ok && !(off.length && /^(turned off|not part|skipped)/.test(s.why ?? "")));
  return [
    ...said,
    ...line("Failed", (o.failed_stages ?? []).map((k) => reg?.stages.find((s) => s.key === k)?.title ?? k.replace(/_/g, " "))),
    ...[...new Set(off.map((x) => x.why))].flatMap((why) => line(`Not run (${why})`, off.filter((x) => x.why === why).map((x) => x.title))),
    ...line("No answer", silent.map((s) => (s.why ? `${s.name} (${s.why})` : s.name))),
    ...line("Not collected", o.not_collected ?? []),
  ];
}
