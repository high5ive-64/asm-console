// Pure display transforms over what the server sends: no fetching, no React. The server owns every derived
// fact (issues, tags, counts); these only shape it for drawing.
import type { Finding, Issue } from "./api";

export const SEVS = ["critical", "high", "medium", "low", "info"];
const SEV_BOOST: Record<string, number> = { critical: 100, high: 40, medium: 12, low: 3, info: 1 };

/** The finding's CVE when it is about exactly one. */
export const cveOf = (f: Finding): string | null => (f.cves?.length === 1 ? f.cves[0] : null);
/** Every affected host (older payloads only carry `host`). */
export const hostsOf = (f: Finding): string[] => f.hosts ?? (f.host ? [f.host] : []);
export const fmtHosts = (hs: string[]): string => (hs.length <= 3 ? hs.join(", ") : `${hs.slice(0, 3).join(", ")} +${hs.length - 3}`);

/** Treemap weight: severity first, then (logarithmically) how many hosts it touches. */
export function issueWeight(i: { severity: string; count: number }): number {
  return (SEV_BOOST[i.severity] ?? 1) * (1 + Math.log2(1 + i.count));
}

// a server issue as a treemap tile; `value` is filled in by rankIssues
export type Tile = { title: string; severity: string; area: string; fid: number; count: number; value: number; more?: boolean };

export const tilesOf = (issues: Issue[]): Tile[] =>
  issues.map((i) => ({ title: i.title, severity: i.severity, area: i.area, fid: i.fid, count: i.count, value: 0 }));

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
