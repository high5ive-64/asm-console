// The ordering rule of the Work queue: which view each finding belongs to, and its place in it. Pure: no fetching, no React.
// It never hides an emergency: anything missing, unknown or contradictory sends a finding to the more visible view.
// It adds no score and no clock. Urgent (isUrgent) is any one of the server's `top_priority`, `kev`, `severity` and `risk_band`: an open database is
// high severity in a medium band. Late is the host priority clock: `work.sla` per host, and the finding's own `overdue`, taken from the same clock.
// Meant, not mistakes:
// - An emergency this scan didn't check is in two views, Not checked and Needs you. Everything else is in exactly one.
// - Work that can wait never enters Needs you: late with its owner it stays in With owners, and back after a fix it goes to Plan.
// - A regression is never With owners, even with a new ticket: the server keeps the flag while it is open, and nothing says which came first.
// - Owners, tickets and `on_ticket` belong to the host and carry over to later scans, so an urgent finding newer than the handover is nobody's yet.
//   The handover is `ticket_at`, when the ticket was linked. The finding must have been there, on that host, urgent and not dismissed by then.
//   shortcut: a finding urgent by its risk band alone has no `urgent_since`, so it never counts as handed over. Store the band per scan to tell.
import type { Finding, TriageHost } from "./api";
import { openHostsOf, SEVS } from "./transforms";

export type QueueHost = Pick<TriageHost, "host" | "decision" | "owner" | "team" | "ticket" | "ticket_state" | "ticket_at" | "work">;
/** An earlier finding this scan didn't look for (`/changes`, findings.not_checked), so neither open nor fixed. */
export interface NotChecked { area: string; severity: string; title: string; host: string | null; tool: string; reason?: string; why?: string; top_priority?: boolean; last_seen?: string; finding_id?: number; scan_id?: string }
/** `reason` says why it is where it is: "Late by 3 days", "Known to be exploited". A Finding (it has an `id`) also carries `risk_band` and
 *  `kev`, to show beside it; a NotChecked has only its `severity`. */
export type Placed =
  | { view: "needs" | "plan" | "owners" | "fix" | "dismissed"; item: Finding; reason: string }
  | { view: "not_checked" | "needs"; item: NotChecked; reason: string };
export type QueueView = Placed["view"];
/** What the order goes by, most important first: risk band, kind of reason, days late, risk score. The title, host and id settle a tie. */
type Ranked = { placed: Placed; by: number[] };

const DAY = 864e5;
const CALM = ["medium", "low", "info"];
/** 0 for critical. A band we don't know sits with high. */
const bandRank = (band: string | null | undefined): number => { const i = SEVS.indexOf(band ?? ""); return i < 0 ? 1 : i; };

/** Days past the due date at `now`, 0 when in time. The server's own "overdue" counts even if the numbers are missing (NaN). */
function daysLate(f: Pick<Finding, "overdue" | "age_days" | "sla_days">, hosts: (QueueHost | undefined)[], now: Date): number {
  const days = hosts.flatMap((h) => {
    const s = h?.work?.sla;
    return s ? [-s.left_days, Math.floor((+now - Date.parse(s.due)) / DAY)] : [];
  });
  if (f.overdue) days.push((f.age_days ?? NaN) - (f.sla_days ?? NaN));
  const late = Math.max(0, ...days.filter((d) => d > 0));
  return late || (f.overdue || hosts.some((h) => h?.work?.sla?.overdue) ? NaN : 0);
}

/** One rule for open and unchecked findings. Only values known to be calm make one that can wait. */
const isUrgent = (f: Partial<Pick<Finding, "top_priority" | "kev" | "severity" | "risk_band">>): boolean =>
  f.top_priority !== false || !!f.kev || !CALM.includes(f.severity ?? "") || !CALM.includes(f.risk_band ?? "");

const word = (s: string): string => s[0].toUpperCase() + s.slice(1);
const lateText = (days: number): string => (days ? `Late by ${days} day${days === 1 ? "" : "s"}` : "Late");

/** Someone is on it: a named owner with a ticket not known to be closed (any typed text counts as one), and a clock that would say if it were late. */
const isHeld = (h: QueueHost | undefined): boolean =>
  h?.work?.stage === "waiting" && !!(h.owner || h.team) && !!h.ticket && h.ticket_state !== "closed" && h.work.outcome !== "reopened" && !!h.work.sla;

/** How the finding stood when the host was handed over: null when a date is missing. The host's own oldest finding can only make it newer. */
function atHandover(f: Finding, h: QueueHost | undefined): "held" | "new" | "unsure" | null {
  const handover = Date.parse(h?.ticket_at ?? ""), urgent = Date.parse(f.urgent_since ?? "");
  const seen = Math.max(...[f.first_seen, f.hosts_first_seen?.[h?.host as string], h?.work?.first_seen].map((d) => Date.parse(d ?? "")));
  return seen > handover ? "new" : urgent > handover ? "unsure" : seen <= handover && urgent <= handover ? "held" : null;
}

function place(f: Finding, byHost: ReadonlyMap<string, QueueHost>, now: Date): Ranked {
  const score = [bandRank(f.risk_band), 0, 0, -(f.risk ?? 0)];
  const fix = (reason: string): Ranked => ({ placed: { view: "fix", item: f, reason }, by: score });
  if (f.status === "resolved") return fix(`${f.fixed_by === "ticket" ? "Ticket closed" : "Marked resolved"}: check the fix`);
  if (f.status === "false_positive") return { placed: { view: "dismissed", item: f, reason: "Marked as a false positive" }, by: score };

  // the worst host decides: ones already fixed or marked not ours have no say
  const open = openHostsOf(f), ours = open.filter((h) => byHost.get(h)?.decision !== "not_ours");
  if (open.length && !ours.length) return f.hosts_resolved?.length ? fix("Marked fixed on some hosts, the rest aren't yours") : { placed: { view: "dismissed", item: f, reason: "Host marked as not ours" }, by: score };
  const hosts = ours.map((h) => byHost.get(h));

  const urgent = isUrgent(f), calmBand = CALM.includes(f.risk_band ?? "");
  const late = daysLate(f, hosts, now), reopened = hosts.some((h) => h?.work?.outcome === "reopened");
  const held = hosts.length > 0 && hosts.every(isHeld) && f.on_ticket !== false && !f.regression;
  const view = held && !(urgent && (late !== 0 || hosts.some((h) => atHandover(f, h) !== "held"))) ? "owners" : urgent ? "needs" : "plan";
  const missed = (how: "new" | "unsure") => (held && view === "needs" ? hosts.find((h) => atHandover(f, h) === how) : undefined);
  const newOn = missed("new"), unsureOn = missed("unsure");
  const given = (h: QueueHost) => `${h.owner || h.team} was given`, where = (h: QueueHost) => (hosts.length === 1 ? "this host" : h.host);

  const names = [...new Set(hosts.map((h) => h?.owner || h?.team))];
  const [rank, reason] =
    late !== 0 ? [0, lateText(late)]
    : f.regression ? [1, "Came back after being marked fixed"]
    : reopened ? [1, "Its host's ticket was closed, but problems remain"]
    : newOn ? [1, `New since ${given(newOn)} ${where(newOn)}`]
    : unsureOn ? [1, `May not be part of what ${given(unsureOn)} for ${where(unsureOn)}`]
    : view === "owners" ? [4, names.length === 1 ? `With ${names[0]}` : `With ${names.length} owners`]
    : f.kev ? [2, "Known to be exploited"]
    : f.exploit === "act_now" ? [3, "Likely to be exploited"]
    : urgent && calmBand && f.top_priority !== true ? [4, SEVS.includes(f.severity) && !CALM.includes(f.severity) ? `${word(f.severity)} severity` : "Priority not known"]
    : urgent && calmBand ? [4, "Top priority"]
    : [4, SEVS.includes(f.risk_band ?? "") ? `${word(f.risk_band!)} risk` : "Not scored"];
  const band = urgent ? Math.min(bandRank(f.risk_band), 1) : bandRank(f.risk_band);
  return { placed: { view, item: f, reason }, by: [band, rank, -late || 0, -(f.risk ?? 0)] };
}

/** In Not checked, and in Needs you too when it is urgent: nothing shows it is gone. A row has no `kev` or band, so its severity stands in, and also
 *  settles it when `top_priority` is missing.
 *  `/changes` names one host, so that host's owner, ticket or "not ours" can't settle it; only its clock is used. */
function placeNotChecked(n: NotChecked, byHost: ReadonlyMap<string, QueueHost>, now: Date): Ranked[] {
  const band = bandRank(n.severity);
  const out: Ranked[] = [{ placed: { view: "not_checked", item: n, reason: n.why || "Not checked in this scan" }, by: [band, 0, 0, 0] }];
  if (isUrgent({ top_priority: n.top_priority === true, severity: n.severity, risk_band: n.severity })) {
    const late = daysLate({}, [byHost.get(n.host ?? "")], now);
    const reason = `Not checked this time: may still be there${late !== 0 ? ` (${lateText(late).toLowerCase()})` : ""}`;
    out.push({ placed: { view: "needs", item: n, reason }, by: [Math.min(band, 1), late !== 0 ? 0 : 4, -late || 0, 0] });
  }
  return out;
}

/** Each finding in exactly one view, in order. A finding, not an issue, is the unit: one issue can hold a dismissed finding and an open one.
 *  `hosts` is the `/triage` list; a host it doesn't have counts as nobody's. */
export function workQueue(findings: Finding[], hosts: QueueHost[], now: Date, notChecked?: NotChecked[] | null): Record<QueueView, Placed[]> {
  const byHost = new Map(hosts.map((h) => [h.host, h]));
  const ranked = [
    ...findings.map((f) => place(f, byHost, now)),
    ...(notChecked ?? []).flatMap((n) => placeNotChecked(n, byHost, now)),
  ];
  const last = ({ item }: Placed) => `${item.title}|${item.host}|${"id" in item ? String(item.id).padStart(12, "0") : `${item.area}|${item.tool}`}`;
  ranked.sort((a, b) => {
    const i = a.by.findIndex((n, k) => n !== b.by[k]);
    if (i >= 0) return a.by[i] - b.by[i];
    const x = last(a.placed), y = last(b.placed);
    return x < y ? -1 : x > y ? 1 : 0;
  });
  const out: Record<QueueView, Placed[]> = { needs: [], plan: [], owners: [], fix: [], not_checked: [], dismissed: [] };
  for (const { placed } of ranked) out[placed.view].push(placed);
  return out;
}
