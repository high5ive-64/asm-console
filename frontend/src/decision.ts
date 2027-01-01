// The rules of the decision panel (pages/results/DecisionPanel.tsx): what a choice covers, what it will do, what to suggest and what Undo
// can put back. Pure: no fetching, no React. Each sentence states what the server does: findings_patch in api_results.py, stamp_first_seen and
// _needs_new_check in scan_view/age.py, clock_since in scan_view/work.py. Change one of those and check these.
import type { Finding } from "./api";
import { hostsOf, openHostsOf } from "./transforms";
import { QueueHost, workQueue } from "./workQueue";

export type Choice = "real" | "fp" | "host" | "send" | "reopen";
type Status = Finding["status"];
type Hosts = ReadonlyMap<string, QueueHost>;
/** A finding's decision right after one made here. `status_at` is the server's time of it, left out when it couldn't be read back. */
export type After = Pick<Finding, "status" | "status_reason" | "note" | "hosts_resolved"> & { status_at?: string | null };
/** The last decision made here, for Undo: `items` are the findings that can be put back, as they were and as this left them. */
export interface Decided { text: string; items: { before: Finding; after: After }[] }

const closed = (f: Finding) => f.status === "false_positive" || f.status === "resolved";
const isTop = (f: Finding) => f.top_priority !== false;
const everyHostFixed = (f: Finding) => hostsOf(f).length > 0 && hostsOf(f).every((h) => f.hosts_resolved?.includes(h));

/** A top-priority finding is never decided with others. `always`: nor from a list's selection, where it may be the only one left. */
export function leaveOut(findings: Finding[], always = false): { items: Finding[]; held: Finding[] } {
  return always || findings.length > 1 ? { items: findings.filter((f) => !isTop(f)), held: findings.filter(isTop) } : { items: findings, held: [] };
}

/** The ones a new status is news to. */
export function changing(items: Finding[], to: Status): Finding[] {
  const other = items.filter((f) => f.status !== to);
  return other.length ? other : items;
}

export function choicesFor(items: Finding[]): Choice[] {
  const some = (test: (f: Finding) => boolean) => items.some(test);
  return [
    ...(some((f) => f.status !== "verified") ? ["real" as const] : []),
    ...(some((f) => f.status !== "false_positive") ? ["fp" as const] : []),
    ...(some((f) => !closed(f)) ? ["host" as const, "send" as const] : []),
    ...(items.length && items.every((f) => f.status === "verified" || f.status === "false_positive") ? ["reopen" as const] : []),
  ];
}

/** The findings still open on `host`: how many, and the titles of the top-priority ones. */
export function coverOf(findings: Finding[], host: string): { open: number; top: string[] } {
  const on = findings.filter((f) => !closed(f) && hostsOf(f).includes(host) && !f.hosts_resolved?.includes(host));
  return { open: on.length, top: on.filter(isTop).map((f) => f.title) };
}

/** Whether its owner has it now, and would not once its status changes: `urgent_since` starts again at that moment (age.urgent_since). */
export function bounces(f: Finding, hosts: Hosts, now: Date): boolean {
  const list = [...hosts.values()];
  return workQueue([f], list, now).owners.length > 0 && workQueue([{ ...f, urgent_since: f.urgent_since && now.toISOString() }], list, now).needs.length > 0;
}

/** What setting `to` will do, a sentence each. Not the dismissal form's own two: it says those itself. */
export function effectOf(to: "verified" | "false_positive" | "observation", findings: Finding[], hosts: Hosts, now: Date): string[] {
  const items = changing(findings, to), one = items.length === 1, it = one ? "It" : "They", s = (w: string) => (one ? `${w}s` : w);
  const some = (test: (f: Finding) => boolean) => items.some(test);
  const out: string[] = [];
  if (to !== "false_positive") {
    if (to === "observation") out.push(`${it} ${s("go")} back to not checked by a person.`);
    if (some((f) => f.status === "resolved")) {
      const n = one ? hostsOf(items[0]).length : 0;
      out.push(n > 1 ? `It opens again on all ${n} hosts.` : one ? "It opens again." : "Fixed ones open again on every host.");
    } else if (some((f) => f.status === "false_positive")) {
      out.push(`${it} ${s("count")} as open again, in the totals and the rating. The dismissal reason is removed, and any note stays.`);
    } else out.push(`${it} ${s("stay")} open, and the risk score and due date don't change.`);
  }
  if (to === "verified") {
    out.push(`Later scans that find ${one ? "it" : "them"} again keep ${one ? "it" : "them"} marked real${
      some((f) => f.source_tool === "intel-cve") ? ", until one reads a different version of the software, names another CVE or finds it at an added address. Then it opens again for a new check."
      : some((f) => !!f.cves?.length) ? ", until one names another CVE for it." : "."}`);
  }
  const back = some((f) => bounces(f, hosts, now));
  if (back && to !== "false_positive") out.push("Its owner has it now. A change of status after the ticket was opened means it comes back to Needs you, and Undo doesn't move it back.");
  const lost = items.filter((f) => !canRestore(f));
  if (to === "false_positive" && lost.length < items.length) {
    out.push(`Undo puts back the status, reason and note, but a due date may be worked out again.${back ? " If you undo this, it comes back to Needs you." : ""}`);
  }
  if (some((f) => f.status === "resolved" && (f.resolved_by === "ticket" || Object.values(f.hosts_resolved_by ?? {}).includes("ticket")))) {
    out.push("A closed ticket marked it fixed. That link goes: reopening the ticket will no longer change this finding's status.");
  }
  if (lost.length) out.push(noUndo(lost.length, items.length));
  return out;
}

export const noUndo = (lost: number, of: number): string => (of === 1 ? "This can't be undone here." : `${lost === of ? "These" : `${lost} of these ${of}`} can't be undone here.`);

/** The one next step the evidence supports, or none, and why. False positive and Not ours are never suggested: the scan can't tell. */
export function nextStep(items: Finding[], hosts: Hosts): { choice: "real" | "send" | null; text: string } {
  const steps = items.map((f) => stepFor(f, hosts));
  return steps.every((s) => s.choice === steps[0].choice && (items.length === 1 || s.choice)) ? steps[0] : { choice: null, text: "Check each one, then decide." };
}

function stepFor(f: Finding, hosts: Hosts): { choice: "real" | "send" | null; text: string } {
  const none = (text: string) => ({ choice: null, text });
  if (f.status === "false_positive") return none("Dismissed, so it is out of the queue.");
  if (f.status === "resolved") return none("Marked fixed. That isn't proof, so check it.");
  const open = openHostsOf(f), on = open.flatMap((h) => hosts.get(h) ?? []).filter((h) => h.decision !== "not_ours");
  if (open.length && open.every((h) => hosts.get(h)?.decision === "not_ours")) return none("Its host is marked as not ours, so it is out of the queue.");
  const who = (h: QueueHost) => h.owner || h.team, at = (stage: string) => on.find((h) => h.work?.stage === stage);
  if (on.length && on.every((h) => h.work?.stage === "waiting" && h.ticket_state !== "closed")) {
    const names = new Set(on.map(who));
    return none(names.size === 1 ? `It is with ${who(on[0])}.` : `It is with ${names.size} owners.`);
  }
  if (f.status === "observation") {
    if (f.version_confidence === "confirmed") return { choice: "real", text: "The scan confirmed it, and nobody has decided yet." };
    return none(f.version_confidence === "probable" ? "Not proven yet: the scan worked out a version but didn't confirm it. Check it, then decide."
      : f.version_confidence === "unconfirmed" ? "Not proven yet: the scan saw the product, not its version. Check it, then decide."
      : "Nobody has checked it yet. Look at the evidence, then decide.");
  }
  const ready = at("escalate"), unknown = at("identify"), ownerless = at("owner");
  if (ready) return { choice: "send", text: `It is real, ${who(ready)} owns ${ready.host}, and there is no ticket yet.` };
  if (unknown) return none(`It is real. Next, say whose ${unknown.host} is.`);
  if (ownerless) return none(`It is real. Next, name an owner for ${ownerless.host}.`);
  return none(at("waiting") ? "It is real. Its ticket is closed, but it is still open here." : "It is real.");
}

/** Whether the server would take the earlier decision back exactly. It keeps no earlier ticket link or fixed hosts, and refuses a dismissal
 *  with no reason, or with no note where one is needed (findings.dismissal_refusal). */
export function canRestore(f: Finding): boolean {
  if (f.status === "resolved") return false;
  if (f.status !== "false_positive") return true;
  return !!f.status_reason && !everyHostFixed(f) && (!!f.note || !(isTop(f) || f.status_reason === "other"));
}

/** The requests that put these back: one for each distinct status, reason and note. An empty note clears it. */
export function restoreBatches(before: Finding[]): { ids: number[]; status: Status; reason?: string; note: string }[] {
  const out = new Map<string, { ids: number[]; status: Status; reason?: string; note: string }>();
  for (const f of before) {
    const body = { status: f.status, ...(f.status === "false_positive" ? { reason: f.status_reason! } : {}), note: f.note ?? "" };
    const key = JSON.stringify(body), same = out.get(key);
    if (same) same.ids.push(f.id);
    else out.set(key, { ids: [f.id], ...body });
  }
  return [...out.values()];
}

/** How the finding should read once `to` is saved. */
export const expected = (f: Finding, to: Status, change: { reason?: string; note?: string }): After =>
  ({ status: to, status_reason: change.reason ?? null, note: change.note ?? f.note, hosts_resolved: f.hosts_resolved });

/** Whether nobody has touched it since: the same decision, and the same moment of it. */
export function matchesAfter(now: Finding | undefined, a: After): boolean {
  return !!now && sameDecision(now, a) && (a.status_at === undefined || now.status_at === a.status_at);
}

export function sameDecision(a: After, b: After): boolean {
  const key = (x: After) => JSON.stringify([x.status, x.status_reason ?? null, x.note || null, [...(x.hosts_resolved ?? [])].sort()]);
  return key(a) === key(b);
}
