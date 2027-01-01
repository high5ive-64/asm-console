// What each answer in the host window (pages/results/HostWindow.tsx) will do, in words, before it is saved. Pure: no fetching, no React.
// Each sentence states what the server does with the answer: stage_of, priority_of and owner_actions in scan_view/work.py, host_work in
// scan_view/serialise.py, unknown_hosts in scan_view/model.py, remediation in tickets/draft.py and the scores in risk.py.
// Change one of those and check these: host-window.e2e.ts compares each answer with the server.
import type { Finding } from "./api";
import { hostsOf } from "./transforms";

export interface HostFacts { host: string; inCmdb: boolean; /** `work.why`: what the priority is based on. */ why: string[]; /** `work.stage`: "closed" for a host marked not ours. */ stage?: string }

/** The findings still open on `host`: how many, and the titles of the top-priority ones. */
export function coveredBy(findings: Finding[], host: string): { open: number; top: string[] } {
  const on = findings.filter((f) => f.status !== "resolved" && f.status !== "false_positive" && hostsOf(f).includes(host) && !f.hosts_resolved?.includes(host));
  return { open: on.length, top: on.filter((f) => f.top_priority !== false).map((f) => f.title) };
}

/** `open` is the host's open findings, null when they couldn't be loaded. `decision` is "" for no answer. */
export function decisionEffect(decision: string, h: HostFacts, open: number | null): string {
  const known = h.inCmdb ? "" : " It doesn't count as an unknown host.";
  // priority_of keeps an unidentified host at P3 or higher, and says so in `why`
  const drop = h.why.some((w) => w.startsWith("not identified yet")) ? " Its priority can drop to P4: until now it was held at P3 for not being identified." : "";
  const stay = open === null ? "Its open findings stay open and still count" : open === 0 ? "It has no open findings now. Any found later still count"
    : open === 1 ? "Its 1 open finding stays open and still counts" : `Its ${open} open findings stay open and still count`;
  if (h.stage === "closed" && decision !== "not_ours") {
    const due = open === 0 ? "." : open === null ? ". If it has open findings, its due date is worked out again from the oldest one." : ", with a due date worked out again from its oldest open finding.";
    return `It goes back into the work queue${due} ${decisionEffect(decision, { ...h, stage: undefined }, open)}`;
  }
  switch (decision) {
    case "not_ours":
      return `${stay} in the totals and the rating, but the host leaves the work queue: no priority and no due date.${open === 0 ? "" : " In the new Findings list, one still open on another host of yours stays in the queue. Of the rest, those already marked fixed on another host go to Check the fix, and the others to Dismissed."}${known} This doesn't stop scans of the host.`;
    case "should_not_exist":
      return `Its brief and a new ticket ask the owner to decommission it and remove its DNS record${open === 0 ? "" : ", instead of listing every fix, and to replace any password or key it exposed: taking it down doesn't undo a copy"}.${known}${drop}`;
    case "third_party_ours":
      return `Its findings stay in your queue, for you to follow up with the vendor.${known}${drop}`;
    case "ours_unrecorded":
      return `Its findings stay in your queue. This doesn't add it to your CMDB.${known}${drop}`;
    case "investigating":
      return `It sits at the Identify step, at P3 or higher, and any due date keeps running.${h.inCmdb ? "" : " It still counts as an unknown host."}`;
    default:
      return h.inCmdb ? "With no answer here, it is known from your CMDB." : "Until you answer, it counts as an unknown host and is kept at P3 or higher.";
  }
}

/** `now` is what is saved; `riskIf` the host's score at each criticality, from the server; `open` as in decisionEffect. */
export function criticalityEffect(pick: string | null, now: string | null, riskIf: Record<string, number>, open: number | null = null): string {
  if (!pick) return "Not set, so it counts as standard.";
  const from = riskIf[now ?? "standard"], to = riskIf[pick];
  if (pick === (now ?? "standard")) return `This host's risk score stays ${to}.`;
  const crown = pick === "crown_jewel" || now === "crown_jewel" ? " Hosts linked to it by a shared server or an attack path can change priority too." : "";
  if (open === 0) return `This host's risk score ${from === to ? `stays ${to}` : `goes from ${from} to ${to}`}. Its priority can change.${crown}`;
  return (from === to ? `This host's risk score stays ${to}, but the scores of its findings can change.`
    : `This host's risk score goes from ${from} to ${to}, and its findings' scores move too.`) + ` Its priority and due date can change with them.${crown}`;
}
