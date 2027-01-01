// The Work dashboard's handover note: plain text to paste elsewhere, built from what the app already shows, in its own orders. No fetching, no React.
// The rating, what changed and what wasn't seen are the briefing's sentences (briefing.ts). Nothing says who decided what: the app doesn't know.
import type { ChangeFinding, Changes, Overview, Scan, TriageHost } from "./api";
import { type Line, notCheckedText, type Part, sinceLast, unseen, verdict } from "./briefing";
import { daysAgo, overdueHosts, slaText, ticketLabel, urgentFirst, WORK_STAGES } from "./transforms";

const CAP = 5;
const NONE = "None among the hosts this scan found.";
const say = (parts: Part[]) => parts.map((p) => (typeof p === "string" ? p : p.text)).join("");
const texts = (lines: Line[]) => lines.map((l) => say(l.parts));
const date = (d: string | Date) => new Date(d).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });   // the reader's clock, as daysAgo counts
/** One line of printable text. Names and titles come from scanned hosts, so a line break or direction mark could forge a line of the note. */
const oneLine = (s: string) => s.replace(/[\p{C}\p{Z}\s]+/gu, " ").trim();
/** "•", because a spreadsheet reads a line that starts with "-" as a formula. */
const capped = (items: string[]) => [...items.slice(0, CAP).map((x) => `• ${x}`), ...(items.length > CAP ? [`• and ${items.length - CAP} more`] : [])];
/** A capped list under a heading that carries the full count; nothing at all when it is empty and `none` isn't given. */
const section = (title: string, items: string[], none?: string) => (items.length || none ? ["", `${title} (${items.length})`, ...(items.length ? capped(items) : [none!])] : []);

/** Text from a scan, or typed about a host, with nothing in it to click: an address loses its login and query and no longer opens, and markup and mentions go. */
const inert = (s: string) => oneLine(s).replace(/(:\/\/)[^\s/?#]*@/g, "$1").replace(/(:\/\/[^\s?#]*)[?#]\S*/g, "$1?…")
  .replace(/[[\]<>`*]/g, "").replace(/@/g, "(at)").replace(/:\/\//g, "[:]//");
/** A title without what could help someone use a secret: the start of a key's hash or the ID that the JavaScript key check adds, and the value BBOT read from a parameter. */
const safeTitle = (f: ChangeFinding) => inert((f.tool === "js-keys" ? f.title.replace(/: \S*\d\S*$/, "") : f.title).replace(/\s*\(SHA-256 [0-9a-f]+\)/gi, "").replace(/\s*Original Value:.*/is, ""));
/** A brand finding names a lookalike domain, which could be a phishing site: [.] keeps it from becoming a link. */
const finding = (f: ChangeFinding) => {
  const what = `${safeTitle(f)}${f.host ? ` (${inert(f.host)})` : ""}`;
  return `${f.severity}: ${f.area === "brand" ? what.replace(/[.\u3002\uff0e\uff61]/g, "[.]") : what}${f.why ? `: ${f.why}` : ""}`;
};
const clock = (h: TriageHost) => `${inert(h.host)}${h.work?.priority ? ` (${h.work.priority})` : ""}: ${slaText(h.work?.sla)}`;
const holder = (h: TriageHost) => `${h.owner || h.team ? `with ${inert((h.owner || h.team)!)}` : "no owner"}, ${h.ticket ? `ticket ${inert(ticketLabel(h.ticket).replace(/\?\S*/, ""))}${h.ticket_state ? ` (${h.ticket_state})` : ""}` : "no ticket"}`;

export function handover(scan: Pick<Scan, "root_domain" | "created_at">, o: Overview, c: Changes, hosts: TriageHost[], now = new Date()): string {
  const v = verdict(o, c), found = c.findings?.new ?? [], unchecked = c.findings?.not_checked ?? [];
  const when = o.finished_at ?? scan.created_at;   // the overview's, so it can't contradict the results
  return [
    `${scan.root_domain}: handover note, ${date(now)}`,
    `Scan ${o.finished_at ? "finished" : "started"} ${date(when)} (${daysAgo(when, now)}).`,
    `Rating: ${[v.word, say(v.why), say(v.next)].filter(Boolean).join(" ")}`,
    ...WORK_STAGES.filter((s) => s.id === "identify" || s.id === "owner").flatMap((s) =>
      section(`${s.label}: ${s.next}`, hosts.filter((h) => h.work?.stage === s.id).sort(urgentFirst).map(clock), NONE)),
    ...section("Late", overdueHosts(hosts).map((h) => `${clock(h)}, ${holder(h)}`), NONE),
    "", c.against?.finished_at ? `Since the scan of ${date(c.against.finished_at)}` : "Since the last scan", ...texts(sinceLast(c)),
    ...section("Came back", found.filter((f) => f.regression).map(finding)),
    ...section("New", found.filter((f) => !f.regression).map(finding)),
    "", "What this scan couldn't see", ...texts(unseen({ ...o, not_collected: o.not_collected && [] }, c)),   // listed below, not as "See all"; a missing one stays missing, so it reads "Not known"
    ...section("Failed stages", (o.failed_stages ?? []).map((s) => s.replace(/_/g, " "))),
    ...section("Sources without results", (o.sources ?? []).filter((x) => !x.ok && !x.active).map((x) => `${x.name}: ${x.why ?? "not collected"}`)),
    ...section("Checks that didn't run", (o.didnt_run ?? []).map((x) => `${x.title}: ${x.why}`)),
    ...section("Not collected", o.not_collected ?? []),
    ...(unchecked.length ? ["", notCheckedText(unchecked.length), ...capped(unchecked.map(finding))] : []),
  ].map(oneLine).join("\n");
}
