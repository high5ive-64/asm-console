// The Work dashboard's handover note: plain text to paste elsewhere, built from what the app already shows, in its own orders. No fetching, no React.
// The rating, what changed and what wasn't seen are the briefing's sentences (briefing.ts). Nothing says who decided what: the app doesn't know.
import type { ChangeFinding, Changes, Overview, Scan, TriageHost } from "./api";
import { type Line, notCheckedText, type Part, sinceLast, unseen, verdict } from "./briefing";
import { daysAgo, overdueHosts, slaText, urgentFirst, WORK_STAGES } from "./transforms";

const CAP = 5;
const NONE = "None among the hosts this scan found.";
const say = (parts: Part[]) => parts.map((p) => (typeof p === "string" ? p : p.text)).join("");
const texts = (lines: Line[]) => lines.map((l) => say(l.parts));
const date = (d: string | Date) => new Date(d).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
/** One line of printable text. Names and titles come from scanned hosts, so a line break or direction mark could forge a line of the note. */
const oneLine = (s: string) => s.replace(/[\p{C}\p{Z}\s]+/gu, " ").trim();
const capped = (items: string[]) => [...items.slice(0, CAP).map((x) => `- ${x}`), ...(items.length > CAP ? [`- and ${items.length - CAP} more`] : [])];
/** A capped list under a heading that carries the full count; nothing at all when it is empty and `none` isn't given. */
const section = (title: string, items: string[], none?: string) => (items.length || none ? ["", `${title} (${items.length})`, ...(items.length ? capped(items) : [none!])] : []);

/** A title without what could help someone use a secret: the start of a key's hash or the ID that the JavaScript key check adds, and the login or query of a web address. */
const safeTitle = (f: ChangeFinding) => (f.tool === "js-keys" ? f.title.replace(/: \S*\d\S*$/, "") : f.title)
  .replace(/\s*\(SHA-256 [0-9a-f]+\)/gi, "").replace(/(https?:\/\/)[^\s/?#@]*@/gi, "$1").replace(/(https?:\/\/[^\s?#]*)[?#]\S*/gi, "$1?…");
const finding = (f: ChangeFinding) => `${f.severity}: ${safeTitle(f)}${f.host ? ` (${f.host})` : ""}${f.why ? `: ${f.why}` : ""}`;
const clock = (h: TriageHost) => `${h.host}${h.work?.priority ? ` (${h.work.priority})` : ""}: ${slaText(h.work?.sla)}`;
const holder = (h: TriageHost) => `${h.owner || h.team ? `with ${h.owner || h.team}` : "no owner"}, ${h.ticket ? `ticket ${h.ticket}${h.ticket_state ? ` (${h.ticket_state})` : ""}` : "no ticket"}`;

export function handover(scan: Pick<Scan, "root_domain" | "created_at" | "finished_at">, o: Overview, c: Changes, hosts: TriageHost[], now = new Date()): string {
  const v = verdict(o, c), found = c.findings?.new ?? [], unchecked = c.findings?.not_checked ?? [];
  const when = scan.finished_at ?? scan.created_at;
  return [
    `${scan.root_domain}: handover note, ${date(now)}`,
    `Scan ${scan.finished_at ? "finished" : "started"} ${date(when)} (${daysAgo(when, now)}).`,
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
