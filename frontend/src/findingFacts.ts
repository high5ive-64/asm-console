// What a finding's page decides from the facts the server sent: how urgent it is (four lights and a verdict) and which actions a
// host still needs. Pure: no fetching, no React. The server owns every fact; this only reads them.
import type { Brief, CveFact, FindingDetail, HostWork, WorkStage } from "./api";
import { slaText } from "./transforms";

export type Tone = "bad" | "warn" | "good" | "muted";
export interface Light { tone: Tone; label: string; detail: string }
export interface UrgencyGate { verdict: string; tone: Tone; caveat: string | null; real: Light; reachable: Light; exploited: Light; valuable: Light }

export interface GateInput {
  status: string;
  confidence: FindingDetail["version_confidence"];
  kev: boolean;
  epss: number | null;
  exploit: FindingDetail["exploit"];
  /** What exploitRefs() found: a count, null when NVD was not asked, undefined for a finding with no CVE. */
  exploitRefs?: number | null;
  /** The strongest likelihood across the finding's attack paths; "" for none. */
  likelihood: string;
  /** The finding's risk band: critical, high, medium, low. */
  band: string;
  /** The lead host's asset facts; null while they load. */
  asset: Pick<NonNullable<Brief["asset"]>, "is_live" | "http_status" | "cdn"> | null;
  criticality: string | null | undefined;
  /** The crown jewels the lead host shares a server or an attack path with. */
  crown: string[];
}

/** How many exploit references NVD lists for a finding's CVEs. A zero needs every CVE looked up. */
export function exploitRefs(d: Pick<FindingDetail, "cves" | "cve_facts">): number | null | undefined {
  if (!d.cves.length) return undefined;
  const known = (d.cve_facts ?? []).filter((f) => f.exploits != null);
  const n = known.reduce((s, f) => s + (f.exploits ?? 0), 0);
  return n || (known.length === d.cves.length ? 0 : null);
}
export const exploitRefsText = (n: number): string => `NVD lists ${n} exploit reference${n === 1 ? "" : "s"}`;

// Named as the CVE lookup titles them, CPE vendor then product: only these put their own version in Server or X-Powered-By.
const HEADER_PRODUCT = / for (?:apache http_server|(?:f5|nginx) nginx|openresty openresty|lighttpd lighttpd|php php|microsoft internet_information_(?:server|services)) \S+(?:: CVE-| \()/;
/** The command that reads that version by hand, or "" where it can't answer (#519): another product, headers that a CDN or a third
 *  party's server sends, or an address the scan didn't ask. The scan follows redirects and the command doesn't, so the card says so. */
export function headerCommand(title: string, asset: Pick<NonNullable<Brief["asset"]>, "is_live" | "cdn" | "third_party" | "web_url"> | null, host: string | null): string {
  if (!host || !asset?.is_live || asset.cdn || asset.third_party || !HEADER_PRODUCT.test(title)) return "";
  // compared, never copied into the command: web_url is tool output. origin drops the default port
  if (!URL.canParse(asset.web_url ?? "") || new URL(asset.web_url!).origin !== `https://${host}`) return "";
  return `curl -sSI https://${host}/ | grep -iE 'server|x-powered-by'`;
}

/** CISA's SSVC assessment in words; "" when there is none. */
export function ssvcText(s: CveFact["ssvc"]): string {
  if (!s) return "";
  return [
    s.exploitation && { none: "no exploitation known", poc: "public exploit code", active: "exploited in the wild" }[s.exploitation],
    s.automatable && { no: "hard to automate", yes: "can be automated" }[s.automatable],
    s.technicalImpact && { partial: "partial control", total: "full control" }[s.technicalImpact],
  ].filter(Boolean).join(", ");
}

/** Why an NVD record is thin, when it is; "" once NVD has analysed the CVE, or when the status isn't known. */
export function nvdStatusText(status: string | null | undefined): string {
  if (!status || status === "Analyzed" || status === "Modified") return "";
  if (status === "No record") return "NVD has no record of this CVE yet.";
  if (status === "Rejected") return "This CVE was withdrawn.";
  return "NVD hasn't fully analysed this CVE, so its score or versions may be missing.";
}

function realLight(status: string, confidence: GateInput["confidence"]): Light {
  if (status === "false_positive") return { tone: "muted", label: "Not affected", detail: "marked as a false positive" };
  if (status === "resolved") return { tone: "good", label: "Resolved", detail: "closed" };
  if (status === "verified") return { tone: "good", label: "Confirmed", detail: "verified by a person" };
  if (confidence === "confirmed") return { tone: "good", label: "Confirmed", detail: "the version is in the affected range" };
  if (confidence === "probable") return { tone: "warn", label: "Probable", detail: "a version was fingerprinted, not confirmed" };
  if (confidence === "unconfirmed") return { tone: "warn", label: "Unconfirmed", detail: "matched without reading the version" };
  return { tone: "good", label: "Observed", detail: "the scan saw it directly" };
}

const VERDICT: Record<string, { text: string; tone: Tone }> = {
  critical: { text: "Drop everything", tone: "bad" }, high: { text: "Act now", tone: "bad" },
  medium: { text: "Plan the fix", tone: "warn" }, low: { text: "Keep an eye on it", tone: "muted" }, info: { text: "Keep an eye on it", tone: "muted" },
};

/** Four questions an analyst asks before dropping everything (is it real, reachable, exploited, valuable) and the verdict they add up to. */
export function urgencyGate(i: GateInput): UrgencyGate {
  const real = realLight(i.status, i.confidence);
  const a = i.asset;
  const reachable: Light = !a ? { tone: "muted", label: "Unknown", detail: "host facts are loading" }
    : !a.is_live ? { tone: "good", label: "Not live", detail: "no web answer from the host" }
    : a.cdn ? { tone: "warn", label: "Internet-facing", detail: "behind a CDN or WAF" }
    : { tone: "bad", label: "Internet-facing", detail: `live${a.http_status ? ` (${a.http_status})` : ""}, no CDN or WAF seen` };
  const proof = [i.kev ? "on the KEV list" : "", i.exploit === "act_now" ? "act-now exploitability" : "",
    i.likelihood === "observed" ? "observed attack path" : "", i.epss != null && i.epss >= 0.1 ? `EPSS ${Math.round(i.epss * 100)}%` : "",
    i.exploitRefs ? exploitRefsText(i.exploitRefs) : ""].filter(Boolean);
  const exploited: Light = i.kev ? { tone: "bad", label: "Known exploited", detail: proof.join(", ") }
    : i.exploit === "act_now" || i.likelihood === "observed" ? { tone: "bad", label: "Likely exploited", detail: proof.join(", ") }
    : i.epss != null && i.epss >= 0.1 ? { tone: "warn", label: "Possible", detail: proof.join(", ") }
    : i.exploitRefs ? { tone: "warn", label: "Exploit referenced", detail: proof.join(", ") }
    : { tone: "good", label: "None known", detail: `not on KEV, low EPSS${i.exploitRefs === null ? "; exploit code not checked" : i.exploitRefs === 0 ? ", no exploit code listed by NVD" : ""}` };
  const valuable: Light = i.criticality === "crown_jewel" || i.crown.length ? { tone: "bad", label: "Crown jewel", detail: i.crown.length ? `next to ${i.crown[0]}${i.crown.length > 1 ? ` +${i.crown.length - 1}` : ""}` : "marked crown jewel" }
    : i.criticality === "low" ? { tone: "good", label: "Low impact", detail: "marked low" }
    : { tone: "muted", label: "Standard", detail: "an ordinary system" };
  const v = i.status === "false_positive" ? { text: "Marked not affected", tone: "muted" as Tone }
    : i.status === "resolved" ? { text: "Resolved", tone: "good" as Tone } : VERDICT[i.band] ?? VERDICT.medium;
  const caveat = real.tone === "warn" && (i.band === "critical" || i.band === "high") ? "unless the version check fails" : null;
  return { verdict: v.text, tone: v.tone, caveat, real, reachable, exploited, valuable };
}

export type ActionState = "now" | "waiting" | "locked" | "done";
export interface HostAction {
  key: "ours" | "critical" | "owner" | "real" | "escalate" | "patch" | "verify" | "close";
  title: string;
  why: string;
  who: "you" | "owner";
  whoName: string;
  due: { text: string; tone: Tone } | null;
  state: ActionState;
}
export interface ActionInput {
  stage: WorkStage;
  decision: string | null;
  inCmdb: boolean;
  criticality: string | null;
  owner: string | null;
  team: string | null;
  ticketUrl: string | null;
  ticketState: string | null;
  outcome: "verified" | "reopened" | null | undefined;
  sla: HostWork["sla"] | null | undefined;
  confidence: GateInput["confidence"];
  findingStatus: string;
}

/** What a host still needs, in the order to do it: the identity decisions, the version check, then escalate, patch, verify, close. */
export function hostActions(i: ActionInput): HostAction[] {
  if (i.stage === "closed") return [];
  const who = i.owner || i.team || "the owner";
  const identified = !!i.decision || i.inCmdb, hasOwner = !!(i.owner || i.team);
  const closedFinding = ["verified", "false_positive", "resolved"].includes(i.findingStatus);
  const ticketClosed = !!i.ticketUrl && i.ticketState === "closed", ticketOpen = !!i.ticketUrl && !ticketClosed;
  const clock: HostAction["due"] = i.sla ? { text: slaText(i.sla), tone: i.sla.overdue ? "bad" : i.sla.left_days <= 2 ? "warn" : "muted" } : null;
  const realDone = i.confidence == null || i.confidence === "confirmed" || closedFinding;
  const s = (done: boolean, now: boolean): ActionState => (done ? "done" : now ? "now" : "locked");
  return [
    { key: "ours", title: "Say whether this host is yours", why: "Decides who is asked to fix it.", who: "you", whoName: "you", due: null, state: s(identified, true) },
    { key: "critical", title: "Set how critical it is", why: "It changes the risk score and how soon it is due.", who: "you", whoName: "you", due: null, state: s(!!i.criticality, true) },
    { key: "owner", title: "Name who owns it", why: "The ticket goes to this person.", who: "you", whoName: "you", due: null, state: s(hasOwner, true) },
    { key: "real", title: "Confirm the version", why: i.confidence === "probable" ? "A version was fingerprinted but not confirmed. It decides whether the finding is real." : "The scan matched the product but did not read the version. It decides whether the finding is real.",
      who: "you", whoName: "you", due: { text: "before you close it", tone: "muted" }, state: s(realDone, true) },
    { key: "escalate", title: i.ticketUrl ? `Ticket sent to ${who}` : `Send the fix to ${who} and open a ticket`, why: i.ticketUrl ? "The owner has been asked." : hasOwner ? "No ticket exists, so the owner has not been told." : "Needs an owner first.",
      who: "you", whoName: "you", due: i.ticketUrl ? null : clock, state: s(!!i.ticketUrl, hasOwner && identified) },
    { key: "patch", title: "Apply the fix", why: ticketOpen ? "With the owner. Chase it when the due date passes." : ticketClosed ? "The ticket is closed." : "Starts when the ticket is created.",
      who: "owner", whoName: who, due: ticketClosed ? null : clock, state: ticketClosed ? "done" : ticketOpen ? "waiting" : "locked" },
    { key: "verify", title: "Re-scan and verify the fix", why: i.outcome === "reopened" ? "The next scan still sees it, so the fix did not hold." : "Opens when the owner closes the ticket.",
      who: "you", whoName: "you", due: null, state: i.outcome === "verified" ? "done" : i.outcome === "reopened" || ticketClosed ? "now" : "locked" },
    { key: "close", title: "Close the finding", why: "Set it to verified, or to false positive with a reason.", who: "you", whoName: "you", due: null,
      state: closedFinding ? "done" : i.outcome === "verified" ? "now" : "locked" },
  ];
}

/** The host's brief read as an action list: the same facts the Triage tab saves, so the two tabs always agree on what is left. */
export const briefActions = (d: Pick<FindingDetail, "version_confidence" | "status">, b: Brief): HostAction[] =>
  hostActions({
    stage: b.work?.stage ?? "identify", decision: b.triage.decision, inCmdb: !!b.asset?.in_cmdb, criticality: b.triage.criticality,
    owner: b.triage.owner, team: b.triage.team, ticketUrl: b.ticket?.url ?? null, ticketState: b.ticket?.state ?? null,
    outcome: b.work?.outcome, sla: b.work?.sla, confidence: d.version_confidence, findingStatus: d.status,
  });

/** The first thing for you to do now; null when everything left is with someone else or locked. */
export const nextAction = (a: HostAction[]): HostAction | null => a.find((x) => x.state === "now" && x.who === "you") ?? null;
