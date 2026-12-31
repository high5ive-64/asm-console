// The sentences of the Overview's briefing: plain functions over what the server sends, no fetching and no React.
// Trust comes first: nothing here may call a scan clean when part of it failed, was skipped or wasn't checked.
import type { Changes, NavLink, Overview } from "./api";
import { countFixed, fixedText } from "./transforms";

export const RATING_WORD: Record<string, string> = { red: "At risk", amber: "Needs attention", green: "Looks clear" };
/** A scan that ended early, by its status: what it never reached is missing without a failed stage to show for it. */
export const STOPPED: Partial<Record<string, string>> = { cancelled: "the scan was cancelled", interrupted: "the scan was interrupted", failed: "the scan failed" };

/** A piece of a sentence: text, or text that opens where it comes from ("coverage" is the Overview's own coverage card). */
export type Part = string | { text: string; to: NavLink | "coverage" };
export interface Line { mark: "+" | "✓" | "?" | "–"; parts: Part[] }

const RISK: NavLink = { tab: "risk", filter: {} };
const CHANGES: NavLink = { tab: "changes", filter: {} };
const s = (n: number) => (n === 1 ? "" : "s");
export const notCheckedText = (n: number) => `${n} earlier finding${n === 1 ? " wasn't" : "s weren't"} checked in this scan: neither fixed nor confirmed.`;
const passive = (o: Overview) => (o.sources ?? []).filter((x) => !x.active);

/** Whether anything is known to be missing from this scan: every "?" line below, and the findings NotCheckedNote counts. */
export function gap(o: Overview, changes: Changes | undefined): boolean {
  return !!changes?.findings?.not_checked?.length || unseen(o, changes).some((l) => l.mark === "?");
}

/** The rating, the rules that set it, and what would change it. `changes` is undefined while it loads or when it failed. */
export function verdict(o: Overview, changes: Changes | undefined): { word: string; tone: Overview["rag"] | "unsure"; why: Part[]; next: Part[] } {
  const soFar = o.status === "running" ? " so far" : "";
  if (o.rag === "green") {
    const gaps = gap(o, changes);
    return {
      word: gaps ? `Green${soFar}, but not everything was checked.` : "Green.", tone: gaps || !changes ? "unsure" : "green",
      why: [{ text: "No rating rule fired", to: RISK }, "."],
      next: ["That doesn't prove nothing is wrong: it covers only what this scan could check."],
    };
  }
  const [lead, ...others] = o.reasons.filter((r) => r.level === o.rag);
  const w = o.what_if;
  return {
    word: `${RATING_WORD[o.rag]}${soFar}.`, tone: o.rag,
    why: !lead ? [] : [{ text: lead.text, to: lead.link }, ...(others.length ? [" and ", { text: `${others.length} more ${o.rag} rule${s(others.length)}`, to: RISK }] : []), "."],
    next: !w ? [] : ["Closing ", { text: `the ${w.findings === 1 ? "" : `${w.findings} `}item${s(w.findings)} behind the ${w.rules === 1 ? "" : `${w.rules} `}${w.level} rule${s(w.rules)}`, to: RISK },
      ` would move the rating to '${w.becomes === "green" ? "Green" : RATING_WORD[w.becomes]}'${w.becomes === "green" ? ", for what this scan could check" : ""}.`],
  };
}

/** What the server's comparison with the previous scan supports. Findings it couldn't check are NotCheckedNote's to count. */
export function sinceLast(c: Changes): Line[] {
  if (!c.against) return [{ mark: "–", parts: ["No earlier scan to compare with."] }];
  const { new: found = [], resolved: fixed = [], changed = [], seen_before: seen = [] } = c.findings ?? {};
  const whole = !!(c.findings?.new && c.findings.resolved && c.findings.changed && c.findings.seen_before);
  const back = found.filter((f) => f.regression).length, fresh = found.length - back;
  const out: Line[] = [];
  if (back) out.push({ mark: "+", parts: [{ text: `${back} came back`, to: CHANGES }, " after being fixed"] });
  if (fresh) out.push({ mark: "+", parts: [{ text: `${fresh} new finding${s(fresh)}`, to: CHANGES }] });
  if (fixed.length) out.push({ mark: "✓", parts: [{ text: `${fixed.length} fixed`, to: CHANGES }, `: ${fixedText(countFixed(fixed))}`] });
  if (changed.length) out.push({ mark: "–", parts: [{ text: `${changed.length} changed severity`, to: CHANGES }] });
  if (seen.length) out.push({ mark: "–", parts: [{ text: `${seen.length} seen before`, to: CHANGES }, ", in an older scan"] });
  if (!whole) out.push({ mark: "?", parts: ["Part of this comparison is missing, so more may have changed."] });
  return out.length ? out : [{ mark: "–", parts: ["Nothing came back, is new, changed severity or was fixed, in what this scan checked."] }];
}

/** What this scan couldn't see, the most serious first. A "?" line is a gap: it stops a green rating standing on its own. `c` brings the ports. */
export function unseen(o: Overview, c?: Changes): Line[] {
  const out: Line[] = [];
  const failed = o.failed_stages?.length ?? 0, sources = passive(o), ok = sources.filter((x) => x.ok).length, missed = o.not_collected ?? [];
  const off = o.didnt_run?.length ?? 0, ports = c?.ports?.not_checked?.length ?? 0;
  const stopped = STOPPED[o.status];
  if (o.status === "running") out.push({ mark: "?", parts: ["The scan is still running, so these results are partial."] });
  if (stopped) out.push({ mark: "?", parts: [`${stopped[0].toUpperCase()}${stopped.slice(1)}, so parts of it were never checked.`] });
  if (failed) out.push({ mark: "?", parts: [{ text: `${failed} stage${s(failed)} failed`, to: "coverage" }, ", so the rating may understate the risk."] });
  else if (o.partial) out.push({ mark: "?", parts: ["Some stages didn't complete, so the rating may understate the risk."] });
  if (sources.length) out.push({ mark: ok === sources.length ? "✓" : "?", parts: [{ text: `${ok} of ${sources.length} passive sources`, to: "coverage" }, " collected"] });
  if (missed.length) out.push({ mark: "?", parts: [`Not collected: ${missed.slice(0, 2).join("; ")}${missed.length > 2 ? "…" : "."} `, { text: missed.length > 2 ? `See all ${missed.length}` : "See coverage", to: "coverage" }] });
  if (off) out.push({ mark: "?", parts: [{ text: `${off} check${s(off)} didn't run`, to: "coverage" }, ` (turned off, skipped or added to the app since), so what ${off === 1 ? "it looks" : "they look"} for is unknown.`] });
  if (ports) out.push({ mark: "?", parts: [{ text: `${ports} earlier port${ports === 1 ? " wasn't" : "s weren't"} checked`, to: CHANGES }, ` in this scan, so ${ports === 1 ? "it" : "they"} may still be open.`] });
  // the server always sends these: an answer without one says nothing, which must not read as good news
  const unknown = [!sources.length && "which sources were collected", !o.didnt_run && "which checks didn't run", !o.not_collected && "what wasn't collected",
    c?.against && !(c.findings?.not_checked && c.ports?.not_checked) && "which earlier findings and ports weren't checked"].filter(Boolean);
  if (unknown.length) out.push({ mark: "?", parts: [`Not known: ${unknown.join("; ")}.`] });
  return out;
}
