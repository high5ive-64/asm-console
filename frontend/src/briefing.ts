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

/** The rating, the rules that set it, and what would change it. `changes` is undefined while it loads or when it failed. */
export function verdict(o: Overview, changes: Changes | undefined): { word: string; tone: Overview["rag"] | "unsure"; why: Part[]; next: Part[] } {
  const soFar = o.status === "running" ? " so far" : "";
  if (o.rag === "green") {
    const gap = !!soFar || !!STOPPED[o.status] || !!o.partial || !!o.failed_stages?.length || o.not_collected.length > 0
      || passive(o).some((x) => !x.ok) || !!changes?.findings?.not_checked?.length;
    const clear = !gap && !!changes;
    return {
      word: gap ? `Green${soFar}, but not everything was checked.` : clear ? `${RATING_WORD.green}.` : "Green.", tone: clear ? "green" : "unsure",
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
      ` would move the rating to '${RATING_WORD[w.becomes]}'${w.becomes === "green" ? ", for what this scan could check" : ""}.`],
  };
}

/** What the server's comparison with the previous scan supports. Findings it couldn't check are NotCheckedNote's to count. */
export function sinceLast(c: Changes): Line[] {
  if (!c.against) return [{ mark: "–", parts: ["No earlier scan to compare with."] }];
  const found = c.findings?.new ?? [], fixed = c.findings?.resolved ?? [];
  const back = found.filter((f) => f.regression).length, fresh = found.length - back;
  const out: Line[] = [];
  if (back) out.push({ mark: "+", parts: [{ text: `${back} came back`, to: CHANGES }, " after being fixed"] });
  if (fresh) out.push({ mark: "+", parts: [{ text: `${fresh} new finding${s(fresh)}`, to: CHANGES }] });
  if (fixed.length) out.push({ mark: "✓", parts: [{ text: `${fixed.length} fixed`, to: CHANGES }, `: ${fixedText(countFixed(fixed))}`] });
  return out.length ? out : [{ mark: "–", parts: ["Nothing came back, is new or was fixed, in what this scan checked."] }];
}

/** What this scan couldn't see, the most serious first. */
export function unseen(o: Overview): Line[] {
  const out: Line[] = [];
  const failed = o.failed_stages?.length ?? 0, sources = passive(o), ok = sources.filter((x) => x.ok).length, missed = o.not_collected;
  const stopped = STOPPED[o.status];
  if (o.status === "running") out.push({ mark: "?", parts: ["The scan is still running, so these results are partial."] });
  if (stopped) out.push({ mark: "?", parts: [`${stopped[0].toUpperCase()}${stopped.slice(1)}, so parts of it were never checked.`] });
  if (failed) out.push({ mark: "?", parts: [{ text: `${failed} stage${s(failed)} failed`, to: "coverage" }, ", so the rating may understate the risk."] });
  else if (o.partial) out.push({ mark: "?", parts: ["Some stages didn't complete, so the rating may understate the risk."] });
  if (sources.length) out.push({ mark: ok === sources.length ? "✓" : "?", parts: [{ text: `${ok} of ${sources.length} passive sources`, to: "coverage" }, " collected"] });
  if (missed.length) out.push({ mark: "?", parts: [`Not collected: ${missed.slice(0, 2).join("; ")}${missed.length > 2 ? "…" : "."} `, { text: missed.length > 2 ? `See all ${missed.length}` : "See coverage", to: "coverage" }] });
  return out;
}
