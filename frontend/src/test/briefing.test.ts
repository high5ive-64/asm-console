import { describe, expect, it } from "vitest";
import type { ChangeFinding, Changes, Overview } from "../api";
import { gap, type Part, sinceLast, unseen, verdict } from "../briefing";

const say = (ps: Part[]) => ps.map((p) => (typeof p === "string" ? p : p.text)).join("");
const links = (ps: Part[]) => ps.flatMap((p) => (typeof p === "string" ? [] : [p.to]));
const RISK = { tab: "risk", filter: {} }, CHANGES = { tab: "changes", filter: {} };

const reason = (level: "red" | "amber", text: string) => ({ level, count: 1, text, link: { tab: "findings" as const, filter: { tag: text } } });
const source = (ok: boolean, active = false) => ({ name: "x", short: "x", ok, active });
const overview = (over: Partial<Overview> = {}): Overview => ({
  rag: "green", reasons: [], what_if: null, not_collected: [], failed_stages: [], partial: false, status: "completed", didnt_run: [], sources: [source(true), source(true)], ...over,
} as unknown as Overview);
const f = (over: Partial<ChangeFinding> = {}): ChangeFinding => ({ area: "web", severity: "high", title: "t", host: "h", tool: "zap", ...over });
const changes = (findings: Partial<NonNullable<Changes["findings"]>> = {}): Changes => ({
  against: { id: "s1", finished_at: "2026-11-30T10:00:00+00:00", rag: "red" }, options: [], ports: { opened: [], closed: [], not_checked: [] },
  findings: { new: [], resolved: [], changed: [], not_checked: [], seen_before: [], ...findings },
});
const ports = (n: number): Changes["ports"] => ({ opened: [], closed: [], not_checked: Array.from({ length: n }, (_, i) => ({ host: "h", port: i })) });

describe("the verdict", () => {
  const red = (n: number) => overview({ rag: "red", reasons: [...Array.from({ length: n }, (_, i) => reason("red", `${i + 1} thing`)), reason("amber", "9 amber things")],
    what_if: { level: "red", rules: n, findings: n * 2, becomes: "amber" } });

  it("gives the first rule that set the rating, then counts the others of that colour only", () => {
    const one = verdict(red(1), changes()), two = verdict(red(2), changes()), many = verdict(red(4), changes());
    expect([one.word, say(one.why)]).toEqual(["At risk.", "1 thing."]);
    expect(say(two.why)).toBe("1 thing and 1 more red rule.");
    expect(say(many.why)).toBe("1 thing and 3 more red rules.");
    expect(links(many.why)).toEqual([{ tab: "findings", filter: { tag: "1 thing" } }, RISK]);
    expect(verdict(overview({ rag: "red" }), changes()).why).toEqual([]);
  });

  it("says what would change it, at one and many", () => {
    expect(say(verdict(red(3), changes()).next)).toBe("Closing the 6 items behind the 3 red rules would move the rating to 'Needs attention'.");
    const one = verdict(overview({ rag: "amber", reasons: [reason("amber", "1 host")], what_if: { level: "amber", rules: 1, findings: 1, becomes: "green" } }), changes());
    expect(one.word).toBe("Needs attention.");
    expect(say(one.next)).toBe("Closing the item behind the amber rule would move the rating to 'Green', for what this scan could check.");
    expect(links(one.next)).toEqual([RISK]);
  });

  it("says no more than Green when nothing is known to be missing, and even then says what it doesn't prove", () => {
    const v = verdict(overview(), changes());
    expect([v.word, v.tone, say(v.why)]).toEqual(["Green.", "green", "No rating rule fired."]);
    expect(say(v.next)).toBe("That doesn't prove nothing is wrong: it covers only what this scan could check.");
  });

  it.each([
    ["a failed stage", { failed_stages: ["zap"], partial: true }, changes()],
    ["a scan that finished with errors", { partial: true }, changes()],
    ["a skipped source", { sources: [source(true), source(false)] }, changes()],
    ["something not collected", { not_collected: ["buckets"] }, changes()],
    ["a cancelled scan", { status: "cancelled" }, changes()],
    ["an interrupted scan", { status: "interrupted" }, changes()],
    ["a failed scan", { status: "failed" }, changes()],
    ["a stage turned off", { didnt_run: [{ title: "ZAP", why: "turned off for this scan" }] }, changes()],
    ["a finding not checked", {}, changes({ not_checked: [f()] })],
    ["a port not checked", {}, { ...changes(), ports: ports(1) }],
    ["an answer with no sources", { sources: [] }, changes()],
    ["an answer without the source list", { sources: undefined }, changes()],
    ["an answer that doesn't say which stages ran", { didnt_run: undefined }, changes()],
    ["an answer that doesn't say what wasn't collected", { not_collected: undefined }, changes()],
    ["a comparison without findings", {}, { ...changes(), findings: undefined }],
    ["a comparison that doesn't say which findings weren't checked", {}, changes({ not_checked: undefined })],
    ["a comparison that doesn't say which ports weren't checked", {}, { ...changes(), ports: undefined }],
  ])("a green rating says not everything was checked after %s", (_, over, c) => {
    const o = overview(over as Partial<Overview>), v = verdict(o, c as Changes);
    expect([v.word, v.tone, gap(o, c as Changes)]).toEqual(["Green, but not everything was checked.", "unsure", true]);
  });

  it("a first scan has nothing to compare, which isn't a gap", () => {
    expect(verdict(overview(), { against: null, options: [] })).toMatchObject({ word: "Green.", tone: "green" });
  });

  it("a failed or loading comparison leaves it at Green, unsure, and doesn't hide a gap the scan itself has", () => {
    expect(verdict(overview({ didnt_run: [{ title: "ZAP", why: "skipped" }] }), undefined).word).toBe("Green, but not everything was checked.");
  });

  it("is unsure while it can't tell what wasn't checked, or while the scan runs", () => {
    expect(verdict(overview(), undefined)).toMatchObject({ word: "Green.", tone: "unsure" });
    expect(verdict(overview({ status: "running" }), changes()).word).toBe("Green so far, but not everything was checked.");
    expect(verdict({ ...red(1), status: "running" }, undefined).word).toBe("At risk so far.");
  });
});

describe("since the last scan", () => {
  const lines = (c: Changes) => sinceLast(c).map((l) => say(l.parts));
  it("counts what came back, is new and was fixed, each apart from the others", () => {
    expect(lines(changes({ new: [f({ regression: true }), f()], resolved: [f({ fixed_by: "ticket" })] })))
      .toEqual(["1 came back after being fixed", "1 new finding", "1 fixed: 1 with a ticket"]);
    expect(lines(changes({ new: [f(), f(), f({ regression: true }), f({ regression: true })], resolved: [f({ fixed_by: "ticket" }), f({ fixed_by: "none" })] })))
      .toEqual(["2 came back after being fixed", "2 new findings", "2 fixed: 1 with a ticket, 1 with no ticket"]);
    expect(sinceLast(changes({ new: [f()] })).flatMap((l) => links(l.parts))).toEqual([CHANGES]);
  });
  it("claims nothing beyond what was checked, and no comparison without an earlier scan", () => {
    expect(lines(changes())).toEqual(["Nothing came back, is new, changed severity or was fixed, in what this scan checked."]);
    expect(lines({ against: null, options: [] })).toEqual(["No earlier scan to compare with."]);
  });
  it("counts changed severities and findings seen before, so it never says nothing changed when some did", () => {
    expect(lines(changes({ changed: [f()] }))).toEqual(["1 changed severity"]);
    expect(lines(changes({ changed: [f(), f()], seen_before: [f()] }))).toEqual(["2 changed severity", "1 seen before, in an older scan"]);
    expect(sinceLast(changes({ changed: [f()], seen_before: [f()] })).flatMap((l) => links(l.parts))).toEqual([CHANGES, CHANGES]);
  });
  it.each(["new", "resolved", "changed", "seen_before"])("says so when the comparison comes without its %s findings, and never that nothing changed", (key) => {
    expect(lines(changes({ [key]: undefined }))).toEqual(["Part of this comparison is missing, so more may have changed."]);
  });
  it("says so when it comes without any findings", () => {
    expect(lines({ ...changes(), findings: undefined })).toEqual(["Part of this comparison is missing, so more may have changed."]);
  });
});

describe("what the scan couldn't see", () => {
  const lines = (over: Partial<Overview>, c?: Changes) => unseen(overview(over), c).map((l) => say(l.parts));
  it("counts failed stages at 0, 1 and many", () => {
    expect(lines({})).toEqual(["2 of 2 passive sources collected"]);
    expect(lines({ failed_stages: ["a"], partial: true })[0]).toBe("1 stage failed, so the rating may understate the risk.");
    expect(lines({ failed_stages: ["a", "b"], partial: true })[0]).toBe("2 stages failed, so the rating may understate the risk.");
    expect(lines({ partial: true })[0]).toBe("Some stages didn't complete, so the rating may understate the risk.");
  });
  it("says when the scan is running or stopped early", () => {
    expect(lines({ status: "running" })[0]).toBe("The scan is still running, so these results are partial.");
    expect(lines({ status: "interrupted" })[0]).toBe("The scan was interrupted, so parts of it were never checked.");
  });
  it("counts passive sources only, and names two things not collected before counting", () => {
    expect(lines({ sources: [source(true), source(false), source(false, true)] })).toEqual(["1 of 2 passive sources collected"]);
    expect(lines({ not_collected: ["a"] })[1]).toBe("Not collected: a. See coverage");
    expect(lines({ not_collected: ["a", "b", "c"] })[1]).toBe("Not collected: a; b… See all 3");
    expect(links(unseen(overview({ not_collected: ["a"] })).flatMap((l) => l.parts))).toEqual(["coverage", "coverage"]);
  });
  it("counts the checks that didn't run, at 1 and many, and opens where they are listed", () => {
    const off = { title: "ZAP", why: "turned off for this scan" };
    expect(lines({ didnt_run: [off] })).toEqual(["2 of 2 passive sources collected", "1 check didn't run (turned off, skipped or added to the app since), so what it looks for is unknown."]);
    expect(lines({ didnt_run: [off, off] })[1]).toBe("2 checks didn't run (turned off, skipped or added to the app since), so what they look for is unknown.");
    expect(links(unseen(overview({ didnt_run: [off] }))[1].parts)).toEqual(["coverage"]);
  });
  it("counts the earlier ports it didn't check, at 1 and many", () => {
    expect(lines({}, { ...changes(), ports: ports(1) })[1]).toBe("1 earlier port wasn't checked in this scan, so it may still be open.");
    expect(lines({}, { ...changes(), ports: ports(2) })[1]).toBe("2 earlier ports weren't checked in this scan, so they may still be open.");
    expect(links(unseen(overview(), { ...changes(), ports: ports(2) })[1].parts)).toEqual([CHANGES]);
  });
  it("names what the answer leaves out, instead of leaving the line away", () => {
    expect(lines({ sources: [], didnt_run: undefined, not_collected: undefined }, { ...changes(), findings: undefined }))
      .toEqual(["Not known: which sources were collected; which checks didn't run; what wasn't collected; which earlier findings and ports weren't checked."]);
  });
});
