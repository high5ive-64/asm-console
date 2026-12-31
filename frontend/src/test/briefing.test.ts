import { describe, expect, it } from "vitest";
import type { ChangeFinding, Changes, Overview } from "../api";
import { type Part, sinceLast, unseen, verdict } from "../briefing";

const say = (ps: Part[]) => ps.map((p) => (typeof p === "string" ? p : p.text)).join("");
const links = (ps: Part[]) => ps.flatMap((p) => (typeof p === "string" ? [] : [p.to]));
const RISK = { tab: "risk", filter: {} }, CHANGES = { tab: "changes", filter: {} };

const reason = (level: "red" | "amber", text: string) => ({ level, count: 1, text, link: { tab: "findings" as const, filter: { tag: text } } });
const source = (ok: boolean, active = false) => ({ name: "x", short: "x", ok, active });
const overview = (over: Partial<Overview> = {}): Overview => ({
  rag: "green", reasons: [], what_if: null, not_collected: [], failed_stages: [], partial: false, status: "completed", sources: [source(true), source(true)], ...over,
} as unknown as Overview);
const f = (over: Partial<ChangeFinding> = {}): ChangeFinding => ({ area: "web", severity: "high", title: "t", host: "h", tool: "zap", ...over });
const changes = (findings: Partial<NonNullable<Changes["findings"]>> = {}): Changes => ({
  against: { id: "s1", finished_at: "2026-11-30T10:00:00+00:00", rag: "red" }, options: [], findings: { new: [], resolved: [], changed: [], not_checked: [], ...findings },
});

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
    expect(say(one.next)).toBe("Closing the item behind the amber rule would move the rating to 'Looks clear', for what this scan could check.");
    expect(links(one.next)).toEqual([RISK]);
  });

  it("calls a green rating clear only when everything was checked, and even then says what it doesn't prove", () => {
    const v = verdict(overview(), changes());
    expect([v.word, v.tone, say(v.why)]).toEqual(["Looks clear.", "green", "No rating rule fired."]);
    expect(say(v.next)).toBe("That doesn't prove nothing is wrong: it covers only what this scan could check.");
  });

  it.each([
    ["a failed stage", { failed_stages: ["zap"], partial: true }, changes()],
    ["a scan that finished with errors", { partial: true }, changes()],
    ["a skipped source", { sources: [source(true), source(false)] }, changes()],
    ["something not collected", { not_collected: ["buckets"] }, changes()],
    ["a cancelled scan", { status: "cancelled" }, changes()],
    ["a finding not checked", {}, changes({ not_checked: [f()] })],
  ])("never calls a green rating clear after %s", (_, over, c) => {
    const v = verdict(overview(over as Partial<Overview>), c);
    expect([v.word, v.tone]).toEqual(["Green, but not everything was checked.", "unsure"]);
  });

  it("doesn't call it clear while it can't tell what wasn't checked, or while the scan runs", () => {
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
    expect(lines(changes())).toEqual(["Nothing came back, is new or was fixed, in what this scan checked."]);
    expect(lines({ against: null, options: [] })).toEqual(["No earlier scan to compare with."]);
  });
});

describe("what the scan couldn't see", () => {
  const lines = (over: Partial<Overview>) => unseen(overview(over)).map((l) => say(l.parts));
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
    expect(lines({ sources: [] })).toEqual([]);
    expect(lines({ sources: [], not_collected: ["a"] })).toEqual(["Not collected: a. See coverage"]);
    expect(lines({ sources: [], not_collected: ["a", "b", "c"] })).toEqual(["Not collected: a; b… See all 3"]);
    expect(links(unseen(overview({ not_collected: ["a"] })).flatMap((l) => l.parts))).toEqual(["coverage", "coverage"]);
  });
});
