import { describe, expect, it } from "vitest";
import type { Finding } from "../api";
import type { QueueHost } from "../workQueue";
import { bounces, canRestore, changing, choicesFor, coverOf, effectOf, namedIn, expected, leaveOut, matchesAfter, nextStep, restoreBatches, sameDecision } from "../decision";

const NOW = new Date("2026-12-10T12:00:00Z");
const f = (o: Partial<Finding> = {}): Finding =>
  ({ id: 1, title: "t1", severity: "high", status: "observation", status_reason: null, note: null, status_at: null, hosts: ["a.example"], hosts_resolved: [], cves: [], source_tool: "zap", top_priority: false, risk_band: "high", ...o } as Finding);
const host = (h: string, stage: string, o: Partial<QueueHost> = {}): QueueHost => ({ host: h, decision: "ours_unrecorded", owner: null, team: null, ticket: null, ticket_state: null, ticket_at: null, work: { stage }, ...o } as QueueHost);
const map = (...hs: QueueHost[]) => new Map(hs.map((h) => [h.host, h]));
const held = host("a.example", "waiting", { owner: "Ann", ticket: "https://x/1", ticket_state: "open", ticket_at: "2026-12-05T00:00:00Z",
  work: { stage: "waiting", first_seen: "2026-12-01T00:00:00Z", sla: { target_days: 30, age_days: 9, left_days: 21, overdue: false, due: "2026-12-31" } } as QueueHost["work"] });
const urgentHeld = f({ first_seen: "2026-12-01T00:00:00Z", urgent_since: "2026-12-01T00:00:00Z", hosts_first_seen: { "a.example": "2026-12-01T00:00:00Z" } });

describe("what a decision covers", () => {
  it("leaves top-priority findings out of a group, and one whose priority isn't known, but never out of a decision on one", () => {
    const top = f({ id: 2, top_priority: true }), unknown = f({ id: 3, top_priority: undefined });
    expect(leaveOut([f(), top, unknown])).toEqual({ items: [f()], held: [top, unknown] });
    expect(leaveOut([top])).toEqual({ items: [top], held: [] });
  });
  it("in a list's selection, leaves it out even when it is the only one", () => {
    const top = f({ top_priority: true });
    expect(leaveOut([top], true)).toEqual({ items: [], held: [top] });
    expect(leaveOut([f()], true)).toEqual({ items: [f()], held: [] });
  });
  it("doesn't write a status a finding already has, unless that is all there is", () => {
    const v = f({ id: 2, status: "verified" });
    expect(changing([f(), v], "verified")).toEqual([f()]);
    expect(changing([v], "verified")).toEqual([v]);
  });
  it("offers what fits the status", () => {
    expect(choicesFor([f()])).toEqual(["real", "fp", "host", "send"]);
    expect(choicesFor([f({ status: "verified" })])).toEqual(["fp", "host", "send", "reopen"]);
    expect(choicesFor([f({ status: "false_positive" })])).toEqual(["real", "reopen"]);
    expect(choicesFor([f({ status: "resolved" })])).toEqual(["real", "fp"]);
  });
  it("counts a host's open findings and names the top-priority ones", () => {
    const all = [f({ title: "one", top_priority: true }), f({ id: 2, hosts: ["b.example", "a.example"], hosts_resolved: ["a.example"] }), f({ id: 3, status: "resolved" }), f({ id: 4, status: "false_positive" }), f({ id: 5, status: "verified" }), f({ id: 6, hosts: undefined, host: "a.example" })];
    expect(coverOf(all, "a.example")).toEqual({ open: 3, top: ["one"] });
  });
});

describe("what each choice says it will do", () => {
  const real = (...fs: Finding[]) => effectOf("verified", fs, map(), NOW).join(" ");
  it("real: stays open, and a CVE finding needs a new check when a different version is read", () => {
    expect(real(f())).toContain("stays open");
    expect(real(f())).not.toContain("version");
    expect(real(f({ cves: ["CVE-2024-1"] }))).toMatch(/names another CVE/);
    expect(real(f({ source_tool: "intel-cve", cves: ["CVE-2024-1"] }))).toMatch(/reads a different version.*opens again for a new check/);
  });
  it("says what comes back when a dismissed or fixed finding is opened again", () => {
    expect(real(f({ status: "false_positive", status_reason: "backport" }))).toMatch(/counts as open again.*reason is removed/);
    expect(real(f({ status: "resolved", hosts: ["a.example", "b.example"], hosts_resolved: ["a.example", "b.example"] }))).toContain("opens again on all 2 hosts");
  });
  it("warns before a fixed finding is changed: no undo, and the ticket link goes", () => {
    expect(real(f({ status: "resolved", resolved_by: "ticket" }))).toMatch(/ticket.*can't be undone here/i);
    expect(real(f({ status: "resolved", hosts_resolved_by: { "a.example": "ticket" } }))).toMatch(/ticket/);
    expect(real(f({ status: "resolved", resolved_by: "manual" }))).not.toMatch(/ticket/);
    expect(effectOf("false_positive", [f({ status: "resolved", resolved_by: "ticket" })], map(), NOW).join(" ")).toMatch(/can't be undone here/i);
  });
  it("gives the same warning for a dismissed finding whose hosts a ticket had fixed", () => {
    const fp = f({ status: "false_positive", status_reason: "config", hosts: ["a.example", "b.example"], hosts_resolved: ["a.example", "b.example"], hosts_resolved_by: { "a.example": "ticket", "b.example": "manual" } });
    for (const to of ["verified", "observation"] as const) expect(effectOf(to, [fp], map(), NOW).join(" ")).toMatch(/Hosts marked fixed open again.*A closed ticket.*can't be undone here/);
    expect(real({ ...fp, hosts_resolved: ["a.example"] })).not.toMatch(/ticket/);      // still open on one: its marks stay
  });
  it("says a decision carries on only once every copy has it, when another copy doesn't", () => {
    const a = f(), copy = f({ id: 2, title: "t1 (3 instances)", evidence_ref: "192.0.2.2:443" });
    const said = (to: "verified" | "false_positive", items: Finding[], all: Finding[]) => effectOf(to, items, map(), NOW, all).join(" ");
    expect(said("verified", [a], [a, copy])).toContain("Once every copy of it is marked real, later scans that find it again keep it marked real");
    expect(said("false_positive", [a], [a, copy])).toContain("only once every copy of it is dismissed");
    for (const other of [{ ...copy, status: "verified" as const }, { ...copy, status: "resolved" as const }, { ...copy, host: "b.example" }, { ...copy, title: "t2" }]) expect(said("verified", [{ ...a, host: "a.example" }], [a, { ...other, host: other.host ?? "a.example" }])).not.toContain("every copy");
    expect(said("verified", [a, copy], [a, copy])).not.toContain("every copy");
    expect(said("false_positive", [a], [a])).not.toContain("every copy");
  });
  it("knows a CVE is named only by its whole id", () => {
    expect(namedIn("pan-os 10.2: CVE-2024-3400", "CVE-2024-3400")).toBe(true);
    expect(namedIn("pan-os 10.2: CVE-2024-3400", "CVE-2024-340")).toBe(false);
  });
  it("counts the ones that can't be put back", () => {
    expect(real(f(), f({ id: 2, status: "false_positive", status_reason: null }))).toContain("1 of these 2 can't be undone here");
  });
  it("says when a finding its owner has would come back to you, and that undo doesn't change that", () => {
    expect(bounces(urgentHeld, map(held), NOW)).toBe(true);
    expect(effectOf("verified", [urgentHeld], map(held), NOW).join(" ")).toMatch(/comes back to Needs you.*Undo doesn't move it back/);
    expect(effectOf("false_positive", [urgentHeld], map(held), NOW).join(" ")).toMatch(/If you undo this, it comes back to Needs you/);
    expect(bounces(f({ ...urgentHeld, severity: "low", risk_band: "low" }), map(held), NOW)).toBe(false);
    expect(bounces(urgentHeld, map(), NOW)).toBe(false);
  });
  it("false positive: undo may bring back another due date", () => {
    expect(effectOf("false_positive", [f()], map(), NOW).join(" ")).toMatch(/due date may be worked out again/);
  });
  it("reopen: says it is unchecked again", () => {
    expect(effectOf("observation", [f({ status: "verified" })], map(), NOW).join(" ")).toMatch(/not checked/);
  });
});

describe("the suggested next step", () => {
  const step = (x: Partial<Finding>, ...hs: QueueHost[]) => nextStep([f(x)], map(...hs), NOW);
  it("suggests Real only when the scan confirmed it", () => {
    expect(step({ version_confidence: "confirmed" }, host("a.example", "escalate"))).toMatchObject({ choice: "real" });
    for (const c of ["probable", "unconfirmed", null] as const) expect(step({ version_confidence: c }, host("a.example", "escalate")).choice).toBeNull();
    expect(step({ version_confidence: "probable" }).text).toMatch(/Not proven yet/);
  });
  it("says what a confirmed CVE finding rests on: the version the scan read", () => {
    expect(step({ version_confidence: "confirmed", cves: ["CVE-2024-1"] })).toEqual({ choice: "real", text: "The version the scan read is in the affected range, and nobody has decided yet." });
    expect(step({ version_confidence: "confirmed" }).text).toBe("The scan confirmed it, and nobody has decided yet.");
  });
  it.each<[string, Partial<Finding>, QueueHost[], RegExp]>([
    ["new since the ticket", { hosts_first_seen: { "a.example": "2026-12-08T00:00:00Z" } }, [held], /^New since Ann was given this host\. /],
    ["back after being fixed", { regression: 1 }, [held], /^Came back after being marked fixed\. /],
    ["on a host whose ticket was reopened", {}, [{ ...held, work: { ...held.work!, outcome: "reopened" } } as QueueHost], /^Its host's ticket was closed, but problems remain\. /],
    ["overdue", { overdue: true, age_days: 9, sla_days: 7 }, [held], /^Late by 2 days\. /],
    ["also open on a host nobody knows", { hosts: ["a.example", "b.example"] }, [held], /^High risk\. /],
  ])("doesn't say its owner has an urgent finding %s", (_, o, hs, why) => {
    const open = step({ ...urgentHeld, version_confidence: "confirmed", ...o }, ...hs), real = step({ ...urgentHeld, status: "verified", ...o }, ...hs);
    expect(open).toEqual({ choice: "real", text: expect.stringMatching(why) });
    expect(open.text).toContain("The scan confirmed it");
    expect(real).toEqual({ choice: null, text: expect.stringMatching(why) });
    expect(real.text).toContain("It is real. Its host already has a ticket.");
  });
  it("suggests Send only for a real finding on a host with an owner and no ticket", () => {
    expect(step({ status: "verified" }, host("a.example", "escalate", { owner: "Ann" }))).toEqual({ choice: "send", text: "It is real, Ann owns a.example, and there is no ticket yet." });
    expect(step({ status: "verified" }, host("a.example", "owner"))).toEqual({ choice: null, text: "It is real. Next, name an owner for a.example." });
    expect(step({ status: "verified" }, host("a.example", "identify")).text).toContain("whose a.example is");
    expect(step({ ...urgentHeld, status: "verified" }, held)).toEqual({ choice: null, text: "It is with Ann." });
    expect(step({ status: "verified" }, { ...held, ticket_state: "closed" }).text).toContain("ticket is closed");
    expect(step({ status: "verified" }).choice).toBeNull();
  });
  it("names the owner of late work that can wait, and says how late it is", () => {
    const calm = { ...urgentHeld, severity: "low", risk_band: "low", urgent_since: null, overdue: true, age_days: 9, sla_days: 7 };
    expect(step(calm, held)).toEqual({ choice: null, text: "It is with Ann, late by 2 days." });
    const two = { ...calm, hosts: ["a.example", "b.example"], hosts_first_seen: {} };
    expect(step(two, held, { ...held, host: "b.example", owner: "Bo" }).text).toBe("It is with 2 owners, late by 2 days.");
  });
  it("suggests nothing for a closed finding, one its owner has, or a host that isn't ours", () => {
    expect(step({ status: "false_positive" }).choice).toBeNull();
    expect(step({ status: "resolved" }).choice).toBeNull();
    expect(step({ ...urgentHeld, version_confidence: "confirmed" }, held)).toEqual({ choice: null, text: "It is with Ann." });
    expect(step({ version_confidence: "confirmed" }, host("a.example", "closed", { decision: "not_ours" }))).toMatchObject({ choice: null, text: expect.stringContaining("not ours") });
  });
  it("never suggests False positive or Not ours, whatever the facts", () => {
    for (const status of ["observation", "verified", "false_positive", "resolved"] as const) for (const c of ["confirmed", "probable", "unconfirmed", null] as const) for (const s of ["identify", "owner", "escalate", "waiting", "closed"])
      expect([null, "real", "send"]).toContain(step({ status, version_confidence: c, top_priority: true }, host("a.example", s)).choice);
  });
  it("suggests nothing for a group at different steps", () => {
    expect(nextStep([f({ version_confidence: "confirmed" }), f({ id: 2 })], map(), NOW).choice).toBeNull();
    expect(nextStep([f({ version_confidence: "confirmed" }), f({ id: 2, version_confidence: "confirmed" })], map(), NOW).choice).toBe("real");
  });
});

describe("undo", () => {
  it("can put back any open status, and a false positive whose reason the server would take again", () => {
    expect(canRestore(f({ note: "n" }))).toBe(true);
    expect(canRestore(f({ status: "verified" }))).toBe(true);
    const fp = { status: "false_positive", status_reason: "backport" } as const;
    expect(canRestore(f(fp))).toBe(true);
    expect(canRestore(f({ ...fp, status_reason: null }))).toBe(false);
    expect(canRestore(f({ ...fp, status_reason: "other" }))).toBe(false);
    expect(canRestore(f({ ...fp, top_priority: true }))).toBe(false);
    expect(canRestore(f({ ...fp, top_priority: true, note: "checked" }))).toBe(true);
  });
  it("can't put back a fixed finding, nor a false positive that was fixed on every host first", () => {
    expect(canRestore(f({ status: "resolved" }))).toBe(false);
    expect(canRestore(f({ status: "false_positive", status_reason: "backport", hosts_resolved: ["a.example"] }))).toBe(false);
  });
  it("sends each earlier status, reason and note back exactly, one request per distinct one", () => {
    const a = f({ id: 1, note: "x" }), b = f({ id: 2, note: "x" }), c = f({ id: 3, status: "verified" }), d = f({ id: 4, status: "false_positive", status_reason: "config", note: "off" });
    expect(restoreBatches([a, b, c, d])).toEqual([
      { ids: [1, 2], status: "observation", note: "x" }, { ids: [3], status: "verified", note: "" }, { ids: [4], status: "false_positive", reason: "config", note: "off" },
    ]);
  });
  it("knows a finding changed since: status, reason, note, a host fixed, or the same status set again", () => {
    const before = f({ note: "old" }), want = expected(before, "false_positive", { reason: "config", note: "new" });
    const now = { ...before, status: "false_positive", status_reason: "config", note: "new", status_at: "T1" } as Finding;
    expect(matchesAfter(now, want)).toBe(true);
    const after = { ...want, status_at: "T1" };
    expect(matchesAfter(now, after)).toBe(true);
    for (const o of [{ status: "verified" }, { status_reason: "other" }, { note: "newer" }, { hosts_resolved: ["a.example"] }, { status_at: "T2" }] as Partial<Finding>[]) expect(matchesAfter({ ...now, ...o }, after)).toBe(false);
    expect(matchesAfter(undefined, after)).toBe(false);
    expect(expected(before, "verified", {})).toMatchObject({ status: "verified", status_reason: null, note: "old" });
  });
  it("compares what a person decided before saving over it", () => {
    expect(sameDecision(f({ note: null }), f({ note: "" }))).toBe(true);
    expect(sameDecision(f(), f({ status: "verified" }))).toBe(false);
    expect(sameDecision(f(), f({ hosts_resolved: ["a.example"] }))).toBe(false);
  });
});
