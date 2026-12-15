import { describe, expect, it } from "vitest";
import type { Finding, Issue, TriageHost } from "../api";
import { fmtHosts, hostSummary, hostsOf, inClass, overdueText, priorityRank, priorityTone, matchesWork, railSteps, rankIssues, sevDotClass, slaText, tilesOf, urgentFirst, WORK_STAGES, workDashboard, withConfidence, withTechnique, worstFirst } from "../transforms";
import { toolLabel } from "../stages";

const issue = (title: string, severity: string, count: number): Issue =>
  ({ key: `web|${title}`, title, severity, area: "web", fid: 1, count } as unknown as Issue);

describe("transforms", () => {
  it("never collapses critical or high issues into the tail", () => {
    const tiles = tilesOf([
      ...Array.from({ length: 6 }, (_, i) => issue(`high ${i}`, "high", 1)),
      ...Array.from({ length: 6 }, (_, i) => issue(`medium ${i}`, "medium", 50)),
    ]);
    const { head, tail } = rankIssues(tiles, 2, 5);
    expect(head.map((t) => t.severity)).toEqual(Array(6).fill("high"));
    expect(tail).toHaveLength(6);
    expect(rankIssues(tiles, 1, 99).head.every((t) => t.severity === "high")).toBe(true);
  });

  it("reads every host, falling back to the first", () => {
    expect(hostsOf({ host: "a", hosts: ["a", "b"] } as Finding)).toEqual(["a", "b"]);
    expect(hostsOf({ host: "a" } as Finding)).toEqual(["a"]);
    expect(fmtHosts(["a", "b", "c", "d", "e"])).toBe("a, b, c +2");
  });

  it("labels tools from the stage registry, with a readable fallback", () => {
    const reg = { stages: [], tools: { "intel-cve": { label: "KEV / EPSS", stage: "intel", folder: "intel" } } };
    expect(toolLabel("intel-cve", reg)).toBe("KEV / EPSS");
    expect(toolLabel("bbot:hunt", reg)).toBe("BBOT (hunt)");
    expect(toolLabel("mystery", reg)).toBe("mystery");
  });
});

describe("overdue chip (#28)", () => {
  it("shows only when the server flags the finding overdue", () => {
    expect(overdueText({ overdue: true, age_days: 10, sla_days: 7 })).toBe("Overdue · open 10d (SLA 7d)");
    expect(overdueText({ overdue: false, age_days: 3, sla_days: 7 })).toBeNull();
    expect(overdueText({})).toBeNull();
    expect(overdueText({ overdue: true, age_days: null, sla_days: 7 })).toBeNull();
  });
});

describe("Overview slide-out filters (#192)", () => {
  const f = (over: Partial<Finding>): Finding => ({ id: 1, area: "vulns", severity: "high", title: "t", group: "g", host: "a.test", ...over } as Finding);

  it("puts a host in the classes the card counts it in, a third-party host behind a CDN in two", () => {
    expect(inClass({ third_party: false, cdn: false }, "own")).toBe(true);
    expect(inClass({ third_party: true, cdn: true }, "own")).toBe(false);
    expect(inClass({ third_party: true, cdn: true }, "third")).toBe(true);
    expect(inClass({ third_party: true, cdn: true }, "cdn")).toBe(true);
  });

  it("picks the findings of one technique, and of one confidence (and severity) from the CVE matrix", () => {
    const fs = [f({ id: 1, attack: ["T1190"] }), f({ id: 2, attack: ["T1595"] }), f({ id: 3, version_confidence: "confirmed", severity: "critical" }), f({ id: 4, version_confidence: "confirmed" }), f({ id: 5, area: "web", version_confidence: "confirmed" })];
    expect(withTechnique(fs, "T1190").map((x) => x.id)).toEqual([1]);
    expect(withConfidence(fs, "confirmed").map((x) => x.id)).toEqual([3, 4]);   // only the vulns area, as the matrix counts
    expect(withConfidence(fs, "confirmed", "critical").map((x) => x.id)).toEqual([3]);
  });

  it("orders worst first, then by risk score", () => {
    const fs = [f({ id: 1, severity: "medium", risk: 90 }), f({ id: 2, severity: "high", risk: 10 }), f({ id: 3, severity: "high", risk: 50 })];
    expect([...fs].sort(worstFirst).map((x) => x.id)).toEqual([3, 2, 1]);
  });
});

describe("severity dots (#195)", () => {
  it("is red for critical and high, amber for medium, grey for the rest, never the green of .sg-dot", () => {
    expect(sevDotClass("critical")).toBe("sev-dot sev-bad");
    expect(sevDotClass("high")).toBe("sev-dot sev-bad");
    expect(sevDotClass("medium")).toBe("sev-dot sev-warn");
    expect(sevDotClass("low")).toBe("sev-dot sev-low");
    expect(sevDotClass("info")).toBe("sev-dot sev-low");
    expect(sevDotClass(null)).toBe("sev-dot sev-none");
    for (const v of ["critical", "high", "medium", "low", undefined]) expect(sevDotClass(v)).not.toMatch(/sg-/);
  });
});

describe("the Work tab's order of work (#205)", () => {
  it("orders stages identify, owner, escalate, waiting, closed", () => {
    expect(WORK_STAGES.map((x) => x.id)).toEqual(["identify", "owner", "escalate", "waiting", "closed"]);
  });
  it("ranks P1 first and a host with no priority last", () => {
    expect(["P3", null, "P1", "P4", "P2"].map(priorityRank)).toEqual([3, 9, 1, 4, 2]);
    expect(priorityRank(undefined)).toBe(9);
  });
  it("tones P1 bad, P2 warn and the rest muted", () => {
    expect(["P1", "P2", "P3", "P4", null].map(priorityTone)).toEqual(["bad", "warn", "muted", "muted", "muted"]);
  });
  it("says how much time is left, or how overdue", () => {
    const sla = { target_days: 7, age_days: 4, left_days: 3, overdue: false, due: "2026-12-17" };
    expect(slaText(sla)).toBe("3 d left of 7");
    expect(slaText({ ...sla, age_days: 10, left_days: -3, overdue: true })).toBe("overdue 3 d");
    expect(slaText(null)).toBe("no clock yet");
    expect(slaText(undefined)).toBe("no clock yet");
  });
});

describe("the lifecycle rail (#214)", () => {
  const row = (stage: string, ticket_state: string | null = null) => ({ stage, ticket_state }) as Parameters<typeof railSteps>[0][number];
  const states = (rows: ReturnType<typeof row>[], o = {}) => railSteps(rows, o).map((s) => `${s.id}:${s.state}`).join(" ");

  it("marks the furthest-behind open host as now", () => {
    expect(states([row("waiting", "open"), row("owner")])).toBe("found:done identified:done owner:now escalate:todo ticket:todo fixed:todo verified:todo");
    expect(states([row("identify"), row("waiting")])).toBe("found:done identified:now owner:todo escalate:todo ticket:todo fixed:todo verified:todo");
    expect(states([row("escalate")])).toContain("escalate:now ticket:todo");
  });
  it("is at the ticket step once every host has one, and fixed only when every ticket is closed", () => {
    expect(states([row("waiting", "open"), row("waiting", "closed")])).toContain("escalate:done ticket:now fixed:todo");
    expect(states([row("waiting", "closed"), row("waiting", "closed")])).toContain("ticket:done fixed:done verified:todo");
  });
  it("ignores hosts that are not ours, and is complete when none are open", () => {
    expect(states([row("closed"), row("waiting", "open")])).toContain("ticket:now");
    expect(states([row("closed")])).toContain("ticket:done fixed:todo");
  });
  it("keeps Fixed and Verified informational, with a hook for the Verified outcome", () => {
    const steps = railSteps([row("waiting", "closed") as never], { verified: true });
    expect(steps.filter((s) => s.info).map((s) => s.id)).toEqual(["fixed", "verified"]);
    expect(steps.at(-1)?.state).toBe("done");
  });
  it("shows one host as a one-host summary", () => {
    const work = { stage: "waiting", priority: "P2", why: [], crown_links: [], first_seen: null, sla: null } as never;
    expect(hostSummary({ work, owner: null, team: "Platform", ticket: "OPS-1", ticket_state: "open" })).toEqual(
      { hosts: 1, stages: { waiting: 1 }, owners: ["Platform"], priority: "P2", tickets: [{ ticket: "OPS-1", state: "open" }] });
    expect(hostSummary({ owner: null })).toBeUndefined();
  });
});

const wh = (host: string, stage: string, pri: string | null, left: number | null, owner: string | null = null, issues = 0, target = 14): TriageHost =>
  ({ host, issues, is_live: true, owner, team: owner ? "Net" : null,
    work: { stage, priority: pri, why: [], crown_links: [], first_seen: null,
      sla: left === null ? null : { target_days: target, age_days: target - left, left_days: left, overdue: left < 0, due: "" } } } as unknown as TriageHost);

describe("work dashboard (#215)", () => {
  const hosts = [
    wh("a", "identify", "P1", -5), wh("b", "owner", "P1", 2, "ann", 3), wh("c", "owner", "P2", 20, "ann", 1, 30), wh("d", "escalate", "P2", 3.5, "bob"),
    wh("e", "waiting", "P3", -1, "bob"), wh("f", "closed", null, null), wh("g", "owner", "P4", 40, null, 0, 90),
  ];
  const d = workDashboard(hosts);
  it("counts the headline numbers from open hosts only", () => {
    expect(d).toMatchObject({ open: 6, overdue: 2, oldestOverdue: 5, dueSoon: 1, noOwner: 2, waiting: 1 });
  });
  it("flags only the longest open step as the bottleneck", () => {
    expect(d.stages.map((s) => s.n)).toEqual([1, 3, 1, 1, 1]);
    expect(d.stages.filter((s) => s.bottleneck).map((s) => s.id)).toEqual(["owner"]);
    expect(workDashboard([wh("x", "closed", null, null)]).stages.some((s) => s.bottleneck)).toBe(false);
  });
  it("splits SLA health into on track, due soon (3 days or a quarter of the target) and overdue", () => {
    expect(d.health.find((h) => h.p === "P1")).toMatchObject({ ok: 0, soon: 1, over: 1, total: 2 });
    expect(d.health.find((h) => h.p === "P2")).toMatchObject({ ok: 1, soon: 1, over: 0 });   // 20 of 30 left is on track; 3.5 left is within 25% of 14
    expect(workDashboard([wh("q", "owner", "P4", 20, null, 0, 80)]).health[3]).toMatchObject({ ok: 0, soon: 1 });   // 20 <= 80 / 4
  });
  it("lists the most urgent first, and groups owners with the unowned apart", () => {
    expect(d.next.map((h) => h.host).slice(0, 3)).toEqual(["a", "b", "d"])   // P1 by least time left, then P2;
    expect(workDashboard(hosts, 2).next).toHaveLength(2);
    expect(d.owners).toEqual([{ owner: "bob", team: "Net", open: 2, overdue: 1 }, { owner: "ann", team: "Net", open: 2, overdue: 0 }]);
  });
  it("filters with the same rules the tiles count by", () => {
    const n = (f: Parameters<typeof matchesWork>[1]) => hosts.filter((h) => matchesWork(h, f)).length;
    expect([n({ stage: "open" }), n({ overdue: true }), n({ due: true }), n({ owner: "none" }), n({ owner: "ann" }), n({ stage: "waiting" }), n({ priority: "P1" }), n({ stage: "all" })])
      .toEqual([d.open, d.overdue, d.dueSoon, d.noOwner, 2, d.waiting, 2, 7]);
    expect(matchesWork(hosts[5], { owner: "none" })).toBe(false);   // a closed host is never "no owner"
  });
  it("orders ties by issues, then liveness, then name", () => {
    const x = wh("x", "owner", "P2", 5, null, 1), y = wh("y", "owner", "P2", 5, null, 4);
    expect([x, y].sort(urgentFirst).map((h) => h.host)).toEqual(["y", "x"]);
  });
});
