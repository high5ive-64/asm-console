import { describe, expect, it } from "vitest";
import type { Asset, AttackPath, Finding, Issue, TriageHost, WorkFix, WorkFixHost } from "../api";
import { dnsMarks, findingLabels, openIdsByHost, findingsOn, matchesStatus, matchesWork, urgentFirst, workDashboard, fixCounts, groupByOwner, narrowFixes, ageing, crownRisk, likeliestPaths, openRegressions, overdueHosts, riskBreakdown, topScored, fmtHosts, hostSummary, hostsOf, inClass, overdueText, priorityRank, priorityTone, railSteps, rankIssues, sevDotClass, slaText, tilesOf, trendModel, WORK_STAGES, withConfidence, withTechnique, worstFirst, observedVsTheoretical, openBySeverity, openLine, serviceKind, servicesSummary, findingsNetChange, pathBreak, sharedStart, hostsChange, earlierRating, daysAgo } from "../transforms";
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

describe("the By fix lens helpers (#217)", () => {
  const host = (h: string, over: Partial<WorkFixHost> = {}): WorkFixHost =>
    ({ host: h, stage: "escalate", priority: "P3", owner: null, team: null, ticket: null, ticket_state: null, sla: null, findings: 1, ...over });
  const sla = (left: number) => ({ target_days: 14, age_days: 14 - left, left_days: left, overdue: left < 0, due: "2030-01-01" });
  const fix = (key: string, hosts: WorkFixHost[]): WorkFix =>
    ({ key, fix: key, titles: [], priority: "P3", hosts, counts: { findings: hosts.length, hosts: hosts.length, owners: 0 } });

  it("narrows to the shown hosts, recounts, and puts the most urgent fix first", () => {
    const a = fix("a", [host("h1", { priority: "P2" }), host("h2", { priority: "P1", owner: "ann" })]);
    const b = fix("b", [host("h3", { sla: sla(-1) }), host("h4", { sla: sla(3), team: "Ops" })]);
    const c = fix("c", [host("h5")]);
    const out = narrowFixes([c, b, a], new Set(["h1", "h3", "h4", "h2"]));
    expect(out.map((f) => f.key)).toEqual(["a", "b"]);                      // c has no shown host; a's worst is P1
    expect(out[0].priority).toBe("P1");
    expect(narrowFixes([a], new Set(["h1"]))[0]).toMatchObject({ priority: "P2", counts: { findings: 1, hosts: 1, owners: 0 } });
    expect(out[1].counts).toEqual({ findings: 2, hosts: 2, owners: 1 });
    expect(narrowFixes([a], new Set(["zzz"]))).toEqual([]);
  });

  it("orders ties by least SLA left, then most findings, and overlays a just-saved owner", () => {
    const x = fix("x", [host("h1", { sla: sla(9) })]);
    const y = fix("y", [host("h2", { sla: sla(2) })]);
    const z = fix("z", [host("h3", { sla: sla(2), findings: 4 })]);
    expect(narrowFixes([x, y, z], new Set(["h1", "h2", "h3"])).map((f) => f.key)).toEqual(["z", "y", "x"]);
    const o = narrowFixes([x], new Set(["h1"]), new Map([["h1", { owner: "bo", ticket: "T-1" }]]))[0];
    expect(o.hosts[0]).toMatchObject({ owner: "bo", ticket: "T-1" });
    expect(o.counts.owners).toBe(1);
  });

  it("groups hosts by owner, then team, with No owner last", () => {
    const g = groupByOwner([host("a"), host("b", { owner: "zed" }), host("c", { team: "Ops" }), host("d", { owner: "zed" }), host("e", { owner: "amy", team: "Ops" })]);
    expect(g.map((x) => x.owner)).toEqual(["amy", "Ops", "zed", null]);
    expect(g[2].hosts.map((h) => h.host)).toEqual(["b", "d"]);
  });

  it("counts overdue, to escalate and waiting hosts", () => {
    expect(fixCounts([host("a", { sla: sla(-2) }), host("b", { stage: "waiting" }), host("c"), host("d", { stage: "owner" })])).toEqual({ overdue: 1, escalate: 2, waiting: 1 });
  });
});

describe("the lifecycle rail (#214)", () => {
  const row = (stage: string, ticket_state: string | null = null, outcome: "verified" | "reopened" | null = null) =>
    ({ stage, ticket_state, outcome }) as Parameters<typeof railSteps>[0][number];
  const states = (rows: ReturnType<typeof row>[]) => railSteps(rows).map((s) => `${s.id}:${s.state}`).join(" ");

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
  it("is Verified only once every open host is verified, and keeps Fixed informational", () => {
    const steps = railSteps([row("waiting", "closed", "verified"), row("waiting", "closed", "verified")]);
    expect(steps.filter((s) => s.info).map((s) => s.id)).toEqual(["fixed"]);
    expect(steps.at(-1)).toMatchObject({ label: "Verified", state: "done" });
    expect(states([row("waiting", "closed", "verified"), row("waiting", "closed")])).toContain("verified:todo");
    expect(states([row("closed", null, null)])).toContain("verified:todo");
  });
  it("turns Verified into a current Reopened step when any open host is reopened (#231)", () => {
    const last = railSteps([row("waiting", "closed", "verified"), row("waiting", "closed", "reopened")]).at(-1);
    expect(last).toMatchObject({ label: "Reopened", state: "now", bad: true });
    expect(railSteps([row("waiting", "closed", "verified")]).at(-1)?.bad).toBeUndefined();
  });
  it("shows one host as a one-host summary", () => {
    const work = { stage: "waiting", priority: "P2", why: [], crown_links: [], first_seen: null, sla: null } as never;
    expect(hostSummary({ work, owner: null, team: "Platform", ticket: "OPS-1", ticket_state: "open" })).toEqual(
      { hosts: 1, stages: { waiting: 1 }, owners: ["Platform"], priority: "P2", tickets: [{ ticket: "OPS-1", state: "open" }] });
    expect(hostSummary({ owner: null })).toBeUndefined();
  });
});

describe("risk dashboard helpers (#218)", () => {
  const f = (o: Partial<Finding>): Finding => ({ id: 1, area: "web", status: "observation", risk: 10, risk_band: "low", ...o } as Finding);
  const fs = [f({ id: 1, risk: 90, risk_band: "critical", age_days: 100, overdue: true, regression: 1 }), f({ id: 2, area: "tls", risk: 40, risk_band: "medium", age_days: 40 }),
    f({ id: 3, status: "resolved", risk: 99, age_days: 500, overdue: true }), f({ id: 4, risk: undefined, risk_band: undefined })];
  it("counts only open findings by band and area", () => {
    expect(riskBreakdown(fs)).toEqual({ open: 3, byBand: { critical: 1, medium: 1, unscored: 1 }, byArea: { web: 2, tls: 1 } });
  });
  it("ranks open scored findings", () => expect(topScored(fs, 5).map((x) => x.id)).toEqual([1, 2]));
  it("buckets ageing and finds the overdue", () => {
    const a = ageing(fs);
    expect(a.oldest).toBe(100);
    expect(a.over).toEqual({ 30: 2, 60: 1, 90: 1 });
    expect(a.overdue.map((x) => x.id)).toEqual([1]);
    expect(ageing([]).oldest).toBeNull();
  });
  it("lists open regressions", () => expect(openRegressions(fs).map((x) => x.id)).toEqual([1]));
  it("orders paths by likelihood, then score", () => {
    const p = (id: string, likelihood: string, score: number) => ({ id, likelihood, score }) as AttackPath;
    expect(likeliestPaths([p("a", "theoretical", 9), p("b", "observed", 1), p("c", "observed", 5)], 2).map((x) => x.id)).toEqual(["c", "b"]);
  });
  describe("breaking an attack path", () => {
    const step = (technique: string, evidence: AttackPath["steps"][number]["evidence"] = {}) => ({ technique, evidence, description: `about ${technique}` });
    const path = (...steps: ReturnType<typeof step>[]) => ({ id: "kev-1", steps }) as unknown as AttackPath;
    const th = (host: string, o: Partial<TriageHost> = {}) => ({ host, ...o }) as TriageHost;
    it("links the findings of every step, once each", () => {
      const b = pathBreak(path(step("a", { host: "x", finding_id: 7 }), step("b", { finding_id: 9 }), step("c", { finding_id: 7 }), step("d")), []);
      expect(b.findings).toEqual([{ id: 7, title: "about a" }, { id: 9, title: "about b" }]);
    });
    it("groups the first step's hosts by owner, else team, with no owner last", () => {
      const b = pathBreak(path(step("a", { hosts: ["n", "x", "y", "z"] }), step("b", { hosts: ["later"] })),
        [th("n"), th("x", { owner: "Ana" }), th("y", { team: "Web" }), th("z", { owner: "Ana" }), th("later", { owner: "Bo" })]);
      expect(b.owners.map((o) => [o.owner, o.hosts])).toEqual([["Ana", ["x", "z"]], ["Web", ["y"]], [null, ["n"]]]);
      expect(b.unknown).toEqual([]);
    });
    it("ties each ticket to its own hosts, with or without an owner", () => {
      const b = pathBreak(path(step("a", { hosts: ["a", "b", "c", "d", "e"] })),
        [th("a", { owner: "Ana", ticket: "T-1", ticket_state: "open" }), th("b", { owner: "Ana" }), th("c", { owner: "Ana", ticket: "T-1", ticket_state: "open" }), th("d"), th("e", { ticket: "T-2", ticket_state: "closed" })]);
      expect(b.owners).toEqual([
        { owner: "Ana", ticket: "T-1", closed: false, hosts: ["a", "c"] }, { owner: "Ana", ticket: null, closed: false, hosts: ["b"] },
        { owner: null, ticket: null, closed: false, hosts: ["d"] }, { owner: null, ticket: "T-2", closed: true, hosts: ["e"] },
      ]);
    });
    it("names the weak hosts, not the protected ones, when agent/MCP sign-in is inconsistent", () => {
      const p = { ...path(step("a", { hosts: ["safe", "weak"] }), step("b", { hosts: ["weak"] })), id: "mcp-inconsistent-tools" };
      expect(pathBreak(p, [th("safe", { owner: "Ana" }), th("weak", { owner: "Bo" })]).owners.map((o) => [o.owner, o.hosts])).toEqual([["Bo", ["weak"]]]);
    });
    it("doesn't call a host unowned when the triage list doesn't have it", () => {
      const b = pathBreak(path(step("a", { host: "gone" })), [th("x")]);
      expect(b).toEqual({ findings: [], owners: [], unknown: ["gone"] });
    });
    it("copes with a first step that names no host, and a path with no steps", () => {
      for (const p of [path(step("a")), path()]) expect(pathBreak(p, [th("x")])).toEqual({ findings: [], owners: [], unknown: [] });
    });
    it("finds the start most paths share, only when more than one does", () => {
      expect(sharedStart([path(step("a")), path(step("b")), path(step("b"))])).toEqual({ technique: "b", n: 2 });
      expect(sharedStart([path(step("a")), path(step("b"))])).toBeNull();
      expect(sharedStart([])).toBeNull();
    });
  });
  const h = (host: string, o: Partial<TriageHost>): TriageHost => ({ host, issues: 0, ...o }) as TriageHost;
  it("finds crown jewels with issues or linked to a risky host", () => {
    const hosts = [h("crown", { criticality: "crown_jewel", issues: 2 }), h("quiet", { criticality: "crown_jewel" }), h("shared", { criticality: "crown_jewel" }),
      h("web", { work: { crown_links: ["shared"] } as TriageHost["work"] })];
    expect(crownRisk(hosts)).toEqual([{ host: "crown", issues: 2, via: [] }, { host: "shared", issues: 0, via: ["web"] }]);
  });
  it("lists hosts past SLA, worst first, not closed", () => {
    const w = (left: number, stage = "escalate") => ({ stage, sla: { overdue: left < 0, left_days: left } }) as TriageHost["work"];
    expect(overdueHosts([h("a", { work: w(-2) }), h("b", { work: w(-9) }), h("c", { work: w(-5, "closed") }), h("d", { work: w(3) })]).map((x) => x.host)).toEqual(["b", "a"]);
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
  it("counts a host with no clock in its priority, as the list the row opens does", () => {
    const hs = [wh("a", "owner", "P3", null), wh("b", "owner", "P3", 9)];
    expect(workDashboard(hs).health[2]).toEqual({ p: "P3", ok: 1, soon: 0, over: 0, total: 2 });
    expect(hs.filter((h) => matchesWork(h, { priority: "P3" }))).toHaveLength(2);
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

describe("matchesStatus (#402)", () => {
  const f = (o: Partial<Finding>): Finding => ({ id: 1, status: "observation", ...o } as Finding);
  const all = [f({ id: 1, on_ticket: true }), f({ id: 2, on_ticket: false }), f({ id: 3, status: "verified" }), f({ id: 4, status: "resolved", fixed_by: "ticket" }),
    f({ id: 5, status: "resolved", fixed_by: "hand", resolved_by: "manual" }), f({ id: 6, status: "false_positive" })];
  it.each([["open", [1, 2, 3]], ["open-ticket", [1]], ["open-no-ticket", [2, 3]], ["resolved", [4, 5]], ["resolved-ticket", [4]], ["resolved-hand", [5]],
    ["false_positive", [6]], ["verified", [3]], ["all", [1, 2, 3, 4, 5, 6]]] as const)("%s", (want, ids) => {
    expect(all.filter((x) => matchesStatus(x, want)).map((x) => x.id)).toEqual(ids);
  });
});

describe("findingsOn (#402)", () => {
  const f = (o: Partial<Finding>): Finding => ({ status: "observation", host: "a", hosts: ["a"], ...o } as Finding);
  it("splits by what is resolved on that host, not on the finding's last one", () => {
    const all = [f({ id: 1 }), f({ id: 2, hosts: ["a", "b"], hosts_resolved: ["b"], hosts_resolved_by: { b: "ticket" } }),
      f({ id: 3, hosts: ["a", "b"], status: "resolved", resolved_by: "manual", hosts_resolved: ["a", "b"], hosts_resolved_by: { a: "manual", b: "ticket" } }), f({ id: 4, hosts: ["b"], status: "false_positive" })];
    const on = (h: string[]) => { const r = findingsOn(all, h); return [r.open.map((x) => x.id), r.resolved.map((x) => [x.f.id, x.by])]; };
    expect(on(["b"])).toEqual([[], [[2, "by ticket"], [3, "by ticket"]]]);
    expect(on(["a"])).toEqual([[1, 2], [[3, "by hand"]]]);
    expect(on(["a", "b"])).toEqual([[1, 2], [[3, ""]]]);
  });
});

describe("openIdsByHost", () => {
  const f = (o: Partial<Finding>): Finding => ({ status: "observation", host: "a", hosts: ["a"], ...o } as Finding);
  it("gives each host the findings findingsOn() calls open there", () => {
    const all = [f({ id: 1 }), f({ id: 2, hosts: ["a", "b"], hosts_resolved: ["b"] }), f({ id: 3, status: "resolved" }), f({ id: 4, hosts: ["b"], status: "false_positive" }), f({ id: 5, hosts: undefined, host: "c" })];
    const by = openIdsByHost(all);
    for (const h of ["a", "b", "c", "none"]) expect([...(by.get(h) ?? [])]).toEqual(findingsOn(all, [h]).open.map((x) => x.id));
  });
});

describe("findingLabels", () => {
  const f = (id: number, group: string, title: string, evidence_ref: string | null = null) => ({ id, group, title, evidence_ref } as Finding);
  it("uses the short name, and adds only what tells two of the same name apart", () => {
    const l = findingLabels([f(1, "CSP", "CSP (4 instances)"), f(2, "Weak TLS", "Weak TLS: RC4"), f(3, "Weak TLS", "Weak TLS: 3DES"), f(4, "Key", "Key", "a.js"), f(5, "Key", "Key", "b.js"), f(6, "Key", "Key")]);
    expect([...l.values()]).toEqual(["CSP", "Weak TLS: RC4", "Weak TLS: 3DES", "Key (a.js)", "Key (b.js)", "Key"]);
  });
  it("names the host when two hosts' findings read the same and have no evidence", () => {
    const l = findingLabels([{ ...f(1, "CSP", "CSP"), hosts: ["a.acme.com"] }, { ...f(2, "CSP", "CSP"), hosts: ["b.acme.com"] }]);
    expect([...l.values()]).toEqual(["CSP (a.acme.com)", "CSP (b.acme.com)"]);
  });
});

describe("dnsMarks", () => {
  const f = (o: Partial<Finding>): Finding => ({ id: 1, area: "exposure", severity: "high", status: "observation", host: "x.acme.com", title: "", evidence_ref: null, tags: [], source_tool: "t", ...o } as Finding);
  const rec = (host: string, rtype: string, value: string) => ({ host, rtype, value });
  const marks = (records: ReturnType<typeof rec>[], fs: Finding[]) => { const m = dnsMarks(records, fs); return records.map((r) => (m.get(r) ?? []).map((x) => x.id)); };

  it("marks the record a takeover finding names, by whole name only", () => {
    const rs = [rec("x.acme.com", "CNAME", "app.host.io"), rec("x.acme.com", "CNAME", "my.app.host.io"), rec("y.acme.com", "CNAME", "app.host.io")];
    expect(marks(rs, [f({ tags: ["takeover"], title: "Dangling CNAME to app.host.io, possible takeover" })])).toEqual([[1], [], []]);
  });
  it("marks the host's CNAME when the finding names no record, and nothing when it has none", () => {
    const t = f({ tags: ["takeover"], title: "Possible subdomain takeover (heroku, potential) on x.acme.com" });
    expect(marks([rec("x.acme.com", "CNAME", "app.host.io"), rec("x.acme.com", "A", "203.0.113.1")], [t])).toEqual([[1], []]);
    expect(marks([rec("x.acme.com", "MX", "x.acme.com")], [t])).toEqual([[]]);
  });
  it("marks SPF text for SPF findings, not other TXT or other email findings", () => {
    const rs = [rec("x.acme.com", "TXT", "v=spf1 -all"), rec("x.acme.com", "TXT", "site-verification=1")];
    expect(marks(rs, [f({ area: "email", title: "SPF allows any sender (+all)" }), f({ id: 2, area: "email", title: "No TLS-RPT record" })])).toEqual([[1], []]);
  });
  it("marks the private address a dnsx finding lists", () => {
    const rs = [rec("x.acme.com", "A", "10.0.0.5"), rec("x.acme.com", "A", "10.0.0.50"), rec("x.acme.com", "A", "203.0.113.1")];
    expect(marks(rs, [f({ source_tool: "dnsx", title: "Public DNS name resolves to a private/internal address", evidence_ref: "10.0.0.5, 10.0.0.6" })])).toEqual([[1], [], []]);
  });
  it("doesn't mark a healthy record because dnsx's brute-force found the name", () => {
    const brute = f({ source_tool: "dnsx", area: "surface", severity: "low", title: "Subdomain found by DNS brute-force (not in discovery)", evidence_ref: "203.0.113.1" });
    expect(marks([rec("x.acme.com", "A", "203.0.113.1")], [brute])).toEqual([[]]);
  });
  it("ignores closed findings, hosts already resolved, and findings that aren't about a record", () => {
    const rs = [rec("x.acme.com", "CNAME", "app.host.io"), rec("x.acme.com", "A", "203.0.113.1")];
    const t = { tags: ["takeover"], title: "Dangling CNAME to app.host.io" };
    expect(marks(rs, [f({ ...t, status: "false_positive" }), f({ ...t, status: "resolved" }), f({ ...t, hosts_resolved: ["x.acme.com"] }), f({ title: "PostgreSQL exposed", evidence_ref: "203.0.113.1:5432" })])).toEqual([[], []]);
  });
});

describe("trendModel", () => {
  it("scales both bars to the tallest, labels by UTC date and says the numbers in a sentence", () => {
    const m = trendModel([{ scan_id: "a", date: "2026-11-16T09:00:00+00:00", new: 17, fixed: 0, fixed_by: { ticket: 0, hand: 0, none: 0 }, open: 17, on_ticket: 0 }, { scan_id: "b", date: null, new: 4, fixed: 8, fixed_by: { ticket: 5, hand: 0, none: 3 }, open: 13, on_ticket: 2 }]);
    expect(m.bars.map((b) => [b.newH, b.fixedH])).toEqual([[100, 0], [24, 47]]);
    expect(m.bars.map((b) => b.label)).toEqual(["16 Nov", "unknown"]);
    expect(m.summary).toBe("New versus fixed findings, last 2 scans: 16 Nov, 17 new, 0 fixed; unknown, 4 new, 8 fixed (5 with a ticket, 3 with no ticket)");
  });
  it("does not divide by zero with no findings", () => {
    expect(trendModel([{ scan_id: "a", date: null, new: 0, fixed: 0, fixed_by: { ticket: 0, hand: 0, none: 0 }, open: 0, on_ticket: 0 }]).bars[0]).toMatchObject({ newH: 0, fixedH: 0 });
  });
});

describe("risk dashboard redesign helpers", () => {
  const f = (o: Partial<Finding>): Finding => ({ id: 1, area: "web", severity: "high", status: "observation", ...o } as Finding);
  it("splits open findings into observed and theoretical by severity", () => {
    const fs = [f({ severity: "critical" }), f({ area: "vulns", severity: "critical", version_confidence: "confirmed" }), f({ area: "vulns", severity: "high", version_confidence: "probable" }),
      f({ area: "vulns", severity: "high", version_confidence: "unconfirmed" }), f({ area: "vulns", severity: "high", version_confidence: null as never }), f({ severity: "info" }), f({ severity: "high", status: "resolved" })];
    const ot = observedVsTheoretical(fs);
    expect(ot.rows.find((r) => r.severity === "critical")).toEqual({ severity: "critical", observed: 2, theoretical: 0 });
    expect(ot.rows.find((r) => r.severity === "high")).toEqual({ severity: "high", observed: 0, theoretical: 3 });
    expect(ot).toMatchObject({ observed: 2, theoretical: 3 });
    expect(observedVsTheoretical([]).observed).toBe(0);
  });
  it("counts open findings per severity word", () => {
    expect(openBySeverity([f({ severity: "critical" }), f({ severity: "critical", status: "false_positive" }), f({ severity: "high" })])).toEqual({ critical: 1, high: 1 });
  });
  it("names the kind of a port", () => {
    expect([443, 22, 25, 5432, 3389, 9999].map(serviceKind)).toEqual(["Web", "SSH", "Mail", "Database", "Remote desktop", "Other"]);
  });
  const a = (host: string, o: Partial<Asset>): Asset => ({ host, is_live: true, ports: [], findings: {}, ...o }) as Asset;
  it("summarises the services, with the hosts that have issues worst first", () => {
    const s = servicesSummary([a("a", { ports: [443, 22], findings: { high: 1 } }), a("b", { ports: [443], findings: { critical: 2, high: 1 } }), a("c", { ports: [443] }),
      a("d", { ports: [80], is_live: false, findings: { critical: 1 } }), a("e", { ports: [] })]);
    expect(s).toMatchObject({ total: 4, hostCount: 3, withIssues: 3 });
    expect(s.hosts.map((h) => h.host)).toEqual(["b", "a"]);
    expect(s.kinds.find((k) => k.kind === "Web")).toEqual({ kind: "Web", total: 3, withIssues: 2 });
    expect(servicesSummary([])).toMatchObject({ total: 0, hostCount: 0, hosts: [] });
  });
  it("draws open findings as a line, oldest first, and needs two scans", () => {
    const h = (open: number, i: number) => ({ scan_id: String(i), date: null, new: 0, fixed: 0, fixed_by: { ticket: 0, hand: 0, none: 0 }, open, on_ticket: 0 });
    const l = openLine([h(10, 0), h(4, 1), h(10, 2)], 100, 50, 10);
    expect(l.pts.map((p) => [p.x, p.y])).toEqual([[10, 10], [50, 40], [90, 10]]);
    expect(l.path.startsWith("M10.0 10.0 L50.0 40.0")).toBe(true);
    expect(openLine([h(3, 0)]).pts).toEqual([]);
    expect(openLine([h(3, 0), h(3, 1)], 100, 50, 10).pts.map((p) => p.y)).toEqual([10, 10]);
  });
});

describe("findingsNetChange", () => {
  const p = (id: string, high_critical: number, medium = 0, low = 0) => ({ id, high_critical, medium, low });
  it("calls a fall a net change, marked as better, never as new (#477)", () => {
    expect(findingsNetChange([p("a", 40, 20, 12), p("b", 5, 3, 2)], "b")).toEqual({ tone: "up", arrow: "▼", text: "net 62 fewer (excl. info) vs previous scan" });
  });
  it("marks a rise as worse and no movement as neutral", () => {
    expect(findingsNetChange([p("a", 1), p("b", 3)], "b")).toEqual({ tone: "dn", arrow: "▲", text: "net 2 more (excl. info) vs previous scan" });
    expect(findingsNetChange([p("a", 1), p("b", 1)], "b").text).toBe("no net change (excl. info) vs previous scan");
  });
  it("compares the viewed scan with the one before it, not the latest two", () => {
    expect(findingsNetChange([p("a", 1), p("b", 4), p("c", 0)], "b").text).toBe("net 3 more (excl. info) vs previous scan");
    expect(findingsNetChange([p("a", 1), p("b", 4)], "a").text).toBe("no comparison available");
    expect(findingsNetChange(null, "a").text).toBe("");
  });
});

describe("daysAgo", () => {
  const now = new Date(2026, 11, 31, 9);
  const at = (day: number, hour: number) => new Date(2026, 11, day, hour).toISOString();
  it("counts calendar days, not 24-hour blocks", () => {
    expect(daysAgo(at(31, 1), now)).toBe("today");
    expect(daysAgo(at(30, 23), now)).toBe("yesterday");
    expect(daysAgo(at(4, 9), now)).toBe("27 days ago");
  });
  it("reads a time just ahead of this clock as today", () => {
    expect(daysAgo(new Date(2027, 0, 1, 1).toISOString(), now)).toBe("today");
  });
});

describe("the other Overview tiles' changes (#519)", () => {
  const card = (value: number, previous: number | null) => [{ key: "live_web_hosts", value: 1, previous: 9 }, { key: "hosts_in_scope", value, previous }];
  it("marks a change in hosts, neither good nor bad", () => {
    expect(hostsChange(card(12, 10))).toEqual({ tone: "muted", arrow: "▲", text: "2 more than previous scan" });
    expect(hostsChange(card(9, 1010))).toEqual({ tone: "muted", arrow: "▼", text: "1,001 fewer than previous scan" });
  });
  it("says nothing when hosts didn't change or there is nothing to compare with", () => {
    expect(hostsChange(card(10, 10))).toBeNull();
    expect(hostsChange(card(10, null))).toBeNull();
    expect(hostsChange([])).toBeNull();
  });
  it("names an earlier rating that differs, and never calls it better or worse", () => {
    expect(earlierRating("green", { rag: "red" })).toBe("was RED in the previous scan");
    expect(earlierRating("red", { rag: "amber" })).toBe("was AMBER in the previous scan");
    expect(earlierRating("red", { rag: "red" })).toBeNull();
    expect(earlierRating("red", { rag: "unknown" })).toBeNull();
    expect(earlierRating("red", null)).toBeNull();
  });
});
