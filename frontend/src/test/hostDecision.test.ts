import { describe, expect, it } from "vitest";
import { coveredBy, criticalityEffect, decisionEffect, HostFacts } from "../hostDecision";
import type { Finding } from "../api";

const host: HostFacts = { host: "a.acme.com", inCmdb: false, why: [], stage: "identify" };
const f = (over: Partial<Finding>) => ({ id: 1, title: "t", host: "a.acme.com", hosts: ["a.acme.com"], status: "observation", severity: "high", top_priority: false, ...over }) as Finding;

describe("coveredBy", () => {
  it("counts only findings still open on that host", () => {
    const all = [f({ id: 1 }), f({ id: 2, top_priority: true, title: "git" }), f({ id: 3, status: "resolved", top_priority: true }), f({ id: 4, status: "false_positive" }),
      f({ id: 5, hosts: ["a.acme.com", "b.acme.com"], hosts_resolved: ["a.acme.com"], top_priority: true }), f({ id: 6, host: "b.acme.com", hosts: ["b.acme.com"] }),
      f({ id: 7, hosts: ["a.acme.com"], hosts_resolved: ["a.acme.com"], top_priority: true }), f({ id: 8, status: "verified" })];
    expect(coveredBy(all, "a.acme.com")).toEqual({ open: 3, top: ["git"] });
  });
});

describe("decisionEffect", () => {
  it("not ours keeps the findings open and counted, and says it doesn't stop the scans", () => {
    const t = decisionEffect("not_ours", host, 2);
    expect(t).toContain("2 open findings stay open and still count");
    expect(t).toContain("no priority and no due date");
    expect(t).toContain("another host");
    expect(t).toContain("doesn't stop scans");
    expect(decisionEffect("not_ours", host, 1)).toContain("1 open finding stays open and still counts");
    expect(decisionEffect("not_ours", host, 0)).toContain("no open findings");
    expect(decisionEffect("not_ours", host, null)).not.toMatch(/\d/);
  });
  it("says it stops counting as unknown only for a host that isn't in the CMDB", () => {
    for (const d of ["ours_unrecorded", "third_party_ours", "should_not_exist", "not_ours"]) {
      expect(decisionEffect(d, host, 1)).toContain("doesn't count as an unknown host");
      expect(decisionEffect(d, { ...host, inCmdb: true }, 1)).not.toContain("unknown host");
    }
    expect(decisionEffect("investigating", host, 1)).toContain("still counts as an unknown host");
    expect(decisionEffect("investigating", { ...host, inCmdb: true }, 1)).not.toContain("unknown host");
    expect(decisionEffect("", host, 1)).toContain("counts as an unknown host");
    expect(decisionEffect("", { ...host, inCmdb: true }, 1)).toContain("known from your CMDB");
  });
  it("warns that deciding can lower a priority held up for being unidentified", () => {
    const held = { ...host, why: ["not identified yet, so it is not left at the bottom"] };
    expect(decisionEffect("ours_unrecorded", held, 1)).toContain("can drop to P4");
    expect(decisionEffect("ours_unrecorded", host, 1)).not.toContain("P4");
    expect(decisionEffect("investigating", held, 1)).not.toContain("can drop");
  });
  it("says a host marked not ours comes back into the queue", () => {
    expect(decisionEffect("ours_unrecorded", { ...host, stage: "closed" }, 1)).toContain("goes back into the work queue");
    expect(decisionEffect("not_ours", { ...host, stage: "closed" }, 1)).not.toContain("goes back");
  });
  it("shouldn't exist asks for a decommission, and the ticket draft still lists the fixes", () => {
    expect(decisionEffect("should_not_exist", host, 1)).toMatch(/decommission.*DNS record.*ticket.*fixes/);
  });
});

describe("criticalityEffect", () => {
  const risk = { crown_jewel: 91, standard: 70, low: 42 };
  it("gives the score now and with the answer, and what follows from it", () => {
    expect(criticalityEffect("low", null, risk)).toContain("risk score goes from 70 to 42");
    expect(criticalityEffect("low", null, risk)).toContain("priority and due date can change");
    expect(criticalityEffect("crown_jewel", "low", risk)).toContain("from 42 to 91");
    expect(criticalityEffect("crown_jewel", "low", risk)).toContain("Hosts linked to it");
    expect(criticalityEffect("standard", "crown_jewel", risk)).toContain("Hosts linked to it");
    expect(criticalityEffect("low", "standard", risk)).not.toContain("Hosts linked");
  });
  it("doesn't promise a change there isn't", () => {
    expect(criticalityEffect("standard", null, risk)).toContain("stays 70");
    expect(criticalityEffect("crown_jewel", null, { crown_jewel: 100, standard: 100, low: 100 })).toContain("stays 100");
    expect(criticalityEffect(null, null, risk)).toContain("counts as standard");
  });
});
