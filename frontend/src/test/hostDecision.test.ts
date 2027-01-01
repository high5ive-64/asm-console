import { describe, expect, it } from "vitest";
import { coveredBy, criticalityEffect, decisionEffect, HostFacts } from "../hostDecision";
import type { Finding } from "../api";
import { QueueHost, workQueue } from "../workQueue";

const host: HostFacts = { host: "a.acme.com", inCmdb: false, why: [], stage: "identify" };
// what `why` changes in a sentence is tested against the server's own words, in e2e/host-window.e2e.ts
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
  it("not ours says where the findings go in the new list", () => {
    expect(decisionEffect("not_ours", host, 2)).toMatch(/In the new Findings list, .* others to Dismissed/);
    expect(decisionEffect("not_ours", host, 0)).not.toContain("Dismissed");
  });
  it("says which list a finding goes to, as the new list then puts it", () => {
    const t = decisionEffect("not_ours", host, 2);
    const at = (over: Partial<Finding>) => {
      const views = workQueue([f({ severity: "low", risk_band: "low", hosts: ["a.acme.com", "b.acme.com"], ...over })], [{ host: "a.acme.com", decision: "not_ours" }, { host: "b.acme.com", decision: null }] as QueueHost[], new Date());
      return Object.entries(views).filter(([, v]) => v.length).map(([k]) => k);
    };
    expect(at({ hosts: ["a.acme.com"] })).toEqual(["dismissed"]);
    expect(at({ hosts_resolved: ["b.acme.com"] })).toEqual(["fix"]);
    expect(at({})).toEqual(["plan"]);
    expect(t).toContain("one still open on another host of yours stays in the queue. Of the rest, those already marked fixed on another host go to Check the fix, and the others to Dismissed.");
  });
  it("promises a due date only where there are open findings", () => {
    const closed = { ...host, stage: "closed" };
    expect(decisionEffect("ours_unrecorded", closed, 1)).toContain("with a due date worked out again");
    expect(decisionEffect("ours_unrecorded", closed, 0)).not.toContain("due date");
    expect(decisionEffect("ours_unrecorded", closed, null)).toContain("If it has open findings");
  });
  it("says a host marked not ours comes back into the queue", () => {
    expect(decisionEffect("ours_unrecorded", { ...host, stage: "closed" }, 1)).toContain("goes back into the work queue");
    expect(decisionEffect("not_ours", { ...host, stage: "closed" }, 1)).not.toContain("goes back");
  });
  it("shouldn't exist asks for a decommission in the brief and in the ticket", () => {
    expect(decisionEffect("should_not_exist", host, 1)).toMatch(/brief and a new ticket ask the owner to decommission it and remove its DNS record/);
    expect(decisionEffect("should_not_exist", host, 1)).toMatch(/replace any password or key .* doesn't undo a copy/);
    expect(decisionEffect("should_not_exist", host, 0)).not.toContain("password");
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
  it("doesn't speak of a due date on a host with nothing open", () => {
    expect(criticalityEffect("low", null, risk, 0)).toContain("Its priority can change");
    expect(criticalityEffect("low", null, risk, 0)).not.toContain("due date");
  });
  it("doesn't promise a change there isn't", () => {
    expect(criticalityEffect("standard", null, risk)).toContain("stays 70");
    expect(criticalityEffect("crown_jewel", null, { crown_jewel: 100, standard: 100, low: 100 })).toContain("stays 100");
    expect(criticalityEffect(null, null, risk)).toContain("counts as standard");
  });
});
