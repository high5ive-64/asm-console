import { describe, expect, it } from "vitest";
import type { BriefIssue } from "../api";
import { fixPlan, missingIdentity } from "../transforms";

const issue = (over: Partial<BriefIssue>): BriefIssue => ({
  fid: 1, title: "Open admin panel", area: "vulns", tool: "t", severity: "high", risk: 50, risk_band: "high", risk_reasons: [],
  cves: [], kev: false, epss: null, cvss: null, exploit: null, confidence: null, first_seen: null, regression: false, evidence: [],
  attack: [], guidance: { what: "", why: "", fix: "Restrict it." }, other_hosts: [], ...over,
});

describe("identified (#194): a status, an owner and a criticality", () => {
  it("is complete only when all three are set", () => {
    expect(missingIdentity({ decision: "known", owner: "Mo", criticality: "low" })).toEqual([]);
    expect(missingIdentity({ in_cmdb: true, owner: "Mo", criticality: "standard" })).toEqual([]);   // a CMDB host already has its status
    expect(missingIdentity({})).toEqual(["asset status", "owner", "criticality"]);
    expect(missingIdentity({ decision: "known", owner: "", criticality: null })).toEqual(["owner", "criticality"]);
  });
});

describe("fixPlan (#194): one step per distinct fix, worst first", () => {
  it("merges issues that share a fix and counts the other hosts", () => {
    const plan = fixPlan([
      issue({ fid: 1, title: "A", guidance: { what: "", why: "", fix: "Patch it." }, other_hosts: ["x", "y"] }),
      issue({ fid: 2, title: "B", guidance: { what: "", why: "", fix: "Patch it." } }),
      issue({ fid: 3, title: "C", guidance: { what: "", why: "", fix: "Close the port." } }),
    ]);
    expect(plan.map((p) => p.fix)).toEqual(["Patch it.", "Close the port."]);
    expect(plan[0]).toMatchObject({ titles: ["A", "B"], hosts: 2 });
  });
  it("falls back to a generic step when there is no curated fix", () => {
    expect(fixPlan([issue({ guidance: { what: "", why: "", fix: "  " } })])[0].fix).toMatch(/re-scan to confirm/);
    expect(fixPlan([])).toEqual([]);
  });
});
