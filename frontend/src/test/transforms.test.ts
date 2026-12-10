import { describe, expect, it } from "vitest";
import type { Finding, Issue } from "../api";
import { fmtHosts, hostsOf, overdueText, rankIssues, tilesOf } from "../transforms";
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
