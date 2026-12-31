import { describe, expect, it } from "vitest";
import type { Finding, Overview, WorkFix } from "../api";
import type { StageRegistry } from "../stages";
import type { NotChecked, Placed, QueueHost } from "../workQueue";
import { capGroups, groupRows, matches, notLookedAt, ownersOf, rowHosts, viewOf } from "../queueView";

const f = (id: number, o: Partial<Finding> = {}): Placed =>
  ({ view: "needs", reason: "", item: { id, title: `t${id}`, group: `g${id}`, severity: "high", status: "observation", hosts: ["a.example"], ...o } as Finding });
const nc = (o: Partial<NotChecked> = {}): Placed => ({ view: "not_checked", reason: "", item: { area: "web", severity: "medium", title: "gone", host: "a.example", tool: "zap", ...o } });
const host = (h: string, o: Partial<QueueHost> = {}): [string, QueueHost] => [h, { host: h, decision: null, note: null, ...o } as QueueHost];

describe("which view a link opens", () => {
  it.each([
    [{}, "needs"], [{ view: "plan" }, "plan"], [{ view: "not_checked", severity: "high" }, "not_checked"], [{ view: "all" }, "all"],
    // an old link, and anything unknown, shows today's list with the same rows
    [{ severity: "high" }, "all"], [{ status: "resolved" }, "all"], [{ ids: "1,2" }, "all"], [{ tag: "kev" }, "all"], [{ view: "nonsense" }, "all"], [{ view: true }, "all"], [{ view: "toString" }, "all"],
  ])("%j opens %s", (filter, view) => expect(viewOf(filter)).toBe(view));
});

describe("filters", () => {
  it("matches severity, title, any host and CVE", () => {
    const p = f(1, { title: "Open Redis", hosts: ["a.example", "b.example"], cves: ["CVE-2024-3400"] });
    for (const q of ["", " redis ", "B.EXAMPLE", "cve-2024-34"]) expect([q, matches(p, "", q)]).toEqual([q, true]);
    expect(matches(p, "", "c.example")).toBe(false);
    expect([matches(p, "critical,high", ""), matches(p, "low", "")]).toEqual([true, false]);
    expect([matches(nc(), "medium", "a.ex"), matches(nc({ host: null }), "", "a.ex")]).toEqual([true, false]);
  });
});

describe("the hosts and owners a row names", () => {
  const hosts = new Map([host("a.example", { owner: "Ann" }), host("b.example", { team: "Web" }), host("c.example", { decision: "not_ours", owner: "Cy" }), host("d.example")]);
  it("leaves out fixed hosts and ones that aren't ours, unless nothing else is left", () => {
    expect(rowHosts(f(1, { hosts: ["a.example", "b.example", "c.example"], hosts_resolved: ["b.example"] }), hosts)).toEqual(["a.example"]);
    expect(rowHosts(f(1, { hosts: ["c.example"] }), hosts)).toEqual(["c.example"]);
    expect(rowHosts(nc({ host: null }), hosts)).toEqual([]);
  });
  it("says how many hosts nobody owns, the ones it doesn't know included", () => {
    expect(ownersOf(["a.example", "b.example", "d.example", "new.example"], hosts)).toEqual({ names: ["Ann", "Web"], none: 2 });
    expect(ownersOf([], hosts)).toEqual({ names: [], none: 0 });
  });
});

describe("grouping keeps the order it is given and loses nothing", () => {
  const hosts = new Map([host("a.example", { owner: "Ann" }), host("b.example", { owner: "Bo" }), host("c.example", { owner: "Ann" })]);
  const fixes = [{ fix: "Patch it", titles: ["g1", "g2"], hosts: [{ host: "a.example" }] }, { fix: "Close it", titles: ["g2"], hosts: [{ host: "b.example" }] }] as WorkFix[];
  const list = [f(2, { hosts: ["b.example", "a.example"] }), f(1), nc({ host: "c.example" }), f(3, { hosts: [] })];
  const by = (g: string) => groupRows(list, g, hosts, fixes).map((x) => [x.name, x.rows.map((p) => p.item.title)]);
  it("none is one group with no name", () => expect(by("")).toEqual([[null, ["t2", "t1", "gone", "t3"]]]));
  it("an unknown grouping is none", () => expect(by("constructor")).toEqual(by("")));
  it("by host, under each host", () => expect(by("host")).toEqual([["b.example", ["t2"]], ["a.example", ["t2", "t1"]], ["c.example", ["gone"]], ["No host", ["t3"]]]));
  it("by owner, once per owner", () => expect(by("owner")).toEqual([["Bo", ["t2"]], ["Ann", ["t2", "t1", "gone"]], ["No owner", ["t3"]]]));
  it("by fix, as the server grouped them", () => expect(by("fix")).toEqual([["Close it", ["t2"]], ["Patch it", ["t2", "t1"]], ["No fix listed", ["gone", "t3"]]]));
  it("a cap cuts rows, not the group's own count", () => {
    expect(capGroups(groupRows(list, "host", hosts, fixes), 2).map((g) => [g.name, g.rows.length, g.total])).toEqual([["b.example", 1, 1], ["a.example", 1, 2]]);
    expect(capGroups(groupRows(list, "", hosts, fixes), 99)[0].rows).toHaveLength(4);
  });
});

describe("what the scan didn't look at", () => {
  const reg = { stages: [["zap", "Web hygiene"], ["tls", "TLS"], ["consolidate", "Consolidate"]].map(([key, title]) => ({ key, title })), tools: {} } as unknown as StageRegistry;
  const o = (x: Partial<Overview> = {}) => ({ status: "completed", not_collected: [], sources: [], ...x }) as unknown as Overview;
  it("is empty only when every check was chosen and none reports a gap", () => expect(notLookedAt(o(), ["zap", "tls"], reg)).toEqual([]));
  it("names checks left out, failed stages, silent sources and what wasn't collected", () => {
    expect(notLookedAt(o({ status: "completed_with_errors", failed_stages: ["tls", "new_one"], not_collected: ["leaks (no key)"],
      sources: [{ name: "crt.sh", short: "c", ok: false, why: "crt.sh didn't answer" }, { name: "Naabu", short: "n", ok: false, why: "turned off for this scan" }, { name: "DNS", short: "d", ok: true }] }), ["tls"], reg)).toEqual([
      "The scan finished with errors", "Failed: TLS, new one", "Didn't run or finish: crt.sh (crt.sh didn't answer)", "Not run in this scan: Web hygiene", "Not collected: leaks (no key)"]);
  });
  it.each([["running", "The scan is still running"], ["cancelled", "The scan was cancelled"], ["interrupted", "The scan was interrupted"], ["failed", "The scan failed"], ["odd_state", "The scan is odd state"]])("says a scan is %s", (status, text) =>
    expect(notLookedAt(o({ status }), ["zap", "tls"], reg)).toEqual([text]));
  it("uses the sources' own list when the stages aren't known", () => {
    const x = o({ sources: [{ name: "Naabu", short: "n", ok: false, why: "turned off for this scan" }, { name: "Odd", short: "o", ok: false }] });
    for (const [chosen, r] of [[undefined, reg], [["zap"], null]] as const) expect(notLookedAt(x, chosen, r)).toEqual(["Didn't run or finish: Odd", "Not run in this scan: Naabu"]);
  });
});
