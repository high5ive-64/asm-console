import { describe, expect, it } from "vitest";
import type { Changes, Finding, Overview, WorkFix } from "../api";
import type { NotChecked, Placed, QueueHost } from "../workQueue";
import { around, beside, capGroups, groupRows, matches, nameRows, notLookedAt, ownersOf, rowHosts, viewOf } from "../queueView";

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
  it("names the fixed hosts when no open one is ours: they are what there is to check", () => {
    const p = f(1, { hosts: ["c.example", "a.example"], hosts_resolved: ["a.example"] });
    expect(rowHosts(p, hosts)).toEqual(["a.example"]);
    expect(groupRows([p], "host", hosts, []).map((g) => g.name)).toEqual(["a.example"]);
    expect(groupRows([p], "owner", hosts, []).map((g) => g.name)).toEqual(["Ann"]);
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
  it("a cap never hides a group or its first row, only the rows after it, and the group's own count stays true", () => {
    const many = [1, 2, 3, 4].map((id) => f(id)), lone = f(9, { severity: "critical", hosts: ["b.example"] });
    const cut = (n: number) => capGroups(groupRows([...many, lone], "host", hosts, fixes), n).map((g) => [g.name, g.rows.map((p) => p.item.title), g.total]);
    expect(cut(1)).toEqual([["a.example", ["t1"], 4], ["b.example", ["t9"], 1]]);
    expect(cut(3)).toEqual([["a.example", ["t1", "t2", "t3"], 4], ["b.example", ["t9"], 1]]);
    expect(cut(99)).toEqual([["a.example", ["t1", "t2", "t3", "t4"], 4], ["b.example", ["t9"], 1]]);
    expect(capGroups(groupRows(many, "", hosts, fixes), 2)[0].rows).toHaveLength(2);   // ungrouped, the cap is the number of rows
  });
});

describe("previous and next on the finding's page", () => {
  const ids = Array.from({ length: 1000 }, (_, i) => i);
  it.each([[0, 0], [99, 0], [100, 0], [500, 400], [999, 800]])("row %i is in a window of 200 that starts at %i", (id, from) => {
    const w = around(ids, id);
    expect([w.length, w[0], w.includes(id)]).toEqual([200, from, true]);
  });
  it("sends a short list whole", () => expect(around([5, 6, 7], 7)).toEqual([5, 6, 7]));
});

describe("what the scan didn't look at", () => {
  const o = (x: Partial<Overview> = {}) => ({ status: "completed", not_collected: [], didnt_run: [], failed_stages: [], sources: [{ name: "DNS", short: "d", ok: true }], ...x }) as unknown as Overview;
  const c = (x: Partial<Changes> = {}) => ({ against: null, ...x }) as unknown as Changes;
  it("is empty only when nothing reports a gap", () => expect(notLookedAt(o(), c(), null)).toEqual([]));
  it("names failed stages, checks that didn't run with why, silent sources and what wasn't collected", () => {
    const off = "turned off for this scan";
    expect(notLookedAt(o({ status: "completed_with_errors", partial: true, failed_stages: ["tls", "new_one"], not_collected: ["leaks (no key)"],
      didnt_run: [{ title: "Ports", why: off }, { title: "ZAP", why: "skipped: its container wasn't reachable" }, { title: "Names", why: off }],
      sources: [{ name: "crt.sh", short: "c", ok: false, why: "crt.sh didn't answer" }, { name: "Naabu", short: "n", ok: false, why: off }] }), c(),
      { stages: [{ key: "tls", title: "TLS" }], tools: {} } as never)).toEqual([
      "Failed: TLS, new one", "Not run (turned off for this scan): Ports, Names", "Not run (skipped: its container wasn't reachable): ZAP", "No answer: crt.sh (crt.sh didn't answer)", "Not collected: leaks (no key)"]);
  });
  it.each(["running", "cancelled", "interrupted", "failed"])("says a scan is %s", (status) => expect(notLookedAt(o({ status }), c(), null)).toEqual([expect.stringMatching(/^(The s|S)can|^The scan/)]));
  it("an answer that doesn't say which checks ran is unknown, not none", () => {
    expect(notLookedAt(o({ didnt_run: undefined }), c(), null)).toEqual(["Not known: which checks didn't run."]);
    const src = [{ name: "Naabu", short: "n", ok: false, why: "turned off for this scan" }];
    expect(notLookedAt(o({ didnt_run: undefined, sources: src }), c(), null)).toContain("No answer: Naabu (turned off for this scan)");
  });
  it("counts earlier ports that weren't checked", () => expect(notLookedAt(o(), c({ ports: { not_checked: [{}] } as never }), null)[0]).toMatch(/1 earlier port wasn't checked/));
});

describe("a row keeps its name when the list is read again", () => {
  const names = (list: Placed[], by = "") => nameRows(groupRows(list, by, new Map(), [])).flat().map((r) => r.key);
  it("whatever its place, and two that read the same have two names", () => {
    expect(names([f(2), f(1)])).toEqual(names([f(1), f(2)]).reverse());
    const old = nc(), twin = nc(), other = nc({ title: "another" });
    const [a, b, c] = names([old, twin, other]);
    expect(new Set([a, b, c]).size).toBe(3);
    expect(names([other, nc()])).toEqual([c, a]);
  });
  it("once for each group it is in", () => {
    expect(new Set(names([f(1, { hosts: ["a.example", "b.example"] })], "host")).size).toBe(2);
  });
});

describe("the row beside one, in the order it was last seen in", () => {
  const order = ["a", "b", "c", "d"], all = (k: string) => order.includes(k);
  it("goes one on or back, and stops at the ends", () => {
    expect([beside(order, "b", 1, all), beside(order, "b", -1, all), beside(order, "d", 1, all), beside(order, "a", -1, all)]).toEqual(["c", "a", undefined, undefined]);
  });
  it("skips what has gone since", () => {
    expect([beside(order, "b", 1, (k) => k === "d"), beside(order, "b", 1, (k) => k === "a"), beside(order, "b", -1, (k) => k === "a")]).toEqual(["d", undefined, "a"]);
  });
});
