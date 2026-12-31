import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Changes, Finding, FindingsResponse, TriageHost } from "../api";
import { urgencyGate } from "../findingFacts";
import { NotChecked, Placed, QueueHost, QueueView, workQueue } from "../workQueue";

const NOW = new Date("2026-12-10T15:00:00Z");
const finding = (over: Partial<Finding> = {}): Finding => ({
  id: 1, area: "vulns", severity: "high", title: "A", group: "A", issue: "vulns|A", tags: [], host: "a.example", hosts: ["a.example"], source_tool: "intel-cve",
  evidence_ref: null, status: "observation", note: null, status_at: null, top_priority: false, kev: false, exploit: null, overdue: false,
  age_days: 5, sla_days: 7, risk: 20, risk_band: "medium", hosts_resolved: [], regression: 0, ...over,
});
const top = (over: Partial<Finding> = {}) => finding({ top_priority: true, risk: 75, risk_band: "critical", ...over });
/** A clock with this many days left on NOW, as sla_of() sends it. */
const clock = (left: number) => ({ target_days: 7, age_days: 7 - left, left_days: left, overdue: left < 0, due: new Date(+NOW + left * 864e5).toISOString().slice(0, 10) });
/** A host its owner has: identified, owned, with an open ticket, in time. */
const held = (over: Partial<QueueHost> = {}, work: Partial<NonNullable<QueueHost["work"]>> = {}): QueueHost => ({
  host: "a.example", decision: "ours_unrecorded", owner: "Priya", team: null, ticket: "https://t.example/1", ticket_state: "open",
  work: { stage: "waiting", priority: "P1", why: [], crown_links: [], first_seen: null, sla: clock(3), outcome: null, ...work }, ...over,
});
const free = (host = "a.example"): QueueHost => held({ host, owner: null, ticket: null, ticket_state: null }, { stage: "owner" });
const notOurs = (host = "a.example"): QueueHost => held({ host, decision: "not_ours" }, { stage: "closed", priority: null, sla: null });
const all = (q: Record<QueueView, Placed[]>): Placed[] => Object.values(q).flat();
const place = (f: Finding, hosts: QueueHost[] = [], now = NOW): [QueueView, string] => {
  const [p, ...more] = all(workQueue([f], hosts, now));
  expect(more).toEqual([]);
  return [p.view, p.reason];
};

describe("an emergency is never hidden", () => {
  it("is in Needs you until someone has it, then With owners", () => {
    expect(place(top(), [free()])[0]).toBe("needs");
    expect(place(top({ on_ticket: true }), [held()])).toEqual(["owners", "With Priya"]);
  });
  it("comes back the moment it is late, even with an open ticket", () => {
    expect(place(top({ on_ticket: true }), [held({}, { sla: clock(0) })])[0]).toBe("owners");
    expect(place(top({ on_ticket: true }), [held({}, { sla: clock(-1) })])).toEqual(["needs", "Late by 1 day"]);
    expect(place(top({ overdue: true, age_days: 10, sla_days: 7 }), [held()])).toEqual(["needs", "Late by 3 days"]);
    expect(place(top({ overdue: true, age_days: null, sla_days: null }), [held()])).toEqual(["needs", "Late"]);
  });
  it("believes any sign that a host is late, even with the other numbers missing", () => {
    const bad = held({ host: "b.example" }, { sla: { overdue: true, left_days: undefined, due: "??" } as never });
    expect(place(top({ hosts: ["a.example", "b.example"] }), [held(), bad])).toEqual(["needs", "Late"]);
    expect(place(top(), [held({}, { sla: { ...clock(-3), due: "??" } })])).toEqual(["needs", "Late by 3 days"]);
  });
  it("goes by the due date at `now`, so a page left open turns late too", () => {
    const h = [held({}, { sla: clock(1) })];
    expect(place(top(), h, new Date("2026-12-11T23:59:59Z"))[0]).toBe("owners");
    expect(place(top(), h, new Date("2026-12-12T00:00:00Z"))).toEqual(["needs", "Late by 1 day"]);
  });
  it("comes back when it was fixed before, or its ticket was closed and it is still there", () => {
    expect(place(top({ regression: 1 }), [held()])).toEqual(["needs", "Came back after being fixed"]);
    expect(place(top(), [held({ ticket_state: "closed" }, { outcome: "reopened" })])).toEqual(["needs", "Ticket closed, but still open"]);
    expect(place(top(), [held({}, { outcome: "reopened" })])[0]).toBe("needs");
  });
  it("isn't with an owner unless every sign says so", () => {
    for (const h of [held({ ticket_state: "closed" }), held({ ticket: null }), held({ owner: null }), held({}, { stage: "identify" }), held({}, { sla: null }), held({ work: undefined })])
      expect(place(top(), [h])[0]).toBe("needs");
    expect(place(top(), [])[0]).toBe("needs");                              // a host the list of hosts doesn't have
    expect(place(top({ on_ticket: false }), [held()])[0]).toBe("needs");    // the two lists disagree
    expect(place(top({ host: null, hosts: [] }), [held()])[0]).toBe("needs");
    expect(place(top(), [held({ owner: null, team: "Web" })])).toEqual(["owners", "With Web"]);
  });
  it("wins over a calm band, and a missing answer counts as urgent", () => {
    expect(place(top({ risk_band: "low" }))).toEqual(["needs", "Top priority"]);
    expect(place(finding({ top_priority: undefined }))[0]).toBe("needs");
    expect(place(finding({ kev: true }))).toEqual(["needs", "Known to be exploited"]);
    expect(place(finding({ risk_band: undefined }))).toEqual(["needs", "Not scored"]);
  });
  it("stays when a person has confirmed it, or its status is not one we know", () => {
    expect(place(top({ status: "verified" }))[0]).toBe("needs");
    expect(place(top({ status: "new-status" as Finding["status"] }))[0]).toBe("needs");
  });
});

describe("the other views", () => {
  it("calls urgent exactly what the finding page tells you to act on", () => {
    for (const band of ["critical", "high", "medium", "low", "info"]) {
      const g = urgencyGate({ status: "observation", confidence: null, kev: false, epss: null, exploit: null, likelihood: "", band, asset: null, criticality: null, crown: [] });
      expect(place(finding({ risk_band: band }))[0]).toBe(["Drop everything", "Act now"].includes(g.verdict) ? "needs" : "plan");
    }
  });
  it("plans what can wait, and says when it is late or back", () => {
    expect(place(finding())).toEqual(["plan", "Medium risk"]);
    expect(place(finding({ overdue: true, age_days: 9 }))).toEqual(["plan", "Late by 2 days"]);
    expect(place(finding({ regression: 1 }), [held()])).toEqual(["plan", "Came back after being fixed"]);
  });
  it("leaves late work that can wait with its owner, marked late", () => {
    expect(place(finding(), [held({}, { sla: clock(-4) })])).toEqual(["owners", "Late by 4 days"]);
  });
  it("never says a resolved finding is fixed: nothing has looked again", () => {
    expect(place(top({ status: "resolved", fixed_by: "ticket" }))).toEqual(["fix", "Ticket closed, not scanned again yet"]);
    expect(place(top({ status: "resolved", fixed_by: "hand" }))).toEqual(["fix", "Marked resolved, not scanned again yet"]);
  });
  it("dismisses only what a person dismissed: a false positive, or a host that isn't ours", () => {
    expect(place(top({ status: "false_positive" }))).toEqual(["dismissed", "Marked as a false positive"]);
    expect(place(top(), [notOurs()])).toEqual(["dismissed", "Host marked as not ours"]);
    expect(place(top(), [{ ...notOurs(), decision: null }])[0]).toBe("needs");   // closed, but nobody said so
  });
  it("keeps what wasn't checked apart, with the server's words", () => {
    const n: NotChecked = { area: "exposure", severity: "medium", title: "SSH", host: "a.example", tool: "naabu", reason: "no_answer", why: "Its host gave no answer" };
    const q = workQueue([], [], NOW, [{ ...n, severity: "low" }, n, { ...n, why: undefined }]);
    expect(all(q)).toHaveLength(3);
    expect(q.not_checked.map((p) => [p.item.severity, p.reason])).toEqual([["medium", "Its host gave no answer"], ["medium", "Not checked in this scan"], ["low", "Its host gave no answer"]]);
    expect(all(workQueue([], [], NOW, null))).toEqual([]);
  });
});

describe("an emergency this scan didn't check", () => {
  const MAYBE = "Not checked this time: may still be there";
  const nc = (over: Partial<NotChecked> = {}): NotChecked => ({ area: "vulns", severity: "critical", title: "N", host: "a.example", tool: "intel-cve", why: "It gave no answer", top_priority: true, ...over });
  const views = (n: NotChecked, hosts: QueueHost[] = []) => all(workQueue([], hosts, NOW, [n])).map((p) => [p.view, p.reason]);
  it("is in Needs you as well as Not checked, when it is top priority, or its severity isn't known to be calm", () => {
    const both = [["needs", MAYBE], ["not_checked", "It gave no answer"]];
    expect(views(nc())).toEqual(both);
    expect(views(nc({ severity: "medium" }))).toEqual(both);
    for (const top_priority of [false, undefined, null, "yes"]) expect(views(nc({ top_priority: top_priority as never }))).toEqual(both);
    for (const severity of ["high", "??"]) expect(views(nc({ top_priority: false, severity }))).toEqual(both);   // an exposed database is high, with no floor
  });
  it("is only in Not checked when it is neither", () => {
    for (const severity of ["medium", "low", "info"]) expect(views(nc({ top_priority: false, severity }))).toEqual([["not_checked", "It gave no answer"]]);
  });
  it("is late only by its host's own clock", () => {
    expect(views(nc(), [held({}, { sla: clock(-3) })])[0]).toEqual(["needs", `${MAYBE} (late by 3 days)`]);
    expect(views(nc(), [held({}, { sla: clock(2) })])[0]).toEqual(["needs", MAYBE]);
    expect(views(nc(), [held({ host: "b.example" }, { sla: clock(-3) })])[0]).toEqual(["needs", MAYBE]);
    expect(views(nc({ host: null }), [held({}, { sla: clock(-3) })])[0]).toEqual(["needs", MAYBE]);
  });
  it("sorts with the findings of its band", () => {
    const fs = [finding({ title: "high", risk_band: "high", overdue: true, age_days: 90 }), top({ title: "late", overdue: true, age_days: 9 }), top({ title: "kev", kev: true })];
    const q = workQueue(fs, [held({ host: "l.example" }, { sla: clock(-5) })], NOW, [nc({ title: "low nc", severity: "low" }), nc({ title: "nc" }), nc({ title: "late nc", host: "l.example" })]);
    expect(q.needs.map((p) => p.item.title)).toEqual(["late nc", "late", "kev", "nc", "high", "low nc"]);
  });
});

describe("a finding on several hosts", () => {
  const two = (over: Partial<Finding> = {}) => top({ hosts: ["a.example", "b.example"], ...over });
  it("goes by its worst host", () => {
    expect(place(two(), [held(), held({ host: "b.example" })])).toEqual(["owners", "With Priya"]);
    expect(place(two(), [held(), held({ host: "b.example", owner: "Dev" })])).toEqual(["owners", "With 2 owners"]);
    expect(place(two(), [held(), free("b.example")])[0]).toBe("needs");
    expect(place(two(), [held(), held({ host: "b.example" }, { sla: clock(-2) })])).toEqual(["needs", "Late by 2 days"]);
    expect(place(two(), [held()])[0]).toBe("needs");
    expect(place(two(), [held(), held({ host: "b.example" }, { outcome: "reopened" })])).toEqual(["needs", "Ticket closed, but still open"]);
  });
  it("isn't held by a host already fixed or not ours", () => {
    const late = held({ host: "b.example" }, { sla: clock(-9), outcome: "reopened" });
    expect(place(two({ hosts_resolved: ["b.example"] }), [held(), late])[0]).toBe("owners");
    expect(place(two(), [held(), { ...late, decision: "not_ours" }])[0]).toBe("owners");
  });
  it("is to be checked, not dismissed, when one host is fixed and the rest aren't ours", () => {
    expect(place(two({ hosts_resolved: ["b.example"] }), [notOurs(), held({ host: "b.example" })])).toEqual(["fix", "Marked resolved, not scanned again yet"]);
  });
  it("stays open when every host reads fixed but the finding doesn't", () => {
    expect(place(two({ hosts_resolved: ["a.example", "b.example"] }))[0]).toBe("needs");
  });
});

describe("the order", () => {
  const fs = [
    finding({ id: 1, risk_band: "high", risk: 50, overdue: true, age_days: 90 }),
    top({ id: 2, title: "B" }), top({ id: 3, title: "A" }), top({ id: 4, title: "A" }), top({ id: 5, risk: 90 }),
    top({ id: 6, exploit: "act_now" }), top({ id: 7, kev: true }), top({ id: 8, regression: 1 }),
    top({ id: 9, overdue: true, age_days: 9 }), top({ id: 10, overdue: true, age_days: 30, kev: true }),
  ];
  const want = [[10, "Late by 23 days"], [9, "Late by 2 days"], [8, "Came back after being fixed"], [7, "Known to be exploited"], [6, "Likely to be exploited"],
    [5, "Critical risk"], [3, "Critical risk"], [4, "Critical risk"], [2, "Critical risk"], [1, "Late by 83 days"]];
  const order = (x: Finding[]) => workQueue(x, [], NOW).needs.map((p) => [(p.item as Finding).id, p.reason]);
  it("is the band, then the reason, then the days late, then the score", () => expect(order(fs)).toEqual(want));
  it("puts a finding with no known band among the high ones", () => {
    const fs = [finding({ id: 1, risk_band: "high", risk: 50 }), finding({ id: 2, risk_band: undefined, risk: 60 }), top({ id: 3 }), finding({ id: 4, risk_band: "high", risk: 65 })];
    expect(order(fs).map(([id]) => id)).toEqual([3, 4, 2, 1]);
  });
  it("doesn't depend on the order it came in, and leaves the input alone", () => {
    const before = JSON.stringify(fs);
    for (let i = 0; i < fs.length; i++) expect(order([...fs.slice(i), ...fs.slice(0, i)].reverse())).toEqual(want);
    expect(JSON.stringify(fs)).toBe(before);
  });
});

describe("the order of what is closed", () => {
  it.each([["resolved", "fix"], ["false_positive", "dismissed"]] as const)("%s: the worst first", (status, view) => {
    const fs = [finding({ id: 1, status, risk: 5 }), finding({ id: 2, status, risk: 30 }), top({ id: 3, status })];
    expect(workQueue(fs, [], NOW)[view].map((p) => (p.item as Finding).id)).toEqual([3, 2, 1]);
  });
});

/** Every combination of the values given for each key. */
function* product<T>(axes: { [K in keyof T]: unknown[] }): Generator<T> {
  const keys = Object.keys(axes) as (keyof T)[];
  const total = keys.reduce((n, k) => n * axes[k].length, 1);
  for (let i = 0; i < total; i++) {
    let n = i;
    yield Object.fromEntries(keys.map((k) => { const v = axes[k][n % axes[k].length]; n = Math.floor(n / axes[k].length); return [k, v]; })) as T;
  }
}

describe("every combination, with missing, null and unknown values", () => {
  const A = "a.example", B = "b.example";
  const HOSTS: QueueHost[][] = [[], [held()], [free()], [notOurs()], [held(), held({ host: B })], [held(), notOurs(B)], [notOurs(), notOurs(B)], [held(), held({ host: B }, { sla: clock(-3) })],
    [held({ ticket_state: "closed" }, { outcome: "reopened" }), notOurs(B)], [{ host: A, decision: null, work: undefined }], [held({ ticket_state: "??", decision: "??" }, { sla: { due: "??" } as never, stage: "??" as never })]];
  const cases = [...product<Partial<Finding>>({
    status: ["observation", "verified", "false_positive", "resolved", undefined, null, "??"], risk_band: ["critical", "low", undefined, null, "??"],
    top_priority: [true, false, undefined, null], overdue: [true, false, undefined], regression: [0, 1, undefined], on_ticket: [true, false, undefined],
    hosts: [[A], [A, B], [], undefined, null], hosts_resolved: [[], [B], [A, B], undefined],
  })].map((over, id) => finding({ ...over, id, host: id % 3 ? A : null, title: (id % 5 ? "A" : null) as string, risk: id % 7 ? 75 : undefined }));

  const missed = [...product<Partial<NotChecked>>({ top_priority: [true, false, undefined, null, "??"], severity: ["critical", "high", "low", undefined, null, "??"], host: [A, B, null, undefined], why: ["No answer", undefined] })]
    .map((over, i) => ({ area: "vulns", tool: "naabu", ...over, title: String(i).padStart(4, "0") }) as NotChecked);
  const byTitle = (a: { title: string }, b: { title: string }) => (a.title < b.title ? -1 : 1);

  it.each(HOSTS.map((h, i) => [i, h] as const))("loses nothing and hides no emergency (hosts %i)", (_, hosts) => {
    const q = workQueue(cases, hosts, NOW, missed), everything = all(q);
    // the one double listing: an emergency that wasn't checked is in Not checked and in Needs you
    expect(q.not_checked.map((p) => p.item).sort(byTitle)).toEqual(missed);
    const twice = q.needs.filter((p) => !("id" in p.item));
    expect(twice.map((p) => p.item).sort(byTitle)).toEqual(missed.filter((n) => n.top_priority === true || n.severity !== "low"));
    expect(twice.every((p) => p.reason.startsWith("Not checked this time: may still be there"))).toBe(true);
    const placed = everything.filter((p) => "id" in p.item);
    expect(everything).toHaveLength(cases.length + missed.length + twice.length);
    expect(placed).toHaveLength(cases.length);
    expect(new Set(placed.map((p) => (p.item as Finding).id)).size).toBe(cases.length);
    const said = new Set(hosts.filter((h) => h.decision === "not_ours").map((h) => h.host));
    const wrong = placed.filter((p) => {
      const f = p.item as Finding, on = f.hosts ?? (f.host ? [f.host] : []), closed = f.status === "resolved" || f.status === "false_positive";
      const left = on.filter((h) => !said.has(h) && !(f.hosts_resolved ?? []).includes(h));
      if (!p.reason) return true;
      if (p.view === "dismissed") return f.status !== "false_positive" && !(on.length && on.every((h) => said.has(h)));
      if (p.view === "fix") return f.status !== "resolved" && (closed || left.length > 0 || !on.some((h) => said.has(h)));
      if (closed) return true;
      if (p.view === "plan") return f.top_priority !== false || f.risk_band !== "low";
      if (p.view === "owners") return f.top_priority !== false && (!!f.overdue || !!f.regression || f.on_ticket === false);
      return false;
    });
    expect(wrong.slice(0, 3)).toEqual([]);
  });
});

describe("the demo companies", () => {
  const src = new URL("../", import.meta.url);
  const files = ["demo_snapshot.json", ...readdirSync(new URL("demo_companies/", src)).filter((f) => f !== "index.json").map((f) => `demo_companies/${f}`)];
  it.each(files)("%s: nothing is lost, and only a person dismisses a top-priority finding", (file) => {
    const snap = JSON.parse(readFileSync(new URL(file, src), "utf8")) as { exported_at: string; endpoints: Record<string, unknown> };
    const { findings } = snap.endpoints["/findings"] as FindingsResponse, { hosts } = snap.endpoints["/triage"] as { hosts: TriageHost[] };
    const nc = (snap.endpoints["/changes"] as Changes).findings?.not_checked ?? [];
    const q = workQueue(findings, hosts, new Date(snap.exported_at), nc);
    expect(all(q)).toHaveLength(findings.length + nc.length + q.needs.filter((p) => !("id" in p.item)).length);
    expect(q.not_checked).toHaveLength(nc.length);
    expect(q.plan.filter((p) => (p.item as Finding).top_priority)).toEqual([]);
    const notOursHosts = new Set(hosts.filter((h) => h.decision === "not_ours").map((h) => h.host));
    expect(q.dismissed.filter((p) => { const f = p.item as Finding; return f.top_priority && f.status !== "false_positive" && !f.hosts!.every((h) => notOursHosts.has(h)); })).toEqual([]);
    // on the day the server answered, late here is late there
    for (const p of [...q.needs, ...q.plan].filter((x) => "id" in x.item)) expect([p.item.title, p.reason.startsWith("Late")]).toEqual([p.item.title, (p.item as Finding).overdue]);
  });
});
