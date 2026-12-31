import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Changes, Finding, FindingsResponse, TriageHost } from "../api";
import { urgencyGate } from "../findingFacts";
import { NotChecked, Placed, QueueHost, QueueView, workQueue } from "../workQueue";

const NOW = new Date("2026-12-10T15:00:00Z");
/** Urgent since it was first seen, and on every host since then, unless a test says otherwise. */
const finding = (over: Partial<Finding> = {}): Finding => ({
  id: 1, area: "vulns", severity: "medium", title: "A", group: "A", issue: "vulns|A", tags: [], host: "a.example", hosts: ["a.example"], source_tool: "intel-cve",
  evidence_ref: null, status: "observation", note: null, status_at: null, top_priority: false, kev: false, exploit: null, overdue: false,
  age_days: 5, sla_days: 7, risk: 20, risk_band: "medium", hosts_resolved: [], regression: 0, first_seen: "2026-12-01T09:00:00+00:00",
  urgent_since: "first_seen" in over ? over.first_seen : "2026-12-01T09:00:00+00:00",
  hosts_first_seen: Object.fromEntries((over.hosts ?? ["a.example"]).map((h) => [h, over.first_seen ?? "2026-12-01T09:00:00+00:00"])), ...over,
});
const top = (over: Partial<Finding> = {}) => finding({ top_priority: true, risk: 75, risk_band: "critical", ...over });
/** A clock with this many days left on NOW, as sla_of() sends it. */
const clock = (left: number) => ({ target_days: 7, age_days: 7 - left, left_days: left, overdue: left < 0, due: new Date(+NOW + left * 864e5).toISOString().slice(0, 10) });
/** A host its owner has: identified, owned, with an open ticket, in time, and handed over after the finding was first seen. */
const held = (over: Partial<QueueHost> = {}, work: Partial<NonNullable<QueueHost["work"]>> = {}): QueueHost => ({
  host: "a.example", decision: "ours_unrecorded", owner: "Priya", team: null, ticket: "https://t.example/1", ticket_state: "open", ticket_at: "2026-12-02T09:00:00+00:00",
  work: { stage: "waiting", priority: "P1", why: [], crown_links: [], first_seen: "2026-12-01T09:00:00+00:00", sla: clock(3), outcome: null, ...work }, ...over,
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
    expect(place(top({ regression: 1 }), [held()])).toEqual(["needs", "Came back after being marked fixed"]);
    expect(place(top(), [held({ ticket_state: "closed" }, { outcome: "reopened" })])).toEqual(["needs", "Its host's ticket was closed, but problems remain"]);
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
    expect(place(finding({ top_priority: undefined }))).toEqual(["needs", "Priority not known"]);
    expect(place(finding({ kev: true }))).toEqual(["needs", "Known to be exploited"]);
    expect(place(finding({ risk_band: undefined }))).toEqual(["needs", "Not scored"]);
  });
  it("goes by severity too: an open database is high severity in a medium band", () => {
    expect(place(finding({ severity: "high" }))).toEqual(["needs", "High severity"]);
    expect(place(finding({ severity: "critical", risk_band: "low" }))).toEqual(["needs", "Critical severity"]);
    expect(place(finding({ severity: "??" }))).toEqual(["needs", "Priority not known"]);
    expect(place(finding({ severity: "high", risk_band: "high" }))).toEqual(["needs", "High risk"]);
    expect(place(finding({ severity: "high" }), [held()])).toEqual(["owners", "With Priya"]);
    expect(place(finding({ severity: "high" }), [held({}, { sla: clock(-1) })])[0]).toBe("needs");
  });
  it("stays when a person has confirmed it, or its status is not one we know", () => {
    expect(place(top({ status: "verified" }))[0]).toBe("needs");
    expect(place(top({ status: "new-status" as Finding["status"] }))[0]).toBe("needs");
  });
});

describe("an emergency newer than the host's handover", () => {
  const NEW = "2026-12-09T09:00:00+00:00";
  it("needs you on the next scan, though the host still has its owner and open ticket", () => {
    const old = top({ id: 1, title: "Old" }), git = top({ id: 2, title: "Exposed Git repository config", first_seen: NEW });
    const first = workQueue([old], [held()], NOW), next = workQueue([old, git], [held()], NOW);
    expect(first.owners.map((p) => p.item.title)).toEqual(["Old"]);
    expect(next.owners.map((p) => p.item.title)).toEqual(["Old"]);
    expect(next.needs.map((p) => [p.item.title, p.reason])).toEqual([["Exposed Git repository config", "New since Priya was given this host"]]);
  });
  it("needs you when either date is missing or can't be read, without calling it new", () => {
    for (const first_seen of [null, undefined, "??"]) expect(place(top({ first_seen }), [held()])).toEqual(["needs", "Critical risk"]);
    for (const ticket_at of [null, "??"]) expect(place(top(), [held({ ticket_at })])).toEqual(["needs", "Critical risk"]);
    expect(place(top(), [held({}, { first_seen: null })])).toEqual(["needs", "Critical risk"]);
  });
  it("counts what was there at that very moment as handed over", () => {
    expect(place(top({ first_seen: "2026-12-02T09:00:00Z" }), [held()])[0]).toBe("owners");
  });
  it("isn't old on a host that had nothing open before", () => {
    expect(place(top(), [held({}, { first_seen: NEW })])).toEqual(["needs", "New since Priya was given this host"]);
  });
  it("names the host when there are several", () => {
    const hosts = [held(), held({ host: "b.example", owner: null, team: "Web", ticket_at: "2026-11-01T09:00:00+00:00" })];
    expect(place(top({ hosts: ["a.example", "b.example"] }), hosts)).toEqual(["needs", "New since Web was given b.example"]);
  });
  it("is late, or back, before it is new, and new before it is known to be exploited", () => {
    expect(place(top({ first_seen: NEW }), [held({}, { sla: clock(-2) })])[1]).toBe("Late by 2 days");
    expect(place(top({ first_seen: NEW, regression: 1 }), [held()])[1]).toBe("Came back after being marked fixed");
    expect(place(top({ first_seen: NEW, kev: true }), [held()])[1]).toBe("New since Priya was given this host");
    expect(place(top({ first_seen: NEW, kev: true }), [free()])[1]).toBe("Known to be exploited");
  });
  it("leaves work that can wait with the owner", () => {
    expect(place(finding({ first_seen: NEW }), [held()])).toEqual(["owners", "With Priya"]);
    expect(place(finding({ urgent_since: null, hosts_first_seen: {} }), [held({ ticket_at: null })])).toEqual(["owners", "With Priya"]);
  });
  it("goes by the ticket, not by when the host was last saved", () => {
    const saved = { decided_at: "2026-12-10T09:00:00+00:00" };      // a note edited since: TriageHost still has it
    expect(place(top({ first_seen: NEW }), [{ ...held(), ...saved }])[0]).toBe("needs");
    expect(place(top(), [{ ...held({ ticket_at: null }), ...saved }])).toEqual(["needs", "Critical risk"]);   // linked before the update
  });
  it("needs you when an old finding reached this host after its handover", () => {
    const B = "b.example", hosts = [held(), held({ host: B, owner: "Dev" })], both = { hosts: ["a.example", B] };
    const old = "2026-12-01T09:00:00+00:00";
    expect(place(top({ ...both, hosts_first_seen: { "a.example": old, [B]: old } }), hosts)[0]).toBe("owners");
    expect(place(top({ ...both, hosts_first_seen: { "a.example": old, [B]: NEW } }), hosts)).toEqual(["needs", "New since Dev was given b.example"]);
    for (const seen of [undefined, {}, { "a.example": old }, { "a.example": old, [B]: null }, { "a.example": old, [B]: "??" }] as Finding["hosts_first_seen"][])
      expect(place(top({ ...both, hosts_first_seen: seen }), hosts)).toEqual(["needs", "Critical risk"]);
  });
  it("needs you when it could wait at the handover and became urgent later", () => {
    expect(place(top({ urgent_since: NEW }), [held()])).toEqual(["needs", "May not be part of what Priya was given for this host"]);
    expect(place(top({ urgent_since: NEW, first_seen: NEW }), [held()])[1]).toBe("New since Priya was given this host");
    expect(place(top({ urgent_since: NEW }), [held({}, { sla: clock(-2) })])[1]).toBe("Late by 2 days");
    expect(place(top({ urgent_since: "2026-12-02T09:00:00Z" }), [held()])[0]).toBe("owners");
    expect(place(top({ urgent_since: null, first_seen: NEW }), [held()])[1]).toBe("New since Priya was given this host");
    for (const urgent_since of [null, undefined, "??"]) expect(place(top({ urgent_since }), [held()])).toEqual(["needs", "Critical risk"]);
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
    expect(place(finding({ regression: 1 }), [held()])).toEqual(["plan", "Came back after being marked fixed"]);
  });
  it("leaves late work that can wait with its owner, marked late", () => {
    expect(place(finding(), [held({}, { sla: clock(-4) })])).toEqual(["owners", "Late by 4 days"]);
  });
  it("never says a resolved finding is fixed, only that it was marked so", () => {
    expect(place(top({ status: "resolved", fixed_by: "ticket" }))).toEqual(["fix", "Ticket closed: check the fix"]);
    expect(place(top({ status: "resolved", fixed_by: "hand" }))).toEqual(["fix", "Marked resolved: check the fix"]);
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
    expect(place(two(), [held(), held({ host: "b.example" }, { outcome: "reopened" })])).toEqual(["needs", "Its host's ticket was closed, but problems remain"]);
  });
  it("isn't held by a host already fixed or not ours", () => {
    const late = held({ host: "b.example" }, { sla: clock(-9), outcome: "reopened" });
    expect(place(two({ hosts_resolved: ["b.example"] }), [held(), late])[0]).toBe("owners");
    expect(place(two(), [held(), { ...late, decision: "not_ours" }])[0]).toBe("owners");
  });
  it("is to be checked, not dismissed, when one host is fixed and the rest aren't ours", () => {
    expect(place(two({ hosts_resolved: ["b.example"] }), [notOurs(), held({ host: "b.example" })])).toEqual(["fix", "Marked fixed on some hosts, the rest aren't yours"]);
    expect(place(two({ hosts_resolved: ["b.example"], fixed_by: "ticket" }), [notOurs()])[1]).toBe("Marked fixed on some hosts, the rest aren't yours");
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
  const want = [[10, "Late by 23 days"], [9, "Late by 2 days"], [8, "Came back after being marked fixed"], [7, "Known to be exploited"], [6, "Likely to be exploited"],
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

/** `n` combinations picked with a fixed seed, so a failure can be run again. */
function sample<T>(n: number, axes: { [K in keyof T]: unknown[] }): T[] {
  let seed = 16;
  const pick = (vs: unknown[]) => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return vs[Math.floor((seed / 2 ** 32) * vs.length)]; };
  return Array.from({ length: n }, () => Object.fromEntries((Object.keys(axes) as (keyof T)[]).map((k) => [k, pick(axes[k])])) as T);
}

describe("combinations, with missing, null and unknown values", () => {
  const A = "a.example", B = "b.example";
  const HOSTS: QueueHost[][] = [[], [held()], [free()], [notOurs()], [held(), held({ host: B })], [held(), notOurs(B)], [notOurs(), notOurs(B)], [held(), held({ host: B }, { sla: clock(-3) })],
    [held({ ticket_state: "closed" }, { outcome: "reopened" }), notOurs(B)], [{ host: A, decision: null, ticket_at: null, work: undefined }], [held({ ticket_state: "??", decision: "??" }, { sla: { due: "??" } as never, stage: "??" as never })],
    [held({ ticket_at: null })], [held({ ticket_at: "??" })], [held({ ticket_at: "2026-11-01T09:00:00+00:00" })], [held(), held({ host: B, ticket_at: "2026-11-01T09:00:00+00:00" })], [held({}, { sla: clock(-1) })], [held({}, { first_seen: null })]];
  const URGENT_SEV = ["critical", "high", undefined, null, "??"], URGENT_BAND = ["critical", undefined, null, "??"];
  const isUrgent = (f: Finding) => f.top_priority !== false || !!f.kev || URGENT_SEV.includes(f.severity) || URGENT_BAND.includes(f.risk_band as string);
  // the calm and held values are repeated, so enough of the sample reaches Plan and With owners
  const cases = sample<Partial<Finding>>(20000, {
    status: ["observation", "observation", "verified", "false_positive", "resolved", undefined, null, "??"], risk_band: ["critical", "low", "low", "low", undefined, null, "??"],
    severity: ["critical", "high", "low", "low", "low", undefined, null, "??"], kev: [true, false, false, undefined, null], exploit: ["act_now", "verify", null, undefined], fixed_by: ["ticket", "hand", "none", undefined],
    first_seen: ["2026-12-01T09:00:00+00:00", "2026-12-01T09:00:00+00:00", "2026-12-09T09:00:00+00:00", null, undefined, "??"],
    urgent_since: ["2026-12-01T09:00:00+00:00", "2026-12-01T09:00:00+00:00", "2026-12-09T09:00:00+00:00", null, undefined],
    hosts_first_seen: [{ [A]: "2026-12-01T09:00:00+00:00", [B]: "2026-12-01T09:00:00+00:00" }, { [A]: "2026-12-01T09:00:00+00:00", [B]: "2026-12-09T09:00:00+00:00" }, { [A]: null }, undefined],
    top_priority: [true, false, false, false, undefined, null], overdue: [true, false, false, undefined], regression: [0, 0, 1, undefined], on_ticket: [true, true, false, undefined],
    hosts: [[A], [A], [A, B], [], undefined, null], hosts_resolved: [[], [], [B], [A, B], undefined],
  }).map((over, id) => finding({ ...over, id, host: id % 3 ? A : null, title: (id % 5 ? "A" : null) as string, risk: id % 7 ? 75 : undefined }));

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
    const byName = new Map(hosts.map((h) => [h.host, h]));
    /** A host whose clock has run out, or that was handed over before the finding was there, there on it, or urgent. */
    const slipped = (f: Finding, name: string) => {
      const h = byName.get(name), sla = h?.work?.sla;
      return !h || !sla || sla.overdue || sla.left_days < 0 || ![f.first_seen, f.hosts_first_seen?.[name], f.urgent_since].every((d) => Date.parse(d ?? "") <= Date.parse(h.ticket_at ?? ""));
    };
    const wrong = placed.filter((p) => {
      const f = p.item as Finding, on = f.hosts ?? (f.host ? [f.host] : []), closed = f.status === "resolved" || f.status === "false_positive";
      const left = on.filter((h) => !said.has(h) && !(f.hosts_resolved ?? []).includes(h));
      if (!p.reason) return true;
      if (p.view === "dismissed") return f.status !== "false_positive" && !(on.length && on.every((h) => said.has(h)));
      if (p.view === "fix") return f.status !== "resolved" && (closed || left.length > 0 || !on.some((h) => said.has(h)));
      if (closed) return true;
      if (p.view === "plan") return isUrgent(f);
      if (p.view === "owners") return !!f.regression || f.on_ticket === false || (isUrgent(f) && (!!f.overdue || (left.length ? left : on.filter((h) => !said.has(h))).some((h) => slipped(f, h))));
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
    expect(q.plan.filter((p) => (p.item as Finding).top_priority || ["critical", "high"].includes(p.item.severity))).toEqual([]);
    const notOursHosts = new Set(hosts.filter((h) => h.decision === "not_ours").map((h) => h.host));
    expect(q.dismissed.filter((p) => { const f = p.item as Finding; return f.top_priority && f.status !== "false_positive" && !f.hosts!.every((h) => notOursHosts.has(h)); })).toEqual([]);
    // on the day the server answered, late here is late there
    for (const p of [...q.needs, ...q.plan].filter((x) => "id" in x.item)) expect([p.item.title, p.reason.startsWith("Late")]).toEqual([p.item.title, (p.item as Finding).overdue]);
  });
});
