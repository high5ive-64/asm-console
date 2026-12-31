import { describe, expect, it } from "vitest";
import { ActionInput, exploitRefs, GateInput, headerCommand, hostActions, nextAction, nvdStatusText, ssvcText, urgencyGate } from "../findingFacts";

const gate = (over: Partial<GateInput> = {}): GateInput => ({
  status: "observation", confidence: "unconfirmed", kev: true, epss: 0.58, exploit: "act_now", likelihood: "observed", band: "critical",
  asset: { is_live: true, http_status: 200, cdn: false }, criticality: "crown_jewel", crown: [], ...over,
});
const sla = (left: number, overdue = false) => ({ target_days: 7, age_days: 7 - left, left_days: left, overdue, due: "2026-11-27" });
const act = (over: Partial<ActionInput> = {}): ActionInput => ({
  stage: "escalate", decision: "ours_unrecorded", inCmdb: false, criticality: "crown_jewel", owner: "jaime v", team: "eng", ticketUrl: null,
  ticketState: null, outcome: null, sla: sla(-23, true), confidence: "unconfirmed", findingStatus: "observation", ...over,
});
const state = (a: ReturnType<typeof hostActions>, key: string) => a.find((x) => x.key === key)?.state;

describe("urgencyGate", () => {
  it("says drop everything when it is exploited, exposed and valuable, with the version check as the only open question", () => {
    const g = urgencyGate(gate());
    expect([g.verdict, g.tone, g.caveat]).toEqual(["Drop everything", "bad", "unless the version check fails"]);
    expect([g.real.tone, g.reachable.tone, g.exploited.tone, g.valuable.tone]).toEqual(["warn", "bad", "bad", "bad"]);
    expect(g.exploited.detail).toContain("on the KEV list");
  });
  it("drops the caveat once the version is confirmed, and when a person marks it not affected the verdict follows", () => {
    expect(urgencyGate(gate({ confidence: "confirmed" })).caveat).toBeNull();
    const fp = urgencyGate(gate({ status: "false_positive" }));
    expect([fp.verdict, fp.tone, fp.real.label]).toEqual(["Marked not affected", "muted", "Not affected"]);
  });
  it("treats a CDN as softer exposure, an unloaded host as unknown, and a finding with no version match as observed", () => {
    expect(urgencyGate(gate({ asset: { is_live: true, http_status: 200, cdn: true } })).reachable.tone).toBe("warn");
    expect(urgencyGate(gate({ asset: null })).reachable.label).toBe("Unknown");
    expect(urgencyGate(gate({ confidence: null })).real).toMatchObject({ tone: "good", label: "Observed" });
  });
  it("grades exploitability and value down when nothing points at them", () => {
    const g = urgencyGate(gate({ kev: false, epss: 0.02, exploit: null, likelihood: "", band: "medium", criticality: "standard" }));
    expect([g.exploited.tone, g.valuable.tone, g.verdict]).toEqual(["good", "muted", "Plan the fix"]);
    expect(urgencyGate(gate({ kev: false, exploit: null, likelihood: "", epss: 0.3 })).exploited.tone).toBe("warn");
  });
  it("warns when NVD lists exploit code, and says so when nobody looked", () => {
    const quiet = { kev: false, epss: 0.02, exploit: null, likelihood: "" } as const;
    expect(urgencyGate(gate({ ...quiet, exploitRefs: 2 })).exploited).toEqual({ tone: "warn", label: "Exploit referenced", detail: "NVD lists 2 exploit references" });
    expect(urgencyGate(gate({ ...quiet, exploitRefs: 0 })).exploited.detail).toBe("not on KEV, low EPSS, no exploit code listed by NVD");
    expect(urgencyGate(gate({ ...quiet, exploitRefs: null })).exploited).toMatchObject({ tone: "good", detail: "not on KEV, low EPSS; exploit code not checked" });
    expect(urgencyGate(gate(quiet)).exploited.detail).toBe("not on KEV, low EPSS");
    expect(urgencyGate(gate({ exploitRefs: 1 })).exploited).toMatchObject({ tone: "bad", label: "Known exploited" });
    expect(urgencyGate(gate({ exploitRefs: 1 })).exploited.detail).toContain("NVD lists 1 exploit reference");
  });
  it("counts exploit references only when every CVE was looked up, unless one already has some", () => {
    const facts = (...n: (number | null)[]) => n.map((exploits, i) => ({ cve: `CVE-${i}`, exploits })) as never;
    expect(exploitRefs({ cves: [], cve_facts: [] })).toBeUndefined();
    expect(exploitRefs({ cves: ["CVE-0"], cve_facts: [] })).toBeNull();
    expect(exploitRefs({ cves: ["CVE-0", "CVE-1"], cve_facts: facts(0) })).toBeNull();
    expect(exploitRefs({ cves: ["CVE-0", "CVE-1"], cve_facts: facts(0, 0) })).toBe(0);
    expect(exploitRefs({ cves: ["CVE-0", "CVE-1"], cve_facts: facts(3, null) })).toBe(3);
  });
  it("names the crown jewels a host sits next to", () => {
    expect(urgencyGate(gate({ criticality: "standard", crown: ["billing.acme.com", "db.acme.com"] })).valuable.detail).toBe("next to billing.acme.com +1");
  });
});

describe("hostActions", () => {
  it("with identity set and no ticket, the version check and the escalation are yours now, the rest wait", () => {
    const a = hostActions(act());
    expect(["ours", "critical", "owner"].map((k) => state(a, k))).toEqual(["done", "done", "done"]);
    expect([state(a, "real"), state(a, "escalate"), state(a, "patch"), state(a, "verify"), state(a, "close")]).toEqual(["now", "now", "locked", "locked", "locked"]);
    expect(a.find((x) => x.key === "escalate")).toMatchObject({ title: "Send the fix to jaime v and open a ticket", due: { text: "overdue 23 d", tone: "bad" } });
    expect(nextAction(a)?.key).toBe("real");
  });
  it("puts a missing decision first and keeps escalation locked until there is an owner", () => {
    const a = hostActions(act({ decision: null, owner: null, team: null, criticality: null }));
    expect([state(a, "ours"), state(a, "critical"), state(a, "owner"), state(a, "escalate")]).toEqual(["now", "now", "now", "locked"]);
    expect(nextAction(a)?.key).toBe("ours");
  });
  it("hands the work to the owner once a ticket is open, then back to you when it closes", () => {
    const open = hostActions(act({ ticketUrl: "https://t/1", ticketState: "open" }));
    expect([state(open, "escalate"), state(open, "patch"), state(open, "verify")]).toEqual(["done", "waiting", "locked"]);
    expect(open.find((x) => x.key === "patch")).toMatchObject({ who: "owner", whoName: "jaime v" });
    const closed = hostActions(act({ ticketUrl: "https://t/1", ticketState: "closed" }));
    expect([state(closed, "patch"), state(closed, "verify"), state(closed, "close")]).toEqual(["done", "now", "locked"]);
  });
  it("opens the close step after the next scan verifies the fix, and reopens verify when it does not hold", () => {
    const base = act({ ticketUrl: "https://t/1", ticketState: "closed" });
    expect([state(hostActions({ ...base, outcome: "verified" }), "verify"), state(hostActions({ ...base, outcome: "verified" }), "close")]).toEqual(["done", "now"]);
    expect(hostActions({ ...base, outcome: "reopened" }).find((x) => x.key === "verify")?.why).toContain("did not hold");
  });
  it("needs no version check for a finding the scan saw directly or once it is verified, and has nothing for a host that is not ours", () => {
    expect(state(hostActions(act({ confidence: null })), "real")).toBe("done");
    expect(state(hostActions(act({ findingStatus: "verified" })), "close")).toBe("done");
    expect(hostActions(act({ stage: "closed" }))).toEqual([]);
  });
});

describe("what NVD's record says beyond the score (#407)", () => {
  it("puts CISA's assessment in words, with whatever parts it has", () => {
    expect(ssvcText({ exploitation: "active", automatable: "yes", technicalImpact: "total" })).toBe("exploited in the wild, can be automated, full control");
    expect(ssvcText({ exploitation: "none" })).toBe("no exploitation known");
    expect(ssvcText(null)).toBe("");
  });
  it("explains a thin record, and says nothing about an analysed or older one", () => {
    expect(nvdStatusText("Awaiting Analysis")).toMatch(/hasn't fully analysed/);
    expect(nvdStatusText("No record")).toMatch(/no record/);
    expect(nvdStatusText("Rejected")).toMatch(/withdrawn/);
    for (const s of ["Analyzed", "Modified", null, undefined]) expect(nvdStatusText(s)).toBe("");
  });
});

describe("headerCommand (#519)", () => {
  const nginx = "Known-exploited vulnerability for f5 nginx 1.18.0: CVE-2021-23017";
  const asset = { is_live: true, cdn: false, third_party: false, web_url: "https://a.acme.com/login?x=1" };
  const cmd = "curl -sSI https://a.acme.com/ | grep -iE 'server|x-powered-by'";
  it("is given for a server or language that puts its version in a response header", () => {
    for (const t of [nginx, "Known-exploited vulnerability for apache http_server 2.4.49: CVE-2021-41773", "3 CVEs listed for php php 7.4.3 (low exploit likelihood)",
      "Known-exploited vulnerability for microsoft internet_information_services 7.5: CVE-2010-3972"]) expect(headerCommand(t, asset, "a.acme.com"), t).toBe(cmd);
  });
  it("is left out for any other product, one with a similar name, and a finding that names none", () => {
    for (const t of ["Known-exploited vulnerability for paloaltonetworks pan-os 10.2: CVE-2024-3400", "Known-exploited vulnerability for vmware spring_framework 5.3.17: CVE-2022-22965",
      "Known-exploited vulnerability for oracle http_server 12.2: CVE-2021-1234", "Likely-exploited vulnerability for f5 nginx_ingress_controller 1.0: CVE-2025-1974",
      "Known-exploited vulnerability reported: CVE-2021-41773", "2 CVEs suggested by service banners (low exploit likelihood)"]) expect(headerCommand(t, asset, "a.acme.com"), t).toBe("");
  });
  it("is left out unless the scan read the page over https on the default port of that host", () => {
    for (const web_url of ["http://a.acme.com/", "https://a.acme.com:8443/", "https://b.acme.com/", "not a url", "", null]) expect(headerCommand(nginx, { ...asset, web_url }, "a.acme.com"), String(web_url)).toBe("");
    expect(headerCommand(nginx, { ...asset, web_url: "https://a.acme.com:443" }, "a.acme.com")).toBe(cmd);
  });
  it("is left out for a host that is down, behind a CDN, on a third party's servers or not loaded", () => {
    for (const o of [{ is_live: false }, { cdn: true }, { third_party: true }]) expect(headerCommand(nginx, { ...asset, ...o }, "a.acme.com")).toBe("");
    expect(headerCommand(nginx, null, "a.acme.com")).toBe("");
    expect(headerCommand(nginx, asset, null)).toBe("");
  });
});
