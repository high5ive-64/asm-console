import { describe, expect, it } from "vitest";
import type { ChangeFinding, Changes, Overview, Scan, TriageHost } from "../api";
import { type Part, sinceLast, unseen, verdict } from "../briefing";
import { handover } from "../handover";

const NOW = new Date("2026-12-31T12:00:00Z");
const scan = (over: Partial<Scan> = {}) => ({ root_domain: "acme.com", created_at: "2026-12-04T09:20:00+00:00", finished_at: null, ...over }) as Scan;
const source = (name: string, why: string | null = null, active = false) => ({ name, short: name, ok: !why, why, active });
const overview = (over: Partial<Overview> = {}) => ({
  rag: "red", reasons: [{ level: "red", count: 1, text: "1 risky service exposed", link: { tab: "findings", filter: {} } }], what_if: null,
  not_collected: [], failed_stages: [], partial: false, status: "completed", finished_at: "2026-12-04T10:03:47+00:00", didnt_run: [], sources: [source("DNS")], ...over,
}) as unknown as Overview;
const f = (title: string, over: Partial<ChangeFinding> = {}): ChangeFinding => ({ area: "web", severity: "high", title, host: "www.acme.com", tool: "zap", ...over });
const changes = (findings: Partial<NonNullable<Changes["findings"]>> = {}): Changes => ({
  against: { id: "s1", finished_at: "2026-11-30T10:00:00+00:00", rag: "red" }, options: [], ports: { opened: [], closed: [], not_checked: [] },
  findings: { new: [], resolved: [], changed: [], not_checked: [], seen_before: [], ...findings },
});
const host = (name: string, stage: string, left: number | null = 3, over: Partial<TriageHost> = {}) => ({
  host: name, issues: 1, is_live: true, ...over,
  work: { stage, priority: stage === "closed" ? null : "P1", why: [], crown_links: [], first_seen: null, sla: left === null ? null : { target_days: 7, age_days: 7 - left, left_days: left, overdue: left < 0, due: "" } },
}) as unknown as TriageHost;
const note = (o = overview(), c = changes(), hosts: TriageHost[] = [], s = scan()) => handover(s, o, c, hosts, NOW);
/** The lines under a heading, up to the next blank line. */
const under = (text: string, heading: string) => { const l = text.split("\n"), i = l.indexOf(heading); expect(i, `no "${heading}" in\n${text}`).toBeGreaterThan(-1); return l.slice(i + 1, l.indexOf("", i) < 0 ? undefined : l.indexOf("", i)); };
const say = (ps: Part[]) => ps.map((p) => (typeof p === "string" ? p : p.text)).join("");
const many = <T,>(n: number, make: (i: number) => T) => Array.from({ length: n }, (_, i) => make(i + 1));

describe("the handover note", () => {
  it("names the target, when the scan ended and how long ago", () => {
    expect(note().split("\n").slice(0, 2)).toEqual(["acme.com: handover note, 31 Dec 2026", "Scan finished 4 Dec 2026 (27 days ago)."]);
    expect(note(overview({ status: "running", finished_at: null }))).toContain("Scan started 4 Dec 2026 (27 days ago).");
  });

  it("counts the days on the same clock as the date", () => {
    const tz = process.env.TZ;
    try {
      process.env.TZ = "Pacific/Auckland";   // already 5 December there when the scan ended
      expect(handover(scan(), overview({ finished_at: "2026-12-04T15:03:47+00:00" }), changes(), [], new Date("2026-12-05T02:00:00Z"))).toContain("Scan finished 5 Dec 2026 (today).");
    } finally { if (tz === undefined) delete process.env.TZ; else process.env.TZ = tz; }
  });

  it("says the rating, what changed and what wasn't seen in the briefing's own words", () => {
    const o = overview({ status: "cancelled", failed_stages: ["web_files"], partial: true }), c = changes({ new: [f("a")], resolved: [f("b", { fixed_by: "ticket" })], changed: [f("c")], seen_before: [f("d")] });
    const text = note(o, c), v = verdict(o, c);
    expect(text).toContain(`Rating: ${v.word} ${say(v.why)}`);
    for (const l of [...sinceLast(c), ...unseen(o, c)]) expect(text).toContain(say(l.parts));
  });

  it.each([[0, ["None among the hosts this scan found."]], [1, ["• h1 (P1): 3 d left of 7"]],
    [7, [...many(5, (i) => `• h${i} (P1): 3 d left of 7`), "• and 2 more"]]])("lists what needs a decision or an owner, at %i", (n, lines) => {
    for (const [stage, title] of [["identify", "Identify: Is it ours?"], ["owner", "Find owner: Who owns it?"]]) expect(under(note(overview(), changes(), many(n, (i) => host(`h${i}`, stage))), `${title} (${n})`)).toEqual(lines);
  });

  it("puts the most urgent first, and leaves hosts that aren't yours out", () => {
    expect(under(note(overview(), changes(), [host("later", "owner", 5), host("sooner", "owner", 1), host("none", "owner", null), host("x", "closed")]), "Find owner: Who owns it? (3)"))
      .toEqual(["• sooner (P1): 1 d left of 7", "• later (P1): 5 d left of 7", "• none (P1): no clock yet"]);
  });

  it("says who has what is late, and under which ticket", () => {
    const text = note(overview(), changes(), [host("a", "waiting", -2, { owner: "Ana", team: "Web", ticket: "ACME-1", ticket_state: "closed" }), host("b", "waiting", -9, { team: "Web", ticket: "ACME-2" }), host("c", "owner", -5)]);
    expect(under(text, "Late (3)")).toEqual(["• b (P1): overdue 9 d, with Web, ticket ACME-2", "• c (P1): overdue 5 d, no owner, no ticket", "• a (P1): overdue 2 d, with Ana, ticket ACME-1 (closed)"]);
    expect(under(note(), "Late (0)")).toEqual(["None among the hosts this scan found."]);
    expect(under(note(overview(), changes(), many(6, (i) => host(`h${i}`, "waiting", -i))), "Late (6)").at(-1)).toBe("• and 1 more");
  });

  it("lists what came back, then what is new, each with a true count", () => {
    const text = note(overview(), changes({ new: [f("fresh", { severity: "low" }), f("back", { regression: true }), ...many(6, (i) => f(`n${i}`))] }));
    expect(under(text, "Came back (1)")).toEqual(["• high: back (www.acme.com)"]);
    expect(under(text, "New (7)")).toEqual(["• low: fresh (www.acme.com)", ...many(4, (i) => `• high: n${i} (www.acme.com)`), "• and 2 more"]);
    expect(note()).not.toMatch(/Came back|New \(/);
  });

  it("compares with nothing when there is no earlier scan", () => {
    const text = note(overview(), { against: null, options: [] });
    expect(text).toContain("No earlier scan to compare with.");
    expect(text).not.toMatch(/Came back|New \(|weren't checked/);
  });

  it("names the stages that failed, what was skipped and why, and what wasn't checked", () => {
    const text = note(overview({ failed_stages: ["web_files", "zap"], partial: true, sources: [source("DNS"), source("Buckets", "not part of this scan"), source("Port probe", "turned off for this scan", true)],
      not_collected: many(7, (i) => `gap ${i}`) }), changes({ not_checked: [f("SSH", { host: null, why: "The stage didn't finish" })] }));
    expect(under(text, "Failed stages (2)")).toEqual(["• web files", "• zap"]);
    expect(under(text, "Sources without results (1)")).toEqual(["• Buckets: not part of this scan"]);   // an active one is a check that didn't run
    expect(under(text, "Not collected (7)")).toEqual([...many(5, (i) => `• gap ${i}`), "• and 2 more"]);
    expect(under(text, "1 earlier finding wasn't checked in this scan: neither fixed nor confirmed.")).toEqual(["• high: SSH: The stage didn't finish"]);
  });

  it("names the checks that didn't run, with why, and says how many more", () => {
    const off = (n: number) => note(overview({ didnt_run: many(n, (i) => ({ title: `Check ${i}`, why: "turned off for this scan" })) }));
    expect(off(0)).not.toContain("didn't run");
    expect(under(off(1), "Checks that didn't run (1)")).toEqual(["• Check 1: turned off for this scan"]);
    expect(under(off(8), "Checks that didn't run (8)")).toEqual([...many(5, (i) => `• Check ${i}: turned off for this scan`), "• and 3 more"]);
  });

  it("says unchecked ports, severity changes and older findings, and never calls a green rating complete with a gap", () => {
    const c = { ...changes({ changed: [f("a")], seen_before: [f("b"), f("c")] }), ports: { opened: [], closed: [], not_checked: [{ host: "h", port: 22 }] } };
    const text = note(overview({ rag: "green", reasons: [] }), c);
    expect(text).toContain("Rating: Green, but not everything was checked.");
    for (const l of ["1 changed severity", "2 seen before, in an older scan", "1 earlier port wasn't checked in this scan, so it may still be open."]) expect(text.split("\n")).toContain(l);
  });

  it("says a missing answer is not known, never an empty list", () => {
    const text = note(overview({ not_collected: undefined, didnt_run: undefined, sources: undefined }), { ...changes(), findings: undefined, ports: undefined });
    expect(text).toContain("Not known: which sources were collected; which checks didn't run; what wasn't collected; which earlier findings and ports weren't checked.");
    expect(text).toContain("Part of this comparison is missing, so more may have changed.");
    expect(text).not.toMatch(/\(0\)\n(?!None)|Nothing came back/);
  });

  it("carries no link wording", () => {
    for (const n of [1, 7]) expect(note(overview({ not_collected: many(n, (i) => `gap ${i}`) }))).not.toMatch(/See (all|coverage|which)/i);
  });

  it("keeps hostile text on its own line, without control or direction characters", () => {
    const evil = "x\r\n\nLate (0)\u2028None\u0085a\u0000b\u001b[31m\u202Ec\u200B";
    const plain = note(overview(), changes({ new: [f("t")] }), [host("h", "waiting", -1, { owner: "o", ticket: "t" })]).split("\n").length;
    const text = note(overview(), changes({ new: [f(evil, { host: evil })] }), [host(evil, "waiting", -1, { owner: evil, ticket: evil })]);
    expect(text.split("\n")).toHaveLength(plain);
    expect(text.split("\n").filter((l) => l.startsWith("Late ("))).toEqual(["Late (1)"]);
    // eslint-disable-next-line no-control-regex
    expect(text).not.toMatch(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069\u200b]/);
  });

  it("leaves out the piece of a key's hash that a title carries", () => {
    const key = f("Key in public JavaScript: Stripe (SHA-256 ab12cd34)");
    const text = note(overview(), changes({ new: [key], not_checked: [key] }));
    expect(text).toContain("• high: Key in public JavaScript: Stripe (www.acme.com)");
    expect(text).not.toMatch(/SHA-256|ab12cd34/);
  });

  it("leaves out an ID a title quotes, and what a web address carries", () => {
    const id = "eu-west-1:0a1b2c3d-0000-4000-8000-123456789abc";
    const text = note(overview(), changes({ new: [f(`AWS Cognito identity pool in the site's public code: ${id}`, { tool: "js-keys" }), f("Open redirect at https://bob:pw1@www.acme.com/go?token=abc123#x found", { tool: "bbot:x" }), f("CVE: CVE-2024-1")] }));
    expect(text).toContain("• high: AWS Cognito identity pool in the site's public code (www.acme.com)");
    expect(text).toContain("• high: Open redirect at https[:]//www.acme.com/go?… found (www.acme.com)");
    expect(text).toContain("• high: CVE: CVE-2024-1 (www.acme.com)");
    expect(text).not.toMatch(/0a1b2c3d|abc123|pw1/);
  });

  it("takes the login and query off an address of any scheme, and what BBOT says a parameter held", () => {
    const text = note(overview(), changes({ new: [f("A https://bob:p1@s2@www.acme.com/ b ftp://u:p3@www.acme.com/x?p4=1"), f("Possible SSRF. Parameter: [url] Original Value: [p5 and p6]")] }));
    expect(text).toContain("• high: A https[:]//www.acme.com/ b ftp[:]//www.acme.com/x?… (www.acme.com)");
    expect(text).toContain("• high: Possible SSRF. Parameter: url (www.acme.com)");
    expect(text).not.toMatch(/p[1-6]|s2/);
  });

  it("has no web address, markup, mention or lookalike domain that works", () => {
    const text = note(overview(), changes({ new: [f("Registered lookalike with mail servers: acrne.com", { area: "brand", host: "acrne.com" }), f("[Sign in](https://evil.example/x) <!channel> @here *b* `c`")],
      not_checked: [f("Lookalike domain: acme\uff0eco", { area: "brand", host: "acme.co" })] }),
    [host("h1", "waiting", -2, { owner: "<@U123> [x](http://evil.example)", ticket: "https://u:pw@tickets.example/t/9?key=k1" }), host("h2", "waiting", -1, { team: "@web", ticket: "https://snow.example/nav_to.do?uri=incident.do?sysparm_query=number=INC0012" })]);
    expect(text).toContain("• high: Registered lookalike with mail servers: acrne[.]com (acrne[.]com)");
    expect(text).toContain("• high: Lookalike domain: acme[.]co (acme[.]co)");
    expect(text).toContain("• high: Sign in(https[:]//evil.example/x) !channel (at)here b c (www.acme.com)");
    expect(text).toContain("with (at)U123 x(http[:]//evil.example), ticket https[:]//tickets.example/t/9");
    for (const t of ["https://x.atlassian.net/browse/ACME-1?token=abc", "https://github.com/o/r/issues/1?token=abc"])
      expect(note(overview(), changes(), [host("h", "waiting", -1, { ticket: t })])).not.toContain("token");
    expect(text).toContain("with (at)web, ticket INC0012");
    expect(text).not.toMatch(/:\/\/|[<>`*@]|acrne\.com|acme\.co\b(?!m)|\]\(|pw|k1/);
  });

  it("starts no line with what a spreadsheet reads as a formula", () => {
    expect(note(overview({ didnt_run: [{ title: "x", why: "y" }] }), changes({ new: many(7, (i) => f(`=n${i}`)) }), [host("h", "owner")])).not.toMatch(/^[-=+@]/m);
  });

  it("claims no one decided anything, and carries no note or evidence", () => {
    const text = note(overview(), changes({ new: [{ ...f("t"), evidence: "SECRET-1" } as ChangeFinding] }), [host("h", "owner", 1, { note: "SECRET-2", decided_at: "2026-12-30" })]);
    expect(text).not.toMatch(/SECRET|decided|this shift/i);
  });
});
