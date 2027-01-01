import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Page, Request } from "@playwright/test";
import type { Brief, FindingsResponse, Overview } from "../src/api";
import { LATEST } from "./helpers";

// "Try the new Work screens" on: one window per host, from its row in Host decisions and from its name in the queue.
// What is really saved goes to scan 2, and is put back: no other spec reads these hosts there.
const SCAN = "acme000000000002";
const HOST = "staging.acme.com";          // not in the CMDB, 4 open findings, 2 of them top priority
const CMDB_HOST = "mail.acme.com";
const PUT = /\/triage$/;
type Triage = Pick<Brief["triage"], "decision" | "owner" | "team" | "criticality" | "note">;

const prefs = (page: Page, work: boolean, look: object = { layout: "original", color: "classic" }) =>
  page.addInitScript((p) => localStorage.setItem("asm-theme-prefs", p), JSON.stringify({ rail: "hover", ...look, ...(work ? { work: true } : {}) }));
const win = (page: Page, host = HOST) => page.getByRole("dialog", { name: `Host decision: ${host}` });
const decide = (page: Page, host = HOST) => page.getByRole("button", { name: `Decide… ${host}` });
const get = async <T>(page: Page, sub: string, scan = SCAN) => (await (await page.request.get(`/api/scans/${scan}${sub}`)).json()) as T;
const brief = (page: Page, host = HOST) => get<Brief>(page, `/triage/brief?host=${host}`);
async function put(page: Page, body: Partial<Triage> & { ticket?: string }, host = HOST) {
  const { csrf } = await (await page.request.get("/api/auth/status")).json() as { csrf: string };
  const r = await page.request.put(`/api/scans/${SCAN}/triage`, { headers: { "x-csrf-token": csrf }, data: { hosts: [host], ...body } });
  expect(r.ok()).toBe(true);
}
async function open(page: Page, host = HOST, scan = SCAN) {
  await page.goto(`/scans/${scan}?tab=triage`);
  await decide(page, host).click();
  await expect(win(page, host).getByRole("button", { name: "Save" })).toBeVisible();
  return win(page, host);
}
/** Answer the page's saves without keeping them. */
async function holdSaves(page: Page, answer: { status: number; json: unknown } = { status: 200, json: { updated: 1 } }, wait?: Promise<void>) {
  const sent: Request[] = [];
  await page.route(PUT, async (route) => {
    if (route.request().method() !== "PUT") return route.fallback();
    sent.push(route.request());
    await wait;
    return route.fulfill(answer);
  });
  return sent;
}

test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));

test.describe("with the switch off", () => {
  test("Host decisions is today's tab: its row form, requests and address, and nothing of the window", async ({ page }) => {
    await prefs(page, false);
    const asked = new Set<string>();
    page.on("request", (r) => { const m = new RegExp(`/api/scans/${LATEST}(/.*)$`).exec(r.url()); if (m) asked.add(m[1]); });
    await page.goto(`/scans/${LATEST}?tab=triage`);
    const rows = page.locator("table.triage tbody tr");
    await expect(rows.first()).toBeVisible();
    await page.waitForLoadState("networkidle");
    expect([...asked].filter((a) => !a.startsWith("/triage/ticket-status")).sort()).toEqual(["/ai", "/candidates", "/triage"]);
    expect(page.url()).toMatch(/\?tab=triage$/);
    const n = await rows.count();
    await expect(page.locator("select[aria-label^='Asset status for ']")).toHaveCount(n);
    await expect(page.getByRole("button", { name: "Identify ▸" })).toHaveCount(n);
    await expect(rows.locator("input.note")).toHaveCount(n);
    await expect(page.getByRole("button", { name: /^Decide…/ })).toHaveCount(0);
    await expect(page.locator("[class*='hw-'], .host-window")).toHaveCount(0);
  });
});

test.describe("with the switch on", () => {
  test.beforeEach(({ page }) => prefs(page, true));

  test("a row shows the answers and opens one window; no form is left in it", async ({ page }) => {
    await page.goto(`/scans/${LATEST}?tab=triage`);
    const row = page.locator("table.triage tbody tr", { has: decide(page, "agent.acme.com") });
    for (const t of ["Investigating", "Lena Fischer", "AI Platform", "ACME-497", "New MCP gateway: confirm authentication and rate limits."]) await expect(row).toContainText(t);
    await expect(row.locator("select, input:not([type=checkbox])")).toHaveCount(0);
    await expect(row.getByRole("button", { name: /Identify|Accept/ })).toHaveCount(0);
    await decide(page, "agent.acme.com").click();
    const w = win(page, "agent.acme.com");
    await expect(w.getByRole("radio", { name: /^Investigating/ })).toBeChecked();
    await expect(w.getByLabel("Owner", { exact: true })).toHaveValue("Lena Fischer");
    await expect(w.getByLabel("Team", { exact: true })).toHaveValue("AI Platform");
    await expect(w.getByLabel("Note")).toHaveValue("New MCP gateway: confirm authentication and rate limits.");
    await expect(w.getByRole("link", { name: "ACME-497" })).toBeVisible();
    for (const b of ["Manage ticket", "Unlink ticket"]) await expect(w.getByRole("button", { name: b })).toBeVisible();
    await expect(page).toHaveURL(/\?tab=triage$/);
  });

  test("each answer says what it does before it is saved; what it says is what the server does; Undo puts everything back", async ({ page }) => {
    const first: Triage = { decision: "ours_unrecorded", owner: "Dev Patel", team: "Platform", criticality: "low", note: "first <b>note</b>" };
    await put(page, first);
    try {
      const was = await brief(page), all = await get<FindingsResponse>(page, "/findings"), o = await get<Overview>(page, "/overview");
      const sent: Request[] = [];
      page.on("request", (r) => { if (r.method() === "PUT") sent.push(r); });
      const w = await open(page);
      await w.getByRole("radio", { name: /^Not ours/ }).check();
      await expect(w.locator(".hw-effect").first()).toContainText("4 open findings stay open and still count");
      await expect(w).toContainText("This covers 2 open top-priority findings");
      await expect(w).toContainText("No decision closes a finding");
      await expect(w).toContainText("carries over when the next scan completes, if that scan found the host again");
      await w.getByRole("radio", { name: /^Crown jewel/ }).check();
      await expect(w).toContainText(`risk score ${was.suggestions.risk_if.low === was.suggestions.risk_if.crown_jewel ? "stays" : `goes from ${was.suggestions.risk_if.low} to ${was.suggestions.risk_if.crown_jewel}`}`);
      await w.getByLabel("Owner", { exact: true }).fill("Ana Costa");
      await w.getByLabel("Team", { exact: true }).fill("");
      await w.getByLabel("Note").fill("  belongs to a supplier ");
      expect(sent).toHaveLength(0);
      await w.getByRole("button", { name: "Save" }).click();
      await expect(w.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
      expect(sent).toHaveLength(1);
      const now = await brief(page);
      expect(now.triage).toMatchObject({ decision: "not_ours", owner: "Ana Costa", team: null, criticality: "crown_jewel", note: "belongs to a supplier" });
      expect(now.work).toMatchObject({ priority: null, stage: "closed", sla: null });
      const later = await get<FindingsResponse>(page, "/findings");
      expect(later.findings.map((f) => `${f.id} ${f.status}`).sort()).toEqual(all.findings.map((f) => `${f.id} ${f.status}`).sort());   // none closed
      const ov = await get<Overview>(page, "/overview");
      expect([ov.severity, ov.rag]).toEqual([o.severity, o.rag]);

      await w.getByRole("button", { name: "Undo" }).click();
      await expect(w.getByRole("status").filter({ hasText: "Undone" })).toBeVisible();
      expect((await brief(page)).triage).toEqual(was.triage);
      await expect(w.getByRole("radio", { name: /^Ours, not in the CMDB/ })).toBeChecked();
      await expect(w.getByLabel("Note")).toHaveValue("first <b>note</b>");
      await expect(w.getByRole("button", { name: "Undo" })).toHaveCount(0);
      await page.keyboard.press("Escape");
      await expect(w).toHaveCount(0);
      await expect(decide(page)).toBeFocused();
      await expect(page.locator("table.triage tr", { has: decide(page) })).toContainText("first <b>note</b>");
    } finally {
      await put(page, { decision: null, owner: null, team: null, criticality: null, note: null } as Partial<Triage>);
    }
  });

  test("only what changed is sent, and Undo sends empty answers back as empty", async ({ page }) => {
    const w = await open(page);
    await w.getByLabel("Owner", { exact: true }).fill("Ana Costa");
    try {
      const [r] = await Promise.all([page.waitForRequest((x) => x.method() === "PUT"), w.getByRole("button", { name: "Save" }).click()]);
      expect(r.postDataJSON()).toEqual({ hosts: [HOST], owner: "Ana Costa" });
      const [u] = await Promise.all([page.waitForRequest((x) => x.method() === "PUT"), w.getByRole("button", { name: "Undo" }).click()]);
      expect(u.postDataJSON()).toEqual({ hosts: [HOST], owner: null });
      await expect(w.getByLabel("Owner", { exact: true })).toHaveValue("");
    } finally { await put(page, { owner: undefined, decision: null }); }
  });

  test("Undo leaves alone what someone changed since, and says so", async ({ page }) => {
    const w = await open(page);
    await w.getByLabel("Owner", { exact: true }).fill("Ana Costa");
    await w.getByRole("radio", { name: /^Investigating/ }).check();
    try {
      await w.getByRole("button", { name: "Save" }).click();
      await expect(w.getByRole("button", { name: "Undo" })).toBeVisible();
      await put(page, { owner: "Someone Else" });
      await w.getByRole("button", { name: "Undo" }).click();
      await expect(w.getByRole("alert")).toContainText("Not undone: the owner has changed since");
      expect((await brief(page)).triage).toMatchObject({ owner: "Someone Else", decision: "investigating" });
      await expect(w.getByLabel("Owner", { exact: true })).toHaveValue("Someone Else");
    } finally { await put(page, { decision: null, owner: "" }); }
  });

  test("a value someone changed while the window was open isn't overwritten unseen", async ({ page }) => {
    const w = await open(page);
    await w.getByLabel("Note").fill("mine");
    try {
      await put(page, { note: "theirs" });
      await w.getByRole("button", { name: "Save" }).click();
      await expect(w.getByRole("alert")).toContainText("Not saved: the note is now “theirs”");
      await expect(w.getByLabel("Note")).toHaveValue("mine");
      expect((await brief(page)).triage.note).toBe("theirs");
      await w.getByRole("button", { name: "Save" }).click();         // seen now, so this one is meant
      await expect(w.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
      await w.getByRole("button", { name: "Undo" }).click();
      await expect(w.getByLabel("Note")).toHaveValue("theirs");
    } finally { await put(page, { note: "" }); }
  });

  test("'Not ours' on a host in the CMDB asks for a note first", async ({ page }) => {
    const sent = await holdSaves(page);
    const w = await open(page, CMDB_HOST);
    await w.getByRole("radio", { name: /^Not ours/ }).check();
    await w.getByRole("button", { name: "Save" }).click();
    await expect(w.getByRole("alert")).toHaveText("It is in your CMDB. Say in the note why it isn't yours.");
    await expect(w.getByLabel("Note")).toBeFocused();
    expect(sent).toHaveLength(0);
    await w.getByLabel("Note").fill("sold in May");
    await w.getByRole("button", { name: "Save" }).click();
    await expect.poll(() => sent.length).toBe(1);
  });

  test("a failed save says so, keeps what was typed and changes nothing behind it", async ({ page }) => {
    await holdSaves(page, { status: 500, json: { error: "the disk is full" } });
    const w = await open(page);
    const row = page.locator("table.triage tr", { has: page.locator(`[aria-label="Decide… ${HOST}"]`) }), before = await row.innerText();
    await w.getByRole("radio", { name: /^Not ours/ }).check();
    await w.getByLabel("Note").fill("half a thought");
    await w.getByRole("button", { name: "Save" }).click();
    await expect(w.getByRole("alert")).toContainText("the disk is full");
    await expect(w.getByLabel("Note")).toHaveValue("half a thought");
    await expect(w.getByRole("radio", { name: /^Not ours/ })).toBeChecked();
    await expect(w.getByRole("button", { name: "Undo" })).toHaveCount(0);
    expect(await row.innerText()).toBe(before);
  });

  test("a double press sends one save, and closing while it is on its way asks first", async ({ page }) => {
    let release = () => {};
    const sent = await holdSaves(page, undefined, new Promise<void>((r) => { release = r; }));
    const w = await open(page);
    await w.getByLabel("Note").fill("once");
    await w.getByRole("button", { name: "Save" }).dblclick();
    await expect.poll(() => sent.length).toBe(1);
    await page.keyboard.press("Escape");
    await expect(w.getByRole("alertdialog")).toContainText("Still saving");
    await w.getByRole("button", { name: "Keep open" }).click();
    release();
    await expect(w.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
    expect(sent).toHaveLength(1);
  });

  test("a half-typed note isn't lost to Escape or a click outside", async ({ page }) => {
    const w = await open(page);
    await w.getByLabel("Note").fill("half a");
    for (const leave of [() => page.keyboard.press("Escape"), () => page.mouse.click(20, 300)]) {
      await leave();
      await expect(w.getByRole("alertdialog")).toContainText("Discard what you haven't saved?");
      await expect(w.getByRole("button", { name: "Keep editing" })).toBeFocused();
      await w.getByRole("button", { name: "Keep editing" }).click();
      await expect(w.getByLabel("Note")).toHaveValue("half a");
    }
    await page.keyboard.press("Escape");
    await w.getByRole("button", { name: "Discard" }).click();
    await expect(w).toHaveCount(0);
    await expect(decide(page)).toBeFocused();
    await decide(page).click();
    await expect(w.getByLabel("Note")).toHaveValue("");
    await page.mouse.click(20, 300);          // nothing typed: it just closes
    await expect(w).toHaveCount(0);
  });

  test("the keyboard stays in the window, and nothing behind it can be reached", async ({ page }) => {
    const w = await open(page);
    await expect(w.getByRole("button", { name: "Close" })).toBeFocused();
    await page.keyboard.press("Shift+Tab");
    await expect(w.getByRole("button", { name: "Save" })).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(w.getByRole("button", { name: "Close" })).toBeFocused();
    for (let i = 0; i < 25; i++) {
      await page.keyboard.press("Tab");
      expect(await w.evaluate((e) => e.contains(document.activeElement))).toBe(true);
    }
    for (const name of ["1. Is it ours?", "2. How critical is it?", "3. Who owns it?"]) await expect(w.getByRole("group", { name })).toBeVisible();
  });

  test("the suggestion comes first with its evidence, and an owner can be picked from a host next to it", async ({ page }) => {
    await page.route(/\/triage\/brief\?/, async (route) => {
      const response = await route.fetch(), b = (await response.json()) as Brief;
      b.suggestions.owners = [{ owner: "Ana Costa", team: "API Platform", why: "api.acme.com shares its server" }];
      await route.fulfill({ response, json: b });
    });
    const sent = await holdSaves(page), b = await brief(page);
    const w = await open(page);
    const top = w.getByRole("group", { name: "1. Is it ours?" }).locator("label").first();
    await expect(top).toContainText("suggested");
    for (const r of b.suggestions.decision!.reasons) await expect(top).toContainText(r);
    await w.getByRole("radio", { name: /api\.acme\.com shares its server/ }).check();
    await expect(w.getByLabel("Owner", { exact: true })).toHaveValue("Ana Costa");
    await expect(w.getByLabel("Team", { exact: true })).toHaveValue("API Platform");
    expect(sent).toHaveLength(0);
    await w.getByRole("button", { name: "Save" }).click();
    await expect.poll(() => sent[0]?.postDataJSON()).toEqual({ hosts: [HOST], owner: "Ana Costa", team: "API Platform" });
  });

  test("a ticket still goes through its preview, and nothing is sent by opening it", async ({ page }) => {
    const posts: string[] = [];
    page.on("request", (r) => { if (r.method() !== "GET") posts.push(r.url()); });
    const w = await open(page);
    await expect(w).toContainText(/Undo can.t unsend a ticket or bring back a ticket link/);
    await w.getByRole("button", { name: "+ Create ticket" }).click();
    const panel = page.getByRole("dialog", { name: `New ticket · ${HOST}` });
    await expect(panel.getByRole("region", { name: "Remediation" })).toBeVisible();
    await page.keyboard.press("Escape");                     // closes the preview only
    await expect(panel).toHaveCount(0);
    await expect(w).toBeVisible();
    expect(await w.evaluate((e) => e.contains(document.activeElement))).toBe(true);
    expect(posts).toEqual([]);
  });

  test("a typed ticket reference is saved, and Undo leaves it and says so", async ({ page }) => {
    const w = await open(page);
    try {
      await w.getByLabel("Ticket", { exact: true }).fill("JIRA-9");
      await w.getByLabel("Note").fill("asked");
      await w.getByRole("button", { name: "Save" }).click();
      await w.getByRole("button", { name: "Undo" }).click();
      await expect(w.getByRole("status").filter({ hasText: "Undone" })).toContainText("The ticket reference stays");
      const b = await brief(page);
      expect([b.ticket?.url, b.triage.note]).toEqual(["JIRA-9", null]);
    } finally { await put(page, { ticket: "", note: "" }); }
  });

  test("when its findings can't be loaded it says so, rather than that none are covered", async ({ page }) => {
    await page.route(/\/findings$/, (r) => r.fulfill({ status: 500, json: { error: "boom" } }));
    const w = await open(page);
    await w.getByRole("radio", { name: /^Not ours/ }).check();
    await expect(w.getByRole("alert")).toContainText("Couldn't load its findings");
    await expect(w.locator(".hw-effect").first()).not.toContainText(/\d+ open|no open/);
  });

  test("a host name in the queue opens the same window, and a finding on many hosts reaches each", async ({ page }) => {
    await page.route(/\/findings$/, async (route) => {
      const response = await route.fetch(), b = (await response.json()) as FindingsResponse;
      const f = b.findings.find((x) => /pan-os/.test(x.title))!;
      f.hosts = ["vpn.acme.com", "portal.acme.com", "billing.acme.com", "staging.acme.com", "elsewhere.example"];
      await route.fulfill({ response, json: b });
    });
    const sent = await holdSaves(page);
    await page.goto(`/scans/${LATEST}?tab=findings`);
    const row = page.locator(".q-row", { hasText: "pan-os" });
    await row.getByRole("button", { name: "+2 more" }).click();
    await expect(row.getByRole("button", { name: "staging.acme.com" })).toBeFocused();
    await expect(row.getByRole("button", { name: "elsewhere.example" })).toHaveCount(0);      // not a host of this scan: nothing to decide
    await expect(row).toContainText("elsewhere.example");
    const url = page.url(), name = row.getByRole("button", { name: "portal.acme.com" });
    await name.click();
    const w = win(page, "portal.acme.com");
    await w.getByLabel("Note").fill("from the queue");
    await w.getByRole("button", { name: "Save" }).click();
    await expect.poll(() => sent[0]?.postDataJSON()).toEqual({ hosts: ["portal.acme.com"], note: "from the queue" });
    await expect(w.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(w).toHaveCount(0);
    await expect(name).toBeFocused();
    expect(page.url()).toBe(url);
  });

  test("fits a phone, with targets a finger can hit", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const w = await open(page, "agent.acme.com", LATEST);
    await w.getByLabel("Note").fill("x");
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
    expect(await w.locator(".drawer-body").evaluate((e) => e.scrollWidth - e.clientWidth)).toBeLessThanOrEqual(0);
    await page.keyboard.press("Escape");
    const small = await w.locator("button, label.opt, input:not([type=radio]), textarea, a").evaluateAll((els) =>
      els.map((e) => [e.textContent || e.getAttribute("aria-label"), Math.round(e.getBoundingClientRect().height), Math.round(e.getBoundingClientRect().width)] as const).filter(([, h, x]) => h < 44 || x < 44));
    expect(small).toEqual([]);
    await w.getByRole("button", { name: "Discard" }).click();
    for (const b of [decide(page, "agent.acme.com")]) expect((await b.boundingBox())!.height).toBeGreaterThanOrEqual(44);
    await page.goto(`/scans/${LATEST}?tab=findings`);
    expect((await page.locator(".q-row .hw-name").first().boundingBox())!.height).toBeGreaterThanOrEqual(44);
  });

  test("it doesn't slide in for someone who asked for less motion", async ({ page }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    const w = await open(page);
    expect(await w.evaluate((e) => getComputedStyle(e).animationName)).toBe("none");
  });
});

test("the demo site opens the window and says it can't save", async ({ page }) => {
  const demo = `http://127.0.0.1:${process.env.ASM_E2E_DEMO_PORT || "8491"}/index.html`;
  await page.goto(`${demo}#/settings`);
  await page.getByRole("checkbox", { name: "Try the new Work screens" }).check();
  await page.goto(`${demo}?tab=triage#/c/acme`);
  await page.getByRole("button", { name: /^Decide…/ }).first().click();
  const w = page.getByRole("dialog", { name: /^Host decision/ });
  await w.getByLabel("Note").fill("x");
  await w.getByRole("button", { name: "Save" }).click();
  await expect(w.getByRole("alert")).toContainText("The demo is read-only");
  await expect(w.getByLabel("Note")).toHaveValue("x");
});

for (const scheme of ["light", "dark"] as const) for (const [layout, color] of [["original", "classic"], ["rail", "amber"], ["sidebar", "violet"], ["chapters", "emerald"]]) {
  test(`axe: the host window, ${layout} ${color} ${scheme}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
    await prefs(page, true, { layout, color });
    await page.addInitScript((s) => localStorage.setItem("asm-theme", s), scheme);
    await holdSaves(page);
    const check = async (where: string) => {
      const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
      expect(violations.map((v) => `${where}: ${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`)).toEqual([]);
    };
    const w = await open(page);
    await check("open");
    await w.getByRole("radio", { name: /^Not ours/ }).check();
    await w.getByRole("radio", { name: /^Crown jewel/ }).check();
    await page.keyboard.press("Escape");
    await check("not ours, and asking before it closes");
    await w.getByRole("button", { name: "Keep editing" }).click();
    await w.getByRole("button", { name: "Save" }).click();
    await expect(w.getByRole("button", { name: "Undo" })).toBeVisible();
    await check("saved");
    const linked = await open(page, "agent.acme.com", LATEST);
    await expect(linked.getByRole("link", { name: "ACME-497" })).toBeVisible();
    await check("with a ticket");
  });
}
