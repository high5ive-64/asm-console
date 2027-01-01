import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Page, Request } from "@playwright/test";
import type { Brief, FindingsResponse, Overview } from "../src/api";
import { LATEST } from "./helpers";

// "Use the new Work screens" on: one window per host, from its row in Host decisions and from its name in the queue.
// What is really saved goes to scan 2, and is put back: no other spec reads these hosts there.
const SCAN = "acme000000000002";
const HOST = "staging.acme.com";          // not in the CMDB, 4 open findings, 2 of them top priority
const CMDB_HOST = "mail.acme.com";       // nothing open on it
const PUT = /\/triage$/;
type Triage = Pick<Brief["triage"], "decision" | "owner" | "team" | "criticality" | "note">;
const NONE: Triage = { decision: null, owner: null, team: null, criticality: null, note: null };

const prefs = (page: Page, work: boolean, look: object = { layout: "original", color: "classic" }) =>
  page.addInitScript((p) => localStorage.setItem("asm-theme-prefs", p), JSON.stringify({ rail: "hover", work: false, ...look, ...(work ? { work: true } : {}) }));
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
      await put(page, NONE);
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
    } finally { await put(page, NONE); }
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
    } finally { await put(page, NONE); }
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
    } finally { await put(page, NONE); }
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
    } finally { await put(page, { ...NONE, ticket: "" }); }
  });

  test("when its findings can't be loaded it says so, rather than that none are covered", async ({ page }) => {
    await page.route(/\/findings$/, (r) => r.fulfill({ status: 500, json: { error: "boom" } }));
    const w = await open(page);
    await w.getByRole("radio", { name: /^Not ours/ }).check();
    await expect(w.getByRole("alert")).toContainText("Couldn't load its findings");
    await expect(w.locator(".hw-effect").first()).not.toContainText(/\d+ open|no open/);
  });

  test("each answer's sentence is what the server then does, on a host with findings, one without, and one held at P3", async ({ page }) => {
    test.setTimeout(90_000);
    const LOW = "api.acme.com";       // at low criticality only being unidentified keeps it at P3
    const unknown = async () => (await get<{ values: { unknown_hosts: number } }>(page, "/overview")).values.unknown_hosts;
    const statuses = async () => (await get<FindingsResponse>(page, "/findings")).findings.map((f) => `${f.id} ${f.status}`).sort();
    await put(page, { criticality: "low" }, LOW);
    let held = 0;
    try {
      const counted = await statuses();
      for (const host of [HOST, CMDB_HOST, LOW]) {
        for (const start of [null, "not_ours"]) for (const d of ["ours_unrecorded", "third_party_ours", "should_not_exist", "not_ours", "investigating", null]) {
          if (d === start) continue;
          await put(page, { decision: start }, host);
          const before = await brief(page, host), n = await unknown();
          const w = await open(page, host);
          await w.locator("fieldset", { hasText: "1. Is it ours?" }).locator("input[type=radio]").nth(0).waitFor();
          const label = { ours_unrecorded: /^Ours, not in/, third_party_ours: /^Ours, run by/, should_not_exist: /^Shouldn't exist/, not_ours: /^Not ours/, investigating: /^Investigating/ }[d ?? ""] ?? /^No answer/;
          await w.getByRole("radio", { name: label }).check();
          const says = (await w.locator(".hw-effect").first().innerText());
          await put(page, { decision: d }, host);
          const after = await brief(page, host), where = `${host} ${start} to ${d}: ${says}`, diff = (await unknown()) - n;
          expect(says.includes("no priority and no due date"), where).toBe(after.work!.priority === null && after.work!.sla === null);
          expect(says.includes("Identify step"), where).toBe(d === "investigating" && after.work!.stage === "identify");
          expect(says.includes("goes back into the work queue"), where).toBe(before.work!.priority === null && after.work!.priority !== null);
          expect(/with a due date worked out again/.test(says), where).toBe(before.work!.priority === null && !!after.work!.sla);
          if (/can drop to P4/.test(says)) { held++; expect([before.work!.priority, after.work!.priority], where).toEqual(["P3", "P4"]); }
          else if (/at P3 or higher/.test(says)) expect(["P1", "P2", "P3"], where).toContain(after.work!.priority);
          else if (before.work!.priority) expect([before.work!.priority, null], where).toContain(after.work!.priority);
          if (/doesn't count as an unknown host/.test(says)) expect(diff, where).toBe(start ? 0 : -1);
          if (/counts as an unknown host/.test(says)) expect(diff, where).toBe(start ? 1 : 0);
          const asked = after.work!.actions.map((a) => a.text).join(" "), draft = await get<{ sections: { triage: string; remediation: string } }>(page, `/triage/ticket-draft?host=${host}`);
          for (const t of [asked, draft.sections.remediation]) expect(/Decommission this host and remove its DNS record/.test(t), where).toBe(/brief and a new ticket ask the owner to decommission it and remove its DNS record/.test(says));
          for (const t of [asked, draft.sections.remediation]) expect(/taking the host down does not undo a copy/.test(t), where).toBe(/taking it down doesn't undo a copy/.test(says));
          if (d) expect(draft.sections.triage).not.toContain("not decided yet");
          expect(await statuses(), where).toEqual(counted);
        }
        await put(page, { ...NONE, ...(host === LOW ? { criticality: "low" } : {}) }, host);
      }
      expect(held).toBeGreaterThan(0);
    } finally { for (const h of [HOST, CMDB_HOST, LOW]) await put(page, NONE, h); }
  });

  test("'Not ours' moves the finding to Dismissed in the new list, as it says", async ({ page }) => {
    const w = await open(page);
    await w.getByRole("radio", { name: /^Not ours/ }).check();
    await expect(w.locator(".hw-effect").first()).toContainText("go to Check the fix, and the others to Dismissed");
    await page.goto(`/scans/${SCAN}?tab=findings`);
    const chip = page.getByRole("button", { name: /^Dismissed/ });
    const was = await chip.innerText();
    await put(page, { decision: "not_ours" });
    try { await page.reload(); await expect(chip).not.toHaveText(was); } finally { await put(page, NONE); }
  });

  test("every value someone else changed is named, even when the page read it again in between", async ({ page }) => {
    await page.route(/\/triage\/ticket-status/, (r) => r.fulfill({ json: { state: "open" } }));
    await put(page, { ticket: "https://github.com/acme/app/issues/7" });
    const w = await open(page);
    await w.getByLabel("Owner", { exact: true }).fill("Mine");
    await w.getByLabel("Note").fill("my note");
    try {
      await put(page, { owner: "Theirs", note: "their note" });
      await w.getByRole("button", { name: "Unlink ticket" }).click();          // reads the host again
      await expect(w.getByRole("status").filter({ hasText: "Ticket unlinked" })).toBeVisible();
      await w.getByRole("button", { name: "Save" }).click();
      await expect(w.getByRole("alert")).toContainText("the owner is now “Theirs” and the note is now “their note”");
      expect((await brief(page)).triage).toMatchObject({ owner: "Theirs", note: "their note" });
      await expect(w.getByLabel("Owner", { exact: true })).toHaveValue("Mine");
      await w.getByRole("button", { name: "Save" }).click();
      await expect(w.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
      expect((await brief(page)).triage).toMatchObject({ owner: "Mine", note: "my note" });
    } finally { await put(page, { ...NONE, ticket: "" }); }
  });

  test("a ticket reference typed before one was created never replaces the created one", async ({ page }) => {
    const LINK = "https://github.com/acme/app/issues/8";
    await page.route(/\/triage\/ticket-status/, (r) => r.fulfill({ json: { state: "open" } }));
    await page.route(/\/triage\/ticket-draft/, async (route) => { const response = await route.fetch(); await route.fulfill({ response, json: { ...(await response.json()), provider: "github" } }); });
    await page.route(/\/triage\/ticket$/, async (route) => { await put(page, { ticket: LINK }); await route.fulfill({ json: { ticket: LINK, ref: "acme/app#8" } }); });
    const w = await open(page);
    try {
      await w.getByLabel("Ticket", { exact: true }).fill("JIRA-9");
      await w.getByLabel("Note").fill("asked");
      await w.getByRole("button", { name: "+ Create ticket" }).click();
      await page.getByRole("button", { name: "Create ticket in GitHub" }).click();
      const panel = page.getByRole("dialog", { name: `Ticket · ${HOST}` });
      await expect(panel).toBeVisible();
      await expect(page.getByText("Ticket created: acme/app#8")).toBeVisible();      // closed any sooner, Save rightly stops: the ticket has just changed
      await page.keyboard.press("Escape");
      await expect(panel).toHaveCount(0);
      const [r] = await Promise.all([page.waitForRequest((x) => x.method() === "PUT"), w.getByRole("button", { name: "Save" }).click()]);
      expect(r.postDataJSON()).toEqual({ hosts: [HOST], note: "asked" });
      await expect(w.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
      expect((await brief(page)).ticket?.url).toBe(LINK);
      await w.getByRole("button", { name: "Unlink ticket" }).click();
      await expect(w.getByLabel("Ticket", { exact: true })).toHaveValue("");           // what was typed then doesn't come back
    } finally { await put(page, { ...NONE, ticket: "" }); }
  });

  test("a typed ticket reference isn't sent when a colleague linked a ticket meanwhile", async ({ page }) => {
    const LINK = "https://github.com/acme/app/issues/9";
    await page.route(/\/triage\/ticket-status/, (r) => r.fulfill({ json: { state: "open" } }));
    const w = await open(page);
    await w.getByLabel("Ticket", { exact: true }).fill("JIRA-9");
    try {
      await put(page, { ticket: LINK });
      await w.getByRole("button", { name: "Save" }).click();
      await expect(w.getByRole("alert")).toContainText(`the ticket is now “${LINK}”`);
      await expect(w.getByRole("alert")).toContainText("Unlink it first");
      await w.getByRole("button", { name: "Save" }).click();
      await expect(w.getByRole("status").filter({ hasText: "Nothing has changed" })).toBeVisible();
      expect((await brief(page)).ticket?.url).toBe(LINK);
    } finally { await put(page, { ticket: "" }); }
  });

  test("what is typed while a save is running stays, and is saved by the next one", async ({ page }) => {
    let release = () => {};
    const wait = new Promise<void>((r) => { release = r; });
    await page.route(PUT, async (route) => { if (route.request().method() === "PUT") await wait; await route.continue(); });
    const w = await open(page);
    try {
      await w.getByLabel("Note").fill("first");
      await w.getByRole("button", { name: "Save" }).click();
      await expect(w.getByRole("button", { name: "Saving…" })).toBeVisible();
      await w.getByLabel("Note").fill("first and more");
      await w.getByLabel("Owner", { exact: true }).fill("Ana Costa");
      release();
      await expect(w.getByRole("status").filter({ hasText: "Saved: note." })).toContainText("What you typed since isn't saved yet");
      await expect(w.getByLabel("Note")).toHaveValue("first and more");
      await expect(w.getByLabel("Owner", { exact: true })).toHaveValue("Ana Costa");
      await w.getByRole("button", { name: "Save" }).click();
      await expect(w.getByRole("status").filter({ hasText: /Saved: (note, owner|owner, note)/ })).toBeVisible();
      expect((await brief(page)).triage).toMatchObject({ note: "first and more", owner: "Ana Costa" });
    } finally { release(); await put(page, NONE); }
  });

  test("an owner can lower a priority raised for having none, as it says", async ({ page }) => {
    const NOBODY = "crm.acme.com", before = (await brief(page, NOBODY)).work!.priority;
    const w = await open(page, NOBODY);
    await expect(w).toContainText("Its priority can drop by one, as having no owner had raised it");
    try {
      await put(page, { owner: "Ana Costa" }, NOBODY);
      expect([before, (await brief(page, NOBODY)).work!.priority]).toEqual(["P2", "P3"]);
    } finally { await put(page, NONE, NOBODY); }
  });

  test("Undo compares the due date before the save with the one after it", async ({ page }) => {
    let dues = ["2027-02-01"];
    await page.route(/\/triage\/brief\?/, async (route) => {
      const response = await route.fetch(), b = (await response.json()) as Brief;
      b.work!.sla = { ...b.work!.sla!, due: dues[0] };
      await route.fulfill({ response, json: b });
    });
    const w = await open(page);
    try {
      await w.getByRole("radio", { name: /^Low/ }).check();
      await w.getByRole("button", { name: "Save" }).click();
      await expect(w.getByRole("button", { name: "Undo" })).toBeVisible();
      dues = ["2027-03-05"];
      await w.getByRole("button", { name: "Undo" }).click();
      await expect(w.getByRole("status").filter({ hasText: "Undone" })).toContainText("Its due date is now 2027-03-05; before the save it was 2027-02-01.");
    } finally { await put(page, NONE); }
  });

  test("'Not ours' over open top-priority findings, or findings that didn't load, asks for a note, and Enter saves nothing", async ({ page }) => {
    const sent = await holdSaves(page);
    const w = await open(page);
    await w.getByRole("radio", { name: /^Not ours/ }).check();
    await expect(w.locator("[aria-live=polite]", { hasText: "This covers 2 open top-priority findings" })).toHaveCount(1);
    await w.getByRole("button", { name: "Save" }).click();
    await expect(w.getByRole("alert")).toHaveText("It covers 2 open top-priority findings. Say in the note why it isn't yours.");
    await expect(w.getByLabel("Note")).toBeFocused();
    await w.getByLabel("Note").fill("not ours");
    for (const f of ["Owner", "Team"]) await w.getByLabel(f, { exact: true }).press("Enter");
    await page.waitForTimeout(200);
    expect(sent).toHaveLength(0);
    await page.route(/\/findings$/, (r) => r.fulfill({ status: 500, json: { error: "boom" } }));
    const other = await open(page, "www.acme.com");
    await other.getByRole("radio", { name: /^Not ours/ }).check();
    await other.getByRole("button", { name: "Save" }).click();
    await expect(other.getByRole("alert").filter({ hasText: "Say in the note" })).toBeVisible();
    await page.waitForTimeout(200);
    expect(sent).toHaveLength(0);
  });

  test("when the reply is lost it reads the host again and says what is there", async ({ page }) => {
    let keep = true, readable = true;
    await page.route(PUT, async (route) => { if (route.request().method() !== "PUT") return route.fallback(); if (keep) await route.fetch(); await route.abort(); });
    await page.route(/\/triage\/brief\?/, (route) => (readable ? route.fallback() : route.abort()));
    const w = await open(page), note = w.getByLabel("Note"), press = () => w.getByRole("button", { name: "Save" }).click();
    try {
      await note.fill("one");
      await press();
      await expect(w.getByRole("status").filter({ hasText: "Saved: note." })).toBeVisible();        // it was there
      keep = false;
      await note.fill("two");
      await press();
      await expect(w.getByRole("alert")).toContainText("Not saved: the app didn't answer, and nothing changed on the host");
      await expect(note).toHaveValue("two");
      await page.unroute(PUT);
      await page.route(PUT, async (route) => { if (route.request().method() !== "PUT") return route.fallback(); readable = false; await route.abort(); });
      await press();
      await expect(w.getByRole("alert").filter({ hasText: "It may not have been saved" })).toBeVisible();
      await expect(note).toHaveValue("two");
    } finally { await put(page, NONE); }
  });

  test("a lost reply to Undo or Unlink is told in their own words", async ({ page }) => {
    await page.route(/\/triage\/ticket-status/, (r) => r.fulfill({ json: { state: "open" } }));
    await put(page, { ticket: "https://github.com/acme/app/issues/11" });
    const w = await open(page), alert = w.getByRole("alert");
    let readable = true;
    try {
      await w.getByLabel("Note").fill("one");
      await w.getByRole("button", { name: "Save" }).click();
      await expect(w.getByRole("button", { name: "Undo" })).toBeVisible();
      await page.route(PUT, (route) => { if (route.request().method() !== "PUT") return route.fallback(); readable = false; return route.abort(); });
      await page.route(/\/triage\/brief\?/, (route) => (readable ? route.fallback() : route.abort()));
      await w.getByRole("button", { name: "Undo" }).click();
      await expect(alert).toContainText("It may not have been undone: the app didn't answer");
      await w.getByRole("button", { name: "Unlink ticket" }).click();
      await expect(alert).toContainText("It may not have been unlinked: the app didn't answer");
      await page.unroute(PUT);
      await page.route(PUT, (route) => (route.request().method() === "PUT" ? route.abort() : route.fallback()));
      readable = true;
      await w.getByRole("button", { name: "Undo" }).click();
      await expect(alert).toContainText("Not undone: the app didn't answer, and nothing changed on the host");
      await w.getByRole("button", { name: "Unlink ticket" }).click();
      await expect(alert).toContainText("Not unlinked: the app didn't answer, and nothing changed on the host");
    } finally { await put(page, { ...NONE, ticket: "" }); }
  });

  test("a read already under way when a save lands doesn't bring the old answers back to the row", async ({ page }) => {
    await page.route(/\/triage\/ticket-status/, (r) => r.fulfill({ json: { state: "closed" } }));      // not what the list has, so the window reads the list again
    await put(page, { ticket: "https://github.com/acme/app/issues/12" });
    let hold = false, release = () => {};
    const late = new Promise<void>((r) => { release = r; });
    let held = 0;
    await page.route(PUT, async (route) => {
      if (route.request().method() !== "GET" || !hold) return route.fallback();
      hold = false;
      held++;
      const response = await route.fetch();      // the old answers, delivered last
      await late;
      await route.fulfill({ response });
    });
    const w = await open(page);
    try {
      hold = true;
      await w.getByRole("button", { name: "↻" }).click();
      await expect.poll(() => held).toBe(1);
      await w.getByLabel("Note").fill("newer");
      await w.getByRole("button", { name: "Save" }).click();
      await expect(w.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
      const row = page.locator("table.triage tr", { has: page.locator(`[aria-label="Decide… ${HOST}"]`) });
      await expect(row).toContainText("newer");
      release();
      await page.waitForTimeout(300);
      await expect(row).toContainText("newer");
    } finally { release(); await put(page, { ...NONE, ticket: "" }); }
  });

  test("when the page can't be read again after a save it says so, in the window and above the list", async ({ page }) => {
    const w = await open(page);
    try {
      await w.getByLabel("Note").fill("kept");
      let saved = false;
      await page.route(PUT, async (route) => {
        if (route.request().method() === "PUT") { await route.continue(); saved = true; return; }
        return saved ? route.fulfill({ status: 500, json: { error: "boom" } }) : route.fallback();
      });
      await page.route(/\/triage\/brief\?/, (route) => (saved ? route.fulfill({ status: 500, json: { error: "boom" } }) : route.fallback()));
      await w.getByRole("button", { name: "Save" }).click();
      await expect(w.getByRole("status").filter({ hasText: "Saved: note." })).toBeVisible();
      await expect(w.getByRole("alert")).toContainText("Couldn't load this host again, so some of this may be out of date: boom");
      await expect(w.getByLabel("Note")).toHaveValue("kept");
      await page.keyboard.press("Escape");
      await expect(w).toHaveCount(0);
      await expect(page.getByRole("alert")).toContainText("Couldn't load the hosts again, so this list may be out of date: boom");
      await page.unrouteAll({ behavior: "wait" });
      await page.getByRole("button", { name: "Try again" }).click();
      await expect(page.locator("table.triage tr", { has: decide(page) })).toContainText("kept");
      await expect(page.getByRole("alert")).toHaveCount(0);
    } finally { await put(page, NONE); }
  });

  test("picking an owner with no team keeps the team that is there", async ({ page }) => {
    await page.route(/\/triage\/brief\?/, async (route) => {
      const response = await route.fetch(), b = (await response.json()) as Brief;
      b.suggestions.owners = [{ owner: "Ana Costa", team: null, why: "api.acme.com shares its server" }];
      b.triage.team = "Platform";
      await route.fulfill({ response, json: b });
    });
    const sent = await holdSaves(page), w = await open(page);
    const pick = w.getByRole("radio", { name: /api\.acme\.com shares its server/ });
    await pick.check();
    await expect(pick).toBeChecked();
    await expect(w.getByLabel("Team", { exact: true })).toHaveValue("Platform");
    await w.getByRole("button", { name: "Save" }).click();
    await expect.poll(() => sent[0]?.postDataJSON()).toEqual({ hosts: [HOST], owner: "Ana Costa" });
  });

  test("with the ticket preview open, Tab never reaches the form behind it", async ({ page }) => {
    const w = await open(page);
    await w.getByRole("button", { name: "+ Create ticket" }).click();
    await expect(page.getByRole("dialog", { name: `New ticket · ${HOST}` }).getByRole("region", { name: "Remediation" })).toBeVisible();
    for (let i = 0; i < 60; i++) {
      await page.keyboard.press(i < 40 ? "Shift+Tab" : "Tab");
      expect(await page.evaluate(() => !!document.activeElement?.closest(".host-window"))).toBe(false);
    }
    await page.keyboard.press("Escape");
    await expect(w.getByRole("group", { name: "This host's ticket" })).toBeFocused();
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
  await page.getByRole("checkbox", { name: "Use the new Work screens" }).check();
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
    await w.getByLabel("Note").fill("sold in May");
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
