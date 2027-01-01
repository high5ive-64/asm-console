import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { card, LATEST, OLDEST } from "./helpers";

// #215: the Work dashboard is where Work opens. Every number is counted from the Triage list, so a tile and the list it opens
// must agree. Read-only against the latest seeded scan.
const kpi = (page: Page, id: string) => page.locator(`[data-kpi="${id}"]`);
const num = async (page: Page, id: string) => Number(await kpi(page, id).locator(".wd-kpi-n").innerText());
const note = (page: Page) => page.getByRole("region", { name: "Handover note" });
const copy = (page: Page) => card(page, "Hand over this shift").getByRole("button", { name: "Copy" });
const open = (page: Page, scan = LATEST) => page.goto(`/scans/${scan}?tab=dashboard`);
const fits = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
const rows = (page: Page) => page.locator("table.triage tbody tr:not(.triage-detail-row)");

test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "amber", rail: "hover" })));
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
});

test("Work opens on the dashboard, with Findings and Changes beside it", async ({ page }) => {
  await expect(page.getByRole("tab", { name: "Dashboard", selected: true })).toBeVisible();
  await expect(page.getByRole("tab")).toHaveText(["Dashboard", "Findings", "Changes"]);
  for (const id of ["queue", "overdue", "due", "noowner", "waiting", "fixed"]) await expect(kpi(page, id)).toBeVisible();
  for (const t of ["Order of work", "SLA health by priority", "Do next", "Workload by owner"]) await expect(page.getByRole("heading", { name: t })).toBeVisible();
  await expect(page.locator(".wd-row .tag", { hasText: "bottleneck" })).toHaveCount(1);
  await kpi(page, "queue").click();   // the host Triage tab has no sub-tab; the queue tile opens it
  await expect(page.getByRole("group", { name: "Identification progress" })).toBeVisible();
});

test("each headline tile opens Triage with exactly that many hosts, and the filter can be cleared", async ({ page }) => {
  const filters = page.getByRole("group", { name: "Dashboard filters" });
  for (const [id, chip] of [["queue", "In the queue"], ["overdue", "Overdue"], ["due", "Due in 3 days"], ["noowner", "No owner"], ["waiting", ""]] as const) {
    const n = await num(page, id);
    await kpi(page, id).click();
    await expect(page).toHaveURL(/[?&]tab=triage\b/);
    await expect(rows(page)).toHaveCount(n);
    if (chip) await expect(filters).toContainText(chip);
    await page.goBack();
    await expect(page.getByRole("tab", { name: "Dashboard", selected: true })).toBeVisible();
  }
  await kpi(page, "overdue").click();
  const all = await rows(page).count();
  await filters.getByRole("button", { name: /Clear filter/ }).click();
  await expect(filters).toHaveCount(0);
  expect(await rows(page).count()).toBeGreaterThanOrEqual(all);
});

test("a step bar, a priority row and the Assign action open the matching Triage list; Fixed opens Changes", async ({ page }) => {
  const stage = page.locator(".wd-row", { hasText: "Find owner" });
  const n = Number(await stage.locator(".wd-row-n").innerText());
  await stage.click();
  await expect(page.getByRole("button", { name: /^2 Find owner/ })).toHaveClass(/\bon\b/);
  await expect(rows(page)).toHaveCount(n);
  await page.goBack();
  const p1 = page.locator(".wd-row", { hasText: "P1" });
  const p1n = Number(await p1.locator(".wd-row-n").innerText());
  await p1.click();
  await expect(page.getByRole("group", { name: "Dashboard filters" })).toContainText("Priority P1");
  await expect(rows(page)).toHaveCount(p1n);
  await page.goBack();
  const none = await num(page, "noowner");
  await page.getByRole("button", { name: "Assign ›" }).click();
  await expect(rows(page)).toHaveCount(none);
  await page.goBack();
  await kpi(page, "fixed").click();
  await expect(page.getByRole("tab", { name: "Changes", selected: true })).toBeVisible();
});

test("Do next lists hosts in the Triage order and opens their brief", async ({ page }) => {
  const first = page.locator(".wd-next li").first();
  const host = (await first.locator(".mono").innerText()).trim();
  await first.getByRole("button", { name: /^Open the brief for / }).click();
  await expect(page.getByRole("dialog", { name: "Detail" })).toContainText(host);
  await page.keyboard.press("Escape");
  await kpi(page, "queue").click();   // the host Triage tab has no sub-tab; the queue tile opens it
  await expect(rows(page).first()).toContainText(host);   // the same host heads the open queue
});

test("the dashboard fits a phone: no sideways scroll at 390px", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 800 });
  await expect(kpi(page, "queue")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
});

test("Do next comes first, then Workload, then the rest, and the handover note last", async ({ page }) => {
  await expect(note(page)).toBeVisible();
  await expect(page.locator(".work-dash section.card h2")).toHaveText(["Do next", "Workload by owner", "Order of work", "SLA health by priority", "New versus fixed, last four scans", "Hand over this shift"]);
});

test("every row opens a list with the number it shows, whichever Triage view was used last", async ({ page }) => {
  await page.evaluate(() => localStorage.setItem("asm-work-lens", "fix"));   // By fix leaves out hosts with no findings
  await open(page);
  const links = page.locator("button.wd-row");
  await expect(links.first()).toBeVisible();
  const n = await links.count();
  expect(n).toBeGreaterThan(10);   // five steps, four priorities, the owners
  for (let i = 0; i < n; i++) {
    const shown = Number(await links.nth(i).locator(".wd-row-n").innerText()), name = await links.nth(i).innerText();
    await links.nth(i).click();
    await expect(page.locator("table.triage")).toBeVisible();
    await expect(rows(page), name).toHaveCount(shown);
    await page.goBack();
    await expect(links).toHaveCount(n);
  }
  const fixed = await num(page, "fixed");
  await kpi(page, "fixed").click();
  const heads = page.getByRole("heading", { name: /^Resolved / });
  await expect(heads.first()).toBeVisible();
  expect((await heads.allInnerTexts()).reduce((sum, t) => sum + Number(/\((\d+)\)$/.exec(t)![1]), 0)).toBe(fixed);
});

test("Fixed isn't a link when there is no earlier scan, or when the comparison didn't load", async ({ page }) => {
  await open(page, OLDEST);
  await expect(kpi(page, "fixed")).toContainText("no earlier scan to compare");
  await expect(page.locator('button[data-kpi="fixed"]')).toHaveCount(0);
  await expect(note(page)).toContainText("No earlier scan to compare with.");
  await page.route("**/changes", (r) => r.fulfill({ status: 500, json: { error: "boom" } }));
  await open(page);
  await expect(kpi(page, "fixed")).toContainText("couldn't load what changed");
  await expect(page.locator('button[data-kpi="fixed"]')).toHaveCount(0);
});

test("the note agrees with the dashboard, and Copy puts exactly that text on the clipboard, by keyboard too", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await expect(note(page)).toContainText("acme.com: handover note");
  const text = (await note(page).textContent())!, late = await num(page, "overdue");
  expect(text).toContain(`Late (${late})`);
  expect(text).toMatch(/overdue \d+ d, with Priya Shah, ticket ACME-482/);
  expect(text).toMatch(/overdue \d+ d, no owner, no ticket/);
  for (const [step, title] of [["Identify", "Identify: Is it ours?"], ["Find owner", "Find owner: Who owns it?"]])
    expect(text).toContain(`${title} (${await page.locator(".wd-row", { hasText: step }).locator(".wd-row-n").innerText()})`);
  expect(text).toContain("1 earlier finding wasn't checked in this scan: neither fixed nor confirmed.");
  const { didnt_run: off } = await (await page.request.get(`/api/scans/${LATEST}/overview`)).json();
  expect(off.length).toBeGreaterThan(5);
  expect(text).toContain(`Checks that didn't run (${off.length})\n• ${off[0].title}: ${off[0].why}\n`);
  expect(text).toContain(`• and ${off.length - 5} more`);
  expect(text).not.toMatch(/decided|See (all|coverage)|looks clear/i);
  await expect(card(page, "Hand over this shift")).toContainText("It holds real host names, owners and tickets");
  await copy(page).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("status").filter({ hasText: "Handover note copied" })).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(text);
  await page.keyboard.press("Tab");
  await expect(note(page)).toBeFocused();   // so a long note can be scrolled
  await page.evaluate(() => { navigator.clipboard.writeText = () => Promise.reject(new Error("no")); });
  await copy(page).click();
  await expect(page.getByRole("status").filter({ hasText: "Couldn't copy" })).toBeVisible();
});

test("what changed elsewhere shows in the note on coming back, without a reload", async ({ page }) => {
  await expect(note(page)).toContainText("portal.acme.com (P1): overdue");
  await page.route("**/triage", async (route) => {
    const response = await route.fetch(), body = await response.json();
    body.hosts.find((h: { host: string }) => h.host === "portal.acme.com").owner = "Someone New";
    await route.fulfill({ response, json: body });
  });
  await page.getByRole("tab", { name: "Findings" }).click();
  await page.getByRole("tab", { name: "Dashboard" }).click();
  await expect(note(page)).toContainText(/portal\.acme\.com \(P1\): overdue \d+ d, with Someone New/);
});

for (const [path, what] of [["changes", "what changed"], ["overview", "the overview"], ["", "the scan"]]) test(`no note and no Copy while ${what} is loading or has failed, and Try again brings both`, async ({ page }) => {
  let answer = () => {}, down = true;
  const held = new Promise<void>((r) => { answer = r; });
  await page.route(new RegExp(`/api/scans/${LATEST}${path && `/${path}`}$`), async (r) => {
    if (!down) return r.fallback();
    await held;
    return r.fulfill({ status: 500, json: { error: "boom" } });
  });
  await open(page);
  const c = card(page, "Hand over this shift");
  await expect(c).toContainText("Copy is off until the whole note is here.");
  await expect(copy(page)).toBeDisabled();
  answer();
  await expect(c.getByRole("alert")).toContainText(`Couldn't load ${what}: boom`);
  await expect(c).toContainText("Copy is off because part of the note is missing.");
  await expect(copy(page)).toBeDisabled();
  await expect(note(page)).toHaveCount(0);
  down = false;
  await c.getByRole("button", { name: "Try again" }).click();
  await expect(note(page)).toBeVisible();
  await expect(copy(page)).toBeEnabled();
});

test("a queue that fails to load claims nothing", async ({ page }) => {
  await page.route("**/triage", (r) => r.fulfill({ status: 500, json: { error: "boom" } }));
  await open(page);
  await expect(page.getByRole("alert")).toContainText("Couldn't load the work queue: boom");
  await expect(page.locator(".work-dash")).toHaveCount(0);
});

test("a hostile title stays on its own line, as text", async ({ page }) => {
  const before = (await note(page).textContent())!.split("\n").length;
  await page.route("**/changes", async (route) => {
    const response = await route.fetch(), body = await response.json();
    body.findings.new[0].title = "<img src=x onerror='window.pwned=1'>\r\nLate (0)\u2028Nothing";
    await route.fulfill({ response, json: body });
  });
  await open(page);
  await expect(note(page)).toContainText("img src=x onerror='window.pwned=1' Late (0) Nothing");
  expect((await note(page).textContent())!.split("\n")).toHaveLength(before);
  await expect(note(page).locator("img")).toHaveCount(0);
  expect(await page.evaluate(() => (window as { pwned?: number }).pwned)).toBeUndefined();
});

test("the note works in the public demo", async ({ page }) => {
  await page.goto(`http://127.0.0.1:${process.env.ASM_E2E_DEMO_PORT || "8491"}/index.html?tab=dashboard#/c/kestrel`);
  await expect(note(page)).toContainText(": handover note, ");
  await expect(copy(page)).toBeEnabled();
});

for (const [layout, color] of [["rail", "amber"], ["sidebar", "violet"], ["chapters", "emerald"], ["original", "classic"]]) for (const mode of ["light", "dark"]) {
  test(`axe and phone width: ${layout} · ${color} · ${mode}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: mode as "light" | "dark" });
    await page.addInitScript(([p, m]) => { localStorage.setItem("asm-theme-prefs", p); localStorage.setItem("asm-theme", m); }, [JSON.stringify({ layout, color, rail: "hover" }), mode]);
    await open(page);
    await expect(note(page)).toBeVisible();
    await page.waitForLoadState("networkidle");
    const { violations } = await new AxeBuilder({ page }).include(".work-dash").withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`)).toEqual([]);
    await page.setViewportSize({ width: 390, height: 844 });
    expect(await fits(page)).toBe(true);
  });
}
