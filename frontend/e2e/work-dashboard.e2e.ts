import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST } from "./helpers";

// #215: the Work dashboard is where Work opens. Every number is counted from the Triage list, so a tile and the list it opens
// must agree. Read-only against the latest seeded scan.
const kpi = (page: Page, id: string) => page.locator(`[data-kpi="${id}"]`);
const num = async (page: Page, id: string) => Number(await kpi(page, id).locator(".wd-kpi-n").innerText());
const rows = (page: Page) => page.locator("table.triage tbody tr:not(.triage-detail-row)");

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
