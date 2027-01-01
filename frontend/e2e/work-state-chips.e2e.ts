import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

// #214: a finding's place in the work pipeline: chips on every row that names it, and on its page's Triage tab a lifecycle rail with
// one row per host and the next action for each. Read-only: opening a brief or a ticket panel writes nothing.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "amber", rail: "hover", work: false })));
});

const openFromOverview = async (page: import("@playwright/test").Page, pill: string) => {
  await page.goto(`/scans/${LATEST}?tab=overview`);
  await page.locator(".wl-row", { has: page.locator(".step-pill", { hasText: pill }) }).first().click();
  await page.getByRole("dialog", { name: "Detail" }).getByRole("button", { name: /View full detail/ }).click();
  await page.getByRole("tab", { name: "Triage" }).click();
  return page.locator(".finding-page");
};

test("findings rows, the Overview worklist and Inventory rows carry work chips", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=findings`);
  await expect(page.locator(".fgroup-head .work-chips .step-pill").first()).toBeVisible();
  await expect(page.locator(".fgroup-head .work-chips", { hasText: /Waiting/ }).first()).toContainText(/\d+ Waiting/);
  await page.goto(`/scans/${LATEST}?tab=overview`);
  await expect(page.locator(".wl-row .work-chips .step-pill").first()).toBeVisible();
  await page.goto(`/scans/${LATEST}?tab=assets`);
  await expect(page.locator("td[data-label='Host'] .work-chips .step-pill").first()).toBeVisible();
});

test("the finding page shows the rail, the host table and a next action named for the stage", async ({ page }) => {
  const d = await openFromOverview(page, "Waiting");
  const rail = d.getByRole("list", { name: "Lifecycle of this finding" });
  await expect(rail.getByRole("listitem")).toHaveText([/Found/, /Identified/, /Owner/, /Escalate/, /Ticket/, /Fixed/, /Verified/]);
  await expect(rail.locator("[aria-current='step']")).toHaveCount(1);
  await expect(d.locator(".work-table tbody tr").first()).toBeVisible();
  await expect(d.getByRole("button", { name: /^(Identify|Find owner|Escalate|Open ticket)/ }).first()).toBeVisible();
});

test("a Find owner or Escalate action opens that host's brief", async ({ page }) => {
  const d = await openFromOverview(page, "Find owner");
  const host = await d.locator(".work-table tbody tr", { has: page.locator(".step-owner") }).first().locator("td").first().innerText();
  await d.getByRole("button", { name: `Find owner for ${host}` }).click();
  const drawer = page.getByRole("dialog", { name: "Detail" });
  await expect(drawer.locator(".dtype", { hasText: "Remediation brief" })).toBeVisible();
  await expect(drawer.getByRole("region", { name: /^Step 3: Who owns it/ })).toBeVisible();
});

test("Open ticket shows the ticket panel on top without leaving the finding page", async ({ page }) => {
  const d = await openFromOverview(page, "Waiting");
  await d.getByRole("button", { name: /^Open ticket for / }).first().click();
  await expect(page.locator("aside.drawer-wide")).toBeVisible();
  await expect(d.locator(".work-table")).toBeVisible();
  await page.keyboard.press("Escape");                       // the panel's own Escape closes it, not the drawer
  await expect(page.locator("aside.drawer-wide")).toHaveCount(0);
  await expect(d.locator(".work-table")).toBeVisible();
});

test("the host drawer shows that host's chips", async ({ page }) => {
  const d = await openFromOverview(page, "Waiting");
  await d.locator(".work-table tbody tr").first().getByRole("button", { name: /^[\w.-]+$/ }).first().click();
  const drawer = page.getByRole("dialog", { name: "Detail" });
  await expect(drawer.locator(".dtype", { hasText: "Host" })).toBeVisible();
  await expect(drawer.locator(".work-chips .step-pill")).toHaveCount(1);
});
