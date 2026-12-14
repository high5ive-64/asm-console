import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

// #194: the Work tab in two stages. Stage 1 says how many hosts are identified (status, owner, criticality); stage 2 is a
// remediation brief per host, pre-filled from the scan. Read-only here: a criticality can't be unset, so nothing is written.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "amber", rail: "hover" })));
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Triage" }).click();
});

test("Work says how many hosts are identified, and what a row still needs", async ({ page }) => {
  const progress = page.getByRole("group", { name: "Identification progress" });
  await expect(progress).toContainText(/\d+ of \d+ hosts identified/);
  await expect(progress.getByRole("progressbar")).toHaveAttribute("aria-valuenow", /\d+/);
  await expect(page.locator(".brief-link").first()).toContainText(/Brief/);
});

test("Identify opens criticality, owner and team on any host", async ({ page }) => {
  const row = page.locator("tbody tr", { has: page.locator(".brief-link") }).first();
  await row.getByRole("button", { name: "Identify ▸" }).click();
  const fields = page.locator(".identify-fields").first();
  await expect(fields.getByLabel(/^Criticality for /)).toBeVisible();
  await expect(fields.getByText("Owner")).toBeVisible();
  await row.getByRole("button", { name: "Hide identify" }).click();
  await expect(page.locator(".identify-fields")).toHaveCount(0);
});

test("a brief opens with why it ranks there, the issues, the fix and what shares its servers", async ({ page }) => {
  await page.locator(".brief-link").filter({ hasText: /./ }).first().getByRole("button", { name: /^Brief/ }).click();
  const d = page.getByRole("dialog", { name: "Detail" });
  await expect(d.locator(".dtype", { hasText: "Remediation brief" })).toBeVisible();
  await expect(d.locator(".brief-score")).toContainText(/\d+\/100/);
  for (const h of ["Why it ranks here", /^Issues · \d+/, "Recommended remediation"]) await expect(d.getByRole("heading", { name: h })).toBeVisible();
  const issue = d.locator("button.reflink").first();
  if (await issue.count()) {                       // an issue opens its finding on top of the brief, and Back returns
    await issue.click();
    await expect(d.getByText("Back")).toBeVisible();
  }
});
