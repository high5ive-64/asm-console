import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

// #31: the seeded acme.com scan has a closed ticket on api.acme.com (its two nginx findings resolved by it)
// and an open one on agent.acme.com. The seed applies those states through the real auto-resolve path; the
// server has no ticketing credentials, so a live poll answers "unknown" and the UI shows the last state seen.

test("findings resolved by a closed ticket leave the open list and show under Resolved", async ({ page }) => {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Risk" }).click();
  const nginx = page.locator("button.fgroup-head", { hasText: /nginx/i });
  await expect(page.locator("button.fgroup-head").first()).toBeVisible();
  await expect(nginx).toHaveCount(0);

  await page.getByLabel("Status", { exact: true }).selectOption("resolved");
  await expect(nginx.first()).toBeVisible();
  await expect(page.locator("button.fgroup-head", { hasText: /pan-os/i })).toHaveCount(0);
  await nginx.first().click();
  const row = page.locator(".fgroup.open tbody tr").first();
  await expect(row.getByRole("combobox", { name: /Status for/ })).toHaveValue("resolved");
  await expect(row.getByText("by ticket")).toBeVisible();
  await page.screenshot({ path: "e2e/screenshots/resolved-findings.png" });
});

test("a linked ticket shows its last known state when the provider can't be asked", async ({ page }) => {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Triage" }).click();
  const row = page.locator("tr", { has: page.getByText("agent.acme.com", { exact: true }) }).first();
  await expect(row.getByRole("link", { name: "ACME-497" })).toBeVisible();
  await expect(row.locator(".wf-ticket-val")).toContainText("open");
  await row.screenshot({ path: "e2e/screenshots/triage-ticket.png" });
  // the closed ticket must be listed too (it went missing when the seed put api.acme.com in the CMDB)
  const closed = page.locator("tr", { has: page.getByText("api.acme.com", { exact: true }) }).first();
  await expect(closed.getByRole("link", { name: "ACME-502" })).toBeVisible();
  await expect(closed.locator(".wf-ticket-val")).toContainText("closed");
});
