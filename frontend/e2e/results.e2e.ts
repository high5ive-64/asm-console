import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST } from "./helpers";

/** Open the Work section's Findings tab and expand the PAN-OS critical's issue group; returns its finding row. */
async function panOsRow(page: Page) {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Findings" }).click();
  await page.locator("button.fgroup-toggle", { hasText: /pan-os/i }).click();
  return page.locator(".fgroup.open tbody tr").first();
}

test("the scan list opens the latest scan's results", async ({ page }) => {
  await page.goto("/");
  await page.locator(`a[href="/scans/${LATEST}"]`).first().click();
  await expect(page).toHaveURL(new RegExp(`/scans/${LATEST}`));
  await expect(page.getByText("Security posture", { exact: true })).toBeVisible();
});

test("each results section renders without an error", async ({ page }) => {
  await page.goto(`/scans/${LATEST}`);
  for (const [section, tab] of [["Inventory", "Assets"], ["Risk", "Dashboard"], ["Work", "Changes"]] as const) {
    await page.locator("nav button.section", { hasText: section }).click();
    if (tab === "Changes") await page.getByRole("tab", { name: "Changes" }).click();
    await expect(page.getByRole("tab", { name: tab, selected: true })).toBeVisible();
    await expect(page.locator(".errbox")).toHaveCount(0);
  }
});

test("findings show the risk score, its why and the SLA overdue chip", async ({ page }) => {
  const row = await panOsRow(page);
  await expect(row.locator(".risk-cell .tag")).toHaveText(/risk \d+ · (critical|high|medium|low)/);
  await expect(row.locator(".why-cell")).toContainText("critical severity");
  await expect(row.getByText(/Overdue · open \d+d \(SLA 7d\)/)).toBeVisible();
});

test("a finding opens on its own page, with its risk, overdue chip and a way back", async ({ page }) => {
  await (await panOsRow(page)).getByRole("button", { name: /Details, references/ }).click();
  await expect(page).toHaveURL(/tab=finding&id=\d+/);
  const view = page.locator(".finding-page");
  await expect(view).toContainText(/risk \d+ · (critical|high|medium|low)/i);
  await expect(view).toContainText("Overdue");
  await expect(view.getByText("Remediation.")).toBeVisible();
  await view.getByRole("button", { name: "‹ Back to Findings" }).click();
  await expect(page).toHaveURL(/tab=findings/);
});

test("a Findings row's stage chip opens the finding on its Triage tab, and the title still opens the group (#242)", async ({ page }) => {
  await panOsRow(page);   // the title expands the group
  await page.locator(".fissue-head .work-chips").getByRole("button", { name: /open triage/ }).first().click();
  await expect(page).toHaveURL(/tab=finding&id=\d+.*view=triage/);
  await expect(page.getByRole("tab", { name: "Triage", selected: true })).toBeVisible();
});

test("the email card sits below the findings list, and its links still filter the list (#519)", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=findings`);
  const email = page.locator("section.card", { has: page.getByRole("heading", { name: "Email security posture" }) });
  await expect(email).toBeVisible();
  const [list, card] = [await page.locator(".fgroups").boundingBox(), await email.boundingBox()];
  expect(card!.y).toBeGreaterThanOrEqual(list!.y + list!.height);
  await email.getByRole("button", { name: "acme.com", exact: true }).focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/area=email/);
  await expect(page.getByLabel("Search findings")).toHaveValue("acme.com");
  await expect(page.locator(".fgroup").first()).toBeInViewport();
});

test.describe("narrow screen", () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test("a finding's page fits a phone", async ({ page }) => {
    await (await panOsRow(page)).getByRole("button", { name: /Details, references/ }).click();
    await expect(page.locator(".finding-page")).toContainText(/risk \d+ · (critical|high|medium|low)/i);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  });
});
