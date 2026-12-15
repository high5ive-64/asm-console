import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST } from "./helpers";

/** Open the Risk section and expand the PAN-OS critical's issue group; returns its finding row. */
async function panOsRow(page: Page) {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Risk" }).click();
  await page.getByRole("tab", { name: "Findings" }).click();
  await page.locator("button.fgroup-head", { hasText: /pan-os/i }).click();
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

test("a finding's detail opens in the side pane on a wide screen", async ({ page }) => {
  await (await panOsRow(page)).getByRole("button", { name: /Details, references/ }).click();
  const pane = page.locator("aside.triage-pane");
  await expect(pane).toBeVisible();
  await expect(pane).toContainText(/risk \d+ · (critical|high|medium|low)/i);
  await expect(pane).toContainText("Overdue");
  await pane.getByRole("button", { name: "Close detail" }).click();
  await expect(pane).toHaveCount(0);
});

test.describe("narrow screen", () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test("a finding's detail opens in the drawer", async ({ page }) => {
    await (await panOsRow(page)).getByRole("button", { name: /Details, references/ }).click();
    const drawer = page.getByRole("dialog", { name: "Detail" });
    await expect(drawer).toBeVisible();
    await expect(drawer).toContainText(/risk \d+ · (critical|high|medium|low)/i);
    await drawer.getByRole("button", { name: "Close" }).click();
    await expect(drawer).toHaveCount(0);
  });
});
