import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

// #88: the seed resolves "Missing Anti-clickjacking Header" in the third scan; the latest scan finds it again.
const TITLE = /Missing Anti-clickjacking Header/;

test("a finding resolved before and found again shows as a regression (#88)", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=findings&tag=regression`);   // where the overview reason's link points
  const group = page.locator("button.fgroup-toggle", { hasText: TITLE });
  await expect(group).toBeVisible();
  await expect(page.locator("button.fgroup-toggle")).toHaveCount(1);       // the tag filter keeps only the regression
  await group.click();
  const row = page.locator(".fgroup.open tbody tr").first();
  await expect(row.getByText("Regression", { exact: true })).toBeVisible();
  await page.locator(".fgroup.open").screenshot({ path: "e2e/screenshots/regression-finding.png" });

  await page.getByRole("button", { name: /Regressions ✕/ }).click();      // clearing the filter offers it as a chip
  await expect(page.getByRole("button", { name: /^Regressions 1$/ })).toBeVisible();
});

test("Changes lists regressions apart from new findings (#88)", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`/scans/${LATEST}?tab=changes`);
  const card = page.locator("section.card", { has: page.getByRole("heading", { name: /^Regressions: resolved before, found again \(1\)$/ }) });
  await expect(card.getByText(TITLE)).toBeVisible();
  await expect(page.getByText(/1 of them is a regression/)).toBeVisible();
  const news = page.locator("section.card", { has: page.getByRole("heading", { name: /^New findings/ }) });
  await expect(news.getByText(TITLE)).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await card.screenshot({ path: "e2e/screenshots/regression-changes-390.png" });
});
