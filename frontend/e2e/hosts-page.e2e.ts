import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

// Inventory > Hosts: every host with its findings unfolding in the row, and one page per host. Reads only.
test("a host's findings unfold in the list, and each opens its finding page", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=assets`);
  const toggle = page.getByRole("button", { name: /^\d+ open findings on / }).first();
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await page.locator(".host-findings .reflink").first().click();
  await expect(page).toHaveURL(/tab=finding&id=\d+/);
});

for (const width of [1440, 390]) test(`a host opens its own page, which survives a reload, at ${width}px`, async ({ page }) => {
  await page.setViewportSize({ width, height: 900 });
  await page.goto(`/scans/${LATEST}?tab=assets`);
  const first = page.locator("table.assets .row-open").first(), host = await first.innerText();
  await first.click();
  await expect(page).toHaveURL(/tab=host&id=/);
  await page.reload();
  const view = page.locator(".host-page");
  await expect(view.getByRole("heading", { level: 2, name: host })).toBeVisible();
  for (const name of [/^Open findings \(\d+\)$/, /^What it is$/, /^History$/]) await expect(view.getByRole("heading", { name })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await view.getByRole("button", { name: "Decide…" }).click();
  await expect(page.getByRole("dialog", { name: /Host decision/ })).toBeVisible();
  await page.keyboard.press("Escape");
  await view.getByRole("button", { name: "‹ Back to Hosts" }).click();
  await expect(page).toHaveURL(/tab=assets$/);
});

test("a host the scan doesn't have says so", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=host&id=nobody.example.com`);
  await expect(page.getByText("This scan has no host by that name.")).toBeVisible();
});
