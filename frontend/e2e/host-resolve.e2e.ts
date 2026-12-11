import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST } from "./helpers";

/**
 * #139: each host of a shared finding resolves on its own. In the seed, api.acme.com's ticket is closed, so the
 * four-host HSTS finding is resolved on that host only. The per-host PATCH is answered here, never sent on, so the
 * shared e2e database is untouched.
 */
async function openHsts(page: Page) {
  await page.goto(`/scans/${LATEST}?tab=findings`);
  await page.locator("button.fgroup-head", { hasText: "TLS (HSTS): not offered" }).click();
  return page.locator(".fgroup.open tbody tr").first();
}

test("a shared finding shows how many of its hosts are resolved (#139)", async ({ page }) => {
  const row = await openHsts(page);
  await expect(row.locator(".host-progress")).toHaveText("1 of 4 hosts resolved");
  await expect(row.locator(".host-progress")).toHaveAttribute("title", /Still open on: .*portal\.acme\.com/);
  await page.locator(".fgroup.open").screenshot({ path: "e2e/screenshots/host-progress.png" });
});

test("a host is resolved by hand from the finding's detail (#139)", async ({ page }) => {
  const sent: unknown[] = [];
  await page.route(/\/api\/scans\/[^/]+\/findings\/\d+\/hosts$/, (route) => {
    sent.push(route.request().postDataJSON());
    return route.fulfill({ json: { status: "observation", hosts_resolved: [] } });
  });
  const row = await openHsts(page);
  await row.getByRole("button", { name: /Details, references/ }).click();
  const hosts = page.locator(".host-states");
  await expect(hosts.locator("li", { hasText: "api.acme.com" })).toContainText("resolved");
  const portal = hosts.locator("li", { hasText: "portal.acme.com" });
  await portal.getByRole("button", { name: "Mark resolved" }).click();
  await expect.poll(() => sent).toEqual([{ host: "portal.acme.com", resolved: true }]);
  await expect(portal.getByRole("button", { name: "Reopen" })).toBeVisible();
  await expect(page.getByRole("heading", { name: /Affected hosts \(4\) · 2 of 4 resolved/ })).toBeVisible();
  await page.locator(".dsec", { has: hosts }).screenshot({ path: "e2e/screenshots/host-resolve.png" });
});

test("the per-host list fits a phone (#139)", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const row = await openHsts(page);
  await row.getByRole("button", { name: /Details, references/ }).click();
  const hosts = page.locator(".host-states");
  await expect(hosts).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.locator(".dsec", { has: hosts }).screenshot({ path: "e2e/screenshots/host-resolve-390.png" });
});
