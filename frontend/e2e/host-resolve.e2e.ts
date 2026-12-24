import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST } from "./helpers";

// a test can end while a mock is still reading the server's reply (#346)
test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));

/**
 * #139: each host of a shared finding resolves on its own. In the seed, api.acme.com's ticket is closed, so the
 * four-host HSTS finding is resolved on that host only. The per-host PATCH is answered here, never sent on, so the
 * shared e2e database is untouched.
 */
async function openHsts(page: Page) {
  await page.goto(`/scans/${LATEST}?tab=findings`);
  await page.locator("button.fgroup-toggle", { hasText: "TLS (HSTS): not offered" }).click();
  return page.locator(".fgroup.open tbody tr").first();
}

test("a shared finding shows how many of its hosts are resolved (#139)", async ({ page }) => {
  const row = await openHsts(page);
  await expect(row.locator(".host-progress")).toHaveText("1 of 4 hosts resolved");
  await expect(row.locator(".host-progress")).toHaveAttribute("title", /Still open on: .*portal\.acme\.com/);
  await page.locator(".fgroup.open").screenshot({ path: "e2e/screenshots/host-progress.png" });
});

test("a host is resolved by hand from the finding's page (#139)", async ({ page }) => {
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

test("the Findings list updates as soon as a host is resolved on the finding's page (#139)", async ({ page }) => {
  let patched = false;
  await page.route(/\/api\/scans\/[^/]+\/findings\/\d+\/hosts$/, (route) => {
    patched = true;
    return route.fulfill({ json: { status: "observation", hosts_resolved: [] } });
  });
  // after the PATCH, answer the list as the server would: portal resolved too
  await page.route(/\/api\/scans\/[^/]+\/findings$/, async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    if (patched) for (const f of body.findings) if (f.title.startsWith("TLS (HSTS)")) f.hosts_resolved = [...(f.hosts_resolved ?? []), "portal.acme.com"];
    return route.fulfill({ response: res, json: body });
  });
  const row = await openHsts(page);
  await expect(row.locator(".host-progress")).toHaveText("1 of 4 hosts resolved");
  await row.getByRole("button", { name: /Details, references/ }).click();
  await page.locator(".host-states li", { hasText: "portal.acme.com" }).getByRole("button", { name: "Mark resolved" }).click();
  await page.getByRole("button", { name: "‹ Back to Findings" }).click();
  await page.locator("button.fgroup-toggle", { hasText: "TLS (HSTS): not offered" }).click();
  await expect(page.locator(".fgroup.open tbody tr").first().locator(".host-progress")).toHaveText("2 of 4 hosts resolved");   // no reload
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
