import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST, OLDEST } from "./helpers";

/**
 * #110: destructive and widening actions confirm with the in-app two-click button, never a browser dialog.
 * The destructive requests are caught here and answered, never sent on, so the shared e2e database is untouched.
 */
test.beforeEach(({ page }) => {
  page.on("dialog", (d) => { throw new Error(`a browser dialog appeared: ${d.message()}`); });
});

async function spy(page: Page, method: string, url: string | RegExp, json: unknown = { ok: true }): Promise<string[]> {
  const hits: string[] = [];
  await page.route(url, (route) => {
    if (route.request().method() !== method) return route.fallback();
    hits.push(new URL(route.request().url()).pathname);
    return route.fulfill({ json });
  });
  return hits;
}

test("deleting a scan takes a second click that says what it deletes (#110)", async ({ page }) => {
  const deletes = await spy(page, "DELETE", `**/api/scans/${LATEST}`);
  await page.goto(`/scans/${LATEST}`);
  await page.getByRole("button", { name: "More actions" }).click();
  await page.getByRole("button", { name: "Delete scan" }).click();
  const armed = page.getByRole("button", { name: "Click again: delete acme.com and its run folder" });
  await expect(armed).toBeVisible();
  await page.locator(".results-header").screenshot({ path: "e2e/screenshots/confirm-armed.png" });
  expect(deletes).toEqual([]);                       // the first click only arms it
  await armed.click();
  await expect.poll(() => deletes).toEqual([`/api/scans/${LATEST}`]);
});

test("an armed button disarms on its own (#110)", async ({ page }) => {
  await page.clock.install();
  await page.setViewportSize({ width: 390, height: 844 });   // the long armed label must still fit a phone
  const deletes = await spy(page, "DELETE", `**/api/scans/${LATEST}`);
  await page.goto(`/scans/${LATEST}`);
  await page.getByRole("button", { name: "More actions" }).click();
  await page.getByRole("button", { name: "Delete scan" }).click();
  await expect(page.getByRole("button", { name: /Click again/ })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.locator(".results-header").screenshot({ path: "e2e/screenshots/confirm-armed-head-390.png" });
  await page.clock.runFor(6000);
  await expect(page.getByRole("button", { name: "Delete scan" })).toBeVisible();
  await page.getByRole("button", { name: "Delete scan" }).click();          // arms again, doesn't delete
  expect(deletes).toEqual([]);
});

test("moving an approval's end date later asks you to confirm the new date (#110)", async ({ page }) => {
  const patches = await spy(page, "PATCH", `**/api/scans/${OLDEST}/authorisation`, { valid_until: "2099-12-31" });
  await page.goto(`/scans/${OLDEST}`);
  await page.getByRole("button", { name: /Scan setup/ }).click();
  await page.locator("button.step-btn", { hasText: "Authorisation" }).click();
  await page.getByRole("button", { name: "Change" }).click();
  await page.getByLabel("New end date").fill("2099-12-31");
  await page.getByLabel("New end date").press("Enter");                       // Enter arms, like the first click
  await expect(page.getByRole("button", { name: "Click again: this approval covers runs until 2099-12-31" })).toBeVisible();
  expect(patches).toEqual([]);
  await page.getByLabel("New end date").press("Enter");
  await expect.poll(() => patches.length).toBe(1);
  await expect(page.getByText("2099-12-31")).toBeVisible();
});

test("clearing all known assets asks first (#110)", async ({ page }) => {
  const deletes = await spy(page, "DELETE", "**/api/cmdb");
  await page.route("**/api/cmdb", (route) => route.request().method() === "GET"   // a list to clear, without touching the real one
    ? route.fulfill({ json: { entries: [{ value: "www.acme.com", kind: "host" }] } }) : route.fallback());
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/settings");
  await page.getByRole("tab", { name: "CMDB" }).click();
  const clear = page.getByRole("button", { name: "Clear all" });
  await clear.click();
  await expect(page.getByRole("button", { name: "Click again: remove all known assets" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.getByRole("button", { name: "Click again: remove all known assets" }).screenshot({ path: "e2e/screenshots/confirm-armed-390.png" });
  expect(deletes).toEqual([]);
});

test("running a stage again asks first, and an active stage still confirms on its own", async ({ page }) => {
  const sent: string[] = [];
  await page.route(/\/api\/scans\/[^/]+\/(stages\/[^/]+\/retry|run-new|rerun)/, (route) => {
    const u = new URL(route.request().url());
    sent.push(u.pathname.split(LATEST)[1] + u.search);
    return route.fulfill({ status: 202, json: { ok: true } });
  });
  await page.goto(`/scans/${LATEST}`);
  await page.getByRole("button", { name: /Scan setup/ }).click();
  await page.locator("button.step-btn", { hasText: "Run" }).click();
  await page.getByText(/^\d+ stages finished, no gaps reported$/).click();
  const stage = (title: string) => page.locator(".stage-row", { hasText: title });

  await stage("Technology fingerprints").getByRole("button", { name: "Re-run", exact: true }).click();
  const again = stage("Technology fingerprints").getByRole("button", { name: "Click again: re-run this stage" });
  await expect(again).toBeVisible();
  expect(sent).toEqual([]);
  await again.click();
  await expect.poll(() => sent).toEqual(["/stages/tech/retry"]);

  await page.getByRole("button", { name: /^Run \d+ new stages?$/ }).click();
  await expect(page.getByRole("button", { name: /^Click again: run \d+ new stages?$/ })).toBeVisible();
  expect(sent).toHaveLength(1);

  await stage("Confirm open ports").getByRole("button", { name: "Run", exact: true }).click();
  await expect(stage("Confirm open ports").getByRole("button", { name: "Click again: start active scan" })).toBeVisible();
  expect(sent).toHaveLength(1);
  await stage("Confirm open ports").getByRole("button", { name: "Click again: start active scan" }).click();
  await expect.poll(() => sent).toEqual(["/stages/tech/retry", "/stages/port_check/retry?confirm=active"]);
});

test("Re-run scan asks first and says what it will do (#519)", async ({ page }) => {
  const posts = await spy(page, "POST", `**/api/scans/${LATEST}/rescan`, { started: OLDEST });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`/scans/${LATEST}`);
  await page.getByRole("button", { name: /Re-run scan/ }).click();
  const armed = page.getByRole("button", { name: "Click again: start a new scan now, same scope plus your New hosts choices, no active stages" });
  await expect(armed).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  expect(posts).toEqual([]);
  await armed.click();
  await expect.poll(() => posts).toEqual([`/api/scans/${LATEST}/rescan`]);
  await expect(page).toHaveURL(new RegExp(`/scans/${OLDEST}`));
});

test("a schedule's Run now asks first too (#519)", async ({ page }) => {
  await page.route("**/api/schedules", (route) => route.fulfill({ json: { schedules: [{ id: "s1", root_domain: "acme.com", template_scan_id: LATEST, interval_hours: 24,
    next_run_at: "2099-01-01T00:00:00+00:00", last_run_at: null, last_scan_id: null, last_blocked_at: null, last_block_reason: null, valid_until: "2099-12-31", approved_on: "2026-01-01" }] } }));
  const posts = await spy(page, "POST", "**/api/schedules/s1/run", { started: OLDEST });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`/scans/${LATEST}`);
  await page.getByRole("button", { name: "More actions" }).click();   // on a phone the schedule is in the actions menu (#518)
  await page.getByRole("button", { name: /^Scheduled: every 1d/ }).click();
  await page.getByRole("button", { name: "Run now" }).click();
  const armed = page.getByRole("button", { name: "Click again: start a scan now, the schedule's scope plus your New hosts choices, no active stages" });
  await expect(armed).toBeVisible();
  // closing the menu calls it off: reopening must not leave a scan one click away
  await page.getByRole("button", { name: /^Scheduled:/ }).click();
  await page.getByRole("button", { name: /^Scheduled:/ }).click();
  await expect(armed).toHaveCount(0);
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(armed).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  expect(posts).toEqual([]);
  await armed.click();
  await expect.poll(() => posts).toEqual(["/api/schedules/s1/run"]);
});
