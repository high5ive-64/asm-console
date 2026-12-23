import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { card } from "./helpers";

// a test can end while a mock is still reading the server's reply (#346)
test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));

/**
 * #140: source keys, cloud keys and webhooks get typed fields, and Test only where a read-only check exists.
 * GET /api/secrets is the real response with a few keys marked as saved; every PUT is answered here, so the
 * shared e2e database is untouched and no key test ever reaches the network.
 */
const SAVED = new Set(["shodan", "cloud_aws", "notify_webhook"]);

async function open(page: Page): Promise<string[]> {
  await page.route("**/api/secrets", async (route) => {
    const r = await route.fetch();
    const body = await r.json();
    for (const s of body.secrets) if (SAVED.has(s.name)) Object.assign(s, { set: true, updated_at: "2026-12-01T00:00:00Z" });
    return route.fulfill({ response: r, json: body });
  });
  const puts: string[] = [];
  await page.route("**/api/secrets/*", (route) => {
    if (route.request().method() !== "PUT") return route.fallback();
    puts.push(`${new URL(route.request().url()).pathname} ${route.request().postDataJSON().value}`);
    return route.fulfill({ json: { ok: true } });
  });
  await page.goto("/settings");
  return puts;
}

test("a multi-part key has a field per part and saves them joined (#140)", async ({ page }) => {
  const puts = await open(page);
  const azure = card(page, "Azure");
  for (const p of ["Tenant ID", "Client ID", "Client secret", "Subscription ID"]) await azure.getByLabel(`Azure ${p}`).fill(`${p.split(" ")[0].toLowerCase()}1`);
  await azure.screenshot({ path: "e2e/screenshots/keys-parts.png" });
  await azure.getByRole("button", { name: "Save" }).click();
  await expect.poll(() => puts).toEqual(["/api/secrets/cloud_azure tenant1:client1:client1:subscription1"]);
});

test("service-account JSON is checked before it is saved (#140)", async ({ page }) => {
  const puts = await open(page);
  const gcp = card(page, "Google Cloud (service account JSON)");
  await gcp.getByLabel("Google Cloud (service account JSON) key").fill("not json");
  await gcp.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Paste the whole service-account JSON file")).toBeVisible();
  expect(puts).toEqual([]);
});

test("Test shows only where a check exists, and webhooks read as URLs (#140)", async ({ page }) => {
  await open(page);
  await expect(card(page, "Shodan").getByRole("button", { name: "Test", exact: true })).toBeVisible();
  await expect(card(page, "AWS").getByRole("button", { name: "Remove" })).toBeVisible();   // saved…
  await expect(card(page, "AWS").getByRole("button", { name: "Test", exact: true })).toHaveCount(0);   // …but no check exists
  const hook = card(page, /^Notification webhook/);
  await expect(hook.getByRole("button", { name: "Send test message" })).toBeVisible();
  await expect(hook.getByLabel(/Notification webhook .* URL$/)).toHaveAttribute("type", "password");   // the URL is the credential
});

test("the key cards fit a phone (#140)", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await open(page);
  const azure = card(page, "Azure");
  await azure.scrollIntoViewIfNeeded();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await azure.screenshot({ path: "e2e/screenshots/keys-parts-390.png" });
});
