import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { card, configureServiceNow, startFakeServiceNow } from "./helpers";

async function openDefaults(page: Page) {
  await page.goto("/settings");
  await page.getByRole("tab", { name: "Defaults" }).click();
}

async function save(page: Page, toast: string) {
  await page.getByRole("button", { name: "Save settings" }).click();
  await expect(page.getByText(toast)).toBeVisible();
}

test("a remediation SLA saves and survives a reload (#28)", async ({ page }) => {
  await openDefaults(page);
  const critical = card(page, "Remediation SLA (days)").getByLabel("Critical");
  await critical.fill("3");
  await save(page, "Settings saved");
  await openDefaults(page);
  await expect(card(page, "Remediation SLA (days)").getByLabel("Critical")).toHaveValue("3");
  await card(page, "Remediation SLA (days)").getByLabel("Critical").fill("7");
  await save(page, "Settings saved");
});

test("the Work priority SLA saves, survives a reload and refuses a bad value (#205)", async ({ page }) => {
  await openDefaults(page);
  const p1 = () => card(page, "Work priority SLA (days)").locator("input").first();   // P1; a refused value puts its error in every label, so not by label
  await expect(p1()).toHaveValue("7");                                   // the default
  await p1().fill("5");
  await save(page, "Settings saved");
  await openDefaults(page);
  await expect(p1()).toHaveValue("5");
  await p1().fill("0");
  await page.getByRole("button", { name: "Save settings" }).click();
  await expect(page.getByText("Settings saved")).toHaveCount(0);        // 0 days is refused
  await p1().fill("7");
  await save(page, "Settings saved");
});

test("risk weights save, refuse an out-of-order value, and reset (#30)", async ({ page }) => {
  await openDefaults(page);
  const weights = card(page, "Risk score weights");
  await weights.getByLabel("Crown jewel").fill("1.5");
  await save(page, "Settings saved");
  await openDefaults(page);
  await expect(card(page, "Risk score weights").getByLabel("Crown jewel")).toHaveValue("1.5");

  // high above critical breaks the documented order: refused, with the reason on the card
  await card(page, "Risk score weights").getByLabel("High", { exact: true }).fill("45");
  await save(page, "Some values need fixing");
  await expect(card(page, "Risk score weights").getByRole("alert")).toContainText("critical severity points must be at least high's");

  await card(page, "Risk score weights").getByRole("button", { name: "Reset to defaults" }).click();
  await save(page, "Settings saved");
  await openDefaults(page);
  await expect(card(page, "Risk score weights").getByLabel("Crown jewel")).toHaveValue("1.3");
  await expect(card(page, "Risk score weights").getByLabel("High", { exact: true })).toHaveValue("30");
});

test("an export token is shown once, works for scripts, and stops working when revoked (#29)", async ({ page, playwright, baseURL }) => {
  await openDefaults(page);
  const tokens = card(page, "Export API tokens");
  await tokens.getByLabel("New token name").fill("e2e pull");
  await tokens.getByRole("button", { name: "Create token" }).click();
  const shown = tokens.locator(".banner .mono");
  await expect(shown).toHaveText(/^asmx_/);
  const token = (await shown.textContent())!.trim();
  await tokens.getByRole("button", { name: "Done" }).click();
  await expect(tokens.locator(".banner")).toHaveCount(0);

  // a fresh context with no browser cookies: only the bearer token can authenticate it
  const noCookies = { cookies: [], origins: [] };
  const anon = await playwright.request.newContext({ baseURL, storageState: noCookies });
  expect((await anon.get("/api/scans")).status()).toBe(401);
  await anon.dispose();
  const script = await playwright.request.newContext({ baseURL, storageState: noCookies, extraHTTPHeaders: { authorization: `Bearer ${token}` } });
  expect((await script.get("/api/scans")).status()).toBe(200);
  expect((await script.get("/api/settings")).status()).toBe(401);

  // #110: revoking takes two clicks; the first only arms the button
  const row = tokens.locator("tr", { hasText: "e2e pull" });
  await row.getByRole("button", { name: "Revoke" }).click();
  await expect(row.getByRole("button", { name: /Click again: scripts using it stop working/ })).toBeVisible();
  expect((await script.get("/api/scans")).status()).toBe(200);           // not revoked yet
  await row.getByRole("button", { name: /Click again/ }).click();
  await expect(row).toContainText("revoked");
  expect((await script.get("/api/scans")).status()).toBe(401);
  await script.dispose();
});

// #93: ticketing is one card per provider. Plain fields read back, the password never does, the connection test
// runs against the local fake ServiceNow, and the preferred provider is a select of configured providers only.
test.describe("integration settings (#93)", () => {
  let fake = { url: "", stop: () => {} };
  test.beforeAll(async () => { fake = await startFakeServiceNow(); });
  test.afterAll(() => fake.stop());

  test("ServiceNow: typed fields, one save, a connection test, and a provider choice", async ({ page }) => {
    const sn = await configureServiceNow(page, fake.url, "s3cret");
    await page.reload();
    await expect(sn.getByLabel("ServiceNow instance URL")).toHaveValue(fake.url);       // plain fields read back
    await expect(sn.getByLabel("ServiceNow user")).toHaveValue("asm-integration");
    await expect(sn.getByLabel("ServiceNow password")).toHaveValue("");                 // the secret never does
    await expect(sn.getByLabel("ServiceNow password")).toHaveAttribute("type", "password");
    await expect(sn.getByLabel("ServiceNow user")).toHaveAttribute("type", "text");

    await sn.getByRole("button", { name: "Test connection" }).click();
    await expect(page.getByText("ServiceNow: Connected: signed in and incidents are readable")).toBeVisible();

    const provider = card(page, "Preferred provider").getByLabel("Preferred ticket provider");
    await expect(provider.locator("option")).toHaveText(["Automatic", "ServiceNow"]);  // only configured providers
    await provider.selectOption("servicenow");
    await expect(page.getByText("Tickets will open in ServiceNow")).toBeVisible();
    await page.screenshot({ path: "e2e/screenshots/settings-ticketing.png", fullPage: true });

    await sn.getByLabel("ServiceNow password").fill("wrong");
    await sn.getByRole("button", { name: "Save" }).click();
    await expect(page.getByText("ServiceNow settings saved")).toBeVisible();
    await sn.getByRole("button", { name: "Test connection" }).click();
    await expect(page.getByText(/ServiceNow: ServiceNow rejected the user or password/)).toBeVisible();

    // leave nothing configured for later specs
    await provider.selectOption("");
    await sn.getByRole("button", { name: "Remove" }).click();
    await sn.getByRole("button", { name: /Click again: remove the/ }).click();   // two clicks (#110)
    await expect(sn.getByText("not set", { exact: true })).toBeVisible();
  });

  test("a save that fails part-way keeps what was typed in the fields it didn't reach", async ({ page }) => {
    await page.goto("/settings");
    const sn = card(page, "ServiceNow");
    await page.route("**/api/secrets/servicenow_user", (r) => r.fulfill({ status: 503, contentType: "application/json", body: '{"error":"try later"}' }));
    await sn.getByLabel("ServiceNow instance URL").fill(fake.url);
    await sn.getByLabel("ServiceNow user").fill("asm-integration");
    await sn.getByLabel("ServiceNow password").fill("s3cret");
    await sn.getByRole("button", { name: "Save" }).click();
    await expect(page.getByText("try later")).toBeVisible();
    await expect(sn.getByText("incomplete", { exact: true })).toBeVisible();              // the URL did save
    await expect(sn.getByLabel("ServiceNow instance URL")).toHaveValue(fake.url);
    await expect(sn.getByLabel("ServiceNow user")).toHaveValue("asm-integration");         // kept, not wiped
    await expect(sn.getByLabel("ServiceNow password")).toHaveValue("s3cret");
    await page.unroute("**/api/secrets/servicenow_user");
    await sn.getByRole("button", { name: "Remove" }).click();
    await sn.getByRole("button", { name: /Click again: remove the/ }).click();   // two clicks (#110)
    await expect(sn.getByText("not set", { exact: true })).toBeVisible();
  });
});
