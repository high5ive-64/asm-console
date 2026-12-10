import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { card } from "./helpers";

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

  page.once("dialog", (d) => d.accept());
  await tokens.locator("tr", { hasText: "e2e pull" }).getByRole("button", { name: "Revoke" }).click();
  await expect(tokens.locator("tr", { hasText: "e2e pull" })).toContainText("revoked");
  expect((await script.get("/api/scans")).status()).toBe(401);
  await script.dispose();
});
