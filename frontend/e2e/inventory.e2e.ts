import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST } from "./helpers";

// #99: Inventory → Assets reads one way per column, colours technology and ports by their worst open finding,
// and its expanded detail is the same host evidence Triage shows. Read-only against the latest seeded scan.

const openInventory = async (page: Page) => {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Inventory" }).click();
  await expect(page.locator("table.assets tbody tr").first()).toBeVisible();   // allInnerTexts() below doesn't wait
};
const assetRow = (page: Page, h: string) =>
  page.locator("table.assets tbody tr", { has: page.getByText(h, { exact: true }) }).first();
const findingsIn = (page: Page, scope: string) => page.locator(`${scope} .td-findings li`).allInnerTexts();

test("asset rows use one chip format, toned by the worst open finding", async ({ page }) => {
  await openInventory(page);
  const heads = await page.locator("table.assets thead th").allInnerTexts();
  expect(heads.map((h) => h.trim()).filter(Boolean)).toEqual(["Host", "Risk", "Technology", "Ports", "TLS", "Asset status", "Hosting"]);

  const billing = assetRow(page, "billing.acme.com");
  await expect(billing.locator(".chip", { hasText: /^5432$/ })).toHaveClass(/tone-bad/);                 // PostgreSQL exposed (high)
  await expect(billing.locator(".chip", { hasText: "Spring Framework" })).toHaveClass(/tone-bad/);      // KEV CVE (high)
  await expect(billing).toContainText("203.0.113.30 · 200");                                         // IP and status under the host
  // vpn's certificate ends 2026-12-21: under 30 days left (warn), or expired (bad) once that date passes
  const vpnTls = assetRow(page, "vpn.acme.com").locator(".chip", { hasText: /d left|expired/ });
  await expect(vpnTls).toHaveClass(/tone-(warn|bad)/);
  await page.screenshot({ path: "e2e/screenshots/inventory-list.png", fullPage: true });
});

test("the asset detail shows the same evidence and findings as Triage", async ({ page }) => {
  await openInventory(page);
  await assetRow(page, "billing.acme.com").click();
  const detail = page.locator("tr.detail-row .asset-detail");
  await expect(detail.locator(".sev-col").first()).toHaveText(/high/i);
  await expect(detail.getByText("Chip colour: the worst open finding")).toBeVisible();
  await detail.screenshot({ path: "e2e/screenshots/inventory-detail.png" });
  const inInventory = await findingsIn(page, "tr.detail-row .asset-detail");
  expect(inInventory.length).toBeGreaterThan(0);

  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Triage" }).click();
  const row = page.locator("tr", { has: page.getByLabel("Asset status for billing.acme.com") });
  await row.getByRole("button", { name: "Evidence ▸" }).click();
  expect(await findingsIn(page, "tr.triage-detail-row")).toEqual(inInventory);

  // a finding in the asset detail opens the finding itself
  await page.locator("nav button.section", { hasText: "Inventory" }).click();
  await assetRow(page, "billing.acme.com").click();
  await page.locator("tr.detail-row .td-ftitle").first().click();
  await expect(page.getByText(/spring_framework|PostgreSQL/).first()).toBeVisible();
});

test("a finding naming several hosts is in each host's evidence, not only its first (#101)", async ({ page }) => {
  await openInventory(page);
  await assetRow(page, "portal.acme.com").click();   // CSP names www, portal, api and billing; www is its first host
  await expect(page.locator("tr.detail-row .td-findings li", { hasText: "Content Security Policy" })).toBeVisible();
});

test("a host already resolved within a shared finding drops it from its evidence (#139)", async ({ page }) => {
  await openInventory(page);
  await assetRow(page, "api.acme.com").click();   // api's ticket is closed in the seed: CSP is resolved on api only
  await expect(page.locator("tr.detail-row")).toBeVisible();
  await expect(page.locator("tr.detail-row", { hasText: "Content Security Policy" })).toHaveCount(0);
});

test("a CVE colours the technology its CPE names, even when the product names differ (#102)", async ({ page }) => {
  await openInventory(page);
  // the PAN-OS CVE's CPE vendor (paloaltonetworks) is GlobalProtect's; its title never says "GlobalProtect"
  const gp = assetRow(page, "vpn.acme.com").locator(".chip", { hasText: "Palo Alto GlobalProtect" });
  await expect(gp).toHaveClass(/tone-bad/);
  await expect(gp).toHaveAttribute("title", "Worst open finding about it: critical (vendor match)");
  await assetRow(page, "vpn.acme.com").click();
  const chip = page.locator("tr.detail-row .chip", { hasText: "Palo Alto GlobalProtect" });
  await expect(chip).toHaveClass(/tone-bad/);
  await page.locator("tr.detail-row").screenshot({ path: "e2e/screenshots/cpe-vpn-1280.png" });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.locator("tr.detail-row").screenshot({ path: "e2e/screenshots/cpe-vpn-390.png" });
});

test("the list stays inside the page at phone width and in the dark theme", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await openInventory(page);
  await assetRow(page, "billing.acme.com").click();
  await page.screenshot({ path: "e2e/screenshots/inventory-dark.png", fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: "e2e/screenshots/inventory-390.png", fullPage: true });
  // wide tables scroll inside their wrapper rather than widening the page (#81 covers the rest of the phone layout)
  const wrap = page.locator(".table-wrap").first();
  const box = await wrap.boundingBox();
  expect(box!.x + box!.width).toBeLessThanOrEqual(390 + 1);
});
