import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

// One asset status, set in Work → Triage and shown the same way in Inventory → Assets. Uses scan 2 so the
// status it sets doesn't change what the specs reading the latest scan (and ServiceNow's scan 3) see.
const SCAN = "acme000000000002";

const section = (page: Page, name: string) => page.locator("nav button.section", { hasText: name }).click();
const triageRow = (page: Page, h: string) => page.locator("tr", { has: page.getByLabel(`Asset status for ${h}`) });
const assetRow = (page: Page, h: string) => page.locator("table.assets tbody tr", { has: page.getByText(h, { exact: true }) });

test("a status set in Triage shows in Inventory, and CMDB hosts read 'In CMDB' in both", async ({ page }) => {
  await page.goto(`/scans/${SCAN}`);
  await section(page, "Work");
  await page.getByRole("tab", { name: "Triage" }).click();
  await expect(page.getByRole("columnheader", { name: "Asset status" })).toBeVisible();

  // hiding CMDB hosts leaves only the ones that need a status, and the chip counts follow
  const hide = page.getByLabel("Hide hosts already in CMDB");
  await expect(triageRow(page, "acme.com")).toHaveCount(1);
  await hide.check();
  await expect(triageRow(page, "acme.com")).toHaveCount(0);
  await expect(triageRow(page, "crm.acme.com")).toHaveCount(1);
  await page.screenshot({ path: "e2e/screenshots/triage-hide-cmdb.png", fullPage: true });
  await hide.uncheck();

  await page.getByLabel("Asset status for crm.acme.com").selectOption("not_ours");

  await section(page, "Inventory");
  await expect(assetRow(page, "crm.acme.com").locator(".cat")).toHaveText("Not ours (wrong match)");
  await expect(assetRow(page, "acme.com").locator(".cat")).toHaveText("In CMDB");
  await expect(assetRow(page, "acme.com")).not.toContainText("suggested");   // a CMDB host is never "Ours, not in the CMDB"
  await expect(page.getByRole("columnheader", { name: "Asset status" })).toBeVisible();
  await page.screenshot({ path: "e2e/screenshots/inventory-asset-status.png", fullPage: true });

  // put it back for reruns against the same database
  await section(page, "Work");
  await page.getByRole("tab", { name: "Triage" }).click();
  await page.getByLabel("Asset status for crm.acme.com").selectOption("");
  await section(page, "Inventory");
  await expect(assetRow(page, "crm.acme.com").locator(".cat").first()).toHaveText("Needs review");
});

test("Inventory's asset-status filter gives the same hosts as the matching Triage chip (#104)", async ({ page }) => {
  const triageHosts = async (chip: RegExp) => {
    await page.locator(".chips .chip", { hasText: chip }).click();
    const labels = await page.locator("select[aria-label^='Asset status for ']").evaluateAll((els) => els.map((e) => e.getAttribute("aria-label")!));
    return labels.map((l) => l.replace("Asset status for ", "")).sort();
  };
  await page.goto(`/scans/${SCAN}`);
  await section(page, "Work");
  await page.getByRole("tab", { name: "Triage" }).click();
  await expect(page.getByRole("columnheader", { name: "Asset status" })).toBeVisible();
  const review = await triageHosts(/^Needs review/);
  expect(review.length).toBeGreaterThan(0);

  await section(page, "Inventory");
  const status = page.getByLabel("Asset status", { exact: true });
  await expect(status.locator("option", { hasText: "Needs review" })).toHaveText(`Needs review (${review.length})`);
  await status.selectOption("undecided");
  const inventory = (await page.locator("table.assets tbody tr td:nth-child(2) > span.mono").allInnerTexts()).sort();
  expect(inventory).toEqual(review);
  await page.screenshot({ path: "e2e/screenshots/inventory-status-filter.png" });

  await status.selectOption("cmdb");
  await expect(page.locator("table.assets tbody tr", { hasText: "acme.com" }).first()).toBeVisible();
  for (const host of review) await expect(page.locator("table.assets tbody tr td:nth-child(2) > span.mono", { hasText: new RegExp(`^${host.replace(/\./g, "\\.")}$`) })).toHaveCount(0);
});
