import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

// #106: the Results tab and its filters are in the URL, so a reload, Back or a shared link keeps the view.
// Read-only against the latest seeded scan.

test("reload keeps the tab and its filter, and Back returns to the previous tab", async ({ page }) => {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Triage" }).click();
  await page.getByLabel("Ticket status").selectOption("closed");
  await expect(page).toHaveURL(/[?&]tab=triage\b/);
  await expect(page).toHaveURL(/[?&]ticket=closed\b/);

  await page.reload();
  await expect(page.getByRole("tab", { name: "Triage", selected: true })).toBeVisible();
  await expect(page.getByLabel("Ticket status")).toHaveValue("closed");

  await page.locator("nav button.section", { hasText: "Inventory" }).click();
  await expect(page).toHaveURL(/[?&]tab=assets\b/);
  await page.goBack();
  await expect(page.getByRole("tab", { name: "Triage", selected: true })).toBeVisible();
});

test("a copied link opens the same filtered view", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=assets&status=undecided`);
  const status = page.getByLabel("Asset status", { exact: true });
  await expect(status).toHaveValue("undecided");
  const n = Number((await status.locator("option:checked").innerText()).match(/\((\d+)\)/)![1]);
  await expect(page.getByText(`${n} of `, { exact: false }).first()).toBeVisible();   // "N of M assets"
  await expect(page.locator("table.assets tbody tr", { hasText: "In CMDB" })).toHaveCount(0);
});
