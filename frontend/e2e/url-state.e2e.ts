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

test("the Findings severity chips and selects survive a reload and a shared link (#106)", async ({ page }) => {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Risk" }).click();
  await page.getByRole("tab", { name: "Findings" }).click();
  const chip = (s: string) => page.locator(".toolbar .chips button.chip", { hasText: s });
  await chip("high").click();
  await chip("critical").click();
  await page.getByLabel("Status", { exact: true }).selectOption("all");
  await expect(page).toHaveURL(/[?&]severity=critical%2Chigh\b/);   // in severity order, whatever the click order
  await expect(page).toHaveURL(/[?&]status=all\b/);

  await page.reload();
  await expect(chip("critical")).toHaveAttribute("aria-pressed", "true");
  await expect(chip("high")).toHaveAttribute("aria-pressed", "true");
  await expect(chip("medium")).toHaveAttribute("aria-pressed", "false");
  await expect(page.getByLabel("Status", { exact: true })).toHaveValue("all");

  await page.getByLabel("Status", { exact: true }).selectOption("open");   // the default stays out of the URL
  await expect(page).not.toHaveURL(/[?&]status=/);

  await page.goto(`/scans/${LATEST}?tab=findings&severity=medium`);        // a shared link
  await expect(chip("medium")).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator(".fgroup-head .badge").first()).toHaveText("medium");
});
