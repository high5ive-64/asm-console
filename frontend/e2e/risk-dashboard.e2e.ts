import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

// #218: the Security posture card opens the Risk dashboard, which explains the rating.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "rail", color: "amber", rail: "pinned" })));
  await page.goto(`/scans/${LATEST}`);
});

test("the posture card opens the Risk dashboard, not a slide-out, and Risk is highlighted", async ({ page }) => {
  const card = page.locator(".kpibig", { hasText: "Security posture" });
  await card.focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/tab=risk/);
  await expect(page.getByRole("dialog", { name: "Detail" })).toHaveCount(0);
  await expect(page.getByTestId("risk-dashboard")).toBeVisible();
  await expect(page.getByRole("tab", { name: "Dashboard", selected: true })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: /^Risk/ })).toHaveAttribute("aria-current", "true");
});

test("the dashboard answers: why the rating, where the score comes from, attack paths, crown jewels, SLA, regressions", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  const d = page.getByTestId("risk-dashboard");
  await expect(d.getByRole("heading", { name: /^Red rules · \d+ of \d+ fired$/ })).toBeVisible();
  await expect(d.getByRole("heading", { name: "Highest scores" })).toBeVisible();
  await expect(d.getByRole("heading", { name: "Is there a clear attack path?" })).toBeVisible();
  await expect(d.getByText(/attack paths?, \d+ agent-related|No attack path found/)).toBeVisible();
  await expect(d.getByText("Not collected.")).toBeVisible();   // the sensitive-data note
  await expect(d.getByText("oldest, days")).toBeVisible();
  await expect(d.getByRole("heading", { name: "Regressions" })).toBeVisible();
});

test("a number on the dashboard opens where it comes from", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  await page.getByTestId("risk-dashboard").locator(".rd-list button.reflink").first().click();   // a top-scored finding
  await expect(page.getByRole("dialog", { name: "Detail" })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByTestId("risk-dashboard").getByRole("button", { name: "All attack paths →" }).click();
  await expect(page).toHaveURL(/tab=paths/);
});

test("Risk opens on the Dashboard, with Attack paths and Findings beside it", async ({ page }) => {
  await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: /^Risk/ }).click();
  await expect(page.getByRole("tab", { name: "Dashboard", selected: true })).toBeVisible();
  await expect(page.getByRole("tab")).toHaveText(["Dashboard", "Attack paths", "Findings"]);
});
