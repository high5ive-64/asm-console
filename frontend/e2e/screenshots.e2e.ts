import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST, OLDEST } from "./helpers";

// Full-page screenshots of the main screens at a desktop and a phone width, for a human (or reviewer) to look at.
// They land in e2e/screenshots/ (git-ignored) and CI uploads them as an artifact. They assert only that each screen
// rendered without an error box and fits its viewport width (#81), so they never fail on pixels.
const SCREENS: { name: string; open: (page: Page) => Promise<void> }[] = [
  { name: "home", open: async (p) => { await p.goto("/"); } },
  { name: "overview", open: async (p) => { await p.goto(`/scans/${LATEST}`); await expect(p.getByText("Security posture", { exact: true })).toBeVisible(); } },
  { name: "findings", open: async (p) => {
    await p.goto(`/scans/${LATEST}`);
    await p.locator("nav button.section", { hasText: "Work" }).click();
    await p.getByRole("tab", { name: "Findings" }).click();
    await p.locator("button.fgroup-toggle", { hasText: /pan-os/i }).click();
  } },
  { name: "assets", open: async (p) => { await p.goto(`/scans/${LATEST}`); await p.locator("nav button.section", { hasText: "Inventory" }).click(); } },
  { name: "run-blocked", open: async (p) => {
    await p.goto(`/scans/${OLDEST}`);
    await p.getByRole("button", { name: /Scan setup/ }).click();
    await p.locator("button.step-btn", { hasText: "Run" }).click();
  } },
  { name: "triage", open: async (p) => { await p.goto(`/scans/${LATEST}?tab=triage`); await expect(p.locator("table.triage tbody tr").first()).toBeVisible(); } },
  { name: "settings-keys", open: async (p) => { await p.goto("/settings"); await expect(p.getByRole("heading", { name: "ServiceNow", exact: true })).toBeVisible(); } },
  { name: "settings-defaults", open: async (p) => { await p.goto("/settings"); await p.getByRole("tab", { name: "Defaults" }).click(); } },
];

for (const [width, label, colorScheme] of [[1280, "desktop", "light"], [390, "phone", "light"], [1280, "desktop-dark", "dark"]] as const) {
  test.describe(label, () => {
    test.use({ viewport: { width, height: 900 }, colorScheme });
    for (const s of SCREENS) {
      test(`screenshot: ${s.name}`, async ({ page }) => {
        await s.open(page);
        await page.waitForLoadState("networkidle");
        await expect(page.locator(".errbox")).toHaveCount(0);
        // #81: nothing makes the page scroll sideways; wide tables scroll inside their card or stack
        expect(await page.evaluate(() => document.documentElement.scrollWidth), "page width").toBeLessThanOrEqual(width);
        await page.screenshot({ path: `e2e/screenshots/${label}-${s.name}.png`, fullPage: true });
      });
    }
  });
}
