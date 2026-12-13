import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

// #179: the gauge, rings, segmented bar and sparkline on the Overview cards. They add to the numbers, never replace them.
for (const design of ["classic", "emerald", "violet", "amber"]) {
  test(`${design}: the Overview cards draw the gauge, rings and bar, and stay clickable (#179)`, async ({ page }) => {
    await page.addInitScript((d) => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: d, rail: "hover" })), design);
    await page.goto(`/scans/${LATEST}`);
    await expect(page.getByRole("img", { name: /^Security posture gauge: At risk$/ })).toBeVisible();
    await expect(page.getByRole("img", { name: /^Findings by severity: 1 critical, 9 high, 10 medium/ })).toBeVisible();
    await expect(page.getByRole("img", { name: /^\d+ of \d+ hosts in scope are live web$/ })).toBeVisible();
    await expect(page.getByRole("img", { name: /^Attack paths by category: / })).toBeVisible();
    await expect(page.getByRole("img", { name: /^Findings across the last \d+ scans$/ })).toBeVisible();
    // the figures are still text
    const findings = page.locator("button.kpibig", { hasText: "Findings" });
    await expect(findings.locator(".kv")).toHaveText("26");
    // no chart overflows its card
    const over = await page.evaluate(() => [...document.querySelectorAll(".kpibig")].filter((c) => c.scrollWidth > c.clientWidth + 1).length);
    expect(over).toBe(0);
    await findings.click();
    await expect(page).toHaveURL(/tab=findings/);
  });
}
