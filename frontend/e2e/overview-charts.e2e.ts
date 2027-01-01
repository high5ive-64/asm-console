import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));   // a reply still being mocked must not outlive its test

// #179: the gauge, rings, segmented bar and sparkline on the Overview cards. They add to the numbers, never replace them.
for (const design of ["classic", "emerald", "violet", "amber"]) {
  test(`${design}: the Overview cards draw the gauge, rings and bar, and stay clickable (#179)`, async ({ page }) => {
    await page.addInitScript((d) => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: d, rail: "hover", work: false })), design);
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

test("an Overview card has an arrow only for a change since the previous scan (#519)", async ({ page }) => {
  let changed = false;
  await page.route(`**/api/scans/${LATEST}/overview`, async (route) => {
    const response = await route.fetch();
    const o = await response.json();
    if (changed) {
      Object.assign(o, { rag: "green", partial: true });   // a scan that checked less can look better
      const hosts = o.cards.find((c: { key: string }) => c.key === "hosts_in_scope");
      hosts.previous = hosts.value - 2;
    }
    return route.fulfill({ response, json: o });
  });
  const line = (title: string) => page.locator("button.kpibig", { hasText: title }).locator(".ktr");
  await page.goto(`/scans/${LATEST}`);
  await expect(line("Findings")).toHaveText(/^▼ net 1 fewer \(excl\. info\) vs previous scan$/);
  await expect(line("Security posture")).toHaveText("RED · needs action");
  await expect(line("Assets in scope")).toHaveText("8 live web");
  await expect(line("Attack paths")).toHaveText(/^\d+ agent-related$/);
  changed = true;
  await page.reload();
  await expect(line("Security posture")).toHaveText("GREEN · not everything was checked · was RED in the previous scan");
  await expect(line("Assets in scope")).toHaveText("▲ 2 more than previous scan · 8 live web");
  await expect(line("Attack paths")).toHaveText(/^\d+ agent-related$/);
  await expect(page.getByRole("button", { name: /Assets in scope.*2 more than previous scan/ })).toBeVisible();
});
