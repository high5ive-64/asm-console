import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST } from "./helpers";

// Visual regression: pixel comparison of the main screens against committed baselines in visual.e2e.ts-snapshots/.
// Runs only through e2e/visual.sh, inside the pinned Playwright image, with the server and browser clocks frozen
// (ASM_E2E_FROZEN_NOW), so renders are identical locally and in CI. Update after an intended change:
// `npm run e2e:update-snapshots`, then review the PNG diff in the PR.
const FROZEN = process.env.ASM_E2E_FROZEN_NOW;

const SCREENS: { name: string; open: (page: Page) => Promise<void> }[] = [
  { name: "overview", open: async (p) => { await p.goto(`/scans/${LATEST}`); await expect(p.getByText("Security posture", { exact: true })).toBeVisible(); } },
  { name: "findings", open: async (p) => { await p.goto(`/scans/${LATEST}?tab=findings`); await expect(p.locator("button.fgroup-toggle").first()).toBeVisible(); } },
  { name: "triage", open: async (p) => { await p.goto(`/scans/${LATEST}?tab=triage`); await expect(p.locator("table.triage tbody tr").first()).toBeVisible(); } },
  { name: "attack-paths", open: async (p) => { await p.goto(`/scans/${LATEST}?tab=paths`); } },
  { name: "settings", open: async (p) => { await p.goto("/settings"); await expect(p.getByRole("heading", { name: "ServiceNow", exact: true })).toBeVisible(); } },
];

for (const [width, label] of [[1280, "desktop"], [390, "phone"]] as const) {
  test.describe(label, () => {
    test.use({ viewport: { width, height: 900 } });
    for (const s of SCREENS) {
      test(`visual: ${s.name}`, async ({ page }) => {
        test.skip(!FROZEN, "visual snapshots run only through e2e/visual.sh");
        await page.clock.install({ time: new Date(FROZEN!) });
        await s.open(page);
        await page.waitForLoadState("networkidle");
        await expect(page.getByText("Loading…")).toHaveCount(0);
        // the design swatches (#177) are hard-stop gradients whose edge pixels differ by a few between CPUs; they are tested in designs.e2e.ts
        await expect(page).toHaveScreenshot(`${s.name}-${label}.png`, { fullPage: true, mask: [page.locator(".design-picker")] });
      });
    }
  });
}
