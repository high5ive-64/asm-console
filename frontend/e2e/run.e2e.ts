import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST, OLDEST } from "./helpers";

/** A finished scan opens on its results; the setup stepper (with the Run step) sits behind "Scan setup". */
async function openRunStep(page: Page) {
  await page.getByRole("button", { name: /Scan setup/ }).click();
  await page.locator("button.step-btn", { hasText: "Run" }).click();
}

test("the Run page says why re-runs are blocked and disables them (#62)", async ({ page }) => {
  await page.goto(`/scans/${OLDEST}`);   // server.mjs expired this scan's approval
  await openRunStep(page);
  await expect(page.getByText(/Re-runs are blocked: authorisation expired on 2020-01-01/)).toBeVisible();
  await expect(page.getByRole("button", { name: /Retry all/ })).toBeDisabled();
});

test("a scan with a valid approval has no block on the Run page", async ({ page }) => {
  await page.goto(`/scans/${LATEST}`);
  await openRunStep(page);
  await expect(page.getByText("Re-runs are blocked")).toHaveCount(0);
});
