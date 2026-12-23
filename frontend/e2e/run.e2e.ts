import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { card, LATEST, OLDEST } from "./helpers";

// a test can end while a mock is still reading the server's reply (#346)
test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));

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

const NEEDS_CONFIRM = "this run sends active traffic (example stage); confirm it explicitly";

/** Answer launch requests like the server does without and with confirm=active. Nothing reaches the real app. */
async function needsConfirm(page: Page, url: string): Promise<string[]> {
  const sent: string[] = [];
  await page.route(url, (route) => {
    const q = new URL(route.request().url()).search;
    sent.push(q);
    return q.includes("confirm=active")
      ? route.fulfill({ status: 202, json: { ok: true } })
      : route.fulfill({ status: 428, json: { error: NEEDS_CONFIRM } });
  });
  return sent;
}

test("declining the active-traffic card sends nothing more (#288)", async ({ page }) => {
  const sent = await needsConfirm(page, `**/api/scans/${LATEST}/rerun*`);
  await page.goto(`/scans/${LATEST}`);
  await openRunStep(page);
  await page.getByRole("button", { name: "Retry all" }).click();
  await page.getByRole("button", { name: "Click again: re-run every stage" }).click();
  const ask = card(page, "This will send active traffic");
  await expect(ask).toContainText(NEEDS_CONFIRM);
  await ask.getByRole("button", { name: "Don't start" }).click();
  await expect(ask).toHaveCount(0);
  expect(sent).toEqual([""]);
});

test("confirming repeats the request with confirm=active and keeps its query (#288)", async ({ page }) => {
  const sent = await needsConfirm(page, `**/api/scans/${LATEST}/stages/bbot_light/retry*`);
  await page.goto(`/scans/${LATEST}`);
  await openRunStep(page);
  await page.getByRole("button", { name: "Re-read output" }).click();
  await card(page, "This will send active traffic").getByRole("button", { name: "Confirm and start" }).click();
  await expect.poll(() => sent).toEqual(["?reuse=1", "?reuse=1&confirm=active"]);
});

test("Options marks SpiderFoot active only outside its passive use case (#293)", async ({ page }) => {
  // the seeded scans have all run; show this one as it is before its first start, when Options can be edited
  await page.route(`**/api/scans/${LATEST}/candidates`, async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    await route.fulfill({ response, json: { ...body, scan: { ...body.scan, status: "scope_confirmed" } } });
  });
  await page.goto(`/scans/${LATEST}`);
  const stage = page.locator("label.source", { hasText: "SpiderFoot (optional sidecar)" });
  await stage.getByRole("checkbox").check();
  await expect(stage).not.toContainText("active · off by default");
  await page.getByLabel("Use case").selectOption("footprint");
  await expect(stage).toContainText("active · off by default");
});
