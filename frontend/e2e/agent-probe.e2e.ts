import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST } from "./helpers";

// a test can end while a mock is still reading the server's reply (#346)
test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));

/**
 * #33: the agent probe waits at its confirmation checkpoint (#121) and only the operator releases it.
 * No scan runs in e2e (no tools, no traffic), so the latest seeded scan is shown as running with the probe held,
 * and the confirm / skip requests are caught here, never sent on.
 */
async function holdProbe(page: Page, posts: string[]) {
  await page.route(`**/api/scans/${LATEST}/candidates`, async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    body.scan = { ...body.scan, status: "running", finished_at: null };
    await route.fulfill({ response: res, json: body });
  });
  await page.route(`**/api/scans/${LATEST}/stages`, async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    body.status = "running";
    body.finished_at = null;
    body.waiting = ["agent_probe"];
    body.stages = body.stages.map((s: { key: string }) => (s.key === "agent_probe" ? { ...s, status: "waiting", finished_at: null } : s));
    await route.fulfill({ response: res, json: body });
  });
  await page.route(`**/api/scans/${LATEST}/stages/agent_probe/*`, async (route) => {
    posts.push(new URL(route.request().url()).pathname);
    await route.fulfill({ json: { ok: true } });
  });
}

test("the agent probe waits for the operator, who can confirm it (#33)", async ({ page }) => {
  const posts: string[] = [];
  await holdProbe(page, posts);
  await page.goto(`/scans/${LATEST}`);
  const held = page.locator("section.card", { hasText: "is waiting for you to confirm" });
  await expect(held).toContainText("Agent / MCP endpoint probe (active)");
  await expect(page.locator(".stage-row.st-waiting")).toContainText("Waiting for you to confirm (see above)");
  await held.screenshot({ path: "e2e/screenshots/agent-probe-confirm.png" });
  await held.getByRole("button", { name: "Confirm and start" }).click();
  await expect.poll(() => posts).toEqual([`/api/scans/${LATEST}/stages/agent_probe/confirm`]);
});

test("the operator can skip the agent probe without cancelling the scan (#33)", async ({ page }) => {
  const posts: string[] = [];
  await holdProbe(page, posts);
  await page.setViewportSize({ width: 390, height: 844 });   // and on a phone
  await page.goto(`/scans/${LATEST}`);
  const held = page.locator("section.card", { hasText: "is waiting for you to confirm" });
  await expect(held).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await held.screenshot({ path: "e2e/screenshots/agent-probe-confirm-390.png" });
  await page.getByRole("button", { name: "Skip this stage" }).click();
  await expect.poll(() => posts).toEqual([`/api/scans/${LATEST}/stages/agent_probe/skip`]);
});

test("the demo data shows the stubbed probe's finding (#33)", async ({ page }) => {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Findings" }).click();
  await expect(page.getByText("MCP server lists its tools without authentication (4 tools)").first()).toBeVisible();
});
