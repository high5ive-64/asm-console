import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST, OLDEST } from "./helpers";

// a test can end while a mock is still reading the server's reply (#346)
test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));

// #107: a failed fetch says so (with a retry) instead of "Loading…" for ever.
// #108: long Changes lists grow with "Show more" instead of stopping silently.
// #110: a bulk asset-status change to several hosts is said back before it happens.

const openWork = async (page: Page, scan: string, tab: "Changes" | "Triage") => {
  if (tab === "Triage") return page.goto(`/scans/${scan}?tab=triage`);   // the host Triage tab has no sub-tab
  await page.goto(`/scans/${scan}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: tab }).click();
};

test("a failed load shows an error with a retry that recovers (#107)", async ({ page }) => {
  let fail = true;
  await page.route("**/api/scans/*/changes*", (route) => (fail ? route.fulfill({ status: 500, json: { error: "boom" } }) : route.fallback()));
  await openWork(page, LATEST, "Changes");
  const alert = page.getByRole("alert").filter({ hasText: "Couldn't load the changes" });
  await expect(alert).toContainText("boom");
  await expect(page.getByText("Loading…")).toHaveCount(0);
  await alert.screenshot({ path: "e2e/screenshots/load-error.png" });
  fail = false;
  await alert.getByRole("button", { name: "Try again" }).click();
  await expect(alert).toHaveCount(0);
  await expect(page.getByText(/New findings|No earlier finished scan/).first()).toBeVisible();
});

test("a long Changes list grows with Show more (#108)", async ({ page }) => {
  await page.route("**/api/scans/*/changes*", async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    const one = body.findings.new[0] ?? { severity: "low", title: "x", host: "a.acme.com", tool: "zap" };
    body.findings.new = Array.from({ length: 350 }, (_, i) => ({ ...one, title: `Synthetic change ${i}` }));
    await route.fulfill({ response: res, json: body });
  });
  await openWork(page, LATEST, "Changes");
  const more = page.getByRole("button", { name: "Show more (50 left)" });
  await expect(more).toBeVisible();
  await expect(page.getByText("Synthetic change 349")).toHaveCount(0);
  await more.click();
  await expect(page.getByText("Synthetic change 349")).toBeVisible();
  await expect(page.getByRole("button", { name: /Show more/ })).toHaveCount(0);
});

test("a bulk status change to several hosts asks first, and Cancel changes nothing (#110)", async ({ page }) => {
  await openWork(page, OLDEST, "Triage");
  const boxes = page.locator("table.triage tbody input[type=checkbox]");
  await boxes.nth(0).check();
  await boxes.nth(1).check();
  const status = (i: number) => page.locator("table.triage tbody select[aria-label^='Asset status for ']").nth(i);
  const before = [await status(0).inputValue(), await status(1).inputValue()];
  await page.getByLabel("Asset status for selected").selectOption("not_ours");
  await page.getByRole("button", { name: "Apply", exact: true }).click();
  const confirm = page.locator(".bulk-confirm");
  await expect(confirm).toContainText("Set 2 hosts to “Not ours (wrong match)”?");
  await page.locator(".bulkbar").screenshot({ path: "e2e/screenshots/bulk-confirm.png" });
  await confirm.getByRole("button", { name: "Cancel" }).click();
  expect([await status(0).inputValue(), await status(1).inputValue()]).toEqual(before);

  await page.getByRole("button", { name: "Apply", exact: true }).click();
  await confirm.getByRole("button", { name: "Confirm" }).click();
  await expect(status(0)).toHaveValue("not_ours");
  await expect(status(1)).toHaveValue("not_ours");
});

test("optional Overview cards say they failed, with a retry, instead of vanishing (#107)", async ({ page }) => {
  const failing = new Set(["agents", "email-posture", "emails", "sign-in-pages", "tenants", "third-parties", "new-hosts", "mitre", "changes"]);
  await page.route(/\/api\/scans\/[^/]+\/(agents|email-posture|emails|sign-in-pages|tenants|third-parties|new-hosts|mitre|changes)(\?|$)/, (route) => {
    const ep = /\/api\/scans\/[^/]+\/([a-z-]+)/.exec(new URL(route.request().url()).pathname)![1];
    return failing.has(ep) ? route.fulfill({ status: 500, json: { error: `${ep} is down` } }) : route.fallback();
  });
  await page.goto(`/scans/${LATEST}`);
  for (const [title, ep] of [["Agent / NHI surface", "agents"], ["Email security posture", "email-posture"], ["Discovered emails", "emails"], ["Sign-in pages", "sign-in-pages"], ["Microsoft tenant", "tenants"], ["Third parties", "third-parties"], ["New hosts", "new-hosts"],
                             ["ATT&CK coverage", "mitre"], ["What changed", "changes"]] as const) {
    const card = page.locator("section.card", { has: page.getByRole("heading", { name: title, exact: true }) });
    await expect(card.getByRole("alert")).toContainText(`${ep} is down`);
  }
  const agents = page.locator("section.card", { has: page.getByRole("heading", { name: "Agent / NHI surface", exact: true }) });
  await agents.screenshot({ path: "e2e/screenshots/card-load-error.png" });
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await agents.screenshot({ path: "e2e/screenshots/card-load-error-390.png" });
  failing.delete("agents");
  await agents.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByText("agents is down")).toHaveCount(0);             // loaded (its title now carries a count)
  await expect(page.getByRole("heading", { name: /^Agent \/ NHI surface/ })).toBeVisible();
});

test("a scan that stopped early isn't called ready, and says its results are partial", async ({ page }) => {
  await page.route(`**/api/scans/${LATEST}/stages`, async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    await route.fulfill({ response, json: { ...body, status: "cancelled", stages: body.stages.map((s: { key: string }) =>
      s.key === "zap" ? { ...s, status: "cancelled", summary: {} } : s.key === "webfiles" ? { ...s, status: "pending", summary: {} } : s) } });
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`/scans/${LATEST}`);
  await page.getByRole("button", { name: /Scan setup/ }).click();
  await page.locator("button.step-btn", { hasText: "Run" }).click();
  await expect(page.getByText("Ready to review")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Stopped early: partial results" })).toBeVisible();
  const stopped = page.locator(".stage-group").first();
  await expect(stopped.locator("h3")).toHaveText("Stopped before finishing (2)");
  await expect(stopped).toContainText("Web hygiene (ZAP passive)");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});
