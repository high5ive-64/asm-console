import { expect, Page, test } from "@playwright/test";
import { LATEST } from "./helpers";

// A finding's Triage tab: where the host stands, the next step, four steps whose options start with what the scan suggests, and what
// the asset is and links to. The writes here (a custom action, a declared dependency) are each removed again, so the shared database
// ends as it began.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "amber", rail: "hover", work: false })));
});

async function openTriage(page: Page) {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Findings" }).click();
  await page.locator("button.fgroup-toggle", { hasText: /pan-os/i }).click();   // the PAN-OS critical: its host has issues, so every step has content
  await page.locator(".fgroup.open tbody tr").first().getByRole("button", { name: /Details, references/ }).click();
  await expect(page).toHaveURL(/tab=finding&id=\d+/);
  await page.getByRole("tab", { name: "Triage" }).click();
  const view = page.locator(".finding-page");
  await expect(view.locator(".host-triage")).toBeVisible();
  return view;
}

test("the Triage tab shows where the host stands, the next step and four steps", async ({ page }) => {
  const view = await openTriage(page);
  await expect(view.locator(".ht-status .brief-score")).toContainText(/\d+\/100/);
  await expect(view.locator(".ht-next, [role=note]").first()).toBeVisible();
  for (const name of [/^Step 1: Is it ours/, /^Step 2: How critical/, /^Step 3: Who owns it/, /^Step 4/]) await expect(view.getByRole("region", { name })).toBeVisible();
  await expect(view.getByRole("region", { name: /^Step 2/ }).getByRole("radio")).toHaveCount(3);   // crown jewel, standard, low
  await expect(view.getByRole("region", { name: /^Step 1/ }).getByRole("radio").first()).toBeVisible();
  await expect(view.getByLabel("Add your own action")).toBeVisible();
});

test("a suggestion cites its evidence and comes before the other choices", async ({ page }) => {
  const view = await openTriage(page);
  const steps = view.locator(".wk-step");
  const suggested = steps.locator(".opt-sug").first();
  if (await suggested.count()) {
    await expect(suggested.locator(".opt-why").first()).toContainText(/^Scan evidence: /);
    const first = await suggested.evaluate((el) => el.parentElement?.firstElementChild === el);
    expect(first).toBe(true);
  }
});

test("what the asset is and what it links to, each line tagged by how well it is known", async ({ page }) => {
  const view = await openTriage(page);
  const ctx = view.getByRole("region", { name: "What this asset is and what it links to" });
  await expect(ctx.getByRole("heading", { name: "What this asset is" })).toBeVisible();
  await expect(ctx.getByRole("heading", { name: "What it links to" })).toBeVisible();
  await expect(ctx.getByText("Upstream: what it relies on")).toBeVisible();
  await expect(ctx.getByText("Downstream: what relies on it or shares its fate")).toBeVisible();
  await expect(ctx.locator(".ctx-line .ctx-tag").first()).toHaveText(/^(fact|shared|web|declared)$/);
  await expect(ctx.getByText(/can't see which application calls which/)).toBeVisible();   // the limit is stated, not hidden
});

test("a custom action is added to the owner's checklist, kept after a reload, and removed again", async ({ page }) => {
  const view = await openTriage(page);
  const s4 = view.getByRole("region", { name: /^Step 4/ });
  const text = "Check the load balancer rules (e2e)";
  await s4.getByLabel("Add your own action").fill(text);
  await s4.getByRole("button", { name: "Add", exact: true }).click();
  const item = s4.locator(".ht-acts li", { hasText: text });
  await expect(item).toBeVisible();
  await expect(item.getByText("added", { exact: true })).toBeVisible();
  await page.reload();
  await page.getByRole("tab", { name: "Triage" }).click();
  await expect(page.locator(".finding-page .ht-acts li", { hasText: text })).toBeVisible();
  await page.locator(".finding-page").getByRole("button", { name: `Remove: ${text}` }).click();
  await expect(page.locator(".finding-page .ht-acts li", { hasText: text })).toHaveCount(0);
});

test("a declared dependency is added as a declared line and removed again", async ({ page }) => {
  const view = await openTriage(page);
  const ctx = view.getByRole("region", { name: "What this asset is and what it links to" });
  await ctx.getByLabel("Dependency name").fill("Payments DB (e2e)");
  await ctx.getByRole("button", { name: "Add", exact: true }).click();
  const line = ctx.locator(".ctx-line", { hasText: "Depends on Payments DB (e2e)" });
  await expect(line).toBeVisible();
  await expect(line.locator(".ctx-tag")).toHaveText("declared");
  await line.getByRole("button", { name: /^Remove: / }).click();
  await expect(ctx.locator(".ctx-line", { hasText: "Payments DB (e2e)" })).toHaveCount(0);
});

test.describe("narrow screen", () => {
  test.use({ viewport: { width: 390, height: 844 } });
  test("the Triage tab fits a phone", async ({ page }) => {
    await openTriage(page);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);   // no sideways scroll
  });
});

test("after a ServiceNow sync, owners and due dates are asked for again", async ({ page }) => {
  await page.route("**/api/cmdb/sync", (route) => route.fulfill({ json: { links: 2 } }));   // nothing is contacted or saved
  const view = await openTriage(page);
  await page.waitForLoadState("networkidle");
  const again = page.waitForRequest((r) => r.url().endsWith(`/api/scans/${LATEST}/triage`), { timeout: 5_000 });
  await view.getByRole("button", { name: "Sync from ServiceNow" }).click();
  await again;
});
