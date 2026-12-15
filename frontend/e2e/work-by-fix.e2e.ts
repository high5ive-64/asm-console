import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST } from "./helpers";

// #217: Work -> Triage can group the queue by the fix that closes it. Read-only: nothing is written, the ticket panel is not used.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => { if (!sessionStorage.getItem("seeded")) { sessionStorage.setItem("seeded", "1"); localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "amber", rail: "hover" })); localStorage.removeItem("asm-work-lens"); } });
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Triage" }).click();
});

const lens = (page: Page) => page.getByRole("group", { name: "Group work by" });
const byFix = async (page: Page) => { await lens(page).getByRole("button", { name: "By fix" }).click(); await expect(page.getByTestId("fix-row").first()).toBeVisible(); };
const nums = (t: string) => (/closes (\d+) findings?[^\d]+(\d+) hosts?[^\d]+(\d+) owners?/.exec(t) ?? []).slice(1).map(Number);

test("By host stays the default, and By fix swaps the table for fix rows", async ({ page }) => {
  await expect(lens(page).getByRole("button", { name: "By host" })).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator("table.triage")).toBeVisible();
  await byFix(page);
  await expect(lens(page).getByRole("button", { name: "By fix" })).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator("table.triage")).toHaveCount(0);
  const row = page.getByTestId("fix-row").first();
  await expect(row.locator(".tag")).toHaveText(/^P[1-4]$/);
  await expect(row.locator(".fix-closes")).toHaveText(/^closes \d+ findings? · \d+ hosts? · \d+ owners?$/);
  await expect(row.locator(".fix-counts")).toContainText(/overdue|need escalating|waiting on a ticket|nothing overdue/);
  await expect(row.locator(".sla-wrap, .muted").first()).toBeVisible();
});

test("rows are most urgent first", async ({ page }) => {
  await byFix(page);
  const pris = (await page.getByTestId("fix-row").locator(".fix-head > .tag").allInnerTexts()).map((p) => Number(p.slice(1)));
  expect(pris.length).toBeGreaterThan(0);
  expect(pris).toEqual([...pris].sort((a, b) => a - b));
});

test("a fix row's counts agree with its hosts, and each host is in the By host list at the same step", async ({ page }) => {
  await byFix(page);
  const row = page.getByTestId("fix-row").first();
  const [findings, hosts, owners] = nums(await row.locator(".fix-closes").innerText());
  await row.getByRole("button", { name: /^[▸▾]/ }).click();
  await expect(row.locator(".fix-host")).toHaveCount(hosts);
  const groups = row.locator(".fix-owner");
  expect(await groups.evaluateAll((els) => els.filter((e) => e.getAttribute("aria-label") !== "No owner").length)).toBe(owners);   // one group per owner, plus No owner
  const per = await row.locator(".fix-host").evaluateAll((els) => els.map((e) => ({
    host: e.querySelector(".mono")!.textContent!, step: e.querySelector(".step-pill")!.textContent!, n: Number(/(\d+) finding/.exec(e.textContent!)![1]) })));
  expect(per.reduce((n, p) => n + p.n, 0)).toBe(findings);
  await lens(page).getByRole("button", { name: "By host" }).click();
  for (const p of per) {
    const tr = page.locator("tbody tr", { has: page.locator(".host-why") }).filter({ has: page.locator(".mono", { hasText: new RegExp(`^${p.host.replace(/\./g, "\\.")}$`) }) });
    await expect(tr.locator(".step-pill")).toContainText(p.step.replace(/^\d /, ""));
  }
});

test("a row expands by owner and a host's button opens its brief", async ({ page }) => {
  await byFix(page);
  const row = page.getByTestId("fix-row").first();
  const toggle = row.getByRole("button", { name: /^[▸▾]/ });
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await expect(row.locator(".fix-owner").first()).toBeVisible();
  const host = (await row.locator(".fix-host .mono").first().innerText()).trim();
  await row.locator(".fix-host").first().getByRole("button", { name: /^(Brief|Escalate|Find owner)/ }).click();
  const d = page.getByRole("dialog", { name: "Detail" });
  await expect(d.locator(".dtype", { hasText: "Remediation brief" })).toBeVisible();
  await expect(d).toContainText(host);
});

test("the stage strip narrows the fixes, and the choice survives a reload", async ({ page }) => {
  await byFix(page);
  const strip = page.getByRole("group", { name: "Order of work" });
  const before = await page.getByTestId("fix-row").count();
  const hostsBefore = (await page.getByTestId("fix-row").locator(".fix-closes").allInnerTexts()).reduce((n, t) => n + nums(t)[1], 0);
  await strip.getByRole("button", { name: /Identify \d+$/ }).click();
  const hostsAfter = (await page.getByTestId("fix-row").locator(".fix-closes").allInnerTexts()).reduce((n, t) => n + nums(t)[1], 0);
  expect(await page.getByTestId("fix-row").count()).toBeLessThanOrEqual(before);
  expect(hostsAfter).toBeLessThan(hostsBefore);
  await page.reload();
  await page.getByRole("tab", { name: "Triage" }).click();
  await expect(lens(page).getByRole("button", { name: "By fix" })).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator("table.triage")).toHaveCount(0);
});
