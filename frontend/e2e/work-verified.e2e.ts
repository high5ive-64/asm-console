import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

// #212: the next scan's verdict on a closed ticket. The seed closes ACME-502 on api.acme.com while a later scan still finds
// what it covered, so that host reads Reopened; a host whose ticket is open (agent.acme.com) has no outcome. Verified (the
// findings are gone) needs a scan pair the seed doesn't have: backend/tests/test_work.py covers it.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "amber", rail: "hover" })));
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Triage" }).click();
});

const row = (page: import("@playwright/test").Page, host: string) => page.locator("tr", { has: page.getByText(host, { exact: true }) }).first();

test("a closed ticket whose findings are still open reads Reopened in the Next step cell and the brief", async ({ page }) => {
  const r = row(page, "api.acme.com");
  await expect(r.locator(".next-step .tag-bad")).toHaveText("Reopened");
  await expect(row(page, "agent.acme.com").locator(".next-step .tag-bad, .next-step .tag-good")).toHaveCount(0);
  await r.getByRole("button", { name: /^(Brief|Escalate)/ }).click();
  const d = page.getByRole("dialog", { name: "Detail" });
  await expect(d.locator(".brief-head .tag-bad")).toHaveText("Reopened");
});

test("the overview carries the last four scans as new versus fixed", async ({ page }) => {
  const h = await (await page.request.get(`/api/scans/${LATEST}/overview`)).json();
  expect(h.history).toHaveLength(4);
  expect(h.history.at(-1).scan_id).toBe(LATEST);
  for (const p of h.history) expect(p).toEqual({ scan_id: expect.any(String), date: expect.any(String), new: expect.any(Number), fixed: expect.any(Number), open: expect.any(Number) });
});

// #221: the same four scans as a tile on the Work dashboard.
test("the Work dashboard charts new versus fixed for the last four scans, labelled and with a summary", async ({ page }) => {
  await page.getByRole("tab", { name: "Dashboard" }).click();
  const tile = page.locator("section.card", { has: page.getByRole("heading", { name: "New versus fixed, last four scans" }) });
  const chart = tile.getByRole("img");
  await expect(chart).toHaveAttribute("aria-label", /^New versus fixed findings, last 4 scans: .*\d+ new, \d+ fixed/);
  await expect(chart.locator(".wd-bar-new")).toHaveCount(4);
  await expect(chart.locator(".wd-bar-fixed")).toHaveCount(4);
  await expect(tile).toContainText("new");
  await expect(tile).toContainText("fixed");
});
