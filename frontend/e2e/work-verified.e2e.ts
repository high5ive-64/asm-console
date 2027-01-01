import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

// #212: the next scan's verdict on a closed ticket. The seed closes ACME-479 on www.acme.com while a later scan still finds
// what it covered, so that host reads Reopened; a host whose ticket is open (agent.acme.com), or closed since the last scan (api.acme.com,
// #423), has no outcome. Verified (the
// findings are gone) needs a scan pair the seed doesn't have: backend/tests/test_work.py covers it.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "amber", rail: "hover", work: false })));
  await page.goto(`/scans/${LATEST}?tab=triage`);
});

const row = (page: import("@playwright/test").Page, host: string) => page.locator("tr", { has: page.getByText(host, { exact: true }) }).first();

test("a closed ticket whose findings are still open reads Reopened in the Next step cell and the brief", async ({ page }) => {
  const r = row(page, "www.acme.com");
  await expect(r.locator(".next-step .tag-bad")).toHaveText("Reopened");
  for (const h of ["agent.acme.com", "api.acme.com"]) await expect(row(page, h).locator(".next-step .tag-bad, .next-step .tag-good")).toHaveCount(0);
  await r.getByRole("button", { name: /^(Brief|Escalate)/ }).click();
  const d = page.getByRole("dialog", { name: "Detail" });
  await expect(d.locator(".ht-status .tag-bad")).toHaveText("Reopened");
});

test("the overview carries the last four scans as new versus fixed", async ({ page }) => {
  const h = await (await page.request.get(`/api/scans/${LATEST}/overview`)).json();
  expect(h.history).toHaveLength(4);
  expect(h.history.at(-1).scan_id).toBe(LATEST);
  for (const p of h.history) {
    expect(p).toEqual({ scan_id: expect.any(String), date: expect.any(String), new: expect.any(Number), fixed: expect.any(Number), open: expect.any(Number),
      on_ticket: expect.any(Number), fixed_by: { ticket: expect.any(Number), hand: expect.any(Number), none: expect.any(Number) } });
    expect(p.fixed_by.ticket + p.fixed_by.hand + p.fixed_by.none).toBe(p.fixed);   // #402: every fixed finding is in one group
  }
});

// #221: the same four scans as a tile on the Work dashboard.
test("the Work dashboard charts new versus fixed for the last four scans, labelled and with a summary", async ({ page }) => {
  await page.getByRole("tab", { name: "Dashboard" }).click();
  const tile = page.locator("section.card", { has: page.getByRole("heading", { name: "New versus fixed, last four scans" }) });
  const chart = tile.getByRole("img");
  await expect(chart).toHaveAttribute("aria-label", /^New versus fixed findings, last 4 scans: .*\d+ new, \d+ fixed/);
  await expect(chart.locator(".wd-bar-new")).toHaveCount(4);
  // the tallest bar's number was drawn above the chart's edge
  expect(await chart.locator(".wd-bar-n").evaluateAll((ns) => ns.every((n) => n.getBoundingClientRect().top >= n.closest("svg")!.getBoundingClientRect().top))).toBe(true);
  await expect(chart.locator(".wd-bar-fixed")).toHaveCount(4);
  await expect(tile).toContainText("new");
  await expect(tile).toContainText("fixed");
});

// #231: the same outcome on the finding's Triage tab: its rail reads Reopened and the host's row carries the chip.
test("the finding page's rail reads Reopened and the host row shows the outcome", async ({ page }) => {
  const f = await (await page.request.get(`/api/scans/${LATEST}/findings`)).json();
  const issue = f.issues.find((i: { hosts: string[] }) => i.hosts.includes("www.acme.com"));
  const d = await (await page.request.get(`/api/scans/${LATEST}/findings/${issue.fid}`)).json();
  expect(d.work.rows.find((r: { host: string }) => r.host === "www.acme.com").outcome).toBe("reopened");
  await page.goto(`/scans/${LATEST}?tab=findings`);
  await page.locator("button.fgroup-toggle", { hasText: issue.title }).first().click();
  await page.locator(".fgroup.open tbody tr").first().getByRole("button", { name: /Details, references/ }).click();
  await page.getByRole("tab", { name: "Triage" }).click();
  const rail = page.locator(".work-rail");
  await expect(rail.locator("li").last()).toContainText("Reopened");
  await expect(rail.locator("li.rail-bad[aria-current='step']")).toHaveCount(1);
  await expect(page.locator(".work-table tr", { hasText: "www.acme.com" }).locator(".tag-bad")).toHaveText("Reopened");
});
