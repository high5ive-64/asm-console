import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST } from "./helpers";

/** #109: column headers sort their table, say so with aria-sort, and work from the keyboard. */
const hostsIn = (page: Page) => page.locator("table.triage tbody td[data-label='Host'] .mono").allTextContents();

test("Triage sorts by clicking a header and announces the order (#109)", async ({ page }) => {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Triage" }).click();
  const hostTh = page.locator("table.triage th", { hasText: "Host" });
  await expect(hostTh).toHaveAttribute("aria-sort", "none");

  await hostTh.getByRole("button").click();
  await expect(hostTh).toHaveAttribute("aria-sort", "ascending");
  const asc = await hostsIn(page);
  expect(asc.length).toBeGreaterThan(1);
  expect(asc).toEqual([...asc].sort((a, b) => a.localeCompare(b)));

  await hostTh.getByRole("button").press("Enter");     // the keyboard toggles it too
  await expect(hostTh).toHaveAttribute("aria-sort", "descending");
  expect(await hostsIn(page)).toEqual([...asc].reverse());

  const issuesTh = page.locator("table.triage th", { hasText: "Issues" });
  await issuesTh.getByRole("button").click();
  await expect(issuesTh).toHaveAttribute("aria-sort", "descending");     // most issues first on the first click
  await expect(hostTh).toHaveAttribute("aria-sort", "none");
  await page.locator("table.triage thead").screenshot({ path: "e2e/screenshots/sortable-triage-head.png" });
});

test("hosts inside a finding sort by risk (#109)", async ({ page }) => {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Risk" }).click();
  await page.getByRole("tab", { name: "Findings" }).click();
  await page.locator(".fgroup-head", { hasText: /\d+ hosts · / }).first().click();
  const table = page.locator(".fgroup.open table").first();
  const riskTh = table.locator("th", { hasText: "Risk" });
  await riskTh.getByRole("button").click();
  await expect(riskTh).toHaveAttribute("aria-sort", "descending");
  const scores = (await table.locator("td[data-label='Risk']").allTextContents()).map((t) => parseInt(/risk (\d+)/.exec(t)?.[1] ?? "", 10)).filter((n) => !Number.isNaN(n));
  expect(scores.length).toBeGreaterThan(1);
  expect(scores).toEqual([...scores].sort((a, b) => b - a));
});

test("on a phone the sortable headers stay as a row of sort buttons (#109)", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Triage" }).click();
  const hostTh = page.locator("table.triage th", { hasText: "Host" });
  await hostTh.getByRole("button").click();
  await expect(hostTh).toHaveAttribute("aria-sort", "ascending");
  await expect(page.locator("table.triage th", { hasText: "Seen as" })).toBeHidden();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.locator("table.triage thead").screenshot({ path: "e2e/screenshots/sortable-triage-390.png" });
});
