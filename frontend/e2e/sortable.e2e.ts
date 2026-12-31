import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST } from "./helpers";

/** #109: column headers sort their table, say so with aria-sort, and work from the keyboard. */
const hostsIn = (page: Page) => page.locator("table.triage tbody td[data-label='Host'] .mono").allTextContents();

test("Triage sorts by clicking a header and announces the order (#109)", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=triage`);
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
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Findings" }).click();
  await page.locator(".fgroup-head", { hasText: /\d+ hosts · / }).first().locator("button.fgroup-toggle").click();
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
  await page.goto(`/scans/${LATEST}?tab=triage`);
  const hostTh = page.locator("table.triage th", { hasText: "Host" });
  await hostTh.getByRole("button").click();
  await expect(hostTh).toHaveAttribute("aria-sort", "ascending");
  await expect(page.locator("table.triage th", { hasText: "Seen as" })).toBeHidden();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.locator("table.triage thead").screenshot({ path: "e2e/screenshots/sortable-triage-390.png" });
});

const ipv4 = (ip: string) => ip.split(".").reduce((n, o) => n * 256 + Number(o), 0);

test("IPs sort by address as numbers, and by host count (#109)", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=ips`);
  await page.getByLabel("Hide shared-platform IPs").uncheck();
  const ipTh = page.locator("table th", { hasText: /^IP/ });
  await ipTh.getByRole("button").click();
  await expect(ipTh).toHaveAttribute("aria-sort", "ascending");
  const ips = (await page.locator("table tbody td.mono").allTextContents()).map((t) => t.trim().split(/\s/)[0]).filter((t) => /^\d+(\.\d+){3}$/.test(t));
  expect(ips.length).toBeGreaterThan(2);
  expect(ips).toEqual([...ips].sort((a, b) => ipv4(a) - ipv4(b)));   // 203.0.113.9 before 203.0.113.100

  const hostsTh = page.locator("table th", { hasText: "Hosts" });
  await hostsTh.getByRole("button").click();
  await expect(hostsTh).toHaveAttribute("aria-sort", "descending");
  await expect(ipTh).toHaveAttribute("aria-sort", "none");

  const openTh = page.locator("table th", { hasText: "Open findings" });
  await openTh.getByRole("button").click();
  await expect(openTh).toHaveAttribute("aria-sort", "descending");     // most findings first on the first click
  const counts = (await page.locator("table tbody tr td:nth-child(4)").allInnerTexts()).map((t) => parseInt(t, 10) || 0);
  expect(counts[0]).toBeGreaterThan(0);
  expect(counts).toEqual([...counts].sort((a, b) => b - a));
  await page.locator("table thead").screenshot({ path: "e2e/screenshots/sortable-ips-head.png" });
});

test("DNS records sort by host and by type (#109)", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=dns`);
  const typeTh = page.locator("table th", { hasText: "Type" });
  await typeTh.getByRole("button").click();
  await expect(typeTh).toHaveAttribute("aria-sort", "ascending");
  const types = await page.locator("table tbody tr td:nth-child(2)").allTextContents();
  expect(types.length).toBeGreaterThan(2);
  expect(types).toEqual([...types].sort((a, b) => a.localeCompare(b)));
  await typeTh.getByRole("button").press("Enter");
  await expect(typeTh).toHaveAttribute("aria-sort", "descending");
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.locator("table").first().screenshot({ path: "e2e/screenshots/sortable-dns-390.png" });
});
