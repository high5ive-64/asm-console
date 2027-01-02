import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST, OLDEST } from "./helpers";

// Everything that shows a thing from the scan opens that thing (#602): a row, a list item, a tile, a chip or a mark on a chart.
const PAGES = ["sec=posture", "sec=exposure", "sec=threats", "sec=change", "sec=hygiene", "tab=assets", "tab=host&id=staging.acme.com", "tab=ips", "tab=dns", "tab=risk", "tab=paths",
  "tab=dashboard", "tab=files", "tab=findings", "tab=findings&view=plan", "tab=findings&view=not_checked", "tab=triage", "tab=reports", "tab=ai"];

/** Text that names nothing to open. Keep it short: a new row belongs in the app's links, not here. */
const PLAIN = [
  /^Overall status moved|^No material change/,                            // the rating is the page's own heading
  /^First seen /,                                                         // a date
  /^(Hosting: |Certificate issued by )/,                                  // the page says the rest beside it
  /^(Unconfirmed product seen|Probable version fingerprinted|Confirmed version in the affected range)/,                                   // the steps of the confidence scale, on a finding already open
  /^Last scan: |^\d+ of \d+ sources ran|^\d+ checks? didn't run: |^\d+ earlier finding.* checked in this scan|^A clear rule means/,      // "How far to trust it": sentences
  /^(Severity|Exploitability|Exposure|Age): |^Asset criticality multiplies/,   // how the score is made up
];
/** "What this page can't tell you" lists what there is no data for. */
const NOT_DATA = "What this page can't tell you";

const dead = (page: Page, notData: string) => page.evaluate((notData) => {
  const LIVE = "a[href], button, input, select, textarea, summary, label";
  const out: string[] = [];
  if (!document.querySelector("main button") || /couldn't be loaded|Something went wrong/.test(document.querySelector("main")!.textContent!)) out.push("THE PAGE DIDN'T LOAD");
  for (const e of document.querySelectorAll<HTMLElement>("main tbody tr, main li, main .chip, main [class*=tile], main [class*=kpi], main .stackbar-col")) {
    if (!e.checkVisibility() || e.closest(LIVE) || e.querySelector(LIVE) || !e.innerText.trim()) continue;
    if (e.matches(".chip") && e.closest("tr, li")?.querySelector(LIVE)) continue;      // a label on a row that opens
    if (e.closest("section, .card")?.querySelector("h2, h3")?.textContent?.includes(notData)) continue;
    out.push(e.innerText.replace(/\s+/g, " ").trim().slice(0, 120));
  }
  return out;
}, notData);

for (const work of [true, false]) test(`every row, list item, tile and chip opens something, with the ${work ? "new" : "old"} Work screens`, async ({ page }) => {
  test.setTimeout(120_000);
  await page.addInitScript((w) => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: w ? "rail" : "original", color: "amber", rail: "hover", work: w })), work);
  for (const p of PAGES) {
    await page.goto(`/scans/${LATEST}?${p}`);
    await page.waitForLoadState("networkidle");
    await page.evaluate(() => document.querySelectorAll("details").forEach((d) => { d.open = true; }));
    expect.soft((await dead(page, NOT_DATA)).filter((x) => !PLAIN.some((r) => r.test(x))), p).toEqual([]);
  }
});

const at = (page: Page, q: string) => page.goto(`/scans/${LATEST}?${q}`);

test("Change: a summary line opens its list, and a measure opens what it counts", async ({ page }) => {
  await at(page, "tab=changes");
  await page.locator(".headline").getByRole("button", { name: /new findings/ }).click();
  await expect(page.locator("#chg-new")).toBeFocused();
  await page.locator(".headline").getByRole("button", { name: /wasn't checked/ }).click();
  await expect(page.locator("#not-checked")).toBeFocused();
  await page.getByRole("button", { name: "medium findings", exact: true }).click();
  await expect(page).toHaveURL(/tab=findings.*severity=medium/);
});

test("Risk: a scan on the trend opens that scan's findings, by the chart or the table", async ({ page }) => {
  await at(page, "tab=risk");
  await page.locator(".rt-trend-pt").first().locator("circle").click();
  await expect(page).toHaveURL(new RegExp(`/scans/${OLDEST}\\?tab=findings`));
  await at(page, "tab=risk");
  await page.locator(".rt-trend-table tbody").getByRole("button").first().click();
  await expect(page).toHaveURL(new RegExp(`/scans/${OLDEST}\\?tab=findings`));
});

test("a finding that wasn't checked opens in the scan that has it, and the list stays as it is", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "classic", rail: "hover", work: true })));
  await at(page, "tab=findings&view=not_checked");
  const opened = page.waitForEvent("popup");
  await page.getByRole("link", { name: /^Open “SSH exposed on port 22.*in the earlier scan/ }).click();
  const old = await opened;
  await expect(old).toHaveURL(/\/scans\/(?!acme000000000004)\w+\?tab=finding&id=\d+/);
  await expect(old.locator("main")).toContainText("SSH exposed on port 22");
  await expect(page).toHaveURL(/view=not_checked/);
});

test("the scan on screen opens its own findings from the trend, all of them", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "classic", rail: "hover", work: true })));
  await at(page, "tab=risk");
  await page.locator(".rt-trend-pt").last().locator("circle").click();
  await expect(page).toHaveURL(/tab=findings&view=all/);
  await expect(page.getByRole("region", { name: "Open findings by severity" })).toContainText("26 open findings");
  await at(page, "tab=changes");
  await page.locator("button.stackbar-x").last().click();
  await expect(page.getByRole("region", { name: "Open findings by severity" })).toContainText("26 open findings");
});

test("a host's attack path, overdue hosts, a report section and a missing source open what they name", async ({ page }) => {
  await at(page, "tab=host&id=staging.acme.com");
  await page.getByRole("button", { name: /^On the attack path: Direct-to-origin/ }).click();
  await expect(page.getByRole("dialog", { name: "Detail" })).toContainText("Direct-to-origin");
  await at(page, "tab=triage");
  const late = page.locator(".stage-overdue"), n = Number.parseInt((await late.textContent())!);
  await late.click();
  await expect(late).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator("table.triage > tbody > tr:not(.triage-detail-row)")).toHaveCount(n);
  await at(page, "tab=reports");
  await page.getByRole("button", { name: /^Attack paths:/ }).click();
  await expect(page).toHaveURL(/tab=paths/);
  await at(page, "tab=overview");      // the whole Overview on one page: the link must move, not only change the address
  await page.getByRole("list", { name: "Not collected" }).getByRole("button", { name: /cloud storage/ }).click();
  await expect(page.locator("#exposure-types")).toBeFocused();
  await at(page, "sec=hygiene");
  await page.getByRole("list", { name: "Not collected" }).getByRole("button", { name: /no key/ }).click();
  await expect(page).toHaveURL(/\/settings/);
});

test("a host's DNS line and address open the records and the address, from its page and from its drawer", async ({ page }) => {
  await at(page, "tab=host&id=staging.acme.com");
  await page.getByRole("button", { name: /^DNS: A 203/ }).click();
  await expect(page).toHaveURL(/tab=dns/);
  await expect(page.locator("table tbody tr").first()).toContainText("staging.acme.com");
  await at(page, "sec=exposure");
  await page.locator(".smap-node", { hasText: "staging.acme.com" }).first().click();
  const detail = page.getByRole("dialog", { name: "Detail" });
  await detail.getByRole("button", { name: "203.0.113.70", exact: true }).click();
  await expect(page).toHaveURL(/tab=ips/);
  await expect(detail).toHaveCount(0);
  await expect(page.locator("table tbody tr")).toHaveCount(1);
});

test("a missing source in the rating's notes leads to its reason", async ({ page }) => {
  await at(page, "tab=risk");
  await page.locator("summary", { hasText: "Why this verdict" }).click();
  await page.locator(".rating-trust").getByRole("button", { name: /cloud storage/ }).click();
  await expect(page.locator("#exposure-types")).toBeFocused();
});
