import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST } from "./helpers";

// Every tab opens with a strip that sums it up (#600). Each part of it filters, or opens, exactly what it counts.
const strip = (page: Page, name: string) => page.getByRole("region", { name, exact: true });
const open = (page: Page, tab: string) => page.goto(`/scans/${LATEST}?${tab}`);
const part = async (page: Page, name: string, i = 0) => {
  const chip = strip(page, name).locator(".chips button").nth(i);
  await expect(chip).toBeVisible();
  return { chip, n: Number(await chip.locator(".chip-n").textContent()) };
};
const TABS: [string, string][] = [
  ["tab=assets", "Hosts by worst open finding"], ["tab=ips", "Addresses by provider"], ["tab=dns", "Records by type"], ["tab=findings", "Open findings by severity"],
  ["tab=triage", "Hosts by step"], ["tab=paths", "Attack paths by likelihood"], ["tab=ai", "What the AI has written"], ["tab=reports", "Open findings by severity"],
  ["sec=hygiene", "Sources this scan used"], ["tab=host&id=vpn.acme.com", "Open findings by severity"],
];

test("every tab opens with its strip, on a phone too", async ({ page }) => {
  for (const width of [1280, 390]) {
    await page.setViewportSize({ width, height: 844 });
    for (const [tab, name] of TABS) {
      await open(page, tab);
      await expect(strip(page, name), `${tab} at ${width}`).toBeVisible();
      await expect(strip(page, name).locator(".segbar-seg").first()).toBeVisible();
      expect(await page.evaluate(() => document.documentElement.scrollWidth), `${tab} at ${width}`).toBeLessThanOrEqual(width);
    }
  }
});

for (const [tab, name, rows] of [
  ["tab=assets", "Hosts by worst open finding", "table.assets tbody tr"], ["tab=ips", "Addresses by provider", "table tbody tr"], ["tab=dns", "Records by type", "table tbody tr"],
  ["tab=paths", "Attack paths by likelihood", ".paths > .fgroup"], ["tab=host&id=staging.acme.com", "Open findings by severity", ".reflist >> nth=0 >> .reflink"],
]) test(`${tab}: each part of the strip shows just what it counts, and a second click shows everything again`, async ({ page }) => {
  await open(page, tab);
  const chips = strip(page, name).locator(".chips button");
  await expect(chips.first()).toBeVisible();
  const before = await page.locator(rows).count();
  for (let i = 0; i < await chips.count(); i++) {
    const { chip, n } = await part(page, name, i);
    await chip.click();
    await expect(chip).toHaveAttribute("aria-pressed", "true");
    await expect(page.locator(rows)).toHaveCount(n);
    await chip.click();
    await expect(page.locator(rows)).toHaveCount(before);
  }
});

test("a click on the bar itself filters as the chip under it does", async ({ page }) => {
  await open(page, "tab=findings");
  await strip(page, "Open findings by severity").locator('.segbar-seg[title^="medium"]').click();
  await expect(page.locator(".toolbar .chip.sev-medium")).toHaveAttribute("aria-pressed", "true");
  await expect(page).toHaveURL(/severity=medium/);
  await open(page, "tab=triage");
  await strip(page, "Hosts by step").locator(".segbar-seg").first().click();
  await expect(page.locator(".stage-strip .chip.on")).not.toHaveText(/Any step/);
});

test("parts that lead elsewhere open what they name", async ({ page }) => {
  await open(page, "tab=reports");
  await strip(page, "Open findings by severity").getByRole("button", { name: /^high/ }).click();
  await expect(page).toHaveURL(/tab=findings.*severity=high/);
  await open(page, "tab=ai");
  await strip(page, "What the AI has written").getByRole("button", { name: /^Technical appendix/ }).click();
  await expect(page.locator("#ai-appendix")).toBeFocused();
  await strip(page, "What the AI has written").getByRole("button", { name: /^Triage hints/ }).click();
  await expect(strip(page, "Hosts by step")).toBeVisible();
  await open(page, "sec=hygiene");
  await strip(page, "Sources this scan used").getByRole("button", { name: /^answered/ }).click();
  await expect(page.locator("#ov-coverage")).toBeFocused();
  await page.goto("/");
  await strip(page, "Open findings by severity").getByRole("button", { name: /^medium/ }).click();
  await expect(page).toHaveURL(/tab=findings.*severity=medium/);
});

test("the files strip opens the folder it names", async ({ page }) => {
  await page.route("**/files?path=*", (r) => r.fulfill({ json: { entries: new URL(r.request().url()).searchParams.get("path") ? []
    : [{ name: "tls", path: "tls", dir: true, children: 3, size: null, modified: null }, { name: "zap", path: "zap", dir: true, children: 1, size: null, modified: null }] } }));
  await open(page, "tab=files");
  await expect(strip(page, "Files by folder")).toContainText("4 items in 2 folders");
  await strip(page, "Files by folder").getByRole("button", { name: /^tls/ }).click();
  await expect(page.locator(".crumbs")).toContainText("tls");
  await expect(strip(page, "Files by folder")).toHaveCount(0);
});

test("the Findings views have the strip too, and its bar filters the view", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "classic", rail: "hover", work: true })));
  await open(page, "tab=findings");
  const bar = strip(page, "Findings by severity");
  const n = Number(/^high: (\d+)$/.exec((await bar.locator('.segbar-seg[title^="high"]').getAttribute("title"))!)![1]);
  await bar.locator('.segbar-seg[title^="high"]').click();
  await expect(page.locator(".q-row")).toHaveCount(n);
});

test("the bar counts open findings, so a pick on it goes back to them", async ({ page }) => {
  await open(page, "tab=findings&status=resolved");
  await strip(page, "Open findings by severity").locator('.segbar-seg[title^="high"]').click();
  await expect(page.getByLabel("Status", { exact: true })).toHaveValue("open");
});

test("what couldn't be loaded isn't called unwritten, and a made-up filter hides nothing", async ({ page }) => {
  await page.route("**/acme000000000004/ai", (r) => r.fulfill({ status: 500, json: { error: "no" } }));
  await open(page, "tab=ai");
  await expect(page.getByRole("heading", { name: /AI-assisted summary/ })).toBeVisible();
  await expect(strip(page, "What the AI has written")).toHaveCount(0);
  await open(page, "tab=assets&worst=bogus");
  await expect(page.locator("table.assets tbody tr")).not.toHaveCount(0);
});

test("picking a shared platform shows its addresses, and the box that hides them agrees", async ({ page }) => {
  await open(page, "tab=ips");
  const box = page.getByLabel("Hide shared-platform IPs");
  await expect(box).toBeChecked();
  await strip(page, "Addresses by provider").getByRole("button", { name: /^Shared platform/ }).click();
  await expect(box).not.toBeChecked();
  await box.check();
  await expect(strip(page, "Addresses by provider").getByRole("button", { name: /^Shared platform/ })).toHaveAttribute("aria-pressed", "false");
});
