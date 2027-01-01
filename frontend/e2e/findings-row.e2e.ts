import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

// A row's hosts line shares a line with its title; long names must wrap under their own column, not print over the title (#585).
const HOSTS = {
  "two long names": "customer-portal-staging.example.com, single-sign-on-test.example.com · Web · ZAP",
  "one name with no break": `${"averylonghostlabel".repeat(6)}.example.com · Web · ZAP`,
};
for (const width of [690, 1440]) for (const [name, text] of Object.entries(HOSTS)) test(`a Findings row keeps ${name} off its title at ${width}px`, async ({ page }) => {
  await page.setViewportSize({ width, height: 900 });
  await page.goto(`/scans/${LATEST}?tab=findings&view=all`);
  const row = page.locator(".fissue-head").first();
  await row.locator(".fgroup-facts > .muted").evaluate((e, t) => { e.textContent = t; }, text);
  const title = (await row.locator(".fgroup-title").boundingBox())!;
  const hosts = (await row.locator(".fgroup-facts > .muted").boundingBox())!;
  const apart = hosts.x >= title.x + title.width || hosts.y >= title.y + title.height || hosts.y + hosts.height <= title.y;
  expect(apart, JSON.stringify({ title, hosts })).toBe(true);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});
