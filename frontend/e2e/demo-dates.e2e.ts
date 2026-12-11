import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { readFileSync } from "node:fs";

const snap = JSON.parse(readFileSync(new URL("../src/demo_snapshot.json", import.meta.url), "utf8")) as { exported_at: string };

// #103: the Demo tab moves the snapshot's dates by the time since export, so whenever it's viewed the story is
// the one exported: vpn.acme.com's certificate is as many days from expiry as it was on the export day.
const vpnTls = async (page: Page, now: Date) => {
  await page.clock.setFixedTime(now);
  await page.goto("/demo");
  await page.locator("nav button.section", { hasText: "Inventory" }).click();
  const row = page.locator("table.assets tbody tr", { has: page.getByText("vpn.acme.com", { exact: true }) }).first();
  return (await row.locator(".chip", { hasText: /d left|expired/ }).innerText()).trim();
};

test("the demo's TLS days-left doesn't age with the viewer's clock (#103)", async ({ page }) => {
  const exported = new Date(snap.exported_at);
  const onExportDay = await vpnTls(page, exported);
  expect(onExportDay).toMatch(/^\d+ d left$/);
  const yearsLater = await vpnTls(page, new Date(exported.getTime() + 3 * 365 * 86_400_000));
  expect(yearsLater).toBe(onExportDay);
});
