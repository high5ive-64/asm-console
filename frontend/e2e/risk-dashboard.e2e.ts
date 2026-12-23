import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

// #218: the Security posture card opens the Risk dashboard, which explains the rating. Redesign: numbers and charts first, explainers below.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "rail", color: "amber", rail: "pinned" })));
  await page.goto(`/scans/${LATEST}`);
});

test("the posture card opens the Risk dashboard, not a slide-out, and Risk is highlighted", async ({ page }) => {
  const card = page.locator(".kpibig", { hasText: "Security posture" });
  await card.focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/tab=risk/);
  await expect(page.getByRole("dialog", { name: "Detail" })).toHaveCount(0);
  await expect(page.getByTestId("risk-dashboard")).toBeVisible();
  await expect(page.getByRole("tab", { name: "Dashboard", selected: true })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: /^Risk/ })).toHaveAttribute("aria-current", "true");
});

test("the dashboard answers: why the rating, where the score comes from, attack paths, crown jewels, SLA, regressions", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  const d = page.getByTestId("risk-dashboard");
  await expect(d.getByRole("heading", { name: /^Red rules · \d+ of \d+ fired$/ })).toBeVisible();
  await expect(d.getByRole("heading", { name: "Highest scores" })).toBeVisible();
  await expect(d.getByRole("heading", { name: "Is there a clear attack path?" })).toBeVisible();
  await expect(d.getByText(/attack paths?, \d+ agent-related|No attack path found/)).toBeVisible();
  await expect(d.getByText("Not collected.")).toBeVisible();   // the sensitive-data note
  await expect(d.getByText("oldest, days")).toBeVisible();
  await expect(d.getByRole("heading", { name: "Regressions" })).toBeVisible();
});

test("a number on the dashboard opens where it comes from", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  // named, not the page's first list: until the services card loads, that one is hidden in a closed explainer (#286)
  await page.getByTestId("risk-dashboard").locator(".dsec", { hasText: "Highest scores" }).locator("button.reflink").first().click();
  await expect(page.getByRole("dialog", { name: "Detail" })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByTestId("risk-dashboard").getByRole("button", { name: "All attack paths →" }).click();
  await expect(page).toHaveURL(/tab=paths/);
});

test("Risk opens on the Dashboard, with Attack paths beside it", async ({ page }) => {
  await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: /^Risk/ }).click();
  await expect(page.getByRole("tab", { name: "Dashboard", selected: true })).toBeVisible();
  await expect(page.getByRole("tab")).toHaveText(["Dashboard", "Attack paths"]);
});

test("the top answers at a glance: verdict, the four numbers, trend, observed vs theoretical and the services", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  const d = page.getByTestId("risk-dashboard");
  const hero = d.getByTestId("rd-hero");
  await expect(hero.getByRole("button", { name: /^Rating: (At risk|Needs attention|Looks clear)/ })).toBeVisible();
  for (const id of ["critical", "high", "new", "sla"]) await expect(hero.locator(`[data-big="${id}"]`)).toBeVisible();
  await expect(d.getByRole("heading", { name: "Open findings over time" })).toBeVisible();
  await expect(d.getByRole("heading", { name: "Observed vs theoretical" })).toBeVisible();
  await expect(d.getByRole("heading", { name: "What the internet can see" })).toBeVisible();
  // numbers and charts come before the explainers
  const top = await hero.boundingBox(), why = await d.locator("#rd-why").boundingBox();
  expect(top!.y).toBeLessThan(why!.y);
});

test("the trend's table and the tiles say how findings were fixed (#402)", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  const d = page.getByTestId("risk-dashboard");
  const last = d.locator(".rt-trend-table tbody tr").last().locator("td");
  await expect(last).toHaveCount(6);
  await expect(last.nth(3)).toHaveText("2");      // the seeded closed ticket on api.acme.com resolved both nginx findings
  await expect(d.locator('[data-big="new"]')).toContainText("2 resolved: 2 with a ticket");
  await expect(d.locator('[data-big="sla"]')).toContainText(/\d+ with an open ticket|none past the SLA/);
});

test("a number reveals its explainer; severity is never colour alone", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  const d = page.getByTestId("risk-dashboard");
  await d.getByTestId("rd-hero").locator('[data-big="sla"]').click();
  await expect(d.locator("#rd-sla")).toHaveAttribute("open", "");
  await expect(d.getByTestId("rd-hero").locator('[data-big="critical"]')).toContainText("Critical");   // the word, not just the red
});

test("See all attack paths opens the Surface map on Exposure, in its Attack paths view", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  const all = page.getByTestId("risk-dashboard").getByRole("button", { name: /^See all \d+ attack paths? →$/ });
  await expect(all).toBeVisible();   // the seeded acme.com scan models several attack paths
  await all.click();
  await expect(page).toHaveURL(/map=paths/);
  const cards = page.getByTestId("attack-path-cards");
  await expect(cards).toBeVisible();
  await expect(page.getByRole("button", { name: /^Attack paths/, pressed: undefined }).first()).toBeVisible();
  await cards.locator(".pc-card").first().locator(".pc-node").nth(1).click();   // a step opens the path in the drawer
  await expect(page.getByRole("dialog", { name: "Detail" })).toBeVisible();
});

test("the Surface map has an Attack paths view next to Treemap and Attack graph", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?sec=exposure`);   // the map lives in the Exposure section
  const tabs = page.locator(".smap-tabs");
  await expect(tabs.getByRole("button")).toHaveText([/Treemap/, /Attack graph/, /Attack paths/]);
  await tabs.getByRole("button", { name: /Attack paths/ }).click();
  await expect(page.getByTestId("attack-path-cards")).toBeVisible();
});
