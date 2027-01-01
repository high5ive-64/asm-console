import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { card, LATEST, OLDEST } from "./helpers";

test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));   // a reply still being mocked must not outlive its test

// #517: a finding the scan could not check is neither fixed nor clean, and every list that got shorter says so.
// The seed's latest scan skipped the port check, so "SSH exposed" on staging is one.
const LINE = "1 earlier finding wasn't checked in this scan";
const list = (page: Page) => card(page, /^Not checked: neither fixed nor confirmed \(\d+\)$/);

/** The list's heading is on screen, below the section bar that stays at the top. */
async function headingShows(page: Page) {
  const heading = list(page).getByRole("heading");
  await expect(heading).toBeInViewport({ ratio: 1 });
  const bar = await page.locator("nav.sections").boundingBox();   // the Rail has no such bar
  if (bar) expect((await heading.boundingBox())!.y).toBeGreaterThanOrEqual(bar.y + bar.height);
}

/** Serve the changes with these not-checked findings instead. */
async function serve(page: Page, items: object[]) {
  await page.route("**/api/scans/*/changes*", async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    body.findings.not_checked = items;
    await route.fulfill({ response, json: body });
  });
}

test("Hygiene counts them on the coverage card, and the link opens the list with each reason", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "rail", color: "classic", rail: "hover", work: false })));   // where the briefing isn't on the same page
  await page.goto(`/scans/${LATEST}?sec=hygiene`);
  const cov = card(page, "What the scan saw, and what it couldn't");
  await expect(cov).toContainText(LINE);
  await cov.getByRole("button", { name: "See which, and why" }).click();
  await expect(page).toHaveURL(/tab=changes&show=not_checked/);
  await expect(page.getByRole("region", { name: "Findings not checked" })).toBeFocused();
  await headingShows(page);
  await expect(list(page).locator("li")).toHaveCount(1);
  await expect(list(page).locator("li")).toContainText("SSH exposed on port 22");
  await expect(list(page).locator("li")).toContainText("A stage it depends on didn't run or finish");
  await page.reload();                                                     // the link can be copied
  await expect(page.locator("#not-checked")).toBeFocused();
});

test("Findings says so above the list, and when the list is empty", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`/scans/${LATEST}?tab=findings`);
  const line = page.locator(".covgap", { hasText: LINE });
  await expect(line).toContainText("neither fixed nor confirmed");
  await expect(page.locator(".fgroup").first()).toBeVisible();
  expect((await line.boundingBox())!.y).toBeLessThan((await page.locator(".fgroup").first().boundingBox())!.y);
  await page.getByLabel("Search findings").fill("nothing is called this");
  await expect(page.getByText("No findings match these filters.")).toBeVisible();
  await expect(line).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await line.getByRole("button", { name: "See which, and why" }).click();
  await headingShows(page);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  const title = (await list(page).locator(".risk-title").boundingBox())!;   // the reason has room to be read on a phone
  expect(title.width).toBeGreaterThan(180);
  expect((await list(page).getByText("staging.acme.com").boundingBox())!.y).toBeGreaterThanOrEqual(title.y + title.height);
});

test("a scan with no findings at all still says what it didn't check", async ({ page }) => {
  await page.route(`**/api/scans/${LATEST}/findings`, async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...(await response.json()), findings: [], issues: [] } });
  });
  await page.goto(`/scans/${LATEST}?tab=findings`);
  await expect(page.locator(".fgroup")).toHaveCount(0);
  await expect(page.locator(".covgap", { hasText: LINE })).toBeVisible();
});

test("no line when everything was checked, or there is no earlier scan", async ({ page }) => {
  await serve(page, []);
  for (const tab of ["overview", "findings"]) {
    const answered = page.waitForResponse(/\/changes/);
    await page.goto(`/scans/${LATEST}?tab=${tab}`);
    await answered;
    await expect(tab === "overview" ? card(page, "What the scan saw, and what it couldn't") : page.locator(".fgroup").first()).toBeVisible();
    await expect(page.getByText(/wasn't checked in this scan|weren't checked in this scan/)).toHaveCount(0);
  }
  await page.unroute("**/api/scans/*/changes*");
  const answered = page.waitForResponse(/\/changes/);
  await page.goto(`/scans/${OLDEST}?tab=findings`);
  await answered;
  await expect(page.locator(".fgroup").first()).toBeVisible();
  await expect(page.getByText(/wasn't checked in this scan/)).toHaveCount(0);
});

test("a failed load says so on Findings instead of leaving the line out", async ({ page }) => {
  let fail = true;
  await page.route("**/api/scans/*/changes*", (route) => (fail ? route.fulfill({ status: 500, json: { error: "boom" } }) : route.fallback()));
  await page.goto(`/scans/${LATEST}?tab=findings`);
  const alert = page.getByRole("alert").filter({ hasText: "Couldn't load what this scan didn't check" });
  await expect(alert).toBeVisible();
  fail = false;
  await alert.getByRole("button", { name: "Try again" }).click();
  await expect(page.locator(".covgap", { hasText: LINE })).toBeVisible();
});

test("a title and host from a scanner are shown as text", async ({ page }) => {
  const evil = "<img src=x onerror=\"window.pwned=1\">";
  await serve(page, [0, 1].map(() => ({ area: "web", severity: "high", title: evil, host: evil, tool: "zap", reason: "no_answer", why: "Its host or port gave no usable answer, or wasn't asked" })));
  await page.goto(`/scans/${LATEST}?tab=changes&show=not_checked`);
  await expect(list(page).getByText(evil).first()).toBeVisible();
  await expect(list(page).getByText("gave no usable answer")).toHaveCount(2);
  await expect(list(page).locator("img")).toHaveCount(0);
  expect(await page.evaluate(() => (window as { pwned?: number }).pwned)).toBeUndefined();
});

for (const scheme of ["light", "dark"] as const) for (const color of ["classic", "amber", "emerald", "violet"]) {
  test(`axe: the line and the list, ${color} ${scheme}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await page.addInitScript(([c, s]) => {
      localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: c, rail: "hover", work: false }));
      localStorage.setItem("asm-theme", s);
    }, [color, scheme]);
    for (const [tab, sel] of [["overview", ".covgap"], ["findings", ".covgap"], ["changes&show=not_checked", "#not-checked"]]) {
      await page.goto(`/scans/${LATEST}?tab=${tab}`);
      await expect(page.locator(sel).first()).toBeVisible();
      if (sel === ".covgap") await expect(page.getByText(LINE).first()).toBeVisible();   // on the Original Overview it is in the briefing
      await page.locator(sel).first().evaluate((el) => el.querySelectorAll("[disabled]").forEach((b) => b.removeAttribute("disabled")));   // axe skips the contrast of disabled rows
      const { violations } = await new AxeBuilder({ page }).include(sel).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
      expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`)).toEqual([]);
    }
  });
}
