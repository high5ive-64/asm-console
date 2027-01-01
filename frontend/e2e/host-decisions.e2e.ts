import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST } from "./helpers";

// #241: the host-by-host list is a tab of Work again, named "Host decisions". Its address stays ?tab=triage.
// Read-only against the latest seeded scan.
const LAYOUTS = ["rail", "sidebar", "chapters", "original"];
const COLOURS = ["classic", "emerald", "violet", "amber"];
const WORK = ["Dashboard", "Findings", "Host decisions", "Changes"];

const look = (page: Page, layout: string, color = "amber") => page.addInitScript((p) => localStorage.setItem("asm-theme-prefs", p),
  JSON.stringify({ layout, color, rail: "hover", work: false }));
const bar = (page: Page) => page.locator(".subtabs");
const tab = (page: Page, name = "Host decisions") => bar(page).getByRole("tab", { name, exact: true });
const rows = (page: Page) => page.locator("table.triage tbody tr:not(.triage-detail-row)");
const isOpen = async (page: Page) => {
  await expect(tab(page)).toHaveAttribute("aria-selected", "true");
  await expect(bar(page).getByRole("tab", { selected: true })).toHaveCount(1);
  await expect(page.getByRole("group", { name: "Identification progress" })).toBeVisible();
};

for (const layout of LAYOUTS) {
  test(`${layout}: Work lists Host decisions, and it opens selected`, async ({ page }) => {
    await look(page, layout);
    await page.goto(`/scans/${LATEST}`);
    const work = layout === "original" ? page.locator("nav.sections").getByRole("button", { name: "Work", exact: true })
      : page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: "Work", exact: true });
    await work.click();
    await expect(bar(page).getByRole("tab")).toHaveText(WORK);
    await tab(page).click();
    await expect(page).toHaveURL(/[?&]tab=triage$/);
    await isOpen(page);
    await expect(work).toHaveClass(/\b(on|active)\b/);
    await expect(page.getByText("applies to all the host’s findings but doesn’t close any of them.")).toBeVisible();
  });

  test(`${layout}: a link to the tab shows it whole on a phone, and axe finds nothing serious`, async ({ page }) => {
    await look(page, layout);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(`/scans/${LATEST}?tab=triage`);
    await isOpen(page);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
    await expect(tab(page)).toBeInViewport({ ratio: 0.95 });   // the bar hides the last pixel of each tab's underline
    await page.waitForLoadState("networkidle");
    const wcag21 = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];   // as a11y.e2e.ts checks a page; the tab bar also meets 2.2
    for (const axe of [new AxeBuilder({ page }).withTags(wcag21), new AxeBuilder({ page }).include(".subtabs").withTags([...wcag21, "wcag22aa"])]) {
      const { violations } = await axe.analyze();
      expect(violations.filter((v) => v.impact === "serious" || v.impact === "critical").map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`)).toEqual([]);
    }
  });

  for (const colour of COLOURS) {
    test(`${layout} · ${colour}: the Work tabs fit on one line at 390 and 1000 px`, async ({ page }) => {
      await look(page, layout, colour);
      for (const width of [390, 1000]) {
        await page.setViewportSize({ width, height: 844 });
        await page.goto(`/scans/${LATEST}?tab=triage`);
        await isOpen(page);
        const m = await bar(page).evaluate((b) => ({ over: b.scrollWidth - b.clientWidth, tops: new Set([...b.children].map((c) => Math.round(c.getBoundingClientRect().top))).size,
          lines: Math.max(...[...b.children].map((c) => c.getBoundingClientRect().height)) }));
        expect(m.over, `${width}px`).toBeLessThanOrEqual(0);
        expect(m.tops, `${width}px`).toBe(1);
        expect(m.lines, `${width}px`).toBeLessThan(50);
      }
    });
  }
}

test("old links keep their filters, and Back and Forward move the selected tab", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=triage`);
  await isOpen(page);
  const all = await rows(page).count();
  for (const [query, control] of [
    ["stage=identify&hide_cmdb=true", page.getByRole("checkbox", { name: /^Hide hosts already in CMDB/ })],
    ["overdue=true", page.getByRole("button", { name: "Clear filter: Overdue" })],
    ["owner=none", page.getByRole("button", { name: "Clear filter: No owner" })],
    ["decision=investigating", page.locator(".toolbar .chip.on", { hasText: "Investigating" })],
    ["q=billing", page.getByLabel("Filter hosts")],
    ["ticket=closed", page.getByLabel("Ticket status")],
  ] as const) {
    await page.goto(`/scans/${LATEST}?tab=triage&${query}`);
    await isOpen(page);
    await expect(control, query).toBeVisible();
    expect(await rows(page).count(), query).toBeLessThan(all);
  }
  await tab(page, "Changes").click();
  await expect(tab(page, "Changes")).toHaveAttribute("aria-selected", "true");
  await page.goBack();
  await isOpen(page);
  await expect(page.getByLabel("Ticket status")).toHaveValue("closed");
  await page.goForward();
  await expect(tab(page, "Changes")).toHaveAttribute("aria-selected", "true");
});

test("links on other pages name the tab and open it", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=dashboard`);
  await page.locator('[data-kpi="noowner"]').click();
  await isOpen(page);
  await page.goto(`/scans/${LATEST}?tab=ai`);
  await page.getByRole("button", { name: "Open Host decisions" }).click();
  await isOpen(page);
  await page.goto(`/scans/${LATEST}?tab=risk`);
  await page.getByText("Hosts past their priority SLA", { exact: true }).evaluate((e) => { e.closest("details")?.setAttribute("open", ""); });
  await page.getByRole("button", { name: /overdue in Work → Host decisions/ }).click();
  await isOpen(page);
});

test("the arrow keys, Home and End move along the tabs, and Enter opens one", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=findings`);
  await tab(page, "Findings").focus();
  await page.keyboard.press("ArrowRight");
  await expect(tab(page)).toBeFocused();
  await page.keyboard.press("Enter");
  await isOpen(page);
  await expect(tab(page)).toBeFocused();
  await page.keyboard.press("ArrowRight");
  await expect(tab(page, "Changes")).toBeFocused();
  await page.keyboard.press("ArrowRight");          // past the end: back to the first
  await expect(tab(page, "Dashboard")).toBeFocused();
  await page.keyboard.press("ArrowLeft");
  await expect(tab(page, "Changes")).toBeFocused();
  await page.keyboard.press("Home");
  await expect(tab(page, "Dashboard")).toBeFocused();
  await page.keyboard.press("End");
  await expect(tab(page, "Changes")).toBeFocused();
  await isOpen(page);                               // moving alone opens nothing
  await page.goto(`/scans/${LATEST}?tab=triage`);
  await expect(page.getByRole("button", { name: "Suggest with AI" }).first()).toBeVisible();   // something after the bar to move to
  await tab(page).focus();
  await page.keyboard.press("Tab");                 // the bar is one Tab stop: the next press leaves it
  await expect(tab(page)).not.toBeFocused();
  await expect(page.locator(".subtabs :focus")).toHaveCount(0);
  await page.keyboard.press("Shift+Tab");
  await expect(tab(page)).toBeFocused();            // and coming back lands on the open tab
});
