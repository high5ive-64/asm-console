import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Locator, Page } from "@playwright/test";
import { LATEST } from "./helpers";

test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));   // a reply still being mocked must not outlive its test

// #518: the page frame. Labels under the rail's icons, one row for the scan header with its age, Delete in a menu, and a
// phone menu that leaves the first screen to the tab. Checked in every layout and colour, since each has its own shell.
const LAYOUTS = ["rail", "sidebar", "chapters", "original"];
const COLOURS = ["classic", "emerald", "violet", "amber"];
const LOOKS = LAYOUTS.flatMap((layout) => COLOURS.map((colour) => ({ layout, colour })));
const TABS = ["overview", "assets", "ips", "dns", "risk", "paths", "dashboard", "findings", "changes", "triage", "ai", "reports", "files"];
const PHONE = { width: 390, height: 844 };

const look = (page: Page, layout: string, color: string, mode?: "light" | "dark") => page.addInitScript(([p, m]) => {
  localStorage.setItem("asm-theme-prefs", p!);
  if (m) localStorage.setItem("asm-theme", m);
}, [JSON.stringify({ layout, color, rail: "hover", work: false }), mode]);
const open = async (page: Page, tab = "findings") => {
  await page.goto(`/scans/${LATEST}?tab=${tab}`);
  await expect(page.locator(".results-header")).toBeVisible();
};
const menu = (page: Page) => page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: "Menu", exact: true });
const more = (page: Page) => page.getByRole("button", { name: "More actions" });
const fits = async (page: Page, what: string) => expect(await page.evaluate(() => document.documentElement.scrollWidth), what).toBeLessThanOrEqual(PHONE.width);
/** Where the tab's own content starts: below the last of the header, the section switcher and the sub-tabs. */
const contentTop = (page: Page) => page.evaluate(() => Math.max(...[".results-header", ".main .sections", ".main .subtabs"]
  .map((s) => document.querySelector(s)?.getBoundingClientRect().bottom ?? 0)));
const smallTargets = (box: Locator) => box.locator("a, button").evaluateAll((els) => els.filter((e) => {
  const r = e.getBoundingClientRect();
  return r.width > 0 && (r.width < 24 || r.height < 24);
}).map((e) => `${e.textContent || e.getAttribute("aria-label")} ${e.getBoundingClientRect().width}x${e.getBoundingClientRect().height}`));

test.describe("on a phone", () => {
  test.use({ viewport: PHONE });

  for (const { layout, colour } of LOOKS) {
    test(`${layout} · ${colour}: the tab starts in the top half of the first screen, and nothing scrolls sideways`, async ({ page }) => {
      await look(page, layout, colour);
      await open(page);
      expect(await contentTop(page)).toBeLessThan(PHONE.height / 2);
      await fits(page, "closed");
      await menu(page).click();
      await fits(page, "menu open");
      expect(await smallTargets(page.getByRole("navigation", { name: "Main" }))).toEqual([]);
      await menu(page).click();
      await more(page).click();
      const panel = page.locator(".more-panel");
      await panel.getByRole("button", { name: /^Schedule/ }).click();
      await expect(panel.getByRole("button", { name: "Every 7 days" })).toBeVisible();
      await panel.getByRole("button", { name: "Delete scan" }).click();
      await fits(page, "actions open");
      expect(await smallTargets(page.locator(".results-header"))).toEqual([]);
      const b = (await panel.boundingBox())!;
      expect(b.x).toBeGreaterThanOrEqual(0);
      expect(b.x + b.width).toBeLessThanOrEqual(PHONE.width);
    });
  }

  test("every tab starts on the first screen", async ({ page }) => {
    await look(page, "rail", "amber");
    for (const tab of TABS) {
      await open(page, tab);
      expect(await contentTop(page), tab).toBeLessThan(PHONE.height / 2);
    }
  });

  for (const layout of ["rail", "original"]) {
    test(`${layout}: the menu works from the keyboard, and Escape closes it and returns focus`, async ({ page }) => {
      await look(page, layout, "amber");
      await open(page);
      const nav = page.getByRole("navigation", { name: "Main" });
      const settings = nav.getByRole("link", { name: "Settings", exact: true });
      await expect(menu(page)).toHaveAttribute("aria-expanded", "false");
      await expect(settings).toBeHidden();
      await menu(page).focus();
      await page.keyboard.press("Enter");
      await expect(menu(page)).toHaveAttribute("aria-expanded", "true");
      await expect(settings).toBeVisible();
      await page.keyboard.press("Tab");
      expect(await nav.evaluate((n) => n.contains(document.activeElement))).toBe(true);
      await page.keyboard.press("Escape");
      await expect(settings).toBeHidden();
      await expect(menu(page)).toBeFocused();
      await page.keyboard.press("Space");
      await settings.focus();
      await page.keyboard.press("Enter");
      await expect(page).toHaveURL(/\/settings/);
      await expect(menu(page)).toHaveAttribute("aria-expanded", "false");   // choosing a page closes it
      await expect(menu(page)).toBeFocused();
    });
  }

  test("Escape closes only what is on top: the search box, then the theme controls, then the menu", async ({ page }) => {
    await look(page, "rail", "amber");
    await open(page);
    await menu(page).click();
    await page.keyboard.press("ControlOrMeta+k");
    await expect(page.getByRole("dialog", { name: "Command palette" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog", { name: "Command palette" })).toHaveCount(0);
    await expect(menu(page)).toHaveAttribute("aria-expanded", "true");
    const theme = page.getByRole("button", { name: "Theme", exact: true });
    await theme.click();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog", { name: "Theme" })).toHaveCount(0);
    await expect(theme).toBeFocused();
    await expect(menu(page)).toHaveAttribute("aria-expanded", "true");
    await page.keyboard.press("Escape");
    await expect(menu(page)).toHaveAttribute("aria-expanded", "false");
  });

  test("a section chosen from the menu closes it and is brought into view", async ({ page }) => {
    await look(page, "chapters", "amber");
    await page.emulateMedia({ reducedMotion: "reduce" });
    await open(page, "overview");
    await expect(page.locator("#sec-hygiene")).toBeAttached();
    await page.waitForLoadState("networkidle");
    await menu(page).click();
    await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: /Hygiene/ }).click();
    await expect(menu(page)).toHaveAttribute("aria-expanded", "false");
    await expect.poll(() => page.locator("#sec-hygiene").evaluate((e) => Math.abs(e.getBoundingClientRect().top))).toBeLessThan(60);
  });

  test("Export report is in the actions menu and opens Reports", async ({ page }) => {
    await look(page, "rail", "amber");
    await open(page);
    await expect(page.getByRole("button", { name: "Export report" })).toHaveCount(0);
    await more(page).click();
    await page.getByRole("button", { name: "Export report" }).click();
    await expect(page).toHaveURL(/tab=reports/);
    await expect(more(page)).toHaveAttribute("aria-expanded", "false");
  });
});

for (const colour of COLOURS) {
  test(`${colour}: the closed rail names every icon, in text of 11 px or more that fits`, async ({ page }) => {
    await look(page, "rail", colour);
    await open(page);
    await page.mouse.move(900, 500);   // off the rail, so it is closed
    await expect.poll(async () => (await page.locator(".rail").boundingBox())!.width).toBe(84);
    const labels = await page.locator(".rail-link").evaluateAll((els) => els.map((e) => {
      const n = e.querySelector<HTMLElement>(".rail-name")!, i = e.querySelector(".rail-ico")!.getBoundingClientRect(), r = n.getBoundingClientRect();
      return { name: n.textContent, size: parseFloat(getComputedStyle(n).fontSize), shown: r.width > 0, below: r.top >= i.bottom - 1, fits: n.scrollWidth <= n.clientWidth + 1 && r.right <= 84 };
    }));
    expect(labels.length).toBe(13);
    for (const l of labels) expect(l, l.name!).toMatchObject({ shown: true, below: true, fits: true });
    for (const l of labels) expect(l.size, l.name!).toBeGreaterThanOrEqual(11);
  });
}

for (const { layout, colour } of LOOKS) {
  test(`${layout} · ${colour}: the scan header is one row`, async ({ page }) => {
    await look(page, layout, colour);
    await open(page);
    const h = page.locator(".results-header");
    const parts = [h.getByRole("heading", { name: "acme.com" }).locator(".."), h.getByLabel("Search this scan"), h.getByRole("button", { name: "Export report" }),
      h.getByRole("button", { name: /^Schedule/ }), more(page)];
    const mids = await Promise.all(parts.map(async (p) => { const b = (await p.boundingBox())!; return b.y + b.height / 2; }));
    expect(Math.max(...mids) - Math.min(...mids)).toBeLessThan(12);
    await expect(page.locator(".page-head")).toHaveCount(0);
  });
}

test("the header says when the scan ran and how old it is", async ({ page }) => {
  const { scans } = await (await page.request.get("/api/scans")).json() as { scans: { id: string; started_at: string }[] };
  const done = new Date(scans.find((s) => s.id === LATEST)!.started_at);
  // one stage was run again weeks later: most of the evidence is still as old as the scan's start
  await page.route(`**/api/scans/${LATEST}/candidates`, async (r) => {
    const response = await r.fetch(), body = await response.json();
    await r.fulfill({ response, json: { ...body, scan: { ...body.scan, finished_at: "2026-12-31T12:00:00+00:00" } } });
  });
  const h = page.locator(".results-header");
  for (const [days, text] of [[0, "today"], [1, "yesterday"], [27, "27 days ago"]] as const) {
    await page.clock.setFixedTime(new Date(done.getFullYear(), done.getMonth(), done.getDate() + days, 23, 59));
    await open(page);
    await expect(h.locator(".scan-meta")).toContainText("Scanned Dec 4, 2026");
    await expect(h.locator(".scan-age")).toHaveText(text);
  }
});

test("Delete is in the actions menu, and closing the menu calls off the first click", async ({ page }) => {
  const deletes: string[] = [];
  await page.route(`**/api/scans/${LATEST}`, (r) => r.request().method() === "DELETE" ? (deletes.push("x"), r.fulfill({ json: { ok: true } })) : r.fallback());
  await open(page);
  const armed = page.getByRole("button", { name: "Click again: delete acme.com and its run folder" });
  const del = page.getByRole("button", { name: "Delete scan", exact: true });
  await expect(del).toHaveCount(0);
  await more(page).dblclick();                       // a double click opens and closes: it never reaches Delete
  await expect(del).toHaveCount(0);
  await more(page).focus();
  await page.keyboard.press("Enter");
  await expect(more(page)).toHaveAttribute("aria-expanded", "true");
  await page.keyboard.press("Tab");
  await expect(del).toBeFocused();                   // reached by keyboard, right after its button
  await page.keyboard.press("Enter");
  await expect(armed).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(armed).toHaveCount(0);
  await expect(more(page)).toBeFocused();
  await more(page).click();
  await expect(del).toBeVisible();                   // not still armed
  await del.click();
  await expect(armed).toBeVisible();
  await page.getByLabel("Search this scan").click();  // a click elsewhere closes it too
  await expect(more(page)).toHaveAttribute("aria-expanded", "false");
  await more(page).click();
  await del.click();
  await expect(armed).toBeFocused();
  await page.keyboard.press("Tab");                  // so does tabbing on
  await expect(more(page)).toHaveAttribute("aria-expanded", "false");
  await more(page).click();
  await expect(del).toBeVisible();
  expect(deletes).toEqual([]);
});

test("Scan setup opens the steps and says whether it is open", async ({ page }) => {
  await open(page);
  const setup = page.getByRole("button", { name: /Scan setup/ });
  await expect(setup).toHaveAttribute("aria-expanded", "false");
  await setup.click();
  await expect(setup).toHaveAttribute("aria-expanded", "true");
  await expect(page.locator("button.step-btn", { hasText: "Scope" })).toBeVisible();
  await page.locator("button.step-btn", { hasText: "Scope" }).click();   // an earlier step has the same title and menu
  await expect(page.locator(".page-head .scan-age")).toBeVisible();
  await more(page).click();
  await expect(page.getByRole("button", { name: "Delete scan" })).toBeVisible();
});

for (const [layout, colour, mode] of [["rail", "amber", "dark"], ["rail", "classic", "light"], ["sidebar", "violet", "light"], ["chapters", "emerald", "dark"],
  ["original", "violet", "dark"], ["original", "amber", "light"], ["original", "emerald", "light"], ["original", "classic", "dark"]] as const) {
  test(`axe: the open menus, ${layout} · ${colour} · ${mode}`, async ({ page }) => {
    const check = async (what: string) => {
      const { violations } = await new AxeBuilder({ page }).include("nav[aria-label=Main]").include(".results-header").withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
      expect(violations.filter((v) => v.impact === "serious" || v.impact === "critical").map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`), what).toEqual([]);
    };
    await look(page, layout, colour, mode);
    await open(page);
    await page.waitForLoadState("networkidle");
    await check("desktop, closed");
    await more(page).click();
    await page.getByRole("button", { name: "Delete scan" }).click();
    await check("desktop, delete armed");
    await page.setViewportSize(PHONE);
    await open(page);
    await more(page).click();
    await page.locator(".more-panel").getByRole("button", { name: /^Schedule/ }).click();
    await check("phone, actions open");
    await page.keyboard.press("Escape");
    await menu(page).click();
    await check("phone, menu open");
  });
}
