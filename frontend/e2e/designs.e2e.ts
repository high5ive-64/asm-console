import { expect, test, type Page } from "@playwright/test";
import { contrast, parseColor } from "../src/themeFormat";
import { LATEST } from "./helpers";

// #177 / #181: layout × colour. The default is the Amber rail; Original is each colour's own shell from #177. The suite's saved
// session is pinned to Classic + Original (auth.setup), so these tests clear or set the saved look themselves.
const html = (page: Page) => page.locator("html");
const prefs = (layout: string, color: string, rail = "hover") => JSON.stringify({ layout, color, rail });
const saved = (page: Page, v: string) => page.addInitScript((j) => localStorage.setItem("asm-theme-prefs", j), v);
const fresh = async (page: Page) => {
  await page.addInitScript(() => { if (!sessionStorage.getItem("seen")) { sessionStorage.setItem("seen", "1"); localStorage.clear(); } });
  await page.goto("/");
};
const theme = (page: Page) => page.getByRole("button", { name: "Theme", exact: true });

test("with nothing saved the app is the Amber rail (#181)", async ({ page }) => {
  await fresh(page);
  await expect(html(page)).toHaveAttribute("data-layout", "rail");
  await expect(html(page)).toHaveAttribute("data-design", "amber");
  await expect(html(page)).toHaveAttribute("data-rail", "hover");
  await expect(page.locator("nav.rail")).toBeVisible();
});

test("an old #177 design choice keeps its colour and opens the Rail (#184)", async ({ page }) => {
  await page.addInitScript(() => { localStorage.removeItem("asm-theme-prefs"); localStorage.setItem("asm-design", "violet"); });
  await page.goto("/");
  await expect(html(page)).toHaveAttribute("data-design", "violet");
  await expect(html(page)).toHaveAttribute("data-layout", "rail");
  await expect(page.locator("nav.rail")).toBeVisible();
});

test("the tab icon follows the colour (#184)", async ({ page }) => {
  await saved(page, prefs("rail", "emerald"));
  await page.goto("/");
  const icon = () => page.locator('link[rel="icon"]').getAttribute("href");
  expect(decodeURIComponent((await icon()) ?? "")).toContain("#4ade80");
  await page.getByRole("button", { name: "Theme", exact: true }).click();
  await page.getByRole("dialog", { name: "Theme" }).getByRole("radio", { name: "Amber" }).click();
  expect(decodeURIComponent((await icon()) ?? "")).toContain("#ff9f43");
});

test("the logo sits in an inset pill that shrinks to the symbol when the rail is collapsed (#184)", async ({ page }) => {
  await saved(page, prefs("rail", "amber"));
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/");
  const brand = page.locator(".rail-brand");
  expect(await brand.evaluate((e) => getComputedStyle(e).boxShadow)).toContain("inset");
  await page.mouse.move(900, 400);   // off the rail, so it is collapsed
  await expect(page.locator(".rail-brand .brand-name")).toBeHidden();
  expect((await brand.boundingBox())!.width).toBeLessThan(60);
  await brand.hover();
  await expect(page.locator(".rail-brand .brand-name")).toBeVisible();
});

test("an unknown saved layout or colour falls back one field at a time (#181)", async ({ page }) => {
  await saved(page, prefs("neon", "emerald"));
  await page.goto("/");
  await expect(html(page)).toHaveAttribute("data-layout", "rail");
  await expect(html(page)).toHaveAttribute("data-design", "emerald");
});

test("the quick theme controls change colour and sidebar behaviour, and are remembered (#181)", async ({ page }) => {
  await fresh(page);
  await theme(page).click();
  const pop = page.getByRole("dialog", { name: "Theme" });
  await pop.getByRole("radio", { name: "Violet" }).click();
  await expect(html(page)).toHaveAttribute("data-design", "violet");
  await pop.getByRole("radio", { name: "Expanded" }).click();
  await expect(html(page)).toHaveAttribute("data-rail", "pinned");
  await page.reload();
  await expect(html(page)).toHaveAttribute("data-design", "violet");
  await expect(html(page)).toHaveAttribute("data-rail", "pinned");
  await theme(page).click();
  await expect(page.getByRole("dialog", { name: "Theme" }).getByRole("radio", { name: "Violet" })).toBeChecked();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "Theme" })).toHaveCount(0);
  await expect(theme(page)).toBeFocused();
});

test("Classic in a new layout keeps its light / dark / auto choice (#181)", async ({ page }) => {
  await saved(page, prefs("sidebar", "classic"));
  await page.goto("/");
  await theme(page).click();
  await page.getByRole("dialog", { name: "Theme" }).getByRole("radio", { name: "Light" }).click();
  await expect(html(page)).toHaveAttribute("data-theme", "light");
  await theme(page).click();   // closes
  await theme(page).click();
  await expect(page.getByRole("dialog", { name: "Theme" }).getByRole("radio", { name: "Light" })).toBeChecked();
});

test("More theme settings opens Settings → Appearance, where layout and colour can be changed (#181)", async ({ page }) => {
  await fresh(page);
  await theme(page).click();
  await page.getByRole("button", { name: /More theme settings/ }).click();
  await expect(page).toHaveURL(/\/settings\/appearance$/);
  await expect(page.getByRole("tab", { name: "Appearance" })).toHaveAttribute("aria-selected", "true");
  await page.getByRole("radio", { name: /^Chapters/ }).click();
  await expect(html(page)).toHaveAttribute("data-layout", "chapters");
  await page.getByRole("radio", { name: "Emerald" }).click();
  await expect(html(page)).toHaveAttribute("data-design", "emerald");
  await expect(page.getByRole("radio", { name: "Slide out on hover" })).toBeDisabled();   // only the Rail has it
  await page.getByRole("radio", { name: /^Rail/ }).click();
  await expect(page.getByRole("radio", { name: "Always expanded" })).toBeEnabled();
  await page.getByRole("radio", { name: /^Original/ }).click();
  await expect(html(page)).not.toHaveAttribute("data-layout", /.+/);
  await expect(page.locator("nav.sidebar")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Install a theme" })).toBeVisible();   // #182 replaced the placeholder
  await expect(page.getByText("Marketplace · coming soon")).toBeVisible();
});

test("the Settings tabs still work, and Appearance is reachable by its tab (#181)", async ({ page }) => {
  await saved(page, prefs("rail", "amber"));
  await page.goto("/settings");
  await page.getByRole("tab", { name: "Appearance" }).click();
  await expect(page.getByRole("heading", { name: "Layout" })).toBeVisible();
  await page.getByRole("tab", { name: "Defaults" }).click();
  await expect(page.getByRole("heading", { name: "Layout" })).toHaveCount(0);
});

test("the Scans button shows the open scan and opens every scan plus New scan (#181)", async ({ page }) => {
  await saved(page, prefs("sidebar", "amber"));
  await page.goto(`/scans/${LATEST}`);
  const scans = page.getByRole("link", { name: /acme\.com/ }).filter({ hasText: "all scans" });
  await expect(scans).toBeVisible();
  await scans.click();
  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByRole("heading", { name: "Scans" })).toBeVisible();
  await expect(page.getByRole("button", { name: "New scan" })).toBeVisible();
});

test("the sidebar splits the Overview into sections, and the URL keeps the open one (#181)", async ({ page }) => {
  await saved(page, prefs("sidebar", "emerald"));
  await page.goto(`/scans/${LATEST}`);
  const nav = page.getByRole("navigation", { name: "Main" });
  await expect(page.getByText("Needs attention")).toBeVisible();
  await expect(page.getByText("Surface map", { exact: true })).toHaveCount(0);
  await nav.getByRole("button", { name: /^Exposure/ }).click();
  await expect(page).toHaveURL(/sec=exposure/);
  await expect(page.getByText("Surface map", { exact: true })).toBeVisible();
  await expect(page.getByText("Needs attention")).toHaveCount(0);
  await expect(nav.getByRole("button", { name: /^Exposure/ })).toHaveAttribute("aria-current", "true");
  await page.reload();
  await expect(page.getByText("Surface map", { exact: true })).toBeVisible();
  await page.goBack();
  await expect(page.getByText("Needs attention")).toBeVisible();
  await nav.getByRole("button", { name: /^Risk/ }).click();   // Dig deeper reaches the other pages
  await expect(page).toHaveURL(/tab=risk/);
  await expect(nav.getByRole("button", { name: /^Risk/ })).toHaveAttribute("aria-current", "true");
});

test("Chapters shows all five sections in one scroll and the sidebar jumps to them (#181)", async ({ page }) => {
  await saved(page, prefs("chapters", "violet"));
  await page.goto(`/scans/${LATEST}`);
  for (const id of ["posture", "exposure", "threats", "change", "hygiene"]) await expect(page.locator(`#sec-${id}`)).toHaveCount(1);
  await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: /^Hygiene/ }).click();
  await expect(page.locator("#sec-hygiene")).toBeInViewport();
});

test("Original and the public demo keep the single-page Overview (#181)", async ({ page }) => {
  await saved(page, prefs("original", "amber"));
  await page.goto(`/scans/${LATEST}`);
  await expect(page.getByRole("navigation", { name: "Sections" })).toBeVisible();
  await expect(page.getByText("Surface map", { exact: true })).toBeVisible();
  await expect(page.getByText("Needs attention")).toBeVisible();
});

test("arrow keys move between the colours in the popover (#181)", async ({ page }) => {
  await saved(page, prefs("rail", "classic"));
  await page.goto("/");
  await theme(page).click();
  await page.getByRole("dialog", { name: "Theme" }).getByRole("radio", { name: "Classic" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(html(page)).toHaveAttribute("data-design", "emerald");
  await page.keyboard.press("ArrowLeft");
  await expect(html(page)).toHaveAttribute("data-design", "classic");
});

for (const color of ["classic", "emerald", "violet", "amber"]) {
  test(`${color}: wells, segmented bars and the lifting CVE matrix (#184)`, async ({ page }) => {
    await saved(page, prefs("sidebar", color));
    await page.goto(`/scans/${LATEST}?sec=threats`);
    await expect(page.getByRole("heading", { name: "Every type of threat" })).toBeVisible();      // loads later, and moves the tables
    const matrix = page.locator(".vmx tbody td").first();
    await expect(matrix).toBeVisible();
    const style = (l: import("@playwright/test").Locator) => l.evaluate((e) => { const c = getComputedStyle(e); return { bg: c.backgroundImage, shadow: c.boxShadow, border: c.borderTopWidth }; });
    expect((await style(matrix)).shadow).toContain("inset");   // a recessed cell
    const rest = await matrix.evaluate((e) => getComputedStyle(e).boxShadow);
    await page.locator(".vmx tbody tr").first().hover();
    await page.waitForTimeout(250);
    expect(await matrix.evaluate((e) => getComputedStyle(e).boxShadow)).not.toBe(rest);   // it lifts on hover
    await page.goto(`/scans/${LATEST}?sec=exposure`);
    const track = page.locator(".exposed-track, .techbar-track").first();
    await expect(track).toBeVisible();
    expect((await style(track)).bg).toContain("repeating-linear-gradient");   // solid fill over a segmented track
    const widths = await page.locator(".exposed-fill").evaluateAll((els) => els.map((e) => [e.getBoundingClientRect().width, e.parentElement!.getBoundingClientRect().width]));
    expect(widths.length).toBeGreaterThan(1);
    for (const [w, full] of widths) expect(w).toBeLessThanOrEqual(full + 1);   // scaled to the largest count, never past the track
    expect(widths.some(([w, full]) => w < full - 4), "some bar leaves its segmented track showing").toBe(true);
    const well = page.locator(".smap-graph, .smap-tree").first();
    expect((await style(well)).shadow).toContain("inset");
  });
}

for (const layout of ["rail", "sidebar", "chapters"]) {
  for (const color of ["classic", "emerald", "violet", "amber"]) {
    test(`${layout} · ${color}: every link and control is reachable and unobstructed at 1280 and 390 wide (#181)`, async ({ page }) => {
      await saved(page, prefs(layout, color, "pinned"));
      for (const width of [1280, 390]) {
        await page.setViewportSize({ width, height: 800 });
        await page.goto(`/scans/${LATEST}`);
        const nav = page.getByRole("navigation", { name: "Main" });
        if (width === 390) await nav.getByRole("button", { name: "Menu", exact: true }).click();   // closed on a phone until asked for (#518)
        for (const name of ["New scan", "About", "Demo", "Settings"]) await expect(nav.getByRole("link", { name, exact: true })).toBeVisible();
        for (const name of ["Posture", "Exposure", "Threats", "Change", "Hygiene", "Inventory", "Risk", "Work", "Outputs"]) await expect(nav.getByRole("button", { name: new RegExp(`^${name}`) })).toBeVisible();
        await expect(nav.getByRole("button", { name: /Search/ })).toBeVisible();
        await expect(nav.getByRole("button", { name: "Sign out" })).toBeVisible();
        await expect(nav.getByRole("button", { name: "Theme", exact: true })).toBeVisible();
        await expect(nav.getByRole("link", { name: /acme\.com/ })).toBeVisible();
        const covered = await page.evaluate(() => [...document.querySelectorAll("nav.rail a, nav.rail button")].filter((a) => {
          a.scrollIntoView({ block: "nearest" });   // the sections list scrolls when the window is short
          const r = a.getBoundingClientRect();
          if (!r.width || !r.height) return false;
          const hit = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
          return !hit || !a.contains(hit);
        }).map((a) => a.textContent));
        expect(covered, `covered at ${width}px`).toEqual([]);
        expect(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1), `overflow at ${width}px`).toBe(false);
      }
    });
  }
}

for (const design of ["emerald", "violet", "amber"]) {
  test(`${design} (Original): navigation, scan list, search and sign-out all stay reachable (#177)`, async ({ page }) => {
    await saved(page, prefs("original", design));
    await page.goto("/");
    for (const name of ["Home", "New scan", "Settings", "About", "Demo"]) await expect(page.getByRole("link", { name, exact: true })).toBeVisible();
    await expect(page.getByText("Targets", { exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: /Dec 4/ }).first()).toBeVisible();
    await expect(page.getByRole("button", { name: /Search/ })).toBeVisible();
    await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
    await page.getByRole("link", { name: "Demo", exact: true }).click();
    await expect(page.getByRole("heading", { name: "acme.com" })).toBeVisible();
  });

  test(`${design} (Original): nothing sits on top of the navigation links, at 1280 and 1000 wide (#177)`, async ({ page }) => {
    await saved(page, prefs("original", design));
    for (const width of [1280, 1000]) {
      await page.setViewportSize({ width, height: 720 });
      await page.goto("/");
      await expect(page.getByRole("link", { name: "Demo", exact: true })).toBeVisible();
      const covered = await page.evaluate(() => [...document.querySelectorAll("nav.sidebar a.nav-link")].filter((a) => {
        const r = a.getBoundingClientRect();
        const hit = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
        return !hit || !a.contains(hit);
      }).map((a) => a.textContent));
      expect(covered, `covered at ${width}px`).toEqual([]);
    }
  });
}

test("on a phone the logo pill is a full pill beside its name, not the collapsed circle (#188)", async ({ page }) => {
  await saved(page, prefs("rail", "amber"));
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  const box = await page.locator(".rail-brand").boundingBox();
  expect(box!.width).toBeGreaterThan(150);
  expect(box!.height).toBeLessThan(70);
  await expect(page.locator(".rail-brand .brand-name")).toBeVisible();
});

test("on a phone the menu bar keeps the full width when touched or focused (#520)", async ({ page }) => {
  await saved(page, prefs("rail", "amber"));
  await page.emulateMedia({ reducedMotion: "reduce" });   // no width transition to wait for
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  const rail = page.locator("nav.rail");
  const width = async () => (await rail.boundingBox())!.width;
  expect(await width()).toBe(390);
  await rail.hover();
  expect(await width(), "hovered").toBe(390);
  await page.mouse.move(200, 840);
  await rail.getByRole("button", { name: "Menu", exact: true }).click();
  await rail.getByRole("link", { name: "Settings", exact: true }).focus();
  expect(await width(), "focused").toBe(390);
});

// #201: Emerald, Violet and Amber have a light version. Dark stays the default, even on a light OS.
const lum = (rgb: string) => { const [r, g, b] = rgb.match(/\d+/g)!.map(Number); return (r + g + b) / 3; };
const cardBg = (page: Page) => page.locator(".card, .kpibig").first().evaluate((el) => getComputedStyle(el).backgroundColor);
const scheme = (page: Page) => page.evaluate(() => getComputedStyle(document.documentElement).colorScheme);

for (const color of ["emerald", "violet", "amber"]) {
  test(`${color} is dark by default, even when the OS prefers light, and light when asked (#201)`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: "light" });
    await page.addInitScript((c) => { if (!sessionStorage.getItem("seen")) { sessionStorage.setItem("seen", "1"); localStorage.clear(); localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "rail", color: c, rail: "hover", work: false })); } }, color);
    await page.goto("/settings");
    expect(await scheme(page)).toBe("dark");
    await expect(html(page)).not.toHaveAttribute("data-theme", /.+/);
    expect(lum(await cardBg(page))).toBeLessThan(90);
    await theme(page).click();
    const pop = page.getByRole("dialog", { name: "Theme" });
    await expect(pop.getByRole("radio", { name: "Auto" })).toHaveCount(0);       // only Classic follows the OS
    await expect(pop.getByRole("radio", { name: "Dark" })).toHaveAttribute("aria-checked", "true");
    await pop.getByRole("radio", { name: "Light" }).click();
    await expect(html(page)).toHaveAttribute("data-theme", "light");
    expect(await scheme(page)).toBe("light");
    await page.waitForFunction(() => document.getAnimations().length === 0);
    expect(lum(await cardBg(page))).toBeGreaterThan(200);
    await page.reload();                                                          // remembered
    expect(await scheme(page)).toBe("light");
    await theme(page).click();
    await page.getByRole("dialog", { name: "Theme" }).getByRole("radio", { name: "Dark" }).click();
    expect(await scheme(page)).toBe("dark");
  });
}

test("Classic keeps Auto, and the mode is kept when the colour changes (#201)", async ({ page }) => {
  await saved(page, prefs("rail", "classic"));
  await page.goto("/");
  await theme(page).click();
  const pop = page.getByRole("dialog", { name: "Theme" });
  await expect(pop.getByRole("radio", { name: "Auto" })).toBeVisible();
  await pop.getByRole("radio", { name: "Light" }).click();
  await page.getByRole("dialog", { name: "Theme" }).getByRole("radio", { name: "Amber" }).click();
  await expect(html(page)).toHaveAttribute("data-design", "amber");
  await expect(html(page)).toHaveAttribute("data-theme", "light");                // light stays light
  await expect(page.getByRole("dialog", { name: "Theme" }).getByRole("radio", { name: "Light" })).toHaveAttribute("aria-checked", "true");
});

test("in the Original layout the footer button switches a new colour between light and dark (#201)", async ({ page }) => {
  await saved(page, prefs("original", "violet"));
  await page.addInitScript(() => localStorage.removeItem("asm-theme"));
  await page.goto("/");
  const btn = page.getByRole("button", { name: /^Theme: / });
  await expect(btn).toBeEnabled();
  await btn.click();
  await expect(html(page)).toHaveAttribute("data-theme", "light");
  await btn.click();
  await expect(html(page)).toHaveAttribute("data-theme", "dark");
});

for (const color of ["classic", "emerald", "violet", "amber"]) {
  for (const mode of ["light", "dark"]) {
    test(`${color} ${mode}: the high-severity colour reaches 3:1 on the panel and page colours, plain and tinted, in Original and Rail (#519)`, async ({ page }) => {
      await page.addInitScript((m) => localStorage.setItem("asm-theme", m), mode);
      await page.goto("/");
      for (const layout of ["original", "rail"]) {
        await page.evaluate((p) => localStorage.setItem("asm-theme-prefs", p), prefs(layout, color));
        await page.reload();
        await expect(html(page)).toHaveAttribute("data-theme", mode);
        if (layout === "rail") await expect(html(page)).toHaveAttribute("data-layout", "rail");
        const [high, soft, ...surfaces] = await page.evaluate(() => ["--high", "--high-soft", "--panel", "--panel-2", "--panel-3", "--bg"].map((t) => {
          const el = document.body.appendChild(document.createElement("i"));
          el.style.color = `var(${t})`;
          const c = getComputedStyle(el).color;
          el.remove();
          return c;
        }));
        const alpha = Number(/([\d.]+)\)$/.exec(soft)![1]), tint = parseColor(soft)!;
        for (const s of surfaces) {
          const base = parseColor(s)!;
          const tinted = base.map((v, i) => v * (1 - alpha) + tint[i] * alpha) as typeof base;
          expect(contrast(parseColor(high)!, base), `${layout} on ${s}`).toBeGreaterThanOrEqual(3);
          expect(contrast(parseColor(high)!, tinted), `${layout} on tinted ${s}`).toBeGreaterThanOrEqual(3);
        }
      }
    });
  }
}
