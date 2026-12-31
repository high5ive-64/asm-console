import { expect, test } from "@playwright/test";
import type { Locator, Page } from "@playwright/test";
import { card, LATEST } from "./helpers";

// #59: the components that used a thick coloured side stripe (border-left) now carry their tone on the whole
// box. Each check asserts no side stripe (all four borders the same width) and that the tone still shows, and
// saves an element screenshot to e2e/screenshots/component-*.png for a human to compare. The style checks are soft
// so every screenshot is still taken when one fails.

async function borders(el: Locator) {
  return el.evaluate((n) => {
    const c = getComputedStyle(n);
    return { l: c.borderLeftWidth, r: c.borderRightWidth, t: c.borderTopWidth, b: c.borderBottomWidth, top: c.borderTopColor };
  });
}

async function expectNoSideStripe(el: Locator) {
  const b = await borders(el);
  expect.soft(b.l, "left border matches right").toBe(b.r);
  expect.soft(b.l, "left border matches top").toBe(b.t);
  expect.soft(b.t, "top border matches bottom").toBe(b.b);
}

/** The neutral card border colour, to tell a toned border from a plain one. */
async function neutralBorder(page: Page) {
  return (await borders(page.locator("section.card").first())).top;
}

async function shot(el: Locator, name: string) {
  await el.screenshot({ path: `e2e/screenshots/component-${name}.png` });
}

test("toasts carry their tone on the whole border, not a side stripe", async ({ page }) => {
  await page.goto("/settings");
  await page.getByRole("tab", { name: "Defaults" }).click();
  const neutral = await neutralBorder(page);

  await page.getByRole("button", { name: "Save settings" }).click();
  const good = page.locator(".toast-good").first();
  await expect(good).toBeVisible();
  await expectNoSideStripe(good);
  await shot(good, "toast-good");

  await card(page, "Risk score weights").getByLabel("High", { exact: true }).fill("45");   // out of order: refused
  await page.getByRole("button", { name: "Save settings" }).click();
  const bad = page.locator(".toast-bad").first();
  await expect(bad).toBeVisible();
  await expectNoSideStripe(bad);
  await shot(bad, "toast-bad");

  const [g, b] = [await borders(good), await borders(bad)];
  expect.soft(g.top, "good and bad toasts differ").not.toBe(b.top);
  expect.soft(g.top, "good toast is toned").not.toBe(neutral);
  expect.soft(b.top, "bad toast is toned").not.toBe(neutral);
});

test("the AI summary teaser and the finding's AI section keep their accent without a stripe", async ({ page }) => {
  await page.goto(`/scans/${LATEST}`);
  const neutral = await neutralBorder(page);
  const teaser = page.locator(".ai-teaser");
  await expect(teaser).toBeVisible();
  await expectNoSideStripe(teaser);
  expect.soft((await borders(teaser)).top, "teaser is toned").not.toBe(neutral);
  await shot(teaser, "ai-teaser");

  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Findings" }).click();
  await page.locator("button.fgroup-toggle", { hasText: /pan-os/i }).click();
  await page.locator(".fgroup.open tbody tr").first().getByRole("button", { name: /Details, references/ }).click();
  const ai = page.locator(".dsec.ai-finding");
  await expect(ai).toBeVisible();
  await expectNoSideStripe(ai);
  await shot(ai, "ai-finding");

  // the kill-chain step detail lists its hosts (.step-host)
  await page.locator(".killchain-link").first().click();
  await page.locator(".kc-click").first().click();
  const host = page.locator(".step-host").first();
  await expect(host).toBeVisible();
  await expectNoSideStripe(host);
  await shot(host, "step-host");
});

test("the error box and evidence instances have no side stripe", async ({ page }) => {
  // neither renders with the seeded data (an error box needs a render error; no seeded finding has instances),
  // so mount their real markup into the running app, styled by the real stylesheet
  await page.goto(`/scans/${LATEST}`);
  const neutral = await neutralBorder(page);
  await page.evaluate(() => {
    const d = document.createElement("div");
    d.id = "e2e-fixtures";
    d.style.cssText = "padding:16px;max-width:620px";
    d.innerHTML = `
      <div class="errbox"><strong>This view hit an error and could not render.</strong>
        <p class="muted small">Cannot read properties of undefined (reading 'hosts')</p>
        <button class="btn btn-secondary btn-sm">Try again</button></div>
      <div class="ev-insts" style="margin-top:16px"><div class="muted small ev-insts-h">2 instances</div>
        <div class="ev-inst"><div class="ev-inst-loc">https://portal.acme.com/login</div><div class="ev-inst-obs mono">X-Powered-By: PHP/7.4.3</div></div>
        <div class="ev-inst"><div class="ev-inst-loc">https://portal.acme.com/reset</div><div class="ev-inst-obs mono">X-Powered-By: PHP/7.4.3</div></div></div>`;
    document.querySelector("main")!.prepend(d);
  });
  const err = page.locator("#e2e-fixtures .errbox");
  await expectNoSideStripe(err);
  expect.soft((await borders(err)).top, "error box is toned").not.toBe(neutral);
  await shot(err, "errbox");
  await expectNoSideStripe(page.locator("#e2e-fixtures .ev-inst").first());
  await shot(page.locator("#e2e-fixtures .ev-insts"), "ev-insts");
});

for (const width of [1280, 390]) {
  test(`Triage workflow labels fit their column at ${width}px (#91)`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto(`/scans/${LATEST}?tab=triage`);
    const wf = page.locator("tr", { has: page.getByText("agent.acme.com", { exact: true }) }).first().locator(".triage-wf");
    await expect(wf.locator(".wf-label").first()).toHaveText(/criticality/i);
    const clipped = await wf.locator(".wf-label").evaluateAll((els) =>
      els.filter((e) => e.scrollWidth > e.clientWidth).map((e) => e.textContent));
    expect(clipped).toEqual([]);
    await shot(wf, `triage-wf-${width}`);
  });
}

// #111: the theme tokens are declared once with light-dark(); the saved theme choice pins color-scheme, so it must
// still win over the OS setting both ways, and native controls must follow it too.
for (const [os, pick, bg] of [["light", "dark", "rgb(14, 16, 22)"], ["dark", "light", "rgb(238, 241, 246)"]] as const) {
  test(`a saved ${pick} theme overrides an OS ${os} theme (#111)`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: os });
    await page.addInitScript((t) => localStorage.setItem("asm-theme", t), pick);
    await page.goto("/");
    const got = await page.evaluate(() => ({ bg: getComputedStyle(document.body).backgroundColor, scheme: getComputedStyle(document.documentElement).colorScheme }));
    expect(got).toEqual({ bg, scheme: pick });
  });
}

// #81: the ATT&CK radar's side labels ("Resource Development") ran past the chart and were clipped at every width.
for (const width of [1280, 390]) {
  test(`radar labels stay inside the chart at ${width}px (#81)`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto(`/scans/${LATEST}`);
    const radar = page.locator("svg.radar");
    await radar.scrollIntoViewIfNeeded();
    const outside = await radar.evaluate((svg) => {
      const s = svg.getBoundingClientRect();
      return [...svg.querySelectorAll(".radar-label")].filter((t) => { const b = t.getBoundingClientRect(); return b.left < s.left - 1 || b.right > s.right + 1; }).map((t) => t.textContent);
    });
    expect(outside).toEqual([]);
  });
}

// #520: the row had fewer grid columns than children, so its arrow dropped onto a line of its own.
for (const width of [1280, 390]) {
  test(`"Needs attention" arrows stay on their row's line, at its right edge, at ${width}px (#520)`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto(`/scans/${LATEST}`);
    const rows = page.locator(".wl-row");
    await expect(rows.first()).toBeVisible();
    const off = await rows.evaluateAll((els) => els.filter((row) => {
      const [r, t, c] = [row, row.querySelector(".wl-title")!, row.querySelector(".wl-chev")!].map((e) => e.getBoundingClientRect());
      return c.top > t.bottom || r.right - c.right > 14;   // 14: the row's own padding and border
    }).map((row) => row.textContent));
    expect(off).toEqual([]);
    if (width > 720) return;
    // on a phone the work chips used to leave the title no room: now it wraps, and is never cut off
    const cut = await page.locator(".wl-title").evaluateAll((els) => els.filter((e) => e.clientWidth < 100 || e.scrollWidth > e.clientWidth).map((e) => e.textContent));
    expect(cut).toEqual([]);
  });
}
