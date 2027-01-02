import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Locator, Page } from "@playwright/test";
import { card, LATEST } from "./helpers";

// Exposure, Threats, Change and Hygiene: what comes first, where each number leads, and one card for what the scan covered.
const LAYOUTS = ["rail", "sidebar", "chapters", "original"];
const COVERAGE = "What the scan saw, and what it couldn't";
const NOT_CHECKED = "1 earlier finding wasn't checked in this scan";
test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));
const look = (page: Page, layout: string, color = "amber", mode?: string) => page.addInitScript(([p, m]) => {
  localStorage.setItem("asm-theme-prefs", p!);
  if (m) localStorage.setItem("asm-theme", m);
}, [JSON.stringify({ layout, color, rail: "hover", work: false }), mode]);
const change = (page: Page, path: string, edit: (body: any) => void) => page.route(`**/api/scans/${LATEST}/${path}`, async (route) => {   // eslint-disable-line @typescript-eslint/no-explicit-any
  const response = await route.fetch(), body = await response.json();
  edit(body);
  await route.fulfill({ response, json: body });
});
const fits = async (page: Page) => expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
const drawer = (page: Page) => page.getByRole("dialog", { name: "Detail" });
const top = async (l: Locator) => { await expect(l).toBeVisible(); return (await l.boundingBox())!.y; };
const ORDER: Record<string, (string | RegExp)[]> = {
  exposure: ["Surface map", "Every type of exposure", "Exposed services", "Findings by area × severity", /^Agent \/ NHI surface/],
  threats: ["How sure, and how serious", "Every type of threat", "CVE confidence", "ATT&CK coverage"],
  change: [/^What changed since/, "Findings over time — by severity"],
  hygiene: [/^New hosts to decide on/, COVERAGE, "Email security posture", /^Sign-in pages/, /^Third parties/, "Microsoft tenant", /^Discovered emails/],
};

const CHANGE_PAGE = ["Gone and new", "Findings over time — by severity", "Summary", /^New findings/];   // where the sidebar opens one section at a time

for (const layout of ["rail", "sidebar"]) test(`${layout}: an old link to Changes opens the Change section, and lights it`, async ({ page }) => {
  await look(page, layout);
  await page.goto(`/scans/${LATEST}?tab=changes`);
  await expect(card(page, "Gone and new")).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: /^Change/ })).toHaveAttribute("aria-current", "true");
  await expect(page.locator(".subtabs")).toHaveCount(0);
});

test("every type of exposure is listed: a found one opens its items, an empty one says why and leads to the run steps", async ({ page }) => {
  await look(page, "rail");
  await page.goto(`/scans/${LATEST}?sec=exposure`);
  const board = card(page, "Every type of exposure"), tile = (name: RegExp) => board.getByRole("button", { name });
  await expect(board.locator(".exb-tile")).toHaveCount(29);
  await expect(tile(/^Databases and caches/)).toContainText("1 host");
  await expect(tile(/^Message queues/)).toContainText("No record");
  await expect(tile(/^Leaks seen by other scanners/)).toContainText("Not set up");
  await tile(/^Databases and caches/).click();
  await board.getByRole("button", { name: /^billing\.acme\.com PostgreSQL exposed/ }).click();
  await expect(drawer(page)).toContainText("PostgreSQL exposed on port 5432");
  await page.keyboard.press("Escape");
  await tile(/^SSH/).click();
  await board.getByRole("button", { name: /Port 22$/ }).click();
  await expect(drawer(page)).toBeVisible();
  await page.keyboard.press("Escape");
  await tile(/^Cloud storage buckets/).click();
  await expect(board.getByRole("region", { name: "Cloud storage buckets" })).toContainText("Turned off for this scan.");
  await board.getByRole("button", { name: "Open the scan's run steps" }).click();
  await expect(page.getByText("Public cloud storage (S3, GCS, Azure)").first()).toBeVisible();
});

test("threats: the grid's counts open exactly what they count, and every threat says how sure the app is and why", async ({ page }) => {
  await look(page, "rail");
  await page.goto(`/scans/${LATEST}?sec=threats`);
  const grid = card(page, "How sure, and how serious"), board = card(page, "Every type of threat");
  const cells = grid.getByRole("button", { name: /^(Confirmed|Probable|Unconfirmed|Not rated), \w+: \d+$/ });
  await expect(cells.nth(3)).toBeVisible();
  for (const cell of await cells.all()) {
    const n = Number(await cell.textContent());
    await cell.click();
    await expect(grid.locator(".exb-detail li")).toHaveCount(Math.min(n, 10));
    await expect(grid.locator(".exb-detail .exb-sure")).toHaveCount(Math.min(n, 10));
  }
  await expect(board.locator(".exb-tile")).toHaveCount(30);
  await board.getByRole("button", { name: /^Email spoofing/ }).click();
  await expect(board.getByRole("region", { name: "Email spoofing" })).toContainText("Read from public DNS");
  await board.getByRole("button", { name: /^Denial of service/ }).click();
  await board.getByRole("button", { name: /Direct-to-origin denial of service/ }).click();
  await expect(drawer(page)).toContainText("Direct-to-origin denial of service");
  await page.keyboard.press("Escape");
  await board.getByRole("button", { name: /^Open cloud storage/ }).click();
  await expect(board.getByRole("region", { name: "Open cloud storage" })).toContainText("Turned off for this scan.");
});

test("a finding says how sure the app is, also when its source has no rule", async ({ page }) => {
  await look(page, "rail");
  await page.goto(`/scans/${LATEST}?sec=threats`);
  const board = card(page, "Every type of threat");
  await board.getByRole("button", { name: /^Weaknesses in your web pages/ }).click();
  await expect(board.getByRole("region", { name: "Weaknesses in your web pages" })).toContainText("Not rated");
  await board.getByRole("button", { name: /Application Error Disclosure/ }).first().click();
  await expect(drawer(page)).toContainText("Not rated");
});

test("the threats that couldn't be loaded say so, and fit a phone", async ({ page }) => {
  await look(page, "rail");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`/scans/${LATEST}?sec=threats`);
  await expect(card(page, "Every type of threat")).toBeVisible();
  await fits(page);
  await page.route("**/catalogue", (r) => r.fulfill({ status: 500, json: { error: "no" } }));
  await page.reload();
  await expect(card(page, "Threats").getByRole("button", { name: /again|retry/i })).toBeVisible();
});

test("the types of exposure that couldn't be loaded say so, and fit a phone", async ({ page }) => {
  await look(page, "rail");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`/scans/${LATEST}?sec=exposure`);
  await expect(card(page, "Every type of exposure")).toBeVisible();
  await fits(page);
  await page.route("**/catalogue", (r) => r.fulfill({ status: 500, json: { error: "no" } }));
  await page.reload();
  await expect(card(page, "Every type of exposure").getByRole("button", { name: /again|retry/i })).toBeVisible();
});

test("the in-app demo has every section and the Changes tab, though the sidebar lists neither there", async ({ page }) => {
  await look(page, "rail");
  await page.goto("/demo");
  await expect(card(page, "Surface map")).toBeVisible();
  await page.getByRole("tab", { name: "Changes" }).click();
  await expect(card(page, "Gone and new")).toBeVisible();
});

for (const layout of LAYOUTS) test(`${layout}: each section's cards are in order`, async ({ page }) => {
  await look(page, layout);
  const one = layout === "original" || layout === "chapters";   // everything on one page
  const inOrder = async (titles: (string | RegExp)[]) => {
    await page.waitForLoadState("networkidle");
    const at: number[] = [];
    for (const t of titles) { await expect(card(page, t)).toHaveCount(1); at.push(await top(card(page, t))); }
    expect(at.every((y, i) => !i || y >= at[i - 1])).toBe(true);
  };
  if (one) {
    await page.goto(`/scans/${LATEST}`);
    await inOrder(["Next in line", ...Object.values(ORDER).flat()]);
    await page.goto(`/scans/${LATEST}?tab=changes`);
    await expect(page.getByRole("tab", { name: "Changes", selected: true })).toBeVisible();
  } else for (const [sec, titles] of Object.entries(ORDER)) {
    await page.goto(`/scans/${LATEST}?sec=${sec}`);
    await inOrder(sec === "change" ? CHANGE_PAGE : titles);
  }
});

test("the map keeps its place, and says why it is empty, when there is nothing to draw", async ({ page }) => {
  await look(page, "rail");
  await change(page, "findings", (b) => { b.issues = []; });
  await page.goto(`/scans/${LATEST}?sec=exposure`);
  await expect(page.locator(".smap-graph")).toBeVisible();   // attack paths can come from hosts alone
  await page.getByRole("button", { name: "Treemap" }).click();
  await expect(card(page, "Surface map")).toContainText("No open findings to draw.");
  await change(page, "attack-paths", (b) => { b.paths = []; });
  await page.reload();
  await expect(card(page, "Surface map")).toContainText("No open findings or attack paths to map");
});

test("every heat-map number opens Findings with the same count, areas without a name of their own included", async ({ page }) => {
  await look(page, "rail");
  await change(page, "findings", (b) => { b.findings.find((f: { area: string; severity: string }) => f.area === "web" && f.severity === "low").area = "dns"; });
  const cells = page.locator(".hcell-btn"), url = `/scans/${LATEST}?sec=exposure`;
  await page.goto(url);
  await expect(cells.first()).toBeVisible();
  await expect(page.locator(".harea", { hasText: "DNS" })).toBeVisible();
  const n = await cells.count();
  expect(n).toBeGreaterThan(8);
  for (let i = 0; i < n; i++) {
    const count = Number(await cells.nth(i).textContent());
    await cells.nth(i).click();
    await expect(page).toHaveURL(/tab=findings&area=\w+&severity=\w+/);
    await expect(page.getByText(new RegExp(`\\(${count} findings?\\)`))).toBeVisible();
    await page.goBack();
    await expect(cells.first()).toBeVisible();
  }
});

test("every service row opens the hosts it counts, and works from the keyboard", async ({ page }) => {
  await look(page, "rail");
  await page.goto(`/scans/${LATEST}?sec=exposure`);
  const rows = page.locator(".exposed-row");
  await expect(rows.first()).toBeVisible();
  for (let i = 0; i < await rows.count(); i++) {
    const count = await rows.nth(i).locator(".exposed-n").textContent();
    await rows.nth(i).focus();
    await page.keyboard.press("Enter");
    await expect(drawer(page).getByRole("heading", { name: `Hosts (${count})` })).toBeVisible();
    await expect(drawer(page).locator(".reflink")).toHaveCount(Number(count));
    await page.keyboard.press("Escape");
    await expect(drawer(page)).toHaveCount(0);
  }
});

for (const layout of LAYOUTS) test(`${layout}: a link to the map's attack paths lands on the map`, async ({ page }) => {
  await look(page, layout);
  await page.goto(`/scans/${LATEST}?tab=risk`);
  await page.getByRole("button", { name: /^See all \d+ attack paths/ }).click();
  await expect(page).toHaveURL(/sec=exposure&map=paths/);
  await expect(page.locator("#ov-map")).toBeFocused();
  await expect(page.locator("#ov-map")).toBeInViewport({ ratio: 1 });
  await page.reload();
  await expect(page.locator("#ov-map")).toBeInViewport({ ratio: 1 });
});

// Cards above the target that load late push it down: landing waits for them, and stops as soon as the reader does anything.
const late = (page: Page, until: () => Promise<unknown>) => page.route(/\/api\/scans\/[^/]+\/(new-hosts|agents|mitre|series|assets|third-parties)$/, async (route) => {
  await until();
  await route.continue();
});
const settled = async (page: Page, id: string) => {
  await page.waitForLoadState("networkidle");
  await page.waitForTimeout(700);   // a smooth scroll ends
  const y = await page.locator(id).evaluate((e) => e.getBoundingClientRect().top), end = await page.evaluate(() => scrollY + innerHeight >= document.documentElement.scrollHeight - 2);
  expect(y).toBeGreaterThanOrEqual(0);
  if (!end) expect(y).toBeLessThan(180);   // at the top, under the section bar
  await expect(page.locator(id)).toBeInViewport({ ratio: 0.01 });
};
for (const ms of [50, 400, 1500]) for (const motion of ["reduce", "no-preference"] as const) test(`links land right when cards above load ${ms} ms late, motion ${motion}`, async ({ page }) => {
  await page.emulateMedia({ reducedMotion: motion });
  await late(page, () => new Promise((r) => setTimeout(r, ms)));
  for (const layout of ["rail", "chapters"]) {
    await page.goto("/about");
    await page.evaluate((l) => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: l, color: "amber", rail: "hover", work: false })), layout);
    await page.goto(`/scans/${LATEST}`);
    await page.getByRole("button", { name: /^\d+ of \d+ passive sources$/ }).click();
    await settled(page, "#ov-coverage");
    await expect(page.locator("#ov-coverage")).toBeFocused();
    await page.goto(`/scans/${LATEST}?sec=exposure&map=paths`);
    await settled(page, "#ov-map");
    await expect(page.locator("#ov-map")).toBeFocused();
  }
  for (const [name, id] of [["Hygiene", "#sec-hygiene"], ["Change", "#sec-change"]]) {
    await page.goto(`/scans/${LATEST}`);
    await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: new RegExp(`^${name}`) }).click();
    await settled(page, id);
  }
  await page.goto(`/scans/${LATEST}?tab=findings`);   // from another tab, where the section isn't on the page yet
  await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: /^Hygiene/ }).click();
  await settled(page, "#sec-hygiene");
});

for (const act of ["a later jump", "the wheel"]) test(`the map's link gives way to ${act}, though the map's data comes later still`, async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await look(page, "chapters");
  let arrive = () => {};
  const gate = new Promise<void>((r) => { arrive = r; });
  await page.route("**/api/scans/*/attack-paths", async (route) => { await gate; await route.continue(); });
  await page.goto(`/scans/${LATEST}?map=paths`);
  await expect(page.locator("#sec-hygiene")).toBeAttached();
  await page.waitForTimeout(300);
  if (act === "a later jump") await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: /^Hygiene/ }).click();
  else { await page.mouse.move(700, 400); await page.mouse.wheel(0, -20_000); await expect.poll(() => page.evaluate(() => scrollY)).toBe(0); }
  arrive();
  await expect(page.locator(".ov-surface")).toBeVisible();   // the map itself, not its loading card
  await page.waitForTimeout(300);
  if (act === "a later jump") await settled(page, "#sec-hygiene"); else expect(await page.evaluate(() => scrollY)).toBe(0);
});

for (const [act, motion] of [["wheel", "reduce"], ["key", "reduce"], ["click", "reduce"], ["scroll with no input event", "reduce"], ["scroll with no input event", "no-preference"], ["scroll with no input event after a second jump", "no-preference"]] as const) test(`landing lets go once the reader acts: ${act}, motion ${motion}`, async ({ page }) => {
  await page.emulateMedia({ reducedMotion: motion });
  await look(page, "chapters");
  let arrive = () => {};
  const gate = new Promise<void>((r) => { arrive = r; });
  await late(page, () => gate);
  await page.goto(`/scans/${LATEST}`);
  await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: /^Hygiene/ }).click();
  await expect(page.locator("#sec-hygiene")).toBeInViewport();
  if (act === "wheel") { await page.mouse.move(700, 400); await page.mouse.wheel(0, -900); }
  else if (act === "key") await page.keyboard.press("Home");
  else if (act === "click") await page.locator("#sec-hygiene-h").click();
  else { await page.waitForTimeout(900); if (act.endsWith("jump")) { await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: /^Hygiene/ }).click(); await page.waitForTimeout(300); } await page.evaluate(() => scrollBy({ top: -600, behavior: "instant" })); }   // a screen reader or the scrollbar, after a smooth scroll has ended
  await page.waitForTimeout(200);
  await page.evaluate(() => { (window as any).landed = 0; const was = Element.prototype.scrollIntoView; Element.prototype.scrollIntoView = function (a) { (window as any).landed++; was.call(this, a); }; });   // eslint-disable-line @typescript-eslint/no-explicit-any
  const tall = () => page.evaluate(() => document.documentElement.scrollHeight), before = await tall();
  arrive();
  await expect.poll(tall).toBeGreaterThan(before);   // the late cards did push the page down
  await page.waitForTimeout(300);
  expect(await page.evaluate(() => (window as any).landed)).toBe(0);   // eslint-disable-line @typescript-eslint/no-explicit-any
});

test("the CVEs are listed worst first, each opens its finding, and the count matches Findings", async ({ page }) => {
  await look(page, "rail");
  await page.goto(`/scans/${LATEST}?sec=threats`);
  const c = card(page, "CVE confidence");
  await expect(c.getByRole("heading", { name: "Open findings that name a CVE (5)" })).toBeVisible();
  await expect(c.locator(".reflink")).toHaveCount(5);
  await expect(c.locator(".reflink").first()).toContainText("CVE-2024-3400");
  const cells = (await c.locator(".vmx-btn").allTextContents()).map(Number);
  expect(cells.reduce((a, b) => a + b, 0)).toBe(5);
  await c.locator(".reflink").first().click();
  await expect(drawer(page)).toContainText("CVE-2024-3400");
  await page.keyboard.press("Escape");
  await c.getByRole("button", { name: "All 5 vulnerabilities in Findings →" }).click();
  await expect(page.getByText(/\(5 findings\)/)).toBeVisible();
});

test("the CVE list says what it counts when the table above counts something else", async ({ page }) => {
  await look(page, "rail");
  await change(page, "findings", (b) => { b.findings.find((f: { cves: string[] }) => f.cves?.length).cves = []; });
  await page.goto(`/scans/${LATEST}?sec=threats`);
  const c = card(page, "CVE confidence");
  await expect(c.getByRole("heading", { name: "Open findings that name a CVE (4)" })).toBeVisible();
  await expect(c.locator(".reflink")).toHaveCount(4);
  await expect(c).toContainText("The table counts every vulnerability finding; this list only those that name a CVE, so the numbers can differ.");
});

test("What changed counts what came back and what wasn't checked, and never shows a missing count as none", async ({ page }) => {
  let cut = false;
  await look(page, "rail");
  await change(page, "changes", (b) => { if (cut) delete b.findings.not_checked; });
  await page.goto(`/scans/${LATEST}?sec=change`);
  const chart = page.getByRole("group", { name: "Gone and new since the scan compared with" });
  await expect(chart.getByRole("button", { name: "Findings: 2 new. Show the list" })).toBeVisible();
  await expect(chart.getByRole("button", { name: "Findings: 2 resolved. Show the list" })).toBeVisible();
  await expect(chart).toContainText("1 came back · 1 not checked");
  cut = true;
  await page.reload();
  await expect(chart).toContainText("1 came back · not-checked count unknown");
});

test("one trend chart shows, with its numbers for a screen reader; the line is behind a fold", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await look(page, "rail");
  await page.goto(`/scans/${LATEST}?sec=change`);
  await expect(page.getByRole("group", { name: /^Findings per scan, by severity\. .*: 24 \(1 critical, 9 high, 10 medium, 4 low\)$/ })).toBeVisible();
  const line = page.locator(".area-trend"), fold = page.locator("summary", { hasText: "The same numbers as one line" });
  await expect(line).toBeHidden();
  await expect(fold).toContainText(/24 findings rated low or higher, 10 more than/);
  await fold.focus();
  await page.keyboard.press("Enter");
  await expect(line).toBeVisible();
  await expect(card(page, "Findings — trend")).toBeVisible();
  const moving = await page.locator(".stackbars, .stackbars *, .area-trend, .area-trend *, .chg-side").evaluateAll((els) => els.filter((e) => {
    const s = getComputedStyle(e);
    return s.animationName !== "none" || s.transitionDuration.split(", ").some((d) => parseFloat(d) > 0);
  }).length);
  expect(moving).toBe(0);
});

test("with one scan the trend says so instead of vanishing", async ({ page }) => {
  await look(page, "rail");
  await change(page, "series", (b) => { for (const k of Object.keys(b)) if (Array.isArray(b[k])) b[k] = b[k].slice(-1); });
  await page.goto(`/scans/${LATEST}?sec=change`);
  await expect(card(page, "Findings — trend")).toContainText("Only one scan so far");
});

test("one coverage card holds everything the two did, and says what each gap could hide", async ({ page }) => {
  await look(page, "rail");
  await change(page, "overview", (b) => Object.assign(b, { failed_stages: ["zap"], partial: true, added_stages: ["Domain registrations (RDAP)"] }));
  const o = await (await page.request.get(`/api/scans/${LATEST}/overview`)).json();
  await page.goto(`/scans/${LATEST}?sec=hygiene`);
  await expect(page.getByRole("heading", { name: /coverage/i })).toHaveCount(0);
  const c = card(page, COVERAGE);
  await expect(c).toContainText("7 of 8 passive sources collected · confidence high");
  await expect(c.getByRole("img", { name: "7 of 8 passive sources collected" })).toBeVisible();
  for (const s of o.sources) {
    const row = c.locator(".src", { has: page.getByText(s.short, { exact: true }) });
    await expect(row).toContainText(s.name);
    if (s.why) { await expect(row).toContainText(s.why); await expect(row).toContainText(s.detail); }   // a gap says what the source would have shown
    else await expect(row).toHaveAttribute("title", s.detail);
  }
  await expect(c).toContainText("Passive discovery");
  await expect(c).toContainText("Active (opt-in)");
  await expect(c).toContainText(/security\.txt: \d+ of \d+ live hosts/);
  await expect(c).toContainText("Turned on because the app gained them after this scan's stages were chosen: Domain registrations (RDAP)");
  await expect(c.getByRole("list", { name: "Not collected" }).getByRole("listitem")).toHaveText(o.not_collected);
  await expect(c).toContainText("1 stage failed");
  await expect(c).toContainText("Web hygiene (ZAP passive)");
  await expect(c).toContainText("nothing found is not the same as clean");
  await expect(c).toContainText("re-run to complete coverage");
  await expect(c).toContainText(NOT_CHECKED);
  const off = c.getByRole("list", { name: "Checks that didn't run" }).getByRole("listitem");
  await expect(off).toHaveCount(o.didnt_run.length);
  const buckets = off.filter({ hasText: "Public cloud storage" }), says = buckets.getByText(/Looks for storage buckets named after your brand/);
  await expect(says).toBeHidden();
  await buckets.locator("summary").focus();
  await page.keyboard.press("Enter");
  await expect(says).toBeVisible();   // the stage's own description, as the Options step shows it
  await c.getByRole("button", { name: "See which, and why" }).click();
  await expect(page).toHaveURL(/tab=changes&show=not_checked/);
});

for (const layout of ["original", "chapters"]) test(`${layout}: the not-checked line is there once, in the briefing`, async ({ page }) => {
  await look(page, layout);
  await page.goto(`/scans/${LATEST}`);
  await expect(card(page, COVERAGE)).toBeVisible();
  await expect(page.locator(".covgap", { hasText: NOT_CHECKED })).toHaveCount(1);
  await expect(page.locator(".ov-brief .covgap", { hasText: NOT_CHECKED })).toHaveCount(1);
});

for (const layout of LAYOUTS) test(`${layout}: nothing scrolls sideways at 390px, folds open`, async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await look(page, layout);
  for (const sec of Object.keys(ORDER)) {
    await page.goto(`/scans/${LATEST}?sec=${sec}`);
    await page.waitForLoadState("networkidle");
    await page.locator("main details").evaluateAll((els) => els.forEach((e) => { (e as HTMLDetailsElement).open = true; }));
    await fits(page);
  }
});

test("the sections work in the public demo", async ({ page }) => {
  await look(page, "rail");
  const demo = `http://127.0.0.1:${process.env.ASM_E2E_DEMO_PORT || "8491"}/index.html`;
  await page.goto(`${demo}?sec=hygiene#/c/kestrel`);
  await card(page, COVERAGE).locator("summary", { hasText: "Public cloud storage (S3, GCS" }).click();
  await expect(card(page, COVERAGE)).toContainText("Looks for storage buckets named after your brand");
  await page.goto(`${demo}?sec=exposure#/c/kestrel`);
  const cell = page.locator(".hcell-btn").first(), n = await cell.textContent();
  await cell.click();
  await expect(page.getByText(new RegExp(`\\(${n} findings?\\)`))).toBeVisible();
});

for (const [layout, colour] of [["rail", "amber"], ["sidebar", "violet"], ["rail", "emerald"], ["original", "classic"]]) for (const mode of ["light", "dark"]) {
  test(`axe: the four sections, ${layout} · ${colour} · ${mode}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: mode as "light" | "dark" });
    await look(page, layout, colour, mode);
    for (const sec of layout === "original" ? ["posture"] : Object.keys(ORDER)) {
      await page.goto(`/scans/${LATEST}?sec=${sec}`);
      await page.waitForLoadState("networkidle");
      await page.locator("main details").evaluateAll((els) => els.forEach((e) => { (e as HTMLDetailsElement).open = true; }));
      const { violations } = await new AxeBuilder({ page }).include("main").withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
      expect(violations.map((v) => `${sec} ${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`)).toEqual([]);
    }
  });
}
