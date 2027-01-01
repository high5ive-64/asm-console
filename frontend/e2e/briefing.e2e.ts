import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { card, LATEST, OLDEST } from "./helpers";

test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));   // a reply still being mocked must not outlive its test

// The posture briefing at the top of the Overview: the verdict, three things to start with, what changed, and what the scan couldn't see.
const LAYOUTS = ["rail", "sidebar", "chapters", "original"];
const COLOURS = ["classic", "emerald", "violet", "amber"];
const look = (page: Page, layout: string, color: string, mode?: string) => page.addInitScript(([p, m]) => {
  localStorage.setItem("asm-theme-prefs", p!);
  if (m) localStorage.setItem("asm-theme", m);
}, [JSON.stringify({ layout, color, rail: "hover", work: false }), mode]);
const brief = (page: Page) => page.getByRole("region", { name: "Briefing" });
const next = (page: Page) => card(page, "Next in line");
const titles = (page: Page, box: string) => page.locator(`${box} .wl-title`).allTextContents();
/** Answer one of the scan's requests with a changed copy of what the server says. */
const change = (page: Page, path: string, edit: (body: any) => void) => page.route(`**/api/scans/${LATEST}/${path}`, async (route) => {   // eslint-disable-line @typescript-eslint/no-explicit-any
  const response = await route.fetch(), body = await response.json();
  edit(body);
  await route.fulfill({ response, json: body });
});
const fits = async (page: Page) => expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);

test("it gives the verdict and why, above the number cards, and each number opens what it counts", async ({ page }) => {
  await look(page, "original", "amber");
  const open = async () => { await page.goto(`/scans/${LATEST}`); await expect(brief(page).locator(".wl-row")).toHaveCount(3); };
  await open();
  const b = brief(page), changes = b.getByRole("list", { name: "What changed" });
  await expect(b.getByRole("heading", { level: 2 })).toHaveText("At risk. 1 risky service exposed (RDP, databases, SSH…) and 2 more red rules.");
  expect((await b.boundingBox())!.y).toBeLessThan((await page.locator(".kpigrid").boundingBox())!.y);
  await expect(changes.getByRole("listitem")).toHaveText([/1 came back after being fixed/, /1 new finding/, /2 fixed: 2 with a ticket/]);
  await expect(b).toContainText("1 earlier finding wasn't checked in this scan: neither fixed nor confirmed.");
  await expect(b).toContainText("7 of 8 passive sources collected");
  await expect(b).toContainText("15 checks didn't run (turned off, skipped or added to the app since), so what they look for is unknown.");

  await b.getByRole("button", { name: /^1 risky service/ }).click();
  await expect(page).toHaveURL(/tab=findings&tag=risky_service/);
  await expect(page.getByText(/^1 issue \(1 finding\)/)).toBeVisible();
  await open();
  await b.getByRole("button", { name: "2 more red rules" }).click();
  await expect(page).toHaveURL(/tab=risk/);
  await expect(page.getByTestId("rd-hero").getByRole("button", { name: "3 red rules" })).toBeVisible();
  await open();
  await b.getByRole("button", { name: "1 came back" }).click();
  await expect(card(page, "Regressions: resolved before, found again (1)")).toBeVisible();
  await expect(card(page, "New findings (1)")).toBeVisible();
  await expect(card(page, "Resolved with a ticket (2)")).toBeVisible();
  await open();
  await b.getByRole("button", { name: "See which, and why" }).click();
  await expect(page.getByRole("region", { name: "Findings not checked" })).toBeFocused();
});

for (const layout of LAYOUTS) test(`${layout}: the coverage link lands on the coverage card, which gives the same numbers`, async ({ page }) => {
  await look(page, layout, "amber");
  await page.goto(`/scans/${LATEST}`);
  await page.waitForLoadState("networkidle");
  await brief(page).getByRole("button", { name: "7 of 8 passive sources" }).click();
  const cov = card(page, "What the scan saw, and what it couldn't");
  await expect(cov.getByRole("heading", { level: 2 })).toBeInViewport({ ratio: 1 });
  await expect(cov).toContainText("7 of 8 passive sources collected");
  await expect(page.locator("#ov-coverage")).toBeFocused();
  const off = cov.getByRole("list", { name: "Checks that didn't run" }).getByRole("listitem");
  await expect(off).toHaveCount(15);   // the briefing's "15 checks didn't run" opens the same card, with each one's reason
  await expect(off.filter({ hasText: "Public cloud storage" })).toContainText("turned off for this scan");
});

test("the checks that didn't run are the ones the Run step lists, and changes of severity and unchecked ports are counted", async ({ page }) => {
  const { stages } = await (await page.request.get(`/api/scans/${LATEST}/stages`)).json() as { stages: { title: string; status: string }[] };
  const { didnt_run } = await (await page.request.get(`/api/scans/${LATEST}/overview`)).json() as { didnt_run: { title: string }[] };
  expect(didnt_run.map((x) => x.title)).toEqual(stages.filter((x) => ["skipped", "not_run"].includes(x.status)).map((x) => x.title));
  await change(page, "changes", (b) => {
    Object.assign(b.findings, { new: [], resolved: [], changed: [{ area: "web", severity: "high", was: "low", title: "t", host: "h", tool: "zap" }] });
    b.ports.not_checked = [{ host: "a.acme.com", port: 22 }, { host: "a.acme.com", port: 25 }];
  });
  await page.goto(`/scans/${LATEST}`);
  await expect(brief(page).getByRole("list", { name: "What changed" }).getByRole("listitem")).toHaveText([/1 changed severity/]);
  await brief(page).getByRole("button", { name: "1 changed severity" }).click();
  await expect(card(page, "Severity changed (1)")).toBeVisible();
  await page.goBack();
  await brief(page).getByRole("button", { name: "2 earlier ports weren't checked" }).click();
  await expect(card(page, "Ports not checked in this scan (2)")).toBeVisible();
});

test("the list below starts where the three end: nothing twice, nothing lost, in the app's order", async ({ page }) => {
  const { issues } = await (await page.request.get(`/api/scans/${LATEST}/findings`)).json() as { issues: { title: string; severity: string }[] };
  await page.goto(`/scans/${LATEST}`);
  await expect(next(page).locator(".wl-row").first()).toBeVisible();
  const three = await titles(page, ".ov-brief"), rest = await titles(page, ".ov-worklist"), all = [...three, ...rest];
  expect(three).toHaveLength(3);
  expect(new Set(all).size).toBe(all.length);
  expect(all.length).toBe(14);
  const sev = (await page.locator(".ov-brief .wl-row > .tag, .ov-worklist .wl-row > .tag").allTextContents()).map((s) => ["critical", "high", "medium"].indexOf(s));
  expect(sev).toEqual([...sev].sort());
  for (const i of issues.filter((x) => x.severity === "critical" || x.severity === "high")) expect(all).toContain(i.title);
  await brief(page).locator(".wl-row").nth(2).click();   // previous / next still run through both lists
  const drawer = page.getByRole("dialog", { name: "Detail" });
  await expect(drawer).toContainText(three[2]);
  await expect(drawer).toContainText(/3 (of|\/) 1\d/);
});

test("with three or fewer there is no second list, and with none it doesn't call that clean", async ({ page }) => {
  let keep = 2;
  await change(page, "findings", (b) => { b.issues = b.issues.slice(0, keep); });
  await change(page, "overview", (b) => { b.values.unknown_hosts = 0; b.values.agent_surface = 0; });
  await page.goto(`/scans/${LATEST}`);
  await expect(brief(page).locator(".wl-row")).toHaveCount(2);
  await expect(next(page)).toHaveCount(0);
  await brief(page).getByRole("button", { name: "All findings" }).click();
  await expect(page).toHaveURL(/tab=findings/);
  keep = 0;
  await page.goto(`/scans/${LATEST}`);
  await expect(brief(page)).toContainText("Nothing above low severity in what this scan checked.");
  await expect(page.getByText(/nice\./)).toHaveCount(0);
});

test("the counts fold behind one control, reached by keyboard and by link", async ({ page }) => {
  await page.goto(`/scans/${LATEST}`);
  const fold = page.locator("summary", { hasText: "At a glance: 16 counts" }), hosts = page.locator("button.mcard-c", { hasText: "Hosts in scope" });
  await expect(fold).toBeVisible();
  await expect(hosts).toBeHidden();
  await fold.focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("button.mcard-c:visible")).toHaveCount(16);
  await expect(page).toHaveURL(/glance=open/);
  await page.keyboard.press("Tab");
  await expect(hosts).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/tab=assets/);
  await page.goBack();
  await expect(hosts).toBeVisible();   // still open, so the next count is one step away
  await fold.click();
  await expect(hosts).toBeHidden();
  await expect(page).not.toHaveURL(/glance/);
});

test("the AI card comes after the facts", async ({ page }) => {
  await page.goto(`/scans/${LATEST}`);
  await expect(page.locator(".ai-teaser")).toBeVisible();
  expect((await page.locator(".ai-teaser").boundingBox())!.y).toBeGreaterThan((await next(page).boundingBox())!.y);
});

test("it belongs to the Posture section", async ({ page }) => {
  await look(page, "rail", "amber");
  await page.goto(`/scans/${LATEST}?sec=hygiene`);
  await expect(card(page, "What the scan saw, and what it couldn't")).toBeVisible();
  await expect(brief(page)).toHaveCount(0);
});

test("a green rating never says it looks clear, in the briefing or on its number card, and says what it doesn't prove", async ({ page }) => {
  let gaps = true;
  const kpi = page.locator("button.kpibig", { hasText: "Security posture" });
  await change(page, "overview", (b) => {
    Object.assign(b, { rag: "green", reasons: [], what_if: null });
    if (!gaps) Object.assign(b, { not_collected: [], didnt_run: [], previous: null, sources: b.sources.filter((s: { ok: boolean }) => s.ok) });
  });
  await change(page, "changes", (b) => { if (!gaps) b.findings.not_checked = []; });
  await page.goto(`/scans/${LATEST}`);
  const h = brief(page).getByRole("heading", { level: 2 });
  await expect(h).toHaveText("Green, but not everything was checked. No rating rule fired.");
  await expect(page.locator("main")).not.toContainText(/looks clear|nothing significant/i);
  await expect(kpi.locator(".kv")).toHaveText("Green");
  await expect(kpi.locator(".ktr")).toContainText("GREEN · not everything was checked");
  await expect(brief(page)).toContainText("That doesn't prove nothing is wrong");
  gaps = false;
  await page.reload();
  await expect(h).toHaveText("Green. No rating rule fired.");
  await expect(brief(page)).toContainText("That doesn't prove nothing is wrong");
  await expect(page.locator("main")).not.toContainText(/looks clear|nothing significant/i);
  await expect(kpi.locator(".ktr")).toHaveText("GREEN · no rating rule fired");
});

test("one stage turned off is enough for a green rating to say not everything was checked", async ({ page }) => {
  await change(page, "overview", (b) => Object.assign(b, { rag: "green", reasons: [], what_if: null, not_collected: [], sources: b.sources.filter((s: { ok: boolean }) => s.ok), didnt_run: b.didnt_run.slice(0, 1) }));
  await change(page, "changes", (b) => { b.findings.not_checked = []; });
  await page.goto(`/scans/${LATEST}`);
  await expect(brief(page).getByRole("heading", { level: 2 })).toHaveText("Green, but not everything was checked. No rating rule fired.");
  await expect(brief(page)).toContainText("1 check didn't run (turned off, skipped or added to the app since), so what it looks for is unknown.");
});

test("a green rating whose Changes failed to load stays plain Green, and an answer with parts missing is never good news", async ({ page }) => {
  let broken = false;
  await change(page, "overview", (b) => {
    Object.assign(b, { rag: "green", reasons: [], what_if: null, not_collected: [], didnt_run: [], sources: b.sources.filter((s: { ok: boolean }) => s.ok) });
    if (broken) for (const k of ["sources", "didnt_run"]) delete b[k];
  });
  await page.route(/\/api\/scans\/[^/]+\/changes(\?|$)/, async (r) => {
    if (!broken) return r.fulfill({ status: 500, json: { error: "boom" } });
    const response = await r.fetch(), body = await response.json();
    delete body.findings;
    return r.fulfill({ response, json: body });
  });
  await change(page, "findings", (b) => { if (broken) delete b.issues; });
  await page.goto(`/scans/${LATEST}`);
  const h = brief(page).getByRole("heading", { level: 2 });
  await expect(h).toHaveText("Green. No rating rule fired.");
  await expect(h.locator(".rag-text-green")).toHaveCount(0);
  await expect(brief(page)).toContainText("Couldn't load what changed, or what this scan didn't check: boom");
  broken = true;
  await page.reload();
  await expect(h).toHaveText("Green, but not everything was checked. No rating rule fired.");
  await expect(brief(page)).toContainText("Not known: which sources were collected; which checks didn't run; which earlier findings and ports weren't checked.");
  await expect(brief(page)).toContainText("Part of this comparison is missing, so more may have changed.");
  await expect(brief(page)).toContainText("Couldn't load the findings: the answer has no list of issues.");
  await expect(page.getByText(/Nothing above low severity|Nothing came back/)).toHaveCount(0);
});

test("no earlier scan: it compares with nothing", async ({ page }) => {
  await page.goto(`/scans/${OLDEST}`);
  await expect(brief(page)).toContainText("No earlier scan to compare with.");
  await expect(brief(page).getByText(/came back|new finding|fixed/)).toHaveCount(0);
});

test("a part that fails to load says so and claims nothing, and Try again brings it back", async ({ page }) => {
  let down = "findings";
  await page.route(/\/api\/scans\/[^/]+\/(findings|changes|overview)(\?|$)/, (r) => new URL(r.request().url()).pathname.endsWith(down) ? r.fulfill({ status: 500, json: { error: "boom" } }) : r.fallback());
  await page.goto(`/scans/${LATEST}`);
  const alert = brief(page).getByRole("alert");
  await expect(alert).toContainText("Couldn't load the findings: boom");
  await expect(page.getByText(/Nothing above low severity/)).toHaveCount(0);
  await expect(next(page)).toHaveCount(0);
  down = "changes";
  await alert.getByRole("button", { name: "Try again" }).click();
  await expect(brief(page).locator(".wl-row")).toHaveCount(3);
  await page.reload();
  await expect(alert).toHaveCount(1);
  await expect(alert).toContainText("Couldn't load what changed, or what this scan didn't check: boom");
  await expect(brief(page).getByText(/came back|new finding|\d fixed/)).toHaveCount(0);
  down = "overview";
  await page.reload();
  const whole = page.getByRole("alert").filter({ hasText: "Couldn't load the overview: boom" });
  await expect(whole).toBeVisible();
  down = "nothing";
  await whole.getByRole("button", { name: "Try again" }).click();
  await expect(brief(page)).toBeVisible();
});

test.describe("on a phone", () => {
  test.use({ viewport: { width: 390, height: 844 } });
  for (const layout of LAYOUTS) for (const colour of COLOURS) {
    test(`${layout} · ${colour}: the verdict is on the first screen, and nothing scrolls sideways`, async ({ page }) => {
      await look(page, layout, colour);
      await page.goto(`/scans/${LATEST}`);
      await expect(brief(page).locator(".wl-row")).toHaveCount(3);
      const h = (await brief(page).getByRole("heading", { level: 2 }).boundingBox())!;
      expect(h.y + h.height).toBeLessThan(844);
      await fits(page);
    });
  }
});

for (const width of [1440, 390]) test(`long titles from a scanner wrap, and are shown as text, at ${width}px`, async ({ page }) => {
  await page.setViewportSize({ width, height: 900 });
  const evil = `<img src=x onerror="window.pwned=1"> ${"averylongnamewithoutabreak".repeat(12)}`;
  await change(page, "findings", (b) => { b.issues[0].title = evil; });
  await page.goto(`/scans/${LATEST}`);
  const t = brief(page).locator(".wl-title", { hasText: "<img src=x" });
  await expect(t).toBeVisible();
  expect(await t.evaluate((e) => e.scrollWidth <= e.clientWidth && e.clientWidth > 150)).toBe(true);
  await expect(brief(page).locator("img")).toHaveCount(0);
  expect(await page.evaluate(() => (window as { pwned?: number }).pwned)).toBeUndefined();
  await fits(page);
});

test("the links work in the public demo", async ({ page }) => {
  await look(page, "rail", "amber");
  await page.goto(`http://127.0.0.1:${process.env.ASM_E2E_DEMO_PORT || "8491"}/index.html#/c/quarry`);
  await expect(brief(page).getByRole("heading", { level: 2 })).toHaveText("Green, but not everything was checked. No rating rule fired.");
  await brief(page).getByRole("button", { name: "7 of 8 passive sources" }).click();
  await expect(card(page, "What the scan saw, and what it couldn't").getByRole("heading", { level: 2 })).toBeInViewport();
  await page.goto(`http://127.0.0.1:${process.env.ASM_E2E_DEMO_PORT || "8491"}/index.html#/c/kestrel`);
  await brief(page).getByRole("button", { name: "1 new finding" }).click();
  await expect(page).toHaveURL(/tab=changes.*#\/c\/kestrel$/);
  await expect(card(page, "New findings (1)")).toBeVisible();
  await page.goBack();
  await brief(page).locator(".wl-row").first().click();
  await expect(page.getByRole("dialog", { name: "Detail" })).toBeVisible();
});

for (const [layout, colour] of [["rail", "amber"], ["sidebar", "violet"], ["chapters", "emerald"], ["original", "classic"]]) for (const mode of ["light", "dark"]) {
  test(`axe: ${layout} · ${colour} · ${mode}, red and green, counts open`, async ({ page }) => {
    let green = false;
    await change(page, "overview", (b) => { if (green) Object.assign(b, { rag: "green", reasons: [], what_if: null, not_collected: [], didnt_run: [], sources: b.sources.filter((s: { ok: boolean }) => s.ok) }); });
    await change(page, "changes", (b) => { if (green) b.findings.not_checked = []; });
    await page.emulateMedia({ colorScheme: mode as "light" | "dark" });
    await look(page, layout, colour, mode);
    for (green of [false, true]) {
      await page.goto(`/scans/${LATEST}?glance=open`);
      await expect(brief(page).getByRole("heading", { level: 2 })).toContainText(green ? "Green." : "At risk.");
      await page.waitForLoadState("networkidle");
      const { violations } = await new AxeBuilder({ page }).include(".ov-brief").include(".ov-glance").withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
      expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`)).toEqual([]);
    }
  });
}
