import { expect, test } from "@playwright/test";

// The static public demo (#185): built and served with no backend by e2e/demo-server.mjs. It is GitHub Pages' situation, so
// routes live in the hash and the data is fetched as plain files.
test.use({ baseURL: `http://127.0.0.1:${process.env.ASM_E2E_DEMO_PORT || "8491"}`, storageState: { cookies: [], origins: [] } });

const html = (page: import("@playwright/test").Page) => page.locator("html");
const nav = (page: import("@playwright/test").Page) => page.getByRole("navigation", { name: "Main" });
const COMPANIES = [["Acme", "acme.com"], ["Brightlane", "brightlane.example"], ["Kestrel Health", "kestrel-health.example"], ["Quarry Bank", "quarry-bank.example"], ["Lumen Logistics", "lumen-logistics.example"]];

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.removeItem("asm-theme-prefs"));
});

test("the demo opens on a scans list with the Amber rail and five invented companies", async ({ page }) => {
  await page.goto("/index.html");
  await expect(html(page)).toHaveAttribute("data-layout", "rail");
  await expect(html(page)).toHaveAttribute("data-design", "amber");
  await expect(nav(page)).toBeVisible();
  for (const [label, domain] of COMPANIES) {
    await expect(page.getByRole("heading", { name: new RegExp(`${label}\\s+${domain.replace(".", "\\.")}`) })).toBeVisible();
    await expect(page.getByRole("heading", { name: new RegExp(domain.replace(".", "\\.")) })).toHaveCount(1);
  }
  expect(COMPANIES.slice(1).every(([, d]) => d.endsWith(".example"))).toBe(true);
});

test("each company shows its own scan history, and the ratings differ", async ({ page }) => {
  await page.goto("/index.html");
  const rows = (domain: string) => page.locator("section.card", { has: page.getByRole("heading", { name: new RegExp(domain.replace(".", "\\.")) }) }).locator("tbody tr");
  expect(await rows("brightlane.example").count()).toBeGreaterThanOrEqual(5);
  expect(await rows("quarry-bank.example").count()).toBeGreaterThanOrEqual(4);
  const latest = async (domain: string) => (await rows(domain).first().locator(".rag-pill").textContent())?.trim();
  expect(await latest("quarry-bank.example")).toBe("green");
  expect(await latest("kestrel-health.example")).toBe("red");
  expect(await latest("brightlane.example")).toBe("amber");
});

test("a company opens in the hash route; its sections, scan button and reload follow it", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "rail", color: "amber", rail: "pinned", work: false })));   // expanded, so the scan button's text is on screen
  await page.goto("/index.html");
  await page.locator("section.card", { has: page.getByRole("heading", { name: /Kestrel Health/ }) }).getByRole("button", { name: "Open latest scan" }).click();
  await expect(page).toHaveURL(/#\/c\/kestrel$/);
  await expect(page.getByRole("heading", { level: 1, name: "kestrel-health.example" })).toBeVisible();
  await expect(nav(page).getByRole("link", { name: /kestrel-health\.example/ })).toBeVisible();   // the scan button names the open company
  await nav(page).getByRole("button", { name: /^Exposure/ }).click();
  await expect(page).toHaveURL(/\?sec=exposure#\/c\/kestrel$/);   // the query keeps the section, the hash keeps the company
  await expect(page.getByText("Exposed services", { exact: true })).toBeVisible();
  await page.reload();
  await expect(page.getByRole("heading", { level: 1, name: "kestrel-health.example" })).toBeVisible();
  await expect(page.getByText("Exposed services", { exact: true })).toBeVisible();
});

test("switching company loads that company's data, not the last one's", async ({ page }) => {
  await page.goto("/index.html#/c/kestrel");
  await expect(page.getByRole("heading", { level: 1, name: "kestrel-health.example" })).toBeVisible();
  await page.getByRole("link", { name: "All scans", exact: false }).first().click();
  await page.locator("section.card", { has: page.getByRole("heading", { name: /Quarry Bank/ }) }).getByRole("button", { name: "Open latest scan" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "quarry-bank.example" })).toBeVisible();
  await expect(page.getByText("kestrel-health.example")).toHaveCount(0);   // nothing of the company that was open before
  await nav(page).getByRole("button", { name: /^Hygiene/ }).click();
  await expect(page).toHaveURL(/\?sec=hygiene#\/c\/quarry$/);
  await expect(page.getByText("Email security posture", { exact: true })).toBeVisible();
});

test("Settings offers only Appearance; Original isn't a choice, and the layout changes", async ({ page }) => {
  await page.goto("/index.html#/settings");
  await expect(page.getByRole("radio", { name: /^Original/ })).toHaveCount(0);
  await page.getByRole("radio", { name: /^Sidebar/ }).click();
  await expect(html(page)).toHaveAttribute("data-layout", "sidebar");
  await expect(nav(page).getByText("Workspace")).toBeVisible();
});

test("the demo installs a pasted theme but has no address field, because it has no server to fetch it (#182)", async ({ page }) => {
  await page.goto("/index.html#/settings");
  await expect(page.getByLabel("Or an https address")).toHaveCount(0);
  const t = { format: 1, id: "midnight", label: "Midnight", version: "1.0.0", scheme: "dark", base: "violet",
    tokens: { "--bg": "#0b0d14", "--panel": "#171a24", "--panel-2": "#1d2130", "--text": "#eceef6", "--muted": "#9ba1b6", "--border": "#262a3a", "--accent": "#00c2a8", "--accent-ink": "#04140a" } };
  await page.getByLabel("Paste a theme").fill(JSON.stringify(t));
  await page.getByRole("button", { name: "Review pasted theme" }).click();
  await page.getByRole("button", { name: "Install" }).click();
  await page.getByRole("button", { name: "Use Midnight" }).click();
  await expect(html(page)).toHaveAttribute("data-design", "violet");
  expect(await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--accent").trim())).toBe("#00c2a8");
  await expect(page.getByRole("button", { name: /Check Midnight/ })).toHaveCount(0);
});

test("a saved Original layout opens as the Rail; New scan explains itself", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "violet", rail: "hover", work: false })));
  await page.goto("/index.html#/scans/new");
  await expect(html(page)).toHaveAttribute("data-layout", "rail");
  await expect(html(page)).toHaveAttribute("data-design", "violet");
  await expect(page.getByText(/needs the full app/)).toBeVisible();
});

test("an empty stylesheet and an empty data file from the CDN don't break the page (#188)", async ({ page }) => {
  let css = 0, data = 0;
  await page.route("**/assets/app-*.css", (route) => (css++ === 0 ? route.fulfill({ status: 200, contentType: "text/css", body: "" }) : route.continue()));
  await page.route("**/assets/companies/index.json", (route) => (data++ === 0 ? route.fulfill({ status: 200, contentType: "application/json", body: "" }) : route.continue()));
  await page.goto("/index.html");
  await expect(page.getByRole("heading", { name: /Kestrel Health/ })).toBeVisible();   // the data retry
  await expect.poll(() => page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--bg").trim())).not.toBe("");   // the stylesheet retry
  await expect(html(page)).toHaveAttribute("data-layout", "rail");
  expect(css).toBeGreaterThanOrEqual(2);
});

test("the Overview slide-outs work in the demo too, on the data it carries (#192)", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "rail", color: "amber", rail: "pinned", work: false })));
  await page.goto("/index.html?sec=exposure#/c/kestrel");
  await page.getByRole("button", { name: /^Own hosts/ }).click();
  const drawer = page.getByRole("dialog", { name: "Detail" });
  await expect(drawer.getByText(/^Own hosts · \d+$/)).toBeVisible();
  await expect(drawer.locator(".reflink").first()).toBeVisible();
  await page.keyboard.press("Escape");
  await page.goto("/index.html?sec=threats#/c/kestrel");
  await page.locator(".radar-hit").first().click();
  await expect(drawer.locator(".dtype", { hasText: "ATT&CK tactic" })).toBeVisible();
});

test("the posture card explains its rating in the demo too (#193)", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "rail", color: "amber", rail: "pinned", work: false })));
  await page.goto("/index.html#/c/kestrel");
  await page.locator(".kpibig", { hasText: "Security posture" }).click();
  await page.locator("#rd-why > summary").click();   // the explainers start folded
  await expect(page.getByRole("heading", { name: /^Red rules · \d+ of \d+ fired$/ })).toBeVisible();
  await expect(page.getByText(/Close the \d+ red rules?/).first()).toBeVisible();   // in the hero and again under "Why this verdict"
  await expect(page.getByTestId("risk-dashboard")).toBeVisible();
});

test("the Work tab shows identification progress and a host's brief in the demo, AI steps off (#194)", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "rail", color: "amber", rail: "pinned", work: false })));
  await page.goto("/index.html#/c/kestrel");
  await expect(page.locator(".kpibig").first()).toBeVisible();   // the company has loaded; a click before that is lost on a slow runner
  await page.goto("/index.html?tab=triage#/c/kestrel");
  await expect(page.getByRole("group", { name: "Identification progress" })).toContainText(/\d+ of \d+ hosts identified/);
  await page.locator(".brief-link").first().getByRole("button", { name: /^(Brief|Escalate)/ }).click();
  const drawer = page.getByRole("dialog", { name: "Detail" });
  await expect(drawer.locator(".brief-score")).toContainText(/\d+\/100/);
  await expect(drawer.getByRole("region", { name: /^Step 4/ })).toBeVisible();   // identify, criticality, owner, escalate
  await expect(drawer.getByRole("button", { name: "Suggest steps with AI" })).toBeDisabled();   // no model in the demo
});

test("Work opens on the dashboard in the demo, and a tile opens the filtered queue (#215)", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "rail", color: "amber", rail: "pinned", work: false })));
  await page.goto("/index.html#/c/kestrel");
  await expect(page.locator(".kpibig").first()).toBeVisible();
  await page.locator("nav button", { hasText: /^Work/ }).first().click();
  await expect(page.getByRole("tab", { name: "Dashboard", selected: true })).toBeVisible();
  const n = Number(await page.locator('[data-kpi="queue"] .wd-kpi-n').innerText());
  expect(n).toBeGreaterThan(0);
  await page.locator('[data-kpi="queue"]').click();
  await expect(page.locator("table.triage tbody tr:not(.triage-detail-row)")).toHaveCount(n);
});

// #217: the By fix lens reads the demo's `fixes`, with no backend behind it.
test("the demo's Work → Host decisions groups by fix, and fits a phone", async ({ page }) => {
  await page.addInitScript(() => { localStorage.setItem("asm-work-lens", "fix"); localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "rail", color: "amber", rail: "pinned", work: false })); });
  await page.goto("/index.html#/c/kestrel");
  await page.goto("/index.html?tab=triage#/c/kestrel");
  const row = page.getByTestId("fix-row").first();
  await expect(row.locator(".fix-closes")).toHaveText(/^closes \d+ findings? · \d+ hosts? · \d+ owners?$/);
  await row.getByRole("button", { name: /^[▸▾]/ }).click();
  await expect(row.locator(".fix-host").first()).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});
