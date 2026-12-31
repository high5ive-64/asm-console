import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST, OLDEST } from "./helpers";

// Small text on Scans, Settings, AI, Reports and Files: what each page says before you act. Answers are changed in the
// response, never in the shared database.
test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));

/** Let React draw what just arrived, so an "it isn't there" check can fail. */
const twoFrames = (page: Page) => page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));

// ---- Scans
const daysBack = (n: number) => { const d = new Date(); d.setHours(12, 0, 0, 0); d.setDate(d.getDate() - n); return d.toISOString(); };
const scan = (id: string, status: string, finished_at: string | null) =>
  ({ id, root_domain: "acme.com", status, created_at: daysBack(0), started_at: null, finished_at, options: {} });
async function openHome(page: Page, scans: object[], hist: Record<string, object>) {
  await page.route("**/api/scans", (r) => r.fulfill({ json: { scans } }));
  await page.route("**/api/history", (r) => r.fulfill({ json: { scans: hist } }));
  await page.goto("/");
}
const latest = (page: Page) => page.getByRole("region", { name: "Latest scan" });

test("Scans: the latest finished scan says how old it is and what needs you, with no request per scan", async ({ page }) => {
  const asked: string[] = [];
  page.on("request", (r) => { if (/\/api\/scans\/./.test(r.url())) asked.push(r.url()); });
  await openHome(page, [scan("s-running", "running", null), scan("s-done", "completed", daysBack(27)), scan("s-old", "completed", daysBack(60))], {
    "s-done": { rag: "red", values: { high_findings: 3, unknown_hosts: 1 }, severity: {} },
    "s-old": { rag: "green", values: { high_findings: 0, unknown_hosts: 0 }, severity: {} },
  });
  await expect(latest(page)).toContainText("acme.com");
  await expect(latest(page)).toContainText("27 days ago");
  await expect(latest(page)).toContainText("red");
  await expect(latest(page).getByRole("link", { name: "3 high or critical findings" })).toHaveAttribute("href", "/scans/s-done?tab=findings&severity=critical%2Chigh");
  await expect(latest(page).getByRole("link", { name: "1 unknown host" })).toHaveAttribute("href", "/scans/s-done?tab=triage&stage=identify&hide_cmdb=true");
  expect(asked).toEqual([]);
});

test("Scans: nothing high or unknown is said plainly, and a scan that didn't finish cleanly says so", async ({ page }) => {
  await openHome(page, [scan("s1", "completed_with_errors", daysBack(0))], { s1: { rag: "amber", values: { high_findings: 0, unknown_hosts: 0 }, severity: {} } });
  await expect(latest(page)).toContainText("today");
  await expect(latest(page)).toContainText("No high or critical findings and no unknown hosts.");
  await expect(latest(page)).toContainText("Some checks didn't finish");
});

test("Scans: a finished scan that is running a stage again says so, not that checks didn't finish", async ({ page }) => {
  await openHome(page, [scan("s1", "running", daysBack(3))], { s1: { rag: "amber", values: { high_findings: 2, unknown_hosts: 0 }, severity: {} } });
  await expect(latest(page)).toContainText("It is running again, so these figures may change.");
  await expect(latest(page)).not.toContainText("didn't finish");
});

test("Scans: each link opens a list with as many entries as it says, hosts under investigation included", async ({ page }) => {
  const statuses = page.locator('select[aria-label^="Asset status for "]');
  await page.goto("/");
  await page.evaluate(() => localStorage.setItem("asm-work-lens", "fix"));     // By fix leaves out hosts with no findings, so the link must not open there
  const unknown = latest(page).getByRole("link", { name: /unknown hosts?$/ });
  const n = parseInt((await unknown.textContent())!, 10);
  await unknown.click();
  await expect(statuses).toHaveCount(n);
  expect(await statuses.evaluateAll((els) => els.map((e) => (e as HTMLSelectElement).value))).toContain("investigating");   // the seed has one: it is counted, so it is listed

  await page.goto(`/scans/${LATEST}?tab=overview`);   // the Overview's own link opens the same list
  await page.getByText(/hosts? not in the CMDB/).first().click();
  await expect(statuses).toHaveCount(n);

  await page.goto("/");
  const high = latest(page).getByRole("link", { name: /high or critical findings?$/ });
  const m = parseInt((await high.textContent())!, 10);
  await high.click();
  await expect(page.getByText(new RegExp(`\\(${m} findings?\\)`))).toBeVisible();
});

test("Scans: no finished scan, no summary", async ({ page }) => {
  await openHome(page, [scan("s1", "running", null)], {});
  await expect(page.getByRole("table")).toBeVisible();
  await expect(latest(page)).toHaveCount(0);
});

test("Scans: the reminder about keys sits below the list", async ({ page }) => {
  await page.goto("/");
  const reminder = page.getByText("Discovery works best with API keys");
  await expect(reminder).toBeVisible();
  await expect(page.getByRole("table")).toBeVisible();
  expect((await reminder.boundingBox())!.y).toBeGreaterThan((await page.getByRole("table").boundingBox())!.y);
});

// ---- Settings
const GROUPS = ["Exposure intelligence", "Cloud accounts (cloudlist)", "Discovery sources", "Notifications", "Ticketing (Mobilize)"];

test("Settings: a jump link moves the keyboard to its group", async ({ page }) => {
  await page.goto("/settings");
  const links = page.getByRole("navigation", { name: "Groups on this page" }).getByRole("link");
  await expect(links).toHaveText(GROUPS);
  for (const name of GROUPS) {
    await links.filter({ hasText: name }).press("Enter");
    await expect(page.getByRole("heading", { name, exact: true })).toBeFocused();
    await expect(page.getByRole("heading", { name, exact: true })).toBeInViewport();
  }
  await page.keyboard.press("Tab");   // the next stop is inside the group, not back at the top
  expect(await page.evaluate(() => document.activeElement?.closest("section.stack")?.querySelector("h2")?.textContent)).toBe("Ticketing (Mobilize)");
});

test("Settings: a copied link to a group opens there, and changing tabs doesn't pull the keyboard back", async ({ page }) => {
  await page.goto("/settings#group-ticketing");
  await expect(page.getByRole("heading", { name: "Ticketing (Mobilize)" })).toBeFocused();
  await expect(page.getByRole("heading", { name: "Ticketing (Mobilize)" })).toBeInViewport();
  await page.getByRole("tab", { name: "Defaults" }).click();
  await page.getByRole("tab", { name: "Sources & keys" }).click();
  await expect(page.getByRole("heading", { name: "Notifications", exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Sources & keys" })).toBeFocused();
});

test("Settings: Back from AI models returns to the group you were at", async ({ page }) => {
  await page.route("**/api/ai/config", (r) => r.fulfill({ json: { configured: false, model: "" } }));
  await page.goto("/settings#group-ticketing");
  await expect(page.getByRole("heading", { name: "Ticketing (Mobilize)" })).toBeFocused();
  await page.getByRole("link", { name: /Set up AI/ }).click();
  await expect(page.getByRole("tab", { name: "AI models" })).toHaveAttribute("aria-selected", "true");
  await page.goBack();
  await expect(page).toHaveURL(/\/settings#group-ticketing$/);
  await expect(page.getByRole("tab", { name: "Sources & keys" })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("heading", { name: "Ticketing (Mobilize)" })).toBeFocused();
});

// ---- AI
const NO_MODEL = "No AI model is set up for these summaries, so Generate won't work yet.";
const feature = (provider_id: string | null, model: string | null) => ({ provider_id, model });
const providers = (features: object) => ({ providers: [], kinds: [], features });

test("AI: with no model it says so first, and links to Settings → AI models", async ({ page }) => {
  await page.route("**/api/ai/providers", (r) => r.fulfill({ json: providers({ board_narrative: feature(null, null), appendix: feature(null, null) }) }));
  await page.goto(`/scans/${LATEST}?tab=ai`);
  await expect(page.getByText(NO_MODEL)).toBeVisible();
  await page.getByRole("link", { name: "Set one up in Settings" }).click();
  await expect(page).toHaveURL(/\/settings\/ai$/);
  await expect(page.getByRole("tab", { name: "AI models" })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("heading", { name: "Local AI models" })).toBeVisible();
});

test("AI: the sidebar's Set up AI link opens AI models", async ({ page }) => {
  await page.route("**/api/ai/config", (r) => r.fulfill({ json: { configured: false, model: "" } }));
  await page.goto("/");
  await page.getByRole("link", { name: /Set up AI/ }).click();
  await expect(page.getByRole("tab", { name: "AI models" })).toHaveAttribute("aria-selected", "true");
});

test("AI: it says nothing with a model set up, while loading, or when the check fails", async ({ page }) => {
  let answer: () => void = () => {};
  const held = new Promise<void>((r) => { answer = r; });
  await page.route("**/api/ai/providers", async (r) => { await held; await r.fulfill({ json: providers({ board_narrative: feature(null, null), appendix: feature("p1", "m") }) }); });
  await page.goto(`/scans/${LATEST}?tab=ai`);
  await expect(page.getByRole("button", { name: "Generate" }).first()).toBeVisible();
  await expect(page.getByText(NO_MODEL)).toHaveCount(0);   // still loading
  const done = page.waitForResponse("**/api/ai/providers");
  answer();
  await (await done).finished();
  await twoFrames(page);
  await expect(page.getByText(NO_MODEL)).toHaveCount(0);   // one of the two has a model
  await page.unrouteAll({ behavior: "wait" });
  await page.route("**/api/ai/providers", (r) => r.fulfill({ status: 500, json: { error: "no" } }));
  const failed = page.waitForResponse("**/api/ai/providers");
  await page.reload();
  await (await failed).finished();
  await expect(page.getByRole("button", { name: "Generate" }).first()).toBeVisible();
  await twoFrames(page);
  await expect(page.getByText(NO_MODEL)).toHaveCount(0);
});

// ---- Reports
test("Reports: pick by reader, and the one for outsiders is always redacted", async ({ page }) => {
  await page.addInitScript(() => { window.open = () => null; });   // Generate PDF opens a tab; only the request matters here
  const built: string[] = [];
  await page.route("**/report?*", (r) => { built.push(new URL(r.request().url()).search); return r.fulfill({ body: "x", contentType: "application/octet-stream" }); });
  await page.goto(`/scans/${LATEST}?tab=reports`);
  const readers = page.getByRole("group", { name: "Who will read it?" });
  const team = readers.getByRole("button", { name: /Your team/ });
  const outside = readers.getByRole("button", { name: /Someone outside/ });
  await expect(team).toContainText("keep inside your team");
  await expect(outside).toContainText("leaves your team");
  await expect(team).not.toContainText(/board/i);   // the board is named once, on the redacted one
  await expect(outside).toContainText(/board/i);
  await expect(team).toHaveAttribute("aria-pressed", "true");
  const redact = page.getByRole("checkbox", { name: /Redact host names and IPs/ });
  await expect(redact).not.toBeChecked();

  await outside.click();
  await expect(outside).toHaveAttribute("aria-pressed", "true");
  await expect(redact).toBeChecked();
  await expect(redact).toBeDisabled();
  await page.getByRole("button", { name: "Generate & download zip" }).click();
  await expect.poll(() => built).toEqual(["?kind=share-zip&redacted=1"]);

  await team.click();   // the full report keeps its optional redaction
  await expect(redact).toBeEnabled();
  await redact.check();
  await page.getByRole("button", { name: "Generate PDF" }).click();
  await expect.poll(() => built.at(-1)).toBe("?kind=master&redacted=1");
});

// Redact must send what it shows, whenever a preview's answer arrives.
const redactBox = (page: Page) => page.getByRole("checkbox", { name: /Redact host names and IPs/ });
/** Holds the first answer about the full report, and records what each Generate asks for. */
async function slowFirstPreview(page: Page) {
  let release: () => void = () => {};
  const held = new Promise<void>((go) => { release = go; });
  let n = 0;
  await page.route("**/report/preview?kind=master", async (r) => { if (n++ === 0) await held; await r.continue(); });
  await page.addInitScript(() => { window.open = () => null; });   // Generate PDF opens a tab; only the request matters here
  const built: string[] = [];
  await page.route("**/report?*", (r) => { built.push(new URL(r.request().url()).search); return r.fulfill({ body: "x", contentType: "application/octet-stream" }); });
  await page.goto(`/scans/${LATEST}?tab=reports`);
  await expect.poll(() => n).toBe(1);
  return { built, answer: async () => {
    const late = page.waitForResponse("**/report/preview?kind=master");
    release();
    await (await late).finished();
    await twoFrames(page);
  } };
}

test("Reports: switching reports, a late answer never clears a Redact tick", async ({ page }) => {
  const { built, answer } = await slowFirstPreview(page);
  await page.getByRole("button", { name: /Someone outside/ }).click();
  await page.getByRole("button", { name: /Your team/ }).click();
  await expect(redactBox(page)).toBeEnabled();
  await expect(redactBox(page)).not.toBeChecked();
  await redactBox(page).check();
  await answer();
  await expect(redactBox(page)).toBeChecked();
  await page.getByRole("button", { name: "Generate PDF" }).click();
  await expect.poll(() => built).toEqual(["?kind=master&redacted=1"]);
});

test("Reports: there and back before the other report answers, a tick still holds", async ({ page }) => {
  const { built, answer } = await slowFirstPreview(page);
  await answer();
  let release: () => void = () => {};
  const held = new Promise<void>((go) => { release = go; });
  await page.route("**/report/preview?*", async (r) => { await held; await r.continue(); });
  await page.getByRole("button", { name: /Someone outside/ }).click();
  await page.getByRole("button", { name: /Your team/ }).click();
  await redactBox(page).check();
  const late = page.waitForResponse("**/report/preview?kind=master");
  release();
  await (await late).finished();
  await twoFrames(page);
  await expect(redactBox(page)).toBeChecked();
  await page.getByRole("button", { name: "Generate PDF" }).click();
  await expect.poll(() => built).toEqual(["?kind=master&redacted=1"]);
});

test("Reports: on a slow first load there is nothing to tick or generate until the answer arrives, then a tick is kept", async ({ page }) => {
  const { built, answer } = await slowFirstPreview(page);
  await twoFrames(page);
  await expect(redactBox(page)).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Generate/ })).toHaveCount(0);
  await answer();
  await redactBox(page).check();
  await page.getByRole("button", { name: "Generate PDF" }).click();
  await expect.poll(() => built).toEqual(["?kind=master&redacted=1"]);
});

test("Reports: while a report is being built, neither the Redact box nor the choice can change", async ({ page }) => {
  await page.addInitScript(() => { window.open = () => null; });
  let finish: () => void = () => {};
  const held = new Promise<void>((go) => { finish = go; });
  await page.route("**/report?*", async (r) => { await held; await r.fulfill({ body: "x", contentType: "application/octet-stream" }); });
  await page.goto(`/scans/${LATEST}?tab=reports`);
  await page.getByRole("button", { name: "Generate PDF" }).click();
  await expect(page.getByRole("button", { name: "Generating…" })).toBeVisible();
  await expect(redactBox(page)).toBeDisabled();
  await expect(page.getByRole("button", { name: /Someone outside/ })).toBeDisabled();
  finish();
  await expect(redactBox(page)).toBeEnabled();
  await expect(page.getByRole("button", { name: /Someone outside/ })).toBeEnabled();
});

test("Reports: when a report opens, a message says whether it has real names, even if you left the page meanwhile", async ({ page }) => {
  await page.addInitScript(() => { window.open = () => null; });
  let finish: () => void = () => {};
  const held = new Promise<void>((go) => { finish = go; });
  await page.route("**/report?*", async (r) => { await held; await r.fulfill({ body: "x", contentType: "application/octet-stream" }); });
  await page.goto(`/scans/${LATEST}?tab=reports`);
  await page.getByRole("button", { name: "Generate PDF" }).click();
  await page.getByRole("button", { name: "Export report" }).click();     // opens the tab afresh, box and all
  await redactBox(page).check();
  finish();
  await expect(page.getByText("Report ready, with real host names and IPs: keep it inside your team.")).toBeVisible();
  await page.getByRole("button", { name: "Generate PDF" }).click();
  await expect(page.getByText("Report ready, redacted.")).toBeVisible();
});

test("Reports: another scan starts from its own default, and a late answer about the last one changes nothing", async ({ page }) => {
  const { built, answer } = await slowFirstPreview(page);
  await page.evaluate((to) => { history.pushState({}, "", to); dispatchEvent(new PopStateEvent("popstate")); }, `/scans/${OLDEST}?tab=reports`);
  await expect(redactBox(page)).not.toBeChecked();
  await redactBox(page).check();
  await answer();
  await expect(redactBox(page)).toBeChecked();
  const asked = page.waitForRequest("**/report?*");
  await page.getByRole("button", { name: "Generate PDF" }).click();
  expect((await asked).url()).toContain(`/scans/${OLDEST}/report?kind=master&redacted=1`);
  expect(built).toHaveLength(1);
});

test("Reports: a preview that failed says so, and Try again loads it", async ({ page }) => {
  let n = 0;
  await page.route("**/report/preview?kind=master", (r) => (n++ === 0 ? r.fulfill({ status: 500, json: { error: "no" } }) : r.continue()));
  await page.goto(`/scans/${LATEST}?tab=reports`);
  await expect(page.getByRole("alert")).toContainText("Couldn't load what the report will contain");
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("button", { name: "Generate PDF" })).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("Reports: when a preview fails there is no Redact box to mislead and nothing to generate", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=reports`);
  await expect(redactBox(page)).toBeVisible();
  await page.route("**/report/preview?kind=share-zip", (r) => r.fulfill({ status: 500, json: { error: "no" } }));
  const failed = page.waitForResponse("**/report/preview?kind=share-zip");
  await page.getByRole("button", { name: /Someone outside/ }).click();
  await failed;
  await twoFrames(page);
  await expect(redactBox(page)).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Generate/ })).toHaveCount(0);
  await page.getByRole("button", { name: /Your team/ }).click();   // back to one that works: its own default, as shown
  await expect(redactBox(page)).toBeEnabled();
  await expect(redactBox(page)).not.toBeChecked();
});

// ---- Files
test("Files: a folder says which checks filled it, from the stage list; an unknown or nested one says nothing", async ({ page }) => {
  const dir = (path: string) => ({ name: path.split("/").at(-1), path, dir: true, size: null, modified: daysBack(1), children: 2 });
  await page.route("**/files?path=*", (r) => {
    const inside = new URL(r.request().url()).searchParams.get("path");
    return r.fulfill({ json: { entries: inside ? [dir(`${inside}/tls`)] : [dir("bbot"), dir("logs"), dir("tls")] } });
  });
  await page.goto(`/scans/${LATEST}?tab=files`);
  const rows = page.locator(".file-entries li");
  await expect(rows.filter({ hasText: "tls" }).locator(".fe-about")).toHaveText("TLS and certificates · Deep TLS review (testssl.sh)");
  await expect(rows.filter({ hasText: "bbot" }).locator(".fe-about")).toContainText("Subdomain takeover (dnsReaper)");   // one of its tools writes here
  await expect(rows.filter({ hasText: "logs" }).locator(".fe-about")).toHaveCount(0);
  await rows.filter({ hasText: "logs" }).getByRole("button").click();
  await expect(rows).toHaveCount(1);
  await expect(page.locator(".fe-about")).toHaveCount(0);
});
