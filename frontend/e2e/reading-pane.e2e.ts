import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Locator, Page, Request } from "@playwright/test";
import type { Changes, Finding, FindingDetail, FindingsResponse, TriageHost } from "../src/api";
import { LATEST } from "./helpers";

test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));   // a reply still being mocked must not outlive its test

// "Try the new Work screens": the reading pane, the keys and deciding on several. Writes are answered by a stand-in for the server.
const API = `/api/scans/${LATEST}`, LIST = `/scans/${LATEST}?tab=findings`;
const prefs = (page: Page, over: object = {}) =>
  page.addInitScript((p) => { if (sessionStorage.getItem("seeded")) return; sessionStorage.setItem("seeded", "1"); localStorage.setItem("asm-theme-prefs", p); }, JSON.stringify({ rail: "hover", layout: "original", color: "classic", work: true, ...over }));
const get = async <T>(page: Page, sub: string) => (await (await page.request.get(API + sub)).json()) as T;
const pane = (page: Page) => page.getByRole("region", { name: "Current finding" });
const panel = (page: Page) => pane(page).getByRole("region", { name: "Your decision" });
const batch = (page: Page) => page.getByRole("region", { name: "Decide on the selected findings" });
/** What the list asked for before any of this was built. */
const TODAY = ["GET /candidates", "GET /changes", "GET /email-posture", "GET /findings"];
const rows = (page: Page): Locator => page.locator(".q-row");
const title = (row: Locator) => row.locator(".q-title");
const at = (page: Page, i: number) => title(rows(page).nth(i));
const current = (page: Page) => page.locator(".q-row [aria-current=true]");
const box = (row: Locator) => row.getByRole("checkbox");

/** `n` made-up urgent findings, one on each host, in order; PATCH changes them as the server would. */
async function server(page: Page, n = 5, over: (i: number) => Partial<Finding> = () => ({})) {
  const body = await get<FindingsResponse>(page, "/findings");
  const one = body.findings.find((f) => /pan-os/.test(f.title))!;
  const base = (await page.request.get(`${API}/findings/${one.id}`).then((r) => r.json())) as FindingDetail;
  body.findings = Array.from({ length: n }, (_, i) => ({ ...one, id: 9000 + i, title: `Problem ${i}`, group: `Problem ${i}`, issue: `issue-${i}`, hosts: [`h${i}.acme.com`], host: `h${i}.acme.com`, top_priority: false, note: null, risk: 99 - i / 100, ...over(i) }));
  const sent: Request[] = [], asked: number[] = [], state = { fail: false, lost: false, down: false, downAfterSave: false, tick: 0, gate: Promise.resolve() as Promise<unknown>, slow: new Map<number, Promise<unknown>>() };
  await page.route(new RegExp(`${API}/findings$`), async (route) => {
    if (route.request().method() === "GET") { await state.gate; return state.down ? route.fulfill({ status: 500, json: { error: "no answer" } }) : route.fulfill({ json: body }); }
    sent.push(route.request());
    if (state.fail) return route.fulfill({ status: 500, json: { error: "the disk is full" } });
    const b = route.request().postDataJSON();
    for (const f of body.findings) if (b.ids.includes(f.id)) Object.assign(f, { status: b.status, status_reason: b.reason ?? null, status_at: `T${++state.tick}`, ...("note" in b ? { note: b.note || null } : {}) });
    if (state.downAfterSave) state.down = true;
    if (state.lost) return route.abort();             // saved, and the reply never came
    return route.fulfill({ json: { updated: b.ids.length } });
  });
  await page.route(new RegExp(`${API}/findings/\\d+$`), async (route) => {
    const id = Number(/\d+$/.exec(route.request().url())![0]), f = body.findings.find((x) => x.id === id)!;
    asked.push(id);
    await state.slow.get(id);
    return route.fulfill({ json: { ...base, id, title: f.title, group: f.group, hosts: f.hosts, host: f.host, status: f.status, evidence: { observed: `evidence of ${id}` }, members: [] } });
  });
  await page.route(new RegExp(`${API}/changes$`), async (route) => {
    const response = await route.fetch(), c = (await response.json()) as Changes;
    c.findings!.not_checked = [];
    return route.fulfill({ response, json: c });
  });
  return { list: body.findings, body, sent, asked, state, of: (id: number) => body.findings.find((x) => x.id === id)! };
}
/** Answers the next reads of the findings only once what it returns is called. */
function hold(s: Awaited<ReturnType<typeof server>>): () => void {
  let release = () => {};
  s.state.gate = new Promise<void>((done) => { release = done; });
  return () => { s.state.gate = Promise.resolve(); release(); };
}
/** The focused row, the one marked current and the one in the pane are the same. */
async function agree(page: Page, name: string) {
  await expect(page.locator(".q-row [data-row]:focus")).toHaveText(name);
  await expect(current(page)).toHaveText(name);
  await expect(pane(page).getByRole("heading", { level: 3 })).toHaveText(name);
}
/** A host of this scan that can still be decided, without a ticket. */
const freeHost = async (page: Page) => (await get<{ hosts: TriageHost[] }>(page, "/triage")).hosts.find((x) => x.decision !== "not_ours" && !x.ticket)!.host;
const bodies = (sent: Request[]) => sent.map((r) => r.postDataJSON());
test("with the switch off it is today's list: the same requests, no new key, and nothing new on the page or in Settings", async ({ page }) => {
  await prefs(page, { work: undefined });
  const asked: string[] = [], writes: unknown[] = [];
  page.on("request", (r) => { const u = new URL(r.url()); if (u.pathname.startsWith(API)) asked.push(`${r.method()} ${u.pathname.slice(API.length)}${u.search}`); });
  await page.route(new RegExp(`${API}/findings$`), (route) => {
    if (route.request().method() === "GET") return route.continue();
    writes.push(route.request().postDataJSON());
    return route.fulfill({ json: { updated: 1 } });
  });
  await page.goto(LIST);
  await expect(page.locator(".fgroup-toggle").first()).toBeVisible();
  await page.waitForLoadState("networkidle");
  expect(asked.sort()).toEqual(TODAY);
  const look = () => page.evaluate(() => [document.querySelector("main")!.innerHTML, document.body.children.length, location.href, document.activeElement!.tagName]);
  const before = await look(), n = asked.length;
  for (const k of ["j", "k", "x", "r", "f", "n", "e", "u", "1", "?", "Enter"]) await page.keyboard.press(k);
  await page.waitForTimeout(300);                     // longer than the pane waits before it asks
  expect(await look()).toEqual(before);
  expect(asked).toHaveLength(n);
  await expect(page.locator("main :is([class*='q-'], [aria-keyshortcuts], .dc, [aria-haspopup=dialog])")).toHaveCount(0);
  // the dismissal form still saves on Enter there, as it always has
  await page.locator(".fgroup-toggle").first().click();
  await page.getByRole("button", { name: /false positive/i }).first().click();
  await page.locator("form.dismiss textarea").fill("looked");
  await page.locator("form.dismiss input[type=radio]").first().click();
  await page.keyboard.press("Enter");
  await expect.poll(() => writes.length).toBe(1);
  await page.goto("/settings/appearance");
  await expect(page.getByRole("checkbox", { name: "Try the new Work screens" })).toBeVisible();
  await expect(page.getByRole("checkbox", { name: /Single-letter keys/ })).toHaveCount(0);
});

test.describe("the pane", () => {
  test.beforeEach(({ page }) => prefs(page));

  test("shows the current row's finding: the rule's reason, what the scan saw, the decision, and the way to the full one", async ({ page }) => {
    await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await expect(pane(page).getByRole("heading", { name: "Problem 0" })).toBeVisible();
    await expect(pane(page)).toContainText(await rows(page).first().locator(".q-why").innerText());
    await expect(pane(page)).toContainText("evidence of 9000");
    await expect(panel(page).getByRole("button", { name: /^Real/ })).toBeVisible();
    await at(page, 2).click();                        // a click chooses, a second opens
    await expect(current(page)).toHaveText("Problem 2");
    await expect(pane(page)).toContainText("evidence of 9002");
    await expect(pane(page)).not.toContainText("evidence of 9000");
    await pane(page).getByRole("button", { name: /Open the full finding/ }).click();
    await expect(page.locator(".finding-page")).toContainText("Problem 2");
    await page.goBack();
    await expect(at(page, 2)).toBeFocused();
    await expect(pane(page).getByRole("heading", { name: "Problem 2" })).toBeVisible();
    await at(page, 2).click();
    await expect(page.locator(".finding-page")).toBeVisible();
  });

  test("doesn't ask about rows moved past, and a late answer never lands under another title", async ({ page }) => {
    const s = await server(page, 12);
    let release = () => {};
    s.state.slow.set(9000, new Promise<void>((r) => { release = r; }));
    await page.goto(LIST);
    await expect.poll(() => s.asked).toEqual([9000]);
    for (let i = 0; i < 9; i++) await page.keyboard.press("j");
    await expect(pane(page)).toContainText("evidence of 9009");
    expect(s.asked).toEqual([9000, 9009]);
    release();
    await page.waitForTimeout(150);
    await expect(pane(page)).toContainText("evidence of 9009");
    await expect(pane(page)).not.toContainText("evidence of 9000");
  });

  test("when what the scan saw can't be loaded it says so, and can try again", async ({ page }) => {
    await server(page);
    let fail = true;
    await page.route(new RegExp(`${API}/findings/9000$`), (r) => (fail ? r.fulfill({ status: 500, json: { error: "boom" } }) : r.fallback()));
    await page.goto(LIST);
    const alert = pane(page).getByRole("alert");
    await expect(alert).toContainText("Couldn't load what the scan saw");
    fail = false;
    await alert.getByRole("button", { name: "Try again" }).click();
    await expect(pane(page)).toContainText("evidence of 9000");
  });

  for (const width of [390, 1199]) test(`at ${width} px there is none, and a row opens the finding's page`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await server(page);
    await page.goto(LIST);
    await expect(at(page, 1)).toBeVisible();
    await expect(pane(page)).toHaveCount(0);
    await expect(current(page)).toHaveCount(0);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
    await at(page, 1).click();
    await expect(page.locator(".finding-page")).toContainText("Problem 1");
  });

  test("a row that wasn't checked shows what is known, with no decision and no box to tick", async ({ page }) => {
    await page.goto(`${LIST}&view=not_checked`);
    await expect(rows(page)).toHaveCount(1);
    await expect(pane(page)).toContainText("From an earlier scan");
    await expect(pane(page)).toContainText("nothing to decide");
    await expect(panel(page)).toHaveCount(0);
    await expect(rows(page).getByRole("checkbox")).toHaveCount(0);
    for (const k of ["x", "r", "f", "n", "e"]) await page.keyboard.press(k);
    await expect(page.getByRole("group", { name: /Mark as real|Not ours|Send to owner/ })).toHaveCount(0);
    await expect(page.getByText(/^\d+ selected/)).toHaveCount(0);
  });

  test("an empty queue keeps its own words, and there is no empty pane beside it", async ({ page }) => {
    await server(page, 0);
    await page.goto(LIST);
    await expect(page.locator(".q-empty").getByRole("heading")).toHaveText(/^Nothing here needs you, but/);
    await expect(pane(page)).toHaveCount(0);
  });

  test("Not ours opens the host's window over the list, with the keys off, and gives the focus back", async ({ page }) => {
    const h = await freeHost(page), s = await server(page, 2, () => ({ hosts: [h], host: h }));
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("n");
    await panel(page).getByRole("button", { name: `Decide on ${h} ›` }).click();
    const win = page.getByRole("dialog", { name: `Host decision: ${h}` });
    await expect(win.getByRole("button", { name: "Save" })).toBeVisible();
    await expect(page).toHaveURL(/tab=findings/);
    await win.getByRole("radio").first().focus();
    for (const k of ["j", "x", "r"]) await page.keyboard.press(k);
    await page.keyboard.press("Escape");
    await expect(win).toHaveCount(0);
    await expect(current(page)).toHaveText("Problem 0");
    await expect(box(rows(page).first())).not.toBeChecked();
    await expect(panel(page)).toBeFocused();
    expect(s.sent).toHaveLength(0);
  });

  test("once its host is saved as not ours the finding leaves, and the list moves on when the window closes", async ({ page }) => {
    const h = await freeHost(page);
    await server(page, 3, (i) => (i === 1 ? { hosts: [h], host: h } : {}));
    let mine: string | null = null;
    await page.route(new RegExp(`${API}/triage$`), async (route) => {
      if (route.request().method() === "PUT") { mine = route.request().postDataJSON().decision; return route.fulfill({ json: {} }); }
      const response = await route.fetch(), b = (await response.json()) as { hosts: TriageHost[] };
      if (mine) Object.assign(b.hosts.find((x) => x.host === h)!, { decision: mine });
      return route.fulfill({ response, json: b });
    });
    await page.goto(LIST);
    await expect(at(page, 0)).toHaveText("Problem 1");      // its host's real dates put it first
    await rows(page).first().getByRole("button", { name: h }).click();
    const win = page.getByRole("dialog", { name: `Host decision: ${h}` });
    await win.getByRole("radio", { name: /not ours/i }).first().check();
    await win.getByLabel("Note").fill("a supplier's");
    await win.getByRole("button", { name: "Save" }).click();
    await expect(rows(page)).toHaveCount(2);
    await expect(win).toBeVisible();
    await win.getByRole("button", { name: "Close" }).click();
    await agree(page, "Problem 0");
    await expect(page.locator(".sr-only[role=status]")).toHaveText("Problem 1 left this view.");
  });

  for (const [what, button, next] of [["stays", "Mark real", "Problem 2"], ["leaves", "Mark false positive", "Problem 3"]]) {
    test(`back from a decision on the finding's page, the focus, the current row and the pane agree when it ${what}`, async ({ page }) => {
      await server(page);
      await page.goto(LIST);
      await expect(current(page)).toHaveText("Problem 0");
      for (let i = 0; i < 2; i++) await page.keyboard.press("j");
      await page.keyboard.press("Enter");
      const on = page.locator(".finding-page").getByRole("region", { name: "Your decision" });
      await on.getByRole("button", { name: button === "Mark real" ? /^Real/ : /^False positive/ }).click();
      if (button !== "Mark real") await on.getByRole("radio").first().check();
      await on.getByRole("button", { name: button }).click();
      await expect(on.getByRole("status")).toContainText("Problem 2");
      await page.goBack();
      await expect(rows(page)).toHaveCount(what === "stays" ? 5 : 4);
      await agree(page, next);
      await page.keyboard.press("j");
      await agree(page, `Problem ${Number(next.slice(-1)) + 1}`);
    });
  }

  test("from the finding's page Not ours opens the same window, and nothing is left behind it", async ({ page }) => {
    const h = await freeHost(page);
    await server(page, 2, () => ({ hosts: [h], host: h }));
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("Enter");
    const on = page.locator(".finding-page").getByRole("region", { name: "Your decision" });
    await on.getByRole("button", { name: /^Not ours/ }).click();
    await on.getByRole("button", { name: `Decide on ${h} ›` }).click();
    const win = page.getByRole("dialog", { name: `Host decision: ${h}` });
    await expect(win.getByRole("button", { name: "Save" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(win).toHaveCount(0);
    await expect(on.getByRole("button", { name: /^Not ours/ })).toBeFocused();
    await page.goBack();
    await agree(page, "Problem 0");
  });

  test("on the finding's page too, a save refused after moving on names its finding", async ({ page }) => {
    const s = await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("Enter");
    const on = page.locator(".finding-page").getByRole("region", { name: "Your decision" });
    await on.getByRole("button", { name: /^Real/ }).click();
    s.state.fail = true;
    const release = hold(s);
    await on.getByRole("button", { name: "Mark real" }).click();
    await page.getByRole("button", { name: "Next finding" }).click();
    await expect(page.locator(".finding-page")).toContainText("Problem 1");
    release();
    await expect(page.locator(".toast")).toContainText("Problem 0: the disk is full");
    expect(bodies(s.sent)[0].ids).toEqual([9000]);
  });
});

test.describe("keys", () => {
  test.beforeEach(({ page }) => prefs(page));

  test("j and k move, x selects, Enter opens, and the ends hold", async ({ page }) => {
    await server(page, 3);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("k");
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("j");
    await expect(at(page, 1)).toBeFocused();
    await page.keyboard.press("x");
    await expect(box(rows(page).nth(1))).toBeChecked();
    await page.keyboard.press("x");
    await expect(box(rows(page).nth(1))).not.toBeChecked();
    for (let i = 0; i < 4; i++) await page.keyboard.press("j");
    await expect(at(page, 2)).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page.locator(".finding-page")).toContainText("Problem 2");
  });

  test("r, f, n and e show the choice and save nothing, held down or pressed twice", async ({ page }) => {
    const s = await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    for (const [k, name] of [["r", "Mark as real"], ["n", "Not ours"], ["e", "Send to owner"]]) {
      await page.keyboard.press(k);
      const group = panel(page).getByRole("group", { name });
      await expect(group).toBeFocused();
      await page.keyboard.down(k); await page.keyboard.down(k); await page.keyboard.up(k);
      await page.keyboard.press("Enter");             // not a button: nothing is saved and nothing opens
      await expect(group).toBeVisible();
    }
    await page.keyboard.press("f");
    const form = panel(page).getByRole("form", { name: /as false positive/ });
    await expect(form).toBeFocused();
    await page.keyboard.press("3");
    await expect(form.getByRole("radio").nth(2)).toBeChecked();
    await page.keyboard.press("1");
    await expect(form.getByRole("radio").nth(0)).toBeChecked();
    await page.keyboard.press("Escape");
    await expect(panel(page)).toBeFocused();          // what opened it was another choice, which has gone
    await page.keyboard.press("j");
    await expect(at(page, 1)).toBeFocused();
    await page.keyboard.press("f");
    await expect(form).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(at(page, 1)).toBeFocused();
    expect(s.sent).toHaveLength(0);
  });

  test("Enter on a reason doesn't save: that takes the button", async ({ page }) => {
    const s = await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("f");
    const form = panel(page).getByRole("form");
    await expect(form.getByRole("radio").first()).toBeVisible();
    await page.keyboard.press("1");
    await page.keyboard.press("Enter");
    await page.waitForTimeout(200);
    await expect(form.getByRole("button", { name: "Mark false positive" })).toBeVisible();
    expect(s.sent).toHaveLength(0);
    await form.getByRole("button", { name: "Mark false positive" }).focus();
    await page.keyboard.press("Enter");
    await expect.poll(() => s.sent.length).toBe(1);
  });

  test("they stay off while the header's More menu is open", async ({ page }) => {
    await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.getByRole("button", { name: "More actions" }).click();
    for (const k of ["j", "x", "r"]) await page.keyboard.press(k);
    await expect(page.locator(".more-panel")).toBeVisible();
    await expect(current(page)).toHaveText("Problem 0");
    await expect(box(rows(page).first())).not.toBeChecked();
    await expect(panel(page).locator(".dc-box")).toHaveCount(0);
  });

  test("Tab alone goes from the current row to its decision", async ({ page }) => {
    await server(page);
    await page.goto(LIST);
    await at(page, 2).focus();
    await expect(current(page)).toHaveText("Problem 2");
    const way = page.getByRole("button", { name: "Go to the decision" });
    await expect(way).toHaveCount(1);
    for (let i = 0; i < 4 && !(await way.evaluate((e) => e === document.activeElement)); i++) await page.keyboard.press("Tab");
    await expect(way).toBeFocused();
    expect((await way.boundingBox())!.width).toBeGreaterThan(40);      // seen, once it has the focus
    await page.keyboard.press("Enter");
    await expect(panel(page)).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(panel(page).getByRole("button", { name: /^Real/ })).toBeFocused();
  });

  test("a held key doesn't open a choice", async ({ page }) => {
    await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.evaluate(() => document.dispatchEvent(new KeyboardEvent("keydown", { key: "r", repeat: true, bubbles: true })));
    await page.evaluate(() => document.dispatchEvent(new KeyboardEvent("keydown", { key: "f", isComposing: true, bubbles: true })));
    await page.waitForTimeout(50);
    await expect(panel(page).locator(".dc-box")).toHaveCount(0);
  });

  test("they stay out of fields, chords, the palette and the ticket panel", async ({ page }) => {
    const hosts = (await get<{ hosts: TriageHost[] }>(page, "/triage")).hosts, h = hosts.find((x) => x.decision !== "not_ours" && !x.ticket)!.host;
    await server(page, 5, () => ({ hosts: [h], host: h }));
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.getByLabel("Search findings").focus();
    await page.keyboard.type("problem");
    await expect(page.getByLabel("Search findings")).toHaveValue("problem");
    await expect(current(page)).toHaveText("Problem 0");
    await page.getByLabel("Group by").focus();
    await page.keyboard.press("j");
    await expect(current(page)).toHaveText("Problem 0");
    await at(page, 0).focus();
    for (const chord of ["Control+j", "Meta+j", "Alt+j", "Control+x"]) await page.keyboard.press(chord);
    await expect(current(page)).toHaveText("Problem 0");
    await expect(box(rows(page).first())).not.toBeChecked();
    await page.keyboard.press("Control+k");
    await expect(page.getByRole("dialog", { name: "Command palette" })).toBeVisible();
    await page.getByRole("dialog", { name: "Command palette" }).locator("li").first().evaluate(() => (document.activeElement as HTMLElement).blur());
    await page.keyboard.press("j");
    await page.keyboard.press("Escape");
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("f");
    await panel(page).getByLabel(/What did you check/).fill("half a story");
    await page.keyboard.press("j");
    await expect(current(page)).toHaveText("Problem 0");
    await expect(panel(page).getByLabel(/What did you check/)).toHaveValue("half a storyj");
    await page.keyboard.press("Escape");
    await page.keyboard.press("e");
    await panel(page).getByRole("button", { name: /^Check the ticket for/ }).click();
    const ticket = page.getByRole("dialog", { name: /New ticket/ });
    await expect(ticket.getByRole("button", { name: "Close" })).toBeFocused();
    await page.keyboard.press("j");
    await expect(current(page)).toHaveText("Problem 0");
  });

  test("? lists them and gives the focus back; the setting there turns them off, and Settings shows it", async ({ page }) => {
    await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("j");
    await page.keyboard.press("?");
    const list = page.getByRole("dialog", { name: "Keys" });
    await expect(list).toBeFocused();
    for (const t of ["Next, previous", "Open the full finding", "Select", "Real", "False positive", "Not ours", "Send to owner", "Undo"]) await expect(list).toContainText(t);
    await expect(list).not.toContainText(/accept|need info/i);
    await page.keyboard.press("j");
    await expect(current(page)).toHaveText("Problem 1");
    await page.keyboard.press("Escape");
    await expect(list).toHaveCount(0);
    await expect(at(page, 1)).toBeFocused();
    await page.getByRole("button", { name: /^Keys/ }).click();
    await list.getByRole("checkbox", { name: /Single-letter keys/ }).uncheck();
    await page.keyboard.press("Escape");
    for (const k of ["k", "x", "r", "?"]) await page.keyboard.press(k);
    await expect(current(page)).toHaveText("Problem 1");
    await expect(list).toHaveCount(0);
    await expect(panel(page).locator(".dc-box")).toHaveCount(0);
    await expect(page.locator("[aria-keyshortcuts]")).toHaveCount(0);
    await page.goto("/settings/appearance");
    const setting = page.getByRole("checkbox", { name: /Single-letter keys/ });
    await expect(setting).not.toBeChecked();
    await setting.check();
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("j");
    await expect(current(page)).toHaveText("Problem 1");
  });

  test("with the keys off, Tab, Space and Enter do all of it", async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ rail: "hover", layout: "original", color: "classic", work: true, keys: false })));
    const s = await server(page, 3);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.getByRole("button", { name: /^Keys/ }).focus();
    const tab = async (to: Locator) => { for (let i = 0; i < 12; i++) { await page.keyboard.press("Tab"); if (await to.evaluate((e) => e === document.activeElement).catch(() => false)) return; } throw new Error("Tab never got there"); };
    await tab(box(rows(page).nth(1)));
    await page.keyboard.press("Space");
    await expect(box(rows(page).nth(1))).toBeChecked();
    await expect(current(page)).toHaveText("Problem 1");      // the pane follows the focus
    await batch(page).getByRole("button", { name: /^Real/ }).focus();
    await page.keyboard.press("Enter");
    await tab(batch(page).getByRole("button", { name: "Mark real" }));
    await page.keyboard.press("Enter");
    await expect.poll(() => bodies(s.sent)).toEqual([{ ids: [9001], status: "verified" }]);
    await at(page, 1).focus();
    await page.keyboard.press("Enter");
    await expect(page.locator(".finding-page")).toContainText("Problem 1");
  });

  test("650 findings: j goes past the 200th row, and changes only the rows it moves between", async ({ page }) => {
    const s = await server(page, 650);
    await page.goto(LIST);
    await expect(rows(page)).toHaveCount(200);
    await at(page, 199).focus();
    await page.keyboard.press("j");
    await expect(rows(page)).toHaveCount(400);
    await expect(at(page, 200)).toBeFocused();
    await expect(current(page)).toHaveText("Problem 200");
    for (let i = 0; i < 2; i++) await page.getByRole("button", { name: /^Show more/ }).click();
    await expect(rows(page)).toHaveCount(650);
    await at(page, 300).focus();
    const asked = s.asked.length;
    const drawn = await page.evaluate(async () => {      // how many rows are drawn again, which is what would make it slow
      const seen = new Set<string>();
      const watch = new MutationObserver((all) => all.forEach((m) => { const r = (m.target as Element).closest?.(".fgroup"); if (r) seen.add(`${i}|${r.querySelector("[data-row]")?.getAttribute("data-row")}`); }));
      let i = 0;
      watch.observe(document.querySelector(".q-list")!, { subtree: true, childList: true, attributes: true });
      for (; i < 50; i++) { document.activeElement!.dispatchEvent(new KeyboardEvent("keydown", { key: "j", bubbles: true })); await new Promise((r) => setTimeout(r)); }
      watch.disconnect();
      return seen.size;
    });
    await expect(current(page)).toHaveText("Problem 350");
    expect(drawn).toBeGreaterThan(50);
    expect(drawn).toBeLessThanOrEqual(150);           // the row left and the row reached, not all 650
    await expect(pane(page)).toContainText("evidence of 9350");
    expect(s.asked.length - asked).toBeLessThanOrEqual(3);
  });
});

test.describe("after a decision", () => {
  test.beforeEach(({ page }) => prefs(page));
  const dismiss = async (page: Page, key = "1") => {
    await page.keyboard.press("f");
    await expect(panel(page).getByRole("radio").first()).toBeVisible();
    await page.keyboard.press(key);
    await panel(page).getByRole("button", { name: "Mark false positive" }).click();
  };

  test("the finding leaves, the next is current with the focus on it, it is announced, and u takes it back", async ({ page }) => {
    const s = await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("j");
    await dismiss(page);
    await expect(rows(page)).toHaveCount(4);
    await expect(at(page, 1)).toBeFocused();
    await expect(current(page)).toHaveText("Problem 2");
    await expect(pane(page).getByRole("heading", { name: "Problem 2" })).toBeVisible();
    await expect(page.locator(".sr-only[role=status]")).toHaveText("Marked false positive: Problem 1.");
    await expect(panel(page).getByRole("button", { name: "Undo" })).toBeVisible();
    await expect(panel(page).locator(".dc-box")).toHaveCount(0);      // the next one starts with nothing chosen
    await page.keyboard.press("u");
    await expect(rows(page)).toHaveCount(5);
    await expect(current(page)).toHaveText("Problem 2");
    await expect(panel(page)).toContainText("Undone: Problem 1");
    await agree(page, "Problem 2");                   // u was pressed on the row, so the focus stays there
    expect(bodies(s.sent).map((b) => [b.ids, b.status])).toEqual([[[9001], "false_positive"], [[9001], "observation"]]);
  });

  test("the last in the list hands on to the one before it, and the last of all to the view, with undo still there", async ({ page }) => {
    const s = await server(page, 2);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("j");
    await dismiss(page);
    await expect(at(page, 0)).toBeFocused();
    await expect(current(page)).toHaveText("Problem 0");
    await dismiss(page);
    await expect(page.locator(".q-empty")).toBeVisible();
    await expect(page.locator("[data-view=needs]")).toBeFocused();
    await page.keyboard.press("u");
    await expect(rows(page)).toHaveCount(1);
    expect(s.sent).toHaveLength(3);
  });

  test("u waits for a decision still being saved, and undoes nothing older", async ({ page }) => {
    const s = await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await dismiss(page);
    await agree(page, "Problem 1");
    await page.keyboard.press("r");
    const release = hold(s);
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await page.keyboard.press("j");
    await agree(page, "Problem 2");
    await page.keyboard.press("u");
    await expect(page.locator(".toast").filter({ hasText: "Still saving the last decision" })).toBeVisible();
    release();
    await expect(panel(page).getByRole("status")).toContainText("Marked real: Problem 1");
    expect(bodies(s.sent).map((b) => [b.ids, b.status])).toEqual([[[9000], "false_positive"], [[9001], "verified"]]);
  });

  test("u, j, u undoes once", async ({ page }) => {
    const s = await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await dismiss(page);
    await agree(page, "Problem 1");
    const release = hold(s);
    await page.keyboard.press("u");
    await page.keyboard.press("j");
    await page.keyboard.press("u");
    await expect(page.locator(".toast").filter({ hasText: "Still saving" })).toBeVisible();
    release();
    await expect(rows(page)).toHaveCount(5);
    await expect(panel(page).getByRole("status")).toContainText("Undone: Problem 0");
    expect(s.sent).toHaveLength(2);
  });

  test("a refused undo is said, even when the reader has moved on", async ({ page }) => {
    const s = await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await dismiss(page);
    await agree(page, "Problem 1");
    Object.assign(s.of(9000), { note: "someone else's", status_at: "later" });
    const release = hold(s);
    await page.keyboard.press("u");
    await page.keyboard.press("j");
    await agree(page, "Problem 2");
    release();
    await expect(page.locator(".toast").filter({ hasText: "Not undone" })).toContainText("changed since");
    expect(s.sent).toHaveLength(1);
  });

  test("a note being written is kept: another row, its box, x, a narrow window and the finding's page", async ({ page }) => {
    await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("f");
    const note = panel(page).getByLabel(/What did you check/);
    await note.fill("half a story");
    await at(page, 1).click();
    await expect(current(page)).toHaveText("Problem 1");
    await expect(page.locator(".toast")).toContainText("Your note on Problem 0 is kept");
    await expect(rows(page).first()).toContainText("note here isn't saved");
    await expect(panel(page).locator(".dc-box")).toHaveCount(0);
    await at(page, 0).click();
    await expect(note).toHaveValue("half a story");
    await box(rows(page).nth(2)).check();
    await expect(current(page)).toHaveText("Problem 2");
    await at(page, 0).click();
    await expect(note).toHaveValue("half a story");
    await panel(page).getByRole("button", { name: /^False positive/ }).focus();
    await page.keyboard.press("x");
    await expect(box(rows(page).first())).toBeChecked();
    await expect(note).toHaveValue("half a story");
    await page.setViewportSize({ width: 1000, height: 800 });
    await expect(pane(page)).toHaveCount(0);
    await expect(rows(page).first()).toContainText("note here isn't saved");
    await at(page, 0).click();
    await expect(page.locator(".finding-page").getByLabel(/What did you check/)).toHaveValue("half a story");
  });

  test("j, k and the choices work on a row with a kept note, and a note for a selection stops them", async ({ page }) => {
    await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("f");
    const note = panel(page).getByLabel(/What did you check/);
    await note.fill("half a story");
    await panel(page).getByRole("radio").first().check();
    await page.keyboard.press("j");
    await agree(page, "Problem 1");
    await page.keyboard.press("k");
    await agree(page, "Problem 0");
    await expect(note).toHaveValue("half a story");
    await page.keyboard.press("r");
    await expect(panel(page).getByRole("group", { name: "Mark as real" })).toBeFocused();
    await page.keyboard.press("f");
    await expect(note).toHaveValue("half a story");
    await box(rows(page).nth(1)).check();
    await page.keyboard.press("f");
    await batch(page).getByLabel(/What did you check/).fill("the same proxy");
    await batch(page).getByRole("radio").first().check();
    await page.keyboard.press("r");
    await expect(page.locator(".toast").filter({ hasText: "what you are writing" })).toBeVisible();
    await expect(batch(page).getByLabel(/What did you check/)).toHaveValue("the same proxy");
  });

  test("a refused undo is said on a row that wasn't checked, where there is nothing else to decide", async ({ page }) => {
    const s = await server(page);
    await page.route(new RegExp(`${API}/changes$`), (route) => route.continue());      // with the one it really has
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await dismiss(page);
    await agree(page, "Problem 1");
    Object.assign(s.of(9000), { note: "someone else's", status_at: "later" });
    await page.locator("[data-view=not_checked]").click();
    await expect(pane(page)).toContainText("nothing to decide");
    await page.keyboard.press("u");
    await expect(panel(page)).toContainText("Not undone. It has changed since");
    expect(s.sent).toHaveLength(1);
  });

  test("a narrow window or a failed refresh leaves an open ticket draft as it is", async ({ page }) => {
    const h = await freeHost(page), s = await server(page, 2, () => ({ hosts: [h], host: h }));
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await box(rows(page).nth(1)).check();
    await at(page, 0).click();
    await batch(page).getByRole("button", { name: /^Real/ }).click();
    s.state.downAfterSave = true;
    const release = hold(s);
    await batch(page).getByRole("button", { name: "Mark real" }).click();      // its refresh will fail under the ticket
    await panel(page).getByRole("button", { name: /^Send to owner/ }).click();
    await panel(page).getByRole("button", { name: /^Check the ticket for/ }).click();
    const ticket = page.getByRole("dialog", { name: /New ticket/ });
    await ticket.getByLabel("Title").fill("Please patch this");
    await page.setViewportSize({ width: 1000, height: 800 });
    await expect(pane(page)).toHaveCount(0);
    await expect(ticket.getByLabel("Title")).toHaveValue("Please patch this");
    release();
    await expect(page.getByRole("alert").filter({ hasText: "the findings" })).toBeVisible();
    await expect(ticket.getByLabel("Title")).toHaveValue("Please patch this");
  });

  test("a note being written is kept when the list can't be read again", async ({ page }) => {
    const s = await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await box(rows(page).nth(1)).check();
    await at(page, 0).click();
    await panel(page).getByRole("button", { name: /^False positive/ }).click();
    const note = panel(page).getByLabel(/What did you check/);
    await note.fill("half a story");
    s.state.downAfterSave = true;
    await batch(page).getByRole("button", { name: /^Real/ }).click();
    await batch(page).getByRole("button", { name: "Mark real" }).click();
    const failed = page.locator(".empty[role=alert], .load-error-inline[role=alert]").filter({ hasText: "the findings" });
    await expect(failed).toBeVisible();
    await expect(page.getByText("What you typed is kept")).toBeVisible();
    Object.assign(s.state, { down: false, downAfterSave: false });
    await failed.getByRole("button").click();
    await expect(note).toHaveValue("half a story");
  });

  test("one that stays in the view stays current", async ({ page }) => {
    await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("r");
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(panel(page)).toContainText("Marked real: Problem 0");
    await expect(rows(page)).toHaveCount(5);
    await expect(current(page)).toHaveText("Problem 0");
    await expect(panel(page)).toBeFocused();
    await page.keyboard.press("j");
    await expect(current(page)).toHaveText("Problem 1");
  });

  test("a save that fails after moving on is still said, and what was current stays as it was", async ({ page }) => {
    const s = await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("r");
    s.state.fail = true;
    let release = () => {};
    s.state.gate = new Promise<void>((r) => { release = r; });
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await at(page, 3).focus();
    await expect(current(page)).toHaveText("Problem 3");
    release();
    await expect(page.locator(".toast")).toContainText("the disk is full");
    await expect(page.locator(".toast")).toContainText("Problem 0");
    expect(bodies(s.sent)[0].ids).toEqual([9000]);      // the one shown when it was pressed
    await expect(current(page)).toHaveText("Problem 3");
  });

  test("once a ticket is created its panel stays open, and the list moves on when it is closed", async ({ page }) => {
    const hosts = (await get<{ hosts: TriageHost[] }>(page, "/triage")).hosts, h = hosts.find((x) => x.decision !== "not_ours" && !x.ticket)!.host;
    const s = await server(page, 3, () => ({ hosts: [h], host: h }));
    const posts: string[] = [];
    await page.route(/\/triage\/ticket/, async (route) => {
      const path = new URL(route.request().url()).pathname;
      if (route.request().method() === "POST" && path.endsWith("/triage/ticket")) {
        posts.push(route.request().postDataJSON().host);
        s.of(9000).status = "resolved";            // stands for whatever takes it out of the view
        return route.fulfill({ json: { ticket: "https://tickets.test/browse/SEC-1", ref: "SEC-1" } });
      }
      if (route.request().method() !== "GET") return route.fulfill({ json: {} });
      const response = await route.fetch();
      return route.fulfill({ response, json: { ...(await response.json()), provider: "jira" } });
    });
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await page.keyboard.press("e");
    await panel(page).getByRole("button", { name: /^Check the ticket for/ }).click();
    await page.getByRole("dialog", { name: /New ticket/ }).getByRole("button", { name: /^Create/ }).click();
    const ticket = page.getByRole("dialog", { name: /^Ticket/ });
    await expect(ticket).toBeVisible();
    await expect(rows(page)).toHaveCount(2);
    await expect(ticket).toBeVisible();
    await expect(pane(page).getByRole("heading", { name: "Problem 0" })).toBeVisible();
    await ticket.getByRole("button", { name: "Close" }).click();
    await expect(at(page, 0)).toBeFocused();
    await expect(current(page)).toHaveText("Problem 1");
    await expect(page.locator(".sr-only[role=status]")).toHaveText("Problem 0 left this view.");
    expect(posts).toEqual([h]);
  });

  test("a list that reorders under the reader keeps the current finding, and the decision goes to it", async ({ page }) => {
    const s = await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await at(page, 1).focus();
    s.body.findings.forEach((f, i) => { f.risk = 50 + i; });
    await at(page, 3).focus();
    await page.keyboard.press("r");      // a decision reads the list again
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(at(page, 0)).toHaveText("Problem 4");
    await expect(current(page)).toHaveText("Problem 3");
    await expect(pane(page).getByRole("heading", { name: "Problem 3" })).toBeVisible();
    await dismiss(page);
    await expect(current(page)).toHaveText("Problem 2");      // the next in the new order
    expect(bodies(s.sent).map((b) => b.ids)).toEqual([[9003], [9003]]);
  });

  test("when someone else settles the current finding it stays until the reader moves on, and says it left", async ({ page }) => {
    const s = await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    await at(page, 1).focus();
    await page.keyboard.press("x");
    await at(page, 2).focus();
    await expect(current(page)).toHaveText("Problem 2");
    Object.assign(s.of(9002), { status: "false_positive", status_reason: "expected" });
    await batch(page).getByRole("button", { name: /^Real/ }).click();
    await batch(page).getByRole("button", { name: "Mark real" }).click();
    await expect(rows(page)).toHaveCount(4);
    await expect(pane(page).getByRole("heading", { name: "Problem 2" })).toBeVisible();
    await expect(pane(page)).toContainText("no longer in Needs you");
    await expect(current(page)).toHaveCount(0);
    await page.keyboard.press("j");
    await expect(current(page)).toHaveText("Problem 3");
  });
});

test.describe("several at once", () => {
  test.beforeEach(({ page }) => prefs(page));

  test("says how many findings and hosts, leaves the top-priority ones out by name, and undo gives each its own back", async ({ page }) => {
    const s = await server(page, 5, (i) => ({ top_priority: i === 1, note: i === 2 ? "two" : null, ...(i === 3 ? { hosts: ["h2.acme.com", "h3.acme.com"] } : {}), ...(i === 4 ? { status: "verified" as const } : {}) }));
    await page.goto(LIST);
    await page.getByRole("button", { name: "Select all 5 shown" }).click();
    await expect(page.getByRole("status").filter({ hasText: "5 selected" })).toBeVisible();
    await expect(batch(page)).toContainText("1 top-priority finding left out");
    await expect(batch(page).getByRole("button", { name: /^Open Problem 1/ })).toBeVisible();
    await expect(batch(page).getByRole("button", { name: /Not ours|Send to owner|Reopen/ })).toHaveCount(0);
    await page.keyboard.press("n");
    await expect(page.locator(".toast")).toContainText("one finding at a time");
    await page.keyboard.press("f");
    const form = batch(page).getByRole("form");
    await expect(form).toBeFocused();
    await expect(form).toContainText("4 findings on 4 hosts");
    await page.keyboard.press("1");
    await form.getByLabel(/What did you check/).fill("looked");
    await form.getByRole("button", { name: "Mark false positive" }).click();
    await expect(rows(page)).toHaveCount(1);
    await expect(at(page, 0)).toBeFocused();
    await expect(batch(page)).toHaveCount(0);
    expect(bodies(s.sent)[0]).toMatchObject({ ids: [9000, 9002, 9003, 9004], status: "false_positive", note: "looked" });
    await page.keyboard.press("u");
    await expect(rows(page)).toHaveCount(5);
    expect(s.list.map((f) => [f.status, f.status_reason ?? null, f.note])).toEqual([["observation", null, null], ["observation", null, null], ["observation", null, "two"], ["observation", null, null], ["verified", null, null]]);
  });

  test("one that became top priority since is left out by name, and nothing is saved until the new set is confirmed", async ({ page }) => {
    const s = await server(page, 3);
    await page.goto(LIST);
    await page.getByRole("button", { name: "Select all 3 shown" }).click();
    await page.keyboard.press("r");
    const group = batch(page).getByRole("group", { name: "Mark as real" });
    await expect(group).toContainText("3 findings on 3 hosts");
    s.of(9001).top_priority = true;
    await group.getByRole("button", { name: "Mark real" }).click();
    await expect(group.getByRole("alert")).toContainText("Problem 1");
    await expect(batch(page).getByRole("button", { name: /^Open Problem 1/ })).toBeVisible();
    await expect(group).toContainText("2 findings on 2 hosts");
    expect(s.sent).toHaveLength(0);
    await group.getByRole("button", { name: "Mark real" }).click();
    await expect.poll(() => bodies(s.sent)).toEqual([{ ids: [9000, 9002], status: "verified" }]);
  });

  test("a note for the selection is kept when the selection goes", async ({ page }) => {
    await server(page);
    await page.goto(LIST);
    await box(rows(page).nth(1)).check();
    await batch(page).getByRole("button", { name: /^False positive/ }).click();
    await batch(page).getByRole("radio").nth(1).check();
    await batch(page).getByLabel(/What did you check/).fill("the same proxy");
    await expect(batch(page)).not.toContainText("earlier selection");
    await box(rows(page).nth(1)).uncheck();
    await expect(batch(page)).toHaveCount(0);
    await expect(page.locator(".toast")).toContainText("note for the selection is kept");
    await box(rows(page).nth(2)).check();
    await expect(batch(page).locator(".dc-box")).toHaveCount(0);      // it is for other findings now, so it opens only when asked
    await batch(page).getByRole("button", { name: /^False positive/ }).click();
    await expect(batch(page).getByLabel(/What did you check/)).toHaveValue("the same proxy");
    await expect(batch(page)).toContainText("kept from an earlier selection");
    await expect(batch(page).getByRole("radio", { checked: true })).toHaveCount(0);      // the reason was for the others
  });

  test("one ticked while the others are being saved stays ticked", async ({ page }) => {
    const s = await server(page);
    await page.goto(LIST);
    for (const i of [0, 1]) await box(rows(page).nth(i)).check();
    await batch(page).getByRole("button", { name: /^Real/ }).click();
    const release = hold(s);
    await batch(page).getByRole("button", { name: "Mark real" }).click();
    await box(rows(page).nth(2)).check();
    release();
    await expect.poll(() => bodies(s.sent)).toEqual([{ ids: [9000, 9001], status: "verified" }]);
    await expect(page.getByRole("status").filter({ hasText: /^1 selected/ })).toBeVisible();
    await expect(box(rows(page).nth(2))).toBeChecked();
    for (const i of [0, 1]) await expect(box(rows(page).nth(i))).not.toBeChecked();
  });

  test("a lost reply for one that is settled later leaves another selection and its note alone", async ({ page }) => {
    const s = await server(page);
    await page.goto(LIST);
    await expect(current(page)).toHaveText("Problem 0");
    for (const i of [0, 1]) await box(rows(page).nth(i)).check();
    await batch(page).getByRole("button", { name: /^False positive/ }).click();
    await batch(page).getByLabel(/What did you check/).fill("the same proxy");
    await at(page, 2).click();
    await panel(page).getByRole("button", { name: /^Real/ }).click();
    Object.assign(s.state, { lost: true, downAfterSave: true });      // saved, but no reply, and nothing can be read after it
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    const failed = page.getByRole("alert").filter({ hasText: "the findings" });
    await expect(failed).toBeVisible();
    Object.assign(s.state, { lost: false, down: false, downAfterSave: false });
    await failed.getByRole("button").click();
    await expect(batch(page).getByRole("status")).toContainText("Marked real: Problem 2");
    await expect(page.getByRole("status").filter({ hasText: /^2 selected/ })).toBeVisible();
    await expect(batch(page).getByLabel(/What did you check/)).toHaveValue("the same proxy");
    expect(s.sent).toHaveLength(1);
  });

  test("says how many selected rows aren't drawn after a regroup", async ({ page }) => {
    await server(page, 250);
    await page.goto(LIST);
    await page.getByRole("button", { name: /^Show more/ }).click();
    await expect(rows(page)).toHaveCount(250);
    await box(rows(page).nth(0)).check();
    await box(rows(page).nth(240)).check();
    await page.getByLabel("Group by").selectOption("owner");
    await expect(rows(page)).toHaveCount(200);
    await expect(page.getByRole("status").filter({ hasText: "2 selected" })).toContainText("1 of them isn't shown");
  });

  test("one top-priority finding selected alone is left out too, and its link makes it the current one", async ({ page }) => {
    await server(page, 3, (i) => ({ top_priority: i === 2 }));
    await page.goto(LIST);
    await box(rows(page).nth(2)).check();
    await at(page, 0).focus();
    await batch(page).getByRole("button", { name: /^Open Problem 2/ }).click();
    await expect(at(page, 2)).toBeFocused();
    await expect(pane(page).getByRole("heading", { name: "Problem 2" })).toBeVisible();
  });

  test("a group can be selected by itself; a view or filter change clears it, a regroup doesn't", async ({ page }) => {
    await server(page, 4, (i) => ({ hosts: [i < 3 ? "a.acme.com" : "b.acme.com"] }));
    await page.goto(`${LIST}&view=needs&group=host`);
    await page.getByRole("button", { name: "Select all 3 shown in a.acme.com" }).click();
    const said = page.getByRole("status").filter({ hasText: "selected" });
    await expect(said).toContainText("3 selected");
    await page.getByLabel("Group by").selectOption("");
    await expect(said).toContainText("3 selected");
    await page.getByLabel("Search findings").fill("Problem");
    await expect(said).toHaveCount(0);
    await box(rows(page).first()).check();
    await page.locator("[data-view=plan]").click();
    await page.locator("[data-view=needs]").click();
    await expect(box(rows(page).first())).not.toBeChecked();
    await box(rows(page).first()).check();
    await page.getByRole("button", { name: "Clear selection" }).click();
    await expect(box(rows(page).first())).not.toBeChecked();
    await expect(page.getByRole("button", { name: /^Select all/ }).first()).toBeFocused();
  });

  test("a refresh keeps the selection, drops what left the list and says so", async ({ page }) => {
    const s = await server(page);
    await page.goto(LIST);
    await box(rows(page).nth(1)).check();
    await box(rows(page).nth(2)).check();
    Object.assign(s.of(9002), { status: "false_positive", status_reason: "expected" });
    await at(page, 0).click();
    await panel(page).getByRole("button", { name: /^Real/ }).click();
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(page.getByRole("status").filter({ hasText: "1 selected. 1 left this list, so it is no longer selected" })).toBeVisible();
    await expect(box(rows(page).nth(1))).toBeChecked();
  });

  test("a refused group says why and keeps the selection", async ({ page }) => {
    const s = await server(page);
    await page.goto(LIST);
    await page.getByRole("button", { name: "Select all 5 shown" }).click();
    s.state.fail = true;
    await page.keyboard.press("r");
    await batch(page).getByRole("button", { name: "Mark real" }).click();
    await expect(batch(page).getByRole("alert")).toContainText("the disk is full");
    await expect(page.getByRole("status").filter({ hasText: "5 selected" })).toBeVisible();
  });

  test("works on a phone, where undo stays above the list", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 800 });
    const s = await server(page);
    await page.goto(LIST);
    await box(rows(page).nth(1)).check();
    const size = await rows(page).nth(1).locator(".q-pick").boundingBox();
    expect(Math.min(size!.width, size!.height)).toBeGreaterThanOrEqual(44);
    await batch(page).getByRole("button", { name: /^False positive/ }).click();
    await batch(page).getByRole("radio").first().check();
    await batch(page).getByRole("button", { name: "Mark false positive" }).click();
    await expect(rows(page)).toHaveCount(4);
    await expect(page.locator(".sr-only[role=status]")).toHaveText("Marked false positive: Problem 1.");
    await box(rows(page).first()).check();
    await batch(page).getByRole("button", { name: /^Real/ }).click();
    await batch(page).getByRole("button", { name: "Mark real" }).click();      // these stay in the view
    await expect(page.locator(".sr-only[role=status]")).toHaveText("Marked real: Problem 0.");
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
    await page.getByRole("button", { name: "Undo" }).click();
    await expect(page.getByRole("status").filter({ hasText: "Undone: Problem 0" })).toBeVisible();
    expect(s.sent).toHaveLength(3);
  });
});

for (const scheme of ["light", "dark"] as const) for (const [layout, color] of [["original", "classic"], ["rail", "amber"], ["sidebar", "violet"], ["chapters", "emerald"]]) {
  test(`axe: pane, keys and a selection, ${layout} ${color} ${scheme}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
    await prefs(page, { layout, color });
    await page.addInitScript((s) => localStorage.setItem("asm-theme", s), scheme);
    await server(page, 5, (i) => ({ top_priority: i === 1 }));
    const check = async (where: string) => {
      const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
      expect(violations.map((v) => `${where}: ${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`)).toEqual([]);
    };
    await page.goto(LIST);
    await expect(pane(page)).toContainText("evidence of 9000");
    await page.keyboard.press("f");
    await expect(panel(page).getByRole("radio").first()).toBeVisible();
    await check("pane");
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: "Select all 5 shown" }).click();
    await page.keyboard.press("r");
    await check("batch");
    await page.keyboard.press("?");
    await expect(page.getByRole("dialog", { name: "Keys" })).toBeVisible();
    await check("keys");
  });
}
