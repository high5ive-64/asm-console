import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Page, Request, Route } from "@playwright/test";
import type { Finding, FindingDetail, FindingsResponse, TriageHost } from "../src/api";
import { LATEST } from "./helpers";

test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));   // a reply still being mocked must not outlive its test

// "Use the new Work screens": the decision panel on the finding page. Writes are answered by a small stand-in for the server unless the
// test says otherwise, and the two that do save put back what they changed.
const API = `/api/scans/${LATEST}`;
const FINDINGS = new RegExp(`${API}/findings$`), ONE = new RegExp(`${API}/findings/\\d+$`), TRIAGE = new RegExp(`${API}/triage$`);
const prefs = (page: Page, work = true, look: object = { layout: "original", color: "classic" }) =>
  page.addInitScript((p) => localStorage.setItem("asm-theme-prefs", p), JSON.stringify({ rail: "hover", work: false, ...look, ...(work ? { work: true } : {}) }));
const get = async <T>(page: Page, sub: string) => (await (await page.request.get(API + sub)).json()) as T;
const all = async (page: Page) => (await get<FindingsResponse>(page, "/findings")).findings;
const find = async (page: Page, title: RegExp) => (await all(page)).find((f) => title.test(f.title))!;
const panel = (page: Page) => page.getByRole("region", { name: "Your decision" });
const press = (page: Page, name: string | RegExp) => panel(page).getByRole("button", { name }).click();
const url = (id: number, view = "") => `/scans/${LATEST}?tab=finding&id=${id}${view}`;
const said = (page: Page) => panel(page).getByRole("status");

/** Findings as the server would hold them: PATCH changes them, GET shows it. Each write is kept in `sent`. */
async function server(page: Page, change: (f: Finding[]) => void = () => undefined) {
  const list = await get<FindingsResponse>(page, "/findings");
  change(list.findings);
  const sent: Request[] = [], state = { fail: false, lost: false, down: false, tick: 0 };      // lost: saved, but the reply never comes; down: nothing can be read
  await page.route(FINDINGS, async (route: Route) => {
    if (route.request().method() === "GET") return state.down ? route.fulfill({ status: 503, json: { error: "busy" } }) : route.fulfill({ json: list });
    sent.push(route.request());
    if (state.fail) return route.fulfill({ status: 500, json: { error: "the disk is full" } });
    const b = route.request().postDataJSON();
    for (const f of list.findings) if (b.ids.includes(f.id)) Object.assign(f, { status: b.status, status_reason: b.reason ?? null, status_at: `T${++state.tick}`, ...("note" in b ? { note: b.note || null } : {}) });
    return state.lost ? route.abort() : route.fulfill({ json: { updated: b.ids.length } });
  });
  await page.route(ONE, async (route) => {
    if (state.down) return route.fulfill({ status: 503, json: { error: "busy" } });
    const response = await route.fetch(), d = (await response.json()) as FindingDetail, f = list.findings.find((x) => x.id === d.id)!;
    return route.fulfill({ response, json: { ...d, status: f.status, status_reason: f.status_reason, note: f.note, version_confidence: f.version_confidence,
      members: d.members.map((m) => ({ ...m, top_priority: list.findings.find((x) => x.id === m.id)!.top_priority })) } });
  });
  return { list: list.findings, sent, state, of: (id: number) => list.findings.find((x) => x.id === id)! };
}
const bodies = (sent: Request[]) => sent.map((r) => r.postDataJSON());

test("with the switch off the finding page and its requests are today's", async ({ page }) => {
  await prefs(page, false);
  const { id } = await find(page, /pan-os/i);
  const asked = new Set<string>();
  page.on("request", (r) => { const m = new RegExp(`${API}(/.*)$`).exec(r.url()); if (m) asked.add(m[1].replace(String(id), "ID")); });
  await page.goto(url(id));
  await expect(page.getByRole("button", { name: "Real here, mark verified" })).toBeVisible();
  await page.waitForLoadState("networkidle");
  expect([...asked].sort()).toEqual(["/candidates", "/findings/ID", "/findings/ID/ai", "/findings/ID/paths", "/triage", "/triage/brief?host=vpn.acme.com"]);
  await expect(panel(page)).toHaveCount(0);
  await expect(page.locator("[class*='dc-']")).toHaveCount(0);
  await expect(page.locator(".finding-page > .inline.wrap")).toHaveCount(3);      // chips, techniques, risk: with the two lines above, five rows
  await expect(page.getByRole("button", { name: "Not affected…" })).toBeVisible();
  await page.goto(url(id, "&view=triage"));
  await expect(page.getByRole("heading", { name: "Host triage" })).toBeVisible();
  await page.waitForLoadState("networkidle");      // each answer draws the page again
  await expect(page.locator(".finding-page .work-table")).toHaveCount(1);
  await expect(page.locator(".finding-page details.fp-more")).toHaveCount(0);
});

test.describe("with the switch on", () => {
  test.beforeEach(({ page }) => prefs(page));

  test("the header is three rows, and what left it is on the page", async ({ page }) => {
    const f = await find(page, /pan-os/i), d = await get<FindingDetail>(page, `/findings/${f.id}`);
    await page.goto(url(f.id));
    const view = page.locator(".finding-page");
    await expect(panel(page)).toBeVisible();
    await expect(view.locator(":scope > .dtype, :scope > .dtitle, :scope > .inline.wrap")).toHaveCount(3);
    const facts = view.locator(":scope > .inline.wrap");
    for (const t of [`Risk ${d.risk} · ${d.risk_band}`, "CISA KEV", "First seen", "ago"]) await expect(facts).toContainText(t);
    for (const t of d.risk_reasons) await expect(view.getByRole("region", { name: "How bad is it?" })).toContainText(t);
    for (const c of d.cves) await expect(view).toContainText(c);
    await expect(view.locator(".killchain-link").first()).toContainText("observed");
    await expect(view.locator(".killchain-link + .kc-chips a.mitre").first()).toBeVisible();
    await expect(view.locator(".fq-k")).toHaveText(["Is it real here?", "How bad is it?", "How would an attacker use it?", "How do I fix it?"]);
    await expect(page.getByRole("button", { name: /mark verified|Not affected/ })).toHaveCount(0);      // one place to decide
    for (const gone of [/accept/i, /need info/i, /remind/i]) await expect(panel(page).getByRole("button", { name: gone })).toHaveCount(0);
  });

  test("a CVE the title doesn't name stays in the header", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    await page.route(ONE, async (route) => { const response = await route.fetch(); return route.fulfill({ response, json: { ...(await response.json()), cves: ["CVE-2020-1111", "CVE-2024-340"] } }); });
    await page.goto(url(id));
    await expect(page.locator(".finding-page > .inline.wrap")).toContainText("CVE-2020-1111");
    await expect(page.locator(".finding-page > .inline.wrap").getByText("CVE-2024-340", { exact: true })).toBeVisible();      // the title's own is CVE-2024-3400
  });

  test("Real says what it will do, saves only when confirmed, and Undo puts back the status, reason and note", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    const s = await server(page, (fs) => Object.assign(fs.find((f) => f.id === id)!, { note: "asked the firewall team" }));
    await page.goto(url(id));
    await press(page, "Real…");
    const box = panel(page).getByRole("group", { name: "Mark as real" });
    await expect(box).toBeFocused();
    await expect(box).toContainText("stays open");
    await expect(box).toContainText(/reads a different version/);
    expect(s.sent).toHaveLength(0);
    await page.keyboard.press("Escape");
    await expect(panel(page).getByRole("button", { name: "Real…" })).toBeFocused();
    await page.keyboard.press("Enter");
    await box.getByRole("button", { name: "Mark real" }).click();
    await expect(said(page)).toContainText("Marked real");
    expect(bodies(s.sent)).toEqual([{ ids: [id], status: "verified" }]);
    await expect(panel(page)).toBeFocused();
    await expect(page.getByRole("region", { name: "Is it real here?" })).toContainText("verified by a person");
    await page.keyboard.press("Tab");
    await expect(panel(page).getByRole("button", { name: "Undo" })).toBeFocused();      // the first stop after the decision
    await page.keyboard.press("Enter");
    await expect(said(page)).toContainText("Undone");
    expect(bodies(s.sent)[1]).toEqual({ ids: [id], status: "observation", note: "asked the firewall team" });
    expect(s.of(id)).toMatchObject({ status: "observation", status_reason: null, note: "asked the firewall team" });
    await expect(panel(page).getByRole("button", { name: "Undo" })).toHaveCount(0);
    await expect(panel(page)).toBeFocused();
  });

  test("False positive opens today's form; undo brings back the earlier reason and note", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    const s = await server(page);
    await page.goto(url(id));
    await press(page, "False positive…");
    const form = panel(page).getByRole("form", { name: /as false positive/ });
    await expect(form.getByRole("radio")).toHaveCount(6);
    await form.getByRole("radio", { name: /The fix is already in/ }).check();
    await form.getByRole("button", { name: "Mark false positive" }).click();
    await expect(form.getByRole("alert")).toHaveText("Say what you checked.");
    await form.getByLabel(/What did you check/).fill("hotfix 4 is on");
    await form.getByRole("button", { name: "Mark false positive" }).click();
    await expect(panel(page)).toContainText("The fix is already in · hotfix 4 is on");
    await expect(panel(page)).toBeFocused();
    await press(page, "Real…");      // a second decision, on top of a false positive
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(said(page)).toContainText("Marked real");
    await press(page, "Undo");
    await expect(said(page)).toContainText("Undone");
    expect(bodies(s.sent).at(-1)).toEqual({ ids: [id], status: "false_positive", reason: "backport", note: "hotfix 4 is on" });
  });

  test("undo is still there after looking at another finding, and names what it undoes", async ({ page }) => {
    const { id, title } = await find(page, /pan-os/i), other = (await all(page)).find((f) => /Git repository/.test(f.title))!;
    const s = await server(page);
    await page.goto(url(id, `&sibs=${id},${other.id}`));
    await press(page, "Real…");
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(said(page)).toContainText("Marked real");
    await page.getByRole("button", { name: "Next finding" }).click();
    await expect(page.locator(".dtitle")).toContainText("Git");
    await expect(said(page)).toContainText(title);
    await press(page, "Undo");
    await expect(said(page)).toContainText("Undone");
    expect(bodies(s.sent)[1]).toMatchObject({ ids: [id], status: "observation" });
  });

  test("undo doesn't overwrite what changed since", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    const s = await server(page);
    await page.goto(url(id));
    await press(page, "Real…");
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(said(page)).toContainText("Marked real");
    Object.assign(s.of(id), { note: "someone else's note" });
    await press(page, "Undo");
    await expect(panel(page).getByRole("alert")).toContainText("changed since");
    expect(s.sent).toHaveLength(1);
    expect(s.of(id)).toMatchObject({ status: "verified", note: "someone else's note" });
    await expect(panel(page)).toBeFocused();
  });

  test("nor does a decision: it says the finding changed since the page was opened", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    const s = await server(page);
    await page.goto(url(id));
    await press(page, "Real…");
    Object.assign(s.of(id), { note: "just now" });
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(panel(page).getByRole("alert")).toContainText("changed since you opened it");
    expect(s.sent).toHaveLength(0);
    await panel(page).getByRole("button", { name: "Mark real" }).click();      // it has been shown now, so a second press is informed
    await expect(said(page)).toContainText("Marked real");
  });

  test("a failed save keeps what was typed and the screen as it was; a double press sends once", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    const s = await server(page);
    s.state.fail = true;
    await page.goto(url(id));
    await press(page, "False positive…");
    const form = panel(page).getByRole("form");
    await form.getByRole("radio", { name: /Something else/ }).check();
    await form.getByLabel(/What did you check/).fill("a long story");
    await form.getByRole("button", { name: "Mark false positive" }).click();
    await expect(form.getByRole("alert")).toContainText("the disk is full");
    await expect(form.getByLabel(/What did you check/)).toHaveValue("a long story");
    await expect(said(page)).toBeEmpty();
    await expect(panel(page)).toContainText("To check");
    await form.getByRole("button", { name: "Cancel" }).click();
    await press(page, "Real…");
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(panel(page).getByRole("alert")).toContainText("the disk is full");
    s.state.fail = false;
    const before = s.sent.length;
    await panel(page).getByRole("button", { name: "Mark real" }).dblclick();
    await expect(said(page)).toContainText("Marked real");
    expect(s.sent.length - before).toBe(1);
    s.state.fail = true;
    await press(page, "Undo");
    await expect(panel(page).getByRole("alert")).toContainText("the disk is full");
    await expect(panel(page).getByRole("button", { name: "Undo" })).toBeVisible();      // still the way back
  });

  test("a save or undo whose reply was lost counts as done once the findings show it", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    const s = await server(page);
    s.state.lost = true;
    await page.goto(url(id));
    await press(page, "Real…");
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(said(page)).toContainText("Marked real");
    await expect(panel(page).getByRole("alert")).toHaveCount(0);
    await press(page, "Undo");
    await expect(said(page)).toContainText("Undone");
    await expect(panel(page).getByRole("alert")).toHaveCount(0);
    expect(s.sent).toHaveLength(2);
    expect(s.of(id).status).toBe("observation");
  });

  for (const saved of [true, false]) test(`when nothing can be read after a lost reply, it says so, and settles it once it can (${saved ? "saved" : "not saved"})`, async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    const s = await server(page);
    await page.goto(url(id));
    await press(page, "Real…");
    await page.route(FINDINGS, async (route) => {
      if (route.request().method() !== "PATCH") return route.fallback();
      s.state.down = s.state.lost = true;
      return saved ? route.fallback() : route.abort();
    });
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(said(page)).toContainText("Not known yet whether this was saved");
    await expect(panel(page)).not.toContainText(/Not saved|Couldn't save/);
    await page.getByRole("tab", { name: "Triage" }).click();      // it is still settled after the page is drawn again
    await expect(page.getByText(/Couldn't load this finding/)).toBeVisible();
    s.state.down = false;
    await page.getByRole("button", { name: "Try again" }).first().click();
    if (saved) {
      await expect(said(page)).toContainText("Marked real");
      await expect(panel(page).getByRole("button", { name: "Undo" })).toBeVisible();
    } else {
      await expect(panel(page).getByRole("alert")).toContainText(/It wasn't saved: .*pan-os/);
      await expect(panel(page).getByRole("button", { name: "Undo" })).toHaveCount(0);
      await expect(panel(page)).toContainText("To check");
    }
  });

  test("when the page can't be read again after a save, it stays, with the result, Undo and a retry", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    const s = await server(page);
    await page.goto(url(id));
    await press(page, "Real…");
    await page.route(FINDINGS, async (route) => { if (route.request().method() === "PATCH") s.state.down = true; return route.fallback(); });
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(said(page)).toContainText("Marked real");
    await expect(panel(page).getByRole("button", { name: "Undo" })).toBeVisible();
    await expect(page.getByRole("region", { name: "Is it real here?" })).toBeVisible();
    await expect(page.getByText("Couldn't load this finding.")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Try again" })).toHaveCount(1);
    s.state.down = false;
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.getByRole("region", { name: "Is it real here?" })).toContainText("verified by a person");
    await expect(page.getByRole("button", { name: "Try again" })).toHaveCount(0);
    await press(page, "Undo");
    await expect(said(page)).toContainText("Undone");
  });

  test("a typed note and the open choice survive a switch between Detail and Triage", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    await server(page);
    await page.goto(url(id));
    await press(page, "False positive…");
    const form = panel(page).getByRole("form");
    await form.getByRole("radio", { name: /Something else/ }).check();
    await form.getByLabel(/What did you check/).fill("half a thought");
    for (const tab of ["Triage", "Detail"]) {
      await page.getByRole("tab", { name: tab, exact: true }).click();
      await expect(page.getByRole("tab", { name: tab, exact: true })).toHaveAttribute("aria-selected", "true");
      await expect(form.getByLabel(/What did you check/)).toHaveValue("half a thought");
      await expect(form.getByRole("radio", { name: /Something else/ })).toBeChecked();
      await expect(form).not.toBeFocused();      // the person went to the tab, not to the form
    }
    await form.getByRole("button", { name: "Cancel" }).click();
    await expect(panel(page)).toBeFocused();
    await press(page, "False positive…");
    await expect(form).toBeFocused();
    await expect(form.getByLabel(/What did you check/)).toHaveValue("");
  });

  test("on the Triage tab the risk's reasons, the likelihood and the techniques are a key press away", async ({ page }) => {
    const { id } = await find(page, /pan-os/i), d = await get<FindingDetail>(page, `/findings/${id}`);
    await page.goto(url(id, "&view=triage"));
    const more = page.locator("details.fp-more");
    await more.locator("summary").focus();
    await page.keyboard.press("Enter");
    for (const t of d.risk_reasons) await expect(more.getByText(t)).toBeVisible();
    await expect(more.getByText("Attack path: observed")).toBeVisible();
    await expect(more.locator("a.mitre").first()).toBeVisible();
    await page.getByRole("tab", { name: "Detail" }).click();
    await expect(more).toHaveCount(0);
  });

  test("opening a linked ticket says it checks the status, and the page follows what that changed", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    const s = await server(page);
    await page.route(TRIAGE, async (route) => {
      const response = await route.fetch(), d = await response.json();
      for (const h of d.hosts) if (h.host === "vpn.acme.com") Object.assign(h, { ticket: "https://github.com/acme/infra/issues/7", ticket_state: "open", owner: "Ann" });
      return route.fulfill({ response, json: d });
    });
    await page.route(/triage\/ticket-status/, (route) => {
      Object.assign(s.of(id), { status: "resolved", resolved_by: "ticket", hosts_resolved: ["vpn.acme.com"], hosts_resolved_by: { "vpn.acme.com": "ticket" } });
      return route.fulfill({ json: { state: "closed", ticket: "https://github.com/acme/infra/issues/7", statuses: [], resolved: 1, reopened: 0 } });
    });
    await page.goto(url(id));
    await press(page, "Send to owner…");
    const box = panel(page).getByRole("group", { name: "Send to owner" });
    await expect(box).toContainText("checks the ticket's status now");
    await expect(box).toContainText("marked fixed on this host");
    await box.getByRole("button", { name: /^Open ticket/ }).click();
    await expect(page.getByRole("dialog")).toBeVisible();
    await expect(panel(page)).toContainText("Marked fixed");
    await expect(page.getByRole("dialog")).toBeVisible();
  });

  /** An issue of two findings that aren't top priority, on the page of the first. */
  async function pair(page: Page) {
    const open = (await all(page)).filter((f) => f.status === "observation" && !f.top_priority), a = open.find((f) => /Application Error Disclosure/.test(f.title))!, b = open.find((f) => f.title !== a.title)!;
    const s = await server(page);
    await page.route(ONE, async (route) => {
      const response = await route.fetch(), d = await response.json(), m = (f: Finding) => ({ id: f.id, severity: f.severity, title: f.title, host: f.host, evidence_ref: null, top_priority: false });
      return route.fulfill({ response, json: { ...d, status: s.of(d.id).status, members: [m(a), m(b)] } });
    });
    return { s, a, b };
  }

  for (const readable of [true, false]) test(`a lost reply on a group counts only when every finding shows it (${readable ? "read at once" : "read later"})`, async ({ page }) => {
    const { s, a, b } = await pair(page);
    await page.goto(url(a.id));
    await press(page, "Real…");
    await page.route(FINDINGS, async (route) => {
      if (route.request().method() !== "PATCH") return route.fallback();
      Object.assign(s.of(a.id), { status: "verified", status_at: "T1" });      // saved, then someone wrote on the other
      Object.assign(s.of(b.id), { status: "verified", status_at: "T2", note: "someone else" });
      s.state.down = !readable;
      return route.abort();
    });
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    if (!readable) {
      await expect(said(page)).toContainText("Not known yet");
      s.state.down = false;
      await page.getByRole("button", { name: "Try again" }).first().click();
    }
    await expect(panel(page).getByRole("alert")).toContainText("changed since");
    await expect(panel(page).getByRole("alert")).toContainText(b.title);
    await expect(panel(page).getByRole("alert")).not.toContainText(a.title);
    await expect(said(page)).not.toContainText("Marked real");
  });

  test("a refusal is never counted as saved, even when the finding reads the same", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    const s = await server(page);
    await page.goto(url(id));
    await press(page, "Real…");
    await page.route(FINDINGS, async (route) => {
      if (route.request().method() !== "PATCH") return route.fallback();
      Object.assign(s.of(id), { status: "verified", status_at: "T1" });
      return route.fulfill({ status: 403, json: { error: "you may not do that" } });
    });
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(panel(page)).toContainText("you may not do that");
    await expect(said(page)).not.toContainText("Marked real");
    await expect(panel(page).getByRole("button", { name: "Undo" })).toHaveCount(0);
  });

  test("a slow save on one finding leaves what is being typed on the next", async ({ page }) => {
    const { id, title } = await find(page, /pan-os/i), other = (await all(page)).find((f) => /Git repository/.test(f.title))!;
    await server(page);
    let release = () => {};
    const slow = new Promise<void>((r) => { release = r; });
    await page.route(FINDINGS, async (route) => { if (route.request().method() === "PATCH") await slow; return route.fallback(); });
    await page.goto(url(id, `&sibs=${id},${other.id}`));
    await press(page, "Real…");
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await page.getByRole("button", { name: "Next finding" }).click();
    await expect(page.locator(".dtitle")).toContainText("Git");
    await press(page, "False positive…");
    const note = panel(page).getByLabel(/What did you check/);
    await note.fill("about the second one");
    release();
    await expect(said(page)).toContainText(`Marked real: ${title}`);
    await expect(note).toHaveValue("about the second one");
  });

  test("a form that no longer applies closes, and says why, with what was typed", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    const s = await server(page);
    await page.goto(url(id));
    await press(page, "False positive…");
    const form = panel(page).getByRole("form");
    await form.getByLabel(/What did you check/).fill("half a thought");
    Object.assign(s.of(id), { status: "false_positive", status_reason: "config", note: "theirs", status_at: "T9" });
    await form.getByRole("radio", { name: /Something else/ }).check();
    await form.getByRole("button", { name: "Mark false positive" }).click();      // refused, and what it is now is read
    await expect(form).toHaveCount(0);
    await expect(panel(page).getByRole("alert")).toContainText(/closed.*half a thought/);
    await expect(panel(page)).toContainText("theirs");
    await press(page, "Real…");
    await expect(panel(page).getByRole("group", { name: "Mark as real" })).toBeVisible();
    await expect(panel(page)).not.toContainText("half a thought");
  });

  test("with no findings to decide on there is no box to save from", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    await server(page);
    await page.goto(url(id));
    await press(page, "Real…");
    let down = false;
    await page.route(FINDINGS, (route) => {
      if (route.request().method() === "PATCH") { down = true; return route.abort(); }
      return down ? route.fulfill({ status: 503, json: { error: "busy" } }) : route.fallback();
    });
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(said(page)).toContainText("Not known yet");
    await page.getByRole("tab", { name: "Triage" }).click();      // drawn again, with no list to draw from
    await expect(page.getByRole("tab", { name: "Triage" })).toHaveAttribute("aria-selected", "true");
    await expect(said(page)).toContainText("Not known yet");
    await expect(panel(page).getByRole("button")).toHaveCount(0);
  });

  test("a group leaves its top-priority finding out, whatever the choice, and undo restores each one's own note", async ({ page }) => {
    const rows = (await all(page)).filter((f) => /Application Error Disclosure/.test(f.title));
    expect(rows.length).toBeGreaterThan(1);
    const extra = (await all(page)).find((f) => f.status === "observation" && !f.top_priority && !rows.some((r) => r.id === f.id))!;
    const s = await server(page, (fs) => { const g = fs.filter((f) => rows.some((r) => r.id === f.id)); g[0].note = "one"; g[1].top_priority = true; Object.assign(fs.find((f) => f.id === extra.id)!, { note: "two" }); });
    await page.route(ONE, async (route) => {      // three in the issue
      const response = await route.fetch(), d = await response.json();
      const m = (f: Finding, top: boolean) => ({ id: f.id, severity: f.severity, title: f.title, host: f.host, evidence_ref: null, top_priority: top });
      return route.fulfill({ response, json: { ...d, status: s.of(d.id).status, members: [m(rows[0], false), m(rows[1], true), m(extra, false)] } });
    });
    await page.goto(url(rows[0].id));
    await expect(panel(page)).toContainText("1 top-priority finding left out");
    await press(page, "Real…");
    await expect(panel(page)).toContainText("2 findings");
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(said(page)).toContainText("Marked real: 2 findings");
    expect(bodies(s.sent)[0].ids.sort()).toEqual([rows[0].id, extra.id].sort());
    await press(page, "Undo");
    await expect(said(page)).toContainText("Undone");
    expect(bodies(s.sent).slice(1).map((b) => [b.ids, b.note])).toEqual(expect.arrayContaining([[[rows[0].id], "one"], [[extra.id], "two"]]));
  });

  test("a top-priority finding's own page decides on that one alone", async ({ page }) => {
    const rows = (await all(page)).filter((f) => /Application Error Disclosure/.test(f.title));
    const s = await server(page, (fs) => { fs.find((f) => f.id === rows[0].id)!.top_priority = true; });
    await page.goto(url(rows[0].id));
    await press(page, "Real…");
    await expect(panel(page)).toContainText(/covers only this finding/);
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(said(page)).toContainText("Marked real");
    expect(bodies(s.sent)[0].ids).toEqual([rows[0].id]);
  });

  test("a finding its ticket closed: the warning comes first, and no undo is offered", async ({ page }) => {
    const f = (await all(page)).find((x) => x.status === "resolved" && x.resolved_by === "ticket")!;
    await server(page);
    await page.goto(url(f.id));
    await press(page, "Real…");
    await expect(panel(page).getByRole("group", { name: "Mark as real" })).toContainText(/ticket.*can't be undone here/);
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(said(page)).toContainText("Marked real");
    await expect(said(page)).toContainText("can't be undone here");
    await expect(panel(page).getByRole("button", { name: "Undo" })).toHaveCount(0);
  });

  test("against the real server, undo restores the false positive's reason and note", async ({ page }) => {
    const f = (await all(page)).find((x) => /Application Error Disclosure/.test(x.title))!;
    await page.goto(url(f.id));
    const now = async () => { const x = (await all(page)).find((y) => y.id === f.id)!; return [x.status, x.status_reason, x.note]; };
    await press(page, "False positive…");
    await panel(page).getByRole("radio", { name: /Expected and harmless/ }).check();
    await panel(page).getByLabel(/What did you check/).fill("a sample page");
    await panel(page).getByRole("button", { name: "Mark false positive" }).click();
    await expect(said(page)).toContainText("Marked false positive");
    expect(await now()).toEqual(["false_positive", "expected", "a sample page"]);
    await press(page, "Undo");
    await expect(said(page)).toContainText("Undone");
    for (const r of await all(page)) if (r.title === f.title) expect([r.status, r.status_reason, r.note]).toEqual([f.status, null, f.note]);
  });

  test("Not ours names the host and all it covers, saves nothing, and opens that host's window", async ({ page }) => {
    const f = await find(page, /pan-os/i), on = (await all(page)).filter((x) => x.hosts!.includes("vpn.acme.com") && !x.hosts_resolved!.includes("vpn.acme.com") && ["observation", "verified"].includes(x.status));
    const writes: string[] = [];
    page.on("request", (r) => { if (r.method() !== "GET") writes.push(r.url()); });
    await page.goto(url(f.id));
    await press(page, "Not ours…");
    const box = panel(page).getByRole("group", { name: "Not ours" });
    await expect(box).toContainText(`${on.length} open finding`);
    await expect(box).toContainText("later");
    for (const t of on.filter((x) => x.top_priority)) await expect(box.getByRole("listitem").filter({ hasText: t.title }).first()).toBeVisible();
    await box.getByRole("button", { name: "Decide on vpn.acme.com ›" }).click();
    const win = page.getByRole("dialog", { name: "Host decision: vpn.acme.com" });
    await expect(win.getByRole("group", { name: /Is it ours/ })).toBeVisible();
    await expect(page.getByRole("tab", { name: "Detail" })).toHaveAttribute("aria-selected", "true");      // still on the same page
    expect(writes).toEqual([]);
  });

  test("with several hosts the person chooses; one ticket covers one host and is previewed before anything is sent", async ({ page }) => {
    const t = (await get<{ hosts: TriageHost[] }>(page, "/triage")).hosts;
    const f = (await all(page)).find((x) => x.status === "observation" && x.hosts!.length > 1 && x.hosts!.filter((h) => t.some((y) => y.host === h && !y.ticket && y.decision !== "not_ours")).length > 1)!;
    const free = f.hosts!.filter((h) => t.some((y) => y.host === h && !y.ticket && y.decision !== "not_ours"));
    const writes: string[] = [];
    page.on("request", (r) => { if (r.method() !== "GET") writes.push(r.url()); });
    await page.goto(url(f.id));
    for (const [open, group] of [["Not ours…", "Not ours"], ["Send to owner…", "Send to owner"]]) {
      await press(page, open);
      const box = panel(page).getByRole("group", { name: group });
      await expect(box.getByRole("combobox", { name: "Which host?" })).toHaveValue("");
      await expect(box.getByRole("button", { name: /Decide on|Check the ticket/ })).toHaveCount(0);
      await box.getByRole("combobox").selectOption(free[1]);
      await expect(box).toContainText(free[1]);
    }
    await press(page, /^Check the ticket for /);
    const ticket = page.getByRole("dialog", { name: `New ticket · ${free[1]}` });
    await expect(ticket.getByLabel("Title")).toBeVisible();
    await expect(ticket).toContainText("Description");
    await page.keyboard.press("Escape");
    await expect(ticket).toHaveCount(0);
    await expect(panel(page)).toBeFocused();
    expect(writes).toEqual([]);
  });

  test("counts read as refreshing while new data is on its way", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    const s = await server(page);
    let release = () => {};
    const held = new Promise<void>((r) => { release = r; });
    await page.route(FINDINGS, async (route) => { if (route.request().method() === "GET" && s.sent.length === 2) await held; return route.fallback(); });
    await page.goto(url(id));
    await press(page, "Real…");
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(said(page)).toContainText("Marked real");
    await press(page, "Not ours…");
    const box = panel(page).getByRole("group", { name: "Not ours" });
    await expect(box).toContainText(/\d+ open finding/);
    await press(page, "Undo");
    await expect(box).toContainText("Counting its open findings again");
    await expect(box).not.toContainText(/\d+ open finding/);
    release();
    await expect(said(page)).toContainText("Undone");
    await expect(box).toContainText(/\d+ open finding/);
  });

  test("a decision can't be closed while it saves, so a failure is always said", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    const s = await server(page);
    s.state.fail = true;
    let release = () => {};
    const held = new Promise<void>((r) => { release = r; });
    await page.route(FINDINGS, async (route) => { if (route.request().method() === "PATCH") await held; return route.fallback(); });
    await page.goto(url(id));
    await press(page, "Real…");
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await page.keyboard.press("Escape");
    await press(page, "False positive…");
    await expect(panel(page).getByRole("group", { name: "Mark as real" })).toBeVisible();
    release();
    await expect(panel(page).getByRole("alert")).toContainText("the disk is full");
  });

  test("it suggests one next step at most, never a dismissal, with the reason", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    const s = await server(page, (fs) => { fs.find((f) => f.id === id)!.version_confidence = "probable"; });
    await page.goto(url(id));
    await expect(panel(page)).toContainText("Not proven yet");
    await expect(panel(page).getByText("Suggested next")).toHaveCount(0);
    s.of(id).version_confidence = "confirmed";
    await page.reload();
    await expect(panel(page)).toContainText("Suggested next: Real. The version the scan read is in the affected range");
    await expect(panel(page).locator(".btn-primary")).toHaveText(["Real…"]);
  });

  test("hosts that can't be loaded say so, and only the host choices wait", async ({ page }) => {
    const { id } = await find(page, /pan-os/i);
    await page.route(TRIAGE, (route) => route.fulfill({ status: 500, json: { error: "boom" } }));
    await page.goto(url(id));
    await press(page, "Not ours…");
    await expect(panel(page).getByRole("alert")).toContainText("Couldn't load its hosts");
    await expect(panel(page).getByRole("button", { name: "Real…" })).toBeEnabled();
  });

  test("a scanner's text stays text", async ({ page }) => {
    const { id } = await find(page, /pan-os/i), evil = "<img src=x onerror=\"window.pwned=1\">";
    await server(page, (fs) => { fs.find((f) => f.id === id)!.title = evil; });
    await page.goto(url(id));
    await press(page, "Real…");
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(said(page)).toContainText(evil);
    expect(await page.evaluate(() => (window as { pwned?: number }).pwned)).toBeUndefined();
  });

  test("it fits a phone, with targets of 44 px", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const { id } = await find(page, /pan-os/i);
    await server(page);
    await page.goto(url(id));
    for (const c of ["Real…", "False positive…", "Not ours…", "Send to owner…"]) {
      await press(page, c);
      await expect(panel(page).getByRole("group").or(panel(page).getByRole("form")).first()).toBeVisible();
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
      const small = await panel(page).locator("button, select, label.opt").evaluateAll((els) => els.filter((e) => e.getBoundingClientRect().height < 44).map((e) => e.textContent));
      expect(small).toEqual([]);
    }
  });
});

test("the demo is read-only: a decision says so and changes nothing", async ({ page }) => {
  await prefs(page);
  const demo = `http://127.0.0.1:${process.env.ASM_E2E_DEMO_PORT || "8491"}/index.html`;
  await page.goto(`${demo}?tab=findings&view=plan#/c/acme`);
  await page.locator(".q-row button.q-title").first().click();
  await press(page, "Real…");
  await panel(page).getByRole("button", { name: "Mark real" }).click();
  await expect(panel(page).getByRole("alert")).toContainText("read-only");
});

for (const scheme of ["light", "dark"] as const) for (const [layout, color] of [["original", "classic"], ["rail", "amber"], ["sidebar", "violet"], ["chapters", "emerald"]]) {
  test(`axe: the decision panel, ${layout} ${color} ${scheme}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
    await prefs(page, true, { layout, color });
    await page.addInitScript((s) => localStorage.setItem("asm-theme", s), scheme);
    const { id } = await find(page, /pan-os/i);
    await server(page, (fs) => { fs.find((f) => f.id === id)!.version_confidence = "confirmed"; });
    await page.goto(url(id));
    const check = async (where: string) => {
      const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
      expect(violations.map((v) => `${where}: ${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`)).toEqual([]);
    };
    await expect(panel(page)).toContainText("Suggested next");
    await check("closed");
    for (const c of ["False positive…", "Not ours…", "Send to owner…", "Real…"]) { await press(page, c); await expect(panel(page).locator(".dc-box")).toBeVisible(); await check(c); }
    await panel(page).getByRole("button", { name: "Mark real" }).click();
    await expect(said(page)).toContainText("Marked real");
    await check("after");
  });
}
