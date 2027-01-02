import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Locator, Page } from "@playwright/test";
import type { Changes, Finding, FindingsResponse, Overview, TriageHost } from "../src/api";
import { workQueue } from "../src/workQueue";
import { LATEST, OLDEST } from "./helpers";

test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));   // a reply still being mocked must not outlive its test

// "Use the new Work screens" (on by default): the Findings tab opens on the Work queue's views. Reads only, so nothing here changes the seed.
const LIST = `/scans/${LATEST}?tab=findings`;
const LABEL = { needs: "Needs you", plan: "Plan", owners: "With owners", fix: "Check the fix", not_checked: "Not checked", dismissed: "Dismissed" } as const;

const prefs = (page: Page, work: boolean, look: object = { layout: "original", color: "classic" }) =>
  page.addInitScript((p) => localStorage.setItem("asm-theme-prefs", p), JSON.stringify({ rail: "hover", work: false, ...look, ...(work ? { work: true } : {}) }));
const views = (page: Page) => page.getByRole("group", { name: "Views" });
const view = (page: Page, name: string) => views(page).getByRole("button", { name: new RegExp(`^${name}( (\\d+|…))?$`) });
const rows = (page: Page): Locator => page.locator(".q-row");
const counts = async (page: Page) => Promise.all(Object.values(LABEL).map(async (l) => Number(/\d+$/.exec(await view(page, l).innerText())?.[0] ?? NaN)));
const width = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth);

async function seed(page: Page) {
  const get = async <T>(sub: string) => (await (await page.request.get(`/api/scans/${LATEST}${sub}`)).json()) as T;
  const [f, t, c] = await Promise.all([get<FindingsResponse>("/findings"), get<{ hosts: TriageHost[] }>("/triage"), get<Changes>("/changes")]);
  return { f, t, c, q: workQueue(f.findings, t.hosts, new Date(), c.findings?.not_checked) };
}
/** Change one answer on its way to the page. */
async function alter<T>(page: Page, sub: string, change: (body: T) => void) {
  await page.route(new RegExp(`/api/scans/[^/]+${sub}$`), async (route) => {
    const response = await route.fetch();
    const body = (await response.json()) as T;
    change(body);
    await route.fulfill({ response, json: body });
  });
}

test.describe("with the switch off", () => {
  test("the Findings tab is today's list: same requests, same address, nothing of the new one", async ({ page }) => {
    await prefs(page, false);
    const asked = new Set<string>();
    page.on("request", (r) => { const m = new RegExp(`/api/scans/${LATEST}(/.*)$`).exec(r.url()); if (m) asked.add(m[1]); });
    await page.goto(LIST);
    await expect(page.locator(".fgroup-toggle").first()).toBeVisible();
    await page.waitForLoadState("networkidle");
    expect([...asked].sort()).toEqual(["/candidates", "/changes", "/email-posture", "/findings"]);
    expect(page.url()).toMatch(/\?tab=findings$/);
    await expect(page.locator("[class*='q-']")).toHaveCount(0);
    await expect(views(page)).toHaveCount(0);
    await page.goto(`${LIST}&view=plan`);   // a link from someone who has it on
    await expect(page.locator(".fgroup-toggle").first()).toBeVisible();
    await expect(views(page)).toHaveCount(0);
  });

  test("links to every finding keep their address, and Back to Findings opens the list", async ({ page }) => {
    await prefs(page, false);
    await page.goto(`/scans/${LATEST}`);
    await page.getByRole("button", { name: "All findings" }).click();
    await expect(page).toHaveURL(/\?tab=findings$/);
    await page.locator(".fgroup-toggle").first().click();
    await page.getByRole("button", { name: "Open finding ›" }).click();
    await page.getByRole("button", { name: "‹ Back to Findings" }).click();
    await expect(page).toHaveURL(/\?tab=findings$/);
  });
});

test("the switch is in Settings, Appearance: on at first, and turning it off is kept after a reload", async ({ page }) => {
  await page.addInitScript(() => { if (!sessionStorage.getItem("fresh")) { sessionStorage.setItem("fresh", "1"); localStorage.removeItem("asm-theme-prefs"); } });   // as a browser that never chose
  await page.goto("/settings/appearance");
  const box = page.getByRole("checkbox", { name: "Use the new Work screens" });
  await expect(box).toBeChecked();
  await page.goto(LIST);
  await expect(view(page, "Needs you")).toHaveAttribute("aria-pressed", "true");
  await page.goto("/settings/appearance");
  await box.uncheck();
  await page.reload();
  await expect(box).not.toBeChecked();
  await page.goto(LIST);
  await expect(page.locator(".fgroup-toggle").first()).toBeVisible();
  await expect(views(page)).toHaveCount(0);
  await page.goto("/settings/appearance");
  await box.check();
  await page.goto(LIST);
  await expect(views(page)).toBeVisible();
});

test.describe("with the switch on", () => {
  test.beforeEach(async ({ page }) => prefs(page, true));

  test("every view shows what workQueue puts there, in its order, with its reason and a true count", async ({ page }) => {
    const { q } = await seed(page);
    expect(Object.entries(q).filter(([, rows]) => !rows.length).map(([k]) => k)).toEqual([]);   // the seed has rows for every view
    await page.goto(LIST);
    await expect(rows(page).first()).toBeVisible();
    expect(await counts(page)).toEqual(Object.keys(LABEL).map((k) => q[k as keyof typeof LABEL].length));
    for (const [k, label] of Object.entries(LABEL)) {
      await view(page, label).click();
      await expect(view(page, label)).toHaveAttribute("aria-pressed", "true");
      await expect(page).toHaveURL(new RegExp(`view=${k}\\b`));
      const want = q[k as keyof typeof LABEL];
      await expect(rows(page)).toHaveCount(want.length);
      expect(await rows(page).locator(".q-title").allInnerTexts()).toEqual(want.map((p) => p.item.title));
      expect(await rows(page).locator(".q-why").allInnerTexts()).toEqual(want.map((p) => p.reason));
    }
  });

  test("a row says what an analyst looks for: severity, product and CVE, host, owner, clock, band and known exploited", async ({ page }) => {
    const { t } = await seed(page);
    await page.goto(LIST);
    const row = rows(page).filter({ hasText: "pan-os" });
    for (const text of ["◆ Critical", "pan-os 10.2", "CVE-2024-3400", "vpn.acme.com", "No owner", "Known exploited", "critical"]) await expect(row).toContainText(text);
    const due = t.hosts.find((h) => h.host === "vpn.acme.com")!.work!.sla!;
    await expect(row).toContainText(`${due.overdue ? "Late, was due" : "Due"} `);
    await expect(row).toContainText(String(new Date(due.due).getUTCFullYear()));
    await view(page, "With owners").click();
    await expect(rows(page).first()).toBeVisible();
    await expect(rows(page).first()).not.toContainText("No owner");
  });

  test("CVEs the title doesn't name are listed, and a scanner's text stays text", async ({ page }) => {
    const evil = "<img src=x onerror=\"window.pwned=1\">";
    await alter<FindingsResponse>(page, "/findings", (b) => { Object.assign(b.findings.find((f) => /Git repository/.test(f.title))!, { title: `Exposed Git ${evil}`, cves: ["CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003", "CVE-2020-0004"] }); });
    await page.goto(LIST);
    const row = rows(page).filter({ hasText: "Exposed Git" });
    await expect(row).toContainText(evil);
    await expect(row).toContainText("CVE-2020-0001, CVE-2020-0002, CVE-2020-0003 +1");
    expect(await page.evaluate(() => (window as { pwned?: number }).pwned)).toBeUndefined();
  });

  test("a row opens the finding's page; Back, and Back to Findings, return to the same view, filters, row and place", async ({ page }) => {
    await page.setViewportSize({ width: 1000, height: 420 });
    await page.goto(`${LIST}&view=plan&group=host&severity=medium%2Clow`);
    await expect(rows(page).first()).toBeVisible();
    const url = page.url(), open = rows(page).last().locator("button.q-title"), title = await open.innerText();
    for (const back of [() => page.goBack(), () => page.getByRole("button", { name: "‹ Back to Findings" }).click()]) {
      await open.scrollIntoViewIfNeeded();
      const y = await page.evaluate(() => window.scrollY);
      expect(y).toBeGreaterThan(0);
      await open.click();
      await expect(page).toHaveURL(/tab=finding&id=\d+/);
      await expect(page.locator(".finding-page")).toContainText(title);
      await back();
      await expect(page).toHaveURL(url);
      await expect(open).toBeFocused();
      expect(Math.abs((await page.evaluate(() => window.scrollY)) - y)).toBeLessThanOrEqual(2);
    }
    await page.getByRole("tab", { name: "Findings" }).click();   // asking for the tab itself starts afresh
    await expect(view(page, "Needs you")).toHaveAttribute("aria-pressed", "true");
    expect(await page.evaluate(() => window.scrollY)).toBe(0);
  });

  test("view, grouping and filters are in the address and survive a reload", async ({ page }) => {
    const { q } = await seed(page);
    await page.goto(LIST);
    await view(page, "Plan").click();
    await page.getByLabel("Group by").selectOption("owner");
    await page.locator(".toolbar .chips button.chip", { hasText: "medium" }).click();
    await page.getByLabel("Search findings").fill("acme.com");
    await expect(page).toHaveURL(/view=plan/);
    for (const part of ["group=owner", "severity=medium", "q=acme.com"]) expect(page.url()).toContain(part);
    const want = q.plan.filter((p) => p.item.severity === "medium" && ((p.item as Finding).hosts!.some((h) => h.includes("acme.com")) || p.item.title.includes("acme.com")));
    await expect(page.getByRole("status").filter({ hasText: `${want.length} of ${q.plan.length}` })).toBeVisible();
    await page.reload();
    await expect(page.getByRole("status").filter({ hasText: `${want.length} of ${q.plan.length}` })).toBeVisible();
    await expect(page.getByLabel("Group by")).toHaveValue("owner");
    await expect(page.getByLabel("Search findings")).toHaveValue("acme.com");
    expect(new Set(await rows(page).locator(".q-title").allInnerTexts())).toEqual(new Set(want.map((p) => p.item.title)));
    await page.getByLabel("Search findings").fill("nothing is called this");
    await expect(page.getByText("No findings here match these filters")).toBeVisible();
    await page.getByRole("button", { name: "Clear filters" }).click();
    await expect(rows(page)).not.toHaveCount(0);
    expect(page.url()).not.toMatch(/severity=|[?&]q=/);
  });

  test("grouping by fix, host and owner names each group and counts it", async ({ page }) => {
    await page.goto(`${LIST}&view=needs`);
    await expect(rows(page).first()).toBeVisible();
    const titles = new Set(await rows(page).locator(".q-title").allInnerTexts());
    for (const by of ["fix", "host", "owner"]) {
      await page.getByLabel("Group by").selectOption(by);
      const groups = page.locator(".q-group");
      expect(await groups.count()).toBeGreaterThan(1);
      for (const g of await groups.all()) await expect(g.locator(".q-row")).toHaveCount(Number(/(\d+) findings?$/.exec(await g.getByRole("heading").innerText())![1]));
      expect(new Set(await rows(page).locator(".q-title").allInnerTexts())).toEqual(titles);
    }
    await expect(page.getByRole("heading", { name: /^No owner/ })).toBeVisible();
  });

  // every parameter today's list reads, and one it doesn't: the rows must be the ones the switch off shows
  for (const link of ["severity=high", "severity=critical%2Chigh", "status=resolved", "status=all", "status=open-ticket", "area=vulns&confidence=probable", "tag=kev", "q=staging.acme.com", "tool=zap", "attack=ATTACK", "issue=ISSUE", "ids=1,2"]) {
    test(`an old link opens Everything with the same rows: ${link}`, async ({ page, browser }) => {
      const { f } = await seed(page);
      const url = `${LIST}&${link.replace("ISSUE", encodeURIComponent(f.issues[0].key)).replace("ATTACK", f.findings.find((x) => x.attack?.length && x.status === "observation")!.attack![0])}`;
      const ctx = await browser.newContext({ storageState: "e2e/.tmp/state.json", baseURL: new URL((await page.request.get("/api/health")).url()).origin });
      const old = await ctx.newPage();
      await prefs(old, false);
      const list = async (p: Page) => { await p.goto(url); await expect(p.getByText(/^\d+ issues? \(/)).toBeVisible(); return [await p.getByText(/^\d+ issues? \(/).innerText(), ...(await p.locator(".fgroup-toggle").allInnerTexts())]; };
      const want = await list(old);
      await ctx.close();
      expect(want.length).toBeGreaterThan(1);
      expect(await list(page)).toEqual(want);
      await expect(view(page, "Everything")).toHaveAttribute("aria-pressed", "true");
    });
  }

  test("links to every finding open Everything, and a chosen filter carries to the views that have it", async ({ page }) => {
    await page.goto(`/scans/${LATEST}`);
    await page.getByRole("button", { name: "All findings" }).click();
    await expect(view(page, "Everything")).toHaveAttribute("aria-pressed", "true");
    await page.locator(".toolbar .chips button.chip", { hasText: "high" }).click();
    await page.getByLabel("Area").selectOption("exposure");
    await view(page, "Needs you").click();
    await expect(page).toHaveURL(/severity=high/);
    expect(page.url()).not.toContain("area=");
    await expect(rows(page).first()).toBeVisible();   // the address changes before the list has loaded
    expect(new Set(await rows(page).locator(".tag").filter({ hasText: /^▲/ }).allInnerTexts())).toEqual(new Set(["▲ High"]));
    await view(page, "Everything").click();   // and back, still filtered
    await expect(page.locator(".toolbar .chips button.chip", { hasText: "high" })).toHaveAttribute("aria-pressed", "true");
    await page.locator(".fgroup-toggle").first().click();
    await page.getByRole("button", { name: "Open finding ›" }).click();
    await page.getByRole("button", { name: "‹ Back to Findings" }).click();
    await expect(view(page, "Everything")).toHaveAttribute("aria-pressed", "true");
    await expect(page).toHaveURL(/severity=high/);
  });

  for (const [sub, what] of [["/findings", "the findings"], ["/triage", "owners and due dates"], ["/changes", "what this scan didn't check"]]) {
    test(`while ${sub} is loading or failed there are no counts and no list, only what happened`, async ({ page }) => {
      let mode: "wait" | "fail" | "ok" = "wait", release = () => {};
      const held = new Promise<void>((r) => { release = r; });
      await page.route(new RegExp(`/api/scans/[^/]+${sub}$`), async (route) => {
        if (mode === "wait") await held;
        return mode === "ok" ? route.fallback() : route.fulfill({ status: 500, json: { error: "boom" } });
      });
      await page.goto(LIST);
      await expect(page.getByText("Loading…")).toBeVisible();
      await expect(views(page)).not.toContainText(/\d/);
      await expect(rows(page)).toHaveCount(0);
      mode = "fail";
      release();
      const alert = page.getByRole("alert").filter({ hasText: `Couldn't load ${what}` });
      await expect(alert).toHaveCount(1);
      await expect(views(page)).not.toContainText(/\d/);
      await expect(rows(page)).toHaveCount(0);
      await expect(page.getByText(/Nothing here needs you/)).toHaveCount(0);
      await view(page, "Everything").click();
      await expect(alert).toHaveCount(1);   // said once there too
      await view(page, "Needs you").click();
      mode = "ok";
      await alert.getByRole("button", { name: "Try again" }).click();
      await expect(rows(page).first()).toBeVisible();
      await expect(view(page, "Needs you")).toContainText(/\d/);
    });
  }

  test("nothing to do never reads as all clear: it names what wasn't checked, what failed and what was left out", async ({ page }) => {
    await alter<FindingsResponse>(page, "/findings", (b) => { b.findings = []; b.issues = []; });
    await alter<{ failed_stages: string[]; status: string }>(page, "/overview", (b) => { b.failed_stages = ["tls"]; b.status = "completed_with_errors"; });
    await page.goto(LIST);
    const empty = page.locator(".q-empty");
    await expect(empty.getByRole("heading")).toHaveText("Nothing here needs you, but this scan didn't look at everything");
    for (const t of ["Failed: TLS and certificates", "Not run (turned off for this scan):", "Confirm open ports", "Not collected:"]) await expect(empty).toContainText(t);
    await expect(empty).toContainText("1 earlier finding wasn't checked");
    await expect(page.locator("main")).not.toContainText(/all clear|queue clear/i);
    await empty.getByRole("button", { name: /earlier finding/ }).click();
    await expect(view(page, "Not checked")).toHaveAttribute("aria-pressed", "true");
    await expect(rows(page)).toHaveCount(1);
  });

  for (const [what, didnt_run, says] of [
    ["a chosen check that skipped itself", [{ title: "Web hygiene (ZAP)", why: "skipped: its container wasn't reachable" }], "Not run (skipped: its container wasn't reachable): Web hygiene (ZAP)"],
    ["an answer that doesn't say which checks ran", undefined, "Not known: which checks didn't run."],
    ["nothing missing at all", [], null],
  ] as const) {
    test(`nothing to do with ${what}`, async ({ page }) => {
      await alter<FindingsResponse>(page, "/findings", (b) => { b.findings = []; b.issues = []; });
      await alter<Changes>(page, "/changes", (b) => { b.against = null; b.findings!.not_checked = []; b.ports!.not_checked = []; });
      await alter<Overview>(page, "/overview", (b) => { Object.assign(b, { didnt_run, not_collected: [], failed_stages: [], partial: false, status: "completed", sources: b.sources!.filter((s) => s.ok) }); });
      await page.goto(LIST);
      const empty = page.locator(".q-empty");
      await expect(empty.getByRole("heading")).toHaveText(says ? "Nothing here needs you, but this scan didn't look at everything" : "Nothing here needs you in what this scan checked");
      if (says) await expect(empty.getByRole("listitem")).toHaveText([says]);
      else await expect(empty.getByRole("listitem")).toHaveCount(0);
    });
  }

  test("nothing to do, when what the scan looked at can't be loaded, says so", async ({ page }) => {
    await alter<FindingsResponse>(page, "/findings", (b) => { b.findings = b.findings.filter((f) => f.severity === "low" && f.risk_band === "low"); });
    await alter<Changes>(page, "/changes", (b) => { b.findings!.not_checked = []; });
    let fail = true;
    await page.route(/\/overview$/, (r) => (fail ? r.fulfill({ status: 500, json: { error: "boom" } }) : r.fallback()));
    await page.goto(LIST);
    await expect(page.getByRole("alert").filter({ hasText: "Couldn't load what this scan looked at" })).toBeVisible();
    await expect(page.locator(".q-empty").getByRole("heading")).toHaveText("Nothing here needs you, but this scan may not have looked at everything");
    fail = false;
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.locator(".q-empty")).toContainText("Not run (turned off for this scan):");
    await page.locator(".q-empty").getByRole("button", { name: /can wait/ }).click();
    await expect(view(page, "Plan")).toHaveAttribute("aria-pressed", "true");
  });

  test("a not-checked finding is plainly from an earlier scan, with the date it was last seen, and an urgent one is in Needs you too", async ({ page }) => {
    await alter<Changes>(page, "/changes", (b) => { Object.assign(b.findings!.not_checked![0], { severity: "critical", top_priority: true, last_seen: "2025-03-09T10:00:00+00:00" }); });
    await page.goto(LIST);
    const row = rows(page).filter({ hasText: "SSH exposed" });
    for (const v of ["Needs you", "Not checked"]) {
      await view(page, v).click();
      await expect(row).toContainText("From an earlier scan, last seen 9 Mar 2025");
      await expect(row.getByRole("button")).toHaveCount(0);   // this scan has no page for it: its link goes to the scan that has
    }
    await expect(page.locator(".covgap")).toHaveCount(0);     // the view is the list that line points to
  });

  test("with no earlier scan, Not checked says there is nothing to compare with", async ({ page }) => {
    await page.goto(`/scans/${OLDEST}?tab=findings&view=not_checked`);
    await expect(page.getByText("There is no earlier scan to compare with")).toBeVisible();
  });

  test("2,000 findings: counts are true, rows come in steps, and it stays quick", async ({ page }) => {
    await alter<FindingsResponse>(page, "/findings", (b) => {
      const one = b.findings.find((f) => /pan-os/.test(f.title))!;
      b.findings = Array.from({ length: 2000 }, (_, i) => ({ ...one, id: 10_000 + i, title: `${one.title} #${i}`, hosts: [`h${i % 500}.acme.com`], host: `h${i % 500}.acme.com` }));
    });
    await page.goto(LIST);
    await expect(view(page, "Needs you")).toContainText("2000");
    await expect(rows(page)).toHaveCount(200);
    await page.getByRole("button", { name: "Show more (1800 left)" }).click();
    await expect(rows(page)).toHaveCount(400);
    const row = rows(page).nth(350).locator("button.q-title"), title = await row.innerText();
    await row.press("Enter");      // a click shows it in the reading pane first
    await expect(page).toHaveURL(/tab=finding&/);
    await page.goBack();
    await expect(page.locator("button.q-title", { hasText: title }).first()).toBeFocused();   // the row past the first step is there again
    await expect(rows(page)).toHaveCount(400);
    const ms = await page.evaluate(async () => {
      const select = document.querySelector<HTMLSelectElement>("select[aria-label='Group by']")!, t = performance.now();
      select.value = "host";
      select.dispatchEvent(new Event("change", { bubbles: true }));
      await new Promise((r) => requestAnimationFrame(() => setTimeout(r)));
      return performance.now() - t;
    });
    expect(ms).toBeLessThan(1500);   // far above what it takes: it catches work that grows with the square of the list
    await expect(page.locator(".q-group")).toHaveCount(500);                    // every group is there, with its first row
    await expect(rows(page)).toHaveCount(699);
    await expect(page.locator(".q-group").first().getByRole("heading")).toContainText("4 findings");
  });

  const many = (page: Page, n: number, host: (i: number) => string, over: (i: number) => Partial<Finding> = () => ({})) =>
    alter<FindingsResponse>(page, "/findings", (b) => {
      const one = b.findings.find((f) => /pan-os/.test(f.title))!;
      b.findings = Array.from({ length: n }, (_, i) => ({ ...one, id: 10_000 + i, title: `${one.title} #${i}`, hosts: [host(i)], host: host(i), ...over(i) }));
    });

  test("a group past the first 200 rows is never hidden, and paging to the end gives every row once", async ({ page }) => {
    await many(page, 650, (i) => (i < 649 ? "a.acme.com" : "z.acme.com"), (i) => (i < 649 ? { risk: 90 } : { risk: 1, title: "The lone one" }));
    await page.goto(`${LIST}&view=needs&group=host`);
    await expect(rows(page).filter({ hasText: "The lone one" })).toBeVisible();
    await expect(page.getByRole("heading", { name: /^z\.acme\.com/ })).toContainText("1 finding");
    const more = page.getByRole("button", { name: /^Show more/ });
    for (let n = 0; await more.count(); n++) { expect(n).toBeLessThan(5); await more.click(); }
    const titles = await rows(page).locator(".q-title").allInnerTexts();
    expect([titles.length, new Set(titles).size]).toEqual([650, 650]);
    await expect(rows(page).nth(600).locator("button.q-title")).toBeFocused();   // the button went away: on to the first row it brought
  });

  test("previous and next work from a row past the first 200", async ({ page }) => {
    await many(page, 650, () => "a.acme.com");
    await page.route(/\/findings\/\d+$/, async (route) => {   // the made-up ones have no page of their own
      const id = Number(/\d+$/.exec(route.request().url())![0]), { f } = await seed(page);
      const body = await (await page.request.get(`/api/scans/${LATEST}/findings/${f.findings[0].id}`)).json();
      await route.fulfill({ json: { ...body, id } });
    });
    await page.goto(LIST);
    for (let i = 0; i < 2; i++) await page.getByRole("button", { name: /^Show more/ }).click();
    const at = rows(page).nth(450).locator("button.q-title"), next = await rows(page).nth(451).locator("button.q-title").getAttribute("data-row");
    await at.press("Enter");
    await expect(page.locator(".drawer-pos")).toHaveText("101 / 200");
    await page.getByRole("button", { name: "Next finding" }).click();
    await expect(page).toHaveURL(new RegExp(`id=${/\d+$/.exec(next!)![0]}&`));
    await page.getByRole("button", { name: "‹ Back to Findings" }).click();
    await expect(rows(page)).toHaveCount(600);                                  // still the list it was opened from
  });

  test("Back to Findings ignores the saved list when the finding was opened from somewhere else", async ({ page }) => {
    const { q } = await seed(page);
    await page.goto(`${LIST}&view=plan&severity=low`);
    await rows(page).first().locator("button.q-title").click();
    await expect(page.locator(".finding-page")).toBeVisible();
    const other = (q.needs.find((p) => "id" in p.item)!.item as Finding).id;
    await page.evaluate(([id]) => { history.pushState({}, "", `?tab=finding&id=${id}`); window.dispatchEvent(new PopStateEvent("popstate")); }, [other]);   // as the detail pane's link does
    await expect(page).toHaveURL(new RegExp(`id=${other}$`));
    await page.getByRole("button", { name: "‹ Back to Findings" }).click();
    await expect(view(page, "Needs you")).toHaveAttribute("aria-pressed", "true");
    expect(page.url()).not.toContain("severity");
  });

  test("Back to Findings keeps the view and filters for a finding that isn't the first of its issue", async ({ page }) => {
    const { f } = await seed(page);
    const issue = f.issues.find((i) => i.severity === "medium" && f.findings.filter((x) => x.issue === i.key && x.status === "observation").length > 1)!;
    await page.goto(`${LIST}&view=all&severity=medium`);
    await page.getByRole("button", { name: issue.title, exact: true }).first().click();
    await page.locator(".fgroup.open tbody tr").nth(1).getByRole("button", { name: /Details, references/ }).click();
    await page.getByRole("button", { name: "‹ Back to Findings" }).click();
    await expect(view(page, "Everything")).toHaveAttribute("aria-pressed", "true");
    await expect(page).toHaveURL(/severity=medium/);
  });

  test("a button that goes away hands the focus on", async ({ page }) => {
    await page.goto(LIST);
    await page.getByRole("button", { name: "See which, and why" }).click();
    await expect(view(page, "Not checked")).toBeFocused();
    await page.goto(`${LIST}&view=plan&severity=low`);
    await page.getByRole("button", { name: "Clear filters" }).click();
    await expect(page.getByLabel("Search findings")).toBeFocused();
    await alter<FindingsResponse>(page, "/findings", (b) => { b.findings = b.findings.filter((f) => f.severity === "low" && f.risk_band === "low"); });
    for (const [link, to] of [[/can wait/, "Plan"], [/earlier finding/, "Not checked"]] as const) {
      await page.goto(LIST);
      await page.locator(".q-empty").getByRole("button", { name: link }).click();
      await expect(view(page, to)).toBeFocused();
    }
  });

  test("two rows with one title are told apart by severity, reason and host", async ({ page }) => {
    await many(page, 2, (i) => `h${i}.acme.com`, () => ({ title: "Same title" }));
    await page.goto(LIST);
    for (const i of [0, 1]) await expect(page.getByRole("button", { name: "Same title" }).nth(i)).toHaveAccessibleDescription(new RegExp(`Critical.* · h${i}\\.acme\\.com`));
  });

  test("after a change the numbers wait for the new answers, and then are right", async ({ page }) => {
    const before = (await seed(page)).q.needs.length;
    let after = false, release = () => {};
    const held = new Promise<void>((r) => { release = r; });
    await page.route(/\/api\/scans\/[^/]+\/findings$/, async (route) => {
      if (route.request().method() === "PATCH") { after = true; return route.fulfill({ json: { updated: 1 } }); }
      const response = await route.fetch(), body = (await response.json()) as FindingsResponse;
      if (after) { await held; for (const f of body.findings) if (/pan-os/.test(f.title)) f.status = "resolved"; }
      return route.fulfill({ response, json: body });
    });
    await page.goto(`${LIST}&view=all&q=pan-os`);
    await expect(view(page, "Needs you")).toContainText(String(before));
    await page.locator(".fgroup-toggle").first().click();
    await page.getByRole("button", { name: "Resolved", exact: true }).click();
    await expect(view(page, "Needs you")).toHaveText("Needs you …");
    await expect(views(page)).not.toContainText(/\d/);
    await view(page, "Needs you").click();
    await page.getByLabel("Search findings").fill("");
    await expect(rows(page).first()).toBeVisible();                             // the list itself stays
    await expect(page.getByRole("status").filter({ hasText: "Updating…" })).toBeVisible();
    release();
    await expect(view(page, "Needs you")).toContainText(String(before - 1));
    await expect(rows(page).filter({ hasText: "pan-os" })).toHaveCount(0);
  });

  test("the Risk dashboard's way to the open findings shows them all", async ({ page }) => {
    await page.goto(`/scans/${LATEST}?tab=risk`);
    await page.getByRole("button", { name: "Work on these in Findings" }).click();
    await expect(view(page, "Everything")).toHaveAttribute("aria-pressed", "true");
  });

  test("the keyboard reaches views, filters and rows, and Enter opens one", async ({ page }) => {
    await page.goto(LIST);
    await expect(rows(page).first()).toBeVisible();
    await view(page, "Needs you").focus();
    await page.keyboard.press("Tab");
    await expect(view(page, "Plan")).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(view(page, "Plan")).toBeFocused();          // changing the view keeps the place
    await expect(view(page, "Plan")).toHaveAttribute("aria-pressed", "true");
    await page.getByLabel("Group by").focus();
    for (let i = 0; i < 6 && !(await rows(page).first().locator("button.q-title").evaluate((e) => e === document.activeElement)); i++) await page.keyboard.press("Tab");
    await expect(rows(page).first().locator("button.q-title")).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page.locator(".finding-page")).toBeVisible();
  });

  test("fits a 390 px screen in every view", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(LIST);
    for (const l of [...Object.values(LABEL), "Everything"]) {
      await view(page, l).click();
      await expect(l === "Everything" ? page.locator(".fgroup-toggle").first() : rows(page).first().or(page.locator(".empty, .q-empty")).first()).toBeVisible();
      expect([l, await width(page)]).toEqual([l, 390]);
    }
  });
});

test("the demo site: the switch is in its settings, and the new list reads the sample data", async ({ page }) => {
  const demo = `http://127.0.0.1:${process.env.ASM_E2E_DEMO_PORT || "8491"}/index.html`;
  await page.goto(`${demo}#/settings`);
  await page.getByRole("checkbox", { name: "Use the new Work screens" }).check();
  for (const co of ["acme", "kestrel", "quarry"]) {
    await page.goto(`${demo}?tab=findings#/c/${co}`);
    await expect(view(page, "Needs you")).toContainText(/\d/);
    await expect(rows(page).first().or(page.locator(".q-empty"))).toBeVisible();
    await expect(page.getByRole("alert")).toHaveCount(0);
  }
  await page.goto(`${demo}?tab=findings&view=plan#/c/acme`);
  await rows(page).first().locator("button.q-title").click();
  await expect(page.locator(".finding-page")).toBeVisible();
  await page.goBack();
  await expect(view(page, "Plan")).toHaveAttribute("aria-pressed", "true");
});

for (const scheme of ["light", "dark"] as const) for (const [layout, color] of [["original", "classic"], ["rail", "amber"], ["sidebar", "violet"], ["chapters", "emerald"]]) {
  test(`axe: the new list, ${layout} ${color} ${scheme}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await prefs(page, true, { layout, color });
    await page.addInitScript((s) => localStorage.setItem("asm-theme", s), scheme);
    const check = async (where: string) => {
      const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
      expect(violations.map((v) => `${where}: ${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`)).toEqual([]);
    };
    for (const v of ["needs&group=owner", "plan&group=fix&severity=medium", "owners", "fix", "not_checked", "dismissed"]) {
      await page.goto(`${LIST}&view=${v}`);
      await expect(rows(page).first().or(page.locator(".empty, .q-empty")).first()).toBeVisible();
      await check(v);
    }
    await alter<FindingsResponse>(page, "/findings", (b) => { b.findings = []; b.issues = []; });
    await page.goto(LIST);
    await expect(page.locator(".q-empty")).toContainText("Not run (turned off for this scan)");
    await check("nothing to do");
    await page.goto("/settings/appearance");
    await expect(page.getByRole("checkbox", { name: "Use the new Work screens" })).toBeVisible();
    await check("settings");
  });
}
