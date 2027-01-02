import { expect, test } from "@playwright/test";
import { LATEST, card } from "./helpers";

test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));   // a reply still being mocked must not outlive its test

// #218: the Security posture card opens the Risk dashboard, which explains the rating. Redesign: numbers and charts first, explainers below.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "rail", color: "amber", rail: "pinned", work: false })));
  await page.goto(`/scans/${LATEST}`);
});

test("the posture card opens the Risk dashboard, not a slide-out, and Risk is highlighted", async ({ page }) => {
  const card = page.locator(".kpibig", { hasText: "Security posture" });
  await card.focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/tab=risk/);
  await expect(page.getByRole("dialog", { name: "Detail" })).toHaveCount(0);
  await expect(page.getByTestId("risk-dashboard")).toBeVisible();
  await expect(page.getByRole("tab", { name: "Dashboard", selected: true })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: /^Risk/ })).toHaveAttribute("aria-current", "true");
});

test("the dashboard answers: why the rating, where the score comes from, attack paths, crown jewels, SLA, regressions", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  const d = page.getByTestId("risk-dashboard");
  await d.locator("#rd-why > summary").click();
  await d.locator("#rd-more > summary").click();
  await expect(d.getByRole("heading", { name: /^Red rules · \d+ of \d+ fired$/ })).toBeVisible();
  await expect(d.getByRole("heading", { name: "Highest scores" })).toBeVisible();
  await expect(d.getByRole("heading", { name: "Is there a clear attack path?" })).toBeVisible();
  await expect(d.getByText(/attack paths?, \d+ agent-related|No attack path found/)).toBeVisible();
  await expect(d.getByText("Not collected.")).toBeVisible();   // the sensitive-data note
  await expect(d.getByText("oldest, days")).toBeVisible();
  await expect(d.getByRole("heading", { name: "Regressions" })).toBeVisible();
});

test("a number on the dashboard opens where it comes from", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  await page.locator("#rd-more > summary").click();
  // named, not the page's first list: until the services card loads, that one is hidden in a closed explainer (#286)
  await page.getByTestId("risk-dashboard").locator(".dsec", { hasText: "Highest scores" }).locator("button.reflink").first().click();
  await expect(page.getByRole("dialog", { name: "Detail" })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByTestId("risk-dashboard").getByRole("button", { name: "All attack paths →" }).click();
  await expect(page).toHaveURL(/tab=paths/);
});

test("Risk opens on the Dashboard, with Attack paths beside it", async ({ page }) => {
  await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: /^Risk/ }).click();
  await expect(page.getByRole("tab", { name: "Dashboard", selected: true })).toBeVisible();
  await expect(page.getByRole("tab")).toHaveText(["Dashboard", "Attack paths"]);
});

test("the top answers at a glance: verdict, the four numbers, trend, observed vs theoretical and the services", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  const d = page.getByTestId("risk-dashboard");
  const hero = d.getByTestId("rd-hero");
  await expect(hero.getByRole("button", { name: /^Rating: (At risk|Needs attention|Green)/ })).toBeVisible();
  for (const id of ["critical", "high", "new", "sla"]) await expect(hero.locator(`[data-big="${id}"]`)).toBeVisible();
  await expect(d.getByRole("heading", { name: "Open findings over time" })).toBeVisible();
  await expect(d.getByRole("heading", { name: "Observed vs theoretical" })).toBeVisible();
  await expect(d.getByRole("heading", { name: "What the internet can see" })).toBeVisible();
  // numbers and charts come before the explainers
  const top = await hero.boundingBox(), why = await d.locator("#rd-why").boundingBox();
  expect(top!.y).toBeLessThan(why!.y);
});

test("the trend's table and the tiles say how findings were fixed (#402)", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  const d = page.getByTestId("risk-dashboard");
  const last = d.locator(".rt-trend-table tbody tr").last().locator("td");
  await expect(last).toHaveCount(6);
  await expect(last.nth(3)).toHaveText("2");      // the seeded closed ticket on api.acme.com resolved both nginx findings
  await expect(d.locator('[data-big="new"]')).toContainText("2 resolved: 2 with a ticket");
  await expect(d.locator('[data-big="sla"]')).toContainText(/\d+ with an open ticket|none past the SLA/);
});

test("a number reveals its explainer; severity is never colour alone", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  const d = page.getByTestId("risk-dashboard");
  await d.getByTestId("rd-hero").locator('[data-big="sla"]').click();
  await expect(d.locator("#rd-sla")).toHaveAttribute("open", "");
  await expect(d.getByTestId("rd-hero").locator('[data-big="critical"]')).toContainText("Critical");   // the word, not just the red
});

test("See all attack paths opens the Surface map on Exposure, in its Attack paths view", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  const all = page.getByTestId("risk-dashboard").getByRole("button", { name: /^See all \d+ attack paths? →$/ });
  await expect(all).toBeVisible();   // the seeded acme.com scan models several attack paths
  await all.click();
  await expect(page).toHaveURL(/map=paths/);
  const cards = page.getByTestId("attack-path-cards");
  await expect(cards).toBeVisible();
  await expect(page.getByRole("button", { name: /^Attack paths/, pressed: undefined }).first()).toBeVisible();
  await cards.locator(".pc-card").first().locator(".pc-node").nth(1).click();   // a step opens the path in the drawer
  await expect(page.getByRole("dialog", { name: "Detail" })).toBeVisible();
});

test("the Surface map has an Attack paths view next to Treemap and Attack graph", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?sec=exposure`);   // the map lives in the Exposure section
  const tabs = page.locator(".smap-tabs");
  await expect(tabs.getByRole("button")).toHaveText(["Treemap", "Attack graph", "Attack paths detailed"]);
  await tabs.getByRole("button", { name: /Attack paths/ }).click();
  await expect(page.getByTestId("attack-path-cards")).toBeVisible();
});

test("the long explanations start folded, and open from the keyboard", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  const d = page.getByTestId("risk-dashboard");
  await expect(d.locator("details")).toHaveCount(5);
  await expect(d.locator("details[open]")).toHaveCount(0);
  await expect(d.getByRole("heading", { name: "Why it says this" })).toBeVisible();
  await expect(d.getByRole("heading", { name: "Highest scores" })).toBeHidden();
  for (const [id, inside] of [["why", /^Red rules/], ["more", "Highest scores"]] as const) {
    await d.locator(`#rd-${id} > summary`).focus();
    await page.keyboard.press("Enter");
    await expect(d.getByRole("heading", { name: inside })).toBeVisible();
    await page.keyboard.press("Space");
    await expect(d.getByRole("heading", { name: inside })).toBeHidden();
  }
  await d.getByRole("button", { name: /^Rating: / }).click();   // the verdict still opens its reasons
  await expect(d.locator("#rd-why")).toHaveAttribute("open", "");
});

test("the dashboard names what it can't tell you, and leads to the findings", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=risk`);
  const gaps = card(page, "What this page can't tell you");
  for (const t of ["How much was checked.", "Passive or active.", "How long fixes take.", "Which steps of an attack path were seen.", "Older history.", "Whether anyone has tried.", "Personal data."]) await expect(gaps.getByText(t, { exact: true })).toBeVisible();
  await expect(gaps.getByText(/^Anything after \d+ [A-Z][a-z]+\.$/)).toBeVisible();
  await page.getByTestId("rd-hero").getByRole("button", { name: "Work on these in Findings" }).click();
  await expect(page).toHaveURL(/tab=findings/);
});

test("each attack path says how to break it and who has it, without opening it", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=paths`);
  const path = (title: string) => page.locator(".paths .fgroup", { hasText: title });
  const breaks = page.locator(".paths .pc-break");
  await expect(breaks.first()).toBeVisible();   // count() below doesn't wait
  await expect(breaks).toHaveCount(await page.locator(".paths .fgroup").count());
  await expect(path("(vpn.acme.com)").locator(".pc-break")).toContainText(/Break it: Verify the running version.*No owner yet/);
  await expect(path("(legacy.acme.com)").locator(".pc-break")).toContainText(/Marcus Webb, ACME-471/);
  const ddos = path("Direct-to-origin denial of service").locator(".pc-break");   // several hosts, several owners, no finding behind it
  await expect(ddos).toContainText("No finding is linked to this path.");
  await expect(ddos).toContainText(/Priya Shah, ACME-482 \(billing\.acme\.com\)/);
  await expect(ddos).toContainText(/No owner yet \([^)]*vpn\.acme\.com/);
  await expect(page.locator(".change-stats")).toHaveCount(0);   // the two tiles repeated the filters
  await expect(page.getByText("4 of the 8 start the same way: Match an exposed service to a known-exploited CVE.", { exact: true })).toBeVisible();
  await expect(path("(vpn.acme.com)").locator(".pc-who")).toContainText("Who has the hosts it starts from: No owner yet");
  // observed and inferred stay marked on the row
  await expect(path("(vpn.acme.com)").locator(".fgroup-head")).toContainText("observed");
  await expect(path("Direct-to-origin").locator(".fgroup-head")).toContainText("plausible");
  await path("(vpn.acme.com)").getByRole("button", { name: /^Open the finding: .*CVE-2024-3400/ }).click();
  await expect(page).toHaveURL(/tab=finding&id=\d+/);
});

test("the Surface map's path cards say how to break each path too", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?sec=exposure&map=paths`);
  const c = page.getByTestId("attack-path-cards").locator(".pc-card", { hasText: "(legacy.acme.com)" });
  await expect(c.locator(".pc-break")).toContainText(/Break it: Remove the dangling record.*Marcus Webb, ACME-471/);
  await c.getByRole("button", { name: /^Open the finding: / }).click();
  await expect(page.getByRole("dialog", { name: "Detail" })).toBeVisible();
});

// the caveats inside the folded "Why this verdict" must not be the only sign that a good rating rests on part of the checks
for (const [name, change, says] of [
  ["a source that failed", { partial: false, failed_stages: [], sources: [{ name: "Ports", short: "Ports", ok: false, why: "failed" }, { name: "DNS", short: "DNS", ok: true }] }, /1 of 2 sources didn't run or didn't finish/],
  ["a scan that finished with errors", { partial: true, failed_stages: ["ports"], sources: [{ name: "DNS", short: "DNS", ok: true }] }, /the scan finished with errors/],
  ["a source that skipped itself", { partial: false, failed_stages: [], sources: [{ name: "Ports", short: "Ports", ok: false, why: "skipped: no live web hosts" }] }, /1 of 1 source/],
  ["a scan that was cancelled", { status: "cancelled", partial: false, failed_stages: [], sources: [{ name: "DNS", short: "DNS", ok: true }] }, /the scan was cancelled/],
  ["sources left out on purpose", { partial: false, failed_stages: [], sources: [{ name: "Probe", short: "Probe", ok: false, why: "turned off for this scan" }, { name: "Buckets", short: "Buckets", ok: false, why: "not part of this scan" }] }, /15 checks didn't run/],
  ["a check turned off that is no source", { partial: false, failed_stages: [], not_collected: [], didnt_run: [{ title: "ZAP", why: "turned off for this scan" }], sources: [{ name: "DNS", short: "DNS", ok: true }] }, /1 check didn't run/],
  ["nothing missing", { partial: false, failed_stages: [], not_collected: [], didnt_run: [], sources: [{ name: "DNS", short: "DNS", ok: true }] }, null],
] as const) {
  test(`a green verdict with ${name} ${says ? "says so" : "adds no caveat"} without opening anything`, async ({ page }) => {
    await page.route(`**/api/scans/${LATEST}/overview`, async (route) => {
      const res = await route.fetch();
      await route.fulfill({ response: res, json: { ...(await res.json()), rag: "green", reasons: [], what_if: null, ...change } });
    });
    await page.route(`**/api/scans/${LATEST}/changes`, async (route) => {
      const res = await route.fetch(), body = await res.json();
      if (!says) body.findings.not_checked = [];
      await route.fulfill({ response: res, json: body });
    });
    await page.goto(`/scans/${LATEST}?tab=risk`);
    const hero = page.getByTestId("rd-hero"), note = hero.getByTestId("rd-caveat");
    await expect(hero.getByRole("button", { name: says ? "Rating: Green, but not everything was checked. Show why" : "Rating: Green. Show why", exact: true })).toBeVisible();
    await page.locator("#rd-why > summary").click();   // the explanation of the rating says the same
    await expect(page.locator("#rd-why .dtitle")).toHaveText(says ? "Green, but not everything was checked." : "Green.");
    await expect(page.locator("main")).not.toContainText(/looks clear/i);
    await page.locator("#rd-why > summary").click();
    if (!says) { await expect(note).toHaveCount(0); return; }
    await expect(note).toContainText(says);
    await note.getByRole("button", { name: "See what wasn't checked" }).click();
    await expect(page.locator("#rd-why")).toHaveAttribute("open", "");
    await expect(page.getByRole("heading", { name: "How far to trust it" })).toBeVisible();
  });
}

test("when the owners can't be loaded, the paths say that and claim no owner", async ({ page }) => {
  await page.route(`**/api/scans/${LATEST}/triage`, (route) => route.fulfill({ status: 500, json: { error: "boom" } }));
  await page.goto(`/scans/${LATEST}?tab=paths`);
  const who = page.locator(".pc-who");
  await expect(who.first()).toHaveText("Couldn't load owners.");
  await expect(page.getByText(/Owner not known|No owner yet/)).toHaveCount(0);
});

test("a comparison that fails to load is said, not passed off as no earlier scan", async ({ page }) => {
  await page.route(`**/api/scans/${LATEST}/changes`, (route) => route.fulfill({ status: 500, json: { error: "boom" } }));
  await page.goto(`/scans/${LATEST}?tab=risk`);
  const hero = page.getByTestId("rd-hero"), lost = /earlier findings .*couldn't be loaded/;
  await expect(hero.getByTestId("rd-caveat")).toContainText(lost);
  await expect(hero.locator('[data-big="new"]')).toContainText("the comparison couldn't be loaded");
  await page.locator("#rd-why > summary").click();
  await expect(page.locator("#rd-why .rating-trust")).toContainText(lost);
  await page.locator("#rd-new > summary").click();
  await expect(page.locator("#rd-new")).toContainText("Couldn't load the comparison with the last scan");
  await expect(page.locator("main")).not.toContainText(/no earlier scan/i);
});
