import AxeBuilder from "@axe-core/playwright";
import { expect, Page, Request, test } from "@playwright/test";
import { LATEST } from "./helpers";

test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));   // a reply still being mocked must not outlive its test

// Marking a false positive asks for a reason first (#516), in the Findings tab and on the finding page, with the keyboard alone.
const ISSUE = /Application Error Disclosure/;
const PATH = new RegExp(`/api/scans/${LATEST}/findings$`);

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "amber", rail: "hover", work: false })));
});

/** Answer the page's writes without saving them, and collect what it sent. */
async function holdWrites(page: Page, answer: { status: number; json: unknown } = { status: 200, json: { updated: 1 } }): Promise<Request[]> {
  const sent: Request[] = [];
  await page.route(PATH, (route) => {
    if (route.request().method() !== "PATCH") return route.fallback();
    sent.push(route.request());
    return route.fulfill(answer);
  });
  return sent;
}

/** Serve the issue's findings with these changes, by position. */
async function alter(page: Page, changes: Record<string, unknown>[]) {
  await page.route(PATH, async (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const r = await route.fetch();
    const body = await r.json();
    body.findings.filter((f: { title: string }) => ISSUE.test(f.title)).forEach((f: object, i: number) => Object.assign(f, changes[i] ?? {}));
    return route.fulfill({ response: r, json: body });
  });
}

async function openIssue(page: Page, query = "") {
  await page.goto(`/scans/${LATEST}?tab=findings${query}`);
  await page.locator("button.fgroup-toggle", { hasText: ISSUE }).click();
  return page.locator(".fgroup.open");
}

const formOf = (page: Page) => page.getByRole("form", { name: /as false positive/ });

test("'Mark all' saves nothing until a reason is given, by keyboard alone", async ({ page }) => {
  const sent = await holdWrites(page);
  const group = await openIssue(page);
  const opener = group.getByRole("button", { name: "False positive…" });
  await opener.focus();
  await page.keyboard.press("Enter");
  const form = formOf(page);
  await expect(form).toBeFocused();
  await expect(form.getByRole("radio")).toHaveCount(6);
  await page.keyboard.press("Escape");
  await expect(form).toHaveCount(0);
  await expect(opener).toBeFocused();

  await page.keyboard.press("Enter");
  await form.getByRole("button", { name: "Mark false positive" }).press("Enter");
  await expect(form.getByRole("alert")).toHaveText("Choose a reason.");
  await expect(form.getByRole("radio").first()).toBeFocused();
  await page.keyboard.press("ArrowUp");                       // wraps to the last: "Something else"
  await expect(form.getByRole("radio", { name: /Something else/ })).toBeChecked();
  await page.keyboard.press("Enter");
  await expect(form.getByRole("alert")).toHaveText("Say what you checked.");
  await expect(form.getByLabel(/What did you check/)).toBeFocused();
  expect(sent).toHaveLength(0);
  const { violations } = await new AxeBuilder({ page }).include(".dismiss").withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  expect(violations).toEqual([]);
  await form.screenshot({ path: "e2e/screenshots/dismiss-form.png" });

  await page.keyboard.type("our own error page");
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  await expect(form).toHaveCount(0);
  expect(sent).toHaveLength(1);
  expect(sent[0].postDataJSON()).toMatchObject({ status: "false_positive", reason: "other", note: "our own error page" });
  expect(sent[0].postDataJSON().ids).toHaveLength(2);
});

test("a top-priority finding is left out of a group, and can be opened from there", async ({ page }) => {
  await alter(page, [{ top_priority: true }]);
  const sent = await holdWrites(page);
  const group = await openIssue(page);
  await group.getByRole("button", { name: "False positive…" }).click();
  const form = formOf(page);
  await expect(form).toContainText("1 top-priority finding left out. Decide it one at a time.");
  await form.getByRole("radio", { name: /Expected and harmless/ }).check();
  await form.getByRole("button", { name: "Mark false positive" }).click();
  await expect.poll(() => sent.length).toBe(1);
  expect(sent[0].postDataJSON().ids).toHaveLength(1);
  await expect(form).toHaveCount(0);
  await group.getByRole("button", { name: "False positive…" }).click();
  await form.getByRole("button", { name: /^Open / }).click();
  await expect(page).toHaveURL(/tab=finding&id=\d+/);
});

test("when every finding of a group is top priority there is nothing to submit", async ({ page }) => {
  await alter(page, [{ top_priority: true }, { top_priority: true }]);
  const group = await openIssue(page);
  await group.getByRole("button", { name: "False positive…" }).click();
  await expect(formOf(page).getByRole("button", { name: /^Open / })).toHaveCount(2);
  await expect(formOf(page).getByRole("button", { name: "Mark false positive" })).toHaveCount(0);
});

test("a refusal from the server is announced and the form stays, with what was typed", async ({ page }) => {
  await holdWrites(page, { status: 422, json: { error: "a top-priority finding needs a note" } });
  const group = await openIssue(page);
  await group.getByRole("combobox", { name: /^Status for/ }).first().selectOption("false_positive");
  const form = formOf(page);
  await form.getByRole("radio", { name: /Belongs to someone else/ }).check();
  await form.getByRole("button", { name: "Mark false positive" }).click();
  await expect(form.getByRole("alert")).toContainText("a top-priority finding needs a note");
  await expect(form.getByRole("radio", { name: /Belongs to someone else/ })).toBeChecked();
});

test("one row's reason is saved, shown in the list and on the finding page, and goes on reopening", async ({ page }) => {
  const group = await openIssue(page);
  await group.getByRole("button", { name: /Details, references/ }).first().click();
  const q = page.getByRole("region", { name: "Is it real here?" });
  await expect(q.getByRole("button", { name: "Not affected…" })).toBeVisible();
  const id = Number(new URL(page.url()).searchParams.get("id"));
  await openIssue(page);
  const before = await page.locator(".fgroup.open tbody tr").count();
  const row = page.locator(".fgroup.open tbody tr").first();
  await row.getByRole("combobox", { name: /^Status for/ }).selectOption("false_positive");
  await formOf(page).getByRole("radio", { name: /Expected and harmless/ }).check();
  await formOf(page).getByLabel(/What did you check/).fill("a sample <b>page</b>");
  await formOf(page).getByRole("button", { name: "Mark false positive" }).click();
  try {
    await expect(page.locator(".toast")).toHaveText("1 finding marked false positive");
    await expect(page.locator(".fgroup.open tbody tr")).toHaveCount(before - 1);
    await expect(page.locator("p", { hasText: "Set a status on a whole issue" })).toBeFocused();      // its row has gone from the open list
    const shown = await openIssue(page, "&status=false_positive");
    await expect(shown.locator("tbody tr").first()).toContainText("Expected and harmless");
    await page.goto(`/scans/${LATEST}?tab=finding&id=${id}`);
    await expect(q.locator(".fv-verdict")).toContainText("Reason: Expected and harmless · a sample <b>page</b>");
    await q.getByRole("button", { name: "Reopen" }).click();
    await expect(q.getByRole("button", { name: "Not affected…" })).toBeVisible();
    await expect(q.getByText("Reason:")).toHaveCount(0);
  } finally {
    await page.evaluate(async ([sid, fid]) => {
      const { csrf } = await (await fetch("/api/auth/status")).json();
      await fetch(`/api/scans/${sid}/findings`, { method: "PATCH", headers: { "content-type": "application/json", "x-csrf-token": csrf }, body: JSON.stringify({ ids: [fid], status: "observation", note: "" }) });
    }, [LATEST, id] as const);
  }
});

test("a false positive from before reasons were asked for says so", async ({ page }) => {
  await alter(page, [{ status: "false_positive", status_reason: null }]);
  const group = await openIssue(page, "&status=false_positive");
  await expect(group.locator("tbody tr").first()).toContainText("No reason recorded");
});

test("a top-priority finding's own page marks only that finding, and needs a note", async ({ page }) => {
  await page.route(/\/findings\/\d+$/, async (route) => {
    const r = await route.fetch();
    const body = await r.json();
    for (const m of body.members) m.top_priority = m.id === body.id;
    return route.fulfill({ response: r, json: body });
  });
  const sent = await holdWrites(page);
  const group = await openIssue(page);
  await group.getByRole("button", { name: /Details, references/ }).first().click();
  await page.getByRole("button", { name: "Not affected…" }).click();
  const form = formOf(page);
  await expect(form).toContainText("This covers only this finding. The other 1 in the issue stays as it is.");
  await form.getByRole("radio", { name: /The fix is already in/ }).check();
  await form.getByRole("button", { name: "Mark false positive" }).click();
  await expect(form.getByRole("alert")).toHaveText("Say what you checked.");
  await form.getByLabel(/What did you check/).fill("hotfix 12 is on");
  await form.getByRole("button", { name: "Mark false positive" }).click();
  await expect(form).toHaveCount(0);
  expect(sent[0].postDataJSON()).toEqual({ ids: [Number(new URL(page.url()).searchParams.get("id"))], status: "false_positive", reason: "backport", note: "hotfix 12 is on" });
});

test("the form fits a phone", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const group = await openIssue(page);
  await group.getByRole("combobox", { name: /^Status for/ }).last().selectOption("false_positive");
  await expect(formOf(page)).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await formOf(page).screenshot({ path: "e2e/screenshots/dismiss-form-390.png" });
});

test("a note the server refuses to blank comes back in its box", async ({ page }) => {
  await alter(page, [{ note: "checked by hand" }]);
  await holdWrites(page, { status: 422, json: { error: "this false positive needs its note" } });
  const group = await openIssue(page);
  const box = group.getByRole("textbox", { name: "Add a note" }).first();
  await expect(box).toHaveValue("checked by hand");
  await box.fill("");
  await box.press("Enter");
  await expect(page.getByText("this false positive needs its note")).toBeVisible();
  await expect(box).toHaveValue("checked by hand");
});

test("when the list can't be fetched again after a change, it says so above the old rows", async ({ page }) => {
  await holdWrites(page);
  await page.goto(`/scans/${LATEST}?tab=findings`);
  await page.getByRole("button", { name: ISSUE }).click();
  let fail = true;
  await page.route(PATH, (route) => (fail && route.request().method() === "GET" ? route.fulfill({ status: 500, json: { error: "boom" } }) : route.fallback()));
  await page.getByRole("button", { name: "Verified", exact: true }).click();
  const alert = page.getByRole("alert").filter({ hasText: "Couldn't load the latest findings" });
  await expect(alert).toBeVisible();
  await expect(page.getByRole("button", { name: ISSUE })).toBeVisible();   // what was there stays
  fail = false;
  await alert.getByRole("button", { name: "Try again" }).click();
  await expect(alert).toHaveCount(0);
});
