import { expect, Page, test } from "@playwright/test";
import { LATEST } from "./helpers";

// A finding's Detail tab answers four questions in order (real here, how bad, how used, how to fix) beside an urgency card, and its
// Triage tab opens with the actions still required. Nothing here saves: the "not affected" form is only opened and refused.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "amber", rail: "hover" })));
});

async function openFinding(page: Page) {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Findings" }).click();
  await page.locator("button.fgroup-head", { hasText: /pan-os/i }).click();
  await page.locator(".fgroup.open tbody tr").first().getByRole("button", { name: /Details, references/ }).click();
  await expect(page).toHaveURL(/tab=finding&id=\d+/);
  const view = page.locator(".finding-page");
  await expect(view.locator(".fq").first()).toBeVisible();
  return view;
}

test("the Detail tab asks four questions in order, each with its answer in a line", async ({ page }) => {
  const view = await openFinding(page);
  const names = ["Is it real here?", "How bad is it?", "How would an attacker use it?", "How do I fix it?"];
  for (const n of names) await expect(view.getByRole("region", { name: n })).toBeVisible();
  await expect(view.locator(".fq-k")).toHaveText(names);
  await expect(view.getByRole("region", { name: "How bad is it?" }).locator(".fq-ans")).toContainText(/risk \d+/i);
  await expect(view.getByRole("region", { name: "How bad is it?" }).getByText("CISA KEV")).toBeVisible();
  await expect(view.getByRole("region", { name: "How bad is it?" }).getByText("EPSS", { exact: true })).toBeVisible();
});

test("the urgency card gives a verdict, four lights, where it stands and the next step", async ({ page }) => {
  const view = await openFinding(page);
  const card = view.getByRole("complementary", { name: "Urgency and status" });
  await expect(card.locator(".fv-verdict-big")).toHaveText(/Drop everything|Act now|Plan the fix|Keep an eye on it|Marked not affected|Resolved/);
  for (const l of ["Real", "Reachable", "Exploited", "Valuable"]) await expect(card.locator(".fv-lights li", { hasText: new RegExp(`^${l}`) })).toBeVisible();
  await expect(card.getByText("Stage")).toBeVisible();
  await expect(card.getByRole("button", { name: /^Open Triage/ })).toBeVisible();
});

test("the technique table names each ATT&CK technique and its tactic, or says there is no modelled path", async ({ page }) => {
  const view = await openFinding(page);
  const q = view.getByRole("region", { name: "How would an attacker use it?" });
  await expect(q.getByText("Loading…")).toHaveCount(0);
  if (await q.locator("table").count()) {
    await expect(q.locator("tbody tr").first().locator("a.mitre")).toHaveText(/^T\d{4}/);
    await expect(q.locator("tbody tr").first().locator("td").nth(1)).not.toBeEmpty();
    await expect(q.locator("tbody tr").first().locator("td").last().locator(".chip")).toHaveText(/observed|plausible|theoretical/);
  } else {
    await expect(q.locator(".fq-ans")).toContainText("not part of a modelled attack path");
  }
});

test("'Not affected' asks for a reason and saves nothing without one", async ({ page }) => {
  const view = await openFinding(page);
  const q = view.getByRole("region", { name: "Is it real here?" });
  const open = q.getByRole("button", { name: "Not affected…" });
  test.skip(!(await open.count()), "this finding is already closed, so there is no verdict to give");
  await open.click();
  await q.getByRole("button", { name: "Mark not affected" }).click();
  await expect(q.getByRole("alert")).toHaveText("Say why it is not affected");
  await q.getByRole("button", { name: "Cancel" }).click();
  await expect(q.getByLabel("Why it is not affected")).toHaveCount(0);
});

test("the Triage tab opens with the actions required, who does each and when, and the buttons jump to the steps", async ({ page }) => {
  const view = await openFinding(page);
  await view.getByRole("tab", { name: "Triage" }).click();
  const ar = view.getByRole("region", { name: "Actions required" });
  await expect(ar).toBeVisible();
  await expect(ar.locator(".ar-row").first()).toBeVisible();
  await expect(ar.locator(".ar-meta .tag").first()).toBeVisible();      // who (You or the owner)
  await expect(ar.locator(".ar-first")).toHaveCount(1);                 // exactly one is the next step for you
  const go = ar.locator(".ar-first").getByRole("button");
  if (await go.count()) {
    await go.click();
    await expect(view.locator(".wk-step").first()).toBeVisible();
  }
});
